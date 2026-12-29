// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Keelspar

//! Recipient keys: hybrid X25519 + ML-KEM-768, as in a modern TLS handshake.
//!
//! The point of a hybrid is that neither half has to be trusted on its own. An
//! attacker who breaks X25519 with a quantum computer still has to break ML-KEM,
//! and an attacker who finds a flaw in ML-KEM still has to break X25519. The two
//! shared secrets are concatenated and run through HKDF, so the result is no
//! weaker than the stronger half.

use base64::Engine as _;
use ml_kem::ml_kem_768::{Ciphertext, DecapsulationKey, EncapsulationKey};
use ml_kem::{Decapsulate, KeyExport};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::vault::Error;

pub const X25519_SK_LEN: usize = 32;
pub const X25519_PK_LEN: usize = 32;
pub const MLKEM_SEED_LEN: usize = 64;
pub const MLKEM_EK_LEN: usize = 1184;
pub const MLKEM_CT_LEN: usize = 1088;
pub const SHARED_LEN: usize = 64; // x25519 32 ‖ ml-kem 32

pub const PUB_PREFIX: &str = "ksvpub1";
const SECRET_HEADER: &str = "-----BEGIN KSV SECRET KEY-----";
const SECRET_FOOTER: &str = "-----END KSV SECRET KEY-----";
const SECRET_VERSION: u8 = 1;
const PUB_VERSION: u8 = 1;

/// A recipient's public key: what you hand out so others can seal to you.
#[derive(Clone)]
pub struct PublicKeyBundle {
    pub x25519: [u8; X25519_PK_LEN],
    pub mlkem: Vec<u8>,
}

/// A recipient's secret key. Four secrets in a trench coat: the X25519 scalar
/// and the ML-KEM seed, from which both public halves are derived.
pub struct SecretKeyBundle {
    x25519: Zeroizing<[u8; X25519_SK_LEN]>,
    mlkem_seed: Zeroizing<[u8; MLKEM_SEED_LEN]>,
}

/// What encapsulation produced: the bytes a slot has to carry.
pub struct Encapsulated {
    pub mlkem_ct: Vec<u8>,
    pub x25519_eph_pub: [u8; X25519_PK_LEN],
    pub shared: Zeroizing<[u8; SHARED_LEN]>,
}

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn unb64(text: &str) -> Result<Vec<u8>, Error> {
    base64::engine::general_purpose::STANDARD
        .decode(text.trim())
        .map_err(|e| Error::Key(format!("not base64: {e}")))
}

impl SecretKeyBundle {
    pub fn generate() -> SecretKeyBundle {
        let mut sk = Zeroizing::new([0u8; X25519_SK_LEN]);
        let mut seed = Zeroizing::new([0u8; MLKEM_SEED_LEN]);
        crate::vault::os_random(sk.as_mut());
        crate::vault::os_random(seed.as_mut());
        SecretKeyBundle {
            x25519: sk,
            mlkem_seed: seed,
        }
    }

    fn mlkem_dk(&self) -> DecapsulationKey {
        let seed: [u8; MLKEM_SEED_LEN] = *self.mlkem_seed;
        DecapsulationKey::from_seed(ml_kem::Seed::from(seed))
    }

    pub fn public(&self) -> PublicKeyBundle {
        let sk = StaticSecret::from(*self.x25519);
        let pk = PublicKey::from(&sk);
        PublicKeyBundle {
            x25519: pk.to_bytes(),
            mlkem: self.mlkem_dk().encapsulation_key().to_bytes().to_vec(),
        }
    }

    /// The text form written to a key file: a header, base64, a footer. Binary
    /// key files are a nuisance to move between machines; PEM-shaped text is not.
    pub fn to_text(&self) -> String {
        let mut body = Vec::with_capacity(1 + X25519_SK_LEN + MLKEM_SEED_LEN);
        body.push(SECRET_VERSION);
        body.extend_from_slice(self.x25519.as_ref());
        body.extend_from_slice(self.mlkem_seed.as_ref());
        let encoded = b64(&body);
        let mut out = String::new();
        out.push_str(SECRET_HEADER);
        out.push('\n');
        for chunk in encoded.as_bytes().chunks(64) {
            out.push_str(std::str::from_utf8(chunk).unwrap_or_default());
            out.push('\n');
        }
        out.push_str(SECRET_FOOTER);
        out.push('\n');
        out
    }

    pub fn from_text(text: &str) -> Result<SecretKeyBundle, Error> {
        let mut body = String::new();
        let mut inside = false;
        for line in text.lines() {
            let line = line.trim();
            if line == SECRET_HEADER {
                inside = true;
                continue;
            }
            if line == SECRET_FOOTER {
                break;
            }
            if inside && !line.is_empty() {
                body.push_str(line);
            }
        }
        if body.is_empty() {
            return Err(Error::Key(
                "not a KSV secret key file (no BEGIN KSV SECRET KEY line)".into(),
            ));
        }
        let raw = unb64(&body)?;
        if raw.len() != 1 + X25519_SK_LEN + MLKEM_SEED_LEN {
            return Err(Error::Key("secret key has the wrong length".into()));
        }
        if raw[0] != SECRET_VERSION {
            return Err(Error::Key(format!(
                "secret key version {} is not one this build knows",
                raw[0]
            )));
        }
        let mut sk = Zeroizing::new([0u8; X25519_SK_LEN]);
        sk.copy_from_slice(&raw[1..1 + X25519_SK_LEN]);
        let mut seed = Zeroizing::new([0u8; MLKEM_SEED_LEN]);
        seed.copy_from_slice(&raw[1 + X25519_SK_LEN..]);
        Ok(SecretKeyBundle {
            x25519: sk,
            mlkem_seed: seed,
        })
    }

    pub fn fingerprint(&self) -> String {
        self.public().fingerprint()
    }

    /// Decapsulate one slot's half of the exchange.
    pub fn decapsulate(
        &self,
        mlkem_ct: &[u8],
        eph_pub: &[u8; X25519_PK_LEN],
    ) -> Option<Zeroizing<[u8; SHARED_LEN]>> {
        if mlkem_ct.len() != MLKEM_CT_LEN {
            return None;
        }
        let ct = Ciphertext::try_from(mlkem_ct).ok()?;
        let ss = self.mlkem_dk().decapsulate(&ct);
        let sk = StaticSecret::from(*self.x25519);
        let shared_x = sk.diffie_hellman(&PublicKey::from(*eph_pub));
        // The ephemeral key comes from the container, so it is attacker-controlled
        // bytes. A low-order point makes the X25519 half of the shared secret zero,
        // which would let a container switch off half the hybrid. `None` reads as
        // "this key does not open it" — the same answer as any other bad slot.
        if !shared_x.was_contributory() {
            return None;
        }
        let mut shared = Zeroizing::new([0u8; SHARED_LEN]);
        shared[..32].copy_from_slice(shared_x.as_bytes());
        shared[32..].copy_from_slice(ss.as_ref());
        Some(shared)
    }
}

impl PublicKeyBundle {
    pub fn to_text(&self) -> Result<String, Error> {
        if self.mlkem.len() != MLKEM_EK_LEN {
            return Err(Error::Key("ML-KEM public key has the wrong length".into()));
        }
        let mut body = Vec::with_capacity(1 + X25519_PK_LEN + MLKEM_EK_LEN);
        body.push(PUB_VERSION);
        body.extend_from_slice(&self.x25519);
        body.extend_from_slice(&self.mlkem);
        Ok(format!("{PUB_PREFIX}{}", b64(&body)))
    }

    pub fn from_text(text: &str) -> Result<PublicKeyBundle, Error> {
        let text = text.trim();
        let Some(rest) = text.strip_prefix(PUB_PREFIX) else {
            return Err(Error::Key(format!(
                "not a KSV public key (expected a line starting with {PUB_PREFIX})"
            )));
        };
        let raw = unb64(rest)?;
        if raw.len() != 1 + X25519_PK_LEN + MLKEM_EK_LEN {
            return Err(Error::Key("public key has the wrong length".into()));
        }
        if raw[0] != PUB_VERSION {
            return Err(Error::Key(format!(
                "public key version {} is not one this build knows",
                raw[0]
            )));
        }
        let mut x = [0u8; X25519_PK_LEN];
        x.copy_from_slice(&raw[1..1 + X25519_PK_LEN]);
        Ok(PublicKeyBundle {
            x25519: x,
            mlkem: raw[1 + X25519_PK_LEN..].to_vec(),
        })
    }

    /// Encapsulate: one X25519 key agreement with a fresh ephemeral key, one
    /// ML-KEM encapsulation, and the two secrets bound together.
    pub fn encapsulate(&self) -> Result<Encapsulated, Error> {
        let mut eph_sk = Zeroizing::new([0u8; X25519_SK_LEN]);
        crate::vault::os_random(eph_sk.as_mut());
        let eph = StaticSecret::from(*eph_sk);
        let eph_pub = PublicKey::from(&eph);
        let shared_x = eph.diffie_hellman(&PublicKey::from(self.x25519));
        // RFC 7748 §6.1 and HPKE's DHKEM (§7.1.4) say the same thing: if the
        // X25519 output is all zeros, the exchange contributed nothing — the peer
        // key was a low-order point. Here that would quietly turn the hybrid into
        // ML-KEM alone, so "either half is enough" would be false for this
        // recipient and nobody would be told. Refuse instead.
        if !shared_x.was_contributory() {
            return Err(Error::Key(
                "that public key is unusable: its X25519 half is a low-order point, so the \
                 exchange contributes nothing — and a key chosen that way could be an attempt to \
                 weaken the hybrid to ML-KEM alone"
                    .into(),
            ));
        }

        let raw = ml_kem::array::Array::try_from(&self.mlkem[..])
            .map_err(|_| Error::Key("bad ML-KEM public key".into()))?;
        let ek =
            EncapsulationKey::new(&raw).map_err(|_| Error::Key("bad ML-KEM public key".into()))?;
        let mut m = Zeroizing::new([0u8; 32]);
        crate::vault::os_random(m.as_mut());
        let (ct, ss) = ek.encapsulate_deterministic(&ml_kem::B32::from(*m));

        let mut shared = Zeroizing::new([0u8; SHARED_LEN]);
        shared[..32].copy_from_slice(shared_x.as_bytes());
        shared[32..].copy_from_slice(ss.as_ref());
        Ok(Encapsulated {
            mlkem_ct: ct.as_slice().to_vec(),
            x25519_eph_pub: eph_pub.to_bytes(),
            shared,
        })
    }

    /// A short, human-checkable name: the first eight bytes of SHA-256 over the
    /// whole public key, hex. Somebody reading it down a phone line is comparing
    /// the same string you are.
    pub fn fingerprint(&self) -> String {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(b"KSV2 recipient fingerprint v1");
        h.update(self.x25519);
        h.update(&self.mlkem);
        let d = h.finalize();
        d[..8].iter().map(|b| format!("{b:02x}")).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_secret_key_round_trips_through_its_text_form() {
        let sk = SecretKeyBundle::generate();
        let text = sk.to_text();
        assert!(text.starts_with(SECRET_HEADER));
        let back = SecretKeyBundle::from_text(&text).unwrap();
        assert_eq!(back.fingerprint(), sk.fingerprint());
    }

    #[test]
    fn a_public_key_round_trips_and_fits_a_single_line() {
        let pk = SecretKeyBundle::generate().public();
        let text = pk.to_text().unwrap();
        assert!(text.starts_with(PUB_PREFIX));
        assert!(!text.contains('\n'));
        let back = PublicKeyBundle::from_text(&text).unwrap();
        assert_eq!(back.fingerprint(), pk.fingerprint());
        assert_eq!(back.fingerprint().len(), 16);
    }

    /// RFC 7748 §6.1: an all-zero X25519 output means a low-order point. The
    /// hybrid promises that breaking either half is not enough, so a key that
    /// silently zeroes one half must be refused, not used.
    #[test]
    fn a_low_order_recipient_key_is_refused() {
        let honest = SecretKeyBundle::generate();
        let mut bundle = honest.public();
        // The all-zero point is the canonical low-order point.
        bundle.x25519 = [0u8; X25519_PK_LEN];
        match bundle.encapsulate() {
            Err(Error::Key(message)) => assert!(message.contains("low-order"), "{message}"),
            Err(other) => panic!("wrong error: {other:?}"),
            Ok(_) => panic!("a low-order recipient key was accepted"),
        }
        // The honest key still works, so the check did not break the normal path.
        assert!(honest.public().encapsulate().is_ok());
    }

    /// The same check on the way in: the ephemeral key is bytes from the
    /// container, and a container must not be able to switch off half the hybrid.
    #[test]
    fn a_container_with_a_low_order_ephemeral_key_does_not_open() {
        let sk = SecretKeyBundle::generate();
        let pk = sk.public();

        let mut sabotaged = pk.encapsulate().unwrap();
        sabotaged.x25519_eph_pub = [0u8; X25519_PK_LEN];
        assert!(sk
            .decapsulate(&sabotaged.mlkem_ct, &sabotaged.x25519_eph_pub)
            .is_none());

        // Unmodified, it opens — and to the same shared secret as the sealer saw.
        let honest = pk.encapsulate().unwrap();
        let opened = sk
            .decapsulate(&honest.mlkem_ct, &honest.x25519_eph_pub)
            .expect("the honest exchange must still work");
        assert_eq!(&opened[..], &honest.shared[..]);
    }

    #[test]
    fn encapsulation_produces_the_same_secret_on_both_sides() {
        let sk = SecretKeyBundle::generate();
        let pk = sk.public();
        let enc = pk.encapsulate().unwrap();
        assert_eq!(enc.mlkem_ct.len(), MLKEM_CT_LEN);
        let theirs = sk.decapsulate(&enc.mlkem_ct, &enc.x25519_eph_pub).unwrap();
        assert_eq!(theirs.as_ref(), enc.shared.as_ref());
    }

    #[test]
    fn a_different_key_does_not_decapsulate_to_the_same_secret() {
        let a = SecretKeyBundle::generate();
        let b = SecretKeyBundle::generate();
        let enc = a.public().encapsulate().unwrap();
        let wrong = b.decapsulate(&enc.mlkem_ct, &enc.x25519_eph_pub).unwrap();
        assert_ne!(wrong.as_ref(), enc.shared.as_ref());
    }

    #[test]
    fn two_encapsulations_of_one_key_differ() {
        let pk = SecretKeyBundle::generate().public();
        let first = pk.encapsulate().unwrap();
        let second = pk.encapsulate().unwrap();
        assert_ne!(first.shared.as_ref(), second.shared.as_ref());
        assert_ne!(first.mlkem_ct, second.mlkem_ct);
        assert_ne!(first.x25519_eph_pub, second.x25519_eph_pub);
    }

    #[test]
    fn rubbish_is_refused_with_a_sentence_not_a_panic() {
        assert!(PublicKeyBundle::from_text("not a key").is_err());
        assert!(PublicKeyBundle::from_text("ksvpub1AAAA").is_err());
        assert!(SecretKeyBundle::from_text("-----BEGIN SOMETHING-----").is_err());
        assert!(SecretKeyBundle::from_text("").is_err());
    }
}
