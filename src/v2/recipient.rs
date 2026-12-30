// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Keelspar

//! Recipient keys: X-Wing, the hybrid KEM built from X25519 and ML-KEM-768.
//!
//! The point of a hybrid is that neither half has to be trusted on its own. An
//! attacker who breaks X25519 with a quantum computer still has to break ML-KEM,
//! and an attacker who finds a flaw in ML-KEM still has to break X25519.
//!
//! 0.1.x did this by concatenating the two shared secrets and running the result
//! through HKDF. That is not enough for a container that travels on its own: the
//! two secrets are combined with no binding to the ciphertexts or the public keys
//! they came from, which is the situation the TLS hybrid groups are allowed to be
//! in only because TLS authenticates the whole handshake transcript separately.
//! A file in somebody's mailbox has no transcript.
//!
//! So 0.2.0 uses the X-Wing combiner from
//! `draft-connolly-cfrg-xwing-kem-11` (23 September 2026):
//!
//! ```text
//! ss = SHA3-256( ss_M ‖ ss_X ‖ ct_X ‖ pk_X ‖ "\\.//^\" )
//! ```
//!
//! which buys MAL-BIND-K-PK and MAL-BIND-K-CT — a ciphertext or a public key
//! cannot be re-labelled as belonging to a different exchange — and is proven
//! IND-CCA in the QROM as long as *either* X25519 or ML-KEM-768 holds (IACR
//! 2024/039). The label is what keeps these bytes from ever colliding with any
//! other use of the same ingredients.
//!
//! This is the KEM HPKE registers as `MLKEM768-X25519` (KEM ID 0x647a), and it is
//! deliberately *not* the same construction as TLS's `X25519MLKEM768` group: the
//! combiners differ, so secrets from one are not secrets from the other. Keeping
//! the two apart is the reason this module never accepts a TLS-shaped blob.

use base64::Engine as _;
use x25519_dalek::{PublicKey, StaticSecret};
use x_wing::{
    Ciphertext, DecapsulationKey, DecapsulationKeyRejectNonContrib, Decapsulator, EncapsulationKey,
    KeyExport, TryDecapsulate,
};
use zeroize::Zeroizing;

use crate::vault::Error;

pub const XWING_SK_LEN: usize = x_wing::DECAPSULATION_KEY_SIZE; // 32-byte seed
pub const XWING_EK_LEN: usize = x_wing::ENCAPSULATION_KEY_SIZE; // 1216 = ML-KEM ek ‖ X25519 pk
pub const XWING_CT_LEN: usize = x_wing::CIPHERTEXT_SIZE; // 1120 = ML-KEM ct ‖ X25519 ct
pub const ENCAP_RANDOMNESS_LEN: usize = x_wing::ENCAPSULATION_RANDOMNESS_SIZE; // 64
pub const SHARED_LEN: usize = 32; // SHA3-256 output

/// ML-KEM's half of an encapsulation key sits first, X25519's last 32 bytes after it.
const EK_X_OFFSET: usize = XWING_EK_LEN - 32;

pub const PUB_PREFIX: &str = "ksvpub2";
const SECRET_HEADER: &str = "-----BEGIN KSV SECRET KEY-----";
const SECRET_FOOTER: &str = "-----END KSV SECRET KEY-----";
const SECRET_VERSION: u8 = 2;
const PUB_VERSION: u8 = 2;
/// The version byte 0.1.x wrote, kept only so the error can say what happened.
const LEGACY_SECRET_VERSION: u8 = 1;
const LEGACY_PUB_VERSION: u8 = 1;

/// A recipient's public key: what you hand out so others can seal to you.
#[derive(Clone)]
pub struct PublicKeyBundle {
    ek: Vec<u8>,
}

/// Printed as its fingerprint: a public key is 1216 bytes of noise and nobody
/// reading a debug line wants them.
impl std::fmt::Debug for PublicKeyBundle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PublicKeyBundle({})", self.fingerprint())
    }
}

/// A recipient's secret key: one 32-byte seed, from which X-Wing derives both
/// halves (SHAKE-256 expands it into an ML-KEM seed and an X25519 scalar).
pub struct SecretKeyBundle {
    seed: Zeroizing<[u8; XWING_SK_LEN]>,
}

/// Never prints the seed, only the public fingerprint.
impl std::fmt::Debug for SecretKeyBundle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "SecretKeyBundle({}, secret redacted)",
            self.fingerprint()
        )
    }
}

/// What encapsulation produced: the bytes a slot has to carry.
pub struct Encapsulated {
    pub ct: Vec<u8>,
    pub shared: Zeroizing<[u8; SHARED_LEN]>,
}

impl std::fmt::Debug for Encapsulated {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Encapsulated(ct {} bytes, secret redacted)",
            self.ct.len()
        )
    }
}

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn unb64(text: &str) -> Result<Vec<u8>, Error> {
    base64::engine::general_purpose::STANDARD
        .decode(text.trim())
        .map_err(|e| Error::Key(format!("not base64: {e}")))
}

fn legacy_key_hint(kind: &str, version: u8) -> Error {
    Error::Key(format!(
        "this is a {kind} key in the pre-X-Wing format (version {version}, ksv ≤ 0.1.6); \
         0.2.0 switched recipient keys to X-Wing, which changes the seed the key is built \
         from, so the old key cannot be carried over — generate a new one with `ksv keygen` \
         and tell your senders the new fingerprint"
    ))
}

impl SecretKeyBundle {
    pub fn generate() -> SecretKeyBundle {
        let mut seed = Zeroizing::new([0u8; XWING_SK_LEN]);
        crate::vault::os_random(seed.as_mut());
        SecretKeyBundle { seed }
    }

    fn decapsulation_key(&self) -> DecapsulationKeyRejectNonContrib {
        // The "reject" variant is the branch CFRG settled on for the IETF
        // standard: a ciphertext whose X25519 half is a low-order point is
        // refused instead of silently contributing nothing.
        DecapsulationKeyRejectNonContrib::from(*self.seed)
    }

    pub fn public(&self) -> PublicKeyBundle {
        let dk = DecapsulationKey::from(*self.seed);
        PublicKeyBundle {
            ek: dk.encapsulation_key().to_bytes().to_vec(),
        }
    }

    /// The text form written to a key file: a header, base64, a footer. Binary
    /// key files are a nuisance to move between machines; PEM-shaped text is not.
    pub fn to_text(&self) -> String {
        let mut body = Vec::with_capacity(1 + XWING_SK_LEN);
        body.push(SECRET_VERSION);
        body.extend_from_slice(self.seed.as_ref());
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
        let Some(&version) = raw.first() else {
            return Err(Error::Key("secret key is empty".into()));
        };
        if version == LEGACY_SECRET_VERSION {
            return Err(legacy_key_hint("secret", version));
        }
        if version != SECRET_VERSION {
            return Err(Error::Key(format!(
                "secret key version {version} is not one this build knows"
            )));
        }
        if raw.len() != 1 + XWING_SK_LEN {
            return Err(Error::Key("secret key has the wrong length".into()));
        }
        let mut seed = Zeroizing::new([0u8; XWING_SK_LEN]);
        seed.copy_from_slice(&raw[1..]);
        Ok(SecretKeyBundle { seed })
    }

    pub fn fingerprint(&self) -> String {
        self.public().fingerprint()
    }

    /// Decapsulate one slot's half of the exchange.
    pub fn decapsulate(&self, ct: &[u8]) -> Option<Zeroizing<[u8; SHARED_LEN]>> {
        if ct.len() != XWING_CT_LEN {
            return None;
        }
        let ct = Ciphertext::try_from(ct).ok()?;
        // `None` reads as "this key does not open it" — the same answer as any
        // other bad slot, including the low-order X25519 half the "reject"
        // variant refuses.
        let ss = self.decapsulation_key().try_decapsulate(&ct).ok()?;
        let mut shared = Zeroizing::new([0u8; SHARED_LEN]);
        shared.copy_from_slice(&ss);
        Some(shared)
    }
}

impl PublicKeyBundle {
    pub fn to_text(&self) -> Result<String, Error> {
        if self.ek.len() != XWING_EK_LEN {
            return Err(Error::Key("X-Wing public key has the wrong length".into()));
        }
        let mut body = Vec::with_capacity(1 + XWING_EK_LEN);
        body.push(PUB_VERSION);
        body.extend_from_slice(&self.ek);
        Ok(format!("{PUB_PREFIX}{}", b64(&body)))
    }

    pub fn from_text(text: &str) -> Result<PublicKeyBundle, Error> {
        let text = text.trim();
        let Some(rest) = text.strip_prefix(PUB_PREFIX) else {
            if text.starts_with("ksvpub1") {
                return Err(legacy_key_hint("public", LEGACY_PUB_VERSION));
            }
            return Err(Error::Key(format!(
                "not a KSV public key (expected a line starting with {PUB_PREFIX})"
            )));
        };
        let raw = unb64(rest)?;
        let Some(&version) = raw.first() else {
            return Err(Error::Key("public key is empty".into()));
        };
        if version == LEGACY_PUB_VERSION {
            return Err(legacy_key_hint("public", version));
        }
        if version != PUB_VERSION {
            return Err(Error::Key(format!(
                "public key version {version} is not one this build knows"
            )));
        }
        if raw.len() != 1 + XWING_EK_LEN {
            return Err(Error::Key("public key has the wrong length".into()));
        }
        Ok(PublicKeyBundle {
            ek: raw[1..].to_vec(),
        })
    }

    /// Encapsulate to this recipient.
    ///
    /// X-Wing's own encapsulation does not look at whether the X25519 half of the
    /// recipient's key is a low-order point, and this build does: such a key turns
    /// the hybrid into ML-KEM alone without telling the sender, which is exactly
    /// the promise (`either half is enough`) that must not be quietly broken. A
    /// fixed probe scalar is enough to tell, because a point of order 1, 2, 4 or 8
    /// sends every clamped scalar to the identity.
    pub fn encapsulate(&self) -> Result<Encapsulated, Error> {
        let ek = EncapsulationKey::try_from(&self.ek[..])
            .map_err(|_| Error::Key("bad X-Wing public key".into()))?;
        if !self.x25519_half_is_contributory() {
            return Err(Error::Key(
                "that public key is unusable: its X25519 half is a low-order point, so the \
                 exchange contributes nothing — and a key chosen that way could be an attempt to \
                 weaken the hybrid to ML-KEM alone"
                    .into(),
            ));
        }

        let mut randomness = Zeroizing::new([0u8; ENCAP_RANDOMNESS_LEN]);
        crate::vault::os_random(randomness.as_mut());
        let rnd = ml_kem::array::ArrayN::<u8, ENCAP_RANDOMNESS_LEN>::from(*randomness);
        let (ct, ss) = ek.encapsulate_deterministic(&rnd);
        let mut shared = Zeroizing::new([0u8; SHARED_LEN]);
        shared.copy_from_slice(&ss);
        Ok(Encapsulated {
            ct: ct.as_slice().to_vec(),
            shared,
        })
    }

    fn x25519_half_is_contributory(&self) -> bool {
        if self.ek.len() != XWING_EK_LEN {
            return false;
        }
        let mut pk_x = [0u8; 32];
        pk_x.copy_from_slice(&self.ek[EK_X_OFFSET..]);
        let probe = StaticSecret::from([0x5au8; 32]);
        probe
            .diffie_hellman(&PublicKey::from(pk_x))
            .was_contributory()
    }

    /// A short, human-checkable name: the first eight bytes of SHA-256 over the
    /// whole public key, hex. Somebody reading it down a phone line is comparing
    /// the same string you are.
    pub fn fingerprint(&self) -> String {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(b"KSV2 recipient fingerprint v2 (X-Wing)");
        h.update(&self.ek);
        let d = h.finalize();
        d[..8].iter().map(|b| format!("{b:02x}")).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    }

    /// The three known-answer vectors from `draft-connolly-cfrg-xwing-kem-11`,
    /// the same ones the `x-wing` crate tests itself against. They are here so
    /// that this build's *use* of the KEM is checked against the draft and not
    /// just against itself: seed → public key, public key + fixed randomness →
    /// ciphertext and shared secret, seed + ciphertext → the same shared secret.
    const KATS: [(&str, &str, &str, &str, &str); 3] = [
        (
            "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26",
            "3cb1eea988004b93103cfb0aeefd2a686e01fa4a58e8a3639ca8a1e3f9ae57e235b8cc873c23dc62b8d260169afa2f75ab916a58d974918835d25e6a435085b2",
            "d2df0522128f09dd8e2c92b1e905c793d8f57a54c3da25861f10bf4ca613e384",
            "e2236b35a8c24b39b10aa1323a96a919a2ced88400633a7b07131713fc14b2b5b19cfc3da5fa1a92c49f25513e0fd30d6b1611c9ab9635d7086727a4b7d21d34244e66969cf15b3b2a785329f61b096b277ea037383479a6b556de7231fe4b7fa9c9ac24c0699a0018a5253401bacfa905ca816573e56a2d2e067e9b7287533ba13a937dedb31fa44baced40769923610034ae31e619a170245199b3c5c39864859fe1b4c9717a07c30495bdfb98a0a002ccf56c1286cef5041dede3c44cf16bf562c7448518026b3d8b9940680abd38a1575fd27b58da063bfac32c39c30869374c05c1aeb1898b6b303cc68be455346ee0af699636224a148ca2aea10463111c709f69b69c70ce8538746698c4c60a9aef0030c7924ceec42a5d36816f545eae13293460b3acb37ea0e13d70e4aa78686da398a8397c08eaf96882113fe4f7bad4da40b0501e1c753efe73053c87014e8661c33099afe8bede414a5b1aa27d8392b3e131e9a70c1055878240cad0f40d5fe3cdf85236ead97e2a97448363b2808caafd516cd25052c5c362543c2517e4acd0e60ec07163009b6425fc32277acee71c24bab53ed9f29e74c66a0a3564955998d76b96a9a8b50d1635a4d7a67eb42df5644d330457293a8042f53cc7a69288f17ed55827e82b28e82665a86a14fbd96645eca8172c044f83bc0d8c0b4c8626985631ca87af829068f1358963cb333664ca482763ba3b3bb208577f9ba6ac62c25f76592743b64be519317714cb4102cb7b2f9a25b2b4f0615de31decd9ca55026d6da0b65111b16fe52feed8a487e144462a6dba93728f500b6ffc49e515569ef25fed17aff520507368253525860f58be3be61c964604a6ac814e6935596402a520a4670b3d284318866593d15a4bb01c35e3e587ee0c67d2880d6f2407fb7a70712b838deb96c5d7bf2b44bcf6038ccbe33fbcf51a54a584fe90083c91c7a6d43d4fb15f48c60c2fd66e0a8aad4ad64e5c42bb8877c0ebec2b5e387c8a988fdc23beb9e16c8757781e0a1499c61e138c21f216c29d076979871caa6942bafc090544bee99b54b16cb9a9a364d6246d9f42cce53c66b59c45c8f9ae9299a75d15180c3c952151a91b7a10772429dc4cbae6fcc622fa8018c63439f890630b9928db6bb7f9438ae4065ed34d73d486f3f52f90f0807dc88dfdd8c728e954f1ac35c06c000ce41a0582580e3bb57b672972890ac5e7988e7850657116f1b57d0809aaedec0bede1ae148148311c6f7e317346e5189fb8cd635b986f8c0bdd27641c584b778b3a911a80be1c9692ab8e1bbb12839573cce19df183b45835bbb55052f9fc66a1678ef2a36dea78411e6c8d60501b4e60592d13698a943b509185db912e2ea10be06171236b327c71716094c964a68b03377f513a05bcd99c1f346583bb052977a10a12adfc758034e5617da4c1276585e5774e1f3b9978b09d0e9c44d3bc86151c43aad185712717340223ac381d21150a04294e97bb13bbda21b5a182b6da969e19a7fd072737fa8e880a53c2428e3d049b7d2197405296ddb361912a7bcf4827ced611d0c7a7da104dde4322095339f64a61d5bb108ff0bf4d780cae509fb22c256914193ff7349042581237d522828824ee3bdfd07fb03f1f942d2ea179fe722f06cc03de5b69859edb06eff389b27dce59844570216223593d4ba32d9abac8cd049040ef6534",
            "b83aa828d4d62b9a83ceffe1d3d3bb1ef31264643c070c5798927e41fb07914a273f8f96e7826cd5375a283d7da885304c5de0516a0f0654243dc5b97f8bfeb831f68251219aabdd723bc6512041acbaef8af44265524942b902e68ffd23221cda70b1b55d776a92d1143ea3a0c475f63ee6890157c7116dae3f62bf72f60acd2bb8cc31ce2ba0de364f52b8ed38c79d719715963a5dd3842d8e8b43ab704e4759b5327bf027c63c8fa857c4908d5a8a7b88ac7f2be394d93c3706ddd4e698cc6ce370101f4d0213254238b4a2e8821b6e414a1cf20f6c1244b699046f5a01caa0a1a55516300b40d2048c77cc73afba79afeea9d2c0118bdf2adb8870dc328c5516cc45b1a2058141039e2c90a110a9e16b318dfb53bd49a126d6b73f215787517b8917cc01cabd107d06859854ee8b4f9861c226d3764c87339ab16c3667d2f49384e55456dd40414b70a6af841585f4c90c68725d57704ee8ee7ce6e2f9be582dbee985e038ffc346ebfb4e22158b6c84374a9ab4a44e1f91de5aac5197f89bc5e5442f51f9a5937b102ba3beaebf6e1c58380a4a5fedce4a4e5026f88f528f59ffd2db41752b3a3d90efabe463899b7d40870c530c8841e8712b733668ed033adbfafb2d49d37a44d4064e5863eb0af0a08d47b3cc888373bc05f7a33b841bc2587c57eb69554e8a3767b7506917b6b70498727f16eac1a36ec8d8cfaf751549f2277db277e8a55a9a5106b23a0206b4721fa9b3048552c5bd5b594d6e247f38c18c591aea7f56249c72ce7b117afcc3a8621582f9cf71787e183dee09367976e98409ad9217a497df888042384d7707a6b78f5f7fb8409e3b535175373461b776002d799cbad62860be70573ecbe13b246e0da7e93a52168e0fb6a9756b895ef7f0147a0dc81bfa644b088a9228160c0f9acf1379a2941cd28c06ebc80e44e17aa2f8177010afd78a97ce0868d1629ebb294c5151812c583daeb88685220f4da9118112e07041fcc24d5564a99fdbde28869fe0722387d7a9a4d16e1cc8555917e09944aa5ebaaaec2cf62693afad42a3f518fce67d273cc6c9fb5472b380e8573ec7de06a3ba2fd5f931d725b493026cb0acbd3fe62d00e4c790d965d7a03a3c0b4222ba8c2a9a16e2ac658f572ae0e746eafc4feba023576f08942278a041fb82a70a595d5bacbf297ce2029898a71e5c3b0d1c6228b485b1ade509b35fbca7eca97b2132e7cb6bc465375146b7dceac969308ac0c2ac89e7863eb8943015b24314cafb9c7c0e85fe543d56658c213632599efabfc1ec49dd8c88547bb2cc40c9d38cbd3099b4547840560531d0188cd1e9c23a0ebee0a03d5577d66b1d2bcb4baaf21cc7fef1e03806ca96299df0dfbc56e1b2b43e4fc20c37f834c4af62127e7dae86c3c25a2f696ac8b589dec71d595bfbe94b5ed4bc07d800b330796fda89edb77be0294136139354eb8cd37591578f9c600dd9be8ec6219fdd507adf3397ed4d68707b8d13b24ce4cd8fb22851bfe9d632407f31ed6f7cb1600de56f17576740ce2a32fc5145030145cfb97e63e0e41d354274a079d3e6fb2e15",
        ),
        (
            "badfd6dfaac359a5efbb7bcc4b59d538df9a04302e10c8bc1cbf1a0b3a5120ea",
            "17cda7cfad765f5623474d368ccca8af0007cd9f5e4c849f167a580b14aabdefaee7eef47cb0fca9767be1fda69419dfb927e9df07348b196691abaeb580b32d",
            "f2e86241c64d60f6649fbc6c5b7d17180b780a3f34355e64a85749949c45f150",
            "0333285fa253661508c9fb444852caa4061636cb060e69943b431400134ae1fbc02287247cb38068bbb89e6714af10a3fcda6613acc4b5e4b0d6eb960c302a0253b1f507b596f0884d351da89b01c35543214c8e542390b2bc497967961ef10286879c34316e6483b644fc27e8019d73024ba1d1cc83650bb068a5431b33d1221b3d122dc1239010a55cb13782140893f30aca7c09380255a0c621602ffbb6a9db064c1406d12723ab3bbe2950a21fe521b160b30b16724cc359754b4c88342651333ea9412d5137791cf75558ebc5c54c520dd6c622a059f6b332ccebb9f24103e59a297cd69e4a48a3bfe53a5958559e840db5c023f66c10ce23081c2c8261d744799ba078285cfa71ac51f44708d0a6212c3993340724b3ac38f63e82a889a4fc581f6b8353cc6233ac8f5394b6cca292f892360570a3031c90c4da3f02a895677390e60c24684a405f69ccf1a7b95312a47c844a4f9c2c4a37696dc10072a87bf41a2717d45b2a99ce09a4898d5a3f6b67085f9a626646bcf369982d483972b9cd7d244c4f49970f766a22507925eca7df99a491d80c27723e84c7b49b633a46b46785a16a41e02c538251622117364615d9c2cdaa1687a860c18bfc9ce8690efb2a524cb97cdfd1a4ea661fa7d08817998af838679b07c9db8455e2167a67c14d6a347522e89e8971270bec858364b1c1023b82c483cf8a8b76f040fe41c24dec2d49f6376170660605b80383391c4abad1136d874a77ef73b440758b6e7059add20873192e6e372e069c22c5425188e5c240cb3a6e29197ad17e87ec41a813af68531f262a6db25bbdb8a15d2ed9c9f35b9f2063890bd26ef09426f225aa1e6008d31600a29bcdf3b10d0bc72788d35e25f4976b3ca6ac7cbf0b442ae399b225d9714d0638a864bda7018d3b7c793bd2ace6ac68f4284d10977cc029cf203c5698f15a06b162d6c8b4fd40c6af40824f9c6101bb94e9327869ab7efd835dfc805367160d6c8571e3643ac70cbad5b96a1ad99352793f5af71705f95126cb4787392e94d808491a2245064ba5a7a30c066301392a6c315336e10dbc9c2177c7af382765b6c88eeab51588d01d6a95747f3652dc5b5c401a23863c7a0343737c737c99287a40a90896d4594730b552b910d23244684206f0eb842fb9aa316ab182282a75fb72b6806cea4774b822169c386a58773c3edc8229d85905abb87ac228f0f7a2ce9a497bb5325e17a6a82777a997c036c3b862d29c14682ad325a9600872f3913029a1588648ba590a7157809ff740b5138380015c40e9fb90f0311107946f28e5962e21666ad65092a3a60480cd16e61ff7fb5b44b70cf12201878428ef8067fceb1e1dcb49d66c773d312c7e53238cb620e126187009472d41036b702032411dc96cb750631df9d99452e495deb4300df660c8d35f32b424e98c7ed14b12d8ab11a289ac63c50a24d52925950e49ba6bf4c2c38953c92d60b6cd034e575c711ac41bfa66951f62b9392828d7b45aed377ac69c35f1c6b80f388f34e0bb9ce8167eb2bc630382825c396a407e905108081b444ac8a07c2507376a750d18248ee0a81c4318d9a38fc44c3b41e8681f87c34138442659512c41276e1cc8fc4eb66e12727bcb5a9e0e405cdea21538d6ea885ab169050e6b91e1b69f7ed34bcbb48fd4c562a576549f85b528c953926d96ea8a160b8843f1c89c62",
            "c93beb22326705699bbc3d1d0aa6339be7a405debe61a7c337e1a91453c097a6f77c130639d1aaeb193175f1a987aa1fd789a63c9cd487ebd6965f5d8389c8d7c8cfacbba4b44d2fbe0ae84de9e96fb11215d9b76acd51887b752329c1a3e0468ccc49392c1e0f1aad61a73c10831e60a9798cb2e7ec07596b5803db3e243ecbb94166feade0c9197378700f8eb65a43502bbac4605992e2de2b906ab30ba401d7e1ff3c98f42cfc4b30b974d3316f331461ac05f43e0db7b41d3da702a4f567b6ee7295199c7be92f6b4a47e7307d34278e03c872fb48647c446a64a3937dccd7c6d8de4d34b9dea45a0b065ef15b9e94d1b6df6dca7174d9bc9d14c6225e3a78a58785c3fe4e2fe6a0706f3365389e4258fbb61ecf1a1957715982b3f1844424e03acd83da7eee50573f6cd3ff396841e9a00ad679da92274129da277833d0524674feea09a98d25b888616f338412d8e65e151e65736c8c6fb448c9260fa20e7b2712148bcd3a0853865f50c1fc9e4f201aee3757120e034fd509d954b7a749ff776561382c4cb64cebcbb6aa82d04cd5c2b40395ecaf231bde8334ecfd955d09efa8c6e7935b1cb0298fb8b6740be4593360eed5f129d59d98822a6cea37c57674e919e84d6b90f695fca58e7d29092bd70f7c97c6dfb021b9f87216a6271d8b144a364d03b6bf084f972dc59800b14a2c008bbd0992b5b82801020978f2bdddb3ca3367d876cffb3548dab695a29882cae2eb5ba7c847c3c71bd0150fa9c33aac8e6240e0c269b8e295ddb7b77e9c17bd310be65e28c0802136d086777be5652d6f1ac879d3263e9c712d1af736eac048fe848a577d6afaea1428dc71db8c430edd7b584ae6e6aeaf7257aff0fd8fe25c30840e30ccfa1d95118ef0f6657367e9070f3d97a2e9a7bae19957bd707b00e31b6b0ebb9d7df4bd22e44c060830a194b5b8288353255b52954ff5905ab2b126d9aa049e44599368c27d6cb033eae5182c2e1504ee4e3745f51488997b8f958f0209064f6f44a7e4de5226d5594d1ad9b42ac59a2d100a2f190df873a2e141552f33c923b4c927e8747c6f830c441a8bd3c5b371f6b3ab8103ebcfb18543aefc1beb6f776bbfd5344779f4aa23daaf395f69ec31dc046b491f0e5cc9c651dfc306bd8f2105be7bc7a4f4e21957f87278c771528a8740a92e2daefa76a3525f1fae17ec4362a2700988001d860011d6ca3a95f79a0205bcf634cef373a8ea273ff0f4250eb8617d0fb92102a6aa09cf0c3ee2cad1ad96438c8e4dfd6ee0fcc85833c3103dd6c1600cd305bc2df4cda89b55ca237a3f9c3f82390074ff30825fc750130ebaf13d0cf7556d2c52a98a4bad39ca5d44aaadeaef775c695e64d06e966acfcd552a14e2df6c63ae541f0fa88fc48263089685704506a21a03856ce65d4f06d54f3157eeabd62491cb4ac7bf029e79f9fbd4c77e2a3588790c710e611da8b2040c76a61507a8020758dcc30894ad018fef98e401cc54106e20d94bd544a8f0e1fd0500342d123f618aa8c91bdf6e0e03200693c9651e469aee6f91c98bea4127ae66312f4ae3ea155b67",
        ),
        (
            "ef58538b8d23f87732ea63b02b4fa0f4873360e2841928cd60dd4cee8cc0d4c9",
            "22a96188d032675c8ac850933c7aff1533b94c834adbb69c6115bad4692d8619f90b0cdf8a7b9c264029ac185b70b83f2801f2f4b3f70c593ea3aeeb613a7f1b",
            "953f7f4e8c5b5049bdc771d1dffada0dd961477d1a2ae0988baa7ea6898d893f",
            "36244278824f77c621c660892c1c3886a9560caa52a97c461fd3958a598e749bbc8c7798ac8870bac7318ac2b863000ca3b0bdcbbc1ccfcb1a30875df9a76976763247083e646ccb2499a4e4f0c9f4125378ba3da1999538b86f99f2328332c177d1192b849413e65510128973f679d23253850bb6c347ba7ca81b5e6ac4c574565c731740b3cd8c9756caac39fba7ac422acc60c6c1a645b94e3b6d21485ebad9c4fe5bb4ea0853670c5246652bff65ce8381cb473c40c1a0cd06b54dcec11872b351397c0eaf995bebdb6573000cbe2496600ba76c8cb023ec260f0571e3ec12a9c82d9db3c57b3a99e8701f78db4fabc1cc58b1bae02745073a81fc8045439ba3b885581a283a1ba64e103610aabb4ddfe9959e7241011b2638b56ba6a982ef610c514a57212555db9a98fb6bcf0e91660ec15dfa66a67408596e9ccb97489a09a073ffd1a0a7ebbe71aa5ff793cb91964160703b4b6c9c5390842c2c905d4a9f88111fed57874ba9b03cf611e70486edf539767c7485189d5f1b08e32a274dc24a39c918fd2a4dfa946a8c897486f2c974031b2804aabc81749db430b85311372a3b8478868200b40e043f7bf4a1c3a08b0771b431e342ee277410bca034a0c77086c8f702b3aed2b4108bbd3af471633373a1ac74b128b148d1b9412aa66948cac6dc6614681fda02ca86675d2a756003c49c50f06e13c63ce4bc9f321c860b202ee931834930011f485c9af86b9f642f0c353ad305c66996b9a136b753973929495f0d8048db75529edcb4935904797ac66605490f66329c3bb36b8573a3e00f817b3082162ff106674d11b261baae0506cde7e69fdce93c6c7b59b9d4c759758acf287c2e4c4bfab5170a9236daf21bdb6005e92464ee8863f845cf37978ef19969264a516fe992c93b5f7ae7cb6718ac69257d630379e4aac6029cb906f98d91c92d118c36a6d16115d4c8f16066078badd161a65ba51e0252bc358c67cd2c4beab2537e42956e08a39cfccf0cd875b5499ee952c83a162c68084f6d35cf92f71ec66baec74ab87e2243160b64df54afb5a07f78ec0f5c5759e5a4322bca2643425748a1a97c62108510c44fd9089c5a7c14e57b1b77532800013027cff91922d7c935b4202bb507aa47598a6a5a030117210d4c49c174700550ad6f82ad40e965598b86bc575448eb19d70380d465c1f870824c026d74a2522a799b7b122d06c83aa64c0974635897261433914fdfb14106c230425a83dc8467ad8234f086c72a47418be9cfb582b1dcfa3d9aa45299b79fff265356d8286a1ca2f3c2184b2a70d15289e5b202d03b64c735a867b1154c55533ff61d6c296277011848143bc85a4b823040ae025a29293ab77747d85310078682e0ba0ac236548d905a79494324574d417c7a3457bd5fb5253c4876679034ae844d0d05010fec722db5621e3a67a2d58e2ff33b432269169b51f9dcc095b8406dc1864cf0aeb6a2132661a38d641877594b3c51892b9364d25c63d637140a2018d10931b0daa5a2f2a405017688c991e586b522f94b1132bc7e87a63246475816c8be9c62b731691ab912eb656ce2619225663364701a014b7d0337212caa2ecc731f34438289e0ca4590a276802d980056b5d0d316cae2ecfea6d86696a9f161aa90ad47eaad8cadd31ae3cbc1c013747dfee80fb35b5299f555dcc2b787ea4f6f16ffdf66952461",
            "0d2e38cbf17a2e2e4e0c87a94ca1e7701ae1552e02509b3b00f9c82c39e3fd435b05b91275f47abc9f1021429a26a346598cd6cd9efdc8adc1dbc35036d0290bf89733c835309202232f9bf652ea82f3d49280d6e8a3bd3135fb883445ab5b074d949c5350c7c7d6ac59905bdbfce6639da8a9d4b390ecc1dd05522d2956f2d37a05593996e5cb3fd8d5a9eb52417732e1ebf545588713b4760227115aab7ada178dadbca583b26cfedba2888a0c95b950bf07f750d7aa8103798aa3470a042c0105c6a037de2f9ebc396021b2ba2c16aba696fbac3454dc8e053b8fa55edd45215eeb57a1eab9106fb426b375a9b9e5c3419efc7610977e72640f9fd1b2ec337de33c35e5a7581b2aae4d8ee86d2e0ebf82a1350714de50d2d788687878a19644ae4e3175e8d59dc90171b3badeff65aeaf600e5e5483a3595fdeb40cbafcbd040c29a2f6900533ae999d24f54dfcef748c30313ca447cdddfa57ad78eaa890e90f3f7bf8d116968a5713cc75fd0408f36364fa265c5617039304eaeac4cbee6fc49b9fe2276768cdbec2d73a507b543cc028dc1b154b7c2b0412254c466a94a8d6ea3a47e1743469bd45c08f54cf965884be3696e961741ede16e3b1bc4feb93faaef31d911dc0cb3fa90bcda991959a9d2cbc817a5564c5c01177a59e9577589ea344d60cf5b0aa39f31863febd54603ca87ad2363c766642a3f52557bcd9e4c05a87665842ba336b83156a677030f0bad531a8387a1486a599caa748fcea7bdc1eb63f3cdb97173551ab7c1c36b69acbbdb2ff7a1e7bc70439632ddc67b97f3da1f59b3c1588515957cb8a2f86ab635ce0a78b7cdf24eac3445e8fc8b79ba04da9e903f49a7d912c197a84b4cfabc779b97d24788419bcf58035db99717edb9fd1c1df8c4005f700eabba528ddfcbaeda6dd30754f795948a34c9319ab653524b19931c7900c4167988af52292fe902e746b524d20ceffb4339e8f5535f41cf35f0f8ea8b4a7b949c5d2381116b146e9b913a83a3fa1c65ff9468c835fe4114554a6c66a80e1c9a6bb064b380be3c95e5595ec979bf1c85aa938938e3f10e72b0c87811969e8ab0d83de0b0604c4016ac3a015e19514089271bdc6ebf2ec56fab6018e44de749b4c36cc235e370da8466dbdc253542a2d704eb3316fd70d5d238cb7eaaf05966d973f62c7ef43b9a806f4ed213ac8099ea15d61a902444160883f6bf441a3e1469945c9b79489ea18390f1ebc83caca10bdb8f2429877b52bd44c94a228ef91c392ef5398c5c83982701318ccedab92f7a279c4fddebaa7fe5e986c48b7d8135b3fe4cd15be2004ce73ff86b1e55f8ecd6ba5b8114315f8e716ef3ab0a64564a4644651166ebd68b1f783e2e443dbccadfe189368647629f1a12215840b7f1d026de2f665c2eb023ff51a6df160912811ee03444ae4227fb941dc9ec4f31b445006fd384de5e60e0a5061b50cb1202f863090fc05eb814e2d42a03586c0b56f533847ac7b8184ce9690bc8dece32a88ca934f541d4cc520fa64de6b6e1c3c8e03db5971a445992227c825590688d203523f527161137334",
        ),
    ];

    #[test]
    fn kat_vectors_from_the_draft_hold() {
        for (i, (sk, eseed, ss, pk, ct)) in KATS.iter().enumerate() {
            let mut seed = [0u8; XWING_SK_LEN];
            seed.copy_from_slice(&unhex(sk));
            let bundle = SecretKeyBundle {
                seed: Zeroizing::new(seed),
            };
            let pk_bytes = unhex(pk);
            let ct_bytes = unhex(ct);
            let ss_bytes = unhex(ss);
            assert_eq!(pk_bytes.len(), XWING_EK_LEN);
            assert_eq!(ct_bytes.len(), XWING_CT_LEN);

            // seed → public key
            assert_eq!(
                bundle.public().ek,
                pk_bytes,
                "vector {i}: public key does not match the draft"
            );

            // public key + fixed randomness → ciphertext and shared secret
            let ek = EncapsulationKey::try_from(&pk_bytes[..]).unwrap();
            let mut randomness = [0u8; ENCAP_RANDOMNESS_LEN];
            randomness.copy_from_slice(&unhex(eseed));
            let (got_ct, got_ss) = ek
                .encapsulate_deterministic(
                    &ml_kem::array::ArrayN::<u8, ENCAP_RANDOMNESS_LEN>::from(randomness),
                );
            assert_eq!(got_ct.as_slice(), &ct_bytes[..], "vector {i}: ciphertext");
            assert_eq!(
                got_ss.as_slice(),
                &ss_bytes[..],
                "vector {i}: shared secret"
            );

            // seed + ciphertext → the same shared secret, through our own path
            let opened = bundle.decapsulate(&ct_bytes).expect("decapsulates");
            assert_eq!(
                opened.as_ref(),
                &ss_bytes[..],
                "vector {i}: decapsulated secret"
            );
        }
    }

    /// A secret key and the public key derived from it must agree about the whole
    /// exchange, and a different key must not open the slot.
    #[test]
    fn encapsulation_and_decapsulation_agree() {
        let mine = SecretKeyBundle::generate();
        let pk = mine.public();
        let enc = pk.encapsulate().unwrap();
        let theirs = mine.decapsulate(&enc.ct).unwrap();
        assert_eq!(theirs.as_ref(), enc.shared.as_ref());

        let other = SecretKeyBundle::generate();
        let wrong = other.decapsulate(&enc.ct).unwrap();
        assert_ne!(wrong.as_ref(), enc.shared.as_ref());
    }

    #[test]
    fn two_encapsulations_differ() {
        let pk = SecretKeyBundle::generate().public();
        let a = pk.encapsulate().unwrap();
        let b = pk.encapsulate().unwrap();
        assert_ne!(a.ct, b.ct);
        assert_ne!(a.shared.as_ref(), b.shared.as_ref());
    }

    #[test]
    fn a_flipped_ciphertext_byte_does_not_decapsulate_to_the_same_secret() {
        let sk = SecretKeyBundle::generate();
        let enc = sk.public().encapsulate().unwrap();
        let mut ct = enc.ct.clone();
        ct[0] ^= 0x01;
        let got = sk.decapsulate(&ct).unwrap();
        assert_ne!(got.as_ref(), enc.shared.as_ref());
    }

    #[test]
    fn a_ciphertext_of_the_wrong_length_is_refused() {
        let sk = SecretKeyBundle::generate();
        assert!(sk.decapsulate(&[0u8; 16]).is_none());
        assert!(sk.decapsulate(&[0u8; XWING_CT_LEN - 1]).is_none());
    }

    /// A slot's X25519 half is attacker-controlled bytes. Replacing it with a
    /// low-order point must be refused rather than accepted with a zero half.
    #[test]
    fn a_low_order_x25519_half_in_the_ciphertext_is_rejected() {
        let sk = SecretKeyBundle::generate();
        let enc = sk.public().encapsulate().unwrap();
        let mut ct = enc.ct.clone();
        // ct = ct_M (1088) ‖ ct_X (32); the first 1088 bytes are ML-KEM's.
        let off = XWING_CT_LEN - 32;
        for b in &mut ct[off..] {
            *b = 0;
        }
        assert!(
            sk.decapsulate(&ct).is_none(),
            "an all-zero X25519 ciphertext half is the identity point and must not open"
        );
    }

    /// And a recipient's public key with a low-order X25519 half must be refused
    /// at seal time, so the sender is told instead of silently losing one half.
    #[test]
    fn a_low_order_x25519_half_in_a_public_key_is_rejected() {
        let mut pk = SecretKeyBundle::generate().public();
        for b in &mut pk.ek[EK_X_OFFSET..] {
            *b = 0;
        }
        let err = pk.encapsulate().unwrap_err();
        assert!(format!("{err}").contains("low-order"));
        assert!(!pk.x25519_half_is_contributory());
    }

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

    /// Keys from 0.1.x are not silently misread: they are named as what they are,
    /// and the message says what to do about it.
    #[test]
    fn a_pre_x_wing_key_is_named_in_the_error() {
        let legacy_secret = {
            let mut body = vec![1u8];
            body.extend_from_slice(&[0x11; 32]);
            body.extend_from_slice(&[0x22; 64]);
            format!("{SECRET_HEADER}\n{}\n{SECRET_FOOTER}\n", b64(&body))
        };
        let err = SecretKeyBundle::from_text(&legacy_secret).unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("pre-X-Wing"), "{msg}");
        assert!(msg.contains("keygen"), "{msg}");

        let legacy_public = format!("ksvpub1{}", b64(&[&[1u8][..], &[0x33; 32]].concat()));
        let err = PublicKeyBundle::from_text(&legacy_public).unwrap_err();
        assert!(format!("{err}").contains("pre-X-Wing"));
    }

    #[test]
    fn a_truncated_public_key_is_refused() {
        let text = format!("{PUB_PREFIX}{}", b64(&[2u8, 9, 9, 9]));
        assert!(PublicKeyBundle::from_text(&text).is_err());
    }

    #[test]
    fn a_fingerprint_depends_on_the_whole_public_key() {
        let mut pk = SecretKeyBundle::generate().public();
        let before = pk.fingerprint();
        pk.ek[XWING_EK_LEN / 2] ^= 0x80;
        assert_ne!(pk.fingerprint(), before);
    }
}
