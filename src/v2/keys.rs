// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Keelspar

//! Key schedule for KSV2: one master secret in, purpose-bound subkeys out.
//!
//! KSV1 used a single Argon2id output for three different jobs — checking the
//! password, wrapping the data key, and (indirectly) encrypting the payload. A
//! weakness in any one of those was a weakness in all three. Here every use gets
//! its own subkey, derived with a distinct `info` string, so the keys cannot be
//! confused even if one of the uses is later found to be weak.

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    Key, XChaCha20Poly1305, XNonce,
};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::v2::marker::{COMMIT_LEN, SALT_LEN};
use crate::vault::{Error, Kdf};

pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 24;
pub const WRAP_LEN: usize = 48; // 32-byte key + 16-byte tag

const INFO_KEYSTORE: &[u8] = b"KSV2 keystore key v1";
const INFO_COMMIT: &[u8] = b"KSV2 commitment v1";
const INFO_PAYLOAD: &[u8] = b"KSV2 payload v1";
const INFO_BLOCK: &[u8] = b"KSV2 key block v1";
const INFO_HYBRID: &[u8] = b"KSV2 hybrid recipient v1";
const INFO_COMMIT_DEK: &[u8] = b"KSV2 commitment (dek) v1";
const COMMIT_LABEL: &[u8] = b"KSV2-COMMIT";

/// A 32-byte secret that wipes itself.
pub type Secret = Zeroizing<[u8; KEY_LEN]>;

fn hkdf32(ikm: &[u8], salt: &[u8], info: &[u8]) -> Secret {
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    hk.expand(info, out.as_mut())
        .expect("32 bytes is far below HKDF's output limit");
    out
}

/// How much Argon2id work a KSV2 container may ask this build to do.
///
/// KSV1's ceiling is 64 MiB and stays there: raising it would stop old
/// containers opening on small machines, and the format is frozen. KSV2 was
/// designed around a 256 MiB default, so its ceiling has to be above that — it
/// is 1 GiB, which is a lot of work but still less than a hostile file could
/// ask for if there were no ceiling at all.
///
/// The cost of an attacker-chosen KDF is paid by whoever opens the file, which
/// is why the limit is on reading, not on writing.
pub const MAX_KDF_M: u32 = 1_048_576; // KiB, 1 GiB
pub const MAX_KDF_T: u32 = 16;
pub const MAX_KDF_P: u32 = 16;

/// Refuse Argon2id parameters outside the range this build will pay for.
pub fn check_kdf_limits(kdf: Kdf) -> Result<(), Error> {
    if kdf.m_cost == 0 || kdf.m_cost > MAX_KDF_M || kdf.t_cost > MAX_KDF_T || kdf.p_cost > MAX_KDF_P
    {
        return Err(Error::KdfLimits {
            m_cost: kdf.m_cost,
            t_cost: kdf.t_cost,
            p_cost: kdf.p_cost,
            ceiling_m: MAX_KDF_M,
            ceiling_t: MAX_KDF_T,
            ceiling_p: MAX_KDF_P,
            format: "KSV2",
        });
    }
    Ok(())
}

/// Password -> master key. Identical primitive to KSV1, different default cost.
pub fn master_from_password(
    password: &[u8],
    salt: &[u8; SALT_LEN],
    kdf: Kdf,
) -> Result<Secret, Error> {
    check_kdf_limits(kdf)?;
    let params = Params::new(kdf.m_cost, kdf.t_cost, kdf.p_cost, Some(KEY_LEN))
        .map_err(|e| Error::Kdf(e.to_string()))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut mk = Zeroizing::new([0u8; KEY_LEN]);
    argon
        .hash_password_into(password, salt, mk.as_mut())
        .map_err(|e| Error::Kdf(e.to_string()))?;
    Ok(mk)
}

/// What a password-mode container needs from the master key.
pub struct PasswordKeys {
    /// Wraps and unwraps the DEK inside the password slot.
    pub keystore: Secret,
    /// Computes and checks the commitment.
    pub commit: Secret,
}

pub fn password_keys(mk: &Secret, salt: &[u8; SALT_LEN]) -> PasswordKeys {
    PasswordKeys {
        keystore: hkdf32(mk.as_ref(), salt, INFO_KEYSTORE),
        commit: hkdf32(mk.as_ref(), salt, INFO_COMMIT),
    }
}

/// What a recipient-mode container needs from the hybrid shared secret.
pub struct RecipientKeys {
    pub keystore: Secret,
    pub commit: Secret,
}

/// `shared` is `x25519_shared || mlkem_shared`; both halves must be present, so
/// the container is as strong as the stronger of the two.
pub fn recipient_keys(shared: &[u8], salt: &[u8; SALT_LEN]) -> RecipientKeys {
    let ksk = hkdf32(shared, salt, INFO_HYBRID);
    RecipientKeys {
        keystore: hkdf32(ksk.as_ref(), salt, INFO_KEYSTORE),
        commit: hkdf32(ksk.as_ref(), salt, INFO_COMMIT),
    }
}

/// In recipient mode the commitment hangs off the DEK, not off a slot key:
/// every recipient unwraps the same DEK, so one commitment in the header can be
/// checked by all of them — a per-slot commitment would have had to be 16 bytes
/// per recipient and would have told an outsider which slot is theirs.
pub fn dek_commit_key(dek: &Secret, salt: &[u8; SALT_LEN]) -> Secret {
    hkdf32(dek.as_ref(), salt, INFO_COMMIT_DEK)
}

/// The data key and the two subkeys that hang off it.
pub struct DataKeys {
    pub dek: Secret,
    pub payload: Secret,
    pub block: Secret,
}

impl DataKeys {
    pub fn generate(salt: &[u8; SALT_LEN]) -> DataKeys {
        let mut dek = Zeroizing::new([0u8; KEY_LEN]);
        crate::vault::os_random(dek.as_mut());
        DataKeys::from_dek(dek, salt)
    }

    pub fn from_dek(dek: Secret, salt: &[u8; SALT_LEN]) -> DataKeys {
        DataKeys {
            payload: hkdf32(dek.as_ref(), salt, INFO_PAYLOAD),
            block: hkdf32(dek.as_ref(), salt, INFO_BLOCK),
            dek,
        }
    }
}

/// `SHA-256(commit_key || "KSV2-COMMIT" || header_core)`, first 16 bytes.
///
/// The commitment answers "is this the right key?" without handing an attacker
/// an offline oracle for the DEK itself, and it is what makes a wrong password
/// exit code `3` instead of a parse error three lines later.
pub fn commitment(commit_key: &Secret, core: &[u8]) -> [u8; COMMIT_LEN] {
    let mut h = Sha256::new();
    h.update(commit_key.as_ref());
    h.update(COMMIT_LABEL);
    h.update(core);
    let out = h.finalize();
    let mut tag = [0u8; COMMIT_LEN];
    tag.copy_from_slice(&out[..COMMIT_LEN]);
    tag
}

fn cert(key: &Secret) -> XChaCha20Poly1305 {
    XChaCha20Poly1305::new(&Key::try_from(&key[..]).expect("a key is 32 bytes"))
}

fn nonce(bytes: &[u8; NONCE_LEN]) -> XNonce {
    XNonce::try_from(&bytes[..]).expect("XChaCha nonce is 24 bytes")
}

/// Wrap a key with a slot's key, binding it to the container header.
pub fn wrap(
    key: &Secret,
    nonce_bytes: &[u8; NONCE_LEN],
    dek: &[u8; KEY_LEN],
    core: &[u8],
) -> Vec<u8> {
    cert(key)
        .encrypt(
            &nonce(nonce_bytes),
            Payload {
                msg: dek,
                aad: core,
            },
        )
        .expect("XChaCha20-Poly1305 wrapping a 32-byte key cannot fail")
}

/// Unwrap, and hand back `None` when this slot is not ours — a slot that fails
/// to authenticate is a slot for somebody else, not an error worth a message.
pub fn unwrap(
    key: &Secret,
    nonce_bytes: &[u8; NONCE_LEN],
    wrap: &[u8],
    core: &[u8],
) -> Option<Secret> {
    let dek = cert(key)
        .decrypt(
            &nonce(nonce_bytes),
            Payload {
                msg: wrap,
                aad: core,
            },
        )
        .ok()?;
    if dek.len() != KEY_LEN {
        return None;
    }
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    out.copy_from_slice(&dek);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v2::marker::CORE_LEN;

    fn kdf() -> Kdf {
        Kdf {
            m_cost: 8_192,
            t_cost: 1,
            p_cost: 1,
        }
    }

    #[test]
    fn subkeys_differ_from_the_master_and_from_each_other() {
        let salt = [1u8; SALT_LEN];
        let mk = master_from_password(b"pass", &salt, kdf()).unwrap();
        let k = password_keys(&mk, &salt);
        assert_ne!(k.keystore.as_ref(), mk.as_ref());
        assert_ne!(k.keystore.as_ref(), k.commit.as_ref());
    }

    #[test]
    fn a_wrong_password_fails_the_commitment_before_anything_else() {
        let salt = [2u8; SALT_LEN];
        let core = [7u8; CORE_LEN];
        let right = password_keys(
            &master_from_password(b"right", &salt, kdf()).unwrap(),
            &salt,
        );
        let wrong = password_keys(
            &master_from_password(b"wrong", &salt, kdf()).unwrap(),
            &salt,
        );
        let tag = commitment(&right.commit, &core);
        assert_eq!(commitment(&right.commit, &core), tag);
        assert_ne!(commitment(&wrong.commit, &core), tag);
    }

    #[test]
    fn the_commitment_covers_the_header() {
        let salt = [3u8; SALT_LEN];
        let k = password_keys(&master_from_password(b"p", &salt, kdf()).unwrap(), &salt);
        let a = commitment(&k.commit, &[0u8; CORE_LEN]);
        let mut core = [0u8; CORE_LEN];
        core[0] = 1;
        assert_ne!(commitment(&k.commit, &core), a);
    }

    #[test]
    fn a_wrap_opens_with_its_own_key_and_not_with_another() {
        let salt = [4u8; SALT_LEN];
        let core = [0u8; CORE_LEN];
        let a = password_keys(&master_from_password(b"a", &salt, kdf()).unwrap(), &salt);
        let b = password_keys(&master_from_password(b"b", &salt, kdf()).unwrap(), &salt);
        let dek = [5u8; KEY_LEN];
        let nonce_bytes = [6u8; NONCE_LEN];
        let wrapped = wrap(&a.keystore, &nonce_bytes, &dek, &core);
        assert_eq!(wrapped.len(), WRAP_LEN);
        assert_eq!(
            unwrap(&a.keystore, &nonce_bytes, &wrapped, &core)
                .unwrap()
                .as_ref(),
            &dek
        );
        assert!(unwrap(&b.keystore, &nonce_bytes, &wrapped, &core).is_none());
    }

    #[test]
    fn a_wrap_cannot_be_moved_to_another_container() {
        let salt = [8u8; SALT_LEN];
        let k = password_keys(&master_from_password(b"p", &salt, kdf()).unwrap(), &salt);
        let dek = [1u8; KEY_LEN];
        let nonce_bytes = [2u8; NONCE_LEN];
        let wrapped = wrap(&k.keystore, &nonce_bytes, &dek, &[0u8; CORE_LEN]);
        let mut other_core = [0u8; CORE_LEN];
        other_core[40] = 9;
        assert!(unwrap(&k.keystore, &nonce_bytes, &wrapped, &other_core).is_none());
    }

    /// The bug this test exists for: KSV2's default cost (256 MiB) was checked
    /// against KSV1's frozen ceiling (64 MiB), so sealing with a password — the
    /// most ordinary thing the format does — was refused by its own reader.
    #[test]
    fn the_default_ksv2_cost_is_inside_the_ksv2_ceiling() {
        let cost = crate::v2::container::ksv2_kdf();
        assert!(
            cost.m_cost > crate::vault::MAX_KDF_M,
            "KSV2's default must be stronger than KSV1's ceiling, or there was no point"
        );
        assert!(check_kdf_limits(cost).is_ok());
    }

    #[test]
    fn kdf_limits_are_enforced_on_read() {
        let salt = [0u8; SALT_LEN];
        let too_big = Kdf {
            m_cost: MAX_KDF_M + 1,
            t_cost: 1,
            p_cost: 1,
        };
        assert!(matches!(
            master_from_password(b"p", &salt, too_big),
            Err(Error::KdfLimits { .. })
        ));
    }

    #[test]
    fn data_subkeys_are_specific_to_the_dek_and_salt() {
        let salt = [1u8; SALT_LEN];
        let a = DataKeys::from_dek(Zeroizing::new([1u8; KEY_LEN]), &salt);
        let b = DataKeys::from_dek(Zeroizing::new([2u8; KEY_LEN]), &salt);
        assert_ne!(a.payload.as_ref(), b.payload.as_ref());
        assert_ne!(a.payload.as_ref(), a.dek.as_ref());
        assert_ne!(a.payload.as_ref(), a.block.as_ref());
    }
}
