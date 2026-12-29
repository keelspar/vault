// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Keelspar

//! The 128-byte KSV2 marker: the self-describing head of every shard.
//!
//! The marker is what makes a shard recoverable on its own: geometry, KDF
//! parameters, the commitment and the payload digest all travel with the bytes
//! they describe. Everything here is little-endian, as in KSV1, and the layout is
//! spelled out in `docs/KSV2-Format.md`.

use crate::v2::CHUNK_MIN_LOG2;

pub const FP: [u8; 8] = [0x89, b'K', b'S', b'V', b'2', 0x0D, 0x0A, 0x1A];
pub const MAGIC: [u8; 4] = *b"KSV2";
pub const VERSION: u8 = 2;
/// XChaCha20-Poly1305 + RS(GF 256) + HKDF key schedule + STREAM payload.
pub const ALG: u8 = 1;
pub const MARKER_LEN: usize = 128;
pub const SYNC: [u8; 16] = *b"\x89KSD2KEELSPAR!\r\n";
pub const DIGEST_LEN: usize = 16;
pub const COMMIT_LEN: usize = 16;
pub const ID_LEN: usize = 16;
pub const SALT_LEN: usize = 16;

pub const MODE_PASSWORD: u8 = 0;
pub const MODE_RECIPIENTS: u8 = 1;

pub const FLAG_PQ_HYBRID: u8 = 0x01;
pub const FLAGS_KNOWN: u8 = FLAG_PQ_HYBRID;

// Offsets. A reader that hard-codes a different number is a reader that will
// misread somebody else's container, so these are the only place the layout
// lives.
const OFF_INDEX: usize = 28;
const OFF_CHUNK_LOG2: usize = 30;
const OFF_SHARD_LEN: usize = 32;
const OFF_PT_LEN: usize = 36;
const OFF_SALT: usize = 44;
const OFF_KDF_M: usize = 60;
const OFF_KDF_T: usize = 64;
const OFF_KDF_P: usize = 68;
const OFF_KEY_SLOT_LEN: usize = 72;
const OFF_COMMITMENT: usize = 76;
const OFF_CONTAINER_ID: usize = 92;
const OFF_CRC: usize = 108;
/// `header_core` is everything the commitment and the key block authenticate.
pub const CORE_LEN: usize = OFF_COMMITMENT;

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Marker {
    pub mode: u8,
    pub flags: u8,
    pub k: u16,
    pub n: u16,
    pub index: u16,
    pub chunk_len_log2: u8,
    pub shard_len: u32,
    pub plaintext_len: u64,
    pub salt: [u8; SALT_LEN],
    pub kdf_m: u32,
    pub kdf_t: u32,
    pub kdf_p: u32,
    pub key_slot_len: u32,
    pub commitment: [u8; COMMIT_LEN],
    pub container_id: [u8; ID_LEN],
}

impl Marker {
    /// Chunk size in bytes, from the exponent in the marker.
    pub fn chunk_len(&self) -> usize {
        1usize << self.chunk_len_log2
    }

    /// Why this marker is not something this build will act on, if it is not.
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.k == 0 {
            return Err("k must be at least 1");
        }
        if self.n < self.k {
            return Err("n must be at least k");
        }
        if self.n > 255 {
            return Err("more than 255 shards is not representable over GF(256)");
        }
        if self.index >= self.n {
            return Err("shard index is out of range for this geometry");
        }
        if !(CHUNK_MIN_LOG2..=20).contains(&self.chunk_len_log2) {
            return Err("chunk length exponent outside 12..=20");
        }
        if self.flags & !FLAGS_KNOWN != 0 {
            return Err("unknown flag bits — written by a newer ksv");
        }
        match self.mode {
            MODE_PASSWORD => {
                if self.kdf_m == 0 {
                    return Err("password mode without KDF parameters");
                }
                if self.flags & FLAG_PQ_HYBRID != 0 {
                    return Err("post-quantum hybrid flag set in password mode");
                }
            }
            MODE_RECIPIENTS => {
                if self.kdf_m != 0 || self.kdf_t != 0 || self.kdf_p != 0 {
                    return Err("KDF parameters present in recipient mode");
                }
            }
            _ => return Err("unknown key mode"),
        }
        if self.key_slot_len == 0 {
            return Err("no key block");
        }
        Ok(())
    }

    /// The bytes the commitment and the key block authenticate.
    pub fn core(&self) -> [u8; CORE_LEN] {
        let full = self.to_bytes();
        let mut core = [0u8; CORE_LEN];
        core.copy_from_slice(&full[..CORE_LEN]);
        core
    }

    pub fn to_bytes(&self) -> [u8; MARKER_LEN] {
        let mut b = [0u8; MARKER_LEN];
        b[0..16].copy_from_slice(&SYNC);
        b[16..20].copy_from_slice(&MAGIC);
        b[20] = VERSION;
        b[21] = ALG;
        b[22] = self.mode;
        b[23] = self.flags;
        b[24..26].copy_from_slice(&self.k.to_le_bytes());
        b[26..28].copy_from_slice(&self.n.to_le_bytes());
        b[OFF_INDEX..OFF_INDEX + 2].copy_from_slice(&self.index.to_le_bytes());
        b[OFF_CHUNK_LOG2] = self.chunk_len_log2;
        b[OFF_SHARD_LEN..OFF_SHARD_LEN + 4].copy_from_slice(&self.shard_len.to_le_bytes());
        b[OFF_PT_LEN..OFF_PT_LEN + 8].copy_from_slice(&self.plaintext_len.to_le_bytes());
        b[OFF_SALT..OFF_SALT + SALT_LEN].copy_from_slice(&self.salt);
        b[OFF_KDF_M..OFF_KDF_M + 4].copy_from_slice(&self.kdf_m.to_le_bytes());
        b[OFF_KDF_T..OFF_KDF_T + 4].copy_from_slice(&self.kdf_t.to_le_bytes());
        b[OFF_KDF_P..OFF_KDF_P + 4].copy_from_slice(&self.kdf_p.to_le_bytes());
        b[OFF_KEY_SLOT_LEN..OFF_KEY_SLOT_LEN + 4].copy_from_slice(&self.key_slot_len.to_le_bytes());
        b[OFF_COMMITMENT..OFF_COMMITMENT + COMMIT_LEN].copy_from_slice(&self.commitment);
        b[OFF_CONTAINER_ID..OFF_CONTAINER_ID + ID_LEN].copy_from_slice(&self.container_id);
        let crc = crc32fast::hash(&b[..OFF_CRC]);
        b[OFF_CRC..OFF_CRC + 4].copy_from_slice(&crc.to_le_bytes());
        b
    }

    /// Parse a marker, or say why it is not one. `None` means "not a KSV2 marker
    /// at all" — the caller should keep scanning; `Some(Err(..))` means "a KSV2
    /// marker this build will not use", which is worth a message.
    pub fn from_bytes(b: &[u8]) -> Option<Result<Marker, &'static str>> {
        if b.len() < MARKER_LEN {
            return None;
        }
        if b[0..16] != SYNC || b[16..20] != MAGIC {
            return None;
        }
        if b[20] != VERSION {
            return Some(Err("KSV2 marker with a version this build does not read"));
        }
        if b[21] != ALG {
            return Some(Err("KSV2 marker with an unknown algorithm"));
        }
        let stored = u32::from_le_bytes(b[OFF_CRC..OFF_CRC + 4].try_into().ok()?);
        if crc32fast::hash(&b[..OFF_CRC]) != stored {
            return Some(Err("KSV2 marker CRC mismatch"));
        }

        let mut m = Marker {
            mode: b[22],
            flags: b[23],
            k: u16::from_le_bytes(b[24..26].try_into().ok()?),
            n: u16::from_le_bytes(b[26..28].try_into().ok()?),
            index: u16::from_le_bytes(b[OFF_INDEX..OFF_INDEX + 2].try_into().ok()?),
            chunk_len_log2: b[OFF_CHUNK_LOG2],
            shard_len: u32::from_le_bytes(b[OFF_SHARD_LEN..OFF_SHARD_LEN + 4].try_into().ok()?),
            plaintext_len: u64::from_le_bytes(b[OFF_PT_LEN..OFF_PT_LEN + 8].try_into().ok()?),
            salt: [0u8; SALT_LEN],
            kdf_m: u32::from_le_bytes(b[OFF_KDF_M..OFF_KDF_M + 4].try_into().ok()?),
            kdf_t: u32::from_le_bytes(b[OFF_KDF_T..OFF_KDF_T + 4].try_into().ok()?),
            kdf_p: u32::from_le_bytes(b[OFF_KDF_P..OFF_KDF_P + 4].try_into().ok()?),
            key_slot_len: u32::from_le_bytes(
                b[OFF_KEY_SLOT_LEN..OFF_KEY_SLOT_LEN + 4].try_into().ok()?,
            ),
            commitment: [0u8; COMMIT_LEN],
            container_id: [0u8; ID_LEN],
        };
        m.salt.copy_from_slice(&b[OFF_SALT..OFF_SALT + SALT_LEN]);
        m.commitment
            .copy_from_slice(&b[OFF_COMMITMENT..OFF_COMMITMENT + COMMIT_LEN]);
        m.container_id
            .copy_from_slice(&b[OFF_CONTAINER_ID..OFF_CONTAINER_ID + ID_LEN]);
        Some(m.validate().map(|()| m))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Marker {
        Marker {
            mode: MODE_PASSWORD,
            flags: 0,
            k: 8,
            n: 11,
            index: 3,
            chunk_len_log2: 16,
            shard_len: 4096,
            plaintext_len: 12_345,
            salt: [7u8; SALT_LEN],
            kdf_m: 262_144,
            kdf_t: 3,
            kdf_p: 1,
            key_slot_len: 80,
            commitment: [9u8; COMMIT_LEN],
            container_id: [4u8; ID_LEN],
        }
    }

    #[test]
    fn marker_survives_a_round_trip() {
        let m = sample();
        let bytes = m.to_bytes();
        let back = Marker::from_bytes(&bytes).unwrap().unwrap();
        assert_eq!(m, back);
        assert_eq!(back.chunk_len(), 65_536);
        assert_eq!(back.core(), m.core());
    }

    #[test]
    fn a_flipped_byte_is_caught_by_the_marker_crc() {
        let mut bytes = sample().to_bytes();
        bytes[OFF_PT_LEN] ^= 0x01;
        let got = Marker::from_bytes(&bytes).unwrap();
        assert_eq!(got, Err("KSV2 marker CRC mismatch"));
    }

    #[test]
    fn foreign_bytes_are_not_a_marker() {
        assert!(Marker::from_bytes(&[0u8; MARKER_LEN]).is_none());
        let mut bytes = sample().to_bytes();
        bytes[16] = b'X'; // magic
        assert!(Marker::from_bytes(&bytes).is_none());
    }

    #[test]
    fn geometry_is_checked_before_anything_is_acted_on() {
        let mut m = sample();
        m.k = 0;
        assert!(m.validate().is_err());

        let mut m = sample();
        m.index = 11;
        assert!(m.validate().is_err());

        let mut m = sample();
        m.chunk_len_log2 = 8;
        assert!(m.validate().is_err());

        let mut m = sample();
        m.kdf_m = 0;
        assert!(m.validate().is_err());

        let mut m = sample();
        m.mode = MODE_RECIPIENTS;
        m.kdf_t = 3;
        assert!(m.validate().is_err());
    }

    #[test]
    fn unknown_flags_are_refused_rather_than_ignored() {
        let mut m = sample();
        m.flags = 0x80;
        assert!(m.validate().is_err());
    }
}
