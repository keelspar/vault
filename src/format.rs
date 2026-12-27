// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Keelspar

//! KSV1 on-disk format: container fingerprint + self-describing shard markers.
//!
//! The marker is the "finder pattern" of the format: every shard carries a
//! complete description of the container geometry, so a single surviving
//! fragment is enough to learn how the whole file was built.

pub const FP: [u8; 8] = [0x89, b'K', b'S', b'V', b'1', 0x0D, 0x0A, 0x1A];
pub const MAGIC: [u8; 4] = *b"KSV1";
pub const VERSION: u8 = 1;
pub const ALG: u8 = 1; // XChaCha20-Poly1305 + RS(GF256), password-derived KEK
pub const MARKER_LEN: usize = 128;
pub const SYNC: [u8; 16] = *b"\x89KSD1KEELSPAR!\r\n";

pub const OFF_K: usize = 22;
pub const OFF_N: usize = 24;
pub const OFF_INDEX: usize = 26;
pub const OFF_SHARD_LEN: usize = 28;
pub const OFF_PT_LEN: usize = 32;
pub const OFF_SALT: usize = 40;
pub const OFF_KDF_M: usize = 56;
pub const OFF_KDF_T: usize = 60;
pub const OFF_KDF_P: usize = 64;
pub const OFF_CRC: usize = 80;
pub const CRC_SPAN: usize = 80; // crc32 covers bytes [0, 80)

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Marker {
    pub k: u16,
    pub n: u16,
    pub index: u16,
    pub shard_len: u32,
    pub plaintext_len: u64,
    pub salt: [u8; 16],
    pub kdf_m: u32,
    pub kdf_t: u32,
    pub kdf_p: u32,
    pub key_id: [u8; 8],
}

impl Marker {
    pub fn to_bytes(&self) -> [u8; MARKER_LEN] {
        let mut b = [0u8; MARKER_LEN];
        b[0..16].copy_from_slice(&SYNC);
        b[16..20].copy_from_slice(&MAGIC);
        b[20] = VERSION;
        b[21] = ALG;
        b[OFF_K..OFF_K + 2].copy_from_slice(&self.k.to_le_bytes());
        b[OFF_N..OFF_N + 2].copy_from_slice(&self.n.to_le_bytes());
        b[OFF_INDEX..OFF_INDEX + 2].copy_from_slice(&self.index.to_le_bytes());
        b[OFF_SHARD_LEN..OFF_SHARD_LEN + 4].copy_from_slice(&self.shard_len.to_le_bytes());
        b[OFF_PT_LEN..OFF_PT_LEN + 8].copy_from_slice(&self.plaintext_len.to_le_bytes());
        b[OFF_SALT..OFF_SALT + 16].copy_from_slice(&self.salt);
        b[OFF_KDF_M..OFF_KDF_M + 4].copy_from_slice(&self.kdf_m.to_le_bytes());
        b[OFF_KDF_T..OFF_KDF_T + 4].copy_from_slice(&self.kdf_t.to_le_bytes());
        b[OFF_KDF_P..OFF_KDF_P + 4].copy_from_slice(&self.kdf_p.to_le_bytes());
        b[72..80].copy_from_slice(&self.key_id);
        let crc = crc32fast::hash(&b[0..CRC_SPAN]);
        b[OFF_CRC..OFF_CRC + 4].copy_from_slice(&crc.to_le_bytes());
        b
    }

    pub fn from_bytes(b: &[u8]) -> Option<Marker> {
        if b.len() < MARKER_LEN {
            return None;
        }
        if b[0..16] != SYNC || b[16..20] != MAGIC || b[20] != VERSION || b[21] != ALG {
            return None;
        }
        let crc = u32::from_le_bytes(b[OFF_CRC..OFF_CRC + 4].try_into().ok()?);
        if crc != crc32fast::hash(&b[0..CRC_SPAN]) {
            return None;
        }
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&b[OFF_SALT..OFF_SALT + 16]);
        let mut key_id = [0u8; 8];
        key_id.copy_from_slice(&b[72..80]);

        // The marker is untrusted input protected by nothing but a CRC, so its
        // geometry cannot be taken on faith. A marker claiming a shape the codec
        // cannot represent is not a usable marker: the shard it sits on counts as
        // damaged, and the rest of the file still opens. Refusing the shard is
        // better than letting one corrupted field make a whole container
        // unreadable — and it keeps `n` from reaching the Reed-Solomon code.
        let k = u16::from_le_bytes(b[OFF_K..OFF_K + 2].try_into().ok()?);
        let n = u16::from_le_bytes(b[OFF_N..OFF_N + 2].try_into().ok()?);
        if k < 1 || n < 1 || k > n || n as usize > crate::rs::MAX_SHARDS {
            return None;
        }
        Some(Marker {
            k,
            n,
            index: u16::from_le_bytes(b[OFF_INDEX..OFF_INDEX + 2].try_into().ok()?),
            shard_len: u32::from_le_bytes(b[OFF_SHARD_LEN..OFF_SHARD_LEN + 4].try_into().ok()?),
            plaintext_len: u64::from_le_bytes(b[OFF_PT_LEN..OFF_PT_LEN + 8].try_into().ok()?),
            salt,
            kdf_m: u32::from_le_bytes(b[OFF_KDF_M..OFF_KDF_M + 4].try_into().ok()?),
            kdf_t: u32::from_le_bytes(b[OFF_KDF_T..OFF_KDF_T + 4].try_into().ok()?),
            kdf_p: u32::from_le_bytes(b[OFF_KDF_P..OFF_KDF_P + 4].try_into().ok()?),
            key_id,
        })
    }
}

/// Where a shard was physically found in the container.
#[derive(Clone, Debug)]
pub struct Found {
    pub offset: usize,
    pub marker: Marker,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m() -> Marker {
        Marker {
            k: 8,
            n: 10,
            index: 3,
            shard_len: 4096,
            plaintext_len: 123456,
            salt: [7u8; 16],
            kdf_m: 19456,
            kdf_t: 2,
            kdf_p: 1,
            key_id: [1, 2, 3, 4, 5, 6, 7, 8],
        }
    }

    #[test]
    fn marker_roundtrip() {
        let b = m().to_bytes();
        assert_eq!(Marker::from_bytes(&b), Some(m()));
    }

    #[test]
    fn marker_rejects_corruption() {
        let mut b = m().to_bytes();
        b[OFF_SHARD_LEN] ^= 0xFF;
        assert!(Marker::from_bytes(&b).is_none());
    }

    #[test]
    fn marker_rejects_wrong_sync() {
        let mut b = m().to_bytes();
        b[0] ^= 0xFF;
        assert!(Marker::from_bytes(&b).is_none());
    }
}
