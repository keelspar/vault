// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Keelspar

//! STREAM: the chunked payload construction.
//!
//! One AEAD message over a whole file means the whole file in memory, and it
//! means a truncated file is either valid or invalid with no way to tell why.
//! Chunking fixes both: memory is bounded by the chunk size, and the last chunk
//! carries a `final` flag, so cutting a container at a chunk boundary is an
//! authentication failure rather than a shorter, perfectly valid file.

use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    Key, XChaCha20Poly1305, XNonce,
};

use crate::v2::keys::{Secret, KEY_LEN, NONCE_LEN};
use crate::v2::marker::CORE_LEN;
use crate::vault::Error;

/// How many bytes of ciphertext (tag included) a plaintext of this length takes.
pub fn ct_len(plaintext_len: u64, chunk_len: usize) -> u64 {
    plaintext_len + 16 * chunks(plaintext_len, chunk_len)
}

/// How many chunks a plaintext of this length produces. An empty plaintext is
/// one final empty chunk, so that "empty" and "truncated" stay distinguishable.
pub fn chunks(plaintext_len: u64, chunk_len: usize) -> u64 {
    if plaintext_len == 0 {
        1
    } else {
        plaintext_len.div_ceil(chunk_len as u64)
    }
}

/// Length of chunk `i`, given the total plaintext length.
pub fn chunk_plaintext_len(i: u64, plaintext_len: u64, chunk_len: usize) -> usize {
    let start = i * chunk_len as u64;
    let left = plaintext_len.saturating_sub(start);
    left.min(chunk_len as u64) as usize
}

pub fn is_final(i: u64, plaintext_len: u64, chunk_len: usize) -> bool {
    i + 1 == chunks(plaintext_len, chunk_len)
}

fn nonce_bytes(counter: u64, final_chunk: bool) -> [u8; NONCE_LEN] {
    let mut n = [0u8; NONCE_LEN];
    n[0..8].copy_from_slice(&counter.to_le_bytes());
    n[8] = final_chunk as u8;
    n
}

/// `header_core ‖ counter ‖ final` — the chunk is bound to the container it
/// belongs to, the position it occupies and the fact that it is the last one.
fn aad(core: &[u8; CORE_LEN], counter: u64, final_chunk: bool) -> [u8; CORE_LEN + 9] {
    let mut a = [0u8; CORE_LEN + 9];
    a[..CORE_LEN].copy_from_slice(core);
    a[CORE_LEN..CORE_LEN + 8].copy_from_slice(&counter.to_le_bytes());
    a[CORE_LEN + 8] = final_chunk as u8;
    a
}

fn cipher(key: &Secret) -> XChaCha20Poly1305 {
    XChaCha20Poly1305::new(&Key::try_from(&key[..]).expect("a key is 32 bytes"))
}

fn nonce(n: &[u8; NONCE_LEN]) -> XNonce {
    XNonce::try_from(&n[..]).expect("XChaCha nonce is 24 bytes")
}

/// Encrypt one chunk. The result is `plaintext.len() + 16` bytes.
pub fn seal_chunk(
    key: &Secret,
    core: &[u8; CORE_LEN],
    counter: u64,
    final_chunk: bool,
    plaintext: &[u8],
) -> Vec<u8> {
    cipher(key)
        .encrypt(
            &nonce(&nonce_bytes(counter, final_chunk)),
            Payload {
                msg: plaintext,
                aad: &aad(core, counter, final_chunk),
            },
        )
        .expect("XChaCha20-Poly1305 over a chunk of known length cannot fail")
}

/// Decrypt one chunk, and refuse anything that is not exactly this chunk of this
/// container in this position.
pub fn open_chunk(
    key: &Secret,
    core: &[u8; CORE_LEN],
    counter: u64,
    final_chunk: bool,
    ciphertext: &[u8],
) -> Result<Vec<u8>, Error> {
    cipher(key)
        .decrypt(
            &nonce(&nonce_bytes(counter, final_chunk)),
            Payload {
                msg: ciphertext,
                aad: &aad(core, counter, final_chunk),
            },
        )
        .map_err(|_| Error::Aead)
}

/// A fresh payload key, for tests and for the sealer.
pub fn payload_key_for_test() -> Secret {
    let mut k = zeroize::Zeroizing::new([0u8; KEY_LEN]);
    crate::vault::os_random(k.as_mut());
    k
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHUNK: usize = 4096;

    #[test]
    fn chunk_counts_and_lengths_add_up() {
        assert_eq!(chunks(0, CHUNK), 1);
        assert_eq!(chunks(1, CHUNK), 1);
        assert_eq!(chunks(CHUNK as u64, CHUNK), 1);
        assert_eq!(chunks(CHUNK as u64 + 1, CHUNK), 2);
        assert_eq!(ct_len(0, CHUNK), 16);
        assert_eq!(ct_len(CHUNK as u64, CHUNK), CHUNK as u64 + 16);
        assert_eq!(ct_len(CHUNK as u64 + 1, CHUNK), CHUNK as u64 + 1 + 32);

        let pt = CHUNK as u64 * 2 + 7;
        let total: usize = (0..chunks(pt, CHUNK))
            .map(|i| chunk_plaintext_len(i, pt, CHUNK))
            .sum();
        assert_eq!(total as u64, pt);
        assert_eq!(chunk_plaintext_len(2, pt, CHUNK), 7);
    }

    #[test]
    fn a_chunk_round_trips_and_stays_in_its_place() {
        let key = payload_key_for_test();
        let core = [3u8; CORE_LEN];
        let ct = seal_chunk(&key, &core, 5, false, b"hello");
        assert_eq!(ct.len(), 5 + 16);
        assert_eq!(open_chunk(&key, &core, 5, false, &ct).unwrap(), b"hello");
        // Same bytes, different position: refused.
        assert!(open_chunk(&key, &core, 6, false, &ct).is_err());
        // Same bytes, claimed as the final chunk: refused.
        assert!(open_chunk(&key, &core, 5, true, &ct).is_err());
    }

    #[test]
    fn a_chunk_cannot_be_moved_between_containers() {
        let key = payload_key_for_test();
        let ct = seal_chunk(&key, &[1u8; CORE_LEN], 0, true, b"data");
        assert!(open_chunk(&key, &[2u8; CORE_LEN], 0, true, &ct).is_err());
    }

    #[test]
    fn truncation_at_a_chunk_boundary_is_not_a_shorter_file() {
        let key = payload_key_for_test();
        let core = [0u8; CORE_LEN];
        let a = seal_chunk(&key, &core, 0, false, b"first half");
        let b = seal_chunk(&key, &core, 1, true, b"second half");

        // A container that lost its last chunk keeps a valid chunk 0 — which is
        // exactly why chunk 0 must not be readable as the whole payload.
        assert_eq!(
            open_chunk(&key, &core, 0, false, &a).unwrap(),
            b"first half"
        );
        assert!(open_chunk(&key, &core, 1, true, &b).is_ok());

        // Claiming chunk 0 is final fails: the flag is inside the AAD.
        assert!(open_chunk(&key, &core, 0, true, &a).is_err());
    }

    #[test]
    fn nonces_never_repeat_within_a_container() {
        let mut seen = std::collections::HashSet::new();
        for counter in 0..1024u64 {
            for final_chunk in [false, true] {
                assert!(seen.insert(nonce_bytes(counter, final_chunk)));
            }
        }
    }

    #[test]
    fn flipping_any_ciphertext_byte_is_detected() {
        let key = payload_key_for_test();
        let core = [4u8; CORE_LEN];
        let mut ct = seal_chunk(&key, &core, 0, true, b"0123456789");
        for i in [0usize, 5, 9, 15, 25] {
            let mut copy = ct.clone();
            copy[i] ^= 0x01;
            assert!(open_chunk(&key, &core, 0, true, &copy).is_err(), "byte {i}");
        }
        ct.truncate(ct.len() - 1);
        assert!(open_chunk(&key, &core, 0, true, &ct).is_err());
    }
}
