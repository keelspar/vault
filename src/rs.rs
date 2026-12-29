// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Keelspar

//! Systematic Reed–Solomon over GF(256) with erasure decoding.
//!
//! Encoding is systematic: the first `k` shards are the plain data, the next
//! `parity` shards are checksums. Any `k` of the `n = k + parity` shards are
//! enough to rebuild the whole set, so up to `parity` shards may be lost.
use crate::gf::{mat_inv, mat_mul, mul};

/// Reed–Solomon over GF(256) addresses at most this many shards.
pub const MAX_SHARDS: usize = 254;

/// n×k generator matrix whose first k rows are the identity.
pub fn generator(k: usize, n: usize) -> Vec<Vec<u8>> {
    assert!(k >= 1 && n >= k && n <= MAX_SHARDS, "RS(255) limit");
    // Vandermonde matrix: V[r][c] = x_r^c with distinct evaluation points.
    let mut v = vec![vec![0u8; k]; n];
    for (r, row) in v.iter_mut().enumerate() {
        let x = (r + 1) as u8;
        let mut acc = 1u8;
        for cell in row.iter_mut() {
            *cell = acc;
            acc = mul(acc, x);
        }
    }
    let top: Vec<Vec<u8>> = v[0..k].to_vec();
    let top_inv = mat_inv(&top).expect("Vandermonde matrix is invertible");
    mat_mul(&v, &top_inv)
}

/// Encode `data` (k equal-length chunks) into `k + parity` chunks.
pub fn encode(data: &[Vec<u8>], parity: usize) -> Vec<Vec<u8>> {
    let k = data.len();
    let n = k + parity;
    let g = generator(k, n);
    let len = data[0].len();
    let mut out: Vec<Vec<u8>> = data.to_vec();
    for row in g.iter().skip(k) {
        let mut chunk = vec![0u8; len];
        for (coef, chunk_in) in row.iter().zip(data.iter()) {
            let coef = *coef;
            if coef == 0 {
                continue;
            }
            for (out_b, in_b) in chunk.iter_mut().zip(chunk_in.iter()) {
                *out_b ^= mul(coef, *in_b);
            }
        }
        out.push(chunk);
    }
    out
}

/// Rebuild all n chunks from any k survivors. Missing chunks are `None`.
pub fn decode(present: &[Option<Vec<u8>>], k: usize) -> Option<Vec<Vec<u8>>> {
    let n = present.len();
    let idx: Vec<usize> = (0..n).filter(|&i| present[i].is_some()).collect();
    if idx.len() < k {
        return None;
    }
    let use_idx = &idx[0..k];
    let g = generator(k, n);
    let sub: Vec<Vec<u8>> = use_idx.iter().map(|&r| g[r].clone()).collect();
    let sub_inv = mat_inv(&sub)?;

    let len = present[idx[0]].as_ref()?.len();
    // Every survivor this function will index must be the same length as the
    // first one. The container parser already rejects short shards, but `decode`
    // is public API: a caller handing over ragged chunks used to get an index
    // out of bounds instead of `None`.
    if use_idx
        .iter()
        .any(|&i| present[i].as_ref().is_some_and(|c| c.len() != len))
    {
        return None;
    }
    let mut data = vec![vec![0u8; len]; k];
    // One byte position at a time: the loop variable indexes several slices at
    // once (every survivor and every output row), so enumerate() over a single
    // iterator would obscure the arithmetic rather than clarify it.
    #[allow(clippy::needless_range_loop)]
    for b in 0..len {
        let s: Vec<u8> = use_idx
            .iter()
            .map(|&i| present[i].as_ref().unwrap()[b])
            .collect();
        for (c, row) in sub_inv.iter().enumerate() {
            let mut acc = 0u8;
            for (coef, surv) in row.iter().zip(s.iter()) {
                acc ^= mul(*coef, *surv);
            }
            data[c][b] = acc;
        }
    }
    Some(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ragged_shards_are_refused_not_panicked_on() {
        // Same seed-derived content, one chunk truncated: a public API must
        // answer `None`, not index past the end of the short one.
        let data = chunks(4, 16);
        let mut shards: Vec<Option<Vec<u8>>> = encode(&data, 2).into_iter().map(Some).collect();
        shards[2].as_mut().unwrap().pop();
        assert_eq!(decode(&shards, 4), None);
    }

    fn chunks(k: usize, len: usize) -> Vec<Vec<u8>> {
        (0..k)
            .map(|i| (0..len).map(|j| ((i * 31 + j * 7) % 251) as u8).collect())
            .collect()
    }

    #[test]
    fn systematic_and_roundtrip() {
        let data = chunks(4, 40);
        let enc = encode(&data, 3);
        assert_eq!(enc.len(), 7);
        assert_eq!(&enc[0..4], &data[..], "data shards must be verbatim");
        let present: Vec<Option<Vec<u8>>> = enc.into_iter().map(Some).collect();
        assert_eq!(decode(&present, 4).unwrap(), data);
    }

    #[test]
    fn survives_any_three_lost() {
        let k = 4;
        let data = chunks(k, 32);
        let enc = encode(&data, 3);
        for a in 0..7 {
            for b in a + 1..7 {
                for c in b + 1..7 {
                    let mut present: Vec<Option<Vec<u8>>> = enc.iter().cloned().map(Some).collect();
                    present[a] = None;
                    present[b] = None;
                    present[c] = None;
                    assert_eq!(decode(&present, k).unwrap(), data, "lost {a},{b},{c}");
                }
            }
        }
    }

    #[test]
    fn four_lost_is_unrecoverable() {
        let enc = encode(&chunks(4, 16), 3);
        let mut present: Vec<Option<Vec<u8>>> = enc.into_iter().map(Some).collect();
        for p in present.iter_mut().take(4) {
            *p = None;
        }
        assert!(decode(&present, 4).is_none());
    }
}
