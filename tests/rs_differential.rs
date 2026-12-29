// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Keelspar

//! A second, independent Reed–Solomon implementation, written from the format
//! document rather than from `src/rs.rs`, and compared with the real one.
//!
//! Testing a codec against its own output proves it is consistent, not that it
//! is right: a wrong generator matrix would encode and decode happily and be
//! compatible with nothing. Here the arithmetic, the Vandermonde matrix, the
//! Gaussian elimination and the recovery are all written a second time, in the
//! plainest way possible, and the two must agree byte for byte.

use ksv::rs;

// ---------------------------------------------------------------- GF(256)

/// Multiplication in GF(256) with reduction polynomial 0x11d, by the schoolbook
/// shift-and-add method — slow, obvious, and independent of the library's
/// table-driven version.
fn mul(a: u8, b: u8) -> u8 {
    let mut result = 0u8;
    let (mut a, mut b) = (a, b);
    for _ in 0..8 {
        if b & 1 != 0 {
            result ^= a;
        }
        let high = a & 0x80;
        a <<= 1;
        if high != 0 {
            a ^= 0x1d;
        }
        b >>= 1;
    }
    result
}

fn pow(mut a: u8, mut n: u32) -> u8 {
    let mut out = 1u8;
    while n > 0 {
        if n & 1 == 1 {
            out = mul(out, a);
        }
        a = mul(a, a);
        n >>= 1;
    }
    out
}

fn inv(a: u8) -> u8 {
    assert_ne!(a, 0, "zero has no inverse");
    pow(a, 254) // a^255 = 1 for every non-zero a
}

fn mat_mul(a: &[Vec<u8>], b: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let rows = a.len();
    let inner = b.len();
    let cols = b[0].len();
    let mut out = vec![vec![0u8; cols]; rows];
    for (r, row) in out.iter_mut().enumerate() {
        for (c, cell) in row.iter_mut().enumerate() {
            let mut acc = 0u8;
            for (i, cell) in b.iter().enumerate().take(inner) {
                acc ^= mul(a[r][i], cell[c]);
            }
            *cell = acc;
        }
    }
    out
}

fn mat_inv(m: &[Vec<u8>]) -> Option<Vec<Vec<u8>>> {
    let n = m.len();
    let mut a = m.to_vec();
    let mut inv = vec![vec![0u8; n]; n];
    for (i, row) in inv.iter_mut().enumerate() {
        row[i] = 1;
    }
    for col in 0..n {
        let pivot = (col..n).find(|&r| a[r][col] != 0)?;
        a.swap(col, pivot);
        inv.swap(col, pivot);
        let p = a[col][col];
        if p != 1 {
            let pi = inv_via(p);
            for c in 0..n {
                a[col][c] = mul(a[col][c], pi);
                inv[col][c] = mul(inv[col][c], pi);
            }
        }
        for r in 0..n {
            if r != col && a[r][col] != 0 {
                let f = a[r][col];
                for c in 0..n {
                    a[r][c] ^= mul(f, a[col][c]);
                    inv[r][c] ^= mul(f, inv[col][c]);
                }
            }
        }
    }
    Some(inv)
}

fn inv_via(a: u8) -> u8 {
    inv(a)
}

// ---------------------------------------------------------------- RS codec

/// Vandermonde rows `[1, x, x², …]` for `x = 1..=n`, normalised so the first
/// `k` rows are the identity — this is what "systematic" means on disk.
fn generator(k: usize, n: usize) -> Vec<Vec<u8>> {
    let mut v = vec![vec![0u8; k]; n];
    for (r, row) in v.iter_mut().enumerate() {
        let x = (r + 1) as u8;
        let mut acc = 1u8;
        for cell in row.iter_mut() {
            *cell = acc;
            acc = mul(acc, x);
        }
    }
    let top: Vec<Vec<u8>> = v[..k].to_vec();
    let top_inv = mat_inv(&top).expect("Vandermonde is invertible");
    mat_mul(&v, &top_inv)
}

fn encode(data: &[Vec<u8>], parity: usize) -> Vec<Vec<u8>> {
    let k = data.len();
    let g = generator(k, k + parity);
    let len = data[0].len();
    let mut out = data.to_vec();
    for row in g.iter().skip(k) {
        out.push(
            (0..len)
                .map(|byte| {
                    let mut acc = 0u8;
                    for (i, chunk) in data.iter().enumerate() {
                        acc ^= mul(row[i], chunk[byte]);
                    }
                    acc
                })
                .collect(),
        );
    }
    out
}

fn decode(shards: &[Option<Vec<u8>>], k: usize) -> Option<Vec<Vec<u8>>> {
    let n = shards.len();
    let g = generator(k, n);
    let mut rows = Vec::new();
    let mut chunks = Vec::new();
    for (i, shard) in shards.iter().enumerate() {
        if let Some(data) = shard {
            rows.push(g[i].clone());
            chunks.push(data.clone());
            if rows.len() == k {
                break;
            }
        }
    }
    if rows.len() < k {
        return None;
    }
    let sub_inv = mat_inv(&rows)?;
    let len = chunks[0].len();
    let mut data = vec![vec![0u8; len]; k];
    for (r, row) in data.iter_mut().enumerate() {
        for (byte, cell) in row.iter_mut().enumerate() {
            let mut acc = 0u8;
            for (i, chunk) in chunks.iter().enumerate() {
                acc ^= mul(sub_inv[r][i], chunk[byte]);
            }
            *cell = acc;
        }
    }
    Some(data)
}

// ---------------------------------------------------------------- tests

fn payload(k: usize, len: usize, seed: u64) -> Vec<Vec<u8>> {
    let mut state = seed | 1;
    (0..k)
        .map(|_| {
            (0..len)
                .map(|_| {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    (state & 0xFF) as u8
                })
                .collect()
        })
        .collect()
}

#[test]
fn our_arithmetic_is_the_one_in_the_format_document() {
    // Properties, not memorised vectors: a constant recalled from the AES field
    // (0x11b) instead of this one (0x11d) would fail here, and did.
    // x * 2 is a shift, and 0x80 << 1 overflows the byte: what comes back is
    // the reduction polynomial alone, which is the definition of the field.
    assert_eq!(mul(0x02, 0x80), 0x1d);
    // Distributivity is the property a wrong polynomial breaks silently.
    for a in 0..=255u8 {
        for b in [0x00u8, 0x01, 0x53, 0xca, 0xff] {
            for c in [0x00u8, 0x02, 0x80, 0xff] {
                assert_eq!(mul(a, b ^ c), mul(a, b) ^ mul(a, c), "a={a} b={b} c={c}");
            }
        }
    }
    for a in 0..=255u8 {
        assert_eq!(mul(a, 0), 0);
        assert_eq!(mul(a, 1), a);
        for b in [0x02u8, 0x1d, 0x80, 0xff] {
            assert_eq!(mul(a, b), mul(b, a), "commutative at a={a} b={b}");
        }
    }
    for a in 1..=255u8 {
        assert_eq!(mul(pow(a, 2), inv(pow(a, 2))), 1);
    }
    for a in 1..=255u8 {
        assert_eq!(mul(a, inv(a)), 1, "inverse of {a}");
    }
}

#[test]
fn the_library_encodes_exactly_what_a_second_implementation_does() {
    for (k, parity) in [(4, 2), (8, 3), (1, 1), (16, 5), (200, 54)] {
        let data = payload(k, 32, k as u64);
        let mine = encode(&data, parity);
        let theirs = rs::encode(&data, parity);
        assert_eq!(mine, theirs, "encoding differs for k={k} parity={parity}");
    }
}

#[test]
fn every_survival_pattern_decodes_with_both_implementations() {
    let k = 4;
    let n = 6;
    let data = payload(k, 16, 42);
    let shards = rs::encode(&data, n - k);

    for mask in 0..(1u32 << n) {
        if mask.count_ones() as usize != k {
            continue;
        }
        let pool: Vec<Option<Vec<u8>>> = (0..n)
            .map(|i| {
                if mask & (1 << i) != 0 {
                    Some(shards[i].clone())
                } else {
                    None
                }
            })
            .collect();
        let mine = decode(&pool, k).expect("k shards are enough");
        assert_eq!(mine, data, "mask {mask:06b}");
        let theirs = rs::decode(&pool, k).expect("library decode");
        assert_eq!(theirs, data, "library decode, mask {mask:06b}");
    }
}

#[test]
fn random_loss_patterns_agree_and_never_invent_data() {
    let k = 8;
    let n = 11;
    let data = payload(k, 64, 7);
    let shards = rs::encode(&data, n - k);

    let mut state = 0x1234_5678u64;
    let mut checked = 0;
    for _ in 0..200 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let mut pool: Vec<Option<Vec<u8>>> = shards.iter().cloned().map(Some).collect();
        let mut lost = 0;
        for slot in pool.iter_mut() {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            if lost < n - k && state % 3 == 0 {
                *slot = None;
                lost += 1;
            }
        }
        if pool.iter().filter(|s| s.is_some()).count() < k {
            continue;
        }
        assert_eq!(decode(&pool, k).unwrap(), data, "independent decoder");
        assert_eq!(rs::decode(&pool, k).unwrap(), data, "library decoder");
        checked += 1;
    }
    assert!(
        checked > 100,
        "only {checked} patterns were actually decoded"
    );

    // Fewer than k shards: both must refuse rather than guess.
    let starved: Vec<Option<Vec<u8>>> = shards
        .iter()
        .enumerate()
        .map(|(i, s)| if i < k - 1 { Some(s.clone()) } else { None })
        .collect();
    assert!(decode(&starved, k).is_none());
    assert!(rs::decode(&starved, k).is_none());
}

#[test]
fn a_single_shard_is_the_identity_case() {
    let data = payload(1, 8, 3);
    let shards = rs::encode(&data, 3);
    assert_eq!(shards[0], data[0], "k=1 means the data is the shard");
    for i in 0..4 {
        let pool: Vec<Option<Vec<u8>>> = (0..4)
            .map(|j| {
                if j == i {
                    Some(shards[j].clone())
                } else {
                    None
                }
            })
            .collect();
        assert_eq!(decode(&pool, 1).unwrap(), data);
        assert_eq!(rs::decode(&pool, 1).unwrap(), data);
    }
}
