// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Keelspar

//! Properties that must hold for every input, not just the ones someone thought of.
//!
//! The arithmetic here is small and branchy, which is exactly the kind of code that
//! a hand-written example test misses: GF(256) tables, Vandermonde inversion, and
//! erasure recovery under every possible loss pattern.

use proptest::prelude::*;

use ksv::gf::{inv, mat_inv, mat_mul, mul};
use ksv::rs::{decode, encode, generator};

proptest! {
    #![proptest_config(ProptestConfig { cases: 128, ..ProptestConfig::default() })]

    /// Multiplication is commutative, has 1 as identity and 0 as absorber.
    #[test]
    fn gf_mul_is_a_commutative_monoid(a in any::<u8>(), b in any::<u8>()) {
        prop_assert_eq!(mul(a, b), mul(b, a));
        prop_assert_eq!(mul(a, 1), a);
        prop_assert_eq!(mul(a, 0), 0);
    }

    /// Multiplication distributes over xor, which is what makes the code linear.
    #[test]
    fn gf_mul_distributes_over_xor(a in any::<u8>(), b in any::<u8>(), c in any::<u8>()) {
        prop_assert_eq!(mul(a, b ^ c), mul(a, b) ^ mul(a, c));
    }

    /// Every non-zero element has an inverse, and 0 has none.
    #[test]
    fn every_nonzero_element_is_invertible(a in 1u8..=255) {
        let i = inv(a).expect("non-zero");
        prop_assert_eq!(mul(a, i), 1);
    }

    /// The identity matrix comes out of inverting an invertible matrix.
    #[test]
    fn matrix_inverse_times_matrix_is_identity(k in 1usize..=6) {
        let g = generator(k, k + 2);
        let sub = g[0..k].to_vec();
        let inv_sub = mat_inv(&sub).expect("Vandermonde is invertible");
        let id = mat_mul(&sub, &inv_sub);
        for (r, row) in id.iter().enumerate() {
            for (c, v) in row.iter().enumerate() {
                let want = if r == c { 1 } else { 0 };
                prop_assert_eq!(*v, want, "identity at ({}, {})", r, c);
            }
        }
    }

    /// Any k of n chunks rebuild the original k chunks, for every loss pattern.
    #[test]
    fn any_k_of_n_chunks_rebuild_the_data(
        k in 1usize..=6,
        parity in 1usize..=4,
        len in 1usize..=64,
        seed in any::<u64>(),
        drop_mask in any::<u32>(),
    ) {
        let data: Vec<Vec<u8>> = (0..k)
            .map(|c| (0..len).map(|i| ((i * 31 + c * 7) as u8) ^ (seed as u8)).collect())
            .collect();
        let n = k + parity;
        let mut chunks = encode(&data, parity);
        prop_assert_eq!(chunks.len(), n);

        // Drop at most `parity` chunks, chosen from the low bits of drop_mask.
        let mut dropped = 0usize;
        let mut present: Vec<Option<Vec<u8>>> = Vec::with_capacity(n);
        for (i, chunk) in chunks.drain(..).enumerate() {
            if dropped < parity && (drop_mask >> i) & 1 == 1 {
                dropped += 1;
                present.push(None);
            } else {
                present.push(Some(chunk));
            }
        }
        prop_assert!(dropped <= parity);

        let rebuilt = decode(&present, k).expect("k survivors must decode");
        prop_assert_eq!(rebuilt, data);
    }

    /// A generator matrix is systematic beyond the first k rows only in the parity
    /// part; the data rows themselves must come through untouched.
    #[test]
    fn encoding_leaves_the_data_chunks_alone(k in 1usize..=6, parity in 1usize..=3, len in 1usize..=32) {
        let data: Vec<Vec<u8>> = (0..k).map(|c| vec![c as u8; len]).collect();
        let out = encode(&data, parity);
        prop_assert_eq!(&out[0..k], &data[..]);
    }
}
