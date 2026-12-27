// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Keelspar

//! GF(256) arithmetic over the AES/Rijndael polynomial 0x11d.
use std::sync::OnceLock;

pub struct Tables {
    pub exp: [u8; 512],
    pub log: [u8; 256],
}

fn tables() -> &'static Tables {
    static T: OnceLock<Tables> = OnceLock::new();
    T.get_or_init(|| {
        let mut exp = [0u8; 512];
        let mut log = [0u8; 256];
        let mut x: u16 = 1;
        for (i, e) in exp.iter_mut().enumerate().take(255) {
            *e = x as u8;
            log[x as usize] = i as u8;
            x <<= 1;
            if x & 0x100 != 0 {
                x ^= 0x11d;
            }
        }
        for i in 255..512 {
            exp[i] = exp[i - 255];
        }
        Tables { exp, log }
    })
}

#[inline]
pub fn mul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        return 0;
    }
    let t = tables();
    t.exp[t.log[a as usize] as usize + t.log[b as usize] as usize]
}

#[inline]
pub fn inv(a: u8) -> Option<u8> {
    if a == 0 {
        return None;
    }
    let t = tables();
    Some(t.exp[255 - t.log[a as usize] as usize])
}

/// Gauss-Jordan inverse of a square matrix over GF(256).
pub fn mat_inv(m: &[Vec<u8>]) -> Option<Vec<Vec<u8>>> {
    let n = m.len();
    if n == 0 || m.iter().any(|r| r.len() != n) {
        return None;
    }
    let mut a: Vec<Vec<u8>> = m.to_vec();
    let mut inv_m: Vec<Vec<u8>> = (0..n)
        .map(|i| (0..n).map(|j| if i == j { 1 } else { 0 }).collect())
        .collect();

    for col in 0..n {
        let pivot = (col..n).find(|&r| a[r][col] != 0)?;
        a.swap(col, pivot);
        inv_m.swap(col, pivot);

        let p = inv(a[col][col])?;
        for j in 0..n {
            a[col][j] = mul(a[col][j], p);
            inv_m[col][j] = mul(inv_m[col][j], p);
        }
        for r in 0..n {
            if r != col {
                let f = a[r][col];
                if f != 0 {
                    for j in 0..n {
                        a[r][j] ^= mul(f, a[col][j]);
                        inv_m[r][j] ^= mul(f, inv_m[col][j]);
                    }
                }
            }
        }
    }
    Some(inv_m)
}

pub fn mat_mul(a: &[Vec<u8>], b: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let m = b[0].len();
    let mut out = vec![vec![0u8; m]; a.len()];
    for (a_row, row) in a.iter().zip(out.iter_mut()) {
        for (j, cell) in row.iter_mut().enumerate() {
            let mut acc = 0u8;
            for (coef, bt) in a_row.iter().zip(b.iter()) {
                acc ^= mul(*coef, bt[j]);
            }
            *cell = acc;
        }
    }
    out
}
