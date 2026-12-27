// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Keelspar

//! Whole containers, including the honest one committed as a test vector. Every
//! command that reads a file goes through this path.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Repair runs a Reed-Solomon inversion; keeping the inputs small keeps the
    // fuzzer on the parser instead of on the matrix algebra.
    if data.len() > 64 * 1024 {
        return;
    }
    let _ = ksv::inspect(data);
    let _ = ksv::open(data, b"fuzz-password");
    let _ = ksv::repair(data);
    let _ = ksv::shred(data, 2, 7);
});
