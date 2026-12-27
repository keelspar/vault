// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Keelspar

//! The 128-byte marker is the only structure ksv parses before it decides whether
//! it trusts a shard, and it is reachable from any crafted file.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Some(m) = ksv::format::Marker::from_bytes(data) {
        // Anything parsed must round-trip to the same bytes.
        let again = ksv::format::Marker::from_bytes(&m.to_bytes()).expect("round trip");
        assert_eq!(m.to_bytes(), again.to_bytes());
        // Geometry the codec cannot handle must never come out of the parser.
        assert!(m.n as usize <= 254, "n above the Reed-Solomon limit survived");
        assert!(m.k >= 1, "k = 0 survived");
    }
});
