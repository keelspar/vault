// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Keelspar

use ksv::format::{Marker, MARKER_LEN};
use ksv::{inspect, open, repair, seal, shred, Kdf, SealOptions};

fn opts(k: usize, parity: usize) -> SealOptions {
    SealOptions { k, parity, kdf: Kdf::fast() }
}

fn payload(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i * 37 + 11) as u8).collect()
}

#[test]
fn roundtrip_sizes() {
    let pw = b"correct horse battery staple";
    for size in [0usize, 1, 17, 999, 4096, 100_000] {
        let pt = payload(size);
        let c = seal(&pt, pw, &opts(8, 2)).unwrap();
        assert_eq!(open(&c, pw).unwrap(), pt, "size {size}");
    }
}

#[test]
fn survives_loss_of_parity_shards() {
    let pw = b"pw";
    let pt = payload(50_000);
    let c = seal(&pt, pw, &opts(8, 2)).unwrap();

    for seed in 0..8u64 {
        let damaged = shred(&c, 2, seed);
        assert_eq!(open(&damaged, pw).unwrap(), pt, "seed {seed}");
    }
}

#[test]
fn survives_heavy_loss_with_more_parity() {
    let pw = b"pw";
    let pt = payload(20_000);
    let c = seal(&pt, pw, &opts(4, 3)).unwrap();
    let damaged = shred(&c, 3, 42);
    assert_eq!(open(&damaged, pw).unwrap(), pt);
}

#[test]
fn beyond_parity_is_lost() {
    let c = seal(&payload(10_000), b"pw", &opts(4, 2)).unwrap();
    let damaged = shred(&c, 3, 5);
    let err = open(&damaged, b"pw").unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("not enough shards"), "unexpected: {msg}");
}

#[test]
fn bitrot_inside_a_shard_is_tolerated() {
    let pw = b"pw";
    let pt = payload(30_000);
    let c = seal(&pt, pw, &opts(8, 2)).unwrap();
    let r = inspect(&c).unwrap();

    // находим первый шард и портим в нём 64 байта — CRC не сойдётся,
    // шард будет считаться потерянным, остальные восстановят данные
    let mut damaged = c.clone();
    let sync = b"\x89KSD1KEELSPAR!\r\n";
    let pos = damaged
        .windows(sync.len())
        .position(|w| w == sync)
        .expect("sync not found");
    for b in damaged.iter_mut().skip(pos + MARKER_LEN).take(64) {
        *b ^= 0xFF;
    }
    assert_eq!(open(&damaged, pw).unwrap(), pt);

    let r2 = inspect(&damaged).unwrap();
    assert_eq!(r2.n, r.n);
    assert!(r2.present.len() < r.present.len(), "corrupt shard must be dropped");
    assert!(r2.can_open());
}

#[test]
fn silent_corruption_with_valid_crc_still_fails_authentication() {
    let pw = b"pw";
    let c = seal(&payload(8_000), pw, &opts(4, 2)).unwrap();

    // портим байт в данных и ПЕРЕСЧИТЫВАЕМ crc — шард выглядит целым
    let mut bad = c.clone();
    let sync = b"\x89KSD1KEELSPAR!\r\n";
    let pos = bad.windows(sync.len()).position(|w| w == sync).unwrap();
    let m = Marker::from_bytes(&bad[pos..pos + MARKER_LEN]).unwrap();
    let start = pos + MARKER_LEN;
    let end = start + m.shard_len as usize;
    bad[start] ^= 0x01;
    let crc = crc32fast::hash(&bad[start..end]);
    bad[end..end + 4].copy_from_slice(&crc.to_le_bytes());

    let err = open(&bad, pw).unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("authentication failed") || msg.contains("not enough shards"),
        "unexpected: {msg}"
    );
}

#[test]
fn wrong_password_is_rejected_cleanly() {
    let c = seal(&payload(100), b"right", &opts(4, 2)).unwrap();
    let err = open(&c, b"wrong").unwrap_err();
    assert!(err.to_string().contains("wrong password"), "{err}");
}

#[test]
fn repair_works_without_the_password() {
    let pw = b"secret";
    let pt = payload(40_000);
    let c = seal(&pt, pw, &opts(8, 3)).unwrap();
    let damaged = shred(&c, 3, 11);

    let before = inspect(&damaged).unwrap();
    assert_eq!(before.present.len(), before.n - 3);

    let fixed = repair(&damaged).unwrap();
    let after = inspect(&fixed).unwrap();
    assert_eq!(after.present.len(), after.n, "all shards must be rebuilt");
    assert!(after.missing.is_empty());
    assert_eq!(open(&fixed, pw).unwrap(), pt);
}

#[test]
fn repaired_container_opens_even_if_original_was_partially_truncated() {
    let pw = b"pw";
    let pt = payload(25_000);
    let c = seal(&pt, pw, &opts(6, 2)).unwrap();
    // обрезаем файл ровно перед последним шардом: 7 из 8 шардов живы, k = 6
    let sync = b"\x89KSD1KEELSPAR!\r\n";
    let positions: Vec<usize> = c
        .windows(sync.len())
        .enumerate()
        .filter(|(_, w)| *w == sync)
        .map(|(i, _)| i)
        .collect();
    let cut = &c[..positions[7]];
    let r = inspect(cut).unwrap();
    assert_eq!(r.present.len(), 7);
    assert!(r.present.len() >= r.k, "truncation must leave enough shards");
    let fixed = repair(cut).unwrap();
    assert_eq!(open(&fixed, pw).unwrap(), pt);
}

#[test]
fn random_bytes_are_not_a_container() {
    let junk = vec![0xA5u8; 4096];
    assert!(inspect(&junk).unwrap_err().to_string().contains("no valid"));
}

#[test]
fn markers_describe_geometry_from_any_single_shard() {
    let c = seal(&payload(12_345), b"pw", &opts(5, 2)).unwrap();
    let sync = b"\x89KSD1KEELSPAR!\r\n";
    // берём ТОЛЬКО последний шард (parity-шард) и проверяем, что он описывает всё
    let positions: Vec<usize> = c
        .windows(sync.len())
        .enumerate()
        .filter(|(_, w)| *w == sync)
        .map(|(i, _)| i)
        .collect();
    let last = *positions.last().unwrap();
    let single = &c[last..];
    let r = inspect(single).unwrap();
    assert_eq!(r.k, 5);
    assert_eq!(r.n, 7);
    assert_eq!(r.plaintext_len, 12_345);
    assert_eq!(r.present, vec![6]);
}

/// The CLI has to report the version the docs and the issue template ask for:
/// `ksv --version`. Regression test — this flag used to be missing entirely.
#[test]
fn cli_reports_version_and_help() {
    let version = std::process::Command::new(env!("CARGO_BIN_EXE_ksv"))
        .arg("--version")
        .output()
        .expect("spawn ksv");
    assert!(version.status.success());
    let text = String::from_utf8_lossy(&version.stdout);
    assert!(text.starts_with("ksv "), "unexpected output: {text:?}");
    assert!(
        text.trim().ends_with(env!("CARGO_PKG_VERSION")),
        "version mismatch: {text:?}"
    );

    let help = std::process::Command::new(env!("CARGO_BIN_EXE_ksv"))
        .arg("--help")
        .output()
        .expect("spawn ksv");
    assert!(help.status.success());
    assert!(String::from_utf8_lossy(&help.stdout).contains("USAGE:"));
}

/// A typo in an option name must be an error, not a silent fallback to a weaker
/// geometry: `--pariy 3` would otherwise produce 2 parity shards.
#[test]
fn cli_rejects_unknown_option() {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_ksv"))
        .args(["seal", "in.bin", "-o", "out.ksv", "-p", "pw", "--pariy", "3"])
        .output()
        .expect("spawn ksv");
    assert!(!out.status.success(), "typo was accepted");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("unknown option --pariy"), "stderr: {err:?}");
}
