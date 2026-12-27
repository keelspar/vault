// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Keelspar

use ksv::format::{Marker, MARKER_LEN};
use ksv::{inspect, open, repair, seal, shred, Kdf, SealOptions};

fn opts(k: usize, parity: usize) -> SealOptions {
    SealOptions {
        k,
        parity,
        kdf: Kdf::fast(),
    }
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
    assert!(
        r2.present.len() < r.present.len(),
        "corrupt shard must be dropped"
    );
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
    assert!(
        r.present.len() >= r.k,
        "truncation must leave enough shards"
    );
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
        .args([
            "seal", "in.bin", "-o", "out.ksv", "-p", "pw", "--pariy", "3",
        ])
        .output()
        .expect("spawn ksv");
    assert!(!out.status.success(), "typo was accepted");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("unknown option --pariy"), "stderr: {err:?}");
}

// ---------------------------------------------------------------- CLI tests

use std::io::Write as _;
use std::process::{Command, Stdio};

/// Isolated scratch directory, unique per test run.
fn scratch(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "ksv-cli-{}-{}-{}",
        tag,
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn ksv() -> &'static str {
    env!("CARGO_BIN_EXE_ksv")
}

fn make_container(dir: &std::path::Path, k: usize, parity: usize) -> std::path::PathBuf {
    let plain = dir.join("secret.db");
    std::fs::write(
        &plain,
        (0..120_000u32)
            .map(|i| (i % 251) as u8)
            .collect::<Vec<u8>>(),
    )
    .unwrap();
    let out = dir.join("vault.ksv");
    let st = Command::new(ksv())
        .args(["seal"])
        .arg(&plain)
        .arg("-o")
        .arg(&out)
        .args(["-p", "pass", "--fast-kdf", "--k"])
        .arg(k.to_string())
        .arg("--parity")
        .arg(parity.to_string())
        .output()
        .unwrap();
    assert!(
        st.status.success(),
        "{}",
        String::from_utf8_lossy(&st.stderr)
    );
    out
}

/// `-o` must never destroy an existing file by accident: that is data loss in a
/// tool whose entire promise is not losing data.
#[test]
fn cli_refuses_to_overwrite_without_force() {
    let dir = scratch("force");
    let c = make_container(&dir, 4, 2);

    let victim = dir.join("important.txt");
    std::fs::write(&victim, b"do not lose me").unwrap();

    let refused = Command::new(ksv())
        .args(["seal"])
        .arg(dir.join("secret.db"))
        .arg("-o")
        .arg(&victim)
        .args(["-p", "pass", "--fast-kdf"])
        .output()
        .unwrap();
    assert_eq!(
        refused.status.code(),
        Some(1),
        "should fail without --force"
    );
    let err = String::from_utf8_lossy(&refused.stderr);
    assert!(err.contains("already exists"), "stderr: {err:?}");
    assert_eq!(
        std::fs::read(&victim).unwrap(),
        b"do not lose me",
        "file was modified"
    );

    let allowed = Command::new(ksv())
        .args(["seal"])
        .arg(dir.join("secret.db"))
        .arg("-o")
        .arg(&victim)
        .args(["-p", "pass", "--fast-kdf", "--force"])
        .output()
        .unwrap();
    assert!(allowed.status.success(), "--force should overwrite");

    // inspect on the rebuilt container confirms it is a real container
    let js = Command::new(ksv())
        .arg("inspect")
        .arg(&victim)
        .arg("--json")
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&js.stdout).contains("\"status\":\"openable\""));
    drop(c);
}

#[test]
fn cli_reads_password_from_file_and_stdin() {
    let dir = scratch("pw");
    let c = make_container(&dir, 4, 2);

    let pw_file = dir.join("pw.txt");
    std::fs::write(&pw_file, "pass\n").unwrap();

    let out_file = dir.join("out-file.bin");
    let st = Command::new(ksv())
        .arg("open")
        .arg(&c)
        .arg("-o")
        .arg(&out_file)
        .arg("--password-file")
        .arg(&pw_file)
        .output()
        .unwrap();
    assert!(
        st.status.success(),
        "{}",
        String::from_utf8_lossy(&st.stderr)
    );
    assert_eq!(std::fs::read(&out_file).unwrap().len(), 120_000);

    let out_stdin = dir.join("out-stdin.bin");
    let mut child = Command::new(ksv())
        .arg("open")
        .arg(&c)
        .arg("-o")
        .arg(&out_stdin)
        .args(["-p", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.as_mut().unwrap().write_all(b"pass\n").unwrap();
    let st = child.wait_with_output().unwrap();
    assert!(
        st.status.success(),
        "{}",
        String::from_utf8_lossy(&st.stderr)
    );
    assert_eq!(
        std::fs::read(&out_stdin).unwrap(),
        std::fs::read(&out_file).unwrap(),
        "stdin and file passwords must produce the same plaintext"
    );
}

#[test]
fn cli_json_report_is_machine_readable() {
    let dir = scratch("json");
    let c = make_container(&dir, 8, 3);
    let out = Command::new(ksv())
        .arg("inspect")
        .arg(&c)
        .arg("--json")
        .output()
        .unwrap();
    assert!(out.status.success());
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(
        s.trim().starts_with('{') && s.trim().ends_with('}'),
        "not JSON: {s:?}"
    );
    for needle in [
        "\"k\":8",
        "\"parity\":3",
        "\"n\":11",
        "\"plaintext_size\":120000",
        "\"missing\":[]",
        "\"damage_percent\":0.0",
        "\"status\":\"openable\"",
    ] {
        assert!(s.contains(needle), "missing {needle} in {s:?}");
    }
}

/// Scripts need to tell "wrong password" from "lost data" without parsing prose.
#[test]
fn cli_exit_codes_distinguish_failure_kinds() {
    let dir = scratch("codes");
    let c = make_container(&dir, 4, 2);

    let wrong = Command::new(ksv())
        .arg("open")
        .arg(&c)
        .arg("-o")
        .arg(dir.join("x.bin"))
        .args(["-p", "nope"])
        .output()
        .unwrap();
    assert_eq!(wrong.status.code(), Some(3), "wrong password");

    let usage = Command::new(ksv())
        .args(["seal", "in.db", "-o", "out.ksv", "-p", "x", "--pariy", "3"])
        .output()
        .unwrap();
    assert_eq!(usage.status.code(), Some(2), "bad usage");

    let damaged = dir.join("damaged.ksv");
    let st = Command::new(ksv())
        .arg("shred")
        .arg(&c)
        .arg("-o")
        .arg(&damaged)
        .args(["--count", "5", "--seed", "1"])
        .output()
        .unwrap();
    assert!(st.status.success());
    let lost = Command::new(ksv())
        .arg("open")
        .arg(&damaged)
        .arg("-o")
        .arg(dir.join("y.bin"))
        .args(["-p", "pass"])
        .output()
        .unwrap();
    assert_eq!(lost.status.code(), Some(4), "not enough shards");
}

/// A marker is only CRC-protected bytes, so an attacker can claim any geometry.
/// Before the geometry check this reached the Reed–Solomon codec and tripped an
/// `assert!`, aborting the process — a denial of service from one crafted file.
#[test]
fn forged_geometry_is_rejected_not_panicked_on() {
    use ksv::format::Marker;

    let plain = payload(9_000);
    let c = seal(&plain, b"pw", &opts(4, 2)).unwrap();
    let m = Marker::from_bytes(&c[8..8 + 128]).expect("real marker");

    // n beyond the Reed–Solomon limit. The forged shard is not trusted, and — just
    // as important — it does not make the rest of the container unreadable.
    let mut forged = m.clone();
    forged.n = 300;
    let mut bad = c.clone();
    bad[8..8 + 128].copy_from_slice(&forged.to_bytes());
    assert_eq!(
        open(&bad, b"pw").expect("five honest shards still open a 4-of-6 container"),
        plain
    );
    let r = inspect(&bad).expect("inspect");
    assert_eq!(r.missing, vec![0], "the forged shard must count as missing");

    // Every shard forged: there is nothing left to read.
    let mut all_bad = c.clone();
    for i in 0..6usize {
        let off = 8 + i * (128 + m.shard_len as usize + 4);
        all_bad[off..off + 128].copy_from_slice(&forged.to_bytes());
    }
    assert!(inspect(&all_bad).is_err());
    assert!(open(&all_bad, b"pw").is_err());
    assert!(repair(&all_bad).is_err());

    // plaintext length that would overflow size arithmetic
    let mut huge = m.clone();
    huge.plaintext_len = u64::MAX;
    let mut bad = c.clone();
    bad[8..8 + 128].copy_from_slice(&huge.to_bytes());
    assert!(
        open(&bad, b"pw").is_err(),
        "u64::MAX length must not panic or wrap"
    );

    // k larger than n: also impossible, also only costs that one shard.
    let mut inverted = m;
    inverted.k = 200;
    inverted.n = 5;
    let mut bad = c;
    bad[8..8 + 128].copy_from_slice(&inverted.to_bytes());
    if let Ok(got) = open(&bad, b"pw") {
        assert_eq!(got, plain, "wrongness leaked into the plaintext");
    }
}

/// `open` writes plaintext. With a permissive umask it must still not be
/// readable by other users on the machine.
#[cfg(unix)]
#[test]
fn cli_writes_plaintext_with_owner_only_permissions() {
    use std::os::unix::fs::PermissionsExt;

    let dir = scratch("perm");
    let c = make_container(&dir, 4, 2);
    let out = dir.join("plain.bin");
    let st = Command::new(ksv())
        .arg("open")
        .arg(&c)
        .arg("-o")
        .arg(&out)
        .args(["-p", "pass"])
        .output()
        .unwrap();
    assert!(
        st.status.success(),
        "{}",
        String::from_utf8_lossy(&st.stderr)
    );
    let mode = std::fs::metadata(&out).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "plaintext mode was {:o}", mode);
}
