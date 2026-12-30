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

    // A plaintext length that would overflow size arithmetic. The forged marker
    // now disagrees with the other five about which container this is, so it is
    // set aside as foreign and the honest shards still open — the point of the
    // check is that nothing panics and nothing wrapped.
    let mut huge = m.clone();
    huge.plaintext_len = u64::MAX;
    let mut bad = c.clone();
    bad[8..8 + 128].copy_from_slice(&huge.to_bytes());
    match open(&bad, b"pw") {
        Ok(got) => assert_eq!(got, plain, "u64::MAX length leaked into the plaintext"),
        Err(e) => panic!("одна подделанная длина не должна ломать остальные шарды: {e:?}"),
    }
    let r = inspect(&bad).expect("inspect");
    assert_eq!(r.foreign_shards, 1, "forged shard must count as foreign");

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
    assert_eq!(mode, 0o600, "plaintext mode was {mode:o}");
}

#[test]
fn a_container_that_lost_every_shard_is_reported_as_data_loss() {
    // The file still carries the KSV1 container fingerprint, so it is
    // recognisably a container and not random bytes; the difference decides the
    // exit code a script sees.
    let mut blob = Vec::new();
    blob.extend_from_slice(&ksv::format::FP);
    blob.extend_from_slice(&[0u8; 4096]);
    match ksv::open(&blob, b"pw") {
        Err(ksv::Error::DataLost) => {}
        other => panic!("ожидалось DataLost, получено {other:?}"),
    }

    // And plain garbage is still just garbage — including text that merely
    // mentions the format, which used to be mistaken for a destroyed container
    // because the check looked for the four bytes "KSV1" anywhere in the file.
    for garbage in [
        vec![0x41u8; 4096],
        b"See KSV1-Format.md for the marker layout.\n".to_vec(),
    ] {
        match ksv::open(&garbage, b"pw") {
            Err(ksv::Error::NoShards) => {}
            other => panic!("ожидалось NoShards, получено {other:?}"),
        }
    }
}

/// A shard of *another* container glued to the front of a file used to claim
/// slot 0, make `inspect` call the container healthy and make `open` fail with
/// "authentication failed" — the reader believed the first marker it met. The
/// container is now identified by what most of its shards agree on.
#[test]
fn a_foreign_shard_at_the_front_does_not_poison_the_container() {
    let pw = b"pw";
    let pt = payload(4_000);
    let mine = seal(&pt, pw, &opts(4, 2)).unwrap();
    let other = seal(b"another container entirely", pw, &opts(4, 2)).unwrap();

    let shard_len = Marker::from_bytes(&other[8..8 + MARKER_LEN])
        .expect("marker")
        .shard_len as usize;
    let record = MARKER_LEN + shard_len + 4;
    let mut mixed = other[8..8 + record].to_vec(); // one foreign shard, no FP
    mixed.extend_from_slice(&mine);

    assert_eq!(open(&mixed, pw).expect("honest shards still open"), pt);
    let r = inspect(&mixed).expect("inspect");
    assert_eq!(r.foreign_shards, 1, "the stray shard must be counted");
    assert_eq!(r.present.len(), 6, "and must not take a slot of its own");
    assert_eq!(repair(&mixed).expect("repair").len(), mine.len());
}

/// A marker is unauthenticated, so its Argon2 parameters are attacker-chosen.
/// Asking for 2 GiB made `open` abort on a failed allocation; asking for many
/// passes made it burn minutes of CPU. Both are refused before Argon2 runs.
#[test]
fn absurd_kdf_parameters_are_refused_before_argon2_runs() {
    let c = seal(&payload(2_000), b"pw", &opts(4, 2)).unwrap();
    let m = Marker::from_bytes(&c[8..8 + MARKER_LEN]).expect("marker");

    for (m_cost, t_cost, p_cost) in [
        (2_000_000u32, 1u32, 1u32),
        (19_456, 100_000, 1),
        (19_456, 2, 999),
    ] {
        let mut bad = c.clone();
        for i in 0..6usize {
            let off = 8 + i * (MARKER_LEN + m.shard_len as usize + 4);
            // Patch each shard's own marker: rewriting the first marker over
            // all six would make every shard claim index 0, which is a shard
            // problem rather than a KDF one.
            let mut forged = Marker::from_bytes(&bad[off..off + MARKER_LEN]).expect("marker");
            forged.kdf_m = m_cost;
            forged.kdf_t = t_cost;
            forged.kdf_p = p_cost;
            bad[off..off + MARKER_LEN].copy_from_slice(&forged.to_bytes());
        }
        assert_eq!(
            inspect(&bad).expect("inspect").present.len(),
            6,
            "forged markers must stay valid"
        );
        let started = std::time::Instant::now();
        match open(&bad, b"pw") {
            Err(ksv::Error::KdfLimits { .. }) => {}
            other => panic!("m={m_cost} t={t_cost} p={p_cost}: ожидался отказ, получено {other:?}"),
        }
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "отказ должен быть мгновенным, без запуска Argon2"
        );
    }

    // And sealing with such parameters is refused too: a container nobody can
    // open is worse than an error at seal time.
    let silly = SealOptions {
        k: 4,
        parity: 2,
        kdf: Kdf {
            m_cost: 2_000_000,
            t_cost: 2,
            p_cost: 1,
        },
    };
    assert!(seal(b"x", b"pw", &silly).is_err());
}

/// `-o` pointing at the input destroyed the only copy of the ciphertext and
/// exited 0. `--force` is for replacing an unrelated file, not the source.
#[test]
fn cli_refuses_to_write_over_its_own_input() {
    let dir = scratch("inplace");
    let c = make_container(&dir, 4, 2);

    for (args, what) in [
        (
            vec!["open", c.to_str().unwrap(), "-o", c.to_str().unwrap()],
            "open",
        ),
        (
            vec!["repair", c.to_str().unwrap(), "-o", c.to_str().unwrap()],
            "repair",
        ),
        (
            vec!["shred", c.to_str().unwrap(), "-o", c.to_str().unwrap()],
            "shred",
        ),
    ] {
        let out = Command::new(ksv())
            .args(&args)
            .args(["-p", "pass", "--force"])
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(2),
            "{what}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("is the input file"),
            "{what}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    // The container is untouched and still opens.
    let out = dir.join("still-there.bin");
    let st = Command::new(ksv())
        .args(["open"])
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
}

/// `ksv seal a.txt b.txt -o out.ksv` sealed only the first file and said
/// nothing; `-p ""` sealed against an empty password; `-p` and
/// `--password-file` together silently picked one.
#[test]
fn cli_rejects_arguments_that_would_do_something_else_than_asked() {
    let dir = scratch("args");
    let a = dir.join("a.txt");
    let b = dir.join("b.txt");
    std::fs::write(&a, b"one").unwrap();
    std::fs::write(&b, b"two").unwrap();
    let out = dir.join("out.ksv");
    let pwl = dir.join("pw.txt");
    std::fs::write(&pwl, "fromfile\n").unwrap();

    let cases: Vec<(Vec<String>, &str)> = vec![
        (
            vec![
                "seal".into(),
                a.to_str().unwrap().into(),
                b.to_str().unwrap().into(),
                "-o".into(),
                out.to_str().unwrap().into(),
                "-p".into(),
                "pw".into(),
            ],
            "expected one input path",
        ),
        (
            vec![
                "seal".into(),
                a.to_str().unwrap().into(),
                "-o".into(),
                out.to_str().unwrap().into(),
                "-p".into(),
                String::new(),
            ],
            "empty password",
        ),
        (
            vec![
                "seal".into(),
                a.to_str().unwrap().into(),
                "-o".into(),
                out.to_str().unwrap().into(),
                "-p".into(),
                "pw".into(),
                "--password-file".into(),
                pwl.to_str().unwrap().into(),
            ],
            "not both",
        ),
    ];
    for (args, want) in cases {
        let r = Command::new(ksv()).args(&args).output().unwrap();
        let err = String::from_utf8_lossy(&r.stderr).to_string();
        assert_eq!(r.status.code(), Some(2), "{args:?} -> {err}");
        assert!(err.contains(want), "{args:?} -> {err}");
        assert!(!out.exists(), "nothing may be written: {args:?}");
    }
}

/// A value that looks like an option is a value: `-o -draft.ksv` and
/// `-p -secret` have to work, and an unknown option must still be an error.
#[test]
fn cli_reads_values_that_start_with_a_dash() {
    let dir = scratch("dash");
    let a = dir.join("a.txt");
    std::fs::write(&a, b"dashes").unwrap();
    let out = dir.join("-draft.ksv");

    let st = Command::new(ksv())
        .args(["seal"])
        .arg(&a)
        .arg("-o")
        .arg(&out)
        .args(["-p", "-secret"])
        .arg("--fast-kdf")
        .output()
        .unwrap();
    assert!(
        st.status.success(),
        "{}",
        String::from_utf8_lossy(&st.stderr)
    );
    let plain = dir.join("back.txt");
    let st = Command::new(ksv())
        .args(["open"])
        .arg(&out)
        .arg("-o")
        .arg(&plain)
        .args(["-p", "-secret"])
        .output()
        .unwrap();
    assert!(
        st.status.success(),
        "{}",
        String::from_utf8_lossy(&st.stderr)
    );
    assert_eq!(std::fs::read(&plain).unwrap(), b"dashes");

    // A typo is still a typo.
    let st = Command::new(ksv())
        .args(["seal"])
        .arg(&a)
        .arg("-o")
        .arg(dir.join("x.ksv"))
        .args(["-p", "pw", "--pariy", "3"])
        .output()
        .unwrap();
    assert_eq!(st.status.code(), Some(2));
}

/// `shred --count 999999` on a 10-shard container printed "shredded 999999
/// shard(s)"; `--count 0` and shredding a file that is not a container both
/// reported success while destroying nothing.
#[test]
fn cli_shred_reports_what_it_really_destroyed() {
    let dir = scratch("shredcount");
    let c = make_container(&dir, 4, 2);
    let out = dir.join("damaged.ksv");

    let st = Command::new(ksv())
        .args(["shred"])
        .arg(&c)
        .arg("-o")
        .arg(&out)
        .args(["--count", "999999"])
        .output()
        .unwrap();
    assert!(
        st.status.success(),
        "{}",
        String::from_utf8_lossy(&st.stderr)
    );
    let said = String::from_utf8_lossy(&st.stdout).to_string();
    assert!(said.contains("shredded 6 of 6 shard(s)"), "{said}");

    let st = Command::new(ksv())
        .args(["shred"])
        .arg(&c)
        .arg("-o")
        .arg(&out)
        .args(["--count", "0", "--force"])
        .output()
        .unwrap();
    assert_eq!(st.status.code(), Some(2), "count 0 must be a usage error");

    let notacontainer = dir.join("random.bin");
    std::fs::write(&notacontainer, b"no shards here").unwrap();
    let st = Command::new(ksv())
        .args(["shred"])
        .arg(&notacontainer)
        .arg("-o")
        .arg(&out)
        .arg("--force")
        .output()
        .unwrap();
    assert_eq!(
        st.status.code(),
        Some(1),
        "shredding a non-container is an error, not a no-op reported as success"
    );
}

/// `inspect` used to print "LOST — not enough shards" and exit 0, so a script
/// had to parse prose to tell a readable report from data loss.
#[test]
fn cli_inspect_exits_four_when_the_data_is_gone() {
    let dir = scratch("inspectcode");
    let c = make_container(&dir, 4, 1);
    let damaged = dir.join("lost.ksv");
    let st = Command::new(ksv())
        .args(["shred"])
        .arg(&c)
        .arg("-o")
        .arg(&damaged)
        .args(["--count", "2"])
        .output()
        .unwrap();
    assert!(
        st.status.success(),
        "{}",
        String::from_utf8_lossy(&st.stderr)
    );

    for extra in [None, Some("--json")] {
        let mut cmd = Command::new(ksv());
        cmd.arg("inspect").arg(&damaged);
        if let Some(e) = extra {
            cmd.arg(e);
        }
        let out = cmd.output().unwrap();
        assert_eq!(
            out.status.code(),
            Some(4),
            "inspect {extra:?} should say the data is lost: {}",
            String::from_utf8_lossy(&out.stdout)
        );
        assert!(!out.stdout.is_empty(), "the report must still be printed");
        assert!(
            out.stderr.is_empty(),
            "the report already said it: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // A healthy container is a success, not an error.
    let out = Command::new(ksv()).arg("inspect").arg(&c).output().unwrap();
    assert_eq!(out.status.code(), Some(0));
}

/// `-o /dev/null` is a check, not an overwrite: it must work without `--force`
/// and must not try to chmod or fsync a device.
#[cfg(unix)]
#[test]
fn cli_can_write_to_dev_null() {
    let dir = scratch("devnull");
    let c = make_container(&dir, 4, 1);
    let st = Command::new(ksv())
        .args(["open"])
        .arg(&c)
        .arg("-o")
        .arg("/dev/null")
        .args(["-p", "pass"])
        .output()
        .unwrap();
    assert!(
        st.status.success(),
        "{}",
        String::from_utf8_lossy(&st.stderr)
    );

    let st = Command::new(ksv())
        .arg("seal")
        .arg(dir.join("secret.db"))
        .arg("-o")
        .arg("/dev/null")
        .args(["-p", "pass", "--fast-kdf"])
        .output()
        .unwrap();
    assert!(
        st.status.success(),
        "{}",
        String::from_utf8_lossy(&st.stderr)
    );
}

/// `verify` answers "is my backup still good?" and must not answer it by
/// leaving a decrypted copy behind.
#[test]
fn cli_verify_writes_nothing_and_reports_the_three_outcomes() {
    let dir = scratch("verify");
    let c = make_container(&dir, 4, 1);
    let before = std::fs::read_dir(&dir).unwrap().count();

    let out = Command::new(ksv())
        .args(["verify"])
        .arg(&c)
        .args(["-p", "pass"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let said = String::from_utf8_lossy(&out.stdout);
    assert!(said.contains("ok"), "{said}");
    assert!(said.contains("nothing written"), "{said}");
    assert_eq!(
        std::fs::read_dir(&dir).unwrap().count(),
        before,
        "verify must not create files"
    );

    // Wrong password is exit 3, not a generic failure.
    let out = Command::new(ksv())
        .args(["verify"])
        .arg(&c)
        .args(["-p", "wrong"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(3));

    // A container beyond repair is exit 4.
    let lost = dir.join("lost.ksv");
    let st = Command::new(ksv())
        .args(["shred"])
        .arg(&c)
        .arg("-o")
        .arg(&lost)
        .args(["--count", "2"])
        .output()
        .unwrap();
    assert!(st.status.success());
    let out = Command::new(ksv())
        .args(["verify"])
        .arg(&lost)
        .args(["-p", "pass"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(4));
}

/// `open --stdout` must emit exactly the file it would have written.
#[test]
fn cli_open_stdout_is_the_same_bytes_as_the_file() {
    let dir = scratch("stdout");
    let c = make_container(&dir, 4, 1);
    let out = dir.join("plain.bin");

    let piped = Command::new(ksv())
        .args(["open"])
        .arg(&c)
        .args(["--stdout", "-p", "pass", "--quiet"])
        .output()
        .unwrap();
    assert!(
        piped.status.success(),
        "{}",
        String::from_utf8_lossy(&piped.stderr)
    );
    assert!(piped.stderr.is_empty(), "--quiet must keep stderr clean");

    let st = Command::new(ksv())
        .args(["open"])
        .arg(&c)
        .arg("-o")
        .arg(&out)
        .args(["-p", "pass"])
        .output()
        .unwrap();
    assert!(st.status.success());
    assert_eq!(piped.stdout, std::fs::read(&out).unwrap());

    // The two ways of naming an output cannot be combined.
    let both = Command::new(ksv())
        .args(["open"])
        .arg(&c)
        .args(["-o", "x.bin", "--stdout", "-p", "pass"])
        .output()
        .unwrap();
    assert_eq!(both.status.code(), Some(2));
}

/// A failed write must leave the previous file exactly as it was and no
/// temporary file behind: the output is either complete or untouched.
#[cfg(unix)]
#[test]
fn cli_writes_outputs_atomically() {
    use std::os::unix::fs::PermissionsExt;

    let dir = scratch("atomic");
    let c = make_container(&dir, 4, 1);
    let plain = dir.join("secret.db");

    let out = dir.join("atom.bin");
    let st = Command::new(ksv())
        .args(["open"])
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
    assert_eq!(std::fs::read(&out).unwrap(), std::fs::read(&plain).unwrap());
    assert!(
        !std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .any(|e| e.file_name().to_string_lossy().contains(".tmp-")),
        "a temporary file was left behind"
    );

    // A directory we cannot write into: the target keeps its old content.
    let sealed = dir.join("locked");
    std::fs::create_dir_all(&sealed).unwrap();
    let target = sealed.join("keep.bin");
    std::fs::write(&target, b"precious").unwrap();
    std::fs::set_permissions(&sealed, std::fs::Permissions::from_mode(0o555)).unwrap();
    let st = Command::new(ksv())
        .args(["open"])
        .arg(&c)
        .arg("-o")
        .arg(&target)
        .args(["-p", "pass", "--force"])
        .output()
        .unwrap();
    std::fs::set_permissions(&sealed, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(
        !st.status.success(),
        "writing into a read-only directory must fail"
    );
    assert_eq!(std::fs::read(&target).unwrap(), b"precious");
}

/// Paths people actually have: spaces, an emoji, a dash at the front, and one
/// long enough to be awkward on Windows.
#[test]
fn odd_file_names_survive_a_round_trip() {
    let dir = scratch("names");
    let plain = dir.join("secret.db");
    std::fs::write(&plain, b"named payload").unwrap();

    for name in [
        "файл с пробелами.txt",
        "выход 🔐.txt",
        &"x".repeat(120),
        "-leading-dash.txt",
    ] {
        let input = dir.join(name);
        std::fs::write(&input, b"named payload").unwrap();
        let container = dir.join(format!("{name}.ksv"));
        let restored = dir.join(format!("{name}.back"));

        let st = Command::new(ksv())
            .arg("seal")
            .arg(&input)
            .arg("-o")
            .arg(&container)
            .args(["-p", "pass", "--fast-kdf"])
            .output()
            .unwrap();
        assert!(
            st.status.success(),
            "{name}: {}",
            String::from_utf8_lossy(&st.stderr)
        );

        let st = Command::new(ksv())
            .arg("open")
            .arg(&container)
            .arg("-o")
            .arg(&restored)
            .args(["-p", "pass"])
            .output()
            .unwrap();
        assert!(
            st.status.success(),
            "{name}: {}",
            String::from_utf8_lossy(&st.stderr)
        );
        assert_eq!(
            std::fs::read(&restored).unwrap(),
            b"named payload",
            "{name}"
        );
    }
}

/// Repairing an already repaired container must change nothing: a second run
/// that shuffled the bytes would mean the first one was not canonical.
#[test]
fn repair_is_idempotent() {
    let c = seal(&payload(20_000), b"pw", &opts(4, 2)).unwrap();
    let damaged = shred(&c, 2, 3);
    let once = repair(&damaged).expect("first repair");
    let twice = repair(&once).expect("second repair");
    assert_eq!(once, twice, "repair must be a fixed point");
    assert_eq!(open(&once, b"pw").unwrap(), payload(20_000));
}

/// `inspect --quiet` prints nothing and only sets the exit code: the cron job
/// that checks a hundred containers does not want a hundred reports.
#[test]
fn cli_inspect_quiet_speaks_only_in_exit_codes() {
    let dir = scratch("inspect-quiet");
    let c = make_container(&dir, 4, 2);

    let ok = Command::new(ksv())
        .args(["inspect"])
        .arg(&c)
        .arg("--quiet")
        .output()
        .unwrap();
    assert!(ok.status.success());
    assert!(ok.stdout.is_empty(), "--quiet printed: {:?}", ok.stdout);
    assert!(ok.stderr.is_empty());

    let lost = dir.join("lost.ksv");
    let st = Command::new(ksv())
        .args(["shred"])
        .arg(&c)
        .arg("-o")
        .arg(&lost)
        // 4 data + 2 parity: destroying three leaves four shards, which is not
        // enough to reconstruct — one more than the parity can repair.
        .args(["--count", "3"])
        .output()
        .unwrap();
    assert!(st.status.success());
    let gone = Command::new(ksv())
        .args(["inspect"])
        .arg(&lost)
        .arg("--quiet")
        .output()
        .unwrap();
    assert_eq!(gone.status.code(), Some(4));
    assert!(gone.stdout.is_empty());
}

/// `--dry-run` must be a promise, not a hint: nothing appears, and the exit
/// code still says whether the work would have succeeded.
#[test]
fn cli_dry_run_writes_nothing() {
    let dir = scratch("dry");
    let c = make_container(&dir, 4, 2);
    let target = dir.join("never.ksv");

    for (args, name) in [
        (vec!["shred".to_string()], "shred"),
        (vec!["repair".to_string()], "repair"),
    ] {
        let out = Command::new(ksv())
            .args(&args)
            .arg(&c)
            .arg("-o")
            .arg(&target)
            .arg("--dry-run")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{name}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            !target.exists(),
            "{name} created {target:?} despite --dry-run"
        );
        assert!(
            String::from_utf8_lossy(&out.stdout).contains("dry run"),
            "{name} did not say it was a dry run"
        );
    }

    let plain = dir.join("never.bin");
    let out = Command::new(ksv())
        .args(["open"])
        .arg(&c)
        .arg("-o")
        .arg(&plain)
        .args(["-p", "pass", "--dry-run"])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(!plain.exists(), "open --dry-run wrote the plaintext");
}

/// `ksv armor` / `ksv dearmor` move a container between bytes and paste-safe
/// text without touching the container itself.
#[test]
fn cli_armor_and_dearmor_round_trip() {
    let dir = scratch("armor-cmd");
    let c = make_container(&dir, 4, 1);
    let text = dir.join("paste.asc");
    let back = dir.join("back.ksv");

    let st = Command::new(ksv())
        .args(["armor"])
        .arg(&c)
        .arg("-o")
        .arg(&text)
        .output()
        .unwrap();
    assert!(
        st.status.success(),
        "{}",
        String::from_utf8_lossy(&st.stderr)
    );
    let body = std::fs::read_to_string(&text).unwrap();
    assert!(
        body.starts_with("-----BEGIN KSV MESSAGE-----"),
        "{body:.60}"
    );

    let st = Command::new(ksv())
        .args(["dearmor"])
        .arg(&text)
        .arg("-o")
        .arg(&back)
        .output()
        .unwrap();
    assert!(
        st.status.success(),
        "{}",
        String::from_utf8_lossy(&st.stderr)
    );
    assert_eq!(std::fs::read(&back).unwrap(), std::fs::read(&c).unwrap());

    // A container that is not armoured is a usage error, not a crash.
    let st = Command::new(ksv())
        .args(["dearmor"])
        .arg(&c)
        .arg("-o")
        .arg(dir.join("nope.ksv"))
        .output()
        .unwrap();
    assert_eq!(st.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&st.stderr).contains("not armoured"));
}

/// The progress line goes to stderr and never to stdout: a script reading the
/// report must not receive carriage returns.
#[test]
fn cli_progress_stays_on_stderr() {
    let dir = scratch("progress");
    let input = dir.join("payload.bin");
    std::fs::write(&input, payload(300_000)).unwrap();
    let out = dir.join("payload.ksv");

    let st = Command::new(ksv())
        .arg("seal")
        .arg(&input)
        .arg("-o")
        .arg(&out)
        .args(["-p", "pass", "--fast-kdf", "--progress"])
        .output()
        .unwrap();
    assert!(
        st.status.success(),
        "{}",
        String::from_utf8_lossy(&st.stderr)
    );
    let err = String::from_utf8_lossy(&st.stderr);
    assert!(err.contains('\r'), "no progress was drawn: {err:?}");
    assert!(
        err.contains("coding shards") || err.contains("encrypting"),
        "{err:?}"
    );
    assert!(
        !String::from_utf8_lossy(&st.stdout).contains('\r'),
        "progress leaked into stdout"
    );

    // `--quiet` wins: no progress at all.
    let quiet = Command::new(ksv())
        .arg("seal")
        .arg(&input)
        .arg("-o")
        .arg(dir.join("q.ksv"))
        .args(["-p", "pass", "--fast-kdf", "--progress", "--quiet"])
        .output()
        .unwrap();
    assert!(quiet.status.success());
    assert!(quiet.stderr.is_empty(), "{:?}", quiet.stderr);
}

/// KSV2 end to end through the CLI: seal, inspect, open, compare.
#[test]
fn cli_ksv2_round_trip() {
    let dir = scratch("ksv2");
    let input = dir.join("payload.bin");
    let data: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
    std::fs::write(&input, &data).unwrap();
    let container = dir.join("payload.ksv2");
    let out = dir.join("payload.out");

    let st = Command::new(ksv())
        .arg("seal")
        .arg(&input)
        .arg("-o")
        .arg(&container)
        .args(["-p", "pass", "--fast-kdf", "--ksv2", "--force"])
        .output()
        .unwrap();
    assert!(
        st.status.success(),
        "{}",
        String::from_utf8_lossy(&st.stderr)
    );
    assert_eq!(
        &std::fs::read(&container).unwrap()[..8],
        b"\x89KSV2\r\n\x1a"
    );

    let st = Command::new(ksv())
        .arg("inspect")
        .arg(&container)
        .output()
        .unwrap();
    assert!(st.status.success());
    let text = String::from_utf8_lossy(&st.stdout);
    assert!(text.contains("KSV2"), "{text}");
    assert!(text.contains("key mode     password"), "{text}");

    let st = Command::new(ksv())
        .arg("open")
        .arg(&container)
        .arg("-o")
        .arg(&out)
        .args(["-p", "pass", "--force"])
        .output()
        .unwrap();
    assert!(
        st.status.success(),
        "{}",
        String::from_utf8_lossy(&st.stderr)
    );
    assert_eq!(std::fs::read(&out).unwrap(), data);
}

/// A KSV2 container with a wrong password is exit code 3, not a parse error:
/// the commitment is checked before anything else is believed.
#[test]
fn cli_ksv2_wrong_password_is_exit_three() {
    let dir = scratch("ksv2-pw");
    let input = dir.join("data.bin");
    std::fs::write(&input, b"hello world").unwrap();
    let container = dir.join("data.ksv2");
    let st = Command::new(ksv())
        .arg("seal")
        .arg(&input)
        .arg("-o")
        .arg(&container)
        .args(["-p", "right", "--fast-kdf", "--ksv2", "--force"])
        .output()
        .unwrap();
    assert!(st.status.success());

    let st = Command::new(ksv())
        .arg("open")
        .arg(&container)
        .arg("-o")
        .arg(dir.join("nope.bin"))
        .args(["-p", "wrong", "--force"])
        .output()
        .unwrap();
    assert_eq!(st.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&st.stderr).contains("wrong password"));
}

/// A KSV2 container survives losing its parity shards and refuses to open when
/// too many are gone — the property the whole format exists for.
#[test]
fn cli_ksv2_survives_shard_loss() {
    let dir = scratch("ksv2-loss");
    let input = dir.join("data.bin");
    let data: Vec<u8> = (0..120_000u32).map(|i| (i % 253) as u8).collect();
    std::fs::write(&input, &data).unwrap();
    let container = dir.join("c.ksv2");
    let st = Command::new(ksv())
        .arg("seal")
        .arg(&input)
        .arg("-o")
        .arg(&container)
        .args([
            "-p",
            "pass",
            "--fast-kdf",
            "--ksv2",
            "--k",
            "4",
            "--parity",
            "2",
            "--force",
        ])
        .output()
        .unwrap();
    assert!(
        st.status.success(),
        "{}",
        String::from_utf8_lossy(&st.stderr)
    );

    let mut bytes = std::fs::read(&container).unwrap();
    // Block size: 8 + n x (128 + shard_len + 16) is in the first marker.
    let n = u16::from_le_bytes([bytes[8 + 26], bytes[8 + 27]]) as usize;
    let shard_len =
        u32::from_le_bytes([bytes[8 + 32], bytes[8 + 33], bytes[8 + 34], bytes[8 + 35]]) as usize;
    let chunk_log2 = bytes[8 + 30];
    let chunk = 1usize << chunk_log2;
    let stripes = shard_len / chunk;
    let block = 128 + shard_len + 16 + stripes * 4;
    assert_eq!(bytes.len(), 8 + block * n);

    // Kill two parity shards: still openable.
    let mut two_lost = bytes.clone();
    for i in [4usize, 5usize] {
        let start = 8 + block * i;
        two_lost[start..start + 128].fill(0);
    }
    let lost_path = dir.join("two.ksv2");
    std::fs::write(&lost_path, &two_lost).unwrap();
    let out = dir.join("two.out");
    let st = Command::new(ksv())
        .arg("open")
        .arg(&lost_path)
        .arg("-o")
        .arg(&out)
        .args(["-p", "pass", "--force"])
        .output()
        .unwrap();
    assert!(
        st.status.success(),
        "{}",
        String::from_utf8_lossy(&st.stderr)
    );
    assert_eq!(std::fs::read(&out).unwrap(), data);

    // Kill three of six: the data is gone, and the exit code says so.
    for i in [3usize, 4usize, 5usize] {
        let start = 8 + block * i;
        bytes[start..start + 128].fill(0);
    }
    let gone = dir.join("gone.ksv2");
    std::fs::write(&gone, &bytes).unwrap();
    let st = Command::new(ksv())
        .arg("open")
        .arg(&gone)
        .arg("-o")
        .arg(dir.join("gone.out"))
        .args(["-p", "pass", "--force"])
        .output()
        .unwrap();
    assert_eq!(st.status.code(), Some(4));
}

/// The whole point of recipient mode: the file is sealed to a public key, and
/// the matching secret key opens it — no password in the room at all.
#[test]
fn cli_ksv2_recipients() {
    let dir = scratch("ksv2-recipient");
    let alice = dir.join("alice.key");
    let bob = dir.join("bob.key");
    for k in [&alice, &bob] {
        let st = Command::new(ksv())
            .args(["keygen", "-o"])
            .arg(k)
            .output()
            .unwrap();
        assert!(
            st.status.success(),
            "{}",
            String::from_utf8_lossy(&st.stderr)
        );
        assert!(std::path::Path::new(&format!("{}.pub", k.display())).exists());
    }

    let input = dir.join("note.bin");
    let data: Vec<u8> = (0..70_000u32).map(|i| (i % 247) as u8).collect();
    std::fs::write(&input, &data).unwrap();
    let container = dir.join("note.ksv2");

    let st = Command::new(ksv())
        .arg("seal")
        .arg(&input)
        .arg("-o")
        .arg(&container)
        .args([
            "--ksv2",
            "--force",
            "--to",
            &format!("{}.pub", alice.display()),
        ])
        .arg("--to")
        .arg(format!("{}.pub", bob.display()))
        .output()
        .unwrap();
    assert!(
        st.status.success(),
        "{}",
        String::from_utf8_lossy(&st.stderr)
    );

    for (key, who) in [(&alice, "alice"), (&bob, "bob")] {
        let out = dir.join(format!("{who}.bin"));
        let st = Command::new(ksv())
            .arg("open")
            .arg(&container)
            .arg("-o")
            .arg(&out)
            .args(["--key"])
            .arg(key)
            .arg("--force")
            .output()
            .unwrap();
        assert!(
            st.status.success(),
            "{who}: {}",
            String::from_utf8_lossy(&st.stderr)
        );
        assert_eq!(std::fs::read(&out).unwrap(), data);
    }

    // A stranger's key is exit 3 with a sentence, not a panic.
    let stranger = dir.join("stranger.key");
    assert!(Command::new(ksv())
        .args(["keygen", "-o"])
        .arg(&stranger)
        .output()
        .unwrap()
        .status
        .success());
    let st = Command::new(ksv())
        .arg("open")
        .arg(&container)
        .arg("-o")
        .arg(dir.join("no.bin"))
        .arg("--key")
        .arg(&stranger)
        .arg("--force")
        .output()
        .unwrap();
    assert_eq!(st.status.code(), Some(3));
}

/// `shred` then `repair` then `open`: the loop a person runs to prove their own
/// backups work before they need them.
#[test]
fn cli_ksv2_shred_repair_open() {
    let dir = scratch("ksv2-shred");
    let input = dir.join("data.bin");
    let data: Vec<u8> = (0..250_000u32).map(|i| (i % 251) as u8).collect();
    std::fs::write(&input, &data).unwrap();
    let container = dir.join("c.ksv2");
    let st = Command::new(ksv())
        .arg("seal")
        .arg(&input)
        .arg("-o")
        .arg(&container)
        .args(["-p", "pass", "--fast-kdf", "--ksv2", "--force"])
        .output()
        .unwrap();
    assert!(st.status.success());

    let st = Command::new(ksv())
        .arg("verify")
        .arg(&container)
        .args(["-p", "pass"])
        .output()
        .unwrap();
    assert!(
        st.status.success(),
        "{}",
        String::from_utf8_lossy(&st.stderr)
    );
    assert!(String::from_utf8_lossy(&st.stdout).contains("KSV2"));

    let damaged = dir.join("damaged.ksv2");
    let st = Command::new(ksv())
        .arg("shred")
        .arg(&container)
        .arg("-o")
        .arg(&damaged)
        .args(["--count", "2", "--seed", "9", "--force"])
        .output()
        .unwrap();
    assert!(
        st.status.success(),
        "{}",
        String::from_utf8_lossy(&st.stderr)
    );

    let healed = dir.join("healed.ksv2");
    let st = Command::new(ksv())
        .arg("repair")
        .arg(&damaged)
        .arg("-o")
        .arg(&healed)
        .arg("--force")
        .output()
        .unwrap();
    assert!(
        st.status.success(),
        "{}",
        String::from_utf8_lossy(&st.stderr)
    );

    let out = dir.join("out.bin");
    let st = Command::new(ksv())
        .arg("open")
        .arg(&healed)
        .arg("-o")
        .arg(&out)
        .args(["-p", "pass", "--force"])
        .output()
        .unwrap();
    assert!(
        st.status.success(),
        "{}",
        String::from_utf8_lossy(&st.stderr)
    );
    assert_eq!(std::fs::read(&out).unwrap(), data);
}

/// `ksv pubkey` recovers the public half from the secret file: losing the .pub
/// is an inconvenience, not a new key.
#[test]
fn cli_pubkey_matches_the_generated_file() {
    let dir = scratch("pubkey");
    let key = dir.join("me.key");
    let st = Command::new(ksv())
        .args(["keygen", "-o"])
        .arg(&key)
        .output()
        .unwrap();
    assert!(st.status.success());

    let st = Command::new(ksv())
        .args(["pubkey"])
        .arg(&key)
        .arg("--quiet")
        .output()
        .unwrap();
    assert!(
        st.status.success(),
        "{}",
        String::from_utf8_lossy(&st.stderr)
    );
    let printed = String::from_utf8(st.stdout).unwrap().trim().to_string();
    let stored = std::fs::read_to_string(format!("{}.pub", key.display())).unwrap();
    assert_eq!(printed, stored.trim());
    assert!(
        printed.starts_with("ksvpub2"),
        "0.2.0 keys are X-Wing-shaped: {printed}"
    );
}

/// Regression: KSV2's default KDF is 256 MiB, but the reader checked it against
/// KSV1's frozen 64 MiB ceiling — so `seal --ksv2 -p …`, the most ordinary
/// thing the format does, was refused by its own reader. Nothing in the suite
/// noticed, because every other KSV2 test passed `--fast-kdf`.
#[test]
fn cli_ksv2_password_default_kdf() {
    let dir = scratch("ksv2-default-kdf");
    let input = dir.join("note.bin");
    let data: Vec<u8> = (0..40_000u32).map(|i| (i % 241) as u8).collect();
    std::fs::write(&input, &data).unwrap();
    let container = dir.join("note.ksv2");

    let st = Command::new(ksv())
        .arg("seal")
        .arg(&input)
        .arg("-o")
        .arg(&container)
        // No --fast-kdf on purpose: the default cost is the thing under test.
        .args(["-p", "harbour lantern velvet sparrow", "--ksv2", "--force"])
        .output()
        .unwrap();
    assert!(
        st.status.success(),
        "sealing with the default cost failed: {}",
        String::from_utf8_lossy(&st.stderr)
    );

    // The marker must record the stronger cost, and the reader must accept it.
    let bytes = std::fs::read(&container).unwrap();
    let m_cost = u32::from_le_bytes([bytes[8 + 44], bytes[8 + 45], bytes[8 + 46], bytes[8 + 47]]);
    assert!(
        m_cost >= 262_144,
        "KDF memory was {m_cost} KiB, not KSV2's default"
    );

    let out = dir.join("out.bin");
    let st = Command::new(ksv())
        .arg("open")
        .arg(&container)
        .arg("-o")
        .arg(&out)
        .args(["-p", "harbour lantern velvet sparrow", "--force"])
        .output()
        .unwrap();
    assert!(
        st.status.success(),
        "{}",
        String::from_utf8_lossy(&st.stderr)
    );
    assert_eq!(std::fs::read(&out).unwrap(), data);
}

// ------------------------------------------------------------------- passwd

fn run(args: &[&str]) -> std::process::Output {
    Command::new(ksv()).args(args).output().unwrap()
}

fn run_ksv2_json_inspect(path: &std::path::Path, deep: bool) -> String {
    let mut args = vec!["inspect", path.to_str().unwrap(), "--json"];
    if deep {
        args.push("--deep");
    }
    let out = run(&args);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).to_string()
}

fn json_field(json: &str, key: &str) -> String {
    let needle = format!("\"{key}\":");
    let start = json.find(&needle).expect("field missing") + needle.len();
    let rest = &json[start..];
    let end = rest.find([',', '}']).expect("field never ends");
    rest[..end].trim_matches('"').to_string()
}

/// The one thing `passwd` promises: the new password opens the file and the old
/// one does not. Both halves are checked, because only the second one makes the
/// change worth anything.
#[test]
fn cli_passwd_replaces_the_password() {
    let dir = scratch("passwd-v1");
    let c = make_container(&dir, 4, 2);

    let st = run(&[
        "passwd",
        c.to_str().unwrap(),
        "-p",
        "pass",
        "--new-password",
        "harbour lantern velvet sparrow",
        "--quiet",
    ]);
    assert!(
        st.status.success(),
        "{}",
        String::from_utf8_lossy(&st.stderr)
    );

    let good = run(&[
        "open",
        c.to_str().unwrap(),
        "--stdout",
        "-p",
        "harbour lantern velvet sparrow",
    ]);
    assert!(good.status.success(), "new password was refused");

    let stale = run(&["open", c.to_str().unwrap(), "--stdout", "-p", "pass"]);
    assert_eq!(stale.status.code(), Some(3), "the old password still works");
}

#[test]
fn cli_passwd_reads_the_new_password_from_stdin() {
    let dir = scratch("passwd-stdin");
    let c = make_container(&dir, 4, 2);

    let mut child = Command::new(ksv())
        .args(["passwd", c.to_str().unwrap()])
        .args(["-p", "pass", "--new-password", "-", "--quiet"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(b"quiet harbour lantern\n")
        .unwrap();
    let st = child.wait_with_output().unwrap();
    assert!(
        st.status.success(),
        "{}",
        String::from_utf8_lossy(&st.stderr)
    );

    let good = run(&[
        "open",
        c.to_str().unwrap(),
        "--stdout",
        "-p",
        "quiet harbour lantern",
    ]);
    assert!(good.status.success(), "the stdin password was refused");
}

/// A KSV2 container keeps its shape: same shard count, same chunk size, same KDF
/// cost. Silently weakening the KDF while "only" changing a password would be a
/// quiet downgrade.
#[test]
fn cli_passwd_on_ksv2_keeps_geometry() {
    let dir = scratch("passwd-ksv2");
    let plain = dir.join("secret.db");
    std::fs::write(&plain, payload(70_000)).unwrap();
    let c = dir.join("v.ksv2");
    let st = run(&[
        "seal",
        plain.to_str().unwrap(),
        "-o",
        c.to_str().unwrap(),
        "-p",
        "pass",
        "--fast-kdf",
        "--ksv2",
        "--k",
        "4",
        "--parity",
        "2",
        "--chunk",
        "65536",
    ]);
    assert!(
        st.status.success(),
        "{}",
        String::from_utf8_lossy(&st.stderr)
    );
    let before = run_ksv2_json_inspect(&c, false);

    let st = run(&[
        "passwd",
        c.to_str().unwrap(),
        "-p",
        "pass",
        "--new-password",
        "harbour lantern velvet sparrow",
        "--quiet",
    ]);
    assert!(
        st.status.success(),
        "{}",
        String::from_utf8_lossy(&st.stderr)
    );

    let after = run_ksv2_json_inspect(&c, true);
    for key in ["k", "n", "chunk", "argon2_m", "argon2_t", "argon2_p"] {
        assert_eq!(
            json_field(&before, key),
            json_field(&after, key),
            "{key} changed behind the user's back"
        );
    }
    assert_eq!(
        json_field(&after, "readable"),
        json_field(&after, "n"),
        "the re-keyed container is not fully readable"
    );

    let out = dir.join("out.bin");
    let good = run(&[
        "open",
        c.to_str().unwrap(),
        "-o",
        out.to_str().unwrap(),
        "-p",
        "harbour lantern velvet sparrow",
        "--quiet",
    ]);
    assert!(
        good.status.success(),
        "{}",
        String::from_utf8_lossy(&good.stderr)
    );
    assert_eq!(std::fs::read(&out).unwrap(), payload(70_000));
}

/// Re-keying a damaged container repairs it as a side effect: the decryptor
/// rebuilds the missing shards through parity and the sealer writes a fresh
/// container. Worth stating as a test, since it is the cheapest way to heal a
/// file that is still readable.
#[test]
fn cli_passwd_heals_a_damaged_ksv2_container() {
    let dir = scratch("passwd-heal");
    let plain = dir.join("secret.db");
    // 200 KiB over 4 KiB chunks: every shard holds real ciphertext in every
    // stripe, so zeroing a shard really does destroy it (a padding shard would
    // already be zeros and shredding it would change nothing).
    std::fs::write(&plain, payload(200_000)).unwrap();
    let c = dir.join("v.ksv2");
    assert!(run(&[
        "seal",
        plain.to_str().unwrap(),
        "-o",
        c.to_str().unwrap(),
        "-p",
        "pass",
        "--fast-kdf",
        "--ksv2",
        "--k",
        "4",
        "--parity",
        "2",
        "--chunk",
        "4096",
    ])
    .status
    .success());
    let broken = dir.join("broken.ksv2");
    assert!(run(&[
        "shred",
        c.to_str().unwrap(),
        "-o",
        broken.to_str().unwrap(),
        "--count",
        "2",
        "--seed",
        "5",
    ])
    .status
    .success());

    let damaged = run_ksv2_json_inspect(&broken, true);
    assert_eq!(json_field(&damaged, "readable"), "4", "shred did nothing");

    let st = run(&[
        "passwd",
        broken.to_str().unwrap(),
        "-p",
        "pass",
        "--new-password",
        "harbour lantern velvet sparrow",
        "--quiet",
    ]);
    assert!(
        st.status.success(),
        "{}",
        String::from_utf8_lossy(&st.stderr)
    );
    let healed = run_ksv2_json_inspect(&broken, true);
    assert_eq!(
        json_field(&healed, "readable"),
        "6",
        "the re-keyed container was not rebuilt from parity"
    );
}

/// `passwd` is about passwords. A container sealed to recipients has none, and
/// saying so beats quietly re-sealing it to nobody.
#[test]
fn cli_passwd_refuses_what_it_cannot_re_key() {
    let dir = scratch("passwd-refuse");
    let key = dir.join("alice.key");
    assert!(run(&["keygen", "-o", key.to_str().unwrap()])
        .status
        .success());
    let pubkey = run(&["pubkey", key.to_str().unwrap(), "--quiet"]);
    let pubfile = dir.join("alice.pub");
    std::fs::write(&pubfile, &pubkey.stdout).unwrap();

    let plain = dir.join("secret.db");
    std::fs::write(&plain, b"recipient mode").unwrap();
    let c = dir.join("r.ksv2");
    assert!(run(&[
        "seal",
        plain.to_str().unwrap(),
        "-o",
        c.to_str().unwrap(),
        "--ksv2",
        "--to",
        pubfile.to_str().unwrap(),
        "--fast-kdf",
    ])
    .status
    .success());

    let st = run(&[
        "passwd",
        c.to_str().unwrap(),
        "-p",
        "pass",
        "--new-password",
        "harbour lantern velvet sparrow",
    ]);
    assert_eq!(st.status.code(), Some(2), "should be a usage error");
    let message = String::from_utf8_lossy(&st.stderr);
    assert!(
        message.contains("recipients"),
        "the reason should name the actual problem: {message}"
    );

    // Armour is a transport concern; re-key it after dearmour, not during.
    let asc = dir.join("c.asc");
    assert!(
        run(&["armor", c.to_str().unwrap(), "-o", asc.to_str().unwrap()])
            .status
            .success()
    );
    let st = run(&[
        "passwd",
        asc.to_str().unwrap(),
        "-p",
        "pass",
        "--new-password",
        "harbour lantern velvet sparrow",
    ]);
    assert_eq!(
        st.status.code(),
        Some(2),
        "armour should be refused politely"
    );
}

/// Too few shards is exit 4 everywhere else; `passwd` must not invent a code of
/// its own, and it must not leave a broken file behind either.
#[test]
fn cli_passwd_reports_lost_data_as_exit_4() {
    let dir = scratch("passwd-lost");
    let c = make_container(&dir, 4, 1);
    let lost = dir.join("lost.ksv");
    assert!(run(&[
        "shred",
        c.to_str().unwrap(),
        "-o",
        lost.to_str().unwrap(),
        "--count",
        "2",
    ])
    .status
    .success());

    let target = dir.join("never.bin");
    let st = run(&[
        "passwd",
        lost.to_str().unwrap(),
        "-o",
        target.to_str().unwrap(),
        "-p",
        "pass",
        "--new-password",
        "harbour lantern velvet sparrow",
    ]);
    assert_eq!(
        st.status.code(),
        Some(4),
        "{}",
        String::from_utf8_lossy(&st.stderr)
    );
    assert!(!target.exists(), "a failed passwd wrote a file anyway");
}

// ------------------------------------------------- findings from the review

/// A wrong password used to leave an empty file where the plaintext should have
/// been, which looks like a successful decryption of nothing. Nothing is written
/// unless the authentication tag checked out.
#[test]
fn cli_open_leaves_no_file_behind_on_a_wrong_password() {
    let dir = scratch("no-empty");
    let plain = dir.join("secret.db");
    std::fs::write(&plain, payload(40_000)).unwrap();
    let c = dir.join("v.ksv2");
    assert!(run(&[
        "seal",
        plain.to_str().unwrap(),
        "-o",
        c.to_str().unwrap(),
        "-p",
        "pass",
        "--fast-kdf",
        "--ksv2",
    ])
    .status
    .success());

    let fresh = dir.join("fresh.bin");
    let st = run(&[
        "open",
        c.to_str().unwrap(),
        "-o",
        fresh.to_str().unwrap(),
        "-p",
        "not the password",
    ]);
    assert_eq!(st.status.code(), Some(3));
    assert!(!fresh.exists(), "a failed open left an empty file");

    // And with --force over an existing file, the existing bytes survive: the
    // write goes to a temporary file that is only renamed on success.
    let victim = dir.join("victim.txt");
    std::fs::write(&victim, b"keep me").unwrap();
    let st = run(&[
        "open",
        c.to_str().unwrap(),
        "-o",
        victim.to_str().unwrap(),
        "-p",
        "not the password",
        "--force",
    ]);
    assert_eq!(st.status.code(), Some(3));
    assert_eq!(std::fs::read(&victim).unwrap(), b"keep me");
}

/// `inspect` used to call a shredded shard "present" because its marker was
/// still there. The default stays cheap and says what it measured; `--deep`
/// reads the payloads and tells the truth.
#[test]
fn cli_inspect_deep_measures_the_payloads() {
    let dir = scratch("deep");
    let plain = dir.join("secret.db");
    std::fs::write(&plain, payload(200_000)).unwrap();
    let c = dir.join("v.ksv2");
    assert!(run(&[
        "seal",
        plain.to_str().unwrap(),
        "-o",
        c.to_str().unwrap(),
        "-p",
        "pass",
        "--fast-kdf",
        "--ksv2",
        "--k",
        "4",
        "--parity",
        "2",
        "--chunk",
        "4096",
    ])
    .status
    .success());
    let broken = dir.join("broken.ksv2");
    assert!(run(&[
        "shred",
        c.to_str().unwrap(),
        "-o",
        broken.to_str().unwrap(),
        "--count",
        "2",
        "--seed",
        "5",
    ])
    .status
    .success());

    let cheap = run_ksv2_json_inspect(&broken, false);
    assert_eq!(
        json_field(&cheap, "present"),
        "6",
        "markers are still there"
    );
    assert_eq!(
        json_field(&cheap, "readable"),
        "null",
        "cheap inspect guessed"
    );

    let deep = run_ksv2_json_inspect(&broken, true);
    assert_eq!(json_field(&deep, "readable"), "4", "two shards are gone");
}

// ------------------------------------------------------------------ scrub

/// `scrub` is the cron-able half of the recovery story, so its contract is the
/// exit code: 0 all good, 5 damaged but recoverable, 4 lost.
#[test]
fn cli_scrub_grades_containers_by_exit_code() {
    let dir = scratch("scrub-codes");
    let c = make_container(&dir, 4, 2);

    let clean = run(&["scrub", c.to_str().unwrap()]);
    assert_eq!(clean.status.code(), Some(0), "a clean container is exit 0");
    let text = String::from_utf8_lossy(&clean.stdout);
    assert!(text.contains("6/6 shards readable"), "{text}");

    let one_gone = dir.join("one-gone.ksv");
    assert!(run(&[
        "shred",
        c.to_str().unwrap(),
        "-o",
        one_gone.to_str().unwrap(),
        "--count",
        "1",
        "--seed",
        "3",
    ])
    .status
    .success());
    let degraded = run(&["scrub", one_gone.to_str().unwrap()]);
    assert_eq!(
        degraded.status.code(),
        Some(5),
        "damage that still opens is exit 5"
    );
    assert!(String::from_utf8_lossy(&degraded.stdout).contains("degraded"));

    let three_gone = dir.join("three-gone.ksv");
    assert!(run(&[
        "shred",
        c.to_str().unwrap(),
        "-o",
        three_gone.to_str().unwrap(),
        "--count",
        "3",
        "--seed",
        "4",
    ])
    .status
    .success());
    let lost = run(&["scrub", three_gone.to_str().unwrap()]);
    assert_eq!(lost.status.code(), Some(4), "past k shards is data loss");

    // The worst news in the directory wins, whatever order the files come in.
    let mut ours = vec![c.to_str().unwrap().to_string()];
    ours.push(one_gone.to_str().unwrap().to_string());
    let mut args = vec!["scrub".to_string()];
    args.extend(ours);
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let both = run(&refs);
    assert_eq!(both.status.code(), Some(5));
}

/// A restore test is the only thing that proves the shards still decrypt, and it
/// has to distinguish "wrong secret" from "wrong kind of secret": calling a
/// password container failed because you passed a key sends you hunting for a
/// key you never needed.
#[test]
fn cli_scrub_restore_test_reports_what_it_actually_did() {
    let dir = scratch("scrub-restore");
    let c = make_container(&dir, 4, 2);
    let pw_file = dir.join("pw.txt");
    std::fs::write(&pw_file, "pass\n").unwrap();

    let ok = run(&[
        "scrub",
        c.to_str().unwrap(),
        "--password-file",
        pw_file.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(ok.status.code(), Some(0));
    let json = String::from_utf8_lossy(&ok.stdout);
    assert!(json.contains("\"restore\":\"ok\""), "{json}");
    assert!(json.contains("\"summary\":true"), "{json}");
    assert_eq!(json_field(&json, "summary"), "true");
    assert_eq!(json_field(&json, "ok"), "1");

    let wrong = dir.join("wrong.txt");
    std::fs::write(&wrong, "not-the-password\n").unwrap();
    let bad = run(&[
        "scrub",
        c.to_str().unwrap(),
        "--password-file",
        wrong.to_str().unwrap(),
    ]);
    assert_eq!(bad.status.code(), Some(1), "a failed restore is exit 1");
    assert!(String::from_utf8_lossy(&bad.stdout).contains("restore test: failed"));

    // A recipient key against a password container: not a failure, a question
    // that was not asked.
    let key = dir.join("k.key");
    assert!(run(&["keygen", "-o", key.to_str().unwrap(), "--quiet"])
        .status
        .success());
    let skipped = run(&["scrub", c.to_str().unwrap(), "--key", key.to_str().unwrap()]);
    assert_eq!(skipped.status.code(), Some(0));
    let text = String::from_utf8_lossy(&skipped.stdout);
    assert!(text.contains("restore test: skipped"), "{text}");
    assert!(text.contains("KSV1 has no recipient slots"), "{text}");
}

/// `--repair-dir` is what makes the warning actionable: the repaired copy has to
/// open, which is the only proof that the rebuild was real.
#[test]
fn cli_scrub_repairs_into_a_directory() {
    let dir = scratch("scrub-repair");
    let c = make_container(&dir, 4, 2);
    let broken = dir.join("broken.ksv");
    assert!(run(&[
        "shred",
        c.to_str().unwrap(),
        "-o",
        broken.to_str().unwrap(),
        "--count",
        "2",
        "--seed",
        "8",
    ])
    .status
    .success());

    let fixed_dir = dir.join("fixed");
    let st = run(&[
        "scrub",
        broken.to_str().unwrap(),
        "--repair-dir",
        fixed_dir.to_str().unwrap(),
    ]);
    assert_eq!(st.status.code(), Some(5), "damage was reported");
    let fixed = fixed_dir.join("broken.ksv");
    assert!(fixed.exists(), "no healed copy was written");

    let out = dir.join("out.bin");
    let open = run(&[
        "open",
        fixed.to_str().unwrap(),
        "-o",
        out.to_str().unwrap(),
        "-p",
        "pass",
    ]);
    assert!(
        open.status.success(),
        "{}",
        String::from_utf8_lossy(&open.stderr)
    );
    assert_eq!(
        std::fs::read(&out).unwrap(),
        std::fs::read(dir.join("secret.db")).unwrap(),
        "the healed copy must open to the original plaintext"
    );
}

// ---------------------------------------------------------------- X-Wing

/// The recipient path end to end: keygen, seal to the public key, open with the
/// secret one. This is the path 0.2.0 changed the KEM under, so it is tested
/// through the CLI and not only in the unit tests.
#[test]
fn cli_x_wing_keys_seal_and_open() {
    let dir = scratch("xwing");
    let key = dir.join("ksv.key");
    assert!(run(&["keygen", "-o", key.to_str().unwrap(), "--quiet"])
        .status
        .success());
    let pub_path = dir.join("ksv.key.pub");
    let pub_line = std::fs::read_to_string(&pub_path).unwrap();
    assert!(
        pub_line.starts_with("ksvpub2"),
        "public key is not X-Wing-shaped: {pub_line}"
    );

    let plain = dir.join("secret.db");
    std::fs::write(&plain, payload(90_000)).unwrap();
    let c = dir.join("to-recipient.ksv2");
    let seal = run(&[
        "seal",
        plain.to_str().unwrap(),
        "-o",
        c.to_str().unwrap(),
        "--ksv2",
        "--fast-kdf",
        "--to",
        pub_path.to_str().unwrap(),
    ]);
    assert!(
        seal.status.success(),
        "{}",
        String::from_utf8_lossy(&seal.stderr)
    );

    let out = dir.join("out.bin");
    let open = run(&[
        "open",
        c.to_str().unwrap(),
        "-o",
        out.to_str().unwrap(),
        "--key",
        key.to_str().unwrap(),
    ]);
    assert!(
        open.status.success(),
        "{}",
        String::from_utf8_lossy(&open.stderr)
    );
    assert_eq!(std::fs::read(&out).unwrap(), payload(90_000));

    // A password is not a key: the slot must not open, and the exit code says so.
    let no_key = run(&[
        "open",
        c.to_str().unwrap(),
        "-o",
        out.to_str().unwrap(),
        "-p",
        "pass",
    ]);
    assert_eq!(no_key.status.code().map(|c| c == 3 || c == 1), Some(true));

    // `pubkey` must reproduce the same line and fingerprint from the secret file.
    let again = run(&["pubkey", key.to_str().unwrap(), "--quiet"]);
    assert_eq!(
        String::from_utf8_lossy(&again.stdout).trim(),
        pub_line.trim()
    );
}

/// Keys and containers from 0.1.x must be refused with an explanation, not
/// misread. A silent misread here would look like "the key does not fit".
#[test]
fn cli_names_pre_x_wing_keys_instead_of_misreading_them() {
    use base64::Engine as _;
    let dir = scratch("legacy-key");

    let mut secret_body = vec![1u8];
    secret_body.extend_from_slice(&[0x11; 32]);
    secret_body.extend_from_slice(&[0x22; 64]);
    let secret_text = format!(
        "-----BEGIN KSV SECRET KEY-----\n{}\n-----END KSV SECRET KEY-----\n",
        base64::engine::general_purpose::STANDARD.encode(&secret_body)
    );
    let secret_path = dir.join("old.key");
    std::fs::write(&secret_path, secret_text).unwrap();

    let plain = dir.join("secret.db");
    std::fs::write(&plain, payload(1000)).unwrap();
    let out = run(&["pubkey", secret_path.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("pre-X-Wing"), "stderr: {err}");
    assert!(err.contains("keygen"), "stderr: {err}");

    let mut pub_body = vec![1u8];
    pub_body.extend_from_slice(&[0x33; 32]);
    pub_body.extend_from_slice(&[0x44; 1184]);
    let pub_line = format!(
        "ksvpub1{}",
        base64::engine::general_purpose::STANDARD.encode(&pub_body)
    );
    let pub_path = dir.join("old.key.pub");
    std::fs::write(&pub_path, format!("{pub_line}\n")).unwrap();

    let seal = run(&[
        "seal",
        plain.to_str().unwrap(),
        "-o",
        dir.join("out.ksv2").to_str().unwrap(),
        "--ksv2",
        "--fast-kdf",
        "--to",
        pub_path.to_str().unwrap(),
    ]);
    assert_eq!(seal.status.code(), Some(1));
    let err = String::from_utf8_lossy(&seal.stderr);
    assert!(err.contains("pre-X-Wing"), "stderr: {err}");
}
