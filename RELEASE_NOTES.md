Second beta. **The container format is unchanged** — a file sealed with beta.1 opens with
beta.2 and the other way round. This release is about not losing data by accident, and about
being usable from a script.

## What changed

**`ksv self-update`, against a signed release.**

```bash
ksv self-update --check    # what is the newest release?
ksv self-update            # download and verify it, install nothing
ksv self-update --yes      # verify, then replace this binary
```

It is the only command in ksv that touches a network, and it never runs on its own: no timer,
no state file, no check in the background. The download goes through the system `curl`, so no
TLS stack is compiled in; the trust comes from an Ed25519 signature over `SHA256SUMS` checked
against a key compiled into the binary (`929cc6fd…24bc37`). A bad signature or a hash mismatch
installs nothing.

Every release now carries `SHA256SUMS.sig` and bare binaries next to the archives, and
`SECURITY.md` has the one `openssl` command that verifies a release without trusting ksv at
all. Want none of this in the binary? `cargo install keelspar --no-default-features` compiles
the update code out.

**Nothing is overwritten without `--force`.** Every command that writes a file now stops if
the output path is taken:

```
$ ksv seal secret.db -o report.txt -p 'pass'
error: report.txt already exists — pass --force to overwrite
```

A mistyped `-o` used to destroy whatever was at that path. For a tool whose whole promise is
that your data survives, that was the worst defect it had.

**Passwords no longer have to sit in shell history.**

```bash
pass show ksv | ksv open vault.ksv -o restored.db -p -
ksv seal docs.tar -o docs.ksv --password-file /run/secrets/ksv
```

**It can be scripted.** `ksv inspect --json` emits one line, and exit codes separate the
failure kinds:

| Exit | Meaning |
|---|---|
| `0` | success |
| `1` | I/O error, corrupt container, output file exists |
| `2` | bad usage |
| `3` | wrong password |
| `4` | not enough shards — the data is lost |

```bash
if ! ksv inspect backup.ksv --json | jq -e '.status == "openable"' > /dev/null; then
  echo "backup needs attention"
fi
```

**The declared minimum Rust version was wrong.** `rust-version` said 1.73 — wrong twice:
`Cargo.lock` uses lockfile format v4 (needs 1.78), and `zeroize 1.9` needs edition-2024 support
in Cargo (1.85). It is now **1.88**, verified by building and running the whole test suite on
1.88.0, which CI repeats on every push.

**A known advisory left the build.** `cargo audit` flagged `RUSTSEC-2026-0620` in
`curve25519-dalek` 4.1.4 (arithmetic bug in its AVX-512 backend). That backend never gets
compiled into these binaries — they are built on stable, and the crate is used only to verify
signatures, so the worst case was a valid signature read as invalid. It is fixed anyway rather
than waived: `ed25519-dalek` 3.0, `curve25519-dalek` 5.1.1, `sha2` 0.11, `cargo audit` clean.
The container format did not move, and files sealed with beta.1 still open with beta.2.

## What is in this release

| Platform | Archive |
|---|---|
| Linux x86_64 (static musl, any distro) | `ksv-0.1.0-beta.2-x86_64-unknown-linux-musl.tar.gz` |
| Linux aarch64 (static musl) | `ksv-0.1.0-beta.2-aarch64-unknown-linux-musl.tar.gz` |
| macOS Apple Silicon | `ksv-0.1.0-beta.2-aarch64-apple-darwin.tar.gz` |
| macOS Intel | `ksv-0.1.0-beta.2-x86_64-apple-darwin.tar.gz` |
| Windows x86_64 | `ksv-0.1.0-beta.2-x86_64-pc-windows-msvc.zip` |

Every archive contains the `ksv` binary, `LICENSE`, `NOTICE` and `THIRD-PARTY-NOTICES.md`.
`SHA256SUMS` covers all archives.

## Verify the download

```bash
sha256sum -c SHA256SUMS --ignore-missing
```

Take the hash printed by that command and open
`https://www.virustotal.com/gui/file/<hash>`. Release archives are submitted to VirusTotal by
the release workflow, so a report usually exists within a few minutes of publication. A
brand-new unsigned Rust binary occasionally trips one or two heuristic engines; what matters
is whether the report shows a consistent result across vendors, not whether the count is
exactly zero.

## Try it in one minute

```bash
tar xzf ksv-0.1.0-beta.2-x86_64-unknown-linux-musl.tar.gz
cd ksv-0.1.0-beta.2-x86_64-unknown-linux-musl

head -c 2000000 /dev/urandom > secret.db
./ksv seal secret.db -o vault.ksv -p 'pass' --k 8 --parity 3
./ksv shred vault.ksv -o damaged.ksv --count 3 --seed 7   # destroy 3 of 11 shards
./ksv inspect damaged.ksv --json                          # status: openable
./ksv open damaged.ksv -o restored.db -p 'pass'           # byte-identical
./ksv repair damaged.ksv -o healed.ksv                    # no password needed
```

## Hardening in this release

The container format is untouched, but the code paths around it were reviewed:

- **A forged marker no longer aborts the process.** Markers are CRC-protected bytes, not
  authenticated ones, so an attacker can claim any geometry. A claimed `n` above the
  Reed–Solomon limit used to reach an `assert!` inside the codec and kill the process. It is
  now rejected as `container is corrupt`, and a regression test forges exactly that file.
- **Length arithmetic from the marker is checked**, so a container claiming a 2^64-byte
  plaintext returns an error instead of overflowing a size computation.
- **Output files are created atomically** (`create_new`), not check-then-write, so a file or
  symlink appearing between the check and the write cannot be clobbered.
- **Output files are written `0600`** on Unix: plaintext from `open` is no longer readable by
  other users just because the umask was permissive.
- **The output is flushed with `fsync` before success is reported.**
- **The password is zeroized** after use, like the keys already were.

## Checking this release yourself

Three checks, none of which requires trusting the maintainer:

```bash
# 1. the checksum list is signed with a key whose public half is in the repository
openssl pkeyutl -verify -pubin -inkey signing-key.pub.pem -rawin \
  -in SHA256SUMS -sigfile SHA256SUMS.sig        # Signature Verified Successfully

# 2. GitHub recorded which workflow and commit produced these files
gh attestation verify ksv-0.1.0-beta.2-x86_64-unknown-linux-musl.tar.gz --repo keelspar/vault

# 3. the same compiler and the same source produce the same bytes
cargo +1.88.0 build --release --locked && sha256sum target/release/ksv
```

Key fingerprint: `929cc6fd784c9b09239eb3232bd9691a4d81e808b37f8501575e41380124bc37`.

The test suite grew from 25 to 49: 18 unit tests, 19 integration tests, 6 property tests over
GF(256) and Reed–Solomon, and 6 known-answer tests against a frozen container in
`tests/vectors/`. Fuzzing runs nightly — the marker target does roughly 12 million parses a
minute, and it found the marker-geometry issue that this release fixes.

## Known limitations

- **Not audited.** Never the only copy of data you cannot afford to lose.
- The whole file is read into memory; streaming for multi-gigabyte files lands in 0.2.
- All shards live in one container file; splitting them across disks is 0.2.
- No post-quantum key wrap yet — the marker reserves 44 bytes for ML-KEM.
- Decoding is the performance hotspot (O(k²) GF work per byte); 0.2 targets 300+ MB/s.
- Original plaintext length and shard geometry are visible without a password, by design.

## Checksums

See `SHA256SUMS` in this release. Every archive is reproducible from the source at this tag
with `cargo build --release --locked --target <target>`.

---

Apache-2.0. If this saved a file of yours, star the repository.
