Third beta. **The container format is unchanged** — KSV1 is KSV1, so a file sealed with beta.1
or beta.2 opens with beta.3 and the other way round.

This one is about the two things a recovery tool is actually asked for: *show me* (there is a
window now, and armoured text you can paste into a chat) and *tell me my backup is still good*
(`ksv verify`, which answers without writing anything). The rest is the console behaving like a
Unix tool, and four passes of looking for the ways it could lose a file.

## What changed

**A window.** `ksv-gui` is the same program with a UI: drag a file onto it, or type a message
and get paste-safe text back. Same `seal`/`open` underneath, same Argon2 parameters, same
container — a file sealed in the window opens with `ksv open`, and the other way round. It adds
no network code, no account and no settings file; the password is zeroized after use. Built for
Windows, macOS and x86_64 Linux; Linux on ARM has no window yet. Behind a cargo feature, so
`cargo install keelspar` still gives you the console binary alone.

**Armoured messages.** `ksv seal --armor` wraps the exact container bytes in
`-----BEGIN KSV MESSAGE-----`, base64-encoded, so a ciphertext survives being pasted into a
chat or an e-mail body. `ksv open` detects it. An armoured block is read only as a whole: a
paste that lost its `END` line is an error, not a shorter message.

**`ksv verify` — is this container still openable?** Decrypts in memory, checks the password,
reports the geometry, writes nothing:

```
$ ksv verify backup.ksv -p -
verified  backup.ksv  ok
  plaintext      4194304 bytes  (decrypted in memory, nothing written)
  shards         12/12 present
  key id         126445fdebc05b26
```

Exit `0` openable, `3` wrong password, `4` the data is lost. That is a monitoring check:

```bash
ksv verify nightly.ksv --password-file /run/secrets/ksv --quiet || alert "backup is gone"
```

**The console became a pipe citizen.** `open --stdout` writes the plaintext to stdout and the
summary to stderr; `--quiet` drops the summary; `--json` emits one object on one line for
`seal`, `open` and `verify`.

```bash
ksv open archive.ksv --stdout -p - < /run/secrets/ksv | tar -x -C /restore
```

**`ksv completion bash|zsh|fish|powershell`** prints a completion script (all four are compiled
into the binary), **`ksv export-icon`** writes the window icon as a PNG with a hand-written
encoder, and **`ksv --selftest`** seals, armours, opens and re-opens a damaged container in
memory — the one check that proves a binary *starts* on a given machine. CI now runs it against
the packaged binary on every platform.

**Outputs are written atomically.** Every file `ksv` writes goes to a sibling temporary file,
is flushed with `fsync`, and is renamed into place; the directory entry is flushed too. A kill,
a full disk or a power cut now leaves either the previous file or the complete new one — never
a truncated file that looks like a success.

## What is in this release

| Platform | Archive |
|---|---|
| Linux x86_64 (static musl, any distro) | `ksv-0.1.0-beta.3-x86_64-unknown-linux-musl.tar.gz` |
| Linux aarch64 (static musl) | `ksv-0.1.0-beta.3-aarch64-unknown-linux-musl.tar.gz` |
| macOS Apple Silicon | `ksv-0.1.0-beta.3-aarch64-apple-darwin.tar.gz` |
| macOS Intel | `ksv-0.1.0-beta.3-x86_64-apple-darwin.tar.gz` |
| Windows x86_64 | `ksv-0.1.0-beta.3-x86_64-pc-windows-msvc.zip` |

Every archive contains the `ksv` binary, `LICENSE`, `NOTICE` and `THIRD-PARTY-NOTICES.md`; on
everything but Windows it also carries a man page (`ksv.1`) and a desktop entry. The window is
attached separately as `ksv-gui-*`. `SHA256SUMS` covers all of it, and `SHA256SUMS.sig` is the
Ed25519 signature over those checksums.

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

Windows SmartScreen and macOS Gatekeeper will both complain that the publisher is unknown: the
release is signed with Ed25519 over the checksums, which `ksv` verifies, but it is not
code-signed for those operating systems. The FAQ explains what that means and what to check
instead.

## Try it in one minute

```bash
tar xzf ksv-0.1.0-beta.3-x86_64-unknown-linux-musl.tar.gz
cd ksv-0.1.0-beta.3-x86_64-unknown-linux-musl

./ksv --selftest                                          # does this binary work here?
head -c 2000000 /dev/urandom > secret.db
./ksv seal secret.db -o vault.ksv -p 'pass' --k 8 --parity 3
./ksv shred vault.ksv -o damaged.ksv --count 3 --seed 7   # destroy 3 of 11 shards
./ksv inspect damaged.ksv --json                          # status: openable
./ksv verify damaged.ksv -p 'pass'                        # openable? nothing written
./ksv open damaged.ksv --stdout -p 'pass' | sha256sum     # byte-identical, through a pipe
./ksv repair damaged.ksv -o healed.ksv                    # no password needed
```

## What four passes of bug hunting found

The format did not move, but the code around it was attacked: 300 argument combinations, 600
mutated containers, and a list of the ways a file gets lost. The ones that mattered:

- **`inspect` claimed a lost container was fine.** The report said `openable` for a container
  whose every shard was destroyed; it now says `lost` and exits `4`, the same code `open` gives.
- **`-o /dev/null` failed.** `chmod` returns EPERM and `fsync` EINVAL on a device; both are now
  applied to regular files only, so "check this container without leaving plaintext" works.
- **A KDF request from a hostile marker** is refused with an exact message instead of being run
  until memory runs out: `m` ≤ 65536 KiB, `t` ≤ 16, `p` ≤ 16.
- **Overwriting through a symlink** is refused; outputs are created with `create_new` and
  written `0600`.
- **The self-update version comparison** treated a build newer than the latest release as a
  downgrade. It now compares the way the tags are written: numbers first, then pre-release.

Two more were found in this pass and are worth naming because they were invisible: `verify`'s
JSON report had an empty `missing` field, and every output write was non-atomic.

## Checking this release yourself

Three checks, none of which requires trusting the maintainer. The first two are the ones that
prove the file; the third proves the source builds, and its hash matches only when built in the
same environment as the release (see `docs/Building-from-Source.md`):

```bash
# 1. the checksum list is signed with a key whose public half is in the repository
openssl pkeyutl -verify -pubin -inkey signing-key.pub.pem -rawin \
  -in SHA256SUMS -sigfile SHA256SUMS.sig        # Signature Verified Successfully

# 2. GitHub recorded which workflow and commit produced these files
gh attestation verify ksv-0.1.0-beta.3-x86_64-unknown-linux-musl.tar.gz --repo keelspar/vault

# 3. the source builds with the pinned compiler
cargo +1.88.0 build --release --locked --target x86_64-unknown-linux-musl
```

Key fingerprint: `929cc6fd784c9b09239eb3232bd9691a4d81e808b37f8501575e41380124bc37`.

The suite is now **110 tests**: 59 unit, 33 integration (including a damaged container for every
exit code), 6 property tests over GF(256) and Reed–Solomon, 6 known-answer tests against a
frozen container, and 5 that compare the codec with a second Reed–Solomon implementation
written independently in the test file. Fuzzing runs nightly. A separate QA script drives the
built binary through 17 live scenarios, and 12 regressions pin the bugs found in earlier passes.

## Known limitations

- **Not audited.** Never the only copy of data you cannot afford to lose.
- The window has no repair, no inspect and no worker thread: a large file freezes it for a
  moment. Everything surgical stays on the console.
- The whole file is read into memory (peak about 6x its size); streaming for multi-gigabyte
  files is 0.2.
- All shards live in one container file; splitting them across disks is 0.2.
- No post-quantum key wrap yet — the marker reserves 44 bytes for ML-KEM.
- Decoding is the performance hotspot (O(k²) GF work per byte); 0.2 targets 300+ MB/s.
- Original plaintext length and shard geometry are visible without a password, by design.

## Checksums

See `SHA256SUMS` in this release. Every archive is reproducible from the source at this tag
with `cargo build --release --locked --target <target>`.

---

Apache-2.0. If this saved a file of yours, star the repository.
