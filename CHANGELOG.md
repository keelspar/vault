# Changelog

All notable changes to Keelspar Vault are documented here.
Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Versioning: [SemVer](https://semver.org/spec/v2.0.0.html), with pre-1.0 breaking changes
incrementing the minor version.

## [0.1.0-beta.2] — 2026-12-27

Safety and scripting. No change to the container format: files sealed with beta.1 open with
beta.2 and the other way round, because KSV1 is unchanged.

### Added

- **`ksv self-update`** — an explicit update command, the only code that touches a network.
  Downloads through the system `curl`, verifies an Ed25519 signature over `SHA256SUMS` with a
  key compiled into the binary, checks the `sha256` of the binary, and writes nothing unless
  both match. `--check` reports, `--yes` installs. No background checks, no state file.
- **Signed releases.** `release.yml` signs `SHA256SUMS` with the release key, verifies the
  signature against the public key in the repository before publishing, and attaches the
  signature alongside the archives. Verification instructions are in `SECURITY.md`.
- Bare binaries (`ksv-<target>`) are attached to every release next to the archives; that is
  what `self-update` downloads.
- **Build provenance attestations** for every release file, verifiable with
  `gh attestation verify <file> --repo keelspar/vault`.
- **Known-answer vectors** in `tests/vectors/`: a frozen container, its plaintext and its
  hashes, so an independent implementation can be checked against something other than its own
  output. Six tests, including one that fails if the vector file is regenerated.
- **Property tests** (`proptest`) for GF(256) arithmetic and erasure recovery: every loss
  pattern up to the parity budget, rather than a handful of hand-picked ones.
- **Fuzzing**: two libFuzzer targets (marker parser, whole container), run nightly in CI with
  the crash input kept as an artifact. A 60-second local run does about 12 million marker
  parses.
- OpenSSF Scorecard runs weekly and publishes its score, including the checks that fail.
- All GitHub Actions are pinned by commit hash instead of by tag, and the release toolchain is
  pinned to 1.88.0 so a rebuild produces the same bytes.
- The release workflow publishes to crates.io by itself when a `CRATES_TOKEN` secret is set, so
  pushing the tag is the entire release.
- `--password-file <path>` and `-p -` (read the password from stdin), so passphrases no longer
  have to appear in shell history or in the process list.
- `ksv inspect --json` — one-line machine-readable report for scripts and cron jobs.
- Distinct exit codes: `2` bad usage, `3` wrong password, `4` not enough shards, `1` other
  failures. Scripts can branch without parsing English prose.
- `cargo audit` and a 1.88.0 MSRV build in CI, so the declared minimum stays honest and known
  advisories fail the build.
- VirusTotal submission of every release archive from the release workflow, once a
  `VT_API_KEY` secret is configured.

### Changed

- `self-update` is a cargo feature, on by default. `--no-default-features` builds a binary with
  no update code at all — no `curl` call, nothing that could be pointed elsewhere.

- **Output files are never overwritten without `--force`.** A mistyped `-o` used to destroy
  whatever was at that path; for a tool that promises not to lose data that was the worst
  defect it had.
- `rust-version` corrected from 1.73 to **1.88**, in two steps. The old number was wrong twice
  over: `Cargo.lock` uses lockfile format v4 (needs 1.78), and `zeroize 1.9` needs edition-2024
  support in Cargo (1.85). 1.85 turned out not to be enough either: moving the signing
  dependency to `sha2 0.11` pulls in a crate that declares 1.88. Verified by building and
  testing on 1.88.0, which CI repeats on every push.

### Fixed

- **`release.yml` was rejected as an invalid workflow and published nothing.** It tested
  `secrets.*` inside step-level `if:` conditions, a context Actions does not expose there, so
  the run failed before a single job started:
  `Unrecognized named-value: 'secrets'`. Conditions now go through job-level `env` flags. The
  signing step no longer skips silently when the key is missing — it stops the release with a
  message, because an unsigned release is one `ksv self-update` refuses anyway.
- **`RUSTSEC-2026-0620` (`curve25519-dalek` < 5.1.0, AVX-512 backend)** showed up in
  `cargo audit`. Not reachable from this build — the release is compiled on stable, which never
  selects that backend, and the crate is used only to verify signatures, so the worst case is a
  valid signature read as invalid, not a forgery. Still, a tool that asks to be trusted should
  not ship with a known advisory: `ed25519-dalek` 2.2 → 3.0, `curve25519-dalek` 4.1.4 → 5.1.1,
  `sha2` 0.10 → 0.11, all in one step. The container format is untouched, and the signature
  tests — including the one checked against the production key — pass unchanged.
- **The lint job can no longer turn red on its own.** It ran on `stable` with
  `continue-on-error`, so a new clippy release either broke the badge or hid a real warning.
  The toolchain is pinned to 1.101.0 and the job blocks: a fix (`needless_range_loop` in the
  Reed–Solomon decoder) was needed once, and now the result means something.

### Security

- A forged marker claiming more than 254 shards no longer aborts the process; the geometry is
  validated before it reaches the Reed–Solomon codec, and a test forges exactly that file.
- Size arithmetic on `plaintext_len` from the marker is checked, so a hostile container
  cannot overflow a length computation.
- Output files are created atomically with `create_new` instead of check-then-write, closing a
  time-of-check/time-of-use gap on the output path.
- Output files are written with mode `0600` on Unix, so plaintext from `open` is not readable
  by other local users.
- The written file is `fsync`ed before success is reported.
- The password is held in a zeroizing buffer in the CLI.
- **Marker geometry is validated when the marker is parsed**, not only in `vault::load`. A shard
  whose marker claims more than 254 shards, or `k > n`, now counts as damaged instead of making
  the whole container unreadable — and the `assert!` inside the Reed–Solomon codec is no longer
  reachable from the public `format::Marker` API at all. Found by the new fuzz target within
  forty seconds of its first run.

### Build

- The repository no longer ships a `rust-toolchain.toml`. A toolchain file takes precedence over
  the toolchain a CI job selects, which would have turned the MSRV job into a second
  stable job. `rust-version` in `Cargo.toml` is now the only statement of the floor.

### Documentation

- [`docs/`](docs/Home.md): getting started, CLI reference, geometry guidance, threat model,
  recovery runbook, backup operations, troubleshooting, FAQ, the KSV1 byte-level
  specification, build instructions and a repository map.
- An animated demo on the front page of the README, generated from a real run.
- `THIRD-PARTY-NOTICES.md` regenerated from `Cargo.lock`: 36 crates, real versions, a role
  column, and no more claim that the project is proprietary.


## [0.1.0-beta.1] — 2026-12-26

First public beta. Container format **KSV1**, frozen for the beta line: files sealed with
this release will open with every later 0.x and 1.x build.

### Added

- `ksv seal` — XChaCha20-Poly1305 payload encryption with a random per-container DEK, wrapped
  under a password-derived KEK (Argon2id, 19 MiB, t=2, per-container 16-byte salt).
- `ksv open` — decrypt from any `k` of `n` shards, including truncated, shifted or partially
  overwritten containers.
- `ksv inspect` — container geometry, present and missing shards, damage percentage, key
  check value; works without the password.
- `ksv repair` — rebuild every missing shard. Operates on ciphertext only, so it needs no
  password and can be delegated to an untrusted host.
- Systematic Reed–Solomon erasure coding over GF(256), configurable `--k` and `--parity`.
- 128-byte self-describing marker per shard: sync pattern, geometry, lengths, KDF parameters,
  key check value, CRC32.
- Container geometry bound into the AEAD associated data — editing a marker breaks
  decryption instead of yielding garbage.
- `ksv shred` — deterministic demo tool that physically zeroes chosen shards.
- `ksv --version` / `-V` — prints the crate version, the same string CI and the bug
  report template ask for.
- Unknown options are rejected instead of ignored: a typo like `--pariy 3` used to fall
  back silently to the default geometry and produce a weaker container than intended.

### Security

- Key check value lets a wrong password fail before any ciphertext is touched.
- Per-shard CRC32: a corrupted shard is discarded, never mixed into recovery.
- Zeroization of the DEK and KEK after use.

### Known limitations

- Not audited. Beta only; never the sole copy of important data.
- Whole file is read into memory; no streaming yet.
- No post-quantum key wrap yet (slot reserved in the marker).
- Decoding is the performance hotspot (O(k²) GF work per byte).
- Original plaintext length and shard geometry are visible without a password — by design.
