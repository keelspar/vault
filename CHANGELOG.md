# Changelog

All notable changes to Keelspar Vault are documented here.
Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Versioning: [SemVer](https://semver.org/spec/v2.0.0.html), with pre-1.0 breaking changes
incrementing the minor version.

## [Unreleased]

### Added

- Documentation in [`docs/`](docs/Home.md): getting started, CLI reference, geometry
  guidance, threat model, recovery runbook, backup operations, troubleshooting, FAQ, KSV1
  byte-level specification, build instructions and a repository map.

### Changed

- `THIRD-PARTY-NOTICES.md` is regenerated from `Cargo.lock`: it now lists all 36 crates with
  their real versions and a role column, instead of an outdated list that named versions the
  lockfile does not contain.
- `ROADMAP.md` is rewritten to match the documented release plan and to correct two claims
  that no longer held: the measured decoding speed and the licensing of the Python and npm
  packages, which are Apache-2.0 like the crate.
- `SECURITY.md` no longer recommends a `--password-file` flag that does not exist in 0.1, and
  no longer promises a bounty tied to "commercial licensing".

### Removed

- `PROJECT.md`, internal working notes that were never meant to be published.

Planned for 0.2.0-beta.1: streaming I/O, separate shard files, `--password-file`,
`ksv rekey`, faster GF(256) decoding, hybrid X25519 + ML-KEM-768 key wrap behind a flag.
See [ROADMAP.md](ROADMAP.md).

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
