# Building from Source

## Requirements

- Rust **1.88** or newer. The crate declares `rust-version = "1.88"`: `Cargo.lock` uses
  lockfile format v4 and `zeroize 1.9` needs edition-2024 support, which arrived in Cargo 1.85,
  while the signature check pulls in `sha2 0.11`, which declares 1.88. CI builds and tests once
  on exactly 1.88.0 so the declared floor stays honest.
- No C compiler, no system libraries, no OpenSSL — the crypto is pure Rust.
- ~1 GB free disk for `target/`.

Install Rust if needed: [rustup.rs](https://rustup.rs).

## Reproducible builds

The release binaries are reproducible against the compiler version recorded in the release
workflow (currently `1.88.0`, the same version the MSRV job uses). Two builds of the same source
with that compiler produce identical bytes, in different directories:

```bash
rustup toolchain install 1.88.0 --profile minimal
cargo +1.88.0 build --release --locked
sha256sum target/release/ksv
```

Compare that hash with the bare binary attached to the release (`ksv-<target>`, in
`SHA256SUMS`). Checked again on 2026-12-27 after the move to 1.88.0: two builds from separate
target directories, same source, same compiler → same bytes,
`dee194a5c75ea75b6c49d6e88dd58dbec1f13f357971a832564874009d005799` (832 672 bytes on Linux
x86_64). Only the Linux artefacts can be reproduced this way: the Windows and macOS binaries
are built by the same workflow but with their own compilers, so compare them against
`SHA256SUMS`, not against a local build.

A different `rustc` version will produce different bytes. That is why the release workflow pins
the compiler rather than tracking `stable`.

## Known-answer vectors

`tests/vectors/` holds a container sealed once and committed as bytes, with its plaintext,
password, geometry and hashes. Any KSV1 implementation — yours, not only this one — must open it
to that exact plaintext. See `tests/vectors/README.md`.

## Building without the update code

`self-update` is a default cargo feature. A binary that contains no update path at all — no
`curl` call, no signature check, nothing to misuse — is one flag away:

```bash
cargo build --release --no-default-features
```

In that binary `ksv self-update` exists only to explain that it was compiled out. Everything
else behaves identically.

## The minimum Rust version

`Cargo.toml` declares `rust-version = "1.88"`, and a CI job builds and tests on exactly that
toolchain so the claim stays true.

There is deliberately no `rust-toolchain.toml`. A toolchain file in the repository takes
precedence over the toolchain a CI job selects, so the file would quietly turn the 1.88 job
into a second stable job — a promise tested only against itself.

## Build and test

```bash
git clone https://github.com/keelspar/vault
cd vault
cargo build --release --locked
cargo test --release --locked
./target/release/ksv --version
```

`--locked` uses the repository's `Cargo.lock`, so you build exactly the dependency versions
the release was built from. Drop it only if you are deliberately testing newer dependencies.

Expected test result: **49 tests** — 18 unit tests inside the library (marker round trip, GF
arithmetic, CRC, and the update verifier), 19 integration tests in `tests/vault.rs`, 6 property
tests in `tests/properties.rs` and 6 known-answer tests in `tests/vectors.rs` (round trips at six sizes, loss
of any set of shards, loss beyond parity producing an honest error, bit rot inside a shard,
silent corruption with a valid CRC being caught by the AEAD, wrong password, repair without a
password, recovery from a truncated file, random bytes rejected, a single shard's marker
describing the whole geometry, seven CLI tests covering version output, unknown options, overwrite
refusal, passwords from a file and from stdin, JSON output, exit codes and output file
permissions, plus a test that a forged marker is refused instead of crashing the process).

Install into `~/.cargo/bin`:

```bash
cargo install --path . --locked
# or straight from the repository, no clone:
cargo install --git https://github.com/keelspar/vault
```

## Formatting and lints

```bash
cargo fmt --all
cargo clippy --all-targets --release -- -D warnings
```

CI runs both. The `lint` job is non-blocking on purpose while the tree is being brought up to
`rustfmt` standards — a red lint job does not mean the build is broken.

## Cross-compilation

The release workflow builds five targets:

| Target | Notes |
|---|---|
| `x86_64-unknown-linux-musl` | static; runs on any distro, no glibc version issues |
| `aarch64-unknown-linux-musl` | built with [`cross`](https://github.com/cross-rs/cross) (needs Docker) |
| `aarch64-apple-darwin` | Apple Silicon |
| `x86_64-apple-darwin` | Intel Mac |
| `x86_64-pc-windows-msvc` | needs MSVC build tools on Windows |

Locally:

```bash
rustup target add x86_64-unknown-linux-musl
cargo build --release --locked --target x86_64-unknown-linux-musl
```

## Packaging a crate

```bash
cargo package --list          # what would be published
cargo package --allow-dirty --no-verify
```

The published crate is the library plus the `ksv` binary; the published package name is
`keelspar`, the library and binary are both named `ksv`.

Because `0.1.0-beta.2` is a pre-release, installing it requires the explicit version:

```bash
cargo install keelspar --version 0.1.0-beta.2
```

## Code layout

See [Repository Map](Repository-Map.md) for what lives where and which files are sensitive.

## Where to start reading the code

1. `src/format.rs` — marker layout. Pure byte manipulation, no crypto. Start here.
2. `src/vault.rs` — `seal`, `open`, `inspect`, `repair`. The key hierarchy and the scanning
   rule are here; this is the file to read carefully.
3. `src/rs.rs` and `src/gf.rs` — erasure coding over GF(256).
4. `src/main.rs` — the CLI, deliberately thin: parse arguments, call the library, print.
5. `tests/vault.rs` — the behavioural contract. If you change something, a test here should
   either break or be added.

## Contributing

Read [CONTRIBUTING.md](../CONTRIBUTING.md). Commits need `Signed-off-by` (DCO):
`git commit -s`. Changes touching `src/format.rs` or `src/vault.rs` get closer review — the
byte layout is a compatibility promise and the crypto path has no room for improvisation.
