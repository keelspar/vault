# Building from Source

## Requirements

- Rust **1.85** or newer (the crate declares `rust-version = "1.73"`, the toolchain file pins
  `stable`; CI builds with current stable).
- No C compiler, no system libraries, no OpenSSL — the crypto is pure Rust.
- ~1 GB free disk for `target/`.

Install Rust if needed: [rustup.rs](https://rustup.rs).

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

Expected test result: **19 tests** — 6 unit tests inside the library (marker round trip, GF
arithmetic, CRC) and 13 integration tests in `tests/vault.rs` (round trips at six sizes, loss
of any set of shards, loss beyond parity producing an honest error, bit rot inside a shard,
silent corruption with a valid CRC being caught by the AEAD, wrong password, repair without a
password, recovery from a truncated file, random bytes rejected, a single shard's marker
describing the whole geometry, and two CLI tests).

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

Because `0.1.0-beta.1` is a pre-release, installing it requires the explicit version:

```bash
cargo install keelspar --version 0.1.0-beta.1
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
