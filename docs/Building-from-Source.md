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

The release workflow pins the compiler (`1.88.0`, the same version the MSRV job uses), so a
build does not change from week to week. Two builds of the same source in the same environment
are byte-identical — that is checked by building twice into different target directories and
comparing:

```bash
rustup toolchain install 1.88.0 --profile minimal
rustup target add x86_64-unknown-linux-musl --toolchain 1.88.0
cargo +1.88.0 build --release --locked --target x86_64-unknown-linux-musl
sha256sum target/x86_64-unknown-linux-musl/release/ksv
```

Note the `--target`: the released Linux binary is static musl, and a plain `cargo build` produces
a glibc binary with a different hash.

**A rebuild on a different machine will not match the released bytes, and this file used to
claim otherwise.** Absolute cargo paths are compiled into panic messages, so the released
binary contains `/home/runner/.cargo/...` and a rebuild in your home directory contains your
paths instead. Same size, same compiler, different hash — verified against the 0.1.0-beta.2
Linux binary, which is 949 400 bytes built from the same source.

What actually proves a download is:

1. the Ed25519 signature over `SHA256SUMS`, checked against `signing-key.pub.pem` in the
   repository — the private key is not on any machine that builds the release;
2. the build attestation, which records the workflow, the commit and the runner that produced
   the file (`gh attestation verify <file> --repo keelspar/vault`).

Reproducibility remains useful in the weaker, honest sense: the source you read is the source
that was compiled, the compiler is pinned, and `cargo audit` runs on every push. Making the
bytes identical across machines would mean trimming build paths (`-Z trim-paths`) or building
inside a fixed container; that is on the roadmap, not in this release.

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

### Checking the other platforms without them

A Linux machine can still prove most of the Windows and macOS code: `cargo check` runs the
type checker over every `#[cfg(...)]` branch without linking, which is where the
"compiles only on Windows" mistakes live.

```bash
sh scripts/check-targets.sh
```

It type-checks all five release targets, then builds and *runs* the static musl binary (a
second libc, the same shape as the released x86_64 artifact) and links the aarch64 artifact
with the `rust-lld` that ships with the toolchain.

What this does **not** cover: linking the Windows and macOS binaries, running them, and all
of `src/gui.rs` — the window pulls 275 crates and needs a real desktop. Those are the CI
matrix's job (`build.yml`), which runs on `ubuntu-latest`, `windows-latest` and `macos-latest`
and runs `ksv-gui --selftest` on each, so a green build means the window starts and
round-trips on all three, not only that it compiled.

## Packaging a crate

```bash
cargo package --list          # what would be published
cargo package --allow-dirty --no-verify
```

The published crate is the library plus the `ksv` binary; the published package name is
`keelspar`, the library and binary are both named `ksv`.

Because `0.1.0-beta.3` is a pre-release, installing it requires the explicit version:

```bash
cargo install keelspar --version 0.1.0-beta.3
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
