# Keelspar Vault 0.1.5

`0.1.4` fixed half of one compiler error and quoted both halves while doing it.

The message a user on rustc 1.88 saw was

```
keccak@0.2.4 requires rustc 1.89
ml-kem@0.3.8 requires rustc 1.89
```

Only `ml-kem` was pinned, so a fresh `cargo install ksv` still stopped on
`keccak` — one line shorter than before.

## What changed

- **`keccak` is pinned exactly** (`=0.2.2`), the version the lockfile has been
  building all along. `ml-kem` 0.3.7 needs `sha3` 0.12, `sha3` accepts any
  `keccak` in 0.2, and 0.2.4 is the release that moved to edition 2024 and rustc
  1.89. It is a direct dependency this crate never calls, and that is the price of
  a `rust-version` that is actually true for `cargo install`.
- **The CI check now tests what a user does.** The old one ran
  `cargo install --path .` inside the checkout, where `.cargo/config.toml` sets
  `incompatible-rust-versions = "fallback"` and rescued the resolution — a green
  job that proved nothing about installing from crates.io. It now copies the tree
  without `Cargo.lock` and without `.cargo/`, installs from that copy, and runs
  `--selftest` on the result.

Verified on 1.88.0 with neither a lockfile nor a cargo config: resolution picks
`ml-kem 0.3.7` and `keccak 0.2.2`, the build finishes, the installed binary
passes `--selftest` and does `seal` → `passwd` → `open`.

## What did not change

Everything else is `0.1.4`: the crate name `ksv`, `ksv passwd`, `inspect --deep`,
no empty file on a failed `open`, the low-order X25519 refusal, KSV1 unchanged and
readable from every earlier release, the same exit codes and KDF limits.

If you are on rustc 1.89 or newer — the normal case for a current toolchain —
none of this applies to you, and 0.1.4 already installed fine.

## Verify what you downloaded

```
$ sha256sum -c SHA256SUMS --ignore-missing
$ gpg --verify SHA256SUMS.sig SHA256SUMS       # key fingerprint in SECURITY.md
```
