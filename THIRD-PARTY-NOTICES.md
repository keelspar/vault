# Third-party notices

Keelspar Vault links the following Rust crates. Each is used under the terms of its own
license; the copyright notice and license text of every crate ship with that crate and can be
read from the crate sources listed in `Cargo.lock`. If you redistribute a binary built from
this project, keep this file with it, as required by Apache-2.0 §4.

Versions below match `Cargo.lock` at release **0.1.0-beta.2** and must be regenerated when
dependencies change. The list is the build graph of the shipped binary — normal and build
dependencies for Linux, Windows and macOS — not the whole lockfile: test-only crates such as
`proptest` never enter a distributed artefact, so they are absent here. `direct` means declared
in `Cargo.toml`; everything else arrives through one of those, including crates only one target
needs.

| Crate | Version | Role | License |
|---|---|---|---|
| `aead` | 0.5.2 | transitive | MIT OR Apache-2.0 |
| `argon2` | 0.5.3 | direct | MIT OR Apache-2.0 |
| `base64` | 0.22.1 | direct | MIT OR Apache-2.0 |
| `base64ct` | 1.8.3 | transitive | Apache-2.0 OR MIT |
| `blake2` | 0.10.6 | transitive | MIT OR Apache-2.0 |
| `block-buffer` | 0.10.4 | transitive | MIT OR Apache-2.0 |
| `block-buffer` | 0.12.3 | transitive | MIT OR Apache-2.0 |
| `cfg-if` | 1.0.5 | transitive | MIT OR Apache-2.0 |
| `chacha20` | 0.9.1 | transitive | Apache-2.0 OR MIT |
| `chacha20poly1305` | 0.10.1 | direct | Apache-2.0 OR MIT |
| `cipher` | 0.4.4 | transitive | MIT OR Apache-2.0 |
| `const-oid` | 0.10.3 | transitive | Apache-2.0 OR MIT |
| `cpufeatures` | 0.2.17 | transitive | MIT OR Apache-2.0 |
| `cpufeatures` | 0.3.2 | transitive | MIT OR Apache-2.0 |
| `crc32fast` | 1.5.6 | direct | MIT OR Apache-2.0 |
| `crypto-common` | 0.1.7 | transitive | MIT OR Apache-2.0 |
| `crypto-common` | 0.2.2 | transitive | MIT OR Apache-2.0 |
| `curve25519-dalek` | 5.1.1 | transitive | BSD-3-Clause |
| `curve25519-dalek-derive` | 0.1.1 | transitive | MIT/Apache-2.0 |
| `digest` | 0.10.7 | transitive | MIT OR Apache-2.0 |
| `digest` | 0.11.3 | transitive | MIT OR Apache-2.0 |
| `ed25519` | 3.0.0 | transitive | Apache-2.0 OR MIT |
| `ed25519-dalek` | 3.0.0 | transitive | BSD-3-Clause |
| `generic-array` | 0.14.7 | transitive | MIT |
| `getrandom` | 0.2.17 | transitive | MIT OR Apache-2.0 |
| `hybrid-array` | 0.4.16 | transitive | MIT OR Apache-2.0 |
| `inout` | 0.1.4 | transitive | MIT OR Apache-2.0 |
| `itoa` | 1.0.19 | transitive | MIT OR Apache-2.0 |
| `libc` | 0.2.192 | transitive | MIT OR Apache-2.0 |
| `memchr` | 2.8.4 | transitive | Unlicense OR MIT |
| `opaque-debug` | 0.3.1 | transitive | MIT OR Apache-2.0 |
| `password-hash` | 0.5.0 | transitive | MIT OR Apache-2.0 |
| `poly1305` | 0.8.0 | transitive | Apache-2.0 OR MIT |
| `ppv-lite86` | 0.2.21 | transitive | MIT OR Apache-2.0 |
| `proc-macro2` | 1.0.113 | transitive | MIT OR Apache-2.0 |
| `quote` | 1.0.47 | transitive | MIT OR Apache-2.0 |
| `rand` | 0.8.8 | direct | MIT OR Apache-2.0 |
| `rand_chacha` | 0.3.1 | transitive | MIT OR Apache-2.0 |
| `rand_core` | 0.6.4 | transitive | MIT OR Apache-2.0 |
| `rustc_version` | 0.4.1 | transitive | MIT OR Apache-2.0 |
| `semver` | 1.0.28 | transitive | MIT OR Apache-2.0 |
| `serde_core` | 1.0.230 | transitive | MIT OR Apache-2.0 |
| `serde_json` | 1.0.157 | transitive | MIT OR Apache-2.0 |
| `sha2` | 0.11.3 | transitive | MIT OR Apache-2.0 |
| `signature` | 3.0.0 | transitive | Apache-2.0 OR MIT |
| `subtle` | 2.6.1 | transitive | BSD-3-Clause |
| `syn` | 2.0.119 | transitive | MIT OR Apache-2.0 |
| `typenum` | 1.20.1 | transitive | MIT OR Apache-2.0 |
| `unicode-ident` | 1.0.27 | transitive | (MIT OR Apache-2.0) AND Unicode-3.0 |
| `universal-hash` | 0.5.1 | transitive | MIT OR Apache-2.0 |
| `version_check` | 0.9.5 | transitive | MIT/Apache-2.0 |
| `zerocopy` | 0.8.66 | transitive | BSD-2-Clause OR Apache-2.0 OR MIT |
| `zeroize` | 1.9.2 | direct | Apache-2.0 OR MIT |
| `zmij` | 1.0.23 | transitive | MIT |

