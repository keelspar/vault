# Third-party notices

Keelspar Vault links the following Rust crates. Each is used under the terms of its own
license; the copyright notice and license text of every crate ship with that crate and can be
read from the crate sources listed in `Cargo.lock`. If you redistribute a binary built from
this project, keep this file with it, as required by Apache-2.0 §4.

Versions below match `Cargo.lock` at release **0.1.0-beta.1** and must be regenerated when
dependencies change.

| Crate | Version | Role | License |
|---|---|---|---|
| `aead` | 0.5.2 | transitive | MIT OR Apache-2.0 |
| `argon2` | 0.5.3 | direct | MIT OR Apache-2.0 |
| `base64ct` | 1.8.3 | transitive | Apache-2.0 OR MIT |
| `blake2` | 0.10.6 | transitive | MIT OR Apache-2.0 |
| `block-buffer` | 0.10.4 | transitive | MIT OR Apache-2.0 |
| `cfg-if` | 1.0.5 | platform | MIT OR Apache-2.0 |
| `chacha20` | 0.9.1 | transitive | Apache-2.0 OR MIT |
| `chacha20poly1305` | 0.10.1 | direct | Apache-2.0 OR MIT |
| `cipher` | 0.4.4 | transitive | MIT OR Apache-2.0 |
| `cpufeatures` | 0.2.17 | platform | MIT OR Apache-2.0 |
| `crc32fast` | 1.5.6 | direct | MIT OR Apache-2.0 |
| `crypto-common` | 0.1.7 | transitive | MIT OR Apache-2.0 |
| `digest` | 0.10.7 | transitive | MIT OR Apache-2.0 |
| `generic-array` | 0.14.7 | transitive | MIT |
| `getrandom` | 0.2.17 | platform | MIT OR Apache-2.0 |
| `inout` | 0.1.4 | transitive | MIT OR Apache-2.0 |
| `libc` | 0.2.192 | platform | MIT OR Apache-2.0 |
| `opaque-debug` | 0.3.1 | transitive | MIT OR Apache-2.0 |
| `password-hash` | 0.5.0 | transitive | MIT OR Apache-2.0 |
| `poly1305` | 0.8.0 | transitive | Apache-2.0 OR MIT |
| `ppv-lite86` | 0.2.21 | platform | MIT OR Apache-2.0 |
| `proc-macro2` | 1.0.109 | build | MIT OR Apache-2.0 |
| `quote` | 1.0.47 | build | MIT OR Apache-2.0 |
| `rand` | 0.8.8 | direct | MIT OR Apache-2.0 |
| `rand_chacha` | 0.3.1 | transitive | MIT OR Apache-2.0 |
| `rand_core` | 0.6.4 | transitive | MIT OR Apache-2.0 |
| `subtle` | 2.6.1 | transitive | BSD-3-Clause |
| `syn` | 2.0.119 | build | MIT OR Apache-2.0 |
| `typenum` | 1.20.1 | transitive | MIT OR Apache-2.0 |
| `unicode-ident` | 1.0.27 | build | (MIT OR Apache-2.0) AND Unicode-3.0 |
| `universal-hash` | 0.5.1 | transitive | MIT OR Apache-2.0 |
| `version_check` | 0.9.5 | transitive | MIT OR Apache-2.0 |
| `wasi` | 0.11.1+wasi-snapshot-preview1 | platform | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT |
| `zerocopy` | 0.8.66 | platform | BSD-2-Clause OR Apache-2.0 OR MIT |
| `zerocopy-derive` | 0.8.66 | build | BSD-2-Clause OR Apache-2.0 OR MIT |
| `zeroize` | 1.9.2 | direct | Apache-2.0 OR MIT |

`Role` is informational: **direct** crates are declared in `Cargo.toml`, **transitive** are
pulled in by them, **build** are proc-macro dependencies compiled but not linked, and
**platform** are chosen per target (Linux, Windows, WASI) and may be absent from a given
build.

Two entries need a closer look in a legal review:

- `subtle` — BSD-3-Clause, not MIT/Apache. Permissive and compatible with Apache-2.0
  redistribution, but it must be named.
- `unicode-ident` — also carries the Unicode-3.0 license for its data tables.

Keelspar Vault itself is licensed under **Apache-2.0**: see [LICENSE](LICENSE). The name and
logo are governed separately by [TRADEMARK.md](TRADEMARK.md).
