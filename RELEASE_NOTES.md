# Keelspar Vault 0.1.4

`cargo install ksv` — the line the last release introduced — failed on rustc 1.88,
the compiler this crate declares as its minimum.

Cargo resolves dependencies from scratch when installing from crates.io: it does
not read the committed lockfile unless `--locked` is passed. `ml-kem` 0.3.8
raised its own requirement to rustc 1.89 while our dependency was written as
`ml-kem = "0.3.7"`, so a fresh resolution on 1.88.0 stopped with

```
rustc 1.88.0 is not supported by the following packages:
  keccak@0.2.4 requires rustc 1.89
  ml-kem@0.3.8 requires rustc 1.89
```

Our own builds never saw it: the lockfile pins 0.3.7 and CI built with
`--locked`.

## What changed

- **`ml-kem` is pinned exactly** (`=0.3.7`), with a comment naming the reason and
  asking the next person to bump it together with `rust-version`.
- **CI now walks the user's path**: the MSRV job moves `Cargo.lock` aside, runs
  `cargo install --path .` on 1.88.0 and executes the result, so a dependency
  that raises its minimum can no longer hide behind the lockfile.
- The install section says both lines plainly:

```
cargo install ksv                 # on rustc 1.89 or newer
cargo install ksv --locked        # on 1.88, the declared minimum
```

## What did not change

Everything else is `0.1.3`: the crate name `ksv`, `ksv passwd`, `inspect --deep`,
no empty file on a failed `open`, the low-order X25519 refusal, KSV1 unchanged
and readable from every earlier release, same exit codes, same KDF limits. The
library stays `use ksv::…`.

## Verify what you downloaded

```
$ sha256sum -c SHA256SUMS --ignore-missing
$ gpg --verify SHA256SUMS.sig SHA256SUMS       # key fingerprint in SECURITY.md
```
