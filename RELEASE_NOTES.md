# Keelspar Vault 0.1.3

The crate is now published as **`ksv`**, the name of the command.

Until `0.1.2` it went to crates.io as `keelspar` — after the project rather than
after the thing people type. The result was an install line (`cargo install
keelspar`) that produced a tool called `ksv`, and a crates.io page that read like
a different product.

## What changed

- **`cargo install ksv`** is the install line. The crate and the binary share one
  name.
- **Library users are unaffected.** The library was already `ksv` (`[lib] name =
  "ksv"`), so `use ksv::…` in dependent code keeps compiling. Only the package
  name in `Cargo.toml` and on crates.io changed.
- Everything else is identical to `0.1.2`: KSV1 unchanged and still readable from
  every earlier release, the same exit codes, the same KDF limits, the same MSRV
  (1.88), `ksv passwd`, `inspect --deep`, no empty file on a failed `open`.

The old `keelspar` crate remains on crates.io with `0.1.0`–`0.1.2`. Installing it
still works and gives you an older build of this program under a name nobody
types; `ksv` is the one to use.

## What is stable

The KSV1 format, the exit codes, the KDF limits and the MSRV are unchanged since
`0.1.0`. KSV2 is still a draft: it may change before `0.2.0`, and containers
written today will stop opening when it does.

## Verify what you downloaded

```
$ sha256sum -c SHA256SUMS --ignore-missing
$ gpg --verify SHA256SUMS.sig SHA256SUMS       # key fingerprint in SECURITY.md
```
