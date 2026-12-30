# Keelspar Vault 0.1.6

Two security advisories in the window's D-Bus dependency tree, published on
29 December and caught by CI the next morning.

## The advisories

- **RUSTSEC-2026-0740** — `zbus` 5.19.1, medium (5.5). One message can cut a
  program off from D-Bus or use up its memory.
- **RUSTSEC-2026-0741** — `zvariant` 5.15.1, medium (5.5). Untrusted data can use
  up memory or cause a panic.

`cargo update` moves `zbus`, `zbus_macros`, `zvariant` and `zvariant_utils` to the
patched patch releases (5.19.2 and 5.15.2). The `cargo audit` job in CI is what
found them; the `gui` job is what proves the window still builds afterwards.

## What was exposed, and what was not

The `ksv` command line binary never linked this tree. It is reached through the
window's clipboard and portal code, so the GUI builds from `0.1.3` to `0.1.5` were
the ones carrying it. A window that a crafted D-Bus message can push off the bus
is a denial of service, not a disclosure — nothing here suggests containers,
passwords or plaintext were ever at risk. It is still a medium advisory inside a
binary this project ships, which is worth its own release rather than a footnote
in the next one.

## Also in this release

The old `keelspar` crate is now fully yanked, betas included: `cargo install
keelspar` resolves nothing. Everything it sealed still opens in `ksv`, and
lockfiles that already name it keep building.

## What is stable

Unchanged: KSV1, the exit codes, the KDF limits, the MSRV (1.88), `ksv passwd`,
`inspect --deep`. KSV2 remains a draft that may change before `0.2.0`.

## Verify what you downloaded

```
$ sha256sum -c SHA256SUMS --ignore-missing
$ gpg --verify SHA256SUMS.sig SHA256SUMS       # key fingerprint in SECURITY.md
```
