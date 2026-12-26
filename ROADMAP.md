# Roadmap

Versions follow [SemVer 2.0.0](https://semver.org) with a pre-1.0 convention: while the
major version is `0`, a **breaking change bumps the minor** version, and bug fixes bump the
patch. Pre-releases carry a suffix: `0.1.0-beta.1`, `0.1.0-beta.2`, `0.2.0-rc.1`.

Two version axes exist and must not be confused:

| Axis | Value | Changes when |
|---|---|---|
| Product version | `0.1.0-beta.1` | anything ships |
| Container format | `KSV1` | the on-disk bytes change (never during beta) |

A future `KSV2` will be detected by the version and algorithm bytes inside every marker, so
old readers refuse a newer file instead of misreading it.

---

## v0.2.0-beta.1 — speed and post-quantum wrap

- [ ] Fast GF(256) decoder: precomputed log/exp tables, table-driven multiply, SIMD path.
      Target 300+ MB/s on `open`, up from ~20–40 MB/s today.
- [ ] Streaming seal/open for multi-gigabyte files (no full-buffer allocation).
- [ ] Hybrid key wrap **X25519 + ML-KEM-768** behind a flag; markers already reserve 44 bytes
      for the larger wrapped key. Default stays single-algorithm until the hybrid passes
      test vectors.
- [ ] `--password-file` and `--password-stdin` to keep secrets out of process arguments.

## v0.3.0-beta.1 — distribution

- [ ] `pip install keelspar` — see below.
- [ ] `npm install @keelspar/ksv` — see below.
- [ ] Published format specification + test vectors (a JSON corpus a third party can use to
      verify an independent implementation).
- [ ] `cargo-fuzz` targets and a CI benchmark that fails on regressions.

## v0.4.0-beta.1 — operations

- [ ] Shards across backends: `--shard-uri s3://…`, `--shard-uri file://…`, one command to
      check how many shards are reachable.
- [ ] `ksv verify <container>`: full read-back check, exit code suitable for cron.
- [ ] Machine-readable output (`--json`) for `inspect` and `verify`.

## v1.0.0 — commercial

- [ ] External security review of the format and the implementation.
- [ ] Stable CLI and library ABI, migration promise across 1.x.
- [ ] Commercial licensing and support tiers.

---

## npm and PyPI: the plan

### PyPI — `keelspar`

Binding route: **PyO3 + maturin** (native extension, not a subprocess wrapper).

- [ ] New crate `bindings/python` with `#[pyclass] Vault` exposing `seal`, `open`, `inspect`,
      `repair`, plus the CLI as a console script entry point.
- [ ] `abi3-py39` wheels so one wheel per platform covers Python 3.9 → 3.14.
- [ ] Build matrix: `manylinux_2_28_x86_64`, `manylinux_2_28_aarch64`, `musllinux_1_2_x86_64`,
      `macosx_11_0_arm64`, `macosx_10_12_x86_64`, `win_amd64`.
- [ ] Publish with **PyPI Trusted Publishing** (OIDC, no long-lived tokens in CI).
- [ ] Name protection: `keelspar` and `ksv` are both unregistered on PyPI today — register
      both on day one, even if `ksv` is only a redirect package.
- [ ] Distributing compiled binaries unders a proprietary licence is fine; the wheel is not
      open source and the licence file must be bundled inside it.

### npm — `@keelspar/ksv`

Two packages, two different jobs:

| Package | Technique | For |
|---|---|---|
| `@keelspar/ksv` | **napi-rs** (native N-API addon, prebuilt per platform) | Node backends, CLIs, Electron — full speed |
| `@keelspar/ksv-wasm` | **wasm-bindgen** + `wasm-pack` | browsers, Cloudflare Workers, Deno — no native install |

- [ ] napi-rs package with prebuilt binaries for `x86_64-unknown-linux-gnu`,
      `x86_64-unknown-linux-musl`, `aarch64-apple-darwin`, `x86_64-apple-darwin`,
      `x86_64-pc-windows-msvc`.
- [ ] WASM package with an explicit memory caveat documented in the README: WASM cannot
      guarantee zeroization of key material, so it is for browser-side sealing, not for
      server key handling.
- [ ] Publish with npm **trusted publishing** and 2FA; scope `@keelspar` must be registered
      before the first publish.
- [ ] Keep the same version number across CLI, PyPI and npm — one tag, three registries,
      released by one workflow.

### Definition of done for the packages

1. `pip install keelspar` and `npm i @keelspar/ksv` both open a container produced by the
   CLI, byte for byte.
2. Cross-implementation test: a container sealed from Python, opened from Node, verified
   against the same SHA-256.
3. `LICENSE` and `THIRD-PARTY-NOTICES.md` ship inside every package.
4. Version parity check in CI: the tag `v0.3.0-beta.1` must equal the crate, wheel and npm
   versions, or the release fails.

---

## Ideas we are considering (not promised)

- Shard-aware `repair` that can rebuild a container from shards stored on different media.
- A read-only pure-Python parser for `inspect`, so users can diagnose a container without
  installing a binary.
- Optional compression before encryption (it must be before, or the redundancy leaks).
- Windows shell extension and a macOS Quick Action.
