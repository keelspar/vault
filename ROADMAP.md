# Roadmap

Versions follow [SemVer 2.0.0](https://semver.org) with a pre-1.0 convention: while the major
version is `0`, a **breaking change bumps the minor** version and a fix bumps the patch.
Pre-releases carry a suffix: `0.1.0-beta.2`, `0.2.0-rc.1`.

Two version axes exist and must not be confused:

| Axis | Value | Changes when |
|---|---|---|
| Product version | `0.2.0` | anything ships |
| Container format | `KSV1` | the on-disk bytes change (never during the beta line) |

A future `KSV2` would be announced by the version and algorithm bytes inside every marker, so
old readers reject a newer file instead of misreading it.

The sections below are ordered by what unblocks users, not by what is interesting to write.
Detailed guidance lives in [`docs/Versioning-and-Roadmap.md`](docs/Versioning-and-Roadmap.md).

---

## Shipped in 0.2.0

- **Recipient keys are X-Wing** (`X25519` + `ML-KEM-768`, combiner from
  `draft-connolly-cfrg-xwing-kem-11`, HPKE's `MLKEM768-X25519`): bound to the
  ciphertext and public keys instead of concatenated, with a QROM proof that covers
  the combination. Key format and recipient slots changed with it — see
  [`CHANGELOG.md`](CHANGELOG.md).
- **`ksv scrub`** — nightly health check over files or directories, with exit code
  `5` for "damaged but still openable" and `--repair-dir` to heal while it is cheap.

## Shipped in 0.1.0-beta.2

- `--password-file` and `-p -` (stdin), so passphrases can stay out of shell history.
- `--json` for `inspect`, and exit codes that separate usage errors (2), wrong password (3)
  and lost data (4).
- Output files are never overwritten without `--force`.
- `cargo audit` and a 1.88.0 MSRV build in CI.
- `ksv self-update`, explicit and signature-checked, plus signed `SHA256SUMS` for every release.

## Next — practical scale

- [x] **Streaming seal and open** for KSV2 (`--ksv2`): 400 MB costs ~10 MB of RSS.
      KSV1 still buffers the whole file, and is frozen that way on purpose.
- [ ] **Streaming for KSV1** — it would change nothing on disk, but KSV1's whole
      implementation assumes the container is in memory, so this is a rewrite of the
      KSV1 path, not a flag.
- [ ] **ML-DSA-65 container signatures** (FIPS 204): "who signed this, and why
      should you care" is a threat model of its own.
- [ ] **M-of-N secret sharing** for recipient keys — `scrub` answers "is it still
      there"; splitting a key between five people is a different promise.
- [ ] **Separate shard files** (`vault.ksv.0 … vault.ksv.n`), so `k` of `n` can live on
      different disks, machines or providers.
- [ ] **`ksv rekey`** — change the password by re-wrapping the 48-byte DEK, without
      re-encrypting the payload. The format already supports it.
- [ ] **Faster decoding.** Sealing runs at 55–88 MB/s on 20 MB containers; decoding is roughly
      half that because the GF(256) inner loop is the hotspot. Target: 300+ MB/s via
      precomputed log/exp tables and a table-driven multiply.
- [ ] **Published test vectors** — a JSON corpus that lets an independent implementation
      prove itself compatible.
- [ ] **`cargo-fuzz` targets** for the marker parser and the scanning rule, run in CI.

## 0.3 — distribution

- [ ] `pip install keelspar` — see below.
- [ ] `npm install @keelspar/ksv` — see below.
- [ ] `@keelspar/ksv-wasm` for browsers, Deno and edge workers.
- [ ] `--json` output for `inspect`, and `ksv verify` with a cron-friendly exit code.
- [ ] Benchmark baselines in CI, so a performance regression fails a pull request.
- [ ] Shards addressed by URI (`--shard-uri s3://…`, `file://…`) with one command to report
      how many shards are reachable.

## 1.0 — the promise becomes permanent

- [ ] **External security review** of the format and the implementation.
- [ ] **Post-quantum key wrapping** — hybrid X25519 + ML-KEM-768 around the DEK, behind a
      flag until it passes test vectors. Markers already reserve 44 bytes for the larger
      wrapped key.
- [ ] **Format freeze** with a written compatibility guarantee across 1.x.
- [ ] Stable CLI and library API, with deprecations announced one minor release ahead.
- [ ] Commercial support and priority-response agreements, for teams that need them.

---

## npm and PyPI: the plan

Both packages are wrappers over the same library, published under the same Apache-2.0 terms
as the crate. Nothing in either package is closed source.

### PyPI — `keelspar`

Binding route: **PyO3 + maturin** (a native extension, not a subprocess wrapper).

- [ ] New crate `bindings/python` with `#[pyclass] Vault` exposing `seal`, `open`, `inspect`,
      `repair`, plus the CLI as a console-script entry point.
- [ ] `abi3-py39` wheels, so one wheel per platform covers Python 3.9 → 3.14.
- [ ] Build matrix: `manylinux_2_28_x86_64`, `manylinux_2_28_aarch64`, `musllinux_1_2_x86_64`,
      `macosx_11_0_arm64`, `macosx_10_12_x86_64`, `win_amd64`.
- [ ] Publish with **PyPI Trusted Publishing** (OIDC, no long-lived tokens in CI).
- [ ] Reserve the names `keelspar` and `ksv` on PyPI on day one, even if `ksv` is only a
      redirect package.
- [ ] `LICENSE`, `NOTICE` and `THIRD-PARTY-NOTICES.md` go inside every wheel.

### npm — `@keelspar/ksv`

Two packages, two different jobs:

| Package | Technique | For |
|---|---|---|
| `@keelspar/ksv` | **napi-rs** (native N-API addon, prebuilt per platform) | Node backends, CLIs, Electron — full speed |
| `@keelspar/ksv-wasm` | **wasm-bindgen** + `wasm-pack` | browsers, Cloudflare Workers, Deno — no native install |

- [ ] napi-rs package with prebuilt binaries for `x86_64-unknown-linux-gnu`,
      `x86_64-unknown-linux-musl`, `aarch64-apple-darwin`, `x86_64-apple-darwin`,
      `x86_64-pc-windows-msvc`.
- [ ] WASM package with one caveat stated in the README: WASM cannot guarantee zeroization of
      key material, so it is for sealing in the browser, not for handling keys on a server.
- [ ] Publish with npm **trusted publishing** and 2FA; the `@keelspar` scope must exist before
      the first publish.
- [ ] Keep the same version number across the CLI, PyPI and npm — one tag, three registries,
      released by one workflow.

### Definition of done for the packages

1. `pip install keelspar` and `npm i @keelspar/ksv` both open a container produced by the
   CLI, byte for byte.
2. Cross-implementation test: seal from Python, open from Node, verify against the same
   SHA-256 of the plaintext.
3. `LICENSE` and `THIRD-PARTY-NOTICES.md` ship inside every package.
4. Version parity check in CI: the tag `v0.3.0-beta.1` must equal the crate, wheel and npm
   versions, or the release fails.

---

## Considered, not promised

- A read-only pure-Python parser for `inspect`, so a container can be diagnosed without
  installing a binary.
- Optional compression before encryption (it must be before, or the redundancy leaks through
  the ciphertext length).
- Windows shell integration and a macOS Quick Action.
- Streaming verify for very large containers. (`--progress` landed in beta.4; what is still
  missing is a verify that does not need the whole container in memory.)

## Not planned

- A graphical application. The CLI and the library are the product.
- Any claim of being "stronger than AES". The claim is survivability of data.
- A hosted service. The container commands contain no network code, by design.
- **Automatic** updates — checks that run without being asked. `ksv self-update` exists and is
  signature-checked, but it only runs when you type it. A background updater would need a
  timer, a state file and a wider attack surface in a tool that holds your plaintext, and it
  buys nothing that `--check` in your own cron does not.

## How to influence the order

Open an issue describing your case: how large the files are, where they are stored, what
damage you actually see. Real constraints reorder this list faster than votes do.
