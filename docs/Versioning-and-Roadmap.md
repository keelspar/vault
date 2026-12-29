# Versioning and Roadmap

## Three version numbers, three different promises

| Number | Where | Promise |
|---|---|---|
| **Crate version** `0.1.0-beta.2` | `Cargo.toml`, `ksv --version` | SemVer for the API and CLI |
| **Format version** `KSV1` (byte 20 of every marker) | `src/format.rs` | containers written today stay readable |
| **Git tag** `v0.1.0-beta.2` | repository | what exactly was built and released |

The format and the crate move independently. A 0.3 CLI still opens a 0.1 container; a 0.1
CLI refuses a hypothetical KSV2 container explicitly (unknown version byte) instead of
producing garbage.

## Current status: beta

`0.1.0-beta.2` is a **pre-release**, which has two practical consequences:

- `cargo install keelspar` skips it by design. Use
  `cargo install keelspar --version 0.1.0-beta.2`.
- GitHub marks the release as *Pre-release*; it will not be offered as "latest".

Beta means: the CLI surface may still change, the format will not. Not audited. Keep another
copy of anything irreplaceable, in another format.

## SemVer policy

- **Patch** (`0.1.1`) — bug fixes, no API change. `0.1.1` is the first one: the
  low-order X25519 fix, `ksv passwd`, an honest `inspect`, no empty file on a failed `open`.
- **Minor** (`0.2.0`) — new features; pre-1.0, breaking CLI changes are allowed here. The
  format does not break: a container's compatibility is guaranteed by its own version byte.
- **Major** (`1.0.0`) — the point at which breaking changes require a major bump and the
  format freeze becomes a permanent contract.

Deprecations: a flag or function is announced deprecated in `CHANGELOG.md` at least one minor
release before removal.

## Changelog discipline

Every user-visible change gets an entry in `CHANGELOG.md` under `Added`, `Changed`,
`Deprecated`, `Removed`, `Fixed` or `Security`. Entries describe behaviour, not commits. The
`[Unreleased]` section is the working area; the release process moves it under a version
heading with a date.

## Release process

1. Update `version` in `Cargo.toml`, `CHANGELOG.md`, `CITATION.cff`; refresh
   `RELEASE_NOTES.md`.
2. `cargo test --release --locked` and `cargo package --list`.
3. Commit, push to `main`, wait for green CI on all three operating systems.
4. On GitHub: **Releases → Draft a new release → tag `vX.Y.Z` → Publish**. For a beta, tick
   **Set as a pre-release**.
5. The `Release` workflow builds five targets, packages them with `LICENSE`, `NOTICE` and
   `THIRD-PARTY-NOTICES.md`, writes `SHA256SUMS`, and attaches everything to that release.
6. Publish the crate: `cargo publish`.
7. Verify from a clean machine: download the archive, check the hash, run `ksv --version`, and
   do the one-minute drill.

## Release checklist

In order, because the order matters:

1. `cargo test --locked`, `cargo clippy --all-targets -- -D warnings`, `cargo fmt --check`.
2. Bump the version in `Cargo.toml`, `CITATION.cff`, the README and the docs; update
   `CHANGELOG.md` and `RELEASE_NOTES.md`.
3. Commit, push, wait for CI to be green — including the MSRV job.
4. Create the tag **signed** (`git tag -s v0.1.0-beta.2 -m "..."` and push it, or use the
   GitHub UI with a signing key configured). The tag says who cut the release; the release
   assets say what is in it.
5. Publish the release as a pre-release with `RELEASE_NOTES.md` as the text and no assets: the
   workflow builds and attaches them.
6. Check the workflow: `Sign checksums` must print `Signature Verified Successfully`,
   attestations must be created, and `SHA256SUMS`, `SHA256SUMS.sig` and a bare `ksv-<target>`
   per platform must appear.
7. Install the published artefact once and run `ksv self-update --check` to see it work.
8. `cargo publish` runs by itself when a `CRATES_TOKEN` secret exists. Without it, publish by
   hand: `cargo publish --locked` from the tagged commit.

Pushing the tag is the whole release once the secrets are in place: the workflow builds, signs,
attests, attaches and publishes.

## Roadmap

Ordered by what unblocks users, not by what is interesting to write.

### 0.2 — practical scale

- **Streaming I/O** — seal and open files larger than RAM. The current memory ceiling is the
  most common complaint.
- **Separate shard files** — write `vault.ksv.0 … vault.ksv.n`, so `k` of `n` can live on
  different disks, machines or providers.
- **`ksv rekey`** — change the password by re-wrapping the DEK.
- **Faster decoding** — the GF(256) inner loop; target 300+ MB/s.
- **`docs/` + JSON test vectors** — a machine-readable conformance suite for independent
  implementations.

### 0.3 — ecosystems

- **`pip install keelspar`** — Python wrapper over the library, wheels per platform.
- **`npm i @keelspar/ksv`** — native N-API addon for Node backends, CLIs and Electron.
- **`@keelspar/ksv-wasm`** — wasm-bindgen build for browsers, Deno and edge workers; note
  that a browser build cannot rely on `OsRng` the same way.
- **Benchmarks in CI** — criterion baselines so performance regressions are visible.

### 1.0 — the promise becomes permanent

- **External audit** of the format and the implementation.
- **Post-quantum key wrapping** — hybrid X25519 + ML-KEM-768 around the DEK; 44 reserved bytes
  in every marker already exist for this.
- **Fuzzing** of the marker parser and the scanning rule (`cargo-fuzz`), run continuously.
- **Format 1.0 freeze** with a written compatibility guarantee and a governance document.

## Explicitly not planned

- A GUI application. The CLI plus the library is the product; GUIs belong to other projects.
- "Stronger than AES" marketing. The claim is survivability.
- A cloud service. The container commands contain no network code, by design.
- **Automatic** updates — checks that run without being asked. `ksv self-update` exists and is
  signature-checked, but it only runs when you type it: no timer, no state file, no background
  request. If you want a periodic check, put `ksv self-update --check` in your own cron.
- Compression. Compress before sealing.

## How to influence the order

Open an issue describing your case: how large the files are, where they live, what damage you
are actually seeing. Real constraints reorder this list faster than votes do.
