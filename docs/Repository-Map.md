# Repository Map

What every file is for, and which ones need care before you change them.

## Code

| Path | Role | Sensitivity |
|---|---|---|
| `src/format.rs` | KSV1 marker: field offsets, encoding, CRC, sync pattern | **high** — the byte layout is a compatibility promise |
| `src/vault.rs` | `seal` / `open` / `inspect` / `repair`, key hierarchy, scanning | **high** — the crypto path |
| `src/gf.rs` | GF(256) arithmetic (`0x11d`) | medium — arithmetic correctness |
| `src/rs.rs` | systematic Reed–Solomon encode/decode | medium |
| `src/lib.rs` | public library surface | medium — API stability |
| `src/main.rs` | CLI: argument parsing, output formatting | low |
| `src/gui.rs` | the desktop window; a thin shell over the same library calls | low |
| `src/armor.rs` | base64 armour for paste-safe messages | low — encoding only |
| `src/update.rs` | `self-update`: curl transport, Ed25519 verification, binary swap — behind the `self-update` feature | **high** — it writes an executable |
| `src/suggest.rs` | password suggestion, 62-character alphabet without look-alikes | low |
| `src/icon.rs` | the sail icon as pixels, plus a PNG encoder for `export-icon` | low — but the PNG chunks are hand-built |
| `src/output.rs` | where an output file goes when `-o` is omitted, size-capped reads | medium — it names files |
| `tests/vault.rs` | behavioural contract, 33 integration tests | **high** — a broken test hides a broken container |
| `tests/properties.rs` | property tests for GF(256) and Reed–Solomon, every loss pattern | medium |
| `tests/rs_differential.rs` | a second RS implementation written from the format document, compared with `src/rs.rs` | **high** — it is the only independent check of the codec |
| `tests/vectors.rs` | known-answer tests against a frozen container | **high** — a failure means the format moved |
| `tests/vectors/` | `basic.ksv`, its plaintext, and the documented hashes | **high** — never regenerate it |
| `fuzz/` | libFuzzer targets for the marker parser and whole containers | medium — nightly job |

## User-facing documentation

| Path | Content |
|---|---|
| `README.md` | front page: problem, demo transcript, performance, install, license |
| `docs/` | this wiki — start at [Home](Home.md) |
| `RELEASE_NOTES.md` | the text attached to a GitHub release |
| `CHANGELOG.md` | Keep a Changelog history |
| `ROADMAP.md` | what is planned, in what order |
| `SECURITY.md` | how to report a vulnerability |
| `CONTRIBUTING.md` | DCO, workflow, review expectations |
| `CODE_OF_CONDUCT.md` | Contributor Covenant 2.1 |
| `TRADEMARK.md` | what you may and may not call Keelspar / KSV1 |
| `THIRD-PARTY-NOTICES.md` | dependency licenses (console build) |
| `THIRD-PARTY-GUI.md` | dependency licenses (desktop window build) |
| `.cargo/config.toml` | tells Cargo to prefer versions that fit `rust-version` |
| `CITATION.cff` | how to cite the project |
| `NOTICE` | Apache-2.0 §4(d) attribution, required in redistributions |
| `signing-key.pub.pem` | Ed25519 public key for release signatures; the same key is compiled into `src/update.rs` |

## Assets

| Path | Content |
|---|---|
| `assets/demo.gif` | animated session on the first screen of the README |
| `assets/banner.svg` | README hero |
| `assets/diagram-pipeline.svg` | key hierarchy and data path |
| `assets/diagram-recovery.svg` | recovery after loss of 3 of 11 shards |
| `assets/diagram-format.svg` | KSV1 byte layout |
| `assets/og-image.png` | social preview (`Settings → Social preview`) |

## Packaging

| Path | Role |
|---|---|
| `packaging/ksv.desktop` | desktop entry for the window |
| `packaging/winget/`, `packaging/scoop/`, `packaging/homebrew/` | manifests with `<sha256>` placeholders filled from `SHA256SUMS` after a release |
| `docs/ksv.1` | man page, copied into the release archive |
| `scripts/completions/` | shell completions exactly as `ksv completion` prints them |
| `scripts/check-targets.sh` | type-checks the Windows, macOS and musl targets from one Linux box |

## Automation

| Path | Content |
|---|---|
| `.github/workflows/ci.yml` | build + test on Linux, Windows, macOS; `--selftest` against the built binary; CLI smoke test; lint pinned to one clippy version; `cargo audit`; a 1.88.0 MSRV build |
| `.github/workflows/release.yml` | on a `v*` tag: build five targets, self-test each binary, package (with man page and desktop entry), checksum, sign, attest provenance, optional VirusTotal submission, attach to the release, optional `cargo publish` |
| `.github/workflows/scorecard.yml` | weekly OpenSSF Scorecard run, published score |
| `.github/workflows/fuzz.yml` | nightly fuzzing, three minutes per target, crashes kept as artifacts |
| `.github/dependabot.yml` | weekly cargo + monthly Actions updates, crypto crates grouped |
| `.github/ISSUE_TEMPLATE/` | bug report, feature request, contact links |
| `.github/CODEOWNERS` | review routing for the sensitive paths |
| `.editorconfig`, `.gitattributes` | whitespace and line endings (LF everywhere, including on Windows) |

## Files that must never be regenerated casually

- `LICENSE` — changing it changes the deal for everyone who already forked.
- `NOTICE` — required by Apache-2.0 §4(d) in redistributions; the origin line is the point.
- `Cargo.lock` — committed on purpose: reproducible builds for a security tool.
- `assets/*.svg` — referenced by the README on the front page.

## Where to change what

| You want to | Edit |
|---|---|
| change a message printed by the CLI | `src/main.rs` |
| change a documented error string | `src/vault.rs` (the `Display` impl) and `docs/Troubleshooting.md` |
| add a test for a failure mode | `tests/vault.rs` |
| document a new flag | `src/main.rs` usage text, `README.md`, `docs/CLI-Reference.md`, `CHANGELOG.md` |
| bump the version | `Cargo.toml`, `CHANGELOG.md`, `CITATION.cff`, `RELEASE_NOTES.md` |
| add a release target | `.github/workflows/release.yml` and the table in `RELEASE_NOTES.md` |

## Version numbers live in four places

`Cargo.toml` (`version`), `CHANGELOG.md` (heading), `CITATION.cff` (`version`, `date-released`),
and the git tag. Keep them in step; a mismatch between the tag and `Cargo.toml` produces a
release whose binary reports a version nobody can match to a changelog entry.

Next: [Versioning and Roadmap](Versioning-and-Roadmap.md).
