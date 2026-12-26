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
| `tests/vault.rs` | behavioural contract, 13 integration tests | **high** — a broken test hides a broken container |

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
| `THIRD-PARTY-NOTICES.md` | dependency licenses |
| `CITATION.cff` | how to cite the project |
| `NOTICE` | Apache-2.0 §4(d) attribution, required in redistributions |

## Assets

| Path | Content |
|---|---|
| `assets/banner.svg` | README hero |
| `assets/diagram-pipeline.svg` | key hierarchy and data path |
| `assets/diagram-recovery.svg` | recovery after loss of 3 of 11 shards |
| `assets/diagram-format.svg` | KSV1 byte layout |
| `assets/og-image.png` | social preview (`Settings → Social preview`) |

## Automation

| Path | Content |
|---|---|
| `.github/workflows/ci.yml` | build + test on Linux, Windows, macOS; CLI smoke test; non-blocking lint |
| `.github/workflows/release.yml` | on a `v*` tag: build five targets, package, checksum, attach to the release |
| `.github/dependabot.yml` | weekly cargo + monthly Actions updates, crypto crates grouped |
| `.github/ISSUE_TEMPLATE/` | bug report, feature request, contact links |
| `.github/CODEOWNERS` | review routing for the sensitive paths |
| `rust-toolchain.toml` | pins `stable` (components are installed by the lint job) |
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
