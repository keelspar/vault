<div align="center">

<img src="assets/banner.svg" alt="Keelspar Vault — load-bearing encryption" width="100%" />

# Keelspar Vault

**Encrypted files that survive being destroyed.**

A container that is sealed with standard AEAD and then erasure-coded, so losing part<br />
of the file — a wiped block, a truncated upload, a dying drive — does not lose the data.

<br />

[![Release](https://img.shields.io/github/v/release/keelspar/vault?include_prereleases&style=for-the-badge&color=4A90D9&labelColor=0D1219)](https://github.com/keelspar/vault/releases)
[![CI](https://github.com/keelspar/vault/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/keelspar/vault/actions/workflows/ci.yml)
[![crates.io](https://img.shields.io/crates/v/ksv?style=for-the-badge&color=4A90D9&labelColor=0D1219)](https://crates.io/crates/ksv)
[![License](https://img.shields.io/badge/license-Apache--2.0-0D1219?style=for-the-badge&labelColor=0D1219)](LICENSE)
[![Status](https://img.shields.io/badge/status-beta-0D1219?style=for-the-badge&labelColor=0D1219)](ROADMAP.md)
[![Format](https://img.shields.io/badge/format-KSV1-0D1219?style=for-the-badge&labelColor=0D1219)](#the-format)

<br />

<a href="https://github.com/keelspar/vault/stargazers">
  <img src="https://img.shields.io/badge/⭐_Star_this_repo-if_it_saved_your_data-4A90D9?style=for-the-badge" alt="Star this repo" />
</a>

</div>

> **If this saved a file of yours, star the repository.** Stars are how a maintainer decides
> what to build next, and how a stranger decides whether a project is still alive. One click,
> no account needed.

<br />

<div align="center">
<img src="assets/demo.gif" alt="Sealing a 2 MB file, destroying 3 of its 11 shards, and restoring it byte for byte" width="100%" />
<br />
<sub>A real session: 2 MB sealed, 3 of 11 shards destroyed, the file comes back byte for byte.</sub>
</div>

---

## The problem with encrypted files

Ciphertext has no redundancy and no map. One damaged block and the file is gone — not
corrupted in a way a tool can fix, but **gone**, because there is nothing left to tell you
what the missing bytes were supposed to be.

| | Plain data | Encrypted data |
|---|---|---|
| Bit rot is detected | often | yes (AEAD) |
| Bit rot is **repaired** | `par2`, RAR recovery records | **almost never** |
| Needs a sidecar index file | usually yes | yes |
| Repair without the key | n/a | **impossible** |

Keelspar Vault closes that gap: every shard carries a self-describing marker — a finder
pattern, the way a QR code survives being smudged, torn or half-covered — so any surviving
fragment still knows how the whole container was built.

## How it works

<img src="assets/diagram-pipeline.svg" alt="Key hierarchy and data path" width="100%" />

Passwords never touch the data directly. A password derives a **KEK**, the KEK wraps a
random **DEK**, and the DEK seals the payload. Changing the password re-wraps 32 bytes
instead of re-encrypting the archive.

The container geometry (`k`, `n`, length) is bound into the AEAD associated data: edit a
marker and decryption fails instead of silently producing garbage.

## Surviving destruction

<img src="assets/diagram-recovery.svg" alt="Recovery after loss of three of eleven shards" width="100%" />

Real transcript, 2 MB file, 8 data + 3 parity shards:

```console
$ ksv seal secret.db -o vault.ksv -p "pass" --k 8 --parity 3
  container      2885198 bytes  (1.38x overhead)
  shards         8 data + 3 parity = 11 total

$ ksv shred vault.ksv -o damaged.ksv --count 3 --seed 7   # physically zero 3 shards
$ ksv inspect damaged.ksv
  present        8/11
  missing        [5, 9, 10]
  damage         27.3%
  status         openable — enough shards survive

$ ksv open damaged.ksv -o restored.db -p "pass"
$ ksv repair damaged.ksv -o healed.ksv               # no password required
  before         8/11 shards present
  after          11/11 shards present
```

`sha256(restored.db) == sha256(secret.db)` — byte for byte.

**Repair runs on ciphertext.** A backup host, a storage provider or an SRE can heal shards
it has no ability to read. That property alone is worth the format.

## Updates, and the only time ksv uses a network

`seal`, `open`, `inspect`, `repair` and `shred` open no sockets: they read the file you name,
write the file you name, and print. Randomness comes from the operating system. The binary runs
on an air-gapped machine, and `cargo build --release --no-default-features` compiles the update
code out entirely.

`ksv self-update` is the one command that touches a network, and it never runs on its own:

```bash
ksv self-update --check    # what is the newest release?
ksv self-update            # download and verify it, install nothing
ksv self-update --yes      # verify, then replace this binary
```

It downloads through the system `curl`, so no TLS stack is compiled into ksv. Trust does not
come from the transport: every release publishes `SHA256SUMS` and an Ed25519 signature over its
exact bytes, and the public key is compiled into the binary —
`929cc6fd784c9b09239eb3232bd9691a4d81e808b37f8501575e41380124bc37`. If the signature or the
`sha256` does not match, nothing is written anywhere. Verifying by hand is one command, in
[SECURITY.md](SECURITY.md).

Releases are also attested by GitHub Actions — `gh attestation verify <file> --repo
keelspar/vault` — and reproducible: the same compiler and the same source produce the same
bytes. `tests/vectors/` holds a known-answer container that any independent reader of the
format can test against.

## The format

<img src="assets/diagram-format.svg" alt="KSV1 byte layout" width="100%" />

A 128-byte marker in every shard repeats the entire geometry: sync pattern, `k`, `n`, shard
index, shard length, original length, KDF salt and parameters, key check value, and a CRC32
over the marker itself. Shards are located by scanning for the sync pattern at **any
offset**, so shifted, truncated and reordered files still open.

## Performance

20 MB, single core, release build:

| k | parity | overhead | max shard loss | seal | open after loss |
|---|---|---|---|---|---|
| 8 | 2 | 1.25× | 20% | 85 MB/s | 0.5 s |
| 16 | 3 | 1.19× | 16% | 88 MB/s | 0.7 s |
| 32 | 4 | 1.13× | 11% | 87 MB/s | 1.2 s |
| 64 | 8 | 1.13× | 11% | 55 MB/s | 2.1 s |

Argon2id adds ~32 ms to every container on purpose. That is the cost of one guess against a
stolen file, which is what makes a stolen file uninteresting to guess at.

## Install

**From crates.io.** The crate and the binary carry the same name, so there is nothing to
remember:

```bash
cargo install ksv
```

Building from a registry resolves dependencies fresh; if a dependency raises its own
compiler requirement later, old compilers feel it first. `cargo install ksv --locked`
builds exactly the versions this release was tested with, which is the answer if a
resolution error ever mentions `rustc`.

Before `0.1.3` the crate was published as `keelspar` — same code, wrong name. Every
version under that name, betas included, is yanked, so `cargo install keelspar` resolves
nothing today. Existing lockfiles that already name it keep building, and files sealed by
those builds still open in `ksv`.

**From git** — always the latest commit, no waiting for a release:

```bash
cargo install --git https://github.com/keelspar/vault
```

**From source** — this repository *is* the source:

```bash
git clone https://github.com/keelspar/vault
cd vault && cargo build --release
./target/release/ksv --help
```

**Prebuilt binaries** for Linux, macOS and Windows are attached to every
[release](https://github.com/keelspar/vault/releases). Verify, then run:

```bash
curl -LO https://github.com/keelspar/vault/releases/download/v0.1.0/ksv-0.1.0-x86_64-unknown-linux-musl.tar.gz
curl -LO https://github.com/keelspar/vault/releases/download/v0.1.0/SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing
```

The release workflow submits every archive to VirusTotal. Take the hash printed above and
open `https://www.virustotal.com/gui/file/<hash>` — the report is usually there within minutes
of publication.

```
ksv seal     <in>     -o <out.ksv> [password] [--k 8] [--parity 3] [--fast-kdf] [--armor]
ksv open     <in.ksv> (-o <out> | --stdout) [password]
ksv verify   <in.ksv> [password]              # is it still openable? writes nothing
ksv scrub    <file-or-dir>… [--recursive] [--key <f>|--password-file <f>] [--repair-dir <d>]
                                              # nightly health check; exit 5 = damage, still openable
ksv inspect  <in.ksv> [--json] [--deep]         # --deep reads payloads, not just markers
ksv repair   <in.ksv> -o <healed.ksv>         # no password — ciphertext only
ksv shred    <in.ksv> -o <damaged.ksv> --count 3 [--seed 7]
ksv passwd   <in.ksv> -p <old> --new-password <new>   # re-key, in place, plaintext never on disk
ksv completion <bash|zsh|fish|powershell>
ksv export-icon <file.png>
ksv --selftest                                 # does this binary work here?
ksv --version
```

The password can be given as `-p <pass>`, piped with `-p -`, or read from a file with
`--password-file <path>`. Nothing is overwritten without `--force`, and `inspect --json`
plus distinct exit codes make the tool scriptable:

| Exit | Meaning |
|---|---|
| `0` | success |
| `1` | I/O error, corrupt container, output file exists |
| `2` | bad usage |
| `3` | wrong password |
| `4` | not enough shards, or every shard destroyed — the data is lost |
| `5` | `scrub`: damage found, but every container still opens — repair while you can |

## A window, if you would rather not use a terminal

`ksv-gui` is the same program with two tabs: **Text** (encrypt a message into a block you can
paste into a chat) and **Files** (drag a file in, get `.ksv` out). It shares every line of the
container implementation with the console binary — the same functions, the same format, the same
errors — and contains no network code, no telemetry and no settings file.

```bash
cargo build --release --features gui    # ./target/release/ksv-gui
```

The release archives include it as `ksv-gui-<version>-<target>`, next to the console builds.
Text messages travel between the two: `ksv seal note.txt -o note.asc --armor` writes the same
`-----BEGIN KSV MESSAGE-----` block the window produces, and `ksv open note.asc` reads either
form. Details and the honest list of limits: [docs/GUI.md](docs/GUI.md).

## Beta

This is **v0.2.0**. It is not audited and it must not be your only copy of anything you
cannot afford to lose. KSV1 is frozen: files sealed with it open in every future build. KSV2 is
still a draft and may change before 1.0 — 0.2.0 itself changed the recipient schedule, so
recipient-mode containers sealed by 0.1.x do not open in this build (they say so, with exit
code 3; password containers are unaffected).

Recipients are sealed to with **X-Wing** (`X25519` + `ML-KEM-768`, the combiner from
`draft-connolly-cfrg-xwing-kem-11` and HPKE's `MLKEM768-X25519`), so a stored container is not
retroactively readable by a quantum computer, and the two halves are bound to the ciphertext
rather than merely concatenated. See [docs/KSV2-Format.md](docs/KSV2-Format.md) for the
reasoning. [ROADMAP.md](ROADMAP.md) lists what is still missing — ML-DSA container signatures,
M-of-N secret sharing, npm and PyPI packages.

## License

**Apache-2.0** — use it, fork it, ship it, sell it. One condition of the license, and one
courtesy we ask for:

- **[NOTICE](NOTICE)** must travel with any redistribution or derivative work
  (Apache-2.0 §4(d)), and it states the origin: *Based on Keelspar Vault — © Keelspar.*
- If you build something on top, say so where people can see it. The recommended line is
  in [TRADEMARK.md](TRADEMARK.md):

  ```markdown
  Based on [Keelspar Vault](https://github.com/keelspar/vault) — © Keelspar — Apache-2.0
  ```

The **name and logo are not** covered by the code license (Apache-2.0 §6): a fork may not
call itself Keelspar. Implementations of the KSV1 format are welcome under any license and
may call themselves "KSV1-compatible". Third-party crates and their licenses are listed in
[THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).

## Documentation

Full documentation lives in [`docs/`](docs/Home.md):

- **[Getting Started](docs/Getting-Started.md)** — install, verify, seal your first file
- **[CLI Reference](docs/CLI-Reference.md)** — every command, option, exit code and error message
- **[Choosing Geometry](docs/Choosing-Geometry.md)** — what `--k` and `--parity` actually buy you
- **[How It Works](docs/How-It-Works.md)** — key hierarchy, erasure coding, why repair needs no password
- **[KSV1 Format](docs/KSV1-Format.md)** — the byte layout, field by field, for independent readers
- **[Threat Model](docs/Threat-Model.md)** — what it protects against, and what it does not
- **[Recovery Runbook](docs/Recovery-Runbook.md)** and **[Backup Operations](docs/Backup-Operations.md)** — how to use it for real
- **[Troubleshooting](docs/Troubleshooting.md)** and **[FAQ](docs/FAQ.md)**

## Contributing

Issues and pull requests are welcome — read [CONTRIBUTING.md](CONTRIBUTING.md) first. Every
commit needs a `Signed-off-by` line (DCO); you keep your copyright.

## Security

Please do not open a public issue for a vulnerability.
Use [private reporting](https://github.com/keelspar/vault/security/advisories/new) or write
to **mailkeelspar@gmail.com** — details in [SECURITY.md](SECURITY.md).

<div align="center">
<br />
<a href="https://github.com/keelspar/vault/stargazers">
  <img src="https://img.shields.io/badge/⭐_Star_Keelspar_Vault-0D1219?style=for-the-badge&logo=github&logoColor=white" alt="Star Keelspar Vault" />
</a>
<br /><br />
<sub>Keelspar — load-bearing encryption</sub>
</div>
