<div align="center">

<img src="assets/banner.svg" alt="Keelspar Vault — load-bearing encryption" width="100%" />

# Keelspar Vault

**Encrypted files that survive being destroyed.**

A container that is sealed with standard AEAD and then erasure-coded, so losing part<br />
of the file — a wiped block, a truncated upload, a dying drive — does not lose the data.

<br />

[![Release](https://img.shields.io/github/v/release/keelspar/vault?include_prereleases&style=for-the-badge&color=4A90D9&labelColor=0D1219)](https://github.com/keelspar/vault/releases)
[![CI](https://github.com/keelspar/vault/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/keelspar/vault/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-0D1219?style=for-the-badge&labelColor=0D1219)](LICENSE)
[![Status](https://img.shields.io/badge/status-beta-0D1219?style=for-the-badge&labelColor=0D1219)](ROADMAP.md)
[![Format](https://img.shields.io/badge/format-KSV1-0D1219?style=for-the-badge&labelColor=0D1219)](#the-format)

<br />

<a href="https://github.com/keelspar/vault/stargazers">
  <img src="https://img.shields.io/badge/⭐_Star_this_repo-if_it_saved_your_data-4A90D9?style=for-the-badge" alt="Star this repo" />
</a>

</div>

> **A star is the only payment we ask for.** It is how we decide which platform to build
> next, and it is the first thing an auditor, a contributor or an investor looks at. If
> Keelspar Vault saved even one file of yours, press the ⭐ in the top-right corner — it
> takes a second and it genuinely moves the project forward.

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

Argon2id adds ~32 ms per container on purpose: it is the cost of a password that cannot be
brute-forced on a stolen laptop.

## Install

**From crates.io.** The beta is a pre-release, and `cargo install` skips pre-releases by
design — name the version explicitly:

```bash
cargo install keelspar --version 0.1.0-beta.1
```

Once the stable `0.1.0` is out, plain `cargo install keelspar` works.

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
curl -LO https://github.com/keelspar/vault/releases/download/v0.1.0-beta.1/ksv-0.1.0-beta.1-x86_64-unknown-linux-musl.tar.gz
curl -LO https://github.com/keelspar/vault/releases/download/v0.1.0-beta.1/SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing
```

```
ksv seal    <in>     -o <out.ksv> -p <password> [--k 8] [--parity 3] [--fast-kdf]
ksv open    <in.ksv> -o <out>     -p <password>
ksv inspect <in.ksv>
ksv repair  <in.ksv> -o <healed.ksv>          # no password — ciphertext only
ksv shred   <in.ksv> -o <damaged.ksv> --count 3 [--seed 7]
ksv --version
```

## Beta

This is **v0.1.0-beta**. It is not audited and it must not be your only copy of anything you
cannot afford to lose. The container format is frozen for beta: files sealed today will open
in every future 0.x and 1.x build. See [ROADMAP.md](ROADMAP.md) for npm and PyPI packages,
streaming for multi-gigabyte files, and post-quantum key wrapping.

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
