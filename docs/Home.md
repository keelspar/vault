# Keelspar Vault — documentation

**Encrypted files that survive being destroyed.**

Keelspar Vault seals a file with XChaCha20-Poly1305 and then erasure-codes the ciphertext
with systematic Reed–Solomon over GF(256). Any `k` of `n` shards restore the file byte for
byte, and `repair` rebuilds the missing shards **without the password**, because it only
ever touches ciphertext.

- Version: **0.1.0** · Container format: **KSV1** · License: **Apache-2.0**
- Binaries: [releases](https://github.com/keelspar/vault/releases)
- Source: [github.com/keelspar/vault](https://github.com/keelspar/vault)

> **Beta.** Not audited. Never the only copy of data you cannot afford to lose.

---

## Start here

| If you want to… | Read |
|---|---|
| Install it and seal your first file in five minutes | [Getting Started](Getting-Started.md) |
| Know exactly what every command and flag does | [CLI Reference](CLI-Reference.md) |
| Choose `--k` and `--parity` for your data | [Choosing Geometry](Choosing-Geometry.md) |
| Understand what the tool actually protects you from | [Threat Model](Threat-Model.md) |
| Recover a file that is already damaged | [Recovery Runbook](Recovery-Runbook.md) |
| Run this as part of a real backup routine | [Backup Operations](Backup-Operations.md) |
| See why the design works | [How It Works](How-It-Works.md) |
| Implement a compatible reader or writer | [KSV1 Format](KSV1-Format.md) |
| Fix an error message | [Troubleshooting](Troubleshooting.md) |
| Build it, test it, hack on it | [Building from Source](Building-from-Source.md) · [Repository Map](Repository-Map.md) |
| Know what is planned and how versions work | [Versioning and Roadmap](Versioning-and-Roadmap.md) |
| Find a plain answer to a plain question | [FAQ](FAQ.md) |

---

## The one-minute version

```bash
ksv seal secret.db -o vault.ksv -p "passphrase" --k 8 --parity 3
ksv shred vault.ksv -o damaged.ksv --count 3 --seed 7   # destroy 3 of 11 shards
ksv passwd vault.ksv -p 'old' --new-password 'new'     # re-key: plaintext never hits the disk
ksv inspect damaged.ksv                                  # 8/11 present — openable
ksv open damaged.ksv -o restored.db -p "passphrase"      # byte-identical
ksv verify damaged.ksv -p "passphrase"                   # openable? writes nothing
ksv scrub damaged.ksv --password-file pw.txt --repair-dir healed-dir/  # nightly check + heal
ksv repair damaged.ksv -o healed.ksv                     # needs no password
ksv open healed.ksv --stdout -p "passphrase" | tar -x    # straight into a pipe
```

`sha256(restored.db) == sha256(secret.db)`.

---

## What this project refuses to claim

- It is **not** "stronger encryption than AES". The cipher is standard, well-reviewed AEAD.
  What is unusual here is **survivability**, not cryptographic strength.
- It is **not** audited, and it is not a replacement for a backup strategy — it is a
  property you add *to* files inside one.
- It does **not** protect a machine that is already compromised, and it cannot help you if
  you lose the password.
