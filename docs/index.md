# Keelspar Vault

**Encrypted files that survive being destroyed.**

Keelspar Vault seals a file with XChaCha20-Poly1305 and then erasure-codes the ciphertext with
systematic Reed–Solomon over GF(256). Any `k` of `n` shards restore the file byte for byte, and
`repair` rebuilds missing shards **without the password**, because it only ever touches
ciphertext.

- Version: **0.1.0** · Format: **KSV1** · License: **Apache-2.0**
- Binaries: [releases](https://github.com/keelspar/vault/releases) · Source: [keelspar/vault](https://github.com/keelspar/vault)

> **Beta.** Not audited. Never the only copy of data you cannot afford to lose.

## Try it

```bash
ksv seal secret.db -o vault.ksv -p 'passphrase' --k 8 --parity 3
ksv shred vault.ksv -o damaged.ksv --count 3 --seed 7   # destroy 3 of 11 shards
ksv passwd vault.ksv -p 'old' --new-password 'new'     # re-key: plaintext never hits the disk
ksv verify damaged.ksv -p 'passphrase'                   # openable? nothing written
ksv scrub *.ksv --password-file pw.txt                    # nightly: exit 5 = heal it now, 4 = page
ksv open damaged.ksv -o restored.db -p 'passphrase'      # byte-identical
ksv repair damaged.ksv -o healed.ksv                     # needs no password
```

## Documentation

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
| Build it yourself | [Building from Source](Building-from-Source.md) |
| Use the window | [The desktop window](GUI.md) |
| Questions people actually ask | [FAQ](FAQ.md) |
| What is in the repository | [Repository Map](Repository-Map.md) |
| Where the project is going | [Versioning and Roadmap](Versioning-and-Roadmap.md) |
