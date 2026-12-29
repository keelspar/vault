# Getting Started

From a downloaded archive to a sealed container in five minutes, on Windows, macOS or
Linux.

## 1. Download

Open [releases](https://github.com/keelspar/vault/releases) and pick the archive for your
system:

| Platform | Archive |
|---|---|
| Windows 10/11, x86_64 | `ksv-0.1.0-x86_64-pc-windows-msvc.zip` |
| macOS, Apple Silicon | `ksv-0.1.0-aarch64-apple-darwin.tar.gz` |
| macOS, Intel | `ksv-0.1.0-x86_64-apple-darwin.tar.gz` |
| Linux, x86_64 (static, any distro) | `ksv-0.1.0-x86_64-unknown-linux-musl.tar.gz` |
| Linux, aarch64 (static) | `ksv-0.1.0-aarch64-unknown-linux-musl.tar.gz` |

Download `SHA256SUMS` too. Each archive contains the `ksv` binary, `LICENSE`, `NOTICE` and
`THIRD-PARTY-NOTICES.md`.

## 2. Verify the download

**Windows (PowerShell):**

```powershell
Get-FileHash .\ksv-0.1.0-x86_64-pc-windows-msvc.zip -Algorithm SHA256
```

Compare the `Hash` value with the matching line in `SHA256SUMS`. They must be identical.

**Linux:**

```bash
sha256sum -c SHA256SUMS --ignore-missing
```

**macOS:**

```bash
shasum -a 256 -c SHA256SUMS --ignore-missing
```

If a hash does not match, delete the file and download again. Never run a binary whose hash
you could not confirm.

**Check who built it.** Every release is attested: GitHub records that these exact files came
out of this repository's release workflow, and the record can be verified without trusting the
maintainer:

```bash
gh attestation verify ksv-0.1.0-x86_64-unknown-linux-musl.tar.gz --repo keelspar/vault
```

**Check the checksums themselves.** `SHA256SUMS` is signed; `SECURITY.md` has the one
`openssl` command that verifies the signature and the key fingerprint to compare.

**Rebuild it.** The release binaries are reproducible: same compiler, same source, same bytes.
The commands are in [Building from Source](Building-from-Source.md#reproducible-builds).

**Optional second opinion:** release archives are submitted to VirusTotal by the release
workflow. Paste the hash from `SHA256SUMS` after
`https://www.virustotal.com/gui/file/` to see the report. An unsigned Rust binary sometimes
trips one or two heuristic engines; read the report, don't just count red entries.

## 3. Unpack and run

**Windows.** Extract the zip, for example to `C:\Users\<you>\Tools\ksv\`. The binary is
`ksv.exe`.

Two Windows-specific notes:

- **Unsigned binary.** The first launch may show *"Windows protected your PC"*. Click
  **More info → Run anyway**, or don't — refusing to run unsigned binaries is a reasonable
  position too.
- **PowerShell does not run programs from the current folder by name.** Use `.\ksv.exe`.
  In `cmd.exe` plain `ksv.exe` works.

```powershell
cd $HOME\Tools\ksv
.\ksv.exe --version
.\ksv.exe --help
```

**Linux / macOS:**

```bash
tar xzf ksv-0.1.0-x86_64-unknown-linux-musl.tar.gz
cd ksv-0.1.0-x86_64-unknown-linux-musl
chmod +x ksv
./ksv --version
```

Move the binary somewhere on your `PATH` if you want to call it as plain `ksv`:

```bash
sudo install -m 0755 ksv /usr/local/bin/ksv
```

## 4. Seal something

Create a throwaway file first, so mistakes cost nothing.

**Windows:**

```powershell
$buf = New-Object byte[] 5000000
[Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($buf)
[IO.File]::WriteAllBytes("$HOME\Desktop\secret.db", $buf)
.\ksv.exe seal $HOME\Desktop\secret.db -o $HOME\Desktop\vault.ksv -p 'my passphrase' --k 8 --parity 3
```

**Linux / macOS:**

```bash
head -c 5000000 /dev/urandom > /tmp/secret.db
./ksv seal /tmp/secret.db -o /tmp/vault.ksv -p 'my passphrase' --k 8 --parity 3
```

You now have `vault.ksv` — one file, about 1.4× the size of the original, holding 8 data
shards and 3 parity shards. Delete the original when you are satisfied that the container
opens.

## 5. Prove to yourself that it heals

```bash
ksv shred vault.ksv -o damaged.ksv --count 3 --seed 7   # wipe 3 of 11 shards
ksv passwd vault.ksv -p 'old' --new-password 'new'     # re-key: plaintext never hits the disk
ksv inspect damaged.ksv                                 # present 8/11, openable
ksv open damaged.ksv -o restored.db -p 'my passphrase'
ksv repair damaged.ksv -o healed.ksv                    # no password needed
ksv inspect healed.ksv                                  # present 11/11, damage 0.0%
```

Confirm the round trip was exact:

**Windows:**

```powershell
(Get-FileHash secret.db).Hash -eq (Get-FileHash restored.db).Hash   # True
```

**Linux / macOS:**

```bash
cmp secret.db restored.db && echo identical
```

Do this drill once with a test file. You want to have seen the recovery work *before* the
day you need it.

## 6. Now seal something real

```bash
ksv seal important.tar -o important.ksv -p 'long passphrase' --k 8 --parity 3
```

Then read [Choosing Geometry](Choosing-Geometry.md) if your data is large, small, or stored
somewhere hostile, and [Backup Operations](Backup-Operations.md) before you make this your
routine.

## 7. Updating

```bash
ksv self-update --check    # what is the newest release?
ksv self-update            # download it and verify it, install nothing
ksv self-update --yes      # verify, then replace this binary
```

The signature check is the point of the command: `SHA256SUMS` is signed with a key whose public
half is compiled into your binary, and the binary you download has to match that signed list. If
either check fails, nothing is written.

If you installed through `cargo`, `scoop` or `winget`, update through the same channel instead —
`self-update` replaces the file it was installed as, which works, but your package manager will
not know about it.

Want a binary that cannot update itself at all? Build one:

```bash
cargo install keelspar --version 0.1.0 --no-default-features
```

## Things to know before you trust it

- **The password is the only key.** Lose it and the data is gone. There is no reset, no
  recovery question, no support line.
- **Not audited.** Beta software. Keep a second copy in another format until 1.0.
- **The whole file is read into memory.** Sealing 1 GB needs roughly 1.4 GB of free RAM.
- **A password given with `-p` lands in your shell history.** For real data use
  `--password-file <path>` or pipe it with `-p -`.
- **`-o` will not overwrite an existing file** unless you add `--force`. If a command stops
  with `already exists`, that is the tool refusing to destroy something by accident.

Next: [CLI Reference](CLI-Reference.md).
