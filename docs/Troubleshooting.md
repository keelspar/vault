# Troubleshooting

Platform quirks first, then every error message the tool can print, then the questions that
are really about expectations.

## Windows

**`ksv` is not recognised as an internal or external command.**
PowerShell does not execute programs from the current directory by name. Use `.\ksv.exe`, or
add the folder to `PATH`:

```powershell
$env:Path += ";$HOME\Tools\ksv"     # current session only
```

**"Windows protected your PC" on first launch.**
The binary is not code-signed. Click **More info → Run anyway**, or verify the SHA256 against
`SHA256SUMS` first and then run it. Declining is a defensible choice; signing certificates
cost money the project does not currently spend.

**Nothing happens for a second, then output appears.**
Windows Defender scans a new executable on first run. One-off.

**A path with spaces breaks.**
Quote it: `.\ksv.exe seal "C:\My Files\a.db" -o "C:\My Files\a.ksv" -p 'pass'`.

**`head -c` and `cmp` do not exist.**
They are Unix tools. Use the PowerShell equivalents in [Getting Started](Getting-Started.md):
`[IO.File]::WriteAllBytes` and `Get-FileHash`.

**Creating a test file:**

```powershell
$buf = New-Object byte[] 5000000
[Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($buf)
[IO.File]::WriteAllBytes("$HOME\Desktop\secret.db", $buf)
```

## macOS

**"cannot be opened because the developer cannot be verified."**
Right-click the binary → **Open**, or clear the quarantine flag:

```bash
xattr -d com.apple.quarantine ./ksv
```

**`sha256sum: command not found`** — use `shasum -a 256` instead.

## Linux

**`Permission denied`** — `chmod +x ksv`.

**musl build on glibc systems** — static binaries work everywhere; nothing to install.

---

## Every error message, and what it means

### `error: seal: missing -o` / `missing -p` / `missing input path`

A required argument is absent. The synopsis is printed after the error; `ksv --help` shows it
too.

### `error: seal: unknown option --pariy`

A flag nobody handles. This is deliberate: silently ignoring an unknown flag would let a typo
produce a weaker container than you asked for. Nothing was written.

### `error: bad parameter: k must be 1..=200`

`--k` outside the supported range.

### `error: bad parameter: k + parity must be <= 254`

Reed–Solomon over GF(256) addresses at most 254 shards. Reduce `--k` or `--parity`.

### `error: wrong password (key check value mismatch)`

The key check value — the first 8 bytes of the KEK's tag, stored in every marker — does not
match. Conclusion: the password is not the one used to seal, or the salt/parameters in the
marker were altered. This check happens before any ciphertext is touched, so it is not caused
by damage.

Try: keyboard layout, Caps Lock, quotes, trailing spaces, a different password you might have
used. Nothing else. There is no recovery path.

### `error: not enough shards: 5 of 8 needed — data is lost`

Fewer than `k` shards survive. This is an information limit, not a bug: the missing bytes
were never stored anywhere else in the file. Find another copy of the container, or accept
the loss. See [Recovery Runbook](Recovery-Runbook.md).

### `error: <path> already exists — pass --force to overwrite`

Every command that writes a file refuses to touch an existing path. Choose another name, or
add `--force` if you really mean to replace that file. This check exists because a mistyped
`-o` used to destroy data silently.

### `error: open: password file … is empty`

`--password-file` read a file whose first line is empty. Check the path and the secret.

### `error: open: missing password — use -p <pass>, -p - for stdin, or --password-file <path>`

No password source was given. Pick one.

### `error: no valid KSV1 shards found in the file`

No marker passed validation. Either the file is not a KSV1 container, or every marker and
sync pattern was destroyed. Check the first bytes: a container begins with
`89 4B 53 56 31 0D 0A 1A`.

### `error: shards from different containers mixed together`

Shards belonging to two different containers are present in one file. `inspect` reports them
as `foreign`; `open` refuses, because combining geometries would produce garbage. Separate
the files.

### `error: container is corrupt or was tampered with`

Marker and AEAD disagree after the password was accepted. Treat the file as hostile: restore
from a trusted copy rather than trying to "clean" it.

### `error: authentication failed: wrong key or modified data`

Payload AEAD failure. Same handling as above.

### `error: key derivation failed: …`

Argon2id rejected its parameters — this means a marker carries impossible KDF values, i.e.
corruption. It cannot happen with a container produced by `seal`.

---

## Behaviour that surprises people

**`ksv` with no arguments prints help and exits 0.** Intentional; nothing was attempted.

**A script needs to tell failures apart.** Exit codes are stable: `1` I/O or corrupt
container, `2` bad usage, `3` wrong password, `4` not enough shards. See
[CLI Reference](CLI-Reference.md).

**Sealing the same file twice gives different bytes.** Salt, DEK and nonces are random each
time. Containers are not reproducible — compare plaintext hashes, never container hashes.

**`inspect` works but `open` says wrong password.** The container is intact and the password
is not the right one. Two independent checks: CRC32 for structure, key check value for the
key.

**`inspect` shows 11/11 but `open` fails authentication.** Either the marker salt was edited
(detectable) or the password is wrong in a way that collides on 8 bytes (probability 2⁻⁶⁴ —
treat it as tampering).

**Sealing a 5 GB file fails or the machine swaps.** The whole file is read into memory in
0.1; expect ~1.4× its size in RAM. Streaming arrives in 0.2. Until then split large data into
parts and seal each part.

**It is slower than `gpg` on small files.** ~32 ms of Argon2id per container is the password
hardening doing its job. Reuse one container for many small files by packing them into an
archive first.

**`cargo install keelspar` installs nothing.**
`0.1.0-beta.2` is a pre-release and cargo skips pre-releases by design:

```bash
cargo install keelspar --version 0.1.0-beta.2
```

**A `SHA256SUMS` check fails after download.** The archive was corrupted in transit. Download
again; if it fails twice from the same mirror, use another one and tell us.

---

## When to open an issue

Open a normal issue for: crashes, wrong output, a mismatch between this documentation and
behaviour, platform-specific failures.

Do **not** open a public issue for a suspected security problem — see
[SECURITY.md](../SECURITY.md). Use private reporting or write to the address listed there.

Include `ksv --version`, the OS, the exact command, and the full error. Never attach a real
container or a real password; reproduce with `head -c 100000 /dev/urandom > test.bin`.
