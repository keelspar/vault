# CLI Reference

```
ksv seal     <in>     -o <out.ksv> [password] [--k 8] [--parity 3] [--fast-kdf] [--armor]
                      [--quiet] [--json] [--progress] [--dry-run]
                      [--ksv2 [--chunk 65536] [--to <pub>]…]
ksv open     <in.ksv> (-o <out> | --stdout) [password | --key <file>] [--force] [--quiet]
                      [--json] [--progress] [--dry-run]
ksv verify   <in.ksv> [password] [--quiet] [--json] [--progress]
ksv scrub    <file-or-dir>… [--recursive] [--key <f> | --password-file <f>]
                      [--repair-dir <d>] [--force] [--json] [--quiet]
ksv inspect  <in.ksv> [--json] [--quiet] [--deep]
ksv repair   <in.ksv> -o <healed.ksv> [--force] [--progress] [--dry-run]
ksv shred    <in.ksv> -o <damaged.ksv> --count 3 [--seed 7] [--force] [--progress] [--dry-run]
ksv passwd   <in.ksv> [-o <out.ksv>] -p <old> (--new-password <new> | --new-password-file <f>)
                      [--force] [--quiet] [--json]
ksv keygen   [-o <ksv.key>] [--force] [--quiet] [--json]
ksv armor    <in.ksv> [-o <out.asc>] [--force] [--dry-run]
ksv dearmor  <in.asc> [-o <out.ksv>] [--force] [--dry-run]
ksv completion <bash|zsh|fish|powershell>
ksv export-icon <file.png>
ksv --selftest
ksv --version
ksv --help
```

Options may appear before or after the input path. Unknown options are rejected with an
error — a typo like `--pariy 3` will never silently fall back to a default.

## Password, three ways

| How | Flag | When |
|---|---|---|
| On the command line | `-p 'passphrase'` | scripts, tests, throwaway containers |
| From stdin | `-p -` | piping from a secret manager: `pass show ksv \| ksv open …` |
| From a file | `--password-file /run/secrets/ksv` | cron jobs and services; only the first line is read, the trailing newline is stripped |

`-p 'passphrase'` lands in shell history and, on Linux, in the process list — it is the
convenient option, not the safe one. `--password-file` is what a scheduled job should use.

An empty password is refused from all three sources: `-p ""` is usually an unset shell
variable, and a container sealed against nothing opens for anyone holding the file. Passing
`-p` together with `--password-file` is also an error — picking one silently would leave the
user believing the other was used.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | success (also for `--help`, `--version`, and for running `ksv` with no arguments) |
| `1` | failure: I/O error, corrupt container, **output file already exists** |
| `2` | bad usage: unknown option, missing or extra argument, empty password, `-o` pointing at the input, unparsable number |
| `3` | wrong password (key check value mismatch) |
| `4` | not enough shards, a container whose every shard is destroyed, or `inspect` of a container that cannot be opened — the data is lost |
| `5` | `scrub` only: damage found, but every container still opens — repair while you can |

Scripts can rely on these:

```bash
ksv inspect backup.ksv --json | jq -r .status   # openable / lost
ksv open backup.ksv -o /tmp/out -p - < /run/secrets/ksv || exit $?
```

There is no partial success: a container is either written completely or an error is
reported and nothing is written.

`inspect` exits `0` when the report describes a container that can be opened, and `4` when it
cannot — the same code `open` gives for that file. It prints the report either way, so
`ksv inspect x.ksv || echo "lost"` works without parsing text.

## Never overwriting by accident

Every command that writes a file refuses to touch an existing path:

```
$ ksv seal secret.db -o report.txt -p 'pass'
error: report.txt already exists — pass --force to overwrite
```

A device or a pipe is not a file that could be overwritten, so `ksv open x.ksv -o /dev/null`
works without `--force` — useful for checking a container without leaving plaintext behind.

`--force` never applies to the input: `-o` may not name the file being read, because
`ksv open note.ksv -o note.ksv --force` would replace the container with its own plaintext.
That case is a usage error (exit `2`), not an overwrite.

`--force` is the explicit opt-in, on `seal`, `open`, `repair` and `shred`. This is not
politeness: without it, a mistyped `-o` silently destroys whatever was at that path, and a
tool that promises not to lose data must not lose data by itself.

The check is not merely optimistic. The temporary file is created with `create_new`, so
anything that appears at that path in the meantime — including a swapped-in symlink — is not
followed.

### An output is complete or it does not exist

Outputs are written to a sibling temporary file, flushed with `fsync`, and only then renamed
over the target. `rename` inside one directory is atomic, so a kill, a full disk or a power
cut leaves either the previous file or the complete new one — never half a container that
looks like a success. The directory entry is flushed too, or the rename itself could be
undone by a power cut while the data is already on the platter.

Output files get mode `0600` on Unix whatever the umask says, and the temporary file is
removed on every failure path. This is true of `open` in both formats: a wrong password
leaves nothing behind, and `--force` over an existing file leaves the existing bytes
alone until the last chunk authenticates. Devices and pipes (`-o /dev/null`, `-o /dev/stdout`) are
written straight through: they have no name to rename and no mode to set.

---

## `ksv seal`

Encrypt a file and split the ciphertext into `n = k + parity` shards, all stored inside one
output file.

```bash
ksv seal secret.db -o vault.ksv -p "passphrase" --k 8 --parity 3
```

Output:

```
sealed  secret.db  ->  vault.ksv
  plaintext      2097152 bytes
  container      2885198 bytes  (1.38x overhead)
  shards         8 data + 3 parity = 11 total
  survivable     loss of any 3 shard(s)
  time           47.3 ms
```

| Option | Default | Meaning |
|---|---|---|
| `-o`, `--out` | required | output container path |
| password | required | `-p <pass>`, `-p -` (stdin) or `--password-file <f>` |
| `--k` | `8` | data shards; `1..=200` |
| `--parity` | `2` | extra shards; `k + parity <= 254` |
| `--fast-kdf` | off | cheap Argon2id (8 MiB, 1 pass) — **tests and demos only** |
| `--armor` | off | write the container as paste-safe base64 text (`-----BEGIN KSV MESSAGE-----`); `open` and `inspect` detect it automatically |
| `--force` | off | overwrite the output file if it exists |

The output file replaces the input at no point: the original stays untouched.

## `ksv open`

Decrypt a container. Works from any `k` surviving shards, in any order, at any offset.

```bash
ksv open damaged.ksv -o restored.db -p "passphrase"
```

| Option | Meaning |
|---|---|
| `-o`, `--out` | where to write the plaintext |
| `--stdout` | write the plaintext to stdout instead of a file, for pipes |
| password | `-p <pass>`, `-p -` (stdin) or `--password-file <f>` |
| `--force` | overwrite the output file if it exists |
| `--quiet` | no summary lines; errors still go to stderr |
| `--json` | one JSON object on stdout instead of the summary |

Failure is explicit: a wrong password says so before any ciphertext is touched, and a
container with too few shards says how many are present.

`--stdout` makes the tool a normal pipe citizen: the bytes go out, the progress lines go to
stderr, and a failure part-way still exits non-zero, so `set -o pipefail` catches it.

```bash
ksv open archive.ksv --stdout -p - < /run/secrets/ksv | tar -x -C /restore
ksv open photo.ksv --stdout -p "$PW" > photo.jpg
```

`--stdout` and `-o` are mutually exclusive, and so are `--stdout` and `--json`: two things
cannot own the same stream.

## `ksv verify`

Answers one question — *can this container still be opened with this password?* — and writes
nothing. The plaintext is decrypted in memory, checked, and wiped; no file appears next to
the container, which is exactly what you want when the answer might be "no".

```bash
ksv verify backup.ksv -p "passphrase"
```

```
verified  backup.ksv  ok
  plaintext      4194304 bytes  (decrypted in memory, nothing written)
  shards         12/12 present
  key id         126445fdebc05b26
  time           412.6 ms
```

| Option | Meaning |
|---|---|
| password | `-p <pass>`, `-p -` (stdin) or `--password-file <f>` |
| `--quiet` | no output at all, only the exit code |
| `--json` | `{"ok":true,"file":…,"plaintext_size":…,"k":…,"parity":…,"n":…,"present":…,"missing":[…],"foreign_shards":0,"key_id":"…","ms":…}` |

Exit codes are the ones from the table below: `0` openable, `3` wrong password, `4` lost,
`1` not a container. That makes it a monitoring check without parsing:

```bash
ksv verify nightly.ksv --password-file /run/secrets/ksv --quiet || alert "backup is gone"
```

Reading 4 GiB through `verify` costs the same as `open` minus the disk write; on a schedule,
verify the largest container you have and spot-check the rest.

## `ksv scrub`

The cron-able version of *does my backup still open?* — over as many containers as you name, in
a directory or by path.

```bash
ksv scrub /srv/backups --recursive --password-file /run/secrets/ksv --repair-dir /srv/healed
```

```
ok        /srv/backups/2026-12-25.ksv   KSV2  10/10 shards readable
                                            restore test: ok
degraded  /srv/backups/2026-12-24.ksv   KSV2  9/10 shards readable  (rebuilt into /srv/healed/2026-12-24.ksv (1 shard(s) restored))
                                            restore test: ok
lost      /srv/backups/2026-12-20.ksv   KSV2  7/10 shards readable  (not repairable: too few readable shards)
                                            restore test: skipped
```

| Option | Meaning |
|---|---|
| `--key <file>` | also run a real restore test — decrypt and discard — with this recipient key |
| `--password-file <f>` | the same, with a password from the first line of a file |
| `--repair-dir <d>` | write a healed copy of every damaged but recoverable container into `d` |
| `--recursive` | descend into subdirectories (default: only the names you gave) |
| `--json` | one object per container, then a `{"summary":true,…}` line |
| `--quiet` | print only containers that are not `ok` |
| `--force` | let `--repair-dir` overwrite existing healed copies |

Three exit codes carry the verdict, so nothing has to parse the text: **0** everything is fine,
**5** damage found but every container still opens, **4** at least one container is past `k`
readable shards, **1** something is not a container at all. A scheduler can treat `5` as a
warning and `4` as a page.

- Counting readable shards needs **no secret**: KSV2 carries a SHA-256 per shard and a CRC32 per
  stripe fragment, and `scrub` checks both. Pass `--key` or `--password-file` when you also want
  the plaintext proven to decrypt — that is the only check that catches a container whose slots
  do not authenticate.
- The wrong kind of secret is **skipped, not failed**: a recipient key against a password
  container is a question that was not asked, and `scrub` says which flag would have asked it.
  Reporting a failure there would send someone looking for a key they never needed.
- KSV1 has no per-shard digest, so a KSV1 container is graded on its markers unless you give
  `scrub` a password, which makes the restore test the authoritative answer.
- `scrub` never writes anything except into `--repair-dir`, and repair never needs a password —
  it works on ciphertext.

## `ksv inspect`

Report the geometry and health of a container **without the password**.

```bash
ksv inspect vault.ksv
```

```
container   vault.ksv
  geometry     8 data + 3 parity = 11 shards
  shard size   262158 bytes
  plaintext    2097152 bytes
  markers      11/11 intact (the payloads are checked by `ksv verify`)
  missing      []
  damage       0.0%
  key id       4649b29324e747fd
  status       openable — enough shards survive
```

| Field | Meaning |
|---|---|
| `geometry` | `k` data shards, `parity` extra shards, `n` total |
| `shard size` | bytes of payload per shard |
| `plaintext` | original file size, from the marker |
| `markers` / `missing` | which shard indices still carry a marker. A marker survives a shredded payload, so this is a cheap count, not a promise: `--deep` reads the payloads |
| `damage` | `missing / n` as a percentage |
| `key id` | 8-byte key check value — identifies the password without revealing it |
| `status` | `openable — enough shards survive`, or `LOST — not enough shards` |

### `--deep`: measure the payloads, not the markers

`inspect` on its own reads markers, because a backup script runs it every night and
neither the password nor a full read should be required for that. A shredded shard keeps
its marker, though, so a container with every payload zeroed can honestly say `11/11
intact`. `--deep` reads every shard and counts the ones whose payload digest still
matches:

```bash
ksv inspect damaged.ksv --deep
```

```
  markers      11/11 shards with an intact marker
  readable     8/11 shards (payload digest checked)
  status       openable
```

It costs one pass over the file and no key derivation — the same split as `gpg
--list-keys` against `gpg --check-sigs`. With `--deep` the `status` line and the exit
code follow `readable`, and `--json` gains the field (`null` means "not checked", which is
different from a number):

```json
{"ok":true,"format":"KSV2","k":8,"n":11,"present":11,"readable":8, …,"openable":true}
```

Two extra fields can appear:

- `foreign  N shard(s) from another container ignored` — the file contains shards from a
  different container (for example, two backups were concatenated by mistake). That
  container's own shards are still read normally.
- `status LOST` — fewer than `k` shards survive. See
  [Recovery Runbook](Recovery-Runbook.md).

With `--json` the same data is emitted as one line for scripts:

```json
{"k":8,"parity":3,"n":11,"shard_size":262158,"plaintext_size":2097152,
 "present":[0,1,2,4,6,7,8,9,10],"missing":[3,5],"damage_percent":18.2,
 "key_id":"4649b29324e747fd","foreign_shards":0,"status":"openable"}
```

`status` is `openable` or `lost`; `damage_percent` is a number, not a string, so `jq` and
`awk` can compare it directly.

`inspect` reveals nothing secret: sizes, geometry and a key check value are visible to
anyone holding the file. That is by design and documented in the
[Threat Model](Threat-Model.md).

## Progress and dry runs

Two flags exist because the same two questions come up on every long job: *is it doing
anything?* and *what is it about to do?*

| Flag | Where | Effect |
|---|---|---|
| `--progress` | `seal`, `open`, `verify`, `repair`, `shred` | a single redrawn line on **stderr**: `[####----] 47% 1.2 GiB / 2.5 GiB ETA 3.1s writing` |
| `--dry-run` | `seal`, `open`, `repair`, `shred`, `armor`, `dearmor` | do all the work, write nothing, print `dry run: would write …` |

Progress is drawn only when stderr is a terminal, or when `--progress` says so anyway; it is
never printed to stdout, so `ksv open x.ksv --stdout > file` stays clean. `--quiet` beats
`--progress`. The bar refreshes at most every 120 ms and is erased before the summary, so a
log file does not end up full of carriage returns.

`--dry-run` deliberately runs the *whole* operation — the KDF, the AEAD, the shard coding —
and only skips the final write. A dry run that skipped the work would not tell you whether
the work succeeds. It reports the size it would have written:

```bash
$ ksv seal backup.tar -o backup.ksv -p … --dry-run
dry run: would write backup.ksv (3751468 bytes, 8 data + 2 parity shards)
```

## `ksv repair`

Rebuild every missing shard and write a complete container.

```bash
ksv repair damaged.ksv -o healed.ksv
```

```
repaired  damaged.ksv  ->  healed.ksv
  before       8/11 shards present
  after        11/11 shards present
  note         repair never needed the password — ciphertext only
```

`repair` needs no password because it operates purely on ciphertext. It requires at least
`k` surviving shards; if fewer survive, it fails with `not enough shards` rather than
producing a broken file. The input file is never modified.

## `ksv shred`

Destroy `--count` shards on purpose and write the result to a new file. It exists so you can
test recovery on your own data before you depend on it.

```bash
ksv shred vault.ksv -o damaged.ksv --count 3 --seed 7
```

| Option | Default | Meaning |
|---|---|---|
| `--count` | `2` | how many shards to zero out |
| `--seed` | `1` | PRNG seed, so the same damage can be reproduced |
| `--force` | off | overwrite the output file if it exists |

`shred` produces damage that looks like bit rot: the chosen shard's payload becomes zeros
and its CRC no longer matches, so the shard is discarded on read. It is **not** a secure
erase tool and must not be used as one.

The summary reports shards actually destroyed, not shards asked for: `--count 999999` on a
10-shard container prints `shredded 10 of 10 shard(s)`. `--count 0` is a usage error, and a
file with no valid shards is an error (exit `1`) rather than a no-op reported as success.

## `ksv passwd`

Change the password of a container without decrypting it to a temporary file and sealing
it back by hand — the step that leaves the plaintext on the disk in between.

```bash
ksv passwd vault.ksv -p 'old passphrase' --new-password 'new passphrase'   # in place
ksv passwd vault.ksv -o rekeyed.ksv -p 'old' --new-password-file new.txt   # separate file
openssl rand -base64 24 | ksv passwd vault.ksv -p 'old' --new-password -    # from a pipe
```

| Option | Default | Meaning |
|---|---|---|
| `-o, --out` | the input file | where the re-keyed container goes |
| `-p, --password` | prompt | the **old** password (`-` reads stdin) |
| `--new-password` | — | the new password (`-` reads stdin) |
| `--new-password-file` | — | the new password from the first line of a file |
| `--force` | off | allow writing over an existing file |
| `--quiet`, `--json` | off | as everywhere else |

What it does, and what it deliberately does not do:

- **The plaintext is never written.** KSV2 goes through a bounded pipe — the decryptor
  and the sealer run as two threads on a four-stripe channel — so memory stays at the
  stripe size whatever the container weighs. KSV1 is decrypted in memory, which is how
  KSV1 works anyway.
- **Nothing else changes.** Shard count, parity, chunk size and Argon2id cost are read
  from the existing marker and written back unchanged. Re-keying must not silently
  downgrade the KDF.
- **A damaged container is healed on the way.** Shards rebuilt from parity during
  decryption end up in the new file, so a container that was still readable comes out
  whole; `ksv inspect --deep` before and after shows the difference.
- **It refuses what it cannot honestly do:** a container sealed to recipients has no
  password to change (exit `2`, re-seal it to the recipients), an armoured container
  should be dearmoured first (exit `2`), and a container with too few readable shards
  reports exit `4` and writes nothing.
- If the new password equals the old one it is a usage error rather than a silent no-op.

## `ksv armor` and `ksv dearmor`

The paste-safe form as its own command, for a container that was sealed before you decided
how to send it. `seal --armor` produces the same text in one step; these two commands move an
existing file between the two forms.

```bash
ksv armor   vault.ksv -o vault.asc     # binary container  -> text
ksv dearmor vault.asc -o vault.ksv     # text -> binary container
```

```
armoured  vault.ksv  ->  vault.asc
  container      3751468 bytes
  text           5080170 bytes, paste-safe
```

A round trip is byte-identical: the armour holds base64 of the exact container, wrapped in
`-----BEGIN KSV MESSAGE-----` … `-----END KSV MESSAGE-----`. It is *not* encryption and adds
no integrity of its own — it only makes the bytes survive an email client, a chat window or a
terminal paste. `ksv dearmor` on a file that is not armoured is a usage error (exit `2`)
rather than a silent copy. Both commands default the output name (`vault.ksv` → `vault.asc`
and back) and refuse to overwrite an existing file without `--force`.

## KSV2: `--ksv2`, `ksv keygen`, `--to`, `--key`

KSV2 is the second container format. `ksv seal` still writes KSV1 unless `--ksv2` is given, and
`ksv open` reads both without being told which. The differences that show up on the command
line:

| | KSV1 (default) | KSV2 (`--ksv2`) |
|---|---|---|
| Key derivation | Argon2id → one key for everything | Argon2id 256 MiB → HKDF subkeys |
| Header | CRC32 | authenticated as AAD |
| Wrong password check | 64-bit key id | 128-bit commitment |
| Memory for a 400 MB file | ~2.5 GB | **10 MB**, measured both ways |
| Key modes | password | password or recipients (X-Wing: X25519 + ML-KEM-768) |
| `repair` needs the password | no | no (it never did) |

**Sealing to a public key** — no password to share, and post-quantum resistant:

```bash
ksv keygen -o alice.key                      # writes alice.key (0600) and alice.key.pub
ksv seal backup.tar -o backup.ksv --ksv2 --to alice.key.pub --to bob.key.pub
ksv open backup.ksv -o backup.tar --key alice.key
```

`--to` takes either a path to a `.pub` file or the `ksvpub2…` line itself, and repeats for each
recipient (up to 16). The key block holds one slot per recipient, all wrapping the same data key,
so any one of them opens the file without knowing who else can. `ksv keygen` prints the
fingerprint — 16 hex characters — which is what two people compare when they want to be sure
they are talking about the same key.

`--to` and `-p` are refused together: a container that opens with either would have to be
trusted at the strength of the weaker one. The same goes for `--key` and `-p` on `open`.

`verify`, `repair`, `shred` and `inspect` all understand KSV2. `repair` reports shards
*readable* rather than present, because a shard whose marker survived and whose payload did not
is present on disk and useless.

### Sizes

| | |
|---|---|
| recipient public key line | ~1.62 KB (`ksvpub2` + 1216-byte X-Wing key) |
| secret key file | 97 bytes (one 32-byte seed, not an expanded key) |
| per-recipient overhead in a container | 1195 bytes |
| per-shard overhead | 128 (marker) + 16 (SHA-256) + 4 per stripe fragment |

## `ksv self-update`

The only command that touches a network, and it never runs on its own.

```bash
ksv self-update --check     # print the newest release, change nothing
ksv self-update             # download and verify, install nothing
ksv self-update --yes       # verify, then replace this binary
ksv self-update --to v0.1.0 --yes   # pin a release
```

| Option | Meaning |
|---|---|
| `--check` | report the latest release and stop |
| `--yes` | actually replace the running binary |
| `--to <tag>` | take this release instead of the latest one |

The flow, in order:

1. Ask the GitHub API for the newest published release (or use `--to`).
2. Download `SHA256SUMS` and `SHA256SUMS.sig` for that tag.
3. Verify the Ed25519 signature over the exact bytes of `SHA256SUMS` against the key compiled
   into the binary. A mismatch stops here.
4. Download the bare binary for this platform and compare its `sha256` with the signed list.
   A mismatch stops here.
5. Only with `--yes`: write the new binary next to the current one, `fsync` it, read it back
   and hash it again, then move it into place.

Without `--yes` the command reports what it verified and where the latest release is, and
installs nothing. Nothing is ever uploaded: the only data leaving the machine is an HTTPS GET
for a public file.

Downloads go through the system `curl`, so no TLS stack is compiled into `ksv`. If `curl` is
missing the command says so and stops.

On Windows the running image cannot be replaced, so the previous binary is renamed to
`ksv.old.exe` and left for you to delete.

A binary built with `--no-default-features` has no update code at all; `ksv self-update` in it
prints one line explaining that and exits 1.

## `ksv completion`

Prints a completion script for your shell. Nothing is installed and no file is touched: the
output is yours to place.

```bash
# bash, current session
source <(ksv completion bash)
# zsh
ksv completion zsh > "${fpath[1]}/_ksv"
# fish
ksv completion fish > ~/.config/fish/completions/ksv.fish
# PowerShell (also spelled `pwsh`)
ksv completion powershell | Out-String | Invoke-Expression
```

The scripts complete the subcommands and the flags of the command you have typed so far.

## `ksv export-icon`

Writes the 32×32 application icon that the window uses, as a PNG — for a desktop entry, a
README or a package that needs one. The encoder is built in (no image crate), so the binary
that writes it is the same one you already have.

```bash
ksv export-icon ksv.png
```

```
wrote ksv.png (32x32, 4196 bytes)
```

## `ksv --selftest`

Seals, armours, opens and re-opens a damaged container in memory, then checks that a wrong
password is refused. It touches no files and needs no password. It answers one question that
no unit test can: *does this binary work on this machine at all?* — useful in a Dockerfile,
on a freshly unpacked release archive, or when a report says "it does not start".

```
ksv --selftest
selftest ok: 43 bytes sealed, armoured, opened; still opens with 2 of 6 shards destroyed; a wrong password is refused
```

Exit `0` means yes. It is also run in CI on every platform, against the packaged binary.

## `ksv --version` / `-V`

```
ksv 0.1.0
```

The string to quote in every bug report.

## Limits

| Limit | Value | Consequence |
|---|---|---|
| `k` | `1..=200` | larger `k` means finer granularity, more CPU |
| `k + parity` | `<= 254` | Reed–Solomon over GF(256) can address at most 254 shards |
| file size | bounded by memory | the whole file is read into RAM and the peak is about **6x its size** (60 MB measured at 374 MB resident). Above 64 MiB `seal` and `open` print a note with the estimate; on a machine that cannot spare it the kernel kills the process with `Killed` and no further explanation |
| password | any UTF-8, no maximum | use a password manager; there is no strength meter |

## Error messages

| Message | Cause | What to do |
|---|---|---|
| `wrong password (key check value mismatch)` | password is not the one used at `seal` | retry; the key check value means this is decided before decryption, so it is never a false alarm |
| `this container asks for Argon2 parameters this build refuses (m=… KiB, t=…, p=…)` | the marker requests more Argon2 memory, passes or lanes than the reader will run — a real container never does | treat the file as hostile; it is not a password problem and retrying will not help |
| `not enough shards: N of K needed — data is lost` | fewer than `k` shards survive | restore the file from another copy; `repair` cannot invent information that no longer exists |
| `this is a KSV1 container and none of its shards survive — data is lost` | the file is recognisably a container (its KSV1 signature is intact) but no shard inside it passes its checksum | same as above; unlike a truncated file this one cannot even say how many shards it had |
| `no valid KSV1 shards found in the file` | not a KSV1 container, or every marker is destroyed | confirm you opened the right file; check `damage` with `inspect` |
| `shards from different containers mixed together` | shards of two containers in one file | separate the files; `inspect` usually still works and names the foreign shards |
| `container is corrupt or was tampered with` | marker/AEAD mismatch after successful key check | treat as hostile; re-open from a trusted copy |
| `authentication failed: wrong key or modified data` | payload AEAD failed | same as above |
| `bad parameter: k must be 1..=200` | `--k` out of range | adjust `--k` |
| `bad parameter: k + parity must be <= 254` | too many shards | reduce `--k` or `--parity` |
| `seal: unknown option --pariy` | typo | fix the flag; nothing was sealed |
| `seal: missing -o` | required option absent | add it |
| `<path> already exists — pass --force to overwrite` | the output path is taken | choose another name, or add `--force` if you really mean to replace it |
| `open: password file … is empty` | `--password-file` points at an empty file | check the secret path |
| `open: missing password — use -p <pass>, -p - for stdin, or --password-file <path>` | no password source given | pick one of the three |

See also [Troubleshooting](Troubleshooting.md) for platform-specific problems.

Next: [Choosing Geometry](Choosing-Geometry.md).
