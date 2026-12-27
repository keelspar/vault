# CLI Reference

```
ksv seal    <in>     -o <out.ksv> [password] [--k 8] [--parity 3] [--fast-kdf]
ksv open    <in.ksv> -o <out>     [password]
ksv inspect <in.ksv> [--json]
ksv repair  <in.ksv> -o <healed.ksv>
ksv shred   <in.ksv> -o <damaged.ksv> --count 3 [--seed 7]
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

## Exit codes

| Code | Meaning |
|---|---|
| `0` | success (also for `--help`, `--version`, and for running `ksv` with no arguments) |
| `1` | failure: I/O error, corrupt container, **output file already exists** |
| `2` | bad usage: unknown option, missing argument, unparsable number |
| `3` | wrong password (key check value mismatch) |
| `4` | not enough shards — the data is lost |

Scripts can rely on these:

```bash
ksv inspect backup.ksv --json | jq -r .status   # openable / lost
ksv open backup.ksv -o /tmp/out -p - < /run/secrets/ksv || exit $?
```

There is no partial success: a container is either written completely or an error is
reported and nothing is written.

## Never overwriting by accident

Every command that writes a file refuses to touch an existing path:

```
$ ksv seal secret.db -o report.txt -p 'pass'
error: report.txt already exists — pass --force to overwrite
```

`--force` is the explicit opt-in, on `seal`, `open`, `repair` and `shred`. This is not
politeness: without it, a mistyped `-o` silently destroys whatever was at that path, and a
tool that promises not to lose data must not lose data by itself.

The check is not merely optimistic. The file is created with `create_new`, so anything that
appears at that path between the check and the write — including a swapped-in symlink — is
still refused. Output files are written with mode `0600` on Unix and flushed with `fsync`
before the command reports success.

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
| password | `-p <pass>`, `-p -` (stdin) or `--password-file <f>` |
| `--force` | overwrite the output file if it exists |

Failure is explicit: a wrong password says so before any ciphertext is touched, and a
container with too few shards says how many are present.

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
  present      11/11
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
| `present` / `missing` | which shard indices survived |
| `damage` | `missing / n` as a percentage |
| `key id` | 8-byte key check value — identifies the password without revealing it |
| `status` | `openable — enough shards survive`, or `LOST — not enough shards` |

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

## `ksv self-update`

The only command that touches a network, and it never runs on its own.

```bash
ksv self-update --check     # print the newest release, change nothing
ksv self-update             # download and verify, install nothing
ksv self-update --yes       # verify, then replace this binary
ksv self-update --to v0.1.0-beta.2 --yes   # pin a release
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

## `ksv --version` / `-V`

```
ksv 0.1.0-beta.2
```

The string to quote in every bug report.

## Limits

| Limit | Value | Consequence |
|---|---|---|
| `k` | `1..=200` | larger `k` means finer granularity, more CPU |
| `k + parity` | `<= 254` | Reed–Solomon over GF(256) can address at most 254 shards |
| file size | bounded by memory | whole file is read into RAM; `shard_len` is a `u32` |
| password | any UTF-8, no maximum | use a password manager; there is no strength meter |

## Error messages

| Message | Cause | What to do |
|---|---|---|
| `wrong password (key check value mismatch)` | password is not the one used at `seal` | retry; the key check value means this is decided before decryption, so it is never a false alarm |
| `not enough shards: N of K needed — data is lost` | fewer than `k` shards survive | restore the file from another copy; `repair` cannot invent information that no longer exists |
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
