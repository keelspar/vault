# CLI Reference

```
ksv seal    <in>     -o <out.ksv> -p <password> [--k 8] [--parity 3] [--fast-kdf]
ksv open    <in.ksv> -o <out>     -p <password>
ksv inspect <in.ksv>
ksv repair  <in.ksv> -o <healed.ksv>
ksv shred   <in.ksv> -o <damaged.ksv> --count 3 [--seed 7]
ksv --version
ksv --help
```

Options may appear before or after the input path. Unknown options are rejected with an
error — a typo like `--pariy 3` will never silently fall back to a default.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | success (also for `--help`, `--version`, and for running `ksv` with no arguments) |
| `1` | any error; the reason is printed on stderr as `error: …` |

There is no partial success: a container is either written completely or an error is
reported and nothing is written.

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
| `-p`, `--password` | required | passphrase, UTF-8, no length limit |
| `--k` | `8` | data shards; `1..=200` |
| `--parity` | `2` | extra shards; `k + parity <= 254` |
| `--fast-kdf` | off | cheap Argon2id (8 MiB, 1 pass) — **tests and demos only** |

The output file replaces the input at no point: the original stays untouched.

## `ksv open`

Decrypt a container. Works from any `k` surviving shards, in any order, at any offset.

```bash
ksv open damaged.ksv -o restored.db -p "passphrase"
```

| Option | Meaning |
|---|---|
| `-o`, `--out` | where to write the plaintext |
| `-p`, `--password` | passphrase |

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

`shred` produces damage that looks like bit rot: the chosen shard's payload becomes zeros
and its CRC no longer matches, so the shard is discarded on read. It is **not** a secure
erase tool and must not be used as one.

## `ksv --version` / `-V`

```
ksv 0.1.0-beta.1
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

See also [Troubleshooting](Troubleshooting.md) for platform-specific problems.

Next: [Choosing Geometry](Choosing-Geometry.md).
