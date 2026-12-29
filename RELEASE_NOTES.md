Fourth beta. **The container format is unchanged** — KSV1 is KSV1, so a file sealed with any
earlier beta opens with beta.4 and the other way round. The KDF limits and the MSRV (1.88) are
unchanged too.

This one is a parity pass: the features the neighbouring tools already had, added without
changing what a container is.

## What changed

**`--progress`.** A single redrawn line on stderr, so a long job stops looking like a hang:

```
$ ksv seal backup.tar -o backup.ksv -p - --progress
[####################----]  84%  2.1 GiB / 2.5 GiB  ETA 4.2s  coding shards
```

`seal`, `open`, `verify`, `repair` and `shred` all have it. It is drawn only when stderr is a
terminal, or when the flag says so anyway, and it never touches stdout — `ksv open x.ksv
--stdout > file` stays byte-clean. `--quiet` beats it. The phase names (`deriving the key`,
`encrypting`, `coding shards`, `writing the container`, `reading markers`, `rebuilding shards`)
come from the library itself, through the new `seal_with`/`open_with` entry points.

**`--dry-run`.** Answers *would this work?* instead of *did the disk accept it?*:

```bash
$ ksv seal backup.tar -o backup.ksv -p - --dry-run
dry run: would write backup.ksv (3751468 bytes, 8 data + 2 parity shards)
```

It runs the whole operation — KDF, AEAD, shard coding — and skips only the final write. A dry
run that skipped the work would tell you nothing worth knowing. Available on `seal`, `open`,
`repair`, `shred`, `armor` and `dearmor`.

**`ksv armor` and `ksv dearmor`.** The paste-safe form as its own command, for a container
sealed before you decided how to send it:

```bash
ksv armor   vault.ksv -o vault.asc    # container -> text
ksv dearmor vault.asc -o vault.ksv    # text -> container
```

The round trip is byte-identical. `dearmor` on a plain container is a usage error (exit `2`),
not a silent copy.

**Shell completions** now list `armor`, `dearmor`, `--progress` and `--dry-run`.

## What it is not

- Not compression, not streaming: the whole container is still processed in memory, which is
  why `--progress` reports phases rather than pretending to know how far a KDF has to go.
- `--dry-run` on `open` still decrypts, so it still costs a password and still proves the
  password; it only refuses to write the plaintext.
- No new dependencies. `src/progress.rs` is 200 lines of plain std.

## Upgrading

```bash
ksv self-update --to v0.1.0-beta.4 --yes
```

## Checks

- `cargo test --lib` — 66 passed; `--test vault` — 37 passed (3 new: dry-run, armour round
  trip, progress-on-stderr); `--test vectors` — 6 passed. clippy and fmt clean on 1.88.
- `ksv --selftest` on the packaged binary, in CI, on every platform.
