# Choosing Geometry: `--k` and `--parity`

Two numbers decide everything about cost and survival:

- `k` — how many **data** shards the encrypted file is split into.
- `parity` — how many **extra** shards are computed from them.

Total shards `n = k + parity`. Two rules follow:

```
storage overhead   = n / k
survivable loss    = any `parity` shards, i.e. parity / n of the file
```

The rest of this page is when to pick which.

## The trade-off is storage against loss tolerance

| k | parity | n | output size | survives loss of | decode speed (20 MB) |
|---|---|---|---|---|---|
| 8 | 2 | 10 | 1.25× | 20% | 0.5 s |
| 8 | 3 | 11 | 1.375× | 27% | 0.5 s |
| 8 | 4 | 12 | 1.50× | 33% | 0.6 s |
| 16 | 3 | 19 | 1.19× | 16% | 0.7 s |
| 16 | 4 | 20 | 1.25× | 20% | 0.7 s |
| 32 | 4 | 36 | 1.13× | 11% | 1.2 s |
| 32 | 8 | 40 | 1.25× | 20% | 1.4 s |
| 64 | 8 | 72 | 1.13× | 11% | 2.1 s |

Encoding cost grows with `n`, decoding cost grows roughly with `k²`, so very large `k` buys
space and costs time.

## Recommended defaults

| Situation | Flags | Why |
|---|---|---|
| **Archival, long-term, unknown media** | `--k 8 --parity 3` | 1.4× size, a quarter of the file can vanish. Sensible default for almost everything. |
| Local disk, occasional bit rot only | `--k 16 --parity 4` | 1.25× size, fine granularity, still 0.7 s per 20 MB |
| Measured, reliable medium (ZFS, object store with checksums, verified backups) | `--k 32 --parity 4` | 13% overhead is enough when something else already detects corruption |
| Small files you copy around by hand | `--k 8 --parity 2` | cheap; you have other copies anyway |
| Filenames you will defend in an incident review | `--k 8 --parity 4` | 1.5× size for a third of the file lost — cheap insurance |

If you are unsure, take `--k 8 --parity 3` and stop reading.

## The important detail about what "damage" means

Shards are contiguous regions of one file, in index order:

```
[marker 0][data 0][crc] [marker 1][data 1][crc] … [marker n-1][data n-1][crc]
```

Each shard carries its own CRC32. One flipped bit anywhere inside a shard makes that
**entire shard** unusable — the reader discards it rather than mixing corrupt bytes into
recovery. That has two consequences:

1. **Granularity matters more than the raw percentage.** With `k=8` on a 2 MB file each
   shard is ~262 KB, so a damaged 4 KB block kills ~262 KB of container — one shard out of
   eleven. Small `k` is coarse but forgiving per byte; large `k` is fine-grained but each
   loss costs you less data.
2. **Contiguous damage hits consecutive shards.** If a large contiguous range is wiped (a
   truncated upload, a zeroed partition region), it takes out several shards in a row. Your
   `parity` must be at least the number of shards spanned by the damage. For a truncated
   file — the most common real-world loss — that is simply "however many shards are
   missing at the end". A `--parity 3` container survives the last three shards being cut
   off.

Rule of thumb: **parity is your tolerance in shards, not in bytes.** Divide your expected
worst-case damage by `shard_len ≈ size / k` to see how much `--parity` you actually need.

## Worked example

A 2 MB database, `--k 8 --parity 3`:

```
plaintext            2 097 152 bytes
container            2 885 198 bytes      (1.38×)
shard_len              262 158 bytes
survivable loss      any 3 shards  ≈ 27% of the container
```

Losing 3 shards = losing up to ~786 KB of container = still a perfect reconstruction.

## Costs you should plan for

| Resource | Cost |
|---|---|
| Disk | `n / k` × original size (plus 132 bytes of marker+CRC per shard) |
| RAM | whole file is read into memory: roughly `1.4 × original size` |
| CPU, seal | ~85 MB/s for `k=8` on a modern core |
| CPU, open | ~85 MB/s plus Argon2id, ~32 ms fixed cost per container |
| Time, matching password | Argon2id is deliberately slow: 19 MiB, 2 passes |

## When a different tool is the right answer

- You need **a lot** of redundancy and independence, not just in-file redundancy (different
  disks, providers, sites) — KSV1 keeps all shards in one file today; splitting into
  separate shard files is on the [roadmap](Versioning-and-Roadmap.md) for 0.2.
- You need streaming for files larger than RAM — also 0.2.
- You need to recover from **deletion**, **ransomware** or **a lost device** — that is
  backup, not erasure coding. See [Backup Operations](Backup-Operations.md).

Next: [How It Works](How-It-Works.md).
