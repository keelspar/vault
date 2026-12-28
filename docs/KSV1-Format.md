# KSV1 Format

Complete, implementable description of the container written by `ksv 0.1.x`. Everything
here is little-endian unless stated otherwise.

> **Stability.** KSV1 is frozen for the beta line: containers written by this version will
> be readable by every later 0.x and 1.x build. A future incompatible format gets a
> different version byte and a different algorithm id, so old readers reject it explicitly
> instead of misreading it.

## Container

```
container := fingerprint(8) shard(0) shard(1) … shard(n-1)
shard     := marker(128) data(shard_len) crc32(4)
```

- `fingerprint` — `89 4B 53 56 31 0D 0A 1A` (`\x89KSV1\r\n\x1a`), a file signature in the
  PNG tradition.
- `data` — one shard's payload: the first `k` shards are the original data chunks (the codec
  is systematic), the remaining `parity` are computed.
- `crc32` — CRC32 (IEEE, as in zlib) of `data`, little-endian `u32`.

Shards are written in index order, but **readers must not rely on it**. The sync pattern is
the only entry point: scan for it at any offset.

Container size:

```
body        := wrap_nonce(24) ‖ wrapped_dek(48) ‖ payload_nonce(24) ‖ ciphertext
shard_len   := ceil(len(body) / k)
size        := 8 + n × (128 + shard_len + 4)
```

`body` is zero-padded up to `k × shard_len` before encoding. The padding never reaches the
AEAD: the ciphertext length is always exactly `plaintext_len + 16`, taken from the marker.

## The 128-byte marker

| Offset | Size | Field | Notes |
|---|---|---|---|
| 0 | 16 | `sync` | `\x89KSD1KEELSPAR!\r\n` — fixed, searched for verbatim |
| 16 | 4 | `magic` | `"KSV1"` |
| 20 | 1 | `version` | `1` |
| 21 | 1 | `alg` | `1` = XChaCha20-Poly1305 + RS(GF 256), password-derived KEK |
| 22 | 2 | `k` | data shards |
| 24 | 2 | `n` | total shards (`k + parity`) |
| 26 | 2 | `index` | this shard's index, `0 … n-1` |
| 28 | 4 | `shard_len` | payload bytes per shard |
| 32 | 8 | `plaintext_len` | original file size in bytes |
| 40 | 16 | `salt` | Argon2id salt |
| 56 | 4 | `kdf_m` | Argon2id memory cost, KiB |
| 60 | 4 | `kdf_t` | Argon2id iterations |
| 64 | 4 | `kdf_p` | Argon2id parallelism |
| 68 | 4 | — | reserved, zero |
| 72 | 8 | `key_id` | key check value (see below) |
| 80 | 4 | `crc32` | CRC32 of bytes `[0, 80)` |
| 84 | 44 | — | reserved for a post-quantum key-wrapping block |

The marker is the "finder pattern" of the format: 44 bytes of the marker are reserved so a
future version can add ML-KEM key wrapping without moving any existing field.

## Key schedule

```
KEK      = Argon2id(password, salt, m=19456 KiB, t=2, p=1, out=32)   // version 0x13
DEK      = 32 random bytes  (OS CSPRNG, zeroized after use)
wrapped  = XChaCha20-Poly1305(KEK, wrap_nonce, DEK, aad = "KEELSPAR-KSV1-WRAP")   // 48 B
key_id   = XChaCha20-Poly1305(KEK, nonce = 0^24, msg = "", aad = "KEELSPAR-KSV1-KEYID")[0..8]
```

`--fast-kdf` uses `m=8192, t=1, p=1` and exists only for tests and demonstrations. The KDF
parameters are stored in every marker, so a container opened later uses the parameters it
was created with, not the current defaults.

## Payload encryption

```
aad      = "KEELSPAR-KSV1-DATA" ‖ k(u16) ‖ n(u16) ‖ plaintext_len(u64)
cipher   = XChaCha20-Poly1305(DEK, payload_nonce, plaintext, aad)   // plaintext_len + 16
```

Binding `k`, `n` and the length into the associated data means a marker edit that changes
the geometry fails authentication rather than producing a wrongly assembled plaintext.

## Reading algorithm

A conforming reader does the following and nothing more:

1. Skip to the first `sync` pattern at any offset.
2. Parse the 128 bytes that follow. A candidate marker is valid only if `sync`, `magic`,
   `version` and `alg` match **and** the CRC32 over `[0, 80)` matches.
3. Require `shard_len > 0`, `1 <= k`, `k <= n <= 254`, `index < n`, and that
   `128 + shard_len + 4` bytes are actually present.
4. Verify the shard CRC32. A shard that fails is treated as **absent**, never as data.
5. Decide **which** container the file holds: the group of markers that agree on salt, key
   check value, geometry, `plaintext_len` and KDF parameters, and that has the most shards.
   A single shard of a different container — glued to the front by hand, by `cat`, or by a
   backup tool — is counted as *foreign* and ignored instead of taking the slot it claims.
6. Record the surviving shards of that container under their `index`; the first valid
   occurrence of an index wins, later duplicates are ignored.
7. Continue scanning from the end of the accepted shard. Damaged bytes between shards are
   skipped one byte at a time.
8. To decrypt: need at least `k` shards; Reed–Solomon decode to recover the `k` data chunks;
   concatenate into `body`; derive the KEK from the password and the salt in any marker;
   refuse parameters outside the reader's limits (see §KDF limits); compare `key_id`
   (fail fast: `wrong password`); unwrap the DEK; decrypt exactly
   `plaintext_len + 16` bytes of ciphertext with the AAD produced from the marker.

A reader **must** treat any CRC or AEAD failure as an error, never as a warning. Half-trusted
data is worse than no data.

### KDF limits

The Argon2id parameters live in the marker, which is protected by a CRC, not by a key — a
crafted file can claim any `m_cost`, `t_cost` and `p_cost` it likes. A reader must therefore
check them *before* running Argon2: this build accepts `m_cost <= 65536` KiB (64 MiB),
`t_cost <= 16`, `p_cost <= 16` and refuses anything larger with a message. `seal` only ever
writes 19 MiB / `t=2` (interactive) or 8 MiB / `t=1` (`--fast-kdf`), so the limits cost a real
container nothing, and a marker asking for 2 GiB is a hostile or badly damaged file rather
than a strong one. Without the check, one 1.5 KB file could make `open` allocate gigabytes or
burn minutes of CPU. The limits are over three times the strongest profile `seal` writes, so
they cost a real container nothing; a build that needs a stronger profile has to raise the
constant in `src/vault.rs`.

## Erasure coding

Systematic Reed–Solomon over GF(256) with reduction polynomial `0x11d`, `n <= 254`. Shards
`0..k-1` are the original chunks, `k..n-1` are parity. Any `k` of `n` shards reconstruct the
body; fewer than `k` cannot, for information-theoretic reasons — no amount of tooling
recovers that.

## Worked example

A 200 000-byte file with `--k 8 --parity 3`, default KDF:

```
body          = 24 + 48 + 24 + (200000 + 16) = 200 112
shard_len     = 200 112 / 8                  = 25 014     (exact, no padding)
n             = 11
container     = 8 + 11 × (128 + 25014 + 4)   = 276 614
overhead      = 276 614 / 200 000            = 1.38×
```

`ksv inspect` on that container reports `geometry 8 data + 3 parity = 11 shards`,
`shard size 25014 bytes`, `plaintext 200000 bytes`, matching the arithmetic.

## Documented but not implemented in 0.1

Reserved fields exist for these; nothing in the current format blocks them:

- shard files written separately instead of one concatenated container (planned for 0.2);
- streaming I/O for files larger than memory;
- hybrid X25519 + ML-KEM-768 wrapping of the DEK (44 reserved bytes in the marker);
- key re-wrapping (changing the password without re-encrypting).

## Writing an independent implementation

You are welcome to, under any license, and to call it "KSV1-compatible" — see
[TRADEMARK.md](../TRADEMARK.md). Two requests:

1. Never mark a container as openable when you had to guess. CRC or AEAD failure means
   failure.
2. If you find a discrepancy between this document and the reference implementation, open an
   issue — the document is meant to be authoritative, and a mismatch is a bug in one of them.

A frozen container and its plaintext are committed in
[`tests/vectors/`](../tests/vectors/README.md). If your implementation opens `basic.ksv` to
exactly that plaintext, you have matched the format for the happy path; the test file also lists
which failures must be reported as failures.

Next: [Threat Model](Threat-Model.md).
