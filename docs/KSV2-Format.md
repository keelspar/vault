# KSV2 Format

Implementable description of the second container format. KSV1 stays frozen and readable; this
document is the whole contract for everything written with `--ksv2`.

> **Status: draft.** Nothing in this file is a promise until a `v0.2.0` tag exists. The layout
> below is what the code in `src/v2/` implements today — and it changed once already during the
> beta line (the per-fragment CRC table was added after it became clear a shard could be damaged
> in a way only the AEAD noticed, after the codec had already used it).

## Why a second format

KSV1 was designed around one question — *can this file survive losing shards?* — and it answers
that question well. What it does not do:

| Problem in KSV1 | Consequence | What KSV2 does |
|---|---|---|
| One Argon2id key is the key-check value, the DEK wrapper and (via the DEK) the payload key | a weakness in any one use is a weakness in all three | HKDF-SHA256 splits the master key into purpose-bound subkeys |
| Header fields (geometry, lengths, KDF parameters) are covered only by a CRC32 | an attacker can flip `plaintext_len` or `kdf_m` and the damage shows up as a confusing AEAD failure, or as a KDF-cost denial of service | the header is authenticated: it is the AAD of every payload chunk and of the key block |
| The key check value is 64 bits | one-in-2⁶⁴ chance a wrong password looks right; no defence against one ciphertext opening under two keys ("invisible salamanders") | 128-bit commitment tag, computed over the header under its own subkey |
| The whole body is one AEAD message | the entire file must fit in memory; a 100 GB backup needs 100 GB of RAM | chunked STREAM construction, constant memory, 64 KiB default |
| Only passwords | every recipient must be told the password out of band, and keeping it means keeping one secret for everyone | hybrid X25519 + ML-KEM-768 recipient slots: seal to a public key, post-quantum resistant |
| Per-shard integrity is CRC32 | a deliberately crafted payload passes the CRC | every shard carries a truncated SHA-256 of its own payload, so tampering is caught without the password |
| Argon2id default 19 MiB, t=2 | roughly a 2015 interactive parameter set | 256 MiB, t=3, p=1 by default |

Everything KSV1 promises about *survivability* is kept: shards remain self-describing, any `k`
of `n` still rebuild a container, `repair` still works on ciphertext alone, and `shred` still
produces damage that looks like bit rot.

## Container

```
container := fingerprint(8) shard(0) shard(1) … shard(n-1)
shard     := marker(128) payload(shard_len) payload_digest(16) crc_table(stripes × 4)
stripes   := shard_len ÷ chunk_len
```

- `fingerprint` — `89 4B 53 56 32 0D 0A 1A` (`\x89KSV2\r\n\x1a`).
- `payload` — one shard's share of the **body**, produced by Reed-Solomon over GF(256) exactly
  as in KSV1 (systematic: the first `k` shards are the body itself, split evenly).
- `payload_digest` — the first 16 bytes of `SHA-256(payload)`, for this shard alone.
- `crc_table` — CRC32 (IEEE) of every `chunk_len`-byte fragment of the payload, in order. A
  reader checks a fragment's CRC *before* handing it to the codec, so damage costs one fragment
  of one shard instead of poisoning the whole reconstruction. KSV1 had a single CRC over the
  whole shard, which was coarser: one bad byte discarded everything the shard held.

```
body        := key_block(key_slot_len) ‖ stream_ciphertext
stream_len  := plaintext_len + 16 × ceil(plaintext_len / chunk_len)
shard_len   := ceil((key_block_len + stream_len) / k)
```

The body is zero-padded to `k × shard_len` before encoding; the padding never reaches the AEAD,
because the ciphertext length is fixed by `plaintext_len` and `chunk_len`.

## The 128-byte marker

All integers little-endian. The marker is identical in every shard except `index` and
`payload_digest`.

| Offset | Size | Field | Notes |
|---|---|---|---|
| 0 | 16 | `sync` | `\x89KSD2KEELSPAR!\r\n`, searched for verbatim |
| 16 | 4 | `magic` | `"KSV2"` |
| 20 | 1 | `version` | `2` |
| 21 | 1 | `alg` | `1` = XChaCha20-Poly1305, RS(GF 256), HKDF key schedule, STREAM payload |
| 22 | 1 | `mode` | `0` = password, `1` = recipients |
| 23 | 1 | `flags` | bit 0 = post-quantum hybrid present; other bits must be zero |
| 24 | 2 | `k` | data shards |
| 26 | 2 | `n` | total shards (`k + parity`) |
| 28 | 2 | `index` | this shard, `0 … n-1` |
| 30 | 2 | `chunk_len_log2` | `12 … 20`; `16` = 64 KiB |
| 32 | 4 | `shard_len` | payload bytes per shard |
| 36 | 8 | `plaintext_len` | original size in bytes |
| 44 | 16 | `salt` | Argon2id salt (password mode) or HKDF salt (recipient mode) |
| 60 | 4 | `kdf_m` | Argon2id memory cost, KiB (0 in recipient mode) |
| 64 | 4 | `kdf_t` | Argon2id iterations |
| 68 | 4 | `kdf_p` | Argon2id parallelism |
| 72 | 4 | `key_slot_len` | bytes of the key block inside the body |
| 76 | 16 | `commitment` | see the key schedule |
| 92 | 16 | `container_id` | random, identical in every shard of one container |
| 108 | 4 | `crc32` | CRC32 (IEEE) of bytes `[0, 108)` |
| 112 | 16 | — | reserved, zero; readers must not require it |

`header_core` — the bytes that are authenticated, not merely checksummed — is exactly
`[0, 76)`: everything except the commitment, the container id, the CRC and the reserved tail.
The commitment and the container id are functions of `header_core` and the keys, so they need
not be covered by it.

A reader must reject a shard whose `magic`, `version` or `alg` is not what it implements, whose
`crc32` does not match, whose `index` is not `< n`, whose `k` is not in `1 … n`, or whose
`chunk_len_log2` is outside the allowed range. A rejected shard is a missing shard, never a
crash and never a guess.

## Key schedule

`||` is concatenation, `HKDF(salt, ikm, info)` is HKDF-SHA256.

### Password mode (`mode = 0`)

```
mk            := Argon2id(password, salt, kdf_m, kdf_t, kdf_p)     32 bytes
keystore_key  := HKDF(salt, mk, "KSV2 keystore key v1")            32 bytes
commit_key    := HKDF(salt, mk, "KSV2 commitment v1")              32 bytes
commitment    := SHA-256(commit_key || "KSV2-COMMIT" || header_core)[0..16]
```

`mk` is zeroized after the two subkeys are derived. A wrong password is detected by
`commitment` alone, before any AES-length parsing of the key block, which is what turns a wrong
password into exit code `3` instead of a confusing parse error.

### Recipient mode (`mode = 1`)

`flags` bit 0 set means hybrid: X25519 **and** ML-KEM-768. Both shared secrets must be present;
neither alone is accepted, which is the point of a hybrid — the container is as strong as the
stronger of the two.

From **0.2.0** the two halves are combined by X-Wing
(`draft-connolly-cfrg-xwing-kem-11`, 23 September 2026), not by concatenation:

```
ss_M    := ML-KEM-768 shared secret            (32 bytes)
ss_X    := x25519(ephemeral_secret, recipient_x25519_public)
shared  := SHA3-256(ss_M || ss_X || ct_X || pk_X || "\.//^\")    32 bytes
ksk     := HKDF(salt, shared, "KSV2 hybrid recipient v1")           32 bytes
keystore_key := HKDF(salt, ksk, "KSV2 keystore key v1")             32 bytes
```

- `ct_X` is the ephemeral X25519 public key from the slot; `pk_X` is the recipient's X25519
  public key; the 6-byte label is the draft's (`\.//^\`).
- The label and the two public values are what make the secret **bound**: a ciphertext or a
  public key cannot be re-labelled as belonging to another exchange (MAL-BIND-K-PK and
  MAL-BIND-K-CT), which plain concatenation does not give you. TLS's hybrid groups can skip this
  because the handshake transcript binds everything anyway; a file in someone's mailbox has no
  transcript.
- X-Wing is proven IND-CCA in the QROM if **either** X25519 or ML-KEM-768 holds
  (IACR 2024/039), which is the property the hybrid is for.
- This is the same construction HPKE registers as `MLKEM768-X25519` (KEM ID `0x647a`). It is
  **not** TLS's `X25519MLKEM768` group: the combiners differ, so a TLS session secret and a
  Keelspar slot secret are never the same bytes.
- 0.1.x concatenated the halves and fed them straight to HKDF. That is what this replaces, and
  it is why containers sealed to recipients by 0.1.x do not open in 0.2.0 (slot type `0x02`,
  named in the error, exit 3). Password containers are unaffected.

In recipient mode the commitment hangs off the **DEK**, not off a slot key:
`commit_key := HKDF(salt, dek, "KSV2 commitment (dek) v1")`. Every recipient unwraps the same
DEK, so one 16-byte field can be checked by all of them; a per-slot commitment would have
needed 16 bytes per recipient and would have told an outsider which slot is theirs. The cost is
that the check happens after the unwrap rather than before it — in recipient mode the wrong key
fails on the slot AEAD first, with exit code `3` and a sentence naming the fingerprint.

### Payload and key block

```
dek          := random 32 bytes
payload_key  := HKDF(salt, dek, "KSV2 payload v1")
block_key    := HKDF(salt, dek, "KSV2 key block v1")   // for the key-block header MAC
```

The DEK is wrapped once per slot; every slot wraps the *same* DEK, so any one recipient can open
the container without knowing who else can.

## Key block

Written at the start of the body and erasure-coded together with the payload, so the same `k`
of `n` shards recover both.

```
key_block  := kb_version(1) slot_count(1) slot(s)
slot       := 0x01 nonce(24) wrap(48)                          // password
            | 0x03 ct_len(2) ct(1120) nonce(24) wrap(48)       // recipient, X-Wing (0.2.0+)
            | 0x02 kem_ct_len(2) mlkem_ct kem_eph(32) nonce(24) wrap(48)   // pre-0.2.0, refused
```

- `kb_version` is `1`. `slot_count` is `1 … 16`.
- `wrap` is XChaCha20-Poly1305 over the 32-byte DEK, using `keystore_key` (password slot) or
  `ksk` (recipient slot) as the key, `nonce` as the nonce, and `header_core` as the AAD. So a
  slot cannot be moved to another container, and the header cannot be changed under a slot.
- A reader tries every slot of the type it supports and stops at the first that authenticates.
  A container with one broken slot and one good slot still opens.
- `mode` and `flags` must agree with the slots present: password mode has at least one slot of
  type `0x01` and no recipient slot; recipient mode has at least one `0x03`, and `flags` bit 0
  must be set exactly when those slots are hybrid.
- `ct` is one X-Wing ciphertext: ML-KEM-768's 1088 bytes followed by X25519's 32. The length
  field is redundant today and kept on purpose — it is what lets a later KEM change the slot
  without changing the parser. `ct_len` must be `1120`.
- Slot type `0x02` is the 0.1.x recipient slot. A reader says so in as many words and refuses;
  it does not attempt to open it with the new combiner and call the failure a wrong key.

## Payload: STREAM

The plaintext is cut into `ceil(plaintext_len / chunk_len)` chunks; the last one may be short,
and an empty plaintext is one empty final chunk. Each chunk is encrypted separately:

```
nonce_i  := counter(8) || final(1) || 0^15
aad_i    := header_core || counter(8) || final(1)
ct_i     := XChaCha20-Poly1305(payload_key, nonce_i, plaintext_chunk, aad_i)
```

`counter` starts at 0 and increments by one per chunk; `final` is `1` for the last chunk and `0`
otherwise. Because the last chunk is marked, truncating a container at a chunk boundary is an
authentication failure and not a shorter, valid file — the failure mode that makes "cut off the
tail" a silent attack in every format that forgets this byte.

Nonces cannot repeat: the counter is unique per container and the key is unique per container
(a fresh DEK per seal). Reusing a DEK is impossible through the CLI, and the library refuses an
empty `chunk_len`.

Streaming matters for the erasure coding too: the sealer encodes **stripes** of `k × chunk_len`
bytes, writes fragment `i` of every stripe at the offset of shard `i`, and writes each marker
before its payload is complete. Memory use is one stripe plus one chunk, so a 100 GB file seals
with a few hundred kilobytes of RAM. `payload_digest` is computed as the payload is written and
patched into the marker at the end of each shard.

## Opening, inspecting, repairing

- `open` reads `k` shards (any `k`), decodes stripe by stripe, and writes plaintext chunks as
  they come. A missing or corrupt shard is skipped, exactly as in KSV1.
- `verify` seals nothing and writes nothing: it derives the key, checks the commitment, walks
  the chunk counters, and reports the geometry.
- `inspect` needs no password, and now checks each present shard's `payload_digest`, so
  tampering is visible without a secret. It can also report `mode` and `slot_count`.
- `repair` needs no password: it reconstructs missing shards, recomputes every
  `payload_digest`, and writes a canonical container. It refuses to mix shards whose
  `container_id` differ — that is the one thing CRC32 could never catch.
- `shred` zeroes chosen payloads, and the digests of those shards no longer match, so they are
  discarded on read — the same "bit rot" simulation as KSV1.

## Limits

- `k ≥ 1`, `n ≥ k`, `n ≤ 255` (GF(256)).
- `chunk_len_log2` in `12 … 20` (4 KiB … 1 MiB).
- `plaintext_len < 2^63`, `shard_len < 2^32`.
- Argon2id: `m ≤ 4 GiB`, `t ≤ 16`, `p ≤ 16` on read; a container asking for more is refused with
  `KdfLimits` rather than run, because the cost of an attacker-chosen KDF is paid by the person
  opening the file.
- Defaults on write: `m = 262144` KiB (256 MiB), `t = 3`, `p = 1`, `chunk_len = 64 KiB`.

## Argon2id limits are per format

The parameters in the header are chosen by whoever sealed the file, and the
person who pays for them is whoever opens it — so every reader imposes a
ceiling. KSV1's ceiling is 64 MiB and is frozen: it is the number the format was
designed around, and raising it would stop old containers opening on small
machines. KSV2's default is 256 MiB, so its ceiling has to be above that: it is
**1 GiB, t ≤ 16, p ≤ 16**.

| | KSV1 | KSV2 |
|---|---|---|
| default | 19 MiB, t=2, p=1 | 256 MiB, t=3, p=1 |
| ceiling enforced on read | 64 MiB | 1 GiB |

A container is refused, not clamped, when it asks for more — and the refusal
names the ceiling that applied, because "this file is damaged or hostile" with
no numbers in it is a message that teaches nobody anything.

### Low-order points are refused

An X25519 exchange with a low-order public key produces an all-zero shared
secret, which contributes nothing: it would leave the slot protected by ML-KEM
alone. RFC 7748 §6.1 allows the check and HPKE (RFC 9180 §7.1.4) requires it, and
so does this format — in both directions.

- **Sealing.** A recipient whose `.pub` has a low-order X25519 half cannot be
  sealed to (`that public key is unusable…`, exit 1). X-Wing's own encapsulation
  does not look at this, so Keelspar checks it with a fixed probe scalar: a point
  of order 1, 2, 4 or 8 sends every clamped scalar to the identity.
- **Opening.** A container whose ephemeral X25519 key is a low-order point does
  not open (exit 3, "this key is not one of this container's recipients"), because
  the ephemeral key is attacker-controlled bytes and a file must not be able to
  switch off half the construction. This uses X-Wing's
  `DecapsulationKeyRejectNonContrib`, the branch CFRG settled on for the IETF
  standard.

## Keys on disk

```
secret key file                  public key                     fingerprint
-----BEGIN KSV SECRET KEY-----   ksvpub2<base64>          first 8 bytes of
base64(2 ‖ xwing_seed(32))                                   SHA-256("KSV2 recipient
-----END KSV SECRET KEY-----                                 fingerprint v2 (X-Wing)" ‖ ek), hex
```

The secret key file holds a *seed*, not an expanded key: 33 bytes of key material behind a
100-byte text wrapper, so it survives being mailed, pasted or copied between machines without a
"binary file" warning. It is created mode `0600` at `open(2)` time rather than chmod-ed
afterwards — between create and chmod there is a window, and a key file does not get one.

X-Wing expands that one 32-byte seed (SHAKE-256) into both halves, so there is no longer a
separate X25519 scalar and ML-KEM seed to keep in step. The public key is a single line, about
1.6 KB: `ksvpub2` plus base64 of `2 ‖ ek(1216)`, where `ek` is ML-KEM-768's 1184-byte
encapsulation key followed by X25519's 32-byte public key. The fingerprint is what two people
compare out loud; it is short enough to read over the phone and long enough (64 bits) that
guessing it is not a strategy.

Keys from 0.1.x (`ksvpub1`, secret `1 ‖ x25519_sk ‖ mlkem_seed`) are refused with a message that
names them and says to run `ksv keygen` — the seed they were built from is a different seed, so
they cannot be converted, only replaced.

A slot can also be *appended* later without touching the payload — the key block is at the head
of the coded body, so adding a recipient rewrites the first stripe and no more. (Not implemented
yet; the layout allows it.)

## Compatibility

- KSV1 containers stay readable forever; `ksv open` detects the format from the fingerprint.
- `ksv seal` writes KSV1 unless `--ksv2` is given. That is deliberate: KSV2 is a draft until it
  has been through a release and a round of outside eyes.
- **0.2.0 changed the recipient schedule and the key format.** Password-mode KSV2 containers
  from 0.1.x open unchanged; recipient-mode ones do not, and their slots say so.
- A KSV1-only build of `ksv` must reject a KSV2 file with "written by a newer version", not with
  "corrupt" — the fingerprint differs, the sync pattern differs, and the version byte is `2`.

## Not in KSV2

- No compression. It would have to happen before encryption, or the redundancy leaks through
  the ciphertext length, and it is a separate decision with its own security trade-offs.
- No key stretching beyond Argon2id, no memory-hard fallback, no password escrow.
- No signatures on containers. `ksv self-update` signs releases; a container signature is a
  different feature with a different threat model (who signed it, and why should you care).
- No hidden or deniable containers. Claiming deniability without a well-reviewed construction
  would be a marketing claim, not a security property.
