# How It Works

The design in one sentence: **encrypt once with a standard AEAD, then make the ciphertext
redundant, and put a complete description of the container into every fragment.**

Everything else follows from that ordering. Encryption happens *before* erasure coding, so
recovery never needs the key; and every fragment knows the whole geometry, so recovery never
needs a sidecar index.

## The pipeline

Sealing a file:

```
password ──Argon2id(salt)──▶ KEK ──XChaCha20-Poly1305──▶ DEK (wrapped, 48 B)
                                                          │
                                                  unwrap? no — used directly
                                                          ▼
plaintext ──XChaCha20-Poly1305(DEK, nonce, AAD = k‖n‖len)──▶ ciphertext
                                                          │
                            body = wrap_nonce ‖ wrapped_DEK ‖ payload_nonce ‖ ciphertext
                                                          │
                                            split into k chunks, zero-pad tail
                                                          ▼
                                       Reed–Solomon (GF 256) ──▶ n shards
                                                          ▼
                     each shard: [128-byte marker][data][CRC32], concatenated in index order
```

Opening reverses it, using any `k` shards:

```
shards ──scan for sync──▶ markers + payloads (+CRC verified)
       ──Reed–Solomon decode──▶ k data chunks ──▶ body
       ──Argon2id(password, salt from marker)──▶ KEK
       ──check key id (fails fast on a wrong password)──▶
       ──unwrap DEK──▶ decrypt ciphertext (AAD from marker)──▶ plaintext
```

## Why a KEK wraps a DEK

The password never touches the payload. It derives a **key encryption key**; that key wraps
a random **data encryption key**, and the DEK seals the data.

Three benefits:

1. **A wrong password is detected cheaply.** The first 8 bytes of the KEK's tag (the *key
   check value*, stored as a key id in every marker) can be compared before any ciphertext
   is processed. A typo says `wrong password` instead of `authentication failed` half a
   second later.
2. **The password can be changed without re-encrypting the data** — only the 48-byte
   wrapped DEK has to be re-wrapped. (The CLI does not expose this yet; the format supports
   it.)
3. **The expensive KDF runs once**, not once per shard or per block.

The DEK and KEK are zeroized after use (`zeroize` crate).

## Why the geometry is inside the AEAD

The plaintext's associated data is:

```
"KEELSPAR-KSV1-DATA" ‖ k (u16 LE) ‖ n (u16 LE) ‖ plaintext_len (u64 LE)
```

The marker is not part of the ciphertext — it has to be readable without the key. So an
attacker who can edit a marker could try to claim a different geometry. Binding `k`, `n` and
the length into the AEAD makes that fail authentication instead of producing a wrongly
sized or wrongly assembled plaintext. Editing a marker is a *detectable* act, not a silent
one.

## Why erasure coding and not "just make copies"

Replication costs `replicas × size` and only survives losing whole replicas. Reed–Solomon
with `k=8, parity=3` costs 1.375× and survives *any* three shards being destroyed, whichever
they are. For the same storage you get far better odds against arbitrary damage — and the
damage in practice is arbitrary: a bad sector here, a truncated tail there.

The codec is systematic, meaning the first `k` shards are the original data and the rest are
parity. With every shard present, decoding is a copy; with any `parity` missing, the missing
chunks are algebraically reconstructed.

## Why every shard repeats the whole story

A QR code survives being smudged, torn or half-covered because the finder patterns and
format information are repeated. KSV1 does the same thing in bytes: a 128-byte marker with a
16-byte sync pattern and a CRC32, repeated in **every** shard, carrying:

- the magic and format version,
- `k`, `n`, this shard's index, shard length and original length,
- the Argon2id salt and parameters,
- the key id.

Consequences that fall out of this design:

- **Any single surviving shard describes the entire container.** `inspect` on one fragment
  reports the geometry of the whole file.
- **Fragments can be found at any offset.** The reader scans for the sync pattern and
  verifies each marker's CRC; it does not assume a fixed layout. Shifted, reordered,
  truncated or partially overwritten files still open.
- **No sidecar index file.** There is nothing to lose separately, and nothing that goes
  stale.
- **Foreign shards are recognisable.** A marker whose CRC or geometry does not match is
  reported as foreign and ignored rather than corrupting the recovery.

## Why repair works without the password

Erasure coding is linear algebra over the ciphertext. `repair` treats shards as opaque byte
strings, reconstructs the missing ones from any `k` survivors, and writes them back. It never
derives a key, never decrypts, and cannot decrypt — it has no password.

That property is the practical point of the whole format: **a backup host, a storage
provider or an SRE can heal your containers without ever being trusted with your data.**

## Performance profile

Measured on 20 MB, single core, release build:

- seal: 55–88 MB/s depending on `k`
- open after damage: 0.5–2.1 s
- Argon2id: ~32 ms fixed cost per container (19 MiB, t=2, p=1)

The known hotspot is GF(256) decoding, which is `O(k²)` work per byte. Faster decoding and
streaming are the two main items in the [roadmap](Versioning-and-Roadmap.md).

## What is deliberately not here

- No custom cipher. XChaCha20-Poly1305 and Argon2id are standard, widely reviewed
  constructions from the RustCrypto ecosystem.
- No claim of being "stronger than AES-256". The claim is about **survivability** of data,
  not the strength of the cipher.
- No obscurity in the format. It is fully documented in [KSV1 Format](KSV1-Format.md) so
  that independent implementations can be written — and checked.

Next: [KSV1 Format](KSV1-Format.md).
