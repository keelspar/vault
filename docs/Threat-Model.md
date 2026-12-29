# Threat Model

What Keelspar Vault defends against, what it does not, and what it deliberately reveals.

## The claim, stated precisely

> A file sealed with KSV1 can be reconstructed byte for byte as long as at least `k` of its
> `n` shards survive intact, and the password is known.

That is the entire promise. It says nothing about being "stronger than AES", and nothing
about surviving the loss of the password, the device or the only copy.

## In scope — threats it addresses

| Threat | How it is addressed |
|---|---|
| **Bit rot / media degradation** | per-shard CRC32 detects it; Reed–Solomon rebuilds the shard |
| **Truncated uploads, interrupted syncs, partial copies** | shards carry self-describing markers and are found at any offset; any `k` survivors suffice |
| **Bad sectors, zeroed regions, damaged filesystem blocks** | missing shards are reconstructed from parity |
| **Silent corruption of ciphertext** | AEAD over the payload; a modified byte fails authentication |
| **Tampering with the container geometry** | `k`, `n` and `plaintext_len` are bound into the AEAD associated data |
| **A wrong password being mistaken for corruption** | key check value distinguishes the two before any ciphertext is touched |
| **Confidentiality at rest** | XChaCha20-Poly1305 under an Argon2id-derived key hierarchy |
| **Offline password brute force** | Argon2id with 19 MiB and 2 passes per attempt (~32 ms), per-container salt |
| **A file that costs more than it is worth** | KDF parameters read from the marker are checked before Argon2 runs: 64 MiB / 16 passes / 16 lanes, anything larger is refused instead of allocated. Shard count is capped at 254 and the plaintext length is bounds-checked, so a 1.5 KB file cannot ask for gigabytes or a day of CPU |
| **Untrusted storage operator** | `repair` and `inspect` need no password; the operator can heal what it cannot read |

## Out of scope — not addressed, do not assume otherwise

- **A compromised endpoint.** Malware, a keylogger, a screen recorder or an attacker with
  your unlocked session gets the plaintext and the password. Encryption at rest does nothing
  here.
- **Weak or reused passwords.** Argon2id raises the cost of each guess; it cannot make
  `qwerty123` safe.
- **Total destruction.** If fewer than `k` shards survive, the data is gone. Deletion,
  ransomware encryption, a wiped disk, a lost laptop — none of these are redundancy
  problems, they are backup problems.
- **Metadata confidentiality.** Geometry, shard size, plaintext length and a key check value
  are visible without the password. This is deliberate: it is what makes recovery without
  the key possible. It does leak the approximate size of the original file.
- **Traffic analysis and side channels at the OS level.** File access times, sizes, memory
  contents while running, swap files.
- **Rollback attacks.** Nothing prevents restoring an older, valid container.
- **Denial of service.** An attacker who can write to the file can destroy it.
- **Post-quantum key wrapping.** Not implemented yet; marker space is reserved.
- **Supply chain.** Dependencies are pinned in `Cargo.lock` and monitored by dependabot, but
  no formal audit of the dependency tree has been performed.

## Deliberately visible to anyone holding the file

```
k, n, shard indices, shard length, plaintext length,
Argon2id salt and parameters, key check value (8 bytes), format version
```

Why this is acceptable: the alternative — encrypting the marker — makes a container
unreadable without the password, which destroys the property that a storage provider can
repair it. Keelspar Vault chooses repairability over metadata privacy, and says so.

If you need the fact of *something being stored* hidden, that is a different tool (or a
different layer, such as full-disk encryption plus a padded container).

## Threat actors and what they can do

| Actor | Can | Cannot |
|---|---|---|
| Storage provider / cloud | read all ciphertext, repair containers, learn sizes and geometry | decrypt, learn filenames or content |
| Attacker with the file at rest | brute-force the password at ~32 ms/guess, tamper (detectably) | read content without the password |
| Attacker who edits the file | destroy shards, corrupt data | make you accept altered plaintext — AEAD and CRCs fail loudly |
| Someone with your password but not the file | nothing | read anything |
| Someone with your password and the file | read everything | — |

## Cryptographic choices, and their honesty budget

| Component | Choice | Note |
|---|---|---|
| AEAD | XChaCha20-Poly1305 | standard, misuse-resistant 24-byte nonce, widely reviewed |
| KDF | Argon2id, 19 MiB, t=2, p=1 | interactive-grade; tuned for ~32 ms on a laptop, stored per container |
| Randomness | OS CSPRNG (`OsRng`) | DEK, nonces and salt |
| Erasure code | systematic Reed–Solomon, GF(256), `0x11d` | the same family used by RAID and QR codes |
| Key handling | DEK wrapped by KEK, both zeroized | password never touches the payload |

Nothing above is novel. The novelty — and the risk — is in the *composition*: the marker
layout, the scanning rule, the binding of geometry into AAD, and the recovery path. That is
exactly the part that has not been audited.

## Small things that are handled, and small things that are not

Handled by the CLI: output files are created with `create_new` (no check-then-write race),
written `0600` on Unix, and flushed with `fsync` before success is reported. The password is
zeroized after use.

Not handled, and worth knowing: the password and the plaintext live in ordinary process
memory while the tool runs — no `mlock`, no protection from a core dump or a debugger on an
account with the same privileges. On a machine where another process runs as the same user,
that process can read what `ksv` reads.

## The update channel

`ksv self-update` is the only command that talks to a network. What that changes:

| Threat | What happens |
|---|---|
| Hostile mirror, poisoned DNS, or a machine in the middle | Can serve any bytes it likes. The Ed25519 signature over `SHA256SUMS` will not match the key in the binary, so nothing is installed. |
| Tampered binary with an untouched checksum list | The `sha256` comparison fails, so nothing is installed. |
| Someone who steals the release signing key | Can publish a release that existing binaries will accept. This is the real risk of any update channel, and why the key stays offline. |
| A compromised GitHub account | Same as above for the release assets; but a release cannot be signed without the key, and the workflow verifies the signature before publishing. |
| `curl` itself being hostile | `curl` is the transport; it could serve garbage or lie about what it downloaded. It cannot forge the signature, so the worst it achieves is a failed update. |
| Updates for free? | No. The transport is HTTPS to github.com; nothing about the container leaves the machine, and nothing is sent back. |

The signature covers `SHA256SUMS` only, and `SHA256SUMS` covers every asset by hash. Two
consequences worth knowing: a release cannot be partially re-signed, and any file added to a
release after signing is not covered by the signature and will not be accepted by the updater
unless its hash is in the signed list.

Auditable commands are better than invisible ones: nothing checks for updates in the
background, so there is no timer, no state file, and no "it updated itself while I was not
looking".

## Beta warning

Version 0.1.0-beta.4 has **not been audited**. Treat it as a working, tested prototype:

- keep another copy of anything you cannot afford to lose, in a different format;
- do not deploy it as the only protection for other people's data;
- report anything suspicious via [SECURITY.md](../SECURITY.md) rather than a public issue.

Next: [Recovery Runbook](Recovery-Runbook.md).
