# Keelspar Vault 0.1.0

First release that is not a beta.

**Your existing files still open.** The container format — KSV1 — has not changed since
`0.1.0-beta.3`: a file sealed with any beta opens here, a file sealed here opens with any beta,
and the key derivation limits, the exit codes and the MSRV (1.88) are untouched. If you are
upgrading from a beta, there is nothing to do.

What is new is a **second format, KSV2**, and a **window rebuilt around it**. KSV2 is
experimental and is not covered by the promise above; see *What is stable* below.

```
$ ksv keygen -o alice.key                       # hybrid X25519 + ML-KEM-768
  fingerprint  7caac81564f4a79c

$ ksv seal backup.tar -o backup.ksv --ksv2 --to alice.key.pub
  sealed to      1 recipient(s): 7caac81564f4a79c

$ ksv open backup.ksv -o backup.tar --key alice.key
```

## KSV2: what the second format buys

KSV1 works and is frozen. KSV2 exists because three things were not fixable inside it.

**Keys are separated.** KSV1 derives one key from the password and uses it for three jobs. KSV2
derives one master key with Argon2id and then splits it with HKDF-SHA256 into a keystore key, a
commitment key and a payload key — the key that wraps the data key is no longer the key that
encrypts the file. Argon2id costs 256 MiB / t=3 / p=1 by default instead of 19 MiB / t=2, which
an attacker who takes the container pays *per guess*.

**The header is authenticated.** Geometry, lengths and KDF parameters are the AAD of every
payload chunk and of the key block, instead of being covered only by a CRC32. The 64-bit key
check value is replaced by a 128-bit commitment: a wrong password is exit code `3` before
anything else is parsed, and one ciphertext cannot open under two keys.

**Files stream.** The payload is XChaCha20-Poly1305 over 64 KiB chunks with the counter and a
final flag in the nonce *and* in the AAD, so truncation at a chunk boundary is an authentication
failure. Memory is one stripe — 512 KiB at the defaults — whatever the file weighs: sealing and
opening a 400 MB file each peaked at **~10 MB RSS**, measured. Every shard also carries a
SHA-256 of its payload and a CRC32 per stripe fragment, so damage is caught *before* the
Reed–Solomon decoder uses it: a bad fragment costs one fragment of one shard, not the shard.

**Recipients, post-quantum.** `ksv keygen` writes a `0600` secret key file of seeds and a
one-line public key; `seal --ksv2 --to <pub>` seals to one or up to sixteen of them, each slot
wrapping the same data key. The hybrid is X25519 **and** ML-KEM-768 — break either and the other
still holds. A stranger's key is exit `3` with a sentence, not a parse error. `--to` and `-p` are
refused together: a container that opens with either is only as strong as the weaker one.

**Repair kept working without the password.** `verify`, `repair`, `shred` and `inspect --json`
understand KSV2. `repair` counts shards *readable* rather than present, says how many it rebuilt,
and drops a shard whose container id does not match instead of merging it in.

## The window

`ksv-gui` was a thin shell over KSV1 and unverified for this release. It now has 38 tooltips on
every control whose meaning is not obvious, a password policy, and a shorter memory than before.

- **It writes KSV2 by default** — 256 MiB Argon2id instead of 19, streaming files instead of
  reading them whole (the 1 GB cap now applies only to the KSV1 path). The checkbox writes KSV1
  for an older console, and its tooltip says that KSV2 is a draft.
- **A weak password is refused, not annotated.** Under 12 characters, a dictionary word (with
  trailing digits stripped: `password1234` counts), a repeated character or a straight run states
  the reason and offers "Encrypt anyway", which resets itself after a lock. A green success line
  under "that password is short" reads as approval, and these files are usually the only copy.
- **Plaintext lands private and complete.** Decrypted output is created with mode `0600` at
  `open(2)` time — not chmod-ed afterwards — written to a temporary file beside the destination,
  flushed, and renamed into place. A crash cannot leave half a document, a symlink at the
  destination is refused, and an output path equal to the input is refused before any work starts.
- **Secrets expire.** The password and the plaintext are wiped after five minutes without input,
  on **Lock now**, and after every successful operation by default. A revealed password hides
  itself after 30 seconds; a generated one after two, because it is meant to be written down.
- **Opening never trusts the format checkbox**: the format is sniffed from the file, armoured or
  not, so a KSV1 container opens with "KSV2" ticked.

## The bug this release nearly shipped

KSV2 could not be sealed with a password. Its default cost (256 MiB) was checked against KSV1's
frozen ceiling (64 MiB), so the most ordinary thing the format does was refused by its own
reader:

```
error: this container asks for Argon2 parameters this build refuses
       (m=262144 KiB, t=3, p=1; this build allows m<=65536 KiB, t<=16, p<=16)
```

Every KSV2 test passed `--fast-kdf`, which is exactly why nothing caught it. The ceiling is now
per format and travels with the error message, KSV1's is untouched, and two tests seal at the
default cost — one from the library, one through the CLI.

## What is stable, and what is not

| | |
|---|---|
| **KSV1 containers** | stable. Unchanged since beta.3; the KAT vector still opens. |
| **CLI surface** (`seal`, `open`, `verify`, `inspect`, `repair`, `shred`, `armor`, `dearmor`) | stable. Exit codes unchanged: `0` ok, `1` failure, `2` usage, `3` wrong password or key, `4` not enough shards. |
| **`--ksv2`, recipients, `verify`/`repair`/`shred` on KSV2** | **experimental.** The layout may change before `0.2.0`, and drafts written today will stop opening when it does. The console writes KSV1 unless you pass `--ksv2`. |
| **The window** | works, and is checked by CI on Linux, Windows and macOS — but it has no `repair`, no `shred`, no recipients, and runs its work on the UI thread. |
| **`cargo audit` / MSRV** | clean; MSRV stays 1.88. |

## What is in the release, and what is not

Five CLI archives and four window archives, one per target. Bare binaries are published for
Windows and Linux; on macOS the `.tar.gz` is the whole story, because an unpackaged binary is
what Gatekeeper quarantines first and the archive offers everything it does. The one exception
is the bare `ksv-<target>-apple-darwin` CLI binary: `ksv self-update` downloads exactly that
asset, and removing it would break self-update on macOS.

The GUI can only be built on the three OSes it runs on, so `ksv-gui --selftest` runs in CI
rather than here — and for this release it had never been compiled at all before CI saw it.

## Verification

Every archive ships with `SHA256SUMS` and a detached Ed25519 signature over it
(`SHA256SUMS.sig`), made with a key whose public half is in the repository. `ksv self-update`
refuses a release whose signature does not match the key compiled into the binary.

```bash
curl -LO https://github.com/keelspar/vault/releases/download/v0.1.0/SHA256SUMS{,.sig}
openssl pkeyutl -verify -pubin -inkey signing-key.pub.pem -rawin \
  -in SHA256SUMS -sigfile SHA256SUMS.sig      # Signature Verified Successfully
sha256sum -c SHA256SUMS --ignore-missing --quiet
gh attestation verify ksv-0.1.0-x86_64-unknown-linux-musl.tar.gz --repo keelspar/vault
```

CI ran on the tagged commit: 122 library tests, 44 CLI tests, 6 vector tests, clippy with
`-D warnings` for the library and the window, `cargo audit`, MSRV 1.88.0, and
`ksv-gui --selftest` on three operating systems.

**0.1.0 has not been audited.** It is a working, tested prototype: the construction is
documented, the tests are real, and nobody outside this repository has attacked it. If your
threat model includes a funded adversary, this is not the tool to bet on yet — and if it is,
`--ksv2` with recipients is the mode worth attacking.

## Thanks

Thanks to everyone who ran a beta and reported what broke — the `inspect --quiet` grep, the
`rs::decode` panic on a truncated shard, and the macOS runner queue that made two release runs
in a row die at the same step.
