# Keelspar Vault 0.2.0

Recipient keys move to X-Wing, and `ksv scrub` finds damage while it is still one
parity shard instead of after it is data loss.

## The KEM: concatenation out, X-Wing in

0.1.x combined the two halves of the hybrid like this:

```
shared := x25519(ephemeral, recipient) ‖ mlkem768_shared_secret
```

That is the shape TLS uses for `X25519MLKEM768`, and it is safe *there* for a
reason that does not apply to a file: TLS authenticates the entire handshake
transcript, so something else binds those two secrets to the exchange. A container
in somebody's mailbox has no transcript. Taking the concatenation out of TLS and
into a file format takes the part that was only safe by accident.

0.2.0 uses the X-Wing combiner from `draft-connolly-cfrg-xwing-kem-11`
(23 September 2026), the construction HPKE registers as `MLKEM768-X25519`
(KEM ID `0x647a`):

```
shared := SHA3-256(ss_M ‖ ss_X ‖ ct_X ‖ pk_X ‖ "\\.//^\\")
```

What that buys, in plain terms:

- **Binding.** A ciphertext or a public key cannot be presented as belonging to a
  different exchange (MAL-BIND-K-PK, MAL-BIND-K-CT). Plain concatenation does not
  give you this.
- **A proof for the combination, not just the parts.** X-Wing is IND-CCA in the
  quantum random-oracle model as long as *either* X25519 *or* ML-KEM-768 holds
  (IACR 2024/039). That is exactly the promise a hybrid is supposed to make.
- **Not TLS's group.** Same ingredients, different combiner, different bytes. The
  two are never mixed here.

It is implemented on the `x-wing` crate (0.1.1, pinned exactly) and checked
against the three known-answer vectors from the draft's appendix — those now run
in the test suite, so "we use X-Wing" is verified against the specification rather
than against our own arithmetic.

## What you will notice: keys and recipient containers

- Secret keys are now a single 32-byte seed; public keys are `ksvpub2` + a
  1216-byte X-Wing key (ML-KEM-768's encapsulation key followed by X25519's public
  key); fingerprints are computed over the whole thing with a new domain string.
- **Keys from 0.1.x are refused with an explanation**, not misread. The seed is a
  different seed, so there is nothing to convert: `ksv keygen` and exchange the new
  fingerprint.
- **Recipient-mode containers from 0.1.x do not open in 0.2.0.** Their slots say
  so: "sealed to recipients by ksv 0.1.x … cannot be opened by this build at all,
  whatever key you use" (exit 3). Open them with 0.1.6 if you still have it, or
  ask the sender to re-seal.
- **Password containers are untouched** — KSV1 forever, KSV2 password mode
  unchanged — as are the exit codes, the KDF ceilings and the MSRV (1.88).

The low-order-point refusals stay in both directions. Sealing checks the
recipient's X25519 half with a fixed probe scalar (X-Wing's own encapsulation does
not look); opening uses X-Wing's `DecapsulationKeyRejectNonContrib`, the branch
CFRG settled on for the IETF standard.

## The recovery side: `ksv scrub`

```bash
ksv scrub /srv/backups --recursive --password-file /run/secrets/ksv --repair-dir /srv/healed
```

```
ok        /srv/backups/2026-12-25.ksv   KSV2  10/10 shards readable
                                            restore test: ok
degraded  /srv/backups/2026-12-24.ksv   KSV2  9/10 shards readable  (rebuilt into /srv/healed/2026-12-24.ksv (1 shard(s) restored))
lost      /srv/backups/2026-12-20.ksv   KSV2  7/10 shards readable  (not repairable: too few readable shards)
```

- Counts readable shards from the container's own SHA-256 and CRC32, with **no
  secret**. Add `--key` or `--password-file` and it also proves the plaintext
  decrypts — the only check that catches slots that no longer authenticate.
- Puts the verdict in the exit code, so a scheduler needs no parser: `0` clean,
  **`5` damage but every container still opens**, `4` a container is past `k`
  readable shards, `1` something is not a container. Exit `5` is new, and it is
  the whole idea: the warning that still costs a rewrite instead of the data.
- `--repair-dir` heals what can be healed, no password required — repair works on
  ciphertext.
- The wrong kind of secret is reported as *skipped*, not failed. A recipient key
  against a password container is a question that was not asked, and `scrub` says
  which flag would have asked it.

## Not in this release, and why

- **ML-DSA container signatures** (FIPS 204): a new key type, a new threat model
  and a new answer to "who signed this" — not a passenger on a KEM release.
- **HQC**: FIPS 207 is unpublished; HQC remains the mandated *backup* to ML-KEM,
  never a replacement, and its keys are 7–21 KB.
- **M-of-N secret sharing**: `scrub` answers "is it still there"; splitting a key
  between five people is a different promise, and one worth its own design.

The NIST deprecation timeline is why the PQ path is the default here and not an
option: `NIST IR 8547` (final, October 2026) deprecates quantum-vulnerable key
establishment after 2030 and forbids it after 2035. Backups written today are
supposed to be readable after that.

## Verify what you downloaded

```
$ sha256sum -c SHA256SUMS --ignore-missing
$ openssl pkeyutl -verify -pubin -inkey signing-key.pub.pem \
    -rawin -in SHA256SUMS -sigfile SHA256SUMS.sig
```

Key fingerprint in `SECURITY.md`. The release is built from the tagged commit by
CI; `ksv --selftest` proves the binary can seal, damage and recover a container
without touching your files.
