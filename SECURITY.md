# Security policy

## Reporting a vulnerability

Please do **not** open a public issue, pull request or discussion for a security problem.

- Preferred: [private security advisory](https://github.com/keelspar/vault/security/advisories/new)
- Email: **mailkeelspar@gmail.com**
- Optional: PGP key fingerprint on request.

Include the version (`ksv --version`), platform, a minimal reproduction, and the impact you
believe it has. If you need a secure channel for a proof of concept, say so in the first
message and we will arrange one.

## What to expect

| Stage | Target |
|---|---|
| Acknowledgement | 72 hours |
| Initial assessment and severity | 7 days |
| Fix or mitigation plan | 30 days for high and critical |
| Public disclosure | coordinated, after a fix ships |

We credit reporters in the release notes unless you ask to stay anonymous. There is no bug
bounty during the beta: the project is Apache-2.0 and unfunded. If that changes, it will be
announced in the release notes rather than promised here.

## Scope

In scope:

- The `ksv` binary and its container format (KSV1).
- Cryptographic misuse: nonce reuse, key material in memory or logs, weak KDF parameters,
  authentication bypass, AAD binding gaps.
- Recovery logic: any input where `open` returns data that differs from what was sealed, or
  where `inspect`/`repair` trusts a damaged shard.
- Memory-safety and denial-of-service issues: malformed containers causing crashes,
  unbounded allocation, or quadratic blow-ups.

Out of scope:

- The fact that a container's original plaintext length and shard geometry are visible
  without a password. That is a documented design choice.
- Attacks that require the password, the key material, or write access to the whole file.
- Recovery from damage **beyond** the configured parity budget — that is arithmetic, not a
  vulnerability.
- Reports produced only by an automated scanner with no demonstrated impact.

## Release signatures

Every release attaches `SHA256SUMS` (hashes of every archive and every bare binary) and
`SHA256SUMS.sig`, an Ed25519 signature over the exact bytes of `SHA256SUMS`.

Signing key fingerprint (`sha256` of the 32-byte public key):

```
929cc6fd784c9b09239eb3232bd9691a4d81e808b37f8501575e41380124bc37
```

The public key is in the repository as `signing-key.pub.pem` and is also compiled into the
binary, so `ksv self-update` checks the same thing you can check by hand:

```bash
openssl pkey -pubin -in signing-key.pub.pem -outform DER | tail -c 32 | sha256sum
# must print 929cc6fd784c9b09239eb3232bd9691a4d81e808b37f8501575e41380124bc37

openssl pkeyutl -verify -pubin -inkey signing-key.pub.pem -rawin \
  -in SHA256SUMS -sigfile SHA256SUMS.sig
# "Signature Verified Successfully"

sha256sum -c SHA256SUMS --ignore-missing
```

If the private key is ever lost or exposed, the next release will say so at the top of its
notes, and a new key will be published here and compiled into that release. Releases signed
with a key that is not the one above are rejected by every existing copy of `ksv` — after a key
change you update by hand once.

## Proving a release is ours

Three independent checks, in increasing order of effort. Any one of them is enough to notice a
swapped file; together they cover the case where the signing key itself is stolen.

**1. The signed checksum list.** Every release carries `SHA256SUMS` and `SHA256SUMS.sig`. See
above for the `openssl` command and the key fingerprint.

**2. Build provenance.** Each release file has an attestation from GitHub Actions:

```bash
gh attestation verify <file> --repo keelspar/vault
```

**3. Rebuild it yourself.** With `rustc` 1.88.0 and `--locked`, the build is reproducible and
must produce the same `sha256` as the bare binary in the release. Commands are in
[Building from Source](docs/Building-from-Source.md#reproducible-builds).

GitHub Actions in this repository are pinned by commit hash, not by tag, so a moved tag cannot
change what runs. The dependency set is audited on every push (`cargo audit`) and updated weekly
by Dependabot. OpenSSF Scorecard runs weekly and publishes its score, including checks that
fail.

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x (beta) | yes — security fixes are backported |
| anything older | no |

## Hard rules for anyone deploying the beta

1. Never use a Keelspar Vault container as the only copy of data you cannot afford to lose.
2. Keep the password out of shell history, CI logs and process arguments: use
   `--password-file` or `-p -` (stdin) rather than `-p <value>`.
3. Store shards in more than one failure domain; parity protects against damage, not against
   deletion of a whole location.
4. Verify your own recovery drills: seal, damage, restore. A backup you have never restored
   is a hypothesis.
