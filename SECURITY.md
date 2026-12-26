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

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x (beta) | yes — security fixes are backported |
| anything older | no |

## Hard rules for anyone deploying the beta

1. Never use a Keelspar Vault container as the only copy of data you cannot afford to lose.
2. Keep the password out of shell history, CI logs and process arguments. There is no
   `--password-file` in 0.1 — pass it from a secret store in a wrapper script, and clear your
   shell history afterwards.
3. Store shards in more than one failure domain; parity protects against damage, not against
   deletion of a whole location.
4. Verify your own recovery drills: seal, damage, restore. A backup you have never restored
   is a hypothesis.
