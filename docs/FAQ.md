# FAQ

## Is this stronger encryption than AES-256?

No, and it does not claim to be. The cipher is XChaCha20-Poly1305 — a standard AEAD, in the
same strength class as AES-256-GCM. What is unusual here is not the cryptography but what
happens **after** encryption: the ciphertext is erasure-coded so that partial destruction can
be undone. The honest claim is *survivability*, not strength.

## What exactly does it protect against?

Damage to the file itself: bit rot, bad sectors, zeroed regions, truncated uploads, partial
copies, interrupted syncs. Plus the standard guarantees of authenticated encryption:
confidentiality at rest and detection of modification. See
[Threat Model](Threat-Model.md) for the full list, including what is out of scope.

## What if I lose the password?

The data is gone. There is no reset, no recovery question, no master key, no backdoor. This is
not a limitation to be fixed later; it is what encryption means. Store the password in a
password manager and keep an escrowed copy for archival containers.

## What if I lose some shards?

That is the point of the design. With `--k 8 --parity 3`, any three of the eleven shards can
be destroyed and the file still reconstructs exactly. Run `ksv repair` to rebuild them.

## What if I lose too many shards?

Then the data is gone, and no tool can help — the missing bytes were never written anywhere.
Redundancy is not backup.

## How do I keep the password out of my shell history?

Pipe it or read it from a file:

```bash
pass show ksv | ksv open vault.ksv -o restored.db -p -
ksv seal docs.tar -o docs.ksv --password-file /run/secrets/ksv
```

`-p <value>` remains for interactive use; it is the convenient option, not the safe one.

## Can I change the password later?

Not with the 0.1 CLI. The format already supports it: the password derives a KEK that wraps a
small DEK, so re-wrapping 48 bytes re-keys the container without re-encrypting gigabytes. A
`ksv rekey` command is on the roadmap.

## Can I split the shards across different disks or cloud providers?

Not in 0.1 — all `n` shards are written into one container file. Splitting them into separate
files (so `k` of `n` can live in different places) is the first item for 0.2. Today, use
whole-file copies in different places instead.

## Does it work on folders?

No. One file per container. Pack the folder into an archive (`tar`, `7z`, `zip`) and seal the
archive. Packing first also amortises the ~32 ms Argon2id cost over many files.

## Does it compress?

No. Compress before sealing, then seal. Compression after encryption is useless, and
compression before encryption leaks length patterns — decide deliberately, per dataset.

## Why not use GPG (or age) plus par2?

You can, and if that already works for you, keep it. KSV1 puts both halves in one file with
one command and one format: no sidecar `.par2` index to lose, no external tool to orchestrate,
and the repair path needs no key. It is also a much smaller dependency surface than GnuPG.

## Do the shards leak anything?

Yes, deliberately: the original size, the geometry and an 8-byte key check value are readable
without the password. That is what allows `inspect` and `repair` to work without the key. If
hiding sizes matters more than repairability, this design is the wrong trade for you.

## Is the format stable?

KSV1 is frozen for the beta line: containers sealed with 0.1.0-beta.1 or beta.2 open in every later 0.x
and 1.x build. An incompatible future format would get a new version byte, and old readers
would reject it explicitly rather than misread it. See [KSV1 Format](KSV1-Format.md).

## Why Rust?

Memory safety in code that parses untrusted bytes, no runtime to install, and a single static
binary per platform. The cryptographic primitives come from the RustCrypto project rather than
being reimplemented.

## Does it phone home? Any telemetry?

No. Nothing checks for updates on its own and nothing is reported anywhere. `seal`, `open`,
`inspect`, `repair` and `shred` never open a socket, so you can run them on an air-gapped
machine.

`ksv self-update` is the only command that uses a network, and only because you typed it. It
fetches through the system `curl` and refuses anything whose Ed25519 signature and `sha256` do
not match the key compiled into the binary. Build with `--no-default-features` and even that
command is gone.

## Can it be recovered if the file is half deleted?

Depends on how the file was cut. If at least `k` shards remain — anywhere in the file, at any
offset — yes. If the tail was truncated past that point, no. `ksv inspect` tells you
immediately, without a password.

## Is it audited?

No. It is beta software with a test suite, documented format and honest limitations, but no
third-party audit. Do not make it the only copy of anything irreplaceable.

## Why is there a "Star this repo" button in the README?

Because the project is free, has no telemetry and asks for nothing else. Stars are how a
maintainer decides what to build next, and how a reader decides whether a project is alive.

## Can I use it commercially? Can I fork it and sell it?

Yes — Apache-2.0. Keep the `NOTICE` file and state the origin (Apache-2.0 §4(d)); the name and
logo are covered separately by [TRADEMARK.md](../TRADEMARK.md), so a fork may not call itself
Keelspar. Details in the README's License section.

## Where do I report a bug, and where do I report a vulnerability?

Bugs: [issues](https://github.com/keelspar/vault/issues). Vulnerabilities: private advisory
or the address in [SECURITY.md](../SECURITY.md) — never a public issue.

Next: [Versioning and Roadmap](Versioning-and-Roadmap.md).
