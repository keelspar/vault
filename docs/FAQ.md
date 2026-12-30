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

## Why does Windows warn about the .exe, and macOS refuse to open the binary?

Because the binaries are not code-signed for the operating systems, even though every release is
signed. Two different signatures do two different jobs:

- **The Ed25519 signature over `SHA256SUMS`** proves the download is the one this project built.
  `ksv self-update` verifies it against a key compiled into the binary, and so can you with the
  instructions in [SECURITY.md](../SECURITY.md). It is checked by `ksv`, not by Windows or macOS.
- **An Authenticode / Apple Developer ID signature** is what makes SmartScreen say a publisher
  instead of "Unknown publisher", and what lets Gatekeeper open the binary on a double-click. Both
  cost money per year, and this project does not have them: the honest state is "unsigned, but
  cryptographically verifiable by the tool itself".

What you will actually see, and what to do:

| System | What it says | What to do |
|---|---|---|
| Windows 11 | *Windows protected your PC* — "Unknown publisher" | **More info → Run anyway**. Then check the hash against `SHA256SUMS`; on Windows: `certutil -hashfile ksv-…exe SHA256` |
| macOS | *"ksv" cannot be opened because the developer cannot be verified* | right-click → **Open**, or `xattr -d com.apple.quarantine ./ksv-…`, then run it |
| Linux | nothing | `chmod +x` and run |

If you would rather not touch an unsigned binary, build it yourself in one command —
`cargo install ksv` — or use `ksv self-update`, which refuses to install
anything whose signature does not verify.

The crate used to be published as `keelspar`. Every version under that name, the betas
included, is yanked: `cargo install keelspar` resolves nothing any more, which is the
point. Lockfiles that already name it keep building.

## How big a file can it handle?

Whatever the machine's memory allows, and the multiplier is not small: `seal` holds the plaintext, the
container, the reassembled body and the shards at once, and a 60 MB file measured a peak of 374 MB of
resident memory — **about 6x the file size**. `open` reads the container and writes the plaintext, so
budget the same order. A 1 GB file therefore wants roughly 6 GB of free RAM.

`ksv` says so before it starts: above 64 MiB, `seal` and `open` print a note with the estimate. If the
machine still cannot spare that, the kernel kills the process and the shell reports `Killed` — there is
no error message to read, because there is no process left to write one. The window refuses anything
over 1 GB for the same reason.

The fix for this is streaming (a chunked container, so the file never has to fit in memory twice); until
then the honest advice for very large files is to split them first.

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

## Does it survive a damaged disk, or only a few bad sectors?

The second one, and the difference matters. Reed–Solomon repairs *localised* damage: a bad
sector, a truncated copy, a block of bytes overwritten by a failed write. If `k` of the `n`
shards are intact, the file comes back byte for byte.

Corruption spread evenly across the whole container is a different story. Markers are protected
by a CRC, so a shard that has been touched anywhere is discarded — and if every shard has been
touched, every shard is discarded, which is the same as `k` surviving shards not existing. In a
test with 400 random byte inversions across a 570 KB container, nothing opened, correctly and
without a panic. The tool tells that case apart from “this is not a container at all”: the exit
code is `4` and the message says the data is lost, while arbitrary bytes exit `1`.

That is exactly why the roadmap item to write shards to separate files, and then to separate
disks, is the highest-value change left: redundancy only protects against failures that are
independent, and one corrupted file is not independent of itself.

