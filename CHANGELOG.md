# Changelog

All notable changes to Keelspar Vault are documented here.
Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Versioning: [SemVer](https://semver.org/spec/v2.0.0.html), with pre-1.0 breaking changes
incrementing the minor version.

## [Unreleased]

## [0.2.0] — 2026-12-26

Recipient slots move to X-Wing, and `scrub` makes damage findable before it is
recovery.

### Changed — recipient keys are X-Wing now

0.1.x combined the two halves of the hybrid by concatenation:
`shared := x25519_ss ‖ mlkem_ss`, straight into HKDF. That is the shape TLS uses
for its hybrid groups, and it is safe there for a reason that does not hold here:
TLS authenticates the whole handshake transcript, so the two shared secrets are
bound to the exchange by something else. A container sitting in a mailbox has no
transcript. Copying the concatenation into a file format copies the part that was
only ever safe by accident.

0.2.0 uses the X-Wing combiner from `draft-connolly-cfrg-xwing-kem-11`
(23 September 2026):

```
shared := SHA3-256(ss_M ‖ ss_X ‖ ct_X ‖ pk_X ‖ "\\.//^\\")
```

- **MAL-BIND-K-PK and MAL-BIND-K-CT**: a ciphertext or a public key cannot be
  re-labelled as belonging to a different exchange.
- **IND-CCA in the QROM if either half holds** (IACR 2024/039) — the property the
  hybrid exists for, now with a proof that covers the combination and not just the
  components.
- The same construction HPKE registers as `MLKEM768-X25519` (KEM ID `0x647a`).
  Deliberately *not* TLS's `X25519MLKEM768`: the combiners differ, so secrets from
  one are never secrets from the other, and this build never accepts a TLS-shaped
  blob.

Implemented on the `x-wing` crate (0.1.1, pinned exactly), and checked against the
three known-answer vectors from the draft's appendix, which now run in the test
suite — so the claim "we use X-Wing" is tested against the draft, not against our
own arithmetic.

**This changes the key format and the recipient slot.** Secret keys are one
32-byte seed (`base64(2 ‖ seed)`), public keys are `ksvpub2` + 1216-byte X-Wing
encapsulation keys, and the fingerprint domain string names X-Wing. Keys from
0.1.x are refused with a message that names them and points at `ksv keygen`: the
seed they were built from is a different seed, so there is nothing to convert.

Recipient slots become type `0x03` (`ct_len ‖ ct(1120) ‖ nonce ‖ wrap`). Slot type
`0x02` — what 0.1.x wrote — is refused in as many words ("sealed to recipients by
ksv 0.1.x … cannot be opened by this build at all, whatever key you use", exit 3)
instead of being attempted and blamed on the key. **Password-mode containers from
0.1.x, KSV1 and KSV2, open unchanged.**

The low-order-point refusals stay, in both directions. X-Wing's own encapsulation
does not look at whether the recipient's X25519 half is a low-order point, so
sealing checks it with a fixed probe scalar; opening uses
`DecapsulationKeyRejectNonContrib`, the branch CFRG settled on for the IETF
standard.

### Added — `ksv scrub`

The cron-able version of *does my backup still open?*, over files or whole
directories:

```bash
ksv scrub /srv/backups --recursive --password-file /run/secrets/ksv --repair-dir /srv/healed
```

- counts readable shards from the container's own SHA-256 and CRC32 with **no
  secret at all**, and with `--key`/`--password-file` also proves the plaintext
  decrypts;
- grades the result in the exit code: `0` clean, **`5` damage but still
  recoverable**, `4` past `k` shards, `1` not a container. `5` is new, and it is
  the point: the warning that arrives while the damage is still cheap;
- `--repair-dir` writes a healed copy of every damaged-but-recoverable container —
  no password needed, because repair works on ciphertext;
- the wrong kind of secret is reported as *skipped*, not failed: a recipient key
  against a password container is a question that was not asked.

### Not in this release

- **No ML-DSA container signatures.** FIPS 204 is final and `ml-dsa` builds on the
  MSRV, but a signature scheme is a new key type, a new threat model and a new
  answer to "who signed this, and why should you care" — it is not a feature to
  bolt onto a release whose subject is the KEM.
- **No HQC.** FIPS 207 is not published; HQC stays the mandated backup to ML-KEM,
  not a replacement, and its keys are 7–21 KB.
- **No threshold/secret-sharing recovery.** `ksv scrub` covers "is it still
  there"; splitting a key M-of-N is a different promise.

### Verified

`cargo fmt` clean, `cargo clippy --all-targets` silent, lib 134, `tests/vault.rs`
57, `rs_differential` 5, `properties` 6, `vectors` 6 — all green on rustc 1.88.0.
MSRV stays 1.88: `x-wing` 0.1.1 declares 1.85 and is pinned exactly for the same
reason `ml-kem` is.

## [0.1.6] — 2026-12-26

Two advisories in the window's D-Bus dependency tree, found by CI the day they
were published.

- **RUSTSEC-2026-0740** (medium, 5.5): `zbus` 5.19.1 — one message can cut a
  program off from D-Bus or use up its memory. Patched in 5.19.2.
- **RUSTSEC-2026-0741** (medium, 5.5): `zvariant` 5.15.1 — untrusted data can use
  up memory or cause a panic. Patched in 5.15.2.

`cargo update` moves `zbus`, `zbus_macros`, `zvariant` and `zvariant_utils` to the
patched patch releases. The `ksv` command line binary never linked this tree: it
is reached through the window's clipboard and portal code, so the GUI builds from
`0.1.3`–`0.1.5` were the exposed ones. A window that can be pushed off D-Bus by a
crafted message is a denial of service, not a disclosure, and nothing here suggests
data was ever at risk — but a medium advisory in a shipped binary is worth a
release of its own rather than a note in the next one.

Also in this release: the old `keelspar` crate is fully yanked — including the
pre-release betas.

## [0.1.5] — 2026-12-26

`0.1.4` fixed `ml-kem` and missed the next crate down.

The compiler complaint had two lines, and the release notes quoted both:

```
keccak@0.2.4 requires rustc 1.89
ml-kem@0.3.8 requires rustc 1.89
```

Only the second one was addressed. `ml-kem` 0.3.7 needs `sha3` 0.12, `sha3`
accepts any `keccak` in 0.2, and `keccak` 0.2.4 is the version that moved to
edition 2024 and rustc 1.89 — so a fresh resolution still failed on 1.88, one
line shorter than before.

- **`keccak` is pinned exactly** (`=0.2.2`), which is the version the lockfile has
  been building all along. It is a direct dependency this crate never calls: the
  price of making `rust-version` true for the install path.
- **The CI check now reproduces the real path.** The previous one ran
  `cargo install --path .` inside the checkout, where `.cargo/config.toml` sets
  `incompatible-rust-versions = "fallback"` and quietly rescued the resolution —
  a green job that proved nothing about `cargo install ksv`. It now copies the
  tree without `Cargo.lock` **and** without `.cargo/`, installs from that copy and
  runs the result.

Verified on 1.88.0 with no lockfile and no cargo config: resolution picks
`ml-kem 0.3.7` and `keccak 0.2.2`, the build completes, and the installed binary
passes `--selftest`. `cargo install ksv --version 0.1.4 --locked` needed no fix
and still works.

## [0.1.4] — 2026-12-26

`cargo install ksv` failed on the compiler this crate promises to support.

Cargo resolves dependencies from scratch when installing from crates.io — it does
not read the committed lockfile unless `--locked` is passed. `ml-kem` 0.3.8 raised
its own requirement to rustc 1.89, our dependency was written `ml-kem = "0.3.7"`
(caret), and so a fresh resolution on 1.88.0 died with

```
rustc 1.88.0 is not supported by the following packages:
  keccak@0.2.4 requires rustc 1.89
  ml-kem@0.3.8 requires rustc 1.89
```

Our own builds never saw it: the lockfile pins 0.3.7, and CI built `--locked`.

- **`ml-kem` is pinned exactly** (`=0.3.7`) with a comment saying why and asking
  the next person to bump it together with `rust-version`.
- **CI now reproduces the user's path**: the MSRV job moves `Cargo.lock` aside,
  runs `cargo install --path .` on 1.88.0 and executes the result. A dependency
  that raises its minimum can no longer slip through by hiding behind the
  lockfile.

Verified: fresh resolution with no lockfile, `cargo install` on 1.88.0, then
`ksv --selftest`, `seal`, `passwd` and `open` from the installed binary. And
`cargo install ksv --version 0.1.3 --locked` from crates.io worked all along,
which is what the previous release notes told people to run.

## [0.1.3] — 2026-12-26

The crate is now published as **`ksv`**, the same name as the binary.

Up to `0.1.2` it went to crates.io as `keelspar`, after the project rather than
after the command people actually type. That left `cargo install keelspar` as the
only way to install a tool called `ksv`, and a crates.io page that looked like a
different product.

- **`cargo install ksv`** is the install line now. The crate and the binary share
  one name, so there is nothing to remember.
- **Library users are unaffected:** the library was already `ksv` (`[lib] name =
  "ksv"`), so `use ksv::…` keeps working. Only the package name in `Cargo.toml`
  and on crates.io changed.
- Everything else is `0.1.2`: same formats, same exit codes, same MSRV (1.88).
- The old `keelspar` crate stays on crates.io as an archive, but every version under that
  name — `0.1.0`–`0.1.2` and the four betas — is **yanked**: `cargo install keelspar`
  resolves nothing, while lockfiles that already name it keep building.

## [0.1.2] — 2026-12-26

One fix, and an apology for the previous line.

`0.1.1` added a friendlier message for a rate-limited `self-update --check` — the
one that says *"wait, or set `GITHUB_TOKEN` and try again"*. The build did not
read `GITHUB_TOKEN`. So the binary pointed at a solution it did not implement,
which is precisely the kind of sentence this project is not supposed to ship.

- **`self-update` now sends `GITHUB_TOKEN` when it is set**, as an
  `Authorization: Bearer` header, and the anonymous limit of 60 requests an hour
  stops applying. The token is handed to curl through `--config -` on stdin
  rather than on the command line, because argv is readable by every process on
  the machine; it is read from the environment and nowhere else, never printed,
  never stored, and sent only to api.github.com.
- Verified live against this repository with a token: `ksv 0.1.1 is up to date`
  and exit 0. Without a token, from an address whose budget was spent, the same
  command prints the explanation and exits 1 without writing anything.

Everything else is identical to `0.1.1`: the alternative is to keep a promise in
a released binary that the code does not keep, and that is a worse trade.

## [0.1.1] — 2026-12-26

A bug-fix release with one new command. Everything below came out of an
independent stress run against `0.1.0-beta.1` … `0.1.0`: no panic and no hang in
any of the five versions, byte-identical KSV2 output, and twenty-five KSV1
containers from the older betas that all opened here. The findings were not the
dramatic kind — they were the kind that make a tool lie quietly:

### Added — `ksv passwd`

Changing a password is the one operation every tool of this sort has and this one
did not: `cryptsetup luksChangeKey`, `age -p` re-encrypting, `gpg --edit-key
passwd`. Doing it by hand meant `open` to a temporary file and `seal` back, which
leaves the plaintext on the disk in between — exactly what the tool exists to
avoid.

```
ksv passwd vault.ksv -p <old> --new-password <new>       # in place
ksv passwd vault.ksv -o new.ksv -p <old> --new-password - # new one from stdin
```

- **The plaintext never touches the disk.** KSV2 is re-keyed through a bounded
  pipe: the decryptor and the sealer are two threads on a four-stripe channel, so
  a 2 GiB container does not become 2 GiB of resident memory. KSV1 is decrypted
  in memory, because a KSV1 container is in memory by design already.
- **Nothing else changes.** The geometry, the chunk size and the Argon2id cost
  are read from the existing marker and written back unchanged; a password change
  must not quietly downgrade the KDF.
- **Re-keying repairs as a side effect.** Rebuilt shards from parity during
  decryption end up in the new container, so a file that was still readable
  comes out whole.
- `--new-password-file`, `-o`, `--force`, `--quiet`, `--json`; refuses a
  container sealed to recipients (no password to change) and a still-armoured one
  (dearmour first), with a sentence rather than a traceback.
- Completions for bash, zsh, fish and PowerShell list the new command.

### Changed — `inspect` says what it measured, and `--deep` measures more

`inspect` counted a shard as present when its **marker** was intact. A shredded
KSV2 container therefore reported `10/10 present` while every payload was zeros —
`repair` was honest about the same file, which made the two disagree. Two changes:

- the line now reads `markers 10/10 intact` in KSV1 and KSV2, and JSON gains
  `"readable": null` next to `"present"`, so a script can see that the payloads
  were not looked at;
- **`ksv inspect --deep`** reads every payload and reports how many are actually
  readable, and the exit code and the `openable`/`status` line follow that count.
  It costs one pass over the file and no key derivation — the same split as
  `gpg --list-keys` versus `gpg --check-sigs`. The cheap check stays the default,
  because it is what a backup script wants to run every night.

### Fixed — a failed `open` left a zero-byte file behind (KSV2)

KSV1 already wrote through a temporary file; KSV2 opened the destination
directly, so a wrong password left a 0-byte file where the plaintext should have
been. That is a file that looks like the decryption of an empty secret. `open`
now streams into a temporary file in the same directory and renames it only after
the last chunk authenticated — on a wrong password (exit 3) or too few shards
(exit 4) nothing appears, and `--force` over an existing file leaves the existing
bytes untouched.

### Changed — the console says something about a weak password

`ksv seal -p a` was accepted in silence, while the GUI refused it — the two front
ends disagreed about the same file. The CLI now prints one line naming the reason
(shorter than twelve characters, a single repeated character, a straight run, or a
common password) and seals anyway: a refusal would be wrong for generated values
piped in from a script. `--quiet` and `--json` silence it.

### Fixed — a rate-limited `self-update` explains itself

`self-update --check` against api.github.com fails with 403 once the anonymous
limit of 60 requests an hour is spent for the address, which on a shared
connection happens without anything being broken. The error now says so, mentions
`GITHUB_TOKEN`, and still never writes anything. A 404 points at `--to <tag>`
instead.

### Fixed — recipient mode, one half of the hybrid

- **A low-order X25519 public key is now refused instead of quietly weakening the
  hybrid.** `x25519-dalek` returns an all-zero shared secret when the peer's key
  is a low-order point, and we were using it as-is — which silently reduced the
  "X25519 **and** ML-KEM" construction to ML-KEM alone for that recipient, with
  nobody told. RFC 7748 §6.1 and HPKE's DHKEM (RFC 9180 §7.1.4) both call for the
  check; `SharedSecret::was_contributory()` is the function that does it. The
  same check now runs on the way in, against the ephemeral key from the
  container, where a low-order point would let a file switch off half the hybrid.
  Sealing to such a key fails with a sentence; opening such a container reports
  "this key does not open it" (exit 3), like any other unusable slot. Two tests,
  and the honest path is asserted to still work in the same tests that refuse it.

## [0.1.0] — 2026-12-26

First release that is not a beta. The container format (KSV1) is unchanged since
`0.1.0-beta.3`: a file sealed with any beta opens here, and a file sealed here opens with any
beta. The KDF limits, the exit codes and the MSRV (1.88) are unchanged too.

What is new is a second format — **KSV2, experimental**, opt-in on the console with `--ksv2` —
and a window rebuilt around it. KSV2 is not covered by the format promise above: it is a draft,
it may change before `0.2.0`, and containers written today will stop opening when it does. KSV1
remains what `ksv seal` writes unless you ask otherwise.

### Added — KSV2 (draft, behind `--ksv2`)

A second container format for anyone who asks for it. KSV1 stays the default and stays frozen:
`ksv seal` writes KSV1 unless `--ksv2` is given, and both formats open with the same `ksv open`.

- **HKDF-SHA256 key schedule.** One Argon2id master key becomes purpose-bound subkeys
  (keystore, commitment, payload), so the key that wraps the DEK is not the key that encrypts
  the file. KSV1 used one key for three jobs.
- **Authenticated header.** Geometry, lengths and KDF parameters are the AAD of every payload
  chunk and of the key block, instead of being covered only by a CRC32.
- **128-bit commitment** replaces the 64-bit key check value: a wrong password is exit code `3`
  before anything else is parsed, and one ciphertext cannot open under two keys.
- **STREAM payload.** 64 KiB chunks, each with `counter ‖ final` in the nonce and in the AAD, so
  truncation at a chunk boundary is an authentication failure. Memory is one stripe: sealing and
  opening a 400 MB file each peaked at ~10 MB RSS, measured.
- **Per-shard SHA-256** of each shard's payload in place of "CRC32 is enough" — tampering is
  visible without the password.
- **Argon2id 256 MiB, t=3** by default (`--fast-kdf` still exists for tests).
- `ksv seal --ksv2 [--chunk 65536]`, `ksv open` (auto-detects the format), `ksv inspect`
  reports KSV2 geometry, key mode and cost.
- `docs/KSV2-Format.md` — the implementable description, including what KSV2 deliberately does
  not do.

- **Recipient mode: hybrid X25519 + ML-KEM-768.** `ksv keygen` writes a `0600` secret key file
  and a single-line public key; `seal --ksv2 --to <pub>` seals to one or up to sixteen of them;
  `open --key` and `verify --key` open it. Neither half of the hybrid is trusted alone. A
  stranger's key is exit `3` with a sentence, not a parse error.
- **Per-fragment CRC32 table** in every shard, so damage is detected *before* the Reed-Solomon
  decoder sees it — a bad fragment costs one fragment of one shard, not the shard. `ksv shred`
  now produces honest bit rot on KSV2.
- **`verify`, `repair`, `shred` and `inspect --json` work on KSV2.** `repair` counts shards
  *readable* rather than present, and says how many it rebuilt.
- `docs/KSV2-Format.md` now covers the key block, the recipient slot encoding, the key file
  formats and the CRC table, and lists what KSV2 deliberately does not do.

Not in this step: armour for KSV2 in one pass (`ksv armor` works, `seal --ksv2 --armor` refuses
rather than buffering the whole file), adding a recipient to an existing container,
`ksv passwd`, the window, completions for the new flags.

### Added (the competitor parity pass)

Everything here is a feature the neighbours already had — `age` and `gpg` for the text form,
`borg` and `restic` and `7z` for the long-job ergonomics — added without touching the KSV1
container, the KDF limits or the MSRV.

- **`--progress`** on `seal`, `open`, `verify`, `repair` and `shred`: one redrawn line on
  stderr (`[####----] 47% 1.2 GiB / 2.5 GiB ETA 3.1s writing`) with the phase name from the
  library, refreshed at most every 120 ms and erased before the summary. Off unless stderr is
  a terminal or the flag asks for it, and always off under `--quiet`/`--json`. New
  `src/progress.rs` (60→66 lib tests) stays dependency-free like the rest of the crate.
- **`--dry-run`** on `seal`, `open`, `repair`, `shred`, `armor` and `dearmor`:  runs the whole
  operation — KDF, AEAD, shard coding — and skips only the write, so the exit code answers
  *would this work?* rather than *did the disk accept it?*
- **`ksv armor` / `ksv dearmor`** — the paste-safe form as its own command, so a container
  sealed before you chose a transport can still be mailed. Round trip is byte-identical;
  `dearmor` on a plain container is a usage error instead of a silent copy.
- Dependencies: `chacha20poly1305` 0.11, `argon2` 0.6, `rand` 0.9, `aead` 0.6. The container
  is unchanged — the KAT vector still opens and a beta.4 container still opens here — but
  `rand_core` 0.9 makes OS randomness fallible, so `vault::os_random` now stops with a message
  when the kernel cannot provide entropy instead of sealing against guessable salts.
- `seal` and `open` now call the new `seal_with`/`open_with` library entry points, which take
  a phase callback; `seal`/`open` remain the same functions they were, as thin wrappers.

### Added (later in the beta.3 cycle)

- **`ksv verify`** — the question a backup tool is asked most, answered without side effects:
  decrypts in memory, reports the shape of the container, writes nothing. Exit `0` / `3` / `4`
  make it a monitoring check (`ksv verify nightly.ksv --password-file … --quiet || alert`), and
  `--json` gives a program `plaintext_size`, `present`, `missing` and `key_id`.
- **`ksv open --stdout`** — the plaintext through a pipe instead of into a file, with the summary
  on stderr so `ksv open a.ksv --stdout -p - < secret | tar -x` works. Mutually exclusive with
  `-o` and with `--json`: two things cannot own one stream.
- **`--quiet` and `--json`** on `seal`, `open` and `verify`. The JSON is one object on one line,
  built by hand (no serde), with strings escaped by `json_str`.
- **`ksv completion bash|zsh|fish|powershell`** — the four scripts are compiled into the binary,
  so a shell on a machine with no network still gets them.
- **`ksv export-icon <png>`** — the window icon as a PNG, written by a 130-line encoder in
  `src/icon.rs` (stored deflate, CRC-32, Adler-32) rather than by an image crate. A desktop
  entry needs a file, and the tool that ships the icon should be able to produce it.
- **`ksv --selftest`** — seals, armours, opens and re-opens a damaged container in memory, and
  checks that a wrong password is refused. It is now run in CI and in the release job against the
  packaged binary, which is the only check that proves a binary *starts* on that platform.
- **`packaging/`** — a `.desktop` entry, a man page (`docs/ksv.1`), and winget/Scoop/Homebrew
  manifests with the archive layout they have to match.

### Changed (the window)

- **KSV2 is what the window writes.** 256 MiB Argon2id instead of 19, HKDF
  subkeys, authenticated header, streaming files with constant memory. The
  checkbox writes KSV1 for older consoles, and says that KSV2 is a draft.
- **Tooltips on every control that could be misunderstood** — password fields,
  reveal, generate, geometry, format, overwrite, copy/paste, the tabs and the
  status bar. They explain what happens, not what the button is called.
- **A password policy, in the library with tests** (`ksv::policy`): below 12
  characters, a dictionary word (with trailing digits stripped), a repeated
  character or a straight run is refused with a reason, and an "Encrypt anyway"
  box that resets itself after a lock. A bit-count meter with its reasoning.
- **Files are streamed** (KSV2) instead of read whole; the 1 GB cap now applies
  only to the KSV1 path, which cannot stream.
- **Plaintext is written atomically and privately** (`ksv::output::write_atomic`):
  temporary file beside the destination, `0600` at create time, fsync, rename;
  a symlink at the destination is refused, an output path equal to the input is
  refused.
- **Secrets expire:** idle lock after five minutes without input, a "Lock now"
  button, revealed passwords hide themselves (30 s, 120 s for a generated one),
  and the password is wiped after each successful operation by default.
- **Opening never trusts the format checkbox**: the format is sniffed from the
  file, armoured or not, so a KSV1 file opens with "KSV2" ticked.

### Added (library, for the window)

- `ksv::policy` — password judgement, tested (10 tests).
- `ksv::output::{write_atomic, refers_to_same_file, Sink}` — tested (6 tests).
- `ksv-gui --selftest` now exercises both formats, the policy, armour and the
  atomic write, which is the only place the window runs on Windows and macOS.

### Fixed (KSV2 password mode)

- **KSV2 could not be sealed with a password.** Its default cost (Argon2id
  256 MiB) was checked against KSV1's frozen ceiling (64 MiB), so
  `ksv seal --ksv2 -p …` was refused by its own reader — the most ordinary thing
  the format does. Every other KSV2 test passed `--fast-kdf`, which is exactly
  why nothing caught it. KSV2 now has its own ceiling (1 GiB, documented), KSV1's
  is untouched, and there is a test that seals at the default cost.

### Changed (earlier in the cycle)

- **Outputs are written atomically.** Every file `ksv` writes now goes to a sibling temporary
  file, is flushed with `fsync`, and is renamed into place; the directory entry is flushed too.
  Before, a kill or a full disk during `seal`/`open` left a truncated file that looked like
  output. A failed run now leaves the previous file exactly as it was and no temporary behind.
- `open` requires `-o` *or* `--stdout`; the error now says which.

### Fixed (earlier in the cycle)

- `verify`/`inspect` on a container with missing shards used to report the geometry only; the
  `--json` report now carries `missing` as a real array.
- **The release job no longer asks for two macOS runners at once.** A hosted macOS runner is
  scarce for this account: the second macOS job queued, waited, and was cancelled by GitHub
  after fifteen minutes ("The job was not acquired by Runner of type hosted") — three release
  attempts in a row died that way while the other four targets built. The two macOS targets now
  live in a job with `max-parallel: 1`, and the arm64 build is cross-compiled on the Intel image
  (the arm64 runner pool is the one that kept failing), so it no longer waits for a machine that
  never arrives.
- **`ksv inspect --quiet` was documented and did not exist.** The reference offered it as a
  cron-friendly exit-code-only check; the binary answered `unknown option --quiet`. That is the
  one class of documentation bug that actually breaks a script, so the flag is implemented and
  pinned by a test now.
- **zbus 5.19.1** (RUSTSEC-2026-0724): a message with an unknown header field could cut a
  program off from D-Bus. It arrives through the Linux window's accessibility stack.


## [0.1.0-beta.3] — 2026-12-26

The release that adds the window, the armoured messages and four passes of bug hunting.
Container format unchanged: KSV1 is KSV1, so beta.1 and beta.2 files open with beta.3 and the
other way round.

### Added

- **The docs said nothing about SmartScreen and Gatekeeper**, so the first thing a Windows or macOS
  user sees is "Unknown publisher" or "cannot be verified" and nothing explains it. Both are now in
  [FAQ](docs/FAQ.md) and [Troubleshooting](docs/Troubleshooting.md), together with the distinction
  that matters: the release *is* signed with Ed25519 over `SHA256SUMS` (checked by `ksv`), but not
  code-signed for the operating systems, and why.
- **A note before a big file is read.** `seal` and `open` keep the whole file in memory and peak at
  about six times its size; above 64 MiB they now print `note: … budget about N of RAM` on stderr.
  The failure this prevents is ugly: on a small machine the kernel just says `Killed`, and nothing
  in that message points at memory.
- **A window icon**, drawn by `ksv::icon` rather than shipped as a PNG: the same sail as the
  terminal banner, no image decoder in the tree, and the pixels are covered by four tests that
  run without a desktop.
- **`scripts/check-targets.sh`** — type-checks the Windows, macOS and musl targets from any
  Linux machine (`cargo check` needs no linker), then builds and runs the static musl binary
  and links the aarch64 artifact. The class of bug it catches is real: `#[cfg(windows)]` code
  is never compiled by a Linux `cargo build`, and the only other place it is checked is CI.
- **`ksv-gui`, a desktop window.** Two tabs — a message encrypted into paste-safe text, and a
  file dragged onto the window — over the same `seal`/`open` the console binary calls. Behind
  the `gui` cargo feature, so a plain `cargo build` still ships no UI code. It adds no network
  code, no account and no settings file; the password is zeroized after use, like everywhere
  else. Built for Windows, macOS and x86_64 Linux; Linux on ARM has no window yet. Files above
  1 GB are refused with a message pointing at the console binary, because the window reads the
  whole file into memory.
- **Armoured text messages.** `-----BEGIN KSV MESSAGE-----` wraps the exact container bytes in
  base64, so a ciphertext can travel through a chat window or an e-mail body and come back
  unchanged. `ksv seal --armor` writes it, `ksv open` detects it, and a paste that lost its
  `END` line is an error rather than a shorter message.
- **A mark on first run.** `ksv` with no arguments prints a small ASCII sail above the usage
  text, in colour when a terminal is watching and plain when it is piped — so nothing has to
  strip art out of a log, and `NO_COLOR` is honoured.
- **`ksv-gui --selftest`** seals, armours, dearmours and opens a message without a display and
  exits non-zero on any mismatch; CI runs it on Linux, Windows and macOS, so a green build means
  the binary starts and round-trips, not only that it compiled.

### Changed

- **`inspect` and `open` read armoured files**, so `ksv inspect note.asc` works on what the
  window produced.
- **`ksv::scan` returns every physically valid shard** (`Vec<Found>`) instead of a
  deduplicated index list. Deciding which shard wins needs the container identity from the
  markers, and that is `load`'s job — the library API change is what made the foreign-shard
  fix possible. `Error` gained `DataLost` and `KdfLimits`, both reported by the CLI as
  documented.

### Fixed

- **`self-update` offered a downgrade.** A build newer than the newest release — a beta.3 binary
  while the latest tag was beta.2 — was told "0.1.0-beta.2 available", and `--yes` would have
  performed that downgrade. Tags are now ordered (numbers first, then the pre-release, so
  `beta.10` sorts after `beta.9` and `0.1.0` after `0.1.0-beta.3`), and a build ahead of the
  latest release answers `ksv 0.1.0-beta.3 is newer than the latest release (0.1.0-beta.2) —
  nothing to install`.
- **`inspect` reported a lost container and exited `0`.** A script had to grep the word `LOST` to
  tell a readable report from data loss, while `open` answered `4` for the same file. `inspect`
  now prints the report and exits `4` when the container cannot be opened; a healthy or a
  repairable one still exits `0`.
- **`-o /dev/null` was refused** with "already exists — pass --force", and with `--force` it
  failed on `chmod` and `fsync`. Writing into a device or a pipe is not an overwrite: the mode
  and the flush are now done for regular files only.

- **A file that grows while it is being read could exhaust memory.** `metadata().len()` followed
  by `read()` is a race; the window now reads through a capped reader and refuses anything past
  1 GB, with no window between the check and the read.
- **“Overwrite” could write *through* a symbolic link**, pointing the write at a file the user
  never chose. Overwriting now refuses a path that is a symlink.
- **`is_armored` validated the whole file as UTF-8** just to look at its first 27 bytes, and a
  binary container that was not valid UTF-8 took a different code path. It is a byte comparison
  now, and the armour reader makes one pass instead of two.
- **A startup failure on Windows was silent.** The window has no console there, so a failure to
  open one looked like nothing happening; it now leaves `keelspar-startup-error.log` next to the
  executable.
- **Dropping several files on the window ignored all but the first**, quietly. It says so now.
- **The seal summary printed the armour size as the container size** when `--armor` was used.
- **The reproducibility claim was wrong and is now worded correctly.** Two builds of the same
  source in the same environment are byte-identical, but the released binaries are not
  reproducible on a different machine: absolute cargo paths end up in panic messages, so a
  rebuild elsewhere hashes differently. What proves a download is the Ed25519 signature over
  `SHA256SUMS` and the build attestation; the docs now say that instead of promising hash
  equality.
- **The Intel macOS build no longer shares a queue with Apple Silicon**, so a busy arm64 pool
  cannot hold up the whole release.
- **A file of a different container could make a healthy container unopenable.** A shard of
  another container glued to the front of the file claimed `index 0`, so `inspect` reported
  `10/10 present — openable` while `open` failed with `authentication failed: wrong key or
  modified data`. The file now belongs to the container most of its shards agree on (salt,
  key check value, geometry, length, KDF), and the stray shard is counted as *foreign*. This
  matches what a hand-assembled or `cat`-ed backup does in practice.
- **Argon2 parameters from the marker were used without limits.** The marker is protected by
  a CRC, not a key, so `m_cost = 2_000_000` made `open` request 2 GiB and abort the process
  when the allocation failed, and a large `t_cost` turned one file into minutes of CPU. Both
  are now refused before Argon2 starts (limits: 64 MiB, 16 passes, 16 lanes), with a message
  saying the file is damaged or hostile. `seal` applies the same limits, so it cannot produce
  a container a later `ksv` refuses.
- **`ksv open note.ksv -o note.ksv --force` replaced the container with its own plaintext**
  and exited `0`: the only copy of the ciphertext gone, no warning. `-o` may no longer name
  the input file, for `seal`, `open`, `repair` and `shred` alike, and hard links are caught
  too.
- **An empty password was accepted from `-p ""`,** although `-p -` and `--password-file`
  already refused one. All three sources agree now: an empty password is a usage error.
  Passing `-p` together with `--password-file` is also an error instead of silently using one.
- **`shred --count 999999` printed `shredded 999999 shard(s)`** on a 10-shard container, and
  shredding a file that is not a container reported success while destroying nothing. The
  summary now says `shredded 10 of 10 shard(s)`, `--count 0` is a usage error, and a
  shard-less input exits `1`.
- **A value that looked like an option was rejected as one:** `-o -draft.ksv` and
  `-p -secret` failed with `unknown option`. Words after an option that takes a value are now
  values. A second operand (`ksv seal a.txt b.txt -o out.ksv`) is an error instead of sealing
  only the first file and saying nothing.
- **`-o` pointing at a directory said "already exists — pass --force to overwrite",** and
  `--force` then failed with `Is a directory`. It now says `… is a directory — -o needs a file
  path`, which is the thing the user can act on.
- **A file that merely mentioned the format was reported as a destroyed container.** The
  "data is lost" test looked for the four bytes `KSV1` anywhere in the file, so opening
  `KSV1-Format.md` exited `4` with `this is a KSV1 container and none of its shards survive`.
  It now looks for the full eight-byte container fingerprint.
- **A container damaged beyond recovery exited `1` instead of `4`.** “No shards at all” and
  “this is not a container” used to share a message and an exit code, so a script could not tell
  lost data from a bad argument. If the KSV1 signature is intact and not one shard survives,
  `open` now says `this is a KSV1 container and none of its shards survive — data is lost` and
  exits `4`; random bytes still exit `1`.

## [0.1.0-beta.2] — 2026-12-27

Safety and scripting. No change to the container format: files sealed with beta.1 open with
beta.2 and the other way round, because KSV1 is unchanged.

### Added

- **`ksv self-update`** — an explicit update command, the only code that touches a network.
  Downloads through the system `curl`, verifies an Ed25519 signature over `SHA256SUMS` with a
  key compiled into the binary, checks the `sha256` of the binary, and writes nothing unless
  both match. `--check` reports, `--yes` installs. No background checks, no state file.
- **Signed releases.** `release.yml` signs `SHA256SUMS` with the release key, verifies the
  signature against the public key in the repository before publishing, and attaches the
  signature alongside the archives. Verification instructions are in `SECURITY.md`.
- Bare binaries (`ksv-<target>`) are attached to every release next to the archives; that is
  what `self-update` downloads.
- **Build provenance attestations** for every release file, verifiable with
  `gh attestation verify <file> --repo keelspar/vault`.
- **Known-answer vectors** in `tests/vectors/`: a frozen container, its plaintext and its
  hashes, so an independent implementation can be checked against something other than its own
  output. Six tests, including one that fails if the vector file is regenerated.
- **Property tests** (`proptest`) for GF(256) arithmetic and erasure recovery: every loss
  pattern up to the parity budget, rather than a handful of hand-picked ones.
- **Fuzzing**: two libFuzzer targets (marker parser, whole container), run nightly in CI with
  the crash input kept as an artifact. A 60-second local run does about 12 million marker
  parses.
- OpenSSF Scorecard runs weekly and publishes its score, including the checks that fail.
- All GitHub Actions are pinned by commit hash instead of by tag, and the release toolchain is
  pinned to 1.88.0 so a rebuild produces the same bytes.
- The release workflow publishes to crates.io by itself when a `CRATES_TOKEN` secret is set, so
  pushing the tag is the entire release.
- `--password-file <path>` and `-p -` (read the password from stdin), so passphrases no longer
  have to appear in shell history or in the process list.
- `ksv inspect --json` — one-line machine-readable report for scripts and cron jobs.
- Distinct exit codes: `2` bad usage, `3` wrong password, `4` not enough shards, `1` other
  failures. Scripts can branch without parsing English prose.
- `cargo audit` and a 1.88.0 MSRV build in CI, so the declared minimum stays honest and known
  advisories fail the build.
- VirusTotal submission of every release archive from the release workflow, once a
  `VT_API_KEY` secret is configured.

### Changed

- `self-update` is a cargo feature, on by default. `--no-default-features` builds a binary with
  no update code at all — no `curl` call, nothing that could be pointed elsewhere.

- **Output files are never overwritten without `--force`.** A mistyped `-o` used to destroy
  whatever was at that path; for a tool that promises not to lose data that was the worst
  defect it had.
- `rust-version` corrected from 1.73 to **1.88**, in two steps. The old number was wrong twice
  over: `Cargo.lock` uses lockfile format v4 (needs 1.78), and `zeroize 1.9` needs edition-2024
  support in Cargo (1.85). 1.85 turned out not to be enough either: moving the signing
  dependency to `sha2 0.11` pulls in a crate that declares 1.88. Verified by building and
  testing on 1.88.0, which CI repeats on every push.

### Fixed

- **`release.yml` was rejected as an invalid workflow and published nothing.** It tested
  `secrets.*` inside step-level `if:` conditions, a context Actions does not expose there, so
  the run failed before a single job started:
  `Unrecognized named-value: 'secrets'`. Conditions now go through job-level `env` flags. The
  signing step no longer skips silently when the key is missing — it stops the release with a
  message, because an unsigned release is one `ksv self-update` refuses anyway.
- **`RUSTSEC-2026-0620` (`curve25519-dalek` < 5.1.0, AVX-512 backend)** showed up in
  `cargo audit`. Not reachable from this build — the release is compiled on stable, which never
  selects that backend, and the crate is used only to verify signatures, so the worst case is a
  valid signature read as invalid, not a forgery. Still, a tool that asks to be trusted should
  not ship with a known advisory: `ed25519-dalek` 2.2 → 3.0, `curve25519-dalek` 4.1.4 → 5.1.1,
  `sha2` 0.10 → 0.11, all in one step. The container format is untouched, and the signature
  tests — including the one checked against the production key — pass unchanged.
- **The lint job can no longer turn red on its own.** It ran on `stable` with
  `continue-on-error`, so a new clippy release either broke the badge or hid a real warning.
  The toolchain is pinned to 1.101.0 and the job blocks: a fix (`needless_range_loop` in the
  Reed–Solomon decoder) was needed once, and now the result means something.

### Security

- A forged marker claiming more than 254 shards no longer aborts the process; the geometry is
  validated before it reaches the Reed–Solomon codec, and a test forges exactly that file.
- Size arithmetic on `plaintext_len` from the marker is checked, so a hostile container
  cannot overflow a length computation.
- Output files are created atomically with `create_new` instead of check-then-write, closing a
  time-of-check/time-of-use gap on the output path.
- Output files are written with mode `0600` on Unix, so plaintext from `open` is not readable
  by other local users.
- The written file is `fsync`ed before success is reported.
- The password is held in a zeroizing buffer in the CLI.
- **Marker geometry is validated when the marker is parsed**, not only in `vault::load`. A shard
  whose marker claims more than 254 shards, or `k > n`, now counts as damaged instead of making
  the whole container unreadable — and the `assert!` inside the Reed–Solomon codec is no longer
  reachable from the public `format::Marker` API at all. Found by the new fuzz target within
  forty seconds of its first run.

### Build

- The repository no longer ships a `rust-toolchain.toml`. A toolchain file takes precedence over
  the toolchain a CI job selects, which would have turned the MSRV job into a second
  stable job. `rust-version` in `Cargo.toml` is now the only statement of the floor.

### Documentation

- [`docs/`](docs/Home.md): getting started, CLI reference, geometry guidance, threat model,
  recovery runbook, backup operations, troubleshooting, FAQ, the KSV1 byte-level
  specification, build instructions and a repository map.
- An animated demo on the front page of the README, generated from a real run.
- `THIRD-PARTY-NOTICES.md` regenerated from `Cargo.lock`: 36 crates, real versions, a role
  column, and no more claim that the project is proprietary.


## [0.1.0-beta.1] — 2026-12-26

First public beta. Container format **KSV1**, frozen for the beta line: files sealed with
this release will open with every later 0.x and 1.x build.

### Added

- `ksv seal` — XChaCha20-Poly1305 payload encryption with a random per-container DEK, wrapped
  under a password-derived KEK (Argon2id, 19 MiB, t=2, per-container 16-byte salt).
- `ksv open` — decrypt from any `k` of `n` shards, including truncated, shifted or partially
  overwritten containers.
- `ksv inspect` — container geometry, present and missing shards, damage percentage, key
  check value; works without the password.
- `ksv repair` — rebuild every missing shard. Operates on ciphertext only, so it needs no
  password and can be delegated to an untrusted host.
- Systematic Reed–Solomon erasure coding over GF(256), configurable `--k` and `--parity`.
- 128-byte self-describing marker per shard: sync pattern, geometry, lengths, KDF parameters,
  key check value, CRC32.
- Container geometry bound into the AEAD associated data — editing a marker breaks
  decryption instead of yielding garbage.
- `ksv shred` — deterministic demo tool that physically zeroes chosen shards.
- `ksv --version` / `-V` — prints the crate version, the same string CI and the bug
  report template ask for.
- Unknown options are rejected instead of ignored: a typo like `--pariy 3` used to fall
  back silently to the default geometry and produce a weaker container than intended.

### Security

- Key check value lets a wrong password fail before any ciphertext is touched.
- Per-shard CRC32: a corrupted shard is discarded, never mixed into recovery.
- Zeroization of the DEK and KEK after use.

### Known limitations

- Not audited. Beta only; never the sole copy of important data.
- Whole file is read into memory; no streaming yet.
- No post-quantum key wrap yet (slot reserved in the marker).
- Decoding is the performance hotspot (O(k²) GF work per byte).
- Original plaintext length and shard geometry are visible without a password — by design.
