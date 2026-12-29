# Keelspar Vault 0.1.1

A bug-fix release with one new command: `ksv passwd`.

Everything here came out of an independent stress run against the last five versions —
`0.1.0-beta.1` through `0.1.0`. Nothing crashed and nothing hung, the KSV1 format stayed
byte-compatible across all of them, and KSV2 output was byte-identical. What the run did
find were the quiet kind of problems: places where the tool told you something that was
not quite true.

## Changing a password

Every tool of this sort has it — `cryptsetup luksChangeKey`, `age`, `gpg --edit-key
passwd` — and this one did not. Re-keying by hand meant `open` to a temporary file and
`seal` back, which puts the plaintext on the disk in between: the one thing the tool
exists to prevent.

```
$ ksv passwd vault.ksv -p 'old passphrase' --new-password 'new passphrase'
re-keyed  vault.ksv  ->  vault.ksv   (KSV2)
  password     changed; the plaintext was decrypted and sealed again, so the old password opens nothing
  geometry     kept: 4 data + 2 parity shards, Argon2id m=262144 KiB t=3 p=1
  plaintext    300000 bytes
  time         756.5 ms
```

- **The plaintext never touches the disk.** A KSV2 container is re-keyed through a bounded
  pipe: the decryptor and the sealer are two threads on a four-stripe channel, so a 2 GiB
  container does not become 2 GiB of memory. KSV1 is decrypted in memory, which is how
  KSV1 works anyway.
- **Nothing else changes.** Shard count, parity, chunk size and the Argon2id cost are read
  from the existing container and written back unchanged. A password change must not
  quietly downgrade the KDF.
- **A damaged container is healed on the way.** Shards rebuilt from parity during
  decryption end up in the new file. On a container with two of six shards shredded,
  `ksv inspect --deep` went from `readable 4/6` to `readable 6/6` because of a password
  change — the cheapest repair this tool has.
- It refuses what it cannot honestly do: a container sealed to recipients has no password
  to change (exit 2), an armoured container should be dearmoured first (exit 2), and a
  container with too few readable shards is exit 4 and writes nothing.

## `inspect` now says what it measured

`inspect` counted a shard as present when its **marker** was intact — and a shredded shard
keeps its marker. So a container with every payload zeroed reported `10/10 present`,
while `repair` on the same file was honest about it. Two changes:

- the line reads `markers 10/10 intact`, and the JSON gains `"readable": null` next to
  `"present"`, so a script can see the payloads were not looked at;
- `ksv inspect --deep` (§ new) reads every payload and reports how many are actually
  readable; with `--deep`, the status line and the exit code follow that count.

The cheap check stays the default, because it is what a backup script wants to run every
night. The split is the same as `gpg --list-keys` against `gpg --check-sigs`.

```
$ ksv inspect damaged.ksv
  markers      6/6 shards with an intact marker
  payload      not checked — pass --deep to read every shard and count what is readable

$ ksv inspect damaged.ksv --deep
  markers      6/6 shards with an intact marker
  readable     4/6 shards (payload digest checked)
```

## The other two findings

- **A failed `open` left a zero-byte file behind** in KSV2: KSV1 already wrote through a
  temporary file, KSV2 opened the destination directly. A zero-byte file where the
  plaintext should be looks like the successful decryption of an empty secret. `open` now
  streams into a temporary file and renames it only after the last chunk authenticated:
  nothing appears on a wrong password (exit 3) or too few shards (exit 4), and `--force`
  over an existing file leaves those bytes alone until the rename.
- **A weak password was accepted in silence** by the console while the window refused it.
  The CLI now prints one line naming the reason and seals anyway — a refusal would be
  wrong for generated values piped in by a script. `--quiet` and `--json` silence it.

Also in this release: a rate-limited `self-update --check` (HTTP 403 from
api.github.com — 60 anonymous requests an hour for the whole address) now says so and
mentions `GITHUB_TOKEN` instead of reporting a bare download failure.

## What is stable

Unchanged from 0.1.0: the KSV1 format, the exit codes, the KDF limits and the MSRV
(1.88). A file sealed with 0.1.0 opens here; a file sealed here opens with 0.1.0. KSV2 is
still a draft — it may change before 0.2.0, and containers written today will stop opening
when it does.

## Verify what you downloaded

```
$ sha256sum -c SHA256SUMS --ignore-missing
$ gpg --verify SHA256SUMS.sig SHA256SUMS       # key fingerprint in SECURITY.md
```
