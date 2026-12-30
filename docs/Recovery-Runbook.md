# Recovery Runbook

You have a damaged container. Work through this in order, and **never write over the only
copy you have**.

## Rule zero

```bash
cp damaged.ksv working.ksv
```

Every command below reads `working.ksv` and writes a new file. `ksv` never overwrites an
existing output path — it stops with `already exists` unless you pass `--force` — so a typo
in `-o` is now an error instead of a loss.

## Step 1 — diagnose before you touch anything

```bash
ksv inspect working.ksv
```

Read three fields: `present`, `missing`, `status`.

| What you see | Meaning | Go to |
|---|---|---|
| `status openable`, `present 11/11` | nothing is wrong | you are done — the damage was elsewhere |
| `status openable`, some missing | survivable damage | step 2 |
| `status LOST` | fewer than `k` shards survive | step 5 |
| `error: no valid KSV1 shards found` | not a container, or every marker destroyed | step 6 |
| `foreign N shard(s) … ignored` | shards of another container mixed in | step 4 |

## Step 2 — get your data out first

Recover the plaintext **before** repairing. Repair is reversible in the sense that the
original file is untouched, but recovering the data is the thing you actually care about, and
you want to know now whether the password is right.

```bash
ksv open working.ksv -o recovered.bin -p "passphrase"
```

Verify it is really your file:

```bash
sha256sum recovered.bin          # compare with a hash you stored earlier
```

Windows: `Get-FileHash recovered.bin -Algorithm SHA256`.

If you have no stored hash, sanity-check the size against `plaintext` from `inspect` and open
the file. AEAD means a successful `open` is already strong evidence of exactness — a wrong
byte anywhere in the ciphertext, or a wrong geometry, fails authentication.

## Step 3 — repair the container

```bash
ksv repair working.ksv -o healed.ksv
ksv inspect healed.ksv           # expect 11/11, damage 0.0%
```

Then keep `healed.ksv` as the new master copy and retire the damaged one — but only after
`open` on the healed file succeeds:

```bash
ksv open healed.ksv -o verify.bin -p "passphrase"
sha256sum verify.bin             # must equal recovered.bin
```

Repairing **before** confirming that the password works is a common mistake: it produces a
healthy-looking container you still cannot read.

## Step 4 — mixed containers

`inspect` reports shards from another container as foreign. This usually happens when two
backups were concatenated, or when a file was restored into the wrong place.

```bash
ksv inspect working.ksv          # note foreign count and the missing list
```

The foreign shards are ignored, not fatal. If the missing indices of *your* container are
among them and you still have the other original file, separate the two files and retry.
Otherwise treat it as a normal damage case: step 2 and step 3.

## Step 5 — `status LOST`

Fewer than `k` shards survive. There is no tool, version or trick that fixes this: the
missing information does not exist anywhere in the file. Options, in order of realism:

1. **Find another copy** of the container — another disk, another backup generation, an
   emailed attachment, a cloud version history. Partial copies can be merged: `ksv` accepts
   shards at any offset, so concatenating two partial containers often yields a full one.
2. **Check what else you have.** If you also sealed the file elsewhere, use that.
3. **Accept the loss.** Record what was in the file while you still remember.

Do not spend hours running `repair` repeatedly — it fails deterministically when fewer than
`k` shards are present.

## Step 6 — `no valid KSV1 shards found`

Either the file is not a KSV1 container, or the damage is complete.

- Confirm you opened the right path and the file is not zero-length.
- Look at the first bytes: a valid container starts with `89 4B 53 56 31 0D 0A 1A`.
- If the file is a fragment of a larger file (an uneven split, a partial download), try
  `inspect` on the original full file or on other fragments.
- A file that was encrypted by something else will never be recognised. Check where it came
  from.

## Step 7 — wrong password

```
error: wrong password (key check value mismatch)
```

This is decided from the key check value before any decryption, so it is not a false alarm
caused by damage. Check, in this order:

1. Caps Lock, keyboard layout, trailing space, quotation marks.
2. Whether the container used a different password than you think — a container records only
   an 8-byte key check value, so you can test candidates quickly: `inspect` prints it, and
   `open` either succeeds or fails.
3. Whether the file is actually the container you think it is.

The password cannot be recovered. There is no backdoor, no hint, no support override.

## Step 8 — catch it next time, before it is a recovery

Recovery is what you do after the damage won; the cheaper move is to find it while it is still
one parity shard. From 0.2.0 that is one command, and it is built to run from cron:

```bash
ksv scrub /srv/backups --recursive --password-file /run/secrets/ksv --repair-dir /srv/healed
```

- exit `0` — everything opens and no shard is damaged;
- exit `5` — damage, but every container still opens. This is the warning you want, because it
  is the last one you get for free: add `--repair-dir` and the healed copies are rewritten from
  the surviving shards, no password needed for the repair itself;
- exit `4` — at least one container is past `k` readable shards. That is a page, not a log line;
- exit `1` — something in the path is not a container at all.

`scrub` counts readable shards without any secret (KSV2 carries a per-shard SHA-256 and per-
stripe CRC32); pass `--password-file` or `--key` when you also want the plaintext proven to
decrypt. A backup that has never been decrypted is a backup you are guessing about.

## What to do afterwards

1. Re-run the drill from [Getting Started](Getting-Started.md) on the healed file so you know
   the recovery path still works.
2. Add the health check described in [Backup Operations](Backup-Operations.md) — the point of
   this tool is to catch damage at 9% instead of at 100%. `ksv scrub` is that check; it exits
   `5` before it exits `4`.
3. If the damage came from a specific event (a bad sync client, a flaky drive, a truncated
   upload), fix that too. Redundancy buys you time; it does not fix the source.
