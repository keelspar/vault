# Backup Operations

Keelspar Vault makes an individual file survive damage. A backup strategy is what makes it
survive everything else. Use both.

## Where a container belongs in a backup chain

```
source data
   └─ sealed into vault.ksv          ← KSV1: survives damage to the file itself
        └─ stored in 2+ places      ← your responsibility: survives loss of a device
             └─ with history        ← your responsibility: survives ransomware, fat fingers
```

KSV1 does not replace off-site copies, snapshots or versioning. It removes one specific,
common failure mode: **the good copy you have is subtly broken.**

## A routine that works

1. **Seal** the archive you actually care about. KSV1 seals one file, so pack first — `seal`
   reads paths, not stdin:
   ```bash
   tar -czf docs-$(date +%F).tar.gz ~/Documents
   ksv seal docs-$(date +%F).tar.gz -o docs-$(date +%F).ksv -p 'long passphrase' --k 8 --parity 3
   rm docs-$(date +%F).tar.gz        # only after the drill below has passed
   ```
2. **Store** the container in at least two independent places: an external drive and an
   object store, for example.
3. **Record a hash** of the plaintext somewhere outside the container
   (`sha256sum`, `Get-FileHash`). It is your only way to prove a restore was exact.
4. **Scrub** monthly: `inspect` every container, and `repair` anything that is not 11/11.
   `inspect` reads the geometry without the password; `verify` goes one step further and proves
   the password still opens it, without writing the plaintext anywhere — run it on the containers
   you would actually have to restore from.
5. **Drill** twice a year: restore a random container into a scratch directory and compare
   hashes.

## Monthly health check

**Linux / macOS (cron, 1st of the month at 03:00):**

```cron
0 3 1 * * for f in /backup/*.ksv; do
  s=$(ksv inspect "$f" | awk '/status/{print}');
  case "$s" in *openable*) ;; *) echo "ATTENTION: $f -> $s";; esac
  ksv verify "$f" --password-file /etc/ksv/pw --quiet || echo "ATTENTION: $f does not open"
done | mail -s "ksv health" you@example.com
```

`verify` is the cheaper answer to "would a restore work tonight?": it decrypts in memory,
checks the password, and writes no file — so a cron job cannot leave plaintext in `/tmp` and a
failure is one exit code away from an alarm (exit `3` wrong password, `4` too few shards).

**From 0.2.0 the same job is one command, and it grades the damage instead of only reporting it:**

```cron
0 3 * * * ksv scrub /backup --recursive --password-file /etc/ksv/pw --repair-dir /backup/healed \
  --quiet >> /var/log/ksv-scrub.log 2>&1 || logger -t ksv "scrub exit $?"
```

Exit `0` is clean, `5` is damage that still opens (heal it now — that is what `--repair-dir` is
for), `4` is a container past `k` readable shards, `1` is something that is not a container.
Running nightly rather than monthly matters: damage found one parity shard deep costs a
rewrite, damage found at `k` costs the data.

**Windows (Task Scheduler → Create Task → monthly):**

Program: `powershell.exe`
Arguments: `-NoProfile -Command "Get-ChildItem D:\Backup\*.ksv | ForEach-Object { $r = & 'C:\Tools\ksv\ksv.exe' inspect $_.FullName; if ($r -notmatch 'openable') { Write-Output \"ATTENTION $($_.Name)\" } }"`

Better than emailing on failure: write the result to a log file and check it during your
normal routine. A monitor that never speaks is a monitor you stop reading.

## Repairs: who is allowed to do them

`repair` needs no password, which has an operational consequence: **you can delegate
healing.** A storage provider, a colo operator or a backup service can rebuild shards without
ever holding your key. Several practical patterns:

- keep an unencrypted key out of the storage tier entirely; give the tier `inspect`/`repair`
  only;
- run the scrub on the storage host, alert the human, and let the human hold the password;
- for a shared NAS, let the admin repair everybody's containers and never learn anything.

## Password handling

- Use `--password-file` for anything scheduled, and `-p -` when piping from a secret manager:

  ```bash
  ksv open backup.ksv -o /tmp/restore.bin --password-file /run/secrets/ksv
  pass show ksv | ksv seal docs.tar -o docs.ksv -p -
  ```

  Reserved for humans at a keyboard: `-p 'passphrase'`, which lands in shell history.
- Store the password **in a password manager**, not in a text file next to the container.
- Keep an **escrow copy** of the password for archival containers: an envelope in a safe, or
  a sealed copy with a lawyer. If you die or forget, the data is unrecoverable.
- Never reuse the container password as a login password.

## Sizing

`n / k × size` is your storage bill. For a 1 TB archive with `--k 8 --parity 3` you need
1.375 TB. Choose the parity you can afford to store, then stop: parity below 2 is decoration,
parity above 4 is usually cheaper to buy as a second copy.

## Media-specific notes

| Medium | Practical advice |
|---|---|
| External USB drive | good; scrub before you trust it — cheap drives fail silently |
| Optical / archival disc | seal with higher parity (`--k 8 --parity 4`), verify every year |
| Cloud object storage | fine; the provider can repair ciphertext without your key |
| Sync folders (Dropbox, OneDrive…) | risky: a sync conflict can produce a truncated copy; `--parity` helps, versioning helps more |
| Tape / offline | ideal for the "offline" leg of 3-2-1; remember off-site rotation |

## What not to do

- Do not seal the same filename twice and keep both without distinguishing them — the file
  will not tell you which password was used beyond an 8-byte key id.
- Do not delete the source file immediately after sealing. Verify, drill, then delete.
- Do not rely on a single container as "the backup" — the container is a format, the copy is
  the backup.
- Do not run a scrub that repairs automatically without alerting someone: silent repairs hide
  a failing drive until parity is exhausted.

## Migration and the future

KSV1 is frozen for the beta line, so containers written today will be readable by all later
0.x and 1.x builds. When 0.2 adds separate shard files and streaming, old single-file
containers stay valid — you will be able to re-shard them without decrypting if the tooling
allows it, and re-seal from plaintext in any case.

Next: [Troubleshooting](Troubleshooting.md).
