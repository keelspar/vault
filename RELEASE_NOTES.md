# Keelspar Vault 0.1.2

`0.1.1` shipped a sentence it did not honour. Its error message for a
rate-limited `self-update --check` said *"wait, or set `GITHUB_TOKEN` and try
again"* — and the build never read `GITHUB_TOKEN`. A binary that points at a
solution it does not implement is the exact kind of small lie this project is
not supposed to ship, so this release is that promise kept, and nothing else.

## What changed

- **`self-update` sends `GITHUB_TOKEN` when it is set**, as an
  `Authorization: Bearer` header, which takes the anonymous limit of 60 requests
  an hour out of the picture. The token reaches curl through `--config -` on
  stdin rather than on the command line, because argv is readable by every
  process on the machine. It is read from the environment and nowhere else,
  never printed, never stored, and sent only to api.github.com.
- Checked live against this repository:

```
$ GITHUB_TOKEN=… ksv self-update --check
ksv 0.1.1 is up to date

$ ksv self-update --check          # from an address whose budget was spent
error: GitHub refused the request (…/releases?per_page=5): the anonymous rate
limit is 60 requests an hour for the whole address, and it is spent. Nothing is
wrong with this build. Wait, or set GITHUB_TOKEN and try again. (…403)
```

Everything else is byte-for-byte the `0.1.1` behaviour: `ksv passwd`, `inspect
--deep`, no empty file on a failed `open`, the low-order X25519 refusal. KSV1 is
unchanged and files from any earlier version still open.

## What is stable

The KSV1 format, the exit codes, the KDF limits and the MSRV (1.88) are unchanged
since `0.1.0`. KSV2 is still a draft: it may change before `0.2.0`, and
containers written today will stop opening when it does.

## Verify what you downloaded

```
$ sha256sum -c SHA256SUMS --ignore-missing
$ gpg --verify SHA256SUMS.sig SHA256SUMS       # key fingerprint in SECURITY.md
```
