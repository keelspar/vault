First public beta. Container format **KSV1**.

## What it does
Seals a file with XChaCha20-Poly1305, then erasure-codes the ciphertext into k data + m
parity shards. Any k shards restore the file byte for byte; `repair` rebuilds the rest
without the password.

## Install
Download the archive for your platform, verify `SHA256SUMS`, run `./ksv --help`.

## Format compatibility
Files sealed with this release will open with every later 0.x and 1.x build.

## Known limitations
- Not audited. Never the only copy of important data.
- Whole file is read into memory; no streaming yet.
- No post-quantum key wrap yet.
- Plaintext length and shard geometry are visible without a password, by design.
