First public beta. Container format **KSV1**.

Keelspar Vault seals a file with XChaCha20-Poly1305 and then erasure-codes the ciphertext
with systematic Reed–Solomon over GF(256). Any `k` of `n` shards restore the file byte for
byte — and `repair` rebuilds the missing shards **without the password**, because it only
ever touches ciphertext.

## What is in this release

| Platform | Archive |
|---|---|
| Linux x86_64 (static musl, any distro) | `ksv-0.1.0-beta.1-x86_64-unknown-linux-musl.tar.gz` |
| Linux aarch64 (static musl) | `ksv-0.1.0-beta.1-aarch64-unknown-linux-musl.tar.gz` |
| macOS Apple Silicon | `ksv-0.1.0-beta.1-aarch64-apple-darwin.tar.gz` |
| macOS Intel | `ksv-0.1.0-beta.1-x86_64-apple-darwin.tar.gz` |
| Windows x86_64 | `ksv-0.1.0-beta.1-x86_64-pc-windows-msvc.zip` |

Every archive contains the `ksv` binary, `LICENSE`, `NOTICE` and `THIRD-PARTY-NOTICES.md`.
`SHA256SUMS` covers all archives.

## Try it in one minute

```bash
tar xzf ksv-0.1.0-beta.1-x86_64-unknown-linux-musl.tar.gz
cd ksv-0.1.0-beta.1-x86_64-unknown-linux-musl

head -c 2000000 /dev/urandom > secret.db
./ksv seal secret.db -o vault.ksv -p "pass" --k 8 --parity 3
./ksv shred vault.ksv -o damaged.ksv --count 3     # destroy 3 of 11 shards
./ksv open damaged.ksv -o restored.db -p "pass"    # comes back byte-identical
./ksv repair damaged.ksv -o healed.ksv             # no password needed
```

Verify the download first:

```bash
sha256sum -c SHA256SUMS --ignore-missing
```

## Format compatibility

Files sealed with this release will open with every later 0.x and 1.x build. `KSV1` is
frozen for the beta line; a future format change gets a new identifier inside every marker,
so old readers refuse a newer file rather than misreading it.

## Known limitations

- **Not audited.** Never the only copy of data you cannot afford to lose.
- The whole file is read into memory; streaming for multi-gigabyte files lands in 0.2.
- No post-quantum key wrap yet — the marker reserves space for ML-KEM.
- Decoding is the performance hotspot (O(k²) GF work per byte); 0.2 targets 300+ MB/s.
- Original plaintext length and shard geometry are visible without a password, by design.

## Checksums

See `SHA256SUMS` in this release. Every archive is reproducible from the source at this tag
with `cargo build --release --locked --target <target>`.

---

Apache-2.0. If this saved you a file, a ⭐ on the repository is the whole payment we ask for.
