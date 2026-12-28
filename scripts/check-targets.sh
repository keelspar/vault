#!/bin/sh
# How much of the other release targets can a Linux machine check on its own?
#
# `cargo check` runs the type checker and every `#[cfg(...)]` branch without
# linking, so it catches the whole class of "this only compiles on Windows"
# mistakes in src/main.rs and src/update.rs — the `swap` on Windows, the
# credential-free paths, the conditional rfd import. It cannot run the code:
# for that, and for anything in `src/gui.rs`, the three-OS CI matrix is the
# only answer, because the window pulls 275 crates and needs a real desktop.
#
# Run from the repository root:  sh scripts/check-targets.sh
set -eu

TARGETS="x86_64-pc-windows-msvc aarch64-apple-darwin x86_64-apple-darwin \
         aarch64-unknown-linux-musl x86_64-unknown-linux-musl"

rustup target add --toolchain 1.88.0 $TARGETS

echo "== type-checking every release target =="
for t in $TARGETS; do
    printf '%-30s ' "$t"
    cargo +1.88.0 check --release --quiet --target "$t" && echo ok
done

echo "== a target that can actually run here: static musl =="
cargo +1.88.0 build --release --target x86_64-unknown-linux-musl
cargo +1.88.0 test --release --target x86_64-unknown-linux-musl

# aarch64 links with the rust-lld that ships with the toolchain, so the release
# artifact builds too — it just cannot run without qemu-user.
echo "== aarch64-musl artifact (links, cannot run without qemu) =="
LLD=$(rustc +1.88.0 --print sysroot)/lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld
RUSTFLAGS="-C linker=$LLD" \
    cargo +1.88.0 build --release --target aarch64-unknown-linux-musl
file target/aarch64-unknown-linux-musl/release/ksv
