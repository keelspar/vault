# The desktop window

`ksv-gui` is the same program with a window. Two tabs, one binary, no installer,
no account.

Most people who need to encrypt one file will not read a man page first. They
will drag the file onto something. That is the whole reason this exists.

## What it is not

It is not a second implementation of the format. Every byte encrypted in the
window goes through the same `ksv::seal` and `ksv::open` that the console binary
calls — the same Argon2 parameters, the same XChaCha20-Poly1305, the same
Reed–Solomon geometry, the same error values. A file sealed in the window opens
with `ksv open`, and the other way round. There is one container format in this
repository and one place where it is implemented.

It also does not:

- touch the network — no update check, no telemetry, no crash reporting;
- keep a list of recent files, a keychain entry, or a settings file;
- write the password anywhere; it lives in memory for one operation and is
  zeroized afterwards (`zeroize::Zeroizing`, the same as the console binary).

## Getting it

Release archives named `ksv-gui-<version>-<target>.zip` (Windows) or
`.tar.gz` (Linux, macOS), plus a bare executable next to them. Unpack it and run
it; there is nothing to install.

| Platform | Asset |
|---|---|
| Windows x86_64 | `ksv-gui-<version>-x86_64-pc-windows-msvc.zip` |
| Linux x86_64 (static musl) | `ksv-gui-<version>-x86_64-unknown-linux-musl.tar.gz` |
| macOS Apple Silicon | `ksv-gui-<version>-aarch64-apple-darwin.tar.gz` |
| macOS Intel | `ksv-gui-<version>-x86_64-apple-darwin.tar.gz` |

The Linux window is built against musl like the console binary, but a window
still needs a display server at run time — X11 or Wayland. On Windows it is a
GUI-subsystem executable: no console window appears, and errors are reported in
the status bar instead of a terminal.

Linux on ARM has no window in this build yet: it would need a cross-compilation
toolchain for the UI stack, and shipping an untested binary is worse than not
shipping one. Use the console version there.

## Text messages

The Text tab encrypts a message into base64 wrapped in two marker lines:

```
-----BEGIN KSV MESSAGE-----
kSv1Uq4AAAAA...
-----END KSV MESSAGE-----
```

The block is the exact container bytes, encoded. It is meant to be pasted into a
chat window or an e-mail body and to come back unchanged. The armour adds no
secrecy and no integrity of its own — the container carries both.

The console reads and writes the same thing:

```bash
ksv seal note.txt -o note.asc --armor          # write a paste-safe message
ksv seal note.txt -o note.asc --armor -p -     # password from stdin
ksv open note.asc -o note.txt                  # armour is detected automatically
```

Two small buttons under the encrypted box: **copy** puts the block on the clipboard, and
**paste** takes whatever text is on the clipboard and puts it in the box, so a message from a
chat can be opened without selecting it by hand. Nothing is decrypted by pasting.

An armoured block is read only as a whole. A paste that lost its `END` line, or
one that has a second message glued to it, is an error rather than a shorter
message: guessing at a damaged paste would decrypt something the sender did not
send.

## Limits, stated plainly

- **The whole file is read into memory (peak about 6x its size), and files over 1 GB are refused** with a message
  pointing at the console binary. The limit is checked while reading, not from the file size
  beforehand, so a file that grows mid-read cannot exhaust memory.
- **The window freezes while it works.** A large file or a slow Argon2 unlock
  blocks the UI for a second or two. There is no worker thread yet.
- **No file picker on Linux.** Dragging a file onto the window, or pasting its path, is how it
  works there. The Windows and macOS pickers are thin native FFI; the Linux one speaks the
  desktop portal over D-Bus, and that is a lot of extra code for a button in a program that
  otherwise links nothing of the sort. (Accessibility is different: the AT-SPI stack is
  included, because screen readers matter more than a shorter dependency list.)
- **Verify only checks, it does not restore.** The Files tab has a **Verify only** button that
  does what `ksv verify` does on the console: decrypts in memory, reports the size and the
  shard count, and writes no file. It is the button to press when you want to know whether the
  backup is still good without leaving plaintext anywhere.
- **No repair in the window.** `ksv repair`, `ksv inspect`, `ksv shred` and
  `ksv self-update` are console commands. The window seals and opens;
  everything surgical stays where it is easier to verify.
- **More code, more surface.** The console binary links eight direct
  dependencies; the window brings a UI stack of its own. If you only ever run
  `ksv seal` from a script, the console binary is the smaller thing to trust.

## Building it

```bash
cargo build --release --features gui
./target/release/ksv-gui
```

Requires Rust 1.88 or newer — the same floor as the rest of the crate. The
window is behind a cargo feature, so `cargo build` alone still produces a
console binary with no UI code compiled into it.

CI builds the window on Linux, Windows and macOS on every push. It also runs
`ksv-gui --selftest`, which seals, armours, dearmours and opens a message without opening a
window and exits non-zero on any mismatch — so a green run means the binary starts and
round-trips, not only that the UI crates compiled. The release workflow attaches the binaries
to the release next to the console ones.
