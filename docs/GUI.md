# The desktop window

`ksv-gui` is the same program with a window. Two tabs, one binary, no installer,
no account.

Most people who need to encrypt one file will not read a man page first. They
will drag the file onto something. That is the whole reason this exists.

## What it is not

It is not a second implementation of the format. Every byte encrypted in the
window goes through the same `ksv::seal`/`ksv::open` and
`ksv::v2::container::seal`/`open` that the console binary calls — the same Argon2 parameters, the same XChaCha20-Poly1305, the same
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

## What the window does about security

Every control that could be misunderstood says what it does when you hover over
it — the password field, the geometry sliders, the overwrite box, the format
switch, the small `copy`/`paste` buttons. The tooltips are not decoration: the
one setting that matters most, **KSV2**, is off in most people's mental model of
"the file gets encrypted either way".

- **KSV2 by default.** Argon2id at 256 MiB / t=3 / p=1 with HKDF-separated
  subkeys, an authenticated header and a 128-bit commitment, against KSV1's
  19 MiB and one key for everything. An attacker who steals the container pays
  256 MiB of memory and three passes for *each* guess instead of 19 MiB and two.
  The checkbox writes KSV1 for the one case that needs it: an older `ksv` that
  predates the format. KSV2 is still a draft and may change before 1.0 (0.2.0
  changed its recipient schedule) — the tooltip says so rather than letting a
  checkbox imply otherwise.
- **A weak password is refused, not merely noted.** Below 12 characters, a
  dictionary word (`password1234` included), a single repeated character or a
  straight run, the window states the reason and offers "Encrypt anyway". These
  files are usually the only copy, and a green success line under "that password
  is short" reads as approval. The meter next to the field shows a rough bit
  count and says how it got there.
- **Plaintext lands on disk private and complete.** Decrypted output is created
  with mode `0600` at `open(2)` time — not chmod-ed afterwards, which would leave
  a readable window — written to a temporary file in the same directory, flushed,
  and renamed into place. A crash mid-write cannot leave half a document, and a
  symlink at the destination is refused instead of being written through.
- **The same path is refused on both ends.** An output equal to the input would
  destroy the source, so it is checked by canonical path before any work starts.
- **Secrets expire.** The password and the plaintext are wiped when the window
  closes, after five minutes without input, on **Lock now**, and — the default —
  after every successful operation. A revealed password hides itself after 30
  seconds; a generated one after two minutes, because it is meant to be written
  down.
- **Verify only writes nothing.** It decrypts into a sink and throws the result
  away, so "is this backup still good?" never leaves a decrypted copy in the
  home directory.

What it still does not do: run the work on a worker thread (the window is busy
while sealing), keep the password in a keychain, or offer `repair`/`shred` —
those stay in the console, where they are easier to verify.

## Limits, stated plainly

- **KSV2 files are streamed; KSV1 files are read whole.** One stripe is in memory at a time
  (512 KiB at the defaults) whatever the file weighs, so the streaming path has no size limit
  worth naming. KSV1 predates streaming, so its path still holds the file (peak about 6x its
  size) and refuses anything over 1 GB with a message pointing at the console binary.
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
