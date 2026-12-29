// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Keelspar

//! Keelspar Vault — the desktop window.
//!
//! A thin shell over the library. Every byte encrypted here goes through
//! [`ksv::v2::container::seal`] or [`ksv::vault::seal`], the same functions the
//! console binary calls, so the window cannot drift away from the format, the
//! KDF parameters or the error handling. There is one implementation of the
//! container in this repository and this file is not a second one.
//!
//! What this file does own is the part that only a window has: which file goes
//! where, which button is enabled, how long a password stays on screen, and
//! what the user is told. Where that part has logic in it — the naming rule,
//! the password policy, the atomic write — the logic lives in the library with
//! tests, and this file calls it. Logic that can only be exercised with a
//! display attached tends not to be exercised at all.
//!
//! ## Security decisions in this file, and why
//!
//! * **KSV2 by default, KSV1 on request.** KSV2 derives its keys with
//!   Argon2id at 256 MiB / t=3 / p=1 and separates subkeys with HKDF; KSV1's
//!   default is 19 MiB. The window is where people encrypt the thing they care
//!   about, so it spends the memory. The checkbox is there for one real case:
//!   handing a container to an older `ksv` that predates KSV2. KSV2 is a draft
//!   format — that is stated in the tooltip rather than hidden, because it will
//!   change before 0.2.0 and old draft containers will stop opening.
//! * **A weak password is refused, not merely noted.** Below 12 characters, a
//!   dictionary word or a keyboard run, the window says why and offers a
//!   checkbox to proceed anyway. These files are usually one mistake away from
//!   being permanent, and "Note: that password is short" under a green success
//!   line reads as approval.
//! * **Files are streamed, not loaded.** KSV2 seals stripe by stripe, so a
//!   40 GB archive costs the same memory as a text file. KSV1 keeps the old
//!   in-memory path with a hard cap; that format cannot stream.
//! * **Plaintext is written atomically and unreadable by others.** The result
//!   goes to a temporary file with mode 0600 and is renamed into place, so a
//!   crash cannot leave half a decrypted document behind, and a symlink planted
//!   at the destination is refused rather than written through.
//! * **Secrets have a lifetime.** The password and the plaintext are wiped when
//!   the window closes, after five minutes without input, on "Lock now", and —
//!   if asked — after every operation. A revealed password re-hides itself.
//! * **Nothing leaves the machine.** No account, no telemetry, no network code
//!   in this binary. The status bar says so until it has something else to say.

#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use eframe::egui;
use ksv::output::{self, derived_output, read_file_capped, Sink};
use ksv::policy;
use ksv::v2;
use ksv::v2::container as v2c;
use ksv::v2::marker;
use ksv::vault::{open as open_ksv1, seal as seal_ksv1};
use ksv::{armor, inspect, Kdf, SealOptions};
use zeroize::Zeroizing;

const VERSION: &str = env!("CARGO_PKG_VERSION");

/// KSV1 has no streaming path, so its files are read whole. Refusing a bigger
/// one is better than a machine that swaps to a halt — or an allocation that
/// gets the process killed halfway through.
const MAX_IN_MEMORY: u64 = 1024 * 1024 * 1024;

/// A sanity ceiling for the streaming path. KSV2 uses the same memory for a
/// terabyte as for a kilobyte, so this is not a memory limit — it is a guard
/// against being handed a size that makes no sense.
const MAX_STREAM: u64 = 1 << 40;

/// Seconds without any input before the password and the plaintext are wiped.
/// Long enough to read what you encrypted, short enough to matter if you walk
/// away from a shared machine.
const IDLE_LOCK_SECS: f64 = 300.0;

/// Seconds a revealed password stays visible before hiding itself again.
const REVEAL_SECS: f64 = 30.0;

/// A generated password is meant to be written down, which takes longer than
/// reading one you already know. Two minutes, then it hides itself.
const GENERATED_REVEAL_SECS: f64 = 120.0;

fn main() -> eframe::Result<()> {
    // `--selftest` runs the window's own non-UI paths — policy, seal, open,
    // armour, atomic write — without opening a window. CI runs it on every OS,
    // so a green build means the binary links, starts and round-trips, not only
    // that the UI crates compiled.
    if std::env::args().skip(1).any(|a| a == "--selftest") {
        match selftest() {
            Ok(note) => {
                println!("selftest ok: {note}");
                return Ok(());
            }
            Err(e) => {
                eprintln!("selftest failed: {e}");
                std::process::exit(1);
            }
        }
    }

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([760.0, 660.0])
            .with_min_inner_size([560.0, 460.0])
            // The sail from the banner, drawn by `ksv::icon` — no image file to
            // lose during packaging, and the pixels are covered by tests.
            .with_icon(egui::IconData {
                rgba: ksv::icon::rgba(),
                width: ksv::icon::SIZE,
                height: ksv::icon::SIZE,
            })
            .with_title(format!("Keelspar Vault {VERSION}")),
        ..Default::default()
    };
    let result = eframe::run_native(
        "Keelspar Vault",
        options,
        Box::new(|cc| Ok(Box::new(App::new(cc)))),
    );
    if let Err(err) = &result {
        report_startup_failure(err);
    }
    result
}

/// On Windows this executable has no console, so a startup failure would look
/// like "nothing happened at all". Put the reason somewhere findable.
fn report_startup_failure(err: &eframe::Error) {
    let message = format!("Keelspar Vault could not open a window: {err}");
    eprintln!("{message}");
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let Some(dir) = exe.parent() else {
        return;
    };
    // Best effort: the install directory may be read-only, and that is fine.
    let _ = fs::write(
        dir.join("keelspar-startup-error.log"),
        format!("{message}\n"),
    );
}

#[derive(Default, PartialEq, Eq, Clone, Copy)]
enum Tab {
    #[default]
    Text,
    Files,
}

/// Which container format the window writes. Reading is automatic: the first
/// eight bytes say which format a file is, and both openers are always present.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Format {
    /// Argon2id 256 MiB, HKDF subkeys, authenticated header, streaming.
    V2,
    /// Frozen format: 19 MiB, one key for everything, in-memory only.
    V1,
}

/// What the last operation did, or why it stopped.
struct Status {
    ok: bool,
    text: String,
}

impl Status {
    fn good(text: impl Into<String>) -> Self {
        Status {
            ok: true,
            text: text.into(),
        }
    }
    fn bad(text: impl Into<String>) -> Self {
        Status {
            ok: false,
            text: text.into(),
        }
    }
}

/// The two password fields, with the lifetime rules attached to them.
///
/// Kept in one struct so that "wipe everything secret" is one call and cannot
/// forget a field. `Zeroizing` wipes the memory when the value is dropped or
/// overwritten, which covers the window closing and the idle lock.
#[derive(Default)]
struct Passwords {
    secret: Zeroizing<String>,
    confirm: Zeroizing<String>,
    /// Whether the fields are shown as text. Hides itself after `REVEAL_SECS`.
    reveal: bool,
    /// Clock time (egui's, in seconds) at which `reveal` turns itself off.
    hide_at: f64,
}

impl Passwords {
    fn is_empty(&self) -> bool {
        self.secret.is_empty()
    }

    fn wipe(&mut self) {
        *self.secret = String::new();
        *self.confirm = String::new();
        self.reveal = false;
        self.hide_at = 0.0;
    }

    /// The password for encrypting: entered twice, and strong enough unless the
    /// user has explicitly said otherwise.
    ///
    /// Twice, because a mistyped passphrase on a file you are about to delete
    /// the original of is unrecoverable, while a mistyped one on decryption
    /// merely fails.
    fn for_seal(&self, allow_weak: bool) -> Result<Zeroizing<Vec<u8>>, String> {
        if self.secret.is_empty() {
            return Err("Enter a password first.".into());
        }
        if *self.secret != *self.confirm {
            return Err("The two passwords do not match. Nothing was encrypted.".into());
        }
        if !allow_weak {
            if let Some(reason) = policy::refusal(&self.secret) {
                return Err(reason);
            }
        }
        Ok(Zeroizing::new(self.secret.as_bytes().to_vec()))
    }

    /// The password for opening. No policy here: the container exists, and the
    /// only question is whether this is the password that opens it.
    fn for_open(&self) -> Result<Zeroizing<Vec<u8>>, String> {
        if self.secret.is_empty() {
            return Err("Enter the password first.".into());
        }
        Ok(Zeroizing::new(self.secret.as_bytes().to_vec()))
    }
}

struct App {
    tab: Tab,
    format: Format,

    /// Proceed with a password the policy refused. Off by default and reset by
    /// every wipe, so it cannot become a setting somebody forgets they chose.
    allow_weak: bool,
    /// Wipe the password fields after each successful operation.
    clear_after: bool,

    passwords: Passwords,

    // Text tab: one message in, one message out. Plaintext is erased on drop.
    plain: Zeroizing<String>,
    armored: String,

    // Files tab.
    in_path: String,
    out_path: String,
    overwrite: bool,

    // Geometry, behind a disclosure so the defaults stay the safe ones.
    k: usize,
    parity: usize,
    fast_kdf: bool,

    status: Option<Status>,

    /// Clock time of the last user input, for the idle lock.
    last_input: f64,
    /// Set by the idle lock or the "Lock now" button; cleared by "Unlock".
    locked: bool,
}

impl App {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        // Slightly larger text than the egui default: this window is meant to
        // be read by someone in a hurry.
        let mut style = (*cc.egui_ctx.style()).clone();
        style
            .text_styles
            .insert(egui::TextStyle::Body, egui::FontId::proportional(15.0));
        style
            .text_styles
            .insert(egui::TextStyle::Button, egui::FontId::proportional(15.0));
        cc.egui_ctx.set_style(style);

        App {
            tab: Tab::default(),
            format: Format::V2,
            allow_weak: false,
            clear_after: true,
            passwords: Passwords::default(),
            plain: Zeroizing::new(String::new()),
            armored: String::new(),
            in_path: String::new(),
            out_path: String::new(),
            overwrite: false,
            k: 8,
            parity: 3,
            fast_kdf: false,
            status: None,
            last_input: 0.0,
            locked: false,
        }
    }

    // ------------------------------------------------------------ options

    /// KSV2 geometry and cost. The chunk length is the library default: 64 KiB
    /// is the size at which a single damaged fragment is small enough to be
    /// replaced by parity and large enough that the per-fragment overhead
    /// disappears into the data.
    fn options_v2(&self) -> v2c::SealOpts {
        v2c::SealOpts {
            k: self.k as u16,
            parity: self.parity as u16,
            chunk_log2: v2::CHUNK_DEFAULT_LOG2,
            kdf: if self.fast_kdf {
                Kdf::fast()
            } else {
                v2c::ksv2_kdf()
            },
        }
    }

    fn options_v1(&self) -> SealOptions {
        SealOptions {
            k: self.k,
            parity: self.parity,
            kdf: if self.fast_kdf {
                Kdf::fast()
            } else {
                Kdf::default()
            },
        }
    }

    /// What the key derivation actually costs, in words, so the user is not
    /// asked to trust a checkbox.
    fn kdf_note(&self) -> &'static str {
        match (self.format, self.fast_kdf) {
            (Format::V2, false) => "Argon2id 256 MiB, t=3, p=1",
            (Format::V1, false) => "Argon2id 19 MiB (KSV1 default)",
            (_, true) => "fast KDF — tests only, not for real files",
        }
    }

    // ------------------------------------------------------------- secrets

    fn has_secrets(&self) -> bool {
        !self.passwords.is_empty() || !self.plain.is_empty()
    }

    /// Drop everything secret and say why. The armoured ciphertext is kept: it
    /// is not a secret, and losing a paste buffer would be a new problem.
    fn lock(&mut self, why: &str) {
        self.passwords.wipe();
        *self.plain = String::new();
        self.allow_weak = false;
        self.locked = true;
        self.status = Some(Status::bad(why));
    }

    /// Once per frame: idle lock, revealed-password timer, and the wake-up
    /// that makes the idle lock fire even when nobody touches anything.
    fn tick(&mut self, ctx: &egui::Context) {
        let (now, active) = ctx.input(|i| (i.time, i.pointer.any_down() || !i.events.is_empty()));
        if active {
            self.last_input = now;
        }
        if self.passwords.reveal && now > self.passwords.hide_at {
            self.passwords.reveal = false;
        }

        if self.has_secrets() && now - self.last_input > IDLE_LOCK_SECS {
            self.lock(
                "Locked after five minutes without input. The password and the message were wiped.",
            );
        } else if self.has_secrets() {
            // Without this the window would sit idle and never wake up to lock.
            ctx.request_repaint_after(Duration::from_secs(5));
        }
    }

    /// Record an outcome, and honour "clear the password afterwards".
    fn finish(&mut self, outcome: Result<String, String>) {
        self.status = Some(outcome.map_or_else(Status::bad, Status::good));
        let succeeded = self.status.as_ref().is_some_and(|s| s.ok);
        if succeeded && self.clear_after {
            self.passwords.wipe();
        }
    }

    // ---------------------------------------------------------------- text

    fn seal_text(&mut self) {
        let outcome = self.try_seal_text();
        self.finish(outcome);
    }

    fn try_seal_text(&mut self) -> Result<String, String> {
        if self.plain.is_empty() {
            return Err("Nothing to encrypt: the message is empty.".into());
        }
        let pw = self.passwords.for_seal(self.allow_weak)?;
        let started = Instant::now();
        let message_len = self.plain.len();

        let (container, shards, parity) = match self.format {
            Format::V2 => {
                let opts = self.options_v2();
                let container = v2c::seal_bytes(self.plain.as_bytes(), &pw, &opts)
                    .map_err(|e| e.to_string())?;
                // The geometry is what we asked for; parsing the container back
                // to learn it again would be work for nothing.
                (container, opts.k as usize, opts.parity as usize)
            }
            Format::V1 => {
                let container = seal_ksv1(self.plain.as_bytes(), &pw, &self.options_v1())
                    .map_err(|e| e.to_string())?;
                // KSV1 rounds the geometry up to what the codec can do, so here
                // the answer has to come from the container itself.
                let report = inspect(&container).map_err(|e| e.to_string())?;
                (container, report.k, report.parity())
            }
        };

        self.armored = armor::armor(&container);
        Ok(format!(
            "Encrypted. {message_len} bytes of text became a {} byte container \
             ({shards} data + {parity} parity shards, {}) in {} ms. The block below is safe to \
             paste anywhere.",
            container.len(),
            self.kdf_note(),
            started.elapsed().as_millis()
        ))
    }

    fn unseal_text(&mut self) {
        let outcome = self.try_unseal_text();
        self.finish(outcome);
    }

    fn try_unseal_text(&mut self) -> Result<String, String> {
        if self.armored.trim().is_empty() {
            return Err("Paste an encrypted message first.".into());
        }
        let container = armor::dearmor(self.armored.as_bytes()).map_err(|e| e.to_string())?;
        let pw = self.passwords.for_open()?;
        let started = Instant::now();
        let plain = open_in_memory(&container, &pw)?;
        let text = String::from_utf8(plain.to_vec()).map_err(|_| {
            "The message decrypted, but it is not UTF-8 text — it is probably a file. \
             Use the Files tab."
                .to_string()
        })?;
        let len = text.len();
        *self.plain = text;
        Ok(format!(
            "Decrypted {len} bytes of text in {} ms.",
            started.elapsed().as_millis()
        ))
    }

    // --------------------------------------------------------------- files

    /// The file the user named, checked before any work is done.
    fn input_path(&self) -> Result<PathBuf, String> {
        let raw = self.in_path.trim();
        if raw.is_empty() {
            return Err("Choose a file first.".into());
        }
        let path = PathBuf::from(raw);
        let meta = fs::metadata(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        if !meta.is_file() {
            return Err(format!("{} is not a regular file", path.display()));
        }
        Ok(path)
    }

    /// The user's own path if they typed one, otherwise the derived name.
    /// Deliberately does not write the result back into `out_path`: doing that
    /// would silently send the next file to the previous file's destination.
    fn out_path_for(&self, input: &Path, sealing: bool) -> PathBuf {
        let typed = self.out_path.trim();
        if typed.is_empty() {
            derived_output(input, sealing)
        } else {
            PathBuf::from(typed)
        }
    }

    fn seal_file(&mut self) {
        let outcome = self.try_seal_file();
        self.finish(outcome);
    }

    fn try_seal_file(&mut self) -> Result<String, String> {
        let input = self.input_path()?;
        let out = self.out_path_for(&input, true);
        if output::refers_to_same_file(&input, &out) {
            return Err(format!(
                "{} is both the input and the output — that would overwrite the file being sealed",
                out.display()
            ));
        }
        let pw = self.passwords.for_seal(self.allow_weak)?;
        let started = Instant::now();

        match self.format {
            Format::V2 => {
                let opts = self.options_v2();
                let mut src =
                    fs::File::open(&input).map_err(|e| format!("read {}: {e}", input.display()))?;
                let len = src
                    .metadata()
                    .map_err(|e| format!("read {}: {e}", input.display()))?
                    .len();
                if len > MAX_STREAM {
                    return Err(format!(
                        "{} claims to be {} bytes, which is more than this window will stream",
                        input.display(),
                        len
                    ));
                }
                // One stripe in memory at a time: 512 KiB at the defaults,
                // whatever the file weighs.
                let size = output::write_atomic(&out, self.overwrite, false, |file| {
                    v2c::seal(&mut src, len, file, &pw, &opts).map_err(|e| e.to_string())
                })?;
                Ok(self.seal_report(&input, len, &out, size, started))
            }
            Format::V1 => {
                // KSV1 predates streaming and has to be held whole.
                let data = read_file_capped(&input, MAX_IN_MEMORY)?;
                let container =
                    seal_ksv1(&data, &pw, &self.options_v1()).map_err(|e| e.to_string())?;
                let report = inspect(&container).map_err(|e| e.to_string())?;
                let size = output::write_atomic(&out, self.overwrite, false, |file| {
                    use std::io::Write;
                    file.write_all(&container).map_err(|e| e.to_string())
                })?;
                Ok(format!(
                    "Encrypted {} ({} bytes) -> {} ({} bytes: {} data + {} parity shards, any {} \
                     can be lost; {}) in {} ms.{}",
                    file_name(&input),
                    data.len(),
                    file_name(&out),
                    size,
                    report.k,
                    report.parity(),
                    report.parity(),
                    self.kdf_note(),
                    started.elapsed().as_millis(),
                    self.weak_password_note()
                ))
            }
        }
    }

    /// The sentence a seal ends with. Written once because both formats say the
    /// same thing and a report that drifts between them is a report to distrust.
    fn seal_report(
        &self,
        input: &Path,
        len: u64,
        out: &Path,
        size: u64,
        started: Instant,
    ) -> String {
        let opts = self.options_v2();
        format!(
            "Encrypted {} ({} bytes) -> {} ({} bytes: {} data + {} parity shards, any {} can be \
             lost; {}, streamed with constant memory) in {} ms.{}",
            file_name(input),
            len,
            file_name(out),
            size,
            opts.k,
            opts.parity,
            opts.parity,
            self.kdf_note(),
            started.elapsed().as_millis(),
            self.weak_password_note()
        )
    }

    fn unseal_file(&mut self) {
        let outcome = self.try_unseal_file();
        self.finish(outcome);
    }

    fn try_unseal_file(&mut self) -> Result<String, String> {
        let input = self.input_path()?;
        let out = self.out_path_for(&input, false);
        if output::refers_to_same_file(&input, &out) {
            return Err(format!(
                "{} is both the input and the output — the container would be overwritten by its \
                 own plaintext",
                out.display()
            ));
        }
        let pw = self.passwords.for_open()?;
        let started = Instant::now();

        // The plaintext is written private (0600) and only appears once it is
        // complete: a decrypted document must not be readable by other users,
        // and must not exist in half.
        match shape_of(&input)? {
            Shape::StreamV2 => {
                let mut src =
                    fs::File::open(&input).map_err(|e| format!("read {}: {e}", input.display()))?;
                let size = output::write_atomic(&out, self.overwrite, true, |file| {
                    v2c::open(&mut src, file, &pw)
                        .map(|_opened| ())
                        .map_err(|e| e.to_string())
                })?;
                Ok(format!(
                    "Decrypted {} -> {} ({size} bytes) in {} ms.",
                    file_name(&input),
                    file_name(&out),
                    started.elapsed().as_millis()
                ))
            }
            Shape::InMemoryV2 => {
                let raw = read_file_capped(&input, MAX_IN_MEMORY)?;
                let container = maybe_dearmor(raw)?;
                let data = open_in_memory(&container, &pw)?;
                let len = data.len();
                output::write_atomic(&out, self.overwrite, true, |file| {
                    use std::io::Write;
                    file.write_all(&data).map_err(|e| e.to_string())
                })?;
                Ok(format!(
                    "Decrypted {} -> {} ({len} bytes) in {} ms.",
                    file_name(&input),
                    file_name(&out),
                    started.elapsed().as_millis()
                ))
            }
            Shape::InMemoryV1 => {
                let raw = read_file_capped(&input, MAX_IN_MEMORY)?;
                let container = maybe_dearmor(raw)?;
                let data = open_ksv1(&container, &pw).map_err(|e| e.to_string())?;
                let len = data.len();
                output::write_atomic(&out, self.overwrite, true, |file| {
                    use std::io::Write;
                    file.write_all(&data).map_err(|e| e.to_string())
                })?;
                Ok(format!(
                    "Decrypted {} -> {} ({len} bytes) in {} ms.",
                    file_name(&input),
                    file_name(&out),
                    started.elapsed().as_millis()
                ))
            }
        }
    }

    /// Decrypts and throws the plaintext away: nothing is written to disk.
    ///
    /// "Is this backup still good?" is the question a recovery tool is asked
    /// most, and answering it must not create a decrypted copy of the archive
    /// somewhere in the user's home directory.
    fn verify_file(&mut self) {
        let outcome = self.try_verify_file();
        self.finish(outcome);
    }

    fn try_verify_file(&mut self) -> Result<String, String> {
        let input = self.input_path()?;
        let pw = self.passwords.for_open()?;
        let started = Instant::now();

        match shape_of(&input)? {
            Shape::StreamV2 => {
                // A separate handle for the census, so the opening pass below
                // is not disturbed by an earlier seek.
                let shards = {
                    let mut census = fs::File::open(&input)
                        .map_err(|e| format!("read {}: {e}", input.display()))?;
                    v2c::scan(&mut census).ok().map(|index| {
                        (
                            index.present,
                            index.marker.n as usize,
                            index.marker.k as usize,
                        )
                    })
                };
                let mut src =
                    fs::File::open(&input).map_err(|e| format!("read {}: {e}", input.display()))?;
                let mut sink = Sink;
                let opened = v2c::open(&mut src, &mut sink, &pw).map_err(|e| e.to_string())?;
                let shard_note = match shards {
                    Some((present, n, _k)) if present < n => {
                        format!("{present}/{n} shards readable, rebuilt from parity")
                    }
                    Some((present, n, _k)) => format!("{present}/{n} shards present"),
                    None => "shard census unavailable".to_string(),
                };
                Ok(format!(
                    "{} is intact: {} bytes inside, {shard_note}, password correct. Nothing was \
                     written. ({} ms)",
                    file_name(&input),
                    opened.plaintext_len,
                    started.elapsed().as_millis()
                ))
            }
            Shape::InMemoryV2 => {
                let raw = read_file_capped(&input, MAX_IN_MEMORY)?;
                let container = maybe_dearmor(raw)?;
                let data = open_in_memory(&container, &pw)?;
                let size = data.len();
                drop(data); // wiped by its own drop
                Ok(format!(
                    "{} is intact: {size} bytes inside, password correct. Nothing was written. \
                     ({} ms)",
                    file_name(&input),
                    started.elapsed().as_millis()
                ))
            }
            Shape::InMemoryV1 => {
                let raw = read_file_capped(&input, MAX_IN_MEMORY)?;
                let container = maybe_dearmor(raw)?;
                let report = inspect(&container).map_err(|e| e.to_string())?;
                let data = open_ksv1(&container, &pw).map_err(|e| e.to_string())?;
                let size = data.len();
                drop(data); // the plaintext is not needed and is wiped by its own drop
                Ok(format!(
                    "{} is intact: {size} bytes inside, {}/{} shards present, password correct. \
                     Nothing was written. ({} ms)",
                    file_name(&input),
                    report.present.len(),
                    report.n,
                    started.elapsed().as_millis()
                ))
            }
        }
    }

    // ------------------------------------------------------------- helpers

    /// A warning shown after a successful operation, never a refusal. By the
    /// time this runs the file is already sealed; the sentence is for the next
    /// file, not this one.
    fn weak_password_note(&self) -> &'static str {
        if self.allow_weak && policy::refusal(&self.passwords.secret).is_some() {
            " Note: that password is below what this window would choose for you."
        } else {
            ""
        }
    }

    /// 24 random bytes from the OS as 48 hex characters: 96 bits, writable by
    /// hand, readable out loud without ambiguity between `l` and `1`.
    fn generate_passphrase(&mut self, now: f64) {
        let bytes: [u8; 24] = rand::random();
        let pass: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        self.passwords.secret = Zeroizing::new(pass.clone());
        self.passwords.confirm = Zeroizing::new(pass);
        self.passwords.reveal = true;
        self.passwords.hide_at = now + GENERATED_REVEAL_SECS;
        self.status = Some(Status::good(
            "Generated a 48-character password. It is shown above: write it down before you \
             encrypt, it cannot be recovered.",
        ));
    }

    fn take_dropped_files(&mut self, ctx: &egui::Context) {
        let dropped = ctx.input(|i| i.raw.dropped_files.clone());
        let Some(first) = dropped.first() else {
            return;
        };
        if let Some(path) = &first.path {
            self.in_path = path.display().to_string();
            self.out_path.clear();
            self.tab = Tab::Files;
            if dropped.len() > 1 {
                // Say it out loud instead of ignoring the other files quietly.
                self.status = Some(Status::bad(format!(
                    "{} files were dropped; this build handles one at a time and took the first.",
                    dropped.len()
                )));
            }
        }
    }

    // ------------------------------------------------------------------ ui

    fn ui_password(&mut self, ui: &mut egui::Ui, confirm: bool) {
        // Computed before the widgets borrow the fields mutably.
        let assessment = policy::assess(&self.passwords.secret);
        let now = ui.ctx().input(|i| i.time);

        ui.horizontal(|ui| {
            ui.label("Password").on_hover_text(
                "Held in memory only: not on disk, not in a keychain, not in any settings file. \
                 Wiped when the window closes, after five minutes without input, and after every \
                 operation if you leave that box ticked below.",
            );
            ui.add(
                egui::TextEdit::singleline(&mut *self.passwords.secret)
                    .password(!self.passwords.reveal)
                    .desired_width(300.0),
            )
            .on_hover_text(
                "This password is the only thing standing between the file and anyone who has it. \
                 Four unrelated words beat eight symbols: they are longer, and you can remember \
                 them without writing them on the monitor.",
            );
            let mut reveal = self.passwords.reveal;
            if ui
                .checkbox(&mut reveal, "show")
                .on_hover_text("Shows the password as text. Hides itself again after 30 seconds.")
                .changed()
            {
                self.passwords.reveal = reveal;
                self.passwords.hide_at = if reveal { now + REVEAL_SECS } else { 0.0 };
            }
        });

        if confirm {
            ui.horizontal(|ui| {
                ui.label("Repeat   ").on_hover_text(
                    "Asked twice only when encrypting. A mistyped password on a file you are about \
                     to delete the original of cannot be undone; a mistyped one when opening merely \
                     fails and costs nothing.",
                );
                ui.add(
                    egui::TextEdit::singleline(&mut *self.passwords.confirm)
                        .password(!self.passwords.reveal)
                        .desired_width(300.0),
                )
                .on_hover_text("Must match the field above, character for character.");
            });
        }

        ui.horizontal(|ui| {
            if ui
                .button("Generate a strong one")
                .on_hover_text(
                    "48 hex characters from 24 random bytes taken from the operating system: 96 \
                     bits, shown so you can write it down. Nothing is predictable about it, and \
                     nothing can recover it.",
                )
                .clicked()
            {
                self.generate_passphrase(now);
            }
            if ui
                .button("Clear")
                .on_hover_text("Wipes both password fields and hides them.")
                .clicked()
            {
                self.passwords.wipe();
            }
        });

        // The strength line: a number and a word, coloured, with the reasoning
        // one hover away. Nothing here blocks anything by itself.
        if !self.passwords.is_empty() {
            let colour = match assessment.strength {
                policy::Strength::Weak => egui::Color32::from_rgb(210, 100, 100),
                policy::Strength::Fair => egui::Color32::from_rgb(200, 140, 60),
                policy::Strength::Strong => egui::Color32::from_rgb(90, 170, 90),
            };
            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new(format!(
                        "{} · about {} bits",
                        assessment.strength.label(),
                        assessment.bits
                    ))
                    .color(colour),
                )
                .on_hover_text(assessment.note);
                ui.label(egui::RichText::new(self.kdf_note()).weak())
                    .on_hover_text(
                        "The cost the attacker pays for each guess. It is paid by whoever opens \
                         the file, which is why a container may not ask for more than this build \
                         allows.",
                    );
            });

            let blocked = if self.allow_weak {
                None
            } else {
                policy::refusal(&self.passwords.secret)
            };
            if let Some(reason) = blocked {
                ui.label(
                    egui::RichText::new(&reason)
                        .color(egui::Color32::from_rgb(200, 140, 60)),
                )
                .on_hover_text(
                    "Encrypting is refused until this is fixed, or until you say otherwise below. \
                     A successful seal under a password like this looks like approval, and these \
                     files tend to be the only copy.",
                );
            }
            ui.checkbox(&mut self.allow_weak, "Encrypt anyway with a weak password")
                .on_hover_text(
                    "For a throwaway file, or when the alternative is not encrypting at all. The \
                 checkbox resets itself after a lock, so it is never left on by accident.",
                );
        }
    }

    fn ui_options(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            let mut v2 = self.format == Format::V2;
            if ui
                .checkbox(&mut v2, "KSV2 (stronger)")
                .on_hover_text(
                    "KSV2 derives keys with Argon2id at 256 MiB / t=3 / p=1 instead of 19 MiB, \
                     separates encryption, key-wrapping and commitment keys with HKDF, \
                     authenticates the header, and streams files with constant memory.\n\nIt is a \
                     draft format: it may change before 0.2.0, and draft containers will stop \
                     opening when it does. Untick this to write KSV1, which an older ksv can read.",
                )
                .changed()
            {
                self.format = if v2 { Format::V2 } else { Format::V1 };
            }
            ui.checkbox(
                &mut self.clear_after,
                "Wipe the password after each operation",
            )
            .on_hover_text(
                "Clearing is the safer default: the password stays in memory only while you are \
                 typing it. Untick it if you are about to seal a folder full of files.",
            );
        });

        let geometry = egui::CollapsingHeader::new("Shard geometry")
            .default_open(false)
            .show(ui, |ui| {
                ui.add(egui::Slider::new(&mut self.k, 2..=32).text("data shards (k)"))
                    .on_hover_text(
                        "How many pieces the file is cut into. All of them together hold the data; \
                         any k of the total are enough to rebuild it.",
                    );
                ui.add(egui::Slider::new(&mut self.parity, 1..=16).text("parity shards"))
                    .on_hover_text(
                        "Extra pieces that hold no data of their own: they are what lets damaged \
                         shards be reconstructed. Each one is another whole shard of disk space.",
                    );
                ui.label(format!(
                    "{} of {} shards are enough to rebuild the file; {} may be lost, corrupted \
                     or destroyed.",
                    self.k,
                    self.k + self.parity,
                    self.parity
                ));
                ui.checkbox(
                    &mut self.fast_kdf,
                    "Fast key derivation (weak, for tests only)",
                )
                .on_hover_text(
                    "Drops Argon2id to a cost that is instant. It exists so that CI and demos do \
                     not spend a second per file; a real container sealed with it can be attacked \
                     in seconds. Never use it for anything you want to keep.",
                );
            });
        geometry.header_response.on_hover_text(
            "How the file is split into shards, and what the key derivation costs. Closed by \
             default: the values behind it are the safe ones, and a person in a hurry should not \
             have to choose.",
        );
    }

    fn ui_text_tab(&mut self, ui: &mut egui::Ui) {
        ui.label(
            "A message is encrypted into text you can paste into a chat or an e-mail. The block \
             carries the whole container, so it survives the trip.",
        );
        ui.add_space(6.0);
        self.ui_password(ui, true);
        ui.add_space(8.0);

        ui.horizontal(|ui| {
            if ui
                .button("Encrypt message")
                .on_hover_text(
                    "Seals the message into the block below. Nothing is written to disk: the \
                     container lives in this window until you copy it or close the window.",
                )
                .clicked()
            {
                self.seal_text();
            }
            if ui
                .button("Decrypt message")
                .on_hover_text(
                    "Reads the block below and puts the message back into the plain-text field. \
                     Accepts containers written by the console as well as by this window.",
                )
                .clicked()
            {
                self.unseal_text();
            }
            if ui
                .button("Clear both")
                .on_hover_text("Empties the message and the block. Neither is recoverable.")
                .clicked()
            {
                *self.plain = String::new();
                self.armored.clear();
            }
        });
        ui.add_space(8.0);

        ui.label("Plain text");
        ui.add(
            egui::TextEdit::multiline(&mut *self.plain)
                .desired_rows(6)
                .desired_width(f32::INFINITY),
        )
        .on_hover_text(
            "Erased from memory when the window closes, after the idle lock, or on Lock now.",
        );

        ui.add_space(8.0);
        ui.horizontal(|ui| {
            ui.label("Encrypted message");
            if ui
                .small_button("copy")
                .on_hover_text(
                    "Puts the block on the clipboard. It is ciphertext — it is meant to travel. \
                     Remember that the clipboard is shared with every program you run.",
                )
                .clicked()
            {
                ui.ctx().copy_text(self.armored.clone());
            }
            if ui
                .small_button("paste")
                .on_hover_text(
                    "Takes a block from the clipboard (or use Ctrl+V inside the box). A block that \
                     is not whole is refused rather than guessed at.",
                )
                .clicked()
            {
                // Read the clipboard out of this frame's events: egui hands the
                // text of a Ctrl+V as an event, and a button press is just
                // another way of asking for it.
                let mut pasted = None;
                ui.input(|i| {
                    for event in &i.events {
                        if let egui::Event::Paste(text) = event {
                            pasted = Some(text.clone());
                        }
                    }
                });
                match pasted {
                    Some(text) => self.armored = text,
                    None => {
                        self.status = Some(Status::bad(
                            "Nothing to paste: the clipboard looks empty (try Ctrl+V in the box).",
                        ));
                    }
                }
            }
            if ui
                .small_button("clear")
                .on_hover_text("Empties the block.")
                .clicked()
            {
                self.armored.clear();
            }
        });
        egui::ScrollArea::vertical()
            .max_height(180.0)
            .show(ui, |ui| {
                ui.add(
                    egui::TextEdit::multiline(&mut self.armored)
                        .desired_rows(7)
                        .desired_width(f32::INFINITY)
                        .font(egui::TextStyle::Monospace),
                );
            });
        self.ui_options(ui);
    }

    fn ui_files_tab(&mut self, ui: &mut egui::Ui) {
        ui.label(
            "Any file: documents, photos, a tar of a folder. Drag it onto this window or paste \
             the path. KSV2 streams the file, so its size is not limited by memory; KSV1 is read \
             whole and is capped at 1 GB.",
        );
        ui.add_space(6.0);

        ui.horizontal(|ui| {
            ui.label("File     ").on_hover_text(
                "A regular file. Symlinks to files are followed; anything that is not a file is \
                 refused before a byte is read.",
            );
            ui.add(
                egui::TextEdit::singleline(&mut self.in_path)
                    .desired_width(420.0)
                    .hint_text("path to a file"),
            )
            .on_hover_text("You can also drop a file anywhere on this window.");
            // The file picker exists only where it costs nothing: the Windows
            // and macOS backends are thin FFI. On Linux it would drag in the
            // portal/D-Bus stack, and drag-and-drop already covers the case.
            #[cfg(any(windows, target_os = "macos"))]
            if ui
                .button("Browse…")
                .on_hover_text("Opens the system file dialog.")
                .clicked()
            {
                if let Some(path) = rfd::FileDialog::new().pick_file() {
                    self.in_path = path.display().to_string();
                    self.out_path.clear();
                }
            }
        });
        ui.horizontal(|ui| {
            ui.label("Output");
            ui.add(
                egui::TextEdit::singleline(&mut self.out_path)
                    .desired_width(420.0)
                    .hint_text("empty = same name with .ksv added or removed"),
            )
            .on_hover_text(
                "The result goes to a temporary file in this directory and is renamed into place \
                 only when it is complete. An output path equal to the input is refused.",
            );
            #[cfg(any(windows, target_os = "macos"))]
            if ui
                .button("Browse…")
                .on_hover_text("Opens the system save dialog.")
                .clicked()
            {
                if let Some(path) = rfd::FileDialog::new().save_file() {
                    self.out_path = path.display().to_string();
                }
            }
        });
        ui.checkbox(
            &mut self.overwrite,
            "Overwrite the output if it already exists",
        )
        .on_hover_text(
            "Without this, an existing file is never replaced. With it, the replacement is one \
             rename — and a symbolic link at that path is still refused, because a link planted \
             in a downloads folder would send the write somewhere you never chose.",
        );
        if self.overwrite {
            ui.label(
                egui::RichText::new("Overwriting destroys whatever was at that path.")
                    .color(egui::Color32::from_rgb(200, 140, 60)),
            );
        }
        ui.add_space(6.0);
        self.ui_password(ui, true);
        ui.add_space(8.0);

        ui.horizontal(|ui| {
            if ui
                .button("Encrypt file")
                .on_hover_text(
                    "Reads the file, seals it, and writes the container. The window is busy while \
                     this runs: for large files use `ksv seal` in a terminal, which prints \
                     progress.",
                )
                .clicked()
            {
                self.seal_file();
            }
            if ui
                .button("Decrypt file")
                .on_hover_text(
                    "Reads the container and writes the file back. The plaintext is created with \
                     mode 0600 and appears only once it is complete.",
                )
                .clicked()
            {
                self.unseal_file();
            }
            if ui
                .button("Verify only")
                .on_hover_text(
                    "Decrypts in memory, checks the password and the geometry, and throws the \
                     plaintext away. Nothing is written — this is how you answer “is this backup \
                     still good?” without making a decrypted copy.",
                )
                .clicked()
            {
                self.verify_file();
            }
        });
        self.ui_options(ui);
    }

    fn ui_locked(&mut self, ui: &mut egui::Ui) {
        ui.add_space(24.0);
        ui.label(egui::RichText::new("Locked").heading());
        ui.label("The password and any plaintext this window held have been wiped.");
        ui.add_space(6.0);
        if ui
            .button("Unlock")
            .on_hover_text("Nothing is remembered: type the password again.")
            .clicked()
        {
            self.locked = false;
            self.status = None;
        }
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.tick(ctx);
        self.take_dropped_files(ctx);

        egui::TopBottomPanel::top("header").show(ctx, |ui| {
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.heading("Keelspar Vault");
                ui.label(egui::RichText::new(VERSION).weak());
                ui.separator();
                ui.selectable_value(&mut self.tab, Tab::Text, "Text")
                    .on_hover_text("Short messages as paste-safe text blocks.");
                ui.selectable_value(&mut self.tab, Tab::Files, "Files")
                    .on_hover_text("Any file, sealed in place or to a name you choose.");
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui
                        .button("Lock now")
                        .on_hover_text(
                            "Wipes the password and the plaintext immediately. The container block \
                             stays: it is ciphertext and not a secret.",
                        )
                        .clicked()
                    {
                        self.lock("Locked. The password and any plaintext were wiped.");
                    }
                });
            });
            ui.add_space(4.0);
        });

        egui::TopBottomPanel::bottom("status").show(ctx, |ui| {
            match &self.status {
                Some(status) => {
                    let color = if status.ok {
                        egui::Color32::from_rgb(90, 170, 90)
                    } else {
                        egui::Color32::from_rgb(210, 100, 100)
                    };
                    ui.label(egui::RichText::new(&status.text).color(color));
                }
                None => {
                    ui.label(
                        egui::RichText::new(
                            "Nothing is uploaded anywhere. There is no account, no telemetry, \
                             no network code in this window.",
                        )
                        .weak(),
                    )
                    .on_hover_text(
                        "`ksv-gui` links no HTTP client. The console binary can reach the network \
                         only in `self-update`, which verifies a signature before it installs \
                         anything.",
                    );
                }
            }
            ui.add_space(4.0);
        });

        egui::CentralPanel::default().show(ctx, |ui| {
            egui::ScrollArea::vertical().show(ui, |ui| {
                if self.locked {
                    self.ui_locked(ui);
                    return;
                }
                match self.tab {
                    Tab::Text => self.ui_text_tab(ui),
                    Tab::Files => self.ui_files_tab(ui),
                }
            });
        });
    }
}

/// What is on disk, as far as opening it goes.
///
/// Reading never trusts the format checkbox: a person who seals KSV1 today and
/// opens it tomorrow with "KSV2" ticked must still get their file back. The
/// first eight bytes of a plain container say which format it is; an armoured
/// block has to be un-armoured first, and armour only ever produces the
/// in-memory case anyway.
enum Shape {
    /// A plain KSV2 container: opened stripe by stripe, constant memory.
    StreamV2,
    /// An armoured KSV2 block: text, therefore held whole.
    InMemoryV2,
    /// KSV1, plain or armoured. That format predates streaming.
    InMemoryV1,
}

fn shape_of(path: &Path) -> Result<Shape, String> {
    let mut file = fs::File::open(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let mut head = [0u8; 64];
    let n = file
        .read(&mut head)
        .map_err(|e| format!("read {}: {e}", path.display()))?;
    let head = &head[..n];

    if armor::is_armored(head) {
        // Armoured blocks are text and small by construction; un-armouring to
        // look at eight bytes costs one read of a file we would read anyway.
        let raw = read_file_capped(path, MAX_IN_MEMORY)?;
        let bytes = maybe_dearmor(raw)?;
        return Ok(if bytes.starts_with(&marker::FP) {
            Shape::InMemoryV2
        } else {
            Shape::InMemoryV1
        });
    }
    Ok(if head.get(..8) == Some(&marker::FP[..]) {
        Shape::StreamV2
    } else {
        Shape::InMemoryV1
    })
}

/// Open a container of either format, in memory. The first eight bytes say
/// which one it is, so the user never has to know.
fn open_in_memory(bytes: &[u8], password: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
    let plain = if bytes.starts_with(&marker::FP) {
        v2c::open_bytes(bytes, password).map_err(|e| e.to_string())?
    } else {
        open_ksv1(bytes, password).map_err(|e| e.to_string())?
    };
    Ok(Zeroizing::new(plain))
}

/// The console writes plain containers, this window's text tab writes armoured
/// ones; accepting both means the two can be mixed freely.
fn maybe_dearmor(raw: Vec<u8>) -> Result<Vec<u8>, String> {
    if armor::is_armored(&raw) {
        armor::dearmor(&raw).map_err(|e| e.to_string())
    } else {
        Ok(raw)
    }
}

fn file_name(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| path.display().to_string())
}

/// Exercise the paths the buttons use, with no display attached.
///
/// CI runs this on Windows, macOS and Linux, which is the only place the window
/// is compiled at all — so this is also the only place the code below `main` is
/// executed on those systems.
fn selftest() -> Result<String, String> {
    let message: &[u8] = b"keelspar selftest \xe2\x9c\x93 binary-safe: \0\x01\x02 \xf0\x9f\x94\x90";
    let password = Zeroizing::new(b"selftest-harbour-lantern".to_vec());

    // 1. The policy is wired the way the window expects.
    if policy::refusal("short").is_none() {
        return Err("the policy accepted a five-character password".into());
    }
    if policy::refusal("selftest-harbour-lantern").is_some() {
        return Err("the policy refused the selftest password".into());
    }

    // 2. KSV2 seals and opens in memory. The fast KDF is deliberate: the point
    //    of the selftest is that the paths work, and 256 MiB of Argon2id three
    //    times over on every CI run buys no information about that.
    let opts = v2c::SealOpts {
        k: 4,
        parity: 2,
        chunk_log2: v2::CHUNK_DEFAULT_LOG2,
        kdf: Kdf::fast(),
    };
    let container = v2c::seal_bytes(message, &password, &opts).map_err(|e| e.to_string())?;
    let back = v2c::open_bytes(&container, &password).map_err(|e| e.to_string())?;
    if back != message {
        return Err("KSV2 round trip changed the message".into());
    }
    if v2c::open_bytes(&container, b"not-the-password").is_ok() {
        return Err("a wrong password opened a KSV2 container".into());
    }

    // 3. Armour, and the format sniffing the window relies on.
    let block = armor::armor(&container);
    let dearmoured = maybe_dearmor(block.as_bytes().to_vec())?;
    if dearmoured != container {
        return Err("armour round trip changed the container".into());
    }
    if !dearmoured.starts_with(&marker::FP) {
        return Err("a KSV2 container was not recognised as KSV2".into());
    }

    // 4. KSV1 still opens: the window reads both formats for as long as the
    //    console writes both.
    let legacy = seal_ksv1(
        message,
        &password,
        &SealOptions {
            k: 4,
            parity: 2,
            kdf: Kdf::fast(),
        },
    )
    .map_err(|e| e.to_string())?;
    if open_ksv1(&legacy, &password).map_err(|e| e.to_string())? != message {
        return Err("KSV1 round trip changed the message".into());
    }

    // 5. The atomic write leaves a file, and no temporary file behind it.
    let out = std::env::temp_dir().join(format!("ksv-gui-selftest-{}", std::process::id()));
    output::write_atomic(&out, true, true, |file| {
        use std::io::Write;
        file.write_all(b"keelspar").map_err(|e| e.to_string())
    })?;
    let written = fs::read(&out).map_err(|e| e.to_string())?;
    let _ = fs::remove_file(&out);
    if written != b"keelspar" {
        return Err("the atomic write did not produce the expected bytes".into());
    }

    // 6. Output naming, the one piece of window logic that is not the library.
    if derived_output(Path::new("report.txt"), true) != Path::new("report.txt.ksv") {
        return Err("bad output name for a seal".into());
    }

    Ok(format!(
        "{} bytes in, {} byte KSV2 container, armour round trip, wrong password refused, \
         KSV1 still opens, atomic write ok",
        message.len(),
        container.len()
    ))
}
