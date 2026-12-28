// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Keelspar

//! Keelspar Vault — the desktop window.
//!
//! A thin shell over the library. Every byte encrypted here goes through
//! [`ksv::vault::seal`] and [`ksv::vault::open`], the same functions the
//! console binary calls, so the window cannot drift away from the format, the
//! KDF parameters or the error handling. There is one implementation of the
//! container in this repository and this file is not a second one.
//!
//! What this file does own: which file goes where, which button is enabled,
//! and what the user is told. That is why the output-naming rule lives in
//! `ksv::output` with its own tests instead of here — logic that cannot be
//! tested without a display tends not to be tested at all.

#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

use std::fs;
use std::path::{Path, PathBuf};

use eframe::egui;
use ksv::output::{derived_output, read_file_capped};
use ksv::{armor, inspect, open, seal, Kdf, SealOptions};
use zeroize::Zeroizing;

const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The window reads a whole file into memory, on purpose and for now. Refusing
/// a bigger file is better than a machine that swaps to a halt — or an
/// allocation that gets the process killed halfway through.
const MAX_FILE: u64 = 1024 * 1024 * 1024;

/// Below this length a password is worth a warning, not a refusal: the choice
/// belongs to the user, but it should be an informed one.
const SHORT_PASSWORD: usize = 10;

fn main() -> eframe::Result<()> {
    // `--selftest` runs the window's own non-UI path — seal, armour, dearmour,
    // open — without opening a window. CI runs it on every OS, so a green build
    // means the binary links, starts and round-trips, not only that the UI
    // crates compiled.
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
            .with_inner_size([760.0, 620.0])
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

struct App {
    tab: Tab,

    // The password lives only here: not on disk, not in a keychain, not in a
    // settings file. `Zeroizing` wipes it when the window closes.
    password: Zeroizing<String>,
    confirm: Zeroizing<String>,
    reveal: bool,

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
            password: Zeroizing::new(String::new()),
            confirm: Zeroizing::new(String::new()),
            reveal: false,
            plain: Zeroizing::new(String::new()),
            armored: String::new(),
            in_path: String::new(),
            out_path: String::new(),
            overwrite: false,
            k: 8,
            parity: 3,
            fast_kdf: false,
            status: None,
        }
    }

    fn options(&self) -> SealOptions {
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

    /// The password, with the checks a one-shot window can do cheaply.
    ///
    /// Encrypting asks for the password twice: a mistyped passphrase on seal is
    /// unrecoverable, while a mistyped one on open merely fails.
    fn password_bytes(&self, must_confirm: bool) -> Result<Zeroizing<Vec<u8>>, String> {
        if self.password.is_empty() {
            return Err("Enter a password first.".into());
        }
        if must_confirm && *self.password != *self.confirm {
            return Err("The two passwords do not match. Nothing was encrypted.".into());
        }
        Ok(Zeroizing::new(self.password.as_bytes().to_vec()))
    }

    /// A warning shown after a successful seal, never a refusal.
    fn weak_password_note(&self) -> &'static str {
        if self.password.chars().count() < SHORT_PASSWORD {
            " Note: that password is short — it is the only thing protecting the file."
        } else {
            ""
        }
    }

    // ---------------------------------------------------------------- text

    fn protect_text(&mut self) {
        self.status = Some(
            self.try_protect_text()
                .map_or_else(Status::bad, Status::good),
        );
    }

    fn try_protect_text(&mut self) -> Result<String, String> {
        if self.plain.is_empty() {
            return Err("Nothing to encrypt: the message is empty.".into());
        }
        let pw = self.password_bytes(true)?;
        let started = std::time::Instant::now();
        let container =
            seal(self.plain.as_bytes(), &pw, &self.options()).map_err(|e| e.to_string())?;
        let report = inspect(&container).map_err(|e| e.to_string())?;
        self.armored = armor::armor(&container);
        Ok(format!(
            "Encrypted. {} bytes of text became a {} byte container ({} data + {} parity shards) \
             in {} ms. The block below is safe to paste anywhere.{}",
            self.plain.len(),
            container.len(),
            report.k,
            report.parity(),
            started.elapsed().as_millis(),
            self.weak_password_note()
        ))
    }

    fn unprotect_text(&mut self) {
        self.status = Some(
            self.try_unprotect_text()
                .map_or_else(Status::bad, Status::good),
        );
    }

    fn try_unprotect_text(&mut self) -> Result<String, String> {
        if self.armored.trim().is_empty() {
            return Err("Paste an encrypted message first.".into());
        }
        let pw = self.password_bytes(false)?;
        let container = armor::dearmor(self.armored.as_bytes()).map_err(|e| e.to_string())?;
        let started = std::time::Instant::now();
        let plain = open(&container, &pw).map_err(|e| e.to_string())?;
        let text = String::from_utf8(plain).map_err(|_| {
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

    fn protect_file(&mut self) {
        self.status = Some(
            self.try_protect_file()
                .map_or_else(Status::bad, Status::good),
        );
    }

    fn try_protect_file(&mut self) -> Result<String, String> {
        if self.in_path.trim().is_empty() {
            return Err("Choose a file to encrypt.".into());
        }
        let input = PathBuf::from(self.in_path.trim());
        let out = self.output_path_for(&input, true);
        let pw = self.password_bytes(true)?;
        let data = read_file_capped(&input, MAX_FILE)?;
        let started = std::time::Instant::now();
        let container = seal(&data, &pw, &self.options()).map_err(|e| e.to_string())?;
        let report = inspect(&container).map_err(|e| e.to_string())?;
        write_new(&out, &container, self.overwrite)?;
        Ok(format!(
            "Encrypted {} ({} bytes) -> {} ({} bytes: {} data + {} parity shards, any {} can be \
             lost) in {} ms.{}",
            file_name(&input),
            data.len(),
            file_name(&out),
            container.len(),
            report.k,
            report.parity(),
            report.parity(),
            started.elapsed().as_millis(),
            self.weak_password_note()
        ))
    }

    fn unprotect_file(&mut self) {
        self.status = Some(
            self.try_unprotect_file()
                .map_or_else(Status::bad, Status::good),
        );
    }

    /// Decrypts in memory and throws the plaintext away: nothing is written.
    fn verify_file(&mut self) {
        self.status = Some(match self.try_verify_file() {
            Ok(note) => Status::good(note),
            Err(e) => Status::bad(e),
        });
    }

    fn try_verify_file(&mut self) -> Result<String, String> {
        if self.in_path.trim().is_empty() {
            return Err("Choose a .ksv file to check.".into());
        }
        let input = PathBuf::from(self.in_path.trim());
        let raw = read_file_capped(&input, MAX_FILE)?;
        let container = if armor::is_armored(&raw) {
            armor::dearmor(&raw).map_err(|e| e.to_string())?
        } else {
            raw
        };
        let report = inspect(&container).map_err(|e| e.to_string())?;
        let pw = self.password_bytes(false)?;
        let started = std::time::Instant::now();
        let data = open(&container, &pw).map_err(|e| e.to_string())?;
        let size = data.len();
        drop(data); // the plaintext is not needed and is wiped by its own drop
        Ok(format!(
            "{} is intact: {} bytes inside, {}/{} shards present, password correct. Nothing was \
             written. ({} ms)",
            file_name(&input),
            size,
            report.present.len(),
            report.n,
            started.elapsed().as_millis()
        ))
    }

    fn try_unprotect_file(&mut self) -> Result<String, String> {
        if self.in_path.trim().is_empty() {
            return Err("Choose a .ksv file to open.".into());
        }
        let input = PathBuf::from(self.in_path.trim());
        let raw = read_file_capped(&input, MAX_FILE)?;
        // The console writes plain containers, this window's text tab writes
        // armoured ones; accepting both means the two can be mixed freely.
        let container = if armor::is_armored(&raw) {
            armor::dearmor(&raw).map_err(|e| e.to_string())?
        } else {
            raw
        };
        let out = self.output_path_for(&input, false);
        let pw = self.password_bytes(false)?;
        let started = std::time::Instant::now();
        let data = open(&container, &pw).map_err(|e| e.to_string())?;
        write_new(&out, &data, self.overwrite)?;
        Ok(format!(
            "Decrypted {} -> {} ({} bytes) in {} ms.",
            file_name(&input),
            file_name(&out),
            data.len(),
            started.elapsed().as_millis()
        ))
    }

    /// The user's own path if they typed one, otherwise the derived name.
    /// Deliberately does not write the result back into `out_path`: doing that
    /// would silently send the next file to the previous file's destination.
    fn output_path_for(&self, input: &Path, sealing: bool) -> PathBuf {
        let typed = self.out_path.trim();
        if typed.is_empty() {
            derived_output(input, sealing)
        } else {
            PathBuf::from(typed)
        }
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

    fn generate_passphrase(&mut self) {
        // 24 random bytes from the OS, hexadecimal: 96 bits of entropy, easy to
        // read aloud to yourself while you write it down.
        let bytes: [u8; 24] = rand::random();
        let pass: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        self.password = Zeroizing::new(pass.clone());
        self.confirm = Zeroizing::new(pass);
        self.reveal = true;
        self.status = Some(Status::good(
            "Generated a 48-character password. It is shown above: write it down before you \
             encrypt, it cannot be recovered.",
        ));
    }

    // ------------------------------------------------------------------ ui

    fn ui_password(&mut self, ui: &mut egui::Ui, confirm: bool) {
        ui.horizontal(|ui| {
            ui.label("Password");
            ui.add(
                egui::TextEdit::singleline(&mut *self.password)
                    .password(!self.reveal)
                    .desired_width(300.0),
            );
            ui.checkbox(&mut self.reveal, "show");
        });
        if confirm {
            ui.horizontal(|ui| {
                ui.label("Repeat   ");
                ui.add(
                    egui::TextEdit::singleline(&mut *self.confirm)
                        .password(!self.reveal)
                        .desired_width(300.0),
                );
            });
        }
        ui.horizontal(|ui| {
            if ui.button("Generate a strong one").clicked() {
                self.generate_passphrase();
            }
            if ui.button("Clear").clicked() {
                self.password = Zeroizing::new(String::new());
                self.confirm = Zeroizing::new(String::new());
            }
        });
    }

    fn ui_geometry(&mut self, ui: &mut egui::Ui) {
        egui::CollapsingHeader::new("Shard geometry")
            .default_open(false)
            .show(ui, |ui| {
                ui.add(egui::Slider::new(&mut self.k, 2..=32).text("data shards (k)"));
                ui.add(egui::Slider::new(&mut self.parity, 1..=16).text("parity shards"));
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
                );
            });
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
            if ui.button("Encrypt message").clicked() {
                self.protect_text();
            }
            if ui.button("Decrypt message").clicked() {
                self.unprotect_text();
            }
            if ui.button("Clear both").clicked() {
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
        );
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            ui.label("Encrypted message");
            if ui.small_button("copy").clicked() {
                ui.ctx().copy_text(self.armored.clone());
            }
            if ui.small_button("paste").clicked() {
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
                            "Nothing to paste: the clipboard looks empty (try Ctrl+V in the box)."
                                .into(),
                        ))
                    }
                }
            }
            if ui.small_button("clear").clicked() {
                self.armored.clear();
            }
        });
        egui::ScrollArea::vertical()
            .max_height(200.0)
            .show(ui, |ui| {
                ui.add(
                    egui::TextEdit::multiline(&mut self.armored)
                        .desired_rows(8)
                        .desired_width(f32::INFINITY)
                        .font(egui::TextStyle::Monospace),
                );
            });
        self.ui_geometry(ui);
    }

    fn ui_files_tab(&mut self, ui: &mut egui::Ui) {
        ui.label(
            "Any file: documents, photos, a tar of a folder. Drag it onto this window or paste \
             the path. The whole file is read into memory, so this is for files up to 1 GB.",
        );
        ui.add_space(6.0);

        ui.horizontal(|ui| {
            ui.label("File     ");
            ui.add(
                egui::TextEdit::singleline(&mut self.in_path)
                    .desired_width(420.0)
                    .hint_text("path to a file"),
            );
            // The file picker exists only where it costs nothing: the Windows
            // and macOS backends are thin FFI. On Linux it would drag in the
            // portal/D-Bus stack, and drag-and-drop already covers the case.
            #[cfg(any(windows, target_os = "macos"))]
            if ui.button("Browse…").clicked() {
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
            );
            #[cfg(any(windows, target_os = "macos"))]
            if ui.button("Browse…").clicked() {
                if let Some(path) = rfd::FileDialog::new().save_file() {
                    self.out_path = path.display().to_string();
                }
            }
        });
        ui.checkbox(
            &mut self.overwrite,
            "Overwrite the output if it already exists",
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
            if ui.button("Encrypt file").clicked() {
                self.protect_file();
            }
            if ui.button("Decrypt file").clicked() {
                self.unprotect_file();
            }
            // "Is this backup still good?" is the question a recovery tool is
            // asked most, and answering it must not leave plaintext on the disk.
            if ui.button("Verify only").clicked() {
                self.verify_file();
            }
        });
        self.ui_geometry(ui);
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.take_dropped_files(ctx);

        egui::TopBottomPanel::top("header").show(ctx, |ui| {
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.heading("Keelspar Vault");
                ui.label(egui::RichText::new(VERSION).weak());
                ui.separator();
                ui.selectable_value(&mut self.tab, Tab::Text, "Text");
                ui.selectable_value(&mut self.tab, Tab::Files, "Files");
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
                    );
                }
            }
            ui.add_space(4.0);
        });

        egui::CentralPanel::default().show(ctx, |ui| {
            egui::ScrollArea::vertical().show(ui, |ui| match self.tab {
                Tab::Text => self.ui_text_tab(ui),
                Tab::Files => self.ui_files_tab(ui),
            });
        });
    }
}

fn file_name(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| path.display().to_string())
}

/// Exercise the paths the buttons use, with no display attached.
fn selftest() -> Result<String, String> {
    let message = b"keelspar selftest \xe2\x9c\x93 binary-safe: \0\x01\x02 \xf0\x9f\x94\x90";
    let password = Zeroizing::new(b"selftest-password".to_vec());
    let options = SealOptions {
        k: 4,
        parity: 2,
        kdf: Kdf::fast(),
    };

    let container = seal(message, &password, &options).map_err(|e| e.to_string())?;
    let report = inspect(&container).map_err(|e| e.to_string())?;
    if report.n != 6 || report.k != 4 {
        return Err(format!(
            "unexpected geometry: {} + {}",
            report.k,
            report.parity()
        ));
    }

    let block = armor::armor(&container);
    let back = armor::dearmor(block.as_bytes()).map_err(|e| e.to_string())?;
    let plain = open(&back, &password).map_err(|e| e.to_string())?;
    if plain != message {
        return Err("round trip changed the message".into());
    }

    // The wrong password must not decrypt, and must not panic either.
    let wrong = Zeroizing::new(b"not-the-password".to_vec());
    if open(&back, &wrong).is_ok() {
        return Err("a wrong password opened the container".into());
    }

    // Output naming, the only piece of window logic that is not the library.
    let sealed = derived_output(Path::new("report.txt"), true);
    if sealed != Path::new("report.txt.ksv") {
        return Err(format!("bad output name: {}", sealed.display()));
    }

    Ok(format!(
        "{} bytes in, {} byte container, armour round trip, wrong password refused",
        message.len(),
        container.len()
    ))
}

/// Write a file that must not silently replace another one.
fn write_new(path: &Path, data: &[u8], overwrite: bool) -> Result<(), String> {
    // Overwriting is the one operation that can destroy data the user still
    // wants, so it gets one extra check: never write *through* a symlink. A
    // link planted in a downloads folder would otherwise point this write at
    // some other file entirely.
    if overwrite {
        if let Ok(meta) = fs::symlink_metadata(path) {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "{} is a symbolic link — refusing to write through it",
                    path.display()
                ));
            }
        }
    }

    let mut options = fs::OpenOptions::new();
    options
        .write(true)
        .create(true)
        .create_new(!overwrite)
        .truncate(overwrite);
    let mut file = options.open(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            format!(
                "{} already exists — tick “Overwrite” or choose another name",
                path.display()
            )
        } else {
            format!("write {}: {e}", path.display())
        }
    })?;
    use std::io::Write;
    file.write_all(data)
        .and_then(|()| file.sync_all())
        .map_err(|e| format!("write {}: {e}", path.display()))
}
