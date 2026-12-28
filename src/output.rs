// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Keelspar

//! Where a result should go when the user did not say.
//!
//! The console requires `-o` on every command that writes: an explicit path is
//! the safest default for something that can overwrite your data. The window
//! cannot ask for a path before it knows what the operation is, so it derives
//! one — and the derivation is the same rule for both entry points, tested
//! here rather than in the UI thread.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

/// The suffix added to a sealed file and stripped when opening one.
pub const SUFFIX: &str = ".ksv";

/// A sensible output path for `input`: `report.txt` becomes `report.txt.ksv`
/// when sealing, and `report.txt.ksv` becomes `report.txt` when opening.
///
/// Opening a file that does not end in `.ksv` gets `.out` rather than the same
/// name, because writing the plaintext over the container would destroy the
/// only copy of the ciphertext. A name that would end up empty (a file called
/// exactly `.ksv`) falls back to `output`.
pub fn derived_output(input: &Path, sealing: bool) -> PathBuf {
    let name = input
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| "output".into());

    if sealing {
        return input.with_file_name(format!("{name}{SUFFIX}"));
    }
    match name.strip_suffix(SUFFIX) {
        // A real stem: report.txt.ksv -> report.txt
        Some(stem) if !stem.is_empty() => input.with_file_name(stem),
        // The file is called exactly ".ksv"; there is no name to restore.
        Some(_) => input.with_file_name("output"),
        // No suffix at all: never write the plaintext over the container.
        None => input.with_file_name(format!("{name}.out")),
    }
}

/// Read a whole file, but never more than `max` bytes.
///
/// Asking the metadata for a length and then reading is a race: the file can
/// grow in between and the process allocates whatever it grew to. A capped
/// reader has no such window — it reads at most `max + 1` bytes and treats the
/// extra byte as "too big".
pub fn read_file_capped(path: &Path, max: u64) -> Result<Vec<u8>, String> {
    let file = fs::File::open(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("read {}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }

    // Start small and let the buffer grow: pre-allocating a gigabyte for a file
    // that turns out to be empty is the kind of optimisation that costs memory.
    let mut buf = Vec::with_capacity(meta.len().min(max).min(1 << 20) as usize);
    file.take(max + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("read {}: {e}", path.display()))?;

    if buf.len() as u64 > max {
        return Err(format!(
            "{} is larger than {} MB, which is more than this window holds in memory — \
             use `ksv seal` / `ksv open` from the console for it",
            path.display(),
            max / (1024 * 1024)
        ));
    }
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> PathBuf {
        PathBuf::from(s)
    }

    /// A uniquely named file in the system temp directory.
    fn temp_file(tag: &str, data: &[u8]) -> PathBuf {
        use std::sync::atomic::{AtomicU32, Ordering};
        static N: AtomicU32 = AtomicU32::new(0);
        let path = std::env::temp_dir().join(format!(
            "ksv-output-test-{tag}-{}-{}.bin",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        fs::write(&path, data).unwrap();
        path
    }

    #[test]
    fn sealing_appends_the_suffix() {
        assert_eq!(derived_output(&p("report.txt"), true), p("report.txt.ksv"));
        assert_eq!(derived_output(&p("a/b/c.tar"), true), p("a/b/c.tar.ksv"));
    }

    #[test]
    fn opening_strips_the_suffix() {
        assert_eq!(derived_output(&p("report.txt.ksv"), false), p("report.txt"));
        assert_eq!(
            derived_output(&p("/home/user/docs.tar.ksv"), false),
            p("/home/user/docs.tar")
        );
    }

    #[test]
    fn opening_a_file_without_the_suffix_never_overwrites_it() {
        assert_eq!(
            derived_output(&p("archive.bin"), false),
            p("archive.bin.out")
        );
    }

    #[test]
    fn a_name_that_would_be_empty_falls_back() {
        assert_eq!(derived_output(&p(".ksv"), false), p("output"));
    }

    #[test]
    fn a_small_file_is_read_whole() {
        let path = temp_file("small", b"hello keelspar");
        assert_eq!(read_file_capped(&path, 1024).unwrap(), b"hello keelspar");
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn a_file_over_the_cap_is_refused_not_truncated() {
        let path = temp_file("big", &[7u8; 64]);
        let err = read_file_capped(&path, 16).unwrap_err();
        assert!(err.contains("larger than"), "unexpected message: {err}");
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn a_file_exactly_at_the_cap_is_allowed() {
        let path = temp_file("exact", &[1u8; 16]);
        assert_eq!(read_file_capped(&path, 16).unwrap().len(), 16);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn a_directory_is_refused() {
        let dir = std::env::temp_dir();
        assert!(read_file_capped(&dir, 1024).is_err());
    }

    #[test]
    fn directories_are_kept() {
        assert_eq!(
            derived_output(&p("backups/2026/photo.raw"), true),
            p("backups/2026/photo.raw.ksv")
        );
    }
}
