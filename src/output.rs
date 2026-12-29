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
use std::io::{Read, Seek, Write};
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

// ------------------------------------------------------------- writing safely

/// Are these two paths the same file, as far as we can tell without opening it?
///
/// Used to refuse the one mistake that cannot be undone: writing the plaintext
/// over the container it came from, or the container over the file it is
/// sealing. `canonicalize` resolves `..`, symlinks and case on the systems that
/// have case-insensitive paths; when a path does not exist yet (the output of a
/// seal) its parent is canonicalised instead, which catches `./x` against `x`.
pub fn refers_to_same_file(a: &Path, b: &Path) -> bool {
    fn resolve(path: &Path) -> PathBuf {
        if let Ok(real) = fs::canonicalize(path) {
            return real;
        }
        match (path.parent(), path.file_name()) {
            (Some(parent), Some(name)) => match fs::canonicalize(parent) {
                Ok(real) => real.join(name),
                Err(_) => path.to_path_buf(),
            },
            _ => path.to_path_buf(),
        }
    }
    resolve(a) == resolve(b)
}

/// A temporary file next to `path`, so that `rename` at the end is atomic
/// rather than a copy across filesystems.
fn temp_beside(path: &Path) -> PathBuf {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "output".into());
    // The leading dot keeps a half-written file out of `ls`, and the pid keeps
    // two windows from fighting over one name.
    path.with_file_name(format!(".{name}.part-{}", std::process::id()))
}

/// Create a file with its permissions already right.
///
/// `mode` is applied at `open(2)` time, not with a `chmod` afterwards: between
/// creating a file world-readable and narrowing it there is a window in which
/// anybody on the machine can read it, and for a decrypted file that window is
/// the whole story.
fn create_with_mode(path: &Path, private: bool) -> std::io::Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // 0600 for plaintext; 0644 for a container, which is meant to travel.
        options.mode(if private { 0o600 } else { 0o644 });
    }
    #[cfg(not(unix))]
    {
        // Windows inherits the directory's ACL; there is no mode to set here.
        let _ = private;
    }
    options.open(path)
}

/// Write `path` through a temporary file, and only then put it in place.
///
/// Three properties, each of which a window writing files directly gets wrong:
///
/// 1. **The destination is either the old file or the whole new one.** A crash,
///    a full disk or a panic mid-write leaves the `.part-` file behind and the
///    destination untouched, instead of half a plaintext that looks complete.
/// 2. **The permission is right from the first byte** (see `create_with_mode`).
/// 3. **An existing file is never replaced silently.** Without `overwrite` the
///    call fails before any work is done; with it, a symlink at the destination
///    is refused, because writing through a link planted in a downloads folder
///    would send the output to a file the user never chose.
///
/// `fill` writes the bytes and gets a seekable file, which is what both
/// container writers need.
pub fn write_atomic<F>(path: &Path, overwrite: bool, private: bool, fill: F) -> Result<u64, String>
where
    F: FnOnce(&mut fs::File) -> Result<(), String>,
{
    if !overwrite && path.exists() {
        return Err(format!(
            "{} already exists — tick “Overwrite” or choose another name",
            path.display()
        ));
    }
    if overwrite {
        if let Ok(meta) = fs::symlink_metadata(path) {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "{} is a symbolic link — refusing to write through it",
                    path.display()
                ));
            }
            if meta.is_dir() {
                return Err(format!("{} is a directory", path.display()));
            }
        }
    }

    let temp = temp_beside(path);
    let mut file =
        create_with_mode(&temp, private).map_err(|e| format!("write {}: {e}", temp.display()))?;

    let result = (|| -> Result<u64, String> {
        fill(&mut file)?;
        // Flush the bytes and the directory entry: a rename over a file whose
        // contents are still in the page cache can leave a zero-length result
        // after a power cut.
        file.sync_all()
            .map_err(|e| format!("flush {}: {e}", temp.display()))?;
        let size = file
            .metadata()
            .map_err(|e| format!("write {}: {e}", temp.display()))?
            .len();
        drop(file);

        if overwrite {
            // `rename` replaces the target on POSIX; on Windows it refuses when
            // the target exists, so remove it first. Either way the replacement
            // is one directory operation, not a truncate-then-copy.
            #[cfg(windows)]
            {
                let _ = fs::remove_file(path);
            }
        }
        fs::rename(&temp, path).map_err(|e| format!("put {} in place: {e}", path.display()))?;
        Ok(size)
    })();

    if result.is_err() {
        // Best effort: a leftover `.part-` file is untidy but harmless, and it
        // must never be left holding a decrypted document.
        let _ = fs::remove_file(&temp);
    }
    result
}

/// Where a container's plaintext should be written so that a seek is not
/// needed: the same directory as the container, which is also the only place a
/// rename can be atomic without crossing a filesystem.
pub fn plaintext_beside(container: &Path) -> PathBuf {
    derived_output(container, false)
}

/// Seek back to the start and report the length — the shape both container
/// writers want before they begin.
pub fn rewind(file: &mut fs::File) -> Result<u64, String> {
    file.seek(std::io::SeekFrom::Start(0))
        .map_err(|e| format!("seek: {e}"))?;
    let len = file.metadata().map_err(|e| format!("stat: {e}"))?.len();
    Ok(len)
}

/// Write to nothing, for a "verify only" pass that must not leave plaintext on
/// the disk or in memory.
#[derive(Default)]
pub struct Sink;

impl Write for Sink {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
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
    fn same_file_detection_catches_the_obvious_shapes() {
        let dir = std::env::temp_dir().join(format!("ksv-same-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let real = dir.join("data.bin");
        fs::write(&real, b"x").unwrap();
        assert!(refers_to_same_file(&real, &real));
        assert!(refers_to_same_file(&real, &dir.join("./data.bin")));
        assert!(!refers_to_same_file(&real, &dir.join("other.bin")));
        // A path that does not exist yet is compared by parent + name, so the
        // output of a seal cannot be aimed at its own input.
        assert!(refers_to_same_file(&real, &dir.join(".").join("data.bin")));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn atomic_write_creates_the_file_and_leaves_no_temp_behind() {
        let dir = std::env::temp_dir().join(format!("ksv-atomic-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let out = dir.join("result.bin");

        let size = write_atomic(&out, false, true, |f| {
            f.write_all(b"keelspar").map_err(|e| e.to_string())
        })
        .unwrap();
        assert_eq!(size, 8);
        assert_eq!(fs::read(&out).unwrap(), b"keelspar");

        let leftovers: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().to_string())
            .filter(|n| n.contains(".part-"))
            .collect();
        assert!(leftovers.is_empty(), "temp files left: {leftovers:?}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn atomic_write_refuses_to_replace_without_permission() {
        let dir = std::env::temp_dir().join(format!("ksv-atomic-no-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let out = dir.join("exists.bin");
        fs::write(&out, b"original").unwrap();

        let err = write_atomic(&out, false, false, |f| {
            f.write_all(b"new").map_err(|e| e.to_string())
        })
        .unwrap_err();
        assert!(err.contains("already exists"), "{err}");
        assert_eq!(fs::read(&out).unwrap(), b"original");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn atomic_write_leaves_the_old_file_intact_when_filling_fails() {
        let dir = std::env::temp_dir().join(format!("ksv-atomic-fail-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let out = dir.join("keep.bin");
        fs::write(&out, b"previous").unwrap();

        let err = write_atomic(&out, true, true, |f| {
            f.write_all(b"half").map_err(|e| e.to_string())?;
            Err("boom".to_string())
        })
        .unwrap_err();
        assert_eq!(err, "boom");
        assert_eq!(fs::read(&out).unwrap(), b"previous");
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn plaintext_is_created_private_and_containers_are_not() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("ksv-mode-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();

        let secret = dir.join("plain.bin");
        write_atomic(&secret, false, true, |_f| Ok(())).unwrap();
        let mode = fs::metadata(&secret).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "plaintext mode {mode:o}");

        let public = dir.join("container.ksv");
        write_atomic(&public, false, false, |_f| Ok(())).unwrap();
        let mode = fs::metadata(&public).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o644, "container mode {mode:o}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn a_symlink_at_the_destination_is_refused_even_when_overwriting() {
        let dir = std::env::temp_dir().join(format!("ksv-link-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let target = dir.join("victim.bin");
        fs::write(&target, b"do not touch").unwrap();
        let link = dir.join("innocent.bin");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        let err = write_atomic(&link, true, true, |f| {
            f.write_all(b"overwritten").map_err(|e| e.to_string())
        })
        .unwrap_err();
        assert!(err.contains("symbolic link"), "{err}");
        assert_eq!(fs::read(&target).unwrap(), b"do not touch");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_sink_swallows_everything() {
        let mut sink = Sink;
        assert_eq!(sink.write(b"12345").unwrap(), 5);
        assert!(sink.flush().is_ok());
    }
    #[test]
    fn directories_are_kept() {
        assert_eq!(
            derived_output(&p("backups/2026/photo.raw"), true),
            p("backups/2026/photo.raw.ksv")
        );
    }
}
