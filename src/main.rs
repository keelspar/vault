// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Keelspar

use std::fs;
use std::io::{Cursor, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::process::ExitCode;

use ksv::banner;
use ksv::progress::Progress;
use ksv::v2;
use ksv::{
    armor, inspect, open, open_with, repair, seal, seal_with, shred, Error, Kdf, Report,
    SealOptions,
};
use zeroize::Zeroizing;

const USAGE: &str = "\
Keelspar Vault — self-healing encrypted container (KSV1)

USAGE:
  ksv seal <input> -o <out.ksv> [password] [--k 8] [--parity 2] [--fast-kdf] [--armor]
           [--ksv2 [--chunk 65536] [--to <pub>]…]  # KSV2: HKDF subkeys, STREAM, PQ recipients
  ksv open <in.ksv> (-o <output> | --stdout) [password | --key <file>]
  ksv keygen [-o <ksv.key>]                # X-Wing key pair (X25519 + ML-KEM-768)
  ksv pubkey <ksv.key>                     # print the public half again
  ksv armor <in.ksv> [-o <out.asc>]        # container -> paste-safe text
  ksv dearmor <in.asc> [-o <out.ksv>]      # paste-safe text -> container
  ksv verify <in.ksv> [password] [--quiet] [--json]
  ksv scrub <file-or-dir>… [--recursive] [--key <f> | --password-file <f>]
                           [--repair-dir <d>] [--json] [--quiet]   # nightly health check
  ksv inspect <in.ksv> [--json] [--quiet]
  ksv repair <in.ksv> -o <out.ksv>
  ksv shred <in.ksv> -o <damaged.ksv> --count 2 [--seed 7]
  ksv passwd <in.ksv> [-o <out.ksv>] -p <old> --new-password <new>
  ksv self-update [--check] [--yes] [--to <tag>]
  ksv completion <bash|zsh|fish|powershell>
  ksv export-icon <icon.png>
  ksv --selftest
  ksv --version
  ksv --help

PASSWORD (seal, open and passwd, one of):
  -p, --password <pass>   password on the command line (visible in history)
  -p -                    read the password from stdin
      --password-file <f> read the password from the first line of a file

NEW PASSWORD (passwd only, one of):
      --new-password <p>  the replacement password, or - for stdin
      --new-password-file <f>
                          read the replacement from the first line of a file

OPTIONS:
  -o, --out <path>   output file
      --k <n>        data shards            (default 8)
      --parity <m>   parity shards          (default 2)
      --fast-kdf     cheap Argon2id params — demos and tests only
      --count <n>    shards to destroy (shred)
      --seed <n>     deterministic shred seed
      --force        overwrite the output file if it already exists
      --json         machine-readable output (inspect, seal, open, verify, passwd)
      --stdout       write the plaintext to stdout instead of a file (open)
      --quiet        no summary, only errors — for scripts (any command)
      --deep         read every shard payload instead of counting markers (inspect)
      --recursive    walk subdirectories (scrub)
      --key <file>   also run a real restore test with this recipient key (scrub)
      --password-file <f>
                     also run a real restore test with this password (scrub)
      --repair-dir <d>
                     write a healed copy of any damaged container into d (scrub)
      --progress     a progress line on stderr (on by default when stderr is a terminal)
      --dry-run      do the work, report what would be written, write nothing
      --check        self-update: only report the latest release
      --yes          self-update: install the verified binary
      --to <tag>     self-update: pin a release instead of taking the latest

NETWORK:
  Every command above works offline. `self-update` is the only one that does not,
  and it downloads through the system curl, verifies an Ed25519 signature over the
  release checksums with a key compiled into the binary, and installs nothing when
  the signature or the hash does not match.

EXIT CODES:
  0  success
  1  failure (I/O, corrupt container, file exists)
  2  bad usage (unknown option, missing argument)
  3  wrong password
  4  not enough shards — the data is lost
  5  (scrub) damage found, but every container still opens — repair while you can
";

/// A failure with the exit code the shell should see.
struct Fail {
    code: u8,
    msg: String,
}

impl Fail {
    fn usage(msg: impl Into<String>) -> Self {
        Self {
            code: 2,
            msg: msg.into(),
        }
    }
    fn io(msg: impl Into<String>) -> Self {
        Self {
            code: 1,
            msg: msg.into(),
        }
    }
}

impl From<Error> for Fail {
    fn from(e: Error) -> Self {
        let code = match e {
            Error::WrongPassword | Error::WrongKey(_) => 3,
            Error::NotEnoughShards { .. } | Error::DataLost => 4,
            _ => 1,
        };
        Self {
            code,
            msg: e.to_string(),
        }
    }
}

fn arg_val(args: &[String], short: &str, long: &str) -> Option<String> {
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a == short || a == long {
            return it.next().cloned();
        }
    }
    None
}

/// Every value of a repeatable flag, in order (`--to a --to b` and
/// `--to=a --to=b` both work).
fn all_vals(args: &[String], name: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if let Some(rest) = a.strip_prefix(&format!("{name}=")) {
            out.push(rest.to_string());
        } else if a == name && i + 1 < args.len() {
            out.push(args[i + 1].clone());
            i += 1;
        }
        i += 1;
    }
    out
}

fn flag(args: &[String], name: &str) -> bool {
    args.iter().any(|a| a == name)
}

/// Reject options nobody handles. A typo such as `--pariy 3` must not silently
/// fall back to the default geometry — in a tool that promises survivability a
/// silently weaker container is worse than an error.
fn check_opts(cmd: &str, rest: &[String], known: &[&str]) -> Result<(), Fail> {
    // A value can look like an option — `-o -draft.ksv`, `-p -secret` — so a
    // word after an option that takes a value is never mistaken for one.
    let mut skip_value = false;
    for a in rest {
        if skip_value {
            skip_value = false;
            continue;
        }
        if VALUE_FLAGS.contains(&a.as_str()) {
            skip_value = true;
            continue;
        }
        if a.len() > 1 && a.starts_with('-') && !known.contains(&a.as_str()) {
            return Err(Fail::usage(format!("{cmd}: unknown option {a}\n\n{USAGE}")));
        }
    }
    Ok(())
}

/// Options that consume the next word. One list for the whole CLI: what
/// `check_opts` skips and what `positional` skips must agree, or a path could
/// be read as an option in one place and as an operand in another.
const VALUE_FLAGS: &[&str] = &[
    "-o",
    "--out",
    "-p",
    "--password",
    "--password-file",
    "--k",
    "--parity",
    "--count",
    "--seed",
    "--to",
    "--chunk",
    "--key",
    "--new-password",
    "--new-password-file",
];

/// Refuse more than one operand: `ksv seal a.txt b.txt -o out.ksv` silently
/// sealing only the first file is the kind of surprise this tool cannot afford.
fn one_operand(cmd: &str, rest: &[String], value_flags: &[&str]) -> Result<String, Fail> {
    let mut names = Vec::new();
    let mut skip = false;
    for a in rest {
        if skip {
            skip = false;
            continue;
        }
        if VALUE_FLAGS.contains(&a.as_str()) || value_flags.contains(&a.as_str()) {
            skip = true;
            continue;
        }
        if a.len() > 1 && a.starts_with('-') {
            continue;
        }
        names.push(a.clone());
    }
    match names.len() {
        0 => Err(Fail::usage(format!("{cmd}: missing input path"))),
        1 => Ok(names.remove(0)),
        _ => Err(Fail::usage(format!(
            "{cmd}: expected one input path, got {} ({}); seal one file per run",
            names.len(),
            names.join(", ")
        ))),
    }
}

/// Password from `--password-file`, from stdin via `-p -`, or from `-p <value>`.
/// Never echoed, never trimmed except for the trailing newline.
/// Say something about a weak password, then do what the user asked.
///
/// A refusal here would be wrong: scripts pass generated values, and the console
/// is not the place to argue with somebody who has a reason. But a one-line
/// warning costs nothing and lands before the file exists, which is the only
/// moment it can still change the outcome. `--quiet` and `--json` silence it,
/// because both mean "I am not reading stderr".
fn warn_weak_password(pw: &str, rest: &[String]) {
    if flag(rest, "--quiet") || flag(rest, "--json") {
        return;
    }
    if let Some(reason) = ksv::policy::refusal(pw) {
        eprintln!("warning: {reason}");
        eprintln!(
            "         (sealing anyway — this is a warning, not a refusal; --quiet silences it)"
        );
    }
}

fn password(cmd: &str, rest: &[String]) -> Result<String, Fail> {
    // Two sources at once is a mistake, not a preference: silently taking one
    // of them means the user believes the other password was used.
    if flag(rest, "--password-file") && (flag(rest, "-p") || flag(rest, "--password")) {
        return Err(Fail::usage(format!(
            "{cmd}: give either -p or --password-file, not both"
        )));
    }
    if let Some(path) = arg_val(rest, "--password-file", "--password-file") {
        let raw = fs::read_to_string(&path)
            .map_err(|e| Fail::io(format!("read password file {path}: {e}")))?;
        let pw = raw.trim_end_matches(['\r', '\n']).to_string();
        if pw.is_empty() {
            return Err(Fail::usage(format!("{cmd}: password file {path} is empty")));
        }
        return Ok(pw);
    }
    match arg_val(rest, "-p", "--password") {
        Some(v) if v == "-" => {
            let mut s = String::new();
            std::io::stdin()
                .read_to_string(&mut s)
                .map_err(|e| Fail::io(format!("read password from stdin: {e}")))?;
            let pw = s.trim_end_matches(['\r', '\n']).to_string();
            if pw.is_empty() {
                return Err(Fail::usage(format!("{cmd}: empty password on stdin")));
            }
            Ok(pw)
        }
        // `-p ""` (an empty shell variable, a mistyped quote) is not a password
        // worth sealing against; the other two sources already refuse it.
        Some(v) if v.is_empty() => Err(Fail::usage(format!(
            "{cmd}: empty password — pass a real one, -p - for stdin, or --password-file <path>"
        ))),
        Some(v) => Ok(v),
        None => Err(Fail::usage(format!(
            "{cmd}: missing password — use -p <pass>, -p - for stdin, or --password-file <path>"
        ))),
    }
}

/// Refuse to destroy an existing file unless the caller asked for it.
/// A tool whose whole point is not losing data must not silently overwrite.
///
/// This is the cheap early check, before any expensive work such as Argon2id.
/// The write itself is still done with `create_new`, so a file that appears
/// between the check and the write (or a symlink swapped in) cannot be
/// clobbered either — the check alone would be a TOCTOU race.
fn ensure_writable(out: &str, rest: &[String]) -> Result<(), Fail> {
    // A directory is not a file that already exists: saying "pass --force" about
    // one sends the user to an option that cannot help.
    if Path::new(out).is_dir() {
        return Err(Fail::io(format!(
            "{out} is a directory — -o needs a file path"
        )));
    }
    // A character device or a FIFO is not a file that could be destroyed, so
    // `-o /dev/null` is not an overwrite. Only a regular file needs `--force`.
    let destroys_something = fs::metadata(out).map(|m| m.is_file()).unwrap_or(false);
    if destroys_something && !flag(rest, "--force") {
        return Err(Fail::io(format!(
            "{out} already exists — pass --force to overwrite"
        )));
    }
    Ok(())
}

/// True when `out` names the same file as `in`.
///
/// `ksv open note.ksv -o note.ksv --force` used to overwrite the container with
/// its own plaintext and exit 0: the one copy of the ciphertext gone, no warning.
/// `--force` is meant to replace an unrelated file, not to consume the input.
fn same_file(input: &str, out: &str) -> bool {
    let canon = |p: &str| fs::canonicalize(p).ok();
    if let (Some(a), Some(b)) = (canon(input), canon(out)) {
        if a == b {
            return true;
        }
    }
    // A hard link is the same file under two names; on Unix compare identity.
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let (Ok(a), Ok(b)) = (fs::metadata(input), fs::metadata(out)) {
            if a.dev() == b.dev() && a.ino() == b.ino() {
                return true;
            }
        }
    }
    false
}

fn refuse_in_place(cmd: &str, input: &str, out: &str) -> Result<(), Fail> {
    if same_file(input, out) {
        return Err(Fail::usage(format!(
            "{cmd}: -o {out} is the input file — write somewhere else, the input would be destroyed"
        )));
    }
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;

    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        write!(s, "{b:02x}").expect("writing to a String cannot fail");
    }
    s
}

/// An armoured file is text that carries a container; anything else is passed
/// through untouched, so the same `open` reads both forms.
fn maybe_dearmor(raw: &[u8], name: &str) -> Result<Vec<u8>, Fail> {
    if armor::is_armored(raw) {
        armor::dearmor(raw).map_err(|e| Fail::io(format!("{name}: {e}")))
    } else {
        Ok(raw.to_vec())
    }
}

/// Write a file so that a crash cannot leave half of it behind.
///
/// The bytes go to a sibling temporary file, are flushed, and only then renamed
/// over the target: `rename` within one directory is atomic, so the target is
/// either the old file or the complete new one. Writing straight into the
/// target — what this used to do — meant a kill, an ENOSPC or a power cut mid
/// write left a file that looked like output and was not: exactly the "no
/// partial success" the docs promise.
fn write_out(path: &str, data: &[u8], force: bool) -> Result<(), Fail> {
    write_out_with_progress(path, data, force, &mut Progress::new(false))
}

/// One megabyte at a time: big enough that the progress line costs nothing,
/// small enough that a 4 GiB write reports four thousand times instead of once.
const CHUNK: usize = 1 << 20;

fn read_with_progress(path: &str, prog: &mut Progress) -> Result<Vec<u8>, Fail> {
    let mut f = fs::File::open(path).map_err(|e| Fail::io(format!("read {path}: {e}")))?;
    let total = f.metadata().map(|m| m.len()).unwrap_or(0);
    prog.phase("reading");
    let mut buf = Vec::with_capacity(total as usize);
    let mut chunk = vec![0u8; CHUNK];
    loop {
        let n = f
            .read(&mut chunk)
            .map_err(|e| Fail::io(format!("read {path}: {e}")))?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        prog.set(buf.len() as u64, total);
    }
    Ok(buf)
}

fn write_all_progress(f: &mut fs::File, data: &[u8], prog: &mut Progress) -> Result<(), Fail> {
    prog.phase("writing");
    let total = data.len() as u64;
    let mut done = 0usize;
    while done < data.len() {
        let end = (done + CHUNK).min(data.len());
        f.write_all(&data[done..end])
            .map_err(|e| Fail::io(format!("write: {e}")))?;
        done = end;
        prog.set(done as u64, total);
    }
    Ok(())
}

fn write_out_with_progress(
    path: &str,
    data: &[u8],
    force: bool,
    prog: &mut Progress,
) -> Result<(), Fail> {
    let target = Path::new(path);
    let meta = fs::metadata(target);
    let exists = meta.is_ok();
    let regular = meta.map(|m| m.is_file()).unwrap_or(true);

    // A device or a pipe has nothing to replace and cannot be renamed over, so
    // these are written straight through and never need `--force`.
    if exists && !regular {
        return write_through(target, data);
    }
    if exists && !force {
        return Err(Fail::io(format!(
            "{path} already exists — pass --force to overwrite"
        )));
    }
    if target.is_dir() {
        return Err(Fail::io(format!(
            "{path} is a directory — -o needs a file path"
        )));
    }

    let tmp = temp_sibling(target)
        .ok_or_else(|| Fail::io(format!("{path}: cannot build a temporary name next to it")))?;
    // A leftover from a killed run must not block this one.
    let _ = fs::remove_file(&tmp);

    let written = (|| -> Result<(), Fail> {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .map_err(|e| Fail::io(format!("write {}: {e}", tmp.display())))?;
        owner_only(&f, &tmp)?;
        write_all_progress(&mut f, data, prog)?;
        f.sync_all()
            .map_err(|e| Fail::io(format!("fsync {}: {e}", tmp.display())))?;
        Ok(())
    })();
    if let Err(e) = written {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }

    if let Err(e) = fs::rename(&tmp, target) {
        let _ = fs::remove_file(&tmp);
        return Err(Fail::io(format!("rename {path}: {e}")));
    }
    // The rename itself has to reach the disk as well, or a power cut can undo
    // the directory entry while the data is already there.
    if let Some(dir) = target.parent() {
        let dir = if dir.as_os_str().is_empty() {
            Path::new(".")
        } else {
            dir
        };
        if let Ok(d) = fs::File::open(dir) {
            let _ = d.sync_all();
        }
    }
    Ok(())
}

/// `.name.ksv-tmp-<pid>` in the same directory: same filesystem, so the rename
/// is atomic, and recognisable as ours if a run is killed.
fn temp_sibling(target: &Path) -> Option<std::path::PathBuf> {
    let name = target.file_name()?.to_str()?;
    Some(target.with_file_name(format!(".{name}.tmp-{}", std::process::id())))
}

/// Plaintext written by `open` must not be world-readable just because the
/// umask is permissive. One consistent mode for every output: owner only.
fn owner_only(f: &fs::File, path: &std::path::Path) -> Result<(), Fail> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        f.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| Fail::io(format!("chmod {}: {e}", path.display())))?;
    }
    let _ = (f, path);
    Ok(())
}

/// Direct write, for devices and pipes: no mode to set, nothing to flush.
fn write_through(target: &Path, data: &[u8]) -> Result<(), Fail> {
    let mut f = fs::OpenOptions::new()
        .write(true)
        .open(target)
        .map_err(|e| Fail::io(format!("write {}: {e}", target.display())))?;
    f.write_all(data)
        .map_err(|e| Fail::io(format!("write {}: {e}", target.display())))
}

/// `inspect` succeeded either way, but a container that cannot be opened is
/// "the data is lost" — exit `4`, as the table says and as `open` answers.
fn lost_status(can_open: bool) -> Result<(), Fail> {
    if can_open {
        Ok(())
    } else {
        Err(Fail {
            code: 4,
            // The report above already said everything; do not repeat it.
            msg: String::new(),
        })
    }
}

/// A JSON string literal, quotes included.
fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Bytes as a human reads them: `1.4 GB`, `380 MB`.
fn human(bytes: u64) -> String {
    ksv::progress::human(bytes)
}

// ---------------------------------------------------------------- KSV2 ------
//
// KSV2 is a separate format with a separate code path, not a flag threaded
// through the KSV1 one. The two share the Reed-Solomon codec and nothing else,
// and keeping them apart is what makes "KSV1 is frozen" true rather than
// aspirational.

/// `--chunk <bytes>`: 4 KiB … 1 MiB, a power of two. Defaults to 64 KiB.
fn chunk_log2(rest: &[String]) -> Result<u8, Fail> {
    let Some(raw) = arg_val(rest, "--chunk", "--chunk") else {
        return Ok(v2::CHUNK_DEFAULT_LOG2);
    };
    let bytes: usize = raw
        .parse()
        .map_err(|_| Fail::usage(format!("--chunk {raw}: not a number")))?;
    if !bytes.is_power_of_two() || !(4096..=1_048_576).contains(&bytes) {
        return Err(Fail::usage(
            "--chunk must be a power of two between 4096 and 1048576",
        ));
    }
    Ok(bytes.trailing_zeros() as u8)
}

/// True when the head of a file is a KSV2 fingerprint.
fn head_is_ksv2(path: &str) -> Result<bool, Fail> {
    let mut f = fs::File::open(path).map_err(|e| Fail::io(format!("open {path}: {e}")))?;
    let mut head = [0u8; 8];
    match f.read(&mut head) {
        Ok(8) => Ok(head == v2::marker::FP),
        Ok(_) => Ok(false),
        Err(e) => Err(Fail::io(format!("read {path}: {e}"))),
    }
}

// ------------------------------------------------------- recipient keys ----

/// `--to` takes either a path to a public-key file or the `ksvpub1…` line
/// itself, because both are how people actually pass a key around: one is what
/// you save, the other is what you paste.
fn load_public_key(spec: &str) -> Result<v2::recipient::PublicKeyBundle, Fail> {
    let text = if spec.starts_with(v2::recipient::PUB_PREFIX) {
        spec.to_string()
    } else {
        fs::read_to_string(spec).map_err(|e| {
            Fail::usage(format!(
                "--to {spec}: neither a {}-line nor a readable file ({e})",
                v2::recipient::PUB_PREFIX
            ))
        })?
    };
    v2::recipient::PublicKeyBundle::from_text(&text).map_err(Fail::from)
}

fn keygen(rest: &[String]) -> Result<(), Fail> {
    check_opts(
        "keygen",
        rest,
        &["-o", "--out", "--force", "--quiet", "--json"],
    )?;
    let out = arg_val(rest, "-o", "--out").unwrap_or_else(|| "ksv.key".into());
    let pub_path = format!("{out}.pub");
    ensure_writable(&out, rest)?;
    ensure_writable(&pub_path, rest)?;

    let sk = v2::recipient::SecretKeyBundle::generate();
    let pk_line = sk.public().to_text()?;
    let fingerprint = sk.fingerprint();

    write_secret(&out, sk.to_text().as_bytes(), flag(rest, "--force"))?;
    write_out(
        &pub_path,
        format!("{pk_line}\n").as_bytes(),
        flag(rest, "--force"),
    )?;

    if flag(rest, "--quiet") {
        return Ok(());
    }
    if flag(rest, "--json") {
        println!(
            "{{\"ok\":true,\"secret\":\"{out}\",\"public\":\"{pub_path}\",\"fingerprint\":\"{fingerprint}\",\"public_key\":\"{pk_line}\"}}"
        );
        return Ok(());
    }
    println!("created  {out}          (secret key — keep it, never share it)");
    println!("         {pub_path}   (public key — hand it out freely)");
    println!("  fingerprint  {fingerprint}");
    println!("  public key   {pk_line}");
    println!();
    println!("Seal to it:   ksv seal backup.tar -o backup.ksv --ksv2 --to {pub_path}");
    println!("Open with it: ksv open backup.ksv -o backup.tar --key {out}");
    Ok(())
}

/// A secret key file is created `0600` from the start, not chmod-ed afterwards:
/// between `create` and `chmod` there is a window, and a key file does not get
/// to have one.
fn write_secret(path: &str, data: &[u8], force: bool) -> Result<(), Fail> {
    if !force && Path::new(path).exists() {
        return Err(Fail::io(format!(
            "{path} already exists — pass --force to replace a key (it will not be recoverable)"
        )));
    }
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(path)
        .map_err(|e| Fail::io(format!("create {path}: {e}")))?;
    f.write_all(data)
        .map_err(|e| Fail::io(format!("write {path}: {e}")))?;
    f.sync_all()
        .map_err(|e| Fail::io(format!("fsync {path}: {e}")))?;
    Ok(())
}

fn load_secret_key(path: &str) -> Result<v2::recipient::SecretKeyBundle, Fail> {
    let text = fs::read_to_string(path).map_err(|e| Fail::io(format!("read {path}: {e}")))?;
    v2::recipient::SecretKeyBundle::from_text(&text).map_err(Fail::from)
}

// ---------------------------------------------------------------- scrub ----

/// How bad one container's news is. Ordered, because the exit code is the worst
/// news from the whole run.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum ScrubStatus {
    Ok,
    /// Damage, but the container still opens: `--repair-dir` can rebuild it.
    Degraded,
    /// Not a container, unreadable, or a restore test that did not decrypt.
    Broken,
    /// Fewer readable shards than `k`: the plaintext is gone.
    Lost,
}

impl ScrubStatus {
    fn as_str(self) -> &'static str {
        match self {
            ScrubStatus::Ok => "ok",
            ScrubStatus::Degraded => "degraded",
            ScrubStatus::Broken => "broken",
            ScrubStatus::Lost => "lost",
        }
    }

    /// 0 is everything, 1 is a container this build cannot read at all, 4 is the
    /// code `open` uses for "the data is lost", and 5 is new: damage that a
    /// nightly job should report but that is not (yet) data loss.
    fn exit(self) -> u8 {
        match self {
            ScrubStatus::Ok => 0,
            ScrubStatus::Broken => 1,
            ScrubStatus::Lost => 4,
            ScrubStatus::Degraded => 5,
        }
    }
}

/// What `scrub` was told to decrypt with.
enum Restore<'a> {
    None,
    Key(&'a v2::recipient::SecretKeyBundle),
    Password(&'a [u8]),
}

impl Restore<'_> {
    fn asked(&self) -> bool {
        !matches!(self, Restore::None)
    }
}

struct ScrubLine {
    file: String,
    format: &'static str,
    k: usize,
    readable: usize,
    total: usize,
    status: ScrubStatus,
    /// "not asked", "ok", "failed" or "skipped".
    restore: &'static str,
    note: Option<String>,
}

/// Escapes the handful of characters that would break a JSON string.
fn jstr(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Every positional argument, skipping options and their values.
///
/// `scrub` takes as many containers as you care to name (and any of them may be a
/// directory), which `one_operand` — written for commands that take exactly one
/// file — refuses.
fn operands(cmd: &str, rest: &[String], value_flags: &[&str]) -> Result<Vec<String>, Fail> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < rest.len() {
        let a = &rest[i];
        if a.starts_with('-') && a.len() > 1 {
            if a.contains('=') {
                i += 1;
            } else if value_flags.contains(&a.as_str()) {
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        out.push(a.clone());
        i += 1;
    }
    if out.is_empty() {
        return Err(Fail::usage(format!(
            "{cmd}: name at least one container or directory"
        )));
    }
    Ok(out)
}

fn collect_containers(dir: &str, recursive: bool, out: &mut Vec<String>) -> Result<(), Fail> {
    let entries = fs::read_dir(dir).map_err(|e| Fail::io(format!("read {dir}: {e}")))?;
    let mut here = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| Fail::io(format!("read {dir}: {e}")))?;
        let path = entry.path();
        let meta = match entry.metadata() {
            Ok(m) => m,
            Err(_) => continue,
        };
        if meta.is_dir() {
            if recursive {
                if let Some(s) = path.to_str() {
                    collect_containers(s, recursive, out)?;
                }
            }
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with('.') {
            continue;
        }
        if name.ends_with(".ksv") || name.ends_with(".ksv.asc") || name.ends_with(".asc") {
            here.push(path.to_string_lossy().to_string());
        }
    }
    // Directory order is whatever the filesystem feels like; a report that
    // reshuffles between runs is a report you cannot diff.
    here.sort();
    out.extend(here);
    Ok(())
}

/// Open, count what survives, and — only if asked — actually decrypt.
///
/// Nothing here needs a password to say whether the shards are intact: the
/// container carries per-shard digests and per-stripe CRCs for exactly this, and
/// a restore test is a separate, heavier question.
#[allow(clippy::too_many_lines)]
fn scrub_one(
    path: &str,
    restore: &Restore<'_>,
    repair_dir: Option<&str>,
    force: bool,
) -> ScrubLine {
    let mut line = ScrubLine {
        file: path.to_string(),
        format: "?",
        k: 0,
        readable: 0,
        total: 0,
        status: ScrubStatus::Ok,
        restore: if restore.asked() {
            "skipped"
        } else {
            "not asked"
        },
        note: None,
    };

    let mut f = match fs::File::open(path) {
        Ok(f) => f,
        Err(e) => {
            line.status = ScrubStatus::Broken;
            line.note = Some(format!("cannot open: {e}"));
            return line;
        }
    };
    let mut head = [0u8; 8];
    let head_ok = matches!(f.read(&mut head), Ok(8));

    if head_ok && head == v2::marker::FP {
        line.format = "KSV2";
        if let Err(msg) = scrub_ksv2(&mut f, &mut line, restore, repair_dir, force) {
            line.status = ScrubStatus::Broken;
            line.note = Some(msg);
        }
        return line;
    }

    // Not a bare KSV2 container: it is armoured, or it is KSV1, and both of those
    // are small enough to take into memory — an armoured file is paste-sized by
    // construction and KSV1 was written for files, not for archives.
    drop(f);
    let raw = match fs::read(path) {
        Ok(r) => r,
        Err(e) => {
            line.status = ScrubStatus::Broken;
            line.note = Some(format!("cannot read: {e}"));
            return line;
        }
    };
    let raw = match maybe_dearmor(&raw, path) {
        Ok(r) => r,
        Err(e) => {
            line.status = ScrubStatus::Broken;
            line.note = Some(e.msg);
            return line;
        }
    };
    if raw.len() >= 8 && raw[..8] == v2::marker::FP {
        line.format = "KSV2";
        if let Err(msg) = scrub_ksv2(&mut Cursor::new(raw), &mut line, restore, repair_dir, force) {
            line.status = ScrubStatus::Broken;
            line.note = Some(msg);
        }
        return line;
    }
    line.format = "KSV1";
    scrub_ksv1(&raw, &mut line, restore, repair_dir, force);
    line
}

fn scrub_ksv2<R: Read + Seek>(
    src: &mut R,
    line: &mut ScrubLine,
    restore: &Restore<'_>,
    repair_dir: Option<&str>,
    force: bool,
) -> Result<(), String> {
    let index = v2::container::scan(src).map_err(|e| e.to_string())?;
    let health = v2::container::index_shard_health(src, &index).map_err(|e| e.to_string())?;
    line.k = index.marker.k as usize;
    line.total = index.marker.n as usize;
    line.readable = health.iter().filter(|h| **h).count();

    line.status = if line.readable == line.total {
        ScrubStatus::Ok
    } else if line.readable >= line.k {
        ScrubStatus::Degraded
    } else {
        ScrubStatus::Lost
    };

    if line.status == ScrubStatus::Lost {
        if restore.asked() {
            line.restore = "skipped";
        }
    } else {
        src.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
        // A restore test that uses the wrong kind of secret is not a failed
        // restore test, it is a question that was not asked. Saying "failed"
        // there would send someone looking for a key they never needed.
        let key = match restore {
            _ if index.marker.mode == v2::marker::MODE_PASSWORD
                && !matches!(restore, Restore::Password(_)) =>
            {
                line.note =
                    Some("sealed with a password; pass --password-file to decrypt it".into());
                None
            }
            _ if index.marker.mode == v2::marker::MODE_RECIPIENTS
                && !matches!(restore, Restore::Key(_)) =>
            {
                line.note = Some("sealed to recipients; pass --key to decrypt it".into());
                None
            }
            Restore::Key(sk) => Some(v2::container::OpenKey::Secret(sk)),
            Restore::Password(p) => Some(v2::container::OpenKey::Password(p)),
            Restore::None => None,
        };
        if let Some(key) = key {
            match v2::container::verify(src, &key) {
                Ok(opened) => {
                    line.restore = "ok";
                    if opened.plaintext_len == 0 {
                        line.note = Some("opens to an empty file".into());
                    }
                }
                Err(e) => {
                    line.restore = "failed";
                    line.status = ScrubStatus::Broken;
                    line.note = Some(format!("restore test: {e}"));
                }
            }
        }
    }

    if let (Some(dir), true) = (repair_dir, line.readable < line.total) {
        if line.readable < line.k {
            line.note = Some(match line.note.take() {
                Some(n) => format!("{n}; not repairable: too few readable shards"),
                None => "not repairable: too few readable shards".into(),
            });
        } else {
            src.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
            let mut buf = Vec::new();
            src.read_to_end(&mut buf).map_err(|e| e.to_string())?;
            match v2::container::repair_bytes(&buf) {
                Ok((fixed, report)) => {
                    let name = Path::new(&line.file)
                        .file_name()
                        .map(|n| n.to_string_lossy().to_string())
                        .unwrap_or_else(|| "repaired.ksv".into());
                    let dest = Path::new(dir).join(name);
                    let dest = dest.to_string_lossy().to_string();
                    match write_out(&dest, &fixed, force) {
                        Ok(()) => {
                            line.note = Some(format!(
                                "rebuilt into {dest} ({} shard(s) restored)",
                                report.repaired
                            ));
                        }
                        Err(e) => {
                            line.status = ScrubStatus::Broken;
                            line.note = Some(format!("repair: {}", e.msg));
                        }
                    }
                }
                Err(e) => {
                    line.status = ScrubStatus::Broken;
                    line.note = Some(format!("repair: {e}"));
                }
            }
        }
    }
    Ok(())
}

fn scrub_ksv1(
    raw: &[u8],
    line: &mut ScrubLine,
    restore: &Restore<'_>,
    repair_dir: Option<&str>,
    force: bool,
) {
    let report = match inspect(raw) {
        Ok(r) => r,
        Err(e) => {
            line.status = ScrubStatus::Broken;
            line.note = Some(format!("{e}"));
            return;
        }
    };
    line.k = report.k;
    line.total = report.n;
    line.readable = report.present.len();
    line.status = if line.readable == line.total {
        ScrubStatus::Ok
    } else if line.readable >= line.k {
        ScrubStatus::Degraded
    } else {
        ScrubStatus::Lost
    };
    if let (Some(dir), true) = (repair_dir, line.readable < line.total) {
        if line.readable < line.k {
            line.note = Some(match line.note.take() {
                Some(n) => format!("{n}; not repairable: too few readable shards"),
                None => "not repairable: too few readable shards".into(),
            });
        } else {
            match repair(raw) {
                Ok(fixed) => {
                    let name = Path::new(&line.file)
                        .file_name()
                        .map(|n| n.to_string_lossy().to_string())
                        .unwrap_or_else(|| "repaired.ksv".into());
                    let dest = Path::new(dir).join(name);
                    let dest = dest.to_string_lossy().to_string();
                    match write_out(&dest, &fixed, force) {
                        Ok(()) => {
                            line.note = Some(format!("rebuilt into {dest}"));
                        }
                        Err(e) => {
                            line.status = ScrubStatus::Broken;
                            line.note = Some(format!("repair: {}", e.msg));
                        }
                    }
                }
                Err(e) => {
                    line.status = ScrubStatus::Broken;
                    line.note = Some(format!("repair: {e}"));
                }
            }
        }
    }

    match restore {
        Restore::None => {}
        Restore::Key(_) => {
            line.restore = "skipped";
            line.note = Some("KSV1 has no recipient slots; --key cannot test it".into());
        }
        Restore::Password(pw) => {
            if line.status == ScrubStatus::Lost {
                line.restore = "skipped";
            } else {
                match open(raw, pw) {
                    Ok(_) => line.restore = "ok",
                    Err(e) => {
                        line.restore = "failed";
                        line.status = ScrubStatus::Broken;
                        line.note = Some(format!("restore test: {e}"));
                    }
                }
            }
        }
    }
}

/// `ksv scrub`: the cron-able version of "does my backup still open?".
///
/// `verify` answers that once, for one container, with a password on the command
/// line. A backup that is checked once was checked once. This runs over files or
/// a directory, says nothing when everything is fine, needs no secret unless you
/// ask it to decrypt, and puts the verdict in an exit code a scheduler can act
/// on: 0 all good, 5 damage that is still recoverable, 4 data lost, 1 unreadable.
fn cmd_scrub(rest: &[String]) -> Result<(), Fail> {
    check_opts(
        "scrub",
        rest,
        &[
            "--json",
            "--quiet",
            "--recursive",
            "--repair-dir",
            "--key",
            "--password-file",
            "--force",
        ],
    )?;
    let targets = operands("scrub", rest, &["--repair-dir", "--key", "--password-file"])?;
    let key_path = arg_val(rest, "--key", "--key");
    let pw_path = arg_val(rest, "--password-file", "--password-file");
    if key_path.is_some() && pw_path.is_some() {
        return Err(Fail::usage(
            "scrub: pass either --key or --password-file, not both — one restore test per container",
        ));
    }
    let secret = match &key_path {
        Some(p) => Some(load_secret_key(p)?),
        None => None,
    };
    let pw = match &pw_path {
        Some(p) => {
            let text = fs::read_to_string(p).map_err(|e| Fail::io(format!("read {p}: {e}")))?;
            Some(text.lines().next().unwrap_or_default().as_bytes().to_vec())
        }
        None => None,
    };
    let restore = match (&secret, &pw) {
        (Some(sk), _) => Restore::Key(sk),
        (None, Some(p)) => Restore::Password(p),
        (None, None) => Restore::None,
    };
    let repair_dir = arg_val(rest, "--repair-dir", "--repair-dir");
    if let Some(dir) = &repair_dir {
        fs::create_dir_all(dir).map_err(|e| Fail::io(format!("create {dir}: {e}")))?;
    }

    let mut files = Vec::new();
    for target in &targets {
        let meta = fs::metadata(target).map_err(|e| Fail::io(format!("stat {target}: {e}")))?;
        if meta.is_dir() {
            let before = files.len();
            collect_containers(target, flag(rest, "--recursive"), &mut files)?;
            if files.len() == before {
                return Err(Fail::usage(format!(
                    "scrub: no .ksv files in {target} (pass --recursive to look in subdirectories)"
                )));
            }
        } else {
            files.push(target.clone());
        }
    }

    let quiet = flag(rest, "--quiet");
    let json = flag(rest, "--json");
    let mut worst = ScrubStatus::Ok;
    let mut counts = [0usize; 4];
    for path in &files {
        let line = scrub_one(path, &restore, repair_dir.as_deref(), flag(rest, "--force"));
        worst = worst.max(line.status);
        counts[line.status as usize] += 1;
        if json {
            let note = match &line.note {
                Some(n) => format!(",\"note\":\"{}\"", jstr(n)),
                None => String::new(),
            };
            println!(
                "{{\"file\":\"{}\",\"format\":\"{}\",\"status\":\"{}\",\"k\":{},\"shards_readable\":{},\"shards_total\":{},\"restore\":\"{}\"{note}}}",
                jstr(&line.file),
                line.format,
                line.status.as_str(),
                line.k,
                line.readable,
                line.total,
                line.restore
            );
            continue;
        }
        if quiet && line.status == ScrubStatus::Ok {
            continue;
        }
        let extra = match &line.note {
            Some(n) => format!("  ({n})"),
            None => String::new(),
        };
        println!(
            "{:<10}{:<44}{:<6}{}/{} shards readable{}",
            line.status.as_str(),
            line.file,
            line.format,
            line.readable,
            line.total,
            extra
        );
        if line.status != ScrubStatus::Ok || !quiet {
            println!(
                "{:<10}{:<44}{:<6}restore test: {}",
                "", "", "", line.restore
            );
        }
    }

    if !json && !quiet {
        println!();
        println!(
            "{} container(s): {} ok, {} degraded, {} broken, {} lost",
            files.len(),
            counts[ScrubStatus::Ok as usize],
            counts[ScrubStatus::Degraded as usize],
            counts[ScrubStatus::Broken as usize],
            counts[ScrubStatus::Lost as usize]
        );
        if !restore.asked() {
            println!(
                "note         no --key or --password-file given: shards were checked, the \
                 plaintext was not decrypted"
            );
        }
    }
    if json {
        println!(
            "{{\"summary\":true,\"containers\":{},\"ok\":{},\"degraded\":{},\"broken\":{},\"lost\":{}}}",
            files.len(),
            counts[ScrubStatus::Ok as usize],
            counts[ScrubStatus::Degraded as usize],
            counts[ScrubStatus::Broken as usize],
            counts[ScrubStatus::Lost as usize]
        );
    }
    if worst == ScrubStatus::Ok {
        Ok(())
    } else {
        Err(Fail {
            code: worst.exit(),
            msg: String::new(),
        })
    }
}

// ------------------------------------------------- KSV2: verify/repair/shred

fn verify_v2(input: &str, pw: &[u8], key_path: Option<&str>, rest: &[String]) -> Result<(), Fail> {
    let secret = match key_path {
        Some(path) => Some(load_secret_key(path)?),
        None => None,
    };
    let key = match &secret {
        Some(sk) => v2::container::OpenKey::Secret(sk),
        None => v2::container::OpenKey::Password(pw),
    };
    let mut src = fs::File::open(input).map_err(|e| Fail::io(format!("open {input}: {e}")))?;
    let t0 = std::time::Instant::now();
    let opened = v2::container::verify(&mut src, &key)?;
    let dt = t0.elapsed();
    let index = v2::container::scan(&mut src)?;

    if flag(rest, "--quiet") {
        return Ok(());
    }
    if flag(rest, "--json") {
        println!(
            "{{\"ok\":true,\"format\":\"KSV2\",\"input\":\"{input}\",\"plaintext_size\":{},\
             \"shards_present\":{},\"shards_total\":{},\"ms\":{:.1}}}",
            opened.plaintext_len,
            index.present,
            index.marker.n,
            dt.as_secs_f64() * 1000.0
        );
        return Ok(());
    }
    println!("verified  {input}  ok   (KSV2)");
    println!(
        "  plaintext      {} bytes  (decrypted in memory, nothing written)",
        opened.plaintext_len
    );
    println!(
        "  shards         {}/{} markers intact (payloads were read to decrypt, so this is real)",
        index.present, index.marker.n
    );
    println!("  time           {:.1} ms", dt.as_secs_f64() * 1000.0);
    Ok(())
}

fn repair_v2(input: &str, out: &str, rest: &[String]) -> Result<(), Fail> {
    let raw = fs::read(input).map_err(|e| Fail::io(format!("read {input}: {e}")))?;
    let (fixed, report) = v2::container::repair_bytes(&raw)?;
    if flag(rest, "--dry-run") {
        println!(
            "dry run: would write {out} ({} bytes, {} of {} shards rebuilt)",
            fixed.len(),
            report.repaired,
            report.total
        );
        return Ok(());
    }
    write_out(out, &fixed, flag(rest, "--force"))?;
    if flag(rest, "--quiet") {
        return Ok(());
    }
    println!("repaired  {input}  ->  {out}   (KSV2)");
    println!(
        "  before       {}/{} shards readable",
        report.present_before, report.total
    );
    println!("  rebuilt      {} shard(s)", report.repaired);
    println!("  note         repair never needed the password — ciphertext only");
    Ok(())
}

fn shred_v2(input: &str, out: &str, count: usize, seed: u64, rest: &[String]) -> Result<(), Fail> {
    let mut raw = fs::read(input).map_err(|e| Fail::io(format!("read {input}: {e}")))?;
    let killed = v2::container::shred_bytes(&mut raw, count, seed)?;
    if flag(rest, "--dry-run") {
        println!("dry run: would write {out} with {killed} shard(s) destroyed (KSV2)");
        return Ok(());
    }
    write_out(out, &raw, flag(rest, "--force"))?;
    if flag(rest, "--quiet") {
        return Ok(());
    }
    println!("shredded  {killed} of {count} asked-for shard(s)   (KSV2)");
    println!(
        "  note         damage looks like bit rot: the shard's payload is gone, its marker is not"
    );
    Ok(())
}

fn seal_v2(
    input: &str,
    out: &str,
    pw: &[u8],
    k: usize,
    parity: usize,
    recipients: &[v2::recipient::PublicKeyBundle],
    rest: &[String],
) -> Result<(), Fail> {
    if flag(rest, "--armor") {
        return Err(Fail::usage(
            "seal --ksv2 --armor: armouring writes the container in memory, which defeats streaming — \
             seal the file, then run `ksv armor` on it",
        ));
    }
    let log2 = chunk_log2(rest)?;
    let kdf = if flag(rest, "--fast-kdf") {
        Kdf::fast()
    } else {
        v2::container::ksv2_kdf()
    };
    let opts = v2::container::SealOpts {
        k: u16::try_from(k).map_err(|_| Fail::usage("seal: --k too large"))?,
        parity: u16::try_from(parity).map_err(|_| Fail::usage("seal: --parity too large"))?,
        chunk_log2: log2,
        kdf,
    };
    let meta = fs::metadata(input).map_err(|e| Fail::io(format!("stat {input}: {e}")))?;
    if !meta.is_file() {
        return Err(Fail::usage(format!("seal: {input} is not a regular file")));
    }
    let len = meta.len();
    let planned = v2::container::planned_len(len, &opts);
    if flag(rest, "--dry-run") {
        println!(
            "dry run: would write {out} ({planned} bytes, {k} data + {parity} parity shards, \
             {}-byte chunks, KSV2)",
            1usize << log2
        );
        return Ok(());
    }

    let mut prog = Progress::auto(
        flag(rest, "--progress"),
        flag(rest, "--quiet") || flag(rest, "--json"),
    );
    if recipients.is_empty() {
        prog.phase("deriving the key");
    } else {
        prog.phase("wrapping the data key");
    }
    let mut src = fs::File::open(input).map_err(|e| Fail::io(format!("open {input}: {e}")))?;
    let mut dst = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(out)
        .map_err(|e| Fail::io(format!("create {out}: {e}")))?;
    let t0 = std::time::Instant::now();
    let key = if recipients.is_empty() {
        v2::container::SealKey::Password(pw)
    } else {
        v2::container::SealKey::Recipients(recipients)
    };
    v2::container::seal_with_key(&mut src, len, &mut dst, &key, &opts)?;
    dst.sync_all()
        .map_err(|e| Fail::io(format!("fsync {out}: {e}")))?;
    let dt = t0.elapsed();
    prog.clear();
    if flag(rest, "--quiet") {
        return Ok(());
    }
    if flag(rest, "--json") {
        println!(
            "{{\"ok\":true,\"format\":\"KSV2\",\"input\":\"{input}\",\"out\":\"{out}\",\
             \"plaintext_size\":{len},\"container_size\":{planned},\"k\":{k},\"parity\":{parity},\
             \"chunk\":{},\"argon2_m\":{},\"argon2_t\":{},\"argon2_p\":{},\"ms\":{:.1}}}",
            1usize << log2,
            kdf.m_cost,
            kdf.t_cost,
            kdf.p_cost,
            dt.as_secs_f64() * 1000.0
        );
        return Ok(());
    }
    println!("sealed  {input}  ->  {out}   (KSV2)");
    if !recipients.is_empty() {
        println!(
            "  sealed to      {} recipient(s): {}",
            recipients.len(),
            recipients
                .iter()
                .map(|r| r.fingerprint())
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    println!("  plaintext      {len} bytes");
    println!("  container      {planned} bytes");
    println!(
        "  shards         {k} data + {parity} parity = {} total",
        k + parity
    );
    println!("  chunk          {} bytes", 1usize << log2);
    println!(
        "  argon2id       m={} KiB, t={}, p={}",
        kdf.m_cost, kdf.t_cost, kdf.p_cost
    );
    println!("  time           {:.1} ms", dt.as_secs_f64() * 1000.0);
    Ok(())
}

fn open_v2(
    input: &str,
    out: &str,
    pw: &[u8],
    key_path: Option<&str>,
    to_stdout: bool,
    rest: &[String],
) -> Result<(), Fail> {
    let mut src = fs::File::open(input).map_err(|e| Fail::io(format!("open {input}: {e}")))?;
    if flag(rest, "--dry-run") {
        let index = v2::container::scan(&mut src)?;
        println!(
            "dry run: would write {} bytes to {}",
            index.marker.plaintext_len,
            if to_stdout { "stdout" } else { out }
        );
        return Ok(());
    }
    let mut prog = Progress::auto(
        flag(rest, "--progress"),
        flag(rest, "--quiet") || flag(rest, "--json"),
    );
    let secret = match key_path {
        Some(path) => Some(load_secret_key(path)?),
        None => None,
    };
    let key = match &secret {
        Some(sk) => v2::container::OpenKey::Secret(sk),
        None => v2::container::OpenKey::Password(pw),
    };
    let t0 = std::time::Instant::now();
    let opened = if to_stdout {
        let mut sink = std::io::stdout().lock();
        v2::container::open_with_key(&mut src, &mut sink, &key)?
    } else {
        // Written through a temporary file and renamed into place. Opening
        // straight into the destination left a zero-byte file behind whenever
        // the password was wrong — the destination looked like a result.
        let mut crypto: Option<Error> = None;
        let mut opened: Option<v2::container::Opened> = None;
        let written = ksv::output::write_atomic(
            std::path::Path::new(out),
            flag(rest, "--force"),
            true,
            |file| match v2::container::open_with_key(&mut src, file, &key) {
                Ok(o) => {
                    opened = Some(o);
                    Ok(())
                }
                Err(e) => {
                    crypto = Some(e);
                    Err(String::new())
                }
            },
        );
        // A cryptographic failure explains itself better than the write failure
        // it caused, and it carries the exit code the contract promises: 3 for a
        // wrong password or key, 4 for too few shards.
        if let Some(e) = crypto {
            return Err(Fail::from(e));
        }
        match written {
            Ok(_) => opened.ok_or_else(|| Fail::io(format!("could not write {out}")))?,
            Err(message) if message.is_empty() => {
                return Err(Fail::io(format!("could not write {out}")))
            }
            Err(message) => return Err(Fail::io(message)),
        }
    };
    let dt = t0.elapsed();
    prog.clear();
    if flag(rest, "--quiet") || flag(rest, "--json") || to_stdout {
        if flag(rest, "--json") && !to_stdout {
            println!(
                "{{\"ok\":true,\"format\":\"KSV2\",\"input\":\"{input}\",\"out\":\"{out}\",\
                 \"plaintext_size\":{},\"ms\":{:.1}}}",
                opened.plaintext_len,
                dt.as_secs_f64() * 1000.0
            );
        }
        return Ok(());
    }
    println!("opened  {input}  ->  {out}   (KSV2)");
    println!(
        "  plaintext      {} bytes  (streamed in {}-byte chunks)",
        opened.plaintext_len, opened.chunk_len
    );
    println!("  time           {:.1} ms", dt.as_secs_f64() * 1000.0);
    Ok(())
}

// ------------------------------------------------------------------ passwd

/// First 32 bytes of a file: enough to tell armour from KSV1 from KSV2 without
/// reading a 20 MiB container just to decide which code path to take.
fn read_head(path: &str) -> Result<Vec<u8>, Fail> {
    let mut file = fs::File::open(path).map_err(|e| Fail::io(format!("open {path}: {e}")))?;
    let mut head = vec![0u8; 32];
    let mut filled = 0usize;
    while filled < head.len() {
        match file.read(&mut head[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(Fail::io(format!("read {path}: {e}"))),
        }
    }
    head.truncate(filled);
    Ok(head)
}

/// The new password, from a flag, from a file, or from stdin.
///
/// `passwd` cannot prompt for the old and the new password on the same terminal
/// without asking twice and hoping the user remembers which is which, so the
/// caller states both. `-` still means stdin, so `openssl rand -base64 24 | ksv
/// passwd ... --new-password -` works and the password never lands in history.
fn new_password(rest: &[String]) -> Result<String, Fail> {
    let inline = arg_val(rest, "--new-password", "--new-password");
    let file = arg_val(rest, "--new-password-file", "--new-password-file");
    if inline.is_some() && file.is_some() {
        return Err(Fail::usage(
            "passwd: give the new password either inline or from a file, not both",
        ));
    }
    if let Some(path) = file {
        let text = fs::read_to_string(&path).map_err(|e| Fail::io(format!("read {path}: {e}")))?;
        let first = text.lines().next().unwrap_or("").trim_end_matches('\r');
        if first.is_empty() {
            return Err(Fail::usage(format!("passwd: {path} is empty")));
        }
        return Ok(first.to_string());
    }
    match inline {
        Some(value) if value == "-" => {
            let mut buf = String::new();
            std::io::stdin()
                .read_to_string(&mut buf)
                .map_err(|e| Fail::io(format!("read stdin: {e}")))?;
            let line = buf.lines().next().unwrap_or("").trim_end_matches('\r');
            if line.is_empty() {
                return Err(Fail::usage("passwd: empty password on stdin"));
            }
            Ok(line.to_string())
        }
        Some(value) if value.is_empty() => Err(Fail::usage("passwd: the new password is empty")),
        Some(value) => Ok(value),
        None => Err(Fail::usage(
            "passwd: state the new password — --new-password <pass>, \
             --new-password - to read stdin, or --new-password-file <path>",
        )),
    }
}

/// KSV1: decrypt to memory (a KSV1 container is bounded by design), re-seal with
/// the new password, same geometry, and land the result atomically.
fn passwd_v1(input: &str, out: &str, rest: &[String], old: &str, new: &str) -> Result<(), Fail> {
    let t0 = std::time::Instant::now();
    let raw = fs::read(input).map_err(|e| Fail::io(format!("read {input}: {e}")))?;
    let report = inspect(&raw)?;
    let plain = open(&raw, old.as_bytes())?;
    let size = plain.len() as u64;
    let options = SealOptions {
        k: report.k,
        parity: report.parity(),
        kdf: Kdf::default(),
    };
    let container = seal(&plain, new.as_bytes(), &options)?;
    if let Err(message) = ksv::output::write_atomic(
        Path::new(out),
        same_file(input, out) || flag(rest, "--force"),
        false,
        |file| file.write_all(&container).map_err(|e| e.to_string()),
    ) {
        return Err(Fail::io(message));
    }
    let dt = t0.elapsed();
    report_passwd(rest, input, out, "KSV1", size, dt, None);
    Ok(())
}

/// KSV2: the plaintext goes straight from the decryptor to the seal command
/// through a bounded pipe, so a 2 GiB container never becomes 2 GiB of RAM.
/// Geometry and KDF parameters are copied from the existing marker: changing a
/// password must not silently change how the container behaves.
fn passwd_v2(input: &str, out: &str, rest: &[String], old: &str, new: &str) -> Result<(), Fail> {
    let t0 = std::time::Instant::now();
    let mut src = fs::File::open(input).map_err(|e| Fail::io(format!("open {input}: {e}")))?;
    let index = v2::container::scan(&mut src)?;
    let m = &index.marker;
    if m.mode != v2::marker::MODE_PASSWORD {
        return Err(Fail::usage(
            "passwd: this container is sealed to recipients — there is no password to change \
             (re-seal it to the recipients instead)",
        ));
    }
    if index.present < m.k as usize {
        return Err(Fail::from(Error::NotEnoughShards {
            present: index.present,
            need: m.k as usize,
        }));
    }
    let opts = v2::container::SealOpts {
        k: m.k,
        parity: m.n - m.k,
        chunk_log2: (m.chunk_len() as u64).trailing_zeros() as u8,
        kdf: Kdf {
            m_cost: m.kdf_m,
            t_cost: m.kdf_t,
            p_cost: m.kdf_p,
        },
    };
    let plaintext_len = m.plaintext_len;
    let geometry = (opts.k, opts.parity, opts.kdf);

    let old_pw = Zeroizing::new(old.as_bytes().to_vec());
    let (mut writer, mut reader) = ksv::pipe::pipe(4);
    let opener = std::thread::spawn(move || {
        let result = v2::container::open(&mut src, &mut writer, &old_pw);
        drop(writer);
        result
    });
    let mut seal_failed: Option<String> = None;
    let written = ksv::output::write_atomic(
        Path::new(out),
        same_file(input, out) || flag(rest, "--force"),
        false,
        |file| match v2::container::seal(&mut reader, plaintext_len, file, new.as_bytes(), &opts) {
            Ok(()) => Ok(()),
            Err(e) => {
                seal_failed = Some(e.to_string());
                Err(String::new())
            }
        },
    );
    // Order matters: if the password was wrong, the decryptor knows why and the
    // sealer only saw a short read, so report the decryptor's error first.
    let opened = opener
        .join()
        .map_err(|_| Fail::io("passwd: the decryption thread died"))?;
    match opened {
        Err(e) => return Err(Fail::from(e)),
        Ok(_) => {
            if let Some(message) = seal_failed {
                return Err(Fail::io(format!("seal {out}: {message}")));
            }
            match written {
                Ok(_) => (),
                Err(message) if message.is_empty() => {
                    return Err(Fail::io(format!("could not write {out}")))
                }
                Err(message) => return Err(Fail::io(message)),
            }
        }
    }
    let dt = t0.elapsed();
    report_passwd(rest, input, out, "KSV2", plaintext_len, dt, Some(geometry));
    Ok(())
}

fn report_passwd(
    rest: &[String],
    input: &str,
    out: &str,
    format: &str,
    size: u64,
    elapsed: std::time::Duration,
    geometry: Option<(u16, u16, Kdf)>,
) {
    if flag(rest, "--quiet") {
        return;
    }
    let ms = elapsed.as_secs_f64() * 1000.0;
    if flag(rest, "--json") {
        let geo = match geometry {
            Some((k, parity, kdf)) => format!(
                ",\"k\":{k},\"parity\":{parity},\"argon2_m\":{},\"argon2_t\":{},\"argon2_p\":{}",
                kdf.m_cost, kdf.t_cost, kdf.p_cost
            ),
            None => String::new(),
        };
        println!(
            "{{\"ok\":true,\"format\":\"{format}\",\"input\":\"{input}\",\"out\":\"{out}\",\
             \"plaintext_size\":{size}{geo},\"ms\":{ms:.1}}}"
        );
        return;
    }
    println!("re-keyed  {input}  ->  {out}   ({format})");
    println!(
        "  password     changed; the plaintext was decrypted and sealed again, so the old \
         password opens nothing"
    );
    if let Some((k, parity, kdf)) = geometry {
        println!(
            "  geometry     kept: {k} data + {parity} parity shards, Argon2id m={} KiB t={} p={}",
            kdf.m_cost, kdf.t_cost, kdf.p_cost
        );
    }
    println!("  plaintext    {size} bytes");
    println!("  time         {ms:.1} ms");
}

/// `inspect` for KSV2: geometry, key mode and cost, without any secret.
fn inspect_v2<R: Read + Seek>(src: &mut R, rest: &[String]) -> Result<(), Fail> {
    let index = v2::container::scan(src)?;
    let m = &index.marker;
    // `present` counts markers, which a shred leaves in place: a container can
    // honestly report 10/10 present with every payload zeroed. `--deep` reads
    // the payloads and reports what is actually readable, at the cost of one
    // pass over the file and no key derivation.
    let readable = if flag(rest, "--deep") {
        Some(
            v2::container::index_shard_health(src, &index)?
                .into_iter()
                .filter(|ok| *ok)
                .count(),
        )
    } else {
        None
    };
    let readable_json = match readable {
        Some(n) => n.to_string(),
        None => "null".to_string(),
    };
    // With `--deep` the honest count wins: markers can outlive their payload.
    let openable = match readable {
        Some(n) => n >= m.k as usize,
        None => index.present >= m.k as usize,
    };
    if flag(rest, "--json") {
        println!(
            concat!(
                "{{\"ok\":true,\"format\":\"KSV2\",\"k\":{},\"n\":{},\"present\":{},\"readable\":{},",
                "\"plaintext_size\":{},",
                "\"chunk\":{},\"key_mode\":\"{}\",\"argon2_m\":{},\"argon2_t\":{},\"argon2_p\":{},",
                "\"container_id\":\"{}\",\"openable\":{}}}"
            ),
            m.k,
            m.n,
            index.present,
            readable_json,
            m.plaintext_len,
            m.chunk_len(),
            if m.mode == v2::marker::MODE_PASSWORD { "password" } else { "recipients" },
            m.kdf_m,
            m.kdf_t,
            m.kdf_p,
            hex(&m.container_id),
            openable
        );
        return lost_status(openable);
    }
    println!("container   (KSV2)");
    println!(
        "  geometry     {} data + {} parity = {} shards",
        m.k,
        m.n as usize - m.k as usize,
        m.n
    );
    println!(
        "  markers      {}/{} shards with an intact marker",
        index.present, m.n
    );
    match readable {
        Some(n) => println!("  readable     {n}/{} shards (payload digest checked)", m.n),
        None => println!(
            "  payload      not checked — pass --deep to read every shard and count what is readable"
        ),
    }
    println!("  plaintext    {} bytes", m.plaintext_len);
    println!("  chunk        {} bytes", m.chunk_len());
    println!(
        "  key mode     {}",
        if m.mode == v2::marker::MODE_PASSWORD {
            "password"
        } else {
            "recipients"
        }
    );
    if m.kdf_m != 0 {
        println!(
            "  argon2id     m={} KiB, t={}, p={}",
            m.kdf_m, m.kdf_t, m.kdf_p
        );
    }
    println!("  container id {}", hex(&m.container_id));
    println!(
        "  status       {}",
        if openable {
            "openable"
        } else {
            "lost — not enough readable shards"
        }
    );
    Ok(())
}

/// Say how much memory a big file will want, before the system kills the process.
///
/// `seal` holds the plaintext, the container, the body and the shards at the
/// same time; a 60 MB file measured 374 MB of resident memory (~6x). On a small
/// machine the kernel answers with `Killed`, which reads like a crash and says
/// nothing about the cause. This is a note on stderr, not a limit: a machine
/// with the memory seals whatever it is given.
fn warn_if_large(cmd: &str, path: &str) {
    const NOTE_ABOVE: u64 = 64 * 1024 * 1024;
    const PEAK_FACTOR: u64 = 6;
    if let Ok(md) = fs::metadata(path) {
        if md.is_file() && md.len() > NOTE_ABOVE {
            eprintln!(
                "note: {} is {}, and {cmd} keeps it in memory — budget about {} of RAM",
                path,
                human(md.len()),
                human(md.len() * PEAK_FACTOR)
            );
        }
    }
}

fn json_report(r: &Report) -> String {
    let join = |v: &Vec<usize>| {
        v.iter()
            .map(|i| i.to_string())
            .collect::<Vec<_>>()
            .join(",")
    };
    let key_id = hex(&r.key_id);
    format!(
        concat!(
            "{{\"k\":{},\"parity\":{},\"n\":{},\"shard_size\":{},\"plaintext_size\":{},",
            "\"present\":[{}],\"missing\":[{}],\"damage_percent\":{:.1},",
            "\"key_id\":\"{}\",\"foreign_shards\":{},\"status\":\"{}\"}}"
        ),
        r.k,
        r.parity(),
        r.n,
        r.shard_len,
        r.plaintext_len,
        join(&r.present),
        join(&r.missing),
        r.damage_pct(),
        key_id,
        r.foreign_shards,
        if r.can_open() { "openable" } else { "lost" }
    )
}

/// `ksv self-update`: the only command that talks to a network, and only here.
#[cfg(feature = "self-update")]
fn cmd_self_update(rest: &[String]) -> Result<(), Fail> {
    use ksv::update::{Mode, Options};

    check_opts("self-update", rest, &["--check", "--yes", "--to"])?;
    let mode = if flag(rest, "--check") {
        Mode::Check
    } else if flag(rest, "--yes") {
        Mode::Install
    } else {
        Mode::Verify
    };
    let opts = Options {
        mode,
        tag: arg_val(rest, "--to", "--to"),
        ..Options::default()
    };

    let out = ksv::update::run(&opts, &ksv::update::Curl).map_err(|e| Fail::io(e.to_string()))?;

    if out.up_to_date {
        if out.ahead {
            println!(
                "ksv {} is newer than the latest release ({}) — nothing to install",
                out.current, out.latest
            );
        } else {
            println!("ksv {} is up to date", out.current);
        }
        return Ok(());
    }
    if mode == Mode::Check {
        println!("ksv {} installed, {} available", out.current, out.latest);
        return Ok(());
    }
    match &out.installed_to {
        Some(path) => {
            println!(
                "verified ksv {} against key {}",
                out.latest,
                ksv::update::RELEASE_KEY_FINGERPRINT
            );
            println!("installed {}  ->  {}", out.asset, path.display());
            println!("sha256 {}", out.sha256.as_deref().unwrap_or(""));
            #[cfg(windows)]
            println!(
                "the previous binary is left as ksv.old.exe; open a new terminal and run `ksv --version`"
            );
            #[cfg(not(windows))]
            println!("run `ksv --version` in a new shell");
        }
        None => {
            println!("verified ksv {}  ({})", out.latest, out.asset);
            println!("sha256 {}", out.sha256.as_deref().unwrap_or(""));
            println!("signing key {}", ksv::update::RELEASE_KEY_FINGERPRINT);
            println!("nothing installed — run `ksv self-update --yes` to replace this binary");
        }
    }
    Ok(())
}

/// Built without the `self-update` feature: say so instead of pretending.
#[cfg(not(feature = "self-update"))]
fn cmd_self_update(_rest: &[String]) -> Result<(), Fail> {
    Err(Fail::io(
        "this ksv was compiled without self-update (--no-default-features). \
         Update through the channel you installed from: cargo, scoop, winget, or a release archive.",
    ))
}

/// `ksv --selftest`: seal, armour, unarmour and open in one go, with no files
/// and no network. CI runs it on every target before the binary is packaged, so
/// "the build starts and round-trips" is checked rather than assumed.
fn selftest() -> Result<(), Fail> {
    let plain = b"keelspar selftest \xe2\x9c\x93 binary-safe: \0\x01\x02 \xf0\x9f\x94\x90".to_vec();
    let pw = Zeroizing::new(b"selftest-password".to_vec());
    let pw_bytes: &[u8] = pw.as_ref();
    let opts = SealOptions {
        k: 4,
        parity: 2,
        kdf: Kdf::fast(),
    };

    let container = seal(&plain, pw_bytes, &opts)?;
    let text = armor::armor(&container);
    let back = armor::dearmor(text.as_bytes()).map_err(|e| Fail::io(e.to_string()))?;
    if back != container {
        return Err(Fail::io(
            "armour round-trip changed the container".to_string(),
        ));
    }
    if open(&back, pw_bytes)? != plain {
        return Err(Fail::io("plaintext did not survive seal/open".to_string()));
    }

    let damaged = shred(&back, 2, 7);
    if open(&damaged, pw_bytes)? != plain {
        return Err(Fail::io(
            "two destroyed shards of six must still open".to_string(),
        ));
    }
    let report = inspect(&damaged)?;
    if !report.can_open() {
        return Err(Fail::io("inspect disagrees with open".to_string()));
    }
    let wrong = open(&damaged, b"not-the-password");
    if !matches!(wrong, Err(Error::WrongPassword)) {
        return Err(Fail::io(
            "a wrong password must be reported as such".to_string(),
        ));
    }

    println!(
        "selftest ok: {} bytes sealed, armoured, opened; still opens with 2 of {} shards \
         destroyed; a wrong password is refused",
        plain.len(),
        report.n
    );
    Ok(())
}

/// Shell completion scripts. Written out by hand: a completion generator crate
/// would add a build dependency to save a few hundred lines of static text.
fn completion(shell: &str) -> Result<(), Fail> {
    const BASH: &str = r#"# ksv completions for bash — put this in /etc/bash_completion.d/ksv or source it
_ksv() {
    local cur prev
    cur="${COMP_WORDS[COMP_CWORD]}"
    prev="${COMP_WORDS[COMP_CWORD-1]}"
    local commands="seal open verify scrub inspect repair shred passwd armor dearmor keygen pubkey self-update completion export-icon help"
    case "$prev" in
        -o|--out|--password-file|--new-password-file|--to|--count|--seed|--k|--parity)
            _filedir 2>/dev/null || COMPREPLY=( $(compgen -f -- "$cur") ); return ;;
        -p|--password|--new-password) return ;;
        completion) COMPREPLY=( $(compgen -W "bash zsh fish powershell" -- "$cur") ); return ;;
        seal|open|verify|scrub|inspect|repair|shred|passwd|armor|dearmor|keygen|pubkey)
            COMPREPLY=( $(compgen -f -- "$cur") ); return ;;
    esac
    if [[ "$cur" == -* ]]; then
        COMPREPLY=( $(compgen -W "--out --password --password-file --new-password --new-password-file --k --parity --fast-kdf --force --armor --json --stdout --quiet --progress --dry-run --ksv2 --chunk --to --key --check --yes --count --seed --deep --recursive --repair-dir --version --help" -- "$cur") ); return
    fi
    COMPREPLY=( $(compgen -W "$commands" -- "$cur") )
}
complete -F _ksv ksv
"#;

    const ZSH: &str = r#"# ksv completions for zsh — put this in a directory on $fpath as _ksv
#compdef ksv
_ksv() {
    local -a commands
    commands=(
        'seal:encrypt a file into a KSV1 container'
        'open:decrypt a container, armoured or binary'
        'verify:check a container without writing plaintext'
        'scrub:health-check files or a directory, exit 5 on repairable damage'
        'inspect:report geometry and damage, no password needed'
        'repair:rebuild all shards from the survivors'
        'shred:destroy shards on purpose, for testing recovery'
        'passwd:change the password without re-sealing by hand'
        'self-update:the only command that uses the network'
        'completion:print a completion script'
        'export-icon:write the window icon as a PNG'
    )
    if (( CURRENT == 2 )); then
        _describe 'command' commands
        return
    fi
    _arguments         '(-o --out)'{-o,--out}'[output file]:file:_files'         '(-p --password)'{-p,--password}'[password, or - for stdin]:password:'         '--password-file[read the password from a file]:file:_files'         '--new-password[the new password for passwd]:password:'         '--new-password-file[read the new password from a file]:file:_files'         '--k[data shards]:n:' '--parity[parity shards]:m:'         '--fast-kdf[cheap Argon2id, tests only]'         '--force[overwrite an existing output file]'         '--armor[write paste-safe text instead of binary]'         '--json[machine-readable output]'         '--stdout[write the plaintext to stdout]'         '--quiet[no summary]'         '--deep[inspect: read every payload instead of trusting markers]'         '*:file:_files'
}
_ksv "$@"
"#;

    const FISH: &str = r#"# ksv completions for fish — put this in ~/.config/fish/completions/ksv.fish
complete -c ksv -f
for cmd in seal open verify scrub inspect repair shred passwd self-update completion export-icon
    complete -c ksv -n "__fish_use_subcommand" -a $cmd
end
complete -c ksv -n "__fish_seen_subcommand_from seal open verify scrub inspect repair shred passwd" -a "(__fish_complete_path)"
complete -c ksv -s o -l out -d 'output file' -r -F
complete -c ksv -s p -l password -d 'password, or - for stdin' -r
complete -c ksv -l password-file -d 'read the password from a file' -r -F
complete -c ksv -l k -d 'data shards' -r
complete -c ksv -l parity -d 'parity shards' -r
complete -c ksv -l fast-kdf -d 'cheap Argon2id, tests only'
complete -c ksv -l force -d 'overwrite an existing output file'
complete -c ksv -l armor -d 'write paste-safe text'
complete -c ksv -l json -d 'machine-readable output'
complete -c ksv -l stdout -d 'write the plaintext to stdout'
complete -c ksv -l new-password -d 'the new password for passwd' -r
complete -c ksv -l new-password-file -d 'read the new password from a file' -r -F
complete -c ksv -l quiet -d 'no summary'
complete -c ksv -l deep -d 'inspect: read every payload instead of trusting markers'
complete -c ksv -n "__fish_seen_subcommand_from completion" -a "bash zsh fish powershell"
"#;

    const POWERSHELL: &str = r#"# ksv completions for PowerShell — dot-source this file from your $PROFILE
Register-ArgumentCompleter -Native -CommandName ksv -ScriptBlock {
    param($wordToComplete, $commandAst, $cursorPosition)
    $commands = 'seal','open','verify','inspect','repair','shred','passwd','self-update','completion','export-icon','help'
    $options  = '--out','--password','--password-file','--new-password','--new-password-file',
                '--k','--parity','--fast-kdf','--force','--armor','--json','--stdout','--quiet',
                '--deep','--check','--yes','--to','--count','--seed','--version','--help'
    $words = $commandAst.CommandElements | ForEach-Object { $_.ToString() }
    $pool = if ($words.Count -le 2) { $commands } else { $options }
    $pool | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
        [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
    }
}
"#;

    let script = match shell {
        "bash" => BASH,
        "zsh" => ZSH,
        "fish" => FISH,
        "powershell" | "pwsh" => POWERSHELL,
        other => {
            return Err(Fail::usage(format!(
                "completion: unknown shell {other} — use bash, zsh, fish or powershell"
            )))
        }
    };
    print!("{script}");
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(f) => {
            // An empty message means the command already printed what it had to
            // say and only the exit code carries new information.
            if !f.msg.is_empty() {
                eprintln!("error: {}", f.msg);
            }
            ExitCode::from(f.code)
        }
    }
}

fn run() -> Result<(), Fail> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        // First contact: someone typed the name to find out what it is. Show the
        // mark, then the commands — and only when a person is actually looking.
        if banner::is_interactive() {
            print!(
                "{}",
                banner::banner(banner::wants_color(), env!("CARGO_PKG_VERSION"))
            );
            println!();
        }
        print!("{USAGE}");
        return Ok(());
    }
    let cmd = args[1].as_str();
    let rest = &args[2..];

    if cmd == "--selftest" {
        return selftest();
    }

    match cmd {
        "completion" => {
            check_opts("completion", rest, &[])?;
            let shell = one_operand("completion", rest, &[])?;
            completion(&shell)
        }

        "export-icon" => {
            check_opts("export-icon", rest, &[])?;
            let path = one_operand("export-icon", rest, &[])?;
            let png = ksv::icon::png();
            write_out(&path, &png, flag(rest, "--force"))?;
            println!(
                "wrote {path}  ({}x{}, {} bytes)",
                ksv::icon::SIZE,
                ksv::icon::SIZE,
                png.len()
            );
            Ok(())
        }

        "-h" | "--help" | "help" => {
            print!("{USAGE}");
            Ok(())
        }

        "-V" | "--version" | "version" => {
            println!("ksv {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }

        "seal" => {
            check_opts(
                "seal",
                rest,
                &[
                    "-o",
                    "--out",
                    "-p",
                    "--password",
                    "--password-file",
                    "--k",
                    "--parity",
                    "--fast-kdf",
                    "--force",
                    "--armor",
                    "--quiet",
                    "--json",
                    "--progress",
                    "--dry-run",
                    "--ksv2",
                    "--chunk",
                    "--to",
                ],
            )?;
            let input = one_operand("seal", rest, &[])?;
            let out =
                arg_val(rest, "-o", "--out").ok_or_else(|| Fail::usage("seal: missing -o"))?;
            let to_specs = all_vals(rest, "--to");
            if !to_specs.is_empty() && !flag(rest, "--ksv2") {
                return Err(Fail::usage(
                    "seal --to needs --ksv2: KSV1 has no recipient slots, and adding one to a \
                     frozen format is how formats stop being frozen",
                ));
            }
            if !to_specs.is_empty()
                && (arg_val(rest, "-p", "--password").is_some()
                    || arg_val(rest, "--password-file", "--password-file").is_some())
            {
                return Err(Fail::usage(
                    "seal: --to and a password are two different key modes — pick one",
                ));
            }
            let mut recipients = Vec::new();
            for spec in &to_specs {
                recipients.push(load_public_key(spec)?);
            }
            let pw = if recipients.is_empty() {
                let pw = Zeroizing::new(password("seal", rest)?);
                warn_weak_password(&pw, rest);
                pw
            } else {
                Zeroizing::new(String::new())
            };
            let k: usize = arg_val(rest, "--k", "--k")
                .unwrap_or_else(|| "8".into())
                .parse()
                .map_err(|_| Fail::usage("seal: bad --k"))?;
            let parity: usize = arg_val(rest, "--parity", "--parity")
                .unwrap_or_else(|| "2".into())
                .parse()
                .map_err(|_| Fail::usage("seal: bad --parity"))?;
            let kdf = if flag(rest, "--fast-kdf") {
                Kdf::fast()
            } else {
                Kdf::default()
            };
            refuse_in_place("seal", &input, &out)?;
            ensure_writable(&out, rest)?;

            if flag(rest, "--ksv2") {
                return seal_v2(&input, &out, pw.as_bytes(), k, parity, &recipients, rest);
            }

            warn_if_large("seal", &input);
            let mut prog = Progress::auto(
                flag(rest, "--progress"),
                flag(rest, "--quiet") || flag(rest, "--json"),
            );
            let plain = read_with_progress(&input, &mut prog)?;
            let t0 = std::time::Instant::now();
            let container = seal_with(
                &plain,
                pw.as_bytes(),
                &SealOptions { k, parity, kdf },
                &mut |name| prog.phase(name),
            )?;
            let dt = t0.elapsed();
            let container_len = container.len();
            let payload = if flag(rest, "--armor") {
                armor::armor(&container).into_bytes()
            } else {
                container
            };
            if flag(rest, "--dry-run") {
                prog.clear();
                println!(
                    "dry run: would write {out} ({} bytes, {} data + {parity} parity shards)",
                    payload.len(),
                    k
                );
                return Ok(());
            }
            write_out_with_progress(&out, &payload, flag(rest, "--force"), &mut prog)?;
            prog.clear();

            if flag(rest, "--json") {
                println!(
                    concat!(
                        "{{\"ok\":true,\"input\":{},\"out\":{},\"plaintext_size\":{},",
                        "\"container_size\":{},\"written_size\":{},\"armor\":{},",
                        "\"k\":{},\"parity\":{},\"n\":{},\"ms\":{:.1}}}"
                    ),
                    json_str(&input),
                    json_str(&out),
                    plain.len(),
                    container_len,
                    payload.len(),
                    flag(rest, "--armor"),
                    k,
                    parity,
                    k + parity,
                    dt.as_secs_f64() * 1000.0
                );
                return Ok(());
            }
            if !flag(rest, "--quiet") {
                println!("sealed  {input}  ->  {out}");
                println!("  plaintext      {} bytes", plain.len());
                println!(
                    "  container      {} bytes  ({:.2}x overhead)",
                    container_len,
                    container_len as f64 / plain.len().max(1) as f64
                );
                if flag(rest, "--armor") {
                    // Two different numbers: the container is what the bytes cost,
                    // the armour is what pasting them as text costs.
                    println!(
                        "  armour         {} bytes of base64 text, paste-safe (open reads it back)",
                        payload.len()
                    );
                }
                println!(
                    "  shards         {k} data + {parity} parity = {} total",
                    k + parity
                );
                println!("  survivable     loss of any {parity} shard(s)");
                println!("  time           {:.1} ms", dt.as_secs_f64() * 1000.0);
            }
            Ok(())
        }

        "open" => {
            check_opts(
                "open",
                rest,
                &[
                    "-o",
                    "--out",
                    "-p",
                    "--password",
                    "--password-file",
                    "--force",
                    "--stdout",
                    "--quiet",
                    "--json",
                    "--progress",
                    "--dry-run",
                    "--key",
                ],
            )?;
            let input = one_operand("open", rest, &[])?;
            let out = arg_val(rest, "-o", "--out");
            let to_stdout = flag(rest, "--stdout");
            // The plaintext and a JSON object cannot share stdout: one of them
            // would corrupt the other, so the combination is refused rather
            // than silently dropping the report.
            if to_stdout && flag(rest, "--json") {
                return Err(Fail::usage(
                    "open: --stdout and --json both want stdout — pick one",
                ));
            }
            match (&out, to_stdout) {
                (Some(_), true) => {
                    return Err(Fail::usage("open: give either -o or --stdout, not both"))
                }
                (None, false) => {
                    return Err(Fail::usage(
                        "open: missing -o (or --stdout to pipe the plaintext)",
                    ))
                }
                _ => {}
            }
            let key_path = arg_val(rest, "--key", "--key");
            if key_path.is_some()
                && (arg_val(rest, "-p", "--password").is_some()
                    || arg_val(rest, "--password-file", "--password-file").is_some())
            {
                return Err(Fail::usage(
                    "open: --key and a password are two key modes — pick one",
                ));
            }
            let pw = if key_path.is_some() {
                Zeroizing::new(String::new())
            } else {
                Zeroizing::new(password("open", rest)?)
            };
            if let Some(out) = &out {
                refuse_in_place("open", &input, out)?;
                ensure_writable(out, rest)?;
            }

            // KSV2 opens as a stream: the whole point of the format is that a
            // 100 GB container does not need 100 GB of RAM.
            if head_is_ksv2(&input)? {
                let out_path = out.clone().unwrap_or_default();
                return open_v2(
                    &input,
                    &out_path,
                    pw.as_bytes(),
                    key_path.as_deref(),
                    to_stdout,
                    rest,
                );
            }
            if key_path.is_some() {
                return Err(Fail::usage(
                    "open --key: this is a KSV1 container — recipient keys exist only in KSV2",
                ));
            }

            warn_if_large("open", &input);
            let mut prog = Progress::auto(
                flag(rest, "--progress"),
                flag(rest, "--quiet") || flag(rest, "--json"),
            );
            let raw = read_with_progress(&input, &mut prog)?;
            let buf = maybe_dearmor(&raw, &input)?;
            let t0 = std::time::Instant::now();
            let plain = open_with(&buf, pw.as_bytes(), &mut |name| prog.phase(name))?;
            let dt = t0.elapsed();

            if flag(rest, "--dry-run") {
                prog.clear();
                match &out {
                    Some(path) => {
                        println!("dry run: would write {} bytes to {path}", plain.len())
                    }
                    None => println!("dry run: would write {} bytes to stdout", plain.len()),
                }
                return Ok(());
            }
            if to_stdout {
                // Bytes only: anything human goes to stderr so `| tar x` works.
                prog.clear();
                use std::io::Write as _;
                let mut stdout = std::io::stdout().lock();
                stdout
                    .write_all(&plain)
                    .and_then(|_| stdout.flush())
                    .map_err(|e| Fail::io(format!("write to stdout: {e}")))?;
                if !flag(rest, "--quiet") {
                    eprintln!(
                        "opened  {}  ->  stdout ({} bytes, {:.1} ms)",
                        input,
                        plain.len(),
                        dt.as_secs_f64() * 1000.0
                    );
                }
                return Ok(());
            }
            let out = out.unwrap_or_default();
            write_out_with_progress(&out, &plain, flag(rest, "--force"), &mut prog)?;
            prog.clear();
            if flag(rest, "--json") {
                println!(
                    "{{\"ok\":true,\"input\":{},\"out\":{},\"plaintext_size\":{},\"ms\":{:.1}}}",
                    json_str(&input),
                    json_str(&out),
                    plain.len(),
                    dt.as_secs_f64() * 1000.0
                );
                return Ok(());
            }
            if !flag(rest, "--quiet") {
                println!("opened  {input}  ->  {out}");
                println!("  plaintext      {} bytes", plain.len());
                println!("  time           {:.1} ms", dt.as_secs_f64() * 1000.0);
            }
            Ok(())
        }

        "verify" => {
            check_opts(
                "verify",
                rest,
                &[
                    "-p",
                    "--password",
                    "--password-file",
                    "--json",
                    "--quiet",
                    "--progress",
                    "--key",
                ],
            )?;
            let input = one_operand("verify", rest, &[])?;
            let pw = if arg_val(rest, "--key", "--key").is_some() {
                Zeroizing::new(String::new())
            } else {
                Zeroizing::new(password("verify", rest)?)
            };
            warn_if_large("verify", &input);
            let mut prog = Progress::auto(
                flag(rest, "--progress"),
                flag(rest, "--quiet") || flag(rest, "--json"),
            );
            if head_is_ksv2(&input)? {
                let key_path = arg_val(rest, "--key", "--key");
                return verify_v2(&input, pw.as_bytes(), key_path.as_deref(), rest);
            }
            let raw = read_with_progress(&input, &mut prog)?;
            let buf = maybe_dearmor(&raw, &input)?;
            let report = inspect(&buf)?;
            let t0 = std::time::Instant::now();
            // The plaintext is decrypted in memory and dropped: this is the
            // question "is my backup still good?" and it must not answer by
            // leaving a decrypted copy on the disk.
            let plain = open_with(&buf, pw.as_bytes(), &mut |name| prog.phase(name))?;
            let dt = t0.elapsed();
            prog.clear();
            let size = plain.len();
            drop(plain);

            if flag(rest, "--json") {
                let missing = format!(
                    "[{}]",
                    report
                        .missing
                        .iter()
                        .map(|i| i.to_string())
                        .collect::<Vec<_>>()
                        .join(",")
                );
                println!(
                    concat!(
                        "{{\"ok\":true,\"file\":{},\"plaintext_size\":{},\"k\":{},",
                        "\"parity\":{},\"n\":{},\"present\":{},\"missing\":{},",
                        "\"foreign_shards\":{},\"key_id\":{},\"ms\":{:.1}}}"
                    ),
                    json_str(&input),
                    size,
                    report.k,
                    report.parity(),
                    report.n,
                    report.present.len(),
                    missing,
                    report.foreign_shards,
                    json_str(&hex(&report.key_id)),
                    dt.as_secs_f64() * 1000.0
                );
                return Ok(());
            }
            if !flag(rest, "--quiet") {
                println!("verified  {input}  ok");
                println!("  plaintext      {size} bytes  (decrypted in memory, nothing written)");
                println!(
                    "  shards         {}/{} present",
                    report.present.len(),
                    report.n
                );
                if report.foreign_shards > 0 {
                    println!(
                        "  foreign        {} shard(s) from another container ignored",
                        report.foreign_shards
                    );
                }
                println!("  key id         {}", hex(&report.key_id));
                println!("  time           {:.1} ms", dt.as_secs_f64() * 1000.0);
            }
            Ok(())
        }

        // `age -a` / `age -d` without the ceremony: two commands that only move
        // a container between its binary and its paste-safe form, for people who
        // sealed before deciding how to send the file.
        "keygen" => keygen(rest),

        // `age-keygen -y` in this dialect: recover the public half from the
        // secret file, so losing the .pub is an inconvenience and not a new key.
        "pubkey" => {
            check_opts("pubkey", rest, &["--json", "--quiet"])?;
            let path = one_operand("pubkey", rest, &[])?;
            let sk = load_secret_key(&path)?;
            let line = sk.public().to_text()?;
            if flag(rest, "--quiet") {
                println!("{line}");
                return Ok(());
            }
            if flag(rest, "--json") {
                println!(
                    "{{\"ok\":true,\"fingerprint\":\"{}\",\"public_key\":\"{line}\"}}",
                    sk.fingerprint()
                );
                return Ok(());
            }
            println!("fingerprint  {}", sk.fingerprint());
            println!("public key   {line}");
            Ok(())
        }

        "armor" => {
            check_opts("armor", rest, &["-o", "--out", "--force", "--dry-run"])?;
            let input = one_operand("armor", rest, &[])?;
            let out = arg_val(rest, "-o", "--out").unwrap_or_else(|| format!("{input}.asc"));
            refuse_in_place("armor", &input, &out)?;
            ensure_writable(&out, rest)?;
            let raw = fs::read(&input).map_err(|e| Fail::io(format!("read {input}: {e}")))?;
            let container = maybe_dearmor(&raw, &input)?;
            let text = armor::armor(&container);
            if flag(rest, "--dry-run") {
                println!("dry run: would write {out} ({} bytes of text)", text.len());
                return Ok(());
            }
            write_out(&out, text.as_bytes(), flag(rest, "--force"))?;
            println!("armoured  {input}  ->  {out}");
            println!("  container      {} bytes", container.len());
            println!("  text           {} bytes, paste-safe", text.len());
            Ok(())
        }

        "dearmor" => {
            check_opts("dearmor", rest, &["-o", "--out", "--force", "--dry-run"])?;
            let input = one_operand("dearmor", rest, &[])?;
            let out = arg_val(rest, "-o", "--out").unwrap_or_else(|| format!("{input}.ksv"));
            refuse_in_place("dearmor", &input, &out)?;
            ensure_writable(&out, rest)?;
            let raw = fs::read(&input).map_err(|e| Fail::io(format!("read {input}: {e}")))?;
            if !armor::is_armored(&raw) {
                return Err(Fail::usage(format!(
                    "dearmor: {input} is not armoured — it does not start with BEGIN KSV MESSAGE"
                )));
            }
            let container =
                armor::dearmor(&raw).map_err(|e| Fail::usage(format!("dearmor: {e}")))?;
            if flag(rest, "--dry-run") {
                println!("dry run: would write {out} ({} bytes)", container.len());
                return Ok(());
            }
            write_out(&out, &container, flag(rest, "--force"))?;
            println!("dearmoured  {input}  ->  {out}");
            println!("  container      {} bytes", container.len());
            Ok(())
        }

        // Changing a password without changing anything else the user knows:
        // same geometry, same format, same output path.
        "passwd" => {
            check_opts(
                "passwd",
                rest,
                &[
                    "-o",
                    "--out",
                    "-p",
                    "--password",
                    "--password-file",
                    "--new-password",
                    "--new-password-file",
                    "--force",
                    "--quiet",
                    "--json",
                ],
            )?;
            let input = one_operand("passwd", rest, &[])?;
            let out = arg_val(rest, "-o", "--out").unwrap_or_else(|| input.clone());
            let old = password("passwd", rest)?;
            let new = new_password(rest)?;
            if old == new {
                return Err(Fail::usage(
                    "passwd: the new password is the same as the old one — nothing would change",
                ));
            }
            warn_weak_password(&new, rest);
            let probe = read_head(&input)?;
            if armor::is_armored(&probe) {
                return Err(Fail::usage(
                    "passwd: this is an armoured container — `ksv dearmor` it, change the \
                     password, and armour it again",
                ));
            }
            if probe.starts_with(&v2::marker::FP) {
                passwd_v2(&input, &out, rest, &old, &new)
            } else {
                passwd_v1(&input, &out, rest, &old, &new)
            }
        }

        "inspect" => {
            check_opts("inspect", rest, &["--json", "--quiet", "--deep"])?;
            let input = one_operand("inspect", rest, &[])?;
            let raw = fs::read(&input).map_err(|e| Fail::io(format!("read {input}: {e}")))?;
            let buf = maybe_dearmor(&raw, &input)?;
            if buf.starts_with(&v2::marker::FP) {
                return inspect_v2(&mut std::io::Cursor::new(buf), rest);
            }
            let r = inspect(&buf)?;
            if flag(rest, "--json") {
                println!("{}", json_report(&r));
                return lost_status(r.can_open());
            }
            // `--quiet` is for the cron job that only wants the exit code: the
            // documentation promised it before the code had it, which is the one
            // kind of documentation bug that actually breaks a script.
            if flag(rest, "--quiet") {
                return lost_status(r.can_open());
            }
            println!("container   {input}");
            println!(
                "  geometry     {} data + {} parity = {} shards",
                r.k,
                r.parity(),
                r.n
            );
            println!("  shard size   {} bytes", r.shard_len);
            println!("  plaintext    {} bytes", r.plaintext_len);
            println!(
                "  markers      {}/{} intact (the payloads are checked by `ksv verify`)",
                r.present.len(),
                r.n
            );
            println!("  missing      {:?}", r.missing);
            if r.foreign_shards > 0 {
                println!(
                    "  foreign      {} shard(s) from another container ignored",
                    r.foreign_shards
                );
            }
            println!("  damage       {:.1}%", r.damage_pct());
            println!("  key id       {}", hex(&r.key_id));
            println!(
                "  status       {}",
                if r.can_open() {
                    "openable — enough shards survive"
                } else {
                    "LOST — not enough shards"
                }
            );
            // The report is printed, then the exit code says what a script needs
            // to know: `4` is the code the table gives to "the data is lost", and
            // `open` already answers `4` for the same file. Reporting a readable
            // status and then exiting 0 left scripts with no way to tell the two
            // apart except by grepping text.
            lost_status(r.can_open())
        }

        "repair" => {
            check_opts(
                "repair",
                rest,
                &["-o", "--out", "--force", "--progress", "--dry-run"],
            )?;
            let input = one_operand("repair", rest, &[])?;
            let out_repair =
                arg_val(rest, "-o", "--out").ok_or_else(|| Fail::usage("repair: missing -o"))?;
            refuse_in_place("repair", &input, &out_repair)?;
            ensure_writable(&out_repair, rest)?;
            if head_is_ksv2(&input)? {
                return repair_v2(&input, &out_repair, rest);
            }
            let out =
                arg_val(rest, "-o", "--out").ok_or_else(|| Fail::usage("repair: missing -o"))?;
            refuse_in_place("repair", &input, &out)?;
            ensure_writable(&out, rest)?;
            let mut prog = Progress::auto(flag(rest, "--progress"), false);
            let buf = read_with_progress(&input, &mut prog)?;
            let before = inspect(&buf)?;
            prog.phase("repairing");
            let fixed = repair(&buf)?;
            let after = inspect(&fixed)?;
            if flag(rest, "--dry-run") {
                prog.clear();
                println!(
                    "dry run: would write {out} ({} bytes, {} -> {} shards present)",
                    fixed.len(),
                    before.present.len(),
                    after.present.len()
                );
                return Ok(());
            }
            write_out_with_progress(&out, &fixed, flag(rest, "--force"), &mut prog)?;
            prog.clear();
            println!("repaired  {input}  ->  {out}");
            println!(
                "  before       {}/{} shards present",
                before.present.len(),
                before.n
            );
            println!(
                "  after        {}/{} shards present",
                after.present.len(),
                after.n
            );
            println!("  note         repair never needed the password — ciphertext only");
            Ok(())
        }

        "shred" => {
            check_opts(
                "shred",
                rest,
                &[
                    "-o",
                    "--out",
                    "--count",
                    "--seed",
                    "--force",
                    "--progress",
                    "--dry-run",
                ],
            )?;
            let input = one_operand("shred", rest, &[])?;
            if head_is_ksv2(&input)? {
                let out_shred =
                    arg_val(rest, "-o", "--out").ok_or_else(|| Fail::usage("shred: missing -o"))?;
                refuse_in_place("shred", &input, &out_shred)?;
                ensure_writable(&out_shred, rest)?;
                let count: usize = arg_val(rest, "--count", "--count")
                    .unwrap_or_else(|| "2".into())
                    .parse()
                    .map_err(|_| Fail::usage("shred: bad --count"))?;
                let seed: u64 = arg_val(rest, "--seed", "--seed")
                    .unwrap_or_else(|| "1".into())
                    .parse()
                    .map_err(|_| Fail::usage("shred: bad --seed"))?;
                return shred_v2(&input, &out_shred, count, seed, rest);
            }
            let out =
                arg_val(rest, "-o", "--out").ok_or_else(|| Fail::usage("shred: missing -o"))?;
            let count: usize = arg_val(rest, "--count", "--count")
                .unwrap_or_else(|| "2".into())
                .parse()
                .map_err(|_| Fail::usage("shred: bad --count"))?;
            let seed: u64 = arg_val(rest, "--seed", "--seed")
                .unwrap_or_else(|| "1".into())
                .parse()
                .map_err(|_| Fail::usage("shred: bad --seed"))?;
            if count == 0 {
                return Err(Fail::usage(
                    "shred: --count must be at least 1 — nothing would be destroyed",
                ));
            }
            refuse_in_place("shred", &input, &out)?;
            ensure_writable(&out, rest)?;
            let mut prog = Progress::auto(flag(rest, "--progress"), false);
            let buf = read_with_progress(&input, &mut prog)?;
            // Destroying what is not there is a no-op that must not read as
            // success: `--count 999999` on a 10-shard container used to print
            // "shredded 999999 shard(s)".
            let present = inspect(&buf)?.present.len();
            prog.phase("destroying shards");
            let damaged = shred(&buf, count, seed);
            if flag(rest, "--dry-run") {
                prog.clear();
                println!("dry run: would write {out} with {count} of {present} shard(s) destroyed");
                return Ok(());
            }
            write_out_with_progress(&out, &damaged, flag(rest, "--force"), &mut prog)?;
            prog.clear();
            println!(
                "shredded {} of {present} shard(s) at seed {seed}  ->  {out}",
                count.min(present)
            );
            Ok(())
        }

        "scrub" => cmd_scrub(rest),

        "self-update" => cmd_self_update(rest),

        other => Err(Fail::usage(format!("unknown command: {other}\n\n{USAGE}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::human;

    #[test]
    fn sizes_read_like_sizes() {
        assert_eq!(human(0), "0 B");
        assert_eq!(human(512), "512 B");
        assert_eq!(human(1024), "1.0 KiB");
        assert_eq!(human(60_000_000), "57.2 MiB");
        assert_eq!(human(6 * 1024 * 1024 * 1024), "6.0 GiB");
    }
}
