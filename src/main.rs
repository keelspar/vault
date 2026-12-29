// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Keelspar

use std::fs;
use std::io::{Read, Write};
use std::path::Path;
use std::process::ExitCode;

use ksv::banner;
use ksv::{armor, inspect, open, repair, seal, shred, Error, Kdf, Report, SealOptions};
use zeroize::Zeroizing;

const USAGE: &str = "\
Keelspar Vault — self-healing encrypted container (KSV1)

USAGE:
  ksv seal <input> -o <out.ksv> [password] [--k 8] [--parity 2] [--fast-kdf] [--armor]
  ksv open <in.ksv> (-o <output> | --stdout) [password]
  ksv verify <in.ksv> [password] [--quiet] [--json]
  ksv inspect <in.ksv> [--json] [--quiet]
  ksv repair <in.ksv> -o <out.ksv>
  ksv shred <in.ksv> -o <damaged.ksv> --count 2 [--seed 7]
  ksv self-update [--check] [--yes] [--to <tag>]
  ksv completion <bash|zsh|fish|powershell>
  ksv export-icon <icon.png>
  ksv --selftest
  ksv --version
  ksv --help

PASSWORD (seal and open, one of):
  -p, --password <pass>   password on the command line (visible in history)
  -p -                    read the password from stdin
      --password-file <f> read the password from the first line of a file

OPTIONS:
  -o, --out <path>   output file
      --k <n>        data shards            (default 8)
      --parity <m>   parity shards          (default 2)
      --fast-kdf     cheap Argon2id params — demos and tests only
      --count <n>    shards to destroy (shred)
      --seed <n>     deterministic shred seed
      --force        overwrite the output file if it already exists
      --json         machine-readable output (inspect, seal, open, verify)
      --stdout       write the plaintext to stdout instead of a file (open)
      --quiet        no summary, only errors — for scripts (seal, open, verify)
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
            Error::WrongPassword => 3,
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
        f.write_all(data)
            .map_err(|e| Fail::io(format!("write {}: {e}", tmp.display())))?;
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
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = bytes as f64;
    let mut unit = 0;
    while v >= 1024.0 && unit + 1 < UNITS.len() {
        v /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{v:.1} {}", UNITS[unit])
    }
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
    local commands="seal open verify inspect repair shred self-update completion export-icon help"
    case "$prev" in
        -o|--out|--password-file|--to|--count|--seed|--k|--parity)
            _filedir 2>/dev/null || COMPREPLY=( $(compgen -f -- "$cur") ); return ;;
        -p|--password) return ;;
        completion) COMPREPLY=( $(compgen -W "bash zsh fish powershell" -- "$cur") ); return ;;
        seal|open|verify|inspect|repair|shred)
            COMPREPLY=( $(compgen -f -- "$cur") ); return ;;
    esac
    if [[ "$cur" == -* ]]; then
        COMPREPLY=( $(compgen -W "--out --password --password-file --k --parity --fast-kdf --force --armor --json --stdout --quiet --check --yes --to --count --seed --version --help" -- "$cur") ); return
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
        'inspect:report geometry and damage, no password needed'
        'repair:rebuild all shards from the survivors'
        'shred:destroy shards on purpose, for testing recovery'
        'self-update:the only command that uses the network'
        'completion:print a completion script'
        'export-icon:write the window icon as a PNG'
    )
    if (( CURRENT == 2 )); then
        _describe 'command' commands
        return
    fi
    _arguments         '(-o --out)'{-o,--out}'[output file]:file:_files'         '(-p --password)'{-p,--password}'[password, or - for stdin]:password:'         '--password-file[read the password from a file]:file:_files'         '--k[data shards]:n:' '--parity[parity shards]:m:'         '--fast-kdf[cheap Argon2id, tests only]'         '--force[overwrite an existing output file]'         '--armor[write paste-safe text instead of binary]'         '--json[machine-readable output]'         '--stdout[write the plaintext to stdout]'         '--quiet[no summary]'         '*:file:_files'
}
_ksv "$@"
"#;

    const FISH: &str = r#"# ksv completions for fish — put this in ~/.config/fish/completions/ksv.fish
complete -c ksv -f
for cmd in seal open verify inspect repair shred self-update completion export-icon
    complete -c ksv -n "__fish_use_subcommand" -a $cmd
end
complete -c ksv -n "__fish_seen_subcommand_from seal open verify inspect repair shred" -a "(__fish_complete_path)"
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
complete -c ksv -l quiet -d 'no summary'
complete -c ksv -n "__fish_seen_subcommand_from completion" -a "bash zsh fish powershell"
"#;

    const POWERSHELL: &str = r#"# ksv completions for PowerShell — dot-source this file from your $PROFILE
Register-ArgumentCompleter -Native -CommandName ksv -ScriptBlock {
    param($wordToComplete, $commandAst, $cursorPosition)
    $commands = 'seal','open','verify','inspect','repair','shred','self-update','completion','export-icon','help'
    $options  = '--out','--password','--password-file','--k','--parity','--fast-kdf','--force',
                '--armor','--json','--stdout','--quiet','--check','--yes','--to','--count','--seed',
                '--version','--help'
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
                ],
            )?;
            let input = one_operand("seal", rest, &[])?;
            let out =
                arg_val(rest, "-o", "--out").ok_or_else(|| Fail::usage("seal: missing -o"))?;
            let pw = Zeroizing::new(password("seal", rest)?);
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

            warn_if_large("seal", &input);
            let plain = fs::read(&input).map_err(|e| Fail::io(format!("read {input}: {e}")))?;
            let t0 = std::time::Instant::now();
            let container = seal(&plain, pw.as_bytes(), &SealOptions { k, parity, kdf })?;
            let dt = t0.elapsed();
            let container_len = container.len();
            let payload = if flag(rest, "--armor") {
                armor::armor(&container).into_bytes()
            } else {
                container
            };
            write_out(&out, &payload, flag(rest, "--force"))?;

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
                println!("sealed  {}  ->  {}", input, out);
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
            let pw = Zeroizing::new(password("open", rest)?);
            if let Some(out) = &out {
                refuse_in_place("open", &input, out)?;
                ensure_writable(out, rest)?;
            }

            warn_if_large("open", &input);
            let raw = fs::read(&input).map_err(|e| Fail::io(format!("read {input}: {e}")))?;
            let buf = maybe_dearmor(&raw, &input)?;
            let t0 = std::time::Instant::now();
            let plain = open(&buf, pw.as_bytes())?;
            let dt = t0.elapsed();

            if to_stdout {
                // Bytes only: anything human goes to stderr so `| tar x` works.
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
            write_out(&out, &plain, flag(rest, "--force"))?;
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
                println!("opened  {}  ->  {}", input, out);
                println!("  plaintext      {} bytes", plain.len());
                println!("  time           {:.1} ms", dt.as_secs_f64() * 1000.0);
            }
            Ok(())
        }

        "verify" => {
            check_opts(
                "verify",
                rest,
                &["-p", "--password", "--password-file", "--json", "--quiet"],
            )?;
            let input = one_operand("verify", rest, &[])?;
            let pw = Zeroizing::new(password("verify", rest)?);
            warn_if_large("verify", &input);
            let raw = fs::read(&input).map_err(|e| Fail::io(format!("read {input}: {e}")))?;
            let buf = maybe_dearmor(&raw, &input)?;
            let report = inspect(&buf)?;
            let t0 = std::time::Instant::now();
            // The plaintext is decrypted in memory and dropped: this is the
            // question "is my backup still good?" and it must not answer by
            // leaving a decrypted copy on the disk.
            let plain = open(&buf, pw.as_bytes())?;
            let dt = t0.elapsed();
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
                println!("verified  {}  ok", input);
                println!(
                    "  plaintext      {} bytes  (decrypted in memory, nothing written)",
                    size
                );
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

        "inspect" => {
            check_opts("inspect", rest, &["--json", "--quiet"])?;
            let input = one_operand("inspect", rest, &[])?;
            let raw = fs::read(&input).map_err(|e| Fail::io(format!("read {input}: {e}")))?;
            let buf = maybe_dearmor(&raw, &input)?;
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
            println!("  present      {}/{}", r.present.len(), r.n);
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
            check_opts("repair", rest, &["-o", "--out", "--force"])?;
            let input = one_operand("repair", rest, &[])?;
            let out =
                arg_val(rest, "-o", "--out").ok_or_else(|| Fail::usage("repair: missing -o"))?;
            refuse_in_place("repair", &input, &out)?;
            ensure_writable(&out, rest)?;
            let buf = fs::read(&input).map_err(|e| Fail::io(format!("read {input}: {e}")))?;
            let before = inspect(&buf)?;
            let fixed = repair(&buf)?;
            let after = inspect(&fixed)?;
            write_out(&out, &fixed, flag(rest, "--force"))?;
            println!("repaired  {}  ->  {}", input, out);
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
                &["-o", "--out", "--count", "--seed", "--force"],
            )?;
            let input = one_operand("shred", rest, &[])?;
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
            let buf = fs::read(&input).map_err(|e| Fail::io(format!("read {input}: {e}")))?;
            // Destroying what is not there is a no-op that must not read as
            // success: `--count 999999` on a 10-shard container used to print
            // "shredded 999999 shard(s)".
            let present = inspect(&buf)?.present.len();
            let damaged = shred(&buf, count, seed);
            write_out(&out, &damaged, flag(rest, "--force"))?;
            println!(
                "shredded {} of {present} shard(s) at seed {seed}  ->  {out}",
                count.min(present)
            );
            Ok(())
        }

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
