// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Keelspar

use std::fs;
use std::io::{Read, Write};
use std::path::Path;
use std::process::ExitCode;

use ksv::{inspect, open, repair, seal, shred, Error, Kdf, Report, SealOptions};
use zeroize::Zeroizing;

const USAGE: &str = "\
Keelspar Vault — self-healing encrypted container (KSV1)

USAGE:
  ksv seal <input> -o <out.ksv> [password] [--k 8] [--parity 2] [--fast-kdf]
  ksv open <in.ksv> -o <output> [password]
  ksv inspect <in.ksv> [--json]
  ksv repair <in.ksv> -o <out.ksv>
  ksv shred <in.ksv> -o <damaged.ksv> --count 2 [--seed 7]
  ksv self-update [--check] [--yes] [--to <tag>]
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
      --json         machine-readable output (inspect)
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
            Error::NotEnoughShards { .. } => 4,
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
    for a in rest {
        if a.len() > 1 && a.starts_with('-') && !known.contains(&a.as_str()) {
            return Err(Fail::usage(format!("{cmd}: unknown option {a}\n\n{USAGE}")));
        }
    }
    Ok(())
}

/// First argument that is not an option and not the value of one.
fn positional(rest: &[String], value_flags: &[&str]) -> Option<String> {
    let mut skip = false;
    for a in rest {
        if skip {
            skip = false;
            continue;
        }
        if a.len() > 1 && a.starts_with('-') {
            if value_flags.contains(&a.as_str()) {
                skip = true;
            }
            continue;
        }
        return Some(a.clone());
    }
    None
}

/// Password from `--password-file`, from stdin via `-p -`, or from `-p <value>`.
/// Never echoed, never trimmed except for the trailing newline.
fn password(cmd: &str, rest: &[String]) -> Result<String, Fail> {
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
    if Path::new(out).exists() && !flag(rest, "--force") {
        return Err(Fail::io(format!(
            "{out} already exists — pass --force to overwrite"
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

fn write_out(path: &str, data: &[u8], force: bool) -> Result<(), Fail> {
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .create_new(!force)
        .truncate(force)
        .open(path)
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                Fail::io(format!("{path} already exists — pass --force to overwrite"))
            } else {
                Fail::io(format!("write {path}: {e}"))
            }
        })?;

    // Plaintext written by `open` must not be world-readable just because the
    // umask is permissive. One consistent mode for every output: owner only.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        f.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| Fail::io(format!("chmod {path}: {e}")))?;
    }

    f.write_all(data)
        .map_err(|e| Fail::io(format!("write {path}: {e}")))?;
    // A recovery tool that loses its output to a power cut has failed at the
    // only thing it promises. Flush before reporting success.
    f.sync_all()
        .map_err(|e| Fail::io(format!("fsync {path}: {e}")))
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
        println!("ksv {} is up to date", out.current);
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

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(f) => {
            eprintln!("error: {}", f.msg);
            ExitCode::from(f.code)
        }
    }
}

fn run() -> Result<(), Fail> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        print!("{USAGE}");
        return Ok(());
    }
    let cmd = args[1].as_str();
    let rest = &args[2..];

    match cmd {
        "-h" | "--help" | "help" => {
            print!("{USAGE}");
            Ok(())
        }

        "-V" | "--version" | "version" => {
            println!("ksv {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }

        "seal" => {
            const VALUE_FLAGS: &[&str] = &[
                "-o",
                "--out",
                "-p",
                "--password",
                "--password-file",
                "--k",
                "--parity",
            ];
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
                ],
            )?;
            let input = positional(rest, VALUE_FLAGS)
                .ok_or_else(|| Fail::usage("seal: missing input path"))?;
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
            ensure_writable(&out, rest)?;

            let plain = fs::read(&input).map_err(|e| Fail::io(format!("read {input}: {e}")))?;
            let t0 = std::time::Instant::now();
            let container = seal(&plain, pw.as_bytes(), &SealOptions { k, parity, kdf })?;
            let dt = t0.elapsed();
            write_out(&out, &container, flag(rest, "--force"))?;

            println!("sealed  {}  ->  {}", input, out);
            println!("  plaintext      {} bytes", plain.len());
            println!(
                "  container      {} bytes  ({:.2}x overhead)",
                container.len(),
                container.len() as f64 / plain.len().max(1) as f64
            );
            println!(
                "  shards         {k} data + {parity} parity = {} total",
                k + parity
            );
            println!("  survivable     loss of any {parity} shard(s)");
            println!("  time           {:.1} ms", dt.as_secs_f64() * 1000.0);
            Ok(())
        }

        "open" => {
            const VALUE_FLAGS: &[&str] = &["-o", "--out", "-p", "--password", "--password-file"];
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
                ],
            )?;
            let input = positional(rest, VALUE_FLAGS)
                .ok_or_else(|| Fail::usage("open: missing input path"))?;
            let out =
                arg_val(rest, "-o", "--out").ok_or_else(|| Fail::usage("open: missing -o"))?;
            let pw = Zeroizing::new(password("open", rest)?);
            ensure_writable(&out, rest)?;

            let buf = fs::read(&input).map_err(|e| Fail::io(format!("read {input}: {e}")))?;
            let t0 = std::time::Instant::now();
            let plain = open(&buf, pw.as_bytes())?;
            let dt = t0.elapsed();
            write_out(&out, &plain, flag(rest, "--force"))?;
            println!("opened  {}  ->  {}", input, out);
            println!("  plaintext      {} bytes", plain.len());
            println!("  time           {:.1} ms", dt.as_secs_f64() * 1000.0);
            Ok(())
        }

        "inspect" => {
            check_opts("inspect", rest, &["--json"])?;
            let input =
                positional(rest, &[]).ok_or_else(|| Fail::usage("inspect: missing input path"))?;
            let buf = fs::read(&input).map_err(|e| Fail::io(format!("read {input}: {e}")))?;
            let r = inspect(&buf)?;
            if flag(rest, "--json") {
                println!("{}", json_report(&r));
                return Ok(());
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
            Ok(())
        }

        "repair" => {
            check_opts("repair", rest, &["-o", "--out", "--force"])?;
            let input = positional(rest, &["-o", "--out"])
                .ok_or_else(|| Fail::usage("repair: missing input path"))?;
            let out =
                arg_val(rest, "-o", "--out").ok_or_else(|| Fail::usage("repair: missing -o"))?;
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
            let input = positional(rest, &["-o", "--out", "--count", "--seed"])
                .ok_or_else(|| Fail::usage("shred: missing input path"))?;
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
            ensure_writable(&out, rest)?;
            let buf = fs::read(&input).map_err(|e| Fail::io(format!("read {input}: {e}")))?;
            let damaged = shred(&buf, count, seed);
            write_out(&out, &damaged, flag(rest, "--force"))?;
            println!("shredded {count} shard(s) at seed {seed}  ->  {out}");
            Ok(())
        }

        "self-update" => cmd_self_update(rest),

        other => Err(Fail::usage(format!("unknown command: {other}\n\n{USAGE}"))),
    }
}
