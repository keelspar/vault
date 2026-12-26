// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Keelspar

use std::fs;
use std::process::ExitCode;

use ksv::{inspect, open, repair, seal, shred, Kdf, SealOptions};

const USAGE: &str = "\
Keelspar Vault — self-healing encrypted container (KSV1)

USAGE:
  ksv seal <input> -o <out.ksv> -p <password> [--k 8] [--parity 2] [--fast-kdf]
  ksv open <in.ksv> -o <output> -p <password>
  ksv inspect <in.ksv>
  ksv repair <in.ksv> -o <out.ksv>
  ksv shred <in.ksv> -o <damaged.ksv> --count 2 [--seed 7]
  ksv --version
  ksv --help

OPTIONS:
  -o, --out <path>   output file
  -p, --password     password (UTF-8)
      --k <n>        data shards            (default 8)
      --parity <m>   parity shards          (default 2)
      --fast-kdf     cheap Argon2id params — demos and tests only
      --count <n>    shards to destroy (shred)
      --seed <n>     deterministic shred seed
";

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
fn check_opts(cmd: &str, rest: &[String], known: &[&str]) -> Result<(), String> {
    for a in rest {
        if a.len() > 1 && a.starts_with('-') && !known.contains(&a.as_str()) {
            return Err(format!("{cmd}: unknown option {a}\n\n{USAGE}"));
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

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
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
            check_opts("seal", rest, &["-o", "--out", "-p", "--password", "--k", "--parity", "--fast-kdf"])?;
            let input = positional(rest, &["-o", "--out", "-p", "--password", "--k", "--parity"])
                .ok_or("seal: missing input path")?;
            let input = &input;
            let out = arg_val(rest, "-o", "--out").ok_or("seal: missing -o")?;
            let pw = arg_val(rest, "-p", "--password").ok_or("seal: missing -p")?;
            let k: usize = arg_val(rest, "--k", "--k").unwrap_or_else(|| "8".into()).parse().map_err(|_| "bad --k")?;
            let parity: usize = arg_val(rest, "--parity", "--parity").unwrap_or_else(|| "2".into()).parse().map_err(|_| "bad --parity")?;
            let kdf = if flag(rest, "--fast-kdf") { Kdf::fast() } else { Kdf::default() };

            let plain = fs::read(input).map_err(|e| format!("read {input}: {e}"))?;
            let t0 = std::time::Instant::now();
            let container = seal(&plain, pw.as_bytes(), &SealOptions { k, parity, kdf }).map_err(|e| e.to_string())?;
            let dt = t0.elapsed();
            fs::write(&out, &container).map_err(|e| format!("write {out}: {e}"))?;

            println!("sealed  {}  ->  {}", input, out);
            println!("  plaintext      {} bytes", plain.len());
            println!("  container      {} bytes  ({:.2}x overhead)", container.len(), container.len() as f64 / plain.len().max(1) as f64);
            println!("  shards         {k} data + {parity} parity = {} total", k + parity);
            println!("  survivable     loss of any {parity} shard(s)", );
            println!("  time           {:.1} ms", dt.as_secs_f64() * 1000.0);
            Ok(())
        }

        "open" => {
            check_opts("open", rest, &["-o", "--out", "-p", "--password"])?;
            let input = positional(rest, &["-o", "--out", "-p", "--password"])
                .ok_or("open: missing input path")?;
            let input = &input;
            let out = arg_val(rest, "-o", "--out").ok_or("open: missing -o")?;
            let pw = arg_val(rest, "-p", "--password").ok_or("open: missing -p")?;
            let buf = fs::read(input).map_err(|e| format!("read {input}: {e}"))?;
            let t0 = std::time::Instant::now();
            let plain = open(&buf, pw.as_bytes()).map_err(|e| e.to_string())?;
            let dt = t0.elapsed();
            fs::write(&out, &plain).map_err(|e| format!("write {out}: {e}"))?;
            println!("opened  {}  ->  {}", input, out);
            println!("  plaintext      {} bytes", plain.len());
            println!("  time           {:.1} ms", dt.as_secs_f64() * 1000.0);
            Ok(())
        }

        "inspect" => {
            check_opts("inspect", rest, &[])?;
            let input = positional(rest, &[]).ok_or("inspect: missing input path")?;
            let input = &input;
            let buf = fs::read(input).map_err(|e| format!("read {input}: {e}"))?;
            let r = inspect(&buf).map_err(|e| e.to_string())?;
            println!("container   {input}");
            println!("  geometry     {} data + {} parity = {} shards", r.k, r.parity(), r.n);
            println!("  shard size   {} bytes", r.shard_len);
            println!("  plaintext    {} bytes", r.plaintext_len);
            println!("  present      {}/{}", r.present.len(), r.n);
            println!("  missing      {:?}", r.missing);
            if r.foreign_shards > 0 {
                println!("  foreign      {} shard(s) from another container ignored", r.foreign_shards);
            }
            println!("  damage       {:.1}%", r.damage_pct());
            println!("  key id       {}", r.key_id.iter().map(|b| format!("{b:02x}")).collect::<String>());
            println!("  status       {}", if r.can_open() { "openable — enough shards survive" } else { "LOST — not enough shards" });
            Ok(())
        }

        "repair" => {
            check_opts("repair", rest, &["-o", "--out"])?;
            let input = positional(rest, &["-o", "--out"]).ok_or("repair: missing input path")?;
            let input = &input;
            let out = arg_val(rest, "-o", "--out").ok_or("repair: missing -o")?;
            let buf = fs::read(input).map_err(|e| format!("read {input}: {e}"))?;
            let before = inspect(&buf).map_err(|e| e.to_string())?;
            let fixed = repair(&buf).map_err(|e| e.to_string())?;
            let after = inspect(&fixed).map_err(|e| e.to_string())?;
            fs::write(&out, &fixed).map_err(|e| format!("write {out}: {e}"))?;
            println!("repaired  {}  ->  {}", input, out);
            println!("  before       {}/{} shards present", before.present.len(), before.n);
            println!("  after        {}/{} shards present", after.present.len(), after.n);
            println!("  note         repair never needed the password — ciphertext only");
            Ok(())
        }

        "shred" => {
            check_opts("shred", rest, &["-o", "--out", "--count", "--seed"])?;
            let input = positional(rest, &["-o", "--out", "--count", "--seed"])
                .ok_or("shred: missing input path")?;
            let input = &input;
            let out = arg_val(rest, "-o", "--out").ok_or("shred: missing -o")?;
            let count: usize = arg_val(rest, "--count", "--count").unwrap_or_else(|| "2".into()).parse().map_err(|_| "bad --count")?;
            let seed: u64 = arg_val(rest, "--seed", "--seed").unwrap_or_else(|| "1".into()).parse().map_err(|_| "bad --seed")?;
            let buf = fs::read(input).map_err(|e| format!("read {input}: {e}"))?;
            let damaged = shred(&buf, count, seed);
            fs::write(&out, &damaged).map_err(|e| format!("write {out}: {e}"))?;
            println!("shredded {count} shard(s) at seed {seed}  ->  {out}");
            Ok(())
        }

        other => Err(format!("unknown command: {other}\n\n{USAGE}")),
    }
}
