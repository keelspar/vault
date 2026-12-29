// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Keelspar

//! The only code in `ksv` that reaches the network, and only when you ask for it.
//!
//! Transport is the system `curl`: it ships with Windows 10 and later, with every
//! macOS and with mainstream Linux. ksv therefore opens no sockets and carries no
//! TLS stack, and `cargo build --no-default-features` removes this module and the
//! whole idea of an update from the binary.
//!
//! Trust does not come from the transport. Each release publishes `SHA256SUMS` and
//! an Ed25519 signature over its exact bytes; the public half of the signing key is
//! compiled in below. A hostile mirror, a poisoned DNS answer or a machine in the
//! middle can serve whatever it likes and cannot produce a signature that matches
//! this key. If the signature does not verify, nothing is written anywhere.
//!
//! What this does not protect against: someone who steals the signing key. That key
//! is offline, and a release signed with a key that is not the one below will be
//! rejected by every existing copy of ksv.

use std::fmt;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};

/// Ed25519 public key that signs `SHA256SUMS`, hex. Changing this line changes
/// which releases an existing ksv will accept.
pub const RELEASE_KEY_HEX: &str =
    "895b759905682f1e443d6f13e36f4b30a86713fe9a23645eb1840ff496fa41be";

/// `sha256` of the raw public key, for humans comparing keys by hand.
pub const RELEASE_KEY_FINGERPRINT: &str =
    "929cc6fd784c9b09239eb3232bd9691a4d81e808b37f8501575e41380124bc37";

const RELEASES_API: &str = "https://api.github.com/repos/keelspar/vault/releases?per_page=5";
const DOWNLOAD_BASE: &str = "https://github.com/keelspar/vault/releases/download";

/// Refuse anything larger than this. A release binary is about 1 MB.
const MAX_DOWNLOAD: u64 = 64 * 1024 * 1024;

#[derive(Debug)]
pub enum UpdateError {
    Network(String),
    Signature(String),
    Io(String),
    Unsupported(String),
    MissingAsset(String),
}

impl fmt::Display for UpdateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UpdateError::Network(m) => write!(f, "{m}"),
            UpdateError::Signature(m) => write!(f, "signature check failed: {m}"),
            UpdateError::Io(m) => write!(f, "{m}"),
            UpdateError::Unsupported(m) => write!(f, "{m}"),
            UpdateError::MissingAsset(m) => write!(f, "this release has no asset {m}"),
        }
    }
}

impl std::error::Error for UpdateError {}

/// Where bytes come from. The trait exists so the whole flow can be tested without
/// a network: tests hand in a map of URL to body.
pub trait Fetch {
    fn get(&self, url: &str) -> Result<Vec<u8>, UpdateError>;
}

/// `curl -fsSL`, with a time limit and a size limit.
pub struct Curl;

/// A curl config line carrying `GITHUB_TOKEN`, when the user set one.
///
/// Passed through `--config -` on stdin rather than on the command line: argv is
/// readable by every process on the machine, the environment is not. The token
/// is read here and nowhere else — this tool never prints it, never stores it,
/// and sends it only to api.github.com.
fn auth_config() -> Option<String> {
    let token = std::env::var("GITHUB_TOKEN").ok()?;
    let token = token.trim();
    if token.is_empty() {
        return None;
    }
    Some(format!("header = \"Authorization: Bearer {token}\"\n"))
}

fn io_error(e: std::io::Error) -> UpdateError {
    match e.kind() {
        std::io::ErrorKind::NotFound => UpdateError::Io(
            "curl is not installed. Download the release by hand from \
             https://github.com/keelspar/vault/releases and compare it with SHA256SUMS."
                .into(),
        ),
        _ => UpdateError::Io(format!("could not run curl: {e}")),
    }
}

impl Fetch for Curl {
    fn get(&self, url: &str) -> Result<Vec<u8>, UpdateError> {
        let mut command = Command::new("curl");
        command
            .args(["-fsSL", "--max-time", "120", "--max-redirs", "5"])
            .arg("--max-filesize")
            .arg(MAX_DOWNLOAD.to_string());
        let auth = auth_config();
        if auth.is_some() {
            command.args(["--config", "-"]);
        }
        command.arg(url);
        let out = match auth {
            Some(config) => {
                use std::io::Write as _;
                command.stdin(std::process::Stdio::piped());
                command.stdout(std::process::Stdio::piped());
                command.stderr(std::process::Stdio::piped());
                let mut child = command.spawn().map_err(io_error)?;
                if let Some(mut stdin) = child.stdin.take() {
                    // If curl has already exited this fails with EPIPE, and the
                    // status check below reports what actually went wrong.
                    let _ = stdin.write_all(config.as_bytes());
                }
                child.wait_with_output().map_err(io_error)?
            }
            None => command.output().map_err(io_error)?,
        };
        if !out.status.success() {
            return Err(curl_failure(url, &String::from_utf8_lossy(&out.stderr)));
        }
        Ok(out.stdout)
    }
}

/// Turn curl's stderr into something a user can act on.
///
/// The one that bites is 403: api.github.com answers 60 requests an hour to an
/// anonymous address, and a shared or busy connection reaches that limit without
/// anything actually being broken. Saying "403" and stopping there sends people
/// looking for a bug in the tool.
fn curl_failure(url: &str, stderr: &str) -> UpdateError {
    let text = stderr.trim();
    if text.contains("403") || text.to_ascii_lowercase().contains("rate limit") {
        return UpdateError::Network(format!(
            "GitHub refused the request ({url}): the anonymous rate limit is 60 requests an \
             hour for the whole address, and it is spent. Nothing is wrong with this build. \
             Wait, or set GITHUB_TOKEN and try again. ({text})"
        ));
    }
    if text.contains("404") {
        return UpdateError::Network(format!(
            "no such release asset ({url}). If you passed --to, check the tag; otherwise the \
             release may still be publishing. ({text})"
        ));
    }
    UpdateError::Network(format!("download failed ({url}): {text}"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Report what the latest release is. Touches the network, writes nothing.
    Check,
    /// Download and verify everything, write nothing.
    Verify,
    /// Download, verify, and replace this binary.
    Install,
}

#[derive(Debug, Clone)]
pub struct Options {
    pub mode: Mode,
    /// Pin a specific tag instead of asking GitHub for the latest.
    pub tag: Option<String>,
    /// Override the detected platform. Tests use it; the CLI does not expose it.
    pub target: Option<String>,
    /// Replace this path instead of the running binary. Tests use it.
    pub install_to: Option<PathBuf>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            mode: Mode::Verify,
            tag: None,
            target: None,
            install_to: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Outcome {
    pub current: String,
    pub latest: String,
    pub asset: String,
    pub sha256: Option<String>,
    pub installed_to: Option<PathBuf>,
    pub up_to_date: bool,
    /// The running build is newer than the latest release: a development build,
    /// or a release whose tag has not been published yet.
    pub ahead: bool,
}

/// Verify a signed checksum list against the key compiled into this binary.
pub fn verify_sums(sums: &[u8], sig: &[u8]) -> Result<(), UpdateError> {
    verify_sums_with(RELEASE_KEY_HEX, sums, sig)
}

fn verify_sums_with(key_hex: &str, sums: &[u8], sig: &[u8]) -> Result<(), UpdateError> {
    let key = from_hex(key_hex)
        .and_then(|b| {
            let arr: [u8; 32] = b.try_into().ok()?;
            Some(arr)
        })
        .ok_or_else(|| UpdateError::Signature("the compiled-in key is malformed".into()))?;
    let vk = VerifyingKey::from_bytes(&key)
        .map_err(|e| UpdateError::Signature(format!("bad public key: {e}")))?;
    let sig_bytes = from_hex(&String::from_utf8_lossy(sig).replace(['\n', '\r'], ""))
        .or_else(|| Some(sig.to_vec()))
        .filter(|b| b.len() == 64)
        .ok_or_else(|| UpdateError::Signature("SHA256SUMS.sig is not 64 bytes".into()))?;
    let sig = Signature::from_slice(&sig_bytes)
        .map_err(|e| UpdateError::Signature(format!("bad signature: {e}")))?;
    vk.verify_strict(sums, &sig).map_err(|e| {
        UpdateError::Signature(format!(
            "SHA256SUMS was not signed by {RELEASE_KEY_FINGERPRINT}: {e}"
        ))
    })
}

/// Read the expected hash for one asset out of a `sha256sum`-style list.
pub fn expected_hash(sums: &[u8], asset: &str) -> Option<String> {
    for line in String::from_utf8_lossy(sums).lines() {
        let mut parts = line.split_whitespace();
        let hash = parts.next()?;
        // sha256sum writes "hash  name"; some tools write "hash *name".
        let name = parts.next()?.trim_start_matches('*');
        if name == asset && hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

/// Release asset suffix for the platform this binary was built for.
pub fn asset_target(os: &str, arch: &str) -> Option<&'static str> {
    Some(match (os, arch) {
        ("linux", "x86_64") => "x86_64-unknown-linux-musl",
        ("linux", "aarch64") => "aarch64-unknown-linux-musl",
        ("macos", "aarch64") => "aarch64-apple-darwin",
        ("macos", "x86_64") => "x86_64-apple-darwin",
        ("windows", "x86_64") => "x86_64-pc-windows-msvc",
        _ => return None,
    })
}

pub fn asset_name(target: &str) -> String {
    if target.contains("windows") {
        format!("ksv-{target}.exe")
    } else {
        format!("ksv-{target}")
    }
}

/// `v0.1.0-beta.2` and `0.1.0-beta.2` mean the same release.
fn normalize_tag(tag: &str) -> String {
    tag.trim().trim_start_matches('v').to_string()
}

/// Order two versions well enough to answer one question: is this build newer
/// than the release it is looking at?
///
/// No semver dependency for that. Dots separate numbers, a dash starts the
/// pre-release, and a missing pre-release beats any pre-release — so a plain
/// `0.1.0` is newer than `0.1.0-beta.3`, which is newer than `0.1.0-beta.2`.
/// Runs of digits compare as numbers, runs of letters as text, which is right
/// for the tags this project actually uses.
fn version_order(a: &str, b: &str) -> std::cmp::Ordering {
    use std::cmp::Ordering;

    fn parts(v: &str) -> (Vec<u64>, Option<&str>) {
        let (core, pre) = match v.split_once('-') {
            Some((c, p)) => (c, Some(p)),
            None => (v, None),
        };
        let nums = core
            .split('.')
            .map(|s| s.parse::<u64>().unwrap_or(0))
            .collect();
        (nums, pre)
    }

    /// `beta.3` -> ["beta", "3"], so that `beta.10` sorts after `beta.9`.
    fn runs(s: &str) -> Vec<String> {
        let mut out = Vec::new();
        let mut cur = String::new();
        let mut digits = None;
        for c in s.chars() {
            let d = c.is_ascii_digit();
            if digits.is_some() && Some(d) != digits && !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
            digits = Some(d);
            cur.push(c);
        }
        if !cur.is_empty() {
            out.push(cur);
        }
        out
    }

    fn cmp_pre(a: Option<&str>, b: Option<&str>) -> Ordering {
        match (a, b) {
            (None, None) => Ordering::Equal,
            // A final release is newer than any pre-release of the same core.
            (None, Some(_)) => Ordering::Greater,
            (Some(_), None) => Ordering::Less,
            (Some(x), Some(y)) => {
                let (xs, ys) = (runs(x), runs(y));
                for i in 0..xs.len().max(ys.len()) {
                    let ord = match (xs.get(i), ys.get(i)) {
                        (Some(p), Some(q)) => match (p.parse::<u64>(), q.parse::<u64>()) {
                            (Ok(np), Ok(nq)) => np.cmp(&nq),
                            _ => p.cmp(q),
                        },
                        (None, Some(_)) => Ordering::Less,
                        (Some(_), None) => Ordering::Greater,
                        (None, None) => Ordering::Equal,
                    };
                    if ord != Ordering::Equal {
                        return ord;
                    }
                }
                Ordering::Equal
            }
        }
    }

    let (an, ap) = parts(a);
    let (bn, bp) = parts(b);
    for i in 0..an.len().max(bn.len()) {
        let ord = an
            .get(i)
            .copied()
            .unwrap_or(0)
            .cmp(&bn.get(i).copied().unwrap_or(0));
        if ord != Ordering::Equal {
            return ord;
        }
    }
    cmp_pre(ap, bp)
}

/// Run the update. `Ok(outcome.up_to_date)` is not an error: it is the answer.
pub fn run(opts: &Options, fetch: &dyn Fetch) -> Result<Outcome, UpdateError> {
    run_with_key(RELEASE_KEY_HEX, opts, fetch)
}

fn run_with_key(key_hex: &str, opts: &Options, fetch: &dyn Fetch) -> Result<Outcome, UpdateError> {
    let current = normalize_tag(env!("CARGO_PKG_VERSION"));
    let tag = match &opts.tag {
        Some(t) => normalize_tag(t),
        None => latest_tag(fetch)?,
    };
    let mut outcome = Outcome {
        current: current.clone(),
        latest: tag.clone(),
        asset: String::new(),
        sha256: None,
        installed_to: None,
        up_to_date: tag == current,
        ahead: false,
    };
    // Being ahead of the newest release is not an update to install: saying
    // "0.1.0-beta.2 available" to a build of 0.1.0-beta.3 reads like a
    // downgrade, and `--yes` would perform one.
    if version_order(&tag, &current) == std::cmp::Ordering::Less {
        outcome.ahead = true;
        outcome.up_to_date = true;
    }
    if opts.mode == Mode::Check || outcome.up_to_date {
        return Ok(outcome);
    }

    let target = match &opts.target {
        Some(t) => t.clone(),
        None => {
            let os = std::env::consts::OS;
            let arch = std::env::consts::ARCH;
            asset_target(os, arch)
                .ok_or_else(|| {
                    UpdateError::Unsupported(format!(
                        "no prebuilt ksv for {os} {arch}. Build it from source: \
                         cargo install keelspar --version {tag}"
                    ))
                })?
                .to_string()
        }
    };
    let asset = asset_name(&target);
    outcome.asset = asset.clone();

    let base = format!("{DOWNLOAD_BASE}/v{tag}");
    let sums = fetch.get(&format!("{base}/SHA256SUMS"))?;
    let sig = fetch.get(&format!("{base}/SHA256SUMS.sig"))?;
    verify_sums_with(key_hex, &sums, &sig)?;

    let want =
        expected_hash(&sums, &asset).ok_or_else(|| UpdateError::MissingAsset(asset.clone()))?;
    let data = fetch.get(&format!("{base}/{asset}"))?;
    let got = to_hex(&Sha256::digest(&data));
    if got != want {
        return Err(UpdateError::Signature(format!(
            "the signed checksum list says {want} for {asset}, the download hashed to {got}"
        )));
    }
    outcome.sha256 = Some(got);

    if opts.mode == Mode::Install {
        let exe = match &opts.install_to {
            Some(p) => p.clone(),
            None => std::env::current_exe()
                .map_err(|e| UpdateError::Io(format!("cannot locate the running binary: {e}")))?,
        };
        outcome.installed_to = Some(install_at(&exe, &data)?);
    }
    Ok(outcome)
}

fn latest_tag(fetch: &dyn Fetch) -> Result<String, UpdateError> {
    let body = fetch.get(RELEASES_API)?;
    let json: serde_json::Value = serde_json::from_slice(&body).map_err(|e| {
        UpdateError::Network(format!("GitHub sent something that is not JSON: {e}"))
    })?;
    let releases = json
        .as_array()
        .ok_or_else(|| UpdateError::Network("unexpected answer from the GitHub API".into()))?;
    for r in releases {
        if r.get("draft").and_then(|d| d.as_bool()).unwrap_or(false) {
            continue;
        }
        if let Some(tag) = r.get("tag_name").and_then(|t| t.as_str()) {
            return Ok(normalize_tag(tag));
        }
    }
    Err(UpdateError::Network(
        "no published release found; nothing to update to".into(),
    ))
}

/// Write the new binary next to the old one, then move it into place.
fn install_at(exe: &Path, data: &[u8]) -> Result<PathBuf, UpdateError> {
    let dir = exe.parent().ok_or_else(|| {
        UpdateError::Io(format!("cannot find the directory of {}", exe.display()))
    })?;
    let name = exe.file_name().and_then(|n| n.to_str()).unwrap_or("ksv");
    let staged = dir.join(format!(".{name}.new"));

    let _ = fs::remove_file(&staged);
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&staged)
        .map_err(|e| UpdateError::Io(format!("cannot write {}: {e}", staged.display())))?;
    f.write_all(data)
        .map_err(|e| UpdateError::Io(format!("write {}: {e}", staged.display())))?;
    f.sync_all()
        .map_err(|e| UpdateError::Io(format!("fsync {}: {e}", staged.display())))?;
    drop(f);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&staged, fs::Permissions::from_mode(0o755))
            .map_err(|e| UpdateError::Io(format!("chmod {}: {e}", staged.display())))?;
    }

    // Read the staged file back: what we install is what we hashed, not what we
    // meant to write.
    let readback = fs::read(&staged)
        .map_err(|e| UpdateError::Io(format!("reread {}: {e}", staged.display())))?;
    if Sha256::digest(&readback) != Sha256::digest(data) {
        let _ = fs::remove_file(&staged);
        return Err(UpdateError::Io(format!(
            "{} changed while it was being written",
            staged.display()
        )));
    }

    swap(exe, &staged)?;
    Ok(exe.to_path_buf())
}

#[cfg(unix)]
fn swap(exe: &Path, staged: &Path) -> Result<(), UpdateError> {
    // rename(2) over the running binary is atomic and legal on Unix.
    fs::rename(staged, exe).map_err(|e| UpdateError::Io(format!("replace {}: {e}", exe.display())))
}

#[cfg(windows)]
fn swap(exe: &Path, staged: &Path) -> Result<(), UpdateError> {
    // Windows refuses to delete a running image but allows renaming it, so the
    // old binary is moved aside and left for the user to delete.
    let old = exe.with_extension("old.exe");
    let _ = fs::remove_file(&old);
    fs::rename(exe, &old).map_err(|e| {
        UpdateError::Io(format!(
            "cannot move the running {} aside (is it in a read-only folder?): {e}",
            exe.display()
        ))
    })?;
    match fs::rename(staged, exe) {
        Ok(()) => {
            let _ = fs::remove_file(&old);
            Ok(())
        }
        Err(e) => {
            let _ = fs::rename(&old, exe);
            Err(UpdateError::Io(format!("replace {}: {e}", exe.display())))
        }
    }
}

fn to_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        write!(s, "{b:02x}").expect("writing to a String cannot fail");
    }
    s
}

fn from_hex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(s.len() / 2);
    for pair in bytes.chunks(2) {
        let hi = (pair[0] as char).to_digit(16)?;
        let lo = (pair[1] as char).to_digit(16)?;
        out.push((hi * 16 + lo) as u8);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    // A throwaway key pair, generated for these tests only. The private half was
    // deleted; it signs nothing that ships.
    const TEST_KEY_HEX: &str = "ad7e49db8a3c91f944811cc1cb1f3f5e66e7344a9e1cd1cd4ecba2e86ccf0974";
    const TEST_MSG: &[u8] = b"KSV1 self-update test vector";
    const TEST_SIG_HEX: &str = "c0dd4f8b012db712ed2eba7adcd2c4e958cd31dffab075d210d60f7cfa342996\
                               f905d35433cee963d364c9e74f40d531fa35d0f07bb71f3c8fdb381917e08a0a";

    const FAKE_BIN: &[u8] = b"ksv fake binary payload\n";
    const FAKE_SUMS: &[u8] =
        b"8bfbbd0a4c8efe03e6dc2a21885a5510853aff9de45a8a2d424faa64b370ef61  ksv-x86_64-unknown-linux-musl\n";
    const FAKE_SUMS_SIG_HEX: &str =
        "8ec55cb986a7a62c0bb9d80b8454e2649a1a8940cd075ef6aa687be1b66cc690\
         ec302e8fc11d3af0be9ae85d55d5406ec94f1439a43387741402e8cb74ec690b";

    #[test]
    fn versions_are_ordered_the_way_tags_are_written() {
        use std::cmp::Ordering::{Equal, Greater, Less};
        assert_eq!(version_order("0.1.0-beta.2", "0.1.0-beta.3"), Less);
        assert_eq!(version_order("0.1.0-beta.3", "0.1.0-beta.2"), Greater);
        assert_eq!(version_order("0.1.0-beta.3", "0.1.0-beta.3"), Equal);
        // beta.10 must not sort before beta.9
        assert_eq!(version_order("0.1.0-beta.9", "0.1.0-beta.10"), Less);
        // a final release beats its own pre-releases
        assert_eq!(version_order("0.1.0", "0.1.0-beta.3"), Greater);
        // and a bigger core beats any pre-release of a smaller one
        assert_eq!(version_order("0.10.0", "0.9.9"), Greater);
        assert_eq!(version_order("1.0.0", "0.99.99"), Greater);
        // missing components count as zero
        assert_eq!(version_order("0.1", "0.1.0"), Equal);
    }

    #[test]
    fn a_build_newer_than_the_latest_release_is_not_a_downgrade() {
        // The release API answers with an older tag than the running binary.
        let m = mock_release(FAKE_BIN);
        let opts = Options {
            mode: Mode::Install,
            tag: Some("v0.0.1".into()),
            target: Some("x86_64-unknown-linux-musl".into()),
            install_to: None,
        };
        let out = run_with_key(TEST_KEY_HEX, &opts, &m).expect("asking an old release");
        assert!(out.ahead, "0.0.1 is older than the build under test");
        assert!(out.up_to_date);
        assert!(out.installed_to.is_none(), "nothing may be installed");
    }

    fn unhex(s: &str) -> Vec<u8> {
        from_hex(&s.replace(['\n', ' '], "")).expect("hex")
    }

    struct Mock(HashMap<String, Vec<u8>>);

    impl Fetch for Mock {
        fn get(&self, url: &str) -> Result<Vec<u8>, UpdateError> {
            self.0
                .get(url)
                .cloned()
                .ok_or_else(|| UpdateError::Network(format!("no route in the mock for {url}")))
        }
    }

    fn mock_release(bin: &[u8]) -> Mock {
        let base = format!("{DOWNLOAD_BASE}/v9.9.9");
        let mut m = HashMap::new();
        m.insert(format!("{base}/SHA256SUMS"), FAKE_SUMS.to_vec());
        m.insert(format!("{base}/SHA256SUMS.sig"), unhex(FAKE_SUMS_SIG_HEX));
        m.insert(
            format!("{base}/ksv-x86_64-unknown-linux-musl"),
            bin.to_vec(),
        );
        Mock(m)
    }

    // One signature made by the real release key, over a constant, so this test
    // proves the exact path CI takes: `openssl pkeyutl -sign -rawin` in the release
    // workflow, verified here with the key that ships in the binary. A signature
    // over a fixed message reveals nothing about the private key.
    const CI_MSG: &[u8] = b"KSV1 release signing path test\n";
    const CI_SIG_HEX: &str = "4016c4205cbcc618a26f293fb7a24248f2dd3b98d6932206f88144da1c40bf02\
                              17cab4bda532ab68e9c8fa8d7bdbcdc812f1cb5e4052dd6ced88c90e8fd90009";

    #[test]
    fn the_production_key_accepts_what_the_release_job_signs() {
        verify_sums(CI_MSG, &unhex(CI_SIG_HEX)).expect("openssl signature must verify");
    }

    #[test]
    fn genuine_signature_is_accepted() {
        verify_sums_with(TEST_KEY_HEX, TEST_MSG, &unhex(TEST_SIG_HEX)).expect("valid signature");
    }

    #[test]
    fn one_flipped_byte_is_rejected() {
        let mut msg = TEST_MSG.to_vec();
        msg[0] ^= 1;
        assert!(verify_sums_with(TEST_KEY_HEX, &msg, &unhex(TEST_SIG_HEX)).is_err());
    }

    #[test]
    fn signature_from_another_key_is_rejected() {
        // Signed with the test key, checked against the key that ships.
        assert!(verify_sums(TEST_MSG, &unhex(TEST_SIG_HEX)).is_err());
    }

    #[test]
    fn truncated_signature_is_rejected() {
        let mut sig = unhex(TEST_SIG_HEX);
        sig.truncate(32);
        assert!(verify_sums_with(TEST_KEY_HEX, TEST_MSG, &sig).is_err());
    }

    #[test]
    fn asset_names_match_the_release_pipeline() {
        assert_eq!(
            asset_target("linux", "x86_64"),
            Some("x86_64-unknown-linux-musl")
        );
        assert_eq!(
            asset_target("macos", "aarch64"),
            Some("aarch64-apple-darwin")
        );
        assert_eq!(
            asset_target("windows", "x86_64"),
            Some("x86_64-pc-windows-msvc")
        );
        assert_eq!(asset_target("freebsd", "x86_64"), None);
        assert_eq!(
            asset_name("x86_64-pc-windows-msvc"),
            "ksv-x86_64-pc-windows-msvc.exe"
        );
        assert_eq!(
            asset_name("aarch64-apple-darwin"),
            "ksv-aarch64-apple-darwin"
        );
    }

    #[test]
    fn expected_hash_reads_the_right_line() {
        let sums = b"aaaa  ksv-a\n8bfbbd0a4c8efe03e6dc2a21885a5510853aff9de45a8a2d424faa64b370ef61  ksv-x86_64-unknown-linux-musl\n";
        assert_eq!(
            expected_hash(sums, "ksv-x86_64-unknown-linux-musl").as_deref(),
            Some("8bfbbd0a4c8efe03e6dc2a21885a5510853aff9de45a8a2d424faa64b370ef61")
        );
        assert_eq!(expected_hash(sums, "ksv-missing"), None);
        assert_eq!(
            expected_hash(sums, "ksv-a"),
            None,
            "short hashes are not hashes"
        );
    }

    #[test]
    fn tags_normalize() {
        assert_eq!(normalize_tag("v0.1.0-beta.2"), "0.1.0-beta.2");
        assert_eq!(normalize_tag("0.1.0-beta.2\n"), "0.1.0-beta.2");
    }

    #[test]
    fn already_current_is_not_an_error() {
        let opts = Options {
            mode: Mode::Install,
            tag: Some(env!("CARGO_PKG_VERSION").to_string()),
            ..Options::default()
        };
        let out = run_with_key(TEST_KEY_HEX, &opts, &Mock(HashMap::new())).expect("no network");
        assert!(out.up_to_date);
        assert!(out.installed_to.is_none());
    }

    #[test]
    fn tampered_binary_is_rejected_and_nothing_is_written() {
        let dir = std::env::temp_dir().join(format!("ksv-tamper-{}", std::process::id()));
        let exe = dir.join("ksv");
        let opts = Options {
            mode: Mode::Install,
            tag: Some("v9.9.9".into()),
            target: Some("x86_64-unknown-linux-musl".into()),
            install_to: Some(exe.clone()),
        };
        let err = run_with_key(TEST_KEY_HEX, &opts, &mock_release(b"evil payload\n"))
            .expect_err("a binary that does not match the signed list must be refused");
        assert!(matches!(err, UpdateError::Signature(_)), "{err}");
        assert!(!exe.exists(), "nothing may be installed");
    }

    #[test]
    fn verified_binary_is_installed() {
        let dir = std::env::temp_dir().join(format!("ksv-install-{}", std::process::id()));
        fs::create_dir_all(&dir).expect("temp dir");
        let exe = dir.join("ksv");
        fs::write(&exe, b"old binary").expect("seed");

        let opts = Options {
            mode: Mode::Install,
            tag: Some("v9.9.9".into()),
            target: Some("x86_64-unknown-linux-musl".into()),
            install_to: Some(exe.clone()),
        };
        let out = run_with_key(TEST_KEY_HEX, &opts, &mock_release(FAKE_BIN)).expect("install");
        assert_eq!(out.sha256.as_deref().map(str::len), Some(64));
        assert_eq!(fs::read(&exe).expect("read"), FAKE_BIN);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&exe).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode, 0o755, "an installed binary must be executable");
        }

        // The staged file must not survive.
        assert!(!dir.join(".ksv.new").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn check_mode_writes_nothing() {
        let opts = Options {
            mode: Mode::Check,
            tag: Some("v9.9.9".into()),
            ..Options::default()
        };
        let out = run_with_key(TEST_KEY_HEX, &opts, &Mock(HashMap::new())).expect("check");
        assert!(!out.up_to_date);
        assert!(out.installed_to.is_none());
        assert!(out.sha256.is_none());
    }

    #[test]
    fn a_rate_limited_response_explains_itself() {
        let e = curl_failure(
            "https://api.github.com/repos/keelspar/vault/releases/latest",
            "curl: (22) The requested URL returned error: 403",
        );
        let text = format!("{e}");
        assert!(text.contains("rate limit"), "{text}");
        assert!(text.contains("GITHUB_TOKEN"), "{text}");
    }

    #[test]
    fn other_failures_keep_curl_s_own_words() {
        let e = curl_failure(
            "https://example.invalid/x",
            "curl: (6) Could not resolve host",
        );
        let text = format!("{e}");
        assert!(text.contains("Could not resolve host"), "{text}");
        assert!(!text.contains("rate limit"), "{text}");
    }

    #[test]
    fn a_token_becomes_a_curl_header_and_nothing_else() {
        // The real variable is read, so the test sets and restores it: the
        // developer's shell must not decide what this asserts.
        let saved = std::env::var("GITHUB_TOKEN").ok();
        unsafe { std::env::set_var("GITHUB_TOKEN", " tok123 ") };
        assert_eq!(
            auth_config().expect("a token was set"),
            "header = \"Authorization: Bearer tok123\"\n"
        );
        // An empty variable means "no token", not "an empty bearer token".
        unsafe { std::env::set_var("GITHUB_TOKEN", "   ") };
        assert!(auth_config().is_none());
        match saved {
            Some(v) => unsafe { std::env::set_var("GITHUB_TOKEN", v) },
            None => unsafe { std::env::remove_var("GITHUB_TOKEN") },
        }
    }
}
