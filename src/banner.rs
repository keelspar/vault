// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Keelspar

//! The first thing a new install shows: a small mark, drawn in text.
//!
//! It appears when `ksv` is run with no arguments — that is the moment someone
//! has just installed the tool and typed its name to see what happens. Never
//! anywhere else: a banner in the middle of a scripted run is noise.
//!
//! Two rules the art follows: ASCII only (a Windows console with a legacy code
//! page turns box-drawing characters into rubbish), and colour only when it is
//! safe to assume the terminal understands escape sequences.

use std::io::IsTerminal;

/// Width budget. Anything wider wraps in a default 80-column terminal and the
/// art stops looking like art.
const MAX_WIDTH: usize = 78;

/// The mark: a sail, because a keel and a spar are what keeps a ship upright.
const ART: [&str; 4] = [
    r"      /\ ",
    r"     /  \  ",
    r"    /    \ ",
    r"   /______\ ",
];

/// One line per entry of [`ART`], with the text block beside it.
fn block(version: &str) -> Vec<String> {
    let text = [
        "KEELSPAR VAULT".to_string(),
        format!("version {version}"),
        "self-healing encrypted container".to_string(),
        "KSV1 | XChaCha20-Poly1305 + Reed-Solomon".to_string(),
    ];
    ART.iter()
        .zip(text.iter())
        .map(|(art, line)| format!("{art:<14} {line}"))
        .collect()
}

/// The banner, with or without ANSI colour.
pub fn banner(color: bool, version: &str) -> String {
    const DIM_CYAN: &str = "\x1b[36m";
    const BOLD: &str = "\x1b[1m";
    const DIM: &str = "\x1b[2m";
    const RESET: &str = "\x1b[0m";

    let lines = block(version);
    debug_assert!(
        lines.iter().all(|l| l.chars().count() <= MAX_WIDTH),
        "the banner must not wrap in an 80-column terminal"
    );
    let mut out = String::new();
    for (i, line) in lines.iter().enumerate() {
        if color {
            // The sail in colour, the words in plain weight except the name.
            let (art, text) = line.split_at(14);
            let weight = if i == 0 { BOLD } else { DIM };
            out.push_str(&format!("{DIM_CYAN}{art}{RESET}{weight}{text}{RESET}\n"));
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

/// Whether a human is watching: true when stdout is a terminal.
///
/// The banner is for that case only. Piped output — `ksv > notes.txt`, a cron
/// job, a test harness — gets the usage text alone, so nothing has to strip art
/// out of a log.
pub fn is_interactive() -> bool {
    std::io::stdout().is_terminal()
}

/// Whether to use colour: only when a human is watching.
///
/// `NO_COLOR` is honoured (https://no-color.org), as is `TERM=dumb`. On
/// Windows an ANSI sequence is only safe in terminals that opt in, which the
/// classic `cmd.exe` does not unless something enables VT processing — so plain
/// output is the default there.
pub fn wants_color() -> bool {
    if std::env::var_os("NO_COLOR").is_some() {
        return false;
    }
    if std::env::var("TERM").map(|t| t == "dumb").unwrap_or(false) {
        return false;
    }
    if !std::io::stdout().is_terminal() {
        return false;
    }
    if cfg!(windows) {
        return std::env::var_os("WT_SESSION").is_some()
            || std::env::var_os("ANSICON").is_some()
            || std::env::var_os("TERM").is_some();
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_banner_has_no_escape_sequences() {
        let text = banner(false, "0.1.0-beta.2");
        assert!(!text.contains('\x1b'), "plain banner contains ANSI codes");
    }

    #[test]
    fn colour_banner_does_contain_them() {
        assert!(banner(true, "0.1.0-beta.2").contains('\x1b'));
    }

    #[test]
    fn the_banner_fits_a_normal_terminal() {
        for line in banner(false, "0.1.0-beta.2").lines() {
            // Colour codes aside, the visible width is what matters; the plain
            // banner is exactly that.
            assert!(
                line.chars().count() <= MAX_WIDTH,
                "line is {} chars: {line:?}",
                line.chars().count()
            );
        }
    }

    #[test]
    fn the_banner_names_the_build() {
        let text = banner(false, "9.9.9-test");
        assert!(text.contains("KEELSPAR VAULT"));
        assert!(text.contains("9.9.9-test"));
    }

    #[test]
    fn colour_and_plain_differ_only_in_escapes() {
        let plain = banner(false, "1.2.3");
        let pretty = banner(true, "1.2.3");
        let stripped: String = {
            let mut out = String::new();
            let mut skip = false;
            for ch in pretty.chars() {
                match ch {
                    '\x1b' => skip = true,
                    'm' if skip => skip = false,
                    c if !skip => out.push(c),
                    _ => {}
                }
            }
            out
        };
        assert_eq!(stripped, plain);
    }
}
