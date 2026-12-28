// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Keelspar

//! ASCII armour: the same container, wrapped so it survives being pasted.
//!
//! A KSV1 container is binary. Chat windows, e-mail bodies and issue trackers
//! mangle binary: they re-encode it, strip bytes they dislike, or wrap long
//! lines. Armour puts the exact bytes in base64 between two marker lines, so
//! the ciphertext travels as text and comes back unchanged:
//!
//! ```text
//! -----BEGIN KSV MESSAGE-----
//! <base64, 64 columns per line>
//! -----END KSV MESSAGE-----
//! ```
//!
//! This is an encoding, not a protection. The armour adds no secrecy and no
//! integrity of its own — the container carries both, and it is the container
//! that is authenticated. What the markers buy is a way to say "this is
//! supposed to be a whole message" and to refuse anything that is not one:
//! a truncated paste is an error, never a shorter message.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;

/// First line of an armoured message.
pub const BEGIN: &str = "-----BEGIN KSV MESSAGE-----";
/// Last line of an armoured message.
pub const END: &str = "-----END KSV MESSAGE-----";

/// Column count for the base64 body, small enough not to be re-wrapped by
/// most mail clients and chat windows.
const WRAP: usize = 64;

/// Why a block of text could not be read as an armoured container.
#[derive(Debug, PartialEq, Eq)]
pub enum ArmorError {
    /// The text does not start with [`BEGIN`]; it is not meant to be armoured.
    NotArmored,
    /// There is a `BEGIN` line but no `END` line: the paste is incomplete.
    MissingEnd,
    /// Something other than whitespace follows the `END` line.
    TrailingJunk,
    /// The body is not valid base64, or is empty.
    BadBase64,
}

impl std::fmt::Display for ArmorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ArmorError::NotArmored => write!(f, "not an armoured KSV message (no BEGIN line)"),
            ArmorError::MissingEnd => write!(
                f,
                "armoured message has no END line — the text was cut off; nothing was decrypted"
            ),
            ArmorError::TrailingJunk => write!(
                f,
                "armoured message continues after its END line — paste a single message only"
            ),
            ArmorError::BadBase64 => write!(f, "armoured message body is not valid base64"),
        }
    }
}

impl std::error::Error for ArmorError {}

/// Skip a UTF-8 BOM and leading whitespace — both appear in practice when text
/// is copied out of an editor, and neither changes what the message is.
fn trim_lead(bytes: &[u8]) -> &[u8] {
    let bytes = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes);
    let skip = bytes
        .iter()
        .take_while(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
        .count();
    &bytes[skip..]
}

/// True if `text` begins with an armour `BEGIN` line.
///
/// This is a byte comparison on purpose: it runs on every file `open` and
/// `inspect` read, and validating a 4 MB container as UTF-8 just to look at its
/// first 27 bytes would be work for nothing.
pub fn is_armored(text: &[u8]) -> bool {
    trim_lead(text).starts_with(BEGIN.as_bytes())
}

/// Wrap a container in an armoured block.
pub fn armor(container: &[u8]) -> String {
    let b64 = STANDARD.encode(container);
    let mut out = String::with_capacity(b64.len() + b64.len() / WRAP + 64);
    out.push_str(BEGIN);
    out.push('\n');
    for chunk in b64.as_bytes().chunks(WRAP) {
        // base64 is ASCII, so this slice is always valid UTF-8.
        out.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        out.push('\n');
    }
    out.push_str(END);
    out.push('\n');
    out
}

/// Read an armoured block back into the container bytes it was made from.
///
/// Anything that is not one whole block is rejected: no `END` line, extra text
/// after it, or a body that is not base64. Guessing at a damaged paste would
/// mean decrypting something the user did not intend to decrypt.
pub fn dearmor(text: &[u8]) -> Result<Vec<u8>, ArmorError> {
    let s = std::str::from_utf8(text).map_err(|_| ArmorError::BadBase64)?;
    let s = s.trim_start_matches('\u{feff}');
    // `is_armored` already ignores leading blank lines, so this must too:
    // otherwise a message pasted under an empty line is "armoured" for the
    // check and "not armoured" for the reader, which is the worst of both.
    let mut lines = s.lines().map(str::trim).skip_while(|line| line.is_empty());

    match lines.next() {
        Some(line) if line == BEGIN => {}
        _ => return Err(ArmorError::NotArmored),
    }

    // One pass over the body: collect base64 until END, then make sure nothing
    // of substance follows it.
    let mut body = String::with_capacity(s.len());
    let mut saw_end = false;
    for line in lines.by_ref() {
        if line == END {
            saw_end = true;
            break;
        }
        body.push_str(line);
    }
    if !saw_end {
        return Err(ArmorError::MissingEnd);
    }
    if lines.any(|line| !line.is_empty()) {
        return Err(ArmorError::TrailingJunk);
    }
    if body.is_empty() {
        return Err(ArmorError::BadBase64);
    }

    STANDARD
        .decode(body.as_bytes())
        .map_err(|_| ArmorError::BadBase64)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A container-shaped payload: not a real container, only bytes to carry.
    fn payload() -> Vec<u8> {
        (0u16..600).map(|i| (i % 251) as u8).collect()
    }

    #[test]
    fn round_trip_is_exact() {
        let bytes = payload();
        let text = armor(&bytes);
        assert!(text.starts_with(BEGIN));
        assert!(text.trim_end().ends_with(END));
        assert_eq!(dearmor(text.as_bytes()), Ok(bytes));
    }

    #[test]
    fn every_line_of_the_body_is_wrapped() {
        let text = armor(&[0u8; 400]);
        for line in text.lines().skip(1).take_while(|l| *l != END) {
            assert!(
                line.len() <= WRAP,
                "line longer than {WRAP}: {}",
                line.len()
            );
        }
    }

    #[test]
    fn pasting_into_a_chat_that_adds_blank_lines_still_works() {
        let bytes = payload();
        let mut text = armor(&bytes);
        text = text.replace('\n', "\n\n");
        text = format!("  {text}  \n\n");
        assert_eq!(dearmor(text.as_bytes()), Ok(bytes));
    }

    #[test]
    fn a_cut_off_paste_is_an_error_not_a_shorter_message() {
        let text = armor(&payload());
        let cut = &text[..text.len() - 40];
        assert_eq!(dearmor(cut.as_bytes()), Err(ArmorError::MissingEnd));
    }

    #[test]
    fn text_after_the_block_is_rejected() {
        let text = format!("{}\nsecond message follows\n", armor(&payload()));
        assert_eq!(dearmor(text.as_bytes()), Err(ArmorError::TrailingJunk));
    }

    #[test]
    fn two_messages_pasted_together_are_rejected() {
        let one = armor(&payload());
        let both = format!("{one}{one}");
        assert_eq!(dearmor(both.as_bytes()), Err(ArmorError::TrailingJunk));
    }

    #[test]
    fn plain_text_is_not_armoured() {
        assert!(!is_armored(b"hello"));
        assert_eq!(dearmor(b"hello"), Err(ArmorError::NotArmored));
    }

    #[test]
    fn a_corrupted_body_is_rejected() {
        // A character outside the base64 alphabet: the body no longer decodes.
        let broken = armor(&payload()).replacen(
            "-----BEGIN KSV MESSAGE-----\n",
            "-----BEGIN KSV MESSAGE-----\n########",
            1,
        );
        assert_eq!(dearmor(broken.as_bytes()), Err(ArmorError::BadBase64));
    }

    #[test]
    fn an_empty_body_is_rejected() {
        let empty = format!("{BEGIN}\n{END}\n");
        assert_eq!(dearmor(empty.as_bytes()), Err(ArmorError::BadBase64));
    }

    #[test]
    fn leading_blank_lines_do_not_hide_the_header() {
        // Pasting into a chat often adds an empty line above the block; the
        // detector tolerated it and the reader did not, so one of them was wrong.
        let bytes = payload();
        let text = format!(
            "\n\n  \n{}",
            armor(&bytes)
                .lines()
                .map(|l| format!("  {l}  \n"))
                .collect::<String>()
        );
        assert!(is_armored(text.as_bytes()));
        assert_eq!(dearmor(text.as_bytes()), Ok(bytes));
    }

    #[test]
    fn a_byte_order_mark_does_not_hide_the_header() {
        let mut text = b"\xef\xbb\xbf".to_vec();
        text.extend_from_slice(armor(&payload()).as_bytes());
        assert!(is_armored(&text));
        assert_eq!(dearmor(&text), Ok(payload()));
    }

    #[test]
    fn detection_does_not_require_valid_utf8() {
        // A real container is binary; asking "is this armour?" must not fail
        // just because the rest of the file is not text.
        let mut bytes = vec![0xff, 0xfe, 0x00, 0x80];
        assert!(!is_armored(&bytes));
        bytes.clear();
        bytes.extend_from_slice(BEGIN.as_bytes());
        bytes.extend_from_slice(&[0xff, 0x00]);
        assert!(is_armored(&bytes));
    }
}
