// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Keelspar

//! How good a password is, and when the window should refuse one.
//!
//! This lives in the library, not in `gui.rs`, for the reason stated at the top
//! of that file: logic that can only be tested with a display attached tends
//! not to be tested at all. Password policy is exactly the kind of thing where
//! a bug is invisible until it matters, so it is a pure function here, with
//! tests, and the window only renders the answer.
//!
//! ## What this is and what it is not
//!
//! It is a *warning system*, not an entropy oracle. The estimate assumes the
//! attacker knows the character classes you used and tries the space in order,
//! which is generous to the attacker and therefore pessimistic about you —
//! that is the right direction for the error to point. It does not know your
//! name, your birthday, your keyboard walk or the song lyric you chose, and it
//! cannot: the honest defence against a targeted guess is length and the
//! Argon2id cost, and both are elsewhere (256 MiB of memory per attempt in
//! KSV2 — that is what buys time, not this file).
//!
//! The common-password list is short on purpose. It is not a dictionary; it is
//! the handful of passwords that show up in every bug report and every cracking
//! tutorial, included so the one case we can settle cheaply — "this is the
//! first thing an attacker tries" — is settled out loud instead of silently.

/// Below this length the window refuses unless the user says otherwise.
///
/// Twelve, not eight: a 12-character password from a 26-letter alphabet is
/// already ~56 bits, while eight characters is ~37 — the difference between
/// "a weekend" and "not in your lifetime" for an offline attack, and the cost
/// to the user is four keystrokes.
pub const MIN_CHARS: usize = 12;

/// Where a password sits, coarsely. Three buckets, because five pretend to a
/// precision this estimate does not have.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Strength {
    /// Refused unless the user overrides. Short, or on every wordlist.
    Weak,
    /// Accepted: better than nothing, not what the tool would choose for you.
    Fair,
    /// Accepted, and worth saying so — a generated password lands here.
    Strong,
}

impl Strength {
    /// The word the window shows next to the meter.
    pub fn label(self) -> &'static str {
        match self {
            Strength::Weak => "weak",
            Strength::Fair => "fair",
            Strength::Strong => "strong",
        }
    }
}

/// The verdict, with the number it was reached from, so the window can explain
/// itself instead of asserting.
#[derive(Clone, Copy, Debug)]
pub struct Assessment {
    pub strength: Strength,
    /// Bits of entropy an attacker who knows your character classes has to
    /// search. A lower bound, deliberately.
    pub bits: u32,
    /// One sentence of advice, never empty.
    pub note: &'static str,
}

/// Passwords that are in every cracking dictionary, normalised: compared
/// lowercase with spaces, dashes and underscores removed, so `Pass-Word 123`
/// does not sneak past.
const COMMON: &[&str] = &[
    "password",
    "password1",
    "passwort",
    "passphrase",
    "letmein",
    "welcome",
    "admin",
    "administrator",
    "iloveyou",
    "monkey",
    "dragon",
    "qwerty",
    "qwerty123",
    "azerty",
    "abc123",
    "123456",
    "12345678",
    "123456789",
    "111111",
    "000000",
    "correcthorsebatterystaple",
    "trustno1",
    "sunshine",
    "master",
    "shadow",
    "superman",
    "football",
    "baseball",
    "hunter2",
    "changeme",
    "secret",
    "ksv",
    "keelspar",
];

/// `Pass Word_1` and `password1` are the same guess to a cracking rig, so they
/// must be the same string to us.
fn normalise(password: &str) -> String {
    password
        .chars()
        .filter(|c| !matches!(c, ' ' | '-' | '_' | '.'))
        .flat_map(char::to_lowercase)
        .collect()
}

/// Is this one of the first things an attacker tries?
///
/// A trailing number is stripped before the lookup, because `password1234` is
/// not a new idea — it is `password` with the second thing a cracker tries
/// bolted on, and treating it as unfamiliar would be flattery.
pub fn is_common(password: &str) -> bool {
    let n = normalise(password);
    if n.is_empty() {
        return false;
    }
    if COMMON.contains(&n.as_str()) {
        return true;
    }
    let stem = n.trim_end_matches(|c: char| c.is_ascii_digit());
    !stem.is_empty() && stem != n && COMMON.contains(&stem)
}

/// Does the password consist of one character, or of a straight run?
///
/// `aaaaaaaaaaaa` and `abcdefghijkl` both count as one guess each, however long
/// they are, so length alone must not save them.
fn is_pattern(password: &str) -> bool {
    let chars: Vec<char> = password.chars().collect();
    if chars.len() < 2 {
        return true;
    }
    if chars.windows(2).all(|w| w[0] == w[1]) {
        return true;
    }
    // A straight run up or down: abcdef, 654321, but also qwerty is caught by
    // the common list instead — a keyboard walk is not arithmetic.
    let up = chars.windows(2).all(|w| w[1] as i64 - w[0] as i64 == 1);
    let down = chars.windows(2).all(|w| w[1] as i64 - w[0] as i64 == -1);
    if up || down {
        return true;
    }

    // Several runs glued together — `0123456789abcdef` — is the same one guess
    // with a join in the middle. Counted only when every run is at least four
    // characters long and they cover the whole string, so that an ordinary word
    // like `almost` (one short run inside a sentence) is not accused.
    let mut runs = 0;
    let mut current = 1;
    let mut direction = 0i64;
    for w in chars.windows(2) {
        let step = w[1] as i64 - w[0] as i64;
        if step == direction && (step == 1 || step == -1) {
            current += 1;
            continue;
        }
        // A new direction: close the run we were in.
        if current >= 4 {
            runs += 1;
        }
        current = 2;
        direction = if step == 1 || step == -1 { step } else { 0 };
    }
    if current >= 4 {
        runs += 1;
    }
    runs >= 2
}

/// How many distinct characters the password draws from, as a power of two.
///
/// The classes are counted from what is actually present: telling someone their
/// password has 95 symbols available when they typed six lowercase letters
/// would flatter the estimate.
fn alphabet_bits(password: &str) -> f64 {
    let mut lower = false;
    let mut upper = false;
    let mut digit = false;
    let mut symbol = false;
    let mut other = false;
    for c in password.chars() {
        if c.is_ascii_lowercase() {
            lower = true;
        } else if c.is_ascii_uppercase() {
            upper = true;
        } else if c.is_ascii_digit() {
            digit = true;
        } else if c.is_ascii() {
            symbol = true;
        } else {
            // Anything outside ASCII is treated as a large alphabet: Cyrillic,
            // Greek, emoji. We are not going to count Unicode blocks.
            other = true;
        }
    }
    let mut pool = 0u32;
    pool += if lower { 26 } else { 0 };
    pool += if upper { 26 } else { 0 };
    pool += if digit { 10 } else { 0 };
    pool += if symbol { 33 } else { 0 };
    pool += if other { 200 } else { 0 };
    (pool.max(1) as f64).log2()
}

/// Judge a password. Cheap by construction: it is called on every keystroke.
pub fn assess(password: &str) -> Assessment {
    let len = password.chars().count() as f64;
    let bits = (len * alphabet_bits(password)).round() as u32;

    if password.is_empty() {
        return Assessment {
            strength: Strength::Weak,
            bits: 0,
            note: "Nothing typed yet.",
        };
    }
    if is_common(password) {
        return Assessment {
            strength: Strength::Weak,
            bits: bits.min(8),
            note: "This is one of the first passwords an attacker tries.",
        };
    }
    if is_pattern(password) {
        return Assessment {
            strength: Strength::Weak,
            bits: 0,
            note: "One character repeated, or a straight run — it is a single guess.",
        };
    }
    let strength = if bits < 50 || (len as usize) < MIN_CHARS {
        Strength::Weak
    } else if bits < 80 {
        Strength::Fair
    } else {
        Strength::Strong
    };
    let note = match strength {
        Strength::Weak => "Short. Length is the cheapest strength there is — add words.",
        Strength::Fair => "Usable. A few more characters would make it clearly strong.",
        Strength::Strong => "Strong. Anything attacking this has to pay 256 MiB per guess.",
    };
    Assessment {
        strength,
        bits,
        note,
    }
}

/// Why this password should not be used, or `None` if it may be.
///
/// The window shows the reason and a checkbox to proceed anyway: refusing
/// outright would mean a user with a good reason (a one-off file, a test)
/// cannot do their job, and a tool that can be worked around gets replaced by
/// one that does not ask.
pub fn refusal(password: &str) -> Option<String> {
    if password.is_empty() {
        return Some("Enter a password first.".into());
    }
    let assessment = assess(password);
    if is_common(password) {
        return Some(
            "That password is on every cracker's first list — it would fall in seconds, \
             whatever the KDF costs."
                .into(),
        );
    }
    if is_pattern(password) {
        return Some(
            "One repeated character or a straight run is a single guess. Use words.".into(),
        );
    }
    if password.chars().count() < MIN_CHARS {
        return Some(format!(
            "That is {} characters; this window asks for at least {MIN_CHARS}. \
             Four words are easier to remember than eight symbols.",
            password.chars().count()
        ));
    }
    if assessment.strength == Strength::Weak {
        return Some("That looks weak even at this length — try unrelated words.".into());
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nothing_typed_is_refused() {
        assert!(refusal("").is_some());
        assert_eq!(assess("").strength, Strength::Weak);
    }

    #[test]
    fn short_passwords_are_refused_with_the_count_named() {
        let why = refusal("short").expect("must be refused");
        assert!(why.contains("5 characters"), "{why}");
        assert!(why.contains(&MIN_CHARS.to_string()), "{why}");
    }

    #[test]
    fn a_famous_password_is_refused_at_any_length() {
        // Sixteen characters, and still the first guess in the room.
        let why = refusal("Pass-Word 1234").expect("must be refused");
        assert!(why.contains("first list"), "{why}");
        assert!(is_common("PASSWORD"));
        assert!(is_common("pass_word"));
    }

    #[test]
    fn one_repeated_character_is_refused_however_long() {
        assert!(refusal("aaaaaaaaaaaaaaaaaaaa").is_some());
        assert!(refusal("abcdefghijklmnop").is_some());
        // Glued runs are one guess with a join in the middle, not two.
        assert!(refusal("0123456789abcdef").is_some());
        // An ordinary word with a short run inside it is not a pattern.
        assert!(!is_pattern("almost harbour lantern"));
    }

    #[test]
    fn a_dictionary_password_with_digits_bolted_on_is_still_a_dictionary_password() {
        assert!(is_common("password1234"));
        assert!(is_common("Keelspar-2026"));
        assert!(!is_common("harbour lantern velvet"));
    }

    #[test]
    fn a_generated_password_is_strong() {
        // What the window's own button produces: 24 random bytes as hex.
        let generated = "9f2c7ab41e05d38c6fa1b9e4d27c0583ab6e91d4f0c2";
        let a = assess(generated);
        assert_eq!(a.strength, Strength::Strong, "{a:?}");
        assert!(a.bits > 150, "{a:?}");
        assert!(refusal(generated).is_none());
    }

    #[test]
    fn a_word_sequence_is_accepted_and_called_strong() {
        let a = assess("harbour lantern velvet sparrow");
        assert_eq!(a.strength, Strength::Strong, "{a:?}");
        assert!(refusal("harbour lantern velvet sparrow").is_none());
        // ... and the famous one is not, because it is in the dictionaries.
        assert!(is_common("correct horse battery staple"));
    }

    #[test]
    fn more_characters_never_means_fewer_bits() {
        let mut previous = 0;
        for n in 1..40 {
            let pw = "a".repeat(n) + "Z7!";
            let bits = assess(&pw).bits;
            assert!(bits >= previous, "{bits} after {previous}");
            previous = bits;
        }
    }

    #[test]
    fn non_ascii_does_not_flare_or_panic() {
        let a = assess("пароль-для-файла-2026");
        assert!(a.bits > 0);
        assert!(refusal("пароль").is_some());
        // An emoji-only password is a pattern of length one, therefore weak.
        assert_eq!(assess("🔐🔐🔐").strength, Strength::Weak);
    }

    #[test]
    fn every_assessment_explains_itself() {
        for pw in [
            "",
            "a",
            "password",
            "hunter22",
            "harbour lantern velvet sparrow",
        ] {
            assert!(!assess(pw).note.is_empty(), "{pw}");
        }
    }
}
