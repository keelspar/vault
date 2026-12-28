// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Keelspar

//! Password suggestion.
//!
//! The weakest part of a container is the password a person chose, so both the
//! window and the console can offer one. This is not a policy engine and not a
//! strength meter: it makes a random string from a known alphabet, which is the
//! only part of the problem a program can actually solve.

use rand::{rngs::OsRng, RngCore};

/// Characters a suggested password is drawn from, minus the ones people read
/// wrong: no `0`/`O`, no `1`/`l`/`I`.
pub const ALPHABET: &[u8] = b"abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789-_=+.?!@#";

/// Default length: 24 characters is about 140 bits out of this alphabet, which
/// no offline guessing attack against Argon2id is going to walk through.
pub const DEFAULT_LEN: usize = 24;

/// A random password. Uniform over [`ALPHABET`] — bytes that would bias the
/// distribution are rejected rather than folded with a modulo.
pub fn suggest(len: usize) -> String {
    if len == 0 {
        return String::new();
    }
    let n = ALPHABET.len() as u32;
    // Largest multiple of n that fits in a byte; anything above it is re-drawn.
    let limit = 256 - (256 % n);
    let mut out = String::with_capacity(len);
    let mut buf = [0u8; 64];
    while out.len() < len {
        OsRng.fill_bytes(&mut buf);
        for &b in &buf {
            if out.len() == len {
                break;
            }
            if u32::from(b) < limit {
                out.push(ALPHABET[(u32::from(b) % n) as usize] as char);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_is_long_enough_and_from_the_alphabet() {
        let pw = suggest(DEFAULT_LEN);
        assert_eq!(pw.chars().count(), DEFAULT_LEN);
        assert!(pw.bytes().all(|b| ALPHABET.contains(&b)));
    }

    #[test]
    fn it_never_uses_characters_people_misread() {
        for b in b"0O1lI" {
            assert!(
                !ALPHABET.contains(b),
                "{} is too easy to misread",
                *b as char
            );
        }
    }

    #[test]
    fn two_passwords_are_not_the_same() {
        let a = suggest(32);
        let b = suggest(32);
        assert_ne!(a, b, "two draws of 32 characters must differ");
    }

    #[test]
    fn degenerate_lengths_do_not_panic() {
        assert_eq!(suggest(0), "");
        assert_eq!(suggest(1).chars().count(), 1);
        assert_eq!(suggest(1000).chars().count(), 1000);
    }

    #[test]
    fn every_character_of_the_alphabet_appears() {
        // With 20 000 draws over a 62-character alphabet, a missing character
        // means the rejection sampling is broken, not that we were unlucky.
        let big = suggest(20_000);
        for &b in ALPHABET {
            assert!(big.contains(b as char), "{} never appeared", b as char);
        }
    }
}
