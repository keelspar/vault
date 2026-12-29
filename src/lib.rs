// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Keelspar

//! Keelspar Vault — self-healing encrypted container (KSV1).
//!
//! Ciphertext is encrypted once (XChaCha20-Poly1305, per-object DEK wrapped
//! under a password-derived KEK) and then erasure-coded with systematic
//! Reed–Solomon. Every shard carries a self-describing marker, so the file can
//! be rebuilt from any `k` of `n` surviving pieces — even if the rest was
//! truncated, bit-rotted or overwritten.

pub mod armor;
pub mod banner;
pub mod format;
pub mod gf;
pub mod icon;
pub mod output;
pub mod pipe;
pub mod policy;
pub mod progress;
pub mod rs;
pub mod suggest;
pub mod v2;
pub mod vault;

#[cfg(feature = "self-update")]
pub mod update;

pub use armor::{armor, dearmor, ArmorError};
pub use vault::{
    inspect, open, open_with, repair, seal, seal_with, shred, Error, Kdf, Report, SealOptions,
};
