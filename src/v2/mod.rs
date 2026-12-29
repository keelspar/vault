// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Keelspar

//! KSV2 containers.
//!
//! KSV1 is frozen; this is the format that replaces it for anyone who asks for
//! it with `--ksv2`. The contract is `docs/KSV2-Format.md`, and it is the only
//! place the layout is allowed to be described in prose — the code below is the
//! implementation of that document, not a second opinion about it.
//!
//! What is different from KSV1, in one line each:
//!
//! - HKDF-SHA256 splits the master key into purpose-bound subkeys instead of
//!   using one Argon2id output for three jobs.
//! - The header is authenticated as AAD rather than merely CRC-checksummed.
//! - A 128-bit commitment replaces the 64-bit key check value.
//! - The payload is a STREAM of chunks, so memory is bounded by the chunk size.
//! - Every shard carries a SHA-256 of its own payload, so tampering is visible
//!   without the password.
//! - Recipient slots wrap the data key to a hybrid X25519 + ML-KEM-768 key.

pub mod container;
pub mod keys;
pub mod marker;
pub mod recipient;
pub mod stream;

/// Smallest chunk we will write or read: 4 KiB.
pub const CHUNK_MIN_LOG2: u8 = 12;
/// Default chunk size exponent: 64 KiB.
pub const CHUNK_DEFAULT_LOG2: u8 = 16;
/// Default Argon2id parameters for new containers: 256 MiB, 3 passes, 1 lane.
pub const KDF_DEFAULT_M: u32 = 262_144;
pub const KDF_DEFAULT_T: u32 = 3;
pub const KDF_DEFAULT_P: u32 = 1;
