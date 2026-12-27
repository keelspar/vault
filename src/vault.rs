// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Keelspar

//! Seal / open / inspect / repair for KSV1 containers.
use crate::format::{Found, Marker, FP, MARKER_LEN, SYNC};
use crate::rs;
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    Key, XChaCha20Poly1305, XNonce,
};
use rand::{rngs::OsRng, RngCore};
use std::fmt;
use zeroize::Zeroizing;

const WRAP_NONCE_LEN: usize = 24;
const WRAPPED_DEK_LEN: usize = 48; // 32-byte DEK + 16-byte Poly1305 tag
const AAD_WRAP: &[u8] = b"KEELSPAR-KSV1-WRAP";
const AAD_KCV: &[u8] = b"KEELSPAR-KSV1-KEYID";
const AAD_DATA: &[u8] = b"KEELSPAR-KSV1-DATA";
const BODY_HEADER: usize = WRAP_NONCE_LEN + WRAPPED_DEK_LEN + WRAP_NONCE_LEN; // 96

#[derive(Debug)]
pub enum Error {
    BadParam(&'static str),
    NoShards,
    NotEnoughShards { present: usize, need: usize },
    WrongPassword,
    GeometryMismatch,
    Corrupt,
    Kdf(String),
    Aead,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::BadParam(s) => write!(f, "bad parameter: {s}"),
            Error::NoShards => write!(f, "no valid KSV1 shards found in the file"),
            Error::NotEnoughShards { present, need } => {
                write!(
                    f,
                    "not enough shards: {present} of {need} needed — data is lost"
                )
            }
            Error::WrongPassword => write!(f, "wrong password (key check value mismatch)"),
            Error::GeometryMismatch => write!(f, "shards from different containers mixed together"),
            Error::Corrupt => write!(f, "container is corrupt or was tampered with"),
            Error::Kdf(s) => write!(f, "key derivation failed: {s}"),
            Error::Aead => write!(f, "authentication failed: wrong key or modified data"),
        }
    }
}
impl std::error::Error for Error {}

#[derive(Clone, Copy, Debug)]
pub struct Kdf {
    pub m_cost: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl Default for Kdf {
    /// ~19 MiB, 2 iterations: interactive-grade for a password-based KEK.
    fn default() -> Self {
        Kdf {
            m_cost: 19_456,
            t_cost: 2,
            p_cost: 1,
        }
    }
}

impl Kdf {
    /// Cheap parameters, for tests and demos only.
    pub fn fast() -> Self {
        Kdf {
            m_cost: 8_192,
            t_cost: 1,
            p_cost: 1,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct SealOptions {
    /// Data shards. More shards = smaller granularity of loss.
    pub k: usize,
    /// Parity shards. How many shards may be destroyed.
    pub parity: usize,
    pub kdf: Kdf,
}

impl Default for SealOptions {
    fn default() -> Self {
        SealOptions {
            k: 8,
            parity: 2,
            kdf: Kdf::default(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct Report {
    pub k: usize,
    pub n: usize,
    pub shard_len: usize,
    pub plaintext_len: u64,
    pub present: Vec<usize>,
    pub missing: Vec<usize>,
    pub foreign_shards: usize,
    pub key_id: [u8; 8],
}

impl Report {
    pub fn can_open(&self) -> bool {
        self.present.len() >= self.k
    }
    pub fn parity(&self) -> usize {
        self.n.saturating_sub(self.k)
    }
    pub fn damage_pct(&self) -> f64 {
        if self.n == 0 {
            return 0.0;
        }
        100.0 * self.missing.len() as f64 / self.n as f64
    }
}

fn derive_kek(password: &[u8], salt: &[u8; 16], kdf: Kdf) -> Result<Zeroizing<[u8; 32]>, Error> {
    let params = Params::new(kdf.m_cost, kdf.t_cost, kdf.p_cost, Some(32))
        .map_err(|e| Error::Kdf(e.to_string()))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; 32]);
    argon
        .hash_password_into(password, salt, out.as_mut())
        .map_err(|e| Error::Kdf(e.to_string()))?;
    Ok(out)
}

fn cipher(kek: &[u8; 32]) -> XChaCha20Poly1305 {
    XChaCha20Poly1305::new(Key::from_slice(kek))
}

fn key_id(kek: &[u8; 32]) -> [u8; 8] {
    let c = cipher(kek);
    let zero_nonce = [0u8; 24];
    let tag = c
        .encrypt(
            XNonce::from_slice(&zero_nonce),
            Payload {
                msg: &[],
                aad: AAD_KCV,
            },
        )
        .expect("infallible");
    let mut id = [0u8; 8];
    id.copy_from_slice(&tag[0..8]);
    id
}

fn data_aad(k: usize, n: usize, pt_len: u64) -> Vec<u8> {
    let mut aad = AAD_DATA.to_vec();
    aad.extend_from_slice(&(k as u16).to_le_bytes());
    aad.extend_from_slice(&(n as u16).to_le_bytes());
    aad.extend_from_slice(&pt_len.to_le_bytes());
    aad
}

/// Encrypt and erasure-code `plain` into a KSV1 container.
pub fn seal(plain: &[u8], password: &[u8], opt: &SealOptions) -> Result<Vec<u8>, Error> {
    if opt.k < 1 || opt.k > 200 {
        return Err(Error::BadParam("k must be 1..=200"));
    }
    let n = opt.k + opt.parity;
    if n > 254 {
        return Err(Error::BadParam("k + parity must be <= 254"));
    }

    let mut salt = [0u8; 16];
    OsRng.fill_bytes(&mut salt);
    let kek = derive_kek(password, &salt, opt.kdf)?;
    let kid = key_id(&kek);

    let mut dek = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(dek.as_mut());

    // wrap the data key under the password-derived key
    let mut wrap_nonce = [0u8; WRAP_NONCE_LEN];
    OsRng.fill_bytes(&mut wrap_nonce);
    let wrapped = cipher(&kek)
        .encrypt(
            XNonce::from_slice(&wrap_nonce),
            Payload {
                msg: dek.as_ref(),
                aad: AAD_WRAP,
            },
        )
        .map_err(|_| Error::Aead)?;
    debug_assert_eq!(wrapped.len(), WRAPPED_DEK_LEN);

    // encrypt the payload with the data key
    let pt_len = plain.len() as u64;
    let mut payload_nonce = [0u8; WRAP_NONCE_LEN];
    OsRng.fill_bytes(&mut payload_nonce);
    let aad = data_aad(opt.k, n, pt_len);
    let ct = cipher(&dek)
        .encrypt(
            XNonce::from_slice(&payload_nonce),
            Payload {
                msg: plain,
                aad: &aad,
            },
        )
        .map_err(|_| Error::Aead)?;

    let mut body = Vec::with_capacity(BODY_HEADER + ct.len());
    body.extend_from_slice(&wrap_nonce);
    body.extend_from_slice(&wrapped);
    body.extend_from_slice(&payload_nonce);
    body.extend_from_slice(&ct);

    let shard_len = body.len().div_ceil(opt.k).max(1);
    body.resize(shard_len * opt.k, 0);

    let data_chunks: Vec<Vec<u8>> = (0..opt.k)
        .map(|i| body[i * shard_len..(i + 1) * shard_len].to_vec())
        .collect();
    let chunks = rs::encode(&data_chunks, opt.parity);

    let mut out = Vec::with_capacity(FP.len() + n * (MARKER_LEN + shard_len + 4));
    out.extend_from_slice(&FP);
    for (i, chunk) in chunks.iter().enumerate() {
        let m = Marker {
            k: opt.k as u16,
            n: n as u16,
            index: i as u16,
            shard_len: shard_len as u32,
            plaintext_len: pt_len,
            salt,
            kdf_m: opt.kdf.m_cost,
            kdf_t: opt.kdf.t_cost,
            kdf_p: opt.kdf.p_cost,
            key_id: kid,
        };
        out.extend_from_slice(&m.to_bytes());
        out.extend_from_slice(chunk);
        out.extend_from_slice(&crc32fast::hash(chunk).to_le_bytes());
    }
    Ok(out)
}

/// Every physically valid shard, found by scanning for the sync pattern —
/// no reliance on the file being intact or in order.
pub fn scan(buf: &[u8]) -> (Vec<Found>, Vec<Option<Vec<u8>>>) {
    let mut found = Vec::new();
    let mut shards: Vec<Option<Vec<u8>>> = Vec::new();
    if buf.len() < MARKER_LEN + 4 {
        return (found, shards);
    }
    let mut pos = 0usize;
    while pos + MARKER_LEN + 4 <= buf.len() {
        if buf[pos..pos + 16] != SYNC {
            pos += 1;
            continue;
        }
        let marker = match Marker::from_bytes(&buf[pos..pos + MARKER_LEN]) {
            Some(m) => m,
            None => {
                pos += 1;
                continue;
            }
        };
        let slen = marker.shard_len as usize;
        let data_start = pos + MARKER_LEN;
        let data_end = data_start + slen;
        if slen == 0
            || marker.k < 1
            || marker.n < marker.k
            || marker.index >= marker.n
            || data_end + 4 > buf.len()
        {
            pos += 1;
            continue;
        }
        let data = &buf[data_start..data_end];
        let want = u32::from_le_bytes(buf[data_end..data_end + 4].try_into().unwrap());
        if crc32fast::hash(data) != want {
            pos += 1;
            continue;
        }
        let n = marker.n as usize;
        if shards.len() < n {
            shards.resize(n, None);
        }
        let idx = marker.index as usize;
        if shards[idx].is_none() {
            shards[idx] = Some(data.to_vec());
            found.push(Found {
                offset: pos,
                marker,
            });
        }
        pos = data_end + 4;
    }
    (found, shards)
}

/// Shards in geometry order; `None` where a shard of the container is missing.
type ShardSet = Vec<Option<Vec<u8>>>;

fn load(buf: &[u8]) -> Result<(Marker, ShardSet, usize), Error> {
    let (found, shards) = scan(buf);
    if found.is_empty() {
        return Err(Error::NoShards);
    }
    let template = found[0].marker.clone();
    let n = template.n as usize;
    let k = template.k as usize;
    // Second line of defence. `Marker::from_bytes` already refuses geometry the
    // codec cannot handle, so this cannot fire today; it stays so that a future
    // caller path that builds a Marker some other way still cannot reach the
    // codec's assert! with untrusted numbers.
    if n > rs::MAX_SHARDS || k < 1 || k > n {
        return Err(Error::Corrupt);
    }
    let mut clean: ShardSet = vec![None; n];
    let mut foreign = 0usize;
    for f in &found {
        let m = &f.marker;
        let same = m.k == template.k && m.n == template.n && m.shard_len == template.shard_len;
        if !same {
            foreign += 1;
            continue;
        }
        clean[m.index as usize] = shards[m.index as usize].clone();
    }
    Ok((template, clean, foreign))
}

/// Container geometry, without touching the password.
pub fn inspect(buf: &[u8]) -> Result<Report, Error> {
    let (t, shards, foreign) = load(buf)?;
    let n = t.n as usize;
    let present: Vec<usize> = (0..n).filter(|&i| shards[i].is_some()).collect();
    let missing: Vec<usize> = (0..n).filter(|&i| shards[i].is_none()).collect();
    Ok(Report {
        k: t.k as usize,
        n,
        shard_len: t.shard_len as usize,
        plaintext_len: t.plaintext_len,
        present,
        missing,
        foreign_shards: foreign,
        key_id: t.key_id,
    })
}

/// Decrypt a container, using any k surviving shards.
pub fn open(buf: &[u8], password: &[u8]) -> Result<Vec<u8>, Error> {
    let (t, shards, _) = load(buf)?;
    let k = t.k as usize;
    let present = (0..t.n as usize).filter(|&i| shards[i].is_some()).count();
    if present < k {
        return Err(Error::NotEnoughShards { present, need: k });
    }
    let data_chunks = rs::decode(&shards, k).ok_or(Error::Corrupt)?;
    let shard_len = t.shard_len as usize;
    let mut body = Vec::with_capacity(shard_len * k);
    for c in data_chunks {
        body.extend_from_slice(&c);
    }

    if body.len() < BODY_HEADER + 16 {
        return Err(Error::Corrupt);
    }
    let wrap_nonce = &body[0..WRAP_NONCE_LEN];
    let wrapped = &body[WRAP_NONCE_LEN..WRAP_NONCE_LEN + WRAPPED_DEK_LEN];
    let payload_nonce =
        &body[WRAP_NONCE_LEN + WRAPPED_DEK_LEN..WRAP_NONCE_LEN + WRAPPED_DEK_LEN + WRAP_NONCE_LEN];

    // the tail of the body is zero padding up to a whole number of shards —
    // it is never fed to the AEAD, and its exact length comes from the marker.
    // Both additions are checked: plaintext_len comes from untrusted bytes.
    let ct_len = usize::try_from(t.plaintext_len)
        .ok()
        .and_then(|l| l.checked_add(16))
        .ok_or(Error::Corrupt)?;
    let body_end = BODY_HEADER.checked_add(ct_len).ok_or(Error::Corrupt)?;
    if body.len() < body_end {
        return Err(Error::Corrupt);
    }
    let ct = &body[BODY_HEADER..body_end];

    let kdf = Kdf {
        m_cost: t.kdf_m,
        t_cost: t.kdf_t,
        p_cost: t.kdf_p,
    };
    let kek = derive_kek(password, &t.salt, kdf)?;
    if key_id(&kek) != t.key_id {
        return Err(Error::WrongPassword);
    }

    let dek = cipher(&kek)
        .decrypt(
            XNonce::from_slice(wrap_nonce),
            Payload {
                msg: wrapped,
                aad: AAD_WRAP,
            },
        )
        .map_err(|_| Error::Aead)?;
    if dek.len() != 32 {
        return Err(Error::Corrupt);
    }
    let dek_arr: [u8; 32] = dek.as_slice().try_into().map_err(|_| Error::Corrupt)?;
    let dek_arr = Zeroizing::new(dek_arr);

    let aad = data_aad(k, t.n as usize, t.plaintext_len);
    let mut plain = cipher(&dek_arr)
        .decrypt(
            XNonce::from_slice(payload_nonce),
            Payload { msg: ct, aad: &aad },
        )
        .map_err(|_| Error::Aead)?;

    let pt_len = t.plaintext_len as usize;
    if plain.len() < pt_len {
        return Err(Error::Corrupt);
    }
    plain.truncate(pt_len);
    Ok(plain)
}

/// Rebuild every missing shard and emit a canonical container.
/// **No password required** — repair operates on ciphertext only.
pub fn repair(buf: &[u8]) -> Result<Vec<u8>, Error> {
    let (t, shards, _) = load(buf)?;
    let k = t.k as usize;
    let present = shards.iter().filter(|s| s.is_some()).count();
    if present < k {
        return Err(Error::NotEnoughShards { present, need: k });
    }
    let data_chunks = rs::decode(&shards, k).ok_or(Error::Corrupt)?;
    let parity = t.n as usize - k;
    let chunks = rs::encode(&data_chunks, parity);

    let mut out =
        Vec::with_capacity(FP.len() + chunks.len() * (MARKER_LEN + t.shard_len as usize + 4));
    out.extend_from_slice(&FP);
    for (i, chunk) in chunks.iter().enumerate() {
        let mut m = t.clone();
        m.index = i as u16;
        out.extend_from_slice(&m.to_bytes());
        out.extend_from_slice(chunk);
        out.extend_from_slice(&crc32fast::hash(chunk).to_le_bytes());
    }
    Ok(out)
}

/// Demo helper: physically destroy `count` shards (deterministic by `seed`).
pub fn shred(buf: &[u8], count: usize, seed: u64) -> Vec<u8> {
    let (found, _) = scan(buf);
    let mut out = buf.to_vec();
    if found.is_empty() {
        return out;
    }
    let mut state = seed | 1;
    let mut order: Vec<usize> = (0..found.len()).collect();
    // xorshift shuffle
    for i in (1..order.len()).rev() {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let j = (state % (i as u64 + 1)) as usize;
        order.swap(i, j);
    }
    for &i in order.iter().take(count) {
        let f = &found[i];
        let start = f.offset;
        let end = start + MARKER_LEN + f.marker.shard_len as usize + 4;
        let stop = end.min(out.len());
        for b in &mut out[start..stop] {
            *b = 0;
        }
    }
    out
}
