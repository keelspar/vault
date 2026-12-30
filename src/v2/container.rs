// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Keelspar

//! Sealing, opening, repairing and inspecting KSV2 containers.
//!
//! Everything here works on `Read + Seek` / `Write + Seek`, not on `Vec<u8>`:
//! the point of KSV2 is that a 100 GB file costs a stripe of memory, not 100 GB.
//! The byte-oriented helpers at the bottom exist for tests, the GUI and small
//! files, and they run exactly the same code over a cursor.

use std::io::{Cursor, Read, Seek, SeekFrom, Write};

use crate::rs;
use crate::v2::keys::{self, DataKeys, Secret};
use crate::v2::marker::{
    Marker, COMMIT_LEN, CORE_LEN, DIGEST_LEN, FLAG_PQ_HYBRID, FP, MARKER_LEN, MODE_PASSWORD,
    MODE_RECIPIENTS, SALT_LEN, SYNC,
};
use crate::v2::recipient::{self, PublicKeyBundle, SecretKeyBundle};
use crate::v2::stream;
use crate::v2::{CHUNK_DEFAULT_LOG2, KDF_DEFAULT_M, KDF_DEFAULT_P, KDF_DEFAULT_T};
use crate::vault::{Error, Kdf};
use sha2::{Digest, Sha256};

/// Who a container is sealed to. One path or the other, never both: a container
/// that opened with a password and a key would have to be trusted by whoever
/// holds the weaker of the two.
pub enum SealKey<'a> {
    Password(&'a [u8]),
    Recipients(&'a [PublicKeyBundle]),
}

/// What the opener has.
pub enum OpenKey<'a> {
    Password(&'a [u8]),
    Secret(&'a SecretKeyBundle),
}

pub const SLOT_PASSWORD: u8 = 0x01;
/// Recipient slot as 0.1.x wrote it: `mlkem_ct ‖ x25519_eph`, concatenated and
/// fed to HKDF with no binding. Read only far enough to name it in an error.
pub const SLOT_RECIPIENT_LEGACY: u8 = 0x02;
/// Recipient slot from 0.2.0 on: a single X-Wing ciphertext.
pub const SLOT_RECIPIENT: u8 = 0x03;
pub const KB_VERSION: u8 = 1;
pub const MAX_SLOTS: usize = 16;

#[derive(Clone, Copy, Debug)]
pub struct SealOpts {
    pub k: u16,
    pub parity: u16,
    pub chunk_log2: u8,
    pub kdf: Kdf,
}

impl Default for SealOpts {
    fn default() -> Self {
        SealOpts {
            k: 8,
            parity: 2,
            chunk_log2: CHUNK_DEFAULT_LOG2,
            kdf: ksv2_kdf(),
        }
    }
}

/// KSV2's default Argon2id cost: 256 MiB, 3 passes, one lane.
pub fn ksv2_kdf() -> Kdf {
    Kdf {
        m_cost: KDF_DEFAULT_M,
        t_cost: KDF_DEFAULT_T,
        p_cost: KDF_DEFAULT_P,
    }
}

/// What a reader learned from the shards it could find.
#[derive(Clone, Debug)]
pub struct Index {
    pub marker: Marker,
    /// Byte offset of each present shard's marker; `None` when the shard is missing.
    pub offsets: Vec<Option<u64>>,
    pub present: usize,
}

impl Index {
    pub fn container_len(&self) -> u64 {
        let block = (MARKER_LEN + self.marker.shard_len as usize + DIGEST_LEN) as u64;
        8 + block * self.marker.n as u64
    }
}

/// I/O failures inside the container layer, named once.
fn io(e: std::io::Error) -> Error {
    Error::Io(e.to_string())
}

/// Fragments per shard: the payload is a whole number of stripe fragments.
fn stripes(marker: &Marker) -> u64 {
    (marker.shard_len as u64) / marker.chunk_len() as u64
}

/// CRC32 of every fragment, so a damaged shard is dropped *before* the codec
/// runs instead of being decoded into plausible nonsense. KSV1 had one CRC over
/// the whole shard, which is coarser: a single bad byte cost the shard.
fn crc_table_len(marker: &Marker) -> u64 {
    stripes(marker) * 4
}

fn block_len(marker: &Marker) -> u64 {
    MARKER_LEN as u64 + marker.shard_len as u64 + DIGEST_LEN as u64 + crc_table_len(marker)
}

fn shard_offset(marker: &Marker, index: u16) -> u64 {
    8 + block_len(marker) * index as u64
}

fn payload_offset(index_start: u64) -> u64 {
    index_start + MARKER_LEN as u64
}

fn digest_offset(index_start: u64, shard_len: u32) -> u64 {
    index_start + MARKER_LEN as u64 + shard_len as u64
}

fn crc_table_offset(index_start: u64, shard_len: u32) -> u64 {
    digest_offset(index_start, shard_len) + DIGEST_LEN as u64
}

// ---------------------------------------------------------------- key block

/// The key block: one byte of version, one of slot count, then the slots.
///
/// A password slot is `0x01 ‖ nonce(24) ‖ wrap(48)` = 75 bytes, so a
/// password-mode key block is always 77 bytes — which is why the header can
/// carry its length before the block exists.
pub fn password_block_len() -> usize {
    2 + 1 + keys::NONCE_LEN + keys::WRAP_LEN
}

/// A recipient slot is `0x03 ‖ ct_len(2) ‖ ct ‖ nonce(24) ‖ wrap(48)`, where `ct`
/// is an X-Wing ciphertext (ML-KEM-768's 1088 bytes followed by X25519's 32). Its
/// size is fixed by the KEM parameters, so the header can carry the key block
/// length before a single recipient has been encapsulated to. The length field is
/// redundant today and kept deliberately: it is what lets a later KEM change the
/// slot without changing the parser.
pub fn recipient_slot_len() -> usize {
    1 + 2 + recipient::XWING_CT_LEN + keys::NONCE_LEN + keys::WRAP_LEN
}

pub fn recipients_block_len(count: usize) -> usize {
    2 + count * recipient_slot_len()
}

fn build_recipients_block(
    recipients: &[PublicKeyBundle],
    dek: &Secret,
    salt: &[u8; SALT_LEN],
    core: &[u8; CORE_LEN],
) -> Result<Vec<u8>, Error> {
    let mut kb = Vec::with_capacity(recipients_block_len(recipients.len()));
    kb.push(KB_VERSION);
    kb.push(u8::try_from(recipients.len()).map_err(|_| Error::BadParam("too many recipients"))?);
    for r in recipients {
        let enc = r.encapsulate()?;
        let rk = keys::recipient_keys(enc.shared.as_ref(), salt);
        let mut nonce_bytes = [0u8; keys::NONCE_LEN];
        crate::vault::os_random(&mut nonce_bytes);
        let wrapped = keys::wrap(&rk.keystore, &nonce_bytes, dek, core);
        kb.push(SLOT_RECIPIENT);
        kb.extend_from_slice(&(enc.ct.len() as u16).to_le_bytes());
        kb.extend_from_slice(&enc.ct);
        kb.extend_from_slice(&nonce_bytes);
        kb.extend_from_slice(&wrapped);
    }
    debug_assert_eq!(kb.len(), recipients_block_len(recipients.len()));
    Ok(kb)
}

/// Try every slot in the key block with one recipient's secret key.
///
/// `Err` is only for the cases where "this key does not open it" would be a lie:
/// a key block that is not shaped like a key block, and a container sealed under
/// the 0.1.x recipient schedule, which this build cannot open *at all* and must
/// say so instead of blaming the key.
fn unwrap_recipients_block(
    kb: &[u8],
    sk: &SecretKeyBundle,
    salt: &[u8; SALT_LEN],
    core: &[u8; CORE_LEN],
) -> Result<Secret, Error> {
    let not_our_slot = || {
        Error::WrongKey(
            "this key is not one of this container's recipients — check the fingerprint you \
             were given"
                .into(),
        )
    };
    if kb.len() < 2 || kb[0] != KB_VERSION {
        return Err(Error::Corrupt);
    }
    let slots = kb[1] as usize;
    if slots == 0 || slots > MAX_SLOTS {
        return Err(Error::Corrupt);
    }
    let mut pos = 2usize;
    for _ in 0..slots {
        let kind = *kb.get(pos).ok_or(Error::Corrupt)?;
        pos += 1;
        match kind {
            SLOT_RECIPIENT => {
                let len_bytes = kb.get(pos..pos + 2).ok_or(Error::Corrupt)?;
                let ct_len = u16::from_le_bytes([len_bytes[0], len_bytes[1]]) as usize;
                pos += 2;
                let ct = kb.get(pos..pos + ct_len).ok_or(Error::Corrupt)?.to_vec();
                pos += ct_len;
                let mut nonce_bytes = [0u8; keys::NONCE_LEN];
                nonce_bytes
                    .copy_from_slice(kb.get(pos..pos + keys::NONCE_LEN).ok_or(Error::Corrupt)?);
                pos += keys::NONCE_LEN;
                let wrapped = kb.get(pos..pos + keys::WRAP_LEN).ok_or(Error::Corrupt)?;
                pos += keys::WRAP_LEN;
                if let Some(shared) = sk.decapsulate(&ct) {
                    let rk = keys::recipient_keys(shared.as_ref(), salt);
                    if let Some(dek) = keys::unwrap(&rk.keystore, &nonce_bytes, wrapped, core) {
                        return Ok(dek);
                    }
                }
            }
            SLOT_RECIPIENT_LEGACY => {
                return Err(Error::WrongKey(
                    "this container was sealed to recipients by ksv 0.1.x, before recipient keys \
                     moved to the X-Wing combiner (0.2.0) — its slots cannot be opened by this \
                     build at all, whatever key you use. Open it with ksv 0.1.6 if you still have \
                     one, or ask the sender to re-seal it"
                        .into(),
                ));
            }
            SLOT_PASSWORD => {
                pos += keys::NONCE_LEN + keys::WRAP_LEN;
                if pos > kb.len() {
                    return Err(Error::Corrupt);
                }
            }
            _ => return Err(Error::Corrupt),
        }
    }
    Err(not_our_slot())
}

fn build_password_block(pk: &keys::PasswordKeys, dek: &Secret, core: &[u8; CORE_LEN]) -> Vec<u8> {
    let mut nonce_bytes = [0u8; keys::NONCE_LEN];
    crate::vault::os_random(&mut nonce_bytes);
    let wrapped = keys::wrap(&pk.keystore, &nonce_bytes, dek, core);
    let mut kb = Vec::with_capacity(password_block_len());
    kb.push(KB_VERSION);
    kb.push(1); // one slot
    kb.push(SLOT_PASSWORD);
    kb.extend_from_slice(&nonce_bytes);
    kb.extend_from_slice(&wrapped);
    debug_assert_eq!(kb.len(), password_block_len());
    kb
}

fn unwrap_password_block(
    kb: &[u8],
    pk: &keys::PasswordKeys,
    core: &[u8; CORE_LEN],
) -> Result<Secret, Error> {
    if kb.len() < 2 {
        return Err(Error::Corrupt);
    }
    if kb[0] != KB_VERSION {
        return Err(Error::Corrupt);
    }
    let slots = kb[1] as usize;
    if slots == 0 || slots > MAX_SLOTS {
        return Err(Error::Corrupt);
    }
    let mut pos = 2usize;
    for _ in 0..slots {
        let kind = *kb.get(pos).ok_or(Error::Corrupt)?;
        pos += 1;
        match kind {
            SLOT_PASSWORD => {
                let nonce = kb.get(pos..pos + keys::NONCE_LEN).ok_or(Error::Corrupt)?;
                pos += keys::NONCE_LEN;
                let wrapped = kb.get(pos..pos + keys::WRAP_LEN).ok_or(Error::Corrupt)?;
                pos += keys::WRAP_LEN;
                let mut nb = [0u8; keys::NONCE_LEN];
                nb.copy_from_slice(nonce);
                if let Some(dek) = keys::unwrap(&pk.keystore, &nb, wrapped, core) {
                    return Ok(dek);
                }
            }
            SLOT_RECIPIENT => {
                // `ct_len(2) ‖ ct ‖ nonce(24) ‖ wrap(48)`
                let len_bytes = kb.get(pos..pos + 2).ok_or(Error::Corrupt)?;
                let ct_len = u16::from_le_bytes([len_bytes[0], len_bytes[1]]) as usize;
                pos += 2 + ct_len + keys::NONCE_LEN + keys::WRAP_LEN;
                if pos > kb.len() {
                    return Err(Error::Corrupt);
                }
            }
            SLOT_RECIPIENT_LEGACY => {
                // `mlkem_ct_len(2) ‖ mlkem_ct ‖ x25519_eph(32) ‖ nonce(24) ‖ wrap(48)`
                let len_bytes = kb.get(pos..pos + 2).ok_or(Error::Corrupt)?;
                let mlkem_len = u16::from_le_bytes([len_bytes[0], len_bytes[1]]) as usize;
                pos += 2 + mlkem_len + 32 + keys::NONCE_LEN + keys::WRAP_LEN;
                if pos > kb.len() {
                    return Err(Error::Corrupt);
                }
            }
            _ => return Err(Error::Corrupt),
        }
    }
    Err(Error::WrongPassword)
}

// --------------------------------------------------------------------- scan

/// Find every shard this build can use.
///
/// The fast path is the layout: with a fingerprint at offset 0 and a valid
/// marker there, every shard sits at a computable offset. The slow path scans
/// for the sync pattern, which is what makes a container whose head was lost
/// still openable from whatever shards survive.
pub fn scan<R: Read + Seek>(src: &mut R) -> Result<Index, Error> {
    let mut head = [0u8; 8];
    let head_ok = src.read_exact(&mut head).is_ok() && head == FP;

    if head_ok {
        let mut marker_bytes = [0u8; MARKER_LEN];
        src.seek(SeekFrom::Start(8)).map_err(io)?;
        if src.read_exact(&mut marker_bytes).is_ok() {
            if let Some(Ok(marker)) = Marker::from_bytes(&marker_bytes) {
                marker.validate().map_err(|_| Error::Corrupt)?;
                let block = block_len(&marker);
                let total = 8 + block * marker.n as u64;
                if let Ok(file_len) = src.seek(SeekFrom::End(0)) {
                    if file_len >= total {
                        let mut offsets = vec![None; marker.n as usize];
                        // Only the first marker was validated above; the rest are
                        // accepted on the same terms, and a bad one costs that
                        // shard, not the file.
                        for i in 0..marker.n as u64 {
                            let start = 8 + block * i;
                            src.seek(SeekFrom::Start(start)).map_err(io)?;
                            let mut m = [0u8; MARKER_LEN];
                            if src.read_exact(&mut m).is_err() {
                                break;
                            }
                            if let Some(Ok(other)) = Marker::from_bytes(&m) {
                                if other.container_id == marker.container_id
                                    && other.index == i as u16
                                    && other.shard_len == marker.shard_len
                                    && other.k == marker.k
                                    && other.n == marker.n
                                {
                                    offsets[i as usize] = Some(start);
                                }
                            }
                        }
                        let present = offsets.iter().filter(|o| o.is_some()).count();
                        if present > 0 {
                            return Ok(Index {
                                marker,
                                offsets,
                                present,
                            });
                        }
                    }
                }
            }
        }
    }

    scan_by_sync(src)
}

/// Look for the sync pattern anywhere in the file. Used when the head is
/// missing, damaged, or the file is a concatenation of salvaged pieces.
fn scan_by_sync<R: Read + Seek>(src: &mut R) -> Result<Index, Error> {
    let index = scan_by_sync_inner(src)?;
    if index.present == 0 {
        return Err(Error::NoShards);
    }
    Ok(index)
}

fn scan_by_sync_inner<R: Read + Seek>(src: &mut R) -> Result<Index, Error> {
    src.seek(SeekFrom::Start(0)).map_err(io)?;
    let file_len = src.seek(SeekFrom::End(0)).map_err(io)?;
    src.seek(SeekFrom::Start(0)).map_err(io)?;

    let mut first: Option<Marker> = None;
    let mut offsets: Vec<Option<u64>> = Vec::new();
    let mut buf = vec![0u8; 1 << 20];
    let mut pos = 0u64;
    let mut carry: Vec<u8> = Vec::new();

    while pos < file_len {
        let want = (file_len - pos).min(buf.len() as u64) as usize;
        let got = src.read(&mut buf[..want]).map_err(io)?;
        if got == 0 {
            break;
        }
        let mut window = std::mem::take(&mut carry);
        window.extend_from_slice(&buf[..got]);
        let base = pos.saturating_sub(window.len() as u64 - got as u64);

        let mut i = 0usize;
        while i + MARKER_LEN <= window.len() {
            if window[i..].starts_with(&SYNC) {
                if let Some(Ok(m)) = Marker::from_bytes(&window[i..i + MARKER_LEN]) {
                    if m.validate().is_ok() {
                        if first.is_none() {
                            offsets = vec![None; m.n as usize];
                            first = Some(m.clone());
                        }
                        let same = first.as_ref().is_some_and(|f| {
                            f.container_id == m.container_id
                                && f.k == m.k
                                && f.n == m.n
                                && f.shard_len == m.shard_len
                                && f.plaintext_len == m.plaintext_len
                        });
                        if same && offsets[m.index as usize].is_none() {
                            offsets[m.index as usize] = Some(base + i as u64);
                        }
                        i += MARKER_LEN;
                        continue;
                    }
                }
            }
            i += 1;
        }

        // Keep the tail so a marker straddling a buffer edge is still found.
        carry = window[window.len().saturating_sub(MARKER_LEN - 1)..].to_vec();
        pos += got as u64;
    }

    let marker = first.ok_or(Error::NoShards)?;
    let present = offsets.iter().filter(|o| o.is_some()).count();
    Ok(Index {
        marker,
        offsets,
        present,
    })
}

// --------------------------------------------------------------------- seal

/// Seal a stream of `len` bytes into `out`, which must be seekable.
///
/// Memory use is one stripe: `k x chunk_len` bytes, 512 KiB at the defaults.
pub fn seal<R: Read, W: Write + Seek>(
    src: &mut R,
    len: u64,
    out: &mut W,
    password: &[u8],
    opt: &SealOpts,
) -> Result<(), Error> {
    seal_with_key(src, len, out, &SealKey::Password(password), opt)
}

/// Seal to whichever kind of key the caller has.
pub fn seal_with_key<R: Read, W: Write + Seek>(
    src: &mut R,
    len: u64,
    out: &mut W,
    key: &SealKey,
    opt: &SealOpts,
) -> Result<(), Error> {
    let k = opt.k as usize;
    let parity = opt.parity as usize;
    if k == 0 {
        return Err(Error::BadParam("k must be at least 1"));
    }
    if k + parity > 255 {
        return Err(Error::BadParam("k + parity must be at most 255"));
    }
    if !(crate::v2::CHUNK_MIN_LOG2..=20).contains(&opt.chunk_log2) {
        return Err(Error::BadParam("chunk length must be 4 KiB … 1 MiB"));
    }

    let (mode, flags, kdf, kb_len) = match key {
        SealKey::Password(pw) => {
            if pw.is_empty() {
                return Err(Error::BadParam("empty password"));
            }
            keys::check_kdf_limits(opt.kdf)?;
            (MODE_PASSWORD, 0u8, opt.kdf, password_block_len())
        }
        SealKey::Recipients(rs) => {
            if rs.is_empty() {
                return Err(Error::BadParam("no recipients"));
            }
            if rs.len() > MAX_SLOTS {
                return Err(Error::BadParam("more than 16 recipients"));
            }
            (
                MODE_RECIPIENTS,
                FLAG_PQ_HYBRID,
                Kdf {
                    m_cost: 0,
                    t_cost: 0,
                    p_cost: 0,
                },
                recipients_block_len(rs.len()),
            )
        }
    };

    let n = k + parity;
    let chunk_len = 1usize << opt.chunk_log2;
    let chunk_count = stream::chunks(len, chunk_len);
    let ct_len = stream::ct_len(len, chunk_len);

    let mut salt = [0u8; SALT_LEN];
    crate::vault::os_random(&mut salt);
    let data = DataKeys::generate(&salt);
    let password_keys = match key {
        SealKey::Password(pw) => {
            let mk = keys::master_from_password(pw, &salt, kdf)?;
            Some(keys::password_keys(&mk, &salt))
        }
        SealKey::Recipients(_) => None,
    };

    let body_len = kb_len as u64 + ct_len;
    let stripes = body_len.div_ceil((k * chunk_len) as u64);
    let shard_len_u64 = stripes * chunk_len as u64;
    let shard_len = u32::try_from(shard_len_u64).map_err(|_| Error::BadParam("shard too large"))?;

    let mut marker = Marker {
        mode,
        flags,
        k: opt.k,
        n: n as u16,
        index: 0,
        chunk_len_log2: opt.chunk_log2,
        shard_len,
        plaintext_len: len,
        salt,
        kdf_m: kdf.m_cost,
        kdf_t: kdf.t_cost,
        kdf_p: kdf.p_cost,
        key_slot_len: kb_len as u32,
        commitment: [0u8; COMMIT_LEN],
        container_id: [0u8; 16],
    };
    crate::vault::os_random(&mut marker.container_id);
    marker.validate().map_err(Error::BadParam)?;

    let core = marker.core();
    marker.commitment = match &password_keys {
        Some(pk) => keys::commitment(&pk.commit, &core),
        None => keys::commitment(&keys::dek_commit_key(&data.dek, &salt), &core),
    };
    let key_block = match (key, &password_keys) {
        (SealKey::Password(_), Some(pk)) => build_password_block(pk, &data.dek, &core),
        (SealKey::Recipients(rs), _) => build_recipients_block(rs, &data.dek, &salt, &core)?,
        _ => return Err(Error::Corrupt),
    };

    // Write the skeleton first, then fill it: markers now, payload as it is
    // produced, digests last.
    out.seek(SeekFrom::Start(0)).map_err(io)?;
    out.write_all(&FP).map_err(io)?;
    let mut hashers: Vec<Sha256> = (0..n).map(|_| Sha256::new()).collect();
    let mut crcs: Vec<Vec<u32>> = (0..n)
        .map(|_| Vec::with_capacity(stripes as usize))
        .collect();
    for i in 0..n {
        let mut m = marker.clone();
        m.index = i as u16;
        out.seek(SeekFrom::Start(shard_offset(&marker, i as u16)))
            .map_err(io)?;
        out.write_all(&m.to_bytes()).map_err(io)?;
    }

    let mut body = BodyReader::new(
        src,
        key_block,
        &data.payload,
        &core,
        len,
        chunk_len,
        chunk_count,
    );
    let mut stripe = vec![0u8; k * chunk_len];
    for s in 0..stripes {
        stripe.iter_mut().for_each(|b| *b = 0);
        let want = body.remaining().min(stripe.len() as u64) as usize;
        body.read_exact_into(&mut stripe[..want])?;
        let fragments: Vec<Vec<u8>> = (0..k)
            .map(|i| stripe[i * chunk_len..(i + 1) * chunk_len].to_vec())
            .collect();
        let shards = rs::encode(&fragments, parity);
        for (i, frag) in shards.iter().enumerate() {
            let start = payload_offset(shard_offset(&marker, i as u16)) + s * chunk_len as u64;
            out.seek(SeekFrom::Start(start)).map_err(io)?;
            out.write_all(frag).map_err(io)?;
            hashers[i].update(frag);
            crcs[i].push(crc32fast::hash(frag));
        }
    }

    for (i, h) in hashers.into_iter().enumerate() {
        let digest = h.finalize();
        let start = shard_offset(&marker, i as u16);
        out.seek(SeekFrom::Start(digest_offset(start, marker.shard_len)))
            .map_err(io)?;
        out.write_all(&digest[..DIGEST_LEN]).map_err(io)?;

        let mut table = Vec::with_capacity(crcs[i].len() * 4);
        for c in &crcs[i] {
            table.extend_from_slice(&c.to_le_bytes());
        }
        out.seek(SeekFrom::Start(crc_table_offset(start, marker.shard_len)))
            .map_err(io)?;
        out.write_all(&table).map_err(io)?;
    }
    out.flush().map_err(io)?;
    Ok(())
}

/// Size of the container that `seal` would write, without writing it.
pub fn planned_len(plaintext_len: u64, opt: &SealOpts) -> u64 {
    let k = opt.k.max(1) as u64;
    let n = (opt.k as u64 + opt.parity as u64).max(1);
    let chunk_len = 1u64 << opt.chunk_log2;
    let ct = stream::ct_len(plaintext_len, chunk_len as usize);
    let body = password_block_len() as u64 + ct;
    let stripes = body.div_ceil(k * chunk_len);
    let shard_len = stripes * chunk_len;
    8 + n * (MARKER_LEN as u64 + shard_len + DIGEST_LEN as u64)
}

/// The body as a sequential byte stream: the key block, then the ciphertext
/// chunks. This is what makes the sealer look like "read plaintext, write body".
struct BodyReader<'a, R: Read> {
    src: &'a mut R,
    prefix: Vec<u8>,
    prefix_pos: usize,
    key: &'a Secret,
    core: &'a [u8; CORE_LEN],
    plaintext_len: u64,
    chunk_len: usize,
    chunk_count: u64,
    counter: u64,
    src_read: u64,
}

impl<'a, R: Read> BodyReader<'a, R> {
    fn new(
        src: &'a mut R,
        prefix: Vec<u8>,
        key: &'a Secret,
        core: &'a [u8; CORE_LEN],
        plaintext_len: u64,
        chunk_len: usize,
        chunk_count: u64,
    ) -> Self {
        BodyReader {
            src,
            prefix,
            prefix_pos: 0,
            key,
            core,
            plaintext_len,
            chunk_len,
            chunk_count,
            counter: 0,
            src_read: 0,
        }
    }

    fn remaining(&self) -> u64 {
        (self.prefix.len() - self.prefix_pos) as u64
            + (self.chunk_count - self.counter) * 16
            + (self.plaintext_len - self.src_read)
    }

    fn read_exact_into(&mut self, out: &mut [u8]) -> Result<(), Error> {
        let mut written = 0usize;
        while written < out.len() {
            if self.prefix_pos < self.prefix.len() {
                let take = (out.len() - written).min(self.prefix.len() - self.prefix_pos);
                out[written..written + take]
                    .copy_from_slice(&self.prefix[self.prefix_pos..self.prefix_pos + take]);
                self.prefix_pos += take;
                written += take;
                continue;
            }
            if self.counter >= self.chunk_count {
                out[written..].iter_mut().for_each(|b| *b = 0);
                return Ok(());
            }
            let i = self.counter;
            let pt_len = stream::chunk_plaintext_len(i, self.plaintext_len, self.chunk_len);
            let mut pt = vec![0u8; pt_len];
            self.src.read_exact(&mut pt).map_err(io)?;
            self.src_read += pt_len as u64;
            let final_chunk = stream::is_final(i, self.plaintext_len, self.chunk_len);
            let ct = stream::seal_chunk(self.key, self.core, i, final_chunk, &pt);
            self.counter += 1;
            let take = (out.len() - written).min(ct.len());
            out[written..written + take].copy_from_slice(&ct[..take]);
            if take < ct.len() {
                // The chunk straddles a stripe boundary; keep the rest.
                self.prefix = ct[take..].to_vec();
                self.prefix_pos = 0;
            }
            written += take;
        }
        Ok(())
    }
}

// --------------------------------------------------------------------- open

/// Everything a reader needs to know before it decrypts anything.
#[derive(Debug, Clone, Copy)]
pub struct Opened {
    pub plaintext_len: u64,
    pub chunk_len: usize,
}

fn index_of<R: Read + Seek>(src: &mut R) -> Result<Index, Error> {
    scan(src)
}

/// Decrypt `src` into `out`, stripe by stripe.
pub fn open<R: Read + Seek, W: Write>(
    src: &mut R,
    out: &mut W,
    password: &[u8],
) -> Result<Opened, Error> {
    open_with_key(src, out, &OpenKey::Password(password))
}

pub fn open_with_key<R: Read + Seek, W: Write>(
    src: &mut R,
    out: &mut W,
    key: &OpenKey,
) -> Result<Opened, Error> {
    let index = index_of(src)?;
    let m = index.marker.clone();
    m.validate().map_err(|_| Error::Corrupt)?;
    if index.present < m.k as usize {
        return Err(Error::NotEnoughShards {
            present: index.present,
            need: m.k as usize,
        });
    }
    match (key, m.mode) {
        (OpenKey::Password(_), MODE_RECIPIENTS) => {
            return Err(Error::Key(
                "this container is sealed to recipients: open it with --key, not a password".into(),
            ))
        }
        (OpenKey::Secret(_), MODE_PASSWORD) => {
            return Err(Error::Key(
                "this container is sealed with a password: open it with -p, not a key".into(),
            ))
        }
        _ => {}
    }

    let core = m.core();
    let chunk_len = m.chunk_len();
    let mut body = BodyStream::new(src, &index)?;
    let mut kb = vec![0u8; m.key_slot_len as usize];
    body.read_exact(&mut kb)?;

    let dek = match key {
        OpenKey::Password(pw) => {
            let kdf = Kdf {
                m_cost: m.kdf_m,
                t_cost: m.kdf_t,
                p_cost: m.kdf_p,
            };
            let mk = keys::master_from_password(pw, &m.salt, kdf)?;
            let pk = keys::password_keys(&mk, &m.salt);
            if keys::commitment(&pk.commit, &core) != m.commitment {
                return Err(Error::WrongPassword);
            }
            unwrap_password_block(&kb, &pk, &core)?
        }
        OpenKey::Secret(sk) => {
            let dek = unwrap_recipients_block(&kb, sk, &m.salt, &core)?;
            let expect = keys::commitment(&keys::dek_commit_key(&dek, &m.salt), &core);
            if expect != m.commitment {
                return Err(Error::Corrupt);
            }
            dek
        }
    };
    let dk = DataKeys::from_dek(dek, &m.salt);

    let mut piece = vec![0u8; chunk_len + 16];
    for i in 0..stream::chunks(m.plaintext_len, chunk_len) {
        let final_chunk = stream::is_final(i, m.plaintext_len, chunk_len);
        let take = if final_chunk {
            let start = i * chunk_len as u64;
            m.plaintext_len.saturating_sub(start).min(chunk_len as u64) as usize + 16
        } else {
            chunk_len + 16
        };
        body.read_exact(&mut piece[..take])?;
        let pt = stream::open_chunk(&dk.payload, &core, i, final_chunk, &piece[..take])?;
        out.write_all(&pt).map_err(io)?;
    }
    Ok(Opened {
        plaintext_len: m.plaintext_len,
        chunk_len,
    })
}

/// The body, reassembled lazily: one stripe of `k x chunk_len` bytes at a time.
///
/// This is the half of streaming that matters on the way out of a container --
/// without it, opening a 400 MB file costs 400 MB of RSS even though sealing it
/// costs ten.
struct BodyStream<'a, R: Read + Seek> {
    src: &'a mut R,
    offsets: Vec<Option<u64>>,
    shard_len: u32,
    k: usize,
    n: usize,
    chunk_len: usize,
    stripes: usize,
    stripe: usize,
    buf: Vec<u8>,
    pos: usize,
}

impl<'a, R: Read + Seek> BodyStream<'a, R> {
    fn new(src: &'a mut R, index: &Index) -> Result<Self, Error> {
        let m = &index.marker;
        let k = m.k as usize;
        let n = m.n as usize;
        let chunk_len = m.chunk_len();
        let stripes = (m.shard_len as u64 / chunk_len as u64) as usize;
        let present = index.offsets.iter().filter(|o| o.is_some()).count();
        if present < k {
            return Err(Error::NotEnoughShards { present, need: k });
        }
        Ok(BodyStream {
            src,
            offsets: index.offsets.clone(),
            shard_len: m.shard_len,
            k,
            n,
            chunk_len,
            stripes,
            stripe: 0,
            buf: Vec::new(),
            pos: 0,
        })
    }

    /// Decode one stripe into `buf`, or report that the body is finished.
    ///
    /// A fragment whose CRC does not match is dropped, exactly as if that shard
    /// were not on disk: damage costs one stripe of one shard, not the file.
    fn fill(&mut self) -> Result<bool, Error> {
        if self.stripe >= self.stripes {
            return Ok(false);
        }
        let mut present: Vec<Option<Vec<u8>>> = vec![None; self.n];
        for (i, slot) in self.offsets.iter().enumerate() {
            let Some(start) = *slot else { continue };
            let at = payload_offset(start) + self.stripe as u64 * self.chunk_len as u64;
            self.src.seek(SeekFrom::Start(at)).map_err(io)?;
            let mut frag = vec![0u8; self.chunk_len];
            if self.src.read_exact(&mut frag).is_err() {
                continue;
            }
            self.src
                .seek(SeekFrom::Start(
                    crc_table_offset(start, self.shard_len) + self.stripe as u64 * 4,
                ))
                .map_err(io)?;
            let mut want = [0u8; 4];
            if self.src.read_exact(&mut want).is_err() {
                continue;
            }
            if crc32fast::hash(&frag) != u32::from_le_bytes(want) {
                continue;
            }
            present[i] = Some(frag);
        }
        let valid = present.iter().filter(|p| p.is_some()).count();
        if valid < self.k {
            // Name the reason honestly: the codec could not run, and the shards
            // that survived are not enough. "Corrupt" would suggest a bad byte
            // where the truth is a missing shard.
            return Err(Error::NotEnoughShards {
                present: valid,
                need: self.k,
            });
        }
        let data = rs::decode(&present, self.k).ok_or(Error::Corrupt)?;
        self.buf.clear();
        for d in &data {
            self.buf.extend_from_slice(d);
        }
        self.pos = 0;
        self.stripe += 1;
        Ok(true)
    }

    /// Read exactly `out.len()` body bytes, zero-filling past the end (the
    /// padding that makes the last stripe uniform).
    fn read_exact(&mut self, out: &mut [u8]) -> Result<(), Error> {
        let mut written = 0usize;
        while written < out.len() {
            if self.pos >= self.buf.len() && !self.fill()? {
                out[written..].iter_mut().for_each(|b| *b = 0);
                return Ok(());
            }
            let take = (out.len() - written).min(self.buf.len() - self.pos);
            out[written..written + take].copy_from_slice(&self.buf[self.pos..self.pos + take]);
            self.pos += take;
            written += take;
        }
        Ok(())
    }
}

// ------------------------------------------------------ verify/repair/shred

/// Decrypt and throw away: the honest way to answer "does this still open?".
pub fn verify<R: Read + Seek>(src: &mut R, key: &OpenKey) -> Result<Opened, Error> {
    let mut sink = std::io::sink();
    open_with_key(src, &mut sink, key)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepairReport {
    /// Shards that were missing or damaged and have been rebuilt.
    pub repaired: usize,
    pub present_before: usize,
    pub total: usize,
}

/// Rebuild a container from whichever `k` shards survive. No password, no key:
/// repair works on ciphertext, exactly as it does in KSV1.
pub fn repair_bytes(buf: &[u8]) -> Result<(Vec<u8>, RepairReport), Error> {
    let mut src = Cursor::new(buf);
    let index = scan(&mut src)?;
    let m = index.marker.clone();
    m.validate().map_err(|_| Error::Corrupt)?;
    let k = m.k as usize;
    let n = m.n as usize;
    let chunk_len = m.chunk_len();
    let stripes_n = stripes(&m) as usize;
    let body_len = m.key_slot_len as u64 + stream::ct_len(m.plaintext_len, chunk_len);
    if index.present < k {
        return Err(Error::NotEnoughShards {
            present: index.present,
            need: k,
        });
    }

    // Recover the body one stripe at a time, exactly as `open` would.
    let mut body = BodyStream::new(&mut src, &index)?;
    let mut body_bytes = vec![0u8; body_len as usize];
    body.read_exact(&mut body_bytes)?;

    // Re-encode everything and write a canonical container.
    let mut out = Vec::with_capacity(index.container_len() as usize);
    out.extend_from_slice(&FP);
    let block = block_len(&m) as usize;
    let parity = n - k;
    for i in 0..n {
        let mut shard_marker = m.clone();
        shard_marker.index = i as u16;
        out.extend_from_slice(&shard_marker.to_bytes());
        let payload_start = out.len();
        out.resize(payload_start + m.shard_len as usize, 0);
        out.extend_from_slice(&[0u8; DIGEST_LEN]);
        out.resize(out.len() + (stripes_n * 4), 0);
    }

    let mut hashers: Vec<Sha256> = (0..n).map(|_| Sha256::new()).collect();
    for s in 0..stripes_n {
        let mut fragments: Vec<Vec<u8>> = Vec::with_capacity(k);
        for i in 0..k {
            // Body layout is stripe-major: fragment i of stripe s starts at
            // (s * k + i) * chunk_len. Getting this wrong shifts every shard.
            let at = (s * k + i) * chunk_len;
            let mut frag = vec![0u8; chunk_len];
            let end = (at + chunk_len).min(body_bytes.len());
            if at < end {
                frag[..end - at].copy_from_slice(&body_bytes[at..end]);
            }
            fragments.push(frag);
        }
        let shards = rs::encode(&fragments, parity);
        for (i, frag) in shards.iter().enumerate() {
            let at = 8 + block * i + MARKER_LEN + s * chunk_len;
            out[at..at + chunk_len].copy_from_slice(frag);
            hashers[i].update(frag);
            let crc_at = 8 + block * i + MARKER_LEN + m.shard_len as usize + DIGEST_LEN + s * 4;
            out[crc_at..crc_at + 4].copy_from_slice(&crc32fast::hash(frag).to_le_bytes());
        }
    }
    for (i, h) in hashers.into_iter().enumerate() {
        let digest = h.finalize();
        let at = 8 + block * i + MARKER_LEN + m.shard_len as usize;
        out[at..at + DIGEST_LEN].copy_from_slice(&digest[..DIGEST_LEN]);
    }

    let health = index_shard_health(&mut Cursor::new(buf), &index)?;
    let readable = health.iter().filter(|h| **h).count();
    Ok((
        out,
        RepairReport {
            repaired: n - readable,
            // "readable", not "present": a shard whose marker survived but whose
            // payload did not is present on disk and useless, and a report that
            // calls it present is a report that lies about the damage.
            present_before: readable,
            total: n,
        },
    ))
}

/// Which present shards are actually readable: marker intact and every fragment
/// CRC matching. `repair` needs this to say what it did.
/// Which shards are actually readable: marker intact *and* payload matching its
/// digest and CRCs. A shard whose marker survived a `shred` and whose payload
/// did not is present on disk and useless, so anything that reports on the state
/// of a container has to be able to tell those apart.
///
/// Costs one pass over the payloads and no key derivation, which is why `repair`
/// can answer it without a password and `inspect` only does it when asked.
pub fn index_shard_health<R: Read + Seek>(src: &mut R, index: &Index) -> Result<Vec<bool>, Error> {
    let m = &index.marker;
    let stripes_n = stripes(m) as usize;
    let mut health = vec![false; m.n as usize];
    let mut frag = vec![0u8; m.chunk_len()];
    for (i, slot) in index.offsets.iter().enumerate() {
        let Some(start) = *slot else { continue };
        let mut ok = true;
        for s in 0..stripes_n {
            src.seek(SeekFrom::Start(
                payload_offset(start) + s as u64 * m.chunk_len() as u64,
            ))
            .map_err(io)?;
            if src.read_exact(&mut frag).is_err() {
                ok = false;
                break;
            }
            src.seek(SeekFrom::Start(
                crc_table_offset(start, m.shard_len) + s as u64 * 4,
            ))
            .map_err(io)?;
            let mut want = [0u8; 4];
            if src.read_exact(&mut want).is_err() {
                ok = false;
                break;
            }
            if crc32fast::hash(&frag) != u32::from_le_bytes(want) {
                ok = false;
                break;
            }
        }
        if ok {
            src.seek(SeekFrom::Start(digest_offset(start, m.shard_len)))
                .map_err(io)?;
            let mut want = [0u8; DIGEST_LEN];
            if src.read_exact(&mut want).is_err() {
                continue;
            }
            let mut h = Sha256::new();
            for s in 0..stripes_n {
                src.seek(SeekFrom::Start(
                    payload_offset(start) + s as u64 * m.chunk_len() as u64,
                ))
                .map_err(io)?;
                src.read_exact(&mut frag).map_err(io)?;
                h.update(&frag);
            }
            let got = h.finalize();
            if got[..DIGEST_LEN] != want {
                continue;
            }
        }
        health[i] = ok;
    }
    Ok(health)
}

/// Zero the payload of `count` shards, seeded so the same damage can be
/// reproduced — the "shoot your own backup in the foot" command.
pub fn shred_bytes(buf: &mut [u8], count: usize, seed: u64) -> Result<usize, Error> {
    let mut src = Cursor::new(&buf[..]);
    let index = scan(&mut src)?;
    let m = index.marker.clone();
    let block = block_len(&m) as usize;
    let present: Vec<usize> = (0..m.n as usize)
        .filter(|&i| index.offsets[i].is_some())
        .collect();
    if present.is_empty() {
        return Err(Error::NoShards);
    }
    if count == 0 {
        return Err(Error::BadParam("--count must be at least 1"));
    }

    // A small deterministic PRNG: this is damage on purpose, not cryptography.
    let mut state = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
    let mut next = || {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (state >> 33) as usize
    };

    let mut killed = 0usize;
    let mut order: Vec<usize> = present.clone();
    while killed < count.min(order.len()) {
        let pick = next() % order.len();
        let i = order.remove(pick);
        let at = 8 + block * i + MARKER_LEN;
        buf[at..at + m.shard_len as usize].fill(0);
        killed += 1;
    }
    Ok(killed)
}

// --------------------------------------------------------- byte convenience

pub fn seal_bytes(plain: &[u8], password: &[u8], opt: &SealOpts) -> Result<Vec<u8>, Error> {
    let mut out = Cursor::new(Vec::new());
    let mut src = Cursor::new(plain.to_vec());
    seal(&mut src, plain.len() as u64, &mut out, password, opt)?;
    Ok(out.into_inner())
}

pub fn open_bytes(container: &[u8], password: &[u8]) -> Result<Vec<u8>, Error> {
    let mut src = Cursor::new(container.to_vec());
    let mut out = Vec::new();
    open(&mut src, &mut out, password)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opts() -> SealOpts {
        SealOpts {
            k: 4,
            parity: 2,
            chunk_log2: 12,
            kdf: Kdf {
                m_cost: 8_192,
                t_cost: 1,
                p_cost: 1,
            },
        }
    }

    #[test]
    fn a_container_round_trips() {
        let plain = vec![7u8; 10_000];
        let c = seal_bytes(&plain, b"pass", &opts()).unwrap();
        assert_eq!(&c[..8], &FP);
        assert_eq!(open_bytes(&c, b"pass").unwrap(), plain);
    }

    #[test]
    fn empty_plaintext_round_trips() {
        let c = seal_bytes(&[], b"pass", &opts()).unwrap();
        assert!(open_bytes(&c, b"pass").unwrap().is_empty());
    }

    #[test]
    fn every_plaintext_length_from_zero_to_three_chunks_round_trips() {
        let chunk = 1usize << opts().chunk_log2;
        for len in [
            0,
            1,
            5,
            chunk - 1,
            chunk,
            chunk + 1,
            2 * chunk,
            3 * chunk + 11,
        ] {
            let plain: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let c = seal_bytes(&plain, b"pass", &opts()).unwrap();
            assert_eq!(open_bytes(&c, b"pass").unwrap(), plain, "len {len}");
        }
    }

    #[test]
    fn a_wrong_password_is_recognised_as_such() {
        let c = seal_bytes(b"secret", b"right", &opts()).unwrap();
        assert!(matches!(
            open_bytes(&c, b"wrong"),
            Err(Error::WrongPassword)
        ));
    }

    #[test]
    fn losing_parity_shards_still_opens_and_losing_k_does_not() {
        let plain = vec![3u8; 20_000];
        let mut c = seal_bytes(&plain, b"pass", &opts()).unwrap();
        let m = Marker::from_bytes(&c[8..8 + MARKER_LEN]).unwrap().unwrap();
        let block = block_len(&m) as usize;

        // Zero the markers of the last two shards: two losses, parity covers it.
        let mut damaged = c.clone();
        for i in 4..6 {
            let start = 8 + block * i;
            damaged[start..start + MARKER_LEN].fill(0);
        }
        assert_eq!(open_bytes(&damaged, b"pass").unwrap(), plain);

        // Three losses with k = 4 means only three shards: the data is gone.
        for i in 3..6 {
            let start = 8 + block * i;
            damaged[start..start + MARKER_LEN].fill(0);
        }
        assert!(matches!(
            open_bytes(&damaged, b"pass"),
            Err(Error::NotEnoughShards { .. })
        ));
        c.clear();
    }

    #[test]
    fn a_lost_data_shard_is_rebuilt_from_parity() {
        let plain: Vec<u8> = (0..30_000u32).map(|i| (i % 251) as u8).collect();
        let mut c = seal_bytes(&plain, b"pass", &opts()).unwrap();
        let m = Marker::from_bytes(&c[8..8 + MARKER_LEN]).unwrap().unwrap();
        let block = block_len(&m) as usize;

        // Data shards 0..3, parity 4..5. Kill two data shards: only the codec can
        // bring them back, so this is the path a plain copy-and-paste never takes.
        for i in [1usize, 2usize] {
            let start = 8 + block * i;
            c[start..start + MARKER_LEN].fill(0);
        }
        assert_eq!(open_bytes(&c, b"pass").unwrap(), plain);
    }

    fn recipients(n: usize) -> Vec<SecretKeyBundle> {
        (0..n).map(|_| SecretKeyBundle::generate()).collect()
    }

    #[test]
    fn a_container_sealed_to_two_recipients_opens_for_both() {
        let keys = recipients(2);
        let pubs: Vec<PublicKeyBundle> = keys.iter().map(|k| k.public()).collect();
        let mut out = Cursor::new(Vec::new());
        let mut src = Cursor::new(b"for two".to_vec());
        seal_with_key(&mut src, 7, &mut out, &SealKey::Recipients(&pubs), &opts()).unwrap();
        let container = out.into_inner();
        for k in &keys {
            let mut o = Vec::new();
            open_with_key(
                &mut Cursor::new(container.clone()),
                &mut o,
                &OpenKey::Secret(k),
            )
            .unwrap();
            assert_eq!(o, b"for two");
        }
    }

    #[test]
    fn a_stranger_key_is_refused_with_a_sentence() {
        let keys = recipients(1);
        let stranger = SecretKeyBundle::generate();
        let pubs: Vec<PublicKeyBundle> = keys.iter().map(|k| k.public()).collect();
        let mut out = Cursor::new(Vec::new());
        let mut src = Cursor::new(b"secret".to_vec());
        seal_with_key(&mut src, 6, &mut out, &SealKey::Recipients(&pubs), &opts()).unwrap();
        let container = out.into_inner();
        let err = open_with_key(
            &mut Cursor::new(container),
            &mut Vec::new(),
            &OpenKey::Secret(&stranger),
        )
        .unwrap_err();
        assert!(matches!(err, Error::WrongKey(_)), "{err}");
    }

    #[test]
    fn the_two_key_modes_do_not_open_each_other() {
        let c = seal_bytes(b"pw", b"pass", &opts()).unwrap();
        let key = SecretKeyBundle::generate();
        let err = open_with_key(&mut Cursor::new(c), &mut Vec::new(), &OpenKey::Secret(&key))
            .unwrap_err();
        assert!(matches!(err, Error::Key(_)));

        let pubs = [SecretKeyBundle::generate().public()];
        let mut out = Cursor::new(Vec::new());
        let mut src = Cursor::new(b"rk".to_vec());
        seal_with_key(&mut src, 2, &mut out, &SealKey::Recipients(&pubs), &opts()).unwrap();
        let recipient_container = out.into_inner();
        let err = open_bytes(&recipient_container, b"anything").unwrap_err();
        assert!(matches!(err, Error::Key(_)), "{err}");
    }

    #[test]
    fn repair_rebuilds_a_container_after_shredding() {
        let plain: Vec<u8> = (0..50_000u32).map(|i| (i % 241) as u8).collect();
        let c = seal_bytes(&plain, b"pass", &opts()).unwrap();
        let mut damaged = c.clone();
        let killed = shred_bytes(&mut damaged, 2, 7).unwrap();
        assert_eq!(killed, 2);

        // Damaged shards are dropped on read, and the parity covers for them.
        assert_eq!(open_bytes(&damaged, b"pass").unwrap(), plain);

        let (fixed, report) = repair_bytes(&damaged).unwrap();
        assert_eq!(report.present_before, 4);
        assert_eq!(report.repaired, 2);
        assert_eq!(open_bytes(&fixed, b"pass").unwrap(), plain);
    }

    /// A shard that holds nothing but padding is indistinguishable from a shard
    /// somebody zeroed, because zeroing it changed nothing. Shredding such a
    /// shard is honestly a no-op — the data really is still there — and `repair`
    /// reporting nothing is the truthful answer, not a bug.
    #[test]
    fn shredding_a_padding_shard_is_harmless_and_reported_as_such() {
        // 5000 bytes over k = 4 and 4 KiB chunks: the last two data shards of
        // the only stripe are pure padding.
        let plain = vec![1u8; 5000];
        let c = seal_bytes(&plain, b"pass", &opts()).unwrap();
        let m = Marker::from_bytes(&c[8..8 + MARKER_LEN]).unwrap().unwrap();
        let block = block_len(&m) as usize;

        let mut damaged = c.clone();
        for i in [2usize, 3usize] {
            let at = 8 + block * i + MARKER_LEN;
            assert!(damaged[at..at + m.shard_len as usize]
                .iter()
                .all(|b| *b == 0));
            damaged[at..at + m.shard_len as usize].fill(0);
        }
        let (_, report) = repair_bytes(&damaged).unwrap();
        assert_eq!(report.repaired, 0);
        assert_eq!(open_bytes(&damaged, b"pass").unwrap(), plain);
    }

    #[test]
    fn repair_refuses_when_the_data_is_gone() {
        let plain: Vec<u8> = (0..40_000u32).map(|i| (i % 249) as u8).collect();
        let c = seal_bytes(&plain, b"pass", &opts()).unwrap();
        let m = Marker::from_bytes(&c[8..8 + MARKER_LEN]).unwrap().unwrap();
        let block = block_len(&m) as usize;

        // Three data shards gone out of four: no codec can invent them back.
        let mut damaged = c.clone();
        for i in [0usize, 1usize, 2usize] {
            let at = 8 + block * i + MARKER_LEN;
            damaged[at..at + m.shard_len as usize].fill(0);
        }
        let got = repair_bytes(&damaged);
        assert!(
            matches!(got, Err(Error::NotEnoughShards { .. })),
            "got: {:?}",
            got.map(|(v, r)| (v.len(), r))
        );
    }

    #[test]
    fn a_shard_from_another_container_is_ignored_not_merged_in() {
        let a = seal_bytes(b"first container", b"pass", &opts()).unwrap();
        let b = seal_bytes(b"second container", b"pass", &opts()).unwrap();
        let m = Marker::from_bytes(&a[8..8 + MARKER_LEN]).unwrap().unwrap();
        let block = block_len(&m) as usize;
        let mut mixed = a.clone();
        // Put a shard of B where shard 3 of A was: same geometry, other secret.
        mixed[8 + block * 3..8 + block * 4].copy_from_slice(&b[8 + block * 3..8 + block * 4]);

        // The container id in the marker is what makes this a dropped shard
        // rather than a quietly wrong byte inside the codec.
        assert_eq!(open_bytes(&mixed, b"pass").unwrap(), b"first container");

        let index_mixed = scan(&mut Cursor::new(mixed.clone())).unwrap();
        assert_eq!(index_mixed.present, 5);
    }

    #[test]
    fn tampering_with_the_header_is_caught() {
        let c = seal_bytes(b"payload", b"pass", &opts()).unwrap();
        let mut bad = c.clone();
        bad[8 + 36] ^= 0x01; // plaintext_len
        let marker_bytes = &mut bad[8..8 + MARKER_LEN];
        let crc = crc32fast::hash(&marker_bytes[..108]);
        marker_bytes[108..112].copy_from_slice(&crc.to_le_bytes());
        // Header CRC fixed up, so the commitment is the thing that has to notice.
        assert!(matches!(
            open_bytes(&bad, b"pass"),
            Err(Error::WrongPassword)
        ));
    }
}
