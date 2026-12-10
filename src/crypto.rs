use std::io::{Read, Write};

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use anyhow::{anyhow, bail, Context, Result};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use data_encoding::BASE32_NOPAD;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use pbkdf2::pbkdf2_hmac;
use sha2::{Digest, Sha256};
use unicode_normalization::UnicodeNormalization;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::header::{E2eV1Header, E2eV2Header, LibraryHeader};

type HmacSha256 = Hmac<Sha256>;

const AAD_MASTER_PASSPHRASE_V2: &[u8] = b"Memvo master key v2 passphrase";
const AAD_MASTER_RECOVERY_V2: &[u8] = b"Memvo master key v2 recovery";
const INFO_RECOVERY_KEY_V2: &[u8] = b"Memvo recovery key v2";
const INFO_KEY_CHECK_V1: &[u8] = b"CloudGallery key check v1";
const INFO_FILE_KEY_V1: &[u8] = b"CloudGallery file v1";
const INFO_CAPTION_KEY_V1: &[u8] = b"CloudGallery caption v1";

pub const CGFE_MAGIC: &[u8; 4] = b"CGFE";
pub const CGFE_VERSION: u8 = 0x01;
pub const CGFE_HEADER_LEN: usize = 25;
pub const CGFE_NONCE_LEN: usize = 12;
pub const CGFE_TAG_LEN: usize = 16;
pub const CGFE_MIN_CHUNK: u32 = 4 * 1024;
pub const CGFE_MAX_CHUNK: u32 = 64 * 1024 * 1024;

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MasterKey([u8; 32]);

impl MasterKey {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Derive the 32-byte caption key `ck` (CLOUD_FORMAT.md §6.3).
    pub fn caption_key(&self) -> [u8; 32] {
        let zero_salt = [0u8; 32];
        let hk = Hkdf::<Sha256>::new(Some(&zero_salt), &self.0);
        let mut okm = [0u8; 32];
        hk.expand(INFO_CAPTION_KEY_V1, &mut okm)
            .expect("32-byte HKDF output is valid");
        okm
    }

    /// Derive the 32-byte per-file key `fk` (CLOUD_FORMAT.md §6.2).
    pub fn file_key(&self, file_salt: &[u8; 16]) -> [u8; 32] {
        let hk = Hkdf::<Sha256>::new(Some(file_salt), &self.0);
        let mut okm = [0u8; 32];
        hk.expand(INFO_FILE_KEY_V1, &mut okm)
            .expect("32-byte HKDF output is valid");
        okm
    }
}

/// Normalize iOS Smart Punctuation into the ASCII characters typed to make them
/// (CLOUD_FORMAT.md §6.1).
pub fn normalize_smart_punctuation(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\u{2018}' | '\u{2019}' | '\u{201A}' | '\u{201B}' => out.push('\''),
            '\u{201C}' | '\u{201D}' | '\u{201E}' | '\u{201F}' => out.push('"'),
            '\u{2014}' => out.push_str("--"),
            '\u{2026}' => out.push_str("..."),
            '\u{00A0}' => out.push(' '),
            _ => out.push(ch),
        }
    }
    out
}

fn passphrase_candidates(passphrase: &str) -> Vec<String> {
    let mut candidates = Vec::with_capacity(3);
    candidates.push(passphrase.to_string());
    let norm = normalize_smart_punctuation(passphrase);
    if norm != passphrase {
        candidates.push(norm.clone());
    }
    let trimmed = norm.trim().to_string();
    if !candidates.contains(&trimmed) {
        candidates.push(trimmed);
    }
    candidates
}

/// Unlock a library header with a passphrase (tries exact, smart-punctuation normalized,
/// and trimmed variants per CLOUD_FORMAT.md §6.1).
pub fn unlock_with_passphrase(header: &LibraryHeader, passphrase: &str) -> Result<MasterKey> {
    match header {
        LibraryHeader::Plain => bail!("plain library does not use a passphrase"),
        LibraryHeader::E2eV1(h) => {
            for candidate in passphrase_candidates(passphrase) {
                if let Ok(key) = unlock_v1_exact(h, &candidate) {
                    return Ok(key);
                }
            }
            bail!("wrong passphrase for format 1 library")
        }
        LibraryHeader::E2eV2(h) => {
            for candidate in passphrase_candidates(passphrase) {
                if let Ok(key) = unlock_v2_passphrase_exact(h, &candidate) {
                    return Ok(key);
                }
            }
            bail!("wrong passphrase for format 2 library")
        }
    }
}

fn unlock_v1_exact(h: &E2eV1Header, passphrase: &str) -> Result<MasterKey> {
    let nfc: String = passphrase.nfc().collect();
    let mut master = [0u8; 32];
    pbkdf2_hmac::<Sha256>(nfc.as_bytes(), &h.salt, h.iterations, &mut master);

    let mut mac = <HmacSha256 as Mac>::new_from_slice(&master)
        .map_err(|_| anyhow!("invalid HMAC key"))?;
    mac.update(INFO_KEY_CHECK_V1);
    let tag = mac.finalize().into_bytes();

    if tag[..16] != h.key_check[..] {
        master.zeroize();
        bail!("key check mismatch");
    }
    Ok(MasterKey(master))
}

pub fn derive_v2_passphrase_key(h: &E2eV2Header, passphrase: &str) -> Result<[u8; 32]> {
    let nfc: String = passphrase.nfc().collect();
    let params = Params::new(h.memory_kib, h.time_cost, h.parallelism, Some(32))
        .map_err(|e| anyhow!("invalid Argon2id params: {e}"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut pk = [0u8; 32];
    argon2
        .hash_password_into(nfc.as_bytes(), &h.salt, &mut pk)
        .map_err(|e| anyhow!("Argon2id failed: {e}"))?;
    Ok(pk)
}

fn unlock_v2_passphrase_exact(h: &E2eV2Header, passphrase: &str) -> Result<MasterKey> {
    let mut pk = derive_v2_passphrase_key(h, passphrase)?;
    let res = unwrap_key(&pk, &h.wrapped_passphrase, AAD_MASTER_PASSPHRASE_V2);
    pk.zeroize();
    res
}

/// Decode a 52-character RFC 4648 base32 recovery key (accepting any case, spaces/dashes,
/// and reading `0`, `1`, `8` as `O`, `I`, `B` per CLOUD_FORMAT.md §6.1).
pub fn decode_recovery_key(input: &str) -> Result<[u8; 32]> {
    let mut cleaned = String::with_capacity(52);
    for ch in input.chars() {
        if ch.is_whitespace() || ch == '-' {
            continue;
        }
        let mapped = match ch.to_ascii_uppercase() {
            '0' => 'O',
            '1' => 'I',
            '8' => 'B',
            c => c,
        };
        cleaned.push(mapped);
    }
    let decoded = BASE32_NOPAD
        .decode(cleaned.as_bytes())
        .context("invalid base32 recovery key")?;
    if decoded.len() != 32 {
        bail!(
            "recovery key decoded to {} bytes, expected 32",
            decoded.len()
        );
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&decoded);
    Ok(out)
}

pub fn derive_v2_recovery_lock_key(recovery_bytes: &[u8; 32]) -> [u8; 32] {
    let zero_salt = [0u8; 32];
    let hk = Hkdf::<Sha256>::new(Some(&zero_salt), recovery_bytes);
    let mut rkk = [0u8; 32];
    hk.expand(INFO_RECOVERY_KEY_V2, &mut rkk)
        .expect("32-byte HKDF output is valid");
    rkk
}

/// Unlock a format 2 library header with a recovery key.
pub fn unlock_with_recovery_key(header: &LibraryHeader, recovery_key: &str) -> Result<MasterKey> {
    let h = match header {
        LibraryHeader::E2eV2(h) => h,
        LibraryHeader::E2eV1(_) => {
            bail!("format 1 libraries do not have a recovery key; use your passphrase")
        }
        LibraryHeader::Plain => bail!("plain library does not use a recovery key"),
    };
    let mut raw = decode_recovery_key(recovery_key)?;
    let mut rkk = derive_v2_recovery_lock_key(&raw);
    raw.zeroize();
    let res = unwrap_key(&rkk, &h.wrapped_recovery, AAD_MASTER_RECOVERY_V2)
        .map_err(|_| anyhow!("wrong recovery key"));
    rkk.zeroize();
    res
}

fn unwrap_key(kek: &[u8; 32], wrapped: &[u8], aad: &[u8]) -> Result<MasterKey> {
    if wrapped.len() != 12 + 32 + 16 {
        bail!("unexpected wrapped key length: {}", wrapped.len());
    }
    let cipher = Aes256Gcm::new_from_slice(kek).map_err(|_| anyhow!("invalid AES key"))?;
    let nonce = Nonce::from_slice(&wrapped[..12]);
    let pt = cipher
        .decrypt(
            nonce,
            Payload {
                msg: &wrapped[12..],
                aad,
            },
        )
        .map_err(|_| anyhow!("AES-GCM authentication failed"))?;
    if pt.len() != 32 {
        bail!("unwrapped master key has unexpected length {}", pt.len());
    }
    let mut master = [0u8; 32];
    master.copy_from_slice(&pt);
    Ok(MasterKey(master))
}

/// Decrypt an encrypted caption (`CG1E:...`, `CGT1E:...`, `CGM1E:...`).
/// `prefix` is e.g. `"CG1E"` (without the colon), which is also the AAD.
pub fn decrypt_caption(master: &MasterKey, prefix: &str, b64_payload: &str) -> Result<String> {
    let raw = BASE64
        .decode(b64_payload.trim())
        .context("invalid base64 in encrypted caption")?;
    if raw.len() < CGFE_NONCE_LEN + CGFE_TAG_LEN {
        bail!("encrypted caption too short");
    }
    let mut ck = master.caption_key();
    let cipher = Aes256Gcm::new_from_slice(&ck).map_err(|_| anyhow!("invalid caption key"))?;
    ck.zeroize();

    let nonce = Nonce::from_slice(&raw[..CGFE_NONCE_LEN]);
    let pt = cipher
        .decrypt(
            nonce,
            Payload {
                msg: &raw[CGFE_NONCE_LEN..],
                aad: prefix.as_bytes(),
            },
        )
        .map_err(|_| anyhow!("failed to decrypt {prefix} caption (wrong key or tampered data)"))?;

    String::from_utf8(pt).context("decrypted caption is not valid UTF-8")
}

/// Stream-decrypt a CGFE byte stream of known total length `total_cipher_len` into `writer`.
/// Returns `(plaintext_bytes_written, lowercase_hex_sha256)`.
pub fn decrypt_cgfe_stream<R: Read, W: Write>(
    master: &MasterKey,
    mut reader: R,
    total_cipher_len: u64,
    mut writer: W,
) -> Result<(u64, String)> {
    if total_cipher_len < CGFE_HEADER_LEN as u64 {
        bail!("CGFE stream too short ({total_cipher_len} bytes)");
    }

    let mut header = [0u8; CGFE_HEADER_LEN];
    reader
        .read_exact(&mut header)
        .context("failed to read CGFE header")?;

    if &header[0..4] != CGFE_MAGIC {
        bail!("not a CGFE file (bad magic)");
    }
    if header[4] != CGFE_VERSION {
        bail!("unsupported CGFE version: 0x{:02x}", header[4]);
    }
    let chunk_size = u32::from_be_bytes([header[5], header[6], header[7], header[8]]);
    if !(CGFE_MIN_CHUNK..=CGFE_MAX_CHUNK).contains(&chunk_size) {
        bail!("CGFE chunk size out of range: {chunk_size}");
    }
    let mut file_salt = [0u8; 16];
    file_salt.copy_from_slice(&header[9..25]);

    let mut fk = master.file_key(&file_salt);
    let cipher = Aes256Gcm::new_from_slice(&fk).map_err(|_| anyhow!("invalid file key"))?;
    fk.zeroize();

    let body_len = total_cipher_len - CGFE_HEADER_LEN as u64;
    let enc_chunk_len = chunk_size as u64 + (CGFE_NONCE_LEN + CGFE_TAG_LEN) as u64;
    if body_len < (CGFE_NONCE_LEN + CGFE_TAG_LEN) as u64 {
        bail!("CGFE file missing final chunk");
    }

    let chunk_count = body_len.div_ceil(enc_chunk_len);
    let mut hasher = Sha256::new();
    let mut total_plain: u64 = 0;
    let mut buf = Vec::with_capacity(enc_chunk_len as usize);

    for i in 0..chunk_count {
        let is_last = i + 1 == chunk_count;
        let expected_len = if is_last {
            let rem = body_len - i * enc_chunk_len;
            rem as usize
        } else {
            enc_chunk_len as usize
        };

        if expected_len < CGFE_NONCE_LEN + CGFE_TAG_LEN {
            bail!("truncated CGFE chunk {i}");
        }

        buf.resize(expected_len, 0);
        reader
            .read_exact(&mut buf)
            .with_context(|| format!("failed to read CGFE chunk {i}"))?;

        let mut aad = [0u8; CGFE_HEADER_LEN + 8 + 1];
        aad[..CGFE_HEADER_LEN].copy_from_slice(&header);
        aad[CGFE_HEADER_LEN..CGFE_HEADER_LEN + 8].copy_from_slice(&i.to_be_bytes());
        aad[CGFE_HEADER_LEN + 8] = if is_last { 0x01 } else { 0x00 };

        let nonce = Nonce::from_slice(&buf[..CGFE_NONCE_LEN]);
        let pt = cipher
            .decrypt(
                nonce,
                Payload {
                    msg: &buf[CGFE_NONCE_LEN..],
                    aad: &aad,
                },
            )
            .map_err(|_| anyhow!("CGFE decryption failed at chunk {i}"))?;

        writer
            .write_all(&pt)
            .context("failed to write decrypted bytes")?;
        hasher.update(&pt);
        total_plain += pt.len() as u64;
    }

    let digest = hex::encode(hasher.finalize());
    Ok((total_plain, digest))
}
