use aes::{Aes128, Aes256};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use cbc::cipher::{
    BlockDecryptMut, BlockEncryptMut, KeyIvInit,
    block_padding::{NoPadding, Pkcs7},
};
use chrono::Utc;
use hmac::Hmac;
use pbkdf2::pbkdf2;
use pkcs1::DecodeRsaPrivateKey;
use pkcs8::DecodePrivateKey;
use rand::RngCore;
use rsa::RsaPrivateKey;
use rsa::pkcs1v15::SigningKey;
use rsa::signature::{SignatureEncoding, Signer};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{AudibleError, Result};

type Aes256CbcEnc = cbc::Encryptor<Aes256>;
type Aes256CbcDec = cbc::Decryptor<Aes256>;
type Aes128CbcDec = cbc::Decryptor<Aes128>;

const BLOCK_SIZE: usize = 16;
const DEFAULT_SALT_MARKER: &[u8] = b"$";
const DEFAULT_KDF_ITERATIONS: u16 = 1000;

/// ADP signed headers for an Audible API request.
#[derive(Debug, Clone)]
pub struct AdpSignatureHeaders {
    pub x_adp_token: String,
    pub x_adp_alg: String,
    pub x_adp_signature: String,
}

/// Load an RSA private key from either PKCS#1 (`BEGIN RSA PRIVATE KEY`) or PKCS#8 (`BEGIN PRIVATE KEY`) PEM.
pub fn load_rsa_private_key(pem: &str) -> Result<RsaPrivateKey> {
    let trimmed = pem.trim();
    if let Ok(key) = RsaPrivateKey::from_pkcs1_pem(trimmed) {
        return Ok(key);
    }
    if let Ok(key) = RsaPrivateKey::from_pkcs8_pem(trimmed) {
        return Ok(key);
    }
    // Some Amazon device_private_key values are raw base64 DER without PEM headers
    if !trimmed.contains("-----BEGIN")
        && let Ok(der) = B64.decode(trimmed.replace(['\r', '\n', ' '], ""))
    {
        if let Ok(key) = RsaPrivateKey::from_pkcs1_der(&der) {
            return Ok(key);
        }
        if let Ok(key) = RsaPrivateKey::from_pkcs8_der(&der) {
            return Ok(key);
        }
    }
    Err(AudibleError::Crypto(
        "Failed to parse RSA device_private_key (expected PKCS#1 or PKCS#8 PEM/DER)".into(),
    ))
}

/// Sign an HTTP request using Audible's ADP SHA256withRSA:1.0 scheme.
///
/// Matches `audible.auth.sign_request`:
/// `data = "{METHOD}\n{PATH_AND_QUERY}\n{ISO8601_UTC_Z}\n{BODY}\n{ADP_TOKEN}"`
pub fn sign_request(
    method: &str,
    path_and_query: &str,
    body: &str,
    adp_token: &str,
    private_key: &RsaPrivateKey,
) -> Result<AdpSignatureHeaders> {
    let date = Utc::now().format("%Y-%m-%dT%H:%M:%S%.6fZ").to_string();
    sign_request_at(method, path_and_query, body, adp_token, private_key, &date)
}

/// Deterministic variant of [`sign_request`] with an explicit timestamp (used in tests).
pub fn sign_request_at(
    method: &str,
    path_and_query: &str,
    body: &str,
    adp_token: &str,
    private_key: &RsaPrivateKey,
    date_iso_z: &str,
) -> Result<AdpSignatureHeaders> {
    let data = format!(
        "{}\n{}\n{}\n{}\n{}",
        method.to_ascii_uppercase(),
        path_and_query,
        date_iso_z,
        body,
        adp_token
    );

    let signing_key = SigningKey::<Sha256>::new(private_key.clone());
    let signature = signing_key.sign(data.as_bytes());
    let encoded = B64.encode(signature.to_bytes());

    Ok(AdpSignatureHeaders {
        x_adp_token: adp_token.to_string(),
        x_adp_alg: "SHA256withRSA:1.0".to_string(),
        x_adp_signature: format!("{encoded}:{date_iso_z}"),
    })
}

/// JSON envelope format used by `audible-cli` / `audible` for encrypted auth files.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedAuthEnvelope {
    pub salt: String,
    pub iv: String,
    pub ciphertext: String,
    #[serde(default)]
    pub info: Option<String>,
}

fn pack_salt(salt_marker: &[u8], iterations: u16) -> (Vec<u8>, Vec<u8>) {
    let mut header = Vec::with_capacity(salt_marker.len() * 2 + 2);
    header.extend_from_slice(salt_marker);
    header.extend_from_slice(&iterations.to_be_bytes());
    header.extend_from_slice(salt_marker);

    let mut raw_salt = vec![0u8; BLOCK_SIZE - header.len()];
    rand::thread_rng().fill_bytes(&mut raw_salt);

    let mut packed = Vec::with_capacity(BLOCK_SIZE);
    packed.extend_from_slice(&header);
    packed.extend_from_slice(&raw_salt);
    (packed, raw_salt)
}

fn unpack_salt(packed: &[u8], salt_marker: &[u8]) -> (Vec<u8>, u32) {
    let mlen = salt_marker.len();
    let hlen = mlen * 2 + 2;
    if packed.len() >= hlen
        && &packed[..mlen] == salt_marker
        && &packed[mlen + 2..hlen] == salt_marker
    {
        let iters = u16::from_be_bytes([packed[mlen], packed[mlen + 1]]) as u32;
        return (packed[hlen..].to_vec(), iters);
    }
    (packed.to_vec(), DEFAULT_KDF_ITERATIONS as u32)
}

/// Encrypt a JSON string using `audible`'s AES-256-CBC + PBKDF2-HMAC-SHA256 envelope format.
pub fn encrypt_auth_json(plaintext: &str, password: &str) -> Result<EncryptedAuthEnvelope> {
    let (packed_salt, raw_salt) = pack_salt(DEFAULT_SALT_MARKER, DEFAULT_KDF_ITERATIONS);
    let mut key = [0u8; 32];
    pbkdf2::<Hmac<Sha256>>(
        password.as_bytes(),
        &raw_salt,
        DEFAULT_KDF_ITERATIONS as u32,
        &mut key,
    )
    .map_err(|e| AudibleError::Crypto(format!("PBKDF2 error: {e}")))?;

    let mut iv = [0u8; BLOCK_SIZE];
    rand::thread_rng().fill_bytes(&mut iv);

    let ciphertext = Aes256CbcEnc::new(&key.into(), &iv.into())
        .encrypt_padded_vec_mut::<Pkcs7>(plaintext.as_bytes());

    Ok(EncryptedAuthEnvelope {
        salt: B64.encode(&packed_salt),
        iv: B64.encode(iv),
        ciphertext: B64.encode(&ciphertext),
        info: Some("base64-encoded AES-CBC-256 of JSON object".to_string()),
    })
}

/// Decrypt an `audible-cli` AES-256-CBC encrypted auth envelope into the inner JSON string.
pub fn decrypt_auth_json(envelope: &EncryptedAuthEnvelope, password: &str) -> Result<String> {
    let packed_salt = B64
        .decode(&envelope.salt)
        .map_err(|e| AudibleError::Crypto(format!("Invalid base64 salt: {e}")))?;
    let iv = B64
        .decode(&envelope.iv)
        .map_err(|e| AudibleError::Crypto(format!("Invalid base64 iv: {e}")))?;
    let ciphertext = B64
        .decode(&envelope.ciphertext)
        .map_err(|e| AudibleError::Crypto(format!("Invalid base64 ciphertext: {e}")))?;

    if iv.len() != BLOCK_SIZE {
        return Err(AudibleError::Crypto(format!(
            "Invalid IV length: expected {BLOCK_SIZE}, got {}",
            iv.len()
        )));
    }

    let (raw_salt, iterations) = unpack_salt(&packed_salt, DEFAULT_SALT_MARKER);
    let mut key = [0u8; 32];
    pbkdf2::<Hmac<Sha256>>(password.as_bytes(), &raw_salt, iterations, &mut key)
        .map_err(|e| AudibleError::Crypto(format!("PBKDF2 error: {e}")))?;

    let decrypted = Aes256CbcDec::new(&key.into(), iv.as_slice().into())
        .decrypt_padded_vec_mut::<Pkcs7>(&ciphertext)
        .map_err(|_| {
            AudibleError::Auth(
                "Failed to decrypt Audible auth file — wrong password or corrupted file.".into(),
            )
        })?;

    String::from_utf8(decrypted).map_err(|_| {
        AudibleError::Auth("Decrypted auth file is not valid UTF-8 — wrong password.".into())
    })
}

/// Check whether a parsed JSON value is an `audible-cli` encrypted auth envelope.
pub fn is_encrypted_auth_json(val: &serde_json::Value) -> bool {
    val.get("ciphertext").and_then(|v| v.as_str()).is_some()
        && val.get("salt").and_then(|v| v.as_str()).is_some()
        && val.get("iv").and_then(|v| v.as_str()).is_some()
}

/// Encrypt plaintext auth JSON into `audible`'s raw binary (`bytes`) format:
/// `[16-byte packed salt][16-byte IV][AES-256-CBC PKCS#7 ciphertext]`.
pub fn encrypt_auth_bytes(plaintext: &str, password: &str) -> Result<Vec<u8>> {
    let (packed_salt, raw_salt) = pack_salt(DEFAULT_SALT_MARKER, DEFAULT_KDF_ITERATIONS);
    let mut key = [0u8; 32];
    pbkdf2::<Hmac<Sha256>>(
        password.as_bytes(),
        &raw_salt,
        DEFAULT_KDF_ITERATIONS as u32,
        &mut key,
    )
    .map_err(|e| AudibleError::Crypto(format!("PBKDF2 error: {e}")))?;

    let mut iv = [0u8; BLOCK_SIZE];
    rand::thread_rng().fill_bytes(&mut iv);

    let ciphertext = Aes256CbcEnc::new(&key.into(), &iv.into())
        .encrypt_padded_vec_mut::<Pkcs7>(plaintext.as_bytes());

    let mut out = Vec::with_capacity(packed_salt.len() + iv.len() + ciphertext.len());
    out.extend_from_slice(&packed_salt);
    out.extend_from_slice(&iv);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Decrypt an `audible` raw binary (`bytes`) encrypted auth file:
/// `[16-byte salt][16-byte IV][AES-256-CBC PKCS#7 ciphertext]`.
pub fn decrypt_auth_bytes(raw: &[u8], password: &str) -> Result<String> {
    if raw.len() < BLOCK_SIZE * 3 {
        return Err(AudibleError::Auth(
            "Encrypted auth bytes payload is too short".into(),
        ));
    }
    let packed_salt = &raw[..BLOCK_SIZE];
    let iv = &raw[BLOCK_SIZE..BLOCK_SIZE * 2];
    let ciphertext = &raw[BLOCK_SIZE * 2..];

    let (raw_salt, iterations) = unpack_salt(packed_salt, DEFAULT_SALT_MARKER);
    let mut key = [0u8; 32];
    pbkdf2::<Hmac<Sha256>>(password.as_bytes(), &raw_salt, iterations, &mut key)
        .map_err(|e| AudibleError::Crypto(format!("PBKDF2 error: {e}")))?;

    let decrypted = Aes256CbcDec::new(&key.into(), iv.into())
        .decrypt_padded_vec_mut::<Pkcs7>(ciphertext)
        .map_err(|_| {
            AudibleError::Auth(
                "Failed to decrypt Audible auth bytes — wrong password or corrupted file.".into(),
            )
        })?;

    String::from_utf8(decrypted).map_err(|_| {
        AudibleError::Auth("Decrypted auth bytes are not valid UTF-8 — wrong password.".into())
    })
}

/// Detected storage format of an Audible auth file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthFileFormat {
    Plaintext,
    JsonEncrypted,
    BytesEncrypted,
}

/// Inspect raw bytes from an auth file to determine whether it is plaintext JSON,
/// JSON-envelope encrypted (`audible-cli`), or raw bytes-encrypted (`audible`).
pub fn detect_auth_file_format(raw: &[u8]) -> Result<AuthFileFormat> {
    if let Ok(text) = std::str::from_utf8(raw)
        && let Ok(val) = serde_json::from_str::<serde_json::Value>(text)
        && val.is_object()
    {
        if is_encrypted_auth_json(&val) {
            return Ok(AuthFileFormat::JsonEncrypted);
        }
        return Ok(AuthFileFormat::Plaintext);
    }
    if raw.len() >= BLOCK_SIZE * 3 {
        return Ok(AuthFileFormat::BytesEncrypted);
    }
    Err(AudibleError::Auth(
        "Unrecognized auth file format (neither valid JSON nor encrypted bytes)".into(),
    ))
}

/// Extract 8-hex-char activation bytes from an Audible license/activation blob
/// returned by `GET https://www.audible.{domain}/license/token`.
pub fn extract_activation_bytes(blob: &[u8]) -> Result<String> {
    if blob.windows(9).any(|w| w == b"BAD_LOGIN")
        || blob.windows(6).any(|w| w == b"Whoops")
        || !blob.windows(8).any(|w| w == b"group_id")
    {
        return Err(AudibleError::Auth(
            "Invalid activation blob response (BAD_LOGIN / Whoops / missing group_id)".into(),
        ));
    }
    const TAIL_LEN: usize = 0x238;
    if blob.len() < TAIL_LEN {
        return Err(AudibleError::Crypto(format!(
            "Activation blob too short: {} bytes (expected at least {TAIL_LEN})",
            blob.len()
        )));
    }
    let tail = &blob[blob.len() - TAIL_LEN..];
    let val = u32::from_le_bytes([tail[0], tail[1], tail[2], tail[3]]);
    Ok(format!("{val:08x}"))
}

/// Decrypt an Audible ADRM (AAXC) license voucher returned by
/// `POST /1.0/content/{asin}/licenserequest`.
///
/// Key derivation: `SHA256(device_type + device_serial_number + customer_id + asin)`:
/// first 16 bytes = AES-128 key, last 16 bytes = IV.
/// Decryption: AES-128-CBC with no padding, trailing NUL bytes stripped.
pub fn decrypt_adrm_voucher(
    voucher_b64: &str,
    device_type: &str,
    device_serial_number: &str,
    customer_id: &str,
    asin: &str,
) -> Result<serde_json::Value> {
    let mut input = String::with_capacity(
        device_type.len() + device_serial_number.len() + customer_id.len() + asin.len(),
    );
    input.push_str(device_type);
    input.push_str(device_serial_number);
    input.push_str(customer_id);
    input.push_str(asin);

    let digest = Sha256::digest(input.as_bytes());
    let key = &digest[0..16];
    let iv = &digest[16..32];

    let ciphertext = B64
        .decode(voucher_b64.trim())
        .map_err(|e| AudibleError::Crypto(format!("Invalid base64 voucher: {e}")))?;
    if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(BLOCK_SIZE) {
        return Err(AudibleError::Crypto(format!(
            "Invalid voucher ciphertext length: {} (must be a non-empty multiple of {BLOCK_SIZE})",
            ciphertext.len()
        )));
    }

    let decrypted = Aes128CbcDec::new(key.into(), iv.into())
        .decrypt_padded_vec_mut::<NoPadding>(&ciphertext)
        .map_err(|_| AudibleError::Crypto("Failed to AES-128-CBC decrypt ADRM voucher".into()))?;

    let trimmed = match decrypted.iter().rposition(|&b| b != 0) {
        Some(idx) => &decrypted[..=idx],
        None => &[],
    };
    let text = String::from_utf8_lossy(trimmed);

    if let Ok(val) = serde_json::from_str::<serde_json::Value>(&text) {
        return Ok(val);
    }

    // Audible sometimes appends trailing bytes after the closing brace; parse via streaming deserializer.
    let mut de = serde_json::Deserializer::from_str(&text).into_iter::<serde_json::Value>();
    if let Some(Ok(val)) = de.next()
        && val.is_object()
    {
        return Ok(val);
    }

    Err(AudibleError::Crypto(
        "Failed to parse decrypted ADRM voucher JSON (check device_type, device_serial_number, customer_id, and asin)".into(),
    ))
}

/// Compare two byte slices in constant time without leaking slice content via early exit.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff = if a.len() == b.len() { 0u8 } else { 1u8 };
    for (idx, &x) in a.iter().enumerate() {
        let y = b.get(idx).copied().unwrap_or(0);
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}
