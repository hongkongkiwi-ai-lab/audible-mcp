use aes::Aes256;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use cbc::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit, block_padding::Pkcs7};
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
use sha2::Sha256;

use crate::error::{AudibleError, Result};

type Aes256CbcEnc = cbc::Encryptor<Aes256>;
type Aes256CbcDec = cbc::Decryptor<Aes256>;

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
