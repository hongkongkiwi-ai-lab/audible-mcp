use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{Duration, Utc};
use rand::Rng;
use rsa::RsaPrivateKey;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use url::Url;

use crate::crypto::{
    AuthFileFormat, EncryptedAuthEnvelope, decrypt_auth_bytes, decrypt_auth_json,
    detect_auth_file_format, encrypt_auth_bytes, encrypt_auth_json, load_rsa_private_key,
};
use crate::error::{AudibleError, Result};
use crate::locale::Locale;

pub const APP_VERSION: &str = "4.60";
pub const OS_VERSION: &str = "26.2";
pub const SOFTWARE_VERSION: &str = "46000856";
pub const DEVICE_TYPE: &str = "A2CZJZGLK2JJVM";

/// Persisted Audible authentication data (schema-compatible with `audible` / `audible-cli`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthData {
    pub adp_token: String,
    pub device_private_key: String,
    #[serde(default)]
    pub access_token: Option<String>,
    #[serde(default)]
    pub refresh_token: Option<String>,
    #[serde(default)]
    pub expires: Option<f64>,
    #[serde(default)]
    pub website_cookies: Option<BTreeMap<String, String>>,
    #[serde(default)]
    pub store_authentication_cookie: Option<Value>,
    #[serde(default)]
    pub device_info: Option<Value>,
    #[serde(default)]
    pub customer_info: Option<Value>,
    #[serde(default)]
    pub locale_code: Option<String>,
    #[serde(default)]
    pub with_username: bool,
    #[serde(default)]
    pub activation_bytes: Option<String>,
}

/// Loaded Authenticator ready to sign Audible API requests.
#[derive(Debug, Clone)]
pub struct Authenticator {
    pub data: AuthData,
    pub locale: Locale,
    pub private_key: RsaPrivateKey,
    pub source_path: Option<PathBuf>,
    pub file_format: AuthFileFormat,
}

impl Authenticator {
    pub fn from_auth_data(data: AuthData, locale_override: Option<&str>) -> Result<Self> {
        let code = locale_override
            .or(data.locale_code.as_deref())
            .unwrap_or("us");
        let locale = Locale::from_country_code(code)?;
        let private_key = load_rsa_private_key(&data.device_private_key)?;
        Ok(Self {
            data,
            locale,
            private_key,
            source_path: None,
            file_format: AuthFileFormat::Plaintext,
        })
    }

    /// Load an Audible auth payload from raw bytes (plaintext JSON, JSON-encrypted, or bytes-encrypted).
    pub fn from_bytes(
        raw: &[u8],
        password: Option<&str>,
        locale_override: Option<&str>,
    ) -> Result<Self> {
        let format = detect_auth_file_format(raw)?;

        let data: AuthData = match format {
            AuthFileFormat::Plaintext => serde_json::from_slice(raw)?,
            AuthFileFormat::JsonEncrypted => {
                let pwd = password.ok_or_else(|| {
                    AudibleError::Auth(
                        "Auth payload is JSON-encrypted. Set AUDIBLE_AUTH_PASSWORD, pass --password, or decrypt via `audible-mcp decrypt`.".into(),
                    )
                })?;
                let envelope: EncryptedAuthEnvelope = serde_json::from_slice(raw)?;
                let decrypted = decrypt_auth_json(&envelope, pwd)?;
                serde_json::from_str(&decrypted)?
            }
            AuthFileFormat::BytesEncrypted => {
                let pwd = password.ok_or_else(|| {
                    AudibleError::Auth(
                        "Auth payload is bytes-encrypted. Set AUDIBLE_AUTH_PASSWORD, pass --password, or decrypt via `audible-mcp decrypt`.".into(),
                    )
                })?;
                let decrypted = decrypt_auth_bytes(raw, pwd)?;
                serde_json::from_str(&decrypted)?
            }
        };

        let mut auth = Self::from_auth_data(data, locale_override)?;
        auth.file_format = format;
        Ok(auth)
    }

    /// Load an Audible auth file in any supported format:
    /// - plaintext JSON
    /// - `audible-cli` JSON-encrypted envelope (`ciphertext`/`salt`/`iv`)
    /// - `audible` raw binary encrypted bytes (`[16B salt][16B iv][AES-256-CBC]`)
    pub fn from_file(
        path: &Path,
        password: Option<&str>,
        locale_override: Option<&str>,
    ) -> Result<Self> {
        let raw = std::fs::read(path)?;
        let mut auth = Self::from_bytes(&raw, password, locale_override)?;
        auth.source_path = Some(path.to_path_buf());
        Ok(auth)
    }

    pub fn save_to_file(&self, path: &Path, password: Option<&str>) -> Result<()> {
        let format = if password.is_some() {
            AuthFileFormat::JsonEncrypted
        } else {
            AuthFileFormat::Plaintext
        };
        self.save_to_file_with_format(path, format, password)
    }

    pub fn save_to_file_with_format(
        &self,
        path: &Path,
        format: AuthFileFormat,
        password: Option<&str>,
    ) -> Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let plaintext = serde_json::to_string_pretty(&self.data)?;
        let bytes: Vec<u8> = match format {
            AuthFileFormat::Plaintext => plaintext.into_bytes(),
            AuthFileFormat::JsonEncrypted => {
                let pwd = password.ok_or_else(|| {
                    AudibleError::Auth(
                        "Password is required to save in json_encrypted format.".into(),
                    )
                })?;
                let env = encrypt_auth_json(&plaintext, pwd)?;
                serde_json::to_string_pretty(&env)?.into_bytes()
            }
            AuthFileFormat::BytesEncrypted => {
                let pwd = password.ok_or_else(|| {
                    AudibleError::Auth(
                        "Password is required to save in bytes_encrypted format.".into(),
                    )
                })?;
                encrypt_auth_bytes(&plaintext, pwd)?
            }
        };
        write_private_file_atomic(path, &bytes)?;
        Ok(())
    }

    /// Persist updated tokens back to `source_path` preserving `file_format` when possible.
    /// Returns `Ok(true)` if written, `Ok(false)` if no `source_path` or missing password for encrypted file.
    pub fn persist_if_possible(&self, password: Option<&str>) -> Result<bool> {
        let Some(path) = self.source_path.as_deref() else {
            return Ok(false);
        };
        match self.file_format {
            AuthFileFormat::Plaintext => {
                self.save_to_file_with_format(path, AuthFileFormat::Plaintext, None)?;
                Ok(true)
            }
            AuthFileFormat::JsonEncrypted | AuthFileFormat::BytesEncrypted => {
                let Some(pwd) = password else {
                    return Ok(false);
                };
                self.save_to_file_with_format(path, self.file_format, Some(pwd))?;
                Ok(true)
            }
        }
    }

    pub fn is_access_token_expired(&self) -> bool {
        match self.data.expires {
            Some(exp) if exp.is_finite() => {
                // Normalize millisecond epoch timestamps (> year 33658 in seconds) to seconds.
                let exp_secs = if exp > 1_000_000_000_000.0 {
                    exp / 1000.0
                } else {
                    exp
                };
                (Utc::now().timestamp() as f64) >= (exp_secs - 60.0)
            }
            _ => true,
        }
    }

    /// Refresh the OAuth access token using the stored `refresh_token`.
    pub async fn refresh_access_token(&mut self, http: &reqwest::Client) -> Result<String> {
        let refresh_token =
            self.data.refresh_token.clone().ok_or_else(|| {
                AudibleError::Auth("No refresh_token present in auth data.".into())
            })?;

        let url = format!(
            "{}/auth/token",
            self.locale.auth_api_base_url(self.data.with_username)
        );
        let form = [
            ("app_name", "Audible"),
            ("app_version", APP_VERSION),
            ("source_token", refresh_token.as_str()),
            ("requested_token_type", "access_token"),
            ("source_token_type", "refresh_token"),
        ];

        let resp = http.post(&url).form(&form).send().await?;
        let status = resp.status();
        let text = resp.text().await?;
        if !status.is_success() {
            return Err(AudibleError::ApiStatus {
                status: status.as_u16(),
                body: text,
            });
        }
        let body: Value = serde_json::from_str(&text)?;
        let access_token = body["access_token"]
            .as_str()
            .ok_or_else(|| AudibleError::Auth("Missing access_token in refresh response".into()))?
            .to_string();
        let expires_in = body["expires_in"]
            .as_i64()
            .or_else(|| body["expires_in"].as_str().and_then(|s| s.parse().ok()))
            .unwrap_or(3600);
        let expires = (Utc::now() + Duration::seconds(expires_in)).timestamp() as f64;

        self.data.access_token = Some(access_token.clone());
        self.data.expires = Some(expires);
        Ok(access_token)
    }

    /// Deregister this Audible device from Amazon.
    pub async fn deregister(
        &mut self,
        http: &reqwest::Client,
        deregister_all: bool,
    ) -> Result<Value> {
        let token = if self.is_access_token_expired() || self.data.access_token.is_none() {
            self.refresh_access_token(http).await?
        } else {
            self.data.access_token.clone().unwrap()
        };

        let url = format!(
            "{}/auth/deregister",
            self.locale.auth_api_base_url(self.data.with_username)
        );
        let resp = http
            .post(&url)
            .header("Authorization", format!("Bearer {token}"))
            .json(&json!({
                "deregister_all_existing_accounts": deregister_all
            }))
            .send()
            .await?;
        let status = resp.status();
        let text = resp.text().await?;
        if !status.is_success() {
            return Err(AudibleError::ApiStatus {
                status: status.as_u16(),
                body: text,
            });
        }
        if text.trim().is_empty() {
            return Ok(json!({"deregistered": true}));
        }
        Ok(serde_json::from_str(&text).unwrap_or_else(|_| json!({"raw": text})))
    }
}

/// Configuration structure compatible with `audible-cli`'s `config.toml`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AudibleConfigFile {
    #[serde(rename = "APP", default)]
    pub app: BTreeMap<String, toml::Value>,
    #[serde(default)]
    pub profile: BTreeMap<String, ProfileEntry>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProfileEntry {
    pub auth_file: String,
    #[serde(default)]
    pub country_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub no_proxy: Option<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, toml::Value>,
}

fn redact_profile_proxy(raw: &str) -> String {
    #[cfg(not(target_arch = "wasm32"))]
    {
        crate::proxy::redact_proxy_url(raw)
    }
    #[cfg(target_arch = "wasm32")]
    {
        let trimmed = raw.trim();
        if let Some((scheme, rest)) = trimmed.split_once("://") {
            let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
            let (authority, suffix) = rest.split_at(authority_end);
            if let Some((_, host_port)) = authority.rsplit_once('@') {
                return format!("{scheme}://***@{host_port}{suffix}");
            }
        }
        trimmed.to_string()
    }
}

fn serialize_redacted_proxy<S>(
    proxy: &Option<String>,
    serializer: S,
) -> std::result::Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    match proxy {
        Some(raw) => serializer.serialize_some(&redact_profile_proxy(raw)),
        None => serializer.serialize_none(),
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ResolvedAuthConfig {
    pub source: String,
    pub auth_file: PathBuf,
    pub profile: Option<String>,
    pub locale: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_redacted_proxy"
    )]
    pub proxy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub no_proxy: Option<String>,
}

/// Return the default Audible config directory (`AUDIBLE_CONFIG_DIR`, `~/.audible`, or OS config dir).
#[cfg(not(target_arch = "wasm32"))]
pub fn default_config_dir() -> PathBuf {
    if let Ok(env_dir) = std::env::var("AUDIBLE_CONFIG_DIR")
        && !env_dir.trim().is_empty()
    {
        return expand_tilde(&env_dir);
    }
    if let Some(home) = dirs::home_dir() {
        let dot_audible = home.join(".audible");
        if dot_audible.exists() {
            return dot_audible;
        }
    }
    if let Some(cfg) = dirs::config_dir() {
        let audible_cfg = cfg.join("Audible");
        if audible_cfg.exists() {
            return audible_cfg;
        }
        let audible_lower = cfg.join("audible");
        if audible_lower.exists() {
            return audible_lower;
        }
    }
    dirs::home_dir()
        .map(|h| h.join(".audible"))
        .unwrap_or_else(|| PathBuf::from(".audible"))
}

#[cfg(target_arch = "wasm32")]
pub fn default_config_dir() -> PathBuf {
    PathBuf::from(".audible")
}

#[cfg(not(target_arch = "wasm32"))]
pub fn expand_tilde(path: &str) -> PathBuf {
    if let Some(rest) = path.strip_prefix("~/")
        && let Some(home) = dirs::home_dir()
    {
        return home.join(rest);
    }
    PathBuf::from(path)
}

#[cfg(target_arch = "wasm32")]
pub fn expand_tilde(path: &str) -> PathBuf {
    PathBuf::from(path)
}

/// Atomically write a sensitive file (creating it with `0600` permissions on Unix before writing bytes).
fn write_private_file_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;

    let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
    if let Some(dir) = parent {
        std::fs::create_dir_all(dir)?;
    }
    let dir = parent.unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("audible-auth");

    let nonce: u64 = rand::thread_rng().r#gen();
    let tmp_path = dir.join(format!(".{file_name}.tmp.{nonce:016x}"));

    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let write_res = (|| -> std::io::Result<()> {
        {
            let mut file = opts.open(&tmp_path)?;
            file.write_all(bytes)?;
            file.sync_all()?;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o600));
        }
        std::fs::rename(&tmp_path, path)?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err.into());
    }
    Ok(())
}

pub fn load_config_file(config_dir: &Path) -> Option<AudibleConfigFile> {
    let cfg_path = config_dir.join("config.toml");
    let raw = std::fs::read_to_string(cfg_path).ok()?;
    toml::from_str(&raw).ok()
}

pub fn save_profile_to_config(
    config_dir: &Path,
    profile_name: &str,
    auth_file: &Path,
    country_code: &str,
    make_primary: bool,
) -> Result<PathBuf> {
    std::fs::create_dir_all(config_dir)?;
    let cfg_path = config_dir.join("config.toml");
    let mut cfg = load_config_file(config_dir).unwrap_or_default();

    let rel_or_abs = auth_file
        .strip_prefix(config_dir)
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|_| auth_file.to_string_lossy().into_owned());

    let existing = cfg.profile.get(profile_name).cloned();
    cfg.profile.insert(
        profile_name.to_string(),
        ProfileEntry {
            auth_file: rel_or_abs,
            country_code: Some(country_code.to_string()),
            proxy: existing.as_ref().and_then(|e| e.proxy.clone()),
            no_proxy: existing.as_ref().and_then(|e| e.no_proxy.clone()),
            extra: existing.map(|e| e.extra).unwrap_or_default(),
        },
    );

    if make_primary || !cfg.app.contains_key("primary_profile") {
        cfg.app.insert(
            "primary_profile".to_string(),
            toml::Value::String(profile_name.to_string()),
        );
    }

    let serialized = toml::to_string_pretty(&cfg)?;
    write_private_file_atomic(&cfg_path, serialized.as_bytes())?;
    Ok(cfg_path)
}

/// Remove a profile entry from `config.toml`, updating `primary_profile` if needed.
/// Returns `Ok(true)` if the profile existed and was removed.
pub fn remove_profile_from_config(config_dir: &Path, profile_name: &str) -> Result<bool> {
    let cfg_path = config_dir.join("config.toml");
    let Some(mut cfg) = load_config_file(config_dir) else {
        return Ok(false);
    };
    if cfg.profile.remove(profile_name).is_none() {
        return Ok(false);
    }
    let was_primary = cfg
        .app
        .get("primary_profile")
        .and_then(|v| v.as_str())
        .is_some_and(|p| p == profile_name);
    if was_primary {
        if let Some(next_primary) = cfg.profile.keys().next().cloned() {
            cfg.app.insert(
                "primary_profile".to_string(),
                toml::Value::String(next_primary),
            );
        } else {
            cfg.app.remove("primary_profile");
        }
    }
    let serialized = toml::to_string_pretty(&cfg)?;
    write_private_file_atomic(&cfg_path, serialized.as_bytes())?;
    Ok(true)
}

/// Convert an auth file between `Plaintext`, `JsonEncrypted`, and `BytesEncrypted` formats.
pub fn convert_auth_file(
    input_path: &Path,
    input_password: Option<&str>,
    output_format: AuthFileFormat,
    output_password: Option<&str>,
    output_path: Option<&Path>,
) -> Result<(PathBuf, AuthFileFormat, AuthFileFormat)> {
    let auth = Authenticator::from_file(input_path, input_password, None)?;
    let from_format = auth.file_format;
    let dest = output_path.unwrap_or(input_path);
    auth.save_to_file_with_format(dest, output_format, output_password)?;
    Ok((dest.to_path_buf(), from_format, output_format))
}

/// Resolve which auth file and locale to use (without reading secrets).
pub fn resolve_auth_config(profile: Option<&str>) -> Result<ResolvedAuthConfig> {
    let env_auth_file = std::env::var("AUDIBLE_AUTH_FILE")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let env_profile = std::env::var("AUDIBLE_PROFILE")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let env_locale = std::env::var("AUDIBLE_LOCALE")
        .ok()
        .filter(|s| !s.trim().is_empty());

    let target_profile = profile.map(|s| s.to_string()).or(env_profile);

    // 1. Direct AUDIBLE_AUTH_FILE when no explicit profile requested
    if let Some(auth_file_str) = env_auth_file
        && target_profile.is_none()
    {
        let path = expand_tilde(&auth_file_str);
        if !path.is_file() {
            return Err(AudibleError::Auth(format!(
                "AUDIBLE_AUTH_FILE points to missing file: {}",
                path.display()
            )));
        }
        return Ok(ResolvedAuthConfig {
            source: "env:AUDIBLE_AUTH_FILE".into(),
            auth_file: path,
            profile: None,
            locale: env_locale,
            proxy: None,
            no_proxy: None,
        });
    }

    // 2. config.toml profile resolution
    let cfg_dir = default_config_dir();
    if let Some(cfg) = load_config_file(&cfg_dir) {
        let primary = cfg
            .app
            .get("primary_profile")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        let selected = target_profile.clone().or(primary);

        if let Some(sel) = selected {
            let entry = cfg.profile.get(&sel).ok_or_else(|| {
                let avail: Vec<_> = cfg.profile.keys().cloned().collect();
                AudibleError::Auth(format!(
                    "Audible profile '{sel}' not found. Available profiles: {}",
                    if avail.is_empty() {
                        "none".to_string()
                    } else {
                        avail.join(", ")
                    }
                ))
            })?;

            let mut path = expand_tilde(&entry.auth_file);
            if !path.is_absolute() {
                path = cfg_dir.join(path);
            }
            if !path.is_file() {
                return Err(AudibleError::Auth(format!(
                    "Auth file for profile '{sel}' not found: {}",
                    path.display()
                )));
            }
            return Ok(ResolvedAuthConfig {
                source: "config.toml".into(),
                auth_file: path,
                profile: Some(sel),
                locale: entry.country_code.clone().or(env_locale),
                proxy: entry.proxy.clone(),
                no_proxy: entry.no_proxy.clone(),
            });
        }
    }

    if target_profile.is_some() {
        return Err(AudibleError::Auth(
            "Named Audible profile not configured".into(),
        ));
    }

    // 3. Fallback default ~/.audible/audible.json
    let fallback = cfg_dir.join("audible.json");
    if fallback.is_file() {
        return Ok(ResolvedAuthConfig {
            source: "default:audible.json".into(),
            auth_file: fallback,
            profile: None,
            locale: env_locale,
            proxy: None,
            no_proxy: None,
        });
    }

    Err(AudibleError::Auth(
        "No Audible authentication found. Run `audible-mcp auth` in your terminal to sign in, or set `AUDIBLE_AUTH_FILE=/path/to/auth.json`.".into(),
    ))
}

/// Load a ready-to-use [`Authenticator`] from environment (`AUDIBLE_AUTH_JSON`, `AUDIBLE_AUTH_FILE`) or config profile.
pub fn load_authenticator(
    profile: Option<&str>,
    password: Option<&str>,
) -> Result<(Authenticator, ResolvedAuthConfig)> {
    let env_pwd = std::env::var("AUDIBLE_AUTH_PASSWORD")
        .ok()
        .filter(|s| !s.is_empty());
    let pwd = password.or(env_pwd.as_deref());

    if profile.is_none()
        && let Ok(raw_json) = std::env::var("AUDIBLE_AUTH_JSON")
    {
        let trimmed = raw_json.trim();
        if !trimmed.is_empty() {
            let env_locale = std::env::var("AUDIBLE_LOCALE")
                .ok()
                .filter(|s| !s.is_empty());
            let decoded_bytes = if trimmed.starts_with('{') {
                trimmed.as_bytes().to_vec()
            } else {
                base64::engine::general_purpose::STANDARD
                    .decode(trimmed)
                    .unwrap_or_else(|_| trimmed.as_bytes().to_vec())
            };
            let auth = Authenticator::from_bytes(&decoded_bytes, pwd, env_locale.as_deref())?;
            let resolved = ResolvedAuthConfig {
                source: "env:AUDIBLE_AUTH_JSON".into(),
                auth_file: PathBuf::from("<env:AUDIBLE_AUTH_JSON>"),
                profile: None,
                locale: env_locale.or_else(|| auth.data.locale_code.clone()),
                proxy: None,
                no_proxy: None,
            };
            return Ok((auth, resolved));
        }
    }

    let resolved = resolve_auth_config(profile)?;
    let auth = Authenticator::from_file(&resolved.auth_file, pwd, resolved.locale.as_deref())?;
    Ok((auth, resolved))
}

/// Return configured profiles and env status without exposing any secrets.
pub fn list_profiles_info() -> Value {
    let cfg_dir = default_config_dir();
    let cfg = load_config_file(&cfg_dir);
    let primary = cfg.as_ref().and_then(|c| {
        c.app
            .get("primary_profile")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
    });

    let mut profiles = Vec::new();
    if let Some(c) = &cfg {
        for (name, entry) in &c.profile {
            let mut p = expand_tilde(&entry.auth_file);
            if !p.is_absolute() {
                p = cfg_dir.join(p);
            }
            let exists = p.is_file();
            let file_format = if exists {
                std::fs::read(&p)
                    .ok()
                    .and_then(|bytes| detect_auth_file_format(&bytes).ok())
            } else {
                None
            };
            profiles.push(json!({
                "name": name,
                "is_primary": primary.as_deref() == Some(name.as_str()),
                "country_code": entry.country_code,
                "auth_file": p.to_string_lossy(),
                "auth_file_exists": exists,
                "file_format": file_format,
                "proxy": entry.proxy.as_deref().map(redact_profile_proxy),
                "no_proxy": entry.no_proxy,
            }));
        }
    }

    let env_auth = std::env::var("AUDIBLE_AUTH_FILE")
        .ok()
        .filter(|s| !s.is_empty());
    json!({
        "config_dir": cfg_dir.to_string_lossy(),
        "primary_profile": primary,
        "profiles": profiles,
        "env": {
            "AUDIBLE_AUTH_FILE": env_auth,
            "AUDIBLE_PROFILE": std::env::var("AUDIBLE_PROFILE").ok(),
            "AUDIBLE_LOCALE": std::env::var("AUDIBLE_LOCALE").ok(),
            "AUDIBLE_AUTH_PASSWORD_SET": std::env::var("AUDIBLE_AUTH_PASSWORD").map(|s| !s.is_empty()).unwrap_or(false),
        }
    })
}

// ---------------------------------------------------------------------------
// OAuth PKCE External Browser Login & Device Registration (pure Rust)
// ---------------------------------------------------------------------------

pub fn build_device_serial() -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let mut rng = rand::thread_rng();
    (0..40)
        .map(|_| ALPHABET[rng.gen_range(0..ALPHABET.len())] as char)
        .collect()
}

pub fn build_client_id(serial: &str) -> String {
    let raw = format!("{serial}#{DEVICE_TYPE}");
    hex::encode(raw.as_bytes())
}

pub fn create_code_verifier() -> String {
    let mut bytes = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn create_s256_code_challenge(verifier: &str) -> String {
    let digest = Sha256::digest(verifier.as_bytes());
    URL_SAFE_NO_PAD.encode(digest)
}

#[derive(Serialize, Deserialize)]
pub struct OAuthSession {
    pub oauth_url: String,
    pub serial: String,
    pub code_verifier: String,
    pub locale: Locale,
    pub with_username: bool,
}

/// Build the Amazon/Audible OAuth PKCE sign-in URL for external browser login.
pub fn build_oauth_session(
    locale: Locale,
    serial: Option<String>,
    with_username: bool,
) -> Result<OAuthSession> {
    if with_username && !matches!(locale.domain.as_str(), "de" | "com" | "co.uk") {
        return Err(AudibleError::InvalidInput(
            "Login with Audible username is only supported for DE, US, and UK marketplaces.".into(),
        ));
    }

    let serial = serial.unwrap_or_else(build_device_serial);
    let client_id = build_client_id(&serial);
    let code_verifier = create_code_verifier();
    let code_challenge = create_s256_code_challenge(&code_verifier);

    let (base_url, return_to, assoc_handle, page_id) = if with_username {
        (
            format!("https://www.audible.{}/ap/signin", locale.domain),
            format!("https://www.audible.{}/ap/maplanding", locale.domain),
            format!("amzn_audible_ios_lap_{}", locale.country_code),
            "amzn_audible_ios_privatepool",
        )
    } else {
        (
            format!("https://www.amazon.{}/ap/signin", locale.domain),
            format!("https://www.amazon.{}/ap/maplanding", locale.domain),
            format!("amzn_audible_ios_{}", locale.country_code),
            "amzn_audible_ios",
        )
    };

    let mut url = Url::parse(&base_url)?;
    url.query_pairs_mut()
        .append_pair("openid.oa2.response_type", "code")
        .append_pair("openid.oa2.code_challenge_method", "S256")
        .append_pair("openid.oa2.code_challenge", &code_challenge)
        .append_pair("openid.return_to", &return_to)
        .append_pair("openid.assoc_handle", &assoc_handle)
        .append_pair(
            "openid.identity",
            "http://specs.openid.net/auth/2.0/identifier_select",
        )
        .append_pair("pageId", page_id)
        .append_pair("accountStatusPolicy", "P1")
        .append_pair(
            "openid.claimed_id",
            "http://specs.openid.net/auth/2.0/identifier_select",
        )
        .append_pair("openid.mode", "checkid_setup")
        .append_pair("openid.ns.oa2", "http://www.amazon.com/ap/ext/oauth/2")
        .append_pair("openid.oa2.client_id", &format!("device:{client_id}"))
        .append_pair(
            "openid.ns.pape",
            "http://specs.openid.net/extensions/pape/1.0",
        )
        .append_pair("marketPlaceId", &locale.market_place_id)
        .append_pair("openid.oa2.scope", "device_auth_access")
        .append_pair("forceMobileLayout", "true")
        .append_pair("openid.ns", "http://specs.openid.net/auth/2.0")
        .append_pair("openid.pape.max_auth_age", "0");

    Ok(OAuthSession {
        oauth_url: url.to_string(),
        serial,
        code_verifier,
        locale,
        with_username,
    })
}

/// Extract `openid.oa2.authorization_code` from the redirect URL copied after browser login.
pub fn extract_authorization_code(redirect_url: &str) -> Result<String> {
    let cleaned = redirect_url
        .trim()
        .trim_matches(|c| c == '"' || c == '\'' || c == '<' || c == '>');
    let url = Url::parse(cleaned)?;
    for (k, v) in url.query_pairs() {
        if k == "openid.oa2.authorization_code" && !v.is_empty() {
            return Ok(v.into_owned());
        }
    }
    Err(AudibleError::Auth(
        "Redirect URL does not contain `openid.oa2.authorization_code` query parameter.".into(),
    ))
}

/// Exchange the OAuth authorization code for ADP token, RSA device private key, and OAuth tokens.
pub async fn register_device(
    http: &reqwest::Client,
    session: &OAuthSession,
    authorization_code: &str,
) -> Result<Authenticator> {
    let body = json!({
        "requested_token_type": [
            "bearer",
            "mac_dms",
            "website_cookies",
            "store_authentication_cookie",
        ],
        "cookies": {
            "website_cookies": [],
            "domain": format!(".amazon.{}", session.locale.domain),
        },
        "registration_data": {
            "domain": "Device",
            "app_version": APP_VERSION,
            "device_serial": session.serial,
            "device_type": DEVICE_TYPE,
            "device_name": "%FIRST_NAME%%FIRST_NAME_POSSESSIVE_STRING%%DUPE_STRATEGY_1ST%Audible for iPhone",
            "os_version": OS_VERSION,
            "software_version": SOFTWARE_VERSION,
            "device_model": "iPhone",
            "app_name": "Audible",
        },
        "auth_data": {
            "client_id": build_client_id(&session.serial),
            "authorization_code": authorization_code,
            "code_verifier": session.code_verifier,
            "code_algorithm": "SHA-256",
            "client_domain": "DeviceLegacy",
        },
        "requested_extensions": ["device_info", "customer_info"],
    });

    let url = format!(
        "{}/auth/register",
        session.locale.auth_api_base_url(session.with_username)
    );
    let resp = http.post(&url).json(&body).send().await?;
    let status = resp.status();
    let text = resp.text().await?;
    if !status.is_success() {
        return Err(AudibleError::ApiStatus {
            status: status.as_u16(),
            body: text,
        });
    }

    let parsed: Value = serde_json::from_str(&text)?;
    let success = parsed
        .pointer("/response/success")
        .ok_or_else(|| AudibleError::Auth(format!("Unexpected register response: {text}")))?;
    let tokens = &success["tokens"];

    let adp_token = tokens
        .pointer("/mac_dms/adp_token")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AudibleError::Auth("Missing adp_token in register response".into()))?
        .to_string();
    let device_private_key = tokens
        .pointer("/mac_dms/device_private_key")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            AudibleError::Auth("Missing device_private_key in register response".into())
        })?
        .to_string();
    let access_token = tokens
        .pointer("/bearer/access_token")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let refresh_token = tokens
        .pointer("/bearer/refresh_token")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let expires_s = tokens
        .pointer("/bearer/expires_in")
        .and_then(|v| v.as_i64().or_else(|| v.as_str()?.parse().ok()))
        .unwrap_or(3600);
    let expires = Some((Utc::now() + Duration::seconds(expires_s)).timestamp() as f64);

    let website_cookies = tokens
        .get("website_cookies")
        .and_then(|v| v.as_array())
        .map(|arr| {
            let mut map = BTreeMap::new();
            for cookie in arr {
                if let (Some(name), Some(val)) = (
                    cookie.get("Name").and_then(|x| x.as_str()),
                    cookie.get("Value").and_then(|x| x.as_str()),
                ) {
                    map.insert(name.to_string(), val.replace('"', ""));
                }
            }
            map
        });

    let auth_data = AuthData {
        adp_token,
        device_private_key,
        access_token,
        refresh_token,
        expires,
        website_cookies,
        store_authentication_cookie: tokens.get("store_authentication_cookie").cloned(),
        device_info: success.pointer("/extensions/device_info").cloned(),
        customer_info: success.pointer("/extensions/customer_info").cloned(),
        locale_code: Some(session.locale.country_code.clone()),
        with_username: session.with_username,
        activation_bytes: None,
    };

    Authenticator::from_auth_data(auth_data, Some(&session.locale.country_code))
}

/// Best-effort open a URL in the user's default system browser (native only).
#[cfg(not(target_arch = "wasm32"))]
pub fn open_url_in_browser(url: &str) -> std::result::Result<(), String> {
    #[cfg(target_os = "macos")]
    let mut cmd = {
        let mut c = std::process::Command::new("open");
        c.arg(url);
        c
    };
    #[cfg(target_os = "windows")]
    let mut cmd = {
        let mut c = std::process::Command::new("cmd");
        c.args(["/C", "start", "", url]);
        c
    };
    #[cfg(all(unix, not(target_os = "macos")))]
    let mut cmd = {
        let mut c = std::process::Command::new("xdg-open");
        c.arg(url);
        c
    };
    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map(|_| ())
        .map_err(|e| format!("Failed to launch browser: {e}"))
}
