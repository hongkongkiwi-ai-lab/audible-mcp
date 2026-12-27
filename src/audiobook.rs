//! ffmpeg-based decryption and conversion helpers for owned Audible audiobooks.
//!
//! Audible's AAXC (ADRM) payloads carry an account-scoped AES key and IV in the
//! download license voucher. ffmpeg's `aax` demuxer accepts those directly, and
//! legacy AAX (MPEG) payloads use the account's 8-hex-character activation bytes.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

#[cfg(not(target_arch = "wasm32"))]
use std::process::Stdio;

use crate::error::{AudibleError, Result};

/// Supported unencrypted output formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AudioFormat {
    Mp3,
    M4b,
    M4a,
    Flac,
    Wav,
    Ogg,
    Opus,
}

impl AudioFormat {
    pub const ALL: [AudioFormat; 7] = [
        Self::Mp3,
        Self::M4b,
        Self::M4a,
        Self::Flac,
        Self::Wav,
        Self::Ogg,
        Self::Opus,
    ];

    pub fn parse(raw: &str) -> Result<Self> {
        let normalized = raw.trim().trim_start_matches('.').to_ascii_lowercase();
        Self::ALL
            .into_iter()
            .find(|format| format.as_str() == normalized)
            .ok_or_else(|| {
                AudibleError::InvalidInput(format!(
                    "Unsupported audio format '{raw}'. Supported formats: mp3, m4b, m4a, flac, wav, ogg, opus"
                ))
            })
    }

    pub fn from_output_path(path: &Path) -> Option<Self> {
        let ext = path.extension()?.to_str()?;
        Self::parse(ext).ok()
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Mp3 => "mp3",
            Self::M4b => "m4b",
            Self::M4a => "m4a",
            Self::Flac => "flac",
            Self::Wav => "wav",
            Self::Ogg => "ogg",
            Self::Opus => "opus",
        }
    }

    pub fn extension(self) -> &'static str {
        self.as_str()
    }

    pub fn accepts_bitrate(self) -> bool {
        matches!(self, Self::Mp3 | Self::Ogg | Self::Opus)
    }

    fn default_bitrate(self) -> Option<&'static str> {
        match self {
            Self::Mp3 | Self::Ogg => Some("128k"),
            Self::Opus => Some("96k"),
            _ => None,
        }
    }
}

/// Validate and normalize an optional lossy audio bitrate such as `128k`.
pub fn validate_bitrate(format: AudioFormat, raw: Option<&str>) -> Result<Option<String>> {
    let Some(raw) = raw.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(format.default_bitrate().map(str::to_string));
    };
    if !format.accepts_bitrate() {
        return Err(AudibleError::InvalidInput(format!(
            "bitrate is only supported for lossy outputs (mp3, ogg, opus), not {}",
            format.as_str()
        )));
    }
    let lower = raw.to_ascii_lowercase();
    let digits = lower
        .strip_suffix("kbps")
        .or_else(|| lower.strip_suffix('k'))
        .unwrap_or(&lower);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(AudibleError::InvalidInput(format!(
            "Invalid bitrate '{raw}': expected a value like 128k or 192k"
        )));
    }
    let kbps: u32 = digits.parse().map_err(|_| {
        AudibleError::InvalidInput(format!(
            "Invalid bitrate '{raw}': expected a value like 128k or 192k"
        ))
    })?;
    let (min, max) = match format {
        AudioFormat::Mp3 | AudioFormat::Ogg => (32, 320),
        AudioFormat::Opus => (16, 510),
        _ => unreachable!(),
    };
    if !(min..=max).contains(&kbps) {
        return Err(AudibleError::InvalidInput(format!(
            "Invalid {format} bitrate {kbps}k: expected {min}k-{max}k",
            format = format.as_str()
        )));
    }
    Ok(Some(format!("{kbps}k")))
}

/// Decryption material passed to ffmpeg's input demuxer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecryptKey {
    /// ADRM / AAXC account-scoped key and IV (32 hex characters each).
    Audible { key: String, iv: String },
    /// Legacy AAX (MPEG) 8-hex-character activation bytes.
    ActivationBytes(String),
}

fn validate_hex(value: &str, expected_len: usize, label: &str) -> Result<String> {
    let trimmed = value.trim();
    if trimmed.len() != expected_len || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(AudibleError::InvalidInput(format!(
            "Invalid {label}: expected {expected_len} hexadecimal characters"
        )));
    }
    Ok(trimmed.to_ascii_lowercase())
}

impl DecryptKey {
    pub fn audible(key: &str, iv: &str) -> Result<Self> {
        Ok(Self::Audible {
            key: validate_hex(key, 32, "ADRM key")?,
            iv: validate_hex(iv, 32, "ADRM IV")?,
        })
    }

    pub fn activation_bytes(bytes: &str) -> Result<Self> {
        Ok(Self::ActivationBytes(validate_hex(
            bytes,
            8,
            "activation bytes",
        )?))
    }
}

/// Resolve the ffmpeg executable (`AUDIBLE_FFMPEG`, then `UNSEAL_FFMPEG`, then `PATH`).
pub fn ffmpeg_program() -> PathBuf {
    ["AUDIBLE_FFMPEG", "UNSEAL_FFMPEG"]
        .into_iter()
        .find_map(|name| std::env::var_os(name).filter(|value| !value.is_empty()))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("ffmpeg"))
}

/// Build the ffmpeg argument list for decrypting and converting one input file.
pub fn ffmpeg_args(
    input: &Path,
    output: &Path,
    key: &DecryptKey,
    format: AudioFormat,
    bitrate: Option<&str>,
) -> Result<Vec<OsString>> {
    build_ffmpeg_args(input, output, key, format, bitrate, false)
}

/// Fallback arguments using ffmpeg's built-in Vorbis encoder when libvorbis is unavailable.
pub fn ffmpeg_args_with_native_vorbis(
    input: &Path,
    output: &Path,
    key: &DecryptKey,
    format: AudioFormat,
    bitrate: Option<&str>,
) -> Result<Vec<OsString>> {
    build_ffmpeg_args(input, output, key, format, bitrate, true)
}

fn build_ffmpeg_args(
    input: &Path,
    output: &Path,
    key: &DecryptKey,
    format: AudioFormat,
    bitrate: Option<&str>,
    native_vorbis: bool,
) -> Result<Vec<OsString>> {
    let bitrate = validate_bitrate(format, bitrate)?;
    let mut args: Vec<OsString> = vec![
        "-y".into(),
        "-nostdin".into(),
        "-hide_banner".into(),
        "-loglevel".into(),
        "error".into(),
        "-xerror".into(),
    ];
    match key {
        DecryptKey::Audible { key, iv } => {
            args.push("-audible_key".into());
            args.push(key.into());
            args.push("-audible_iv".into());
            args.push(iv.into());
        }
        DecryptKey::ActivationBytes(bytes) => {
            args.push("-activation_bytes".into());
            args.push(bytes.into());
        }
    }
    args.push("-i".into());
    args.push(input.as_os_str().to_os_string());
    args.extend(
        ["-vn", "-map_metadata", "0", "-map_chapters", "0"]
            .into_iter()
            .map(OsString::from),
    );
    match format {
        AudioFormat::Mp3 => args.extend(
            [
                "-c:a",
                "libmp3lame",
                "-b:a",
                bitrate.as_deref().unwrap_or("128k"),
                "-id3v2_version",
                "3",
            ]
            .into_iter()
            .map(OsString::from),
        ),
        AudioFormat::M4b | AudioFormat::M4a => {
            args.extend(["-c:a", "copy"].into_iter().map(OsString::from));
        }
        AudioFormat::Flac => {
            args.extend(["-c:a", "flac"].into_iter().map(OsString::from));
        }
        AudioFormat::Wav => {
            args.extend(["-c:a", "pcm_s16le"].into_iter().map(OsString::from));
        }
        AudioFormat::Ogg if native_vorbis => args.extend(
            [
                "-c:a",
                "vorbis",
                "-strict",
                "-2",
                "-ac",
                "2",
                "-b:a",
                bitrate.as_deref().unwrap_or("128k"),
            ]
            .into_iter()
            .map(OsString::from),
        ),
        AudioFormat::Ogg => args.extend(
            [
                "-c:a",
                "libvorbis",
                "-b:a",
                bitrate.as_deref().unwrap_or("128k"),
            ]
            .into_iter()
            .map(OsString::from),
        ),
        AudioFormat::Opus => args.extend(
            [
                "-c:a",
                "libopus",
                "-b:a",
                bitrate.as_deref().unwrap_or("96k"),
            ]
            .into_iter()
            .map(OsString::from),
        ),
    }
    args.push(output.as_os_str().to_os_string());
    Ok(args)
}

/// Build ffmpeg arguments that decode the first few seconds of the output.
/// This catches wrong/mismatched decryption keys even when stream-copying.
pub fn validate_output_args(output: &Path) -> Vec<OsString> {
    vec![
        "-nostdin".into(),
        "-hide_banner".into(),
        "-loglevel".into(),
        "error".into(),
        "-xerror".into(),
        "-i".into(),
        output.as_os_str().to_os_string(),
        "-t".into(),
        "10".into(),
        "-vn".into(),
        "-f".into(),
        "null".into(),
        "-".into(),
    ]
}

/// Run ffmpeg, returning a concise error with the final stderr lines on failure.
#[cfg(not(target_arch = "wasm32"))]
pub async fn run_ffmpeg(program: &Path, args: &[OsString]) -> Result<()> {
    let output = tokio::process::Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .kill_on_drop(true)
        .output()
        .await
        .map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                AudibleError::InvalidInput(
                    "ffmpeg not found. Install ffmpeg (with the aax demuxer) or set AUDIBLE_FFMPEG / UNSEAL_FFMPEG to its path."
                        .into(),
                )
            } else {
                AudibleError::Io(err)
            }
        })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let total = stderr.chars().count();
        let snippet: String = stderr.chars().skip(total.saturating_sub(2000)).collect();
        return Err(AudibleError::Tool(format!(
            "ffmpeg failed ({}): {}",
            output.status,
            snippet.trim()
        )));
    }
    Ok(())
}
