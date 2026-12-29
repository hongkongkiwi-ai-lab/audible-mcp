use std::collections::{HashMap, HashSet};
use std::sync::Arc;
#[cfg(not(target_arch = "wasm32"))]
use std::time::Duration;

use chrono::Utc;
use reqwest::Method;
use serde_json::{Map, Value, json};
use tokio::sync::RwLock;
use url::Url;

#[cfg(not(target_arch = "wasm32"))]
use crate::audiobook::{
    AudioFormat, DecryptKey, ffmpeg_args, ffmpeg_args_with_native_vorbis, ffmpeg_program,
    run_ffmpeg, validate_bitrate, validate_output_args,
};
use crate::auth::{Authenticator, ResolvedAuthConfig, load_authenticator};
use crate::crypto::{decrypt_adrm_voucher, extract_activation_bytes, sign_request};
use crate::error::{AudibleError, Result};

pub const LIBRARY_RESPONSE_GROUPS: &str = "contributors,media,price,product_attrs,product_desc,product_extended_attrs,product_plan_details,product_plans,rating,sample,sku,series,reviews,ws4v,origin,relationships,review_attrs,categories,badge_types,category_ladders,claim_code_url,is_downloaded,is_finished,is_returnable,listening_status,order_details,origin_asin,pdf_url,percent_complete,periodicals,provided_review";
pub const CATALOG_RESPONSE_GROUPS: &str = "contributors,media,price,product_attrs,product_desc,product_extended_attrs,product_plan_details,product_plans,rating,sample,sku,series,reviews,ws4v,relationships,categories,category_ladders,product_details";
pub const WISHLIST_RESPONSE_GROUPS: &str = "contributors,media,price,product_attrs,product_desc,product_extended_attrs,product_plan_details,product_plans,rating,sample,sku,series,reviews,review_attrs,categories,category_ladders";
pub const SIDECAR_URL: &str = "https://cde-ta-g7g.amazon.com/FionaCDEServiceEngine/sidecar";

/// Maximum allowed size (100 MiB) for companion PDF and cover image downloads.
pub const MAX_ASSET_DOWNLOAD_BYTES: u64 = 100 * 1024 * 1024;

/// Default TTL (30 seconds) for in-memory library list cache entries.
const LIBRARY_CACHE_TTL_MS: i64 = 30_000;

/// Maximum number of paginated pages fetched in a single library/wishlist listing.
const MAX_PAGINATION_PAGES: usize = 50;

/// Maximum automatic retries for transient `GET` errors (HTTP 429/502/503/504 or timeout).
#[cfg(not(target_arch = "wasm32"))]
const MAX_GET_RETRIES: u32 = 2;

/// Validate an identifier used as a single URL path segment (such as an ASIN or collection ID)
/// to prevent path traversal, query injection, or host manipulation.
pub fn validate_path_segment<'a>(value: &'a str, field_name: &str) -> Result<&'a str> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(AudibleError::InvalidInput(format!(
            "{field_name} cannot be empty"
        )));
    }
    if trimmed.len() > 128 {
        return Err(AudibleError::InvalidInput(format!(
            "{field_name} exceeds maximum length (128 characters)"
        )));
    }
    if trimmed == "."
        || trimmed.contains("..")
        || trimmed.bytes().any(|b| {
            matches!(b, b'/' | b'\\' | b'?' | b'#' | b'%' | b'@')
                || b.is_ascii_whitespace()
                || b.is_ascii_control()
        })
    {
        return Err(AudibleError::InvalidInput(format!(
            "Invalid {field_name} '{trimmed}': path separators, traversal sequences, query markers, and control characters are not allowed"
        )));
    }
    Ok(trimmed)
}

#[cfg(not(target_arch = "wasm32"))]
fn path_entry_exists(path: &std::path::Path) -> Result<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err.into()),
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn adrm_key_from_license(license: &Value) -> Result<Option<DecryptKey>> {
    let Some(voucher) = license.get("decrypted_voucher") else {
        return Ok(None);
    };
    let key = voucher
        .get("key")
        .and_then(Value::as_str)
        .ok_or_else(|| AudibleError::Auth("ADRM voucher is missing its key".into()))?;
    let iv = voucher
        .get("iv")
        .and_then(Value::as_str)
        .ok_or_else(|| AudibleError::Auth("ADRM voucher is missing its IV".into()))?;
    Ok(Some(DecryptKey::audible(key, iv)?))
}

fn percent_decode_lossy(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (
                (bytes[i + 1] as char).to_digit(16),
                (bytes[i + 2] as char).to_digit(16),
            )
        {
            out.push(((hi << 4) | lo) as u8);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Validate a relative API path supplied to `raw_api_request` so signed `x-adp-token` headers
/// can never be exfiltrated to arbitrary external hosts or traverse outside the API root.
pub fn validate_raw_api_path(path: &str) -> Result<&str> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return Err(AudibleError::InvalidInput(
            "API path cannot be empty".into(),
        ));
    }
    if trimmed.contains("://") || trimmed.starts_with("//") {
        return Err(AudibleError::InvalidInput(
            "Absolute or scheme-relative URLs are not permitted in raw API paths".into(),
        ));
    }
    if trimmed
        .bytes()
        .any(|b| matches!(b, b'\\' | b'@' | b'#') || b.is_ascii_control())
    {
        return Err(AudibleError::InvalidInput(
            "Raw API path contains disallowed control, fragment, userinfo, or backslash characters"
                .into(),
        ));
    }
    let decoded = percent_decode_lossy(trimmed);
    let path_only = decoded.split('?').next().unwrap_or("");
    if path_only.contains('\\')
        || path_only.contains("://")
        || path_only.starts_with("//")
        || path_only.split('/').any(|seg| seg == ".." || seg == ".")
    {
        return Err(AudibleError::InvalidInput(
            "Path traversal segments ('.' or '..') are not permitted in raw API paths".into(),
        ));
    }
    Ok(trimmed)
}

fn is_disallowed_download_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let octets = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_unspecified()
                || v4.is_multicast()
                || octets[0] == 0
                || (octets[0] == 100 && (octets[1] & 0b1100_0000) == 0b0100_0000)
        }
        std::net::IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_disallowed_download_ip(std::net::IpAddr::V4(mapped));
            }
            let seg0 = v6.segments()[0];
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (seg0 & 0xfe00) == 0xfc00
                || (seg0 & 0xffc0) == 0xfe80
        }
    }
}

pub fn ms_to_hms(ms: Option<i64>) -> Option<String> {
    let ms = ms?;
    let total_sec = (ms.max(0)) / 1000;
    let hours = total_sec / 3600;
    let minutes = (total_sec % 3600) / 60;
    let seconds = total_sec % 60;
    if hours > 0 {
        Some(format!("{hours}:{minutes:02}:{seconds:02}"))
    } else {
        Some(format!("{minutes:02}:{seconds:02}"))
    }
}

/// Parse a human-readable timestamp (`"H:MM:SS"`, `"MM:SS"`, `"SS"`, or fractional `"H:MM:SS.mmm"`)
/// into milliseconds.
pub fn parse_hms_to_ms(input: &str) -> Result<i64> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(AudibleError::InvalidInput(
            "Timestamp cannot be empty".into(),
        ));
    }
    let parts: Vec<&str> = trimmed.split(':').collect();
    if parts.len() > 3 {
        return Err(AudibleError::InvalidInput(format!(
            "Invalid timestamp '{input}': expected SS, MM:SS, or H:MM:SS"
        )));
    }
    let parse_f64 = |s: &str| -> Result<f64> {
        let v: f64 = s.trim().parse().map_err(|_| {
            AudibleError::InvalidInput(format!("Invalid numeric component '{s}' in '{input}'"))
        })?;
        if !v.is_finite() || v < 0.0 {
            return Err(AudibleError::InvalidInput(format!(
                "Negative or non-finite value in timestamp '{input}'"
            )));
        }
        Ok(v)
    };
    let total_seconds = match parts.len() {
        1 => parse_f64(parts[0])?,
        2 => parse_f64(parts[0])? * 60.0 + parse_f64(parts[1])?,
        3 => parse_f64(parts[0])? * 3600.0 + parse_f64(parts[1])? * 60.0 + parse_f64(parts[2])?,
        _ => unreachable!(),
    };
    Ok((total_seconds * 1000.0).round() as i64)
}

/// Resolve which chapter contains `position_ms` given a list of formatted chapter objects
/// (each with `title`, `start_offset_ms`, and `length_ms`).
pub fn find_chapter_for_position(chapters: &[Value], position_ms: i64) -> Option<Value> {
    if chapters.is_empty() {
        return None;
    }
    let pos = position_ms.max(0);
    let mut matched_idx = 0usize;
    for (idx, ch) in chapters.iter().enumerate() {
        let start = ch
            .get("start_offset_ms")
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        let len = ch.get("length_ms").and_then(|v| v.as_i64()).unwrap_or(0);
        if pos >= start {
            matched_idx = idx;
            if len > 0 && pos < start + len {
                break;
            }
        } else {
            break;
        }
    }
    let ch = &chapters[matched_idx];
    let start_ms = ch
        .get("start_offset_ms")
        .and_then(|v| v.as_i64())
        .unwrap_or(0);
    let len_ms = ch.get("length_ms").and_then(|v| v.as_i64());
    let offset_ms = (pos - start_ms).max(0);
    let remaining_ms = len_ms.map(|l| (l - offset_ms).max(0));
    Some(json!({
        "chapter_index": matched_idx,
        "chapter_number": matched_idx + 1,
        "title": ch.get("title"),
        "start_offset_ms": start_ms,
        "start_hms": ms_to_hms(Some(start_ms)),
        "length_ms": len_ms,
        "length_hms": ms_to_hms(len_ms),
        "offset_in_chapter_ms": offset_ms,
        "offset_in_chapter_hms": ms_to_hms(Some(offset_ms)),
        "remaining_in_chapter_ms": remaining_ms,
        "remaining_in_chapter_hms": ms_to_hms(remaining_ms),
    }))
}

#[derive(Debug, Default, Clone)]
pub struct WhispersyncSyncRequest {
    pub asin: String,
    pub position_ms: Option<i64>,
    pub position_seconds: Option<f64>,
    pub position_hms: Option<String>,
    pub chapter_index: Option<usize>,
    pub offset_in_chapter_ms: Option<i64>,
    pub offset_in_chapter_hms: Option<String>,
    pub acr: Option<String>,
    /// `"push"` (default), `"furthest"`, or `"pull"`
    pub strategy: String,
}

pub fn extract_names(entries: Option<&Value>) -> Vec<String> {
    entries
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|e| {
                    e.get("name")
                        .and_then(|n| n.as_str())
                        .map(|s| s.to_string())
                })
                .collect()
        })
        .unwrap_or_default()
}

pub fn extract_genres(category_ladders: Option<&Value>) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    if let Some(ladders) = category_ladders.and_then(|v| v.as_array()) {
        for ladder in ladders {
            if let Some(steps) = ladder.get("ladder").and_then(|v| v.as_array()) {
                for step in steps {
                    if let Some(name) = step.get("name").and_then(|n| n.as_str())
                        && seen.insert(name.to_string())
                    {
                        out.push(name.to_string());
                    }
                }
            }
        }
    }
    out
}

pub fn format_book(
    item: &Value,
    include_description: bool,
    last_position: Option<&Value>,
) -> Value {
    let overall = item
        .pointer("/rating/overall_distribution")
        .or_else(|| item.get("rating"));

    let series: Vec<Value> = item
        .get("series")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter(|s| s.is_object())
                .map(|s| {
                    json!({
                        "title": s.get("title"),
                        "sequence": s.get("sequence"),
                        "asin": s.get("asin"),
                    })
                })
                .collect()
        })
        .unwrap_or_default();

    let cover_url = item
        .pointer("/product_images/500")
        .or_else(|| item.pointer("/product_images/1024"))
        .or_else(|| {
            item.get("product_images")
                .and_then(|m| m.as_object())
                .and_then(|m| m.values().next())
        })
        .and_then(|v| v.as_str());

    let library_status = item.get("library_status");
    let listening_status = item.get("listening_status");

    let is_finished = item
        .get("is_finished")
        .and_then(|v| v.as_bool())
        .or_else(|| {
            listening_status
                .and_then(|ls| ls.get("is_finished"))
                .and_then(|v| v.as_bool())
        });

    let percent_complete = item
        .get("percent_complete")
        .and_then(|v| v.as_f64())
        .or_else(|| {
            listening_status
                .and_then(|ls| ls.get("percent_complete"))
                .and_then(|v| v.as_f64())
        });

    let mut out = Map::new();
    fn insert_if_some(out: &mut Map<String, Value>, k: &str, v: Option<Value>) {
        if let Some(val) = v
            && !val.is_null()
        {
            out.insert(k.to_string(), val);
        }
    }

    insert_if_some(&mut out, "asin", item.get("asin").cloned());
    insert_if_some(&mut out, "title", item.get("title").cloned());
    insert_if_some(&mut out, "subtitle", item.get("subtitle").cloned());
    let authors = extract_names(item.get("authors"));
    if !authors.is_empty() {
        out.insert("authors".into(), json!(authors));
    }
    let narrators = extract_names(item.get("narrators"));
    if !narrators.is_empty() {
        out.insert("narrators".into(), json!(narrators));
    }
    if !series.is_empty() {
        out.insert("series".into(), json!(series));
    }
    let genres = extract_genres(item.get("category_ladders"));
    if !genres.is_empty() {
        out.insert("genres".into(), json!(genres));
    }
    insert_if_some(
        &mut out,
        "runtime_length_min",
        item.get("runtime_length_min").cloned(),
    );
    insert_if_some(&mut out, "release_date", item.get("release_date").cloned());
    insert_if_some(
        &mut out,
        "purchase_date",
        item.get("purchase_date")
            .or_else(|| library_status.and_then(|ls| ls.get("date_added")))
            .cloned(),
    );
    insert_if_some(&mut out, "is_finished", is_finished.map(Value::from));
    insert_if_some(
        &mut out,
        "percent_complete",
        percent_complete.map(Value::from),
    );
    insert_if_some(
        &mut out,
        "rating",
        overall
            .and_then(|o| o.get("display_average_rating"))
            .cloned(),
    );
    insert_if_some(
        &mut out,
        "num_ratings",
        overall.and_then(|o| o.get("num_ratings")).cloned(),
    );
    insert_if_some(&mut out, "language", item.get("language").cloned());
    insert_if_some(
        &mut out,
        "publisher_name",
        item.get("publisher_name").cloned(),
    );
    insert_if_some(&mut out, "content_type", item.get("content_type").cloned());
    insert_if_some(&mut out, "cover_url", cover_url.map(Value::from));
    if item.get("is_preview_enabled") != Some(&Value::Bool(false))
        && let Some(url) = item.get("sample_url").and_then(Value::as_str)
        && let Ok(parsed) = Url::parse(url)
        && parsed.scheme() == "https"
        && parsed.has_host()
    {
        out.insert("sample_url".into(), Value::from(url));
    }

    if include_description {
        insert_if_some(
            &mut out,
            "publisher_summary",
            item.get("publisher_summary").cloned(),
        );
        insert_if_some(
            &mut out,
            "merchandising_summary",
            item.get("merchandising_summary").cloned(),
        );
        insert_if_some(
            &mut out,
            "extended_product_description",
            item.get("extended_product_description").cloned(),
        );
    }

    if let Some(lp) = last_position {
        let pos_ms = lp.get("position_ms").and_then(|v| v.as_i64());
        out.insert(
            "last_position".into(),
            json!({
                "position_ms": pos_ms,
                "position_hms": ms_to_hms(pos_ms),
                "last_updated": lp.get("last_updated"),
                "status": lp.get("status"),
            }),
        );
    }

    Value::Object(out)
}

#[derive(Debug, Default, Clone)]
pub struct LibraryQuery {
    pub query: Option<String>,
    pub author: Option<String>,
    pub series: Option<String>,
    pub genre: Option<String>,
    pub status: Option<String>,
    pub sort_by: String,
    pub include_podcasts: bool,
    pub include_description: bool,
    pub limit: usize,
    pub offset: usize,
}

#[derive(Debug, Default, Clone)]
pub struct CatalogQuery {
    pub keywords: Option<String>,
    pub title: Option<String>,
    pub author: Option<String>,
    pub narrator: Option<String>,
    pub category_id: Option<String>,
    pub sort_by: String,
    pub num_results: usize,
    pub page: usize,
}

/// Returns `true` if a raw Audible API request is a mutating purchasing, checkout,
/// credit-redemption, subscription, or billing call.
pub fn is_purchasing_api_request(method: &str, path: &str) -> bool {
    let m = method.trim().to_ascii_uppercase();
    if m == "GET" || m == "HEAD" || m == "OPTIONS" {
        return false;
    }
    let decoded = percent_decode_lossy(path.trim()).replace('\\', "/");
    let raw_path = decoded.split('?').next().unwrap_or("");
    let normalized_segments: Vec<&str> = raw_path
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    let clean = normalized_segments.join("/").to_ascii_lowercase();
    if m == "POST" && (clean == "library/item" || clean.ends_with("/library/item")) {
        return true;
    }
    const BLOCKED_KEYWORDS: &[&str] = &[
        "purchase",
        "buy",
        "checkout",
        "cart",
        "order",
        "credit",
        "subscription",
        "membership",
        "redeem",
        "payment",
        "billing",
        "plan",
        "gift",
        "1click",
        "oneclick",
        "transaction",
        "invoice",
    ];
    BLOCKED_KEYWORDS.iter().any(|kw| clean.contains(kw))
}

#[derive(Debug, Clone)]
struct LibraryCacheEntry {
    sort_by: String,
    fetched_at_ms: i64,
    items: Arc<Vec<Value>>,
}

/// Pure-Rust async Audible API client with automatic ADP RSA-SHA256 request signing.
#[derive(Debug, Clone)]
pub struct AudibleClient {
    http: reqwest::Client,
    auth: Arc<RwLock<Authenticator>>,
    resolved_source: String,
    resolved_profile: Option<String>,
    api_base_url: String,
    sidecar_url: String,
    auth_base_url: Option<String>,
    website_base_url: Option<String>,
    #[cfg(feature = "purchasing")]
    purchasing_enabled: bool,
    library_cache: Arc<RwLock<Option<LibraryCacheEntry>>>,
}

impl AudibleClient {
    pub fn from_authenticator(
        auth: Authenticator,
        resolved: Option<&ResolvedAuthConfig>,
    ) -> Result<Self> {
        #[cfg(not(target_arch = "wasm32"))]
        let http = crate::proxy::ProxyConfig::for_account(
            resolved.and_then(|r| r.proxy.as_deref()),
            resolved.and_then(|r| r.no_proxy.as_deref()),
        )
        .apply(
            reqwest::Client::builder()
                // Never forward ADP headers or follow asset redirects to an unchecked host.
                .redirect(reqwest::redirect::Policy::none())
                .connect_timeout(Duration::from_secs(15))
                .timeout(Duration::from_secs(30)),
        )
        .map_err(AudibleError::InvalidInput)?
        .build()?;
        #[cfg(target_arch = "wasm32")]
        let http = reqwest::Client::builder().build()?;
        let api_base_url = auth.locale.api_base_url();
        Ok(Self {
            http,
            auth: Arc::new(RwLock::new(auth)),
            resolved_source: resolved
                .map(|r| r.source.clone())
                .unwrap_or_else(|| "direct".into()),
            resolved_profile: resolved.and_then(|r| r.profile.clone()),
            api_base_url,
            sidecar_url: SIDECAR_URL.to_string(),
            auth_base_url: None,
            website_base_url: None,
            #[cfg(feature = "purchasing")]
            purchasing_enabled: false,
            library_cache: Arc::new(RwLock::new(None)),
        })
    }

    /// Clear all cached library snapshots on this client.
    pub async fn clear_cache(&self) {
        *self.library_cache.write().await = None;
    }

    /// Validate an asset download URL returned by Audible metadata so tampered or injected URLs
    /// cannot trigger SSRF against private/loopback/metadata endpoints or non-HTTPS schemes.
    pub fn validate_asset_download_url(&self, raw_url: &str) -> Result<Url> {
        let parsed = Url::parse(raw_url.trim())?;
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(AudibleError::InvalidInput(
                "Asset download URL must not contain embedded credentials".into(),
            ));
        }

        // Allow exact origin match with configured api_base_url (used by local wiremock test servers).
        if let Ok(base) = Url::parse(&self.api_base_url)
            && base.origin().is_tuple()
            && parsed.origin() == base.origin()
        {
            return Ok(parsed);
        }

        if parsed.scheme() != "https" {
            return Err(AudibleError::InvalidInput(format!(
                "Refusing non-HTTPS asset download URL scheme '{}'",
                parsed.scheme()
            )));
        }

        let host = parsed.host().ok_or_else(|| {
            AudibleError::InvalidInput("Asset download URL is missing a host".into())
        })?;
        match host {
            url::Host::Ipv4(v4) => {
                if is_disallowed_download_ip(std::net::IpAddr::V4(v4)) {
                    return Err(AudibleError::InvalidInput(
                        "Refusing asset download from private, loopback, or reserved IPv4 address"
                            .into(),
                    ));
                }
            }
            url::Host::Ipv6(v6) => {
                if is_disallowed_download_ip(std::net::IpAddr::V6(v6)) {
                    return Err(AudibleError::InvalidInput(
                        "Refusing asset download from private, loopback, or reserved IPv6 address"
                            .into(),
                    ));
                }
            }
            url::Host::Domain(domain) => {
                let d = domain.trim_end_matches('.').to_ascii_lowercase();
                if d.is_empty()
                    || d == "localhost"
                    || d.ends_with(".localhost")
                    || d.ends_with(".local")
                    || d.ends_with(".internal")
                {
                    return Err(AudibleError::InvalidInput(format!(
                        "Refusing asset download from local/internal host '{domain}'"
                    )));
                }
                if let Ok(ip) = d.parse::<std::net::IpAddr>()
                    && is_disallowed_download_ip(ip)
                {
                    return Err(AudibleError::InvalidInput(
                        "Refusing asset download from private or loopback IP host".into(),
                    ));
                }
            }
        }
        Ok(parsed)
    }

    async fn download_asset_to_path(
        &self,
        raw_url: &str,
        output_path: &std::path::Path,
    ) -> Result<(usize, Option<String>)> {
        let validated_url = self.validate_asset_download_url(raw_url)?;
        #[allow(unused_mut)]
        let mut resp = self.http.get(validated_url).send().await?;
        let _ = self.validate_asset_download_url(resp.url().as_str())?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(AudibleError::ApiStatus {
                status: status.as_u16(),
                body,
            });
        }
        if let Some(len) = resp.content_length()
            && len > MAX_ASSET_DOWNLOAD_BYTES
        {
            return Err(AudibleError::InvalidInput(format!(
                "Asset download size ({len} bytes) exceeds maximum allowed ({MAX_ASSET_DOWNLOAD_BYTES} bytes)"
            )));
        }
        let content_type = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(String::from);

        if let Some(parent) = output_path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }

        #[cfg(not(target_arch = "wasm32"))]
        {
            use rand::RngCore;
            use std::io::Write;
            let parent = output_path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| std::path::Path::new("."));
            let stem = output_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("asset");
            let nonce = rand::thread_rng().next_u64();
            let tmp_path = parent.join(format!(".{stem}.{nonce:016x}.tmp"));
            let mut total_bytes: u64 = 0;
            let write_res = async {
                let mut file = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&tmp_path)?;
                while let Some(chunk) = resp.chunk().await? {
                    total_bytes = total_bytes.saturating_add(chunk.len() as u64);
                    if total_bytes > MAX_ASSET_DOWNLOAD_BYTES {
                        return Err(AudibleError::InvalidInput(format!(
                            "Asset download exceeded maximum allowed size ({MAX_ASSET_DOWNLOAD_BYTES} bytes)"
                        )));
                    }
                    file.write_all(&chunk)?;
                }
                file.sync_all()?;
                drop(file);
                std::fs::rename(&tmp_path, output_path)?;
                Ok::<usize, AudibleError>(total_bytes as usize)
            }
            .await;
            if write_res.is_err() {
                let _ = std::fs::remove_file(&tmp_path);
            }
            Ok((write_res?, content_type))
        }

        #[cfg(target_arch = "wasm32")]
        {
            let bytes = resp.bytes().await?;
            if (bytes.len() as u64) > MAX_ASSET_DOWNLOAD_BYTES {
                return Err(AudibleError::InvalidInput(format!(
                    "Asset download exceeded maximum allowed size ({MAX_ASSET_DOWNLOAD_BYTES} bytes)"
                )));
            }
            std::fs::write(output_path, &bytes)?;
            Ok((bytes.len(), content_type))
        }
    }

    /// Explicitly opt in or out of purchasing / credit-redemption / billing API mutations.
    /// Disabled (`false`) by default for safety.
    #[cfg(feature = "purchasing")]
    pub fn with_purchasing_enabled(mut self, enabled: bool) -> Self {
        self.purchasing_enabled = enabled;
        self
    }

    /// Returns whether purchasing / billing API mutations are enabled on this client.
    pub fn purchasing_enabled(&self) -> bool {
        #[cfg(feature = "purchasing")]
        {
            self.purchasing_enabled
        }
        #[cfg(not(feature = "purchasing"))]
        {
            false
        }
    }

    pub fn from_env_or_profile(profile: Option<&str>) -> Result<Self> {
        let (auth, resolved) = load_authenticator(profile, None)?;
        Self::from_authenticator(auth, Some(&resolved))
    }

    pub fn with_base_urls(mut self, api_base_url: String, sidecar_url: String) -> Self {
        self.api_base_url = api_base_url.trim_end_matches('/').to_string();
        self.sidecar_url = sidecar_url;
        self
    }

    pub fn with_extra_base_urls(
        mut self,
        auth_base_url: Option<String>,
        website_base_url: Option<String>,
    ) -> Self {
        self.auth_base_url = auth_base_url.map(|s| s.trim_end_matches('/').to_string());
        self.website_base_url = website_base_url.map(|s| s.trim_end_matches('/').to_string());
        self
    }

    pub async fn authenticator_snapshot(&self) -> Authenticator {
        self.auth.read().await.clone()
    }

    pub fn build_url(&self, path: &str, params: &[(String, String)]) -> Result<Url> {
        let trimmed_ws = path.trim();
        if trimmed_ws.is_empty() {
            return Err(AudibleError::InvalidInput(
                "API path must not be empty".into(),
            ));
        }
        if path.chars().any(|c| c.is_control()) {
            return Err(AudibleError::InvalidInput(
                "API path must not contain control characters".into(),
            ));
        }
        let lower = trimmed_ws.to_ascii_lowercase();
        if trimmed_ws.contains("://")
            || trimmed_ws.starts_with("//")
            || lower.starts_with("http:")
            || lower.starts_with("https:")
            || lower.starts_with("file:")
            || lower.starts_with("ftp:")
            || lower.starts_with("data:")
            || trimmed_ws.contains('@')
            || trimmed_ws.contains('\\')
            || trimmed_ws.contains("..")
            || lower.contains("%2e%2e")
            || trimmed_ws.contains('#')
        {
            return Err(AudibleError::InvalidInput(format!(
                "Invalid API path '{path}': only relative Audible API paths are permitted"
            )));
        }

        let trimmed = trimmed_ws.trim_start_matches('/');
        if trimmed.is_empty() {
            return Err(AudibleError::InvalidInput(
                "API path must not be empty".into(),
            ));
        }
        let versioned = if trimmed.starts_with("1.0/") || trimmed.starts_with("0.0/") {
            trimmed.to_string()
        } else {
            format!("1.0/{trimmed}")
        };
        let base_url = Url::parse(&self.api_base_url)?;
        let mut url = Url::parse(&format!("{}/{versioned}", self.api_base_url))?;
        if url.scheme() != base_url.scheme()
            || url.host_str() != base_url.host_str()
            || url.port_or_known_default() != base_url.port_or_known_default()
        {
            return Err(AudibleError::InvalidInput(format!(
                "Invalid API path '{path}': resolved URL host mismatch"
            )));
        }
        if !params.is_empty() {
            let mut pairs = url.query_pairs_mut();
            for (k, v) in params {
                pairs.append_pair(k, v);
            }
        }
        Ok(url)
    }

    fn build_sidecar_url(&self, params: &[(String, String)]) -> Result<Url> {
        let mut url = Url::parse(&self.sidecar_url)?;
        if !params.is_empty() {
            let mut pairs = url.query_pairs_mut();
            for (k, v) in params {
                pairs.append_pair(k, v);
            }
        }
        Ok(url)
    }

    /// Execute an ADP-signed HTTP request against the Audible API.
    ///
    /// On native targets, idempotent `GET` requests automatically retry transient `429`, `502`, `503`, and `504`
    /// responses (as well as connection/timeout errors on native targets) with fresh ADP
    /// timestamps and bounded exponential backoff.
    #[cfg_attr(target_arch = "wasm32", allow(clippy::never_loop))]
    async fn signed_request_url(
        &self,
        method: Method,
        url: Url,
        body: Option<&Value>,
        extra_headers: &[(&str, &str)],
    ) -> Result<Value> {
        let path_and_query = match url.query() {
            Some(q) => format!("{}?{q}", url.path()),
            None => url.path().to_string(),
        };
        let body_str = match body {
            Some(v) => serde_json::to_string(v)?,
            None => String::new(),
        };

        #[cfg(not(target_arch = "wasm32"))]
        let max_retries = if method == Method::GET {
            MAX_GET_RETRIES
        } else {
            0
        };
        #[cfg(not(target_arch = "wasm32"))]
        let mut attempt = 0u32;
        loop {
            let sig = {
                let auth = self.auth.read().await;
                sign_request(
                    method.as_str(),
                    &path_and_query,
                    &body_str,
                    &auth.data.adp_token,
                    &auth.private_key,
                )?
            };

            let mut req = self
                .http
                .request(method.clone(), url.clone())
                .header("Accept", "application/json")
                .header("Accept-Charset", "utf-8")
                .header("x-adp-token", &sig.x_adp_token)
                .header("x-adp-alg", &sig.x_adp_alg)
                .header("x-adp-signature", &sig.x_adp_signature);

            if !body_str.is_empty() {
                req = req.header("Content-Type", "application/json");
            }
            for (k, v) in extra_headers {
                req = req.header(*k, *v);
            }
            if !body_str.is_empty() {
                req = req.body(body_str.clone());
            }

            let resp = match req.send().await {
                Ok(resp) => resp,
                #[cfg(not(target_arch = "wasm32"))]
                Err(err) if attempt < max_retries && (err.is_timeout() || err.is_connect()) => {
                    let delay_ms = 150u64 * (1u64 << attempt);
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                    attempt += 1;
                    continue;
                }
                Err(err) => return Err(err.into()),
            };

            let status = resp.status();
            #[cfg(not(target_arch = "wasm32"))]
            if attempt < max_retries && matches!(status.as_u16(), 429 | 502 | 503 | 504) {
                let retry_after_ms = resp
                    .headers()
                    .get(reqwest::header::RETRY_AFTER)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.trim().parse::<u64>().ok())
                    .map(|secs| (secs.saturating_mul(1000)).min(2_000));
                let delay_ms = retry_after_ms.unwrap_or(150u64 * (1u64 << attempt));
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                attempt += 1;
                continue;
            }

            let text = resp.text().await?;
            if !status.is_success() {
                return Err(AudibleError::ApiStatus {
                    status: status.as_u16(),
                    body: text,
                });
            }
            if text.trim().is_empty() {
                return Ok(json!({}));
            }
            return Ok(serde_json::from_str(&text).unwrap_or(Value::String(text)));
        }
    }

    /// Execute an ADP-signed HTTP request against the Audible API.
    async fn signed_request(
        &self,
        method: Method,
        path: &str,
        params: &[(String, String)],
        body: Option<&Value>,
        extra_headers: &[(&str, &str)],
    ) -> Result<Value> {
        let url = self.build_url(path, params)?;
        self.signed_request_url(method, url, body, extra_headers)
            .await
    }

    async fn signed_sidecar_request(
        &self,
        method: Method,
        params: &[(String, String)],
        body: Option<&Value>,
        extra_headers: &[(&str, &str)],
    ) -> Result<Value> {
        let url = self.build_sidecar_url(params)?;
        self.signed_request_url(method, url, body, extra_headers)
            .await
    }

    // ------------------------------------------------------------------
    // Library & Books
    // ------------------------------------------------------------------

    async fn fetch_all_library_items(&self, sort_by: &str) -> Result<Arc<Vec<Value>>> {
        let now_ms = Utc::now().timestamp_millis();
        {
            let cache = self.library_cache.read().await;
            if let Some(entry) = cache.as_ref()
                && entry.sort_by == sort_by
                && now_ms.saturating_sub(entry.fetched_at_ms) < LIBRARY_CACHE_TTL_MS
            {
                return Ok(Arc::clone(&entry.items));
            }
        }

        let mut all_items = Vec::new();
        let mut seen_asins = HashSet::new();
        let mut page = 1usize;
        let num_results = 1000usize;

        while page <= MAX_PAGINATION_PAGES {
            let params = vec![
                ("response_groups".into(), LIBRARY_RESPONSE_GROUPS.into()),
                ("num_results".into(), num_results.to_string()),
                ("page".into(), page.to_string()),
                ("sort_by".into(), sort_by.to_string()),
            ];
            let resp = self
                .signed_request(Method::GET, "library", &params, None, &[])
                .await?;
            let items = resp
                .get("items")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            let count = items.len();
            let mut new_in_page = 0usize;
            for item in items {
                if let Some(asin) = item.get("asin").and_then(|v| v.as_str()) {
                    if seen_asins.insert(asin.to_string()) {
                        new_in_page += 1;
                        all_items.push(item);
                    }
                } else {
                    new_in_page += 1;
                    all_items.push(item);
                }
            }
            if count < num_results || new_in_page == 0 {
                break;
            }
            page += 1;
        }

        let arc_items = Arc::new(all_items);
        *self.library_cache.write().await = Some(LibraryCacheEntry {
            sort_by: sort_by.to_owned(),
            fetched_at_ms: Utc::now().timestamp_millis(),
            items: Arc::clone(&arc_items),
        });
        Ok(arc_items)
    }

    pub async fn get_library(&self, q: &LibraryQuery) -> Result<Value> {
        let cached_items = self.fetch_all_library_items(&q.sort_by).await?;
        let mut extra_episodes = Vec::new();

        if q.include_podcasts {
            let podcast_asins: Vec<String> = cached_items
                .iter()
                .filter(|b| {
                    matches!(
                        b.get("content_delivery_type").and_then(|v| v.as_str()),
                        Some("PodcastParent")
                    ) || b.get("content_type").and_then(|v| v.as_str()) == Some("Podcast")
                })
                .filter_map(|b| {
                    b.get("asin")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string())
                })
                .take(25)
                .collect();

            for parent_asin in podcast_asins {
                let params = vec![
                    ("parent_asin".into(), parent_asin),
                    ("response_groups".into(), LIBRARY_RESPONSE_GROUPS.into()),
                    ("num_results".into(), "1000".into()),
                ];
                if let Ok(resp) = self
                    .signed_request(Method::GET, "library", &params, None, &[])
                    .await
                    && let Some(children) = resp.get("items").and_then(|v| v.as_array())
                {
                    extra_episodes.extend(children.iter().cloned());
                }
            }
        }

        let total_library = cached_items.len() + extra_episodes.len();
        let q_lower = q.query.as_deref().map(str::to_lowercase);
        let a_lower = q.author.as_deref().map(str::to_lowercase);
        let s_lower = q.series.as_deref().map(str::to_lowercase);
        let g_lower = q.genre.as_deref().map(str::to_lowercase);
        let st_lower = q.status.as_deref().map(str::to_ascii_lowercase);

        let filtered: Vec<&Value> = cached_items
            .iter()
            .chain(extra_episodes.iter())
            .filter(|book| {
                if let Some(ql) = &q_lower {
                    let mut haystack = book
                        .get("asin")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned();
                    haystack.push(' ');
                    if let Some(t) = book.get("title").and_then(|v| v.as_str()) {
                        haystack.push_str(t);
                        haystack.push(' ');
                    }
                    if let Some(sub) = book.get("subtitle").and_then(|v| v.as_str()) {
                        haystack.push_str(sub);
                        haystack.push(' ');
                    }
                    for n in extract_names(book.get("authors")) {
                        haystack.push_str(&n);
                        haystack.push(' ');
                    }
                    for n in extract_names(book.get("narrators")) {
                        haystack.push_str(&n);
                        haystack.push(' ');
                    }
                    if let Some(ser) = book.get("series").and_then(|v| v.as_array()) {
                        for s in ser {
                            if let Some(st) = s.get("title").and_then(|v| v.as_str()) {
                                haystack.push_str(st);
                                haystack.push(' ');
                            }
                        }
                    }
                    if !haystack.to_lowercase().contains(ql) {
                        return false;
                    }
                }
                if let Some(al) = &a_lower {
                    let authors = extract_names(book.get("authors"));
                    if !authors.iter().any(|n| n.to_lowercase().contains(al)) {
                        return false;
                    }
                }
                if let Some(sl) = &s_lower {
                    let titles: Vec<String> = book
                        .get("series")
                        .and_then(|v| v.as_array())
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|s| s.get("title").and_then(|v| v.as_str()))
                                .map(str::to_lowercase)
                                .collect()
                        })
                        .unwrap_or_default();
                    if !titles.iter().any(|t| t.contains(sl)) {
                        return false;
                    }
                }
                if let Some(gl) = &g_lower {
                    let genres = extract_genres(book.get("category_ladders"));
                    if !genres.iter().any(|g| g.to_lowercase().contains(gl)) {
                        return false;
                    }
                }
                if let Some(st) = &st_lower {
                    let is_fin = book
                        .get("is_finished")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    let pct = book
                        .get("percent_complete")
                        .and_then(|v| v.as_f64())
                        .unwrap_or(0.0);
                    match st.as_str() {
                        "finished" if !is_fin => return false,
                        "in_progress" if is_fin || pct <= 0.0 => return false,
                        "unstarted" if is_fin || pct > 0.0 => return false,
                        _ => {}
                    }
                }
                true
            })
            .collect();

        let total_matching = filtered.len();
        let limit = if q.limit == 0 { 50 } else { q.limit };
        let page_items: Vec<Value> = filtered
            .into_iter()
            .skip(q.offset)
            .take(limit)
            .map(|b| format_book(b, q.include_description, None))
            .collect();

        Ok(json!({
            "total_matching": total_matching,
            "total_library": total_library,
            "offset": q.offset,
            "limit": limit,
            "returned": page_items.len(),
            "items": page_items,
        }))
    }

    pub async fn get_book_details(
        &self,
        asin: &str,
        include_chapters: bool,
        include_annotations: bool,
    ) -> Result<Value> {
        let asin = validate_path_segment(asin, "asin")?;
        let lib_params = vec![("response_groups".into(), LIBRARY_RESPONSE_GROUPS.into())];
        let (raw, in_library) = match self
            .signed_request(
                Method::GET,
                &format!("library/{asin}"),
                &lib_params,
                None,
                &[],
            )
            .await
        {
            Ok(resp) => (resp.get("item").cloned().unwrap_or(resp), true),
            Err(AudibleError::ApiStatus {
                status: 400 | 404, ..
            }) => {
                let cat_params = vec![("response_groups".into(), CATALOG_RESPONSE_GROUPS.into())];
                let resp = self
                    .signed_request(
                        Method::GET,
                        &format!("catalog/products/{asin}"),
                        &cat_params,
                        None,
                        &[],
                    )
                    .await?;
                (resp.get("product").cloned().unwrap_or(resp), false)
            }
            Err(err) => return Err(err),
        };

        let mut result = format_book(&raw, true, None);
        if let Some(obj) = result.as_object_mut() {
            obj.insert("in_library".into(), Value::Bool(in_library));
            if in_library && include_chapters {
                match self.get_book_chapters(asin).await {
                    Ok(ch) => {
                        obj.insert("chapters".into(), ch);
                    }
                    Err(e) => {
                        obj.insert("chapters_error".into(), Value::String(e.to_string()));
                    }
                }
            }
            if in_library && include_annotations {
                match self.get_book_annotations(asin).await {
                    Ok(ann) => {
                        obj.insert("annotations".into(), ann);
                    }
                    Err(e) => {
                        obj.insert("annotations_error".into(), Value::String(e.to_string()));
                    }
                }
            }
        }
        Ok(result)
    }

    pub async fn get_book_chapters(&self, asin: &str) -> Result<Value> {
        let asin = validate_path_segment(asin, "asin")?;
        let params = vec![
            (
                "response_groups".into(),
                "last_position_heard,content_reference,chapter_info".into(),
            ),
            ("quality".into(), "High".into()),
            ("drm_type".into(), "Adrm".into()),
            ("chapter_titles_type".into(), "Tree".into()),
        ];
        let meta = self
            .signed_request(
                Method::GET,
                &format!("content/{asin}/metadata"),
                &params,
                None,
                &[],
            )
            .await?;

        let cm = meta.get("content_metadata").unwrap_or(&meta);
        let ci = cm.get("chapter_info");
        let last_pos = meta.get("last_position_heard");

        let chapters: Vec<Value> = ci
            .and_then(|c| c.get("chapters"))
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .map(|ch| {
                        let start_ms = ch.get("start_offset_ms").and_then(|v| v.as_i64());
                        let len_ms = ch.get("length_ms").and_then(|v| v.as_i64());
                        json!({
                            "title": ch.get("title"),
                            "start_offset_ms": start_ms,
                            "start_hms": ms_to_hms(start_ms),
                            "length_ms": len_ms,
                            "length_hms": ms_to_hms(len_ms),
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();

        let runtime_ms = ci
            .and_then(|c| c.get("runtime_length_ms"))
            .and_then(|v| v.as_i64());
        let last_pos_val = last_pos.map(|lp| {
            let pos_ms = lp.get("position_ms").and_then(|v| v.as_i64());
            json!({
                "position_ms": pos_ms,
                "position_hms": ms_to_hms(pos_ms),
                "last_updated": lp.get("last_updated"),
                "status": lp.get("status"),
            })
        });

        let acr = cm
            .get("content_reference")
            .and_then(|cr| cr.get("acr"))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());

        Ok(json!({
            "asin": asin,
            "acr": acr,
            "runtime_length_ms": runtime_ms,
            "runtime_hms": ms_to_hms(runtime_ms),
            "brand_intro_duration_ms": ci.and_then(|c| c.get("brandIntroDurationMs")),
            "brand_outro_duration_ms": ci.and_then(|c| c.get("brandOutroDurationMs")),
            "last_position_heard": last_pos_val,
            "chapter_count": chapters.len(),
            "chapters": chapters,
        }))
    }

    pub async fn get_book_annotations(&self, asin: &str) -> Result<Value> {
        let asin = validate_path_segment(asin, "asin")?;
        let params = vec![
            ("type".into(), "AUDI".into()),
            ("key".into(), asin.to_string()),
        ];
        let raw = self
            .signed_sidecar_request(Method::GET, &params, None, &[])
            .await?;

        let payload = raw.get("payload").unwrap_or(&raw);
        let records = payload
            .get("records")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();

        let formatted: Vec<Value> = records
            .iter()
            .map(|rec| {
                let start_pos = rec
                    .get("startPosition")
                    .and_then(|v| v.as_i64().or_else(|| v.as_str()?.parse().ok()));
                let end_pos = rec
                    .get("endPosition")
                    .and_then(|v| v.as_i64().or_else(|| v.as_str()?.parse().ok()));
                let mut m = Map::new();
                if let Some(t) = rec.get("type") {
                    m.insert("type".into(), t.clone());
                }
                if let Some(sp) = start_pos {
                    m.insert("start_position_ms".into(), json!(sp));
                    if let Some(h) = ms_to_hms(Some(sp)) {
                        m.insert("start_hms".into(), json!(h));
                    }
                }
                if let Some(ep) = end_pos {
                    m.insert("end_position_ms".into(), json!(ep));
                    if let Some(h) = ms_to_hms(Some(ep)) {
                        m.insert("end_hms".into(), json!(h));
                    }
                }
                if let Some(txt) = rec.get("text")
                    && !txt.is_null()
                {
                    m.insert("text".into(), txt.clone());
                }
                if let Some(ct) = rec.get("creationTime") {
                    m.insert("creation_time".into(), ct.clone());
                }
                if let Some(mt) = rec.get("lastModificationTime") {
                    m.insert("last_modification_time".into(), mt.clone());
                }
                Value::Object(m)
            })
            .collect();

        let last_pos = payload.get("lastPositionHeard").map(|lp| {
            let pos_ms = lp
                .get("position")
                .and_then(|v| v.as_i64().or_else(|| v.as_str()?.parse().ok()));
            json!({
                "position_ms": pos_ms,
                "position_hms": ms_to_hms(pos_ms),
                "status": lp.get("status"),
            })
        });

        Ok(json!({
            "asin": asin,
            "last_position_heard": last_pos,
            "count": formatted.len(),
            "annotations": formatted,
        }))
    }

    /// Create a bookmark, note, or clip annotation in Audible's FionaCDE Sidecar service.
    ///
    /// Fetches the current Sidecar records, appends the new annotation record, and POSTs
    /// the updated Sidecar payload back to `FionaCDEServiceEngine/sidecar`.
    pub async fn create_book_annotation(
        &self,
        asin: &str,
        position_ms: i64,
        end_position_ms: Option<i64>,
        annotation_type: &str,
        text: Option<&str>,
    ) -> Result<Value> {
        let asin = validate_path_segment(asin, "asin")?;
        if position_ms < 0 {
            return Err(AudibleError::InvalidInput(
                "position_ms cannot be negative".into(),
            ));
        }
        let normalized_type = match annotation_type.trim().to_ascii_lowercase().as_str() {
            "" | "bookmark" | "audible.bookmark" => "audible.bookmark",
            "note" | "audible.note" => "audible.note",
            "clip" | "audible.clip" => "audible.clip",
            other => {
                return Err(AudibleError::InvalidInput(format!(
                    "Unsupported annotation_type '{other}'. Expected 'bookmark', 'note', or 'clip'"
                )));
            }
        };
        if let Some(ep) = end_position_ms
            && ep < position_ms
        {
            return Err(AudibleError::InvalidInput(
                "end_position_ms cannot be less than position_ms".into(),
            ));
        }

        let params = vec![
            ("type".into(), "AUDI".into()),
            ("key".into(), asin.to_string()),
        ];
        let existing = self
            .signed_sidecar_request(Method::GET, &params, None, &[])
            .await
            .unwrap_or_else(|_| json!({"payload": {"records": []}}));

        let mut payload_obj = existing
            .get("payload")
            .and_then(|v| v.as_object())
            .cloned()
            .unwrap_or_default();
        let mut records = payload_obj
            .get("records")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();

        let now = Utc::now().format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string();
        let mut new_rec = Map::new();
        new_rec.insert("type".into(), Value::String(normalized_type.to_string()));
        new_rec.insert(
            "startPosition".into(),
            Value::String(position_ms.to_string()),
        );
        if let Some(ep) = end_position_ms.or_else(|| {
            if normalized_type == "audible.clip" {
                Some(position_ms + 30_000)
            } else {
                None
            }
        }) {
            new_rec.insert("endPosition".into(), Value::String(ep.to_string()));
        }
        if let Some(t) = text.map(str::trim).filter(|s| !s.is_empty()) {
            new_rec.insert("text".into(), Value::String(t.to_string()));
        }
        new_rec.insert("creationTime".into(), Value::String(now.clone()));
        new_rec.insert("lastModificationTime".into(), Value::String(now.clone()));

        let created_val = Value::Object(new_rec);
        records.push(created_val.clone());
        payload_obj.insert("records".into(), Value::Array(records.clone()));

        let body = json!({
            "payload": Value::Object(payload_obj),
        });
        let resp = self
            .signed_sidecar_request(Method::POST, &params, Some(&body), &[])
            .await?;

        Ok(json!({
            "asin": asin,
            "created": {
                "type": normalized_type,
                "start_position_ms": position_ms,
                "start_hms": ms_to_hms(Some(position_ms)),
                "end_position_ms": created_val.get("endPosition").and_then(|v| v.as_str()).and_then(|s| s.parse::<i64>().ok()),
                "text": created_val.get("text"),
                "creation_time": now,
            },
            "total_annotations": records.len(),
            "response": resp,
        }))
    }

    /// Delete one or more annotations at `position_ms` (optionally filtered by `annotation_type`)
    /// from Audible's FionaCDE Sidecar service.
    pub async fn delete_book_annotation(
        &self,
        asin: &str,
        position_ms: i64,
        annotation_type: Option<&str>,
    ) -> Result<Value> {
        let asin = validate_path_segment(asin, "asin")?;
        let filter_type = match annotation_type.map(|s| s.trim().to_ascii_lowercase()) {
            None => None,
            Some(ref s) if s.is_empty() => None,
            Some(ref s) if s == "bookmark" || s == "audible.bookmark" => Some("audible.bookmark"),
            Some(ref s) if s == "note" || s == "audible.note" => Some("audible.note"),
            Some(ref s) if s == "clip" || s == "audible.clip" => Some("audible.clip"),
            Some(other) => {
                return Err(AudibleError::InvalidInput(format!(
                    "Unsupported annotation_type '{other}'. Expected 'bookmark', 'note', or 'clip'"
                )));
            }
        };

        let params = vec![
            ("type".into(), "AUDI".into()),
            ("key".into(), asin.to_string()),
        ];
        let existing = self
            .signed_sidecar_request(Method::GET, &params, None, &[])
            .await?;

        let mut payload_obj = existing
            .get("payload")
            .and_then(|v| v.as_object())
            .cloned()
            .unwrap_or_default();
        let records = payload_obj
            .get("records")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();

        let original_len = records.len();
        let kept: Vec<Value> = records
            .into_iter()
            .filter(|rec| {
                let sp = rec
                    .get("startPosition")
                    .and_then(|v| v.as_i64().or_else(|| v.as_str()?.parse().ok()));
                let rec_type = rec.get("type").and_then(|v| v.as_str());
                let pos_matches = sp == Some(position_ms);
                let type_matches = filter_type.is_none_or(|ft| rec_type == Some(ft));
                !(pos_matches && type_matches)
            })
            .collect();

        let deleted_count = original_len - kept.len();
        if deleted_count == 0 {
            return Err(AudibleError::InvalidInput(format!(
                "No annotation found for ASIN '{asin}' at position_ms {position_ms}"
            )));
        }

        payload_obj.insert("records".into(), Value::Array(kept.clone()));
        let body = json!({
            "payload": Value::Object(payload_obj),
        });
        let resp = self
            .signed_sidecar_request(Method::POST, &params, Some(&body), &[])
            .await?;

        Ok(json!({
            "asin": asin,
            "deleted_count": deleted_count,
            "remaining_annotations": kept.len(),
            "response": resp,
        }))
    }

    pub async fn mark_book_finished(&self, asin: &str, finished: bool) -> Result<Value> {
        let asin = validate_path_segment(asin, "asin")?;
        let now = Utc::now().format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string();
        let body = json!({
            "items": [{
                "asin": asin,
                "is_finished": finished,
                "event_timestamp": now,
            }]
        });
        let resp = self
            .signed_request(Method::POST, "stats/status/finished", &[], Some(&body), &[])
            .await?;
        self.clear_cache().await;
        Ok(json!({
            "asin": asin,
            "is_finished": finished,
            "response": resp,
        }))
    }

    pub async fn update_last_position(
        &self,
        asin: &str,
        position_ms: i64,
        acr: Option<&str>,
    ) -> Result<Value> {
        let asin = validate_path_segment(asin, "asin")?;
        if position_ms < 0 {
            return Err(AudibleError::InvalidInput(
                "position_ms cannot be negative".into(),
            ));
        }
        let resolved_acr = match acr.filter(|s| !s.trim().is_empty()) {
            Some(a) => a.to_string(),
            None => self
                .get_book_chapters(asin)
                .await
                .ok()
                .and_then(|v| v.get("acr").and_then(|a| a.as_str()).map(String::from))
                .unwrap_or_default(),
        };
        let now = Utc::now().format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string();
        let body = json!({
            "acr": resolved_acr,
            "asin": asin,
            "position_ms": position_ms,
            "timestamp": now,
        });
        let resp = self
            .signed_request(
                Method::PUT,
                &format!("lastpositions/{asin}"),
                &[],
                Some(&body),
                &[],
            )
            .await?;
        self.clear_cache().await;
        Ok(json!({
            "asin": asin,
            "acr": resolved_acr,
            "position_ms": position_ms,
            "position_seconds": (position_ms as f64) / 1000.0,
            "position_hms": ms_to_hms(Some(position_ms)),
            "timestamp": now,
            "response": resp,
        }))
    }

    // ------------------------------------------------------------------
    // Whispersync Cross-App Location Sync
    // ------------------------------------------------------------------

    /// Fetch the full Whispersync playback location for a book, combining
    /// `annotations/lastpositions`, `content/{asin}/metadata` (chapters + ACR),
    /// and FionaCDE Sidecar `lastPositionHeard`.
    pub async fn get_whispersync_position(&self, asin: &str) -> Result<Value> {
        let asin = validate_path_segment(asin, "asin")?;
        let asins = vec![asin.to_string()];
        let (last_pos_res, chapters_res, sidecar_res) = tokio::join!(
            self.batch_last_positions(&asins),
            self.get_book_chapters(asin),
            self.get_book_annotations(asin),
        );

        let lp_map = last_pos_res.unwrap_or_default();
        let lp = lp_map.get(asin);
        let lp_ms = lp
            .and_then(|p| p.get("position_ms"))
            .and_then(|v| v.as_i64());

        let chapters_val = chapters_res.ok();
        let acr = chapters_val
            .as_ref()
            .and_then(|c| c.get("acr"))
            .and_then(|v| v.as_str())
            .map(String::from);
        let runtime_ms = chapters_val
            .as_ref()
            .and_then(|c| c.get("runtime_length_ms"))
            .and_then(|v| v.as_i64());
        let chapters = chapters_val
            .as_ref()
            .and_then(|c| c.get("chapters"))
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        let meta_lp = chapters_val
            .as_ref()
            .and_then(|c| c.get("last_position_heard"))
            .filter(|v| !v.is_null())
            .cloned();
        let meta_ms = meta_lp
            .as_ref()
            .and_then(|p| p.get("position_ms"))
            .and_then(|v| v.as_i64());

        let sidecar_lp = sidecar_res
            .ok()
            .and_then(|s| s.get("last_position_heard").cloned())
            .filter(|v| !v.is_null());
        let sidecar_ms = sidecar_lp
            .as_ref()
            .and_then(|p| p.get("position_ms"))
            .and_then(|v| v.as_i64());

        let canonical_ms = lp_ms.or(meta_ms).or(sidecar_ms);
        let last_updated = lp
            .and_then(|p| p.get("last_updated"))
            .or_else(|| meta_lp.as_ref().and_then(|p| p.get("last_updated")))
            .cloned();
        let status = lp
            .and_then(|p| p.get("status"))
            .or_else(|| meta_lp.as_ref().and_then(|p| p.get("status")))
            .or_else(|| sidecar_lp.as_ref().and_then(|p| p.get("status")))
            .cloned();

        let percent_complete = match (canonical_ms, runtime_ms) {
            (Some(pos), Some(rt)) if rt > 0 => {
                Some(((pos as f64 / rt as f64) * 10000.0).round() / 100.0)
            }
            _ => None,
        };
        let current_chapter =
            canonical_ms.and_then(|pos| find_chapter_for_position(&chapters, pos));

        Ok(json!({
            "asin": asin,
            "acr": acr,
            "position_ms": canonical_ms,
            "position_seconds": canonical_ms.map(|m| (m as f64) / 1000.0),
            "position_hms": ms_to_hms(canonical_ms),
            "runtime_ms": runtime_ms,
            "runtime_hms": ms_to_hms(runtime_ms),
            "percent_complete": percent_complete,
            "last_updated": last_updated,
            "status": status,
            "current_chapter": current_chapter,
            "chapter_count": chapters.len(),
            "sources": {
                "lastpositions": lp.cloned(),
                "content_metadata": meta_lp,
                "sidecar": sidecar_lp,
            },
        }))
    }

    /// Synchronize a playback position with Audible Whispersync using flexible
    /// position inputs (`position_ms`, `position_seconds`, `position_hms`, or
    /// `chapter_index` + chapter offset) and strategy (`"push"`, `"furthest"`, `"pull"`).
    pub async fn sync_whispersync_position(&self, req: &WhispersyncSyncRequest) -> Result<Value> {
        let strategy = if req.strategy.trim().is_empty() {
            "push".to_string()
        } else {
            req.strategy.trim().to_ascii_lowercase()
        };

        if strategy == "pull" {
            let mut remote = self.get_whispersync_position(&req.asin).await?;
            if let Some(obj) = remote.as_object_mut() {
                obj.insert("action".into(), json!("pulled"));
            }
            return Ok(remote);
        }

        if strategy != "push" && strategy != "furthest" {
            return Err(AudibleError::InvalidInput(format!(
                "Unsupported sync strategy '{strategy}'. Expected 'push', 'furthest', or 'pull'"
            )));
        }

        // Fetch chapters metadata once if we need chapter lookup or ACR resolution.
        let need_chapters =
            req.chapter_index.is_some() || req.acr.as_deref().unwrap_or("").trim().is_empty();
        let chapters_meta = if need_chapters {
            self.get_book_chapters(&req.asin).await.ok()
        } else {
            None
        };
        let chapters = chapters_meta
            .as_ref()
            .and_then(|c| c.get("chapters"))
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();

        // Resolve target position_ms from the provided input fields.
        let target_ms: i64 = if let Some(ms) = req.position_ms {
            if ms < 0 {
                return Err(AudibleError::InvalidInput(
                    "position_ms cannot be negative".into(),
                ));
            }
            ms
        } else if let Some(secs) = req.position_seconds {
            if !secs.is_finite() || secs < 0.0 {
                return Err(AudibleError::InvalidInput(
                    "position_seconds must be a non-negative finite number".into(),
                ));
            }
            (secs * 1000.0).round() as i64
        } else if let Some(hms) = req.position_hms.as_deref() {
            parse_hms_to_ms(hms)?
        } else if let Some(ch_idx) = req.chapter_index {
            let ch = chapters.get(ch_idx).ok_or_else(|| {
                AudibleError::InvalidInput(format!(
                    "chapter_index {ch_idx} out of range (book has {} chapters)",
                    chapters.len()
                ))
            })?;
            let start_ms = ch
                .get("start_offset_ms")
                .and_then(|v| v.as_i64())
                .unwrap_or(0);
            let offset_ms = if let Some(oms) = req.offset_in_chapter_ms {
                oms.max(0)
            } else if let Some(ohms) = req.offset_in_chapter_hms.as_deref() {
                parse_hms_to_ms(ohms)?
            } else {
                0
            };
            start_ms + offset_ms
        } else {
            return Err(AudibleError::InvalidInput(
                "Provide one of position_ms, position_seconds, position_hms, or chapter_index"
                    .into(),
            ));
        };

        let resolved_acr = req
            .acr
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(String::from)
            .or_else(|| {
                chapters_meta
                    .as_ref()
                    .and_then(|c| c.get("acr"))
                    .and_then(|v| v.as_str())
                    .map(String::from)
            });

        if strategy == "furthest" {
            let remote = self.get_whispersync_position(&req.asin).await?;
            let remote_ms = remote
                .get("position_ms")
                .and_then(|v| v.as_i64())
                .unwrap_or(0);
            if remote_ms >= target_ms {
                return Ok(json!({
                    "asin": req.asin,
                    "action": "pull_recommended",
                    "local_position_ms": target_ms,
                    "local_position_hms": ms_to_hms(Some(target_ms)),
                    "remote_position_ms": remote_ms,
                    "remote_position_hms": ms_to_hms(Some(remote_ms)),
                    "delta_ms": remote_ms - target_ms,
                    "remote": remote,
                }));
            }
            let effective_acr = resolved_acr
                .as_deref()
                .or_else(|| remote.get("acr").and_then(|v| v.as_str()));
            let update_resp = self
                .update_last_position(&req.asin, target_ms, effective_acr)
                .await?;
            let current_chapter = find_chapter_for_position(&chapters, target_ms);
            return Ok(json!({
                "asin": req.asin,
                "action": "pushed",
                "previous_remote_ms": remote_ms,
                "position_ms": target_ms,
                "position_seconds": (target_ms as f64) / 1000.0,
                "position_hms": ms_to_hms(Some(target_ms)),
                "delta_ms": target_ms - remote_ms,
                "acr": update_resp.get("acr"),
                "current_chapter": current_chapter,
                "update_response": update_resp.get("response"),
            }));
        }

        let update_resp = self
            .update_last_position(&req.asin, target_ms, resolved_acr.as_deref())
            .await?;
        let current_chapter = find_chapter_for_position(&chapters, target_ms);
        Ok(json!({
            "asin": req.asin,
            "action": "pushed",
            "position_ms": target_ms,
            "position_seconds": (target_ms as f64) / 1000.0,
            "position_hms": ms_to_hms(Some(target_ms)),
            "acr": update_resp.get("acr"),
            "current_chapter": current_chapter,
            "update_response": update_resp.get("response"),
        }))
    }

    /// Batch-export Whispersync playback locations across the user's library for
    /// syncing with external audiobook apps.
    pub async fn get_all_whispersync_positions(&self, status: &str, limit: usize) -> Result<Value> {
        let items = self.fetch_all_library_items("-PurchaseDate").await?;
        let asins: Vec<String> = items
            .iter()
            .filter_map(|b| b.get("asin").and_then(|v| v.as_str()).map(String::from))
            .collect();

        let positions = if asins.is_empty() {
            HashMap::new()
        } else {
            self.batch_last_positions(&asins).await.unwrap_or_default()
        };

        let st = status.to_ascii_lowercase();
        let mut entries: Vec<(String, Value)> = Vec::new();
        for book in items.iter() {
            let asin = match book.get("asin").and_then(|v| v.as_str()) {
                Some(a) => a,
                None => continue,
            };
            let pos = positions.get(asin);
            let is_fin = book
                .get("is_finished")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let pct = book
                .get("percent_complete")
                .and_then(|v| v.as_f64())
                .unwrap_or(0.0);
            let pos_ms = pos
                .and_then(|p| p.get("position_ms"))
                .and_then(|v| v.as_i64())
                .unwrap_or(0);
            let last_updated = pos
                .and_then(|p| p.get("last_updated"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let sync_status = pos.and_then(|p| p.get("status")).cloned();

            match st.as_str() {
                "in_progress" if is_fin || (pct <= 0.0 && pos_ms <= 0) => continue,
                "finished" if !is_fin => continue,
                "started" | "listened"
                    if !is_fin && pct <= 0.0 && pos_ms <= 0 && last_updated.is_empty() =>
                {
                    continue;
                }
                _ => {}
            }

            let runtime_min = book.get("runtime_length_min").and_then(|v| v.as_i64());
            let runtime_ms = runtime_min.map(|m| m * 60_000);
            let sort_key = if !last_updated.is_empty() {
                last_updated.to_string()
            } else {
                book.get("purchase_date")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string()
            };

            entries.push((
                sort_key,
                json!({
                    "asin": asin,
                    "title": book.get("title"),
                    "authors": extract_names(book.get("authors")),
                    "position_ms": pos_ms,
                    "position_seconds": (pos_ms as f64) / 1000.0,
                    "position_hms": ms_to_hms(Some(pos_ms)),
                    "runtime_ms": runtime_ms,
                    "runtime_hms": ms_to_hms(runtime_ms),
                    "percent_complete": pct,
                    "is_finished": is_fin,
                    "last_updated": if last_updated.is_empty() { Value::Null } else { json!(last_updated) },
                    "status": sync_status,
                }),
            ));
        }

        entries.sort_by(|a, b| b.0.cmp(&a.0));
        let total_matching = entries.len();
        let cap = if limit == 0 { 100 } else { limit };
        let sliced: Vec<Value> = entries.into_iter().take(cap).map(|(_, v)| v).collect();

        Ok(json!({
            "status_filter": status,
            "total_matching": total_matching,
            "returned": sliced.len(),
            "positions": sliced,
        }))
    }

    // ------------------------------------------------------------------
    // Markdown Annotations Export & Non-DRM Asset Downloads
    // ------------------------------------------------------------------

    /// Export a book's bookmarks, notes, and clips as clean Markdown with
    /// chapter context and timestamps.
    pub async fn export_annotations_markdown(&self, asin: &str) -> Result<Value> {
        let (details_res, chapters_res, ann_res) = tokio::join!(
            self.get_book_details(asin, false, false),
            self.get_book_chapters(asin),
            self.get_book_annotations(asin),
        );

        let details = details_res.ok();
        let title = details
            .as_ref()
            .and_then(|d| d.get("title"))
            .and_then(|v| v.as_str())
            .unwrap_or(asin);
        let authors: Vec<String> = details
            .as_ref()
            .and_then(|d| d.get("authors"))
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default();

        let chapters = chapters_res
            .ok()
            .and_then(|c| c.get("chapters").and_then(|v| v.as_array()).cloned())
            .unwrap_or_default();

        let ann = ann_res?;
        let records = ann
            .get("annotations")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();

        let mut md = format!("# {title}\n\n");
        if !authors.is_empty() {
            md.push_str(&format!("- **Author(s):** {}\n", authors.join(", ")));
        }
        md.push_str(&format!("- **ASIN:** `{asin}`\n"));
        if let Some(lp) = ann.get("last_position_heard").filter(|v| !v.is_null())
            && let Some(hms) = lp.get("position_hms").and_then(|v| v.as_str())
        {
            md.push_str(&format!("- **Last Position Heard:** {hms}\n"));
        }
        md.push_str(&format!("- **Annotations:** {}\n\n", records.len()));

        if records.is_empty() {
            md.push_str("_No bookmarks, notes, or clips found for this title._\n");
        } else {
            md.push_str("## Bookmarks & Notes\n\n");
            for rec in &records {
                let kind = rec
                    .get("type")
                    .and_then(|v| v.as_str())
                    .unwrap_or("bookmark");
                let start_ms = rec.get("start_position_ms").and_then(|v| v.as_i64());
                let start_hms = rec
                    .get("start_hms")
                    .and_then(|v| v.as_str())
                    .unwrap_or("00:00");
                let end_hms = rec.get("end_hms").and_then(|v| v.as_str());
                let ch_label = start_ms
                    .and_then(|ms| find_chapter_for_position(&chapters, ms))
                    .and_then(|c| c.get("title").and_then(|t| t.as_str()).map(String::from));

                let range = match end_hms {
                    Some(end) if end != start_hms => format!("{start_hms}–{end}"),
                    _ => start_hms.to_string(),
                };
                match ch_label {
                    Some(ch) => md.push_str(&format!("- **[{range}]** ({kind} · *{ch}*)")),
                    None => md.push_str(&format!("- **[{range}]** ({kind})")),
                }
                if let Some(text) = rec
                    .get("text")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.trim().is_empty())
                {
                    md.push_str(&format!(": {text}"));
                }
                md.push('\n');
            }
        }

        Ok(json!({
            "asin": asin,
            "title": title,
            "annotation_count": records.len(),
            "markdown": md,
        }))
    }

    /// Download a book's unencrypted companion PDF to a local file path.
    pub async fn download_companion_pdf(
        &self,
        asin: &str,
        output_path: &std::path::Path,
    ) -> Result<Value> {
        validate_no_traversal(output_path)?;
        let asin = validate_path_segment(asin, "asin")?;
        let info = self.get_companion_pdf(asin).await?;
        let url = info
            .get("pdf_url")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                info.get("companion_urls")
                    .and_then(|v| v.as_array())
                    .and_then(|arr| arr.first())
                    .and_then(|v| v.as_str())
            })
            .ok_or_else(|| {
                AudibleError::InvalidInput(format!("No companion PDF available for ASIN '{asin}'"))
            })?
            .to_string();

        let (bytes_written, _) = self.download_asset_to_path(&url, output_path).await?;

        Ok(json!({
            "asin": asin,
            "title": info.get("title"),
            "url": url,
            "output_path": output_path.to_string_lossy(),
            "bytes_written": bytes_written,
        }))
    }

    /// Download a book's cover artwork image to a local file path.
    pub async fn download_cover(&self, asin: &str, output_path: &std::path::Path) -> Result<Value> {
        validate_no_traversal(output_path)?;
        let asin = validate_path_segment(asin, "asin")?;
        let details = self.get_book_details(asin, false, false).await?;
        let url = details
            .get("cover_url")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                AudibleError::InvalidInput(format!(
                    "No cover image URL available for ASIN '{asin}'"
                ))
            })?
            .to_string();

        let (bytes_written, content_type) = self.download_asset_to_path(&url, output_path).await?;

        Ok(json!({
            "asin": asin,
            "title": details.get("title"),
            "url": url,
            "content_type": content_type,
            "output_path": output_path.to_string_lossy(),
            "bytes_written": bytes_written,
        }))
    }

    // ------------------------------------------------------------------
    // Listening History, Positions, Stats & Badges
    // ------------------------------------------------------------------

    async fn batch_last_positions(&self, asins: &[String]) -> Result<HashMap<String, Value>> {
        let mut positions = HashMap::new();
        for chunk in asins.chunks(50) {
            let params = vec![("asins".into(), chunk.join(","))];
            let resp = self
                .signed_request(Method::GET, "annotations/lastpositions", &params, None, &[])
                .await?;
            if let Some(entries) = resp
                .get("asin_last_position_heard_annots")
                .and_then(|v| v.as_array())
            {
                for entry in entries {
                    if let (Some(asin), Some(pos)) = (
                        entry.get("asin").and_then(|v| v.as_str()),
                        entry.get("last_position_heard"),
                    ) {
                        positions.insert(asin.to_string(), pos.clone());
                    }
                }
            }
        }
        Ok(positions)
    }

    pub async fn get_last_positions(&self, asins: &[String]) -> Result<Value> {
        let raw = self.batch_last_positions(asins).await?;
        let mut formatted = Map::new();
        for (asin, pos) in raw {
            let pos_ms = pos.get("position_ms").and_then(|v| v.as_i64());
            formatted.insert(
                asin,
                json!({
                    "position_ms": pos_ms,
                    "position_hms": ms_to_hms(pos_ms),
                    "last_updated": pos.get("last_updated"),
                    "status": pos.get("status"),
                }),
            );
        }
        Ok(json!({
            "count": formatted.len(),
            "positions": Value::Object(formatted),
        }))
    }

    pub async fn get_listening_history(&self, status: &str, limit: usize) -> Result<Value> {
        let items = self.fetch_all_library_items("-PurchaseDate").await?;
        let asins: Vec<String> = items
            .iter()
            .filter_map(|b| {
                b.get("asin")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
            })
            .collect();

        let positions = if asins.is_empty() {
            HashMap::new()
        } else {
            self.batch_last_positions(&asins).await.unwrap_or_default()
        };

        let st = status.to_ascii_lowercase();
        let mut enriched: Vec<(String, Value)> = Vec::new();

        for book in items.iter() {
            let asin = book.get("asin").and_then(|v| v.as_str());
            let pos = asin.and_then(|a| positions.get(a));
            let is_fin = book
                .get("is_finished")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let pct = book
                .get("percent_complete")
                .and_then(|v| v.as_f64())
                .unwrap_or(0.0);
            let pos_ms = pos
                .and_then(|p| p.get("position_ms"))
                .and_then(|v| v.as_i64())
                .unwrap_or(0);
            let last_updated = pos
                .and_then(|p| p.get("last_updated"))
                .and_then(|v| v.as_str())
                .unwrap_or("");

            match st.as_str() {
                "in_progress" if is_fin || (pct <= 0.0 && pos_ms <= 0) => continue,
                "finished" if !is_fin => continue,
                "listened" if !is_fin && pct <= 0.0 && pos_ms <= 0 && last_updated.is_empty() => {
                    continue;
                }
                _ => {}
            }

            let sort_key = if !last_updated.is_empty() {
                last_updated.to_string()
            } else {
                book.get("purchase_date")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string()
            };
            enriched.push((sort_key, format_book(book, false, pos)));
        }

        enriched.sort_by(|a, b| b.0.cmp(&a.0));
        let total_matching = enriched.len();
        let lim = if limit == 0 { 30 } else { limit };
        let sliced: Vec<Value> = enriched.into_iter().take(lim).map(|(_, b)| b).collect();

        Ok(json!({
            "status_filter": status,
            "total_matching": total_matching,
            "returned": sliced.len(),
            "items": sliced,
        }))
    }

    pub async fn get_listening_stats(
        &self,
        daily_interval_duration: usize,
        monthly_interval_duration: usize,
        start_date: Option<&str>,
    ) -> Result<Value> {
        let mut params = vec![
            (
                "daily_listening_interval_duration".into(),
                daily_interval_duration.to_string(),
            ),
            (
                "monthly_listening_interval_duration".into(),
                monthly_interval_duration.to_string(),
            ),
            (
                "response_groups".into(),
                "total_listening_stats,daily_listening_stats,monthly_listening_stats".into(),
            ),
            ("store".into(), "Audible".into()),
        ];
        if let Some(sd) = start_date {
            params.push(("daily_listening_interval_start_date".into(), sd.to_string()));
            params.push((
                "monthly_listening_interval_start_date".into(),
                sd.to_string(),
            ));
        }
        self.signed_request(Method::GET, "stats/aggregates", &params, None, &[])
            .await
    }

    pub async fn get_badges(&self) -> Result<Value> {
        let params = vec![("store".into(), "Audible".into())];
        let (meta_res, prog_res) = tokio::join!(
            self.signed_request(Method::GET, "badges/metadata", &params, None, &[]),
            self.signed_request(Method::GET, "badges/progress", &params, None, &[]),
        );
        Ok(json!({
            "metadata": match meta_res {
                Ok(v) => v,
                Err(e) => json!({"error": e.to_string()}),
            },
            "progress": match prog_res {
                Ok(v) => v,
                Err(e) => json!({"error": e.to_string()}),
            },
        }))
    }

    // ------------------------------------------------------------------
    // Catalog & Discovery
    // ------------------------------------------------------------------

    pub async fn search_catalog(&self, q: &CatalogQuery) -> Result<Value> {
        let num_results = q.num_results.clamp(1, 50);
        let mut params = vec![
            ("num_results".into(), num_results.to_string()),
            ("page".into(), q.page.to_string()),
            ("products_sort_by".into(), q.sort_by.clone()),
            ("response_groups".into(), CATALOG_RESPONSE_GROUPS.into()),
        ];
        if let Some(v) = &q.keywords {
            params.push(("keywords".into(), v.clone()));
        }
        if let Some(v) = &q.title {
            params.push(("title".into(), v.clone()));
        }
        if let Some(v) = &q.author {
            params.push(("author".into(), v.clone()));
        }
        if let Some(v) = &q.narrator {
            params.push(("narrator".into(), v.clone()));
        }
        if let Some(v) = &q.category_id {
            params.push(("category_id".into(), v.clone()));
        }

        let resp = self
            .signed_request(Method::GET, "catalog/products", &params, None, &[])
            .await?;
        let products = resp
            .get("products")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        let total = resp
            .get("total_results")
            .and_then(|v| v.as_u64())
            .unwrap_or(products.len() as u64);
        let items: Vec<Value> = products
            .iter()
            .map(|p| format_book(p, false, None))
            .collect();

        Ok(json!({
            "total_results": total,
            "page": q.page,
            "returned": items.len(),
            "items": items,
        }))
    }

    pub async fn get_similar_books(&self, asin: &str, num_results: usize) -> Result<Value> {
        let asin = validate_path_segment(asin, "asin")?;
        let params = vec![
            ("num_results".into(), num_results.clamp(1, 50).to_string()),
            ("response_groups".into(), CATALOG_RESPONSE_GROUPS.into()),
        ];
        let resp = self
            .signed_request(
                Method::GET,
                &format!("catalog/products/{asin}/sims"),
                &params,
                None,
                &[],
            )
            .await?;
        let products = resp
            .get("similar_products")
            .or_else(|| resp.get("products"))
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        let items: Vec<Value> = products
            .iter()
            .map(|p| format_book(p, false, None))
            .collect();
        Ok(json!({
            "asin": asin,
            "returned": items.len(),
            "items": items,
        }))
    }

    pub async fn get_recommendations(&self, num_results: usize) -> Result<Value> {
        let params = vec![
            ("num_results".into(), num_results.clamp(1, 50).to_string()),
            ("response_groups".into(), CATALOG_RESPONSE_GROUPS.into()),
        ];
        let resp = self
            .signed_request(Method::GET, "recommendations", &params, None, &[])
            .await?;
        let products = resp
            .get("products")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        let items: Vec<Value> = products
            .iter()
            .map(|p| format_book(p, false, None))
            .collect();
        Ok(json!({
            "returned": items.len(),
            "items": items,
        }))
    }

    pub async fn get_product_reviews(
        &self,
        asin: &str,
        limit: usize,
        sort_by: &str,
    ) -> Result<Value> {
        let asin = validate_path_segment(asin, "asin")?;
        let params = vec![
            ("limit".into(), limit.clamp(1, 50).to_string()),
            ("sort_by".into(), sort_by.to_string()),
        ];
        let resp = self
            .signed_request(
                Method::GET,
                &format!("catalog/products/{asin}/reviews"),
                &params,
                None,
                &[],
            )
            .await?;
        let reviews: Vec<Value> = resp
            .get("reviews")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .map(|rev| {
                        json!({
                            "id": rev.get("id"),
                            "author": rev.get("author_name"),
                            "title": rev.get("title"),
                            "body": rev.get("body"),
                            "ratings": rev.get("ratings"),
                            "submission_date": rev.get("submission_date"),
                            "helpful_votes": rev.pointer("/review_content_scores/num_helpful_votes"),
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        Ok(json!({
            "asin": asin,
            "count": reviews.len(),
            "reviews": reviews,
        }))
    }

    pub async fn get_categories(&self) -> Result<Value> {
        self.signed_request(Method::GET, "catalog/categories", &[], None, &[])
            .await
    }

    // ------------------------------------------------------------------
    // Wishlist
    // ------------------------------------------------------------------

    pub async fn get_wishlist(&self) -> Result<Value> {
        let mut all_products = Vec::new();
        let mut seen_asins = HashSet::new();
        let mut page = 0usize;
        let num_results = 50usize;
        while page < MAX_PAGINATION_PAGES {
            let params = vec![
                ("response_groups".into(), WISHLIST_RESPONSE_GROUPS.into()),
                ("num_results".into(), num_results.to_string()),
                ("page".into(), page.to_string()),
            ];
            let resp = self
                .signed_request(Method::GET, "wishlist", &params, None, &[])
                .await?;
            let products = resp
                .get("products")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            let count = products.len();
            let mut new_in_page = 0usize;
            for p in products {
                if let Some(asin) = p.get("asin").and_then(|v| v.as_str()) {
                    if seen_asins.insert(asin.to_string()) {
                        new_in_page += 1;
                        all_products.push(p);
                    }
                } else {
                    new_in_page += 1;
                    all_products.push(p);
                }
            }
            if count < num_results || new_in_page == 0 {
                break;
            }
            page += 1;
        }
        let items: Vec<Value> = all_products
            .iter()
            .map(|p| format_book(p, false, None))
            .collect();
        Ok(json!({
            "total": items.len(),
            "items": items,
        }))
    }

    pub async fn add_to_wishlist(&self, asin: &str) -> Result<Value> {
        let asin = validate_path_segment(asin, "asin")?;
        let body = json!({"asin": asin});
        let resp = self
            .signed_request(Method::POST, "wishlist", &[], Some(&body), &[])
            .await?;
        Ok(json!({"asin": asin, "added": true, "response": resp}))
    }

    pub async fn remove_from_wishlist(&self, asin: &str) -> Result<Value> {
        let asin = validate_path_segment(asin, "asin")?;
        let resp = self
            .signed_request(Method::DELETE, &format!("wishlist/{asin}"), &[], None, &[])
            .await?;
        Ok(json!({"asin": asin, "removed": true, "response": resp}))
    }

    // ------------------------------------------------------------------
    // Collections (Shelves)
    // ------------------------------------------------------------------

    pub async fn list_collections(&self) -> Result<Value> {
        self.signed_request(Method::GET, "collections", &[], None, &[])
            .await
    }

    pub async fn get_collection_items(&self, collection_id: &str) -> Result<Value> {
        let collection_id = validate_path_segment(collection_id, "collection_id")?;
        self.signed_request(
            Method::GET,
            &format!("collections/{collection_id}/items"),
            &[],
            None,
            &[],
        )
        .await
    }

    pub async fn create_collection(&self, name: &str, description: &str) -> Result<Value> {
        let trimmed_name = name.trim();
        if trimmed_name.is_empty() {
            return Err(AudibleError::InvalidInput(
                "Collection name cannot be empty".into(),
            ));
        }
        let body = json!({
            "name": trimmed_name,
            "description": description,
        });
        self.signed_request(Method::POST, "collections", &[], Some(&body), &[])
            .await
    }

    pub async fn add_to_collection(&self, collection_id: &str, asins: &[String]) -> Result<Value> {
        let collection_id = validate_path_segment(collection_id, "collection_id")?;
        if asins.is_empty() {
            return Err(AudibleError::InvalidInput(
                "At least one ASIN is required".into(),
            ));
        }
        let validated: Vec<&str> = asins
            .iter()
            .map(|a| validate_path_segment(a, "asin"))
            .collect::<Result<Vec<_>>>()?;
        let body = json!({"asins": validated});
        self.signed_request(
            Method::POST,
            &format!("collections/{collection_id}/items"),
            &[],
            Some(&body),
            &[],
        )
        .await
    }

    pub async fn remove_from_collection(
        &self,
        collection_id: &str,
        asins: &[String],
    ) -> Result<Value> {
        let collection_id = validate_path_segment(collection_id, "collection_id")?;
        if asins.is_empty() {
            return Err(AudibleError::InvalidInput(
                "At least one ASIN is required".into(),
            ));
        }
        let validated: Vec<&str> = asins
            .iter()
            .map(|a| validate_path_segment(a, "asin"))
            .collect::<Result<Vec<_>>>()?;
        let params = vec![("asins".into(), validated.join(","))];
        self.signed_request(
            Method::DELETE,
            &format!("collections/{collection_id}/items"),
            &params,
            None,
            &[],
        )
        .await
    }

    // ------------------------------------------------------------------
    // Library / Plus / Content / DRM
    // ------------------------------------------------------------------

    /// Add an audiobook or Plus/AYCL title to the user's Audible library.
    pub async fn add_to_library(&self, asin: &str, is_aycl: bool) -> Result<Value> {
        let asin = validate_path_segment(asin, "asin")?;
        let method = match is_aycl {
            true => Method::PUT,
            #[cfg(feature = "purchasing")]
            false if self.purchasing_enabled => Method::POST,
            false => {
                return Err(AudibleError::InvalidInput(
                    "Paid library additions are disabled".into(),
                ));
            }
        };
        let body = json!({ "asin": asin });
        let resp = self
            .signed_request(method, "library/item", &[], Some(&body), &[])
            .await?;
        self.clear_cache().await;
        Ok(json!({
            "asin": asin,
            "is_aycl": is_aycl,
            "added": true,
            "response": resp,
        }))
    }

    /// Remove a Plus/AYCL or removable title from the user's Audible library.
    pub async fn remove_from_library(&self, asin: &str) -> Result<Value> {
        let asin = validate_path_segment(asin, "asin")?;
        let resp = self
            .signed_request(Method::DELETE, &format!("library/{asin}"), &[], None, &[])
            .await?;
        self.clear_cache().await;
        Ok(json!({
            "asin": asin,
            "removed": true,
            "response": resp,
        }))
    }

    /// List episodes for a podcast series by parent ASIN (checks library first, falls back to catalog).
    pub async fn get_podcast_episodes(&self, parent_asin: &str, limit: usize) -> Result<Value> {
        let parent_asin = validate_path_segment(parent_asin, "parent_asin")?;
        let num_results = limit.clamp(1, 1000);
        let lib_params = vec![
            ("parent_asin".into(), parent_asin.to_string()),
            ("num_results".into(), num_results.to_string()),
            ("response_groups".into(), LIBRARY_RESPONSE_GROUPS.into()),
        ];
        let lib_items = match self
            .signed_request(Method::GET, "library", &lib_params, None, &[])
            .await
        {
            Ok(resp) => resp
                .get("items")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default(),
            Err(AudibleError::ApiStatus {
                status: 400 | 404, ..
            }) => Vec::new(),
            Err(err) => return Err(err),
        };

        let (source, raw_items) = if !lib_items.is_empty() {
            ("library", lib_items)
        } else {
            let cat_params = vec![
                ("parent_asin".into(), parent_asin.to_string()),
                ("num_results".into(), num_results.min(50).to_string()),
                ("response_groups".into(), CATALOG_RESPONSE_GROUPS.into()),
            ];
            let resp = self
                .signed_request(Method::GET, "catalog/products", &cat_params, None, &[])
                .await?;
            let items = resp
                .get("products")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            ("catalog", items)
        };

        let formatted: Vec<Value> = raw_items
            .iter()
            .map(|item| format_book(item, false, None))
            .collect();
        Ok(json!({
            "parent_asin": parent_asin,
            "source": source,
            "returned": formatted.len(),
            "episodes": formatted,
        }))
    }

    /// Retrieve companion PDF / supplementary material URLs for an Audible book.
    pub async fn get_companion_pdf(&self, asin: &str) -> Result<Value> {
        let asin = validate_path_segment(asin, "asin")?;
        let params = vec![(
            "response_groups".into(),
            "media,product_attrs,product_desc,relationships,pdf_url".into(),
        )];
        let resp = self
            .signed_request(Method::GET, &format!("library/{asin}"), &params, None, &[])
            .await?;
        let item = resp.get("item").unwrap_or(&resp);
        let pdf_url = item.get("pdf_url").and_then(|v| v.as_str());
        let mut companion_urls: Vec<String> = Vec::new();
        if let Some(u) = pdf_url
            && !u.is_empty()
        {
            companion_urls.push(u.to_string());
        }
        if let Some(rels) = item.get("relationships").and_then(|v| v.as_array()) {
            for rel in rels {
                if let Some(u) = rel.get("url").and_then(|v| v.as_str())
                    && !u.is_empty()
                    && !companion_urls.iter().any(|existing| existing == u)
                {
                    companion_urls.push(u.to_string());
                }
            }
        }
        Ok(json!({
            "asin": asin,
            "title": item.get("title"),
            "has_pdf": !companion_urls.is_empty(),
            "pdf_url": pdf_url,
            "companion_urls": companion_urls,
        }))
    }

    /// Request only the authorized offline asset. Never return the license or voucher.
    pub async fn download_book(
        &self,
        asin: &str,
        quality: &str,
        output: Option<&std::path::Path>,
    ) -> Result<Value> {
        #[cfg(target_arch = "wasm32")]
        if output.is_some() {
            return Err(AudibleError::InvalidInput(
                "Omit output_path on the hosted MCP to receive a private download link".into(),
            ));
        }
        let license = self
            .get_content_license(asin, quality, "Adrm", false)
            .await?;
        let content = &license["license"]["content_license"];
        if content["status_code"] != "Granted" {
            return Err(AudibleError::Auth(
                "Audible did not grant this profile a download license for this book".into(),
            ));
        }
        let raw = content
            .pointer("/content_metadata/content_url/offline_url")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                AudibleError::InvalidInput("Audible did not provide an offline download URL".into())
            })?;
        let url = self.validate_asset_download_url(raw)?;
        let mut result =
            json!({"asin":license["asin"],"quality":license["quality"],"protected":true});
        #[cfg(not(target_arch = "wasm32"))]
        if let Some(path) = output {
            let size = self.save_book(url, path, None).await?;
            result["bytes_written"] = json!(size);
            result["output_path"] = json!(path);
            return Ok(result);
        }
        result["download_url"] = json!(url.as_str());
        Ok(result)
    }

    /// Download an owned audiobook, decrypt it, and convert it with ffmpeg.
    ///
    /// ADRM/AAXC payloads are decrypted with the account-scoped key and IV from
    /// the decrypted download license voucher. Legacy MPEG/AAX payloads use the
    /// account activation bytes. The temporary encrypted download is removed
    /// automatically; no key material is returned.
    #[cfg(not(target_arch = "wasm32"))]
    pub async fn download_audiobook(
        &self,
        asin: &str,
        quality: &str,
        format: Option<&str>,
        bitrate: Option<&str>,
        drm_type: Option<&str>,
        output: &std::path::Path,
    ) -> Result<Value> {
        let asin = validate_path_segment(asin, "asin")?;
        let raw_output = output.as_os_str().to_string_lossy();
        if raw_output.is_empty() || raw_output.ends_with('/') || raw_output.ends_with('\\') {
            return Err(AudibleError::InvalidInput(
                "output_path must be a file path, not a directory".into(),
            ));
        }
        let format = match format {
            Some(raw) => {
                let parsed = AudioFormat::parse(raw)?;
                if let Some(ext) = output.extension() {
                    let ext = ext.to_string_lossy();
                    if !ext.eq_ignore_ascii_case(parsed.as_str()) {
                        return Err(AudibleError::InvalidInput(format!(
                            "format '{}' does not match output_path extension '.{ext}'",
                            parsed.as_str()
                        )));
                    }
                }
                parsed
            }
            None => AudioFormat::from_output_path(output).ok_or_else(|| {
                AudibleError::InvalidInput(
                    "Could not infer output format from output_path extension; pass format (mp3, m4b, m4a, flac, wav, ogg, opus) or use a supported extension"
                        .into(),
                )
            })?,
        };
        let bitrate = validate_bitrate(format, bitrate)?;
        if output.file_name().is_none() {
            return Err(AudibleError::InvalidInput(
                "output_path must include a file name".into(),
            ));
        }
        if path_entry_exists(output)? {
            return Err(AudibleError::InvalidInput(
                "Output file already exists".into(),
            ));
        }

        let parent = output
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(std::path::Path::new("."));
        std::fs::create_dir_all(parent)?;
        let temp_parent = std::fs::canonicalize(parent)?;
        let temp_dir = tempfile::Builder::new()
            .prefix(".audible-mcp-")
            .tempdir_in(temp_parent)?;

        let requested = drm_type.unwrap_or("auto").trim().to_ascii_lowercase();
        let requested = match requested.as_str() {
            "" | "auto" => "auto",
            "adrm" | "aaxc" => "Adrm",
            "mpeg" | "aax" => "Mpeg",
            other => {
                return Err(AudibleError::InvalidInput(format!(
                    "Unsupported drm_type '{other}'. Expected 'auto', 'Adrm', or 'Mpeg'"
                )));
            }
        };
        let temp_path = temp_dir.path();
        match requested {
            "Adrm" => {
                self.try_download_audiobook_drm(
                    asin,
                    quality,
                    format,
                    bitrate.as_deref(),
                    "Adrm",
                    output,
                    temp_path,
                )
                .await
            }
            "Mpeg" => {
                self.try_download_audiobook_drm(
                    asin,
                    quality,
                    format,
                    bitrate.as_deref(),
                    "Mpeg",
                    output,
                    temp_path,
                )
                .await
            }
            "auto" => match self
                .try_download_audiobook_drm(
                    asin,
                    quality,
                    format,
                    bitrate.as_deref(),
                    "Adrm",
                    output,
                    temp_path,
                )
                .await
            {
                Ok(result) => Ok(result),
                Err(adrm_err) => match self
                    .try_download_audiobook_drm(
                        asin,
                        quality,
                        format,
                        bitrate.as_deref(),
                        "Mpeg",
                        output,
                        temp_path,
                    )
                    .await
                {
                    Ok(result) => Ok(result),
                    Err(_) => Err(adrm_err),
                },
            },
            _ => unreachable!(),
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[allow(clippy::too_many_arguments)]
    async fn try_download_audiobook_drm(
        &self,
        asin: &str,
        quality: &str,
        format: AudioFormat,
        bitrate: Option<&str>,
        drm: &str,
        output: &std::path::Path,
        temp_path: &std::path::Path,
    ) -> Result<Value> {
        let (license, decrypt_key) = self.acquire_audiobook_license(asin, quality, drm).await?;
        let raw_url = license
            .pointer("/license/content_license/content_metadata/content_url/offline_url")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                AudibleError::InvalidInput("Audible did not provide an offline download URL".into())
            })?;
        let url = self.validate_asset_download_url(raw_url)?;
        let expected_size = license
            .pointer(
                "/license/content_license/content_metadata/content_reference/content_size_in_bytes",
            )
            .and_then(Value::as_u64);

        let input_name = if drm == "Adrm" {
            "input.aaxc"
        } else {
            "input.aax"
        };
        let input_path = temp_path.join(input_name);
        self.save_book(url, &input_path, expected_size).await?;

        let temp_output = temp_path.join(format!("output.{}", format.extension()));
        let args = ffmpeg_args(&input_path, &temp_output, &decrypt_key, format, bitrate)?;
        let ffmpeg = ffmpeg_program();
        match run_ffmpeg(&ffmpeg, &args).await {
            Ok(()) => {}
            Err(AudibleError::Tool(message))
                if format == AudioFormat::Ogg
                    && message.contains("Unknown encoder")
                    && message.contains("libvorbis") =>
            {
                let fallback = ffmpeg_args_with_native_vorbis(
                    &input_path,
                    &temp_output,
                    &decrypt_key,
                    format,
                    bitrate,
                )?;
                run_ffmpeg(&ffmpeg, &fallback).await?;
            }
            Err(err) => return Err(err),
        }
        run_ffmpeg(&ffmpeg, &validate_output_args(&temp_output)).await?;

        let meta = std::fs::metadata(&temp_output)?;
        if !meta.is_file() || meta.len() == 0 {
            return Err(AudibleError::Tool("ffmpeg produced no output".into()));
        }
        match std::fs::hard_link(&temp_output, output) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                return Err(AudibleError::InvalidInput(
                    "Output file already exists".into(),
                ));
            }
            Err(err) => return Err(AudibleError::Io(err)),
        }

        Ok(json!({
            "asin": asin,
            "quality": license["quality"],
            "drm_type": drm,
            "format": format.as_str(),
            "bitrate": bitrate,
            "output_path": output,
            "bytes_written": meta.len(),
        }))
    }

    #[cfg(target_arch = "wasm32")]
    pub async fn download_audiobook(
        &self,
        _asin: &str,
        _quality: &str,
        _format: Option<&str>,
        _bitrate: Option<&str>,
        _drm_type: Option<&str>,
        _output: &std::path::Path,
    ) -> Result<Value> {
        Err(AudibleError::InvalidInput(
            "Audiobook download and conversion requires native audible-mcp with ffmpeg".into(),
        ))
    }

    #[cfg(not(target_arch = "wasm32"))]
    async fn acquire_audiobook_license(
        &self,
        asin: &str,
        quality: &str,
        drm: &str,
    ) -> Result<(Value, DecryptKey)> {
        match drm {
            "Adrm" => {
                let license = self
                    .get_content_license(asin, quality, "Adrm", true)
                    .await?;
                let granted = license
                    .pointer("/license/content_license/status_code")
                    .and_then(Value::as_str)
                    == Some("Granted");
                if !granted {
                    return Err(AudibleError::Auth(
                        "Audible did not grant this profile a download license for this book"
                            .into(),
                    ));
                }
                let decrypt_key = match adrm_key_from_license(&license) {
                    Ok(Some(key)) => key,
                    Ok(None) => {
                        let detail = license
                            .get("voucher_decrypt_error")
                            .and_then(Value::as_str)
                            .unwrap_or("Audible did not return a usable ADRM voucher");
                        return Err(AudibleError::Auth(format!(
                            "Could not decrypt ADRM audio voucher: {detail}"
                        )));
                    }
                    Err(err) => return Err(err),
                };
                Ok((license, decrypt_key))
            }
            "Mpeg" => {
                let license = self
                    .get_content_license(asin, quality, "Mpeg", false)
                    .await?;
                let granted = license
                    .pointer("/license/content_license/status_code")
                    .and_then(Value::as_str)
                    == Some("Granted");
                if !granted {
                    return Err(AudibleError::Auth(
                        "Audible did not grant this profile a download license for this book"
                            .into(),
                    ));
                }
                let activation = self.get_activation_bytes(false, false).await?;
                let bytes = activation
                    .get("activation_bytes")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        AudibleError::Auth("Activation bytes were not returned".into())
                    })?;
                Ok((license, DecryptKey::activation_bytes(bytes)?))
            }
            _ => unreachable!("validated by download_audiobook"),
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    async fn save_book(
        &self,
        url: Url,
        path: &std::path::Path,
        minimum_bytes: Option<u64>,
    ) -> Result<u64> {
        use std::io::Write;
        const MAX_BYTES: u64 = 8 * 1024 * 1024 * 1024;
        if path.try_exists()? {
            return Err(AudibleError::InvalidInput(
                "Download destination already exists".into(),
            ));
        }
        let mut response = self
            .http
            .get(url)
            .header(
                reqwest::header::USER_AGENT,
                "Audible/671 CFNetwork/1240.0.4 Darwin/20.6.0",
            )
            .timeout(Duration::from_secs(7200))
            .send()
            .await
            .map_err(reqwest::Error::without_url)?;
        if response.status() != reqwest::StatusCode::OK {
            return Err(AudibleError::ApiStatus {
                status: response.status().as_u16(),
                body: "Audible audio download failed".into(),
            });
        }
        let length = response.content_length();
        if length.is_some_and(|n| n == 0 || n > MAX_BYTES)
            || response
                .headers()
                .get(reqwest::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.starts_with("text/") || v.contains("json") || v.contains("xml"))
        {
            return Err(AudibleError::InvalidInput(
                "Unexpected audiobook response type or size".into(),
            ));
        }
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(std::path::Path::new("."));
        std::fs::create_dir_all(parent)?;
        let mut file = tempfile::NamedTempFile::new_in(parent)?;
        let mut total = 0u64;
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(reqwest::Error::without_url)?
        {
            total += chunk.len() as u64;
            if total > MAX_BYTES {
                return Err(AudibleError::InvalidInput("Audiobook exceeds 8 GiB".into()));
            }
            file.write_all(&chunk)?;
        }
        if total == 0
            || length.is_some_and(|n| n != total)
            || minimum_bytes.is_some_and(|minimum| total < minimum)
        {
            return Err(AudibleError::InvalidInput(
                "Incomplete audiobook download".into(),
            ));
        }
        file.as_file().sync_all()?;
        file.persist_noclobber(path).map_err(|e| e.error)?;
        Ok(total)
    }

    /// Request a content download/playback license (`POST /1.0/content/{asin}/licenserequest`).
    /// When `decrypt_voucher` is true and an ADRM `license_response` is returned, automatically
    /// decrypts the AES-128-CBC voucher using the registered device & customer credentials.
    pub async fn get_content_license(
        &self,
        asin: &str,
        quality: &str,
        drm_type: &str,
        decrypt_voucher: bool,
    ) -> Result<Value> {
        let asin = validate_path_segment(asin, "asin")?;
        let normalized_drm = match drm_type.to_ascii_lowercase().as_str() {
            "adrm" | "aaxc" => "Adrm",
            "mpeg" | "aax" => "Mpeg",
            other => {
                return Err(AudibleError::InvalidInput(format!(
                    "Unsupported drm_type '{other}'. Expected 'Adrm' or 'Mpeg'"
                )));
            }
        };
        let normalized_quality = match quality.to_ascii_lowercase().as_str() {
            "high" => "High",
            "normal" | "low" => "Normal",
            other => {
                return Err(AudibleError::InvalidInput(format!(
                    "Unsupported quality '{other}'. Expected 'High' or 'Normal'"
                )));
            }
        };

        let body = json!({
            "drm_type": normalized_drm,
            "consumption_type": "Download",
            "quality": normalized_quality,
            "response_groups": "last_position_heard,pdf_url,content_reference,chapter_info",
            "supported_drm_types": ["Mpeg", "Adrm"],
            "spatial": false,
        });

        let resp = self
            .signed_request(
                Method::POST,
                &format!("content/{asin}/licenserequest"),
                &[],
                Some(&body),
                &[],
            )
            .await?;

        let mut out = json!({
            "asin": asin,
            "drm_type": normalized_drm,
            "quality": normalized_quality,
            "license": resp,
        });

        if decrypt_voucher
            && normalized_drm == "Adrm"
            && let Some(voucher_b64) = resp
                .pointer("/content_license/license_response")
                .and_then(|v| v.as_str())
        {
            let auth = self.auth.read().await;
            let device_type = auth
                .data
                .device_info
                .as_ref()
                .and_then(|d| d.get("device_type"))
                .and_then(|v| v.as_str());
            let device_serial = auth
                .data
                .device_info
                .as_ref()
                .and_then(|d| d.get("device_serial_number"))
                .and_then(|v| v.as_str());
            let customer_id = auth
                .data
                .customer_info
                .as_ref()
                .and_then(|c| c.get("user_id"))
                .and_then(|v| v.as_str());

            match (device_type, device_serial, customer_id) {
                (Some(dt), Some(ds), Some(cid)) => {
                    match decrypt_adrm_voucher(voucher_b64, dt, ds, cid, asin) {
                        Ok(voucher) => {
                            out["decrypted_voucher"] = voucher;
                        }
                        Err(e) => {
                            out["voucher_decrypt_error"] = Value::String(e.to_string());
                        }
                    }
                }
                _ => {
                    out["voucher_decrypt_error"] = Value::String(
                        "Missing device_info (device_type, device_serial_number) or customer_info (user_id) in auth data".into(),
                    );
                }
            }
        }

        Ok(out)
    }

    /// Retrieve the 8-character hex activation bytes for decrypting legacy `.aax` audiobooks.
    /// Returns cached bytes unless `force_refresh` is true.
    pub async fn get_activation_bytes(&self, force_refresh: bool, persist: bool) -> Result<Value> {
        if !force_refresh {
            let auth = self.auth.read().await;
            if let Some(cached) = &auth.data.activation_bytes
                && !cached.is_empty()
            {
                return Ok(json!({
                    "activation_bytes": cached,
                    "cached": true,
                    "persisted": false,
                }));
            }
        }

        let (url, adp_token, private_key, cookie_header) = {
            let auth = self.auth.read().await;
            let base = self
                .website_base_url
                .clone()
                .unwrap_or_else(|| format!("https://www.audible.{}", auth.locale.domain));
            let url_str = format!(
                "{base}/license/token?action=register&player_manuf=Audible,iPhone&player_model=iPhone"
            );
            let url = Url::parse(&url_str)?;
            let cookies = auth
                .data
                .website_cookies
                .as_ref()
                .filter(|m| !m.is_empty())
                .map(|m| {
                    m.iter()
                        .map(|(k, v)| format!("{k}={v}"))
                        .collect::<Vec<_>>()
                        .join("; ")
                });
            (
                url,
                auth.data.adp_token.clone(),
                auth.private_key.clone(),
                cookies,
            )
        };

        let path_and_query = match url.query() {
            Some(q) => format!("{}?{q}", url.path()),
            None => url.path().to_string(),
        };
        let sig = sign_request("GET", &path_and_query, "", &adp_token, &private_key)?;

        let mut req = self
            .http
            .get(url)
            .header("x-adp-token", &sig.x_adp_token)
            .header("x-adp-alg", &sig.x_adp_alg)
            .header("x-adp-signature", &sig.x_adp_signature);
        if let Some(cookie) = cookie_header {
            req = req.header("Cookie", cookie);
        }

        let resp = req.send().await?;
        let status = resp.status();
        let bytes = resp.bytes().await?;
        if !status.is_success() {
            return Err(AudibleError::ApiStatus {
                status: status.as_u16(),
                body: String::from_utf8_lossy(&bytes).into_owned(),
            });
        }

        let activation_bytes = extract_activation_bytes(&bytes)?;
        let persisted = {
            let mut auth = self.auth.write().await;
            auth.data.activation_bytes = Some(activation_bytes.clone());
            if persist {
                let env_pwd = std::env::var("AUDIBLE_AUTH_PASSWORD")
                    .ok()
                    .filter(|s| !s.is_empty());
                auth.persist_if_possible(env_pwd.as_deref())
                    .unwrap_or(false)
            } else {
                false
            }
        };

        Ok(json!({
            "activation_bytes": activation_bytes,
            "cached": false,
            "persisted": persisted,
        }))
    }

    // ------------------------------------------------------------------
    // Additional Catalog & Discovery
    // ------------------------------------------------------------------

    /// Fetch detailed catalog metadata for a single product ASIN (including relationships & series).
    pub async fn get_catalog_product(&self, asin: &str) -> Result<Value> {
        let asin = validate_path_segment(asin, "asin")?;
        let params = vec![("response_groups".into(), CATALOG_RESPONSE_GROUPS.into())];
        let resp = self
            .signed_request(
                Method::GET,
                &format!("catalog/products/{asin}"),
                &params,
                None,
                &[],
            )
            .await?;
        let product = resp.get("product").unwrap_or(&resp);
        Ok(format_book(product, true, None))
    }

    /// Fetch a series product and all its child books sorted by sequence number.
    pub async fn get_series_books(&self, series_asin: &str, limit: usize) -> Result<Value> {
        let series_asin = validate_path_segment(series_asin, "series_asin")?;
        let params = vec![("response_groups".into(), CATALOG_RESPONSE_GROUPS.into())];
        let resp = self
            .signed_request(
                Method::GET,
                &format!("catalog/products/{series_asin}"),
                &params,
                None,
                &[],
            )
            .await?;
        let series_product = resp.get("product").unwrap_or(&resp);
        let series_title = series_product
            .get("title")
            .and_then(|v| v.as_str())
            .map(String::from);

        let mut child_entries: Vec<(String, Option<String>)> = Vec::new();
        if let Some(rels) = series_product
            .get("relationships")
            .and_then(|v| v.as_array())
        {
            for rel in rels {
                let rel_type = rel
                    .get("relationship_type")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let rel_to = rel
                    .get("relationship_to_product")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if (rel_type == "series" || rel_to == "child")
                    && let Some(asin) = rel.get("asin").and_then(|v| v.as_str())
                {
                    let seq = rel
                        .get("sequence")
                        .and_then(|v| v.as_str())
                        .or_else(|| rel.get("sort").and_then(|v| v.as_str()))
                        .map(String::from);
                    child_entries.push((asin.to_string(), seq));
                }
            }
        }

        let mut books: Vec<Value> = Vec::new();
        let cap = limit.clamp(1, 50);
        if !child_entries.is_empty() {
            let asins: Vec<String> = child_entries
                .iter()
                .take(cap)
                .map(|(a, _)| a.clone())
                .collect();
            let batch_params = vec![
                ("asins".into(), asins.join(",")),
                ("response_groups".into(), CATALOG_RESPONSE_GROUPS.into()),
            ];
            let batch_resp = self
                .signed_request(Method::GET, "catalog/products", &batch_params, None, &[])
                .await?;
            let products = batch_resp
                .get("products")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            let seq_map: HashMap<String, Option<String>> = child_entries.into_iter().collect();
            for p in &products {
                let mut formatted = format_book(p, false, None);
                if let Some(asin) = p.get("asin").and_then(|v| v.as_str())
                    && let Some(Some(seq)) = seq_map.get(asin)
                    && let Some(obj) = formatted.as_object_mut()
                {
                    obj.insert("series_sequence".into(), Value::String(seq.clone()));
                }
                books.push(formatted);
            }
        } else {
            let fallback_params = vec![
                ("parent_asin".into(), series_asin.to_string()),
                ("num_results".into(), cap.to_string()),
                ("response_groups".into(), CATALOG_RESPONSE_GROUPS.into()),
            ];
            if let Ok(fallback_resp) = self
                .signed_request(Method::GET, "catalog/products", &fallback_params, None, &[])
                .await
                && let Some(products) = fallback_resp.get("products").and_then(|v| v.as_array())
            {
                books = products
                    .iter()
                    .map(|p| format_book(p, false, None))
                    .collect();
            }
        }

        books.sort_by(|a, b| {
            let parse_seq = |v: &Value| -> f64 {
                v.get("series_sequence")
                    .and_then(|s| s.as_str())
                    .and_then(|s| s.parse::<f64>().ok())
                    .or_else(|| {
                        v.pointer("/series/0/sequence")
                            .and_then(|s| s.as_str())
                            .and_then(|s| s.parse::<f64>().ok())
                    })
                    .unwrap_or(f64::MAX)
            };
            parse_seq(a)
                .partial_cmp(&parse_seq(b))
                .unwrap_or(std::cmp::Ordering::Equal)
        });

        Ok(json!({
            "series_asin": series_asin,
            "series_title": series_title,
            "returned": books.len(),
            "books": books,
        }))
    }

    /// Browse Audible bestsellers (optionally filtered by category ID).
    pub async fn get_bestsellers(
        &self,
        category_id: Option<&str>,
        num_results: usize,
        page: usize,
    ) -> Result<Value> {
        self.search_catalog(&CatalogQuery {
            category_id: category_id.map(String::from),
            sort_by: "BestSellers".into(),
            num_results,
            page,
            ..Default::default()
        })
        .await
    }

    /// Browse Audible new releases (optionally filtered by category ID).
    pub async fn get_new_releases(
        &self,
        category_id: Option<&str>,
        num_results: usize,
        page: usize,
    ) -> Result<Value> {
        self.search_catalog(&CatalogQuery {
            category_id: category_id.map(String::from),
            sort_by: "PubDate".into(),
            num_results,
            page,
            ..Default::default()
        })
        .await
    }

    // ------------------------------------------------------------------
    // Collection Update / Delete
    // ------------------------------------------------------------------

    pub async fn update_collection(
        &self,
        collection_id: &str,
        name: Option<&str>,
        description: Option<&str>,
    ) -> Result<Value> {
        let collection_id = validate_path_segment(collection_id, "collection_id")?;
        let mut body = Map::new();
        if let Some(n) = name {
            body.insert("name".into(), Value::String(n.to_string()));
        }
        if let Some(d) = description {
            body.insert("description".into(), Value::String(d.to_string()));
        }
        if body.is_empty() {
            return Err(AudibleError::InvalidInput(
                "At least one of 'name' or 'description' must be provided to update a collection"
                    .into(),
            ));
        }
        self.signed_request(
            Method::PUT,
            &format!("collections/{collection_id}"),
            &[],
            Some(&Value::Object(body)),
            &[],
        )
        .await
    }

    pub async fn delete_collection(&self, collection_id: &str) -> Result<Value> {
        let collection_id = validate_path_segment(collection_id, "collection_id")?;
        let resp = self
            .signed_request(
                Method::DELETE,
                &format!("collections/{collection_id}"),
                &[],
                None,
                &[],
            )
            .await?;
        Ok(json!({
            "collection_id": collection_id,
            "deleted": true,
            "response": resp,
        }))
    }

    // ------------------------------------------------------------------
    // Cross-Library Annotation Search & Series Listening Progress
    // ------------------------------------------------------------------

    /// Search bookmarks, notes, and clips across multiple books in the user's library
    /// (or an explicit list of ASINs) via FionaCDE Sidecar.
    pub async fn search_annotations(
        &self,
        query: Option<&str>,
        asins: Option<&[String]>,
        status: &str,
        annotation_type: Option<&str>,
        limit: usize,
    ) -> Result<Value> {
        let filter_type = match annotation_type.map(|s| s.trim().to_ascii_lowercase()) {
            None => None,
            Some(ref s) if s.is_empty() => None,
            Some(ref s) if s == "bookmark" || s == "audible.bookmark" => {
                Some("audible.bookmark".to_string())
            }
            Some(ref s) if s == "note" || s == "audible.note" => Some("audible.note".to_string()),
            Some(ref s) if s == "clip" || s == "audible.clip" => Some("audible.clip".to_string()),
            Some(other) => {
                return Err(AudibleError::InvalidInput(format!(
                    "Unsupported annotation_type '{other}'. Expected 'bookmark', 'note', or 'clip'"
                )));
            }
        };

        let q_lower = query
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_lowercase);

        // Build candidate book list: (asin, title, authors)
        let mut target_books: Vec<(String, Option<String>, Vec<String>)> = Vec::new();
        if let Some(explicit_asins) = asins.filter(|a| !a.is_empty()) {
            let lib_map: HashMap<String, (Option<String>, Vec<String>)> = self
                .fetch_all_library_items("-PurchaseDate")
                .await
                .map(|items| {
                    items
                        .iter()
                        .filter_map(|b| {
                            let asin = b.get("asin").and_then(|v| v.as_str())?.to_string();
                            let title = b.get("title").and_then(|v| v.as_str()).map(String::from);
                            let authors = extract_names(b.get("authors"));
                            Some((asin, (title, authors)))
                        })
                        .collect()
                })
                .unwrap_or_default();

            let mut seen = HashSet::new();
            for raw_asin in explicit_asins.iter().take(50) {
                let valid = validate_path_segment(raw_asin, "asin")?;
                if seen.insert(valid.to_string()) {
                    let (title, authors) =
                        lib_map.get(valid).cloned().unwrap_or((None, Vec::new()));
                    target_books.push((valid.to_string(), title, authors));
                }
            }
        } else {
            let items = self.fetch_all_library_items("-PurchaseDate").await?;
            let st = status.trim().to_ascii_lowercase();
            for book in items.iter() {
                let Some(asin) = book.get("asin").and_then(|v| v.as_str()) else {
                    continue;
                };
                if validate_path_segment(asin, "asin").is_err() {
                    continue;
                }
                let is_fin = book
                    .get("is_finished")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let pct = book
                    .get("percent_complete")
                    .and_then(|v| v.as_f64())
                    .unwrap_or(0.0);
                match st.as_str() {
                    "in_progress" if is_fin || pct <= 0.0 => continue,
                    "finished" if !is_fin => continue,
                    "all" => {}
                    _ if !is_fin && pct <= 0.0 => continue,
                    _ => {}
                }
                let title = book.get("title").and_then(|v| v.as_str()).map(String::from);
                let authors = extract_names(book.get("authors"));
                target_books.push((asin.to_string(), title, authors));
                if target_books.len() >= 25 {
                    break;
                }
            }
        }

        let books_scanned = target_books.len();
        let mut all_matches = Vec::new();
        for chunk in target_books.chunks(4) {
            let batch_results: Vec<Result<Value>> = match chunk.len() {
                1 => vec![self.get_book_annotations(&chunk[0].0).await],
                2 => {
                    let (r0, r1) = tokio::join!(
                        self.get_book_annotations(&chunk[0].0),
                        self.get_book_annotations(&chunk[1].0),
                    );
                    vec![r0, r1]
                }
                3 => {
                    let (r0, r1, r2) = tokio::join!(
                        self.get_book_annotations(&chunk[0].0),
                        self.get_book_annotations(&chunk[1].0),
                        self.get_book_annotations(&chunk[2].0),
                    );
                    vec![r0, r1, r2]
                }
                _ => {
                    let (r0, r1, r2, r3) = tokio::join!(
                        self.get_book_annotations(&chunk[0].0),
                        self.get_book_annotations(&chunk[1].0),
                        self.get_book_annotations(&chunk[2].0),
                        self.get_book_annotations(&chunk[3].0),
                    );
                    vec![r0, r1, r2, r3]
                }
            };

            for ((asin, title, authors), res) in chunk.iter().zip(batch_results) {
                let Ok(ann_payload) = res else {
                    continue;
                };
                let Some(annotations) = ann_payload.get("annotations").and_then(|v| v.as_array())
                else {
                    continue;
                };
                for ann in annotations {
                    let ann_type = ann.get("type").and_then(|v| v.as_str()).unwrap_or("");
                    if let Some(ref ft) = filter_type
                        && ann_type != ft
                    {
                        continue;
                    }
                    let text_str = ann.get("text").and_then(|v| v.as_str()).unwrap_or("");
                    if let Some(ref ql) = q_lower {
                        let mut haystack = String::with_capacity(text_str.len() + 64);
                        haystack.push_str(text_str);
                        if let Some(t) = title {
                            haystack.push(' ');
                            haystack.push_str(t);
                        }
                        for a in authors {
                            haystack.push(' ');
                            haystack.push_str(a);
                        }
                        if !haystack.to_lowercase().contains(ql) {
                            continue;
                        }
                    }
                    let mut entry = Map::new();
                    entry.insert("asin".into(), Value::String(asin.clone()));
                    if let Some(t) = title {
                        entry.insert("book_title".into(), Value::String(t.clone()));
                    }
                    if !authors.is_empty() {
                        entry.insert("authors".into(), json!(authors));
                    }
                    if let Some(obj) = ann.as_object() {
                        for (k, v) in obj {
                            entry.insert(k.clone(), v.clone());
                        }
                    }
                    all_matches.push(Value::Object(entry));
                }
            }
        }

        let total_matches = all_matches.len();
        let cap = if limit == 0 { 50 } else { limit.min(500) };
        all_matches.truncate(cap);

        Ok(json!({
            "query": query,
            "status_filter": status,
            "annotation_type": filter_type,
            "books_scanned": books_scanned,
            "total_matches": total_matches,
            "returned": all_matches.len(),
            "matches": all_matches,
        }))
    }

    /// Cross-reference all books in an Audible series against the user's owned library
    /// and Whispersync playback positions to show completion status, missing titles, and
    /// the recommended next book in reading order.
    pub async fn get_series_progress(&self, series_asin: &str, limit: usize) -> Result<Value> {
        let series_asin = validate_path_segment(series_asin, "series_asin")?;
        let (series_res, library_res) = tokio::join!(
            self.get_series_books(series_asin, limit),
            self.fetch_all_library_items("-PurchaseDate"),
        );
        let series_val = series_res?;
        let library_items = library_res?;

        let lib_by_asin: HashMap<String, &Value> = library_items
            .iter()
            .filter_map(|item| {
                let asin = item.get("asin").and_then(|v| v.as_str())?.to_string();
                Some((asin, item))
            })
            .collect();

        let series_books = series_val
            .get("books")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();

        let owned_series_asins: Vec<String> = series_books
            .iter()
            .filter_map(|b| b.get("asin").and_then(|v| v.as_str()))
            .filter(|asin| lib_by_asin.contains_key(*asin))
            .map(String::from)
            .collect();

        let positions = if owned_series_asins.is_empty() {
            HashMap::new()
        } else {
            self.batch_last_positions(&owned_series_asins)
                .await
                .unwrap_or_default()
        };

        let mut owned_count = 0usize;
        let mut finished_count = 0usize;
        let mut in_progress_count = 0usize;
        let mut unstarted_owned_count = 0usize;
        let mut missing_count = 0usize;
        let mut next_up: Option<Value> = None;
        let mut enriched_books = Vec::with_capacity(series_books.len());

        for mut book in series_books {
            let asin = book
                .get("asin")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let (in_library, is_finished, pct, status_label) =
                if let Some(lib_item) = lib_by_asin.get(&asin) {
                    owned_count += 1;
                    let is_fin = lib_item
                        .get("is_finished")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    let pct = lib_item
                        .get("percent_complete")
                        .and_then(|v| v.as_f64())
                        .unwrap_or(0.0);
                    let pos_ms = positions
                        .get(&asin)
                        .and_then(|p| p.get("position_ms"))
                        .and_then(|v| v.as_i64())
                        .unwrap_or(0);
                    if is_fin {
                        finished_count += 1;
                        (true, true, 100.0_f64.max(pct), "finished")
                    } else if pct > 0.0 || pos_ms > 0 {
                        in_progress_count += 1;
                        (true, false, pct, "in_progress")
                    } else {
                        unstarted_owned_count += 1;
                        (true, false, 0.0, "unstarted")
                    }
                } else {
                    missing_count += 1;
                    (false, false, 0.0, "not_owned")
                };

            if let Some(obj) = book.as_object_mut() {
                obj.insert("in_library".into(), Value::Bool(in_library));
                obj.insert("is_finished".into(), Value::Bool(is_finished));
                obj.insert("percent_complete".into(), json!(pct));
                obj.insert("progress_status".into(), Value::String(status_label.into()));
                if let Some(lp) = positions.get(&asin)
                    && let Some(pos_ms) = lp.get("position_ms").and_then(|v| v.as_i64())
                {
                    obj.insert(
                        "last_position".into(),
                        json!({
                            "position_ms": pos_ms,
                            "position_hms": ms_to_hms(Some(pos_ms)),
                            "last_updated": lp.get("last_updated"),
                            "status": lp.get("status"),
                        }),
                    );
                }
            }

            if !is_finished && next_up.is_none() {
                next_up = Some(json!({
                    "asin": asin,
                    "title": book.get("title"),
                    "series_sequence": book.get("series_sequence"),
                    "in_library": in_library,
                    "progress_status": status_label,
                    "percent_complete": pct,
                }));
            }

            enriched_books.push(book);
        }

        let total_in_series = enriched_books.len();
        let series_completion_percent = if total_in_series > 0 {
            (((finished_count as f64) / (total_in_series as f64)) * 1000.0).round() / 10.0
        } else {
            0.0
        };

        Ok(json!({
            "series_asin": series_asin,
            "series_title": series_val.get("series_title"),
            "total_in_series": total_in_series,
            "owned_count": owned_count,
            "finished_count": finished_count,
            "in_progress_count": in_progress_count,
            "unstarted_owned_count": unstarted_owned_count,
            "missing_count": missing_count,
            "series_completion_percent": series_completion_percent,
            "next_up": next_up,
            "books": enriched_books,
        }))
    }

    // ------------------------------------------------------------------
    // Account, Credits, Orders, Membership, Profile & Auth Refresh
    // ------------------------------------------------------------------

    pub async fn get_account_info(&self) -> Result<Value> {
        let params = vec![(
            "response_groups".into(),
            "customer_segment,delphi_status,directed_ids,migration_details,subscription_details_rod"
                .into(),
        )];
        let info = self
            .signed_request(Method::GET, "account/information", &params, None, &[])
            .await?;
        let auth = self.auth.read().await;
        Ok(json!({
            "auth_source": self.resolved_source,
            "profile": self.resolved_profile,
            "locale": auth.locale.country_code,
            "domain": auth.locale.domain,
            "account": info,
        }))
    }

    /// Get available Audible credit balance and subscription credit details.
    pub async fn get_credits(&self) -> Result<Value> {
        let params = vec![(
            "response_groups".into(),
            "subscription_details,subscription_details_rod,plan_details".into(),
        )];
        let (credits_res, account_res) = tokio::join!(
            self.signed_request(Method::GET, "account/credits", &[], None, &[]),
            self.signed_request(Method::GET, "account/information", &params, None, &[]),
        );
        Ok(json!({
            "credits": match credits_res {
                Ok(v) => v,
                Err(e) => json!({ "error": e.to_string() }),
            },
            "subscription_details": match account_res {
                Ok(v) => v,
                Err(e) => json!({ "error": e.to_string() }),
            },
        }))
    }

    /// Get recent Audible customer orders / purchase history.
    pub async fn get_orders(&self, limit: usize) -> Result<Value> {
        let params = vec![("num_results".into(), limit.clamp(1, 100).to_string())];
        self.signed_request(Method::GET, "customer/orders", &params, None, &[])
            .await
    }

    /// Get Audible membership status, plan details, renewal and delphi status.
    pub async fn get_membership_info(&self) -> Result<Value> {
        let params = vec![(
            "response_groups".into(),
            "customer_segment,delphi_status,directed_ids,migration_details,subscription_details,subscription_details_rod,plan_details,membership_status".into(),
        )];
        let info = self
            .signed_request(Method::GET, "account/information", &params, None, &[])
            .await?;
        let auth = self.auth.read().await;
        Ok(json!({
            "locale": auth.locale.country_code,
            "domain": auth.locale.domain,
            "membership": info,
        }))
    }

    /// Fetch the Amazon/Audible OAuth user profile (`GET https://api.amazon.{domain}/user/profile`),
    /// automatically refreshing the OAuth access token if expired.
    pub async fn get_user_profile(&self) -> Result<Value> {
        let (access_token, url) = {
            let mut auth = self.auth.write().await;
            if (auth.is_access_token_expired() || auth.data.access_token.is_none())
                && self.auth_base_url.is_none()
            {
                auth.refresh_access_token(&self.http).await?;
            }
            let token = auth
                .data
                .access_token
                .clone()
                .ok_or_else(|| AudibleError::Auth("No OAuth access_token available".into()))?;
            let base = self
                .auth_base_url
                .clone()
                .unwrap_or_else(|| auth.locale.auth_api_base_url(auth.data.with_username));
            (token, format!("{base}/user/profile"))
        };

        let resp = self
            .http
            .get(&url)
            .header("Authorization", format!("Bearer {access_token}"))
            .header("Accept", "application/json")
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
        Ok(serde_json::from_str(&text)?)
    }

    /// Refresh the OAuth access token using the stored refresh token, optionally persisting to disk.
    pub async fn refresh_auth_tokens(&self, persist: bool) -> Result<Value> {
        let mut auth = self.auth.write().await;
        if let Some(base) = &self.auth_base_url {
            let refresh_token = auth.data.refresh_token.clone().ok_or_else(|| {
                AudibleError::Auth("No refresh_token present in auth data".into())
            })?;
            let url = format!("{base}/auth/token");
            let form = [
                ("app_name", "Audible"),
                ("app_version", crate::auth::APP_VERSION),
                ("source_token", refresh_token.as_str()),
                ("requested_token_type", "access_token"),
                ("source_token_type", "refresh_token"),
            ];
            let resp = self.http.post(&url).form(&form).send().await?;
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
                .ok_or_else(|| {
                    AudibleError::Auth("Missing access_token in refresh response".into())
                })?
                .to_string();
            let expires_in = body["expires_in"]
                .as_i64()
                .or_else(|| body["expires_in"].as_str().and_then(|s| s.parse().ok()))
                .unwrap_or(3600);
            let expires = (Utc::now() + chrono::Duration::seconds(expires_in)).timestamp() as f64;
            auth.data.access_token = Some(access_token);
            auth.data.expires = Some(expires);
        } else {
            auth.refresh_access_token(&self.http).await?;
        }

        let persisted = if persist {
            let env_pwd = std::env::var("AUDIBLE_AUTH_PASSWORD")
                .ok()
                .filter(|s| !s.is_empty());
            auth.persist_if_possible(env_pwd.as_deref())?
        } else {
            false
        };

        Ok(json!({
            "refreshed": true,
            "expires": auth.data.expires,
            "persisted": persisted,
        }))
    }

    pub async fn raw_api_request(
        &self,
        path: &str,
        method: &str,
        params: Option<&HashMap<String, String>>,
        body: Option<&Value>,
    ) -> Result<Value> {
        let validated_path = validate_raw_api_path(path)?;
        let verb = match method.to_ascii_uppercase().as_str() {
            "GET" if body.is_none() => Method::GET,
            #[cfg(feature = "purchasing")]
            "POST" if self.purchasing_enabled => Method::POST,
            #[cfg(feature = "purchasing")]
            "PUT" if self.purchasing_enabled => Method::PUT,
            #[cfg(feature = "purchasing")]
            "DELETE" if self.purchasing_enabled => Method::DELETE,
            _ => {
                return Err(AudibleError::InvalidInput(
                    "Raw API mutations and GET bodies are disabled".into(),
                ));
            }
        };
        let query_pairs: Vec<(String, String)> = params
            .map(|m| m.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
            .unwrap_or_default();
        let mutating = verb != Method::GET;
        let response = self
            .signed_request(verb, validated_path, &query_pairs, body, &[])
            .await?;
        if mutating {
            self.clear_cache().await;
        }
        Ok(response)
    }
}

/// Reject empty paths, null bytes, and parent-directory (`..`) path traversal components.
pub fn validate_no_traversal(path: &std::path::Path) -> Result<()> {
    let raw = path.as_os_str();
    if raw.is_empty() {
        return Err(AudibleError::InvalidInput("Path must not be empty".into()));
    }
    if raw.as_encoded_bytes().contains(&0) {
        return Err(AudibleError::InvalidInput(
            "Path must not contain null bytes".into(),
        ));
    }
    for comp in path.components() {
        if matches!(comp, std::path::Component::ParentDir) {
            return Err(AudibleError::InvalidInput(format!(
                "Path traversal ('..') is not allowed: {}",
                path.display()
            )));
        }
    }
    Ok(())
}
