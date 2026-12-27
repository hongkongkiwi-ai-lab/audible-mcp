use std::collections::{HashMap, HashSet};
use std::sync::Arc;
#[cfg(not(target_arch = "wasm32"))]
use std::time::Duration;

use chrono::Utc;
use reqwest::Method;
use serde_json::{Map, Value, json};
use tokio::sync::RwLock;
use url::Url;

use crate::auth::{Authenticator, ResolvedAuthConfig, load_authenticator};
use crate::crypto::{decrypt_adrm_voucher, extract_activation_bytes, sign_request};
use crate::error::{AudibleError, Result};

pub const LIBRARY_RESPONSE_GROUPS: &str = "contributors,media,price,product_attrs,product_desc,product_extended_attrs,product_plan_details,product_plans,rating,sample,sku,series,reviews,ws4v,origin,relationships,review_attrs,categories,badge_types,category_ladders,claim_code_url,is_downloaded,is_finished,is_returnable,listening_status,order_details,origin_asin,pdf_url,percent_complete,periodicals,provided_review";
pub const CATALOG_RESPONSE_GROUPS: &str = "contributors,media,price,product_attrs,product_desc,product_extended_attrs,product_plan_details,product_plans,rating,sample,sku,series,reviews,ws4v,relationships,categories,category_ladders,product_details";
pub const WISHLIST_RESPONSE_GROUPS: &str = "contributors,media,price,product_attrs,product_desc,product_extended_attrs,product_plan_details,product_plans,rating,sample,sku,series,reviews,review_attrs,categories,category_ladders";
pub const SIDECAR_URL: &str = "https://cde-ta-g7g.amazon.com/FionaCDEServiceEngine/sidecar";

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
    let clean = path
        .trim()
        .split('?')
        .next()
        .unwrap_or("")
        .trim_start_matches('/')
        .to_ascii_lowercase();
    if m == "POST" && clean.ends_with("library/item") {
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
    purchasing_enabled: bool,
}

impl AudibleClient {
    pub fn from_authenticator(
        auth: Authenticator,
        resolved: Option<&ResolvedAuthConfig>,
    ) -> Result<Self> {
        #[cfg(not(target_arch = "wasm32"))]
        let http = crate::proxy::apply_proxy(
            reqwest::Client::builder()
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
            purchasing_enabled: false,
        })
    }

    /// Explicitly opt in or out of purchasing / credit-redemption / billing API mutations.
    /// Disabled (`false`) by default for safety.
    pub fn with_purchasing_enabled(mut self, enabled: bool) -> Self {
        self.purchasing_enabled = enabled;
        self
    }

    /// Returns whether purchasing / billing API mutations are enabled on this client.
    pub fn purchasing_enabled(&self) -> bool {
        self.purchasing_enabled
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
            .request(method, url)
            .header("Accept", "application/json")
            .header("Accept-Charset", "utf-8")
            .header("Content-Type", "application/json")
            .header("x-adp-token", &sig.x_adp_token)
            .header("x-adp-alg", &sig.x_adp_alg)
            .header("x-adp-signature", &sig.x_adp_signature);

        for (k, v) in extra_headers {
            req = req.header(*k, *v);
        }
        if !body_str.is_empty() {
            req = req.body(body_str);
        }

        let resp = req.send().await?;
        let status = resp.status();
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
        Ok(serde_json::from_str(&text).unwrap_or(Value::String(text)))
    }

    /// Execute an ADP-signed HTTP request against the Audible API.
    pub async fn signed_request(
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

    async fn fetch_all_library_items(&self, sort_by: &str) -> Result<Vec<Value>> {
        let mut all_items = Vec::new();
        let mut page = 1usize;
        let num_results = 1000usize;

        loop {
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
            all_items.extend(items);
            if count < num_results {
                break;
            }
            page += 1;
        }
        Ok(all_items)
    }

    pub async fn get_library(&self, q: &LibraryQuery) -> Result<Value> {
        let mut items = self.fetch_all_library_items(&q.sort_by).await?;

        if q.include_podcasts {
            let podcast_asins: Vec<String> = items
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
                    items.extend(children.iter().cloned());
                }
            }
        }

        let total_library = items.len();
        let q_lower = q.query.as_deref().map(|s| s.to_ascii_lowercase());
        let a_lower = q.author.as_deref().map(|s| s.to_ascii_lowercase());
        let s_lower = q.series.as_deref().map(|s| s.to_ascii_lowercase());
        let g_lower = q.genre.as_deref().map(|s| s.to_ascii_lowercase());
        let st_lower = q.status.as_deref().map(|s| s.to_ascii_lowercase());

        let filtered: Vec<&Value> = items
            .iter()
            .filter(|book| {
                if let Some(ql) = &q_lower {
                    let mut haystack = String::new();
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
                    if !haystack.to_ascii_lowercase().contains(ql) {
                        return false;
                    }
                }
                if let Some(al) = &a_lower {
                    let authors = extract_names(book.get("authors"));
                    if !authors.iter().any(|n| n.to_ascii_lowercase().contains(al)) {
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
                                .map(|s| s.to_ascii_lowercase())
                                .collect()
                        })
                        .unwrap_or_default();
                    if !titles.iter().any(|t| t.contains(sl)) {
                        return false;
                    }
                }
                if let Some(gl) = &g_lower {
                    let genres = extract_genres(book.get("category_ladders"));
                    if !genres.iter().any(|g| g.to_ascii_lowercase().contains(gl)) {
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
            Err(_) => {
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
        for book in &items {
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

        let resp = self.http.get(&url).send().await?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(AudibleError::ApiStatus {
                status: status.as_u16(),
                body,
            });
        }
        let bytes = resp.bytes().await?;
        if let Some(parent) = output_path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(output_path, &bytes)?;

        Ok(json!({
            "asin": asin,
            "title": info.get("title"),
            "url": url,
            "output_path": output_path.to_string_lossy(),
            "bytes_written": bytes.len(),
        }))
    }

    /// Download a book's cover artwork image to a local file path.
    pub async fn download_cover(&self, asin: &str, output_path: &std::path::Path) -> Result<Value> {
        validate_no_traversal(output_path)?;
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

        let resp = self.http.get(&url).send().await?;
        let status = resp.status();
        let content_type = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(String::from);
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(AudibleError::ApiStatus {
                status: status.as_u16(),
                body,
            });
        }
        let bytes = resp.bytes().await?;
        if let Some(parent) = output_path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(output_path, &bytes)?;

        Ok(json!({
            "asin": asin,
            "title": details.get("title"),
            "url": url,
            "content_type": content_type,
            "output_path": output_path.to_string_lossy(),
            "bytes_written": bytes.len(),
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

        for book in &items {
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
        let mut page = 0usize;
        let num_results = 50usize;
        loop {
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
            all_products.extend(products);
            if count < num_results {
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
        let body = json!({"asin": asin});
        let resp = self
            .signed_request(Method::POST, "wishlist", &[], Some(&body), &[])
            .await?;
        Ok(json!({"asin": asin, "added": true, "response": resp}))
    }

    pub async fn remove_from_wishlist(&self, asin: &str) -> Result<Value> {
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
        let body = json!({
            "name": name,
            "description": description,
        });
        self.signed_request(Method::POST, "collections", &[], Some(&body), &[])
            .await
    }

    pub async fn add_to_collection(&self, collection_id: &str, asins: &[String]) -> Result<Value> {
        let body = json!({"asins": asins});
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
        let params = vec![("asins".into(), asins.join(","))];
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
        if !is_aycl && !self.purchasing_enabled {
            return Err(AudibleError::InvalidInput(
                "Non-Plus (purchasing/credit) add_to_library is disabled by default. Call `with_purchasing_enabled(true)` on AudibleClient to opt in.".into(),
            ));
        }
        let body = json!({ "asin": asin });
        let method = if is_aycl { Method::PUT } else { Method::POST };
        let resp = self
            .signed_request(method, "library/item", &[], Some(&body), &[])
            .await?;
        Ok(json!({
            "asin": asin,
            "is_aycl": is_aycl,
            "added": true,
            "response": resp,
        }))
    }

    /// Remove a Plus/AYCL or removable title from the user's Audible library.
    pub async fn remove_from_library(&self, asin: &str) -> Result<Value> {
        let resp = self
            .signed_request(Method::DELETE, &format!("library/{asin}"), &[], None, &[])
            .await?;
        Ok(json!({
            "asin": asin,
            "removed": true,
            "response": resp,
        }))
    }

    /// List episodes for a podcast series by parent ASIN (checks library first, falls back to catalog).
    pub async fn get_podcast_episodes(&self, parent_asin: &str, limit: usize) -> Result<Value> {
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
            Err(_) => Vec::new(),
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
        if !self.purchasing_enabled && is_purchasing_api_request(method, path) {
            return Err(AudibleError::InvalidInput(format!(
                "Purchasing/billing API call '{} {}' is disabled by default. Call `with_purchasing_enabled(true)` on AudibleClient to opt in.",
                method.to_ascii_uppercase(),
                path
            )));
        }
        let verb = match method.to_ascii_uppercase().as_str() {
            "GET" => Method::GET,
            "POST" => Method::POST,
            "PUT" => Method::PUT,
            "DELETE" => Method::DELETE,
            other => {
                return Err(AudibleError::InvalidInput(format!(
                    "Unsupported HTTP method '{other}'. Allowed: GET, POST, PUT, DELETE"
                )));
            }
        };
        let query_pairs: Vec<(String, String)> = params
            .map(|m| m.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
            .unwrap_or_default();
        self.signed_request(verb, path, &query_pairs, body, &[])
            .await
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
