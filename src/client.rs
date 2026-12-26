use std::collections::{HashMap, HashSet};
use std::time::Duration;

use chrono::Utc;
use reqwest::Method;
use serde_json::{Map, Value, json};
use url::Url;

use crate::auth::{Authenticator, ResolvedAuthConfig, load_authenticator};
use crate::crypto::sign_request;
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

/// Pure-Rust async Audible API client with automatic ADP RSA-SHA256 request signing.
#[derive(Debug, Clone)]
pub struct AudibleClient {
    http: reqwest::Client,
    auth: Authenticator,
    resolved_source: String,
    resolved_profile: Option<String>,
    api_base_url: String,
    sidecar_url: String,
}

impl AudibleClient {
    pub fn from_authenticator(
        auth: Authenticator,
        resolved: Option<&ResolvedAuthConfig>,
    ) -> Result<Self> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .build()?;
        let api_base_url = auth.locale.api_base_url();
        Ok(Self {
            http,
            auth,
            resolved_source: resolved
                .map(|r| r.source.clone())
                .unwrap_or_else(|| "direct".into()),
            resolved_profile: resolved.and_then(|r| r.profile.clone()),
            api_base_url,
            sidecar_url: SIDECAR_URL.to_string(),
        })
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

    pub fn authenticator(&self) -> &Authenticator {
        &self.auth
    }

    fn build_url(&self, path: &str, params: &[(String, String)]) -> Result<Url> {
        let mut url = if path.starts_with("http://") || path.starts_with("https://") {
            Url::parse(path)?
        } else {
            let trimmed = path.trim_start_matches('/');
            let versioned = if trimmed.starts_with("1.0/") || trimmed.starts_with("0.0/") {
                trimmed.to_string()
            } else {
                format!("1.0/{trimmed}")
            };
            Url::parse(&format!("{}/{versioned}", self.api_base_url))?
        };
        if !params.is_empty() {
            let mut pairs = url.query_pairs_mut();
            for (k, v) in params {
                pairs.append_pair(k, v);
            }
        }
        Ok(url)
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
        let path_and_query = match url.query() {
            Some(q) => format!("{}?{q}", url.path()),
            None => url.path().to_string(),
        };
        let body_str = match body {
            Some(v) => serde_json::to_string(v)?,
            None => String::new(),
        };

        let sig = sign_request(
            method.as_str(),
            &path_and_query,
            &body_str,
            &self.auth.data.adp_token,
            &self.auth.private_key,
        )?;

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

        Ok(json!({
            "asin": asin,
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
            .signed_request(Method::GET, &self.sidecar_url, &params, None, &[])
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

    pub async fn update_last_position(&self, asin: &str, position_ms: i64) -> Result<Value> {
        let now = Utc::now().format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string();
        let body = json!({
            "acr": "",
            "asin": asin,
            "position_ms": position_ms,
            "timestamp": now,
        });
        let resp = self
            .signed_request(
                Method::PUT,
                &format!("annotations/lastpositions/{asin}"),
                &[],
                Some(&body),
                &[],
            )
            .await?;
        Ok(json!({
            "asin": asin,
            "position_ms": position_ms,
            "position_hms": ms_to_hms(Some(position_ms)),
            "response": resp,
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
    // Account & Raw Escape Hatch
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
        Ok(json!({
            "auth_source": self.resolved_source,
            "profile": self.resolved_profile,
            "locale": self.auth.locale.country_code,
            "domain": self.auth.locale.domain,
            "account": info,
        }))
    }

    pub async fn raw_api_request(
        &self,
        path: &str,
        method: &str,
        params: Option<&HashMap<String, String>>,
        body: Option<&Value>,
    ) -> Result<Value> {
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
