use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

#[cfg(not(target_arch = "wasm32"))]
use axum::Router;
#[cfg(not(target_arch = "wasm32"))]
use axum::body::Body;
#[cfg(not(target_arch = "wasm32"))]
use axum::extract::DefaultBodyLimit;
#[cfg(not(target_arch = "wasm32"))]
use axum::http::{Request, StatusCode, header};
#[cfg(not(target_arch = "wasm32"))]
use axum::middleware::{self, Next};
#[cfg(not(target_arch = "wasm32"))]
use axum::response::IntoResponse;
#[cfg(not(target_arch = "wasm32"))]
use axum::routing::get;
use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::handler::server::tool::{ToolCallContext, schema_for_input};
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, GetPromptRequestParams,
    GetPromptResponse, GetPromptResult, Implementation, JsonObject, ListPromptsResult,
    ListResourceTemplatesResult, ListResourcesResult, ListToolsResult, PaginatedRequestParams,
    Prompt, PromptArgument, PromptMessage, ReadResourceRequestParams, ReadResourceResponse,
    ReadResourceResult, Resource, ResourceContents, ResourceTemplate, Role, ServerCapabilities,
    ServerConfig, Tool, ToolAnnotations,
};
use rmcp::service::RequestContext;
#[cfg(not(target_arch = "wasm32"))]
use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
#[cfg(not(target_arch = "wasm32"))]
use rmcp::transport::streamable_http_server::{StreamableHttpServerConfig, StreamableHttpService};
use rmcp::{ErrorData as McpError, RoleServer, ServerHandler, tool, tool_router};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
#[cfg(not(target_arch = "wasm32"))]
use subtle::ConstantTimeEq;
#[cfg(not(target_arch = "wasm32"))]
use tokio_util::sync::CancellationToken;

use crate::auth::list_profiles_info;
use crate::client::{
    AudibleClient, CatalogQuery, LibraryQuery, WhispersyncSyncRequest, parse_hms_to_ms,
    validate_no_traversal, validate_path_segment,
};
use crate::error::AudibleError;
use crate::player::AudioPlayerHandle;

fn to_mcp_err(e: AudibleError) -> McpError {
    match e {
        AudibleError::InvalidInput(msg) | AudibleError::Locale(msg) => {
            McpError::invalid_params(msg, None)
        }
        other => McpError::internal_error(other.to_string(), None),
    }
}

fn catalog_schema() -> Value {
    json!({"type":"object","required":["items"],"properties":{
        "items":{"type":"array","items":{"type":"object"}},
        "next_cursor":{"type":"string"},"total_results":{"type":"integer"},
        "page":{"type":"integer"},"returned":{"type":"integer"}
    }})
}

fn describe_catalog(mut tool: Tool) -> Tool {
    if tool.name == "search_catalog" {
        tool.output_schema = Some(Arc::new(catalog_schema().as_object().unwrap().clone()));
    }
    tool
}

fn project_catalog(
    result: &mut Value,
    compact: bool,
    fields: Option<&[String]>,
    page: usize,
    size: usize,
) {
    if let Some(items) = result["items"].as_array_mut() {
        for item in items {
            if let Some(obj) = item.as_object_mut() {
                obj.retain(|k, _| match fields {
                    Some(keys) => keys.contains(k),
                    None => {
                        !compact
                            || matches!(
                                k.as_str(),
                                "asin" | "title" | "authors" | "runtime_length_min"
                            )
                    }
                });
            }
        }
    }
    if result["total_results"].as_u64().unwrap_or(0) > ((page + 1) * size) as u64 {
        result["next_cursor"] = json!((page + 1).to_string());
    }
}

#[test]
fn compact_catalog_pages() {
    let mut response =
        json!({"items":[{"asin":"1","title":"Book","extra":true}],"total_results":2});
    project_catalog(&mut response, true, None, 0, 1);
    assert_eq!(response["items"], json!([{"asin":"1","title":"Book"}]));
    assert_eq!(response["next_cursor"], "1");
}

fn json_result(val: Value) -> Result<CallToolResult, McpError> {
    let text =
        serde_json::to_string(&val).map_err(|e| McpError::internal_error(e.to_string(), None))?;
    Ok(CallToolResult::success(vec![ContentBlock::text(text)]))
}

// ---------------------------------------------------------------------------
// Tool Parameter Schemas
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct ProfileOnlyParams {
    /// Optional profile name from list_profiles. Omit for the default.
    pub profile: Option<String>,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct BeginLoginParams {
    /// Audible marketplace country code (e.g. "us", "uk", "de", "fr", "ca", "it", "au", "in", "jp", "es", "br"). Defaults to "us".
    pub locale: Option<String>,
    /// Sign in using a legacy Audible username instead of an Amazon account (US/UK/DE only).
    #[serde(default)]
    pub with_username: bool,
    /// Whether to open the OAuth sign-in URL directly in the local browser (true) or only return the link for the user to open (false, default). On remote/WASM hosts, always returns the link.
    #[serde(default)]
    pub launch_browser: bool,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct GetLibraryParams {
    /// Search up to six named profiles instead of profile. Pagination applies separately to each library.
    pub profiles: Option<Vec<String>>,
    /// Bypass the short-lived library cache.
    #[serde(default)]
    pub refresh: bool,
    /// Case-insensitive text search across ASIN, title, subtitle, authors, narrators, and series.
    pub query: Option<String>,
    /// Filter by author name (substring match).
    pub author: Option<String>,
    /// Filter by series title (substring match).
    pub series: Option<String>,
    /// Filter by genre/category name (substring match).
    pub genre: Option<String>,
    /// Filter by progress: 'finished', 'in_progress', or 'unstarted'.
    pub status: Option<String>,
    /// Audible sort key (default '-PurchaseDate', e.g. 'PurchaseDate', 'Author', 'Title', '-Length').
    pub sort_by: Option<String>,
    /// If true, expand podcast series into individual episodes.
    #[serde(default)]
    pub include_podcasts: bool,
    /// If true, include full publisher/merchandising descriptions.
    #[serde(default)]
    pub include_description: bool,
    /// Max books to return (default 50).
    pub limit: Option<usize>,
    /// Pagination offset (default 0).
    #[serde(default)]
    pub offset: usize,
    /// Optional audible profile name.
    pub profile: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct GetBookDetailsParams {
    /// Audible product ASIN.
    pub asin: String,
    /// If true and book is in library, also fetch chapter list and last position.
    #[serde(default)]
    pub include_chapters: bool,
    /// If true and book is in library, also fetch bookmarks, notes, and clips.
    #[serde(default)]
    pub include_annotations: bool,
    /// Optional audible profile name.
    pub profile: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct AsinParams {
    /// Audible product ASIN.
    pub asin: String,
    /// Optional audible profile name.
    pub profile: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct MarkBookFinishedParams {
    /// Audible product ASIN.
    pub asin: String,
    /// Set true to mark finished, false to mark unfinished (default true).
    #[serde(default = "default_true")]
    pub finished: bool,
    /// Optional audible profile name.
    pub profile: Option<String>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct UpdateLastPositionParams {
    /// Audible product ASIN.
    pub asin: String,
    /// Playback position in milliseconds.
    pub position_ms: i64,
    /// Optional Audible Content Reference (ACR). Automatically resolved from content metadata if omitted.
    pub acr: Option<String>,
    /// Optional audible profile name.
    pub profile: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SyncWhispersyncPositionParams {
    /// Audible product ASIN.
    pub asin: String,
    /// Playback position in milliseconds (mutually optional with position_seconds, position_hms, chapter_index).
    pub position_ms: Option<i64>,
    /// Playback position in seconds (float supported).
    pub position_seconds: Option<f64>,
    /// Human-readable playback position (e.g. '1:23:45' or '45:12').
    pub position_hms: Option<String>,
    /// 0-indexed chapter number to sync to (optionally combined with offset_in_chapter_ms or offset_in_chapter_hms).
    pub chapter_index: Option<usize>,
    /// Offset within chapter_index in milliseconds.
    pub offset_in_chapter_ms: Option<i64>,
    /// Offset within chapter_index as 'MM:SS' or 'H:MM:SS'.
    pub offset_in_chapter_hms: Option<String>,
    /// Optional Audible Content Reference (ACR). Auto-resolved from metadata if omitted.
    pub acr: Option<String>,
    /// Sync strategy: 'push' (default, overwrite cloud with given position), 'furthest' (only push if ahead of cloud, otherwise recommend pull), or 'pull' (read cloud position).
    pub strategy: Option<String>,
    /// Optional audible profile name.
    pub profile: Option<String>,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct GetAllWhispersyncPositionsParams {
    /// Filter: 'in_progress' (default), 'started', 'finished', or 'all'.
    pub status: Option<String>,
    /// Max books to return (default 100).
    pub limit: Option<usize>,
    /// Optional audible profile name.
    pub profile: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct DownloadBookParams {
    pub asin: String,
    /// High (default) or Normal.
    pub quality: Option<String>,
    /// Native MCP only. Omit to receive a temporary private download URL.
    pub output_path: Option<String>,
    pub profile: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum LibraryEdit {
    MarkFinished,
    MarkUnfinished,
    AddToWishlist,
    RemoveFromWishlist,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct EditBooksParams {
    pub action: LibraryEdit,
    /// One to twenty distinct book ASINs on the same profile.
    pub asins: Vec<String>,
    pub profile: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct DownloadAudiobookParams {
    /// Audible product ASIN.
    pub asin: String,
    /// Destination file path on disk (native MCP only; existing files are never overwritten).
    pub output_path: String,
    /// Output format: mp3, m4b, m4a, flac, wav, ogg, or opus. Inferred from output_path when omitted; required if output_path has no supported extension.
    pub format: Option<String>,
    /// Lossy audio bitrate such as '128k' or '192k' (defaults: 128k MP3/OGG, 96k OPUS). Omit for m4b/m4a copy and lossless formats.
    pub bitrate: Option<String>,
    /// Audio quality: 'High' or 'Normal' (default 'High').
    pub quality: Option<String>,
    /// DRM type: 'auto' (default, tries AAXC/ADRM then legacy AAX/MPEG), 'Adrm', or 'Mpeg'.
    pub drm_type: Option<String>,
    /// Optional audible profile name.
    pub profile: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct DownloadAssetParams {
    /// Audible product ASIN.
    pub asin: String,
    /// Destination file path on disk to save the downloaded file.
    pub output_path: String,
    /// Optional audible profile name.
    pub profile: Option<String>,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct GetListeningHistoryParams {
    /// Filter: 'listened' (default: started or finished), 'in_progress', 'finished', or 'all'.
    pub status: Option<String>,
    /// Max books to return (default 30).
    pub limit: Option<usize>,
    /// Optional audible profile name.
    pub profile: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct GetLastPositionsParams {
    /// List of Audible ASINs to fetch playback positions for.
    pub asins: Vec<String>,
    /// Optional audible profile name.
    pub profile: Option<String>,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct GetListeningStatsParams {
    /// Number of days for daily breakdown (default 30).
    pub daily_interval_duration: Option<usize>,
    /// Number of months for monthly breakdown (default 12).
    pub monthly_interval_duration: Option<usize>,
    /// Optional ISO date string (e.g. '2026-01-01') for interval start.
    pub start_date: Option<String>,
    /// Optional audible profile name.
    pub profile: Option<String>,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct SearchCatalogParams {
    /// Keep only ASIN, title, authors and runtime.
    #[serde(default)]
    pub compact: bool,
    /// Top-level item keys to retain. Overrides compact.
    pub fields: Option<Vec<String>>,
    /// Page size (1-50). Overrides num_results.
    pub limit: Option<usize>,
    /// Next page returned by the previous search. Overrides page.
    pub cursor: Option<String>,
    /// General search query.
    pub keywords: Option<String>,
    /// Filter by title.
    pub title: Option<String>,
    /// Filter by author name.
    pub author: Option<String>,
    /// Filter by narrator name.
    pub narrator: Option<String>,
    /// Filter by category/browse node ID.
    pub category_id: Option<String>,
    /// Sort order (e.g. 'Relevance', 'BestSellers', 'AvgRating', 'PubDate', 'RuntimeLength').
    pub sort_by: Option<String>,
    /// Results per page (1-50, default 20).
    pub num_results: Option<usize>,
    /// 0-indexed page number (default 0).
    #[serde(default)]
    pub page: usize,
    /// Optional audible profile name.
    pub profile: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct GetSimilarBooksParams {
    /// Audible product ASIN.
    pub asin: String,
    /// Max results (1-50, default 10).
    pub num_results: Option<usize>,
    /// Optional audible profile name.
    pub profile: Option<String>,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct GetRecommendationsParams {
    /// Max results (1-50, default 20).
    pub num_results: Option<usize>,
    /// Optional audible profile name.
    pub profile: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct GetProductReviewsParams {
    /// Audible product ASIN.
    pub asin: String,
    /// Max reviews to return (1-50, default 10).
    pub limit: Option<usize>,
    /// Sort order (default 'MostHelpful').
    pub sort_by: Option<String>,
    /// Optional audible profile name.
    pub profile: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CollectionIdParams {
    /// Audible collection ID.
    pub collection_id: String,
    /// Optional audible profile name.
    pub profile: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CreateCollectionParams {
    /// Collection name.
    pub name: String,
    /// Optional collection description.
    #[serde(default)]
    pub description: String,
    /// Optional audible profile name.
    pub profile: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CollectionItemsMutationParams {
    /// Audible collection ID.
    pub collection_id: String,
    /// List of book ASINs.
    pub asins: Vec<String>,
    /// Optional audible profile name.
    pub profile: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct RawApiRequestParams {
    /// Relative API path (e.g. 'library', '1.0/stats/aggregates', 'catalog/products/B002V5BI6O').
    pub path: String,
    /// Only GET is supported.
    pub method: Option<String>,
    /// Optional query parameters map.
    pub params: Option<HashMap<String, String>>,
    #[schemars(skip)]
    pub body: Option<Value>,
    /// Optional audible profile name.
    pub profile: Option<String>,
}

// Never forward arbitrary operation names, embedded queries or method overrides.
fn validate_mcp_read(p: &RawApiRequestParams) -> Result<(), &'static str> {
    let path = p.path.strip_prefix('/').unwrap_or(&p.path);
    let path = path.strip_prefix("1.0/").unwrap_or(path);
    let allowed_path = matches!(
        path,
        "library"
            | "catalog/products"
            | "stats/aggregates"
            | "wishlist"
            | "collections"
            | "orders"
            | "account/credits"
    ) || ["catalog/products/", "library/"].iter().any(|prefix| {
        path.strip_prefix(prefix)
            .is_some_and(|asin| asin.len() == 10 && asin.bytes().all(|c| c.is_ascii_alphanumeric()))
    });
    let safe_query = p.params.iter().flat_map(|m| m.keys()).all(|key| {
        matches!(
            key.as_str(),
            "page"
                | "num_results"
                | "response_groups"
                | "sort_by"
                | "keywords"
                | "title"
                | "author"
                | "narrator"
                | "asins"
                | "asin"
                | "start_date"
                | "end_date"
                | "limit"
                | "offset"
        )
    });
    if !allowed_path
        || !safe_query
        || p.body.is_some()
        || !p
            .method
            .as_deref()
            .unwrap_or("GET")
            .eq_ignore_ascii_case("GET")
    {
        return Err("Only approved read-only GET endpoints and query fields are available in MCP");
    }
    Ok(())
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct GetPodcastEpisodesParams {
    /// Parent podcast series ASIN.
    pub parent_asin: String,
    /// Max episodes to return (1-1000, default 50).
    pub limit: Option<usize>,
    /// Optional audible profile name.
    pub profile: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct GetContentLicenseParams {
    /// Audible product ASIN.
    pub asin: String,
    /// Audio quality: 'High' or 'Normal' (default 'High').
    pub quality: Option<String>,
    /// DRM type: 'Adrm' (AAXC) or 'Mpeg' (AAX) (default 'Adrm').
    pub drm_type: Option<String>,
    /// If true and DRM is Adrm, automatically decrypt the AES-128-CBC voucher to extract key & IV (default true).
    pub decrypt_voucher: Option<bool>,
    /// Optional audible profile name.
    pub profile: Option<String>,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct GetActivationBytesParams {
    /// If true, fetch fresh activation bytes from Audible instead of returning cached bytes.
    #[serde(default)]
    pub force_refresh: bool,
    /// If true, persist fetched activation bytes back to the auth file on disk.
    #[serde(default)]
    pub persist: bool,
    /// Optional audible profile name.
    pub profile: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct UpdateCollectionParams {
    /// Audible collection ID.
    pub collection_id: String,
    /// New collection name.
    pub name: Option<String>,
    /// New collection description.
    pub description: Option<String>,
    /// Optional audible profile name.
    pub profile: Option<String>,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct GetOrdersParams {
    /// Max orders to return (1-100, default 20).
    pub limit: Option<usize>,
    /// Optional audible profile name.
    pub profile: Option<String>,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct RefreshAuthTokensParams {
    /// If true, persist refreshed OAuth tokens back to the auth file on disk (default true).
    pub persist: Option<bool>,
    /// Optional audible profile name.
    pub profile: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct GetSeriesBooksParams {
    /// Audible series ASIN.
    pub series_asin: String,
    /// Max books to return (1-50, default 50).
    pub limit: Option<usize>,
    /// Optional audible profile name.
    pub profile: Option<String>,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct BrowseChartParams {
    /// Optional category/browse node ID.
    pub category_id: Option<String>,
    /// Results per page (1-50, default 20).
    pub num_results: Option<usize>,
    /// 0-indexed page number (default 0).
    #[serde(default)]
    pub page: usize,
    /// Optional audible profile name.
    pub profile: Option<String>,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct SearchAnnotationsParams {
    /// Optional case-insensitive text query across note/bookmark text, book title, and authors.
    pub query: Option<String>,
    /// Optional explicit list of book ASINs to scan (up to 50). If omitted, scans library books matching `status`.
    pub asins: Option<Vec<String>>,
    /// Library filter when `asins` is omitted: 'started' (default: in_progress + finished), 'in_progress', 'finished', or 'all'.
    pub status: Option<String>,
    /// Optional filter: 'bookmark', 'note', or 'clip'.
    pub annotation_type: Option<String>,
    /// Maximum matching annotations to return (default 50, max 500).
    pub limit: Option<usize>,
    /// Optional audible profile name.
    pub profile: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct GetSeriesProgressParams {
    /// Audible series ASIN.
    pub series_asin: String,
    /// Max books to inspect in the series (1-50, default 50).
    pub limit: Option<usize>,
    /// Optional audible profile name.
    pub profile: Option<String>,
}

// --- Bookmark Write & Local DRM-Free Audio Player Parameter Schemas ---

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CreateBookAnnotationParams {
    /// Audible product ASIN.
    pub asin: String,
    /// Bookmark/note start position in milliseconds (provide either position_ms or position_hms).
    pub position_ms: Option<i64>,
    /// Bookmark/note start position as 'H:MM:SS' or 'MM:SS'.
    pub position_hms: Option<String>,
    /// Optional end position in milliseconds (for clips; defaults to start + 30s for clips).
    pub end_position_ms: Option<i64>,
    /// Annotation type: 'bookmark' (default), 'note', or 'clip'.
    pub annotation_type: Option<String>,
    /// Optional note text.
    pub text: Option<String>,
    /// Optional audible profile name.
    pub profile: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct DeleteBookAnnotationParams {
    /// Audible product ASIN.
    pub asin: String,
    /// Start position in milliseconds of the annotation to delete (provide position_ms or position_hms).
    pub position_ms: Option<i64>,
    /// Start position as 'H:MM:SS' or 'MM:SS'.
    pub position_hms: Option<String>,
    /// Optional filter: 'bookmark', 'note', or 'clip'.
    pub annotation_type: Option<String>,
    /// Optional audible profile name.
    pub profile: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct PlayerPlayParams {
    /// Path to a local DRM-free audio file (.mp3, .m4a, .m4b, .flac, .wav, .ogg).
    pub file_path: String,
    /// Optional Audible ASIN to link with Whispersync position sync.
    pub asin: Option<String>,
    /// Optional start position in milliseconds.
    pub start_ms: Option<i64>,
    /// Optional start position as 'H:MM:SS' or 'MM:SS'.
    pub start_hms: Option<String>,
    /// Optional playback speed multiplier (0.25-4.0, default 1.0).
    pub speed: Option<f32>,
    /// Optional volume multiplier (0.0-2.0, default 1.0).
    pub volume: Option<f32>,
    /// When true (default) and `asin` is set with no explicit start position, automatically start at Audible's Whispersync position.
    pub sync_from_whispersync: Option<bool>,
    /// Optional audible profile name.
    pub profile: Option<String>,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct PlayerSyncStopParams {
    /// When true (default) and an ASIN is attached to the current track, automatically push the current position to Audible Whispersync.
    pub sync_to_whispersync: Option<bool>,
    /// Optional audible profile name.
    pub profile: Option<String>,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct PlayerSeekParams {
    /// Target position in milliseconds.
    pub position_ms: Option<i64>,
    /// Target position as 'H:MM:SS' or 'MM:SS'.
    pub position_hms: Option<String>,
    /// 0-indexed chapter number to jump to (requires an ASIN attached to the current track).
    pub chapter_index: Option<usize>,
    /// Optional audible profile name.
    pub profile: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct PlayerSpeedParams {
    /// Playback speed multiplier (0.25-4.0, e.g. 1.25 or 1.5).
    pub speed: f32,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct PlayerVolumeParams {
    /// Playback volume multiplier (0.0-2.0, where 1.0 is normal).
    pub volume: f32,
}

// --- Lazy Mode Meta-Tool Parameter Schemas ---

#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct SearchToolsParams {
    /// Optional keyword to filter tool names and descriptions (case-insensitive). Omit to list all tools.
    pub query: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct DescribeToolParams {
    /// Exact name of the Audible tool to inspect (e.g. 'get_library', 'get_content_license').
    pub name: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CallToolMetaParams {
    /// Exact name of the Audible tool to invoke.
    pub name: String,
    /// JSON object of arguments for the target tool.
    #[serde(default)]
    pub arguments: Option<JsonObject>,
}

// ---------------------------------------------------------------------------
// MCP Server Handler
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct AudibleMcpServer {
    tool_router: ToolRouter<Self>,
    /// Optional fixed client override (used in integration tests with wiremock).
    fixed_client: Option<Arc<AudibleClient>>,
    /// Worker profiles are isolated from local files and environment configuration.
    worker_profiles: Option<Arc<Value>>,
    /// Lazily populated cache of AudibleClient instances keyed by profile name ("" = default).
    client_cache: Arc<RwLock<HashMap<String, Arc<AudibleClient>>>>,
    /// Local DRM-free audio player handle (lazy audio device init).
    player: AudioPlayerHandle,
    /// When true, `tools/list` exposes only 3 lightweight meta-tools (`search_tools`, `describe_tool`, `call_tool`).
    lazy: bool,
    /// When true, the server is exposed over HTTP transport and file-system tools require `allowed_dir`.
    http_mode: bool,
    /// Optional root directory restricting local file reads/writes in MCP tools.
    allowed_dir: Option<PathBuf>,
}

impl Default for AudibleMcpServer {
    fn default() -> Self {
        Self::new()
    }
}

impl AudibleMcpServer {
    pub fn new() -> Self {
        Self {
            tool_router: Self::tool_router(),
            fixed_client: None,
            worker_profiles: None,
            client_cache: Arc::new(RwLock::new(HashMap::new())),
            player: AudioPlayerHandle::new(),
            lazy: false,
            http_mode: false,
            allowed_dir: None,
        }
    }

    pub fn with_client(client: AudibleClient) -> Self {
        Self {
            tool_router: Self::tool_router(),
            fixed_client: Some(Arc::new(client)),
            worker_profiles: None,
            client_cache: Arc::new(RwLock::new(HashMap::new())),
            player: AudioPlayerHandle::new(),
            lazy: false,
            http_mode: false,
            allowed_dir: None,
        }
    }

    #[cfg(target_arch = "wasm32")]
    pub(crate) fn with_worker_profiles(
        primary: String,
        accounts: Vec<(String, String, AudibleClient)>,
    ) -> Result<Self, String> {
        let mut clients = HashMap::new();
        let mut profiles = Vec::new();
        for (name, country, client) in accounts {
            if name.is_empty() || clients.contains_key(&name) {
                return Err("Invalid or duplicate profile".into());
            }
            profiles.push(
                json!({"name": name, "country_code": country, "is_primary": name == primary}),
            );
            clients.insert(name, Arc::new(client));
        }
        let default = clients
            .get(&primary)
            .ok_or("Missing default profile")?
            .clone();
        clients.insert(String::new(), default);
        Ok(Self {
            worker_profiles: Some(Arc::new(
                json!({"primary_profile": primary, "profiles": profiles}),
            )),
            client_cache: Arc::new(RwLock::new(clients)),
            ..Self::new()
        })
    }

    fn profiles_info(&self) -> Value {
        self.worker_profiles
            .as_deref()
            .cloned()
            .unwrap_or_else(list_profiles_info)
    }

    pub fn with_lazy(mut self, lazy: bool) -> Self {
        self.lazy = lazy;
        self
    }

    pub fn with_http_mode(mut self, http_mode: bool) -> Self {
        self.http_mode = http_mode;
        self
    }

    pub fn with_allowed_dir(mut self, allowed_dir: Option<PathBuf>) -> Self {
        self.allowed_dir = allowed_dir;
        self
    }

    pub fn is_lazy(&self) -> bool {
        self.lazy
    }

    /// Number of lazily cached `AudibleClient` instances (0 immediately after startup).
    pub fn cached_client_count(&self) -> usize {
        self.client_cache
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    fn resolve_client(&self, profile: Option<&str>) -> Result<Arc<AudibleClient>, McpError> {
        if let Some(c) = &self.fixed_client {
            return Ok(Arc::clone(c));
        }
        if self.worker_profiles.is_some() && profile == Some("") {
            return Err(McpError::invalid_params("Empty Audible profile", None));
        }
        let key = profile.unwrap_or("").to_string();
        {
            let cache = self.client_cache.read().unwrap_or_else(|e| e.into_inner());
            if let Some(cached) = cache.get(&key) {
                return Ok(Arc::clone(cached));
            }
        }
        if self.worker_profiles.is_some() {
            return Err(McpError::invalid_params(
                "Unknown Audible profile. Use list_profiles.",
                None,
            ));
        }
        let client = Arc::new(AudibleClient::from_env_or_profile(profile).map_err(to_mcp_err)?);
        let mut cache = self.client_cache.write().unwrap_or_else(|e| e.into_inner());
        cache.insert(key, Arc::clone(&client));
        Ok(client)
    }

    pub fn resolve_mcp_path(&self, raw: &str, must_exist: bool) -> Result<PathBuf, McpError> {
        validate_mcp_file_path(raw, self.http_mode, self.allowed_dir.as_deref(), must_exist)
            .map_err(|msg| McpError::invalid_params(msg, None))
    }

    fn exposed_tools(&self) -> Vec<Tool> {
        let tools = self.tool_router.list_all();
        #[cfg(target_arch = "wasm32")]
        {
            tools
                .into_iter()
                .filter(|tool| tool.name.as_ref() != "download_audiobook")
                .collect()
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            tools
        }
    }

    fn tool_available(&self, name: &str) -> bool {
        let exists = self.tool_router.get(name).is_some();
        #[cfg(target_arch = "wasm32")]
        {
            exists && name != "download_audiobook"
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            exists
        }
    }

    fn lazy_meta_tools() -> Vec<Tool> {
        let search_schema = schema_for_input::<SearchToolsParams>().expect("valid schema");
        let describe_schema = schema_for_input::<DescribeToolParams>().expect("valid schema");
        let call_schema = schema_for_input::<CallToolMetaParams>().expect("valid schema");

        let read_only_local = ToolAnnotations::new()
            .read_only(true)
            .destructive(false)
            .idempotent(true)
            .open_world(false);
        let call_annotations = ToolAnnotations::new()
            .read_only(false)
            .destructive(true)
            .idempotent(false)
            .open_world(true);

        vec![
            Tool::new(
                "search_tools",
                "Search available Audible MCP tools by keyword (or omit query to list all tool names and short descriptions).",
                search_schema,
            )
            .annotate(read_only_local.clone()),
            Tool::new(
                "describe_tool",
                "Get the full description and JSON input schema for a specific Audible MCP tool by name.",
                describe_schema,
            )
            .annotate(read_only_local),
            Tool::new(
                "call_tool",
                "Invoke any Audible MCP tool by name with its JSON arguments.",
                call_schema,
            )
            .annotate(call_annotations),
        ]
    }

    fn builtin_prompts() -> Vec<Prompt> {
        vec![
            Prompt::new(
                "continue_listening",
                Some("Check in-progress Audible books and Whispersync positions to summarize where you left off and what to resume."),
                Some(vec![
                    PromptArgument::new("profile")
                        .with_title("Profile")
                        .with_description("Optional Audible profile name from list_profiles")
                        .with_required(false),
                ]),
            )
            .with_title("Continue Listening"),
            Prompt::new(
                "study_notes",
                Some("Export and synthesize bookmarks, notes, clips, and chapter structure for an Audible book into structured study notes."),
                Some(vec![
                    PromptArgument::new("asin")
                        .with_title("Book ASIN")
                        .with_description("Audible ASIN of the book")
                        .with_required(true),
                    PromptArgument::new("focus")
                        .with_title("Focus Topic")
                        .with_description("Optional theme or question to focus the notes around")
                        .with_required(false),
                    PromptArgument::new("profile")
                        .with_title("Profile")
                        .with_description("Optional Audible profile name")
                        .with_required(false),
                ]),
            )
            .with_title("Book Study Notes"),
            Prompt::new(
                "series_roadmap",
                Some("Cross-reference an Audible series against your library and Whispersync progress to show finished, in-progress, unstarted, and missing books in order."),
                Some(vec![
                    PromptArgument::new("series_asin")
                        .with_title("Series ASIN")
                        .with_description("Audible series ASIN")
                        .with_required(true),
                    PromptArgument::new("profile")
                        .with_title("Profile")
                        .with_description("Optional Audible profile name")
                        .with_required(false),
                ]),
            )
            .with_title("Series Listening Roadmap"),
            Prompt::new(
                "next_listen",
                Some("Recommend the best next audiobook to listen to based on your unfinished library backlog, active series, and recent listening history."),
                Some(vec![
                    PromptArgument::new("mood")
                        .with_title("Mood or Genre")
                        .with_description("Optional mood, genre, or maximum length preference")
                        .with_required(false),
                    PromptArgument::new("profile")
                        .with_title("Profile")
                        .with_description("Optional Audible profile name")
                        .with_required(false),
                ]),
            )
            .with_title("Recommend Next Listen"),
        ]
    }
}

/// Validate a file path supplied to an MCP tool.
///
/// - Always blocks empty paths, null bytes, and `..` traversal components.
/// - In HTTP transport mode (`http_mode = true`), requires `allowed_dir` to be configured.
/// - When `allowed_dir` is set, ensures the resolved path (following symlinks on existing
///   ancestors/targets) stays within `allowed_dir` and refuses writing through a symlink.
pub fn validate_mcp_file_path(
    raw: &str,
    http_mode: bool,
    allowed_dir: Option<&Path>,
    must_exist: bool,
) -> Result<PathBuf, String> {
    let raw_path = Path::new(raw);
    validate_no_traversal(raw_path).map_err(|e| e.to_string())?;

    if http_mode && allowed_dir.is_none() {
        return Err(
            "Local filesystem access over HTTP transport is disabled unless an allowed directory is configured (--allowed-dir / AUDIBLE_MCP_ALLOWED_DIR)."
                .into(),
        );
    }

    let Some(root) = allowed_dir else {
        return Ok(raw_path.to_path_buf());
    };

    let canonical_root = std::fs::canonicalize(root).map_err(|e| {
        format!(
            "Failed to resolve allowed directory '{}': {e}",
            root.display()
        )
    })?;

    let candidate = if raw_path.is_absolute() {
        raw_path.to_path_buf()
    } else {
        canonical_root.join(raw_path)
    };
    validate_no_traversal(&candidate).map_err(|e| e.to_string())?;

    if must_exist {
        let resolved = std::fs::canonicalize(&candidate)
            .map_err(|e| format!("Failed to resolve path '{}': {e}", candidate.display()))?;
        if !resolved.starts_with(&canonical_root) {
            return Err(format!(
                "Path '{}' escapes allowed directory '{}'",
                raw,
                canonical_root.display()
            ));
        }
        return Ok(resolved);
    }

    if let Ok(meta) = std::fs::symlink_metadata(&candidate)
        && meta.file_type().is_symlink()
    {
        return Err(format!(
            "Refusing to write through symlink '{}'",
            candidate.display()
        ));
    }

    let mut existing_ancestor = candidate.as_path();
    let mut tail: Vec<&std::ffi::OsStr> = Vec::new();
    while !existing_ancestor.exists() {
        let Some(name) = existing_ancestor.file_name() else {
            return Err(format!(
                "Path '{}' has no existing ancestor within allowed directory",
                raw
            ));
        };
        tail.push(name);
        existing_ancestor = existing_ancestor.parent().ok_or_else(|| {
            format!(
                "Path '{}' has no existing ancestor within allowed directory",
                raw
            )
        })?;
    }

    let canonical_ancestor = std::fs::canonicalize(existing_ancestor).map_err(|e| {
        format!(
            "Failed to resolve ancestor '{}': {e}",
            existing_ancestor.display()
        )
    })?;
    if !canonical_ancestor.starts_with(&canonical_root) {
        return Err(format!(
            "Path '{}' escapes allowed directory '{}'",
            raw,
            canonical_root.display()
        ));
    }

    let mut resolved = canonical_ancestor;
    for part in tail.into_iter().rev() {
        resolved.push(part);
    }
    if !resolved.starts_with(&canonical_root) {
        return Err(format!(
            "Path '{}' escapes allowed directory '{}'",
            raw,
            canonical_root.display()
        ));
    }
    Ok(resolved)
}

#[tool_router]
impl AudibleMcpServer {
    // --- Account & Profiles ---

    #[tool(
        description = "List available Audible profile names, marketplaces and the default profile without exposing credentials.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn list_profiles(&self) -> Result<CallToolResult, McpError> {
        json_result(self.profiles_info())
    }

    #[tool(
        description = "Generate an Audible OAuth PKCE sign-in link for a marketplace. Set launch_browser=true to open it directly in the local browser, or launch_browser=false (default) to only return the URL so the user can open it themselves.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    async fn begin_login(
        &self,
        Parameters(p): Parameters<BeginLoginParams>,
    ) -> Result<CallToolResult, McpError> {
        let locale_code = p.locale.as_deref().unwrap_or("us");
        let locale =
            crate::locale::Locale::from_country_code(locale_code).map_err(to_mcp_err)?;
        let session = crate::auth::build_oauth_session(locale, None, p.with_username)
            .map_err(to_mcp_err)?;
        #[cfg(not(target_arch = "wasm32"))]
        let (launched, launch_error) = if p.launch_browser {
            match crate::auth::open_url_in_browser(&session.oauth_url) {
                Ok(()) => (true, None),
                Err(err) => (false, Some(err)),
            }
        } else {
            (false, None)
        };
        #[cfg(target_arch = "wasm32")]
        let (launched, launch_error) = (
            false,
            p.launch_browser.then(|| {
                "Local browser launch is unavailable in the remote Cloudflare Worker; returning the login link instead."
                    .to_string()
            }),
        );
        let cli_command = if p.with_username {
            format!(
                "audible-mcp auth --locale {} --with-username",
                session.locale.country_code
            )
        } else {
            format!("audible-mcp auth --locale {}", session.locale.country_code)
        };
        let mut payload = json!({
            "state": if launched { "browser_launched" } else { "link_ready" },
            "launched": launched,
            "locale": session.locale.country_code,
            "domain": session.locale.domain,
            "with_username": session.with_username,
            "oauth_url": session.oauth_url,
            "cli_command": cli_command,
            "next_steps": [
                if launched {
                    "Complete sign-in in the opened browser window (it will land on a 'Page Not Found' URL containing openid.oa2.authorization_code).".to_string()
                } else {
                    format!("Open {} in your browser and sign in to Amazon/Audible.", session.oauth_url)
                },
                format!("For interactive terminal setup that saves credentials locally, run `{cli_command}` (add `--launch-browser` to auto-open the URL)."),
            ]
        });
        if let Some(err) = launch_error {
            payload["launch_note"] = json!(err);
        }
        json_result(payload)
    }

    #[tool(
        description = "Get active Audible account details, locale, membership status, and subscription info.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn get_account_info(
        &self,
        Parameters(p): Parameters<ProfileOnlyParams>,
    ) -> Result<CallToolResult, McpError> {
        let client = self.resolve_client(p.profile.as_deref())?;
        let res = client.get_account_info().await.map_err(to_mcp_err)?;
        json_result(res)
    }

    // --- Library & Books ---

    #[tool(
        description = "Search one or several Audible libraries by ASIN, title, author, narrator, series, genre or completion status. Use profiles for per-account results.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn get_library(
        &self,
        Parameters(p): Parameters<GetLibraryParams>,
    ) -> Result<CallToolResult, McpError> {
        let q = LibraryQuery {
            query: p.query,
            author: p.author,
            series: p.series,
            genre: p.genre,
            status: p.status,
            sort_by: p.sort_by.unwrap_or_else(|| "-PurchaseDate".into()),
            include_podcasts: p.include_podcasts,
            include_description: p.include_description,
            limit: p.limit.unwrap_or(50),
            offset: p.offset,
        };
        if let Some(profiles) = p.profiles {
            if p.profile.is_some()
                || profiles.is_empty()
                || profiles.len() > 6
                || self.fixed_client.is_some()
            {
                return Err(McpError::invalid_params(
                    "Use profiles alone with 1–6 named accounts on a multi-profile server",
                    None,
                ));
            }
            let mut libraries = Vec::new();
            for (index, name) in profiles.iter().enumerate() {
                if name.trim().is_empty() || profiles[..index].contains(name) {
                    return Err(McpError::invalid_params(
                        "Use distinct nonempty profile names",
                        None,
                    ));
                }
                let client = self.resolve_client(Some(name))?;
                if p.refresh {
                    client.clear_cache().await;
                }
                let mut page = client.get_library(&q).await.map_err(to_mcp_err)?;
                page["profile"] = json!(name);
                libraries.push(page);
            }
            return json_result(json!({"libraries":libraries}));
        }
        let client = self.resolve_client(p.profile.as_deref())?;
        if p.refresh {
            client.clear_cache().await;
        }
        json_result(client.get_library(&q).await.map_err(to_mcp_err)?)
    }

    #[tool(
        description = "Mark books finished or unfinished, or add/remove wishlist entries for one profile. Returns per-book outcomes. Does not buy or delete books.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = true
        )
    )]
    async fn edit_books(
        &self,
        Parameters(p): Parameters<EditBooksParams>,
    ) -> Result<CallToolResult, McpError> {
        if !(1..=20).contains(&p.asins.len()) {
            return Err(McpError::invalid_params("Expected 1–20 ASINs", None));
        }
        for (index, asin) in p.asins.iter().enumerate() {
            if validate_path_segment(asin, "asin").map_err(to_mcp_err)? != asin
                || p.asins[..index].contains(asin)
            {
                return Err(McpError::invalid_params(
                    "Use distinct ASINs without surrounding spaces",
                    None,
                ));
            }
        }
        let client = self.resolve_client(p.profile.as_deref())?;
        let mut results = Vec::new();
        for asin in p.asins {
            let outcome = match p.action {
                LibraryEdit::MarkFinished => client.mark_book_finished(&asin, true).await,
                LibraryEdit::MarkUnfinished => client.mark_book_finished(&asin, false).await,
                LibraryEdit::AddToWishlist => client.add_to_wishlist(&asin).await,
                LibraryEdit::RemoveFromWishlist => client.remove_from_wishlist(&asin).await,
            };
            results.push(match outcome {
                Ok(_) => json!({"asin":asin,"ok":true}),
                Err(AudibleError::ApiStatus { status, .. }) => {
                    json!({"asin":asin,"ok":false,"status":status})
                }
                Err(_) => json!({"asin":asin,"ok":false,"error":"Could not confirm change"}),
            });
        }
        json_result(json!({"results":results}))
    }

    #[tool(
        description = "Download an Audible audiobook with its existing protection. Returns a private expiring link unless a native MCP output_path is supplied. Never share the link.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = false,
            open_world_hint = true
        )
    )]
    async fn download_book(
        &self,
        Parameters(p): Parameters<DownloadBookParams>,
    ) -> Result<CallToolResult, McpError> {
        let output = p
            .output_path
            .as_deref()
            .map(|path| self.resolve_mcp_path(path, false))
            .transpose()?;
        let client = self.resolve_client(p.profile.as_deref())?;
        json_result(
            client
                .download_book(
                    &p.asin,
                    p.quality.as_deref().unwrap_or("High"),
                    output.as_deref(),
                )
                .await
                .map_err(to_mcp_err)?,
        )
    }

    #[tool(
        description = "Download an owned Audible audiobook, decrypt it with the account-scoped license key/IV or activation bytes, and convert it to MP3, M4B, M4A, FLAC, WAV, OGG, or OPUS with ffmpeg. Native MCP only; writes output_path and requires ffmpeg (AUDIBLE_FFMPEG overrides PATH). Personal archiving only.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = false,
            open_world_hint = true
        )
    )]
    async fn download_audiobook(
        &self,
        Parameters(p): Parameters<DownloadAudiobookParams>,
    ) -> Result<CallToolResult, McpError> {
        #[cfg(target_arch = "wasm32")]
        {
            let _ = p;
            return Err(McpError::invalid_params(
                "Audiobook download and conversion requires native audible-mcp with ffmpeg",
                None,
            ));
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            if p.output_path.is_empty()
                || p.output_path.ends_with('/')
                || p.output_path.ends_with('\\')
            {
                return Err(McpError::invalid_params(
                    "output_path must be a file path, not a directory",
                    None,
                ));
            }
            let output = self.resolve_mcp_path(&p.output_path, false)?;
            let client = self.resolve_client(p.profile.as_deref())?;
            json_result(
                client
                    .download_audiobook(
                        &p.asin,
                        p.quality.as_deref().unwrap_or("High"),
                        p.format.as_deref(),
                        p.bitrate.as_deref(),
                        p.drm_type.as_deref(),
                        &output,
                    )
                    .await
                    .map_err(to_mcp_err)?,
            )
        }
    }

    #[tool(
        description = "Get full metadata for an Audible book by ASIN (checks library first, falls back to catalog). Optionally includes chapters and annotations.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn get_book_details(
        &self,
        Parameters(p): Parameters<GetBookDetailsParams>,
    ) -> Result<CallToolResult, McpError> {
        let client = self.resolve_client(p.profile.as_deref())?;
        let res = client
            .get_book_details(&p.asin, p.include_chapters, p.include_annotations)
            .await
            .map_err(to_mcp_err)?;
        json_result(res)
    }

    #[tool(
        description = "Get chapter list, durations, start offsets, and last listening position for an owned Audible book.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn get_book_chapters(
        &self,
        Parameters(p): Parameters<AsinParams>,
    ) -> Result<CallToolResult, McpError> {
        let client = self.resolve_client(p.profile.as_deref())?;
        let res = client
            .get_book_chapters(&p.asin)
            .await
            .map_err(to_mcp_err)?;
        json_result(res)
    }

    #[tool(
        description = "Get bookmarks, notes, clips, and last position heard for an owned Audible book via FionaCDE Sidecar.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn get_book_annotations(
        &self,
        Parameters(p): Parameters<AsinParams>,
    ) -> Result<CallToolResult, McpError> {
        let client = self.resolve_client(p.profile.as_deref())?;
        let res = client
            .get_book_annotations(&p.asin)
            .await
            .map_err(to_mcp_err)?;
        json_result(res)
    }

    #[tool(
        description = "Search bookmarks, notes, and clips across multiple books in your Audible library (or an explicit list of ASINs) via FionaCDE Sidecar.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn search_annotations(
        &self,
        Parameters(p): Parameters<SearchAnnotationsParams>,
    ) -> Result<CallToolResult, McpError> {
        let client = self.resolve_client(p.profile.as_deref())?;
        let res = client
            .search_annotations(
                p.query.as_deref(),
                p.asins.as_deref(),
                p.status.as_deref().unwrap_or("started"),
                p.annotation_type.as_deref(),
                p.limit.unwrap_or(50),
            )
            .await
            .map_err(to_mcp_err)?;
        json_result(res)
    }

    #[tool(
        description = "Create a bookmark, note, or clip annotation for an owned Audible book in FionaCDE Sidecar.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = false,
            open_world_hint = true
        )
    )]
    async fn create_book_annotation(
        &self,
        Parameters(p): Parameters<CreateBookAnnotationParams>,
    ) -> Result<CallToolResult, McpError> {
        let pos_ms = match (p.position_ms, p.position_hms.as_deref()) {
            (Some(ms), _) => ms,
            (None, Some(hms)) => parse_hms_to_ms(hms).map_err(to_mcp_err)?,
            (None, None) => {
                return Err(to_mcp_err(AudibleError::InvalidInput(
                    "Provide either position_ms or position_hms".into(),
                )));
            }
        };
        let client = self.resolve_client(p.profile.as_deref())?;
        let kind = p.annotation_type.as_deref().unwrap_or("bookmark");
        let res = client
            .create_book_annotation(&p.asin, pos_ms, p.end_position_ms, kind, p.text.as_deref())
            .await
            .map_err(to_mcp_err)?;
        json_result(res)
    }

    #[tool(
        description = "Delete a bookmark, note, or clip annotation at a given position from an Audible book in FionaCDE Sidecar.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn delete_book_annotation(
        &self,
        Parameters(p): Parameters<DeleteBookAnnotationParams>,
    ) -> Result<CallToolResult, McpError> {
        let pos_ms = match (p.position_ms, p.position_hms.as_deref()) {
            (Some(ms), _) => ms,
            (None, Some(hms)) => parse_hms_to_ms(hms).map_err(to_mcp_err)?,
            (None, None) => {
                return Err(to_mcp_err(AudibleError::InvalidInput(
                    "Provide either position_ms or position_hms".into(),
                )));
            }
        };
        let client = self.resolve_client(p.profile.as_deref())?;
        let res = client
            .delete_book_annotation(&p.asin, pos_ms, p.annotation_type.as_deref())
            .await
            .map_err(to_mcp_err)?;
        json_result(res)
    }

    // --- Local DRM-Free Audio Player with Whispersync ---

    #[tool(
        description = "Play a local DRM-free audio file (.mp3, .m4a, .m4b, .flac, .wav, .ogg) with optional automatic Whispersync start position.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = false,
            open_world_hint = true
        )
    )]
    async fn player_play(
        &self,
        Parameters(p): Parameters<PlayerPlayParams>,
    ) -> Result<CallToolResult, McpError> {
        let safe_path = self.resolve_mcp_path(&p.file_path, true)?;
        let mut start_ms = match (p.start_ms, p.start_hms.as_deref()) {
            (Some(ms), _) => Some(ms),
            (None, Some(hms)) => Some(parse_hms_to_ms(hms).map_err(to_mcp_err)?),
            (None, None) => None,
        };
        let mut whispersync_source = None;
        if start_ms.is_none()
            && p.sync_from_whispersync.unwrap_or(true)
            && let Some(ref asin) = p.asin
        {
            let client = self.resolve_client(p.profile.as_deref())?;
            if let Ok(ws) = client.get_whispersync_position(asin).await
                && let Some(pos) = ws.get("position_ms").and_then(|v| v.as_i64())
                && pos > 0
            {
                start_ms = Some(pos);
                whispersync_source = Some(ws);
            }
        }
        let status = self
            .player
            .play(safe_path, p.asin, start_ms, p.speed, p.volume)
            .map_err(to_mcp_err)?;
        json_result(json!({
            "player": status,
            "synced_from_whispersync": whispersync_source.is_some(),
            "whispersync": whispersync_source,
        }))
    }

    #[tool(
        description = "Pause local audio playback and optionally sync the current position back to Audible Whispersync.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = false,
            open_world_hint = true
        )
    )]
    async fn player_pause(
        &self,
        Parameters(p): Parameters<PlayerSyncStopParams>,
    ) -> Result<CallToolResult, McpError> {
        let status = self.player.pause().map_err(to_mcp_err)?;
        let mut synced = None;
        if p.sync_to_whispersync.unwrap_or(true)
            && let Some(ref asin) = status.asin
            && let Ok(client) = self.resolve_client(p.profile.as_deref())
        {
            let req = WhispersyncSyncRequest {
                asin: asin.clone(),
                position_ms: Some(status.position_ms),
                strategy: "push".to_string(),
                ..Default::default()
            };
            if let Ok(ws) = client.sync_whispersync_position(&req).await {
                synced = Some(ws);
            }
        }
        json_result(json!({
            "player": status,
            "synced_to_whispersync": synced.is_some(),
            "whispersync": synced,
        }))
    }

    #[tool(
        description = "Resume paused local audio playback.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn player_resume(&self) -> Result<CallToolResult, McpError> {
        let status = self.player.resume().map_err(to_mcp_err)?;
        json_result(json!({ "player": status }))
    }

    #[tool(
        description = "Stop local audio playback and optionally push the final position back to Audible Whispersync.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = false,
            open_world_hint = true
        )
    )]
    async fn player_stop(
        &self,
        Parameters(p): Parameters<PlayerSyncStopParams>,
    ) -> Result<CallToolResult, McpError> {
        let status = self.player.stop().map_err(to_mcp_err)?;
        let mut synced = None;
        if p.sync_to_whispersync.unwrap_or(true)
            && let Some(ref asin) = status.asin
            && let Ok(client) = self.resolve_client(p.profile.as_deref())
        {
            let req = WhispersyncSyncRequest {
                asin: asin.clone(),
                position_ms: Some(status.position_ms),
                strategy: "push".to_string(),
                ..Default::default()
            };
            if let Ok(ws) = client.sync_whispersync_position(&req).await {
                synced = Some(ws);
            }
        }
        json_result(json!({
            "player": status,
            "synced_to_whispersync": synced.is_some(),
            "whispersync": synced,
        }))
    }

    #[tool(
        description = "Seek the local audio player by position_ms, position_hms ('1:23:45'), or 0-indexed chapter_index (when an ASIN is attached).",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn player_seek(
        &self,
        Parameters(p): Parameters<PlayerSeekParams>,
    ) -> Result<CallToolResult, McpError> {
        let target_ms = if let Some(ms) = p.position_ms {
            ms
        } else if let Some(ref hms) = p.position_hms {
            parse_hms_to_ms(hms).map_err(to_mcp_err)?
        } else if let Some(ch_idx) = p.chapter_index {
            let cur = self.player.status().map_err(to_mcp_err)?;
            let asin = cur.asin.ok_or_else(|| {
                to_mcp_err(AudibleError::InvalidInput(
                    "Seeking by chapter_index requires an ASIN attached to the current playback session".into(),
                ))
            })?;
            let client = self.resolve_client(p.profile.as_deref())?;
            let ch_data = client.get_book_chapters(&asin).await.map_err(to_mcp_err)?;
            let chapters = ch_data
                .get("chapters")
                .and_then(|v| v.as_array())
                .ok_or_else(|| {
                    to_mcp_err(AudibleError::InvalidInput(
                        "No chapters found for this ASIN".into(),
                    ))
                })?;
            let ch = chapters.get(ch_idx).ok_or_else(|| {
                to_mcp_err(AudibleError::InvalidInput(format!(
                    "chapter_index {ch_idx} out of range ({} chapters)",
                    chapters.len()
                )))
            })?;
            ch.get("start_offset_ms")
                .and_then(|v| v.as_i64())
                .unwrap_or(0)
        } else {
            return Err(to_mcp_err(AudibleError::InvalidInput(
                "Provide one of position_ms, position_hms, or chapter_index".into(),
            )));
        };
        let status = self.player.seek(target_ms).map_err(to_mcp_err)?;
        json_result(json!({ "player": status }))
    }

    #[tool(
        description = "Set local audio playback speed (0.25 to 4.0, e.g. 1.25).",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn player_set_speed(
        &self,
        Parameters(p): Parameters<PlayerSpeedParams>,
    ) -> Result<CallToolResult, McpError> {
        let status = self.player.set_speed(p.speed).map_err(to_mcp_err)?;
        json_result(json!({ "player": status }))
    }

    #[tool(
        description = "Set local audio playback volume (0.0 to 2.0, where 1.0 is normal).",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn player_set_volume(
        &self,
        Parameters(p): Parameters<PlayerVolumeParams>,
    ) -> Result<CallToolResult, McpError> {
        let status = self.player.set_volume(p.volume).map_err(to_mcp_err)?;
        json_result(json!({ "player": status }))
    }

    #[tool(
        description = "Get current local audio player state, position, duration, speed, volume, and linked ASIN.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn player_status(&self) -> Result<CallToolResult, McpError> {
        let status = self.player.status().map_err(to_mcp_err)?;
        json_result(json!({ "player": status }))
    }

    #[tool(
        description = "Mark an Audible book in your library as finished or unfinished.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn mark_book_finished(
        &self,
        Parameters(p): Parameters<MarkBookFinishedParams>,
    ) -> Result<CallToolResult, McpError> {
        let client = self.resolve_client(p.profile.as_deref())?;
        let res = client
            .mark_book_finished(&p.asin, p.finished)
            .await
            .map_err(to_mcp_err)?;
        json_result(res)
    }

    #[tool(
        description = "Update the last listening position (in milliseconds) for a book in your Audible library via Whispersync (PUT /1.0/lastpositions/{asin}).",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn update_last_position(
        &self,
        Parameters(p): Parameters<UpdateLastPositionParams>,
    ) -> Result<CallToolResult, McpError> {
        let client = self.resolve_client(p.profile.as_deref())?;
        let res = client
            .update_last_position(&p.asin, p.position_ms, p.acr.as_deref())
            .await
            .map_err(to_mcp_err)?;
        json_result(res)
    }

    // --- Whispersync Cross-App Location Sync ---

    #[tool(
        description = "Get the full Whispersync playback location for a book (ms, seconds, H:MM:SS, percent complete, current chapter + offset, and ACR) across all Audible sync sources.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn get_whispersync_position(
        &self,
        Parameters(p): Parameters<AsinParams>,
    ) -> Result<CallToolResult, McpError> {
        let client = self.resolve_client(p.profile.as_deref())?;
        let res = client
            .get_whispersync_position(&p.asin)
            .await
            .map_err(to_mcp_err)?;
        json_result(res)
    }

    #[tool(
        description = "Sync a book's Whispersync playback location with Audible so other apps open at the exact same spot. Accepts position_ms, position_seconds, position_hms ('1:23:45'), or chapter_index + chapter offset, with strategy 'push', 'furthest', or 'pull'.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn sync_whispersync_position(
        &self,
        Parameters(p): Parameters<SyncWhispersyncPositionParams>,
    ) -> Result<CallToolResult, McpError> {
        let client = self.resolve_client(p.profile.as_deref())?;
        let req = WhispersyncSyncRequest {
            asin: p.asin,
            position_ms: p.position_ms,
            position_seconds: p.position_seconds,
            position_hms: p.position_hms,
            chapter_index: p.chapter_index,
            offset_in_chapter_ms: p.offset_in_chapter_ms,
            offset_in_chapter_hms: p.offset_in_chapter_hms,
            acr: p.acr,
            strategy: p.strategy.unwrap_or_else(|| "push".into()),
        };
        let res = client
            .sync_whispersync_position(&req)
            .await
            .map_err(to_mcp_err)?;
        json_result(res)
    }

    #[tool(
        description = "Batch-export Whispersync playback positions across your Audible library (sorted by most recently synced) for syncing with external audiobook apps.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn get_all_whispersync_positions(
        &self,
        Parameters(p): Parameters<GetAllWhispersyncPositionsParams>,
    ) -> Result<CallToolResult, McpError> {
        let client = self.resolve_client(p.profile.as_deref())?;
        let res = client
            .get_all_whispersync_positions(
                p.status.as_deref().unwrap_or("in_progress"),
                p.limit.unwrap_or(100),
            )
            .await
            .map_err(to_mcp_err)?;
        json_result(res)
    }

    #[tool(
        description = "Export a book's bookmarks, notes, and clips as formatted Markdown with timestamps and chapter names.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn export_annotations_markdown(
        &self,
        Parameters(p): Parameters<AsinParams>,
    ) -> Result<CallToolResult, McpError> {
        let client = self.resolve_client(p.profile.as_deref())?;
        let res = client
            .export_annotations_markdown(&p.asin)
            .await
            .map_err(to_mcp_err)?;
        json_result(res)
    }

    #[tool(
        description = "Download an Audible book's unencrypted companion PDF to a local file path.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn download_companion_pdf(
        &self,
        Parameters(p): Parameters<DownloadAssetParams>,
    ) -> Result<CallToolResult, McpError> {
        let safe_path = self.resolve_mcp_path(&p.output_path, false)?;
        let client = self.resolve_client(p.profile.as_deref())?;
        let res = client
            .download_companion_pdf(&p.asin, &safe_path)
            .await
            .map_err(to_mcp_err)?;
        json_result(res)
    }

    #[tool(
        description = "Download an Audible book's cover artwork image to a local file path.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn download_cover(
        &self,
        Parameters(p): Parameters<DownloadAssetParams>,
    ) -> Result<CallToolResult, McpError> {
        let safe_path = self.resolve_mcp_path(&p.output_path, false)?;
        let client = self.resolve_client(p.profile.as_deref())?;
        let res = client
            .download_cover(&p.asin, &safe_path)
            .await
            .map_err(to_mcp_err)?;
        json_result(res)
    }

    // --- Listening History, Positions, Stats & Badges ---

    #[tool(
        description = "Get books sorted by most recent listening activity with exact playback positions and timestamps.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn get_listening_history(
        &self,
        Parameters(p): Parameters<GetListeningHistoryParams>,
    ) -> Result<CallToolResult, McpError> {
        let client = self.resolve_client(p.profile.as_deref())?;
        let res = client
            .get_listening_history(
                p.status.as_deref().unwrap_or("listened"),
                p.limit.unwrap_or(30),
            )
            .await
            .map_err(to_mcp_err)?;
        json_result(res)
    }

    #[tool(
        description = "Batch-fetch exact last listening positions and timestamps for a list of Audible ASINs.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn get_last_positions(
        &self,
        Parameters(p): Parameters<GetLastPositionsParams>,
    ) -> Result<CallToolResult, McpError> {
        let client = self.resolve_client(p.profile.as_deref())?;
        let res = client
            .get_last_positions(&p.asins)
            .await
            .map_err(to_mcp_err)?;
        json_result(res)
    }

    #[tool(
        description = "Get aggregated Audible listening time stats (daily, monthly, and total).",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn get_listening_stats(
        &self,
        Parameters(p): Parameters<GetListeningStatsParams>,
    ) -> Result<CallToolResult, McpError> {
        let client = self.resolve_client(p.profile.as_deref())?;
        let res = client
            .get_listening_stats(
                p.daily_interval_duration.unwrap_or(30),
                p.monthly_interval_duration.unwrap_or(12),
                p.start_date.as_deref(),
            )
            .await
            .map_err(to_mcp_err)?;
        json_result(res)
    }

    #[tool(
        description = "Get Audible listening achievement badges and progress.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn get_badges(
        &self,
        Parameters(p): Parameters<ProfileOnlyParams>,
    ) -> Result<CallToolResult, McpError> {
        let client = self.resolve_client(p.profile.as_deref())?;
        let res = client.get_badges().await.map_err(to_mcp_err)?;
        json_result(res)
    }

    // --- Catalog & Discovery ---

    #[tool(
        description = "Search the Audible store catalog by keywords, title, author, narrator, or category. Request fields such as title, asin and sample_url for available audio previews.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn search_catalog(
        &self,
        Parameters(p): Parameters<SearchCatalogParams>,
    ) -> Result<CallToolResult, McpError> {
        let page = p
            .cursor
            .as_deref()
            .map(str::parse::<usize>)
            .transpose()
            .map_err(|_| McpError::invalid_params("Invalid cursor", None))?
            .unwrap_or(p.page);
        let size = p
            .limit
            .unwrap_or_else(|| p.num_results.unwrap_or(20).clamp(1, 50));
        if !(1..=50).contains(&size)
            || page
                .checked_add(1)
                .and_then(|n| n.checked_mul(size))
                .is_none()
        {
            return Err(McpError::invalid_params("Invalid page or limit", None));
        }
        if p.fields
            .as_ref()
            .is_some_and(|v| v.is_empty() || v.len() > 32 || v.iter().any(String::is_empty))
        {
            return Err(McpError::invalid_params("Invalid fields", None));
        }
        let client = self.resolve_client(p.profile.as_deref())?;
        let q = CatalogQuery {
            keywords: p.keywords,
            title: p.title,
            author: p.author,
            narrator: p.narrator,
            category_id: p.category_id,
            sort_by: p.sort_by.unwrap_or_else(|| "Relevance".into()),
            num_results: size,
            page,
        };
        let mut res = client.search_catalog(&q).await.map_err(to_mcp_err)?;
        project_catalog(&mut res, p.compact, p.fields.as_deref(), page, size);
        let mut result = CallToolResult::success(vec![ContentBlock::text(res.to_string())]);
        result.structured_content = Some(res);
        Ok(result)
    }

    #[tool(
        description = "Find audiobooks similar to a given ASIN.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn get_similar_books(
        &self,
        Parameters(p): Parameters<GetSimilarBooksParams>,
    ) -> Result<CallToolResult, McpError> {
        let client = self.resolve_client(p.profile.as_deref())?;
        let res = client
            .get_similar_books(&p.asin, p.num_results.unwrap_or(10))
            .await
            .map_err(to_mcp_err)?;
        json_result(res)
    }

    #[tool(
        description = "Get personalized Audible audiobook recommendations.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn get_recommendations(
        &self,
        Parameters(p): Parameters<GetRecommendationsParams>,
    ) -> Result<CallToolResult, McpError> {
        let client = self.resolve_client(p.profile.as_deref())?;
        let res = client
            .get_recommendations(p.num_results.unwrap_or(20))
            .await
            .map_err(to_mcp_err)?;
        json_result(res)
    }

    #[tool(
        description = "Get listener reviews for an Audible book by ASIN.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn get_product_reviews(
        &self,
        Parameters(p): Parameters<GetProductReviewsParams>,
    ) -> Result<CallToolResult, McpError> {
        let client = self.resolve_client(p.profile.as_deref())?;
        let res = client
            .get_product_reviews(
                &p.asin,
                p.limit.unwrap_or(10),
                p.sort_by.as_deref().unwrap_or("MostHelpful"),
            )
            .await
            .map_err(to_mcp_err)?;
        json_result(res)
    }

    #[tool(
        description = "List Audible catalog categories and browse nodes.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn get_categories(
        &self,
        Parameters(p): Parameters<ProfileOnlyParams>,
    ) -> Result<CallToolResult, McpError> {
        let client = self.resolve_client(p.profile.as_deref())?;
        let res = client.get_categories().await.map_err(to_mcp_err)?;
        json_result(res)
    }

    // --- Wishlist ---

    #[tool(
        description = "List all audiobooks in your Audible wishlist.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn get_wishlist(
        &self,
        Parameters(p): Parameters<ProfileOnlyParams>,
    ) -> Result<CallToolResult, McpError> {
        let client = self.resolve_client(p.profile.as_deref())?;
        let res = client.get_wishlist().await.map_err(to_mcp_err)?;
        json_result(res)
    }

    #[tool(
        description = "Add an audiobook by ASIN to your Audible wishlist.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn add_to_wishlist(
        &self,
        Parameters(p): Parameters<AsinParams>,
    ) -> Result<CallToolResult, McpError> {
        let client = self.resolve_client(p.profile.as_deref())?;
        let res = client.add_to_wishlist(&p.asin).await.map_err(to_mcp_err)?;
        json_result(res)
    }

    #[tool(
        description = "Remove an audiobook by ASIN from your Audible wishlist.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn remove_from_wishlist(
        &self,
        Parameters(p): Parameters<AsinParams>,
    ) -> Result<CallToolResult, McpError> {
        let client = self.resolve_client(p.profile.as_deref())?;
        let res = client
            .remove_from_wishlist(&p.asin)
            .await
            .map_err(to_mcp_err)?;
        json_result(res)
    }

    // --- Collections (Shelves) ---

    #[tool(
        description = "List all custom collections (shelves) in your Audible library.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn list_collections(
        &self,
        Parameters(p): Parameters<ProfileOnlyParams>,
    ) -> Result<CallToolResult, McpError> {
        let client = self.resolve_client(p.profile.as_deref())?;
        let res = client.list_collections().await.map_err(to_mcp_err)?;
        json_result(res)
    }

    #[tool(
        description = "Get all books in a specific Audible collection.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn get_collection_items(
        &self,
        Parameters(p): Parameters<CollectionIdParams>,
    ) -> Result<CallToolResult, McpError> {
        let client = self.resolve_client(p.profile.as_deref())?;
        let res = client
            .get_collection_items(&p.collection_id)
            .await
            .map_err(to_mcp_err)?;
        json_result(res)
    }

    #[tool(
        description = "Create a new custom collection (shelf) in your Audible library.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = false,
            open_world_hint = true
        )
    )]
    async fn create_collection(
        &self,
        Parameters(p): Parameters<CreateCollectionParams>,
    ) -> Result<CallToolResult, McpError> {
        let client = self.resolve_client(p.profile.as_deref())?;
        let res = client
            .create_collection(&p.name, &p.description)
            .await
            .map_err(to_mcp_err)?;
        json_result(res)
    }

    #[tool(
        description = "Add one or more book ASINs to an Audible collection.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn add_to_collection(
        &self,
        Parameters(p): Parameters<CollectionItemsMutationParams>,
    ) -> Result<CallToolResult, McpError> {
        let client = self.resolve_client(p.profile.as_deref())?;
        let res = client
            .add_to_collection(&p.collection_id, &p.asins)
            .await
            .map_err(to_mcp_err)?;
        json_result(res)
    }

    #[tool(
        description = "Remove one or more book ASINs from an Audible collection.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn remove_from_collection(
        &self,
        Parameters(p): Parameters<CollectionItemsMutationParams>,
    ) -> Result<CallToolResult, McpError> {
        let client = self.resolve_client(p.profile.as_deref())?;
        let res = client
            .remove_from_collection(&p.collection_id, &p.asins)
            .await
            .map_err(to_mcp_err)?;
        json_result(res)
    }

    #[tool(
        description = "Update the name and/or description of an Audible collection.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn update_collection(
        &self,
        Parameters(p): Parameters<UpdateCollectionParams>,
    ) -> Result<CallToolResult, McpError> {
        let client = self.resolve_client(p.profile.as_deref())?;
        let res = client
            .update_collection(
                &p.collection_id,
                p.name.as_deref(),
                p.description.as_deref(),
            )
            .await
            .map_err(to_mcp_err)?;
        json_result(res)
    }

    #[tool(
        description = "Delete an Audible collection (shelf) by collection ID.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn delete_collection(
        &self,
        Parameters(p): Parameters<CollectionIdParams>,
    ) -> Result<CallToolResult, McpError> {
        let client = self.resolve_client(p.profile.as_deref())?;
        let res = client
            .delete_collection(&p.collection_id)
            .await
            .map_err(to_mcp_err)?;
        json_result(res)
    }

    // --- Library Management, Podcasts, Companion PDF & DRM ---

    #[tool(
        description = "Remove an Audible Plus/AYCL or removable title from your library.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn remove_from_library(
        &self,
        Parameters(p): Parameters<AsinParams>,
    ) -> Result<CallToolResult, McpError> {
        let client = self.resolve_client(p.profile.as_deref())?;
        let res = client
            .remove_from_library(&p.asin)
            .await
            .map_err(to_mcp_err)?;
        json_result(res)
    }

    #[tool(
        description = "List episodes for a podcast series by parent ASIN.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn get_podcast_episodes(
        &self,
        Parameters(p): Parameters<GetPodcastEpisodesParams>,
    ) -> Result<CallToolResult, McpError> {
        let client = self.resolve_client(p.profile.as_deref())?;
        let res = client
            .get_podcast_episodes(&p.parent_asin, p.limit.unwrap_or(50))
            .await
            .map_err(to_mcp_err)?;
        json_result(res)
    }

    #[tool(
        description = "Get companion PDF and supplementary material URLs for an Audible book.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn get_companion_pdf(
        &self,
        Parameters(p): Parameters<AsinParams>,
    ) -> Result<CallToolResult, McpError> {
        let client = self.resolve_client(p.profile.as_deref())?;
        let res = client
            .get_companion_pdf(&p.asin)
            .await
            .map_err(to_mcp_err)?;
        json_result(res)
    }

    #[tool(
        description = "Request an audiobook content license (AAXC/ADRM or AAX/MPEG) and optionally decrypt the ADRM voucher to extract key & IV.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn get_content_license(
        &self,
        Parameters(p): Parameters<GetContentLicenseParams>,
    ) -> Result<CallToolResult, McpError> {
        let client = self.resolve_client(p.profile.as_deref())?;
        let res = client
            .get_content_license(
                &p.asin,
                p.quality.as_deref().unwrap_or("High"),
                p.drm_type.as_deref().unwrap_or("Adrm"),
                p.decrypt_voucher.unwrap_or(true),
            )
            .await
            .map_err(to_mcp_err)?;
        json_result(res)
    }

    #[tool(
        description = "Retrieve the 8-character hex activation bytes for decrypting legacy .aax audiobooks.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn get_activation_bytes(
        &self,
        Parameters(p): Parameters<GetActivationBytesParams>,
    ) -> Result<CallToolResult, McpError> {
        let client = self.resolve_client(p.profile.as_deref())?;
        let res = client
            .get_activation_bytes(p.force_refresh, p.persist)
            .await
            .map_err(to_mcp_err)?;
        json_result(res)
    }

    // --- Credits, Orders, Membership, Profile & Auth ---

    #[tool(
        description = "Get Audible credit balance and subscription credit details.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn get_credits(
        &self,
        Parameters(p): Parameters<ProfileOnlyParams>,
    ) -> Result<CallToolResult, McpError> {
        let client = self.resolve_client(p.profile.as_deref())?;
        let res = client.get_credits().await.map_err(to_mcp_err)?;
        json_result(res)
    }

    #[tool(
        description = "Get recent Audible customer orders and purchase history.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn get_orders(
        &self,
        Parameters(p): Parameters<GetOrdersParams>,
    ) -> Result<CallToolResult, McpError> {
        let client = self.resolve_client(p.profile.as_deref())?;
        let res = client
            .get_orders(p.limit.unwrap_or(20))
            .await
            .map_err(to_mcp_err)?;
        json_result(res)
    }

    #[tool(
        description = "Get Audible membership status, plan details, and renewal info.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn get_membership_info(
        &self,
        Parameters(p): Parameters<ProfileOnlyParams>,
    ) -> Result<CallToolResult, McpError> {
        let client = self.resolve_client(p.profile.as_deref())?;
        let res = client.get_membership_info().await.map_err(to_mcp_err)?;
        json_result(res)
    }

    #[tool(
        description = "Get the Amazon/Audible OAuth user profile (name, email, user_id), refreshing OAuth tokens automatically if needed.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn get_user_profile(
        &self,
        Parameters(p): Parameters<ProfileOnlyParams>,
    ) -> Result<CallToolResult, McpError> {
        let client = self.resolve_client(p.profile.as_deref())?;
        let res = client.get_user_profile().await.map_err(to_mcp_err)?;
        json_result(res)
    }

    #[tool(
        description = "Refresh the stored OAuth access token using the refresh token and optionally persist it to disk.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn refresh_auth_tokens(
        &self,
        Parameters(p): Parameters<RefreshAuthTokensParams>,
    ) -> Result<CallToolResult, McpError> {
        let client = self.resolve_client(p.profile.as_deref())?;
        let res = client
            .refresh_auth_tokens(p.persist.unwrap_or(true))
            .await
            .map_err(to_mcp_err)?;
        json_result(res)
    }

    // --- Additional Catalog & Series Discovery ---

    #[tool(
        description = "Get detailed Audible store catalog metadata for a single product ASIN.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn get_catalog_product(
        &self,
        Parameters(p): Parameters<AsinParams>,
    ) -> Result<CallToolResult, McpError> {
        let client = self.resolve_client(p.profile.as_deref())?;
        let res = client
            .get_catalog_product(&p.asin)
            .await
            .map_err(to_mcp_err)?;
        json_result(res)
    }

    #[tool(
        description = "Fetch an Audible series and all its child books sorted by sequence number.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn get_series_books(
        &self,
        Parameters(p): Parameters<GetSeriesBooksParams>,
    ) -> Result<CallToolResult, McpError> {
        let client = self.resolve_client(p.profile.as_deref())?;
        let res = client
            .get_series_books(&p.series_asin, p.limit.unwrap_or(50))
            .await
            .map_err(to_mcp_err)?;
        json_result(res)
    }

    #[tool(
        description = "Cross-reference an Audible series against your owned library and Whispersync positions to show completion status, missing books, and the next book in sequence.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn get_series_progress(
        &self,
        Parameters(p): Parameters<GetSeriesProgressParams>,
    ) -> Result<CallToolResult, McpError> {
        let client = self.resolve_client(p.profile.as_deref())?;
        let res = client
            .get_series_progress(&p.series_asin, p.limit.unwrap_or(50))
            .await
            .map_err(to_mcp_err)?;
        json_result(res)
    }

    #[tool(
        description = "Browse Audible bestsellers, optionally filtered by category ID.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn get_bestsellers(
        &self,
        Parameters(p): Parameters<BrowseChartParams>,
    ) -> Result<CallToolResult, McpError> {
        let client = self.resolve_client(p.profile.as_deref())?;
        let res = client
            .get_bestsellers(
                p.category_id.as_deref(),
                p.num_results.unwrap_or(20),
                p.page,
            )
            .await
            .map_err(to_mcp_err)?;
        json_result(res)
    }

    #[tool(
        description = "Browse Audible new releases, optionally filtered by category ID.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn get_new_releases(
        &self,
        Parameters(p): Parameters<BrowseChartParams>,
    ) -> Result<CallToolResult, McpError> {
        let client = self.resolve_client(p.profile.as_deref())?;
        let res = client
            .get_new_releases(
                p.category_id.as_deref(),
                p.num_results.unwrap_or(20),
                p.page,
            )
            .await
            .map_err(to_mcp_err)?;
        json_result(res)
    }

    // --- Power-user Raw API Escape Hatch ---

    #[tool(
        description = "Read library, catalog/products, stats/aggregates, wishlist, collections, orders, or account/credits using GET. Supply query fields separately in params.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn audible_api_request(
        &self,
        Parameters(p): Parameters<RawApiRequestParams>,
    ) -> Result<CallToolResult, McpError> {
        validate_mcp_read(&p).map_err(|message| McpError::invalid_params(message, None))?;
        let client = self.resolve_client(p.profile.as_deref())?;
        let res = client
            .raw_api_request(&p.path, "GET", p.params.as_ref(), None)
            .await
            .map_err(to_mcp_err)?;
        json_result(res)
    }
}

impl ServerHandler for AudibleMcpServer {
    fn get_info(&self) -> ServerConfig {
        let instructions = if self.lazy {
            "Pure-Rust Audible MCP server (lazy tool-loading mode). Use search_tools to discover Audible tools, describe_tool to inspect a tool's schema, and call_tool to invoke it."
        } else {
            "Pure-Rust Audible MCP server for browsing and managing an Audible account: library books, listening history, playback positions, listening stats, badges, chapters, bookmarks/notes, wishlist, collections/shelves, credits, orders, membership, DRM licenses, and catalog search."
        };
        ServerConfig::new(
            ServerCapabilities::builder()
                .enable_tools()
                .enable_resources()
                .enable_prompts()
                .build(),
        )
        .with_server_info(Implementation::new(
            "audible-mcp",
            env!("CARGO_PKG_VERSION"),
        ))
        .with_instructions(instructions)
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, McpError> {
        if self.lazy {
            Ok(ListToolsResult::with_all_items(Self::lazy_meta_tools()))
        } else {
            Ok(ListToolsResult::with_all_items(
                self.exposed_tools()
                    .into_iter()
                    .map(describe_catalog)
                    .collect(),
            ))
        }
    }

    fn get_tool(&self, name: &str) -> Option<Tool> {
        if self.lazy
            && let Some(meta) = Self::lazy_meta_tools().into_iter().find(|t| t.name == name)
        {
            return Some(meta);
        }
        if !self.tool_available(name) {
            return None;
        }
        self.tool_router.get(name).cloned().map(describe_catalog)
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        let is_lazy_meta = self.lazy
            && matches!(
                request.name.as_ref(),
                "search_tools" | "describe_tool" | "call_tool"
            );
        if !is_lazy_meta && !self.tool_available(request.name.as_ref()) {
            return Err(McpError::invalid_params(
                format!("Unknown Audible tool: '{}'", request.name),
                None,
            ));
        }
        if self.lazy {
            match request.name.as_ref() {
                "search_tools" => {
                    let params: SearchToolsParams = request
                        .arguments
                        .map(|obj| serde_json::from_value(Value::Object(obj)))
                        .transpose()
                        .map_err(|e| McpError::invalid_params(e.to_string(), None))?
                        .unwrap_or_default();
                    let tokens: Vec<String> = params
                        .query
                        .as_deref()
                        .map(|s| {
                            s.split_whitespace()
                                .filter(|t| !t.is_empty())
                                .map(str::to_ascii_lowercase)
                                .collect()
                        })
                        .unwrap_or_default();
                    let all_tools = self.exposed_tools();
                    let mut scored_matches: Vec<(u8, Value)> = all_tools
                        .iter()
                        .filter_map(|t| {
                            let name_lower = t.name.to_ascii_lowercase();
                            let desc_lower = t
                                .description
                                .as_deref()
                                .unwrap_or("")
                                .to_ascii_lowercase();
                            if !tokens.is_empty()
                                && !tokens.iter().all(|tok| {
                                    name_lower.contains(tok) || desc_lower.contains(tok)
                                })
                            {
                                return None;
                            }
                            let score = if tokens.is_empty() {
                                1
                            } else if tokens.len() == 1 && name_lower == tokens[0] {
                                4
                            } else if tokens.iter().all(|tok| name_lower.contains(tok)) {
                                3
                            } else {
                                2
                            };
                            Some((
                                score,
                                json!({
                                    "name": t.name,
                                    "description": t.description,
                                    "read_only": t.annotations.as_ref().and_then(|a| a.read_only_hint),
                                    "destructive": t.annotations.as_ref().and_then(|a| a.destructive_hint),
                                }),
                            ))
                        })
                        .collect();
                    scored_matches.sort_by_key(|b| std::cmp::Reverse(b.0));
                    let matches: Vec<Value> = scored_matches.into_iter().map(|(_, v)| v).collect();
                    let res = json_result(json!({
                        "total_tools": all_tools.len(),
                        "matched": matches.len(),
                        "tools": matches,
                    }))?;
                    return Ok(res.into());
                }
                "describe_tool" => {
                    let params: DescribeToolParams = serde_json::from_value(Value::Object(
                        request.arguments.unwrap_or_default(),
                    ))
                    .map_err(|e| McpError::invalid_params(e.to_string(), None))?;
                    if !self.tool_available(&params.name) {
                        return Err(McpError::invalid_params(
                            format!("Unknown Audible tool: '{}'", params.name),
                            None,
                        ));
                    }
                    let tool = self.tool_router.get(&params.name).ok_or_else(|| {
                        McpError::invalid_params(
                            format!("Unknown Audible tool: '{}'", params.name),
                            None,
                        )
                    })?;
                    let mut detail = json!({
                        "name": tool.name,
                        "description": tool.description,
                        "annotations": tool.annotations,
                        "input_schema": tool.schema_as_json_value(),
                    });
                    if tool.name == "search_catalog" {
                        detail["output_schema"] = catalog_schema();
                    }
                    let res = json_result(detail)?;
                    return Ok(res.into());
                }
                "call_tool" => {
                    let params: CallToolMetaParams = serde_json::from_value(Value::Object(
                        request.arguments.unwrap_or_default(),
                    ))
                    .map_err(|e| McpError::invalid_params(e.to_string(), None))?;
                    let mut inner = CallToolRequestParams::new(params.name.clone());
                    if !self.tool_available(&params.name) {
                        return Err(McpError::invalid_params(
                            format!("Unknown Audible tool: '{}'", params.name),
                            None,
                        ));
                    }
                    if let Some(args) = params.arguments {
                        inner = inner.with_arguments(args);
                    }
                    let tcc = ToolCallContext::new(self, inner, context);
                    return self.tool_router.call(tcc).await;
                }
                _ => {}
            }
        }
        let tcc = ToolCallContext::new(self, request, context);
        self.tool_router.call(tcc).await
    }

    async fn list_resources(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListResourcesResult, McpError> {
        let profiles = Resource::new("audible://profiles", "Audible Profiles")
            .with_title("Configured Audible Profiles")
            .with_description("Available Audible profiles and their marketplaces.")
            .with_mime_type("application/json");
        let summary = Resource::new("audible://library/summary", "Library Summary")
            .with_title("Audible Library Summary")
            .with_description(
                "Summary counts of your Audible library (total, finished, in progress, unstarted).",
            )
            .with_mime_type("application/json");
        let whispersync = Resource::new("audible://whispersync", "Whispersync Positions")
            .with_title("Audible Whispersync Positions")
            .with_description(
                "Current Whispersync playback locations for in-progress books in your Audible library.",
            )
            .with_mime_type("application/json");
        Ok(ListResourcesResult::with_all_items(vec![
            profiles,
            summary,
            whispersync,
        ]))
    }

    async fn list_resource_templates(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListResourceTemplatesResult, McpError> {
        let templates = vec![
            ResourceTemplate::new("audible://book/{asin}", "Audible Book Details")
                .with_title("Audible Book Metadata")
                .with_description(
                    "Full metadata for an Audible book by ASIN (library or catalog), including chapters and annotations when owned.",
                )
                .with_mime_type("application/json"),
            ResourceTemplate::new("audible://book/{asin}/chapters", "Audible Book Chapters")
                .with_title("Audible Book Chapters")
                .with_description(
                    "Chapter list, start offsets, durations, ACR, and last listening position for an owned Audible book.",
                )
                .with_mime_type("application/json"),
            ResourceTemplate::new("audible://book/{asin}/annotations", "Audible Book Annotations")
                .with_title("Audible Book Annotations")
                .with_description(
                    "Bookmarks, notes, clips, and Sidecar last position heard for an owned Audible book.",
                )
                .with_mime_type("application/json"),
            ResourceTemplate::new("audible://book/{asin}/notes.md", "Audible Book Markdown Notes")
                .with_title("Audible Book Notes (Markdown)")
                .with_description(
                    "Formatted Markdown export of a book's bookmarks, notes, and clips with timestamps and chapter headings.",
                )
                .with_mime_type("text/markdown"),
            ResourceTemplate::new("audible://series/{asin}/progress", "Audible Series Progress")
                .with_title("Audible Series Listening Roadmap")
                .with_description(
                    "Series books in sequence order cross-referenced with your library, Whispersync positions, and next book up.",
                )
                .with_mime_type("application/json"),
        ];
        Ok(ListResourceTemplatesResult::with_all_items(templates))
    }

    async fn read_resource(
        &self,
        request: ReadResourceRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<ReadResourceResponse, McpError> {
        let uri = request.uri.as_str();
        match uri {
            "audible://profiles" => {
                let text = serde_json::to_string_pretty(&self.profiles_info())
                    .map_err(|e| McpError::internal_error(e.to_string(), None))?;
                Ok(ReadResourceResult::new(vec![ResourceContents::text(text, uri)]).into())
            }
            "audible://library/summary" => {
                let client = self.resolve_client(None)?;
                let lib = client
                    .get_library(&LibraryQuery {
                        sort_by: "-PurchaseDate".into(),
                        limit: 10_000,
                        ..Default::default()
                    })
                    .await
                    .map_err(to_mcp_err)?;
                let items = lib
                    .get("items")
                    .and_then(|v| v.as_array())
                    .cloned()
                    .unwrap_or_default();
                let finished = items
                    .iter()
                    .filter(|b| {
                        b.get("is_finished")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false)
                    })
                    .count();
                let in_progress = items
                    .iter()
                    .filter(|b| {
                        !b.get("is_finished")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false)
                            && b.get("percent_complete")
                                .and_then(|v| v.as_f64())
                                .unwrap_or(0.0)
                                > 0.0
                    })
                    .count();
                let unstarted = items.len().saturating_sub(finished + in_progress);
                let summary = json!({
                    "total_books": items.len(),
                    "finished": finished,
                    "in_progress": in_progress,
                    "unstarted": unstarted,
                });
                let text = serde_json::to_string_pretty(&summary)
                    .map_err(|e| McpError::internal_error(e.to_string(), None))?;
                Ok(ReadResourceResult::new(vec![ResourceContents::text(text, uri)]).into())
            }
            "audible://whispersync" => {
                let client = self.resolve_client(None)?;
                let positions = client
                    .get_all_whispersync_positions("in_progress", 100)
                    .await
                    .map_err(to_mcp_err)?;
                let text = serde_json::to_string_pretty(&positions)
                    .map_err(|e| McpError::internal_error(e.to_string(), None))?;
                Ok(ReadResourceResult::new(vec![ResourceContents::text(text, uri)]).into())
            }
            other => {
                if let Some(rest) = uri.strip_prefix("audible://book/") {
                    let client = self.resolve_client(None)?;
                    if let Some(raw_asin) = rest.strip_suffix("/chapters") {
                        let asin = validate_path_segment(raw_asin, "asin").map_err(to_mcp_err)?;
                        let val = client.get_book_chapters(asin).await.map_err(to_mcp_err)?;
                        let text = serde_json::to_string_pretty(&val)
                            .map_err(|e| McpError::internal_error(e.to_string(), None))?;
                        return Ok(ReadResourceResult::new(vec![
                            ResourceContents::text(text, uri).with_mime_type("application/json"),
                        ])
                        .into());
                    }
                    if let Some(raw_asin) = rest.strip_suffix("/annotations") {
                        let asin = validate_path_segment(raw_asin, "asin").map_err(to_mcp_err)?;
                        let val = client
                            .get_book_annotations(asin)
                            .await
                            .map_err(to_mcp_err)?;
                        let text = serde_json::to_string_pretty(&val)
                            .map_err(|e| McpError::internal_error(e.to_string(), None))?;
                        return Ok(ReadResourceResult::new(vec![
                            ResourceContents::text(text, uri).with_mime_type("application/json"),
                        ])
                        .into());
                    }
                    if let Some(raw_asin) = rest.strip_suffix("/notes.md") {
                        let asin = validate_path_segment(raw_asin, "asin").map_err(to_mcp_err)?;
                        let val = client
                            .export_annotations_markdown(asin)
                            .await
                            .map_err(to_mcp_err)?;
                        let md = val
                            .get("markdown")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string();
                        return Ok(ReadResourceResult::new(vec![
                            ResourceContents::text(md, uri).with_mime_type("text/markdown"),
                        ])
                        .into());
                    }
                    let asin = validate_path_segment(rest, "asin").map_err(to_mcp_err)?;
                    let val = client
                        .get_book_details(asin, true, true)
                        .await
                        .map_err(to_mcp_err)?;
                    let text = serde_json::to_string_pretty(&val)
                        .map_err(|e| McpError::internal_error(e.to_string(), None))?;
                    return Ok(ReadResourceResult::new(vec![
                        ResourceContents::text(text, uri).with_mime_type("application/json"),
                    ])
                    .into());
                }
                if let Some(rest) = uri.strip_prefix("audible://series/")
                    && let Some(raw_asin) = rest.strip_suffix("/progress")
                {
                    let asin =
                        validate_path_segment(raw_asin, "series_asin").map_err(to_mcp_err)?;
                    let client = self.resolve_client(None)?;
                    let val = client
                        .get_series_progress(asin, 50)
                        .await
                        .map_err(to_mcp_err)?;
                    let text = serde_json::to_string_pretty(&val)
                        .map_err(|e| McpError::internal_error(e.to_string(), None))?;
                    return Ok(ReadResourceResult::new(vec![
                        ResourceContents::text(text, uri).with_mime_type("application/json"),
                    ])
                    .into());
                }
                Err(McpError::resource_not_found(
                    format!("Unknown resource URI: {other}"),
                    None,
                ))
            }
        }
    }

    async fn list_prompts(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListPromptsResult, McpError> {
        Ok(ListPromptsResult::with_all_items(Self::builtin_prompts()))
    }

    async fn get_prompt(
        &self,
        request: GetPromptRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<GetPromptResponse, McpError> {
        let args = request.arguments.unwrap_or_default();
        let str_arg = |key: &str| -> Option<String> {
            args.get(key)
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from)
        };
        let profile_note = str_arg("profile")
            .map(|p| format!(" Use Audible profile `{p}`."))
            .unwrap_or_default();

        match request.name.as_str() {
            "continue_listening" => {
                let text = format!(
                    "Check my in-progress Audible audiobooks and current Whispersync playback positions using `get_all_whispersync_positions` (status='in_progress') and `get_listening_history` (limit=10).{profile_note} Summarize what I am currently listening to with exact timestamps, percentage complete, and remaining runtime, and ask which book I want to resume or sync."
                );
                Ok(
                    GetPromptResult::new(vec![PromptMessage::new_text(Role::User, text)])
                        .with_description(
                            "Summarize in-progress Audible books and Whispersync locations",
                        )
                        .into(),
                )
            }
            "study_notes" => {
                let asin = str_arg("asin").ok_or_else(|| {
                    McpError::invalid_params("Missing required prompt argument: 'asin'", None)
                })?;
                let asin = validate_path_segment(&asin, "asin").map_err(to_mcp_err)?;
                let focus_note = str_arg("focus")
                    .map(|f| format!(" Focus especially on: {f}."))
                    .unwrap_or_default();
                let text = format!(
                    "Fetch my bookmarks, notes, clips, and chapter structure for Audible ASIN `{asin}` using `export_annotations_markdown` and `get_book_details` (include_chapters=true).{profile_note}{focus_note} Organize the annotations chronologically by chapter into clean, structured study notes with key takeaways and exact timestamps."
                );
                Ok(
                    GetPromptResult::new(vec![PromptMessage::new_text(Role::User, text)])
                        .with_description(format!("Structured study notes for Audible book {asin}"))
                        .into(),
                )
            }
            "series_roadmap" => {
                let series_asin = str_arg("series_asin").ok_or_else(|| {
                    McpError::invalid_params(
                        "Missing required prompt argument: 'series_asin'",
                        None,
                    )
                })?;
                let series_asin =
                    validate_path_segment(&series_asin, "series_asin").map_err(to_mcp_err)?;
                let text = format!(
                    "Call `get_series_progress` for series ASIN `{series_asin}`.{profile_note} Present a complete reading-order roadmap showing which books I have finished, which are in progress (with Whispersync timestamp), which are owned/unstarted, and which titles are missing from my library, highlighting the next recommended book in sequence."
                );
                Ok(
                    GetPromptResult::new(vec![PromptMessage::new_text(Role::User, text)])
                        .with_description(format!("Series listening roadmap for {series_asin}"))
                        .into(),
                )
            }
            "next_listen" => {
                let mood_note = str_arg("mood")
                    .map(|m| format!(" Preference/mood: {m}."))
                    .unwrap_or_default();
                let text = format!(
                    "Help me pick my next Audible listen.{profile_note}{mood_note} Inspect my unstarted and in-progress library books (`get_library`), recent listening history (`get_listening_history`), and personalized recommendations (`get_recommendations`), then propose 3-5 top picks with runtime, narrator, and why each fits."
                );
                Ok(
                    GetPromptResult::new(vec![PromptMessage::new_text(Role::User, text)])
                        .with_description("Recommend the next Audible book to listen to")
                        .into(),
                )
            }
            other => Err(McpError::invalid_params(
                format!("Unknown prompt: '{other}'"),
                None,
            )),
        }
    }
}

/// Default maximum HTTP request body size (2 MiB).
#[cfg(not(target_arch = "wasm32"))]
pub const MAX_HTTP_BODY_BYTES: usize = 2 * 1024 * 1024;

/// Constant-time string comparison for bearer tokens / API keys.
#[cfg(not(target_arch = "wasm32"))]
pub fn constant_time_eq(a: &str, b: &str) -> bool {
    a.as_bytes().ct_eq(b.as_bytes()).into()
}

fn strip_host_port(raw: &str) -> String {
    let trimmed = raw.trim().to_ascii_lowercase();
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            return rest[..end].to_string();
        }
        return rest.to_string();
    }
    // Plain IPv6 without brackets has multiple colons; don't strip its segments.
    if trimmed.matches(':').count() > 1 {
        return trimmed;
    }
    trimmed
        .split_once(':')
        .map(|(h, _)| h.to_string())
        .unwrap_or(trimmed)
}

/// Returns `true` if `host` refers to a loopback address (`localhost`, `*.localhost`, `127.0.0.0/8`, `::1`).
pub fn is_loopback_host(host: &str) -> bool {
    let normalized = strip_host_port(host);
    if normalized == "localhost" || normalized.ends_with(".localhost") {
        return true;
    }
    normalized
        .parse::<IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

/// Refuse binding the HTTP MCP server to a non-loopback address without authentication
/// unless explicitly opted in via `--allow-unauthenticated` / `MCP_ALLOW_UNAUTHENTICATED=1`.
pub fn validate_http_bind_security(
    host: &str,
    has_auth_token: bool,
    allow_unauthenticated: bool,
) -> Result<(), String> {
    if !is_loopback_host(host) && !has_auth_token && !allow_unauthenticated {
        return Err(format!(
            "Refusing to bind HTTP MCP server to non-loopback address '{host}' without authentication. Set --api-key / MCP_API_KEY, or pass --allow-unauthenticated / MCP_ALLOW_UNAUTHENTICATED=1 to override."
        ));
    }
    Ok(())
}

/// Validate the HTTP `Host` header against loopback hosts and an optional explicit allowlist
/// to mitigate DNS-rebinding attacks.
pub fn validate_host_header(host_header: Option<&str>, allowed_hosts: &[String]) -> bool {
    let Some(raw) = host_header.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    if is_loopback_host(raw) {
        return true;
    }
    let normalized = strip_host_port(raw);
    allowed_hosts.iter().any(|allowed| {
        let a = allowed.trim();
        !a.is_empty() && (a.eq_ignore_ascii_case(raw) || strip_host_port(a) == normalized)
    })
}

/// Validate the HTTP `Origin` header for MCP Streamable HTTP requests.
///
/// - Absent `Origin` is permitted (non-browser / CLI MCP clients).
/// - When `allowed_origins` is empty, only loopback `http://` / `https://` origins are permitted.
/// - When `allowed_origins` is non-empty, `Origin` must match one of the configured origins.
pub fn validate_origin_header(origin_header: Option<&str>, allowed_origins: &[String]) -> bool {
    let Some(raw) = origin_header else {
        return true;
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("null") {
        return false;
    }
    let Ok(parsed) = url::Url::parse(trimmed) else {
        return false;
    };
    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        return false;
    }
    let Some(host) = parsed.host_str() else {
        return false;
    };
    if !allowed_origins.is_empty() {
        let normalized_origin = trimmed.trim_end_matches('/');
        return allowed_origins.iter().any(|allowed| {
            let a = allowed.trim().trim_end_matches('/');
            !a.is_empty() && normalized_origin.eq_ignore_ascii_case(a)
        });
    }
    is_loopback_host(host)
}

/// Configuration for the Streamable HTTP MCP Axum router.
#[cfg(not(target_arch = "wasm32"))]
#[derive(Clone, Default)]
pub struct HttpRouterConfig {
    pub bearer_token: Option<String>,
    pub allowed_origins: Vec<String>,
    pub allowed_hosts: Vec<String>,
    pub cancellation_token: Option<CancellationToken>,
}

/// Build an Axum HTTP router exposing Streamable HTTP MCP at `/mcp` and health checks at `/health`.
/// If `bearer_token` is `Some(token)`, all `/mcp` requests must include either
/// `Authorization: Bearer <token>` or `X-API-Key: <token>`.
#[cfg(not(target_arch = "wasm32"))]
pub fn build_http_router(server: AudibleMcpServer, bearer_token: Option<String>) -> Router {
    build_http_router_with_config(
        server,
        HttpRouterConfig {
            bearer_token,
            ..Default::default()
        },
    )
}

/// Build an Axum HTTP router with explicit Origin/Host validation, body limit, auth, and cancellation token.
#[cfg(not(target_arch = "wasm32"))]
pub fn build_http_router_with_config(server: AudibleMcpServer, config: HttpRouterConfig) -> Router {
    let server = server.with_http_mode(true);
    let lazy = server.is_lazy();
    let mut http_cfg = StreamableHttpServerConfig::default().disable_allowed_hosts();
    http_cfg.max_request_body_bytes = MAX_HTTP_BODY_BYTES;
    if let Some(ct) = config.cancellation_token {
        http_cfg = http_cfg.with_cancellation_token(ct);
    }

    let service = StreamableHttpService::new(
        move || Ok(server.clone()),
        LocalSessionManager::default().into(),
        http_cfg,
    );

    let allowed_origins = Arc::new(config.allowed_origins);
    let allowed_hosts = Arc::new(config.allowed_hosts);
    let expected_token = config.bearer_token.filter(|t| !t.is_empty()).map(Arc::new);

    let mcp_router = Router::new().nest_service("/mcp", service).layer(
        middleware::from_fn(move |req: Request<Body>, next: Next| {
            let allowed_origins = Arc::clone(&allowed_origins);
            let allowed_hosts = Arc::clone(&allowed_hosts);
            let expected_token = expected_token.clone();
            async move {
                let host_hdr = req
                    .headers()
                    .get(header::HOST)
                    .and_then(|v| v.to_str().ok());
                if !validate_host_header(host_hdr, &allowed_hosts) {
                    return (
                        StatusCode::FORBIDDEN,
                        axum::Json(json!({ "error": "Forbidden: invalid Host header" })),
                    )
                        .into_response();
                }

                let origin_hdr = match req.headers().get(header::ORIGIN) {
                    Some(v) => match v.to_str() {
                        Ok(s) => Some(s),
                        Err(_) => {
                            return (
                                StatusCode::FORBIDDEN,
                                axum::Json(json!({ "error": "Forbidden: malformed Origin header" })),
                            )
                                .into_response();
                        }
                    },
                    None => None,
                };
                if !validate_origin_header(origin_hdr, &allowed_origins) {
                    return (
                        StatusCode::FORBIDDEN,
                        axum::Json(json!({ "error": "Forbidden: Origin not allowed" })),
                    )
                        .into_response();
                }

                if let Some(expected) = expected_token {
                    let bearer_ok = req
                        .headers()
                        .get(header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .and_then(|v| v.strip_prefix("Bearer "))
                        .map(|tok| constant_time_eq(tok, expected.as_str()))
                        .unwrap_or(false);
                    let api_key_ok = req
                        .headers()
                        .get("x-api-key")
                        .and_then(|v| v.to_str().ok())
                        .map(|tok| constant_time_eq(tok, expected.as_str()))
                        .unwrap_or(false);
                    if !bearer_ok && !api_key_ok {
                        return (
                            StatusCode::UNAUTHORIZED,
                            axum::Json(
                                json!({ "error": "Unauthorized: invalid or missing API key / Bearer token" }),
                            ),
                        )
                            .into_response();
                    }
                }

                next.run(req).await
            }
        }),
    );

    let health_router = Router::new().route(
        "/health",
        get(move || async move {
            axum::Json(json!({
                "status": "ok",
                "server": "audible-mcp",
                "version": env!("CARGO_PKG_VERSION"),
                "lazy": lazy,
            }))
        }),
    );

    health_router
        .merge(mcp_router)
        .layer(DefaultBodyLimit::max(MAX_HTTP_BODY_BYTES))
}

#[cfg(test)]
mod begin_login_tests {
    use super::*;

    #[tokio::test]
    async fn begin_login_link_only_returns_oauth_url_without_launching() {
        let server = AudibleMcpServer::new();
        let res = server
            .begin_login(Parameters(BeginLoginParams {
                locale: Some("uk".to_string()),
                with_username: false,
                launch_browser: false,
            }))
            .await
            .expect("begin_login should succeed");
        let text = res
            .content
            .first()
            .and_then(|c| c.as_text())
            .map(|t| t.text.as_str())
            .expect("text content");
        let body: serde_json::Value = serde_json::from_str(text).expect("valid json");
        assert_eq!(body["state"], "link_ready");
        assert_eq!(body["launched"], false);
        assert_eq!(body["locale"], "uk");
        assert!(
            body["oauth_url"]
                .as_str()
                .unwrap_or("")
                .starts_with("https://www.amazon.co.uk/ap/signin?")
        );
    }
}
