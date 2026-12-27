use std::collections::HashMap;
use std::sync::{Arc, RwLock};

#[cfg(not(target_arch = "wasm32"))]
use axum::Router;
#[cfg(not(target_arch = "wasm32"))]
use axum::body::Body;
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
    CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, Implementation,
    JsonObject, ListResourcesResult, ListToolsResult, PaginatedRequestParams,
    ReadResourceRequestParams, ReadResourceResponse, ReadResourceResult, Resource,
    ResourceContents, ServerCapabilities, ServerConfig, Tool,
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

use crate::auth::list_profiles_info;
use crate::client::{
    AudibleClient, CatalogQuery, LibraryQuery, WhispersyncSyncRequest, parse_hms_to_ms,
};
use crate::error::AudibleError;
use crate::player::AudioPlayerHandle;

fn to_mcp_err(e: AudibleError) -> McpError {
    McpError::internal_error(e.to_string(), None)
}

fn json_result(val: Value) -> Result<CallToolResult, McpError> {
    let text = serde_json::to_string_pretty(&val)
        .map_err(|e| McpError::internal_error(e.to_string(), None))?;
    Ok(CallToolResult::success(vec![ContentBlock::text(text)]))
}

// ---------------------------------------------------------------------------
// Tool Parameter Schemas
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct ProfileOnlyParams {
    /// Optional audible profile name from config.toml.
    pub profile: Option<String>,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct GetLibraryParams {
    /// Case-insensitive text search across title, subtitle, authors, narrators, and series.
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
    /// HTTP method: 'GET', 'POST', 'PUT', or 'DELETE' (default 'GET').
    pub method: Option<String>,
    /// Optional query parameters map.
    pub params: Option<HashMap<String, String>>,
    /// Optional JSON request body for POST/PUT.
    pub body: Option<Value>,
    /// Optional audible profile name.
    pub profile: Option<String>,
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
    /// Lazily populated cache of AudibleClient instances keyed by profile name ("" = default).
    client_cache: Arc<RwLock<HashMap<String, Arc<AudibleClient>>>>,
    /// Local DRM-free audio player handle (lazy audio device init).
    player: AudioPlayerHandle,
    /// When true, `tools/list` exposes only 3 lightweight meta-tools (`search_tools`, `describe_tool`, `call_tool`).
    lazy: bool,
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
            client_cache: Arc::new(RwLock::new(HashMap::new())),
            player: AudioPlayerHandle::new(),
            lazy: false,
        }
    }

    pub fn with_client(client: AudibleClient) -> Self {
        Self {
            tool_router: Self::tool_router(),
            fixed_client: Some(Arc::new(client)),
            client_cache: Arc::new(RwLock::new(HashMap::new())),
            player: AudioPlayerHandle::new(),
            lazy: false,
        }
    }

    pub fn with_lazy(mut self, lazy: bool) -> Self {
        self.lazy = lazy;
        self
    }

    pub fn is_lazy(&self) -> bool {
        self.lazy
    }

    /// Number of lazily cached `AudibleClient` instances (0 immediately after startup).
    pub fn cached_client_count(&self) -> usize {
        self.client_cache.read().map(|m| m.len()).unwrap_or(0)
    }

    fn resolve_client(&self, profile: Option<&str>) -> Result<Arc<AudibleClient>, McpError> {
        if let Some(c) = &self.fixed_client {
            return Ok(Arc::clone(c));
        }
        let key = profile.unwrap_or("").to_string();
        if let Ok(cache) = self.client_cache.read()
            && let Some(cached) = cache.get(&key)
        {
            return Ok(Arc::clone(cached));
        }
        let client = Arc::new(AudibleClient::from_env_or_profile(profile).map_err(to_mcp_err)?);
        if let Ok(mut cache) = self.client_cache.write() {
            cache.insert(key, Arc::clone(&client));
        }
        Ok(client)
    }

    fn lazy_meta_tools() -> Vec<Tool> {
        let search_schema = schema_for_input::<SearchToolsParams>().expect("valid schema");
        let describe_schema = schema_for_input::<DescribeToolParams>().expect("valid schema");
        let call_schema = schema_for_input::<CallToolMetaParams>().expect("valid schema");

        vec![
            Tool::new(
                "search_tools",
                "Search available Audible MCP tools by keyword (or omit query to list all tool names and short descriptions).",
                search_schema,
            ),
            Tool::new(
                "describe_tool",
                "Get the full description and JSON input schema for a specific Audible MCP tool by name.",
                describe_schema,
            ),
            Tool::new(
                "call_tool",
                "Invoke any Audible MCP tool by name with its JSON arguments.",
                call_schema,
            ),
        ]
    }
}

#[tool_router]
impl AudibleMcpServer {
    // --- Account & Profiles ---

    #[tool(
        description = "List configured Audible profiles (~/.audible/config.toml) and auth environment variables without exposing secrets."
    )]
    async fn list_profiles(&self) -> Result<CallToolResult, McpError> {
        json_result(list_profiles_info())
    }

    #[tool(
        description = "Get active Audible account details, locale, membership status, and subscription info."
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
        description = "Browse and filter your Audible library by query, author, series, genre, or completion status."
    )]
    async fn get_library(
        &self,
        Parameters(p): Parameters<GetLibraryParams>,
    ) -> Result<CallToolResult, McpError> {
        let client = self.resolve_client(p.profile.as_deref())?;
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
        let res = client.get_library(&q).await.map_err(to_mcp_err)?;
        json_result(res)
    }

    #[tool(
        description = "Get full metadata for an Audible book by ASIN (checks library first, falls back to catalog). Optionally includes chapters and annotations."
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
        description = "Get chapter list, durations, start offsets, and last listening position for an owned Audible book."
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
        description = "Get bookmarks, notes, clips, and last position heard for an owned Audible book via FionaCDE Sidecar."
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
        description = "Create a bookmark, note, or clip annotation for an owned Audible book in FionaCDE Sidecar."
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
        description = "Delete a bookmark, note, or clip annotation at a given position from an Audible book in FionaCDE Sidecar."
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
        description = "Play a local DRM-free audio file (.mp3, .m4a, .m4b, .flac, .wav, .ogg) with optional automatic Whispersync start position."
    )]
    async fn player_play(
        &self,
        Parameters(p): Parameters<PlayerPlayParams>,
    ) -> Result<CallToolResult, McpError> {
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
            .play(
                std::path::PathBuf::from(&p.file_path),
                p.asin,
                start_ms,
                p.speed,
                p.volume,
            )
            .map_err(to_mcp_err)?;
        json_result(json!({
            "player": status,
            "synced_from_whispersync": whispersync_source.is_some(),
            "whispersync": whispersync_source,
        }))
    }

    #[tool(
        description = "Pause local audio playback and optionally sync the current position back to Audible Whispersync."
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

    #[tool(description = "Resume paused local audio playback.")]
    async fn player_resume(&self) -> Result<CallToolResult, McpError> {
        let status = self.player.resume().map_err(to_mcp_err)?;
        json_result(json!({ "player": status }))
    }

    #[tool(
        description = "Stop local audio playback and optionally push the final position back to Audible Whispersync."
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
        description = "Seek the local audio player by position_ms, position_hms ('1:23:45'), or 0-indexed chapter_index (when an ASIN is attached)."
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

    #[tool(description = "Set local audio playback speed (0.25 to 4.0, e.g. 1.25).")]
    async fn player_set_speed(
        &self,
        Parameters(p): Parameters<PlayerSpeedParams>,
    ) -> Result<CallToolResult, McpError> {
        let status = self.player.set_speed(p.speed).map_err(to_mcp_err)?;
        json_result(json!({ "player": status }))
    }

    #[tool(description = "Set local audio playback volume (0.0 to 2.0, where 1.0 is normal).")]
    async fn player_set_volume(
        &self,
        Parameters(p): Parameters<PlayerVolumeParams>,
    ) -> Result<CallToolResult, McpError> {
        let status = self.player.set_volume(p.volume).map_err(to_mcp_err)?;
        json_result(json!({ "player": status }))
    }

    #[tool(
        description = "Get current local audio player state, position, duration, speed, volume, and linked ASIN."
    )]
    async fn player_status(&self) -> Result<CallToolResult, McpError> {
        let status = self.player.status().map_err(to_mcp_err)?;
        json_result(json!({ "player": status }))
    }

    #[tool(description = "Mark an Audible book in your library as finished or unfinished.")]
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
        description = "Update the last listening position (in milliseconds) for a book in your Audible library via Whispersync (PUT /1.0/lastpositions/{asin})."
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
        description = "Get the full Whispersync playback location for a book (ms, seconds, H:MM:SS, percent complete, current chapter + offset, and ACR) across all Audible sync sources."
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
        description = "Sync a book's Whispersync playback location with Audible so other apps open at the exact same spot. Accepts position_ms, position_seconds, position_hms ('1:23:45'), or chapter_index + chapter offset, with strategy 'push', 'furthest', or 'pull'."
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
        description = "Batch-export Whispersync playback positions across your Audible library (sorted by most recently synced) for syncing with external audiobook apps."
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
        description = "Export a book's bookmarks, notes, and clips as formatted Markdown with timestamps and chapter names."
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
        description = "Download an Audible book's unencrypted companion PDF to a local file path."
    )]
    async fn download_companion_pdf(
        &self,
        Parameters(p): Parameters<DownloadAssetParams>,
    ) -> Result<CallToolResult, McpError> {
        let client = self.resolve_client(p.profile.as_deref())?;
        let res = client
            .download_companion_pdf(&p.asin, std::path::Path::new(&p.output_path))
            .await
            .map_err(to_mcp_err)?;
        json_result(res)
    }

    #[tool(description = "Download an Audible book's cover artwork image to a local file path.")]
    async fn download_cover(
        &self,
        Parameters(p): Parameters<DownloadAssetParams>,
    ) -> Result<CallToolResult, McpError> {
        let client = self.resolve_client(p.profile.as_deref())?;
        let res = client
            .download_cover(&p.asin, std::path::Path::new(&p.output_path))
            .await
            .map_err(to_mcp_err)?;
        json_result(res)
    }

    // --- Listening History, Positions, Stats & Badges ---

    #[tool(
        description = "Get books sorted by most recent listening activity with exact playback positions and timestamps."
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
        description = "Batch-fetch exact last listening positions and timestamps for a list of Audible ASINs."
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
        description = "Get aggregated Audible listening time stats (daily, monthly, and total)."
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

    #[tool(description = "Get Audible listening achievement badges and progress.")]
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
        description = "Search the Audible store catalog by keywords, title, author, narrator, or category."
    )]
    async fn search_catalog(
        &self,
        Parameters(p): Parameters<SearchCatalogParams>,
    ) -> Result<CallToolResult, McpError> {
        let client = self.resolve_client(p.profile.as_deref())?;
        let q = CatalogQuery {
            keywords: p.keywords,
            title: p.title,
            author: p.author,
            narrator: p.narrator,
            category_id: p.category_id,
            sort_by: p.sort_by.unwrap_or_else(|| "Relevance".into()),
            num_results: p.num_results.unwrap_or(20),
            page: p.page,
        };
        let res = client.search_catalog(&q).await.map_err(to_mcp_err)?;
        json_result(res)
    }

    #[tool(description = "Find audiobooks similar to a given ASIN.")]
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

    #[tool(description = "Get personalized Audible audiobook recommendations.")]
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

    #[tool(description = "Get listener reviews for an Audible book by ASIN.")]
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

    #[tool(description = "List Audible catalog categories and browse nodes.")]
    async fn get_categories(
        &self,
        Parameters(p): Parameters<ProfileOnlyParams>,
    ) -> Result<CallToolResult, McpError> {
        let client = self.resolve_client(p.profile.as_deref())?;
        let res = client.get_categories().await.map_err(to_mcp_err)?;
        json_result(res)
    }

    // --- Wishlist ---

    #[tool(description = "List all audiobooks in your Audible wishlist.")]
    async fn get_wishlist(
        &self,
        Parameters(p): Parameters<ProfileOnlyParams>,
    ) -> Result<CallToolResult, McpError> {
        let client = self.resolve_client(p.profile.as_deref())?;
        let res = client.get_wishlist().await.map_err(to_mcp_err)?;
        json_result(res)
    }

    #[tool(description = "Add an audiobook by ASIN to your Audible wishlist.")]
    async fn add_to_wishlist(
        &self,
        Parameters(p): Parameters<AsinParams>,
    ) -> Result<CallToolResult, McpError> {
        let client = self.resolve_client(p.profile.as_deref())?;
        let res = client.add_to_wishlist(&p.asin).await.map_err(to_mcp_err)?;
        json_result(res)
    }

    #[tool(description = "Remove an audiobook by ASIN from your Audible wishlist.")]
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

    #[tool(description = "List all custom collections (shelves) in your Audible library.")]
    async fn list_collections(
        &self,
        Parameters(p): Parameters<ProfileOnlyParams>,
    ) -> Result<CallToolResult, McpError> {
        let client = self.resolve_client(p.profile.as_deref())?;
        let res = client.list_collections().await.map_err(to_mcp_err)?;
        json_result(res)
    }

    #[tool(description = "Get all books in a specific Audible collection.")]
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

    #[tool(description = "Create a new custom collection (shelf) in your Audible library.")]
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

    #[tool(description = "Add one or more book ASINs to an Audible collection.")]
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

    #[tool(description = "Remove one or more book ASINs from an Audible collection.")]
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

    #[tool(description = "Update the name and/or description of an Audible collection.")]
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

    #[tool(description = "Delete an Audible collection (shelf) by collection ID.")]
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

    #[tool(description = "Remove an Audible Plus/AYCL or removable title from your library.")]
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

    #[tool(description = "List episodes for a podcast series by parent ASIN.")]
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

    #[tool(description = "Get companion PDF and supplementary material URLs for an Audible book.")]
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
        description = "Request an audiobook content license (AAXC/ADRM or AAX/MPEG) and optionally decrypt the ADRM voucher to extract key & IV."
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
        description = "Retrieve the 8-character hex activation bytes for decrypting legacy .aax audiobooks."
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

    #[tool(description = "Get Audible credit balance and subscription credit details.")]
    async fn get_credits(
        &self,
        Parameters(p): Parameters<ProfileOnlyParams>,
    ) -> Result<CallToolResult, McpError> {
        let client = self.resolve_client(p.profile.as_deref())?;
        let res = client.get_credits().await.map_err(to_mcp_err)?;
        json_result(res)
    }

    #[tool(description = "Get recent Audible customer orders and purchase history.")]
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

    #[tool(description = "Get Audible membership status, plan details, and renewal info.")]
    async fn get_membership_info(
        &self,
        Parameters(p): Parameters<ProfileOnlyParams>,
    ) -> Result<CallToolResult, McpError> {
        let client = self.resolve_client(p.profile.as_deref())?;
        let res = client.get_membership_info().await.map_err(to_mcp_err)?;
        json_result(res)
    }

    #[tool(
        description = "Get the Amazon/Audible OAuth user profile (name, email, user_id), refreshing OAuth tokens automatically if needed."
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
        description = "Refresh the stored OAuth access token using the refresh token and optionally persist it to disk."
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

    #[tool(description = "Get detailed Audible store catalog metadata for a single product ASIN.")]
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
        description = "Fetch an Audible series and all its child books sorted by sequence number."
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

    #[tool(description = "Browse Audible bestsellers, optionally filtered by category ID.")]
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

    #[tool(description = "Browse Audible new releases, optionally filtered by category ID.")]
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
        description = "Call any read-only (GET) Audible API endpoint directly with automatic ADP request signing. Mutating/purchasing methods are disabled in MCP."
    )]
    async fn audible_api_request(
        &self,
        Parameters(p): Parameters<RawApiRequestParams>,
    ) -> Result<CallToolResult, McpError> {
        let method = p.method.as_deref().unwrap_or("GET");
        if !method.trim().eq_ignore_ascii_case("GET") {
            return Err(McpError::invalid_params(
                format!(
                    "audible_api_request in MCP is read-only (GET only) to prevent unintended purchases or account mutations; got '{method}'."
                ),
                None,
            ));
        }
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
            Ok(ListToolsResult::with_all_items(self.tool_router.list_all()))
        }
    }

    fn get_tool(&self, name: &str) -> Option<Tool> {
        if self.lazy
            && let Some(meta) = Self::lazy_meta_tools().into_iter().find(|t| t.name == name)
        {
            return Some(meta);
        }
        self.tool_router.get(name).cloned()
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        if self.lazy {
            match request.name.as_ref() {
                "search_tools" => {
                    let params: SearchToolsParams = request
                        .arguments
                        .map(|obj| serde_json::from_value(Value::Object(obj)))
                        .transpose()
                        .map_err(|e| McpError::invalid_params(e.to_string(), None))?
                        .unwrap_or_default();
                    let q = params.query.as_deref().map(|s| s.to_ascii_lowercase());
                    let all_tools = self.tool_router.list_all();
                    let matches: Vec<Value> = all_tools
                        .iter()
                        .filter(|t| {
                            if let Some(ref ql) = q {
                                let name_match = t.name.to_ascii_lowercase().contains(ql);
                                let desc_match = t
                                    .description
                                    .as_deref()
                                    .unwrap_or("")
                                    .to_ascii_lowercase()
                                    .contains(ql);
                                name_match || desc_match
                            } else {
                                true
                            }
                        })
                        .map(|t| {
                            json!({
                                "name": t.name,
                                "description": t.description,
                            })
                        })
                        .collect();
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
                    let tool = self.tool_router.get(&params.name).ok_or_else(|| {
                        McpError::invalid_params(
                            format!("Unknown Audible tool: '{}'", params.name),
                            None,
                        )
                    })?;
                    let res = json_result(json!({
                        "name": tool.name,
                        "description": tool.description,
                        "input_schema": tool.schema_as_json_value(),
                    }))?;
                    return Ok(res.into());
                }
                "call_tool" => {
                    let params: CallToolMetaParams = serde_json::from_value(Value::Object(
                        request.arguments.unwrap_or_default(),
                    ))
                    .map_err(|e| McpError::invalid_params(e.to_string(), None))?;
                    let mut inner = CallToolRequestParams::new(params.name);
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
            .with_description(
                "Configured Audible profiles (~/.audible/config.toml) and auth env status.",
            )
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

    async fn read_resource(
        &self,
        request: ReadResourceRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<ReadResourceResponse, McpError> {
        let uri = request.uri.as_str();
        match uri {
            "audible://profiles" => {
                let text = serde_json::to_string_pretty(&list_profiles_info())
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
            other => Err(McpError::resource_not_found(
                format!("Unknown resource URI: {other}"),
                None,
            )),
        }
    }
}

/// Build an Axum HTTP router exposing Streamable HTTP MCP at `/mcp` and health checks at `/health`.
/// If `bearer_token` is `Some(token)`, all `/mcp` requests must include either
/// `Authorization: Bearer <token>` or `X-API-Key: <token>`.
#[cfg(not(target_arch = "wasm32"))]
pub fn build_http_router(server: AudibleMcpServer, bearer_token: Option<String>) -> Router {
    let lazy = server.is_lazy();
    let service = StreamableHttpService::new(
        move || Ok(server.clone()),
        LocalSessionManager::default().into(),
        StreamableHttpServerConfig::default(),
    );

    let mcp_router = Router::new().nest_service("/mcp", service);
    let mcp_router = if let Some(expected) = bearer_token.filter(|t| !t.is_empty()) {
        let expected = Arc::new(expected);
        mcp_router.layer(middleware::from_fn(
            move |req: Request<Body>, next: Next| {
                let expected = Arc::clone(&expected);
                async move {
                    let bearer_ok = req
                        .headers()
                        .get(header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .and_then(|v| v.strip_prefix("Bearer "))
                        .map(|tok| tok == expected.as_str())
                        .unwrap_or(false);
                    let api_key_ok = req
                        .headers()
                        .get("x-api-key")
                        .and_then(|v| v.to_str().ok())
                        .map(|tok| tok == expected.as_str())
                        .unwrap_or(false);
                    if bearer_ok || api_key_ok {
                        next.run(req).await
                    } else {
                        (
                            StatusCode::UNAUTHORIZED,
                            axum::Json(
                                json!({ "error": "Unauthorized: invalid or missing API key / Bearer token" }),
                            ),
                        )
                            .into_response()
                    }
                }
            },
        ))
    } else {
        mcp_router
    };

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

    health_router.merge(mcp_router)
}
