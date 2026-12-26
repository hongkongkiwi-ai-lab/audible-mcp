use std::collections::HashMap;
use std::sync::Arc;

use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{
    CallToolResult, ContentBlock, Implementation, ListResourcesResult, PaginatedRequestParams,
    ReadResourceRequestParams, ReadResourceResponse, ReadResourceResult, Resource,
    ResourceContents, ServerCapabilities, ServerConfig,
};
use rmcp::service::RequestContext;
use rmcp::{ErrorData as McpError, RoleServer, ServerHandler, tool, tool_handler, tool_router};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::auth::list_profiles_info;
use crate::client::{AudibleClient, CatalogQuery, LibraryQuery};
use crate::error::AudibleError;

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

// ---------------------------------------------------------------------------
// MCP Server Handler
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct AudibleMcpServer {
    tool_router: ToolRouter<Self>,
    /// Optional fixed client override (used in integration tests with wiremock).
    fixed_client: Option<Arc<AudibleClient>>,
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
        }
    }

    pub fn with_client(client: AudibleClient) -> Self {
        Self {
            tool_router: Self::tool_router(),
            fixed_client: Some(Arc::new(client)),
        }
    }

    fn resolve_client(&self, profile: Option<&str>) -> Result<AudibleClient, McpError> {
        if let Some(c) = &self.fixed_client {
            return Ok((**c).clone());
        }
        AudibleClient::from_env_or_profile(profile).map_err(to_mcp_err)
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
        description = "Update the last listening position (in milliseconds) for a book in your Audible library."
    )]
    async fn update_last_position(
        &self,
        Parameters(p): Parameters<UpdateLastPositionParams>,
    ) -> Result<CallToolResult, McpError> {
        let client = self.resolve_client(p.profile.as_deref())?;
        let res = client
            .update_last_position(&p.asin, p.position_ms)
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

    // --- Power-user Raw API Escape Hatch ---

    #[tool(
        description = "Call any Audible API endpoint directly with automatic ADP request signing."
    )]
    async fn audible_api_request(
        &self,
        Parameters(p): Parameters<RawApiRequestParams>,
    ) -> Result<CallToolResult, McpError> {
        let client = self.resolve_client(p.profile.as_deref())?;
        let res = client
            .raw_api_request(
                &p.path,
                p.method.as_deref().unwrap_or("GET"),
                p.params.as_ref(),
                p.body.as_ref(),
            )
            .await
            .map_err(to_mcp_err)?;
        json_result(res)
    }
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for AudibleMcpServer {
    fn get_info(&self) -> ServerConfig {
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
        .with_instructions(
            "Pure-Rust Audible MCP server for browsing and managing an Audible account: library books, listening history, playback positions, listening stats, badges, chapters, bookmarks/notes, wishlist, collections/shelves, and catalog search.",
        )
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
        Ok(ListResourcesResult::with_all_items(vec![profiles, summary]))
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
            other => Err(McpError::resource_not_found(
                format!("Unknown resource URI: {other}"),
                None,
            )),
        }
    }
}
