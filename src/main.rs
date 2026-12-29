use std::io::{self, Write};
use std::path::PathBuf;
use std::time::Duration;

use anyhow::Result;
use clap::{Parser, Subcommand, ValueEnum};
use rmcp::ServiceExt;
use tokio_util::sync::CancellationToken;
use tracing_subscriber::EnvFilter;

use audible_mcp::auth::{
    build_oauth_session, convert_auth_file, default_config_dir, extract_authorization_code,
    list_profiles_info, load_authenticator, register_device, remove_profile_from_config,
    save_profile_to_config,
};
use audible_mcp::client::{AudibleClient, WhispersyncSyncRequest, parse_hms_to_ms};
use audible_mcp::crypto::AuthFileFormat;
use audible_mcp::locale::Locale;
use audible_mcp::player::AudioPlayerHandle;
use audible_mcp::server::{
    AudibleMcpServer, HttpRouterConfig, build_http_router_with_config, validate_http_bind_security,
};

#[derive(Parser)]
#[command(
    name = "audible-mcp",
    version,
    about = "Pure-Rust Audible MCP server and CLI"
)]
struct Cli {
    /// Route outbound HTTP/HTTPS requests through a proxy (HTTP, HTTPS, SOCKS4/5).
    /// Overrides MCP_PROXY, HTTP_PROXY, HTTPS_PROXY, ALL_PROXY, and SOCKS_PROXY.
    #[arg(long, global = true, value_name = "URL")]
    proxy: Option<String>,
    /// Comma-separated hosts/domains to bypass the proxy (overrides NO_PROXY).
    #[arg(long, global = true, value_name = "LIST")]
    no_proxy: Option<String>,
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Copy, Clone, Debug, ValueEnum)]
enum Transport {
    Stdio,
    #[value(alias = "http")]
    StreamableHttp,
}

#[derive(Copy, Clone, Debug, ValueEnum)]
enum EncryptFormat {
    /// JSON envelope encryption (audible-cli default).
    Json,
    /// Raw binary bytes encryption (audible Python `encryption="bytes"`).
    Bytes,
}

#[derive(Subcommand)]
enum Commands {
    /// Run the Audible MCP server (default: stdio).
    Serve {
        /// MCP transport protocol ('stdio' or 'http' / 'streamable-http').
        #[arg(long, value_enum, default_value_t = Transport::Stdio)]
        transport: Transport,
        /// Host to bind when using streamable-http transport.
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
        /// Port to bind when using streamable-http transport.
        #[arg(long, default_value_t = 8000)]
        port: u16,
        /// Enable lazy tool-loading mode (exposes only 3 meta-tools: search_tools, describe_tool, call_tool).
        #[arg(long, env = "AUDIBLE_MCP_LAZY", default_value_t = false)]
        lazy: bool,
        /// Optional API key / Bearer token required on HTTP /mcp requests
        /// (accepts `Authorization: Bearer <key>` or `X-API-Key: <key>`).
        #[arg(long = "api-key", visible_alias = "bearer-token", env = "MCP_API_KEY")]
        api_key: Option<String>,
        /// Allow binding HTTP transport to a non-loopback address without --api-key / MCP_API_KEY.
        #[arg(long, env = "MCP_ALLOW_UNAUTHENTICATED", default_value_t = false)]
        allow_unauthenticated: bool,
        /// Allowed Origin header values for HTTP /mcp requests (comma-separated or repeatable).
        /// When omitted, only absent Origin or loopback origins are permitted.
        #[arg(
            long = "allowed-origin",
            env = "MCP_ALLOWED_ORIGINS",
            value_delimiter = ','
        )]
        allowed_origins: Vec<String>,
        /// Additional allowed Host header values for HTTP /mcp requests (comma-separated or repeatable).
        /// Loopback hosts are always allowed.
        #[arg(
            long = "allowed-host",
            env = "MCP_ALLOWED_HOSTS",
            value_delimiter = ','
        )]
        allowed_hosts: Vec<String>,
        /// Allowed local directory for MCP file-system tools (download_companion_pdf, download_cover, download_audiobook, player_play).
        /// Required to enable file-system tools over HTTP transport.
        #[arg(long, env = "AUDIBLE_MCP_ALLOWED_DIR")]
        allowed_dir: Option<PathBuf>,
    },
    /// Probe the HTTP MCP server /health endpoint (for container HEALTHCHECK).
    Healthcheck {
        /// Health endpoint URL to check.
        #[arg(long, default_value = "http://127.0.0.1:8000/health")]
        url: String,
    },
    /// Interactive pure-Rust OAuth PKCE browser login for Audible.
    #[command(visible_alias = "login")]
    Auth {
        /// Audible marketplace country code (us, uk, de, fr, ca, it, au, in, jp, es, br).
        #[arg(long, default_value = "us")]
        locale: String,
        /// Profile name to save in ~/.audible/config.toml.
        #[arg(long, default_value = "default")]
        profile: String,
        /// Sign in using a legacy Audible username instead of Amazon email (US/UK/DE only).
        #[arg(long, default_value_t = false)]
        with_username: bool,
        /// Optional explicit output path for the auth JSON file.
        #[arg(long)]
        output: Option<PathBuf>,
        /// Encrypt the saved auth file with a password (AES-256-CBC, audible-cli compatible).
        #[arg(long, default_value_t = false)]
        encrypt: bool,
        /// Encryption format when --encrypt is set ('json' or 'bytes').
        #[arg(long, value_enum, default_value_t = EncryptFormat::Json)]
        format: EncryptFormat,
        /// Optional encryption password (otherwise prompted interactively if --encrypt is set).
        #[arg(long, env = "AUDIBLE_AUTH_PASSWORD")]
        password: Option<String>,
        /// Automatically open the OAuth sign-in URL in the default local browser (omit to only print the URL).
        #[arg(long, default_value_t = false)]
        launch_browser: bool,
    },
    /// Inspect configured Audible profiles and optionally verify live API access.
    Doctor {
        /// Profile name to check (defaults to primary profile or AUDIBLE_AUTH_FILE).
        #[arg(long)]
        profile: Option<String>,
        /// Perform a live signed API call to verify credentials.
        #[arg(long, default_value_t = false)]
        verify_api: bool,
        /// Optional decryption password for encrypted auth files.
        #[arg(long, env = "AUDIBLE_AUTH_PASSWORD")]
        password: Option<String>,
    },
    /// Deregister this Audible device from Amazon (and optionally purge local credentials).
    #[command(visible_alias = "logout")]
    Deregister {
        /// Profile name to deregister.
        #[arg(long)]
        profile: Option<String>,
        /// Deregister all existing Audible devices on this account.
        #[arg(long, default_value_t = false)]
        all: bool,
        /// Also delete the local auth file and remove the profile from config.toml after deregistering.
        #[arg(long, default_value_t = false)]
        purge: bool,
        /// Optional decryption password for encrypted auth files.
        #[arg(long, env = "AUDIBLE_AUTH_PASSWORD")]
        password: Option<String>,
    },
    /// Encrypt an existing Audible auth file (plaintext -> json or bytes encrypted).
    Encrypt {
        /// Path to the existing auth file.
        #[arg(long)]
        input: PathBuf,
        /// Optional output path (defaults to overwriting input in place).
        #[arg(long)]
        output: Option<PathBuf>,
        /// Target encryption format ('json' or 'bytes').
        #[arg(long, value_enum, default_value_t = EncryptFormat::Json)]
        format: EncryptFormat,
        /// Encryption password (if omitted, prompted interactively).
        #[arg(long, env = "AUDIBLE_AUTH_PASSWORD")]
        password: Option<String>,
        /// Existing decryption password if the input file is already encrypted.
        #[arg(long)]
        input_password: Option<String>,
    },
    /// Decrypt an encrypted Audible auth file (json or bytes -> plaintext JSON).
    Decrypt {
        /// Path to the encrypted auth file.
        #[arg(long)]
        input: PathBuf,
        /// Optional output path (defaults to overwriting input in place).
        #[arg(long)]
        output: Option<PathBuf>,
        /// Decryption password (if omitted, prompted interactively).
        #[arg(long, env = "AUDIBLE_AUTH_PASSWORD")]
        password: Option<String>,
    },
    /// Read or sync Whispersync playback locations across apps.
    Sync {
        /// Audible product ASIN (omit with --all to export all library positions).
        asin: Option<String>,
        /// Export Whispersync positions for all matching books in your library.
        #[arg(long, default_value_t = false)]
        all: bool,
        /// Library filter when using --all ('in_progress', 'started', 'finished', 'all').
        #[arg(long, default_value = "in_progress")]
        status: String,
        /// Max books to return with --all.
        #[arg(long, default_value_t = 100)]
        limit: usize,
        /// Target playback position in milliseconds.
        #[arg(long)]
        ms: Option<i64>,
        /// Target playback position in seconds (float supported).
        #[arg(long)]
        seconds: Option<f64>,
        /// Target playback position as 'H:MM:SS' or 'MM:SS'.
        #[arg(long)]
        hms: Option<String>,
        /// 0-indexed chapter number to sync to.
        #[arg(long)]
        chapter: Option<usize>,
        /// Offset within --chapter in 'MM:SS' or 'H:MM:SS'.
        #[arg(long)]
        chapter_offset_hms: Option<String>,
        /// Sync strategy: 'push' (default when position given), 'furthest', or 'pull'.
        #[arg(long)]
        strategy: Option<String>,
        /// Optional Audible Content Reference (ACR).
        #[arg(long)]
        acr: Option<String>,
        /// Profile name from ~/.audible/config.toml.
        #[arg(long)]
        profile: Option<String>,
        /// Optional decryption password for encrypted auth files.
        #[arg(long, env = "AUDIBLE_AUTH_PASSWORD")]
        password: Option<String>,
    },
    /// Export a book's bookmarks, notes, and clips as Markdown.
    ExportNotes {
        /// Audible product ASIN.
        asin: String,
        /// Optional output Markdown file path (prints to stdout if omitted).
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Profile name from ~/.audible/config.toml.
        #[arg(long)]
        profile: Option<String>,
        /// Optional decryption password for encrypted auth files.
        #[arg(long, env = "AUDIBLE_AUTH_PASSWORD")]
        password: Option<String>,
    },
    /// Search bookmarks, notes, and clips across your Audible library.
    SearchNotes {
        /// Case-insensitive text search across note/bookmark text, book title, and authors.
        #[arg(short, long)]
        query: Option<String>,
        /// Optional explicit ASIN(s) to scan (omit to scan library books matching --status).
        #[arg(long)]
        asins: Vec<String>,
        /// Library filter when --asins is omitted ('started', 'in_progress', 'finished', 'all').
        #[arg(long, default_value = "started")]
        status: String,
        /// Optional annotation type filter ('bookmark', 'note', or 'clip').
        #[arg(long)]
        kind: Option<String>,
        /// Maximum matching annotations to return.
        #[arg(long, default_value_t = 50)]
        limit: usize,
        /// Profile name from ~/.audible/config.toml.
        #[arg(long)]
        profile: Option<String>,
        /// Optional decryption password for encrypted auth files.
        #[arg(long, env = "AUDIBLE_AUTH_PASSWORD")]
        password: Option<String>,
    },
    /// Inspect reading progress across an Audible series (owned, finished, missing, and next up).
    Series {
        /// Audible series ASIN.
        series_asin: String,
        /// Max books to inspect in the series (1-50).
        #[arg(long, default_value_t = 50)]
        limit: usize,
        /// Profile name from ~/.audible/config.toml.
        #[arg(long)]
        profile: Option<String>,
        /// Optional decryption password for encrypted auth files.
        #[arg(long, env = "AUDIBLE_AUTH_PASSWORD")]
        password: Option<String>,
    },
    /// Download a book's unencrypted companion PDF.
    DownloadPdf {
        /// Audible product ASIN.
        asin: String,
        /// Destination file path on disk.
        #[arg(short, long)]
        output: PathBuf,
        /// Profile name from ~/.audible/config.toml.
        #[arg(long)]
        profile: Option<String>,
        /// Optional decryption password for encrypted auth files.
        #[arg(long, env = "AUDIBLE_AUTH_PASSWORD")]
        password: Option<String>,
    },
    /// Download a book's cover artwork image.
    DownloadCover {
        /// Audible product ASIN.
        asin: String,
        /// Destination file path on disk.
        #[arg(short, long)]
        output: PathBuf,
        /// Profile name from ~/.audible/config.toml.
        #[arg(long)]
        profile: Option<String>,
        /// Optional decryption password for encrypted auth files.
        #[arg(long, env = "AUDIBLE_AUTH_PASSWORD")]
        password: Option<String>,
    },
    /// Download an owned audiobook, decrypt it, and convert to MP3/M4B/M4A/FLAC/WAV/OGG/OPUS with ffmpeg.
    DownloadAudio {
        /// Audible product ASIN.
        asin: String,
        /// Destination file path on disk (never overwritten).
        #[arg(short, long)]
        output: PathBuf,
        /// Output format: mp3, m4b, m4a, flac, wav, ogg, opus. Inferred from output extension when omitted; required if it has no supported extension.
        #[arg(long)]
        format: Option<String>,
        /// Lossy audio bitrate such as '128k' or '192k' (defaults: 128k MP3/OGG, 96k OPUS).
        #[arg(long)]
        bitrate: Option<String>,
        /// Audio quality: High (default) or Normal.
        #[arg(long, default_value = "High")]
        quality: String,
        /// DRM type: auto (default), Adrm (AAXC), or Mpeg (legacy AAX).
        #[arg(long)]
        drm_type: Option<String>,
        /// Profile name from ~/.audible/config.toml.
        #[arg(long)]
        profile: Option<String>,
        /// Optional decryption password for encrypted auth files.
        #[arg(long, env = "AUDIBLE_AUTH_PASSWORD")]
        password: Option<String>,
    },
    /// Create a bookmark, note, or clip annotation in Audible Sidecar.
    BookmarkAdd {
        /// Audible product ASIN.
        asin: String,
        /// Start position in milliseconds.
        #[arg(long)]
        ms: Option<i64>,
        /// Start position as 'H:MM:SS' or 'MM:SS'.
        #[arg(long)]
        hms: Option<String>,
        /// Optional end position in milliseconds (for clips).
        #[arg(long)]
        end_ms: Option<i64>,
        /// Annotation type: 'bookmark' (default), 'note', or 'clip'.
        #[arg(long, default_value = "bookmark")]
        kind: String,
        /// Optional note text.
        #[arg(long)]
        text: Option<String>,
        /// Profile name from ~/.audible/config.toml.
        #[arg(long)]
        profile: Option<String>,
        /// Optional decryption password for encrypted auth files.
        #[arg(long, env = "AUDIBLE_AUTH_PASSWORD")]
        password: Option<String>,
    },
    /// Delete a bookmark, note, or clip annotation at a position in Audible Sidecar.
    BookmarkDelete {
        /// Audible product ASIN.
        asin: String,
        /// Start position in milliseconds.
        #[arg(long)]
        ms: Option<i64>,
        /// Start position as 'H:MM:SS' or 'MM:SS'.
        #[arg(long)]
        hms: Option<String>,
        /// Optional filter: 'bookmark', 'note', or 'clip'.
        #[arg(long)]
        kind: Option<String>,
        /// Profile name from ~/.audible/config.toml.
        #[arg(long)]
        profile: Option<String>,
        /// Optional decryption password for encrypted auth files.
        #[arg(long, env = "AUDIBLE_AUTH_PASSWORD")]
        password: Option<String>,
    },
    /// Play a local DRM-free audio file (.mp3, .m4a, .m4b, .flac, .wav, .ogg) with optional Whispersync.
    Play {
        /// Path to the local DRM-free audio file.
        file: PathBuf,
        /// Optional Audible ASIN to sync start/stop position with Whispersync.
        #[arg(long)]
        asin: Option<String>,
        /// Start position in milliseconds (overrides Whispersync).
        #[arg(long)]
        ms: Option<i64>,
        /// Start position as 'H:MM:SS' or 'MM:SS' (overrides Whispersync).
        #[arg(long)]
        hms: Option<String>,
        /// Playback speed multiplier (0.25-4.0, default 1.0).
        #[arg(long, default_value_t = 1.0)]
        speed: f32,
        /// Playback volume multiplier (0.0-2.0, default 1.0).
        #[arg(long, default_value_t = 1.0)]
        volume: f32,
        /// Disable automatic Whispersync pull on start and push on exit.
        #[arg(long, default_value_t = false)]
        no_sync: bool,
        /// Profile name from ~/.audible/config.toml.
        #[arg(long)]
        profile: Option<String>,
        /// Optional decryption password for encrypted auth files.
        #[arg(long, env = "AUDIBLE_AUTH_PASSWORD")]
        password: Option<String>,
    },
}

fn prompt_password(prompt: &str) -> Result<String> {
    eprint!("{prompt}");
    io::stderr().flush()?;
    let mut pwd = String::new();
    io::stdin().read_line(&mut pwd)?;
    let trimmed = pwd.trim().to_string();
    if trimmed.is_empty() {
        anyhow::bail!("Password cannot be empty");
    }
    Ok(trimmed)
}

#[tokio::main]
async fn main() -> Result<()> {
    // Log to stderr so stdout remains clean for stdio MCP JSON-RPC frames.
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .with_writer(io::stderr)
        .with_ansi(false)
        .init();

    let cli = Cli::parse();
    audible_mcp::proxy::set_cli_overrides(cli.proxy, cli.no_proxy);

    let default_lazy = std::env::var("AUDIBLE_MCP_LAZY")
        .map(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false);
    let fallback_api_key = std::env::var("MCP_API_KEY")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| {
            std::env::var("AUDIBLE_MCP_AUTH_TOKEN")
                .ok()
                .filter(|s| !s.is_empty())
        });

    let default_allow_unauth = std::env::var("MCP_ALLOW_UNAUTHENTICATED")
        .map(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false);
    let default_allowed_dir = std::env::var("AUDIBLE_MCP_ALLOWED_DIR")
        .ok()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);

    match cli.command.unwrap_or(Commands::Serve {
        transport: Transport::Stdio,
        host: "127.0.0.1".into(),
        port: 8000,
        lazy: default_lazy,
        api_key: fallback_api_key.clone(),
        allow_unauthenticated: default_allow_unauth,
        allowed_origins: Vec::new(),
        allowed_hosts: Vec::new(),
        allowed_dir: default_allowed_dir,
    }) {
        Commands::Serve {
            transport,
            host,
            port,
            lazy,
            api_key,
            allow_unauthenticated,
            allowed_origins,
            allowed_hosts,
            allowed_dir,
        } => {
            let resolved_api_key = api_key.filter(|s| !s.is_empty()).or(fallback_api_key);
            run_serve(
                transport,
                &host,
                port,
                lazy,
                resolved_api_key,
                allow_unauthenticated,
                allowed_origins,
                allowed_hosts,
                allowed_dir,
            )
            .await
        }
        Commands::Healthcheck { url } => run_healthcheck(&url).await,
        Commands::Auth {
            locale,
            profile,
            with_username,
            output,
            encrypt,
            format,
            password,
            launch_browser,
        } => {
            run_auth(
                &locale,
                &profile,
                with_username,
                output,
                encrypt,
                format,
                password,
                launch_browser,
            )
            .await
        }
        Commands::Doctor {
            profile,
            verify_api,
            password,
        } => run_doctor(profile.as_deref(), verify_api, password.as_deref()).await,
        Commands::Deregister {
            profile,
            all,
            purge,
            password,
        } => run_deregister(profile.as_deref(), all, purge, password.as_deref()).await,
        Commands::Encrypt {
            input,
            output,
            format,
            password,
            input_password,
        } => run_encrypt(input, output, format, password, input_password),
        Commands::Decrypt {
            input,
            output,
            password,
        } => run_decrypt(input, output, password),
        Commands::Sync {
            asin,
            all,
            status,
            limit,
            ms,
            seconds,
            hms,
            chapter,
            chapter_offset_hms,
            strategy,
            acr,
            profile,
            password,
        } => {
            run_sync(
                asin,
                all,
                &status,
                limit,
                ms,
                seconds,
                hms,
                chapter,
                chapter_offset_hms,
                strategy,
                acr,
                profile.as_deref(),
                password.as_deref(),
            )
            .await
        }
        Commands::ExportNotes {
            asin,
            output,
            profile,
            password,
        } => run_export_notes(&asin, output, profile.as_deref(), password.as_deref()).await,
        Commands::SearchNotes {
            query,
            asins,
            status,
            kind,
            limit,
            profile,
            password,
        } => {
            run_search_notes(
                query.as_deref(),
                &asins,
                &status,
                kind.as_deref(),
                limit,
                profile.as_deref(),
                password.as_deref(),
            )
            .await
        }
        Commands::Series {
            series_asin,
            limit,
            profile,
            password,
        } => run_series(&series_asin, limit, profile.as_deref(), password.as_deref()).await,
        Commands::DownloadPdf {
            asin,
            output,
            profile,
            password,
        } => run_download_pdf(&asin, &output, profile.as_deref(), password.as_deref()).await,
        Commands::DownloadCover {
            asin,
            output,
            profile,
            password,
        } => run_download_cover(&asin, &output, profile.as_deref(), password.as_deref()).await,
        Commands::DownloadAudio {
            asin,
            output,
            format,
            bitrate,
            quality,
            drm_type,
            profile,
            password,
        } => {
            run_download_audio(
                &asin,
                &output,
                format.as_deref(),
                bitrate.as_deref(),
                &quality,
                drm_type.as_deref(),
                profile.as_deref(),
                password.as_deref(),
            )
            .await
        }
        Commands::BookmarkAdd {
            asin,
            ms,
            hms,
            end_ms,
            kind,
            text,
            profile,
            password,
        } => {
            run_bookmark_add(
                &asin,
                ms,
                hms.as_deref(),
                end_ms,
                &kind,
                text.as_deref(),
                profile.as_deref(),
                password.as_deref(),
            )
            .await
        }
        Commands::BookmarkDelete {
            asin,
            ms,
            hms,
            kind,
            profile,
            password,
        } => {
            run_bookmark_delete(
                &asin,
                ms,
                hms.as_deref(),
                kind.as_deref(),
                profile.as_deref(),
                password.as_deref(),
            )
            .await
        }
        Commands::Play {
            file,
            asin,
            ms,
            hms,
            speed,
            volume,
            no_sync,
            profile,
            password,
        } => {
            run_play(
                file,
                asin,
                ms,
                hms.as_deref(),
                speed,
                volume,
                no_sync,
                profile.as_deref(),
                password.as_deref(),
            )
            .await
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_serve(
    transport: Transport,
    host: &str,
    port: u16,
    lazy: bool,
    bearer_token: Option<String>,
    allow_unauthenticated: bool,
    allowed_origins: Vec<String>,
    allowed_hosts: Vec<String>,
    allowed_dir: Option<PathBuf>,
) -> Result<()> {
    let server = AudibleMcpServer::new()
        .with_lazy(lazy)
        .with_allowed_dir(allowed_dir);
    match transport {
        Transport::Stdio => {
            let service = server.serve(rmcp::transport::stdio()).await?;
            service.waiting().await?;
        }
        Transport::StreamableHttp => {
            let has_auth = bearer_token.as_deref().is_some_and(|t| !t.is_empty());
            validate_http_bind_security(host, has_auth, allow_unauthenticated)
                .map_err(anyhow::Error::msg)?;
            let addr = format!("{host}:{port}");
            let cancel_token = CancellationToken::new();
            let router = build_http_router_with_config(
                server,
                HttpRouterConfig {
                    bearer_token,
                    allowed_origins,
                    allowed_hosts,
                    cancellation_token: Some(cancel_token.clone()),
                },
            );
            let listener = tokio::net::TcpListener::bind(&addr).await?;
            eprintln!(
                "audible-mcp streamable-http listening on http://{addr}/mcp (health: http://{addr}/health, lazy={lazy})"
            );
            axum::serve(listener, router)
                .with_graceful_shutdown(shutdown_signal(cancel_token))
                .await?;
        }
    }
    Ok(())
}

async fn shutdown_signal(cancel_token: CancellationToken) {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        } else {
            std::future::pending::<()>().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }

    eprintln!("audible-mcp received shutdown signal, draining connections...");
    cancel_token.cancel();
}

async fn run_healthcheck(url: &str) -> Result<()> {
    let client = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(3))
        .timeout(Duration::from_secs(5))
        .build()?;
    let resp = client.get(url).send().await?;
    if !resp.status().is_success() {
        anyhow::bail!("Healthcheck failed with HTTP {}", resp.status());
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_auth(
    locale_code: &str,
    profile: &str,
    with_username: bool,
    output: Option<PathBuf>,
    encrypt: bool,
    format: EncryptFormat,
    password: Option<String>,
    launch_browser: bool,
) -> Result<()> {
    let locale = Locale::from_country_code(locale_code)?;
    let session = build_oauth_session(locale.clone(), None, with_username)?;

    eprintln!(
        "Audible OAuth PKCE Login (locale: {} / {})",
        locale.country_code, locale.domain
    );
    if launch_browser {
        match audible_mcp::auth::open_url_in_browser(&session.oauth_url) {
            Ok(()) => {
                eprintln!(
                    "\n1. Opened sign-in URL in your default browser (fallback URL below):\n"
                );
            }
            Err(err) => {
                eprintln!("\n1. Could not auto-launch browser ({err}). Open this URL manually:\n");
            }
        }
    } else {
        eprintln!("\n1. Open this URL in your browser and sign in to Amazon/Audible:\n");
    }
    println!("{}\n", session.oauth_url);
    eprintln!(
        "2. After signing in, your browser will land on a 'Page Not Found' URL containing `openid.oa2.authorization_code=...`."
    );
    eprintln!("3. Copy the FULL URL from your browser address bar and paste it below:\n");
    eprint!("Redirect URL: ");
    io::stderr().flush()?;

    let mut redirect_url = String::new();
    io::stdin().read_line(&mut redirect_url)?;
    let auth_code = extract_authorization_code(&redirect_url)?;

    eprintln!("Exchanging authorization code and registering Audible device...");
    let http = audible_mcp::proxy::apply_proxy(
        reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(15))
            .timeout(Duration::from_secs(30)),
    )
    .map_err(anyhow::Error::msg)?
    .build()?;
    let authenticator = register_device(&http, &session, &auth_code).await?;

    let (target_format, resolved_pwd) = if encrypt {
        let pwd = match password.filter(|s| !s.is_empty()) {
            Some(p) => p,
            None => prompt_password("Encryption password for auth file: ")?,
        };
        let fmt = match format {
            EncryptFormat::Json => AuthFileFormat::JsonEncrypted,
            EncryptFormat::Bytes => AuthFileFormat::BytesEncrypted,
        };
        (fmt, Some(pwd))
    } else {
        (AuthFileFormat::Plaintext, None)
    };

    let cfg_dir = default_config_dir();
    let auth_path = output.unwrap_or_else(|| cfg_dir.join(format!("{profile}.json")));
    authenticator.save_to_file_with_format(&auth_path, target_format, resolved_pwd.as_deref())?;
    let cfg_path =
        save_profile_to_config(&cfg_dir, profile, &auth_path, &locale.country_code, true)?;

    eprintln!(
        "\nSaved credentials to: {} (format: {:?})",
        auth_path.display(),
        target_format
    );
    eprintln!("Updated profile '{profile}' in: {}", cfg_path.display());
    eprintln!("Verify anytime with: audible-mcp doctor --verify-api");
    Ok(())
}

async fn run_doctor(profile: Option<&str>, verify_api: bool, password: Option<&str>) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(&list_profiles_info())?);
    match load_authenticator(profile, password) {
        Ok((auth, resolved)) => {
            eprintln!(
                "Auth loaded OK: source={} locale={} format={:?} file={}",
                resolved.source,
                auth.locale.country_code,
                auth.file_format,
                resolved.auth_file.display()
            );
            if verify_api {
                let client = AudibleClient::from_authenticator(auth, Some(&resolved))?;
                let acct = client.get_account_info().await?;
                eprintln!(
                    "API check OK! locale={} domain={}",
                    acct["locale"].as_str().unwrap_or("?"),
                    acct["domain"].as_str().unwrap_or("?")
                );
            }
            Ok(())
        }
        Err(e) => {
            eprintln!("Auth check failed: {e}");
            std::process::exit(1);
        }
    }
}

async fn run_deregister(
    profile: Option<&str>,
    all: bool,
    purge: bool,
    password: Option<&str>,
) -> Result<()> {
    let (mut auth, resolved) = load_authenticator(profile, password)?;
    let http = audible_mcp::proxy::ProxyConfig::for_account(
        resolved.proxy.as_deref(),
        resolved.no_proxy.as_deref(),
    )
    .apply(
        reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(15))
            .timeout(Duration::from_secs(30)),
    )
    .map_err(anyhow::Error::msg)?
    .build()?;
    let resp = auth.deregister(&http, all).await?;
    println!("{}", serde_json::to_string_pretty(&resp)?);
    eprintln!(
        "Device deregistered on Amazon for auth file: {}",
        resolved.auth_file.display()
    );
    if purge {
        if resolved.auth_file.exists() {
            std::fs::remove_file(&resolved.auth_file)?;
            eprintln!("Deleted local auth file: {}", resolved.auth_file.display());
        }
        if let Some(ref prof_name) = resolved.profile {
            let cfg_dir = default_config_dir();
            if remove_profile_from_config(&cfg_dir, prof_name)? {
                eprintln!("Removed profile '{prof_name}' from config.toml");
            }
        }
    }
    Ok(())
}

fn run_encrypt(
    input: PathBuf,
    output: Option<PathBuf>,
    format: EncryptFormat,
    password: Option<String>,
    input_password: Option<String>,
) -> Result<()> {
    let out_pwd = match password.filter(|s| !s.is_empty()) {
        Some(p) => p,
        None => prompt_password("New encryption password: ")?,
    };
    let target_fmt = match format {
        EncryptFormat::Json => AuthFileFormat::JsonEncrypted,
        EncryptFormat::Bytes => AuthFileFormat::BytesEncrypted,
    };
    let (dest, from_fmt, to_fmt) = convert_auth_file(
        &input,
        input_password.as_deref(),
        target_fmt,
        Some(&out_pwd),
        output.as_deref(),
    )?;
    eprintln!(
        "Encrypted auth file written to: {} ({from_fmt:?} -> {to_fmt:?})",
        dest.display(),
    );
    Ok(())
}

fn run_decrypt(input: PathBuf, output: Option<PathBuf>, password: Option<String>) -> Result<()> {
    let in_pwd = match password.filter(|s| !s.is_empty()) {
        Some(p) => p,
        None => prompt_password("Decryption password: ")?,
    };
    let (dest, from_fmt, to_fmt) = convert_auth_file(
        &input,
        Some(&in_pwd),
        AuthFileFormat::Plaintext,
        None,
        output.as_deref(),
    )?;
    eprintln!(
        "Decrypted auth file written to: {} ({from_fmt:?} -> {to_fmt:?})",
        dest.display(),
    );
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_sync(
    asin: Option<String>,
    all: bool,
    status: &str,
    limit: usize,
    ms: Option<i64>,
    seconds: Option<f64>,
    hms: Option<String>,
    chapter: Option<usize>,
    chapter_offset_hms: Option<String>,
    strategy: Option<String>,
    acr: Option<String>,
    profile: Option<&str>,
    password: Option<&str>,
) -> Result<()> {
    let (auth, resolved) = load_authenticator(profile, password)?;
    let client = AudibleClient::from_authenticator(auth, Some(&resolved))?;

    if all {
        let res = client.get_all_whispersync_positions(status, limit).await?;
        println!("{}", serde_json::to_string_pretty(&res)?);
        return Ok(());
    }

    let asin = asin.ok_or_else(|| {
        anyhow::anyhow!("Provide an ASIN (e.g. `audible-mcp sync B001...`) or pass `--all`")
    })?;

    let has_position = ms.is_some() || seconds.is_some() || hms.is_some() || chapter.is_some();
    if !has_position && strategy.as_deref().unwrap_or("pull") == "pull" {
        let res = client.get_whispersync_position(&asin).await?;
        println!("{}", serde_json::to_string_pretty(&res)?);
        return Ok(());
    }

    let req = WhispersyncSyncRequest {
        asin,
        position_ms: ms,
        position_seconds: seconds,
        position_hms: hms,
        chapter_index: chapter,
        offset_in_chapter_ms: None,
        offset_in_chapter_hms: chapter_offset_hms,
        acr,
        strategy: strategy.unwrap_or_else(|| "push".into()),
    };
    let res = client.sync_whispersync_position(&req).await?;
    println!("{}", serde_json::to_string_pretty(&res)?);
    Ok(())
}

async fn run_export_notes(
    asin: &str,
    output: Option<PathBuf>,
    profile: Option<&str>,
    password: Option<&str>,
) -> Result<()> {
    let (auth, resolved) = load_authenticator(profile, password)?;
    let client = AudibleClient::from_authenticator(auth, Some(&resolved))?;
    let res = client.export_annotations_markdown(asin).await?;
    let md = res
        .get("markdown")
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    if let Some(path) = output {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&path, md)?;
        eprintln!("Exported annotations Markdown to: {}", path.display());
    } else {
        print!("{md}");
    }
    Ok(())
}

async fn run_search_notes(
    query: Option<&str>,
    asins: &[String],
    status: &str,
    kind: Option<&str>,
    limit: usize,
    profile: Option<&str>,
    password: Option<&str>,
) -> Result<()> {
    let (auth, resolved) = load_authenticator(profile, password)?;
    let client = AudibleClient::from_authenticator(auth, Some(&resolved))?;
    let explicit_asins = if asins.is_empty() { None } else { Some(asins) };
    let res = client
        .search_annotations(query, explicit_asins, status, kind, limit)
        .await?;
    println!("{}", serde_json::to_string_pretty(&res)?);
    Ok(())
}

async fn run_series(
    series_asin: &str,
    limit: usize,
    profile: Option<&str>,
    password: Option<&str>,
) -> Result<()> {
    let (auth, resolved) = load_authenticator(profile, password)?;
    let client = AudibleClient::from_authenticator(auth, Some(&resolved))?;
    let res = client.get_series_progress(series_asin, limit).await?;
    println!("{}", serde_json::to_string_pretty(&res)?);
    Ok(())
}

async fn run_download_pdf(
    asin: &str,
    output: &std::path::Path,
    profile: Option<&str>,
    password: Option<&str>,
) -> Result<()> {
    let (auth, resolved) = load_authenticator(profile, password)?;
    let client = AudibleClient::from_authenticator(auth, Some(&resolved))?;
    let res = client.download_companion_pdf(asin, output).await?;
    println!("{}", serde_json::to_string_pretty(&res)?);
    Ok(())
}

async fn run_download_cover(
    asin: &str,
    output: &std::path::Path,
    profile: Option<&str>,
    password: Option<&str>,
) -> Result<()> {
    let (auth, resolved) = load_authenticator(profile, password)?;
    let client = AudibleClient::from_authenticator(auth, Some(&resolved))?;
    let res = client.download_cover(asin, output).await?;
    println!("{}", serde_json::to_string_pretty(&res)?);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_download_audio(
    asin: &str,
    output: &std::path::Path,
    format: Option<&str>,
    bitrate: Option<&str>,
    quality: &str,
    drm_type: Option<&str>,
    profile: Option<&str>,
    password: Option<&str>,
) -> Result<()> {
    let (auth, resolved) = load_authenticator(profile, password)?;
    let client = AudibleClient::from_authenticator(auth, Some(&resolved))?;
    let res = client
        .download_audiobook(asin, quality, format, bitrate, drm_type, output)
        .await?;
    println!("{}", serde_json::to_string_pretty(&res)?);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_bookmark_add(
    asin: &str,
    ms: Option<i64>,
    hms: Option<&str>,
    end_ms: Option<i64>,
    kind: &str,
    text: Option<&str>,
    profile: Option<&str>,
    password: Option<&str>,
) -> Result<()> {
    let pos_ms = match (ms, hms) {
        (Some(v), _) => v,
        (None, Some(h)) => parse_hms_to_ms(h)?,
        (None, None) => anyhow::bail!("Provide either --ms or --hms"),
    };
    let (auth, resolved) = load_authenticator(profile, password)?;
    let client = AudibleClient::from_authenticator(auth, Some(&resolved))?;
    let res = client
        .create_book_annotation(asin, pos_ms, end_ms, kind, text)
        .await?;
    println!("{}", serde_json::to_string_pretty(&res)?);
    Ok(())
}

async fn run_bookmark_delete(
    asin: &str,
    ms: Option<i64>,
    hms: Option<&str>,
    kind: Option<&str>,
    profile: Option<&str>,
    password: Option<&str>,
) -> Result<()> {
    let pos_ms = match (ms, hms) {
        (Some(v), _) => v,
        (None, Some(h)) => parse_hms_to_ms(h)?,
        (None, None) => anyhow::bail!("Provide either --ms or --hms"),
    };
    let (auth, resolved) = load_authenticator(profile, password)?;
    let client = AudibleClient::from_authenticator(auth, Some(&resolved))?;
    let res = client.delete_book_annotation(asin, pos_ms, kind).await?;
    println!("{}", serde_json::to_string_pretty(&res)?);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_play(
    file: PathBuf,
    asin: Option<String>,
    ms: Option<i64>,
    hms: Option<&str>,
    speed: f32,
    volume: f32,
    no_sync: bool,
    profile: Option<&str>,
    password: Option<&str>,
) -> Result<()> {
    let client = if !no_sync && asin.is_some() {
        let (auth, resolved) = load_authenticator(profile, password)?;
        Some(AudibleClient::from_authenticator(auth, Some(&resolved))?)
    } else {
        None
    };

    let mut start_ms = match (ms, hms) {
        (Some(v), _) => Some(v),
        (None, Some(h)) => Some(parse_hms_to_ms(h)?),
        (None, None) => None,
    };

    if start_ms.is_none()
        && let (Some(c), Some(a)) = (&client, &asin)
        && let Ok(ws) = c.get_whispersync_position(a).await
        && let Some(pos) = ws.get("position_ms").and_then(|v| v.as_i64())
        && pos > 0
    {
        eprintln!(
            "Whispersync: resuming {a} at {} ({pos} ms)",
            ws.get("position_hms")
                .and_then(|v| v.as_str())
                .unwrap_or("00:00")
        );
        start_ms = Some(pos);
    }

    let player = AudioPlayerHandle::new();
    let status = player.play(file, asin.clone(), start_ms, Some(speed), Some(volume))?;
    eprintln!(
        "Playing {} (pos={}, speed={}x, vol={})",
        status.file_path.as_deref().unwrap_or(""),
        status.position_hms.as_deref().unwrap_or("00:00"),
        status.speed,
        status.volume
    );
    eprintln!(
        "Controls (press Enter): [p]ause/resume, [+] +30s, [-] -30s, [s <speed>], [i]nfo, [q]uit"
    );

    let mut line = String::new();
    loop {
        line.clear();
        if io::stdin().read_line(&mut line)? == 0 {
            break;
        }
        let cmd = line.trim();
        match cmd {
            "q" | "quit" | "exit" => break,
            "p" | "pause" | "resume" => {
                let st = player.status()?;
                let next = if st.state == "paused" {
                    player.resume()?
                } else {
                    player.pause()?
                };
                eprintln!(
                    "State: {} at {}",
                    next.state,
                    next.position_hms.as_deref().unwrap_or("00:00")
                );
            }
            "+" => {
                let st = player.status()?;
                let next = player.seek(st.position_ms + 30_000)?;
                eprintln!(
                    "Seeked to {}",
                    next.position_hms.as_deref().unwrap_or("00:00")
                );
            }
            "-" => {
                let st = player.status()?;
                let next = player.seek((st.position_ms - 30_000).max(0))?;
                eprintln!(
                    "Seeked to {}",
                    next.position_hms.as_deref().unwrap_or("00:00")
                );
            }
            "i" | "info" | "status" => {
                let st = player.status()?;
                println!("{}", serde_json::to_string_pretty(&st)?);
            }
            s if s.starts_with("s ") => {
                if let Ok(spd) = s[2..].trim().parse::<f32>() {
                    let next = player.set_speed(spd)?;
                    eprintln!("Speed: {}x", next.speed);
                } else {
                    eprintln!("Usage: s <speed> (e.g. s 1.25)");
                }
            }
            "" => {}
            other => eprintln!("Unknown command: '{other}'"),
        }
    }

    let final_status = player.stop()?;
    if let (Some(c), Some(a)) = (&client, &asin) {
        let req = WhispersyncSyncRequest {
            asin: a.clone(),
            position_ms: Some(final_status.position_ms),
            strategy: "push".to_string(),
            ..Default::default()
        };
        match c.sync_whispersync_position(&req).await {
            Ok(ws) => eprintln!(
                "Whispersync synced {a} to {}",
                ws.get("position_hms")
                    .and_then(|v| v.as_str())
                    .unwrap_or("00:00")
            ),
            Err(e) => eprintln!("Warning: failed to sync Whispersync on exit: {e}"),
        }
    }
    Ok(())
}
