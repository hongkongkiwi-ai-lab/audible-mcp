use std::io::{self, Write};
use std::path::PathBuf;

use anyhow::Result;
use clap::{Parser, Subcommand, ValueEnum};
use rmcp::ServiceExt;
use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
use rmcp::transport::streamable_http_server::{StreamableHttpServerConfig, StreamableHttpService};
use tracing_subscriber::EnvFilter;

use audible_mcp::auth::{
    build_oauth_session, default_config_dir, extract_authorization_code, list_profiles_info,
    load_authenticator, register_device, save_profile_to_config,
};
use audible_mcp::client::AudibleClient;
use audible_mcp::locale::Locale;
use audible_mcp::server::AudibleMcpServer;

#[derive(Parser)]
#[command(
    name = "audible-mcp",
    version,
    about = "Pure-Rust Audible MCP server and CLI"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Copy, Clone, Debug, ValueEnum)]
enum Transport {
    Stdio,
    StreamableHttp,
}

#[derive(Subcommand)]
enum Commands {
    /// Run the Audible MCP server (default: stdio).
    Serve {
        /// MCP transport protocol.
        #[arg(long, value_enum, default_value_t = Transport::Stdio)]
        transport: Transport,
        /// Host to bind when using streamable-http transport.
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
        /// Port to bind when using streamable-http transport.
        #[arg(long, default_value_t = 8000)]
        port: u16,
    },
    /// Interactive pure-Rust OAuth PKCE browser login for Audible.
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
    },
    /// Inspect configured Audible profiles and optionally verify live API access.
    Doctor {
        /// Profile name to check (defaults to primary profile or AUDIBLE_AUTH_FILE).
        #[arg(long)]
        profile: Option<String>,
        /// Perform a live signed API call to verify credentials.
        #[arg(long, default_value_t = false)]
        verify_api: bool,
    },
    /// Deregister this Audible device from Amazon.
    Deregister {
        /// Profile name to deregister.
        #[arg(long)]
        profile: Option<String>,
        /// Deregister all existing Audible devices on this account.
        #[arg(long, default_value_t = false)]
        all: bool,
    },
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
    match cli.command.unwrap_or(Commands::Serve {
        transport: Transport::Stdio,
        host: "127.0.0.1".into(),
        port: 8000,
    }) {
        Commands::Serve {
            transport,
            host,
            port,
        } => run_serve(transport, &host, port).await,
        Commands::Auth {
            locale,
            profile,
            with_username,
            output,
            encrypt,
        } => run_auth(&locale, &profile, with_username, output, encrypt).await,
        Commands::Doctor {
            profile,
            verify_api,
        } => run_doctor(profile.as_deref(), verify_api).await,
        Commands::Deregister { profile, all } => run_deregister(profile.as_deref(), all).await,
    }
}

async fn run_serve(transport: Transport, host: &str, port: u16) -> Result<()> {
    match transport {
        Transport::Stdio => {
            let service = AudibleMcpServer::new()
                .serve(rmcp::transport::stdio())
                .await?;
            service.waiting().await?;
        }
        Transport::StreamableHttp => {
            let addr = format!("{host}:{port}");
            let service = StreamableHttpService::new(
                || Ok(AudibleMcpServer::new()),
                LocalSessionManager::default().into(),
                StreamableHttpServerConfig::default(),
            );
            let router = axum::Router::new().nest_service("/mcp", service);
            let listener = tokio::net::TcpListener::bind(&addr).await?;
            eprintln!("audible-mcp streamable-http listening on http://{addr}/mcp");
            axum::serve(listener, router).await?;
        }
    }
    Ok(())
}

async fn run_auth(
    locale_code: &str,
    profile: &str,
    with_username: bool,
    output: Option<PathBuf>,
    encrypt: bool,
) -> Result<()> {
    let locale = Locale::from_country_code(locale_code)?;
    let session = build_oauth_session(locale.clone(), None, with_username)?;

    eprintln!(
        "Audible OAuth PKCE Login (locale: {} / {})",
        locale.country_code, locale.domain
    );
    eprintln!("\n1. Open this URL in your browser and sign in to Amazon/Audible:\n");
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
    let http = reqwest::Client::new();
    let authenticator = register_device(&http, &session, &auth_code).await?;

    let password = if encrypt {
        eprint!("Encryption password for auth file: ");
        io::stderr().flush()?;
        let mut pwd = String::new();
        io::stdin().read_line(&mut pwd)?;
        let trimmed = pwd.trim().to_string();
        if trimmed.is_empty() {
            anyhow::bail!("Encryption password cannot be empty");
        }
        Some(trimmed)
    } else {
        None
    };

    let cfg_dir = default_config_dir();
    let auth_path = output.unwrap_or_else(|| cfg_dir.join(format!("{profile}.json")));
    authenticator.save_to_file(&auth_path, password.as_deref())?;
    let cfg_path =
        save_profile_to_config(&cfg_dir, profile, &auth_path, &locale.country_code, true)?;

    eprintln!("\nSaved credentials to: {}", auth_path.display());
    eprintln!("Updated profile '{profile}' in: {}", cfg_path.display());
    eprintln!("Verify anytime with: audible-mcp doctor --verify-api");
    Ok(())
}

async fn run_doctor(profile: Option<&str>, verify_api: bool) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(&list_profiles_info())?);
    match load_authenticator(profile, None) {
        Ok((auth, resolved)) => {
            eprintln!(
                "Auth loaded OK: source={} locale={} file={}",
                resolved.source,
                auth.locale.country_code,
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

async fn run_deregister(profile: Option<&str>, all: bool) -> Result<()> {
    let (mut auth, resolved) = load_authenticator(profile, None)?;
    let http = reqwest::Client::new();
    let resp = auth.deregister(&http, all).await?;
    println!("{}", serde_json::to_string_pretty(&resp)?);
    eprintln!(
        "Device deregistered for auth file: {}",
        resolved.auth_file.display()
    );
    Ok(())
}
