use std::io::{self, Write};
use std::path::PathBuf;

use anyhow::Result;
use clap::{Parser, Subcommand, ValueEnum};
use rmcp::ServiceExt;
use tracing_subscriber::EnvFilter;

use audible_mcp::auth::{
    build_oauth_session, convert_auth_file, default_config_dir, extract_authorization_code,
    list_profiles_info, load_authenticator, register_device, remove_profile_from_config,
    save_profile_to_config,
};
use audible_mcp::client::AudibleClient;
use audible_mcp::crypto::AuthFileFormat;
use audible_mcp::locale::Locale;
use audible_mcp::server::{AudibleMcpServer, build_http_router};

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
        /// Optional Bearer token required on HTTP /mcp requests.
        #[arg(long, env = "AUDIBLE_MCP_AUTH_TOKEN")]
        bearer_token: Option<String>,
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
    let default_lazy = std::env::var("AUDIBLE_MCP_LAZY")
        .map(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false);
    let default_bearer = std::env::var("AUDIBLE_MCP_AUTH_TOKEN")
        .ok()
        .filter(|s| !s.is_empty());

    match cli.command.unwrap_or(Commands::Serve {
        transport: Transport::Stdio,
        host: "127.0.0.1".into(),
        port: 8000,
        lazy: default_lazy,
        bearer_token: default_bearer,
    }) {
        Commands::Serve {
            transport,
            host,
            port,
            lazy,
            bearer_token,
        } => run_serve(transport, &host, port, lazy, bearer_token).await,
        Commands::Auth {
            locale,
            profile,
            with_username,
            output,
            encrypt,
            format,
            password,
        } => {
            run_auth(
                &locale,
                &profile,
                with_username,
                output,
                encrypt,
                format,
                password,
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
    }
}

async fn run_serve(
    transport: Transport,
    host: &str,
    port: u16,
    lazy: bool,
    bearer_token: Option<String>,
) -> Result<()> {
    let server = AudibleMcpServer::new().with_lazy(lazy);
    match transport {
        Transport::Stdio => {
            let service = server.serve(rmcp::transport::stdio()).await?;
            service.waiting().await?;
        }
        Transport::StreamableHttp => {
            let addr = format!("{host}:{port}");
            let router = build_http_router(server, bearer_token);
            let listener = tokio::net::TcpListener::bind(&addr).await?;
            eprintln!(
                "audible-mcp streamable-http listening on http://{addr}/mcp (health: http://{addr}/health, lazy={lazy})"
            );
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
    format: EncryptFormat,
    password: Option<String>,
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
    let http = reqwest::Client::new();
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
