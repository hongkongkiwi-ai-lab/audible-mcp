//! WebAssembly (Cloudflare Workers) entry point for `audible-mcp`.
//!
//! Exposes `handle_mcp_request` to the TypeScript Cloudflare Worker so that
//! `POST /mcp` JSON-RPC 2.0 requests are dispatched directly through `rmcp`'s
//! `AudibleMcpServer` in-process without needing a container or native binary.

use std::{
    cell::RefCell,
    convert::Infallible,
    future::Future,
    pin::Pin,
    sync::Once,
    task::{Context, Poll},
};

use base64::Engine as _;
use rmcp::{
    RoleServer,
    model::JsonRpcMessage,
    service::{RxJsonRpcMessage, TxJsonRpcMessage, serve_directly},
    transport::Transport,
};
use sha2::{Digest, Sha256};
use tokio::sync::oneshot;
use wasm_bindgen::prelude::*;

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(js_namespace = console, js_name = error)]
    fn console_error(s: &str);
}

static INIT_PANIC_HOOK: Once = Once::new();

fn install_panic_hook() {
    INIT_PANIC_HOOK.call_once(|| {
        std::panic::set_hook(Box::new(|info| {
            console_error(&format!("audible-mcp wasm panic: {info}"));
        }));
    });
}

/// Polls an inner future with a current-thread Tokio runtime entered on every poll.
struct WithTokioRuntime<F> {
    rt: tokio::runtime::Runtime,
    fut: Pin<Box<F>>,
}

impl<F: Future> Future for WithTokioRuntime<F> {
    type Output = F::Output;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let _guard = self.rt.enter();
        self.fut.as_mut().poll(cx)
    }
}

use crate::{
    auth::{Authenticator, ResolvedAuthConfig},
    client::AudibleClient,
    server::AudibleMcpServer,
};

/// Single-request in-memory `rmcp::Transport` for stateless HTTP JSON-RPC handling.
struct OneShotTransport {
    incoming: Option<RxJsonRpcMessage<RoleServer>>,
    response_tx: Option<oneshot::Sender<TxJsonRpcMessage<RoleServer>>>,
}

impl Transport<RoleServer> for OneShotTransport {
    type Error = Infallible;

    fn send(
        &mut self,
        item: TxJsonRpcMessage<RoleServer>,
    ) -> impl std::future::Future<Output = Result<(), Self::Error>> + Send + 'static {
        if let Some(tx) = self.response_tx.take() {
            let _ = tx.send(item);
        }
        std::future::ready(Ok(()))
    }

    async fn receive(&mut self) -> Option<RxJsonRpcMessage<RoleServer>> {
        if let Some(msg) = self.incoming.take() {
            Some(msg)
        } else {
            // Keep the service loop alive until the caller receives the response
            // and drops the LocalSet (avoids triggering tokio::time draining on wasm32).
            std::future::pending().await
        }
    }

    async fn close(&mut self) -> Result<(), Self::Error> {
        Ok(())
    }
}

#[derive(serde::Deserialize)]
struct WorkerAccounts {
    primary_profile: String,
    worker_profiles: Vec<WorkerProfile>,
}

#[derive(serde::Deserialize)]
struct WorkerProfile {
    name: String,
    auth: String,
}

fn build_server(
    auth_json: Option<String>,
    auth_password: Option<String>,
    locale: Option<String>,
    lazy: bool,
) -> Result<AudibleMcpServer, String> {
    let raw = auth_json
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let Some(raw) = raw else {
        return Ok(AudibleMcpServer::new().with_lazy(lazy));
    };

    if let Ok(linked) = serde_json::from_str::<WorkerAccounts>(&raw) {
        let mut clients = Vec::with_capacity(linked.worker_profiles.len());
        for profile in linked.worker_profiles {
            let auth = Authenticator::from_bytes(profile.auth.as_bytes(), None, None)
                .map_err(|_| "Invalid linked profile")?;
            let country = auth.locale.country_code.clone();
            let resolved = ResolvedAuthConfig {
                source: "worker:linked".into(),
                auth_file: std::path::PathBuf::from("<worker:linked>"),
                profile: Some(profile.name.clone()),
                locale: Some(country.clone()),
                proxy: None,
                no_proxy: None,
            };
            let client = AudibleClient::from_authenticator(auth, Some(&resolved))
                .map_err(|_| "Unable to initialize linked profile")?;
            clients.push((profile.name, country, client));
        }
        return Ok(
            AudibleMcpServer::with_worker_profiles(linked.primary_profile, clients)?
                .with_lazy(lazy),
        );
    }

    let decoded_bytes = if raw.starts_with('{') {
        raw.into_bytes()
    } else {
        base64::engine::general_purpose::STANDARD
            .decode(raw.as_bytes())
            .unwrap_or_else(|_| raw.into_bytes())
    };

    let pwd = auth_password.filter(|s| !s.is_empty());
    let loc = locale.filter(|s| !s.is_empty());
    let auth = Authenticator::from_bytes(&decoded_bytes, pwd.as_deref(), loc.as_deref())
        .map_err(|e| format!("Failed to load AUDIBLE_AUTH_JSON: {e}"))?;

    let resolved = ResolvedAuthConfig {
        source: "worker:AUDIBLE_AUTH_JSON".into(),
        auth_file: std::path::PathBuf::from("<worker:AUDIBLE_AUTH_JSON>"),
        profile: None,
        locale: loc.or_else(|| auth.data.locale_code.clone()),
        proxy: None,
        no_proxy: None,
    };

    let country = auth.locale.country_code.clone();
    let client = AudibleClient::from_authenticator(auth, Some(&resolved))
        .map_err(|e| format!("Failed to initialize AudibleClient: {e}"))?;
    Ok(AudibleMcpServer::with_worker_profiles(
        country.clone(),
        vec![(country.clone(), country, client)],
    )?
    .with_lazy(lazy))
}

thread_local! {
    static CACHED_SERVER: RefCell<Option<([u8; 32], AudibleMcpServer)>> = const { RefCell::new(None) };
}

fn server_cache_key(
    auth_json: Option<&str>,
    auth_password: Option<&str>,
    locale: Option<&str>,
    lazy: bool,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update([u8::from(lazy)]);
    for part in [auth_json, auth_password, locale] {
        match part {
            Some(s) => {
                hasher.update([1]);
                hasher.update((s.len() as u64).to_le_bytes());
                hasher.update(s.as_bytes());
            }
            None => hasher.update([0]),
        }
    }
    hasher.finalize().into()
}

fn get_or_build_server(
    auth_json: Option<String>,
    auth_password: Option<String>,
    locale: Option<String>,
    lazy: bool,
) -> Result<AudibleMcpServer, String> {
    let key = server_cache_key(
        auth_json.as_deref(),
        auth_password.as_deref(),
        locale.as_deref(),
        lazy,
    );
    if let Some(cached) = CACHED_SERVER.with(|slot| {
        slot.borrow()
            .as_ref()
            .filter(|(k, _)| *k == key)
            .map(|(_, srv)| srv.clone())
    }) {
        return Ok(cached);
    }

    let built = build_server(auth_json, auth_password, locale, lazy)?;
    CACHED_SERVER.with(|slot| {
        *slot.borrow_mut() = Some((key, built.clone()));
    });
    Ok(built)
}

async fn dispatch_single_message(
    server: AudibleMcpServer,
    incoming: RxJsonRpcMessage<RoleServer>,
) -> Result<Option<TxJsonRpcMessage<RoleServer>>, JsValue> {
    if matches!(incoming, JsonRpcMessage::Notification(_)) {
        return Ok(None);
    }

    let (tx, rx) = oneshot::channel();
    let transport = OneShotTransport {
        incoming: Some(incoming),
        response_tx: Some(tx),
    };

    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .map_err(|e| JsValue::from_str(&format!("Failed to create tokio runtime: {e}")))?;

    let response = WithTokioRuntime {
        rt,
        fut: Box::pin(async move {
            let local = tokio::task::LocalSet::new();
            local
                .run_until(async move {
                    let _running = serve_directly(server, transport, None);
                    rx.await
                })
                .await
        }),
    }
    .await
    .map_err(|_| JsValue::from_str("MCP server dropped without sending a response"))?;

    Ok(Some(response))
}

/// Handle a single MCP JSON-RPC 2.0 request (or batch array) and return the serialized
/// JSON-RPC response string (or `None` for JSON-RPC notifications, which map to HTTP 202).
#[wasm_bindgen]
pub async fn handle_mcp_request(
    body: String,
    auth_json: Option<String>,
    auth_password: Option<String>,
    locale: Option<String>,
    lazy: bool,
) -> Result<Option<String>, JsValue> {
    install_panic_hook();

    let trimmed = body.trim_start();
    if trimmed.starts_with('[') {
        let batch: Vec<RxJsonRpcMessage<RoleServer>> = serde_json::from_str(trimmed)
            .map_err(|e| JsValue::from_str(&format!("Invalid JSON-RPC batch: {e}")))?;
        if batch.is_empty() {
            return Err(JsValue::from_str(
                "Invalid JSON-RPC batch: batch array must not be empty",
            ));
        }
        let server = get_or_build_server(auth_json, auth_password, locale, lazy)
            .map_err(|e| JsValue::from_str(&e))?;
        let mut responses = Vec::with_capacity(batch.len());
        for msg in batch {
            if let Some(resp) = dispatch_single_message(server.clone(), msg).await? {
                responses.push(resp);
            }
        }
        if responses.is_empty() {
            return Ok(None);
        }
        let serialized = serde_json::to_string(&responses).map_err(|e| {
            JsValue::from_str(&format!("Failed to serialize JSON-RPC batch response: {e}"))
        })?;
        return Ok(Some(serialized));
    }

    let incoming: RxJsonRpcMessage<RoleServer> = serde_json::from_str(trimmed)
        .map_err(|e| JsValue::from_str(&format!("Invalid JSON-RPC message: {e}")))?;

    if matches!(incoming, JsonRpcMessage::Notification(_)) {
        return Ok(None);
    }

    let server = get_or_build_server(auth_json, auth_password, locale, lazy)
        .map_err(|e| JsValue::from_str(&e))?;

    let Some(response) = dispatch_single_message(server, incoming).await? else {
        return Ok(None);
    };

    let serialized = serde_json::to_string(&response)
        .map_err(|e| JsValue::from_str(&format!("Failed to serialize JSON-RPC response: {e}")))?;

    Ok(Some(serialized))
}

/// Return the crate version for health checks.
#[wasm_bindgen]
pub fn server_version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

/// Private Worker binding. Only the sign-in URL may be sent to the browser in plaintext.
#[wasm_bindgen]
pub fn begin_login(country: &str) -> Result<String, JsValue> {
    let locale = crate::locale::Locale::from_country_code(country)
        .map_err(|_| JsValue::from_str("Unknown marketplace"))?;
    let session = crate::auth::build_oauth_session(locale, None, false)
        .map_err(|_| JsValue::from_str("Unable to start login"))?;
    serde_json::to_string(&session).map_err(|_| JsValue::from_str("Unable to encode login"))
}

#[wasm_bindgen]
pub async fn finish_login(state: &str, redirect: &str) -> Result<String, JsValue> {
    use crate::auth::{OAuthSession, extract_authorization_code, register_device};
    let invalid = || JsValue::from_str("Invalid login response");
    let session: OAuthSession = serde_json::from_str(state).map_err(|_| invalid())?;
    let locale = crate::locale::Locale::from_country_code(&session.locale.country_code)
        .map_err(|_| invalid())?;
    let url = url::Url::parse(redirect.trim()).map_err(|_| invalid())?;
    if session.locale != locale
        || session.with_username
        || url.scheme() != "https"
        || url.host_str() != Some(&format!("www.amazon.{}", locale.domain))
        || url.port().is_some()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.path() != "/ap/maplanding"
    {
        return Err(invalid());
    }
    let code = extract_authorization_code(redirect).map_err(|_| invalid())?;
    let auth = register_device(&reqwest::Client::new(), &session, &code)
        .await
        .map_err(|_| JsValue::from_str("Amazon registration failed"))?;
    serde_json::to_string(&auth.data).map_err(|_| invalid())
}
