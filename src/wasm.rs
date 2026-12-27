//! WebAssembly (Cloudflare Workers) entry point for `audible-mcp`.
//!
//! Exposes `handle_mcp_request` to the TypeScript Cloudflare Worker so that
//! `POST /mcp` JSON-RPC 2.0 requests are dispatched directly through `rmcp`'s
//! `AudibleMcpServer` in-process without needing a container or native binary.

use std::{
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
    };

    let client = AudibleClient::from_authenticator(auth, Some(&resolved))
        .map_err(|e| format!("Failed to initialize AudibleClient: {e}"))?;

    Ok(AudibleMcpServer::with_client(client).with_lazy(lazy))
}

/// Handle a single MCP JSON-RPC 2.0 request body and return the serialized JSON-RPC
/// response string (or `None` for JSON-RPC notifications, which map to HTTP 202).
#[wasm_bindgen]
pub async fn handle_mcp_request(
    body: String,
    auth_json: Option<String>,
    auth_password: Option<String>,
    locale: Option<String>,
    lazy: bool,
) -> Result<Option<String>, JsValue> {
    install_panic_hook();

    let incoming: RxJsonRpcMessage<RoleServer> = serde_json::from_str(&body)
        .map_err(|e| JsValue::from_str(&format!("Invalid JSON-RPC message: {e}")))?;

    // JSON-RPC notifications (e.g. `notifications/initialized`) expect no response body.
    if matches!(incoming, JsonRpcMessage::Notification(_)) {
        return Ok(None);
    }

    let server =
        build_server(auth_json, auth_password, locale, lazy).map_err(|e| JsValue::from_str(&e))?;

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

    let serialized = serde_json::to_string(&response)
        .map_err(|e| JsValue::from_str(&format!("Failed to serialize JSON-RPC response: {e}")))?;

    Ok(Some(serialized))
}

/// Return the crate version for health checks.
#[wasm_bindgen]
pub fn server_version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}
