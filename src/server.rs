//! Axum HTTP server: OpenAI/Claude/Responses inference endpoints, admin API,
//! OAuth callbacks, live SSE log stream, and embedded Dark Holo Web UI.

use std::collections::HashSet;
use std::convert::Infallible;
use std::sync::Arc;
use std::time::Instant;

use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{delete, get, patch, post};
use axum::{Json, Router};
use bytes::Bytes;
use chrono::Utc;
use futures_util::StreamExt;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tower_http::cors::{Any, CorsLayer};
use uuid::Uuid;

use crate::config::AppConfig;
use crate::db::{Account, Db, RequestLog, constant_time_eq};
use crate::logging::LogHub;
use crate::models::{ProviderId, is_custom_server, parse_provider_model, server_slug, static_models_for};
use crate::oauth::OAuthManager;
use crate::providers::{dispatch_to_provider, fetch_provider_models, probe_account};
use crate::proxy::{ProxyPool, cooldown_secs_for_status, resolve_candidates};
use crate::translator::{
    ClientSseEncoder, CollectedResponse, WireFormat, format_client_json, is_sampling_param_error,
    parse_client_request, parse_upstream_json, parse_upstream_sse,
};

const WEBUI_HTML_GZ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/webui_index.html.gz"));

#[derive(Clone)]
pub struct AppState {
    pub config: AppConfig,
    pub db: Arc<Db>,
    pub logs: Arc<LogHub>,
    pub proxies: Arc<ProxyPool>,
    pub oauth: Arc<OAuthManager>,
    pub tunnels: Arc<crate::tunnel::TunnelManager>,
    pub started_at: i64,
}

pub fn build_router(state: AppState) -> Router {
    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods(Any)
        .allow_headers(Any);

    Router::new()
        // Embedded Dark Holo Web UI
        .route("/", get(serve_webui))
        .route("/health", get(health))
        // Inference Server API (OpenAI Chat, Anthropic Messages, OpenAI Responses, Models)
        .route("/v1/chat/completions", post(handle_openai_chat))
        .route("/v1/messages", post(handle_claude_messages))
        .route("/v1/responses", post(handle_openai_responses))
        .route("/v1/models", get(handle_list_models))
        // Admin Auth (Dark Holo Web UI Login)
        .route("/api/auth/status", get(api_auth_status))
        .route("/api/auth/login", post(api_auth_login))
        .route("/api/auth/logout", post(api_auth_logout))
        .route("/api/auth/password", post(api_auth_change_password))
        .route("/api/auth/revoke-sessions", post(api_auth_revoke_sessions))
        // Admin API for Dark Holo Web UI
        .route("/api/info", get(api_info))
        .route("/api/settings", get(api_get_settings).post(api_set_settings))
        .route("/api/tunnels", get(api_get_tunnels))
        .route("/api/tunnels/cloudflare", post(api_set_cloudflare_tunnel))
        .route("/api/tunnels/tailscale", post(api_set_tailscale_tunnel))
        .route(
            "/api/tunnels/tailscale/reset-identity",
            post(api_reset_tailscale_identity),
        )
        .route("/api/keys", get(api_list_keys).post(api_create_key))
        .route("/api/keys/{id}", patch(api_patch_key).delete(api_delete_key))
        .route("/api/models", get(api_list_models))
        .route("/api/models/sync", post(api_sync_models))
        .route("/api/models/toggle", post(api_toggle_models))
        .route("/api/models/custom", post(api_add_custom_model).delete(api_delete_custom_model))
        .route("/api/stats", get(api_stats))
        .route("/api/providers", get(api_providers))
        .route("/api/accounts", get(api_list_accounts).post(api_add_account))
        .route("/api/accounts/{id}", patch(api_patch_account).delete(api_delete_account))
        .route("/api/accounts/{id}/test", post(api_test_account))
        .route("/api/accounts/{id}/clear-cooldown", post(api_clear_cooldown))
        .route("/api/oauth/start", post(api_oauth_start))
        .route("/api/oauth/complete", post(api_oauth_complete))
        .route("/api/oauth/callback/antigravity", get(api_oauth_cb_antigravity))
        .route("/api/routes", get(api_list_routes).post(api_upsert_route))
        .route("/api/routes/{alias}", delete(api_delete_route))
        .route("/api/logs", get(api_list_logs).delete(api_clear_logs))
        .route("/api/logs/stream", get(api_logs_stream))
        .route("/api/logs/{id}", get(api_get_log))
        .layer(cors)
        .with_state(state)
}

async fn serve_webui(headers: HeaderMap) -> Response {
    let accepts_gzip = headers
        .get(header::ACCEPT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .map(|v| {
            v.split(',').any(|part| {
                let mut tokens = part.trim().split(';');
                let enc = tokens.next().unwrap_or("").trim();
                if !enc.eq_ignore_ascii_case("gzip") {
                    return false;
                }
                for param in tokens {
                    if let Some(q) = param.trim().strip_prefix("q=")
                        && q.trim().parse::<f32>().ok() == Some(0.0)
                    {
                        return false;
                    }
                }
                true
            })
        })
        .unwrap_or(false);

    if accepts_gzip {
        return (
            [
                (header::CONTENT_TYPE, "text/html; charset=utf-8"),
                (header::CONTENT_ENCODING, "gzip"),
                (header::VARY, "Accept-Encoding"),
            ],
            WEBUI_HTML_GZ,
        )
            .into_response();
    }

    let mut decoder = flate2::read::GzDecoder::new(WEBUI_HTML_GZ);
    let mut html = Vec::with_capacity(WEBUI_HTML_GZ.len() * 4);
    if std::io::Read::read_to_end(&mut decoder, &mut html).is_err() {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    (
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::VARY, "Accept-Encoding"),
        ],
        html,
    )
        .into_response()
}

async fn health(State(st): State<AppState>) -> Json<Value> {
    Json(json!({
        "status": "ok",
        "version": env!("CARGO_PKG_VERSION"),
        "uptime_secs": (Utc::now().timestamp() - st.started_at).max(0),
    }))
}

// ============================================================================
// Auth guards
// ============================================================================

fn check_gateway_auth(st: &AppState, headers: &HeaderMap, fmt: WireFormat) -> Result<(), Response> {
    let cli_key = st.config.gateway_api_key.as_deref();
    let require_auth = cli_key.is_some() || st.db.get_require_api_key();
    if !require_auth {
        return Ok(());
    }

    let bearer = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| {
            let trimmed = s.trim();
            if trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("bearer ") {
                Some(trimmed[7..].trim())
            } else {
                None
            }
        });
    let x_api = headers
        .get("x-api-key")
        .and_then(|v| v.to_str().ok())
        .map(str::trim);
    let x_goog = headers
        .get("x-goog-api-key")
        .and_then(|v| v.to_str().ok())
        .map(str::trim);

    let candidates = [bearer, x_api, x_goog];
    for tok in candidates.into_iter().flatten() {
        if tok.is_empty() {
            continue;
        }
        if let Some(expected) = cli_key
            && constant_time_eq(expected.as_bytes(), tok.as_bytes())
        {
            return Ok(());
        }
        if let Some(key_id) = st.db.check_gateway_key_id(tok) {
            st.logs.record_key_hit(key_id);
            return Ok(());
        }
    }

    let msg = "Invalid or missing gateway API key. Provide 'Authorization: Bearer <key>' or 'x-api-key: <key>'.";
    let body = match fmt {
        WireFormat::ClaudeMessages => json!({
            "type": "error",
            "error": { "type": "authentication_error", "message": msg }
        }),
        _ => json!({
            "error": { "message": msg, "type": "authentication_error", "code": "invalid_api_key" }
        }),
    };
    Err((
        StatusCode::UNAUTHORIZED,
        [(header::WWW_AUTHENTICATE, "Bearer")],
        Json(body),
    )
        .into_response())
}

const SESSION_COOKIE_NAME: &str = "route_session";
const SESSION_TTL_SECS: i64 = 30 * 24 * 3600;

fn extract_cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    for part in raw.split(';') {
        let trimmed = part.trim();
        if let Some((k, v)) = trimmed.split_once('=')
            && k.trim() == name
        {
            let val = v.trim();
            if !val.is_empty() {
                return Some(val);
            }
        }
    }
    None
}

fn verify_admin_secret(st: &AppState, secret: &str) -> bool {
    let trimmed = secret.trim();
    if trimmed.is_empty() {
        return false;
    }
    if let Some(expected) = st.config.admin_token.as_deref()
        && constant_time_eq(expected.as_bytes(), trimmed.as_bytes())
    {
        return true;
    }
    st.db.verify_admin_password(trimmed)
}

fn is_admin_authenticated(st: &AppState, headers: &HeaderMap) -> bool {
    let auth_required = st.config.admin_token.is_some() || st.db.has_admin_password();
    if !auth_required {
        return true;
    }
    if let Some(cookie_tok) = extract_cookie(headers, SESSION_COOKIE_NAME)
        && st.db.verify_admin_session(cookie_tok)
    {
        return true;
    }
    let bearer = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| {
            let t = s.trim();
            if t.len() >= 7 && t[..7].eq_ignore_ascii_case("bearer ") {
                Some(t[7..].trim())
            } else {
                None
            }
        });
    let x_tok = headers
        .get("x-admin-token")
        .and_then(|v| v.to_str().ok())
        .map(str::trim);
    for tok in [bearer, x_tok].into_iter().flatten() {
        if verify_admin_secret(st, tok) || st.db.verify_admin_session(tok) {
            return true;
        }
    }
    false
}

fn check_admin_auth(st: &AppState, headers: &HeaderMap) -> Result<(), Response> {
    if is_admin_authenticated(st, headers) {
        return Ok(());
    }
    Err((
        StatusCode::UNAUTHORIZED,
        Json(json!({ "error": "Unauthorized — please sign in to the Web UI" })),
    )
        .into_response())
}

fn build_session_cookie(token: &str, max_age: i64) -> String {
    format!(
        "{SESSION_COOKIE_NAME}={token}; HttpOnly; SameSite=Lax; Path=/; Max-Age={max_age}"
    )
}

async fn api_auth_status(State(st): State<AppState>, headers: HeaderMap) -> Json<Value> {
    let cli_token_set = st.config.admin_token.is_some();
    let password_configured = st.db.has_admin_password();
    let auth_required = cli_token_set || password_configured;
    let authenticated = is_admin_authenticated(&st, &headers);
    Json(json!({
        "auth_required": auth_required,
        "authenticated": authenticated,
        "cli_token_set": cli_token_set,
        "password_configured": password_configured,
    }))
}

#[derive(Deserialize)]
struct LoginReq {
    password: String,
}

async fn api_auth_login(State(st): State<AppState>, Json(req): Json<LoginReq>) -> Response {
    if !verify_admin_secret(&st, &req.password) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "Invalid admin password" })),
        )
            .into_response();
    }
    match st.db.create_admin_session(SESSION_TTL_SECS) {
        Ok(tok) => {
            let cookie = build_session_cookie(&tok, SESSION_TTL_SECS);
            (
                StatusCode::OK,
                [(header::SET_COOKIE, cookie)],
                Json(json!({ "ok": true })),
            )
                .into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn api_auth_logout(State(st): State<AppState>, headers: HeaderMap) -> Response {
    if let Some(tok) = extract_cookie(&headers, SESSION_COOKIE_NAME) {
        let _ = st.db.delete_admin_session(tok);
    }
    let clear = build_session_cookie("", 0);
    (
        StatusCode::OK,
        [(header::SET_COOKIE, clear)],
        Json(json!({ "ok": true })),
    )
        .into_response()
}

#[derive(Deserialize)]
struct ChangePasswordReq {
    new_password: String,
    revoke_other_sessions: Option<bool>,
}

async fn api_auth_change_password(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ChangePasswordReq>,
) -> Response {
    if let Err(r) = check_admin_auth(&st, &headers) {
        return r;
    }
    if let Err(e) = st.db.set_admin_password(&req.new_password) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response();
    }
    if req.revoke_other_sessions.unwrap_or(true) {
        let _ = st.db.clear_all_admin_sessions();
        if let Ok(new_tok) = st.db.create_admin_session(SESSION_TTL_SECS) {
            let cookie = build_session_cookie(&new_tok, SESSION_TTL_SECS);
            return (
                StatusCode::OK,
                [(header::SET_COOKIE, cookie)],
                Json(json!({ "ok": true, "sessions_rotated": true })),
            )
                .into_response();
        }
    }
    Json(json!({ "ok": true, "sessions_rotated": false })).into_response()
}

async fn api_auth_revoke_sessions(State(st): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(r) = check_admin_auth(&st, &headers) {
        return r;
    }
    let _ = st.db.clear_all_admin_sessions();
    let clear = build_session_cookie("", 0);
    (
        StatusCode::OK,
        [(header::SET_COOKIE, clear)],
        Json(json!({ "ok": true })),
    )
        .into_response()
}

// ============================================================================
// Inference Server Endpoints (/v1/*)
// ============================================================================

async fn handle_openai_chat(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    if let Err(r) = check_gateway_auth(&st, &headers, WireFormat::OpenAiChat) {
        return r;
    }
    run_inference(st, "/v1/chat/completions", WireFormat::OpenAiChat, body).await
}

async fn handle_claude_messages(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    if let Err(r) = check_gateway_auth(&st, &headers, WireFormat::ClaudeMessages) {
        return r;
    }
    run_inference(st, "/v1/messages", WireFormat::ClaudeMessages, body).await
}

async fn handle_openai_responses(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    if let Err(r) = check_gateway_auth(&st, &headers, WireFormat::OpenAiResponses) {
        return r;
    }
    run_inference(st, "/v1/responses", WireFormat::OpenAiResponses, body).await
}

#[derive(Clone, Debug, serde::Serialize)]
struct ManagedModelItem {
    id: String,
    provider: String,
    provider_name: String,
    model_id: String,
    name: String,
    context_length: Option<u32>,
    enabled: bool,
    provider_ready: bool,
    shown_in_inference: bool,
    is_custom: bool,
    source: String, // "fallback" | "synced" | "catalog" | "custom"
    created: i64,
}

async fn collect_managed_models(st: &AppState) -> Vec<ManagedModelItem> {
    let now = Utc::now().timestamp();
    let disabled = st.db.get_disabled_models().unwrap_or_default();
    let opencode_free_on = st.db.get_opencode_free_enabled();
    let mut seen = HashSet::new();
    let mut items = Vec::new();

    // 1. Configured fallback route aliases
    for route in st.db.list_routes().unwrap_or_default() {
        if !seen.insert(route.alias.clone()) {
            continue;
        }
        let enabled = !disabled.contains(&route.alias);
        items.push(ManagedModelItem {
            id: route.alias.clone(),
            provider: "fallback".into(),
            provider_name: "Fallback Routes".into(),
            model_id: route.alias.clone(),
            name: format!("Route -> {}", route.targets.join(" -> ")),
            context_length: None,
            enabled,
            provider_ready: true,
            shown_in_inference: enabled,
            is_custom: false,
            source: "fallback".into(),
            created: route.updated_at,
        });
    }

    // Precompute provider readiness once
    let mut ready_map = std::collections::HashMap::new();
    for pid in ProviderId::ALL {
        let has_acct = !st
            .db
            .list_provider_accounts(pid.as_str())
            .unwrap_or_default()
            .is_empty();
        let ready = match *pid {
            ProviderId::OpencodeFree => opencode_free_on,
            _ => has_acct,
        };
        ready_map.insert(*pid, ready);
    }

    // 3. Synced live models (preferred when available) or static catalog models per provider
    let mut synced_by_provider: std::collections::HashMap<String, Vec<crate::db::SyncedModel>> =
        std::collections::HashMap::new();
    for sm in st.db.list_synced_models().unwrap_or_default() {
        synced_by_provider
            .entry(sm.provider.clone())
            .or_default()
            .push(sm);
    }

    for pid in ProviderId::ALL {
        let ready = *ready_map.get(pid).unwrap_or(&false);
        if let Some(synced_list) = synced_by_provider.get(pid.as_str())
            && !synced_list.is_empty()
        {
            for sm in synced_list {
                if !seen.insert(sm.full_id.clone()) {
                    continue;
                }
                let enabled = !disabled.contains(&sm.full_id);
                let provider_name = if is_custom_server(*pid) {
                    // "<server> (OpenAI-Compatible Server)": the name its models go by
                    let server = sm.full_id.split('/').next().unwrap_or_default();
                    format!("{server} ({})", pid.display_name())
                } else {
                    pid.display_name().into()
                };
                items.push(ManagedModelItem {
                    id: sm.full_id.clone(),
                    provider: pid.as_str().into(),
                    provider_name,
                    model_id: sm.model_id.clone(),
                    name: sm.name.clone(),
                    context_length: sm.context_length,
                    enabled,
                    provider_ready: ready,
                    shown_in_inference: enabled && ready,
                    is_custom: false,
                    source: "synced".into(),
                    created: sm.synced_at,
                });
            }
            continue;
        }

        for m in static_models_for(*pid) {
            let full_id = format!("{}/{}", pid.as_str(), m.id);
            if !seen.insert(full_id.clone()) {
                continue;
            }
            let enabled = !disabled.contains(&full_id);
            items.push(ManagedModelItem {
                id: full_id,
                provider: pid.as_str().into(),
                provider_name: pid.display_name().into(),
                model_id: m.id,
                name: m.name,
                context_length: Some(m.context_length),
                enabled,
                provider_ready: ready,
                shown_in_inference: enabled && ready,
                is_custom: false,
                source: "catalog".into(),
                created: now,
            });
        }
    }

    // 4. User-added custom models
    for cm in st.db.list_custom_models().unwrap_or_default() {
        if !seen.insert(cm.full_id.clone()) {
            continue;
        }
        let pid = ProviderId::parse(&cm.provider);
        let ready = pid
            .and_then(|p| ready_map.get(&p).copied())
            .unwrap_or(false);
        let pname = pid
            .map(|p| p.display_name().to_string())
            .unwrap_or_else(|| cm.provider.clone());
        let enabled = !disabled.contains(&cm.full_id);
        items.push(ManagedModelItem {
            id: cm.full_id,
            provider: cm.provider,
            provider_name: pname,
            model_id: cm.model_id,
            name: cm.name,
            context_length: None,
            enabled,
            provider_ready: ready,
            shown_in_inference: enabled && ready,
            is_custom: true,
            source: "custom".into(),
            created: cm.created_at,
        });
    }

    items
}

async fn handle_list_models(State(st): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(r) = check_gateway_auth(&st, &headers, WireFormat::OpenAiChat) {
        return r;
    }
    let items = collect_managed_models(&st).await;
    let data: Vec<Value> = items
        .into_iter()
        .filter(|m| m.shown_in_inference)
        .map(|m| {
            let owned_by = if m.provider == "fallback" {
                "route-rs-fallback".to_string()
            } else {
                m.provider
            };
            json!({
                "id": m.id,
                "object": "model",
                "created": m.created,
                "owned_by": owned_by,
            })
        })
        .collect();

    Json(json!({ "object": "list", "data": data })).into_response()
}

async fn run_inference(
    st: AppState,
    endpoint: &'static str,
    client_fmt: WireFormat,
    raw_body: Value,
) -> Response {
    let started = Instant::now();
    let req_body_str = if st.logs.log_payloads {
        serde_json::to_string(&raw_body).ok()
    } else {
        None
    };

    let canon = parse_client_request(client_fmt, &raw_body);
    let requested_model = canon.model.clone();
    let candidates = resolve_candidates(&st.db, &requested_model);

    if candidates.is_empty() {
        let (pid, resolved_m) = parse_provider_model(&requested_model);
        let canonical = format!("{}/{}", pid.as_str(), resolved_m);
        let is_disabled = !st.db.is_model_enabled(requested_model.trim())
            || !st.db.is_model_enabled(&canonical);
        let (status_code, err_msg) = if is_disabled {
            (
                StatusCode::FORBIDDEN,
                format!(
                    "Model '{requested_model}' is disabled in route-rs Models settings. Enable it in the Dark Holo UI at {}",
                    st.config.base_url()
                ),
            )
        } else {
            (
                StatusCode::SERVICE_UNAVAILABLE,
                format!(
                    "No enabled account or fallback route available for model '{requested_model}'. Add an account in the Dark Holo UI at {}",
                    st.config.base_url()
                ),
            )
        };
        st.logs.record(RequestLog {
            id: Uuid::new_v4().to_string(),
            ts: Utc::now().timestamp_millis(),
            endpoint: endpoint.into(),
            client_format: client_fmt.as_str().into(),
            requested_model: requested_model.clone(),
            provider: "none".into(),
            resolved_model: requested_model,
            account_id: None,
            account_label: None,
            proxy_used: None,
            status: status_code.as_u16() as i32,
            stream: canon.stream,
            latency_ms: started.elapsed().as_millis() as i64,
            ttft_ms: None,
            input_tokens: 0,
            output_tokens: 0,
            error: Some(err_msg.clone()),
            request_body: req_body_str,
            response_body: None,
        });
        return error_response(client_fmt, status_code, &err_msg);
    }

    let mut last_err = String::from("All upstream candidates failed");
    let mut last_status = StatusCode::BAD_GATEWAY;
    let mut last_provider = String::from("none");
    let mut last_resolved = requested_model.clone();

    'candidates: for cand in candidates {
        last_provider = cand.provider.as_str().to_string();
        last_resolved = cand.model.clone();

        // Refresh OAuth token if near expiry.
        let fresh_account = match &cand.account {
            Some(a) => match st.oauth.ensure_fresh_token(a).await {
                Ok(updated) => Some(updated),
                Err(e) => {
                    let msg = format!("Token refresh error: {e}");
                    let _ = st.db.set_account_cooldown(
                        &a.id,
                        Utc::now().timestamp() + 120,
                        Some(&msg),
                    );
                    last_err = msg;
                    continue 'candidates;
                }
            },
            None => None,
        };

        let mut stripped_req: Option<crate::translator::CanonicalRequest> = None;
        let dispatch = loop {
            let active_req = stripped_req.as_ref().unwrap_or(&canon);
            let d = match dispatch_to_provider(
                cand.provider,
                &cand.model,
                fresh_account.as_ref(),
                active_req,
                &st.proxies,
            )
            .await
            {
                Ok(d) => d,
                Err(e) => {
                    last_err = e.to_string();
                    if let Some(a) = &fresh_account {
                        let _ = st.db.set_account_cooldown(
                            &a.id,
                            Utc::now().timestamp() + 20,
                            Some(&last_err),
                        );
                    }
                    continue 'candidates;
                }
            };

            let up_status = d.response.status();
            if up_status.is_success() {
                break d;
            }

            let err_body = d.response.text().await.unwrap_or_default();
            if up_status.as_u16() == 400
                && stripped_req.is_none()
                && (canon.temperature.is_some() || canon.top_p.is_some())
                && is_sampling_param_error(&err_body)
            {
                let mut r = canon.clone();
                r.temperature = None;
                r.top_p = None;
                stripped_req = Some(r);
                continue;
            }

            last_status =
                StatusCode::from_u16(up_status.as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
            last_err = format!(
                "{} HTTP {}: {}",
                cand.provider.as_str(),
                up_status.as_u16(),
                err_body
            );
            if let Some(a) = &fresh_account
                && let Some(cd) = cooldown_secs_for_status(up_status.as_u16())
            {
                let _ = st
                    .db
                    .set_account_cooldown(&a.id, Utc::now().timestamp() + cd, Some(&last_err));
            }
            // Retry next fallback on 401/403/429/5xx; surface 400 directly, except a custom server that does not have
            // the model ("model ... not found"): another server may serve it.
            let missing_model = is_custom_server(cand.provider)
                && matches!(up_status.as_u16(), 400 | 404)
                && err_body.to_ascii_lowercase().contains("not found");
            if up_status.as_u16() == 400 && !missing_model {
                break 'candidates;
            }
            continue 'candidates;
        };

        // Clear any prior error on success.
        if let Some(a) = &fresh_account
            && (a.cooldown_until > 0 || a.last_error.is_some())
        {
            let _ = st.db.set_account_cooldown(&a.id, 0, None);
        }

        let acct_id = fresh_account.as_ref().map(|a| a.id.clone());
        let acct_label = fresh_account.as_ref().map(|a| a.label.clone());
        let proxy_used = dispatch.proxy_used;
        let up_fmt = dispatch.upstream_format;

        // Case A: Client requested streaming SSE -> translate upstream SSE live!
        if canon.stream {
            let (tx, rx) = mpsc::channel::<Result<Bytes, Infallible>>(64);
            let logs = Arc::clone(&st.logs);
            let req_model_log = requested_model.clone();
            let res_model_log = cand.model.clone();
            let prov_name = cand.provider.as_str().to_string();

            tokio::spawn(async move {
                let mut encoder = ClientSseEncoder::new(client_fmt, res_model_log.clone());
                let mut collected = CollectedResponse::default();
                let mut ttft_ms: Option<i64> = None;

                if dispatch.upstream_streaming {
                    let mut byte_stream = dispatch.response.bytes_stream();
                    let mut buf = String::new();
                    let mut cur_event: Option<String> = None;

                    while let Some(chunk_res) = byte_stream.next().await {
                        let Ok(chunk) = chunk_res else { break };
                        buf.push_str(&String::from_utf8_lossy(&chunk));
                        while let Some(nl) = buf.find('\n') {
                            let line = buf[..nl].trim_end_matches('\r').to_string();
                            buf.drain(..=nl);
                            if line.is_empty() {
                                cur_event = None;
                                continue;
                            }
                            if let Some(ev) = line.strip_prefix("event:") {
                                cur_event = Some(ev.trim().to_string());
                            } else if let Some(data) = line.strip_prefix("data:") {
                                let events = parse_upstream_sse(up_fmt, cur_event.as_deref(), data);
                                for ev in events {
                                    if ttft_ms.is_none() {
                                        ttft_ms = Some(started.elapsed().as_millis() as i64);
                                    }
                                    collected.apply(&ev);
                                    for frame in encoder.encode(&ev) {
                                        if tx.send(Ok(Bytes::from(frame))).await.is_err() {
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                    }
                } else if let Ok(txt) = dispatch.response.text().await
                    && let Ok(val) = serde_json::from_str::<Value>(&txt)
                {
                    ttft_ms = Some(started.elapsed().as_millis() as i64);
                    collected = parse_upstream_json(up_fmt, &val);
                    if !collected.text.is_empty() {
                        for f in encoder.encode(&crate::translator::StreamEvent::TextDelta(
                            collected.text.clone(),
                        )) {
                            let _ = tx.send(Ok(Bytes::from(f))).await;
                        }
                    }
                }

                for frame in encoder.finish_frames(&collected) {
                    let _ = tx.send(Ok(Bytes::from(frame))).await;
                }

                let resp_summary = if logs.log_payloads {
                    serde_json::to_string(&format_client_json(client_fmt, &res_model_log, &collected))
                        .ok()
                } else {
                    None
                };

                logs.record(RequestLog {
                    id: Uuid::new_v4().to_string(),
                    ts: Utc::now().timestamp_millis(),
                    endpoint: endpoint.into(),
                    client_format: client_fmt.as_str().into(),
                    requested_model: req_model_log,
                    provider: prov_name,
                    resolved_model: res_model_log,
                    account_id: acct_id,
                    account_label: acct_label,
                    proxy_used,
                    status: 200,
                    stream: true,
                    latency_ms: started.elapsed().as_millis() as i64,
                    ttft_ms,
                    input_tokens: collected.input_tokens,
                    output_tokens: collected.output_tokens,
                    error: None,
                    request_body: req_body_str,
                    response_body: resp_summary,
                });
            });

            return Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "text/event-stream; charset=utf-8")
                .header(header::CACHE_CONTROL, "no-cache")
                .header("x-route-provider", cand.provider.as_str())
                .body(Body::from_stream(ReceiverStream::new(rx)))
                .unwrap();
        }

        // Case B: Client requested non-streaming JSON (also drains Codex forced-SSE into JSON).
        let mut collected = CollectedResponse::default();
        let mut ttft_ms: Option<i64> = None;
        if dispatch.upstream_streaming {
            let mut byte_stream = dispatch.response.bytes_stream();
            let mut buf = String::new();
            let mut cur_event: Option<String> = None;
            while let Some(chunk_res) = byte_stream.next().await {
                let Ok(chunk) = chunk_res else { break };
                buf.push_str(&String::from_utf8_lossy(&chunk));
                while let Some(nl) = buf.find('\n') {
                    let line = buf[..nl].trim_end_matches('\r').to_string();
                    buf.drain(..=nl);
                    if line.is_empty() {
                        cur_event = None;
                        continue;
                    }
                    if let Some(ev) = line.strip_prefix("event:") {
                        cur_event = Some(ev.trim().to_string());
                    } else if let Some(data) = line.strip_prefix("data:") {
                        for ev in parse_upstream_sse(up_fmt, cur_event.as_deref(), data) {
                            if ttft_ms.is_none() {
                                ttft_ms = Some(started.elapsed().as_millis() as i64);
                            }
                            collected.apply(&ev);
                        }
                    }
                }
            }
        } else {
            let text = dispatch.response.text().await.unwrap_or_default();
            ttft_ms = Some(started.elapsed().as_millis() as i64);
            if let Ok(val) = serde_json::from_str::<Value>(&text) {
                collected = parse_upstream_json(up_fmt, &val);
            } else {
                collected.text = text;
            }
        }

        let out_json = format_client_json(client_fmt, &cand.model, &collected);
        let resp_str = if st.logs.log_payloads {
            serde_json::to_string(&out_json).ok()
        } else {
            None
        };
        st.logs.record(RequestLog {
            id: Uuid::new_v4().to_string(),
            ts: Utc::now().timestamp_millis(),
            endpoint: endpoint.into(),
            client_format: client_fmt.as_str().into(),
            requested_model,
            provider: cand.provider.as_str().into(),
            resolved_model: cand.model,
            account_id: acct_id,
            account_label: acct_label,
            proxy_used,
            status: 200,
            stream: false,
            latency_ms: started.elapsed().as_millis() as i64,
            ttft_ms,
            input_tokens: collected.input_tokens,
            output_tokens: collected.output_tokens,
            error: None,
            request_body: req_body_str,
            response_body: resp_str,
        });
        return (
            StatusCode::OK,
            [(
                header::HeaderName::from_static("x-route-provider"),
                header::HeaderValue::from_str(cand.provider.as_str())
                    .unwrap_or_else(|_| header::HeaderValue::from_static("unknown")),
            )],
            Json(out_json),
        )
            .into_response();
    }

    st.logs.record(RequestLog {
        id: Uuid::new_v4().to_string(),
        ts: Utc::now().timestamp_millis(),
        endpoint: endpoint.into(),
        client_format: client_fmt.as_str().into(),
        requested_model,
        provider: last_provider,
        resolved_model: last_resolved,
        account_id: None,
        account_label: None,
        proxy_used: None,
        status: last_status.as_u16() as i32,
        stream: canon.stream,
        latency_ms: started.elapsed().as_millis() as i64,
        ttft_ms: None,
        input_tokens: 0,
        output_tokens: 0,
        error: Some(last_err.clone()),
        request_body: req_body_str,
        response_body: None,
    });
    error_response(client_fmt, last_status, &last_err)
}

fn error_response(fmt: WireFormat, status: StatusCode, msg: &str) -> Response {
    let body = match fmt {
        WireFormat::ClaudeMessages => json!({
            "type": "error",
            "error": { "type": "api_error", "message": msg }
        }),
        _ => json!({
            "error": { "message": msg, "type": "upstream_error" }
        }),
    };
    (status, Json(body)).into_response()
}

// ============================================================================
// Admin & Dark Holo Web UI API (/api/*)
// ============================================================================

async fn api_info(State(st): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(r) = check_admin_auth(&st, &headers) {
        return r;
    }
    let require_api_key = st.db.get_require_api_key();
    let cli_api_key_set = st.config.gateway_api_key.is_some();
    let active_api_key = st.config.gateway_api_key.clone().or_else(|| {
        st.db
            .list_gateway_keys()
            .ok()
            .and_then(|ks| ks.into_iter().find(|k| k.enabled).map(|k| k.key_value))
    });
    Json(json!({
        "version": env!("CARGO_PKG_VERSION"),
        "base_url": st.config.base_url(),
        "data_dir": st.config.data_dir,
        "default_proxy": st.config.default_proxy_url,
        "gateway_auth_enabled": cli_api_key_set || require_api_key,
        "require_api_key": require_api_key,
        "cli_api_key_set": cli_api_key_set,
        "active_api_key": active_api_key,
        "log_payloads": st.logs.log_payloads,
        "opencode_free_enabled": st.db.get_opencode_free_enabled(),
        "uptime_secs": (Utc::now().timestamp() - st.started_at).max(0),
        "platform": format!("{}/{}", std::env::consts::OS, std::env::consts::ARCH),
    }))
    .into_response()
}

async fn api_get_settings(State(st): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(r) = check_admin_auth(&st, &headers) {
        return r;
    }
    Json(json!({
        "opencode_free_enabled": st.db.get_opencode_free_enabled(),
        "require_api_key": st.db.get_require_api_key(),
        "cli_api_key_set": st.config.gateway_api_key.is_some(),
        "models_auto_sync": st.db.get_models_auto_sync(),
        "last_model_sync": st.db.get_last_model_sync(),
    }))
    .into_response()
}

#[derive(Deserialize)]
struct SettingsUpdateReq {
    opencode_free_enabled: Option<bool>,
    require_api_key: Option<bool>,
    models_auto_sync: Option<bool>,
}

async fn api_set_settings(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<SettingsUpdateReq>,
) -> Response {
    if let Err(r) = check_admin_auth(&st, &headers) {
        return r;
    }
    if let Some(enabled) = req.opencode_free_enabled
        && let Err(e) = st.db.set_opencode_free_enabled(enabled)
    {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response();
    }
    if let Some(req_key) = req.require_api_key
        && let Err(e) = st.db.set_require_api_key(req_key)
    {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response();
    }
    if let Some(auto_sync) = req.models_auto_sync
        && let Err(e) = st.db.set_models_auto_sync(auto_sync)
    {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response();
    }
    Json(json!({
        "opencode_free_enabled": st.db.get_opencode_free_enabled(),
        "require_api_key": st.db.get_require_api_key(),
        "cli_api_key_set": st.config.gateway_api_key.is_some(),
        "models_auto_sync": st.db.get_models_auto_sync(),
        "last_model_sync": st.db.get_last_model_sync(),
    }))
    .into_response()
}

async fn api_get_tunnels(State(st): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(r) = check_admin_auth(&st, &headers) {
        return r;
    }
    Json(st.tunnels.snapshot()).into_response()
}

#[derive(Deserialize)]
struct UpdateCloudflareReq {
    mode: String,
    token: Option<String>,
    clear_token: Option<bool>,
    transport: Option<String>,
}

async fn api_set_cloudflare_tunnel(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<UpdateCloudflareReq>,
) -> Response {
    if let Err(r) = check_admin_auth(&st, &headers) {
        return r;
    }
    let existing = st.tunnels.effective_cf_config();
    let token = if req.clear_token == Some(true) {
        None
    } else if let Some(t) = req.token.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(t.to_string())
    } else {
        existing.token
    };
    let transport = req
        .transport
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or(existing.transport);

    let next = crate::db::CloudflareStoredConfig {
        mode: req.mode,
        token,
        transport,
    };
    match st.tunnels.apply_cloudflare(next).await {
        Ok(snap) => Json(snap).into_response(),
        Err(msg) => (StatusCode::BAD_REQUEST, Json(json!({ "error": msg }))).into_response(),
    }
}

#[derive(Deserialize)]
struct UpdateTailscaleReq {
    enabled: bool,
    hostname: Option<String>,
    port: Option<u16>,
    auth_key: Option<String>,
    clear_auth_key: Option<bool>,
    control_url: Option<String>,
}

async fn api_set_tailscale_tunnel(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<UpdateTailscaleReq>,
) -> Response {
    if let Err(r) = check_admin_auth(&st, &headers) {
        return r;
    }
    let existing = st.tunnels.effective_ts_config();
    let hostname = req
        .hostname
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or(existing.hostname);
    let port = req.port.filter(|&p| p > 0).unwrap_or(existing.port);
    let auth_key = if req.clear_auth_key == Some(true) {
        None
    } else if let Some(k) = req.auth_key.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(k.to_string())
    } else {
        existing.auth_key
    };
    let control_url = req
        .control_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or(existing.control_url);

    let next = crate::db::TailscaleStoredConfig {
        enabled: req.enabled,
        hostname,
        port,
        auth_key,
        control_url,
    };
    match st.tunnels.apply_tailscale(next).await {
        Ok(snap) => Json(snap).into_response(),
        Err(msg) => (StatusCode::BAD_REQUEST, Json(json!({ "error": msg }))).into_response(),
    }
}

async fn api_reset_tailscale_identity(
    State(st): State<AppState>,
    headers: HeaderMap,
) -> Response {
    if let Err(r) = check_admin_auth(&st, &headers) {
        return r;
    }
    match st.tunnels.reset_tailscale_identity().await {
        Ok(snap) => Json(snap).into_response(),
        Err(msg) => (StatusCode::BAD_REQUEST, Json(json!({ "error": msg }))).into_response(),
    }
}

async fn api_list_keys(State(st): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(r) = check_admin_auth(&st, &headers) {
        return r;
    }
    st.logs.flush();
    match st.db.list_gateway_keys() {
        Ok(keys) => Json(json!({
            "require_api_key": st.db.get_require_api_key(),
            "cli_api_key_set": st.config.gateway_api_key.is_some(),
            "keys": keys,
        }))
        .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct CreateKeyReq {
    name: Option<String>,
    custom_key: Option<String>,
}

async fn api_create_key(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CreateKeyReq>,
) -> Response {
    if let Err(r) = check_admin_auth(&st, &headers) {
        return r;
    }
    let name = req.name.as_deref().unwrap_or("Gateway Key");
    match st.db.create_gateway_key(name, req.custom_key.as_deref()) {
        Ok(k) => (StatusCode::CREATED, Json(k)).into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct PatchKeyReq {
    enabled: bool,
}

async fn api_patch_key(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<PatchKeyReq>,
) -> Response {
    if let Err(r) = check_admin_auth(&st, &headers) {
        return r;
    }
    match st.db.set_gateway_key_enabled(&id, req.enabled) {
        Ok(true) => Json(json!({ "ok": true, "enabled": req.enabled })).into_response(),
        Ok(false) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "Gateway key not found" })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn api_delete_key(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if let Err(r) = check_admin_auth(&st, &headers) {
        return r;
    }
    match st.db.delete_gateway_key(&id) {
        Ok(deleted) => Json(json!({ "deleted": deleted })).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

#[derive(Clone, Debug, serde::Serialize)]
pub struct ProviderSyncResult {
    pub provider: String,
    pub ok: bool,
    pub count: usize,
    pub error: Option<String>,
}

/// Fetch & cache the models of every custom server of kind [pid]: each server's models are stored as
/// `<server name>/<model>`. A server that cannot be reached keeps nothing listed; the others still sync.
async fn sync_custom_servers(st: &AppState, pid: ProviderId) -> ProviderSyncResult {
    let mut rows: Vec<(String, String, String, Option<u32>)> = Vec::new();
    let mut errors = Vec::new();
    for acct in st.db.list_provider_accounts(pid.as_str()).unwrap_or_default() {
        let slug = server_slug(&acct.label);
        match fetch_provider_models(pid, Some(&acct), &st.proxies).await {
            Ok(models) => {
                for m in models {
                    rows.push((format!("{slug}/{}", m.id), m.id, m.name, m.context_length));
                }
            }
            Err(e) => errors.push(format!("{slug}: {e}")),
        }
    }
    match st.db.replace_synced_models_full(pid.as_str(), &rows) {
        Ok(n) => ProviderSyncResult {
            provider: pid.as_str().into(),
            ok: errors.is_empty() || n > 0,
            count: n,
            error: (!errors.is_empty()).then(|| errors.join("; ")),
        },
        Err(e) => ProviderSyncResult { provider: pid.as_str().into(), ok: false, count: 0, error: Some(e.to_string()) },
    }
}

/// Why a custom server cannot be saved under [label] with [base_url], or Ok: it needs an address, and a name that
/// is not a built-in provider's (`claude/...` must keep meaning Claude) and not another server's.
/// [except_id]: the account being renamed, which may keep its own name.
fn check_custom_server(st: &AppState, label: &str, base_url: Option<&str>, except_id: Option<&str>) -> Result<(), String> {
    let slug = server_slug(label);
    if slug.is_empty() {
        return Err("Give the server a name (letters, digits, '-', '_' or '.'); its models are called <name>/<model>".into());
    }
    if ProviderId::parse(&slug).is_some() {
        return Err(format!("'{slug}' is a built-in provider's name; pick another server name"));
    }
    if base_url.map(str::trim).filter(|s| !s.is_empty()).is_none() {
        return Err("A custom server needs its address (Base URL), e.g. http://127.0.0.1:8080/v1".into());
    }
    if let Some((_, other)) = crate::proxy::find_custom_server(&st.db, &slug)
        && Some(other.id.as_str()) != except_id
    {
        return Err(format!("Another server is already called '{slug}'"));
    }
    Ok(())
}

/// Fetch & cache live models for a single provider in SQLite.
pub async fn sync_models_for_provider(st: &AppState, pid: ProviderId) -> ProviderSyncResult {
    if is_custom_server(pid) {
        return sync_custom_servers(st, pid).await;
    }
    let accounts = st
        .db
        .list_provider_accounts(pid.as_str())
        .unwrap_or_default();
    let fresh_acct = match accounts.first() {
        Some(a) => match st.oauth.ensure_fresh_token(a).await {
            Ok(u) => Some(u),
            Err(e) => {
                return ProviderSyncResult {
                    provider: pid.as_str().into(),
                    ok: false,
                    count: 0,
                    error: Some(format!("Token refresh failed: {e}")),
                };
            }
        },
        None => None,
    };

    match fetch_provider_models(pid, fresh_acct.as_ref(), &st.proxies).await {
        Ok(fetched) => {
            let tuples: Vec<(String, String, Option<u32>)> = fetched
                .into_iter()
                .map(|m| (m.id, m.name, m.context_length))
                .collect();
            match st
                .db
                .replace_synced_models_for_provider(pid.as_str(), &tuples)
            {
                Ok(n) => ProviderSyncResult {
                    provider: pid.as_str().into(),
                    ok: true,
                    count: n,
                    error: None,
                },
                Err(e) => ProviderSyncResult {
                    provider: pid.as_str().into(),
                    ok: false,
                    count: 0,
                    error: Some(e.to_string()),
                },
            }
        }
        Err(e) => ProviderSyncResult {
            provider: pid.as_str().into(),
            ok: false,
            count: 0,
            error: Some(e.to_string()),
        },
    }
}

/// Sync all providers that have an enabled account, plus zero-setup OpenCode Free (if enabled)
/// and Local LLM (if reachable).
pub async fn sync_all_ready_providers(st: &AppState) -> Vec<ProviderSyncResult> {
    let opencode_free_on = st.db.get_opencode_free_enabled();
    let mut targets = Vec::new();
    for pid in ProviderId::ALL {
        let has_acct = !st
            .db
            .list_provider_accounts(pid.as_str())
            .unwrap_or_default()
            .is_empty();
        let should_sync = match *pid {
            ProviderId::OpencodeFree => opencode_free_on || has_acct,
            _ => has_acct,
        };
        if should_sync {
            targets.push(*pid);
        }
    }

    let futs = targets
        .into_iter()
        .map(|pid| sync_models_for_provider(st, pid));
    let results = futures_util::future::join_all(futs).await;
    let _ = st.db.set_last_model_sync(Utc::now().timestamp());
    results
}

async fn api_list_models(State(st): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(r) = check_admin_auth(&st, &headers) {
        return r;
    }
    let models = collect_managed_models(&st).await;
    let total = models.len();
    let enabled = models.iter().filter(|m| m.enabled).count();
    let shown_in_inference = models.iter().filter(|m| m.shown_in_inference).count();
    let synced = models.iter().filter(|m| m.source == "synced").count();
    Json(json!({
        "summary": {
            "total": total,
            "enabled": enabled,
            "shown_in_inference": shown_in_inference,
            "synced": synced,
            "auto_sync": st.db.get_models_auto_sync(),
            "last_synced_at": st.db.get_last_model_sync(),
        },
        "models": models,
    }))
    .into_response()
}

#[derive(Deserialize)]
struct SyncModelsReq {
    provider: Option<String>,
}

async fn api_sync_models(
    State(st): State<AppState>,
    headers: HeaderMap,
    body: Option<Json<SyncModelsReq>>,
) -> Response {
    if let Err(r) = check_admin_auth(&st, &headers) {
        return r;
    }
    let provider_arg = body.and_then(|Json(r)| r.provider).filter(|s| !s.trim().is_empty());
    let results = if let Some(p_str) = provider_arg {
        let Some(pid) = ProviderId::parse(&p_str) else {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": format!("Unsupported provider '{p_str}'") })),
            )
                .into_response();
        };
        let r = sync_models_for_provider(&st, pid).await;
        if r.ok {
            let _ = st.db.set_last_model_sync(Utc::now().timestamp());
        }
        vec![r]
    } else {
        sync_all_ready_providers(&st).await
    };

    let any_ok = results.iter().any(|r| r.ok);
    Json(json!({
        "ok": any_ok,
        "synced_at": st.db.get_last_model_sync(),
        "results": results,
    }))
    .into_response()
}

#[derive(Deserialize)]
struct ToggleModelsReq {
    id: Option<String>,
    ids: Option<Vec<String>>,
    enabled: bool,
}

async fn api_toggle_models(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ToggleModelsReq>,
) -> Response {
    if let Err(r) = check_admin_auth(&st, &headers) {
        return r;
    }
    let mut targets = Vec::new();
    if let Some(single) = req.id {
        let t = single.trim().to_string();
        if !t.is_empty() {
            targets.push(t);
        }
    }
    if let Some(many) = req.ids {
        for s in many {
            let t = s.trim().to_string();
            if !t.is_empty() {
                targets.push(t);
            }
        }
    }
    if targets.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "id or ids is required" })),
        )
            .into_response();
    }
    let res = if targets.len() == 1 {
        st.db.set_model_enabled(&targets[0], req.enabled)
    } else {
        st.db.set_models_enabled_bulk(&targets, req.enabled)
    };
    match res {
        Ok(_) => Json(json!({ "ok": true, "count": targets.len(), "enabled": req.enabled }))
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct AddCustomModelReq {
    provider: String,
    model_id: String,
    name: Option<String>,
}

async fn api_add_custom_model(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<AddCustomModelReq>,
) -> Response {
    if let Err(r) = check_admin_auth(&st, &headers) {
        return r;
    }
    let Some(pid) = ProviderId::parse(&req.provider) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": format!("Unsupported provider '{}'", req.provider) })),
        )
            .into_response();
    };
    let mid = req.model_id.trim();
    if mid.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "model_id is required" })),
        )
            .into_response();
    }
    match st.db.upsert_custom_model(pid.as_str(), mid, req.name.as_deref()) {
        Ok(m) => (StatusCode::CREATED, Json(m)).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct DeleteCustomModelQuery {
    id: String,
}

async fn api_delete_custom_model(
    State(st): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<DeleteCustomModelQuery>,
) -> Response {
    if let Err(r) = check_admin_auth(&st, &headers) {
        return r;
    }
    match st.db.delete_custom_model(q.id.trim()) {
        Ok(deleted) => Json(json!({ "deleted": deleted })).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn api_stats(State(st): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(r) = check_admin_auth(&st, &headers) {
        return r;
    }
    st.logs.flush();
    match st.db.stats() {
        Ok(s) => Json(s).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

async fn api_providers(State(st): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(r) = check_admin_auth(&st, &headers) {
        return r;
    }
    let list: Vec<Value> = ProviderId::ALL
        .iter()
        .map(|p| {
            json!({
                "id": p.as_str(),
                "name": p.display_name(),
                "supports_oauth": p.supports_oauth(),
                "default_base_url": p.default_base_url(),
                "models": static_models_for(*p),
            })
        })
        .collect();
    Json(list).into_response()
}

async fn api_list_accounts(State(st): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(r) = check_admin_auth(&st, &headers) {
        return r;
    }
    match st.db.list_accounts() {
        Ok(accts) => Json(accts.iter().map(Account::to_public).collect::<Vec<_>>()).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

#[derive(Deserialize)]
struct AddAccountReq {
    provider: String,
    label: Option<String>,
    auth_type: Option<String>,
    access_token: Option<String>,
    refresh_token: Option<String>,
    base_url: Option<String>,
    proxy_url: Option<String>,
    priority: Option<i32>,
    extra: Option<Value>,
}

async fn api_add_account(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<AddAccountReq>,
) -> Response {
    if let Err(r) = check_admin_auth(&st, &headers) {
        return r;
    }
    let Some(pid) = ProviderId::parse(&req.provider) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": format!("Unsupported provider '{}'", req.provider) })),
        )
            .into_response();
    };
    let token = req.access_token.unwrap_or_default().trim().to_string();
    let auth_type = req.auth_type.unwrap_or_else(|| {
        if token.starts_with("sk-ant-oat") {
            "oauth".into()
        } else if (is_custom_server(pid) || pid == ProviderId::OpencodeFree) && token.is_empty() {
            "none".into()
        } else {
            "apikey".into()
        }
    });
    // a custom server's key is optional (local servers usually have none)
    if token.is_empty() && !(is_custom_server(pid) || pid == ProviderId::OpencodeFree) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "access_token / API key is required" })),
        )
            .into_response();
    }
    let label = req
        .label
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("{} account", pid.display_name()));
    if is_custom_server(pid) {
        if let Err(msg) = check_custom_server(&st, &label, req.base_url.as_deref(), None) {
            return (StatusCode::BAD_REQUEST, Json(json!({ "error": msg }))).into_response();
        }
    }

    let acct = Account {
        id: Uuid::new_v4().to_string(),
        provider: pid.as_str().into(),
        label,
        auth_type,
        access_token: token,
        refresh_token: req.refresh_token.filter(|s| !s.trim().is_empty()),
        expires_at: None,
        base_url: req.base_url.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()),
        proxy_url: req.proxy_url.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()),
        email: None,
        extra_json: req
            .extra
            .map(|v| v.to_string())
            .unwrap_or_else(|| "{}".into()),
        priority: req.priority.unwrap_or(100),
        enabled: true,
        cooldown_until: 0,
        last_error: None,
        created_at: 0,
        updated_at: 0,
    };

    match st.db.upsert_account(acct) {
        Ok(saved) => {
            if st.db.get_models_auto_sync() {
                let st_bg = st.clone();
                tokio::spawn(async move {
                    let _ = sync_models_for_provider(&st_bg, pid).await;
                });
            }
            (StatusCode::CREATED, Json(saved.to_public())).into_response()
        }
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

#[derive(Deserialize)]
struct PatchAccountReq {
    label: Option<String>,
    enabled: Option<bool>,
    priority: Option<i32>,
    proxy_url: Option<String>,
    base_url: Option<String>,
    extra: Option<Value>,
}

async fn api_patch_account(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<PatchAccountReq>,
) -> Response {
    if let Err(r) = check_admin_auth(&st, &headers) {
        return r;
    }
    let Ok(Some(mut acct)) = st.db.get_account(&id) else {
        return (StatusCode::NOT_FOUND, Json(json!({ "error": "Account not found" }))).into_response();
    };
    if let Some(l) = req.label {
        acct.label = l;
    }
    if let Some(e) = req.enabled {
        acct.enabled = e;
    }
    if let Some(p) = req.priority {
        acct.priority = p;
    }
    if let Some(px) = req.proxy_url {
        let t = px.trim().to_string();
        acct.proxy_url = if t.is_empty() { None } else { Some(t) };
    }
    if let Some(bu) = req.base_url {
        let t = bu.trim().to_string();
        acct.base_url = if t.is_empty() { None } else { Some(t) };
    }
    if let Some(ex) = req.extra {
        acct.extra_json = ex.to_string();
    }
    let custom = ProviderId::parse(&acct.provider).filter(|p| is_custom_server(*p));
    if custom.is_some()
        && let Err(msg) = check_custom_server(&st, &acct.label, acct.base_url.as_deref(), Some(&acct.id))
    {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": msg }))).into_response();
    }
    match st.db.upsert_account(acct) {
        Ok(saved) => {
            // a renamed or re-addressed server lists its models under the new name / from the new address
            if let Some(pid) = custom {
                let st_bg = st.clone();
                tokio::spawn(async move {
                    let _ = sync_models_for_provider(&st_bg, pid).await;
                });
            }
            Json(saved.to_public()).into_response()
        }
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

async fn api_delete_account(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if let Err(r) = check_admin_auth(&st, &headers) {
        return r;
    }
    let pid = st.db.get_account(&id).ok().flatten().and_then(|a| ProviderId::parse(&a.provider));
    match st.db.delete_account(&id) {
        Ok(deleted) => {
            if let Some(pid) = pid.filter(|p| is_custom_server(*p)) {
                let _ = sync_models_for_provider(&st, pid).await;
            }
            Json(json!({ "deleted": deleted })).into_response()
        }
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

async fn api_clear_cooldown(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if let Err(r) = check_admin_auth(&st, &headers) {
        return r;
    }
    match st.db.set_account_cooldown(&id, 0, None) {
        Ok(_) => Json(json!({ "ok": true })).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

async fn api_test_account(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if let Err(r) = check_admin_auth(&st, &headers) {
        return r;
    }
    let Ok(Some(acct)) = st.db.get_account(&id) else {
        return (StatusCode::NOT_FOUND, Json(json!({ "error": "Account not found" }))).into_response();
    };
    let fresh = match st.oauth.ensure_fresh_token(&acct).await {
        Ok(a) => a,
        Err(e) => return Json(json!({ "ok": false, "status": 401, "detail": e.to_string() })).into_response(),
    };
    match probe_account(&fresh, &st.proxies).await {
        Ok(res) => Json(res).into_response(),
        Err(e) => Json(json!({ "ok": false, "status": 0, "detail": e.to_string() })).into_response(),
    }
}

// ============================================================================
// OAuth endpoints
// ============================================================================

#[derive(Deserialize)]
struct OAuthStartReq {
    provider: String,
    label: Option<String>,
    proxy_url: Option<String>,
}

async fn api_oauth_start(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<OAuthStartReq>,
) -> Response {
    if let Err(r) = check_admin_auth(&st, &headers) {
        return r;
    }
    match st
        .oauth
        .start_flow(&req.provider, &st.config.base_url(), req.label, req.proxy_url)
        .await
    {
        Ok(res) => Json(res).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

#[derive(Deserialize)]
struct OAuthCompleteReq {
    state: Option<String>,
    code: String,
}

async fn api_oauth_complete(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<OAuthCompleteReq>,
) -> Response {
    if let Err(r) = check_admin_auth(&st, &headers) {
        return r;
    }
    match st.oauth.complete_flow(req.state.as_deref(), &req.code).await {
        Ok(acct) => {
            if st.db.get_models_auto_sync()
                && let Some(pid) = ProviderId::parse(&acct.provider)
            {
                let st_bg = st.clone();
                tokio::spawn(async move {
                    let _ = sync_models_for_provider(&st_bg, pid).await;
                });
            }
            Json(acct.to_public()).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

#[derive(Deserialize)]
struct OAuthCallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}

async fn api_oauth_cb_antigravity(
    State(st): State<AppState>,
    Query(q): Query<OAuthCallbackQuery>,
) -> Html<String> {
    if let Some(err) = q.error {
        return Html(format!(
            "<!doctype html><html><body style='background:#0c0c0c;color:#ff5555;font-family:monospace;padding:32px'>\
             <h2>Antigravity OAuth Error</h2><p>{err}</p></body></html>"
        ));
    }
    let Some(code) = q.code else {
        return Html(
            "<!doctype html><html><body style='background:#0c0c0c;color:#ff5555;font-family:monospace;padding:32px'>\
             <h2>Missing OAuth code</h2></body></html>"
                .into(),
        );
    };
    match st.oauth.complete_flow(q.state.as_deref(), &code).await {
        Ok(acct) => Html(format!(
            "<!doctype html><html><body style='background:#0c0c0c;color:#e8e8e8;font-family:monospace;padding:32px'>\
             <h2 style='color:#33b5e5'>Antigravity Connected</h2>\
             <p>Account <b>{}</b> saved in route-rs. You can close this tab and return to the dashboard.</p>\
             <script>if(window.opener){{window.opener.postMessage({{type:'oauth_done'}},'*');}}</script>\
             </body></html>",
            acct.label
        )),
        Err(e) => Html(format!(
            "<!doctype html><html><body style='background:#0c0c0c;color:#ff5555;font-family:monospace;padding:32px'>\
             <h2>Antigravity Exchange Failed</h2><p>{e}</p></body></html>"
        )),
    }
}

// ============================================================================
// Routes, Logs, and Local llama.cpp API
// ============================================================================

async fn api_list_routes(State(st): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(r) = check_admin_auth(&st, &headers) {
        return r;
    }
    match st.db.list_routes() {
        Ok(r) => Json(r).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

#[derive(Deserialize)]
struct UpsertRouteReq {
    alias: String,
    targets: Vec<String>,
}

async fn api_upsert_route(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<UpsertRouteReq>,
) -> Response {
    if let Err(r) = check_admin_auth(&st, &headers) {
        return r;
    }
    let alias = req.alias.trim().to_string();
    let targets: Vec<String> = req
        .targets
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if alias.is_empty() || targets.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "alias and at least one target are required" })),
        )
            .into_response();
    }
    match st.db.upsert_route(&alias, &targets) {
        Ok(r) => Json(r).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

async fn api_delete_route(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(alias): Path<String>,
) -> Response {
    if let Err(r) = check_admin_auth(&st, &headers) {
        return r;
    }
    match st.db.delete_route(&alias) {
        Ok(d) => Json(json!({ "deleted": d })).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

#[derive(Deserialize)]
struct LogsQuery {
    limit: Option<usize>,
    provider: Option<String>,
}

async fn api_list_logs(
    State(st): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<LogsQuery>,
) -> Response {
    if let Err(r) = check_admin_auth(&st, &headers) {
        return r;
    }
    st.logs.flush();
    let prov = q.provider.as_deref().filter(|s| !s.trim().is_empty());
    match st.db.list_logs(q.limit.unwrap_or(100), prov, false) {
        Ok(logs) => Json(logs).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

async fn api_get_log(
    State(st): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if let Err(r) = check_admin_auth(&st, &headers) {
        return r;
    }
    st.logs.flush();
    match st.db.get_log(&id) {
        Ok(Some(log)) => Json(log).into_response(),
        Ok(None) => (StatusCode::NOT_FOUND, Json(json!({ "error": "Log not found" }))).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

async fn api_clear_logs(State(st): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(r) = check_admin_auth(&st, &headers) {
        return r;
    }
    st.logs.flush();
    match st.db.clear_logs() {
        Ok(_) => Json(json!({ "ok": true })).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

async fn api_logs_stream(State(st): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(r) = check_admin_auth(&st, &headers) {
        return r;
    }
    let rx = st.logs.subscribe();
    let stream = tokio_stream::wrappers::BroadcastStream::new(rx).filter_map(|item| async move {
        match item {
            Ok(log) => {
                let data = serde_json::to_string(&log).ok()?;
                Some(Ok::<Event, Infallible>(Event::default().event("log").data(data)))
            }
            Err(_) => None,
        }
    });
    Sse::new(stream)
        .keep_alive(KeepAlive::default())
        .into_response()
}

#[cfg(test)]
mod webui_tests {
    use super::*;
    use axum::http::HeaderValue;
    use flate2::read::GzDecoder;
    use std::io::Read;

    #[tokio::test]
    async fn serve_webui_returns_gzip_when_accepted() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::ACCEPT_ENCODING,
            HeaderValue::from_static("gzip, deflate, br"),
        );
        let resp = serve_webui(headers).await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get(header::CONTENT_ENCODING).and_then(|v| v.to_str().ok()),
            Some("gzip")
        );
        assert_eq!(
            resp.headers().get(header::VARY).and_then(|v| v.to_str().ok()),
            Some("Accept-Encoding")
        );
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let mut decoded = String::new();
        GzDecoder::new(&body[..]).read_to_string(&mut decoded).unwrap();
        assert_eq!(decoded, include_str!("webui/index.html"));
    }

    #[tokio::test]
    async fn serve_webui_returns_plain_html_without_accept_encoding() {
        let resp = serve_webui(HeaderMap::new()).await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(resp.headers().get(header::CONTENT_ENCODING).is_none());
        assert_eq!(
            resp.headers().get(header::VARY).and_then(|v| v.to_str().ok()),
            Some("Accept-Encoding")
        );
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(
            std::str::from_utf8(&body).unwrap(),
            include_str!("webui/index.html")
        );
    }

    #[tokio::test]
    async fn serve_webui_respects_gzip_q_zero() {
        let mut headers = HeaderMap::new();
        headers.insert(header::ACCEPT_ENCODING, HeaderValue::from_static("gzip;q=0"));
        let resp = serve_webui(headers).await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(resp.headers().get(header::CONTENT_ENCODING).is_none());
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(
            std::str::from_utf8(&body).unwrap(),
            include_str!("webui/index.html")
        );
    }
}

