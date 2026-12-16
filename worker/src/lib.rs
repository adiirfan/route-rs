//! Cloudflare Workers (Rust WASM + D1) entrypoint for `route-rs`.
//! Shares `models.rs`, `translator.rs`, and the embedded Dark Holo Web UI (`index.html`)
//! directly with the native binary.

#![allow(dead_code)]

#[path = "../../src/models.rs"]
mod models;
#[path = "../../src/translator.rs"]
mod translator;

mod auth;
mod d1;
mod providers;

use std::collections::{HashMap, HashSet};

use chrono::Utc;
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;
use worker::*;

use crate::auth::{
    SESSION_COOKIE_NAME, SESSION_TTL_SECS, build_session_cookie, constant_time_eq, env_opt,
    extract_cookie,
};
use crate::d1::{Account, RequestLog, Store};
use crate::models::{ProviderId, is_custom_server, parse_provider_model, server_slug, static_models_for};
use crate::providers::{
    complete_oauth_flow, dispatch_to_provider, ensure_fresh_token, fetch_provider_models,
    probe_account, start_oauth_flow,
};
use crate::translator::{
    ClientSseEncoder, CollectedResponse, WireFormat, format_client_json, is_sampling_param_error,
    parse_client_request, parse_upstream_json, parse_upstream_sse,
};

const WEBUI_HTML: &str = include_str!("../../src/webui/index.html");

fn with_cors(mut resp: Response) -> Result<Response> {
    let hdrs = resp.headers_mut();
    let _ = hdrs.set("Access-Control-Allow-Origin", "*");
    let _ = hdrs.set("Access-Control-Allow-Methods", "GET, POST, PATCH, DELETE, OPTIONS");
    let _ = hdrs.set(
        "Access-Control-Allow-Headers",
        "Content-Type, Authorization, x-api-key, x-goog-api-key, x-admin-token",
    );
    Ok(resp)
}

fn json_resp(status: u16, body: &Value) -> Result<Response> {
    let resp = Response::from_json(body)?.with_status(status);
    with_cors(resp)
}

fn json_resp_with_cookie(status: u16, body: &Value, cookie: &str) -> Result<Response> {
    let mut resp = Response::from_json(body)?.with_status(status);
    let _ = resp.headers_mut().set("Set-Cookie", cookie);
    with_cors(resp)
}

fn html_resp(status: u16, html: &str) -> Result<Response> {
    let resp = Response::from_html(html)?.with_status(status);
    with_cors(resp)
}

fn get_store(env: &Env) -> Result<Store> {
    Ok(Store::new(env.d1("DB")?))
}

fn origin_of(req: &Request) -> String {
    req.url()
        .ok()
        .map(|u| u.origin().ascii_serialization())
        .unwrap_or_else(|| "https://route-rs.workers.dev".into())
}

fn is_https(req: &Request) -> bool {
    req.url().ok().is_some_and(|u| u.scheme() == "https")
}

fn log_payloads_enabled(env: &Env) -> bool {
    env_opt(env, "ROUTE_LOG_PAYLOADS")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(true)
}

// ============================================================================
// Auth Guards (Admin Web UI + Inference Gateway API Key)
// ============================================================================

async fn verify_admin_secret(store: &Store, env: &Env, secret: &str) -> bool {
    let trimmed = secret.trim();
    if trimmed.is_empty() {
        return false;
    }
    if let Some(expected) = env_opt(env, "ROUTE_ADMIN_TOKEN")
        && constant_time_eq(expected.as_bytes(), trimmed.as_bytes())
    {
        return true;
    }
    store.verify_admin_password(trimmed).await
}

async fn is_admin_authenticated(store: &Store, env: &Env, req: &Request) -> bool {
    let cli_set = env_opt(env, "ROUTE_ADMIN_TOKEN").is_some();
    let pw_set = store.has_admin_password().await;
    if !cli_set && !pw_set {
        return false;
    }
    let headers = req.headers();
    if let Some(cookie_tok) = extract_cookie(headers, SESSION_COOKIE_NAME)
        && store.verify_admin_session(&cookie_tok).await
    {
        return true;
    }
    let bearer = headers
        .get("Authorization")
        .ok()
        .flatten()
        .and_then(|s| {
            let t = s.trim().to_string();
            if t.len() >= 7 && t[..7].eq_ignore_ascii_case("bearer ") {
                Some(t[7..].trim().to_string())
            } else {
                None
            }
        });
    let x_tok = headers
        .get("x-admin-token")
        .ok()
        .flatten()
        .map(|s| s.trim().to_string());
    for tok in [bearer, x_tok].into_iter().flatten() {
        if verify_admin_secret(store, env, &tok).await || store.verify_admin_session(&tok).await {
            return true;
        }
    }
    false
}

async fn require_admin(store: &Store, env: &Env, req: &Request) -> Option<Response> {
    if is_admin_authenticated(store, env, req).await {
        None
    } else {
        json_resp(
            401,
            &json!({ "error": "Unauthorized — please sign in to the Web UI" }),
        )
        .ok()
    }
}

async fn check_gateway_auth(
    store: &Store,
    env: &Env,
    req: &Request,
    fmt: WireFormat,
) -> Option<Response> {
    let env_key = env_opt(env, "ROUTE_API_KEY");
    let require_auth = env_key.is_some() || store.get_require_api_key().await;
    if !require_auth {
        return None;
    }
    // Ensure a default key exists on first inference call if none exist yet.
    if env_key.is_none() {
        let _ = store.ensure_default_gateway_key().await;
    }

    let headers = req.headers();
    let bearer = headers
        .get("Authorization")
        .ok()
        .flatten()
        .and_then(|s| {
            let t = s.trim().to_string();
            if t.len() >= 7 && t[..7].eq_ignore_ascii_case("bearer ") {
                Some(t[7..].trim().to_string())
            } else {
                None
            }
        });
    let x_api = headers
        .get("x-api-key")
        .ok()
        .flatten()
        .map(|s| s.trim().to_string());
    let x_goog = headers
        .get("x-goog-api-key")
        .ok()
        .flatten()
        .map(|s| s.trim().to_string());

    for tok in [bearer, x_api, x_goog].into_iter().flatten() {
        if tok.is_empty() {
            continue;
        }
        if let Some(ref expected) = env_key
            && constant_time_eq(expected.as_bytes(), tok.as_bytes())
        {
            return None;
        }
        if store.verify_gateway_key(&tok).await.ok().flatten().is_some() {
            return None;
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
    let mut resp = Response::from_json(&body).ok()?.with_status(401);
    let _ = resp.headers_mut().set("WWW-Authenticate", "Bearer");
    with_cors(resp).ok()
}

fn error_response(fmt: WireFormat, status: u16, msg: &str) -> Result<Response> {
    let body = match fmt {
        WireFormat::ClaudeMessages => json!({
            "type": "error",
            "error": { "type": "api_error", "message": msg }
        }),
        _ => json!({
            "error": { "message": msg, "type": "upstream_error" }
        }),
    };
    json_resp(status, &body)
}

fn cooldown_secs_for_status(status: u16) -> Option<i64> {
    match status {
        429 => Some(60),
        401 | 403 => Some(300),
        500..=599 => Some(20),
        _ => None,
    }
}

// ============================================================================
// Managed Model Catalog (Unified across /v1/models and /api/models)
// ============================================================================

#[derive(Clone, Debug, Serialize)]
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
    source: String,
    created: i64,
}

async fn collect_managed_models(store: &Store) -> Vec<ManagedModelItem> {
    let now = Utc::now().timestamp();
    let disabled = store.get_disabled_models().await.unwrap_or_default();
    let opencode_free_on = store.get_opencode_free_enabled().await;
    let mut seen = HashSet::new();
    let mut items = Vec::new();

    for route in store.list_routes().await.unwrap_or_default() {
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

    let mut ready_map = HashMap::new();
    for pid in ProviderId::ALL {
        let has_acct = !store
            .list_provider_accounts(pid.as_str())
            .await
            .unwrap_or_default()
            .is_empty();
        let ready = match *pid {
            ProviderId::OpencodeFree => opencode_free_on || has_acct,
            _ => has_acct,
        };
        ready_map.insert(*pid, ready);
    }

    let mut synced_by_provider: HashMap<String, Vec<crate::d1::SyncedModel>> = HashMap::new();
    for sm in store.list_synced_models().await.unwrap_or_default() {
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
                items.push(ManagedModelItem {
                    id: sm.full_id.clone(),
                    provider: pid.as_str().into(),
                    provider_name: if is_custom_server(*pid) {
                        format!("{} ({})", sm.full_id.split('/').next().unwrap_or_default(), pid.display_name())
                    } else {
                        pid.display_name().into()
                    },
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

    for cm in store.list_custom_models().await.unwrap_or_default() {
        if !seen.insert(cm.full_id.clone()) {
            continue;
        }
        let pid = ProviderId::parse(&cm.provider);
        let ready = pid.and_then(|p| ready_map.get(&p).copied()).unwrap_or(false);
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

#[derive(Clone, Debug, Serialize)]
struct ProviderSyncResult {
    provider: String,
    ok: bool,
    count: usize,
    error: Option<String>,
}

/// Every custom server of kind [pid]: its models stored as `<server name>/<model>`.
async fn sync_custom_servers(store: &Store, pid: ProviderId) -> ProviderSyncResult {
    let mut rows: Vec<(String, String, String, Option<u32>)> = Vec::new();
    let mut errors = Vec::new();
    for acct in store.list_provider_accounts(pid.as_str()).await.unwrap_or_default() {
        let slug = server_slug(&acct.label);
        match fetch_provider_models(pid, Some(&acct)).await {
            Ok(models) => {
                for m in models {
                    rows.push((format!("{slug}/{}", m.id), m.id, m.name, m.context_length));
                }
            }
            Err(e) => errors.push(format!("{slug}: {e}")),
        }
    }
    match store.replace_synced_models_full(pid.as_str(), &rows).await {
        Ok(n) => ProviderSyncResult {
            provider: pid.as_str().into(),
            ok: errors.is_empty() || n > 0,
            count: n,
            error: (!errors.is_empty()).then(|| errors.join("; ")),
        },
        Err(e) => ProviderSyncResult { provider: pid.as_str().into(), ok: false, count: 0, error: Some(e.to_string()) },
    }
}

/// The user's own server added under [name] (matched on its slug), and its kind.
async fn find_custom_server(store: &Store, name: &str) -> Option<(ProviderId, Account)> {
    let want = server_slug(name);
    if want.is_empty() {
        return None;
    }
    for pid in [ProviderId::OpenaiCompatible, ProviderId::AnthropicCompatible] {
        if let Some(a) = store
            .list_provider_accounts(pid.as_str())
            .await
            .unwrap_or_default()
            .into_iter()
            .find(|a| server_slug(&a.label) == want)
        {
            return Some((pid, a));
        }
    }
    None
}

async fn sync_models_for_provider(store: &Store, env: &Env, pid: ProviderId) -> ProviderSyncResult {
    if is_custom_server(pid) {
        return sync_custom_servers(store, pid).await;
    }
    let accounts = store
        .list_provider_accounts(pid.as_str())
        .await
        .unwrap_or_default();
    let fresh_acct = match accounts.first() {
        Some(a) => match ensure_fresh_token(store, env, a).await {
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
    match fetch_provider_models(pid, fresh_acct.as_ref()).await {
        Ok(fetched) => {
            let tuples: Vec<(String, String, Option<u32>)> = fetched
                .into_iter()
                .map(|m| (m.id, m.name, m.context_length))
                .collect();
            match store
                .replace_synced_models_for_provider(pid.as_str(), &tuples)
                .await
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

// ============================================================================
// Candidate Resolution & Inference Pipeline
// ============================================================================

struct DispatchCandidate {
    provider: ProviderId,
    model: String,
    account: Option<Account>,
}

async fn resolve_candidates(store: &Store, requested_model: &str) -> Vec<DispatchCandidate> {
    let trimmed = requested_model.trim();
    let route_opt = store.get_route(trimmed).await.ok().flatten();
    if route_opt.is_some() && !store.is_model_enabled(trimmed).await {
        return Vec::new();
    }
    let target_specs: Vec<String> = match route_opt {
        Some(route) if !route.targets.is_empty() => route.targets,
        _ => vec![trimmed.to_string()],
    };
    let opencode_free_on = store.get_opencode_free_enabled().await;
    let now = Utc::now().timestamp();
    let mut ready = Vec::new();
    let mut cooling = Vec::new();

    for spec in target_specs {
        // `<server name>/<model>`: one of the user's own servers
        if let Some((prefix, rest)) = spec.trim().split_once('/')
            && ProviderId::parse(prefix).is_none()
            && let Some((pid, acct)) = find_custom_server(store, prefix).await
        {
            if !store.is_model_enabled(spec.trim()).await {
                continue;
            }
            let cand = DispatchCandidate { provider: pid, model: rest.to_string(), account: Some(acct.clone()) };
            if acct.cooldown_until <= now { ready.push(cand) } else { cooling.push(cand) }
            continue;
        }

        let (pid, model) = parse_provider_model(&spec);
        let canonical = format!("{}/{}", pid.as_str(), model);
        if !store.is_model_enabled(&canonical).await {
            continue;
        }
        if pid == ProviderId::OpencodeFree && !opencode_free_on {
            continue;
        }
        let mut accounts = store
            .list_provider_accounts(pid.as_str())
            .await
            .unwrap_or_default();
        if is_custom_server(pid) {
            // a bare model name: the servers that list it, else every server
            let mut listing = Vec::new();
            for a in &accounts {
                if store.synced_model_exists(&format!("{}/{}", server_slug(&a.label), model)).await {
                    listing.push(a.clone());
                }
            }
            if !listing.is_empty() {
                accounts = listing;
            }
        }
        if accounts.is_empty() && pid == ProviderId::OpencodeFree {
            ready.push(DispatchCandidate {
                provider: pid,
                model,
                account: None,
            });
            continue;
        }
        for acct in accounts {
            let cand = DispatchCandidate {
                provider: pid,
                model: model.clone(),
                account: Some(acct.clone()),
            };
            if acct.cooldown_until <= now {
                ready.push(cand);
            } else {
                cooling.push(cand);
            }
        }
    }
    ready.extend(cooling);
    ready
}

async fn run_inference(
    env: Env,
    req: Request,
    endpoint: &'static str,
    client_fmt: WireFormat,
    raw_body: Value,
) -> Result<Response> {
    let store = get_store(&env)?;
    if let Some(resp) = check_gateway_auth(&store, &env, &req, client_fmt).await {
        return Ok(resp);
    }

    let started_ms = Utc::now().timestamp_millis();
    let save_bodies = log_payloads_enabled(&env);
    let req_body_str = if save_bodies {
        serde_json::to_string(&raw_body).ok()
    } else {
        None
    };

    let canon = parse_client_request(client_fmt, &raw_body);
    let requested_model = canon.model.clone();
    let candidates = resolve_candidates(&store, &requested_model).await;

    if candidates.is_empty() {
        let (pid, resolved_m) = parse_provider_model(&requested_model);
        let canonical = format!("{}/{}", pid.as_str(), resolved_m);
        let is_disabled = !store.is_model_enabled(requested_model.trim()).await
            || !store.is_model_enabled(&canonical).await;
        let (code, msg) = if is_disabled {
            (
                403u16,
                format!("Model '{requested_model}' is disabled in route-rs Models settings."),
            )
        } else {
            (
                503u16,
                format!("No enabled account or fallback route available for model '{requested_model}'."),
            )
        };
        let _ = store
            .insert_log(&RequestLog {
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
                status: code as i32,
                stream: canon.stream,
                latency_ms: (Utc::now().timestamp_millis() - started_ms).max(0),
                ttft_ms: None,
                input_tokens: 0,
                output_tokens: 0,
                error: Some(msg.clone()),
                request_body: req_body_str,
                response_body: None,
            })
            .await;
        return error_response(client_fmt, code, &msg);
    }

    let mut last_err = String::from("All upstream candidates failed");
    let mut last_status: u16 = 502;
    let mut last_provider = String::from("none");
    let mut last_resolved = requested_model.clone();

    'candidates: for cand in candidates {
        last_provider = cand.provider.as_str().to_string();
        last_resolved = cand.model.clone();

        let fresh_account = match &cand.account {
            Some(a) => match ensure_fresh_token(&store, &env, a).await {
                Ok(u) => Some(u),
                Err(e) => {
                    let msg = format!("Token refresh error: {e}");
                    let _ = store
                        .set_account_cooldown(&a.id, Utc::now().timestamp() + 120, Some(&msg))
                        .await;
                    last_err = msg;
                    continue 'candidates;
                }
            },
            None => None,
        };

        let client_ip = req.headers().get("CF-Connecting-IP").ok().flatten();
        let mut stripped_req: Option<crate::translator::CanonicalRequest> = None;
        let mut dispatch = loop {
            let active_req = stripped_req.as_ref().unwrap_or(&canon);
            let mut d = match dispatch_to_provider(
                cand.provider,
                &cand.model,
                fresh_account.as_ref(),
                active_req,
                client_ip.as_deref(),
            )
            .await
            {
                Ok(d) => d,
                Err(e) => {
                    last_err = e.to_string();
                    continue 'candidates;
                }
            };

            let up_status = d.response.status_code();
            if (200..300).contains(&up_status) {
                break d;
            }

            let err_body = d.response.text().await.unwrap_or_default();
            if up_status == 400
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

            last_status = up_status;
            last_err = format!("{} HTTP {}: {}", cand.provider.as_str(), up_status, err_body);
            if let Some(a) = &fresh_account
                && let Some(cd) = cooldown_secs_for_status(up_status)
            {
                let _ = store
                    .set_account_cooldown(&a.id, Utc::now().timestamp() + cd, Some(&last_err))
                    .await;
            }
            // surface 400 directly, except a custom server that does not have the model: another may serve it
            let missing_model = is_custom_server(cand.provider)
                && matches!(up_status, 400 | 404)
                && err_body.to_ascii_lowercase().contains("not found");
            if up_status == 400 && !missing_model {
                break 'candidates;
            }
            continue 'candidates;
        };

        if let Some(a) = &fresh_account
            && (a.cooldown_until > 0 || a.last_error.is_some())
        {
            let _ = store.set_account_cooldown(&a.id, 0, None).await;
        }

        let acct_id = fresh_account.as_ref().map(|a| a.id.clone());
        let acct_label = fresh_account.as_ref().map(|a| a.label.clone());
        let up_fmt = dispatch.upstream_format;

        // Streaming SSE response translated live via `Response::from_stream`
        if canon.stream {
            if dispatch.upstream_streaming {
                let up_stream = dispatch.response.stream()?;
                let res_model = cand.model.clone();
                let prov_str = cand.provider.as_str().to_string();
                let req_model_log = requested_model.clone();
                let env_log = env.clone();
                let req_body_log = req_body_str.clone();

                struct SseState<S> {
                    up: S,
                    buf: String,
                    cur_event: Option<String>,
                    encoder: ClientSseEncoder,
                    collected: CollectedResponse,
                    ttft_ms: Option<i64>,
                    done: bool,
                    started_ms: i64,
                    env: Env,
                    endpoint: &'static str,
                    client_fmt: WireFormat,
                    up_fmt: WireFormat,
                    req_model: String,
                    res_model: String,
                    prov: String,
                    acct_id: Option<String>,
                    acct_label: Option<String>,
                    req_body: Option<String>,
                    save_bodies: bool,
                }

                let init_state = SseState {
                    up: up_stream,
                    buf: String::new(),
                    cur_event: None,
                    encoder: ClientSseEncoder::new(client_fmt, res_model.clone()),
                    collected: CollectedResponse::default(),
                    ttft_ms: None,
                    done: false,
                    started_ms,
                    env: env_log,
                    endpoint,
                    client_fmt,
                    up_fmt,
                    req_model: req_model_log,
                    res_model,
                    prov: prov_str,
                    acct_id,
                    acct_label,
                    req_body: req_body_log,
                    save_bodies,
                };

                let out_stream = futures_util::stream::unfold(init_state, |mut st| async move {
                    if st.done {
                        return None;
                    }
                    loop {
                        match st.up.next().await {
                            Some(Ok(chunk)) => {
                                st.buf.push_str(&String::from_utf8_lossy(&chunk));
                                let mut out_chunk = String::new();
                                while let Some(nl) = st.buf.find('\n') {
                                    let line = st.buf[..nl].trim_end_matches('\r').to_string();
                                    st.buf.drain(..=nl);
                                    if line.is_empty() {
                                        st.cur_event = None;
                                        continue;
                                    }
                                    if let Some(ev) = line.strip_prefix("event:") {
                                        st.cur_event = Some(ev.trim().to_string());
                                    } else if let Some(data) = line.strip_prefix("data:") {
                                        let events =
                                            parse_upstream_sse(st.up_fmt, st.cur_event.as_deref(), data);
                                        for ev in events {
                                            if st.ttft_ms.is_none() {
                                                st.ttft_ms = Some(
                                                    (Utc::now().timestamp_millis() - st.started_ms)
                                                        .max(0),
                                                );
                                            }
                                            st.collected.apply(&ev);
                                            for f in st.encoder.encode(&ev) {
                                                out_chunk.push_str(&f);
                                            }
                                        }
                                    }
                                }
                                if !out_chunk.is_empty() {
                                    return Some((Ok::<Vec<u8>, worker::Error>(out_chunk.into_bytes()), st));
                                }
                            }
                            Some(Err(_)) | None => {
                                st.done = true;
                                let mut final_chunk = String::new();
                                for f in st.encoder.finish_frames(&st.collected) {
                                    final_chunk.push_str(&f);
                                }
                                if let Ok(s) = get_store(&st.env) {
                                    let resp_summary = if st.save_bodies {
                                        serde_json::to_string(&format_client_json(
                                            st.client_fmt,
                                            &st.res_model,
                                            &st.collected,
                                        ))
                                        .ok()
                                    } else {
                                        None
                                    };
                                    let _ = s
                                        .insert_log(&RequestLog {
                                            id: Uuid::new_v4().to_string(),
                                            ts: Utc::now().timestamp_millis(),
                                            endpoint: st.endpoint.into(),
                                            client_format: st.client_fmt.as_str().into(),
                                            requested_model: st.req_model.clone(),
                                            provider: st.prov.clone(),
                                            resolved_model: st.res_model.clone(),
                                            account_id: st.acct_id.clone(),
                                            account_label: st.acct_label.clone(),
                                            proxy_used: None,
                                            status: 200,
                                            stream: true,
                                            latency_ms: (Utc::now().timestamp_millis()
                                                - st.started_ms)
                                                .max(0),
                                            ttft_ms: st.ttft_ms,
                                            input_tokens: st.collected.input_tokens,
                                            output_tokens: st.collected.output_tokens,
                                            error: None,
                                            request_body: st.req_body.clone(),
                                            response_body: resp_summary,
                                        })
                                        .await;
                                }
                                return Some((Ok(final_chunk.into_bytes()), st));
                            }
                        }
                    }
                });

                let mut resp = Response::from_stream(out_stream)?;
                let hdrs = resp.headers_mut();
                let _ = hdrs.set("Content-Type", "text/event-stream; charset=utf-8");
                let _ = hdrs.set("Cache-Control", "no-cache");
                let _ = hdrs.set("x-route-provider", cand.provider.as_str());
                return with_cors(resp);
            } else {
                // Upstream returned JSON while client asked for SSE -> wrap cleanly into SSE frames.
                let txt = dispatch.response.text().await.unwrap_or_default();
                let ttft_ms = Some((Utc::now().timestamp_millis() - started_ms).max(0));
                let collected = serde_json::from_str::<Value>(&txt)
                    .map(|v| parse_upstream_json(up_fmt, &v))
                    .unwrap_or_else(|_| CollectedResponse {
                        text: txt,
                        ..Default::default()
                    });
                let mut encoder = ClientSseEncoder::new(client_fmt, cand.model.clone());
                let mut sse = String::new();
                if !collected.text.is_empty() {
                    for f in encoder.encode(&crate::translator::StreamEvent::TextDelta(
                        collected.text.clone(),
                    )) {
                        sse.push_str(&f);
                    }
                }
                for f in encoder.finish_frames(&collected) {
                    sse.push_str(&f);
                }
                let _ = store
                    .insert_log(&RequestLog {
                        id: Uuid::new_v4().to_string(),
                        ts: Utc::now().timestamp_millis(),
                        endpoint: endpoint.into(),
                        client_format: client_fmt.as_str().into(),
                        requested_model,
                        provider: cand.provider.as_str().into(),
                        resolved_model: cand.model,
                        account_id: acct_id,
                        account_label: acct_label,
                        proxy_used: None,
                        status: 200,
                        stream: true,
                        latency_ms: (Utc::now().timestamp_millis() - started_ms).max(0),
                        ttft_ms,
                        input_tokens: collected.input_tokens,
                        output_tokens: collected.output_tokens,
                        error: None,
                        request_body: req_body_str,
                        response_body: None,
                    })
                    .await;
                let mut resp = Response::ok(sse)?;
                let hdrs = resp.headers_mut();
                let _ = hdrs.set("Content-Type", "text/event-stream; charset=utf-8");
                let _ = hdrs.set("Cache-Control", "no-cache");
                let _ = hdrs.set("x-route-provider", cand.provider.as_str());
                return with_cors(resp);
            }
        }

        // Non-streaming JSON response (also drains Codex forced-SSE into JSON).
        let mut collected = CollectedResponse::default();
        let mut ttft_ms: Option<i64> = None;
        if dispatch.upstream_streaming {
            let text = dispatch.response.text().await.unwrap_or_default();
            let mut cur_event: Option<String> = None;
            for raw_line in text.lines() {
                let line = raw_line.trim_end_matches('\r');
                if line.is_empty() {
                    cur_event = None;
                    continue;
                }
                if let Some(ev) = line.strip_prefix("event:") {
                    cur_event = Some(ev.trim().to_string());
                } else if let Some(data) = line.strip_prefix("data:") {
                    for ev in parse_upstream_sse(up_fmt, cur_event.as_deref(), data) {
                        if ttft_ms.is_none() {
                            ttft_ms = Some((Utc::now().timestamp_millis() - started_ms).max(0));
                        }
                        collected.apply(&ev);
                    }
                }
            }
        } else {
            let text = dispatch.response.text().await.unwrap_or_default();
            ttft_ms = Some((Utc::now().timestamp_millis() - started_ms).max(0));
            if let Ok(val) = serde_json::from_str::<Value>(&text) {
                collected = parse_upstream_json(up_fmt, &val);
            } else {
                collected.text = text;
            }
        }

        let out_json = format_client_json(client_fmt, &cand.model, &collected);
        let resp_str = if save_bodies {
            serde_json::to_string(&out_json).ok()
        } else {
            None
        };
        let _ = store
            .insert_log(&RequestLog {
                id: Uuid::new_v4().to_string(),
                ts: Utc::now().timestamp_millis(),
                endpoint: endpoint.into(),
                client_format: client_fmt.as_str().into(),
                requested_model,
                provider: cand.provider.as_str().into(),
                resolved_model: cand.model,
                account_id: acct_id,
                account_label: acct_label,
                proxy_used: None,
                status: 200,
                stream: false,
                latency_ms: (Utc::now().timestamp_millis() - started_ms).max(0),
                ttft_ms,
                input_tokens: collected.input_tokens,
                output_tokens: collected.output_tokens,
                error: None,
                request_body: req_body_str,
                response_body: resp_str,
            })
            .await;

        let mut resp = Response::from_json(&out_json)?.with_status(200);
        let _ = resp.headers_mut().set("x-route-provider", cand.provider.as_str());
        return with_cors(resp);
    }

    let _ = store
        .insert_log(&RequestLog {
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
            status: last_status as i32,
            stream: canon.stream,
            latency_ms: (Utc::now().timestamp_millis() - started_ms).max(0),
            ttft_ms: None,
            input_tokens: 0,
            output_tokens: 0,
            error: Some(last_err.clone()),
            request_body: req_body_str,
            response_body: None,
        })
        .await;
    error_response(client_fmt, last_status, &last_err)
}

// ============================================================================
// Worker Fetch Router
// ============================================================================

#[event(fetch)]
async fn main(req: Request, env: Env, _ctx: Context) -> Result<Response> {
    if req.method() == Method::Options {
        return with_cors(Response::empty()?.with_status(204));
    }

    let router = Router::new();
    router
        .get("/", |_, _| html_resp(200, WEBUI_HTML))
        .get("/health", |_, _| {
            json_resp(
                200,
                &json!({
                    "status": "ok",
                    "version": env!("CARGO_PKG_VERSION"),
                    "runtime": "cloudflare-workers-rust-d1",
                }),
            )
        })
        // ---- Inference Endpoints (/v1/*) ----
        .post_async("/v1/chat/completions", |mut req, ctx| async move {
            let body: Value = match req.json().await {
                Ok(v) => v,
                Err(e) => return error_response(WireFormat::OpenAiChat, 400, &e.to_string()),
            };
            run_inference(ctx.env, req, "/v1/chat/completions", WireFormat::OpenAiChat, body).await
        })
        .post_async("/v1/messages", |mut req, ctx| async move {
            let body: Value = match req.json().await {
                Ok(v) => v,
                Err(e) => return error_response(WireFormat::ClaudeMessages, 400, &e.to_string()),
            };
            run_inference(ctx.env, req, "/v1/messages", WireFormat::ClaudeMessages, body).await
        })
        .post_async("/v1/responses", |mut req, ctx| async move {
            let body: Value = match req.json().await {
                Ok(v) => v,
                Err(e) => return error_response(WireFormat::OpenAiResponses, 400, &e.to_string()),
            };
            run_inference(ctx.env, req, "/v1/responses", WireFormat::OpenAiResponses, body).await
        })
        .get_async("/v1/models", |req, ctx| async move {
            let store = get_store(&ctx.env)?;
            if let Some(resp) = check_gateway_auth(&store, &ctx.env, &req, WireFormat::OpenAiChat).await {
                return Ok(resp);
            }
            let items = collect_managed_models(&store).await;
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
            json_resp(200, &json!({ "object": "list", "data": data }))
        })
        // ---- Admin Auth Endpoints (/api/auth/*) ----
        .get_async("/api/auth/status", |req, ctx| async move {
            let store = get_store(&ctx.env)?;
            let cli_set = env_opt(&ctx.env, "ROUTE_ADMIN_TOKEN").is_some();
            let pw_set = store.has_admin_password().await;
            let setup_required = !cli_set && !pw_set;
            let authenticated = is_admin_authenticated(&store, &ctx.env, &req).await;
            json_resp(
                200,
                &json!({
                    "auth_required": true,
                    "setup_required": setup_required,
                    "authenticated": authenticated,
                    "cli_token_set": cli_set,
                    "password_configured": pw_set,
                }),
            )
        })
        .post_async("/api/auth/setup", |mut req, ctx| async move {
            let store = get_store(&ctx.env)?;
            if env_opt(&ctx.env, "ROUTE_ADMIN_TOKEN").is_some() || store.has_admin_password().await {
                return json_resp(403, &json!({ "error": "Admin password is already configured" }));
            }
            #[derive(Deserialize)]
            struct SetupReq {
                password: String,
            }
            let body: SetupReq = req.json().await?;
            if let Err(e) = store.set_admin_password(&body.password).await {
                return json_resp(400, &json!({ "error": e.to_string() }));
            }
            let _ = store.ensure_default_gateway_key().await;
            let tok = store.create_admin_session(SESSION_TTL_SECS).await?;
            let cookie = build_session_cookie(&tok, SESSION_TTL_SECS, is_https(&req));
            json_resp_with_cookie(200, &json!({ "ok": true }), &cookie)
        })
        .post_async("/api/auth/login", |mut req, ctx| async move {
            let store = get_store(&ctx.env)?;
            #[derive(Deserialize)]
            struct LoginReq {
                password: String,
            }
            let body: LoginReq = req.json().await?;
            if !verify_admin_secret(&store, &ctx.env, &body.password).await {
                return json_resp(401, &json!({ "error": "Invalid admin password" }));
            }
            let _ = store.ensure_default_gateway_key().await;
            let tok = store.create_admin_session(SESSION_TTL_SECS).await?;
            let cookie = build_session_cookie(&tok, SESSION_TTL_SECS, is_https(&req));
            json_resp_with_cookie(200, &json!({ "ok": true }), &cookie)
        })
        .post_async("/api/auth/logout", |req, ctx| async move {
            let store = get_store(&ctx.env)?;
            if let Some(tok) = extract_cookie(req.headers(), SESSION_COOKIE_NAME) {
                let _ = store.delete_admin_session(&tok).await;
            }
            let clear = build_session_cookie("", 0, is_https(&req));
            json_resp_with_cookie(200, &json!({ "ok": true }), &clear)
        })
        .post_async("/api/auth/password", |mut req, ctx| async move {
            let store = get_store(&ctx.env)?;
            if let Some(r) = require_admin(&store, &ctx.env, &req).await {
                return Ok(r);
            }
            #[derive(Deserialize)]
            struct ChangePwReq {
                new_password: String,
                revoke_other_sessions: Option<bool>,
            }
            let body: ChangePwReq = req.json().await?;
            if let Err(e) = store.set_admin_password(&body.new_password).await {
                return json_resp(400, &json!({ "error": e.to_string() }));
            }
            if body.revoke_other_sessions.unwrap_or(true) {
                let _ = store.clear_all_admin_sessions().await;
                let tok = store.create_admin_session(SESSION_TTL_SECS).await?;
                let cookie = build_session_cookie(&tok, SESSION_TTL_SECS, is_https(&req));
                return json_resp_with_cookie(
                    200,
                    &json!({ "ok": true, "sessions_rotated": true }),
                    &cookie,
                );
            }
            json_resp(200, &json!({ "ok": true, "sessions_rotated": false }))
        })
        .post_async("/api/auth/revoke-sessions", |req, ctx| async move {
            let store = get_store(&ctx.env)?;
            if let Some(r) = require_admin(&store, &ctx.env, &req).await {
                return Ok(r);
            }
            let _ = store.clear_all_admin_sessions().await;
            let clear = build_session_cookie("", 0, is_https(&req));
            json_resp_with_cookie(200, &json!({ "ok": true }), &clear)
        })
        // ---- Admin Info, Settings, Stats ----
        .get_async("/api/info", |req, ctx| async move {
            let store = get_store(&ctx.env)?;
            if let Some(r) = require_admin(&store, &ctx.env, &req).await {
                return Ok(r);
            }
            let _ = store.ensure_default_gateway_key().await;
            let require_api_key = store.get_require_api_key().await;
            let cli_api_key = env_opt(&ctx.env, "ROUTE_API_KEY");
            let active_api_key = cli_api_key.clone().or_else(|| None);
            let active_api_key = match active_api_key {
                Some(k) => Some(k),
                None => store
                    .list_gateway_keys()
                    .await
                    .ok()
                    .and_then(|ks| ks.into_iter().find(|k| k.enabled).map(|k| k.key_value)),
            };
            json_resp(
                200,
                &json!({
                    "version": env!("CARGO_PKG_VERSION"),
                    "base_url": origin_of(&req),
                    "data_dir": "Cloudflare D1",
                    "default_proxy": Value::Null,
                    "gateway_auth_enabled": cli_api_key.is_some() || require_api_key,
                    "require_api_key": require_api_key,
                    "cli_api_key_set": cli_api_key.is_some(),
                    "active_api_key": active_api_key,
                    "log_payloads": log_payloads_enabled(&ctx.env),
                    "opencode_free_enabled": store.get_opencode_free_enabled().await,
                    "uptime_secs": 0,
                    "platform": "cloudflare-workers/wasm32",
                }),
            )
        })
        .get_async("/api/settings", |req, ctx| async move {
            let store = get_store(&ctx.env)?;
            if let Some(r) = require_admin(&store, &ctx.env, &req).await {
                return Ok(r);
            }
            json_resp(
                200,
                &json!({
                    "opencode_free_enabled": store.get_opencode_free_enabled().await,
                    "require_api_key": store.get_require_api_key().await,
                    "cli_api_key_set": env_opt(&ctx.env, "ROUTE_API_KEY").is_some(),
                    "models_auto_sync": store.get_models_auto_sync().await,
                    "last_model_sync": store.get_last_model_sync().await,
                }),
            )
        })
        .post_async("/api/settings", |mut req, ctx| async move {
            let store = get_store(&ctx.env)?;
            if let Some(r) = require_admin(&store, &ctx.env, &req).await {
                return Ok(r);
            }
            #[derive(Deserialize)]
            struct SettingsReq {
                opencode_free_enabled: Option<bool>,
                require_api_key: Option<bool>,
                models_auto_sync: Option<bool>,
            }
            let body: SettingsReq = req.json().await?;
            if let Some(v) = body.opencode_free_enabled {
                store.set_opencode_free_enabled(v).await?;
            }
            if let Some(v) = body.require_api_key {
                store.set_require_api_key(v).await?;
            }
            if let Some(v) = body.models_auto_sync {
                store.set_models_auto_sync(v).await?;
            }
            json_resp(
                200,
                &json!({
                    "opencode_free_enabled": store.get_opencode_free_enabled().await,
                    "require_api_key": store.get_require_api_key().await,
                    "cli_api_key_set": env_opt(&ctx.env, "ROUTE_API_KEY").is_some(),
                    "models_auto_sync": store.get_models_auto_sync().await,
                    "last_model_sync": store.get_last_model_sync().await,
                }),
            )
        })
        .get_async("/api/stats", |req, ctx| async move {
            let store = get_store(&ctx.env)?;
            if let Some(r) = require_admin(&store, &ctx.env, &req).await {
                return Ok(r);
            }
            let stats = store.stats().await?;
            json_resp(200, &serde_json::to_value(stats).unwrap_or(json!({})))
        })
        .get_async("/api/providers", |req, ctx| async move {
            let store = get_store(&ctx.env)?;
            if let Some(r) = require_admin(&store, &ctx.env, &req).await {
                return Ok(r);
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
            json_resp(200, &Value::Array(list))
        })
        // ---- Gateway Keys ----
        .get_async("/api/keys", |req, ctx| async move {
            let store = get_store(&ctx.env)?;
            if let Some(r) = require_admin(&store, &ctx.env, &req).await {
                return Ok(r);
            }
            let _ = store.ensure_default_gateway_key().await;
            let keys = store.list_gateway_keys().await?;
            json_resp(
                200,
                &json!({
                    "require_api_key": store.get_require_api_key().await,
                    "cli_api_key_set": env_opt(&ctx.env, "ROUTE_API_KEY").is_some(),
                    "keys": keys,
                }),
            )
        })
        .post_async("/api/keys", |mut req, ctx| async move {
            let store = get_store(&ctx.env)?;
            if let Some(r) = require_admin(&store, &ctx.env, &req).await {
                return Ok(r);
            }
            #[derive(Deserialize)]
            struct CreateKeyReq {
                name: Option<String>,
                custom_key: Option<String>,
            }
            let body: CreateKeyReq = req.json().await?;
            let k = store
                .create_gateway_key(body.name.as_deref().unwrap_or("Gateway Key"), body.custom_key.as_deref())
                .await?;
            json_resp(201, &serde_json::to_value(k).unwrap_or(json!({})))
        })
        .patch_async("/api/keys/:id", |mut req, ctx| async move {
            let store = get_store(&ctx.env)?;
            if let Some(r) = require_admin(&store, &ctx.env, &req).await {
                return Ok(r);
            }
            let id = ctx.param("id").cloned().unwrap_or_default();
            #[derive(Deserialize)]
            struct PatchKeyReq {
                enabled: bool,
            }
            let body: PatchKeyReq = req.json().await?;
            store.set_gateway_key_enabled(&id, body.enabled).await?;
            json_resp(200, &json!({ "ok": true, "enabled": body.enabled }))
        })
        .delete_async("/api/keys/:id", |req, ctx| async move {
            let store = get_store(&ctx.env)?;
            if let Some(r) = require_admin(&store, &ctx.env, &req).await {
                return Ok(r);
            }
            let id = ctx.param("id").cloned().unwrap_or_default();
            store.delete_gateway_key(&id).await?;
            json_resp(200, &json!({ "deleted": true }))
        })
        // ---- Models Catalog & Live Sync ----
        .get_async("/api/models", |req, ctx| async move {
            let store = get_store(&ctx.env)?;
            if let Some(r) = require_admin(&store, &ctx.env, &req).await {
                return Ok(r);
            }
            let models = collect_managed_models(&store).await;
            let total = models.len();
            let enabled = models.iter().filter(|m| m.enabled).count();
            let shown_in_inference = models.iter().filter(|m| m.shown_in_inference).count();
            let synced = models.iter().filter(|m| m.source == "synced").count();
            json_resp(
                200,
                &json!({
                    "summary": {
                        "total": total,
                        "enabled": enabled,
                        "shown_in_inference": shown_in_inference,
                        "synced": synced,
                        "auto_sync": store.get_models_auto_sync().await,
                        "last_synced_at": store.get_last_model_sync().await,
                    },
                    "models": models,
                }),
            )
        })
        .post_async("/api/models/sync", |mut req, ctx| async move {
            let store = get_store(&ctx.env)?;
            if let Some(r) = require_admin(&store, &ctx.env, &req).await {
                return Ok(r);
            }
            #[derive(Deserialize, Default)]
            struct SyncReq {
                provider: Option<String>,
            }
            let body: SyncReq = req.json().await.unwrap_or_default();
            let results = if let Some(p_str) = body.provider.filter(|s| !s.trim().is_empty()) {
                let Some(pid) = ProviderId::parse(&p_str) else {
                    return json_resp(400, &json!({ "error": format!("Unsupported provider '{p_str}'") }));
                };
                let r = sync_models_for_provider(&store, &ctx.env, pid).await;
                if r.ok {
                    let _ = store.set_last_model_sync(Utc::now().timestamp()).await;
                }
                vec![r]
            } else {
                let oc_on = store.get_opencode_free_enabled().await;
                let mut res = Vec::new();
                for pid in ProviderId::ALL {
                    let has_acct = !store
                        .list_provider_accounts(pid.as_str())
                        .await
                        .unwrap_or_default()
                        .is_empty();
                    let should = match *pid {
                        ProviderId::OpencodeFree => oc_on || has_acct,
                        _ => has_acct,
                    };
                    if should {
                        res.push(sync_models_for_provider(&store, &ctx.env, *pid).await);
                    }
                }
                let _ = store.set_last_model_sync(Utc::now().timestamp()).await;
                res
            };
            let any_ok = results.iter().any(|r| r.ok);
            json_resp(
                200,
                &json!({
                    "ok": any_ok,
                    "synced_at": store.get_last_model_sync().await,
                    "results": results,
                }),
            )
        })
        .post_async("/api/models/toggle", |mut req, ctx| async move {
            let store = get_store(&ctx.env)?;
            if let Some(r) = require_admin(&store, &ctx.env, &req).await {
                return Ok(r);
            }
            #[derive(Deserialize)]
            struct ToggleReq {
                id: Option<String>,
                ids: Option<Vec<String>>,
                enabled: bool,
            }
            let body: ToggleReq = req.json().await?;
            let mut targets = Vec::new();
            if let Some(s) = body.id
                && !s.trim().is_empty()
            {
                targets.push(s.trim().to_string());
            }
            if let Some(many) = body.ids {
                for s in many {
                    if !s.trim().is_empty() {
                        targets.push(s.trim().to_string());
                    }
                }
            }
            if targets.is_empty() {
                return json_resp(400, &json!({ "error": "id or ids is required" }));
            }
            store.set_models_enabled_bulk(&targets, body.enabled).await?;
            json_resp(200, &json!({ "ok": true, "count": targets.len(), "enabled": body.enabled }))
        })
        .post_async("/api/models/custom", |mut req, ctx| async move {
            let store = get_store(&ctx.env)?;
            if let Some(r) = require_admin(&store, &ctx.env, &req).await {
                return Ok(r);
            }
            #[derive(Deserialize)]
            struct CustomReq {
                provider: String,
                model_id: String,
                name: Option<String>,
            }
            let body: CustomReq = req.json().await?;
            let Some(pid) = ProviderId::parse(&body.provider) else {
                return json_resp(400, &json!({ "error": format!("Unsupported provider '{}'", body.provider) }));
            };
            let m = store
                .upsert_custom_model(pid.as_str(), &body.model_id, body.name.as_deref())
                .await?;
            json_resp(201, &serde_json::to_value(m).unwrap_or(json!({})))
        })
        .delete_async("/api/models/custom", |req, ctx| async move {
            let store = get_store(&ctx.env)?;
            if let Some(r) = require_admin(&store, &ctx.env, &req).await {
                return Ok(r);
            }
            let id = req
                .url()?
                .query_pairs()
                .find(|(k, _)| k == "id")
                .map(|(_, v)| v.to_string())
                .unwrap_or_default();
            store.delete_custom_model(&id).await?;
            json_resp(200, &json!({ "deleted": true }))
        })
        // ---- Accounts & OAuth PKCE ----
        .get_async("/api/accounts", |req, ctx| async move {
            let store = get_store(&ctx.env)?;
            if let Some(r) = require_admin(&store, &ctx.env, &req).await {
                return Ok(r);
            }
            let accts = store.list_accounts().await?;
            let pub_list: Vec<_> = accts.iter().map(Account::to_public).collect();
            json_resp(200, &serde_json::to_value(pub_list).unwrap_or(json!([])))
        })
        .post_async("/api/accounts", |mut req, ctx| async move {
            let store = get_store(&ctx.env)?;
            if let Some(r) = require_admin(&store, &ctx.env, &req).await {
                return Ok(r);
            }
            #[derive(Deserialize)]
            struct AddAcctReq {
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
            let body: AddAcctReq = req.json().await?;
            let Some(pid) = ProviderId::parse(&body.provider) else {
                return json_resp(400, &json!({ "error": format!("Unsupported provider '{}'", body.provider) }));
            };
            let token = body.access_token.unwrap_or_default().trim().to_string();
            let auth_type = body.auth_type.unwrap_or_else(|| {
                if token.starts_with("sk-ant-oat") {
                    "oauth".into()
                } else if (is_custom_server(pid) || pid == ProviderId::OpencodeFree) && token.is_empty() {
                    "none".into()
                } else {
                    "apikey".into()
                }
            });
            if token.is_empty() && !(is_custom_server(pid) || pid == ProviderId::OpencodeFree) {
                return json_resp(400, &json!({ "error": "access_token / API key is required" }));
            }
            let label = body
                .label
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| format!("{} account", pid.display_name()));
            let saved = store
                .upsert_account(Account {
                    id: Uuid::new_v4().to_string(),
                    provider: pid.as_str().into(),
                    label,
                    auth_type,
                    access_token: token,
                    refresh_token: body.refresh_token.filter(|s| !s.trim().is_empty()),
                    expires_at: None,
                    base_url: body.base_url.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()),
                    proxy_url: body.proxy_url.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()),
                    email: None,
                    extra_json: body.extra.map(|v| v.to_string()).unwrap_or_else(|| "{}".into()),
                    priority: body.priority.unwrap_or(100),
                    enabled: 1,
                    cooldown_until: 0,
                    last_error: None,
                    created_at: 0,
                    updated_at: 0,
                })
                .await?;
            if store.get_models_auto_sync().await {
                let _ = sync_models_for_provider(&store, &ctx.env, pid).await;
            }
            json_resp(201, &serde_json::to_value(saved.to_public()).unwrap_or(json!({})))
        })
        .patch_async("/api/accounts/:id", |mut req, ctx| async move {
            let store = get_store(&ctx.env)?;
            if let Some(r) = require_admin(&store, &ctx.env, &req).await {
                return Ok(r);
            }
            let id = ctx.param("id").cloned().unwrap_or_default();
            let Some(mut acct) = store.get_account(&id).await? else {
                return json_resp(404, &json!({ "error": "Account not found" }));
            };
            #[derive(Deserialize)]
            struct PatchAcctReq {
                label: Option<String>,
                enabled: Option<bool>,
                priority: Option<i32>,
                proxy_url: Option<String>,
                base_url: Option<String>,
                extra: Option<Value>,
            }
            let body: PatchAcctReq = req.json().await?;
            if let Some(l) = body.label { acct.label = l; }
            if let Some(e) = body.enabled { acct.enabled = if e { 1 } else { 0 }; }
            if let Some(p) = body.priority { acct.priority = p; }
            if let Some(px) = body.proxy_url {
                let t = px.trim().to_string();
                acct.proxy_url = if t.is_empty() { None } else { Some(t) };
            }
            if let Some(bu) = body.base_url {
                let t = bu.trim().to_string();
                acct.base_url = if t.is_empty() { None } else { Some(t) };
            }
            if let Some(ex) = body.extra { acct.extra_json = ex.to_string(); }
            let saved = store.upsert_account(acct).await?;
            json_resp(200, &serde_json::to_value(saved.to_public()).unwrap_or(json!({})))
        })
        .delete_async("/api/accounts/:id", |req, ctx| async move {
            let store = get_store(&ctx.env)?;
            if let Some(r) = require_admin(&store, &ctx.env, &req).await {
                return Ok(r);
            }
            let id = ctx.param("id").cloned().unwrap_or_default();
            store.delete_account(&id).await?;
            json_resp(200, &json!({ "deleted": true }))
        })
        .post_async("/api/accounts/:id/test", |req, ctx| async move {
            let store = get_store(&ctx.env)?;
            if let Some(r) = require_admin(&store, &ctx.env, &req).await {
                return Ok(r);
            }
            let id = ctx.param("id").cloned().unwrap_or_default();
            let Some(acct) = store.get_account(&id).await? else {
                return json_resp(404, &json!({ "error": "Account not found" }));
            };
            let fresh = match ensure_fresh_token(&store, &ctx.env, &acct).await {
                Ok(a) => a,
                Err(e) => return json_resp(200, &json!({ "ok": false, "status": 401, "detail": e.to_string() })),
            };
            let res = probe_account(&fresh).await?;
            json_resp(200, &res)
        })
        .post_async("/api/accounts/:id/clear-cooldown", |req, ctx| async move {
            let store = get_store(&ctx.env)?;
            if let Some(r) = require_admin(&store, &ctx.env, &req).await {
                return Ok(r);
            }
            let id = ctx.param("id").cloned().unwrap_or_default();
            store.set_account_cooldown(&id, 0, None).await?;
            json_resp(200, &json!({ "ok": true }))
        })
        .post_async("/api/oauth/start", |mut req, ctx| async move {
            let store = get_store(&ctx.env)?;
            if let Some(r) = require_admin(&store, &ctx.env, &req).await {
                return Ok(r);
            }
            #[derive(Deserialize)]
            struct StartReq {
                provider: String,
                label: Option<String>,
            }
            let body: StartReq = req.json().await?;
            let origin = origin_of(&req);
            match start_oauth_flow(&store, &ctx.env, &body.provider, &origin, body.label).await {
                Ok(res) => json_resp(200, &serde_json::to_value(res).unwrap_or(json!({}))),
                Err(e) => json_resp(400, &json!({ "error": e.to_string() })),
            }
        })
        .post_async("/api/oauth/complete", |mut req, ctx| async move {
            let store = get_store(&ctx.env)?;
            if let Some(r) = require_admin(&store, &ctx.env, &req).await {
                return Ok(r);
            }
            #[derive(Deserialize)]
            struct CompleteReq {
                state: Option<String>,
                code: String,
            }
            let body: CompleteReq = req.json().await?;
            match complete_oauth_flow(&store, &ctx.env, body.state.as_deref(), &body.code).await {
                Ok(acct) => {
                    if store.get_models_auto_sync().await
                        && let Some(pid) = ProviderId::parse(&acct.provider)
                    {
                        let _ = sync_models_for_provider(&store, &ctx.env, pid).await;
                    }
                    json_resp(200, &serde_json::to_value(acct.to_public()).unwrap_or(json!({})))
                }
                Err(e) => json_resp(400, &json!({ "error": e.to_string() })),
            }
        })
        .get_async("/api/oauth/callback/antigravity", |req, ctx| async move {
            let store = get_store(&ctx.env)?;
            let url = req.url()?;
            let mut code = None;
            let mut state = None;
            let mut err_q = None;
            for (k, v) in url.query_pairs() {
                match k.as_ref() {
                    "code" => code = Some(v.to_string()),
                    "state" => state = Some(v.to_string()),
                    "error" => err_q = Some(v.to_string()),
                    _ => {}
                }
            }
            if let Some(err) = err_q {
                return html_resp(
                    400,
                    &format!("<!doctype html><html><body style='background:#0c0c0c;color:#ff5555;font-family:monospace;padding:32px'><h2>Antigravity OAuth Error</h2><p>{err}</p></body></html>"),
                );
            }
            let Some(c) = code else {
                return html_resp(400, "<!doctype html><html><body style='background:#0c0c0c;color:#ff5555;font-family:monospace;padding:32px'><h2>Missing OAuth code</h2></body></html>");
            };
            match complete_oauth_flow(&store, &ctx.env, state.as_deref(), &c).await {
                Ok(acct) => {
                    if store.get_models_auto_sync().await {
                        let _ = sync_models_for_provider(&store, &ctx.env, ProviderId::Antigravity).await;
                    }
                    html_resp(
                        200,
                        &format!(
                            "<!doctype html><html><body style='background:#0c0c0c;color:#e8e8e8;font-family:monospace;padding:32px'>\
                             <h2 style='color:#33b5e5'>Antigravity Connected</h2>\
                             <p>Account <b>{}</b> saved in Cloudflare D1. You can close this tab.</p>\
                             <script>if(window.opener){{window.opener.postMessage({{type:'oauth_done'}},'*');}}</script></body></html>",
                            acct.label
                        ),
                    )
                }
                Err(e) => html_resp(
                    400,
                    &format!("<!doctype html><html><body style='background:#0c0c0c;color:#ff5555;font-family:monospace;padding:32px'><h2>Antigravity Exchange Failed</h2><p>{e}</p></body></html>"),
                ),
            }
        })
        // ---- Fallback Routes, Logs, Local LLM ----
        .get_async("/api/routes", |req, ctx| async move {
            let store = get_store(&ctx.env)?;
            if let Some(r) = require_admin(&store, &ctx.env, &req).await {
                return Ok(r);
            }
            let routes = store.list_routes().await?;
            json_resp(200, &serde_json::to_value(routes).unwrap_or(json!([])))
        })
        .post_async("/api/routes", |mut req, ctx| async move {
            let store = get_store(&ctx.env)?;
            if let Some(r) = require_admin(&store, &ctx.env, &req).await {
                return Ok(r);
            }
            #[derive(Deserialize)]
            struct UpsertRouteReq {
                alias: String,
                targets: Vec<String>,
            }
            let body: UpsertRouteReq = req.json().await?;
            let alias = body.alias.trim().to_string();
            let targets: Vec<String> = body
                .targets
                .into_iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            if alias.is_empty() || targets.is_empty() {
                return json_resp(400, &json!({ "error": "alias and at least one target are required" }));
            }
            let r = store.upsert_route(&alias, &targets).await?;
            json_resp(200, &serde_json::to_value(r).unwrap_or(json!({})))
        })
        .delete_async("/api/routes/:alias", |req, ctx| async move {
            let store = get_store(&ctx.env)?;
            if let Some(r) = require_admin(&store, &ctx.env, &req).await {
                return Ok(r);
            }
            let alias = ctx.param("alias").cloned().unwrap_or_default();
            store.delete_route(&alias).await?;
            json_resp(200, &json!({ "deleted": true }))
        })
        .get_async("/api/logs", |req, ctx| async move {
            let store = get_store(&ctx.env)?;
            if let Some(r) = require_admin(&store, &ctx.env, &req).await {
                return Ok(r);
            }
            let url = req.url()?;
            let mut limit = 100usize;
            let mut provider = None;
            for (k, v) in url.query_pairs() {
                if k == "limit" {
                    if let Ok(n) = v.parse() { limit = n; }
                } else if k == "provider" && !v.trim().is_empty() {
                    provider = Some(v.to_string());
                }
            }
            let logs = store.list_logs(limit, provider.as_deref()).await?;
            json_resp(200, &serde_json::to_value(logs).unwrap_or(json!([])))
        })
        .delete_async("/api/logs", |req, ctx| async move {
            let store = get_store(&ctx.env)?;
            if let Some(r) = require_admin(&store, &ctx.env, &req).await {
                return Ok(r);
            }
            store.clear_logs().await?;
            json_resp(200, &json!({ "ok": true }))
        })
        .get_async("/api/logs/stream", |req, ctx| async move {
            let store = get_store(&ctx.env)?;
            if let Some(r) = require_admin(&store, &ctx.env, &req).await {
                return Ok(r);
            }
            // Stateless Workers cannot keep permanent broadcast sockets open; return 204 so the UI switches to polling.
            with_cors(Response::empty()?.with_status(204))
        })
        .get_async("/api/logs/:id", |req, ctx| async move {
            let store = get_store(&ctx.env)?;
            if let Some(r) = require_admin(&store, &ctx.env, &req).await {
                return Ok(r);
            }
            let id = ctx.param("id").cloned().unwrap_or_default();
            match store.get_log(&id).await? {
                Some(l) => json_resp(200, &serde_json::to_value(l).unwrap_or(json!({}))),
                None => json_resp(404, &json!({ "error": "Log not found" })),
            }
        })
        .run(req, env)
        .await
}
