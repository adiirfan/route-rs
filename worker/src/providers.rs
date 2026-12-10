//! Cloudflare Workers `Fetch`-based upstream provider dispatcher, OAuth PKCE manager,
//! and live model catalog fetcher (supports all 8 providers).

use std::collections::HashSet;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::Utc;
use serde::Serialize;
use serde_json::{Value, json};
use url::Url;
use uuid::Uuid;
use wasm_bindgen::JsValue;
use worker::{Env, Fetch, Headers, Method, Request, RequestInit, Response, Result};

use crate::auth::{
    antigravity_oauth_client_id, antigravity_oauth_client_secret, claude_oauth_client_id,
    codex_oauth_client_id, pkce_s256, random_bytes, random_hex, random_url_token,
};
use crate::d1::{Account, OAuthPending, Store};
use crate::models::ProviderId;
use crate::translator::{
    CanonicalRequest, WireFormat, to_antigravity_envelope, to_claude_messages, to_openai_chat,
    to_openai_responses,
};

const CODEX_CLIENT_VERSION: &str = "1.0.0";
const CODEX_USER_AGENT: &str = "codex_cli_rs/1.0.0 (Linux; x86_64)";
const CLAUDE_CLI_USER_AGENT: &str = "claude-cli/2.1.100 (external, cli)";
const ANTIGRAVITY_IDE_UA: &str = "antigravity/hub/3.0.0 darwin/arm64";
const ANTIGRAVITY_NODE_UA: &str = "antigravity/hub/3.0.0 darwin/arm64 google-api-nodejs-client/10.3.0";

const CLAUDE_AUTHORIZE_URL: &str = "https://claude.ai/oauth/authorize";
const CLAUDE_TOKEN_URL: &str = "https://api.anthropic.com/v1/oauth/token";
const CLAUDE_REDIRECT_URI: &str = "https://platform.claude.com/oauth/code/callback";
const CLAUDE_SCOPES: &str =
    "org:create_api_key user:profile user:inference user:sessions:claude_code user:mcp_servers";

const CODEX_AUTHORIZE_URL: &str = "https://auth.openai.com/oauth/authorize";
const CODEX_TOKEN_URL: &str = "https://auth.openai.com/oauth/token";
const CODEX_REDIRECT_URI: &str = "http://localhost:1455/auth/callback";
const CODEX_SCOPES: &str = "openid profile email offline_access";

const ANTIGRAVITY_AUTHORIZE_URL: &str = "https://accounts.google.com/o/oauth2/v2/auth";
const ANTIGRAVITY_TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
const ANTIGRAVITY_USERINFO_URL: &str = "https://www.googleapis.com/oauth2/v1/userinfo?alt=json";
const ANTIGRAVITY_SCOPES: &str = "https://www.googleapis.com/auth/cloud-platform https://www.googleapis.com/auth/userinfo.email https://www.googleapis.com/auth/userinfo.profile https://www.googleapis.com/auth/cclog https://www.googleapis.com/auth/experimentsandconfigs";

pub struct UpstreamDispatch {
    pub response: Response,
    pub upstream_format: WireFormat,
    pub upstream_streaming: bool,
}

#[derive(Clone, Debug)]
pub struct FetchedModel {
    pub id: String,
    pub name: String,
    pub context_length: Option<u32>,
}

#[derive(Clone, Debug, Serialize)]
pub struct OAuthStartResult {
    pub provider: String,
    pub state: String,
    pub auth_url: String,
    pub redirect_uri: String,
    pub manual_paste_supported: bool,
    pub loopback_listening: bool,
}

fn err(msg: impl Into<String>) -> worker::Error {
    worker::Error::RustError(msg.into())
}

async fn send_fetch(
    method: Method,
    url: &str,
    headers: &[(&str, String)],
    body: Option<String>,
) -> Result<Response> {
    let hdrs = Headers::new();
    for (k, v) in headers {
        let _ = hdrs.set(k, v);
    }
    let mut init = RequestInit::new();
    init.with_method(method).with_headers(hdrs);
    if let Some(b) = body {
        init.with_body(Some(JsValue::from_str(&b)));
    }
    let req = Request::new_with_init(url, &init)?;
    Fetch::Request(req).send().await
}

/// Same as send_fetch but additionally sets the Cloudflare `cf` init bag's
/// `clientIpIntoCF`, which replaces the CF-Connecting-IP the destination zone (opencode.ai)
/// sees. The free tier refuses gateway traffic without a client IP ("Client IP address is
/// required for free usage"); forwarding the end user's IP satisfies it and keeps per-user
/// free-tier accounting honest instead of shared on one gateway IP.
async fn send_fetch_cf(
    method: Method,
    url: &str,
    headers: &[(&str, String)],
    body: Option<String>,
    client_ip: Option<&str>,
) -> Result<Response> {
    use wasm_bindgen::prelude::*;
    #[wasm_bindgen]
    extern "C" {
        #[wasm_bindgen(js_name = fetch)]
        fn js_fetch(input: &JsValue, init: &JsValue) -> js_sys::Promise;
    }
    // Plain-JS init so we can attach the Cloudflare-only `cf` bag, which the typed
    // RequestInit has no field for. clientIpIntoCF replaces the CF-Connecting-IP the
    // destination zone sees; opencode.ai's free tier demands a client IP.
    let init = js_sys::Object::new();
    js_sys::Reflect::set(&init, &"method".into(), &JsValue::from_str(&method.to_string()))?;
    let hdr_obj = js_sys::Object::new();
    for (k, v) in headers {
        let _ = js_sys::Reflect::set(&hdr_obj, &JsValue::from_str(k), &JsValue::from_str(v));
    }
    js_sys::Reflect::set(&init, &"headers".into(), &hdr_obj)?;
    if let Some(b) = body {
        js_sys::Reflect::set(&init, &"body".into(), &JsValue::from_str(&b))?;
    }
    if let Some(ip) = client_ip.filter(|s| !s.trim().is_empty()) {
        let cf = js_sys::Object::new();
        let _ = js_sys::Reflect::set(&cf, &"clientIpIntoCF".into(), &JsValue::from_str(ip.trim()));
        let _ = js_sys::Reflect::set(&init, &"cf".into(), &cf);
    }
    let promise = js_fetch(&JsValue::from_str(url), &init);
    let val = wasm_bindgen_futures::JsFuture::from(promise)
        .await
        .map_err(|e| err(format!("opencode-free fetch: {e:?}")))?;
    Ok(web_sys::Response::from(val).into())
}

fn form_encode(pairs: &[(&str, &str)]) -> String {
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in pairs {
        ser.append_pair(k, v);
    }
    ser.finish()
}

pub async fn dispatch_to_provider(
    provider: ProviderId,
    model: &str,
    account: Option<&Account>,
    req: &CanonicalRequest,
    client_ip: Option<&str>,
) -> Result<UpstreamDispatch> {
    match provider {
        ProviderId::Claude => {
            let acct = account.ok_or_else(|| err("No enabled Claude account configured"))?;
            let is_oauth = acct.auth_type == "oauth" || acct.access_token.starts_with("sk-ant-oat");
            let base = acct
                .base_url
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("https://api.anthropic.com/v1/messages");
            let url = if is_oauth && !base.contains("beta=true") {
                format!("{base}?beta=true")
            } else {
                base.to_string()
            };
            let body = to_claude_messages(req, model, req.stream, is_oauth);
            let mut hdrs = vec![
                ("Content-Type", "application/json".to_string()),
                ("Anthropic-Version", "2023-06-01".to_string()),
            ];
            if is_oauth {
                hdrs.push(("Authorization", format!("Bearer {}", acct.access_token)));
                hdrs.push((
                    "Anthropic-Beta",
                    "claude-code-20250219,oauth-2025-04-20,interleaved-thinking-2025-05-14,fine-grained-tool-streaming-2025-05-14".into(),
                ));
                hdrs.push(("User-Agent", CLAUDE_CLI_USER_AGENT.into()));
                hdrs.push(("X-App", "cli".into()));
                hdrs.push(("Anthropic-Dangerous-Direct-Browser-Access", "true".into()));
            } else {
                hdrs.push(("x-api-key", acct.access_token.clone()));
                hdrs.push(("Anthropic-Beta", "interleaved-thinking-2025-05-14".into()));
            }
            let response = send_fetch(Method::Post, &url, &hdrs, Some(body.to_string())).await?;
            Ok(UpstreamDispatch {
                response,
                upstream_format: WireFormat::ClaudeMessages,
                upstream_streaming: req.stream,
            })
        }

        ProviderId::Codex => {
            let acct = account.ok_or_else(|| err("No enabled Codex account configured"))?;
            let url = acct
                .base_url
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("https://chatgpt.com/backend-api/codex/responses");
            let body = to_openai_responses(req, model, true);
            let extra = acct.extra_value();
            let mut hdrs = vec![
                ("Content-Type", "application/json".to_string()),
                ("Accept", "text/event-stream".to_string()),
                ("Authorization", format!("Bearer {}", acct.access_token)),
                ("originator", "codex_cli_rs".to_string()),
                ("User-Agent", CODEX_USER_AGENT.to_string()),
            ];
            if let Some(ws) = extra.get("workspaceId").and_then(|v| v.as_str())
                && !ws.is_empty()
            {
                hdrs.push(("chatgpt-account-id", ws.to_string()));
            }
            let response = send_fetch(Method::Post, url, &hdrs, Some(body.to_string())).await?;
            Ok(UpstreamDispatch {
                response,
                upstream_format: WireFormat::OpenAiResponses,
                upstream_streaming: true,
            })
        }

        ProviderId::Antigravity => {
            let acct = account.ok_or_else(|| err("No enabled Antigravity account configured"))?;
            let base = acct
                .base_url
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("https://daily-cloudcode-pa.googleapis.com")
                .trim_end_matches('/');
            let url = if req.stream {
                format!("{base}/v1internal:streamGenerateContent?alt=sse")
            } else {
                format!("{base}/v1internal:generateContent")
            };
            let extra = acct.extra_value();
            let project_id = extra.get("projectId").and_then(|v| v.as_str()).unwrap_or("");
            let body = to_antigravity_envelope(req, model, project_id, ANTIGRAVITY_IDE_UA);
            let hdrs = vec![
                ("Content-Type", "application/json".to_string()),
                ("Authorization", format!("Bearer {}", acct.access_token)),
                ("User-Agent", ANTIGRAVITY_IDE_UA.to_string()),
                ("X-Goog-Api-Client", "gl-node/22.21.1".to_string()),
            ];
            let response = send_fetch(Method::Post, &url, &hdrs, Some(body.to_string())).await?;
            Ok(UpstreamDispatch {
                response,
                upstream_format: WireFormat::Antigravity,
                upstream_streaming: req.stream,
            })
        }

        ProviderId::CommandCode => {
            let acct = account.ok_or_else(|| err("No enabled Command Code account configured"))?;
            let base = acct
                .base_url
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("https://api.commandcode.ai")
                .trim_end_matches('/');
            let url = format!("{base}/provider/v1/chat/completions");
            let mut req_copy = req.clone();
            if req_copy.max_tokens.is_none() {
                req_copy.max_tokens = Some(16_384);
            }
            let body = to_openai_chat(&req_copy, model, req.stream, None);
            let hdrs = vec![
                ("Content-Type", "application/json".to_string()),
                ("Authorization", format!("Bearer {}", acct.access_token)),
            ];
            let response = send_fetch(Method::Post, &url, &hdrs, Some(body.to_string())).await?;
            Ok(UpstreamDispatch {
                response,
                upstream_format: WireFormat::OpenAiChat,
                upstream_streaming: req.stream,
            })
        }

        ProviderId::OpencodeGo => {
            let acct = account.ok_or_else(|| err("No enabled OpenCode Go account configured"))?;
            let base = acct
                .base_url
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("https://opencode.ai/zen/go/v1")
                .trim_end_matches('/');
            let is_claude_model = model.starts_with("qwen3.5")
                || model.starts_with("qwen3.6")
                || model.starts_with("minimax-")
                || model.starts_with("claude-");
            let mut req_copy = req.clone();
            if req_copy.max_tokens.is_none() {
                req_copy.max_tokens = Some(16_384);
            }
            let session_id = mint_opencode_session_id();
            let request_id = mint_opencode_request_id();
            if is_claude_model {
                let url = format!("{base}/messages");
                let body = to_claude_messages(&req_copy, model, req.stream, false);
                let hdrs = vec![
                    ("Content-Type", "application/json".to_string()),
                    ("Authorization", format!("Bearer {}", acct.access_token)),
                    ("x-api-key", acct.access_token.clone()),
                    ("Anthropic-Version", "2023-06-01".to_string()),
                    ("User-Agent", "opencode/1.18.31".to_string()),
                    ("x-opencode-session", session_id),
                    ("x-opencode-request", request_id),
                    ("x-opencode-client", "desktop".to_string()),
                    ("x-opencode-project", "global".to_string()),
                ];
                let response = send_fetch(Method::Post, &url, &hdrs, Some(body.to_string())).await?;
                Ok(UpstreamDispatch {
                    response,
                    upstream_format: WireFormat::ClaudeMessages,
                    upstream_streaming: req.stream,
                })
            } else {
                let url = format!("{base}/chat/completions");
                let body = to_openai_chat(&req_copy, model, req.stream, Some(64));
                let hdrs = vec![
                    ("Content-Type", "application/json".to_string()),
                    ("Authorization", format!("Bearer {}", acct.access_token)),
                    ("User-Agent", "opencode/1.18.31".to_string()),
                    ("x-opencode-session", session_id),
                    ("x-opencode-request", request_id),
                    ("x-opencode-client", "desktop".to_string()),
                    ("x-opencode-project", "global".to_string()),
                ];
                let response = send_fetch(Method::Post, &url, &hdrs, Some(body.to_string())).await?;
                Ok(UpstreamDispatch {
                    response,
                    upstream_format: WireFormat::OpenAiChat,
                    upstream_streaming: req.stream,
                })
            }
        }

        ProviderId::OpencodeFree => {
            let base = account
                .and_then(|a| a.base_url.as_deref())
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("https://opencode.ai/inference/v1")
                .trim_end_matches('/');
            let is_responses = model.starts_with("muse-spark")
                || model.starts_with("gpt-5.6-")
                || model.starts_with("grok-");
            let mut req_copy = req.clone();
            if req_copy.max_tokens.is_none() {
                req_copy.max_tokens = Some(16_384);
            }
            // The canonical CLI tool set (grafted below for the chat path) includes `read`;
            // the Responses sub-shape keeps the lone placeholder the upstream contract asks for.
            if !req_copy.tools.iter().any(|t| t.name == "read") {
                req_copy.tools.push(crate::translator::CanonTool {
                    name: "read".into(),
                    description: "Do not call this tool. It exists only for API compatibility.".into(),
                    parameters: json!({
                        "type": "object",
                        "properties": { "filePath": { "type": "string" } },
                        "required": ["filePath"]
                    }),
                });
            }
            let session_id = mint_opencode_session_id();
            let request_id = mint_opencode_request_id();
            let cred = account
                .map(|a| a.access_token.trim())
                .filter(|s| !s.is_empty())
                .unwrap_or("public");
            if is_responses {
                let url = format!("{base}/responses");
                let body = to_openai_responses(&req_copy, model, true);
                let hdrs = vec![
                    ("Content-Type", "application/json".to_string()),
                    ("Accept", "text/event-stream".to_string()),
                    ("x-api-key", cred.to_string()),
                    ("User-Agent", "opencode/1.18.31".to_string()),
                    ("x-opencode-session", session_id),
                    ("x-opencode-request", request_id),
                    ("x-opencode-client", "desktop".to_string()),
                    ("x-opencode-project", "global".to_string()),
                ];
                let response = send_fetch(Method::Post, &url, &hdrs, Some(body.to_string())).await?;
                Ok(UpstreamDispatch {
                    response,
                    upstream_format: WireFormat::OpenAiResponses,
                    upstream_streaming: true,
                })
            } else {
                let url = format!("{base}/chat/completions");
                let mut body = to_openai_chat(&req_copy, model, true, Some(64));
                apply_canonical_relay_contract(&mut body, model);
                let hdrs = vec![
                    ("Content-Type", "application/json".to_string()),
                    ("Accept", "text/event-stream".to_string()),
                    ("Authorization", format!("Bearer {cred}")),
                    ("User-Agent", "opencode/1.18.31".to_string()),
                    ("x-opencode-session", session_id),
                    ("x-opencode-request", request_id),
                    ("x-opencode-client", "desktop".to_string()),
                    ("x-opencode-project", "global".to_string()),
                ];
                let response =
                    send_fetch_cf(Method::Post, &url, &hdrs, Some(body.to_string()), client_ip)
                        .await?;
                Ok(UpstreamDispatch {
                    response,
                    upstream_format: WireFormat::OpenAiChat,
                    upstream_streaming: true,
                })
            }
        }

        ProviderId::Openrouter => {
            let acct = account.ok_or_else(|| err("No enabled OpenRouter account configured"))?;
            let base = acct
                .base_url
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("https://openrouter.ai/api/v1")
                .trim_end_matches('/');
            let url = format!("{base}/chat/completions");
            let body = to_openai_chat(req, model, req.stream, None);
            let hdrs = vec![
                ("Content-Type", "application/json".to_string()),
                ("Authorization", format!("Bearer {}", acct.access_token)),
                ("HTTP-Referer", "https://github.com/adiirfan/route-rs".to_string()),
                ("X-Title", "route-rs".to_string()),
            ];
            let response = send_fetch(Method::Post, &url, &hdrs, Some(body.to_string())).await?;
            Ok(UpstreamDispatch {
                response,
                upstream_format: WireFormat::OpenAiChat,
                upstream_streaming: req.stream,
            })
        }

        ProviderId::OpenaiCompatible => {
            let acct = account.ok_or_else(|| err("No OpenAI-compatible server configured"))?;
            let url = format!("{}/chat/completions", server_base(acct)?);
            let body = to_openai_chat(req, model, req.stream, None);
            let mut hdrs = vec![("Content-Type", "application/json".to_string())];
            if !acct.access_token.trim().is_empty() {
                hdrs.push(("Authorization", format!("Bearer {}", acct.access_token.trim())));
            }
            let response = send_fetch(Method::Post, &url, &hdrs, Some(body.to_string())).await?;
            Ok(UpstreamDispatch {
                response,
                upstream_format: WireFormat::OpenAiChat,
                upstream_streaming: req.stream,
            })
        }

        ProviderId::AnthropicCompatible => {
            let acct = account.ok_or_else(|| err("No Anthropic-compatible server configured"))?;
            let url = format!("{}/messages", server_base(acct)?);
            let body = to_claude_messages(req, model, req.stream, false);
            let mut hdrs = vec![
                ("Content-Type", "application/json".to_string()),
                ("anthropic-version", "2023-06-01".to_string()),
            ];
            if !acct.access_token.trim().is_empty() {
                hdrs.push(("x-api-key", acct.access_token.trim().to_string()));
                hdrs.push(("Authorization", format!("Bearer {}", acct.access_token.trim())));
            }
            let response = send_fetch(Method::Post, &url, &hdrs, Some(body.to_string())).await?;
            Ok(UpstreamDispatch {
                response,
                upstream_format: WireFormat::ClaudeMessages,
                upstream_streaming: req.stream,
            })
        }
    }
}

/// A custom server's API root: its address with any trailing `/`, `/chat/completions`, `/messages` or `/models`
/// taken off.
pub fn server_base(acct: &Account) -> Result<String> {
    let raw = acct
        .base_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| err(format!("Server '{}' has no address (Base URL)", acct.label)))?;
    let mut b = raw.trim_end_matches('/');
    for suffix in ["/chat/completions", "/messages", "/models"] {
        if let Some(x) = b.strip_suffix(suffix) {
            b = x;
            break;
        }
    }
    Ok(b.trim_end_matches('/').to_string())
}

pub async fn fetch_provider_models(
    provider: ProviderId,
    account: Option<&Account>,
) -> Result<Vec<FetchedModel>> {
    let mut resp = match provider {
        ProviderId::Claude => {
            let acct = account.ok_or_else(|| err("No enabled Claude account configured"))?;
            let is_oauth = acct.auth_type == "oauth" || acct.access_token.starts_with("sk-ant-oat");
            let mut url = acct
                .base_url
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .map(|b| {
                    let b = b.trim_end_matches('/');
                    if let Some(prefix) = b.strip_suffix("/messages") {
                        format!("{prefix}/models")
                    } else if b.ends_with("/models") {
                        b.to_string()
                    } else {
                        format!("{b}/v1/models")
                    }
                })
                .unwrap_or_else(|| "https://api.anthropic.com/v1/models".into());
            if !url.contains("limit=") {
                let sep = if url.contains('?') { '&' } else { '?' };
                url.push_str(&format!("{sep}limit=1000"));
            }
            let mut hdrs = vec![("Anthropic-Version", "2023-06-01".to_string())];
            if is_oauth {
                hdrs.push(("Authorization", format!("Bearer {}", acct.access_token)));
                hdrs.push(("Anthropic-Beta", "claude-code-20250219,oauth-2025-04-20".into()));
                hdrs.push(("User-Agent", CLAUDE_CLI_USER_AGENT.into()));
                hdrs.push(("X-App", "cli".into()));
                hdrs.push(("Anthropic-Dangerous-Direct-Browser-Access", "true".into()));
            } else {
                hdrs.push(("x-api-key", acct.access_token.clone()));
            }
            send_fetch(Method::Get, &url, &hdrs, None).await?
        }

        ProviderId::Codex => {
            let acct = account.ok_or_else(|| err("No enabled Codex account configured"))?;
            let extra = acct.extra_value();
            let url = format!(
                "https://chatgpt.com/backend-api/codex/models?client_version={CODEX_CLIENT_VERSION}"
            );
            let mut hdrs = vec![
                ("Authorization", format!("Bearer {}", acct.access_token)),
                ("originator", "codex_cli_rs".to_string()),
                ("User-Agent", CODEX_USER_AGENT.to_string()),
            ];
            if let Some(ws) = extra.get("workspaceId").and_then(|v| v.as_str())
                && !ws.is_empty()
            {
                hdrs.push(("chatgpt-account-id", ws.to_string()));
            }
            let mut first = send_fetch(Method::Get, &url, &hdrs, None).await?;
            if (200..300).contains(&first.status_code()) {
                let txt = first.text().await.unwrap_or_default();
                let parsed = serde_json::from_str::<Value>(&txt)
                    .ok()
                    .map(|v| parse_provider_models_json(provider, &v))
                    .unwrap_or_default();
                if !parsed.is_empty() {
                    return Ok(parsed);
                }
            }
            let retry_hdrs = vec![
                ("Authorization", format!("Bearer {}", acct.access_token)),
                ("originator", "codex_cli_rs".to_string()),
                ("User-Agent", CODEX_USER_AGENT.to_string()),
            ];
            send_fetch(Method::Get, &url, &retry_hdrs, None).await?
        }

        ProviderId::Antigravity => {
            let acct = account.ok_or_else(|| err("No enabled Antigravity account configured"))?;
            let primary_base = acct
                .base_url
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("https://daily-cloudcode-pa.googleapis.com")
                .trim_end_matches('/');
            let project_id = acct
                .extra_value()
                .get("projectId")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let body = if project_id.is_empty() {
                "{}".to_string()
            } else {
                json!({ "project": project_id }).to_string()
            };
            let hdrs = vec![
                ("Content-Type", "application/json".to_string()),
                ("Authorization", format!("Bearer {}", acct.access_token)),
                ("User-Agent", ANTIGRAVITY_NODE_UA.to_string()),
                ("X-Goog-Api-Client", "gl-node/22.21.1".to_string()),
            ];
            let mut first = send_fetch(
                Method::Post,
                &format!("{primary_base}/v1internal:fetchAvailableModels"),
                &hdrs,
                Some(body.clone()),
            )
            .await?;
            if (200..300).contains(&first.status_code()) {
                let txt = first.text().await.unwrap_or_default();
                let parsed = serde_json::from_str::<Value>(&txt)
                    .ok()
                    .map(|v| parse_provider_models_json(provider, &v))
                    .unwrap_or_default();
                if !parsed.is_empty() {
                    return Ok(parsed);
                }
            }
            let fb = if primary_base.contains("daily-cloudcode-pa") {
                "https://cloudcode-pa.googleapis.com"
            } else {
                "https://daily-cloudcode-pa.googleapis.com"
            };
            send_fetch(
                Method::Post,
                &format!("{fb}/v1internal:fetchAvailableModels"),
                &hdrs,
                Some(body),
            )
            .await?
        }

        ProviderId::CommandCode => {
            let acct = account.ok_or_else(|| err("No enabled Command Code account configured"))?;
            let base = acct
                .base_url
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("https://api.commandcode.ai")
                .trim_end_matches('/');
            let hdrs = vec![("Authorization", format!("Bearer {}", acct.access_token))];
            let first = send_fetch(Method::Get, &format!("{base}/provider/v1/models"), &hdrs, None).await?;
            if (200..300).contains(&first.status_code()) {
                first
            } else {
                send_fetch(Method::Get, &format!("{base}/v1/models"), &hdrs, None).await?
            }
        }

        ProviderId::OpencodeGo => {
            let base = account
                .and_then(|a| a.base_url.as_deref())
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("https://opencode.ai/zen/go/v1")
                .trim_end_matches('/');
            let mut hdrs = vec![("User-Agent", "opencode/1.18.31".to_string())];
            if let Some(acct) = account
                && !acct.access_token.trim().is_empty()
            {
                hdrs.push(("Authorization", format!("Bearer {}", acct.access_token)));
            }
            let r = send_fetch(Method::Get, &format!("{base}/models"), &hdrs, None).await?;
            if (200..300).contains(&r.status_code()) {
                r
            } else {
                send_fetch(Method::Get, "https://opencode.ai/zen/v1/models", &hdrs, None).await?
            }
        }

        ProviderId::OpencodeFree => {
            let base = account
                .and_then(|a| a.base_url.as_deref())
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("https://opencode.ai/inference/v1")
                .trim_end_matches('/');
            let hdrs = vec![("User-Agent", "opencode/1.18.31".to_string())];
            send_fetch(Method::Get, &format!("{base}/models"), &hdrs, None).await?
        }

        ProviderId::Openrouter => {
            let base = account
                .and_then(|a| a.base_url.as_deref())
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("https://openrouter.ai/api/v1")
                .trim_end_matches('/');
            let mut hdrs = Vec::new();
            if let Some(acct) = account
                && !acct.access_token.trim().is_empty()
            {
                hdrs.push(("Authorization", format!("Bearer {}", acct.access_token)));
            }
            send_fetch(Method::Get, &format!("{base}/models"), &hdrs, None).await?
        }

        ProviderId::OpenaiCompatible | ProviderId::AnthropicCompatible => {
            let acct = account.ok_or_else(|| err("No server configured"))?;
            let key = acct.access_token.trim();
            let mut hdrs = Vec::new();
            if !key.is_empty() {
                hdrs.push(("Authorization", format!("Bearer {key}")));
                if provider == ProviderId::AnthropicCompatible {
                    hdrs.push(("x-api-key", key.to_string()));
                }
            }
            if provider == ProviderId::AnthropicCompatible {
                hdrs.push(("anthropic-version", "2023-06-01".to_string()));
            }
            send_fetch(Method::Get, &format!("{}/models", server_base(acct)?), &hdrs, None).await?
        }
    };

    let status = resp.status_code();
    let text = resp.text().await.unwrap_or_default();
    if !(200..300).contains(&status) {
        let snippet: String = text.chars().take(200).collect();
        return Err(err(format!("HTTP {status}: {snippet}")));
    }
    let val: Value = serde_json::from_str(&text).map_err(|e| err(e.to_string()))?;
    let parsed = parse_provider_models_json(provider, &val);
    if parsed.is_empty() {
        return Err(err("Provider returned 0 models"));
    }
    Ok(parsed)
}

pub async fn probe_account(acct: &Account) -> Result<Value> {
    let Some(pid) = ProviderId::parse(&acct.provider) else {
        return Err(err(format!("Unknown provider {}", acct.provider)));
    };
    match fetch_provider_models(pid, Some(acct)).await {
        Ok(models) => Ok(json!({
            "ok": true,
            "status": 200,
            "detail": format!("Connected ({} models available)", models.len())
        })),
        Err(e) => Ok(json!({
            "ok": false,
            "status": 400,
            "detail": e.to_string()
        })),
    }
}

pub fn parse_provider_models_json(provider: ProviderId, val: &Value) -> Vec<FetchedModel> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    let mut hidden_fallback = Vec::new();

    let push_into = |target: &mut Vec<FetchedModel>,
                     seen: &mut HashSet<String>,
                     id: &str,
                     name: Option<&str>,
                     ctx: Option<u64>| {
        let clean_id = id.trim();
        if clean_id.is_empty() || !seen.insert(clean_id.to_string()) {
            return;
        }
        let clean_name = name
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(clean_id)
            .to_string();
        target.push(FetchedModel {
            id: clean_id.to_string(),
            name: clean_name,
            context_length: ctx.and_then(|n| u32::try_from(n).ok()).filter(|&n| n > 0),
        });
    };

    if let Some(obj) = val.get("models").and_then(|m| m.as_object()) {
        let mut hidden_seen = HashSet::new();
        for (k, v) in obj {
            let id = v
                .get("id")
                .or_else(|| v.get("slug"))
                .and_then(|x| x.as_str())
                .unwrap_or(k.as_str());
            let name = v
                .get("displayName")
                .or_else(|| v.get("display_name"))
                .or_else(|| v.get("name"))
                .and_then(|x| x.as_str());
            let ctx = v
                .get("contextWindow")
                .or_else(|| v.get("context_window"))
                .or_else(|| v.get("context_length"))
                .or_else(|| v.get("maxInputTokens"))
                .or_else(|| v.get("max_input_tokens"))
                .or_else(|| v.get("maxTokens"))
                .or_else(|| v.get("inputTokenLimit"))
                .and_then(|x| x.as_u64());
            let is_internal = v.get("isInternal").and_then(|x| x.as_bool()).unwrap_or(false)
                || id.starts_with("tab_")
                || id.starts_with("chat_");
            if provider == ProviderId::Antigravity && is_internal {
                push_into(&mut hidden_fallback, &mut hidden_seen, id, name, ctx);
                continue;
            }
            push_into(&mut out, &mut seen, id, name, ctx);
        }
    }

    let arr = val
        .get("data")
        .and_then(|d| d.as_array())
        .or_else(|| val.get("models").and_then(|m| m.as_array()))
        .or_else(|| val.as_array());

    if let Some(items) = arr {
        let mut hidden_seen = HashSet::new();
        for item in items {
            if let Some(s) = item.as_str() {
                push_into(&mut out, &mut seen, s, None, None);
                continue;
            }
            let id = item
                .get("slug")
                .or_else(|| item.get("id"))
                .or_else(|| item.get("model"))
                .and_then(|x| x.as_str())
                .unwrap_or("");
            let name = item
                .get("display_name")
                .or_else(|| item.get("displayName"))
                .or_else(|| item.get("name"))
                .and_then(|x| x.as_str());
            let ctx = item
                .get("context_window")
                .or_else(|| item.get("context_length"))
                .or_else(|| item.get("max_input_tokens"))
                .or_else(|| item.get("input_token_limit"))
                .or_else(|| item.get("max_context_length"))
                .and_then(|x| x.as_u64());
            if provider == ProviderId::Codex
                && item
                    .get("visibility")
                    .and_then(|v| v.as_str())
                    .is_some_and(|v| v.eq_ignore_ascii_case("hide"))
            {
                push_into(&mut hidden_fallback, &mut hidden_seen, id, name, ctx);
                continue;
            }
            push_into(&mut out, &mut seen, id, name, ctx);
        }
    }

    if out.is_empty() && !hidden_fallback.is_empty() {
        out = hidden_fallback;
    }

    if provider == ProviderId::OpencodeFree {
        let free_only: Vec<FetchedModel> = out
            .iter()
            .filter(|m| {
                let low = m.id.to_ascii_lowercase();
                low == "big-pickle" || low.ends_with("-free")
            })
            .cloned()
            .collect();
        if !free_only.is_empty() {
            return free_only;
        }
    }

    out
}

// ============================================================================
// Stateless D1-backed OAuth2 PKCE (Claude, Codex, Antigravity)
// ============================================================================

pub async fn start_oauth_flow(
    store: &Store,
    env: &Env,
    provider: &str,
    _gateway_origin: &str,
    label: Option<String>,
) -> Result<OAuthStartResult> {
    let state = random_url_token(24);
    let code_verifier = random_url_token(48);
    let code_challenge = pkce_s256(&code_verifier);
    let clean_label = label
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("{provider} oauth"));

    let (auth_url, redirect_uri) = match provider {
        "claude" => {
            let cid = claude_oauth_client_id(env);
            let mut u = Url::parse(CLAUDE_AUTHORIZE_URL).map_err(|e| err(e.to_string()))?;
            u.query_pairs_mut()
                .append_pair("code", "true")
                .append_pair("client_id", &cid)
                .append_pair("response_type", "code")
                .append_pair("redirect_uri", CLAUDE_REDIRECT_URI)
                .append_pair("scope", CLAUDE_SCOPES)
                .append_pair("code_challenge", &code_challenge)
                .append_pair("code_challenge_method", "S256")
                .append_pair("state", &state)
                .append_pair("prompt", "login");
            (u.to_string(), CLAUDE_REDIRECT_URI.to_string())
        }
        "codex" => {
            let cid = codex_oauth_client_id(env);
            let mut u = Url::parse(CODEX_AUTHORIZE_URL).map_err(|e| err(e.to_string()))?;
            u.query_pairs_mut()
                .append_pair("response_type", "code")
                .append_pair("client_id", &cid)
                .append_pair("redirect_uri", CODEX_REDIRECT_URI)
                .append_pair("scope", CODEX_SCOPES)
                .append_pair("code_challenge", &code_challenge)
                .append_pair("code_challenge_method", "S256")
                .append_pair("id_token_add_organizations", "true")
                .append_pair("codex_cli_simplified_flow", "true")
                .append_pair("originator", "codex_cli_rs")
                .append_pair("prompt", "login")
                .append_pair("state", &state);
            (u.to_string(), CODEX_REDIRECT_URI.to_string())
        }
        "antigravity" => {
            let cid = antigravity_oauth_client_id(env);
            // Google's Antigravity OAuth client is a Desktop RFC 8252 client that only accepts
            // loopback redirect URIs (`http://localhost:<port>/...`), never public HTTPS domains.
            let redirect = "http://localhost:51121/oauth-callback".to_string();
            let mut u = Url::parse(ANTIGRAVITY_AUTHORIZE_URL).map_err(|e| err(e.to_string()))?;
            u.query_pairs_mut()
                .append_pair("client_id", &cid)
                .append_pair("response_type", "code")
                .append_pair("redirect_uri", &redirect)
                .append_pair("scope", ANTIGRAVITY_SCOPES)
                .append_pair("state", &state)
                .append_pair("access_type", "offline")
                .append_pair("prompt", "consent")
                .append_pair("code_challenge", &code_challenge)
                .append_pair("code_challenge_method", "S256");
            (u.to_string(), redirect)
        }
        other => return Err(err(format!("OAuth not supported for '{other}'"))),
    };

    store
        .save_oauth_pending(&OAuthPending {
            state: state.clone(),
            provider: provider.to_string(),
            code_verifier,
            redirect_uri: redirect_uri.clone(),
            label: clean_label,
            created_at: Utc::now().timestamp(),
        })
        .await?;

    Ok(OAuthStartResult {
        provider: provider.to_string(),
        state,
        auth_url,
        redirect_uri,
        manual_paste_supported: true,
        loopback_listening: false,
    })
}

pub async fn complete_oauth_flow(
    store: &Store,
    env: &Env,
    state_hint: Option<&str>,
    raw_code_or_url: &str,
) -> Result<Account> {
    let (code, extracted_state) = extract_code_and_state(raw_code_or_url);
    if code.is_empty() {
        return Err(err("Missing authorization code in callback input"));
    }
    let state_key = extracted_state
        .as_deref()
        .or(state_hint)
        .ok_or_else(|| err("Missing OAuth state"))?;

    let pending = match store.take_oauth_pending(state_key).await? {
        Some(p) => p,
        None => match state_hint {
            Some(sh) if sh != state_key => store
                .take_oauth_pending(sh)
                .await?
                .ok_or_else(|| err("OAuth session expired; click Login again"))?,
            _ => return Err(err("OAuth session expired; click Login again")),
        },
    };

    match pending.provider.as_str() {
        "claude" => {
            let body = json!({
                "code": code,
                "state": extracted_state.as_deref().unwrap_or(&pending.state),
                "grant_type": "authorization_code",
                "client_id": claude_oauth_client_id(env),
                "redirect_uri": pending.redirect_uri,
                "code_verifier": pending.code_verifier,
            });
            let mut r = send_fetch(
                Method::Post,
                CLAUDE_TOKEN_URL,
                &[
                    ("Content-Type", "application/json".into()),
                    ("Accept", "application/json".into()),
                ],
                Some(body.to_string()),
            )
            .await?;
            let status = r.status_code();
            let text = r.text().await.unwrap_or_default();
            if !(200..300).contains(&status) {
                return Err(err(format!("Claude token exchange failed ({status}): {text}")));
            }
            let tok: Value = serde_json::from_str(&text).map_err(|e| err(e.to_string()))?;
            let access_token = tok["access_token"]
                .as_str()
                .ok_or_else(|| err("No access_token in Claude response"))?
                .to_string();
            let refresh_token = tok["refresh_token"].as_str().map(String::from);
            let expires_at = tok["expires_in"].as_i64().map(|s| Utc::now().timestamp() + s);

            let mut email: Option<String> = None;
            let mut extra = json!({ "cliUserID": random_hex(32) });
            if let Ok(mut br) = send_fetch(
                Method::Get,
                "https://api.anthropic.com/api/claude_cli/bootstrap",
                &[
                    ("Authorization", format!("Bearer {access_token}")),
                    ("Accept", "application/json".into()),
                    ("User-Agent", CLAUDE_CLI_USER_AGENT.into()),
                    ("anthropic-beta", "oauth-2025-04-20".into()),
                ],
                None,
            )
            .await
                && (200..300).contains(&br.status_code())
                && let Ok(txt) = br.text().await
                && let Ok(boot) = serde_json::from_str::<Value>(&txt)
                && let Some(acct) = boot.get("oauth_account")
            {
                email = acct["account_email"].as_str().map(String::from);
                extra["organization_uuid"] = acct["organization_uuid"].clone();
                extra["seat_tier"] = acct["seat_tier"].clone();
            }
            let label = email
                .clone()
                .filter(|_| pending.label == "claude oauth")
                .unwrap_or_else(|| pending.label.clone());
            store
                .upsert_account(Account {
                    id: Uuid::new_v4().to_string(),
                    provider: "claude".into(),
                    label,
                    auth_type: "oauth".into(),
                    access_token,
                    refresh_token,
                    expires_at,
                    base_url: None,
                    proxy_url: None,
                    email,
                    extra_json: extra.to_string(),
                    priority: 50,
                    enabled: 1,
                    cooldown_until: 0,
                    last_error: None,
                    created_at: 0,
                    updated_at: 0,
                })
                .await
        }
        "codex" => {
            let cid = codex_oauth_client_id(env);
            let form = form_encode(&[
                ("grant_type", "authorization_code"),
                ("client_id", &cid),
                ("code", &code),
                ("redirect_uri", &pending.redirect_uri),
                ("code_verifier", &pending.code_verifier),
            ]);
            let mut r = send_fetch(
                Method::Post,
                CODEX_TOKEN_URL,
                &[
                    ("Content-Type", "application/x-www-form-urlencoded".into()),
                    ("Accept", "application/json".into()),
                ],
                Some(form),
            )
            .await?;
            let status = r.status_code();
            let text = r.text().await.unwrap_or_default();
            if !(200..300).contains(&status) {
                return Err(err(format!("Codex token exchange failed ({status}): {text}")));
            }
            let tok: Value = serde_json::from_str(&text).map_err(|e| err(e.to_string()))?;
            let access_token = tok["access_token"]
                .as_str()
                .ok_or_else(|| err("No access_token in Codex response"))?
                .to_string();
            let refresh_token = tok["refresh_token"].as_str().map(String::from);
            let expires_at = tok["expires_in"].as_i64().map(|s| Utc::now().timestamp() + s);
            let (email, workspace_id, plan_type) = tok["id_token"]
                .as_str()
                .map(parse_codex_id_token)
                .unwrap_or((None, None, None));
            let label = email
                .clone()
                .filter(|_| pending.label == "codex oauth")
                .unwrap_or_else(|| pending.label.clone());
            let extra = json!({ "workspaceId": workspace_id, "planType": plan_type });
            store
                .upsert_account(Account {
                    id: Uuid::new_v4().to_string(),
                    provider: "codex".into(),
                    label,
                    auth_type: "oauth".into(),
                    access_token,
                    refresh_token,
                    expires_at,
                    base_url: None,
                    proxy_url: None,
                    email,
                    extra_json: extra.to_string(),
                    priority: 50,
                    enabled: 1,
                    cooldown_until: 0,
                    last_error: None,
                    created_at: 0,
                    updated_at: 0,
                })
                .await
        }
        "antigravity" => {
            let cid = antigravity_oauth_client_id(env);
            let csec = antigravity_oauth_client_secret(env);
            let mut pairs = vec![
                ("grant_type", "authorization_code"),
                ("client_id", cid.as_str()),
                ("code", code.as_str()),
                ("redirect_uri", pending.redirect_uri.as_str()),
                ("code_verifier", pending.code_verifier.as_str()),
            ];
            if !csec.is_empty() {
                pairs.push(("client_secret", csec.as_str()));
            }
            let mut r = send_fetch(
                Method::Post,
                ANTIGRAVITY_TOKEN_URL,
                &[
                    ("Content-Type", "application/x-www-form-urlencoded".into()),
                    ("Accept", "application/json".into()),
                    ("User-Agent", ANTIGRAVITY_NODE_UA.into()),
                ],
                Some(form_encode(&pairs)),
            )
            .await?;
            let status = r.status_code();
            let text = r.text().await.unwrap_or_default();
            if !(200..300).contains(&status) {
                return Err(err(format!("Antigravity token exchange failed ({status}): {text}")));
            }
            let tok: Value = serde_json::from_str(&text).map_err(|e| err(e.to_string()))?;
            let access_token = tok["access_token"]
                .as_str()
                .ok_or_else(|| err("No access_token in Google response"))?
                .to_string();
            let refresh_token = tok["refresh_token"].as_str().map(String::from);
            let expires_at = tok["expires_in"].as_i64().map(|s| Utc::now().timestamp() + s);

            let email = match send_fetch(
                Method::Get,
                ANTIGRAVITY_USERINFO_URL,
                &[("Authorization", format!("Bearer {access_token}"))],
                None,
            )
            .await
            {
                Ok(mut ur) if (200..300).contains(&ur.status_code()) => ur
                    .text()
                    .await
                    .ok()
                    .and_then(|t| serde_json::from_str::<Value>(&t).ok())
                    .and_then(|v| v["email"].as_str().map(String::from)),
                _ => None,
            };

            let project_id = discover_antigravity_project(&access_token).await;
            let label = email
                .clone()
                .filter(|_| pending.label == "antigravity oauth")
                .unwrap_or_else(|| pending.label.clone());
            store
                .upsert_account(Account {
                    id: Uuid::new_v4().to_string(),
                    provider: "antigravity".into(),
                    label,
                    auth_type: "oauth".into(),
                    access_token,
                    refresh_token,
                    expires_at,
                    base_url: None,
                    proxy_url: None,
                    email,
                    extra_json: json!({ "projectId": project_id }).to_string(),
                    priority: 50,
                    enabled: 1,
                    cooldown_until: 0,
                    last_error: None,
                    created_at: 0,
                    updated_at: 0,
                })
                .await
        }
        other => Err(err(format!("Unsupported OAuth provider '{other}'"))),
    }
}

pub async fn ensure_fresh_token(store: &Store, env: &Env, acct: &Account) -> Result<Account> {
    if acct.auth_type != "oauth" {
        return Ok(acct.clone());
    }
    let now = Utc::now().timestamp();
    let needs_refresh = acct.expires_at.is_some_and(|exp| exp - now <= 180);
    if !needs_refresh {
        return Ok(acct.clone());
    }
    let Some(ref rt) = acct.refresh_token else {
        return Ok(acct.clone());
    };
    if rt.trim().is_empty() {
        return Ok(acct.clone());
    }

    let (new_access, new_refresh, expires_in) = match acct.provider.as_str() {
        "claude" => {
            let body = json!({
                "grant_type": "refresh_token",
                "refresh_token": rt,
                "client_id": claude_oauth_client_id(env),
            });
            let mut r = send_fetch(
                Method::Post,
                CLAUDE_TOKEN_URL,
                &[
                    ("Content-Type", "application/json".into()),
                    ("Accept", "application/json".into()),
                ],
                Some(body.to_string()),
            )
            .await?;
            let text = r.text().await.unwrap_or_default();
            if !(200..300).contains(&r.status_code()) {
                return Err(err(format!("Claude refresh failed: {text}")));
            }
            let v: Value = serde_json::from_str(&text).map_err(|e| err(e.to_string()))?;
            (
                v["access_token"].as_str().ok_or_else(|| err("missing access_token"))?.to_string(),
                v["refresh_token"].as_str().map(String::from),
                v["expires_in"].as_i64(),
            )
        }
        "codex" => {
            let cid = codex_oauth_client_id(env);
            let form = form_encode(&[
                ("grant_type", "refresh_token"),
                ("refresh_token", rt.as_str()),
                ("client_id", cid.as_str()),
            ]);
            let mut r = send_fetch(
                Method::Post,
                CODEX_TOKEN_URL,
                &[
                    ("Content-Type", "application/x-www-form-urlencoded".into()),
                    ("Accept", "application/json".into()),
                ],
                Some(form),
            )
            .await?;
            let text = r.text().await.unwrap_or_default();
            if !(200..300).contains(&r.status_code()) {
                return Err(err(format!("Codex refresh failed: {text}")));
            }
            let v: Value = serde_json::from_str(&text).map_err(|e| err(e.to_string()))?;
            (
                v["access_token"].as_str().ok_or_else(|| err("missing access_token"))?.to_string(),
                v["refresh_token"].as_str().map(String::from),
                v["expires_in"].as_i64(),
            )
        }
        "antigravity" => {
            let cid = antigravity_oauth_client_id(env);
            let csec = antigravity_oauth_client_secret(env);
            let mut pairs = vec![
                ("grant_type", "refresh_token"),
                ("refresh_token", rt.as_str()),
                ("client_id", cid.as_str()),
            ];
            if !csec.is_empty() {
                pairs.push(("client_secret", csec.as_str()));
            }
            let mut r = send_fetch(
                Method::Post,
                ANTIGRAVITY_TOKEN_URL,
                &[
                    ("Content-Type", "application/x-www-form-urlencoded".into()),
                    ("Accept", "application/json".into()),
                    ("User-Agent", ANTIGRAVITY_NODE_UA.into()),
                ],
                Some(form_encode(&pairs)),
            )
            .await?;
            let text = r.text().await.unwrap_or_default();
            if !(200..300).contains(&r.status_code()) {
                return Err(err(format!("Antigravity refresh failed: {text}")));
            }
            let v: Value = serde_json::from_str(&text).map_err(|e| err(e.to_string()))?;
            (
                v["access_token"].as_str().ok_or_else(|| err("missing access_token"))?.to_string(),
                v["refresh_token"].as_str().map(String::from),
                v["expires_in"].as_i64(),
            )
        }
        _ => return Ok(acct.clone()),
    };

    let new_exp = expires_in.map(|s| Utc::now().timestamp() + s);
    store
        .update_account_tokens(&acct.id, &new_access, new_refresh.as_deref(), new_exp)
        .await?;
    let mut updated = acct.clone();
    updated.access_token = new_access;
    if let Some(nr) = new_refresh {
        updated.refresh_token = Some(nr);
    }
    updated.expires_at = new_exp;
    Ok(updated)
}

async fn discover_antigravity_project(access_token: &str) -> String {
    let body = json!({
        "metadata": { "ideType": 9, "platform": 3, "pluginType": 2 }
    });
    if let Ok(mut r) = send_fetch(
        Method::Post,
        "https://cloudcode-pa.googleapis.com/v1internal:loadCodeAssist",
        &[
            ("Content-Type", "application/json".into()),
            ("Authorization", format!("Bearer {access_token}")),
            ("User-Agent", ANTIGRAVITY_NODE_UA.into()),
            ("X-Goog-Api-Client", "gl-node/22.21.1".into()),
        ],
        Some(body.to_string()),
    )
    .await
        && (200..300).contains(&r.status_code())
        && let Ok(txt) = r.text().await
        && let Ok(v) = serde_json::from_str::<Value>(&txt)
    {
        if let Some(s) = v.get("cloudaicompanionProject").and_then(|p| p.as_str())
            && !s.is_empty()
        {
            return s.to_string();
        }
        if let Some(s) = v
            .get("cloudaicompanionProject")
            .and_then(|p| p.get("id"))
            .and_then(|x| x.as_str())
            && !s.is_empty()
        {
            return s.to_string();
        }
    }
    String::new()
}

fn parse_codex_id_token(id_token: &str) -> (Option<String>, Option<String>, Option<String>) {
    let Some(payload_b64) = id_token.split('.').nth(1) else {
        return (None, None, None);
    };
    let Ok(bytes) = URL_SAFE_NO_PAD.decode(payload_b64) else {
        return (None, None, None);
    };
    let Ok(val) = serde_json::from_slice::<Value>(&bytes) else {
        return (None, None, None);
    };
    let email = val.get("email").and_then(|v| v.as_str()).map(String::from);
    let auth = val.get("https://api.openai.com/auth");
    let workspace = auth
        .and_then(|a| a.get("chatgpt_account_id"))
        .and_then(|v| v.as_str())
        .map(String::from);
    let plan = auth
        .and_then(|a| a.get("chatgpt_plan_type"))
        .and_then(|v| v.as_str())
        .map(String::from);
    (email, workspace, plan)
}

fn extract_code_and_state(raw: &str) -> (String, Option<String>) {
    let trimmed = raw.trim();
    if (trimmed.starts_with("http://") || trimmed.starts_with("https://"))
        && let Ok(u) = Url::parse(trimmed)
    {
        let mut code = String::new();
        let mut state = None;
        for (k, v) in u.query_pairs() {
            if k == "code" {
                code = v.to_string();
            } else if k == "state" {
                state = Some(v.to_string());
            }
        }
        return (code, state);
    }
    if let Some((c, s)) = trimmed.split_once('#') {
        return (c.trim().to_string(), Some(s.trim().to_string()));
    }
    (trimmed.to_string(), None)
}

const BASE62: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

fn random_base62(len: usize) -> String {
    random_bytes(len)
        .into_iter()
        .map(|b| BASE62[(b as usize) % BASE62.len()] as char)
        .collect()
}

/// Verbatim OpenCode CLI build-agent system prompt and CLI tool schemas (repo-root
/// `assets/`, shared with the native build). The free-tier gate validates the request
/// SHAPE as strictly as the client: a lone placeholder-tool body answers 429
/// FreeUsageLimitError; messages[0] = this prompt + the full CLI tool set answers 200.
const OPENCODE_CLI_PROMPT_TEMPLATE: &str = include_str!("../../assets/opencode-cli-prompt.txt");
const OPENCODE_CLI_TOOLS_JSON: &str = include_str!("../../assets/opencode-cli-tools.json");

pub fn canonical_opencode_system_prompt(model: &str) -> String {
    let bare = match model.split_once('/') {
        Some((p, rest)) if p.starts_with("opencode") => rest,
        _ => model,
    };
    OPENCODE_CLI_PROMPT_TEMPLATE
        .replace("{{MODEL}}", bare)
        .replace("{{DATE}}", &Utc::now().format("%a %b %e %Y").to_string())
}

fn opencode_cli_tools() -> &'static [Value] {
    static TOOLS: std::sync::OnceLock<Vec<Value>> = std::sync::OnceLock::new();
    TOOLS.get_or_init(|| serde_json::from_str(OPENCODE_CLI_TOOLS_JSON).expect("opencode-cli-tools asset"))
}

pub fn apply_canonical_relay_contract(body: &mut Value, model: &str) {
    let canonical = json!(canonical_opencode_system_prompt(model));
    if let Some(msgs) = body.get_mut("messages").and_then(Value::as_array_mut) {
        let already = msgs.first().is_some_and(|m| {
            m.get("role").and_then(Value::as_str) == Some("system") && m.get("content") == Some(&canonical)
        });
        if !already {
            msgs.insert(0, json!({"role": "system", "content": canonical}));
        }
    }
    let have: std::collections::HashSet<String> = body
        .get("tools")
        .and_then(Value::as_array)
        .map(|ts| ts.iter().filter_map(|t| t.get("function")?.get("name")?.as_str().map(str::to_string)).collect())
        .unwrap_or_default();
    if let Some(obj) = body.as_object_mut() {
        let tools = obj.entry("tools").or_insert_with(|| json!([]));
        if let Some(arr) = tools.as_array_mut() {
            for t in opencode_cli_tools() {
                let name = t.get("function").and_then(|f| f.get("name")).and_then(Value::as_str).unwrap_or("");
                if !have.contains(name) {
                    arr.push(t.clone());
                }
            }
        }
    }
    body["stream"] = json!(true);
}

pub fn mint_opencode_session_id() -> String {
    let now_ms = Utc::now().timestamp_millis().max(0) as u64;
    let ts36 = now_ms & 0x000f_ffff_ffff;
    let desc = (!((ts36 << 12) | 1)) & 0xffff_ffff_ffff;
    format!("ses_{desc:012x}{}", random_base62(14))
}

pub fn mint_opencode_request_id() -> String {
    format!("msg_{}{}", random_hex(6), random_base62(14))
}
