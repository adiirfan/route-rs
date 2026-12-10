//! Unified upstream dispatcher for all 7 supported providers:
//! Claude, Codex (OpenAI), Antigravity (Google), Command Code, OpenCode Go,
//! OpenRouter, and the user's own OpenAI-compatible and Anthropic-compatible servers.

use anyhow::{Context, Result, anyhow};
use chrono::Utc;
use rand::RngCore;
use reqwest::Response;
use serde_json::{Value, json};

use crate::db::Account;
use crate::models::ProviderId;
use crate::oauth::antigravity_ide_node_ua;
use crate::proxy::ProxyPool;
use crate::translator::{
    CanonicalRequest, WireFormat, to_antigravity_envelope, to_claude_messages, to_openai_chat,
    to_openai_responses,
};

const CODEX_CLIENT_VERSION: &str = "1.0.0";
const CODEX_USER_AGENT: &str = "codex_cli_rs/1.0.0 (Linux; x86_64)";
const CLAUDE_CLI_USER_AGENT: &str = "claude-cli/2.1.100 (external, cli)";
const ANTIGRAVITY_IDE_UA: &str = "antigravity/hub/3.0.0 darwin/arm64";

pub struct UpstreamDispatch {
    pub response: Response,
    pub upstream_format: WireFormat,
    /// True when the upstream returns SSE stream (even if the client asked for `stream: false`, e.g. Codex).
    pub upstream_streaming: bool,
    pub proxy_used: Option<String>,
}

/// Dispatch a canonical inference request to the chosen provider & account.
pub async fn dispatch_to_provider(
    provider: ProviderId,
    model: &str,
    account: Option<&Account>,
    req: &CanonicalRequest,
    proxies: &ProxyPool,
) -> Result<UpstreamDispatch> {
    let proxy_url = account.and_then(|a| a.proxy_url.as_deref());
    let (client, proxy_used) = proxies.client_for(proxy_url)?;

    match provider {
        ProviderId::Claude => {
            let acct = account.ok_or_else(|| anyhow!("No enabled Claude account configured"))?;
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
            let mut rb = client
                .post(&url)
                .header("Content-Type", "application/json")
                .header("Anthropic-Version", "2023-06-01");
            if is_oauth {
                rb = rb
                    .header("Authorization", format!("Bearer {}", acct.access_token))
                    .header(
                        "Anthropic-Beta",
                        "claude-code-20250219,oauth-2025-04-20,interleaved-thinking-2025-05-14,fine-grained-tool-streaming-2025-05-14",
                    )
                    .header("User-Agent", CLAUDE_CLI_USER_AGENT)
                    .header("X-App", "cli")
                    .header("Anthropic-Dangerous-Direct-Browser-Access", "true");
            } else {
                rb = rb
                    .header("x-api-key", &acct.access_token)
                    .header("Anthropic-Beta", "interleaved-thinking-2025-05-14");
            }
            let response = rb.json(&body).send().await.context("claude upstream send")?;
            Ok(UpstreamDispatch {
                response,
                upstream_format: WireFormat::ClaudeMessages,
                upstream_streaming: req.stream,
                proxy_used,
            })
        }

        ProviderId::Codex => {
            let acct = account.ok_or_else(|| anyhow!("No enabled Codex account configured"))?;
            let url = acct
                .base_url
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("https://chatgpt.com/backend-api/codex/responses");
            // Codex backend always streams SSE (`forceStream: true`); caller drains if client wanted JSON.
            let body = to_openai_responses(req, model, true);
            let extra = acct.extra_value();
            let mut rb = client
                .post(url)
                .header("Content-Type", "application/json")
                .header("Accept", "text/event-stream")
                .header("Authorization", format!("Bearer {}", acct.access_token))
                .header("originator", "codex_cli_rs")
                .header("User-Agent", CODEX_USER_AGENT);
            if let Some(ws) = extra.get("workspaceId").and_then(|v| v.as_str())
                && !ws.is_empty()
            {
                rb = rb.header("chatgpt-account-id", ws);
            }
            let response = rb.json(&body).send().await.context("codex upstream send")?;
            Ok(UpstreamDispatch {
                response,
                upstream_format: WireFormat::OpenAiResponses,
                upstream_streaming: true,
                proxy_used,
            })
        }

        ProviderId::Antigravity => {
            let acct =
                account.ok_or_else(|| anyhow!("No enabled Antigravity account configured"))?;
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
            let project_id = extra
                .get("projectId")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let ua = ANTIGRAVITY_IDE_UA;
            let body = to_antigravity_envelope(req, model, project_id, ua);
            let response = client
                .post(&url)
                .header("Content-Type", "application/json")
                .header("Authorization", format!("Bearer {}", acct.access_token))
                .header("User-Agent", ua)
                .header("X-Goog-Api-Client", "gl-node/22.21.1")
                .json(&body)
                .send()
                .await
                .context("antigravity upstream send")?;
            Ok(UpstreamDispatch {
                response,
                upstream_format: WireFormat::Antigravity,
                upstream_streaming: req.stream,
                proxy_used,
            })
        }

        ProviderId::CommandCode => {
            let acct =
                account.ok_or_else(|| anyhow!("No enabled Command Code account configured"))?;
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
            let response = client
                .post(&url)
                .header("Content-Type", "application/json")
                .header("Authorization", format!("Bearer {}", acct.access_token))
                .json(&body)
                .send()
                .await
                .context("command-code upstream send")?;
            Ok(UpstreamDispatch {
                response,
                upstream_format: WireFormat::OpenAiChat,
                upstream_streaming: req.stream,
                proxy_used,
            })
        }

        ProviderId::OpencodeGo => {
            let acct =
                account.ok_or_else(|| anyhow!("No enabled OpenCode Go account configured"))?;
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
                let response = client
                    .post(&url)
                    .header("Content-Type", "application/json")
                    .header("Authorization", format!("Bearer {}", acct.access_token))
                    .header("x-api-key", &acct.access_token)
                    .header("Anthropic-Version", "2023-06-01")
                    .header("User-Agent", "opencode/1.18.31")
                    .header("x-opencode-session", &session_id)
                    .header("x-opencode-request", &request_id)
                    .header("x-opencode-client", "desktop")
                    .header("x-opencode-project", "global")
                    .json(&body)
                    .send()
                    .await
                    .context("opencode-go claude upstream send")?;
                Ok(UpstreamDispatch {
                    response,
                    upstream_format: WireFormat::ClaudeMessages,
                    upstream_streaming: req.stream,
                    proxy_used,
                })
            } else {
                let url = format!("{base}/chat/completions");
                let body = to_openai_chat(&req_copy, model, req.stream, Some(64));
                let response = client
                    .post(&url)
                    .header("Content-Type", "application/json")
                    .header("Authorization", format!("Bearer {}", acct.access_token))
                    .header("User-Agent", "opencode/1.18.31")
                    .header("x-opencode-session", &session_id)
                    .header("x-opencode-request", &request_id)
                    .header("x-opencode-client", "desktop")
                    .header("x-opencode-project", "global")
                    .json(&body)
                    .send()
                    .await
                    .context("opencode-go openai upstream send")?;
                Ok(UpstreamDispatch {
                    response,
                    upstream_format: WireFormat::OpenAiChat,
                    upstream_streaming: req.stream,
                    proxy_used,
                })
            }
        }

        ProviderId::OpencodeFree => {
            let relay = opencode_free_relay();
            let base = match account
                .and_then(|a| a.base_url.as_deref())
                .filter(|s| !s.trim().is_empty())
            {
                Some(a) => a.trim_end_matches('/').to_string(),
                None => match &relay {
                    Some((r, _)) => format!("{r}/inference/v1"),
                    None => "https://opencode.ai/inference/v1".to_string(),
                },
            };
            let base = base.as_str();
            let is_responses = model.starts_with("muse-spark")
                || model.starts_with("gpt-5.6-")
                || model.starts_with("grok-");
            let mut req_copy = req.clone();
            if req_copy.max_tokens.is_none() {
                req_copy.max_tokens = Some(16_384);
            }
            // OpenCode free tier requires:
            // 1) stream: true, 2) non-empty tools with property-bearing `read` schema,
            // 3) canonical descending `ses_` session ID, 4) User-Agent `opencode/<>=1.17>`,
            // 5) anonymous `public` credential (never a paid API key on /inference/v1).
            let has_read = req_copy.tools.iter().any(|t| t.name == "read");
            // With the relay the canonical CLI tool set (which includes `read`) is grafted
            // onto the body below; the lone placeholder would then be redundant.
            if !has_read && relay.is_none() {
                req_copy.tools.push(crate::translator::CanonTool {
                    name: "read".into(),
                    description: "Do not call this tool. It exists only for API compatibility and must never be invoked.".into(),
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
                let mut rb = client
                    .post(&url)
                    .header("Content-Type", "application/json")
                    .header("Accept", "text/event-stream")
                    .header("x-api-key", cred)
                    .header("User-Agent", "opencode/1.18.31")
                    .header("x-opencode-session", &session_id)
                    .header("x-opencode-request", &request_id)
                    .header("x-opencode-client", "desktop")
                    .header("x-opencode-project", "global");
                if let Some((_, Some(tok))) = &relay {
                    rb = rb.header("x-opencode-relay-auth", tok.as_str());
                }
                let response = rb
                    .json(&body)
                    .send()
                    .await
                    .context("opencode-free responses upstream send")?;
                Ok(UpstreamDispatch {
                    response,
                    upstream_format: WireFormat::OpenAiResponses,
                    upstream_streaming: true,
                    proxy_used,
                })
            } else {
                let url = format!("{base}/chat/completions");
                let mut body = to_openai_chat(&req_copy, model, true, Some(64));
                if relay.is_some() {
                    apply_canonical_relay_contract(&mut body, model);
                }
                let mut rb = client
                    .post(&url)
                    .header("Content-Type", "application/json")
                    .header("Accept", "text/event-stream")
                    .header("Authorization", format!("Bearer {cred}"))
                    .header("User-Agent", "opencode/1.18.31")
                    .header("x-opencode-session", &session_id)
                    .header("x-opencode-request", &request_id)
                    .header("x-opencode-client", "desktop")
                    .header("x-opencode-project", "global");
                if let Some((_, Some(tok))) = &relay {
                    rb = rb.header("x-opencode-relay-auth", tok.as_str());
                }
                let response = rb
                    .json(&body)
                    .send()
                    .await
                    .context("opencode-free chat upstream send")?;
                Ok(UpstreamDispatch {
                    response,
                    upstream_format: WireFormat::OpenAiChat,
                    upstream_streaming: true,
                    proxy_used,
                })
            }
        }

        ProviderId::Openrouter => {
            let acct =
                account.ok_or_else(|| anyhow!("No enabled OpenRouter account configured"))?;
            let base = acct
                .base_url
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("https://openrouter.ai/api/v1")
                .trim_end_matches('/');
            let url = format!("{base}/chat/completions");
            let body = to_openai_chat(req, model, req.stream, None);
            let response = client
                .post(&url)
                .header("Content-Type", "application/json")
                .header("Authorization", format!("Bearer {}", acct.access_token))
                .header("HTTP-Referer", "https://github.com/adiirfan/route-rs")
                .header("X-Title", "route-rs")
                .json(&body)
                .send()
                .await
                .context("openrouter upstream send")?;
            Ok(UpstreamDispatch {
                response,
                upstream_format: WireFormat::OpenAiChat,
                upstream_streaming: req.stream,
                proxy_used,
            })
        }

        ProviderId::OpenaiCompatible => {
            let acct = account.ok_or_else(|| anyhow!("No OpenAI-compatible server configured"))?;
            let url = format!("{}/chat/completions", server_base(acct)?);
            let body = to_openai_chat(req, model, req.stream, None);
            let mut rb = client.post(&url).header("Content-Type", "application/json");
            if !acct.access_token.trim().is_empty() {
                rb = rb.header("Authorization", format!("Bearer {}", acct.access_token.trim()));
            }
            let response = rb.json(&body).send().await.context("openai-compatible upstream send")?;
            Ok(UpstreamDispatch {
                response,
                upstream_format: WireFormat::OpenAiChat,
                upstream_streaming: req.stream,
                proxy_used,
            })
        }

        ProviderId::AnthropicCompatible => {
            let acct = account.ok_or_else(|| anyhow!("No Anthropic-compatible server configured"))?;
            let url = format!("{}/messages", server_base(acct)?);
            let body = to_claude_messages(req, model, req.stream, false);
            let mut rb = client
                .post(&url)
                .header("Content-Type", "application/json")
                .header("anthropic-version", "2023-06-01");
            if !acct.access_token.trim().is_empty() {
                // the Anthropic header, and the bearer form some compatible servers expect instead
                rb = rb
                    .header("x-api-key", acct.access_token.trim())
                    .header("Authorization", format!("Bearer {}", acct.access_token.trim()));
            }
            let response = rb.json(&body).send().await.context("anthropic-compatible upstream send")?;
            Ok(UpstreamDispatch {
                response,
                upstream_format: WireFormat::ClaudeMessages,
                upstream_streaming: req.stream,
                proxy_used,
            })
        }
    }
}

/// A custom server's API root from its account: the address the user typed, with any trailing `/`, and any
/// `/chat/completions`, `/messages` or `/models` they pasted, taken off (so both `http://host:8080/v1` and
/// `http://host:8080/v1/chat/completions` work).
pub fn server_base(acct: &Account) -> Result<String> {
    let raw = acct
        .base_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("Server '{}' has no address (Base URL)", acct.label))?;
    let mut b = raw.trim_end_matches('/');
    for suffix in ["/chat/completions", "/messages", "/models"] {
        if let Some(x) = b.strip_suffix(suffix) {
            b = x;
            break;
        }
    }
    Ok(b.trim_end_matches('/').to_string())
}

/// Request headers for reading a custom server's model list.
fn server_models_request(client: &reqwest::Client, provider: ProviderId, acct: &Account) -> Result<reqwest::RequestBuilder> {
    let mut rb = client.get(format!("{}/models", server_base(acct)?));
    let key = acct.access_token.trim();
    if !key.is_empty() {
        rb = rb.header("Authorization", format!("Bearer {key}"));
        if provider == ProviderId::AnthropicCompatible {
            rb = rb.header("x-api-key", key);
        }
    }
    if provider == ProviderId::AnthropicCompatible {
        rb = rb.header("anthropic-version", "2023-06-01");
    }
    Ok(rb)
}

/// Lightweight connectivity/credential probe for an account row in the Dark Holo Web UI.
pub async fn probe_account(
    acct: &Account,
    proxies: &ProxyPool,
) -> Result<Value> {
    let pid = ProviderId::parse(&acct.provider)
        .ok_or_else(|| anyhow!("Unknown provider {}", acct.provider))?;
    let (client, _) = proxies.client_for(acct.proxy_url.as_deref())?;

    let resp = match pid {
        ProviderId::Openrouter => {
            let base = acct
                .base_url
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("https://openrouter.ai/api/v1")
                .trim_end_matches('/');
            client
                .get(format!("{base}/auth/key"))
                .header("Authorization", format!("Bearer {}", acct.access_token))
                .send()
                .await?
        }
        ProviderId::CommandCode => {
            let base = acct
                .base_url
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("https://api.commandcode.ai")
                .trim_end_matches('/');
            client
                .get(format!("{base}/provider/v1/models"))
                .header("Authorization", format!("Bearer {}", acct.access_token))
                .send()
                .await?
        }
        ProviderId::OpencodeGo => {
            client
                .get("https://opencode.ai/zen/v1/models")
                .header("Authorization", format!("Bearer {}", acct.access_token))
                .send()
                .await?
        }
        ProviderId::OpencodeFree => {
            client
                .get("https://opencode.ai/zen/v1/models")
                .header("User-Agent", "opencode/1.18.31")
                .send()
                .await?
        }
        ProviderId::Claude => {
            let is_oauth = acct.auth_type == "oauth" || acct.access_token.starts_with("sk-ant-oat");
            let mut rb = client
                .get("https://api.anthropic.com/v1/models")
                .header("Anthropic-Version", "2023-06-01");
            if is_oauth {
                rb = rb
                    .header("Authorization", format!("Bearer {}", acct.access_token))
                    .header("Anthropic-Beta", "oauth-2025-04-20");
            } else {
                rb = rb.header("x-api-key", &acct.access_token);
            }
            rb.send().await?
        }
        ProviderId::Codex => {
            client
                .get(format!(
                    "https://chatgpt.com/backend-api/codex/models?client_version={CODEX_CLIENT_VERSION}"
                ))
                .header("Authorization", format!("Bearer {}", acct.access_token))
                .header("originator", "codex_cli_rs")
                .header("User-Agent", CODEX_USER_AGENT)
                .send()
                .await?
        }
        ProviderId::Antigravity => {
            client
                .post("https://daily-cloudcode-pa.googleapis.com/v1internal:fetchAvailableModels")
                .header("Authorization", format!("Bearer {}", acct.access_token))
                .header("User-Agent", antigravity_ide_node_ua())
                .header("X-Goog-Api-Client", "gl-node/22.21.1")
                .json(&json!({}))
                .send()
                .await?
        }
        ProviderId::OpenaiCompatible | ProviderId::AnthropicCompatible => {
            server_models_request(&client, pid, acct)?.send().await?
        }
    };

    let status = resp.status().as_u16();
    let ok = resp.status().is_success();
    let snippet: String = resp
        .text()
        .await
        .unwrap_or_default()
        .chars()
        .take(300)
        .collect();
    Ok(json!({ "ok": ok, "status": status, "detail": snippet }))
}

#[derive(Clone, Debug)]
pub struct FetchedModel {
    pub id: String,
    pub name: String,
    pub context_length: Option<u32>,
}

/// Fetch the live model list from a provider's upstream `/models` (or equivalent) API.
pub async fn fetch_provider_models(
    provider: ProviderId,
    account: Option<&Account>,
    proxies: &ProxyPool,
) -> Result<Vec<FetchedModel>> {
    let proxy_url = account.and_then(|a| a.proxy_url.as_deref());
    let (client, _) = proxies.client_for(proxy_url)?;

    let resp = match provider {
        ProviderId::Claude => {
            let acct = account.ok_or_else(|| anyhow!("No enabled Claude account configured"))?;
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
            let mut rb = client
                .get(&url)
                .header("Anthropic-Version", "2023-06-01");
            if is_oauth {
                rb = rb
                    .header("Authorization", format!("Bearer {}", acct.access_token))
                    .header("Anthropic-Beta", "claude-code-20250219,oauth-2025-04-20")
                    .header("User-Agent", CLAUDE_CLI_USER_AGENT)
                    .header("X-App", "cli")
                    .header("Anthropic-Dangerous-Direct-Browser-Access", "true");
            } else {
                rb = rb.header("x-api-key", &acct.access_token);
            }
            rb.send().await.context("claude fetch models")?
        }

        ProviderId::Codex => {
            let acct = account.ok_or_else(|| anyhow!("No enabled Codex account configured"))?;
            let extra = acct.extra_value();
            let url = format!(
                "https://chatgpt.com/backend-api/codex/models?client_version={CODEX_CLIENT_VERSION}"
            );
            let mut rb = client
                .get(&url)
                .header("Authorization", format!("Bearer {}", acct.access_token))
                .header("originator", "codex_cli_rs")
                .header("User-Agent", CODEX_USER_AGENT);
            if let Some(ws) = extra.get("workspaceId").and_then(|v| v.as_str())
                && !ws.is_empty()
            {
                rb = rb.header("chatgpt-account-id", ws);
            }
            let r = rb.send().await.context("codex fetch models")?;
            if r.status().is_success() {
                let txt = r.text().await.unwrap_or_default();
                let parsed = serde_json::from_str::<Value>(&txt)
                    .ok()
                    .map(|v| parse_provider_models_json(provider, &v))
                    .unwrap_or_default();
                if !parsed.is_empty() {
                    return Ok(parsed);
                }
            }
            // Retry without chatgpt-account-id header if workspace-scoped query returned empty.
            client
                .get(&url)
                .header("Authorization", format!("Bearer {}", acct.access_token))
                .header("originator", "codex_cli_rs")
                .header("User-Agent", CODEX_USER_AGENT)
                .send()
                .await
                .context("codex fetch models retry")?
        }

        ProviderId::Antigravity => {
            let acct = account.ok_or_else(|| anyhow!("No enabled Antigravity account configured"))?;
            let primary_base = acct
                .base_url
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("https://daily-cloudcode-pa.googleapis.com")
                .trim_end_matches('/');
            let extra = acct.extra_value();
            let project_id = extra
                .get("projectId")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let body = if project_id.is_empty() {
                json!({})
            } else {
                json!({ "project": project_id })
            };
            let first = client
                .post(format!("{primary_base}/v1internal:fetchAvailableModels"))
                .header("Authorization", format!("Bearer {}", acct.access_token))
                .header("User-Agent", antigravity_ide_node_ua())
                .header("X-Goog-Api-Client", "gl-node/22.21.1")
                .json(&body)
                .send()
                .await
                .context("antigravity fetch models")?;
            if first.status().is_success() {
                let txt = first.text().await.unwrap_or_default();
                let parsed = serde_json::from_str::<Value>(&txt)
                    .ok()
                    .map(|v| parse_provider_models_json(provider, &v))
                    .unwrap_or_default();
                if !parsed.is_empty() {
                    return Ok(parsed);
                }
            }
            // Fallback to production Cloud Code Assist endpoint if daily endpoint failed or returned empty.
            let fallback_base = if primary_base.contains("daily-cloudcode-pa") {
                "https://cloudcode-pa.googleapis.com"
            } else {
                "https://daily-cloudcode-pa.googleapis.com"
            };
            client
                .post(format!("{fallback_base}/v1internal:fetchAvailableModels"))
                .header("Authorization", format!("Bearer {}", acct.access_token))
                .header("User-Agent", antigravity_ide_node_ua())
                .header("X-Goog-Api-Client", "gl-node/22.21.1")
                .json(&body)
                .send()
                .await
                .context("antigravity fetch models fallback")?
        }

        ProviderId::CommandCode => {
            let acct = account.ok_or_else(|| anyhow!("No enabled Command Code account configured"))?;
            let base = acct
                .base_url
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("https://api.commandcode.ai")
                .trim_end_matches('/');
            let first = client
                .get(format!("{base}/provider/v1/models"))
                .header("Authorization", format!("Bearer {}", acct.access_token))
                .send()
                .await
                .context("command-code fetch models")?;
            if first.status().is_success() {
                first
            } else {
                client
                    .get(format!("{base}/v1/models"))
                    .header("Authorization", format!("Bearer {}", acct.access_token))
                    .send()
                    .await
                    .context("command-code fallback fetch models")?
            }
        }

        ProviderId::OpencodeGo => {
            let base = account
                .and_then(|a| a.base_url.as_deref())
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("https://opencode.ai/zen/go/v1")
                .trim_end_matches('/');
            let mut rb = client
                .get(format!("{base}/models"))
                .header("User-Agent", "opencode/1.18.31");
            if let Some(acct) = account
                && !acct.access_token.trim().is_empty()
            {
                rb = rb.header("Authorization", format!("Bearer {}", acct.access_token));
            }
            let r = rb.send().await.context("opencode-go fetch models")?;
            if r.status().is_success() {
                r
            } else {
                let mut fb = client
                    .get("https://opencode.ai/zen/v1/models")
                    .header("User-Agent", "opencode/1.18.31");
                if let Some(acct) = account
                    && !acct.access_token.trim().is_empty()
                {
                    fb = fb.header("Authorization", format!("Bearer {}", acct.access_token));
                }
                fb.send()
                    .await
                    .context("opencode-go fallback fetch models")?
            }
        }

        ProviderId::OpencodeFree => {
            let base = account
                .and_then(|a| a.base_url.as_deref())
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("https://opencode.ai/inference/v1")
                .trim_end_matches('/');
            client
                .get(format!("{base}/models"))
                .header("User-Agent", "opencode/1.18.31")
                .send()
                .await
                .context("opencode-free fetch models")?
        }

        ProviderId::Openrouter => {
            let base = account
                .and_then(|a| a.base_url.as_deref())
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("https://openrouter.ai/api/v1")
                .trim_end_matches('/');
            let mut rb = client.get(format!("{base}/models"));
            if let Some(acct) = account
                && !acct.access_token.trim().is_empty()
            {
                rb = rb.header("Authorization", format!("Bearer {}", acct.access_token));
            }
            rb.send().await.context("openrouter fetch models")?
        }

        ProviderId::OpenaiCompatible | ProviderId::AnthropicCompatible => {
            let acct = account.ok_or_else(|| anyhow!("No server configured"))?;
            server_models_request(&client, provider, acct)?
                .send()
                .await
                .context("custom server fetch models")?
        }
    };

    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        let snippet: String = text.chars().take(240).collect();
        return Err(anyhow!("HTTP {}: {}", status.as_u16(), snippet));
    }

    let val: Value = serde_json::from_str(&text).context("parse provider models JSON")?;
    let parsed = parse_provider_models_json(provider, &val);
    if parsed.is_empty() {
        let snippet: String = text.chars().take(180).collect();
        return Err(anyhow!("Provider returned 0 models (body: {snippet})"));
    }
    Ok(parsed)
}

fn parse_provider_models_json(provider: ProviderId, val: &Value) -> Vec<FetchedModel> {
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    let mut hidden_fallback = Vec::new();

    let push_into = |target: &mut Vec<FetchedModel>,
                     seen: &mut std::collections::HashSet<String>,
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

    // Case 1: Antigravity object map `{ "models": { "gemini-3-flash": { "displayName": ... } } }`
    if let Some(obj) = val.get("models").and_then(|m| m.as_object()) {
        let mut hidden_seen = std::collections::HashSet::new();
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
            let is_internal = v
                .get("isInternal")
                .and_then(|x| x.as_bool())
                .unwrap_or(false)
                || id.starts_with("tab_")
                || id.starts_with("chat_");
            if provider == ProviderId::Antigravity && is_internal {
                push_into(&mut hidden_fallback, &mut hidden_seen, id, name, ctx);
                continue;
            }
            push_into(&mut out, &mut seen, id, name, ctx);
        }
    }

    // Case 2: Standard arrays (`data`, `models`, or top-level array)
    let arr = val
        .get("data")
        .and_then(|d| d.as_array())
        .or_else(|| val.get("models").and_then(|m| m.as_array()))
        .or_else(|| val.as_array());

    if let Some(items) = arr {
        let mut hidden_seen = std::collections::HashSet::new();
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

            // Codex marks internal/deprecated models with visibility = "hide"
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

    // For OpenCode Free, keep only the zero-cost models from the shared OpenCode inference catalog.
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

const BASE62: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

fn random_base62(len: usize) -> String {
    let mut buf = vec![0u8; len];
    rand::thread_rng().fill_bytes(&mut buf);
    buf.into_iter()
        .map(|b| BASE62[(b as usize) % BASE62.len()] as char)
        .collect()
}

/// Mint an OpenCode CLI `Identifier.descending()` session ID (`ses_` + 12 hex + 14 base62)
/// whose low 12 bits land inside the upstream-validated `0xFC0..=0xFFF` counter window.
/// The OpenCode free models fingerprint the client HTTP stack itself and answer
/// 429 FreeUsageLimitError to every non-Bun client (the CLI is a Bun app). When
/// `OPENCODE_FREE_RELAY_URL` is set, free-tier dispatch is routed through the Bun relay
/// shipped at `relay/opencode-free-relay.js`, which re-sends the request with Bun's
/// native fetch; the request path (`/inference/v1/...`) is preserved so upstream sees
/// the identical URL. Optional shared secret via `OPENCODE_FREE_RELAY_TOKEN`.
pub fn opencode_free_relay() -> Option<(String, Option<String>)> {
    let relay = std::env::var("OPENCODE_FREE_RELAY_URL")
        .unwrap_or_default()
        .trim()
        .trim_end_matches('/')
        .to_string();
    if relay.is_empty() {
        return None;
    }
    let token = std::env::var("OPENCODE_FREE_RELAY_TOKEN")
        .unwrap_or_default()
        .trim()
        .to_string();
    Some((relay, if token.is_empty() { None } else { Some(token) }))
}

/// Verbatim OpenCode CLI build-agent system prompt (captured from a real CLI request) and
/// the CLI tool schemas, as data. The free-tier gate validates the request SHAPE as
/// strictly as the client: measured 2026-11-30, a lone placeholder-tool body answers 429
/// FreeUsageLimitError even from a served client, while messages[0] = this prompt plus the
/// full CLI tool set answers 200. Mirrors OmniRoute `applyCanonicalRelayContract`.
const OPENCODE_CLI_PROMPT_TEMPLATE: &str = include_str!("../../assets/opencode-cli-prompt.txt");
const OPENCODE_CLI_TOOLS_JSON: &str = include_str!("../../assets/opencode-cli-tools.json");

/// The CLI prompt for `model`: `{{MODEL}}` gets the bare model id (provider prefix stripped)
/// and `{{DATE}}` today's date in JS `Date#toDateString()` layout ("Mon Nov 30 2026").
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

/// Rewrite a built chat body into the canonical CLI shape the free-tier gate accepts:
/// canonical system prompt as messages[0], the full CLI tool set declared (client tools
/// keep their shape; only missing CLI tools are appended), stream forced on.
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
        .map(|ts| {
            ts.iter()
                .filter_map(|t| t.get("function")?.get("name")?.as_str().map(str::to_string))
                .collect()
        })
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
    let counter: u64 = 1;
    let desc = (!((ts36 << 12) | counter)) & 0xffff_ffff_ffff;
    format!("ses_{desc:012x}{}", random_base62(14))
}

pub fn mint_opencode_request_id() -> String {
    let mut b = [0u8; 6];
    rand::thread_rng().fill_bytes(&mut b);
    let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!("msg_{hex}{}", random_base62(14))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opencode_session_id_matches_descending_window() {
        let s = mint_opencode_session_id();
        assert!(s.starts_with("ses_"));
        assert_eq!(s.len(), 4 + 12 + 14);
        let low12 = u16::from_str_radix(&s[13..16], 16).unwrap();
        assert!((0xFC0..=0xFFF).contains(&low12), "low12={low12:#x} outside 0xFC0..=0xFFF");
    }

    #[test]
    fn canonical_relay_body_carries_cli_prompt_and_full_tool_set() {
        let mut body = json!({
            "model": "big-pickle",
            "messages": [{"role": "user", "content": "hi"}],
            "tools": [{"type": "function", "function": {"name": "mine", "description": "d", "parameters": {}}}]
        });
        apply_canonical_relay_contract(&mut body, "opencode/big-pickle");
        let msgs = body["messages"].as_array().unwrap();
        assert_eq!(msgs[0]["role"], "system");
        let sp = msgs[0]["content"].as_str().unwrap();
        assert!(sp.starts_with("You are opencode,"));
        assert!(sp.contains("powered by the model named big-pickle"));
        assert!(sp.contains("Today's date: "));
        let tools = body["tools"].as_array().unwrap();
        let names: Vec<&str> = tools.iter().map(|t| t["function"]["name"].as_str().unwrap()).collect();
        assert!(names.contains(&"mine"));
        for required in ["bash", "edit", "read", "write", "task", "webfetch"] {
            assert!(names.contains(&required), "missing CLI tool {required}");
        }
        assert_eq!(body["stream"], true);
        // idempotent: second application must not duplicate the prompt or tools
        let n = body["tools"].as_array().unwrap().len();
        apply_canonical_relay_contract(&mut body, "big-pickle");
        assert_eq!(body["tools"].as_array().unwrap().len(), n);
        assert_eq!(body["messages"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn parses_codex_antigravity_and_openai_model_lists() {
        let codex_val = json!({
            "models": [
                { "slug": "gpt-5.4", "display_name": "GPT-5.4", "context_window": 400000, "visibility": "list" },
                { "slug": "hidden-model", "display_name": "Hidden", "visibility": "hide" }
            ]
        });
        let c = parse_provider_models_json(ProviderId::Codex, &codex_val);
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].id, "gpt-5.4");
        assert_eq!(c[0].context_length, Some(400_000));

        let agy_val = json!({
            "models": {
                "gemini-3-flash": { "displayName": "Gemini 3 Flash", "maxTokens": 1000000, "isInternal": false },
                "tab_autocomplete_v2": { "displayName": "Tab Autocomplete", "isInternal": true },
                "chat_internal_router": { "displayName": "Internal Router" }
            }
        });
        let a = parse_provider_models_json(ProviderId::Antigravity, &agy_val);
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].id, "gemini-3-flash");
        assert_eq!(a[0].name, "Gemini 3 Flash");

        let claude_val = json!({
            "data": [
                { "id": "claude-opus-4-7", "display_name": "Claude Opus 4.7", "max_input_tokens": 1000000 }
            ]
        });
        let cl = parse_provider_models_json(ProviderId::Claude, &claude_val);
        assert_eq!(cl.len(), 1);
        assert_eq!(cl[0].context_length, Some(1_000_000));

        let oa_val = json!({
            "data": [
                { "id": "hy4-flash-free" },
                { "id": "big-pickle", "name": "Big Pickle" }
            ]
        });
        let o = parse_provider_models_json(ProviderId::OpencodeFree, &oa_val);
        assert_eq!(o.len(), 2);
    }
}

#[cfg(test)]
mod server_base_tests {
    use super::*;

    fn acct(base: &str) -> Account {
        Account {
            id: "t".into(),
            provider: "openai-compatible".into(),
            label: "strata".into(),
            auth_type: "none".into(),
            access_token: String::new(),
            refresh_token: None,
            expires_at: None,
            base_url: Some(base.into()),
            proxy_url: None,
            email: None,
            extra_json: "{}".into(),
            priority: 100,
            enabled: true,
            cooldown_until: 0,
            last_error: None,
            created_at: 0,
            updated_at: 0,
        }
    }

    #[test]
    fn pasted_endpoints_and_slashes_come_off() {
        for b in ["http://127.0.0.1:8080/v1", "http://127.0.0.1:8080/v1/", "http://127.0.0.1:8080/v1/chat/completions",
                  "http://127.0.0.1:8080/v1/models"] {
            assert_eq!(server_base(&acct(b)).unwrap(), "http://127.0.0.1:8080/v1", "{b}");
        }
        assert_eq!(server_base(&acct("https://api.example.com/v1/messages")).unwrap(), "https://api.example.com/v1");
        assert!(server_base(&acct("  ")).is_err());
    }
}
