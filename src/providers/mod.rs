//! Unified upstream dispatcher for all 7 supported providers:
//! Claude, Codex (OpenAI), Antigravity (Google), Command Code, OpenCode Go,
//! OpenRouter, and llama.cpp / Local LLM.

pub mod local_llm;

use anyhow::{Context, Result, anyhow};
use chrono::Utc;
use rand::RngCore;
use reqwest::Response;
use serde_json::{Value, json};

use crate::db::Account;
use crate::models::ProviderId;
use crate::oauth::antigravity_ide_node_ua;
use crate::providers::local_llm::LocalLlmManager;
use crate::proxy::ProxyPool;
use crate::translator::{
    CanonicalRequest, WireFormat, to_antigravity_envelope, to_claude_messages, to_openai_chat,
    to_openai_responses,
};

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
    local_llm: &LocalLlmManager,
) -> Result<UpstreamDispatch> {
    let proxy_url = account.and_then(|a| a.proxy_url.as_deref());
    let (client, proxy_used) = if provider == ProviderId::LocalLlm && proxy_url.is_none() {
        (proxies.client_for(None)?.0, None)
    } else {
        proxies.client_for(proxy_url)?
    };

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
                    .header("User-Agent", "claude-cli/2.1.70 (external, cli)")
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
                .header("User-Agent", "codex_cli_rs/0.120.0 (Linux; x86_64)");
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
            let ua = "antigravity/ide/1.4.4 darwin/arm64";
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
            if is_claude_model {
                let url = format!("{base}/messages");
                let body = to_claude_messages(&req_copy, model, req.stream, false);
                let response = client
                    .post(&url)
                    .header("Content-Type", "application/json")
                    .header("Authorization", format!("Bearer {}", acct.access_token))
                    .header("x-api-key", &acct.access_token)
                    .header("Anthropic-Version", "2023-06-01")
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
            // OpenCode free tier requires:
            // 1) stream: true, 2) non-empty tools with property-bearing `read` schema,
            // 3) canonical descending `ses_` session ID, 4) User-Agent `opencode/<>=1.17>`,
            // 5) anonymous `public` credential (never a paid API key on /inference/v1).
            let has_read = req_copy.tools.iter().any(|t| t.name == "read");
            if !has_read {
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
                let response = client
                    .post(&url)
                    .header("Content-Type", "application/json")
                    .header("Accept", "text/event-stream")
                    .header("x-api-key", cred)
                    .header("User-Agent", "opencode/1.18.31")
                    .header("x-opencode-session", &session_id)
                    .header("x-opencode-request", &request_id)
                    .header("x-opencode-client", "desktop")
                    .header("x-opencode-project", "global")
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
                let body = to_openai_chat(&req_copy, model, true, Some(64));
                let response = client
                    .post(&url)
                    .header("Content-Type", "application/json")
                    .header("Accept", "text/event-stream")
                    .header("Authorization", format!("Bearer {cred}"))
                    .header("User-Agent", "opencode/1.18.31")
                    .header("x-opencode-session", &session_id)
                    .header("x-opencode-request", &request_id)
                    .header("x-opencode-client", "desktop")
                    .header("x-opencode-project", "global")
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

        ProviderId::LocalLlm => {
            let lcfg = local_llm.config();
            let base = account
                .and_then(|a| a.base_url.as_deref())
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(&lcfg.base_url)
                .trim_end_matches('/');
            let url = format!("{base}/chat/completions");
            let api_key = account
                .map(|a| a.access_token.as_str())
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(&lcfg.api_key);
            let body = to_openai_chat(req, model, req.stream, None);
            let mut rb = client.post(&url).header("Content-Type", "application/json");
            if !api_key.trim().is_empty() {
                rb = rb.header("Authorization", format!("Bearer {}", api_key.trim()));
            }
            let response = rb.json(&body).send().await.context("local-llm upstream send")?;
            Ok(UpstreamDispatch {
                response,
                upstream_format: WireFormat::OpenAiChat,
                upstream_streaming: req.stream,
                proxy_used,
            })
        }
    }
}

/// Lightweight connectivity/credential probe for an account row in the Dark Holo Web UI.
pub async fn probe_account(
    acct: &Account,
    proxies: &ProxyPool,
    local_llm: &LocalLlmManager,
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
                .get("https://chatgpt.com/backend-api/codex/models?client_version=0.120.0")
                .header("Authorization", format!("Bearer {}", acct.access_token))
                .header("originator", "codex_cli_rs")
                .send()
                .await?
        }
        ProviderId::Antigravity => {
            client
                .post("https://daily-cloudcode-pa.googleapis.com/v1internal:fetchAvailableModels")
                .header("Authorization", format!("Bearer {}", acct.access_token))
                .header("User-Agent", antigravity_ide_node_ua())
                .json(&json!({}))
                .send()
                .await?
        }
        ProviderId::LocalLlm => {
            let lcfg = local_llm.config();
            let base = acct
                .base_url
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(&lcfg.base_url)
                .trim_end_matches('/');
            client.get(format!("{base}/models")).send().await?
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
}
