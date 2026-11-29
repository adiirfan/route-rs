//! OAuth2 PKCE flows, loopback callback handling, and automatic token refresh
//! for Claude, Codex (OpenAI), and Antigravity (Google).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result, anyhow};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::Utc;
use rand::RngCore;
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use url::Url;
use uuid::Uuid;

use crate::config::{
    antigravity_oauth_client_id, antigravity_oauth_client_secret, claude_oauth_client_id,
    codex_oauth_client_id,
};
use crate::db::{Account, Db};
use crate::proxy::ProxyPool;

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

#[derive(Clone, Debug)]
pub struct PendingOAuth {
    pub provider: String,
    pub state: String,
    pub code_verifier: String,
    pub redirect_uri: String,
    pub label: String,
    pub proxy_url: Option<String>,
    pub created_at: i64,
}

#[derive(Clone, Debug, Serialize)]
pub struct OAuthStartResult {
    pub provider: String,
    pub state: String,
    pub auth_url: String,
    pub redirect_uri: String,
    /// True when the user should paste the resulting code/URL into the UI (Claude or remote headless).
    pub manual_paste_supported: bool,
    pub loopback_listening: bool,
}

pub struct OAuthManager {
    db: Arc<Db>,
    proxies: Arc<ProxyPool>,
    pending: Arc<Mutex<HashMap<String, PendingOAuth>>>,
}

impl OAuthManager {
    pub fn new(db: Arc<Db>, proxies: Arc<ProxyPool>) -> Self {
        Self {
            db,
            proxies,
            pending: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub async fn start_flow(
        self: &Arc<Self>,
        provider: &str,
        gateway_base_url: &str,
        label: Option<String>,
        proxy_url: Option<String>,
    ) -> Result<OAuthStartResult> {
        let state = random_url_token(24);
        let code_verifier = random_url_token(48);
        let code_challenge = pkce_s256(&code_verifier);
        let clean_label = label
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("{provider} oauth"));
        let clean_proxy = proxy_url.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());

        let (auth_url, redirect_uri, loopback_listening) = match provider {
            "claude" => {
                let client_id = claude_oauth_client_id();
                let mut url = Url::parse(CLAUDE_AUTHORIZE_URL)?;
                url.query_pairs_mut()
                    .append_pair("code", "true")
                    .append_pair("client_id", &client_id)
                    .append_pair("response_type", "code")
                    .append_pair("redirect_uri", CLAUDE_REDIRECT_URI)
                    .append_pair("scope", CLAUDE_SCOPES)
                    .append_pair("code_challenge", &code_challenge)
                    .append_pair("code_challenge_method", "S256")
                    .append_pair("state", &state)
                    .append_pair("prompt", "login");
                (url.to_string(), CLAUDE_REDIRECT_URI.to_string(), false)
            }
            "codex" => {
                let client_id = codex_oauth_client_id();
                let mut url = Url::parse(CODEX_AUTHORIZE_URL)?;
                url.query_pairs_mut()
                    .append_pair("response_type", "code")
                    .append_pair("client_id", &client_id)
                    .append_pair("redirect_uri", CODEX_REDIRECT_URI)
                    .append_pair("scope", CODEX_SCOPES)
                    .append_pair("code_challenge", &code_challenge)
                    .append_pair("code_challenge_method", "S256")
                    .append_pair("id_token_add_organizations", "true")
                    .append_pair("codex_cli_simplified_flow", "true")
                    .append_pair("originator", "codex_cli_rs")
                    .append_pair("prompt", "login")
                    .append_pair("state", &state);
                let listening = self.spawn_codex_loopback_listener().await;
                (url.to_string(), CODEX_REDIRECT_URI.to_string(), listening)
            }
            "antigravity" => {
                let client_id = antigravity_oauth_client_id();
                let is_local = gateway_base_url.starts_with("http://127.0.0.1")
                    || gateway_base_url.starts_with("http://localhost");
                let redirect = if is_local {
                    format!(
                        "{}/api/oauth/callback/antigravity",
                        gateway_base_url.trim_end_matches('/')
                    )
                } else {
                    "http://localhost:51121/oauth-callback".to_string()
                };
                let mut url = Url::parse(ANTIGRAVITY_AUTHORIZE_URL)?;
                url.query_pairs_mut()
                    .append_pair("client_id", &client_id)
                    .append_pair("response_type", "code")
                    .append_pair("redirect_uri", &redirect)
                    .append_pair("scope", ANTIGRAVITY_SCOPES)
                    .append_pair("state", &state)
                    .append_pair("access_type", "offline")
                    .append_pair("prompt", "consent")
                    .append_pair("code_challenge", &code_challenge)
                    .append_pair("code_challenge_method", "S256");
                (url.to_string(), redirect, is_local)
            }
            other => return Err(anyhow!("OAuth not supported for provider '{other}'")),
        };

        {
            let mut map = self.pending.lock().unwrap();
            let now = Utc::now().timestamp();
            map.retain(|_, v| now - v.created_at < 900);
            map.insert(
                state.clone(),
                PendingOAuth {
                    provider: provider.to_string(),
                    state: state.clone(),
                    code_verifier,
                    redirect_uri: redirect_uri.clone(),
                    label: clean_label,
                    proxy_url: clean_proxy,
                    created_at: now,
                },
            );
        }

        Ok(OAuthStartResult {
            provider: provider.to_string(),
            state,
            auth_url,
            redirect_uri,
            manual_paste_supported: true,
            loopback_listening,
        })
    }

    /// Complete an OAuth flow from either a loopback callback `(code, state)` or a user-pasted
    /// callback URL / `code#state` string.
    pub async fn complete_flow(
        &self,
        state_hint: Option<&str>,
        raw_code_or_url: &str,
    ) -> Result<Account> {
        let (code, extracted_state) = extract_code_and_state(raw_code_or_url);
        if code.is_empty() {
            return Err(anyhow!("Missing authorization code in callback input"));
        }

        let state_key = extracted_state
            .as_deref()
            .or(state_hint)
            .ok_or_else(|| anyhow!("Missing OAuth state"))?
            .to_string();

        let pending = {
            let mut map = self.pending.lock().unwrap();
            map.remove(&state_key)
                .or_else(|| {
                    state_hint.and_then(|s| map.remove(s))
                })
                .ok_or_else(|| anyhow!("OAuth session expired or unknown state; please click Login again"))?
        };

        let (client, _) = self.proxies.client_for(pending.proxy_url.as_deref())?;

        match pending.provider.as_str() {
            "claude" => self.exchange_claude(&client, &pending, &code, extracted_state.as_deref()).await,
            "codex" => self.exchange_codex(&client, &pending, &code).await,
            "antigravity" => self.exchange_antigravity(&client, &pending, &code).await,
            other => Err(anyhow!("Unsupported OAuth provider '{other}'")),
        }
    }

    async fn exchange_claude(
        &self,
        client: &reqwest::Client,
        pending: &PendingOAuth,
        code: &str,
        code_state: Option<&str>,
    ) -> Result<Account> {
        let body = json!({
            "code": code,
            "state": code_state.unwrap_or(&pending.state),
            "grant_type": "authorization_code",
            "client_id": claude_oauth_client_id(),
            "redirect_uri": pending.redirect_uri,
            "code_verifier": pending.code_verifier,
        });
        let resp = client
            .post(CLAUDE_TOKEN_URL)
            .header("Accept", "application/json")
            .json(&body)
            .send()
            .await
            .context("claude token exchange request")?;
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            return Err(anyhow!("Claude token exchange failed ({status}): {text}"));
        }
        let tok: Value = serde_json::from_str(&text).context("parse claude token json")?;
        let access_token = tok
            .get("access_token")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("No access_token in Claude response"))?
            .to_string();
        let refresh_token = tok
            .get("refresh_token")
            .and_then(|v| v.as_str())
            .map(String::from);
        let expires_at = tok
            .get("expires_in")
            .and_then(|v| v.as_i64())
            .map(|secs| Utc::now().timestamp() + secs);

        // Best-effort profile bootstrap
        let mut email: Option<String> = None;
        let mut extra = json!({
            "cliUserID": random_hex(32)
        });
        if let Ok(boot_resp) = client
            .get("https://api.anthropic.com/api/claude_cli/bootstrap")
            .header("Authorization", format!("Bearer {access_token}"))
            .header("Accept", "application/json")
            .header("User-Agent", "claude-cli/2.1.100 (external, cli)")
            .header("anthropic-beta", "oauth-2025-04-20")
            .send()
            .await
            && boot_resp.status().is_success()
            && let Ok(boot) = boot_resp.json::<Value>().await
            && let Some(acct) = boot.get("oauth_account")
        {
            email = acct
                .get("account_email")
                .and_then(|v| v.as_str())
                .map(String::from);
            extra["organization_uuid"] = acct.get("organization_uuid").cloned().unwrap_or(Value::Null);
            extra["seat_tier"] = acct.get("seat_tier").cloned().unwrap_or(Value::Null);
        }

        let label = email
            .clone()
            .filter(|_| pending.label == "claude oauth")
            .unwrap_or_else(|| pending.label.clone());

        self.db.upsert_account(Account {
            id: Uuid::new_v4().to_string(),
            provider: "claude".into(),
            label,
            auth_type: "oauth".into(),
            access_token,
            refresh_token,
            expires_at,
            base_url: None,
            proxy_url: pending.proxy_url.clone(),
            email,
            extra_json: extra.to_string(),
            priority: 50,
            enabled: true,
            cooldown_until: 0,
            last_error: None,
            created_at: 0,
            updated_at: 0,
        })
    }

    async fn exchange_codex(
        &self,
        client: &reqwest::Client,
        pending: &PendingOAuth,
        code: &str,
    ) -> Result<Account> {
        let client_id = codex_oauth_client_id();
        let params = [
            ("grant_type", "authorization_code"),
            ("client_id", client_id.as_str()),
            ("code", code),
            ("redirect_uri", pending.redirect_uri.as_str()),
            ("code_verifier", pending.code_verifier.as_str()),
        ];
        let resp = client
            .post(CODEX_TOKEN_URL)
            .header("Accept", "application/json")
            .form(&params)
            .send()
            .await
            .context("codex token exchange request")?;
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            return Err(anyhow!("Codex token exchange failed ({status}): {text}"));
        }
        let tok: Value = serde_json::from_str(&text).context("parse codex token json")?;
        let access_token = tok
            .get("access_token")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("No access_token in Codex response"))?
            .to_string();
        let refresh_token = tok
            .get("refresh_token")
            .and_then(|v| v.as_str())
            .map(String::from);
        let expires_at = tok
            .get("expires_in")
            .and_then(|v| v.as_i64())
            .map(|secs| Utc::now().timestamp() + secs);

        let (email, workspace_id, plan_type) = tok
            .get("id_token")
            .and_then(|v| v.as_str())
            .map(parse_codex_id_token)
            .unwrap_or((None, None, None));

        let label = email
            .clone()
            .filter(|_| pending.label == "codex oauth")
            .unwrap_or_else(|| pending.label.clone());

        let extra = json!({
            "workspaceId": workspace_id,
            "planType": plan_type,
        });

        self.db.upsert_account(Account {
            id: Uuid::new_v4().to_string(),
            provider: "codex".into(),
            label,
            auth_type: "oauth".into(),
            access_token,
            refresh_token,
            expires_at,
            base_url: None,
            proxy_url: pending.proxy_url.clone(),
            email,
            extra_json: extra.to_string(),
            priority: 50,
            enabled: true,
            cooldown_until: 0,
            last_error: None,
            created_at: 0,
            updated_at: 0,
        })
    }

    async fn exchange_antigravity(
        &self,
        client: &reqwest::Client,
        pending: &PendingOAuth,
        code: &str,
    ) -> Result<Account> {
        let client_id = antigravity_oauth_client_id();
        let client_secret = antigravity_oauth_client_secret();
        let mut params = vec![
            ("grant_type", "authorization_code"),
            ("client_id", client_id.as_str()),
            ("code", code),
            ("redirect_uri", pending.redirect_uri.as_str()),
            ("code_verifier", pending.code_verifier.as_str()),
        ];
        if !client_secret.is_empty() {
            params.push(("client_secret", client_secret.as_str()));
        }
        let resp = client
            .post(ANTIGRAVITY_TOKEN_URL)
            .header("Accept", "application/json")
            .header("User-Agent", antigravity_ide_node_ua())
            .form(&params)
            .send()
            .await
            .context("antigravity token exchange request")?;
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            return Err(anyhow!("Antigravity token exchange failed ({status}): {text}"));
        }
        let tok: Value = serde_json::from_str(&text).context("parse antigravity token json")?;
        let access_token = tok
            .get("access_token")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("No access_token in Google response"))?
            .to_string();
        let refresh_token = tok
            .get("refresh_token")
            .and_then(|v| v.as_str())
            .map(String::from);
        let expires_at = tok
            .get("expires_in")
            .and_then(|v| v.as_i64())
            .map(|secs| Utc::now().timestamp() + secs);

        // Fetch Google email
        let email = match client
            .get(ANTIGRAVITY_USERINFO_URL)
            .header("Authorization", format!("Bearer {access_token}"))
            .send()
            .await
        {
            Ok(r) if r.status().is_success() => r
                .json::<Value>()
                .await
                .ok()
                .and_then(|v| v.get("email").and_then(|e| e.as_str()).map(String::from)),
            _ => None,
        };

        // Discover Cloud Code Assist projectId via loadCodeAssist
        let project_id = discover_antigravity_project(client, &access_token).await;

        let label = email
            .clone()
            .filter(|_| pending.label == "antigravity oauth")
            .unwrap_or_else(|| pending.label.clone());

        let extra = json!({
            "projectId": project_id,
        });

        self.db.upsert_account(Account {
            id: Uuid::new_v4().to_string(),
            provider: "antigravity".into(),
            label,
            auth_type: "oauth".into(),
            access_token,
            refresh_token,
            expires_at,
            base_url: None,
            proxy_url: pending.proxy_url.clone(),
            email,
            extra_json: extra.to_string(),
            priority: 50,
            enabled: true,
            cooldown_until: 0,
            last_error: None,
            created_at: 0,
            updated_at: 0,
        })
    }

    /// Refresh an OAuth account's access token if it expires within 180 seconds.
    pub async fn ensure_fresh_token(&self, acct: &Account) -> Result<Account> {
        if acct.auth_type != "oauth" {
            return Ok(acct.clone());
        }
        let now = Utc::now().timestamp();
        let needs_refresh = match acct.expires_at {
            Some(exp) => exp - now <= 180,
            None => false,
        };
        if !needs_refresh {
            return Ok(acct.clone());
        }
        let Some(ref rt) = acct.refresh_token else {
            return Ok(acct.clone());
        };
        if rt.trim().is_empty() {
            return Ok(acct.clone());
        }

        let (client, _) = self.proxies.client_for(acct.proxy_url.as_deref())?;
        let (new_access, new_refresh, expires_in) = match acct.provider.as_str() {
            "claude" => {
                let body = json!({
                    "grant_type": "refresh_token",
                    "refresh_token": rt,
                    "client_id": claude_oauth_client_id(),
                });
                let resp = client
                    .post(CLAUDE_TOKEN_URL)
                    .header("Accept", "application/json")
                    .json(&body)
                    .send()
                    .await?;
                if !resp.status().is_success() {
                    let t = resp.text().await.unwrap_or_default();
                    return Err(anyhow!("Claude token refresh failed: {t}"));
                }
                let v: Value = resp.json().await?;
                (
                    v.get("access_token")
                        .and_then(|x| x.as_str())
                        .ok_or_else(|| anyhow!("missing access_token"))?
                        .to_string(),
                    v.get("refresh_token").and_then(|x| x.as_str()).map(String::from),
                    v.get("expires_in").and_then(|x| x.as_i64()),
                )
            }
            "codex" => {
                let cid = codex_oauth_client_id();
                let resp = client
                    .post(CODEX_TOKEN_URL)
                    .header("Accept", "application/json")
                    .form(&[
                        ("grant_type", "refresh_token"),
                        ("refresh_token", rt.as_str()),
                        ("client_id", cid.as_str()),
                    ])
                    .send()
                    .await?;
                if !resp.status().is_success() {
                    let t = resp.text().await.unwrap_or_default();
                    return Err(anyhow!("Codex token refresh failed: {t}"));
                }
                let v: Value = resp.json().await?;
                (
                    v.get("access_token")
                        .and_then(|x| x.as_str())
                        .ok_or_else(|| anyhow!("missing access_token"))?
                        .to_string(),
                    v.get("refresh_token").and_then(|x| x.as_str()).map(String::from),
                    v.get("expires_in").and_then(|x| x.as_i64()),
                )
            }
            "antigravity" => {
                let cid = antigravity_oauth_client_id();
                let csec = antigravity_oauth_client_secret();
                let mut params = vec![
                    ("grant_type", "refresh_token"),
                    ("refresh_token", rt.as_str()),
                    ("client_id", cid.as_str()),
                ];
                if !csec.is_empty() {
                    params.push(("client_secret", csec.as_str()));
                }
                let resp = client
                    .post(ANTIGRAVITY_TOKEN_URL)
                    .header("Accept", "application/json")
                    .header("User-Agent", antigravity_ide_node_ua())
                    .form(&params)
                    .send()
                    .await?;
                if !resp.status().is_success() {
                    let t = resp.text().await.unwrap_or_default();
                    return Err(anyhow!("Antigravity token refresh failed: {t}"));
                }
                let v: Value = resp.json().await?;
                (
                    v.get("access_token")
                        .and_then(|x| x.as_str())
                        .ok_or_else(|| anyhow!("missing access_token"))?
                        .to_string(),
                    v.get("refresh_token").and_then(|x| x.as_str()).map(String::from),
                    v.get("expires_in").and_then(|x| x.as_i64()),
                )
            }
            _ => return Ok(acct.clone()),
        };

        let new_exp = expires_in.map(|s| Utc::now().timestamp() + s);
        self.db
            .update_account_tokens(&acct.id, &new_access, new_refresh.as_deref(), new_exp)?;
        let mut updated = acct.clone();
        updated.access_token = new_access;
        if let Some(nr) = new_refresh {
            updated.refresh_token = Some(nr);
        }
        updated.expires_at = new_exp;
        Ok(updated)
    }

    /// Spawn a one-shot loopback HTTP listener on `127.0.0.1:1455` for Codex's fixed callback URI.
    async fn spawn_codex_loopback_listener(self: &Arc<Self>) -> bool {
        let Ok(listener) = TcpListener::bind("127.0.0.1:1455").await else {
            return false;
        };
        let mgr = Arc::clone(self);
        tokio::spawn(async move {
            let accept_res = tokio::time::timeout(
                std::time::Duration::from_secs(300),
                listener.accept(),
            )
            .await;
            let Ok(Ok((mut stream, _))) = accept_res else {
                return;
            };
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).await.unwrap_or(0);
            let req_str = String::from_utf8_lossy(&buf[..n]);
            let first_line = req_str.lines().next().unwrap_or("");
            let path = first_line.split_whitespace().nth(1).unwrap_or("/");
            let full_url = format!("http://localhost:1455{path}");
            let (status_line, body_html) = match mgr.complete_flow(None, &full_url).await {
                Ok(acct) => (
                    "HTTP/1.1 200 OK",
                    format!(
                        "<!doctype html><html><body style='background:#0c0c0c;color:#e8e8e8;font-family:monospace;padding:32px'>\
                         <h2 style='color:#33b5e5'>Codex Connected</h2>\
                         <p>Account <b>{}</b> saved in route-rs. You can close this tab.</p></body></html>",
                        acct.label
                    ),
                ),
                Err(e) => (
                    "HTTP/1.1 400 Bad Request",
                    format!(
                        "<!doctype html><html><body style='background:#0c0c0c;color:#ff6b6b;font-family:monospace;padding:32px'>\
                         <h2>OAuth Error</h2><p>{e}</p></body></html>"
                    ),
                ),
            };
            let resp = format!(
                "{status_line}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_html}",
                body_html.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
        });
        true
    }
}

async fn discover_antigravity_project(client: &reqwest::Client, access_token: &str) -> String {
    let platform_enum = if cfg!(target_os = "macos") {
        if cfg!(target_arch = "aarch64") { 2 } else { 1 }
    } else if cfg!(target_os = "windows") {
        5
    } else if cfg!(target_arch = "aarch64") {
        4
    } else {
        3
    };
    let metadata = json!({
        "ideType": 9,
        "platform": platform_enum,
        "pluginType": 2
    });
    let resp = client
        .post("https://cloudcode-pa.googleapis.com/v1internal:loadCodeAssist")
        .header("Authorization", format!("Bearer {access_token}"))
        .header("User-Agent", antigravity_ide_node_ua())
        .header("X-Goog-Api-Client", "gl-node/22.21.1")
        .json(&json!({ "metadata": metadata }))
        .send()
        .await;
    if let Ok(r) = resp
        && r.status().is_success()
        && let Ok(v) = r.json::<Value>().await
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

pub fn antigravity_ide_node_ua() -> &'static str {
    "antigravity/hub/3.0.0 darwin/arm64 google-api-nodejs-client/10.3.0"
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
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        if let Ok(u) = Url::parse(trimmed) {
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
    }
    if let Some((c, s)) = trimmed.split_once('#') {
        return (c.trim().to_string(), Some(s.trim().to_string()));
    }
    (trimmed.to_string(), None)
}

fn random_url_token(num_bytes: usize) -> String {
    let mut bytes = vec![0u8; num_bytes];
    rand::thread_rng().fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

fn random_hex(num_bytes: usize) -> String {
    let mut bytes = vec![0u8; num_bytes];
    rand::thread_rng().fill_bytes(&mut bytes);
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn pkce_s256(verifier: &str) -> String {
    let hash = Sha256::digest(verifier.as_bytes());
    URL_SAFE_NO_PAD.encode(hash)
}
