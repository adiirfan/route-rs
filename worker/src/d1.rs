//! Async Cloudflare D1 persistence layer mirroring native `src/db.rs`.

use std::collections::HashSet;

use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;
use wasm_bindgen::JsValue;
use worker::{D1Database, Result};

use crate::auth::{constant_time_eq, generate_gateway_key_value, hash_password, random_hex, verify_password_hash};

fn jv_str(s: &str) -> JsValue {
    JsValue::from_str(s)
}
fn jv_opt_str(s: Option<&str>) -> JsValue {
    match s {
        Some(v) => JsValue::from_str(v),
        None => JsValue::NULL,
    }
}
fn jv_i64(n: i64) -> JsValue {
    JsValue::from_f64(n as f64)
}
fn jv_opt_i64(n: Option<i64>) -> JsValue {
    match n {
        Some(v) => JsValue::from_f64(v as f64),
        None => JsValue::NULL,
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Account {
    pub id: String,
    pub provider: String,
    pub label: String,
    pub auth_type: String,
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub expires_at: Option<i64>,
    pub base_url: Option<String>,
    pub proxy_url: Option<String>,
    pub email: Option<String>,
    pub extra_json: String,
    pub priority: i32,
    pub enabled: i32,
    pub cooldown_until: i64,
    pub last_error: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Clone, Debug, Serialize)]
pub struct PublicAccount {
    pub id: String,
    pub provider: String,
    pub label: String,
    pub auth_type: String,
    pub token_preview: String,
    pub has_refresh_token: bool,
    pub expires_at: Option<i64>,
    pub base_url: Option<String>,
    pub proxy_url: Option<String>,
    pub email: Option<String>,
    pub extra: Value,
    pub priority: i32,
    pub enabled: bool,
    pub cooldown_until: i64,
    pub last_error: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

impl Account {
    pub fn is_enabled(&self) -> bool {
        self.enabled != 0
    }

    pub fn extra_value(&self) -> Value {
        serde_json::from_str(&self.extra_json).unwrap_or(json!({}))
    }

    pub fn to_public(&self) -> PublicAccount {
        let preview = if self.access_token.is_empty() {
            "(none)".to_string()
        } else if self.access_token.len() <= 10 {
            "••••".to_string()
        } else {
            let head: String = self.access_token.chars().take(6).collect();
            let tail: String = self
                .access_token
                .chars()
                .rev()
                .take(4)
                .collect::<String>()
                .chars()
                .rev()
                .collect();
            format!("{head}…{tail}")
        };
        PublicAccount {
            id: self.id.clone(),
            provider: self.provider.clone(),
            label: self.label.clone(),
            auth_type: self.auth_type.clone(),
            token_preview: preview,
            has_refresh_token: self.refresh_token.as_ref().is_some_and(|s| !s.is_empty()),
            expires_at: self.expires_at,
            base_url: self.base_url.clone(),
            proxy_url: self.proxy_url.clone(),
            email: self.email.clone(),
            extra: self.extra_value(),
            priority: self.priority,
            enabled: self.is_enabled(),
            cooldown_until: self.cooldown_until,
            last_error: self.last_error.clone(),
            created_at: self.created_at,
            updated_at: self.updated_at,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct RouteRow {
    alias: String,
    targets_json: String,
    updated_at: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FallbackRoute {
    pub alias: String,
    pub targets: Vec<String>,
    pub updated_at: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GatewayKeyRow {
    pub id: String,
    pub name: String,
    pub key_value: String,
    pub enabled: i32,
    pub created_at: i64,
    pub last_used_at: Option<i64>,
    pub request_count: i64,
}

#[derive(Clone, Debug, Serialize)]
pub struct GatewayKey {
    pub id: String,
    pub name: String,
    pub key_value: String,
    pub enabled: bool,
    pub created_at: i64,
    pub last_used_at: Option<i64>,
    pub request_count: i64,
}

impl From<GatewayKeyRow> for GatewayKey {
    fn from(r: GatewayKeyRow) -> Self {
        Self {
            id: r.id,
            name: r.name,
            key_value: r.key_value,
            enabled: r.enabled != 0,
            created_at: r.created_at,
            last_used_at: r.last_used_at,
            request_count: r.request_count,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CustomModel {
    pub full_id: String,
    pub provider: String,
    pub model_id: String,
    pub name: String,
    pub created_at: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SyncedModel {
    pub full_id: String,
    pub provider: String,
    pub model_id: String,
    pub name: String,
    pub context_length: Option<u32>,
    pub synced_at: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RequestLogRow {
    pub id: String,
    pub ts: i64,
    pub endpoint: String,
    pub client_format: String,
    pub requested_model: String,
    pub provider: String,
    pub resolved_model: String,
    pub account_id: Option<String>,
    pub account_label: Option<String>,
    pub proxy_used: Option<String>,
    pub status: i32,
    pub stream: i32,
    pub latency_ms: i64,
    pub ttft_ms: Option<i64>,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub error: Option<String>,
    pub request_body: Option<String>,
    pub response_body: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct RequestLog {
    pub id: String,
    pub ts: i64,
    pub endpoint: String,
    pub client_format: String,
    pub requested_model: String,
    pub provider: String,
    pub resolved_model: String,
    pub account_id: Option<String>,
    pub account_label: Option<String>,
    pub proxy_used: Option<String>,
    pub status: i32,
    pub stream: bool,
    pub latency_ms: i64,
    pub ttft_ms: Option<i64>,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub error: Option<String>,
    pub request_body: Option<String>,
    pub response_body: Option<String>,
}

impl From<RequestLogRow> for RequestLog {
    fn from(r: RequestLogRow) -> Self {
        Self {
            id: r.id,
            ts: r.ts,
            endpoint: r.endpoint,
            client_format: r.client_format,
            requested_model: r.requested_model,
            provider: r.provider,
            resolved_model: r.resolved_model,
            account_id: r.account_id,
            account_label: r.account_label,
            proxy_used: r.proxy_used,
            status: r.status,
            stream: r.stream != 0,
            latency_ms: r.latency_ms,
            ttft_ms: r.ttft_ms,
            input_tokens: r.input_tokens,
            output_tokens: r.output_tokens,
            error: r.error,
            request_body: r.request_body,
            response_body: r.response_body,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OAuthPending {
    pub state: String,
    pub provider: String,
    pub code_verifier: String,
    pub redirect_uri: String,
    pub label: String,
    pub created_at: i64,
}

#[derive(Clone, Debug, Serialize)]
pub struct StatsSummary {
    pub total_requests: i64,
    pub success_requests: i64,
    pub error_requests: i64,
    pub total_input_tokens: i64,
    pub total_output_tokens: i64,
    pub avg_latency_ms: i64,
    pub by_provider: Vec<ProviderStat>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProviderStat {
    pub provider: String,
    pub requests: i64,
    pub errors: i64,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub avg_latency_ms: i64,
}

#[derive(Deserialize)]
struct KvVal {
    value: String,
}

#[derive(Deserialize)]
struct IdOnly {
    model_id: String,
}

#[derive(Deserialize)]
struct EnabledOnly {
    enabled: i32,
}

#[derive(Deserialize)]
struct ExpOnly {
    expires_at: i64,
}

#[derive(Deserialize)]
struct AggRow {
    total: i64,
    ok: i64,
    err: i64,
    inp: i64,
    outp: i64,
    avg_lat: i64,
}

pub struct Store {
    db: D1Database,
}

impl Store {
    pub fn new(db: D1Database) -> Self {
        Self { db }
    }

    // ---- Settings ----

    pub async fn get_setting(&self, key: &str) -> Result<Option<String>> {
        let row: Option<KvVal> = self
            .db
            .prepare("SELECT value FROM kv_settings WHERE key = ?1")
            .bind(&[jv_str(key)])?
            .first(None)
            .await?;
        Ok(row.map(|r| r.value))
    }

    pub async fn set_setting(&self, key: &str, value: &str) -> Result<()> {
        self.db
            .prepare(
                "INSERT INTO kv_settings (key, value) VALUES (?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            )
            .bind(&[jv_str(key), jv_str(value)])?
            .run()
            .await?;
        Ok(())
    }

    pub async fn get_opencode_free_enabled(&self) -> bool {
        self.get_setting("opencode_free_enabled")
            .await
            .ok()
            .flatten()
            .map(|v| v != "false" && v != "0")
            .unwrap_or(true)
    }

    pub async fn set_opencode_free_enabled(&self, enabled: bool) -> Result<()> {
        self.set_setting("opencode_free_enabled", if enabled { "true" } else { "false" })
            .await
    }

    pub async fn get_require_api_key(&self) -> bool {
        self.get_setting("require_api_key")
            .await
            .ok()
            .flatten()
            .map(|v| v != "false" && v != "0")
            .unwrap_or(true)
    }

    pub async fn set_require_api_key(&self, enabled: bool) -> Result<()> {
        self.set_setting("require_api_key", if enabled { "true" } else { "false" })
            .await
    }

    pub async fn get_models_auto_sync(&self) -> bool {
        self.get_setting("models_auto_sync")
            .await
            .ok()
            .flatten()
            .map(|v| v != "false" && v != "0")
            .unwrap_or(true)
    }

    pub async fn set_models_auto_sync(&self, enabled: bool) -> Result<()> {
        self.set_setting("models_auto_sync", if enabled { "true" } else { "false" })
            .await
    }

    pub async fn get_last_model_sync(&self) -> Option<i64> {
        self.get_setting("last_model_sync")
            .await
            .ok()
            .flatten()
            .and_then(|s| s.parse().ok())
    }

    pub async fn set_last_model_sync(&self, ts: i64) -> Result<()> {
        self.set_setting("last_model_sync", &ts.to_string()).await
    }

    // ---- Admin Password & Sessions ----

    pub async fn has_admin_password(&self) -> bool {
        self.get_setting("admin_password_hash")
            .await
            .ok()
            .flatten()
            .is_some_and(|s| !s.trim().is_empty())
    }

    pub async fn set_admin_password(&self, plaintext: &str) -> Result<()> {
        let trimmed = plaintext.trim();
        if trimmed.len() < 4 {
            return Err(worker::Error::RustError(
                "Admin password must be at least 4 characters".into(),
            ));
        }
        let hash = hash_password(trimmed);
        self.set_setting("admin_password_hash", &hash).await
    }

    pub async fn verify_admin_password(&self, candidate: &str) -> bool {
        let Some(stored) = self.get_setting("admin_password_hash").await.ok().flatten() else {
            return false;
        };
        verify_password_hash(candidate, &stored)
    }

    pub async fn create_admin_session(&self, ttl_secs: i64) -> Result<String> {
        let tok = random_hex(32);
        let now = Utc::now().timestamp();
        let exp = now + ttl_secs;
        let _ = self
            .db
            .prepare("DELETE FROM admin_sessions WHERE expires_at <= ?1")
            .bind(&[jv_i64(now)])?
            .run()
            .await;
        self.db
            .prepare("INSERT INTO admin_sessions (token, created_at, expires_at) VALUES (?1, ?2, ?3)")
            .bind(&[jv_str(&tok), jv_i64(now), jv_i64(exp)])?
            .run()
            .await?;
        Ok(tok)
    }

    pub async fn verify_admin_session(&self, token: &str) -> bool {
        let tok = token.trim();
        if tok.is_empty() {
            return false;
        }
        let now = Utc::now().timestamp();
        match self
            .db
            .prepare("SELECT expires_at FROM admin_sessions WHERE token = ?1")
            .bind(&[jv_str(tok)])
        {
            Ok(stmt) => stmt
                .first::<ExpOnly>(None)
                .await
                .ok()
                .flatten()
                .is_some_and(|r| r.expires_at > now),
            Err(_) => false,
        }
    }

    pub async fn delete_admin_session(&self, token: &str) -> Result<()> {
        self.db
            .prepare("DELETE FROM admin_sessions WHERE token = ?1")
            .bind(&[jv_str(token)])?
            .run()
            .await?;
        Ok(())
    }

    pub async fn clear_all_admin_sessions(&self) -> Result<()> {
        self.db.prepare("DELETE FROM admin_sessions").run().await?;
        Ok(())
    }

    // ---- Gateway Keys ----

    pub async fn list_gateway_keys(&self) -> Result<Vec<GatewayKey>> {
        let rows: Vec<GatewayKeyRow> = self
            .db
            .prepare(
                "SELECT id, name, key_value, enabled, created_at, last_used_at, request_count
                 FROM gateway_keys ORDER BY created_at ASC",
            )
            .all()
            .await?
            .results()?;
        Ok(rows.into_iter().map(GatewayKey::from).collect())
    }

    pub async fn ensure_default_gateway_key(&self) -> Result<GatewayKey> {
        let existing = self.list_gateway_keys().await?;
        if let Some(active) = existing.iter().find(|k| k.enabled) {
            return Ok(active.clone());
        }
        if let Some(first) = existing.into_iter().next() {
            return Ok(first);
        }
        self.create_gateway_key("Default Key", None).await
    }

    pub async fn create_gateway_key(
        &self,
        name: &str,
        custom_key: Option<&str>,
    ) -> Result<GatewayKey> {
        let now = Utc::now().timestamp();
        let clean = name.trim();
        let final_name = if clean.is_empty() { "Gateway Key" } else { clean };
        let key_value = custom_key
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .unwrap_or_else(generate_gateway_key_value);
        let id = Uuid::new_v4().to_string();
        self.db
            .prepare(
                "INSERT INTO gateway_keys (id, name, key_value, enabled, created_at, last_used_at, request_count)
                 VALUES (?1, ?2, ?3, 1, ?4, NULL, 0)",
            )
            .bind(&[jv_str(&id), jv_str(final_name), jv_str(&key_value), jv_i64(now)])?
            .run()
            .await?;
        Ok(GatewayKey {
            id,
            name: final_name.to_string(),
            key_value,
            enabled: true,
            created_at: now,
            last_used_at: None,
            request_count: 0,
        })
    }

    pub async fn set_gateway_key_enabled(&self, id: &str, enabled: bool) -> Result<()> {
        self.db
            .prepare("UPDATE gateway_keys SET enabled = ?1 WHERE id = ?2")
            .bind(&[jv_i64(if enabled { 1 } else { 0 }), jv_str(id)])?
            .run()
            .await?;
        Ok(())
    }

    pub async fn delete_gateway_key(&self, id: &str) -> Result<()> {
        self.db
            .prepare("DELETE FROM gateway_keys WHERE id = ?1")
            .bind(&[jv_str(id)])?
            .run()
            .await?;
        Ok(())
    }

    pub async fn verify_gateway_key(&self, candidate: &str) -> Result<Option<GatewayKey>> {
        if candidate.is_empty() {
            return Ok(None);
        }
        let rows: Vec<GatewayKeyRow> = self
            .db
            .prepare(
                "SELECT id, name, key_value, enabled, created_at, last_used_at, request_count
                 FROM gateway_keys WHERE enabled = 1",
            )
            .all()
            .await?
            .results()?;
        let mut matched: Option<GatewayKey> = None;
        for r in rows {
            if constant_time_eq(r.key_value.as_bytes(), candidate.as_bytes()) {
                matched = Some(GatewayKey::from(r));
            }
        }
        if let Some(mut k) = matched {
            let now = Utc::now().timestamp();
            let _ = self
                .db
                .prepare("UPDATE gateway_keys SET last_used_at = ?1, request_count = request_count + 1 WHERE id = ?2")
                .bind(&[jv_i64(now), jv_str(&k.id)])?
                .run()
                .await;
            k.last_used_at = Some(now);
            k.request_count += 1;
            return Ok(Some(k));
        }
        Ok(None)
    }

    // ---- Accounts ----

    pub async fn list_accounts(&self) -> Result<Vec<Account>> {
        self.db
            .prepare(
                "SELECT id, provider, label, auth_type, access_token, refresh_token, expires_at,
                        base_url, proxy_url, email, extra_json, priority, enabled, cooldown_until,
                        last_error, created_at, updated_at
                 FROM accounts ORDER BY provider ASC, priority ASC, created_at ASC",
            )
            .all()
            .await?
            .results()
    }

    pub async fn list_provider_accounts(&self, provider: &str) -> Result<Vec<Account>> {
        self.db
            .prepare(
                "SELECT id, provider, label, auth_type, access_token, refresh_token, expires_at,
                        base_url, proxy_url, email, extra_json, priority, enabled, cooldown_until,
                        last_error, created_at, updated_at
                 FROM accounts WHERE provider = ?1 AND enabled = 1
                 ORDER BY priority ASC, created_at ASC",
            )
            .bind(&[jv_str(provider)])?
            .all()
            .await?
            .results()
    }

    pub async fn get_account(&self, id: &str) -> Result<Option<Account>> {
        self.db
            .prepare(
                "SELECT id, provider, label, auth_type, access_token, refresh_token, expires_at,
                        base_url, proxy_url, email, extra_json, priority, enabled, cooldown_until,
                        last_error, created_at, updated_at
                 FROM accounts WHERE id = ?1",
            )
            .bind(&[jv_str(id)])?
            .first(None)
            .await
    }

    pub async fn upsert_account(&self, mut acct: Account) -> Result<Account> {
        let now = Utc::now().timestamp();
        if acct.id.is_empty() {
            acct.id = Uuid::new_v4().to_string();
        }
        if acct.created_at == 0 {
            acct.created_at = now;
        }
        acct.updated_at = now;
        self.db
            .prepare(
                "INSERT INTO accounts (
                    id, provider, label, auth_type, access_token, refresh_token, expires_at,
                    base_url, proxy_url, email, extra_json, priority, enabled, cooldown_until,
                    last_error, created_at, updated_at
                 ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17)
                 ON CONFLICT(id) DO UPDATE SET
                    provider=excluded.provider, label=excluded.label, auth_type=excluded.auth_type,
                    access_token=excluded.access_token, refresh_token=excluded.refresh_token,
                    expires_at=excluded.expires_at, base_url=excluded.base_url,
                    proxy_url=excluded.proxy_url, email=excluded.email, extra_json=excluded.extra_json,
                    priority=excluded.priority, enabled=excluded.enabled,
                    cooldown_until=excluded.cooldown_until, last_error=excluded.last_error,
                    updated_at=excluded.updated_at",
            )
            .bind(&[
                jv_str(&acct.id),
                jv_str(&acct.provider),
                jv_str(&acct.label),
                jv_str(&acct.auth_type),
                jv_str(&acct.access_token),
                jv_opt_str(acct.refresh_token.as_deref()),
                jv_opt_i64(acct.expires_at),
                jv_opt_str(acct.base_url.as_deref()),
                jv_opt_str(acct.proxy_url.as_deref()),
                jv_opt_str(acct.email.as_deref()),
                jv_str(&acct.extra_json),
                jv_i64(acct.priority as i64),
                jv_i64(acct.enabled as i64),
                jv_i64(acct.cooldown_until),
                jv_opt_str(acct.last_error.as_deref()),
                jv_i64(acct.created_at),
                jv_i64(acct.updated_at),
            ])?
            .run()
            .await?;
        Ok(acct)
    }

    pub async fn update_account_tokens(
        &self,
        id: &str,
        access_token: &str,
        refresh_token: Option<&str>,
        expires_at: Option<i64>,
    ) -> Result<()> {
        let now = Utc::now().timestamp();
        if let Some(rt) = refresh_token {
            self.db
                .prepare("UPDATE accounts SET access_token=?1, refresh_token=?2, expires_at=?3, last_error=NULL, updated_at=?4 WHERE id=?5")
                .bind(&[jv_str(access_token), jv_str(rt), jv_opt_i64(expires_at), jv_i64(now), jv_str(id)])?
                .run()
                .await?;
        } else {
            self.db
                .prepare("UPDATE accounts SET access_token=?1, expires_at=?2, last_error=NULL, updated_at=?3 WHERE id=?4")
                .bind(&[jv_str(access_token), jv_opt_i64(expires_at), jv_i64(now), jv_str(id)])?
                .run()
                .await?;
        }
        Ok(())
    }

    pub async fn set_account_cooldown(
        &self,
        id: &str,
        cooldown_until: i64,
        err: Option<&str>,
    ) -> Result<()> {
        let now = Utc::now().timestamp();
        self.db
            .prepare("UPDATE accounts SET cooldown_until=?1, last_error=?2, updated_at=?3 WHERE id=?4")
            .bind(&[jv_i64(cooldown_until), jv_opt_str(err), jv_i64(now), jv_str(id)])?
            .run()
            .await?;
        Ok(())
    }

    pub async fn delete_account(&self, id: &str) -> Result<()> {
        self.db
            .prepare("DELETE FROM accounts WHERE id = ?1")
            .bind(&[jv_str(id)])?
            .run()
            .await?;
        Ok(())
    }

    // ---- OAuth Pending (stateless across Worker isolates) ----

    pub async fn save_oauth_pending(&self, p: &OAuthPending) -> Result<()> {
        let cutoff = Utc::now().timestamp() - 900;
        let _ = self
            .db
            .prepare("DELETE FROM oauth_pending WHERE created_at < ?1")
            .bind(&[jv_i64(cutoff)])?
            .run()
            .await;
        self.db
            .prepare(
                "INSERT OR REPLACE INTO oauth_pending (state, provider, code_verifier, redirect_uri, label, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            )
            .bind(&[
                jv_str(&p.state),
                jv_str(&p.provider),
                jv_str(&p.code_verifier),
                jv_str(&p.redirect_uri),
                jv_str(&p.label),
                jv_i64(p.created_at),
            ])?
            .run()
            .await?;
        Ok(())
    }

    pub async fn take_oauth_pending(&self, state: &str) -> Result<Option<OAuthPending>> {
        let row: Option<OAuthPending> = self
            .db
            .prepare("SELECT state, provider, code_verifier, redirect_uri, label, created_at FROM oauth_pending WHERE state = ?1")
            .bind(&[jv_str(state)])?
            .first(None)
            .await?;
        if row.is_some() {
            let _ = self
                .db
                .prepare("DELETE FROM oauth_pending WHERE state = ?1")
                .bind(&[jv_str(state)])?
                .run()
                .await;
        }
        Ok(row)
    }

    // ---- Fallback Routes ----

    pub async fn list_routes(&self) -> Result<Vec<FallbackRoute>> {
        let rows: Vec<RouteRow> = self
            .db
            .prepare("SELECT alias, targets_json, updated_at FROM routes ORDER BY alias ASC")
            .all()
            .await?
            .results()?;
        Ok(rows
            .into_iter()
            .map(|r| FallbackRoute {
                alias: r.alias,
                targets: serde_json::from_str(&r.targets_json).unwrap_or_default(),
                updated_at: r.updated_at,
            })
            .collect())
    }

    pub async fn get_route(&self, alias: &str) -> Result<Option<FallbackRoute>> {
        let row: Option<RouteRow> = self
            .db
            .prepare("SELECT alias, targets_json, updated_at FROM routes WHERE alias = ?1")
            .bind(&[jv_str(alias)])?
            .first(None)
            .await?;
        Ok(row.map(|r| FallbackRoute {
            alias: r.alias,
            targets: serde_json::from_str(&r.targets_json).unwrap_or_default(),
            updated_at: r.updated_at,
        }))
    }

    pub async fn upsert_route(&self, alias: &str, targets: &[String]) -> Result<FallbackRoute> {
        let now = Utc::now().timestamp();
        let tj = serde_json::to_string(targets).unwrap_or_else(|_| "[]".into());
        self.db
            .prepare(
                "INSERT INTO routes (alias, targets_json, updated_at) VALUES (?1, ?2, ?3)
                 ON CONFLICT(alias) DO UPDATE SET targets_json=excluded.targets_json, updated_at=excluded.updated_at",
            )
            .bind(&[jv_str(alias), jv_str(&tj), jv_i64(now)])?
            .run()
            .await?;
        Ok(FallbackRoute {
            alias: alias.to_string(),
            targets: targets.to_vec(),
            updated_at: now,
        })
    }

    pub async fn delete_route(&self, alias: &str) -> Result<()> {
        self.db
            .prepare("DELETE FROM routes WHERE alias = ?1")
            .bind(&[jv_str(alias)])?
            .run()
            .await?;
        Ok(())
    }

    // ---- Model Visibility, Synced Models, Custom Models ----

    pub async fn get_disabled_models(&self) -> Result<HashSet<String>> {
        let rows: Vec<IdOnly> = self
            .db
            .prepare("SELECT model_id FROM model_visibility WHERE enabled = 0")
            .all()
            .await?
            .results()?;
        Ok(rows.into_iter().map(|r| r.model_id).collect())
    }

    pub async fn is_model_enabled(&self, full_id: &str) -> bool {
        match self
            .db
            .prepare("SELECT enabled FROM model_visibility WHERE model_id = ?1")
            .bind(&[jv_str(full_id)])
        {
            Ok(stmt) => stmt
                .first::<EnabledOnly>(None)
                .await
                .ok()
                .flatten()
                .map(|r| r.enabled != 0)
                .unwrap_or(true),
            Err(_) => true,
        }
    }

    pub async fn set_models_enabled_bulk(&self, full_ids: &[String], enabled: bool) -> Result<()> {
        let now = Utc::now().timestamp();
        let flag = if enabled { 1 } else { 0 };
        let mut stmts = Vec::new();
        for id in full_ids {
            let t = id.trim();
            if t.is_empty() {
                continue;
            }
            stmts.push(
                self.db
                    .prepare(
                        "INSERT INTO model_visibility (model_id, enabled, updated_at) VALUES (?1, ?2, ?3)
                         ON CONFLICT(model_id) DO UPDATE SET enabled=excluded.enabled, updated_at=excluded.updated_at",
                    )
                    .bind(&[jv_str(t), jv_i64(flag), jv_i64(now)])?,
            );
        }
        if !stmts.is_empty() {
            self.db.batch(stmts).await?;
        }
        Ok(())
    }

    pub async fn list_custom_models(&self) -> Result<Vec<CustomModel>> {
        self.db
            .prepare("SELECT full_id, provider, model_id, name, created_at FROM custom_models ORDER BY provider ASC, model_id ASC")
            .all()
            .await?
            .results()
    }

    pub async fn upsert_custom_model(
        &self,
        provider: &str,
        model_id: &str,
        name: Option<&str>,
    ) -> Result<CustomModel> {
        let now = Utc::now().timestamp();
        let prov = provider.trim().to_string();
        let mid = model_id.trim().to_string();
        let full_id = format!("{prov}/{mid}");
        let display = name
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .unwrap_or_else(|| mid.clone());
        self.db
            .prepare(
                "INSERT INTO custom_models (full_id, provider, model_id, name, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(full_id) DO UPDATE SET name=excluded.name",
            )
            .bind(&[jv_str(&full_id), jv_str(&prov), jv_str(&mid), jv_str(&display), jv_i64(now)])?
            .run()
            .await?;
        Ok(CustomModel {
            full_id,
            provider: prov,
            model_id: mid,
            name: display,
            created_at: now,
        })
    }

    pub async fn delete_custom_model(&self, full_id: &str) -> Result<()> {
        self.db
            .batch(vec![
                self.db
                    .prepare("DELETE FROM custom_models WHERE full_id = ?1")
                    .bind(&[jv_str(full_id)])?,
                self.db
                    .prepare("DELETE FROM model_visibility WHERE model_id = ?1")
                    .bind(&[jv_str(full_id)])?,
            ])
            .await?;
        Ok(())
    }

    pub async fn list_synced_models(&self) -> Result<Vec<SyncedModel>> {
        self.db
            .prepare("SELECT full_id, provider, model_id, name, context_length, synced_at FROM synced_models ORDER BY provider ASC, model_id ASC")
            .all()
            .await?
            .results()
    }

    pub async fn replace_synced_models_for_provider(
        &self,
        provider: &str,
        models: &[(String, String, Option<u32>)],
    ) -> Result<usize> {
        let now = Utc::now().timestamp();
        let mut count = 0usize;
        let mut batch = vec![
            self.db
                .prepare("DELETE FROM synced_models WHERE provider = ?1")
                .bind(&[jv_str(provider)])?,
        ];
        for (mid, name, ctx) in models {
            let m = mid.trim();
            if m.is_empty() {
                continue;
            }
            let full_id = format!("{provider}/{m}");
            let display = if name.trim().is_empty() { m } else { name.trim() };
            batch.push(
                self.db
                    .prepare(
                        "INSERT OR REPLACE INTO synced_models (full_id, provider, model_id, name, context_length, synced_at)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    )
                    .bind(&[
                        jv_str(&full_id),
                        jv_str(provider),
                        jv_str(m),
                        jv_str(display),
                        jv_opt_i64(ctx.map(i64::from)),
                        jv_i64(now),
                    ])?,
            );
            count += 1;
            if batch.len() >= 100 {
                let to_run = std::mem::take(&mut batch);
                self.db.batch(to_run).await?;
            }
        }
        if !batch.is_empty() {
            self.db.batch(batch).await?;
        }
        Ok(count)
    }

    /// Replaces every synced model of [provider] with [models] given as (full id, model id, name, context length):
    /// for custom servers, whose full ids carry the server name.
    pub async fn replace_synced_models_full(
        &self,
        provider: &str,
        models: &[(String, String, String, Option<u32>)],
    ) -> Result<usize> {
        let now = Utc::now().timestamp();
        let mut count = 0usize;
        let mut batch = vec![
            self.db
                .prepare("DELETE FROM synced_models WHERE provider = ?1")
                .bind(&[jv_str(provider)])?,
        ];
        for (full_id, mid, name, ctx) in models {
            if mid.trim().is_empty() {
                continue;
            }
            batch.push(
                self.db
                    .prepare(
                        "INSERT OR REPLACE INTO synced_models (full_id, provider, model_id, name, context_length, synced_at)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    )
                    .bind(&[
                        jv_str(full_id),
                        jv_str(provider),
                        jv_str(mid.trim()),
                        jv_str(name),
                        jv_opt_i64(ctx.map(i64::from)),
                        jv_i64(now),
                    ])?,
            );
            count += 1;
            if batch.len() >= 100 {
                let to_run = std::mem::take(&mut batch);
                self.db.batch(to_run).await?;
            }
        }
        if !batch.is_empty() {
            self.db.batch(batch).await?;
        }
        Ok(count)
    }

    /// Whether a custom server lists this model (a synced model with this full id exists).
    pub async fn synced_model_exists(&self, full_id: &str) -> bool {
        match self.db.prepare("SELECT 1 AS enabled FROM synced_models WHERE full_id = ?1").bind(&[jv_str(full_id)]) {
            Ok(stmt) => stmt.first::<EnabledOnly>(None).await.ok().flatten().is_some(),
            Err(_) => false,
        }
    }

    // ---- Logs & Stats ----

    pub async fn insert_log(&self, log: &RequestLog) -> Result<()> {
        let _ = self
            .db
            .prepare(
                "INSERT INTO request_logs (
                    id, ts, endpoint, client_format, requested_model, provider, resolved_model,
                    account_id, account_label, proxy_used, status, stream, latency_ms, ttft_ms,
                    input_tokens, output_tokens, error, request_body, response_body
                 ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19)",
            )
            .bind(&[
                jv_str(&log.id),
                jv_i64(log.ts),
                jv_str(&log.endpoint),
                jv_str(&log.client_format),
                jv_str(&log.requested_model),
                jv_str(&log.provider),
                jv_str(&log.resolved_model),
                jv_opt_str(log.account_id.as_deref()),
                jv_opt_str(log.account_label.as_deref()),
                jv_opt_str(log.proxy_used.as_deref()),
                jv_i64(log.status as i64),
                jv_i64(if log.stream { 1 } else { 0 }),
                jv_i64(log.latency_ms),
                jv_opt_i64(log.ttft_ms),
                jv_i64(log.input_tokens),
                jv_i64(log.output_tokens),
                jv_opt_str(log.error.as_deref()),
                jv_opt_str(log.request_body.as_deref()),
                jv_opt_str(log.response_body.as_deref()),
            ])?
            .run()
            .await;
        Ok(())
    }

    pub async fn list_logs(&self, limit: usize, provider: Option<&str>) -> Result<Vec<RequestLog>> {
        let lim = limit.clamp(1, 200) as i64;
        let rows: Vec<RequestLogRow> = if let Some(p) = provider {
            self.db
                .prepare(
                    "SELECT id, ts, endpoint, client_format, requested_model, provider, resolved_model,
                            account_id, account_label, proxy_used, status, stream, latency_ms, ttft_ms,
                            input_tokens, output_tokens, error, NULL as request_body, NULL as response_body
                     FROM request_logs WHERE provider = ?1 ORDER BY ts DESC LIMIT ?2",
                )
                .bind(&[jv_str(p), jv_i64(lim)])?
                .all()
                .await?
                .results()?
        } else {
            self.db
                .prepare(
                    "SELECT id, ts, endpoint, client_format, requested_model, provider, resolved_model,
                            account_id, account_label, proxy_used, status, stream, latency_ms, ttft_ms,
                            input_tokens, output_tokens, error, NULL as request_body, NULL as response_body
                     FROM request_logs ORDER BY ts DESC LIMIT ?1",
                )
                .bind(&[jv_i64(lim)])?
                .all()
                .await?
                .results()?
        };
        Ok(rows.into_iter().map(RequestLog::from).collect())
    }

    pub async fn get_log(&self, id: &str) -> Result<Option<RequestLog>> {
        let row: Option<RequestLogRow> = self
            .db
            .prepare(
                "SELECT id, ts, endpoint, client_format, requested_model, provider, resolved_model,
                        account_id, account_label, proxy_used, status, stream, latency_ms, ttft_ms,
                        input_tokens, output_tokens, error, request_body, response_body
                 FROM request_logs WHERE id = ?1",
            )
            .bind(&[jv_str(id)])?
            .first(None)
            .await?;
        Ok(row.map(RequestLog::from))
    }

    pub async fn clear_logs(&self) -> Result<()> {
        self.db.prepare("DELETE FROM request_logs").run().await?;
        Ok(())
    }

    pub async fn stats(&self) -> Result<StatsSummary> {
        let agg: AggRow = self
            .db
            .prepare(
                "SELECT COUNT(*) as total,
                        COALESCE(SUM(CASE WHEN status >= 200 AND status < 300 THEN 1 ELSE 0 END), 0) as ok,
                        COALESCE(SUM(CASE WHEN status < 200 OR status >= 300 THEN 1 ELSE 0 END), 0) as err,
                        COALESCE(SUM(input_tokens), 0) as inp,
                        COALESCE(SUM(output_tokens), 0) as outp,
                        COALESCE(CAST(AVG(latency_ms) AS INTEGER), 0) as avg_lat
                 FROM request_logs",
            )
            .first(None)
            .await?
            .unwrap_or(AggRow {
                total: 0,
                ok: 0,
                err: 0,
                inp: 0,
                outp: 0,
                avg_lat: 0,
            });

        let by_provider: Vec<ProviderStat> = self
            .db
            .prepare(
                "SELECT provider, COUNT(*) as requests,
                        COALESCE(SUM(CASE WHEN status < 200 OR status >= 300 THEN 1 ELSE 0 END), 0) as errors,
                        COALESCE(SUM(input_tokens), 0) as input_tokens,
                        COALESCE(SUM(output_tokens), 0) as output_tokens,
                        COALESCE(CAST(AVG(latency_ms) AS INTEGER), 0) as avg_latency_ms
                 FROM request_logs GROUP BY provider ORDER BY COUNT(*) DESC",
            )
            .all()
            .await?
            .results()?;

        Ok(StatsSummary {
            total_requests: agg.total,
            success_requests: agg.ok,
            error_requests: agg.err,
            total_input_tokens: agg.inp,
            total_output_tokens: agg.outp,
            avg_latency_ms: agg.avg_lat,
            by_provider,
        })
    }
}
