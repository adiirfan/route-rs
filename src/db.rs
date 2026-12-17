//! Bundled SQLite persistence for accounts, routes/combos, request logs, and settings.

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::{Mutex, RwLock};

use anyhow::{Context, Result};
use chrono::Utc;
use rand::RngCore;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Account {
    pub id: String,
    pub provider: String, // claude | codex | antigravity | command-code | opencode-go | openrouter | openai-compatible | anthropic-compatible
    pub label: String,
    pub auth_type: String, // oauth | apikey | none
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub expires_at: Option<i64>, // unix seconds
    pub base_url: Option<String>,
    pub proxy_url: Option<String>,
    pub email: Option<String>,
    pub extra_json: String, // provider-specific metadata (projectId, workspaceId, cliUserID, etc.)
    pub priority: i32,
    pub enabled: bool,
    pub cooldown_until: i64,
    pub last_error: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CloudflareStoredConfig {
    pub mode: String, // "off" | "quick" | "named"
    pub token: Option<String>,
    pub transport: String, // "auto" | "quic" | "h2"
}

impl Default for CloudflareStoredConfig {
    fn default() -> Self {
        Self {
            mode: "off".into(),
            token: None,
            transport: "auto".into(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TailscaleStoredConfig {
    pub enabled: bool,
    pub hostname: String,
    pub port: u16,
    pub auth_key: Option<String>,
    pub control_url: String,
}

impl Default for TailscaleStoredConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            hostname: "route-rs".into(),
            port: 20128,
            auth_key: None,
            control_url: "https://controlplane.tailscale.com".into(),
        }
    }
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
    pub extra: serde_json::Value,
    pub priority: i32,
    pub enabled: bool,
    pub cooldown_until: i64,
    pub last_error: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

impl Account {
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
        let extra = serde_json::from_str(&self.extra_json).unwrap_or(serde_json::json!({}));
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
            extra,
            priority: self.priority,
            enabled: self.enabled,
            cooldown_until: self.cooldown_until,
            last_error: self.last_error.clone(),
            created_at: self.created_at,
            updated_at: self.updated_at,
        }
    }

    pub fn extra_value(&self) -> serde_json::Value {
        serde_json::from_str(&self.extra_json).unwrap_or(serde_json::json!({}))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FallbackRoute {
    pub alias: String,       // e.g. "smart", "fast", "claude-sonnet-4-6"
    pub targets: Vec<String>, // ordered list of "provider/model", e.g. ["claude/claude-sonnet-4-6", "antigravity/claude-sonnet-4-6", "strata/qwen2.5-coder"]
    pub updated_at: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GatewayKey {
    pub id: String,
    pub name: String,
    pub key_value: String,
    pub enabled: bool,
    pub created_at: i64,
    pub last_used_at: Option<i64>,
    pub request_count: i64,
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

#[derive(Clone, Debug, Serialize)]
pub struct ProviderStat {
    pub provider: String,
    pub requests: i64,
    pub errors: i64,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub avg_latency_ms: i64,
}

struct ReadCache {
    dirty: bool,
    require_api_key: bool,
    opencode_free_enabled: bool,
    gateway_keys: Vec<GatewayKey>,
    routes: HashMap<String, FallbackRoute>,
    disabled_models: HashSet<String>,
    accounts_by_provider: HashMap<String, Vec<Account>>,
    synced_model_ids: HashSet<String>,
}

impl ReadCache {
    fn new_dirty() -> Self {
        Self {
            dirty: true,
            require_api_key: true,
            opencode_free_enabled: true,
            gateway_keys: Vec::new(),
            routes: HashMap::new(),
            disabled_models: HashSet::new(),
            accounts_by_provider: HashMap::new(),
            synced_model_ids: HashSet::new(),
        }
    }
}

pub struct Db {
    conn: Mutex<Connection>,
    max_log_rows: usize,
    cache: RwLock<ReadCache>,
}

impl Db {
    #[allow(dead_code)]
    pub fn open(path: &Path) -> Result<Self> {
        Self::open_with_options(path, false, 5000)
    }

    pub fn open_with_options(path: &Path, low_ram: bool, max_log_rows: usize) -> Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).with_context(|| format!("create dir {parent:?}"))?;
        }
        let conn = Connection::open(path).with_context(|| format!("open sqlite {path:?}"))?;
        if low_ram {
            conn.pragma_update(None, "journal_mode", "TRUNCATE")?;
            conn.pragma_update(None, "synchronous", "NORMAL")?;
            conn.pragma_update(None, "cache_size", -1024)?;
            conn.pragma_update(None, "temp_store", "MEMORY")?;
            conn.pragma_update(None, "mmap_size", 0)?;
        } else {
            conn.pragma_update(None, "journal_mode", "WAL")?;
            conn.pragma_update(None, "synchronous", "NORMAL")?;
        }
        conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS accounts (
                id TEXT PRIMARY KEY,
                provider TEXT NOT NULL,
                label TEXT NOT NULL,
                auth_type TEXT NOT NULL,
                access_token TEXT NOT NULL,
                refresh_token TEXT,
                expires_at INTEGER,
                base_url TEXT,
                proxy_url TEXT,
                email TEXT,
                extra_json TEXT NOT NULL DEFAULT '{}',
                priority INTEGER NOT NULL DEFAULT 100,
                enabled INTEGER NOT NULL DEFAULT 1,
                cooldown_until INTEGER NOT NULL DEFAULT 0,
                last_error TEXT,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS routes (
                alias TEXT PRIMARY KEY,
                targets_json TEXT NOT NULL,
                updated_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS request_logs (
                id TEXT PRIMARY KEY,
                ts INTEGER NOT NULL,
                endpoint TEXT NOT NULL,
                client_format TEXT NOT NULL,
                requested_model TEXT NOT NULL,
                provider TEXT NOT NULL,
                resolved_model TEXT NOT NULL,
                account_id TEXT,
                account_label TEXT,
                proxy_used TEXT,
                status INTEGER NOT NULL,
                stream INTEGER NOT NULL DEFAULT 0,
                latency_ms INTEGER NOT NULL DEFAULT 0,
                ttft_ms INTEGER,
                input_tokens INTEGER NOT NULL DEFAULT 0,
                output_tokens INTEGER NOT NULL DEFAULT 0,
                error TEXT,
                request_body TEXT,
                response_body TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_logs_ts ON request_logs(ts DESC);
            CREATE INDEX IF NOT EXISTS idx_logs_provider ON request_logs(provider);

            CREATE TABLE IF NOT EXISTS kv_settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS gateway_keys (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                key_value TEXT NOT NULL UNIQUE,
                enabled INTEGER NOT NULL DEFAULT 1,
                created_at INTEGER NOT NULL,
                last_used_at INTEGER,
                request_count INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS model_visibility (
                model_id TEXT PRIMARY KEY,
                enabled INTEGER NOT NULL DEFAULT 1,
                updated_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS custom_models (
                full_id TEXT PRIMARY KEY,
                provider TEXT NOT NULL,
                model_id TEXT NOT NULL,
                name TEXT NOT NULL,
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS synced_models (
                full_id TEXT PRIMARY KEY,
                provider TEXT NOT NULL,
                model_id TEXT NOT NULL,
                name TEXT NOT NULL,
                context_length INTEGER,
                synced_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_synced_models_provider ON synced_models(provider);

            CREATE TABLE IF NOT EXISTS admin_sessions (
                token TEXT PRIMARY KEY,
                created_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL
            );
            "#,
        )?;
        // The built-in llama.cpp provider ("local-llm") became a custom OpenAI-compatible server: its accounts move
        // over (each named by its label), and its old model list and settings go, so nothing points at them.
        conn.execute_batch(
            r#"
            UPDATE accounts SET provider = 'openai-compatible' WHERE provider = 'local-llm';
            DELETE FROM synced_models WHERE provider = 'local-llm';
            DELETE FROM model_visibility WHERE model_id LIKE 'local-llm/%';
            DELETE FROM kv_settings WHERE key = 'local_llm_config';
            "#,
        )?;
        Ok(Self {
            conn: Mutex::new(conn),
            max_log_rows,
            cache: RwLock::new(ReadCache::new_dirty()),
        })
    }

    fn invalidate_cache(&self) {
        self.cache.write().unwrap().dirty = true;
    }

    fn ensure_cache(&self) -> Result<()> {
        if !self.cache.read().unwrap().dirty {
            return Ok(());
        }
        let mut cache = self.cache.write().unwrap();
        if !cache.dirty {
            return Ok(());
        }
        let conn = self.conn.lock().unwrap();

        let query_bool_setting = |key: &str| -> bool {
            conn.query_row(
                "SELECT value FROM kv_settings WHERE key = ?1",
                params![key],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .ok()
            .flatten()
            .map(|v| v != "false" && v != "0")
            .unwrap_or(true)
        };
        cache.require_api_key = query_bool_setting("require_api_key");
        cache.opencode_free_enabled = query_bool_setting("opencode_free_enabled");

        cache.gateway_keys.clear();
        {
            let mut stmt = conn.prepare(
                "SELECT id, name, key_value, enabled, created_at, last_used_at, request_count
                 FROM gateway_keys WHERE enabled = 1",
            )?;
            let rows = stmt.query_map([], row_to_gateway_key)?;
            for r in rows {
                cache.gateway_keys.push(r?);
            }
        }

        cache.routes.clear();
        {
            let mut stmt = conn.prepare("SELECT alias, targets_json, updated_at FROM routes")?;
            let rows = stmt.query_map([], |row| {
                let alias: String = row.get(0)?;
                let tj: String = row.get(1)?;
                let updated_at: i64 = row.get(2)?;
                let targets: Vec<String> = serde_json::from_str(&tj).unwrap_or_default();
                Ok(FallbackRoute {
                    alias,
                    targets,
                    updated_at,
                })
            })?;
            for r in rows {
                let route = r?;
                cache.routes.insert(route.alias.clone(), route);
            }
        }

        cache.disabled_models.clear();
        {
            let mut stmt = conn.prepare("SELECT model_id FROM model_visibility WHERE enabled = 0")?;
            let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
            for r in rows {
                cache.disabled_models.insert(r?);
            }
        }

        cache.accounts_by_provider.clear();
        {
            let mut stmt = conn.prepare(
                "SELECT id, provider, label, auth_type, access_token, refresh_token, expires_at,
                        base_url, proxy_url, email, extra_json, priority, enabled, cooldown_until,
                        last_error, created_at, updated_at
                 FROM accounts
                 WHERE enabled = 1
                 ORDER BY priority ASC, created_at ASC",
            )?;
            let rows = stmt.query_map([], row_to_account)?;
            for r in rows {
                let acct = r?;
                cache
                    .accounts_by_provider
                    .entry(acct.provider.clone())
                    .or_default()
                    .push(acct);
            }
        }

        cache.synced_model_ids.clear();
        {
            let mut stmt = conn.prepare("SELECT full_id FROM synced_models")?;
            let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
            for r in rows {
                cache.synced_model_ids.insert(r?);
            }
        }

        cache.dirty = false;
        Ok(())
    }

    pub fn list_accounts(&self) -> Result<Vec<Account>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, provider, label, auth_type, access_token, refresh_token, expires_at,
                    base_url, proxy_url, email, extra_json, priority, enabled, cooldown_until,
                    last_error, created_at, updated_at
             FROM accounts
             ORDER BY provider ASC, priority ASC, created_at ASC",
        )?;
        let rows = stmt.query_map([], row_to_account)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn list_provider_accounts(&self, provider: &str) -> Result<Vec<Account>> {
        self.ensure_cache()?;
        let cache = self.cache.read().unwrap();
        Ok(cache
            .accounts_by_provider
            .get(provider)
            .cloned()
            .unwrap_or_default())
    }

    pub fn get_account(&self, id: &str) -> Result<Option<Account>> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT id, provider, label, auth_type, access_token, refresh_token, expires_at,
                    base_url, proxy_url, email, extra_json, priority, enabled, cooldown_until,
                    last_error, created_at, updated_at
             FROM accounts WHERE id = ?1",
            params![id],
            row_to_account,
        )
        .optional()
        .map_err(Into::into)
    }

    pub fn upsert_account(&self, mut acct: Account) -> Result<Account> {
        let now = Utc::now().timestamp();
        if acct.id.is_empty() {
            acct.id = Uuid::new_v4().to_string();
        }
        if acct.created_at == 0 {
            acct.created_at = now;
        }
        acct.updated_at = now;
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO accounts (
                id, provider, label, auth_type, access_token, refresh_token, expires_at,
                base_url, proxy_url, email, extra_json, priority, enabled, cooldown_until,
                last_error, created_at, updated_at
             ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17)
             ON CONFLICT(id) DO UPDATE SET
                provider=excluded.provider,
                label=excluded.label,
                auth_type=excluded.auth_type,
                access_token=excluded.access_token,
                refresh_token=excluded.refresh_token,
                expires_at=excluded.expires_at,
                base_url=excluded.base_url,
                proxy_url=excluded.proxy_url,
                email=excluded.email,
                extra_json=excluded.extra_json,
                priority=excluded.priority,
                enabled=excluded.enabled,
                cooldown_until=excluded.cooldown_until,
                last_error=excluded.last_error,
                updated_at=excluded.updated_at",
            params![
                acct.id,
                acct.provider,
                acct.label,
                acct.auth_type,
                acct.access_token,
                acct.refresh_token,
                acct.expires_at,
                acct.base_url,
                acct.proxy_url,
                acct.email,
                acct.extra_json,
                acct.priority,
                if acct.enabled { 1 } else { 0 },
                acct.cooldown_until,
                acct.last_error,
                acct.created_at,
                acct.updated_at
            ],
        )?;
        drop(conn);
        self.invalidate_cache();
        Ok(acct)
    }

    pub fn update_account_tokens(
        &self,
        id: &str,
        access_token: &str,
        refresh_token: Option<&str>,
        expires_at: Option<i64>,
    ) -> Result<()> {
        let now = Utc::now().timestamp();
        {
            let conn = self.conn.lock().unwrap();
            if let Some(rt) = refresh_token {
                conn.execute(
                    "UPDATE accounts SET access_token=?1, refresh_token=?2, expires_at=?3, last_error=NULL, updated_at=?4 WHERE id=?5",
                    params![access_token, rt, expires_at, now, id],
                )?;
            } else {
                conn.execute(
                    "UPDATE accounts SET access_token=?1, expires_at=?2, last_error=NULL, updated_at=?3 WHERE id=?4",
                    params![access_token, expires_at, now, id],
                )?;
            }
        }
        self.invalidate_cache();
        Ok(())
    }

    pub fn set_account_cooldown(&self, id: &str, cooldown_until: i64, err: Option<&str>) -> Result<()> {
        let now = Utc::now().timestamp();
        {
            let conn = self.conn.lock().unwrap();
            conn.execute(
                "UPDATE accounts SET cooldown_until=?1, last_error=?2, updated_at=?3 WHERE id=?4",
                params![cooldown_until, err, now, id],
            )?;
        }
        self.invalidate_cache();
        Ok(())
    }

    pub fn delete_account(&self, id: &str) -> Result<bool> {
        let n = {
            let conn = self.conn.lock().unwrap();
            conn.execute("DELETE FROM accounts WHERE id = ?1", params![id])?
        };
        if n > 0 {
            self.invalidate_cache();
        }
        Ok(n > 0)
    }

    pub fn list_routes(&self) -> Result<Vec<FallbackRoute>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare("SELECT alias, targets_json, updated_at FROM routes ORDER BY alias ASC")?;
        let rows = stmt.query_map([], |row| {
            let alias: String = row.get(0)?;
            let tj: String = row.get(1)?;
            let updated_at: i64 = row.get(2)?;
            let targets: Vec<String> = serde_json::from_str(&tj).unwrap_or_default();
            Ok(FallbackRoute {
                alias,
                targets,
                updated_at,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn get_route(&self, alias: &str) -> Result<Option<FallbackRoute>> {
        self.ensure_cache()?;
        Ok(self.cache.read().unwrap().routes.get(alias).cloned())
    }

    pub fn upsert_route(&self, alias: &str, targets: &[String]) -> Result<FallbackRoute> {
        let now = Utc::now().timestamp();
        let tj = serde_json::to_string(targets)?;
        {
            let conn = self.conn.lock().unwrap();
            conn.execute(
                "INSERT INTO routes (alias, targets_json, updated_at) VALUES (?1, ?2, ?3)
                 ON CONFLICT(alias) DO UPDATE SET targets_json=excluded.targets_json, updated_at=excluded.updated_at",
                params![alias, tj, now],
            )?;
        }
        self.invalidate_cache();
        Ok(FallbackRoute {
            alias: alias.to_string(),
            targets: targets.to_vec(),
            updated_at: now,
        })
    }

    pub fn delete_route(&self, alias: &str) -> Result<bool> {
        let n = {
            let conn = self.conn.lock().unwrap();
            conn.execute("DELETE FROM routes WHERE alias = ?1", params![alias])?
        };
        if n > 0 {
            self.invalidate_cache();
        }
        Ok(n > 0)
    }

    fn bind_and_insert_log(stmt: &mut rusqlite::Statement<'_>, log: &RequestLog) -> rusqlite::Result<()> {
        stmt.execute(params![
            log.id,
            log.ts,
            log.endpoint,
            log.client_format,
            log.requested_model,
            log.provider,
            log.resolved_model,
            log.account_id,
            log.account_label,
            log.proxy_used,
            log.status,
            if log.stream { 1 } else { 0 },
            log.latency_ms,
            log.ttft_ms,
            log.input_tokens,
            log.output_tokens,
            log.error,
            log.request_body,
            log.response_body
        ])?;
        Ok(())
    }

    fn trim_logs_conn(conn: &Connection, max_log_rows: usize) {
        if max_log_rows > 0 {
            let _ = conn.execute(
                "DELETE FROM request_logs WHERE rowid NOT IN (
                    SELECT rowid FROM request_logs ORDER BY ts DESC LIMIT ?1
                 )",
                params![max_log_rows as i64],
            );
        }
    }

    #[allow(dead_code)]
    pub fn insert_log(&self, log: &RequestLog) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare_cached(
            "INSERT INTO request_logs (
                id, ts, endpoint, client_format, requested_model, provider, resolved_model,
                account_id, account_label, proxy_used, status, stream, latency_ms, ttft_ms,
                input_tokens, output_tokens, error, request_body, response_body
             ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19)",
        )?;
        Self::bind_and_insert_log(&mut stmt, log)?;
        drop(stmt);
        Self::trim_logs_conn(&conn, self.max_log_rows);
        Ok(())
    }

    pub fn flush_write_batch(&self, logs: &[RequestLog], key_hits: &[(String, i64, i64)]) -> Result<()> {
        if logs.is_empty() && key_hits.is_empty() {
            return Ok(());
        }
        let conn = self.conn.lock().unwrap();
        let tx = conn.unchecked_transaction()?;
        if !key_hits.is_empty() {
            let mut stmt = tx.prepare_cached(
                "UPDATE gateway_keys
                 SET last_used_at = MAX(COALESCE(last_used_at, 0), ?1),
                     request_count = request_count + ?2
                 WHERE id = ?3",
            )?;
            for (id, last_ts, delta) in key_hits {
                stmt.execute(params![last_ts, delta, id])?;
            }
        }
        if !logs.is_empty() {
            let mut stmt = tx.prepare_cached(
                "INSERT INTO request_logs (
                    id, ts, endpoint, client_format, requested_model, provider, resolved_model,
                    account_id, account_label, proxy_used, status, stream, latency_ms, ttft_ms,
                    input_tokens, output_tokens, error, request_body, response_body
                 ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19)",
            )?;
            for log in logs {
                Self::bind_and_insert_log(&mut stmt, log)?;
            }
            drop(stmt);
            Self::trim_logs_conn(&tx, self.max_log_rows);
        }
        tx.commit()?;
        Ok(())
    }

    pub fn list_logs(
        &self,
        limit: usize,
        provider: Option<&str>,
        include_bodies: bool,
    ) -> Result<Vec<RequestLog>> {
        let conn = self.conn.lock().unwrap();
        let lim = limit.clamp(1, 500) as i64;
        let sql = if provider.is_some() {
            "SELECT id, ts, endpoint, client_format, requested_model, provider, resolved_model,
                    account_id, account_label, proxy_used, status, stream, latency_ms, ttft_ms,
                    input_tokens, output_tokens, error, request_body, response_body
             FROM request_logs WHERE provider = ?1 ORDER BY ts DESC LIMIT ?2"
        } else {
            "SELECT id, ts, endpoint, client_format, requested_model, provider, resolved_model,
                    account_id, account_label, proxy_used, status, stream, latency_ms, ttft_ms,
                    input_tokens, output_tokens, error, request_body, response_body
             FROM request_logs ORDER BY ts DESC LIMIT ?1"
        };
        let mut stmt = conn.prepare(sql)?;
        let map_row = |row: &rusqlite::Row<'_>| -> rusqlite::Result<RequestLog> {
            Ok(RequestLog {
                id: row.get(0)?,
                ts: row.get(1)?,
                endpoint: row.get(2)?,
                client_format: row.get(3)?,
                requested_model: row.get(4)?,
                provider: row.get(5)?,
                resolved_model: row.get(6)?,
                account_id: row.get(7)?,
                account_label: row.get(8)?,
                proxy_used: row.get(9)?,
                status: row.get(10)?,
                stream: row.get::<_, i32>(11)? != 0,
                latency_ms: row.get(12)?,
                ttft_ms: row.get(13)?,
                input_tokens: row.get(14)?,
                output_tokens: row.get(15)?,
                error: row.get(16)?,
                request_body: if include_bodies { row.get(17)? } else { None },
                response_body: if include_bodies { row.get(18)? } else { None },
            })
        };
        let mut out = Vec::new();
        if let Some(p) = provider {
            for r in stmt.query_map(params![p, lim], map_row)? {
                out.push(r?);
            }
        } else {
            for r in stmt.query_map(params![lim], map_row)? {
                out.push(r?);
            }
        }
        Ok(out)
    }

    pub fn get_log(&self, id: &str) -> Result<Option<RequestLog>> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT id, ts, endpoint, client_format, requested_model, provider, resolved_model,
                    account_id, account_label, proxy_used, status, stream, latency_ms, ttft_ms,
                    input_tokens, output_tokens, error, request_body, response_body
             FROM request_logs WHERE id = ?1",
            params![id],
            |row| {
                Ok(RequestLog {
                    id: row.get(0)?,
                    ts: row.get(1)?,
                    endpoint: row.get(2)?,
                    client_format: row.get(3)?,
                    requested_model: row.get(4)?,
                    provider: row.get(5)?,
                    resolved_model: row.get(6)?,
                    account_id: row.get(7)?,
                    account_label: row.get(8)?,
                    proxy_used: row.get(9)?,
                    status: row.get(10)?,
                    stream: row.get::<_, i32>(11)? != 0,
                    latency_ms: row.get(12)?,
                    ttft_ms: row.get(13)?,
                    input_tokens: row.get(14)?,
                    output_tokens: row.get(15)?,
                    error: row.get(16)?,
                    request_body: row.get(17)?,
                    response_body: row.get(18)?,
                })
            },
        )
        .optional()
        .map_err(Into::into)
    }

    pub fn clear_logs(&self) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM request_logs", [])?;
        Ok(())
    }

    pub fn stats(&self) -> Result<StatsSummary> {
        let conn = self.conn.lock().unwrap();
        let (total, ok, err, inp, outp, avg_lat): (i64, i64, i64, i64, i64, i64) = conn.query_row(
            "SELECT COUNT(*),
                    COALESCE(SUM(CASE WHEN status >= 200 AND status < 300 THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN status < 200 OR status >= 300 THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(input_tokens), 0),
                    COALESCE(SUM(output_tokens), 0),
                    COALESCE(CAST(AVG(latency_ms) AS INTEGER), 0)
             FROM request_logs",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
        )?;

        let mut stmt = conn.prepare(
            "SELECT provider, COUNT(*),
                    COALESCE(SUM(CASE WHEN status < 200 OR status >= 300 THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(input_tokens), 0),
                    COALESCE(SUM(output_tokens), 0),
                    COALESCE(CAST(AVG(latency_ms) AS INTEGER), 0)
             FROM request_logs
             GROUP BY provider
             ORDER BY COUNT(*) DESC",
        )?;
        let mut by_provider = Vec::new();
        for r in stmt.query_map([], |row| {
            Ok(ProviderStat {
                provider: row.get(0)?,
                requests: row.get(1)?,
                errors: row.get(2)?,
                input_tokens: row.get(3)?,
                output_tokens: row.get(4)?,
                avg_latency_ms: row.get(5)?,
            })
        })? {
            by_provider.push(r?);
        }

        Ok(StatsSummary {
            total_requests: total,
            success_requests: ok,
            error_requests: err,
            total_input_tokens: inp,
            total_output_tokens: outp,
            avg_latency_ms: avg_lat,
            by_provider,
        })
    }

    pub fn get_setting(&self, key: &str) -> Result<Option<String>> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT value FROM kv_settings WHERE key = ?1",
            params![key],
            |r| r.get(0),
        )
        .optional()
        .map_err(Into::into)
    }

    pub fn set_setting(&self, key: &str, value: &str) -> Result<()> {
        {
            let conn = self.conn.lock().unwrap();
            conn.execute(
                "INSERT INTO kv_settings (key, value) VALUES (?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                params![key, value],
            )?;
        }
        self.invalidate_cache();
        Ok(())
    }

    pub fn get_opencode_free_enabled(&self) -> bool {
        if self.ensure_cache().is_err() {
            return true;
        }
        self.cache.read().unwrap().opencode_free_enabled
    }

    pub fn set_opencode_free_enabled(&self, enabled: bool) -> Result<()> {
        self.set_setting("opencode_free_enabled", if enabled { "true" } else { "false" })
    }

    pub fn get_require_api_key(&self) -> bool {
        if self.ensure_cache().is_err() {
            return true;
        }
        self.cache.read().unwrap().require_api_key
    }

    pub fn set_require_api_key(&self, enabled: bool) -> Result<()> {
        self.set_setting("require_api_key", if enabled { "true" } else { "false" })
    }

    pub fn get_cf_config(&self) -> Option<CloudflareStoredConfig> {
        let raw = self.get_setting("tunnel_cloudflare").ok().flatten()?;
        serde_json::from_str(&raw).ok()
    }

    pub fn set_cf_config(&self, cfg: &CloudflareStoredConfig) -> Result<()> {
        let raw = serde_json::to_string(cfg)?;
        self.set_setting("tunnel_cloudflare", &raw)
    }

    pub fn get_ts_config(&self) -> Option<TailscaleStoredConfig> {
        let raw = self.get_setting("tunnel_tailscale").ok().flatten()?;
        serde_json::from_str(&raw).ok()
    }

    pub fn set_ts_config(&self, cfg: &TailscaleStoredConfig) -> Result<()> {
        let raw = serde_json::to_string(cfg)?;
        self.set_setting("tunnel_tailscale", &raw)
    }

    pub fn generate_gateway_key_value() -> String {
        let mut buf = [0u8; 20];
        rand::rngs::OsRng.fill_bytes(&mut buf);
        let mut hex = String::with_capacity(6 + buf.len() * 2);
        hex.push_str("rr-sk-");
        for b in buf {
            use std::fmt::Write;
            let _ = write!(&mut hex, "{b:02x}");
        }
        hex
    }

    pub fn list_gateway_keys(&self) -> Result<Vec<GatewayKey>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, name, key_value, enabled, created_at, last_used_at, request_count
             FROM gateway_keys
             ORDER BY created_at ASC",
        )?;
        let rows = stmt.query_map([], row_to_gateway_key)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn ensure_default_gateway_key(&self) -> Result<GatewayKey> {
        let existing = self.list_gateway_keys()?;
        if let Some(first_active) = existing.iter().find(|k| k.enabled) {
            return Ok(first_active.clone());
        }
        if let Some(first) = existing.into_iter().next() {
            return Ok(first);
        }
        self.create_gateway_key("Default Key", None)
    }

    pub fn create_gateway_key(
        &self,
        name: &str,
        custom_key: Option<&str>,
    ) -> Result<GatewayKey> {
        let now = Utc::now().timestamp();
        let clean_name = name.trim();
        let final_name = if clean_name.is_empty() {
            "Gateway Key".to_string()
        } else {
            clean_name.to_string()
        };
        let key_value = custom_key
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .unwrap_or_else(Self::generate_gateway_key_value);
        let key = GatewayKey {
            id: Uuid::new_v4().to_string(),
            name: final_name,
            key_value,
            enabled: true,
            created_at: now,
            last_used_at: None,
            request_count: 0,
        };
        {
            let conn = self.conn.lock().unwrap();
            conn.execute(
                "INSERT INTO gateway_keys (id, name, key_value, enabled, created_at, last_used_at, request_count)
                 VALUES (?1, ?2, ?3, 1, ?4, NULL, 0)",
                params![key.id, key.name, key.key_value, key.created_at],
            )?;
        }
        self.invalidate_cache();
        Ok(key)
    }

    pub fn set_gateway_key_enabled(&self, id: &str, enabled: bool) -> Result<bool> {
        let n = {
            let conn = self.conn.lock().unwrap();
            conn.execute(
                "UPDATE gateway_keys SET enabled = ?1 WHERE id = ?2",
                params![if enabled { 1 } else { 0 }, id],
            )?
        };
        if n > 0 {
            self.invalidate_cache();
        }
        Ok(n > 0)
    }

    pub fn delete_gateway_key(&self, id: &str) -> Result<bool> {
        let n = {
            let conn = self.conn.lock().unwrap();
            conn.execute("DELETE FROM gateway_keys WHERE id = ?1", params![id])?
        };
        if n > 0 {
            self.invalidate_cache();
        }
        Ok(n > 0)
    }

    /// Lock-free (cached) constant-time check against enabled gateway keys, returning the key ID.
    pub fn check_gateway_key_id(&self, candidate: &str) -> Option<String> {
        if candidate.is_empty() || self.ensure_cache().is_err() {
            return None;
        }
        let cache = self.cache.read().unwrap();
        let mut matched: Option<String> = None;
        for k in &cache.gateway_keys {
            if constant_time_eq(k.key_value.as_bytes(), candidate.as_bytes()) {
                matched = Some(k.id.clone());
            }
        }
        matched
    }

    /// Constant-time check against enabled gateway keys; bumps `last_used_at` and `request_count`.
    #[allow(dead_code)]
    pub fn verify_gateway_key(&self, candidate: &str) -> Result<Option<GatewayKey>> {
        if candidate.is_empty() {
            return Ok(None);
        }
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, name, key_value, enabled, created_at, last_used_at, request_count
             FROM gateway_keys
             WHERE enabled = 1",
        )?;
        let rows = stmt.query_map([], row_to_gateway_key)?;
        let mut matched: Option<GatewayKey> = None;
        for r in rows {
            let k = r?;
            if constant_time_eq(k.key_value.as_bytes(), candidate.as_bytes()) {
                matched = Some(k);
            }
        }
        drop(stmt);
        if let Some(mut k) = matched {
            let now = Utc::now().timestamp();
            let _ = conn.execute(
                "UPDATE gateway_keys SET last_used_at = ?1, request_count = request_count + 1 WHERE id = ?2",
                params![now, k.id],
            );
            k.last_used_at = Some(now);
            k.request_count += 1;
            return Ok(Some(k));
        }
        Ok(None)
    }

    pub fn get_disabled_models(&self) -> Result<HashSet<String>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare("SELECT model_id FROM model_visibility WHERE enabled = 0")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut set = HashSet::new();
        for r in rows {
            set.insert(r?);
        }
        Ok(set)
    }

    pub fn is_model_enabled(&self, full_id: &str) -> bool {
        if self.ensure_cache().is_err() {
            return true;
        }
        !self.cache.read().unwrap().disabled_models.contains(full_id)
    }

    pub fn set_model_enabled(&self, full_id: &str, enabled: bool) -> Result<()> {
        let now = Utc::now().timestamp();
        {
            let conn = self.conn.lock().unwrap();
            conn.execute(
                "INSERT INTO model_visibility (model_id, enabled, updated_at) VALUES (?1, ?2, ?3)
                 ON CONFLICT(model_id) DO UPDATE SET enabled=excluded.enabled, updated_at=excluded.updated_at",
                params![full_id, if enabled { 1 } else { 0 }, now],
            )?;
        }
        self.invalidate_cache();
        Ok(())
    }

    pub fn set_models_enabled_bulk(&self, full_ids: &[String], enabled: bool) -> Result<()> {
        let now = Utc::now().timestamp();
        {
            let mut conn = self.conn.lock().unwrap();
            let tx = conn.transaction()?;
            {
                let mut stmt = tx.prepare(
                    "INSERT INTO model_visibility (model_id, enabled, updated_at) VALUES (?1, ?2, ?3)
                     ON CONFLICT(model_id) DO UPDATE SET enabled=excluded.enabled, updated_at=excluded.updated_at",
                )?;
                let flag = if enabled { 1 } else { 0 };
                for id in full_ids {
                    let t = id.trim();
                    if !t.is_empty() {
                        stmt.execute(params![t, flag, now])?;
                    }
                }
            }
            tx.commit()?;
        }
        self.invalidate_cache();
        Ok(())
    }

    pub fn list_custom_models(&self) -> Result<Vec<CustomModel>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT full_id, provider, model_id, name, created_at
             FROM custom_models
             ORDER BY provider ASC, model_id ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(CustomModel {
                full_id: row.get(0)?,
                provider: row.get(1)?,
                model_id: row.get(2)?,
                name: row.get(3)?,
                created_at: row.get(4)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn upsert_custom_model(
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
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO custom_models (full_id, provider, model_id, name, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(full_id) DO UPDATE SET name=excluded.name",
            params![full_id, prov, mid, display, now],
        )?;
        Ok(CustomModel {
            full_id,
            provider: prov,
            model_id: mid,
            name: display,
            created_at: now,
        })
    }

    pub fn delete_custom_model(&self, full_id: &str) -> Result<bool> {
        let n = {
            let conn = self.conn.lock().unwrap();
            let n = conn.execute("DELETE FROM custom_models WHERE full_id = ?1", params![full_id])?;
            let _ = conn.execute("DELETE FROM model_visibility WHERE model_id = ?1", params![full_id]);
            n
        };
        self.invalidate_cache();
        Ok(n > 0)
    }

    pub fn list_synced_models(&self) -> Result<Vec<SyncedModel>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT full_id, provider, model_id, name, context_length, synced_at
             FROM synced_models
             ORDER BY provider ASC, model_id ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            let ctx: Option<i64> = row.get(4)?;
            Ok(SyncedModel {
                full_id: row.get(0)?,
                provider: row.get(1)?,
                model_id: row.get(2)?,
                name: row.get(3)?,
                context_length: ctx.and_then(|v| u32::try_from(v).ok()),
                synced_at: row.get(5)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn replace_synced_models_for_provider(
        &self,
        provider: &str,
        models: &[(String, String, Option<u32>)],
    ) -> Result<usize> {
        let now = Utc::now().timestamp();
        let inserted = {
            let mut conn = self.conn.lock().unwrap();
            let tx = conn.transaction()?;
            tx.execute("DELETE FROM synced_models WHERE provider = ?1", params![provider])?;
            let mut inserted = 0usize;
            {
                let mut stmt = tx.prepare(
                    "INSERT OR REPLACE INTO synced_models
                        (full_id, provider, model_id, name, context_length, synced_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                )?;
                for (mid, name, ctx) in models {
                    let m = mid.trim();
                    if m.is_empty() {
                        continue;
                    }
                    let full_id = format!("{provider}/{m}");
                    let display = if name.trim().is_empty() { m } else { name.trim() };
                    stmt.execute(params![
                        full_id,
                        provider,
                        m,
                        display,
                        ctx.map(i64::from),
                        now
                    ])?;
                    inserted += 1;
                }
            }
            tx.commit()?;
            inserted
        };
        self.invalidate_cache();
        Ok(inserted)
    }

    /// Replaces every synced model of [provider] with [models], given as (full id, model id, name, context
    /// length). For custom servers, whose full ids carry the server name rather than the provider name.
    pub fn replace_synced_models_full(
        &self,
        provider: &str,
        models: &[(String, String, String, Option<u32>)],
    ) -> Result<usize> {
        let now = Utc::now().timestamp();
        let inserted = {
            let mut conn = self.conn.lock().unwrap();
            let tx = conn.transaction()?;
            tx.execute("DELETE FROM synced_models WHERE provider = ?1", params![provider])?;
            let mut inserted = 0usize;
            {
                let mut stmt = tx.prepare(
                    "INSERT OR REPLACE INTO synced_models
                        (full_id, provider, model_id, name, context_length, synced_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                )?;
                for (full_id, mid, name, ctx) in models {
                    if mid.trim().is_empty() {
                        continue;
                    }
                    stmt.execute(params![full_id, provider, mid.trim(), name, ctx.map(i64::from), now])?;
                    inserted += 1;
                }
            }
            tx.commit()?;
            inserted
        };
        self.invalidate_cache();
        Ok(inserted)
    }

    /// Whether a synced model with this full id exists (a custom server lists it).
    pub fn synced_model_exists(&self, full_id: &str) -> bool {
        if self.ensure_cache().is_err() {
            return false;
        }
        self.cache.read().unwrap().synced_model_ids.contains(full_id)
    }

    pub fn get_models_auto_sync(&self) -> bool {
        self.get_setting("models_auto_sync")
            .ok()
            .flatten()
            .map(|v| v != "false" && v != "0")
            .unwrap_or(true)
    }

    pub fn set_models_auto_sync(&self, enabled: bool) -> Result<()> {
        self.set_setting("models_auto_sync", if enabled { "true" } else { "false" })
    }

    pub fn get_last_model_sync(&self) -> Option<i64> {
        self.get_setting("last_model_sync")
            .ok()
            .flatten()
            .and_then(|s| s.parse().ok())
    }

    pub fn set_last_model_sync(&self, ts: i64) -> Result<()> {
        self.set_setting("last_model_sync", &ts.to_string())
    }

    // ------------------------------------------------------------------------
    // Web UI Admin Password & Session Cookies
    // ------------------------------------------------------------------------

    pub fn has_admin_password(&self) -> bool {
        self.get_setting("admin_password_hash")
            .ok()
            .flatten()
            .is_some_and(|s| !s.trim().is_empty())
    }

    /// Ensure an initial admin password exists in SQLite when no CLI `--admin-token` is set.
    /// Returns `Some(plaintext)` ONLY the very first time a password is generated so the startup
    /// banner can display it once.
    pub fn ensure_initial_admin_password(&self) -> Result<Option<String>> {
        if self.has_admin_password() {
            return Ok(None);
        }
        let mut buf = [0u8; 10];
        rand::rngs::OsRng.fill_bytes(&mut buf);
        let mut pw = String::from("rr-adm-");
        for b in buf {
            use std::fmt::Write;
            let _ = write!(&mut pw, "{b:02x}");
        }
        self.set_admin_password(&pw)?;
        Ok(Some(pw))
    }

    pub fn set_admin_password(&self, plaintext: &str) -> Result<()> {
        let trimmed = plaintext.trim();
        anyhow::ensure!(trimmed.len() >= 4, "Admin password must be at least 4 characters");
        let hash = hash_password(trimmed);
        self.set_setting("admin_password_hash", &hash)
    }

    pub fn verify_admin_password(&self, candidate: &str) -> bool {
        let Some(stored) = self.get_setting("admin_password_hash").ok().flatten() else {
            return false;
        };
        verify_password_hash(candidate, &stored)
    }

    pub fn create_admin_session(&self, ttl_secs: i64) -> Result<String> {
        let mut buf = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut buf);
        let mut tok = String::with_capacity(64);
        for b in buf {
            use std::fmt::Write;
            let _ = write!(&mut tok, "{b:02x}");
        }
        let now = Utc::now().timestamp();
        let exp = now + ttl_secs;
        let conn = self.conn.lock().unwrap();
        let _ = conn.execute("DELETE FROM admin_sessions WHERE expires_at <= ?1", params![now]);
        conn.execute(
            "INSERT INTO admin_sessions (token, created_at, expires_at) VALUES (?1, ?2, ?3)",
            params![tok, now, exp],
        )?;
        Ok(tok)
    }

    pub fn verify_admin_session(&self, token: &str) -> bool {
        let tok = token.trim();
        if tok.is_empty() {
            return false;
        }
        let now = Utc::now().timestamp();
        let conn = self.conn.lock().unwrap();
        let exp: Option<i64> = conn
            .query_row(
                "SELECT expires_at FROM admin_sessions WHERE token = ?1",
                params![tok],
                |r| r.get(0),
            )
            .optional()
            .ok()
            .flatten();
        exp.is_some_and(|e| e > now)
    }

    pub fn delete_admin_session(&self, token: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM admin_sessions WHERE token = ?1", params![token])?;
        Ok(())
    }

    pub fn clear_all_admin_sessions(&self) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM admin_sessions", [])?;
        Ok(())
    }
}

fn hash_password(plaintext: &str) -> String {
    let mut salt = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut salt);
    let digest = stretch_sha256(&salt, plaintext.as_bytes());
    format!("v1${}${}", hex_encode(&salt), hex_encode(&digest))
}

fn verify_password_hash(candidate: &str, stored: &str) -> bool {
    let mut parts = stored.split('$');
    let Some("v1") = parts.next() else {
        return false;
    };
    let (Some(salt_hex), Some(hash_hex)) = (parts.next(), parts.next()) else {
        return false;
    };
    let (Some(salt), Some(expected)) = (hex_decode(salt_hex), hex_decode(hash_hex)) else {
        return false;
    };
    let actual = stretch_sha256(&salt, candidate.as_bytes());
    constant_time_eq(&actual, &expected)
}

fn stretch_sha256(salt: &[u8], password: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(salt);
    h.update(password);
    let mut out: [u8; 32] = h.finalize().into();
    for _ in 0..50_000 {
        let mut round = Sha256::new();
        round.update(out);
        round.update(salt);
        out = round.finalize().into();
    }
    out
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for i in (0..s.len()).step_by(2) {
        out.push(u8::from_str_radix(&s[i..i + 2], 16).ok()?);
    }
    Some(out)
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn row_to_gateway_key(row: &rusqlite::Row<'_>) -> rusqlite::Result<GatewayKey> {
    Ok(GatewayKey {
        id: row.get(0)?,
        name: row.get(1)?,
        key_value: row.get(2)?,
        enabled: row.get::<_, i32>(3)? != 0,
        created_at: row.get(4)?,
        last_used_at: row.get(5)?,
        request_count: row.get(6)?,
    })
}

fn row_to_account(row: &rusqlite::Row<'_>) -> rusqlite::Result<Account> {
    Ok(Account {
        id: row.get(0)?,
        provider: row.get(1)?,
        label: row.get(2)?,
        auth_type: row.get(3)?,
        access_token: row.get(4)?,
        refresh_token: row.get(5)?,
        expires_at: row.get(6)?,
        base_url: row.get(7)?,
        proxy_url: row.get(8)?,
        email: row.get(9)?,
        extra_json: row.get(10)?,
        priority: row.get(11)?,
        enabled: row.get::<_, i32>(12)? != 0,
        cooldown_until: row.get(13)?,
        last_error: row.get(14)?,
        created_at: row.get(15)?,
        updated_at: row.get(16)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sqlite_roundtrip_accounts_routes_and_logs() {
        let dir = std::env::temp_dir().join(format!("route_rs_test_{}", Uuid::new_v4()));
        let db = Db::open(&dir.join("state.db")).unwrap();

        let acct = db
            .upsert_account(Account {
                id: String::new(),
                provider: "openrouter".into(),
                label: "Main OR".into(),
                auth_type: "apikey".into(),
                access_token: "sk-or-v1-1234567890abcdef".into(),
                refresh_token: None,
                expires_at: None,
                base_url: None,
                proxy_url: None,
                email: None,
                extra_json: "{}".into(),
                priority: 10,
                enabled: true,
                cooldown_until: 0,
                last_error: None,
                created_at: 0,
                updated_at: 0,
            })
            .unwrap();
        assert_eq!(db.list_accounts().unwrap().len(), 1);
        assert_eq!(acct.to_public().token_preview, "sk-or-…cdef");

        db.upsert_route("smart", &["claude/claude-sonnet-4-6".into(), "openrouter/anthropic/claude-sonnet-4".into()])
            .unwrap();
        let route = db.get_route("smart").unwrap().unwrap();
        assert_eq!(route.targets.len(), 2);

        db.insert_log(&RequestLog {
            id: Uuid::new_v4().to_string(),
            ts: Utc::now().timestamp_millis(),
            endpoint: "/v1/chat/completions".into(),
            client_format: "openai".into(),
            requested_model: "smart".into(),
            provider: "openrouter".into(),
            resolved_model: "anthropic/claude-sonnet-4".into(),
            account_id: Some(acct.id.clone()),
            account_label: Some(acct.label.clone()),
            proxy_used: None,
            status: 200,
            stream: true,
            latency_ms: 420,
            ttft_ms: Some(110),
            input_tokens: 150,
            output_tokens: 90,
            error: None,
            request_body: Some("{\"model\":\"smart\"}".into()),
            response_body: Some("{\"ok\":true}".into()),
        })
        .unwrap();

        let st = db.stats().unwrap();
        assert_eq!(st.total_requests, 1);
        assert_eq!(st.total_input_tokens, 150);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn sqlite_gateway_keys_roundtrip() {
        let dir = std::env::temp_dir().join(format!("route_rs_keys_{}", Uuid::new_v4()));
        let db = Db::open(&dir.join("state.db")).unwrap();

        assert!(db.get_require_api_key());
        let def = db.ensure_default_gateway_key().unwrap();
        assert!(def.key_value.starts_with("rr-sk-"));
        assert_eq!(def.name, "Default Key");

        // Second call returns the same existing key.
        let def2 = db.ensure_default_gateway_key().unwrap();
        assert_eq!(def.id, def2.id);

        // Verification succeeds and increments request_count.
        let ok = db.verify_gateway_key(&def.key_value).unwrap().unwrap();
        assert_eq!(ok.request_count, 1);
        assert!(ok.last_used_at.is_some());

        // Wrong key fails.
        assert!(db.verify_gateway_key("rr-sk-wrong").unwrap().is_none());

        // Disabling rejects verification.
        assert!(db.set_gateway_key_enabled(&def.id, false).unwrap());
        assert!(db.verify_gateway_key(&def.key_value).unwrap().is_none());

        // Custom key works and can be deleted.
        let custom = db
            .create_gateway_key("Phone", Some("rr-sk-custom-secret"))
            .unwrap();
        assert!(db.verify_gateway_key("rr-sk-custom-secret").unwrap().is_some());
        assert!(db.delete_gateway_key(&custom.id).unwrap());
        assert!(db.verify_gateway_key("rr-sk-custom-secret").unwrap().is_none());

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn sqlite_model_visibility_and_custom_models() {
        let dir = std::env::temp_dir().join(format!("route_rs_models_{}", Uuid::new_v4()));
        let db = Db::open(&dir.join("state.db")).unwrap();

        assert!(db.is_model_enabled("opencode-free/big-pickle"));
        db.set_model_enabled("opencode-free/big-pickle", false).unwrap();
        assert!(!db.is_model_enabled("opencode-free/big-pickle"));
        assert!(db.get_disabled_models().unwrap().contains("opencode-free/big-pickle"));

        db.set_models_enabled_bulk(
            &[
                "opencode-free/big-pickle".into(),
                "claude/claude-sonnet-4-6".into(),
            ],
            true,
        )
        .unwrap();
        assert!(db.is_model_enabled("opencode-free/big-pickle"));
        assert!(db.is_model_enabled("claude/claude-sonnet-4-6"));

        let cm = db
            .upsert_custom_model("openrouter", "meta-llama/llama-4-maverick", Some("Llama 4 Maverick"))
            .unwrap();
        assert_eq!(cm.full_id, "openrouter/meta-llama/llama-4-maverick");
        assert_eq!(db.list_custom_models().unwrap().len(), 1);
        assert!(db.delete_custom_model(&cm.full_id).unwrap());
        assert!(db.list_custom_models().unwrap().is_empty());

        let count = db
            .replace_synced_models_for_provider(
                "codex",
                &[
                    ("gpt-5.4".into(), "GPT-5.4".into(), Some(400_000)),
                    ("gpt-5.3-codex".into(), "GPT-5.3 Codex".into(), Some(400_000)),
                ],
            )
            .unwrap();
        assert_eq!(count, 2);
        assert_eq!(db.list_synced_models().unwrap().len(), 2);
        assert!(db.get_models_auto_sync());

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn sqlite_admin_password_and_sessions() {
        let dir = std::env::temp_dir().join(format!("route_rs_auth_{}", Uuid::new_v4()));
        let db = Db::open(&dir.join("state.db")).unwrap();

        assert!(!db.has_admin_password());
        let initial = db.ensure_initial_admin_password().unwrap().unwrap();
        assert!(initial.starts_with("rr-adm-"));
        assert!(db.verify_admin_password(&initial));
        assert!(!db.verify_admin_password("wrong-password"));
        // Calling ensure again returns None since password already exists.
        assert!(db.ensure_initial_admin_password().unwrap().is_none());

        db.set_admin_password("my-secret-pass").unwrap();
        assert!(db.verify_admin_password("my-secret-pass"));
        assert!(!db.verify_admin_password(&initial));

        let sess = db.create_admin_session(3600).unwrap();
        assert!(db.verify_admin_session(&sess));
        db.delete_admin_session(&sess).unwrap();
        assert!(!db.verify_admin_session(&sess));

        let s2 = db.create_admin_session(3600).unwrap();
        db.clear_all_admin_sessions().unwrap();
        assert!(!db.verify_admin_session(&s2));

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn sqlite_low_ram_truncate_and_log_cap() {
        let dir = std::env::temp_dir().join(format!("route_rs_lowram_{}", Uuid::new_v4()));
        let db = Db::open_with_options(&dir.join("state.db"), true, 3).unwrap();

        let mode: String = db
            .conn
            .lock()
            .unwrap()
            .query_row("PRAGMA journal_mode", [], |r| r.get(0))
            .unwrap();
        assert_eq!(mode.to_ascii_lowercase(), "truncate");

        for ts in [100_i64, 200, 300, 400, 500] {
            db.insert_log(&RequestLog {
                id: Uuid::new_v4().to_string(),
                ts,
                endpoint: "/v1/chat/completions".into(),
                client_format: "openai".into(),
                requested_model: "claude/claude-sonnet-5-5".into(),
                provider: "claude".into(),
                resolved_model: "claude-sonnet-5-5".into(),
                account_id: None,
                account_label: None,
                proxy_used: None,
                status: 200,
                stream: false,
                latency_ms: 50,
                ttft_ms: None,
                input_tokens: 10,
                output_tokens: 5,
                error: None,
                request_body: None,
                response_body: None,
            })
            .unwrap();
        }

        let logs = db.list_logs(10, None, false).unwrap();
        let timestamps: Vec<i64> = logs.iter().map(|l| l.ts).collect();
        assert_eq!(timestamps, vec![500, 400, 300]);

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn sqlite_tunnel_configs_roundtrip() {
        let dir = std::env::temp_dir().join(format!("route_rs_tunnels_{}", Uuid::new_v4()));
        let db = Db::open(&dir.join("state.db")).unwrap();
        assert!(db.get_cf_config().is_none());
        assert!(db.get_ts_config().is_none());

        let cf = CloudflareStoredConfig {
            mode: "named".into(),
            token: Some("tok-123".into()),
            transport: "h2".into(),
        };
        db.set_cf_config(&cf).unwrap();
        assert_eq!(db.get_cf_config(), Some(cf));

        let ts = TailscaleStoredConfig {
            enabled: true,
            hostname: "router-gw".into(),
            port: 20128,
            auth_key: Some("tskey-auth-abc".into()),
            control_url: "https://hs.example.com".into(),
        };
        db.set_ts_config(&ts).unwrap();
        assert_eq!(db.get_ts_config(), Some(ts));

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn read_cache_invalidation_and_flush_write_batch() {
        let dir = std::env::temp_dir().join(format!("route_rs_cache_batch_{}", Uuid::new_v4()));
        let db = Db::open_with_options(&dir.join("state.db"), true, 2).unwrap();

        let key = db.create_gateway_key("BenchKey", Some("rr-sk-cached-1")).unwrap();
        assert_eq!(db.check_gateway_key_id("rr-sk-cached-1"), Some(key.id.clone()));
        assert!(db.check_gateway_key_id("wrong").is_none());

        assert!(db.set_gateway_key_enabled(&key.id, false).unwrap());
        assert!(db.check_gateway_key_id("rr-sk-cached-1").is_none());
        assert!(db.set_gateway_key_enabled(&key.id, true).unwrap());
        assert_eq!(db.check_gateway_key_id("rr-sk-cached-1"), Some(key.id.clone()));

        db.upsert_route("fast", &["claude/claude-sonnet-4-6".into()]).unwrap();
        assert_eq!(db.get_route("fast").unwrap().unwrap().targets.len(), 1);
        db.delete_route("fast").unwrap();
        assert!(db.get_route("fast").unwrap().is_none());

        db.set_model_enabled("claude/claude-sonnet-4-6", false).unwrap();
        assert!(!db.is_model_enabled("claude/claude-sonnet-4-6"));
        db.set_model_enabled("claude/claude-sonnet-4-6", true).unwrap();
        assert!(db.is_model_enabled("claude/claude-sonnet-4-6"));

        let logs: Vec<RequestLog> = [100_i64, 200, 300]
            .into_iter()
            .map(|ts| RequestLog {
                id: Uuid::new_v4().to_string(),
                ts,
                endpoint: "/v1/chat/completions".into(),
                client_format: "openai".into(),
                requested_model: "m".into(),
                provider: "openai-compatible".into(),
                resolved_model: "m".into(),
                account_id: None,
                account_label: None,
                proxy_used: None,
                status: 200,
                stream: true,
                latency_ms: 10,
                ttft_ms: Some(5),
                input_tokens: 1,
                output_tokens: 2,
                error: None,
                request_body: None,
                response_body: None,
            })
            .collect();
        db.flush_write_batch(&logs, &[(key.id.clone(), 1_700_000_000, 7)]).unwrap();

        let keys = db.list_gateway_keys().unwrap();
        assert_eq!(keys[0].request_count, 7);
        assert_eq!(keys[0].last_used_at, Some(1_700_000_000));

        let listed = db.list_logs(10, None, false).unwrap();
        let ts_vals: Vec<i64> = listed.iter().map(|l| l.ts).collect();
        assert_eq!(ts_vals, vec![300, 200]);

        let _ = std::fs::remove_dir_all(dir);
    }
}
