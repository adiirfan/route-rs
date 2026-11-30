//! Upstream HTTP/SOCKS5 proxy client pool (pure-Rust rustls) and account rotation.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use anyhow::{Context, Result};
use chrono::Utc;
use reqwest::{Client, Proxy};

use crate::db::{Account, Db};
use crate::models::{ProviderId, is_custom_server, parse_provider_model, server_slug};

pub struct ProxyPool {
    default_proxy: Option<String>,
    direct: Client,
    clients: Mutex<HashMap<String, Client>>,
}

impl ProxyPool {
    pub fn new(default_proxy: Option<String>) -> Self {
        let direct = build_client(None).expect("direct reqwest client");
        Self {
            default_proxy,
            direct,
            clients: Mutex::new(HashMap::new()),
        }
    }

    /// Resolve the reqwest Client for an optional per-account proxy URL (falling back to global default).
    pub fn client_for(&self, account_proxy: Option<&str>) -> Result<(Client, Option<String>)> {
        let effective = account_proxy
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .or_else(|| self.default_proxy.clone());

        let Some(url) = effective else {
            return Ok((self.direct.clone(), None));
        };

        let mut map = self.clients.lock().unwrap();
        if let Some(c) = map.get(&url) {
            return Ok((c.clone(), Some(url)));
        }
        let client = build_client(Some(&url))?;
        map.insert(url.clone(), client.clone());
        Ok((client, Some(url)))
    }
}

fn build_client(proxy_url: Option<&str>) -> Result<Client> {
    let mut builder = Client::builder()
        .connect_timeout(Duration::from_secs(20))
        .timeout(Duration::from_secs(600))
        .pool_idle_timeout(Duration::from_secs(60));
    if let Some(p) = proxy_url {
        let proxy = Proxy::all(p).with_context(|| format!("invalid proxy URL: {p}"))?;
        builder = builder.proxy(proxy);
    }
    builder.build().context("build reqwest client")
}

#[derive(Clone, Debug)]
pub struct DispatchCandidate {
    pub provider: ProviderId,
    pub model: String,
    pub account: Option<Account>,
}

/// Resolve an incoming `model` string into an ordered list of `(provider, model, account)`
/// candidates, expanding any configured fallback route aliases and skipping accounts in cooldown
/// or models disabled in `model_visibility`.
pub fn resolve_candidates(db: &Db, requested_model: &str) -> Vec<DispatchCandidate> {
    let trimmed_req = requested_model.trim();
    let route_opt = db.get_route(trimmed_req).ok().flatten();
    if route_opt.is_some() && !db.is_model_enabled(trimmed_req) {
        return Vec::new();
    }

    let target_specs: Vec<String> = match route_opt {
        Some(route) if !route.targets.is_empty() => route.targets,
        _ => vec![trimmed_req.to_string()],
    };

    let now = Utc::now().timestamp();
    let mut ready = Vec::new();
    let mut cooling = Vec::new();

    for spec in target_specs {
        // `<server name>/<model>`: one of the user's own servers, by the name it was added under
        if let Some((prefix, rest)) = spec.trim().split_once('/')
            && ProviderId::parse(prefix).is_none()
            && let Some((pid, acct)) = find_custom_server(db, prefix)
        {
            if !db.is_model_enabled(spec.trim()) {
                continue;
            }
            let cand = DispatchCandidate { provider: pid, model: rest.to_string(), account: Some(acct.clone()) };
            if acct.cooldown_until <= now { ready.push(cand) } else { cooling.push(cand) }
            continue;
        }

        let (pid, model) = parse_provider_model(&spec);
        let canonical_id = format!("{}/{}", pid.as_str(), model);
        if !db.is_model_enabled(&canonical_id) {
            continue;
        }
        if pid == ProviderId::OpencodeFree && !db.get_opencode_free_enabled() {
            continue;
        }
        let mut accounts = db.list_provider_accounts(pid.as_str()).unwrap_or_default();
        if is_custom_server(pid) {
            // a bare model name (or `openai-compatible/<model>`): the servers that list it, else every server
            let listing: Vec<Account> = accounts
                .iter()
                .filter(|a| db.synced_model_exists(&format!("{}/{}", server_slug(&a.label), model)))
                .cloned()
                .collect();
            if !listing.is_empty() {
                accounts = listing;
            }
        }

        if accounts.is_empty() && pid == ProviderId::OpencodeFree {
            // OpenCode Free (anonymous `Bearer public`) works with zero accounts.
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

    // Try non-cooling accounts first, then fall back to cooling ones if all are in cooldown.
    ready.extend(cooling);
    ready
}

/// The user's own server (OpenAI- or Anthropic-compatible) added under [name], matched on its slug.
pub fn find_custom_server(db: &Db, name: &str) -> Option<(ProviderId, Account)> {
    let want = server_slug(name);
    if want.is_empty() {
        return None;
    }
    for pid in [ProviderId::OpenaiCompatible, ProviderId::AnthropicCompatible] {
        if let Some(a) = db
            .list_provider_accounts(pid.as_str())
            .unwrap_or_default()
            .into_iter()
            .find(|a| server_slug(&a.label) == want)
        {
            return Some((pid, a));
        }
    }
    None
}

/// Compute cooldown seconds from an upstream HTTP failure status.
pub fn cooldown_secs_for_status(status: u16) -> Option<i64> {
    match status {
        429 => Some(60),
        401 | 403 => Some(300),
        500..=599 => Some(20),
        _ => None,
    }
}
