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
    low_ram: bool,
}

impl ProxyPool {
    #[allow(dead_code)]
    pub fn new(default_proxy: Option<String>) -> Self {
        Self::new_with_options(default_proxy, false)
    }

    pub fn new_with_options(default_proxy: Option<String>, low_ram: bool) -> Self {
        let direct = build_client(None, low_ram).expect("direct reqwest client");
        Self {
            default_proxy,
            direct,
            clients: Mutex::new(HashMap::new()),
            low_ram,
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
        let client = build_client(Some(&url), self.low_ram)?;
        map.insert(url.clone(), client.clone());
        Ok((client, Some(url)))
    }
}

#[cfg(feature = "tls-rustls")]
fn build_rustls_config() -> rustls::ClientConfig {
    let mut provider = rustls::crypto::ring::default_provider();
    provider.cipher_suites = vec![
        rustls::crypto::ring::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
        rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256,
        rustls::crypto::ring::cipher_suite::TLS13_AES_256_GCM_SHA384,
        rustls::crypto::ring::cipher_suite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
        rustls::crypto::ring::cipher_suite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
        rustls::crypto::ring::cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        rustls::crypto::ring::cipher_suite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        rustls::crypto::ring::cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        rustls::crypto::ring::cipher_suite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
    ];
    let root_store = rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    let mut tls = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(provider))
        .with_safe_default_protocol_versions()
        .expect("rustls protocol versions")
        .with_root_certificates(root_store)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    tls
}

fn build_client(proxy_url: Option<&str>, low_ram: bool) -> Result<Client> {
    let mut builder = Client::builder()
        .connect_timeout(Duration::from_secs(20))
        .timeout(Duration::from_secs(600))
        .tcp_nodelay(true)
        .tcp_keepalive(Duration::from_secs(30))
        .pool_idle_timeout(Duration::from_secs(90))
        .pool_max_idle_per_host(if low_ram { 16 } else { 32 })
        .http2_adaptive_window(true)
        .http2_keep_alive_interval(Duration::from_secs(30))
        .http2_keep_alive_timeout(Duration::from_secs(15))
        .http2_keep_alive_while_idle(true);
    #[cfg(feature = "tls-rustls")]
    {
        builder = builder.use_preconfigured_tls(build_rustls_config());
    }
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

#[cfg(all(test, feature = "tls-rustls"))]
mod tests {
    use super::build_rustls_config;

    #[test]
    fn rustls_prefers_chacha20_and_enables_h2_alpn() {
        let cfg = build_rustls_config();
        assert_eq!(cfg.alpn_protocols, vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
        assert_eq!(
            cfg.crypto_provider().cipher_suites[0].suite(),
            rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
        );
    }
}
