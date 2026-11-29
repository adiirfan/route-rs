mod config;
mod db;
mod logging;
mod models;
mod oauth;
mod providers;
mod proxy;
mod server;
mod translator;

use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::Result;
use chrono::Utc;
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

use crate::config::AppConfig;
use crate::db::Db;
use crate::logging::LogHub;
use crate::oauth::OAuthManager;
use crate::providers::local_llm::LocalLlmManager;
use crate::proxy::ProxyPool;
use crate::server::{AppState, build_router};

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("route_rs=info")),
        )
        .init();

    let config = AppConfig::from_env_and_args();
    let db = Arc::new(Db::open(&config.data_dir.join("route.db"))?);
    let default_key = db.ensure_default_gateway_key()?;
    if config.reset_admin_password {
        let _ = db.set_setting("admin_password_hash", "");
        let _ = db.clear_all_admin_sessions();
    }
    let initial_admin_pw = if config.admin_token.is_none() {
        db.ensure_initial_admin_password()?
    } else {
        None
    };
    let logs = Arc::new(LogHub::new(Arc::clone(&db), &config.data_dir, config.log_payloads));
    let proxies = Arc::new(ProxyPool::new(config.default_proxy_url.clone()));
    let oauth = Arc::new(OAuthManager::new(Arc::clone(&db), Arc::clone(&proxies)));
    let local_llm = Arc::new(LocalLlmManager::new(Arc::clone(&db), Arc::clone(&proxies)));

    if local_llm.config().auto_start {
        if let Err(e) = local_llm.start_managed() {
            tracing::warn!("local llama-server auto_start failed: {e}");
        }
    }

    let bind_addr = format!("{}:{}", config.host, config.port);
    let listener = TcpListener::bind(&bind_addr).await?;
    let actual_addr: SocketAddr = listener.local_addr()?;

    let auth_status = if config.gateway_api_key.is_some() {
        "PROTECTED (CLI --api-key + SQLite keys)".to_string()
    } else if db.get_require_api_key() {
        format!("PROTECTED ({})", default_key.key_value)
    } else {
        "OPEN (API key check disabled in Web UI)".to_string()
    };

    let webui_auth_status = if config.admin_token.is_some() {
        "PROTECTED (CLI --admin-token / ROUTE_ADMIN_TOKEN)".to_string()
    } else if let Some(ref pw) = initial_admin_pw {
        format!("PROTECTED (initial password: {pw})")
    } else {
        "PROTECTED (stored password — use --reset-admin-password to reset)".to_string()
    };

    println!(
        "\n====================================================\n\
         route-rs v{} — Dark Holo AI Gateway\n\
         ----------------------------------------------------\n\
         Web UI    : http://{}/\n\
         Web Login : {}\n\
         OpenAI    : http://{}/v1/chat/completions\n\
         Claude    : http://{}/v1/messages\n\
         Responses : http://{}/v1/responses\n\
         Auth /v1  : {}\n\
         Data Dir  : {}\n\
         ====================================================\n",
        env!("CARGO_PKG_VERSION"),
        actual_addr,
        webui_auth_status,
        actual_addr,
        actual_addr,
        actual_addr,
        auth_status,
        config.data_dir.display()
    );

    let state = AppState {
        config,
        db,
        logs,
        proxies,
        oauth,
        local_llm: Arc::clone(&local_llm),
        started_at: Utc::now().timestamp(),
    };

    // Background auto-sync of upstream provider model lists (startup + every 30 minutes).
    let sync_state = state.clone();
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        loop {
            if sync_state.db.get_models_auto_sync() {
                let results = crate::server::sync_all_ready_providers(&sync_state).await;
                let ok_count: usize = results.iter().filter(|r| r.ok).map(|r| r.count).sum();
                if ok_count > 0 {
                    tracing::info!("auto-synced {ok_count} live model(s) from upstream providers");
                }
            }
            tokio::time::sleep(std::time::Duration::from_secs(1800)).await;
        }
    });

    let app = build_router(state);

    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            let _ = tokio::signal::ctrl_c().await;
            tracing::info!("shutting down route-rs...");
            local_llm.stop_managed();
        })
        .await?;

    Ok(())
}
