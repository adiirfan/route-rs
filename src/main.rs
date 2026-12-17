mod config;
mod db;
mod logging;
mod models;
mod oauth;
mod providers;
mod proxy;
mod server;
mod translator;
mod tunnel;

use std::net::SocketAddr;
use std::str::FromStr;
use std::sync::Arc;

use anyhow::Result;
use chrono::Utc;
use tokio::net::TcpListener;
use tracing_subscriber::filter::Targets;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

use crate::config::AppConfig;
use crate::db::Db;
use crate::logging::LogHub;
use crate::oauth::OAuthManager;
use crate::proxy::ProxyPool;
use crate::server::{AppState, build_router};

fn main() -> Result<()> {
    #[cfg(feature = "multi-thread")]
    let rt = {
        let env_low_ram = std::env::var("ROUTE_LOW_RAM")
            .ok()
            .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"))
            .unwrap_or(false);
        let arg_low_ram = std::env::args().any(|a| a == "--low-ram");
        let low_ram = env_low_ram || arg_low_ram;
        let env_workers = std::env::var("ROUTE_WORKERS")
            .ok()
            .and_then(|v| v.trim().parse::<usize>().ok())
            .map(|w| w.clamp(1, 16));
        let workers = env_workers.unwrap_or_else(|| {
            let cpus = std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(2);
            if low_ram { cpus.clamp(2, 4) } else { cpus }
        });
        if workers == 1 {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?
        } else {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(workers)
                .thread_stack_size(if low_ram { 1024 * 1024 } else { 2 * 1024 * 1024 })
                .max_blocking_threads(if low_ram { 8 } else { 32 })
                .enable_all()
                .build()?
        }
    };
    #[cfg(not(feature = "multi-thread"))]
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    rt.block_on(run())
}

async fn run() -> Result<()> {
    let log_filter = std::env::var("RUST_LOG")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .and_then(|s| Targets::from_str(&s).ok())
        .unwrap_or_else(|| Targets::new().with_target("route_rs", tracing::Level::INFO));
    tracing_subscriber::registry()
        .with(tracing_subscriber::fmt::layer())
        .with(log_filter)
        .init();

    let config = AppConfig::from_env_and_args();

    if config.cf_enabled() {
        #[cfg(not(feature = "cloudflare-tunnel"))]
        {
            eprintln!("route-rs error: ROUTE_CF_TOKEN / ROUTE_CF_QUICK requires the cloudflare build (--features cloudflare-tunnel)");
            std::process::exit(1);
        }
    }
    if config.ts_enabled {
        #[cfg(not(feature = "tailscale-mesh"))]
        {
            eprintln!("route-rs error: ROUTE_TS_* requires the tailscale build (--features tailscale-mesh)");
            std::process::exit(1);
        }
    }

    let db = Arc::new(Db::open_with_options(
        &config.data_dir.join("route.db"),
        config.low_ram,
        config.max_log_rows,
    )?);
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
    let logs = Arc::new(LogHub::new_with_options(
        Arc::clone(&db),
        &config.log_dir,
        config.log_payloads,
        config.log_jsonl,
        config.low_ram,
    ));
    let proxies = Arc::new(ProxyPool::new_with_options(
        config.default_proxy_url.clone(),
        config.low_ram,
    ));
    let oauth = Arc::new(OAuthManager::new(Arc::clone(&db), Arc::clone(&proxies)));
    let tunnels = Arc::new(crate::tunnel::TunnelManager::new(
        Arc::clone(&db),
        config.clone(),
    ));
    if config.bind_disabled()
        && tunnels.effective_cf_config().mode == "off"
        && !tunnels.effective_ts_config().enabled
    {
        eprintln!("route-rs error: ROUTE_HOST is disabled and neither Cloudflare Tunnel nor Tailscale Mesh is enabled");
        std::process::exit(1);
    }
    let listener = if config.bind_disabled() {
        None
    } else {
        let bind_addr = format!("{}:{}", config.host, config.port);
        Some(TcpListener::bind(&bind_addr).await?)
    };
    let actual_addr: Option<SocketAddr> = listener.as_ref().and_then(|l| l.local_addr().ok());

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

    let mode_line = if config.low_ram {
        format!(
            "\n         Mode      : LOW-RAM (TRUNCATE journal, jsonl={}, max_rows={})",
            config.log_jsonl, config.max_log_rows
        )
    } else {
        String::new()
    };

    let (web_ui_line, oai_line, claude_line, resp_line) = if let Some(addr) = actual_addr {
        (
            format!("http://{addr}/"),
            format!("http://{addr}/v1/chat/completions"),
            format!("http://{addr}/v1/messages"),
            format!("http://{addr}/v1/responses"),
        )
    } else {
        (
            "(disabled — tunnel/tailscale only)".into(),
            "(disabled on LAN)".into(),
            "(disabled on LAN)".into(),
            "(disabled on LAN)".into(),
        )
    };

    println!(
        "\n====================================================\n\
         route-rs v{} — Dark Holo AI Gateway\n\
         ----------------------------------------------------\n\
         Web UI    : {}\n\
         Web Login : {}\n\
         OpenAI    : {}\n\
         Claude    : {}\n\
         Responses : {}\n\
         Auth /v1  : {}\n\
         Data Dir  : {}{}\n\
         ====================================================\n",
        env!("CARGO_PKG_VERSION"),
        web_ui_line,
        webui_auth_status,
        oai_line,
        claude_line,
        resp_line,
        auth_status,
        config.data_dir.display(),
        mode_line
    );

    let logs_for_shutdown = Arc::clone(&logs);
    let state = AppState {
        config,
        db,
        logs,
        proxies,
        oauth,
        tunnels: Arc::clone(&tunnels),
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
    tunnels.attach_router(app.clone());
    tunnels.start_initial().await;

    let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);
    let sig_tx = shutdown_tx.clone();
    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        tracing::info!("shutting down route-rs...");
        let _ = sig_tx.send(true);
    });

    if let Some(listener) = listener {
        let mut rx = shutdown_rx.clone();
        axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                while !*rx.borrow_and_update() {
                    if rx.changed().await.is_err() {
                        break;
                    }
                }
            })
            .await?;
        let _ = shutdown_tx.send(true);
    } else {
        while !*shutdown_rx.borrow_and_update() {
            if shutdown_rx.changed().await.is_err() {
                break;
            }
        }
    }

    tunnels.shutdown_all().await;
    logs_for_shutdown.flush();

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn targets_filter_parses_standard_specs() {
        assert!(Targets::from_str("route_rs=info").is_ok());
        assert!(Targets::from_str("debug").is_ok());
        assert!(Targets::from_str("route_rs=debug,libcfd=info").is_ok());
    }
}
