//! Optional embedded remote-access transports with live start/stop/reconfigure:
//! - Cloudflare Tunnel (`--features cloudflare-tunnel`) via `libcfd`
//! - Tailscale Mesh (`--features tailscale-mesh`) via `arkitekt-mesh`

use std::sync::{Arc, Mutex as StdMutex};

use serde::Serialize;
use tokio::sync::{Mutex as AsyncMutex, watch};
use tokio::task::JoinHandle;

use crate::config::AppConfig;
use crate::db::{CloudflareStoredConfig, Db, TailscaleStoredConfig};

#[derive(Clone, Debug, Serialize)]
pub struct CloudflareStatus {
    pub supported: bool,
    pub state: String,
    pub mode: String,
    pub transport: String,
    pub token_set: bool,
    pub quick_url: Option<String>,
    pub hostnames: Vec<String>,
    pub last_error: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct TailscaleStatus {
    pub supported: bool,
    pub state: String,
    pub enabled: bool,
    pub hostname: String,
    pub port: u16,
    pub auth_key_set: bool,
    pub control_url: String,
    pub identity_exists: bool,
    pub login_url: Option<String>,
    pub addresses: Vec<String>,
    pub last_error: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct TunnelsSnapshot {
    pub lan_disabled: bool,
    pub cloudflare: CloudflareStatus,
    pub tailscale: TailscaleStatus,
}

#[derive(Clone, Debug)]
struct CfLiveState {
    generation: u64,
    state: String,
    quick_url: Option<String>,
    hostnames: Vec<String>,
    last_error: Option<String>,
}

impl Default for CfLiveState {
    fn default() -> Self {
        Self {
            generation: 0,
            state: "stopped".into(),
            quick_url: None,
            hostnames: Vec::new(),
            last_error: None,
        }
    }
}

#[derive(Clone, Debug)]
struct TsLiveState {
    generation: u64,
    state: String,
    login_url: Option<String>,
    addresses: Vec<String>,
    last_error: Option<String>,
}

impl Default for TsLiveState {
    fn default() -> Self {
        Self {
            generation: 0,
            state: "stopped".into(),
            login_url: None,
            addresses: Vec::new(),
            last_error: None,
        }
    }
}

struct RunningSlot {
    shutdown_tx: watch::Sender<bool>,
    handle: JoinHandle<()>,
}

async fn stop_slot(slot: &mut Option<RunningSlot>) {
    if let Some(s) = slot.take() {
        let _ = s.shutdown_tx.send(true);
        let abort_handle = s.handle.abort_handle();
        let mut handle = s.handle;
        if tokio::time::timeout(std::time::Duration::from_secs(3), &mut handle)
            .await
            .is_err()
        {
            abort_handle.abort();
            let _ = handle.await;
        }
    }
}

pub struct TunnelManager {
    db: Arc<Db>,
    config: AppConfig,
    router: StdMutex<Option<axum::Router>>,
    cf_slot: AsyncMutex<Option<RunningSlot>>,
    ts_slot: AsyncMutex<Option<RunningSlot>>,
    cf_live: Arc<StdMutex<CfLiveState>>,
    ts_live: Arc<StdMutex<TsLiveState>>,
}

impl TunnelManager {
    pub fn new(db: Arc<Db>, config: AppConfig) -> Self {
        Self {
            db,
            config,
            router: StdMutex::new(None),
            cf_slot: AsyncMutex::new(None),
            ts_slot: AsyncMutex::new(None),
            cf_live: Arc::new(StdMutex::new(CfLiveState::default())),
            ts_live: Arc::new(StdMutex::new(TsLiveState::default())),
        }
    }

    pub fn attach_router(&self, router: axum::Router) {
        *self.router.lock().unwrap() = Some(router);
    }

    pub fn cf_supported() -> bool {
        cfg!(feature = "cloudflare-tunnel")
    }

    pub fn ts_supported() -> bool {
        cfg!(feature = "tailscale-mesh")
    }

    pub fn effective_cf_config(&self) -> CloudflareStoredConfig {
        if let Some(stored) = self.db.get_cf_config() {
            return stored;
        }
        if self.config.cf_enabled() {
            return CloudflareStoredConfig {
                mode: if self.config.cf_token.is_some() {
                    "named".into()
                } else {
                    "quick".into()
                },
                token: self.config.cf_token.clone(),
                transport: self.config.cf_transport.clone(),
            };
        }
        CloudflareStoredConfig {
            mode: "off".into(),
            token: None,
            transport: self.config.cf_transport.clone(),
        }
    }

    pub fn effective_ts_config(&self) -> TailscaleStoredConfig {
        if let Some(stored) = self.db.get_ts_config() {
            return stored;
        }
        if self.config.ts_enabled {
            return TailscaleStoredConfig {
                enabled: true,
                hostname: self.config.ts_hostname.clone(),
                port: self.config.ts_port,
                auth_key: self.config.ts_auth_key.clone(),
                control_url: self.config.ts_control_url.clone(),
            };
        }
        TailscaleStoredConfig {
            enabled: false,
            hostname: self.config.ts_hostname.clone(),
            port: self.config.ts_port,
            auth_key: None,
            control_url: self.config.ts_control_url.clone(),
        }
    }

    pub fn snapshot(&self) -> TunnelsSnapshot {
        let cf_cfg = self.effective_cf_config();
        let ts_cfg = self.effective_ts_config();
        let cf_live = self.cf_live.lock().unwrap().clone();
        let ts_live = self.ts_live.lock().unwrap().clone();

        let cf_state = if !Self::cf_supported() {
            "unsupported".to_string()
        } else if cf_cfg.mode == "off" {
            "stopped".to_string()
        } else {
            cf_live.state
        };

        let ts_state = if !Self::ts_supported() {
            "unsupported".to_string()
        } else if !ts_cfg.enabled {
            "stopped".to_string()
        } else {
            ts_live.state
        };

        TunnelsSnapshot {
            lan_disabled: self.config.bind_disabled(),
            cloudflare: CloudflareStatus {
                supported: Self::cf_supported(),
                state: cf_state,
                token_set: cf_cfg
                    .token
                    .as_deref()
                    .map(|s| !s.trim().is_empty())
                    .unwrap_or(false),
                mode: cf_cfg.mode,
                transport: cf_cfg.transport,
                quick_url: cf_live.quick_url,
                hostnames: cf_live.hostnames,
                last_error: cf_live.last_error,
            },
            tailscale: TailscaleStatus {
                supported: Self::ts_supported(),
                state: ts_state,
                enabled: ts_cfg.enabled,
                hostname: ts_cfg.hostname,
                port: ts_cfg.port,
                auth_key_set: ts_cfg
                    .auth_key
                    .as_deref()
                    .map(|s| !s.trim().is_empty())
                    .unwrap_or(false),
                control_url: ts_cfg.control_url,
                identity_exists: self.config.ts_identity.is_file(),
                login_url: ts_live.login_url,
                addresses: ts_live.addresses,
                last_error: ts_live.last_error,
            },
        }
    }

    pub async fn start_initial(&self) {
        let cf_cfg = self.effective_cf_config();
        if cf_cfg.mode != "off" {
            if Self::cf_supported() {
                let mut slot = self.cf_slot.lock().await;
                self.spawn_cf_in_slot(&mut slot, &cf_cfg);
            } else {
                eprintln!(
                    "route-rs warning: saved Cloudflare config ('{}') skipped because this binary was built without cloudflare-tunnel; install the -full build",
                    cf_cfg.mode
                );
            }
        }

        let ts_cfg = self.effective_ts_config();
        if ts_cfg.enabled {
            if Self::ts_supported() {
                let mut slot = self.ts_slot.lock().await;
                self.spawn_ts_in_slot(&mut slot, &ts_cfg);
            } else {
                eprintln!(
                    "route-rs warning: saved Tailscale config skipped because this binary was built without tailscale-mesh; install the -full build"
                );
            }
        }
    }

    #[allow(unused_variables)]
    fn spawn_cf_in_slot(&self, slot: &mut Option<RunningSlot>, cfg: &CloudflareStoredConfig) {
        let generation = {
            let mut live = self.cf_live.lock().unwrap();
            live.generation = live.generation.wrapping_add(1);
            live.state = "starting".into();
            live.quick_url = None;
            live.hostnames.clear();
            live.last_error = None;
            live.generation
        };

        #[cfg(feature = "cloudflare-tunnel")]
        {
            let Some(router) = self.router.lock().unwrap().clone() else {
                let mut live = self.cf_live.lock().unwrap();
                if live.generation == generation {
                    live.state = "error".into();
                    live.last_error = Some("HTTP router not initialized".into());
                }
                return;
            };
            let (tx, rx) = watch::channel(false);
            let token = cfg.token.clone();
            let quick = cfg.mode == "quick";
            let transport = cfg.transport.clone();
            let live = Arc::clone(&self.cf_live);
            let handle = tokio::spawn(async move {
                if let Err(e) = cf::run_tunnel(token, quick, &transport, router, rx, live.clone(), generation).await {
                    eprintln!("route-rs cloudflare tunnel error: {e}");
                    let mut st = live.lock().unwrap();
                    if st.generation == generation {
                        st.state = "error".into();
                        st.last_error = Some(e);
                    }
                }
            });
            *slot = Some(RunningSlot {
                shutdown_tx: tx,
                handle,
            });
        }
    }

    #[allow(unused_variables)]
    fn spawn_ts_in_slot(&self, slot: &mut Option<RunningSlot>, cfg: &TailscaleStoredConfig) {
        let generation = {
            let mut live = self.ts_live.lock().unwrap();
            live.generation = live.generation.wrapping_add(1);
            live.state = "starting".into();
            live.login_url = None;
            live.addresses.clear();
            live.last_error = None;
            live.generation
        };

        #[cfg(feature = "tailscale-mesh")]
        {
            let Some(router) = self.router.lock().unwrap().clone() else {
                let mut live = self.ts_live.lock().unwrap();
                if live.generation == generation {
                    live.state = "error".into();
                    live.last_error = Some("HTTP router not initialized".into());
                }
                return;
            };
            let (tx, rx) = watch::channel(false);
            let control_url = cfg.control_url.clone();
            let hostname = cfg.hostname.clone();
            let auth_key = cfg.auth_key.clone();
            let identity_path = self.config.ts_identity.clone();
            let port = cfg.port;
            let low_ram = self.config.low_ram;
            let live = Arc::clone(&self.ts_live);
            let handle = tokio::spawn(async move {
                if let Err(e) = ts::run_tailscale(
                    control_url,
                    hostname,
                    auth_key,
                    identity_path,
                    port,
                    low_ram,
                    router,
                    rx,
                    live.clone(),
                    generation,
                )
                .await
                {
                    eprintln!("route-rs tailscale error: {e}");
                    let mut st = live.lock().unwrap();
                    if st.generation == generation {
                        st.state = "error".into();
                        st.last_error = Some(e);
                    }
                }
            });
            *slot = Some(RunningSlot {
                shutdown_tx: tx,
                handle,
            });
        }
    }

    pub async fn apply_cloudflare(
        &self,
        mut cfg: CloudflareStoredConfig,
    ) -> Result<TunnelsSnapshot, String> {
        cfg.mode = cfg.mode.trim().to_ascii_lowercase();
        if !matches!(cfg.mode.as_str(), "off" | "quick" | "named") {
            return Err("Invalid Cloudflare mode (expected off, quick, or named)".into());
        }
        cfg.transport = cfg.transport.trim().to_ascii_lowercase();
        if cfg.transport.is_empty() {
            cfg.transport = "auto".into();
        }
        if !matches!(cfg.transport.as_str(), "auto" | "quic" | "h2") {
            return Err("Invalid Cloudflare transport (expected auto, quic, or h2)".into());
        }
        cfg.token = cfg
            .token
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        if cfg.mode == "named" && cfg.token.is_none() {
            return Err("Named Tunnel requires a Cloudflare Tunnel token".into());
        }
        if cfg.mode != "off" && !Self::cf_supported() {
            return Err(
                "Cloudflare Tunnel is not included in this build; install the -full binary".into(),
            );
        }
        if self.config.bind_disabled() && cfg.mode == "off" && !self.effective_ts_config().enabled
        {
            return Err(
                "Cannot disable the only active remote tunnel while LAN listener (ROUTE_HOST=none) is disabled"
                    .into(),
            );
        }

        self.db
            .set_cf_config(&cfg)
            .map_err(|e| format!("save cloudflare config: {e}"))?;

        let mut slot = self.cf_slot.lock().await;
        stop_slot(&mut slot).await;

        if cfg.mode == "off" {
            let mut live = self.cf_live.lock().unwrap();
            live.generation = live.generation.wrapping_add(1);
            live.state = "stopped".into();
            live.quick_url = None;
            live.hostnames.clear();
            live.last_error = None;
        } else {
            self.spawn_cf_in_slot(&mut slot, &cfg);
        }
        drop(slot);

        Ok(self.snapshot())
    }

    pub async fn apply_tailscale(
        &self,
        mut cfg: TailscaleStoredConfig,
    ) -> Result<TunnelsSnapshot, String> {
        cfg.hostname = cfg.hostname.trim().to_string();
        if cfg.hostname.is_empty() {
            cfg.hostname = "route-rs".into();
        }
        if cfg.port == 0 {
            cfg.port = self.config.port;
        }
        cfg.auth_key = cfg
            .auth_key
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        cfg.control_url = cfg.control_url.trim().to_string();
        if cfg.control_url.is_empty() {
            cfg.control_url = "https://controlplane.tailscale.com".into();
        }

        if cfg.enabled && !Self::ts_supported() {
            return Err(
                "Tailscale Mesh is not included in this build; install the -full binary".into(),
            );
        }
        if self.config.bind_disabled()
            && !cfg.enabled
            && self.effective_cf_config().mode == "off"
        {
            return Err(
                "Cannot disable the only active remote tunnel while LAN listener (ROUTE_HOST=none) is disabled"
                    .into(),
            );
        }

        self.db
            .set_ts_config(&cfg)
            .map_err(|e| format!("save tailscale config: {e}"))?;

        let mut slot = self.ts_slot.lock().await;
        stop_slot(&mut slot).await;

        if !cfg.enabled {
            let mut live = self.ts_live.lock().unwrap();
            live.generation = live.generation.wrapping_add(1);
            live.state = "stopped".into();
            live.login_url = None;
            live.addresses.clear();
            live.last_error = None;
        } else {
            self.spawn_ts_in_slot(&mut slot, &cfg);
        }
        drop(slot);

        Ok(self.snapshot())
    }

    pub async fn reset_tailscale_identity(&self) -> Result<TunnelsSnapshot, String> {
        let cfg = self.effective_ts_config();
        let mut slot = self.ts_slot.lock().await;
        stop_slot(&mut slot).await;

        match std::fs::remove_file(&self.config.ts_identity) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("remove tailscale identity: {e}")),
        }

        {
            let mut live = self.ts_live.lock().unwrap();
            live.generation = live.generation.wrapping_add(1);
            live.state = "stopped".into();
            live.login_url = None;
            live.addresses.clear();
            live.last_error = None;
        }

        if cfg.enabled && Self::ts_supported() {
            self.spawn_ts_in_slot(&mut slot, &cfg);
        }
        drop(slot);

        Ok(self.snapshot())
    }

    pub async fn shutdown_all(&self) {
        {
            let mut slot = self.cf_slot.lock().await;
            stop_slot(&mut slot).await;
            let mut live = self.cf_live.lock().unwrap();
            live.generation = live.generation.wrapping_add(1);
            live.state = "stopped".into();
        }
        {
            let mut slot = self.ts_slot.lock().await;
            stop_slot(&mut slot).await;
            let mut live = self.ts_live.lock().unwrap();
            live.generation = live.generation.wrapping_add(1);
            live.state = "stopped".into();
        }
        *self.router.lock().unwrap() = None;
    }
}

#[cfg(any(feature = "cloudflare-tunnel", feature = "tailscale-mesh"))]
async fn wait_shutdown(mut shutdown: watch::Receiver<bool>) {
    while !*shutdown.borrow_and_update() {
        if shutdown.changed().await.is_err() {
            break;
        }
    }
}

#[cfg(feature = "cloudflare-tunnel")]
mod cf {
    use std::path::Path;
    use std::sync::{Arc, Mutex as StdMutex};

    use libcfd::{
        AxumOrigin, EdgeConnector, EdgeOptions, NamedTunnel, Origin, QuickTunnelOptions,
        RemoteConfiguration, Transport, Tunnel,
    };
    use tokio::sync::watch;

    use super::{CfLiveState, wait_shutdown};

    pub(super) async fn run_tunnel(
        token_or_path: Option<String>,
        quick: bool,
        transport_name: &str,
        router: axum::Router,
        shutdown: watch::Receiver<bool>,
        live: Arc<StdMutex<CfLiveState>>,
        generation: u64,
    ) -> Result<(), String> {
        let transport = match transport_name.trim().to_ascii_lowercase().as_str() {
            "h2" | "http2" => Transport::H2,
            "quic" => Transport::Quic,
            _ => Transport::Auto,
        };

        let mut delay_secs = 5u64;
        loop {
            if *shutdown.borrow() {
                let mut st = live.lock().unwrap();
                if st.generation == generation {
                    st.state = "stopped".into();
                }
                return Ok(());
            }

            {
                let mut st = live.lock().unwrap();
                if st.generation == generation {
                    st.state = "starting".into();
                    if token_or_path.is_none() {
                        st.quick_url = None;
                    }
                    st.hostnames.clear();
                }
            }

            let live_cfg = Arc::clone(&live);
            let live_conn = Arc::clone(&live);
            let live_url = Arc::clone(&live);

            let step = async {
                let (tunnel, label) = if let Some(ref spec) = token_or_path {
                    let path = Path::new(spec);
                    let named = if path.is_file() {
                        NamedTunnel::from_credentials_file(path)
                    } else {
                        NamedTunnel::from_token(spec)
                    }
                    .map_err(|e| format!("cloudflare tunnel credentials: {e}"))?;
                    let id = named.tunnel_identifier.clone();
                    (Tunnel::named(named), format!("named tunnel {id}"))
                } else if quick {
                    let qt = libcfd::create_quick_tunnel(&QuickTunnelOptions::default())
                        .await
                        .map_err(|e| format!("create quick tunnel: {e}"))?;
                    let url = qt.url().to_string();
                    eprintln!("route-rs cloudflare quick url: {url}");
                    {
                        let mut st = live_url.lock().unwrap();
                        if st.generation == generation {
                            st.quick_url = Some(url.clone());
                        }
                    }
                    (Tunnel::quick(qt), url)
                } else {
                    return Ok(());
                };

                let on_cfg = Arc::new(move |cfg: RemoteConfiguration| {
                    for h in &cfg.hostnames {
                        eprintln!("route-rs cloudflare routed: https://{h}");
                    }
                    let mut st = live_cfg.lock().unwrap();
                    if st.generation == generation {
                        st.hostnames = cfg.hostnames.clone();
                    }
                });
                let on_conn = Arc::new(move || {
                    eprintln!("route-rs cloudflare edge connected");
                    let mut st = live_conn.lock().unwrap();
                    if st.generation == generation {
                        st.state = "connected".into();
                        st.last_error = None;
                    }
                });
                eprintln!("route-rs starting cloudflare edge connector ({label})");
                let connector = EdgeConnector::new(EdgeOptions {
                    transport,
                    on_remote_configuration: Some(on_cfg),
                    on_connected: Some(on_conn),
                    ..EdgeOptions::default()
                });
                connector
                    .run(
                        tunnel,
                        Origin::http(AxumOrigin::new(router.clone())),
                        wait_shutdown(shutdown.clone()),
                    )
                    .await
                    .map_err(|e| format!("cloudflare tunnel error: {e}"))
            };

            match step.await {
                Ok(()) => {
                    let mut st = live.lock().unwrap();
                    if st.generation == generation {
                        st.state = "stopped".into();
                    }
                    return Ok(());
                }
                Err(err) => {
                    if token_or_path.is_some()
                        && err.starts_with("cloudflare tunnel credentials:")
                    {
                        return Err(err);
                    }
                    if *shutdown.borrow() {
                        let mut st = live.lock().unwrap();
                        if st.generation == generation {
                            st.state = "stopped".into();
                        }
                        return Ok(());
                    }
                    {
                        let mut st = live.lock().unwrap();
                        if st.generation == generation {
                            st.state = "error".into();
                            st.last_error = Some(err.clone());
                        }
                    }
                    eprintln!("route-rs {err}; retrying in {delay_secs}s");
                    tokio::select! {
                        _ = tokio::time::sleep(std::time::Duration::from_secs(delay_secs)) => {}
                        _ = wait_shutdown(shutdown.clone()) => return Ok(()),
                    }
                    delay_secs = (delay_secs * 2).min(60);
                }
            }
        }
    }
}

#[cfg(feature = "tailscale-mesh")]
mod ts {
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex as StdMutex};

    use mesh::driver::{Config, Limits, MeshError, Node};
    use mesh::keys::NodeIdentity;
    use tokio::sync::watch;

    use super::{TsLiveState, wait_shutdown};

    pub fn load_or_create_identity(path: &Path) -> Result<NodeIdentity, String> {
        if path.is_file() {
            let bytes = std::fs::read(path)
                .map_err(|e| format!("read tailscale identity {}: {e}", path.display()))?;
            return serde_json::from_slice(&bytes)
                .map_err(|e| format!("parse tailscale identity {}: {e}", path.display()));
        }
        let identity = NodeIdentity::generate();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("create dir {}: {e}", parent.display()))?;
        }
        let json = serde_json::to_vec_pretty(&identity)
            .map_err(|e| format!("serialize tailscale identity: {e}"))?;
        #[cfg(unix)]
        {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)
                .map_err(|e| format!("create tailscale identity {}: {e}", path.display()))?;
            f.write_all(&json)
                .map_err(|e| format!("write tailscale identity {}: {e}", path.display()))?;
        }
        #[cfg(not(unix))]
        {
            std::fs::write(path, &json)
                .map_err(|e| format!("write tailscale identity {}: {e}", path.display()))?;
        }
        Ok(identity)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn run_tailscale(
        control_url: String,
        hostname: String,
        auth_key: Option<String>,
        identity_path: PathBuf,
        port: u16,
        low_ram: bool,
        router: axum::Router,
        shutdown: watch::Receiver<bool>,
        live: Arc<StdMutex<TsLiveState>>,
        generation: u64,
    ) -> Result<(), String> {
        let identity = load_or_create_identity(&identity_path)?;
        let mut delay_secs = 5u64;
        let mut last_login_url: Option<String> = None;

        loop {
            if *shutdown.borrow() {
                let mut st = live.lock().unwrap();
                if st.generation == generation {
                    st.state = "stopped".into();
                }
                return Ok(());
            }

            {
                let mut st = live.lock().unwrap();
                if st.generation == generation && st.state != "needs_login" {
                    st.state = "starting".into();
                }
            }

            let cfg = Config {
                control_url: control_url.clone(),
                identity: identity.clone(),
                auth_key: auth_key.clone(),
                hostname: hostname.clone(),
                ephemeral: false,
                tags: Vec::new(),
                direct: true,
                limits: if low_ram {
                    Limits::small()
                } else {
                    Limits::default()
                },
            };

            let mut needs_login_wait = false;
            match Node::start(cfg).await {
                Ok(node) => {
                    delay_secs = 5;
                    last_login_url = None;
                    let addrs: Vec<String> = node
                        .addresses()
                        .iter()
                        .map(|ip| match ip {
                            std::net::IpAddr::V4(v4) => format!("http://{v4}:{port}"),
                            std::net::IpAddr::V6(v6) => format!("http://[{v6}]:{port}"),
                        })
                        .collect();
                    eprintln!(
                        "route-rs tailscale connected as '{hostname}' ({})",
                        addrs.join(", ")
                    );
                    {
                        let mut st = live.lock().unwrap();
                        if st.generation == generation {
                            st.state = "connected".into();
                            st.addresses = addrs;
                            st.login_url = None;
                            st.last_error = None;
                        }
                    }

                    match node.listen(port) {
                        Ok(mut listener) => loop {
                            tokio::select! {
                                accepted = listener.accept() => match accepted {
                                    Ok((stream, _remote)) => {
                                        let app = router.clone();
                                        tokio::spawn(async move {
                                            let io = hyper_util::rt::TokioIo::new(stream);
                                            let svc = hyper::service::service_fn(
                                                move |req: hyper::Request<hyper::body::Incoming>| {
                                                    let app = app.clone();
                                                    async move {
                                                        tower::ServiceExt::oneshot(
                                                            app,
                                                            req.map(axum::body::Body::new),
                                                        )
                                                        .await
                                                    }
                                                },
                                            );
                                            let _ = hyper::server::conn::http1::Builder::new()
                                                .serve_connection(io, svc)
                                                .await;
                                        });
                                    }
                                    Err(err) => {
                                        let msg = format!("tailscale accept error: {err}");
                                        eprintln!("route-rs {msg}");
                                        let mut st = live.lock().unwrap();
                                        if st.generation == generation {
                                            st.state = "error".into();
                                            st.last_error = Some(msg);
                                        }
                                        break;
                                    }
                                },
                                _ = wait_shutdown(shutdown.clone()) => {
                                    let mut st = live.lock().unwrap();
                                    if st.generation == generation {
                                        st.state = "stopped".into();
                                    }
                                    return Ok(());
                                }
                            }
                        },
                        Err(err) => {
                            let msg = format!("tailscale listen(:{port}) error: {err}");
                            eprintln!("route-rs {msg}");
                            let mut st = live.lock().unwrap();
                            if st.generation == generation {
                                st.state = "error".into();
                                st.last_error = Some(msg);
                            }
                        }
                    }
                }
                Err(MeshError::NeedsLogin(Some(url))) => {
                    needs_login_wait = true;
                    delay_secs = 5;
                    if last_login_url.as_deref() != Some(url.as_str()) {
                        eprintln!(
                            "route-rs tailscale needs authorization; open: {url} (or set ROUTE_TS_AUTH_KEY)"
                        );
                        last_login_url = Some(url.clone());
                    }
                    let mut st = live.lock().unwrap();
                    if st.generation == generation {
                        st.state = "needs_login".into();
                        st.login_url = Some(url);
                        st.addresses.clear();
                        st.last_error = None;
                    }
                }
                Err(MeshError::NeedsLogin(None)) => {
                    needs_login_wait = true;
                    delay_secs = 5;
                    eprintln!("route-rs tailscale needs authorization; set ROUTE_TS_AUTH_KEY");
                    let mut st = live.lock().unwrap();
                    if st.generation == generation {
                        st.state = "needs_login".into();
                        st.login_url = None;
                        st.addresses.clear();
                        st.last_error = Some("Authorization required; set Pre-Auth Key".into());
                    }
                }
                Err(err) => {
                    let msg = format!("tailscale error: {err}");
                    eprintln!("route-rs {msg}; retrying in {delay_secs}s");
                    let mut st = live.lock().unwrap();
                    if st.generation == generation {
                        st.state = "error".into();
                        st.last_error = Some(msg);
                    }
                }
            }

            let wait = if needs_login_wait { 5 } else { delay_secs };
            tokio::select! {
                _ = tokio::time::sleep(std::time::Duration::from_secs(wait)) => {}
                _ = wait_shutdown(shutdown.clone()) => {
                    let mut st = live.lock().unwrap();
                    if st.generation == generation {
                        st.state = "stopped".into();
                    }
                    return Ok(());
                }
            }
            if !needs_login_wait {
                delay_secs = (delay_secs * 2).min(60);
            }
        }
    }
}
