//! Local llama.cpp / Ollama / LM Studio manager (proxy + optional managed `llama-server` process).

use std::process::Stdio;
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result, anyhow};
use serde::Serialize;
use serde_json::Value;
use tokio::process::{Child, Command};

use crate::db::{Db, LocalLlmConfig};
use crate::proxy::ProxyPool;

#[derive(Clone, Debug, Serialize)]
pub struct LocalLlmStatus {
    pub config: LocalLlmConfig,
    pub managed_running: bool,
    pub managed_pid: Option<u32>,
    pub reachable: bool,
    pub discovered_models: Vec<String>,
    pub last_error: Option<String>,
}

pub struct LocalLlmManager {
    db: Arc<Db>,
    proxies: Arc<ProxyPool>,
    child: Mutex<Option<Child>>,
    last_error: Mutex<Option<String>>,
}

impl LocalLlmManager {
    pub fn new(db: Arc<Db>, proxies: Arc<ProxyPool>) -> Self {
        Self {
            db,
            proxies,
            child: Mutex::new(None),
            last_error: Mutex::new(None),
        }
    }

    pub fn config(&self) -> LocalLlmConfig {
        self.db.get_local_llm_config()
    }

    pub fn save_config(&self, cfg: &LocalLlmConfig) -> Result<()> {
        self.db.set_local_llm_config(cfg)
    }

    pub fn start_managed(&self) -> Result<u32> {
        let cfg = self.config();
        if cfg.model_path.trim().is_empty() {
            return Err(anyhow!(
                "Set model_path to a .gguf file before starting managed llama-server"
            ));
        }
        self.stop_managed();

        let bin = if cfg.binary_path.trim().is_empty() {
            "llama-server"
        } else {
            cfg.binary_path.trim()
        };

        let mut cmd = Command::new(bin);
        cmd.arg("-m")
            .arg(cfg.model_path.trim())
            .arg("--host")
            .arg(if cfg.host.trim().is_empty() {
                "127.0.0.1"
            } else {
                cfg.host.trim()
            })
            .arg("--port")
            .arg(cfg.port.to_string())
            .arg("-c")
            .arg(cfg.ctx_size.max(512).to_string())
            .arg("-ngl")
            .arg(cfg.gpu_layers.to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true);

        for tok in cfg.extra_args.split_whitespace() {
            cmd.arg(tok);
        }

        let child = cmd
            .spawn()
            .with_context(|| format!("failed to spawn `{bin}` (is llama-server on PATH?)"))?;
        let pid = child.id().unwrap_or(0);
        *self.child.lock().unwrap() = Some(child);
        *self.last_error.lock().unwrap() = None;
        Ok(pid)
    }

    pub fn stop_managed(&self) {
        let mut guard = self.child.lock().unwrap();
        if let Some(mut c) = guard.take() {
            let _ = c.start_kill();
        }
    }

    fn managed_pid(&self) -> Option<u32> {
        let mut guard = self.child.lock().unwrap();
        if let Some(c) = guard.as_mut() {
            match c.try_wait() {
                Ok(None) => return c.id(),
                Ok(Some(_)) | Err(_) => {
                    *guard = None;
                }
            }
        }
        None
    }

    pub async fn discover_models(&self) -> (bool, Vec<String>, Option<String>) {
        let cfg = self.config();
        let base = cfg.base_url.trim().trim_end_matches('/');
        if base.is_empty() {
            return (false, Vec::new(), Some("base_url is empty".into()));
        }
        let url = format!("{base}/models");
        let Ok((client, _)) = self.proxies.client_for(None) else {
            return (false, Vec::new(), Some("http client error".into()));
        };
        let mut req = client.get(&url).timeout(std::time::Duration::from_secs(3));
        if !cfg.api_key.trim().is_empty() {
            req = req.header("Authorization", format!("Bearer {}", cfg.api_key.trim()));
        }
        match req.send().await {
            Ok(r) if r.status().is_success() => {
                let mut models = Vec::new();
                if let Ok(v) = r.json::<Value>().await
                    && let Some(arr) = v.get("data").and_then(|d| d.as_array())
                {
                    for item in arr {
                        if let Some(id) = item.get("id").and_then(|x| x.as_str()) {
                            models.push(id.to_string());
                        }
                    }
                }
                (true, models, None)
            }
            Ok(r) => (false, Vec::new(), Some(format!("HTTP {}", r.status()))),
            Err(e) => (false, Vec::new(), Some(e.to_string())),
        }
    }

    pub async fn status(&self) -> LocalLlmStatus {
        let config = self.config();
        let managed_pid = self.managed_pid();
        let (reachable, discovered_models, probe_err) = self.discover_models().await;
        let last_err = self.last_error.lock().unwrap().clone().or(probe_err);
        LocalLlmStatus {
            config,
            managed_running: managed_pid.is_some(),
            managed_pid,
            reachable,
            discovered_models,
            last_error: last_err,
        }
    }
}
