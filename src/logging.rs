//! Dual SQLite + JSONL request logger with live broadcast channel for the Dark Holo Web UI.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use tokio::sync::broadcast;

use crate::db::{Db, RequestLog};

pub struct LogHub {
    db: Arc<Db>,
    jsonl_path: PathBuf,
    jsonl_lock: Mutex<()>,
    tx: broadcast::Sender<RequestLog>,
    pub log_payloads: bool,
}

impl LogHub {
    pub fn new(db: Arc<Db>, data_dir: &PathBuf, log_payloads: bool) -> Self {
        let _ = std::fs::create_dir_all(data_dir);
        let (tx, _) = broadcast::channel(256);
        Self {
            db,
            jsonl_path: data_dir.join("requests.jsonl"),
            jsonl_lock: Mutex::new(()),
            tx,
            log_payloads,
        }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<RequestLog> {
        self.tx.subscribe()
    }

    pub fn record(&self, mut entry: RequestLog) {
        if !self.log_payloads {
            entry.request_body = None;
            entry.response_body = None;
        } else {
            // Keep stored payloads bounded so giant base64 images don't bloat SQLite.
            entry.request_body = entry.request_body.map(|s| truncate_utf8(&s, 32_768));
            entry.response_body = entry.response_body.map(|s| truncate_utf8(&s, 32_768));
        }

        if let Err(e) = self.db.insert_log(&entry) {
            tracing::warn!("sqlite log insert failed: {e}");
        }

        // Append compact line to rotating JSONL file (rotate at 10 MB).
        if let Ok(_guard) = self.jsonl_lock.lock() {
            if let Ok(meta) = std::fs::metadata(&self.jsonl_path)
                && meta.len() > 10 * 1024 * 1024
            {
                let rotated = self.jsonl_path.with_extension("jsonl.1");
                let _ = std::fs::rename(&self.jsonl_path, rotated);
            }
            if let Ok(mut f) = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.jsonl_path)
                && let Ok(line) = serde_json::to_string(&entry)
            {
                let _ = writeln!(f, "{line}");
            }
        }

        // Broadcast lightweight copy (without huge bodies) to live Web UI subscribers.
        let mut live = entry;
        live.request_body = None;
        live.response_body = None;
        let _ = self.tx.send(live);
    }
}

fn truncate_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}… [truncated {} bytes]", &s[..end], s.len() - end)
}
