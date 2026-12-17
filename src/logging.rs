//! Dual SQLite + JSONL request logger with a non-blocking batched background writer
//! and live broadcast channel for the Dark Holo Web UI.

use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, RecvTimeoutError, SyncSender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::Utc;
use tokio::sync::broadcast;

use crate::db::{Db, RequestLog};

enum WriteEvent {
    Log(Box<RequestLog>),
    KeyHit { id: String, ts: i64 },
    Flush(SyncSender<()>),
}

pub struct LogHub {
    write_tx: SyncSender<WriteEvent>,
    tx: broadcast::Sender<RequestLog>,
    pub log_payloads: bool,
    // Keep handle alive for thread lifetime visibility; channel drop flushes cleanly.
    _writer_handle: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl LogHub {
    #[allow(dead_code)]
    pub fn new(db: Arc<Db>, data_dir: &Path, log_payloads: bool) -> Self {
        Self::new_with_options(db, data_dir, log_payloads, true, false)
    }

    pub fn new_with_options(
        db: Arc<Db>,
        log_dir: &Path,
        log_payloads: bool,
        jsonl_enabled: bool,
        low_ram: bool,
    ) -> Self {
        if jsonl_enabled {
            let _ = std::fs::create_dir_all(log_dir);
        }
        let jsonl_path = log_dir.join("requests.jsonl");
        let (tx, _) = broadcast::channel(if low_ram { 32 } else { 256 });
        let (write_tx, write_rx) = mpsc::sync_channel(if low_ram { 512 } else { 2048 });

        let handle = std::thread::Builder::new()
            .name("route-db-writer".into())
            .stack_size(512 * 1024)
            .spawn(move || {
                run_writer_loop(db, jsonl_path, jsonl_enabled, write_rx);
            })
            .expect("spawn route-db-writer thread");

        Self {
            write_tx,
            tx,
            log_payloads,
            _writer_handle: Mutex::new(Some(handle)),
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

        // Broadcast lightweight copy (without huge bodies) to live Web UI subscribers immediately.
        let mut live = entry.clone();
        live.request_body = None;
        live.response_body = None;
        let _ = self.tx.send(live);

        if let Err(e) = self.write_tx.try_send(WriteEvent::Log(Box::new(entry))) {
            tracing::warn!("background log queue skipped write: {e}");
        }
    }

    pub fn record_key_hit(&self, key_id: String) {
        let ev = WriteEvent::KeyHit {
            id: key_id,
            ts: Utc::now().timestamp(),
        };
        let _ = self.write_tx.try_send(ev);
    }

    pub fn flush(&self) {
        let (ack_tx, ack_rx) = mpsc::sync_channel(1);
        if self.write_tx.send(WriteEvent::Flush(ack_tx)).is_ok() {
            let _ = ack_rx.recv_timeout(Duration::from_secs(2));
        }
    }
}

fn push_event(
    ev: WriteEvent,
    batch_logs: &mut Vec<RequestLog>,
    key_hits: &mut HashMap<String, (i64, i64)>,
    flush_waiters: &mut Vec<SyncSender<()>>,
) -> bool {
    match ev {
        WriteEvent::Log(log) => {
            batch_logs.push(*log);
            false
        }
        WriteEvent::KeyHit { id, ts } => {
            let entry = key_hits.entry(id).or_insert((ts, 0));
            if ts > entry.0 {
                entry.0 = ts;
            }
            entry.1 += 1;
            false
        }
        WriteEvent::Flush(tx) => {
            flush_waiters.push(tx);
            true
        }
    }
}

fn flush_batch_to_disk(
    db: &Db,
    jsonl_path: &PathBuf,
    jsonl_enabled: bool,
    batch_logs: &mut Vec<RequestLog>,
    key_hits: &mut HashMap<String, (i64, i64)>,
    flush_waiters: &mut Vec<SyncSender<()>>,
) {
    if !batch_logs.is_empty() || !key_hits.is_empty() {
        let hits_vec: Vec<(String, i64, i64)> = key_hits
            .drain()
            .map(|(id, (last_ts, count))| (id, last_ts, count))
            .collect();
        if let Err(e) = db.flush_write_batch(batch_logs, &hits_vec) {
            tracing::warn!("sqlite batch flush failed: {e}");
        }

        if jsonl_enabled && !batch_logs.is_empty() {
            if let Ok(meta) = std::fs::metadata(jsonl_path)
                && meta.len() > 10 * 1024 * 1024
            {
                let rotated = jsonl_path.with_extension("jsonl.1");
                let _ = std::fs::rename(jsonl_path, rotated);
            }
            if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(jsonl_path) {
                for entry in batch_logs.iter() {
                    if let Ok(line) = serde_json::to_string(entry) {
                        let _ = writeln!(f, "{line}");
                    }
                }
            }
        }
        batch_logs.clear();
    }

    for waiter in flush_waiters.drain(..) {
        let _ = waiter.send(());
    }
}

fn run_writer_loop(
    db: Arc<Db>,
    jsonl_path: PathBuf,
    jsonl_enabled: bool,
    rx: mpsc::Receiver<WriteEvent>,
) {
    let mut batch_logs = Vec::with_capacity(64);
    let mut key_hits: HashMap<String, (i64, i64)> = HashMap::new();
    let mut flush_waiters: Vec<SyncSender<()>> = Vec::new();

    loop {
        let first = match rx.recv() {
            Ok(ev) => ev,
            Err(_) => break,
        };
        let mut flush_now = push_event(first, &mut batch_logs, &mut key_hits, &mut flush_waiters);
        let mut count = 1usize;
        let mut disconnected = false;
        let deadline = Instant::now() + Duration::from_millis(250);

        while !flush_now && count < 64 {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                break;
            }
            match rx.recv_timeout(rem) {
                Ok(ev) => {
                    count += 1;
                    flush_now = push_event(ev, &mut batch_logs, &mut key_hits, &mut flush_waiters);
                }
                Err(RecvTimeoutError::Timeout) => break,
                Err(RecvTimeoutError::Disconnected) => {
                    disconnected = true;
                    break;
                }
            }
        }

        if flush_now {
            while let Ok(more) = rx.try_recv() {
                push_event(more, &mut batch_logs, &mut key_hits, &mut flush_waiters);
            }
        }

        flush_batch_to_disk(
            &db,
            &jsonl_path,
            jsonl_enabled,
            &mut batch_logs,
            &mut key_hits,
            &mut flush_waiters,
        );

        if disconnected {
            break;
        }
    }

    while let Ok(more) = rx.try_recv() {
        push_event(more, &mut batch_logs, &mut key_hits, &mut flush_waiters);
    }
    flush_batch_to_disk(
        &db,
        &jsonl_path,
        jsonl_enabled,
        &mut batch_logs,
        &mut key_hits,
        &mut flush_waiters,
    );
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

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn background_log_and_key_hit_batch_flush() {
        let dir = std::env::temp_dir().join(format!("route_rs_loghub_{}", Uuid::new_v4()));
        let db = Arc::new(Db::open_with_options(&dir.join("state.db"), true, 100).unwrap());
        let key = db.create_gateway_key("AsyncKey", Some("rr-sk-loghub-test")).unwrap();
        let hub = LogHub::new_with_options(Arc::clone(&db), &dir, false, false, true);

        for _ in 0..3 {
            hub.record_key_hit(key.id.clone());
        }
        hub.record(RequestLog {
            id: Uuid::new_v4().to_string(),
            ts: 12345,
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
            latency_ms: 42,
            ttft_ms: Some(12),
            input_tokens: 5,
            output_tokens: 9,
            error: None,
            request_body: Some("req".into()),
            response_body: Some("resp".into()),
        });

        hub.flush();

        let keys = db.list_gateway_keys().unwrap();
        assert_eq!(keys[0].request_count, 3);
        let logs = db.list_logs(10, None, true).unwrap();
        assert_eq!(logs.len(), 1);
        assert_eq!(logs[0].latency_ms, 42);
        // log_payloads = false stripped bodies before flush
        assert!(logs[0].request_body.is_none());

        let _ = std::fs::remove_dir_all(dir);
    }
}
