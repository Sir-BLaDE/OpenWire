use std::collections::{HashMap, HashSet, VecDeque};
use std::io::Read;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use openwire_core::models::{AppReputation, ReputationState};

const REQUEST_SPACING: Duration = Duration::from_secs(16); // ~4/min free tier
const QUEUE_CAPACITY: usize = 512;

struct Shared {
    by_path: Mutex<HashMap<String, AppReputation>>,
    queue: Mutex<VecDeque<String>>,
    condvar: Condvar,
    inflight: Mutex<HashSet<String>>,
    api_key: Mutex<String>,
    disposed: AtomicBool,
}

/// Optional VirusTotal file-reputation lookups on a single background worker,
/// paced to the public free tier. Port of `ReputationService.cs`.
pub struct ReputationService {
    shared: Arc<Shared>,
    worker: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl Default for ReputationService {
    fn default() -> Self {
        Self::new()
    }
}

impl ReputationService {
    pub fn new() -> Self {
        let shared = Arc::new(Shared {
            by_path: Mutex::new(HashMap::new()),
            queue: Mutex::new(VecDeque::new()),
            condvar: Condvar::new(),
            inflight: Mutex::new(HashSet::new()),
            api_key: Mutex::new(String::new()),
            disposed: AtomicBool::new(false),
        });
        let worker_shared = shared.clone();
        let worker = std::thread::Builder::new()
            .name("OpenWire-Reputation".to_string())
            .spawn(move || worker_loop(&worker_shared));
        Self {
            shared,
            worker: Mutex::new(worker.ok()),
        }
    }

    pub fn enabled(&self) -> bool {
        !self.shared.api_key.lock().unwrap().is_empty()
    }

    /// Update the API key (empty disables the integration).
    pub fn set_api_key(&self, key: Option<&str>) {
        *self.shared.api_key.lock().unwrap() = key.unwrap_or("").trim().to_string();
    }

    /// Cached reputation for a binary, kicking off a background lookup the
    /// first time it's seen. None when disabled.
    pub fn get(&self, path: Option<&str>) -> Option<AppReputation> {
        let path = path.filter(|p| !p.is_empty())?;
        let key = path.to_lowercase();
        if let Some(cached) = self.shared.by_path.lock().unwrap().get(&key) {
            return Some(cached.clone());
        }
        if !self.enabled() {
            return None;
        }
        let scanning = AppReputation {
            state: ReputationState::Scanning,
            ..Default::default()
        };
        let inserted = {
            let mut by_path = self.shared.by_path.lock().unwrap();
            by_path.entry(key.clone()).or_insert_with(|| {
                self.enqueue(path);
                scanning.clone()
            });
            by_path.get(&key).cloned().unwrap_or(scanning.clone())
        };
        Some(inserted)
    }

    fn enqueue(&self, path: &str) {
        let key = path.to_lowercase();
        {
            let mut inflight = self.shared.inflight.lock().unwrap();
            if !inflight.insert(key.clone()) {
                return;
            }
        }
        let mut queue = self.shared.queue.lock().unwrap();
        if queue.len() >= QUEUE_CAPACITY {
            drop(queue);
            self.shared.inflight.lock().unwrap().remove(&key);
            return;
        }
        queue.push_back(path.to_string());
        self.shared.condvar.notify_one();
    }

    pub fn dispose(&self) {
        self.shared.disposed.store(true, Ordering::Relaxed);
        self.shared.condvar.notify_all();
        if let Some(handle) = self.worker.lock().unwrap().take() {
            let _ = handle.join();
        }
    }
}

impl Drop for ReputationService {
    fn drop(&mut self) {
        self.dispose();
    }
}

fn worker_loop(shared: &Arc<Shared>) {
    loop {
        let path = {
            let mut queue = shared.queue.lock().unwrap();
            loop {
                if shared.disposed.load(Ordering::Relaxed) {
                    return;
                }
                if let Some(path) = queue.pop_front() {
                    break path;
                }
                queue = shared.condvar.wait(queue).unwrap();
            }
        };
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            process_path(shared, &path);
        }));
        if result.is_err() {
            insert(shared, &path, AppReputation {
                state: ReputationState::Error,
                detail: "worker panicked".to_string(),
                ..Default::default()
            });
        }
        shared
            .inflight
            .lock()
            .unwrap()
            .remove(&path.to_lowercase());
        // Pace requests (~16 s between them), interruptible by dispose.
        let mut waited = Duration::ZERO;
        while waited < REQUEST_SPACING && !shared.disposed.load(Ordering::Relaxed) {
            std::thread::sleep(Duration::from_millis(100));
            waited += Duration::from_millis(100);
        }
        if shared.disposed.load(Ordering::Relaxed) {
            return;
        }
    }
}

fn insert(shared: &Shared, path: &str, rep: AppReputation) {
    shared
        .by_path
        .lock()
        .unwrap()
        .insert(path.to_lowercase(), rep);
}

fn process_path(shared: &Arc<Shared>, path: &str) {
    let api_key = shared.api_key.lock().unwrap().clone();
    if api_key.is_empty() {
        insert(shared, path, AppReputation::default());
        return;
    }
    let sha = match compute_sha256_hex(path) {
        Ok(sha) => sha,
        Err(ex) => {
            insert(shared, path, AppReputation {
                state: ReputationState::Error,
                detail: format!("hash: {ex}"),
                ..Default::default()
            });
            return;
        }
    };
    let agent = ureq::Agent::new_with_config(
        ureq::config::Config::builder()
            .timeout_global(Some(Duration::from_secs(20)))
            .http_status_as_error(false)
            .build(),
    );
    let response = agent
        .get(&format!("https://www.virustotal.com/api/v3/files/{sha}"))
        .header("x-apikey", api_key.as_str())
        .header("User-Agent", "OpenWire/0.1")
        .call();
    let rep = match response {
        Ok(mut response) => {
            let status = response.status().as_u16();
            match status {
                404 => AppReputation {
                    state: ReputationState::NotFound,
                    sha256: sha.clone(),
                    ..Default::default()
                },
                401 => AppReputation {
                    state: ReputationState::Error,
                    sha256: sha.clone(),
                    detail: "invalid API key".to_string(),
                    ..Default::default()
                },
                429 => AppReputation {
                    state: ReputationState::Error,
                    sha256: sha.clone(),
                    detail: "quota exceeded".to_string(),
                    ..Default::default()
                },
                200..=299 => {
                    let body = response.body_mut().read_to_string().unwrap_or_default();
                    parse_reputation(&body, &sha)
                }
                _ => AppReputation {
                    state: ReputationState::Error,
                    sha256: sha.clone(),
                    detail: format!("HTTP {status}"),
                    ..Default::default()
                },
            }
        }
        Err(ex) => AppReputation {
            state: ReputationState::Error,
            sha256: sha.clone(),
            detail: ex.to_string(),
            ..Default::default()
        },
    };
    insert(shared, path, rep);
}

fn parse_reputation(json: &str, sha: &str) -> AppReputation {
    let parse = || -> Result<AppReputation, String> {
        let doc: serde_json::Value = serde_json::from_str(json).map_err(|e| e.to_string())?;
        let stats = doc
            .get("data")
            .and_then(|d| d.get("attributes"))
            .and_then(|a| a.get("last_analysis_stats"))
            .ok_or_else(|| "missing last_analysis_stats".to_string())?;
        let read = |k: &str| -> Result<i64, String> {
            match stats.get(k) {
                Some(serde_json::Value::Number(n)) => n
                    .as_i64()
                    .ok_or_else(|| format!("{k} is not an integer")),
                _ => Ok(0),
            }
        };
        let malicious = read("malicious")?;
        let suspicious = read("suspicious")?;
        let total = malicious + suspicious + read("harmless")? + read("undetected")? + read("timeout")?;
        Ok(AppReputation {
            state: if malicious + suspicious > 0 {
                ReputationState::Flagged
            } else {
                ReputationState::Clean
            },
            malicious,
            suspicious,
            total,
            sha256: sha.to_string(),
            ..Default::default()
        })
    };
    match parse() {
        Ok(rep) => rep,
        Err(ex) => AppReputation {
            state: ReputationState::Error,
            sha256: sha.to_string(),
            detail: format!("parse: {ex}"),
            ..Default::default()
        },
    }
}

fn compute_sha256_hex(path: &str) -> Result<String, String> {
    use crate::storage::settings_secret_protector::Sha256Bcrypt;
    let mut file = std::fs::File::open(path).map_err(|e| e.to_string())?;
    let hasher = Sha256Bcrypt::new().map_err(|_| "hash init failed".to_string())?;
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        let read = file.read(&mut buffer).map_err(|e| e.to_string())?;
        if read == 0 {
            break;
        }
        hasher
            .update(&buffer[..read])
            .map_err(|_| "hash update failed".to_string())?;
    }
    let digest = hasher.finish().map_err(|_| "hash finish failed".to_string())?;
    Ok(digest.iter().map(|b| format!("{b:02x}")).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disabled_is_inert_and_scanning_flow_shape() {
        let service = ReputationService::new();
        assert!(!service.enabled());
        assert_eq!(service.get(Some(r"C:\Windows\System32\kernel32.dll")), None);
        service.set_api_key(Some("  fake-key  "));
        assert!(service.enabled());
        let first = service
            .get(Some(r"C:\Windows\System32\kernel32.dll"))
            .expect("scanning placeholder");
        assert_eq!(first.state, ReputationState::Scanning);
        service.dispose();
    }

    #[test]
    fn parse_stats() {
        let rep = parse_reputation(
            r#"{"data":{"attributes":{"last_analysis_stats":{"malicious":2,"suspicious":1,"harmless":60,"undetected":10,"timeout":0}}}}"#,
            "abc",
        );
        assert_eq!(rep.state, ReputationState::Flagged);
        assert_eq!(rep.total, 73);
        let bad = parse_reputation("not json", "abc");
        assert_eq!(bad.state, ReputationState::Error);
        assert!(bad.detail.starts_with("parse:"));
    }
}
