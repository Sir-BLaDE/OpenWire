use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use openwire_core::models::{BlocklistStatusItem, BlocklistSubscription};

use crate::storage::history_store::HistoryStore;

use super::blocklist_matcher::{parse_entries, MatchIndex};

const META_KEY: &str = "blocklist.meta";
const REFRESH_INTERVAL_SECONDS: i64 = 12 * 3600;

#[derive(Debug, Clone, Default)]
struct ListMeta {
    last_fetch_unix: i64,
    entry_count: i64,
    last_error: String,
}

/// Full blocklist subscription service: downloads, caches in SQLite and
/// rebuilds the match index. Port of `BlocklistService.cs` (the pure
/// parse/match core lives in `blocklist_matcher`).
pub struct Inner {
    store: Arc<HistoryStore>,
    subs: Mutex<Vec<BlocklistSubscription>>,
    meta: Mutex<HashMap<String, ListMeta>>,
    index: RwLock<MatchIndex>,
    refreshing: AtomicBool,
}

/// Shared handle: `configure` spawns background refresh work.
pub struct BlocklistService {
    inner: Arc<Inner>,
}

impl std::ops::Deref for BlocklistService {
    type Target = Inner;
    fn deref(&self) -> &Inner {
        &self.inner
    }
}

impl BlocklistService {
    pub fn new(store: Arc<HistoryStore>) -> Self {
        let meta = load_meta(&store);
        Self {
            inner: Arc::new(Inner {
                store,
                subs: Mutex::new(Vec::new()),
                meta: Mutex::new(meta),
                index: RwLock::new(MatchIndex::new()),
                refreshing: AtomicBool::new(false),
            }),
        }
    }

    pub fn configure(&self, subscriptions: Vec<BlocklistSubscription>) {
        self.inner.configure_inner(subscriptions, self.inner.clone());
    }
}

impl Inner {

    pub fn refreshing(&self) -> bool {
        self.refreshing.load(Ordering::Relaxed)
    }

    /// Push the current subscription set. Drops removed lists' caches,
    /// rebuilds the index and schedules a background refresh of stale lists.
    fn configure_inner(
        &self,
        subscriptions: Vec<BlocklistSubscription>,
        handle: Arc<Inner>,
    ) {
        {
            let mut meta = self.meta.lock().unwrap();
            let keep: std::collections::HashSet<String> = subscriptions
                .iter()
                .map(|s| s.id.to_lowercase())
                .collect();
            let removed: Vec<String> = meta
                .keys()
                .filter(|id| !keep.contains(&id.to_lowercase()))
                .cloned()
                .collect();
            for id in removed {
                let _ = self.store.delete_blocklist_entries(&id);
                meta.remove(&id);
            }
            *self.subs.lock().unwrap() = subscriptions;
            self.save_meta_locked(&meta);
        }
        // Fire-and-forget background: rebuild + refresh stale.
        std::thread::Builder::new()
            .name("OpenWire-Blocklist".to_string())
            .spawn(move || {
                handle.rebuild_index();
                handle.refresh(None, false);
            })
            .ok();
    }

    pub fn refresh(&self, list_id: Option<&str>, force: bool) {
        if self.refreshing.swap(true, Ordering::Relaxed) {
            return;
        }
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.refresh_inner(list_id, force);
        }));
        if result.is_err() {
            eprintln!("[Blocklist] refresh: panicked");
        }
        self.refreshing.store(false, Ordering::Relaxed);
    }

    fn refresh_inner(&self, list_id: Option<&str>, force: bool) {
        let now = unix_now();
        let targets: Vec<BlocklistSubscription> = self
            .subs
            .lock()
            .unwrap()
            .iter()
            .filter(|s| s.enabled)
            .filter(|s| {
                list_id.is_none()
                    || s.id.eq_ignore_ascii_case(list_id.unwrap_or(""))
            })
            .filter(|s| force || self.is_stale(&s.id, now))
            .cloned()
            .collect();
        let mut changed = false;
        for sub in &targets {
            changed |= self.fetch_one(sub);
        }
        if changed {
            self.rebuild_index();
        }
    }

    fn is_stale(&self, list_id: &str, now_unix: i64) -> bool {
        let meta = self.meta.lock().unwrap();
        match meta_get(&meta, list_id) {
            None => true,
            Some(m) => {
                m.entry_count == 0
                    || now_unix - m.last_fetch_unix >= REFRESH_INTERVAL_SECONDS
            }
        }
    }

    fn fetch_one(&self, sub: &BlocklistSubscription) -> bool {
        let fetch = || -> Result<Vec<(super::blocklist_matcher::EntryKind, String)>, String> {
            let agent = ureq::Agent::new_with_config(
                ureq::config::Config::builder()
                    .timeout_global(Some(Duration::from_secs(30)))
                    .build(),
            );
            let mut response = agent
                .get(&sub.url)
                .header("User-Agent", "OpenWire/0.1")
                .call()
                .map_err(|e| brief(&e.to_string()))?;
            let body = response
                .body_mut()
                .with_config()
                .limit(32 * 1024 * 1024)
                .read_to_vec()
                .map_err(|e| brief(&e.to_string()))?;
            let text = String::from_utf8_lossy(&body).into_owned();
            Ok(parse_entries(&text))
        };
        match fetch() {
            Ok(entries) => {
                if entries.is_empty() {
                    self.set_meta(&sub.id, |m| {
                        m.last_error = "No entries found in the downloaded list.".to_string()
                    });
                    return false;
                }
                if self.store.replace_blocklist_entries(&sub.id, &entries).is_err() {
                    self.set_meta(&sub.id, |m| {
                        m.last_error = "failed to persist entries".to_string()
                    });
                    return false;
                }
                let count = entries.len() as i64;
                self.set_meta(&sub.id, |m| {
                    m.last_fetch_unix = unix_now();
                    m.entry_count = count;
                    m.last_error = String::new();
                });
                true
            }
            Err(message) => {
                self.set_meta(&sub.id, |m| m.last_error = message);
                false
            }
        }
    }

    fn rebuild_index(&self) {
        let enabled: Vec<BlocklistSubscription> = self
            .subs
            .lock()
            .unwrap()
            .iter()
            .filter(|s| s.enabled)
            .cloned()
            .collect();
        let mut index = MatchIndex::new();
        for sub in &enabled {
            let entries = self
                .store
                .load_blocklist_entries(&sub.id)
                .unwrap_or_default();
            index.add_list(&sub.id, &sub.name, &entries);
        }
        let empty = index.is_empty();
        *self.index.write().unwrap() =
            if empty { MatchIndex::new() } else { index };
    }

    /// Match one observed remote endpoint against the enabled lists.
    pub fn match_endpoint(
        &self,
        remote_address: &str,
        remote_host: &str,
    ) -> Option<super::blocklist_matcher::BlocklistMatch> {
        self.index.read().unwrap().match_host(remote_address, remote_host)
    }

    pub fn get_status(&self) -> Vec<BlocklistStatusItem> {
        let meta = self.meta.lock().unwrap();
        self.subs
            .lock()
            .unwrap()
            .iter()
            .map(|s| {
                let (count, last_fetch, last_error) = match meta_get(&meta, &s.id) {
                    Some(m) => (m.entry_count, m.last_fetch_unix, m.last_error.clone()),
                    None => (0, 0, String::new()),
                };
                BlocklistStatusItem {
                    id: s.id.clone(),
                    name: s.name.clone(),
                    enabled: s.enabled,
                    entry_count: count,
                    last_fetch_unix: last_fetch,
                    last_error,
                }
            })
            .collect()
    }

    fn set_meta(&self, list_id: &str, mutate: impl FnOnce(&mut ListMeta)) {
        let mut meta = self.meta.lock().unwrap();
        let key = meta
            .keys()
            .find(|k| k.eq_ignore_ascii_case(list_id))
            .cloned()
            .unwrap_or_else(|| list_id.to_string());
        let entry = meta.entry(key).or_default();
        mutate(entry);
        self.save_meta_locked(&meta);
    }

    fn save_meta_locked(&self, meta: &HashMap<String, ListMeta>) {
        let json = serialize_meta(meta);
        if let Err(ex) = self.store.set_state_value(META_KEY, &json) {
            eprintln!("[Blocklist] persist meta: {ex}");
        }
    }
}

fn meta_get<'a>(meta: &'a HashMap<String, ListMeta>, id: &str) -> Option<&'a ListMeta> {
    meta.iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(id))
        .map(|(_, v)| v)
}

fn unix_now() -> i64 {
    chrono::Utc::now().timestamp()
}

fn brief(message: &str) -> String {
    let single_line = message.replace(['\r', '\n'], " ");
    single_line.chars().take(160).collect()
}

fn serialize_meta(meta: &HashMap<String, ListMeta>) -> String {
    let mut object = serde_json::Map::new();
    for (id, m) in meta {
        object.insert(
            id.clone(),
            serde_json::json!({
                "LastFetchUnix": m.last_fetch_unix,
                "EntryCount": m.entry_count,
                "LastError": m.last_error,
            }),
        );
    }
    serde_json::Value::Object(object).to_string()
}

fn load_meta(store: &HistoryStore) -> HashMap<String, ListMeta> {
    let mut out: HashMap<String, ListMeta> = HashMap::new();
    let Some(json) = store.get_state_value(META_KEY).filter(|s| !s.is_empty()) else {
        return out;
    };
    let Ok(value) = serde_json::from_str::<serde_json::Value>(&json) else {
        return out;
    };
    let Some(object) = value.as_object() else {
        return out;
    };
    for (id, entry) in object {
        let last_fetch = entry.get("LastFetchUnix").and_then(|v| v.as_i64()).unwrap_or(0);
        let count = entry.get("EntryCount").and_then(|v| v.as_i64()).unwrap_or(0);
        let error = entry
            .get("LastError")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        out.insert(
            id.clone(),
            ListMeta {
                last_fetch_unix: last_fetch,
                entry_count: count,
                last_error: error,
            },
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::blocklist_matcher::EntryKind;
    use std::path::PathBuf;

    fn seeded_service() -> (BlocklistService, PathBuf) {
        let dir = std::env::temp_dir().join(format!("ow-bl-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("openwire.db");
        let store = Arc::new(HistoryStore::open(&db_path).unwrap());
        store
            .replace_blocklist_entries(
                "list1",
                &[
                    (EntryKind::Domain, "evil.example.com".to_string()),
                    (EntryKind::Ip, "203.0.113.7".to_string()),
                ],
            )
            .unwrap();
        let service = BlocklistService::new(store.clone());
        service.configure(vec![BlocklistSubscription {
            id: "list1".into(),
            name: "URLhaus".into(),
            url: "https://example.com/list.txt".into(),
            enabled: true,
            is_preset: true,
        }]);
        // Background rebuild runs on its own thread; wait briefly for it.
        for _ in 0..100 {
            if service.match_endpoint("203.0.113.7", "").is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        (service, db_path)
    }

    #[test]
    fn configure_rebuilds_index_from_store() {
        let (service, path) = seeded_service();
        let m = service.match_endpoint("203.0.113.7", "").expect("ip match");
        assert_eq!(m.list_name, "URLhaus");
        let m = service
            .match_endpoint("198.51.100.9", "sub.evil.example.com")
            .expect("domain match");
        assert_eq!(m.matched, "evil.example.com");
        let status = service.get_status();
        assert_eq!(status.len(), 1);
        assert_eq!(status[0].id, "list1");
        // Removing the subscription drops its cached entries.
        service.configure(vec![]);
        let _ = std::fs::remove_file(&path);
    }
}
