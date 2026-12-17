use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use chrono::{DateTime, FixedOffset};
use rusqlite::{params, Connection};

use openwire_core::models::{AppSettings, ClearDataMode};

use super::settings_secret_protector;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppMinuteWrite {
    pub app_id: String,
    pub bytes_in: i64,
    pub bytes_out: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostMinuteWrite {
    pub host_key: String,
    pub remote_address: String,
    pub host_name: String,
    pub country_code: String,
    pub country_name: String,
    pub bytes_in: i64,
    pub bytes_out: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MinuteWriteResult {
    pub statement_executions: i64,
    pub app_rows: i64,
    pub host_rows: i64,
    pub country_rows: i64,
    pub elapsed: Duration,
}

/// SQLite-backed history + configuration store (WAL mode), serialized on a
/// single connection. Schema is byte-compatible with the C# store (ADR-005).
/// Port of `HistoryStore.cs`.
pub struct HistoryStore {
    conn: Mutex<Connection>,
    db_path: PathBuf,
}

const SCHEMA: &str = r"
CREATE TABLE IF NOT EXISTS kv (key TEXT PRIMARY KEY, value TEXT);

CREATE TABLE IF NOT EXISTS app_meta (
    app_id TEXT PRIMARY KEY, name TEXT, path TEXT, publisher TEXT, version TEXT, is_signed INTEGER);

CREATE TABLE IF NOT EXISTS traffic_min (
    bucket INTEGER PRIMARY KEY, bytes_in INTEGER NOT NULL, bytes_out INTEGER NOT NULL);

CREATE TABLE IF NOT EXISTS usage_app (
    app_id TEXT NOT NULL, bucket INTEGER NOT NULL,
    bytes_in INTEGER NOT NULL, bytes_out INTEGER NOT NULL,
    PRIMARY KEY (app_id, bucket));
CREATE INDEX IF NOT EXISTS ix_usage_app_bucket ON usage_app(bucket);

CREATE TABLE IF NOT EXISTS usage_host (
    host_key TEXT NOT NULL, bucket INTEGER NOT NULL,
    bytes_in INTEGER NOT NULL, bytes_out INTEGER NOT NULL,
    PRIMARY KEY (host_key, bucket));
CREATE INDEX IF NOT EXISTS ix_usage_host_bucket ON usage_host(bucket);

CREATE TABLE IF NOT EXISTS traffic_day (
    day INTEGER PRIMARY KEY, bytes_in INTEGER NOT NULL, bytes_out INTEGER NOT NULL);

CREATE TABLE IF NOT EXISTS usage_app_day (
    app_id TEXT NOT NULL, day INTEGER NOT NULL,
    bytes_in INTEGER NOT NULL, bytes_out INTEGER NOT NULL,
    PRIMARY KEY (app_id, day));
CREATE INDEX IF NOT EXISTS ix_usage_app_day_day ON usage_app_day(day);

CREATE TABLE IF NOT EXISTS country_seen (
    code TEXT PRIMARY KEY, first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL);

CREATE TABLE IF NOT EXISTS minute_batch_commit (
    batch_id TEXT PRIMARY KEY,
    committed_at INTEGER NOT NULL
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS host_meta (
    host_key TEXT PRIMARY KEY, remote_addr TEXT, host_name TEXT, country_code TEXT, country_name TEXT);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT, time INTEGER NOT NULL, kind INTEGER NOT NULL,
    severity INTEGER NOT NULL, title TEXT, message TEXT,
    app_id TEXT, app_name TEXT, device_id TEXT, remote_host TEXT, ack INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS ix_alerts_time ON alerts(time);
CREATE INDEX IF NOT EXISTS ix_alerts_ack ON alerts(ack);

CREATE TABLE IF NOT EXISTS devices (
    id TEXT PRIMARY KEY, name TEXT, custom_name TEXT, ip TEXT, mac TEXT, vendor TEXT,
    kind INTEGER, is_gateway INTEGER, is_this INTEGER, first_seen INTEGER, last_seen INTEGER, online INTEGER,
    description TEXT, os TEXT);

CREATE TABLE IF NOT EXISTS blocklist_entry (
    list_id TEXT NOT NULL, kind INTEGER NOT NULL, value TEXT NOT NULL,
    PRIMARY KEY (list_id, kind, value)
) WITHOUT ROWID;
";

impl HistoryStore {
    pub fn open(db_path: &Path) -> Result<Self, rusqlite::Error> {
        let parent = db_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let directory = super::storage_security::ensure_private_directory(parent)
            .map_err(|_| rusqlite::Error::InvalidPath(db_path.to_path_buf()))?;
        let db_path_owned = match db_path.file_name() {
            Some(name) => directory.join(name),
            None => directory.join("openwire.db"),
        };
        let conn = Connection::open(&db_path_owned)?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA busy_timeout=3000;",
        )?;
        conn.execute_batch(SCHEMA)?;
        // Lightweight migrations for databases created by earlier versions.
        let _ = conn.execute("ALTER TABLE devices ADD COLUMN description TEXT;", []);
        let _ = conn.execute("ALTER TABLE devices ADD COLUMN os TEXT;", []);
        let store = Self {
            conn: Mutex::new(conn),
            db_path: db_path_owned.clone(),
        };
        for suffix in ["", "-wal", "-shm"] {
            let mut p = db_path_owned.clone().into_os_string();
            p.push(suffix);
            super::storage_security::ensure_private_file(&PathBuf::from(p))
                .map_err(|_| rusqlite::Error::InvalidPath(db_path_owned.clone()))?;
        }
        Ok(store)
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    /// Total bytes of the database (main file + WAL + SHM sidecars).
    pub fn database_bytes(&self) -> i64 {
        let mut total: i64 = 0;
        for suffix in ["", "-wal", "-shm"] {
            let mut p = self.db_path.clone().into_os_string();
            p.push(suffix);
            if let Ok(meta) = std::fs::metadata(PathBuf::from(p)) {
                total += meta.len() as i64;
            }
        }
        total
    }

    /// Oldest retained per-minute record (UTC), or None when empty.
    pub fn oldest_record_utc(&self) -> Option<DateTime<FixedOffset>> {
        let conn = self.conn.lock().unwrap();
        let result: Result<Option<i64>, _> =
            conn.query_row("SELECT MIN(bucket) FROM traffic_min", [], |r| r.get(0));
        match result {
            Ok(Some(b)) if b > 0 => DateTime::from_timestamp(b, 0)
                .map(|d| d.with_timezone(&FixedOffset::east_opt(0).unwrap())),
            _ => None,
        }
    }

    /// Flush the WAL back into the main file so it can be safely copied.
    pub fn checkpoint(&self) {
        let conn = self.conn.lock().unwrap();
        let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
    }

    /// Delete recorded history (per `mode`) and compact the file.
    pub fn clear_data(&self, mode: ClearDataMode) -> Result<(), rusqlite::Error> {
        let conn = self.conn.lock().unwrap();
        match mode {
            ClearDataMode::MinuteHistory => conn.execute_batch(
                "DELETE FROM traffic_min; DELETE FROM usage_app; DELETE FROM usage_host;",
            ),
            ClearDataMode::AllHistory => conn.execute_batch(
                "DELETE FROM traffic_min; DELETE FROM usage_app; DELETE FROM usage_host;\
                 DELETE FROM traffic_day; DELETE FROM usage_app_day;\
                 DELETE FROM host_meta; DELETE FROM country_seen; DELETE FROM devices;",
            ),
        }?;
        let _ = conn.execute("VACUUM;", []);
        Ok(())
    }
}

fn get_kv(conn: &Connection, key: &str) -> Option<String> {
    conn.query_row("SELECT value FROM kv WHERE key=?1", params![key], |r| r.get(0))
        .ok()
        .flatten()
}

fn set_kv(conn: &Connection, key: &str, value: &str) -> Result<(), rusqlite::Error> {
    conn.execute(
        "INSERT OR REPLACE INTO kv(key,value) VALUES(?1,?2)",
        params![key, value],
    )?;
    Ok(())
}

const FIREWALL_MODE_NAMES: [&str; 3] = ["Off", "ClickToBlock", "AskToConnect"];
const QUOTA_PERIOD_NAMES: [&str; 3] = ["Daily", "Weekly", "Monthly"];
const ALERT_KIND_NAMES: [&str; 18] = [
    "NewApp", "AppInfoChanged", "NewDevice", "DeviceLeft", "DnsServerChanged", "ArpSpoofing",
    "RdpConnection", "DataLimitReached", "AppBlocked", "HostsFileChanged", "BlockedAppAttempt",
    "Info", "UsageAnomaly", "ProxySettingsChanged", "InternetAccessChanged", "SuspiciousHost",
    "DataQuotaReached", "Lockdown",
];

fn pascal(key: &str) -> String {
    let mut chars = key.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
        None => String::new(),
    }
}

fn camel(key: &str) -> String {
    let mut chars = key.chars();
    match chars.next() {
        Some(first) => first.to_lowercase().collect::<String>() + chars.as_str(),
        None => String::new(),
    }
}

/// Core (camelCase, string enums) -> stored .NET-default JSON (PascalCase,
/// integer enums, enabledAlerts keys as ordinal strings).
fn to_storage_value(v: &serde_json::Value) -> serde_json::Value {
    match v {
        serde_json::Value::Object(map) => {
            let mut out = serde_json::Map::new();
            for (k, val) in map {
                if k == "enabledAlerts" {
                    let mut inner = serde_json::Map::new();
                    if let serde_json::Value::Object(alerts) = val {
                        for (name, enabled) in alerts {
                            let key = ALERT_KIND_NAMES
                                .iter()
                                .position(|n| *n == name)
                                .map(|i| i.to_string())
                                .unwrap_or_else(|| name.clone());
                            inner.insert(key, enabled.clone());
                        }
                    }
                    out.insert("EnabledAlerts".to_string(), serde_json::Value::Object(inner));
                    continue;
                }
                let new_val = match (k.as_str(), val.as_str()) {
                    ("firewallMode" | "mode", Some(name)) => FIREWALL_MODE_NAMES
                        .iter()
                        .position(|n| *n == name)
                        .map(|i| serde_json::Value::Number(i.into()))
                        .unwrap_or_else(|| val.clone()),
                    ("period", Some(name)) => QUOTA_PERIOD_NAMES
                        .iter()
                        .position(|n| *n == name)
                        .map(|i| serde_json::Value::Number(i.into()))
                        .unwrap_or_else(|| val.clone()),
                    _ => to_storage_value(val),
                };
                out.insert(pascal(k), new_val);
            }
            serde_json::Value::Object(out)
        }
        serde_json::Value::Array(items) => {
            serde_json::Value::Array(items.iter().map(to_storage_value).collect())
        }
        other => other.clone(),
    }
}

fn from_storage_value(v: &serde_json::Value) -> serde_json::Value {
    match v {
        serde_json::Value::Object(map) => {
            let mut out = serde_json::Map::new();
            for (k, val) in map {
                if k == "EnabledAlerts" {
                    let mut inner = serde_json::Map::new();
                    if let serde_json::Value::Object(alerts) = val {
                        for (ord, enabled) in alerts {
                            let key = ord
                                .parse::<usize>()
                                .ok()
                                .and_then(|i| ALERT_KIND_NAMES.get(i).map(|n| n.to_string()))
                                .unwrap_or_else(|| ord.clone());
                            inner.insert(key, enabled.clone());
                        }
                    }
                    out.insert("enabledAlerts".to_string(), serde_json::Value::Object(inner));
                    continue;
                }
                let new_val = match (k.as_str(), val.as_u64()) {
                    ("FirewallMode" | "Mode", Some(i)) => FIREWALL_MODE_NAMES
                        .get(i as usize)
                        .map(|n| serde_json::Value::String(n.to_string()))
                        .unwrap_or_else(|| val.clone()),
                    ("Period", Some(i)) => QUOTA_PERIOD_NAMES
                        .get(i as usize)
                        .map(|n| serde_json::Value::String(n.to_string()))
                        .unwrap_or_else(|| val.clone()),
                    _ => from_storage_value(val),
                };
                out.insert(camel(k), new_val);
            }
            serde_json::Value::Object(out)
        }
        serde_json::Value::Array(items) => {
            serde_json::Value::Array(items.iter().map(from_storage_value).collect())
        }
        other => other.clone(),
    }
}

impl HistoryStore {
    pub fn load_settings(&self) -> AppSettings {
        let conn = self.conn.lock().unwrap();
        let Some(json) = get_kv(&conn, "settings").filter(|s| !s.is_empty()) else {
            return AppSettings::default();
        };
        let load = || -> Result<AppSettings, Box<dyn std::error::Error>> {
            let raw: serde_json::Value = serde_json::from_str(&json)?;
            let persisted_key = raw
                .get("VirusTotalApiKey")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let mut settings: AppSettings =
                serde_json::from_value(from_storage_value(&raw))?;
            settings.virus_total_api_key = settings_secret_protector::unprotect(&persisted_key);
            // Upgrade a legacy plaintext key immediately.
            if !persisted_key.is_empty()
                && !settings_secret_protector::is_protected(&persisted_key)
            {
                let stored = serialize_settings_for_storage(&settings);
                set_kv(&conn, "settings", &stored)?;
            }
            Ok(settings)
        };
        load().unwrap_or_default()
    }

    pub fn save_settings(&self, settings: &AppSettings) -> Result<(), rusqlite::Error> {
        let conn = self.conn.lock().unwrap();
        set_kv(&conn, "settings", &serialize_settings_for_storage(settings))
    }

    /// Read a small engine-state value (blocklist metadata, timers, ...) from the kv table.
    pub fn get_state_value(&self, key: &str) -> Option<String> {
        let conn = self.conn.lock().unwrap();
        get_kv(&conn, key)
    }

    /// Persist a small engine-state value in the kv table.
    pub fn set_state_value(&self, key: &str, value: &str) -> Result<(), rusqlite::Error> {
        let conn = self.conn.lock().unwrap();
        set_kv(&conn, key, value)
    }

    /// Atomically replace the cached entries of one blocklist.
    pub fn replace_blocklist_entries(
        &self,
        list_id: &str,
        entries: &[(crate::engine::blocklist_matcher::EntryKind, String)],
    ) -> Result<(), rusqlite::Error> {
        use crate::engine::blocklist_matcher::EntryKind;
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM blocklist_entry WHERE list_id=?1", params![list_id])?;
        {
            let mut stmt =
                tx.prepare("INSERT OR IGNORE INTO blocklist_entry(list_id,kind,value) VALUES(?1,?2,?3)")?;
            for (kind, value) in entries {
                let code = match kind {
                    EntryKind::Domain => 0,
                    EntryKind::Ip => 1,
                };
                stmt.execute(params![list_id, code, value])?;
            }
        }
        tx.commit()
    }

    /// Drop the cached entries of a removed or disabled blocklist.
    pub fn delete_blocklist_entries(&self, list_id: &str) -> Result<(), rusqlite::Error> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "DELETE FROM blocklist_entry WHERE list_id=?1",
            params![list_id],
        )?;
        Ok(())
    }

    /// Load the cached entries of one list as (kind, value) pairs.
    pub fn load_blocklist_entries(
        &self,
        list_id: &str,
    ) -> Result<Vec<(crate::engine::blocklist_matcher::EntryKind, String)>, rusqlite::Error> {
        use crate::engine::blocklist_matcher::EntryKind;
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare("SELECT kind, value FROM blocklist_entry WHERE list_id=?1")?;
        let rows = stmt.query_map(params![list_id], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (kind, value) = row?;
            out.push((EntryKind::from_code(kind), value));
        }
        Ok(out)
    }
}

fn serialize_settings_for_storage(settings: &AppSettings) -> String {
    let mut value = serde_json::to_value(settings).unwrap_or(serde_json::Value::Null);
    if let serde_json::Value::Object(ref mut map) = value {
        map.insert(
            "virusTotalApiKey".to_string(),
            serde_json::Value::String(settings_secret_protector::protect(
                &settings.virus_total_api_key,
            )),
        );
    }
    serde_json::to_string(&to_storage_value(&value)).unwrap_or_default()
}

impl HistoryStore {
    /// Persist one complete minute in a single transaction. `batch_id` is the
    /// Guid "N" format (32 hex chars) used by the C# store.
    pub fn write_minute_batch(
        &self,
        batch_id: &str,
        bucket: i64,
        day: i64,
        global_in: i64,
        global_out: i64,
        apps: &[AppMinuteWrite],
        hosts: &[HostMinuteWrite],
        now_unix: i64,
    ) -> Result<MinuteWriteResult, rusqlite::Error> {
        let timer = std::time::Instant::now();
        if global_in <= 0 && global_out <= 0 && apps.is_empty() && hosts.is_empty() {
            return Ok(MinuteWriteResult {
                statement_executions: 0,
                app_rows: 0,
                host_rows: 0,
                country_rows: 0,
                elapsed: Duration::ZERO,
            });
        }
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;
        let mut executions: i64 = 0;

        let marker_rows = tx.execute(
            "INSERT OR IGNORE INTO minute_batch_commit(batch_id,committed_at) VALUES(?1,?2)",
            params![batch_id, now_unix],
        )?;
        executions += 1;
        if marker_rows == 0 {
            tx.commit()?;
            return Ok(MinuteWriteResult {
                statement_executions: executions,
                app_rows: 0,
                host_rows: 0,
                country_rows: 0,
                elapsed: timer.elapsed(),
            });
        }

        if global_in > 0 || global_out > 0 {
            tx.execute(
                "INSERT INTO traffic_min(bucket,bytes_in,bytes_out) VALUES(?1,?2,?3) \
                 ON CONFLICT(bucket) DO UPDATE SET bytes_in=bytes_in+?2, bytes_out=bytes_out+?3",
                params![bucket, global_in, global_out],
            )?;
            executions += 1;
            tx.execute(
                "INSERT INTO traffic_day(day,bytes_in,bytes_out) VALUES(?1,?2,?3) \
                 ON CONFLICT(day) DO UPDATE SET bytes_in=bytes_in+?2, bytes_out=bytes_out+?3",
                params![day, global_in, global_out],
            )?;
            executions += 1;
        }

        for app in apps {
            tx.execute(
                "INSERT INTO usage_app(app_id,bucket,bytes_in,bytes_out) VALUES(?1,?2,?3,?4) \
                 ON CONFLICT(app_id,bucket) DO UPDATE SET bytes_in=bytes_in+?3, bytes_out=bytes_out+?4",
                params![app.app_id, bucket, app.bytes_in, app.bytes_out],
            )?;
            executions += 1;
            tx.execute(
                "INSERT INTO usage_app_day(app_id,day,bytes_in,bytes_out) VALUES(?1,?2,?3,?4) \
                 ON CONFLICT(app_id,day) DO UPDATE SET bytes_in=bytes_in+?3, bytes_out=bytes_out+?4",
                params![app.app_id, day, app.bytes_in, app.bytes_out],
            )?;
            executions += 1;
        }

        let mut countries: Vec<String> = Vec::new();
        let mut seen_countries: std::collections::HashSet<String> = std::collections::HashSet::new();
        for host in hosts {
            tx.execute(
                "INSERT INTO usage_host(host_key,bucket,bytes_in,bytes_out) VALUES(?1,?2,?3,?4) \
                 ON CONFLICT(host_key,bucket) DO UPDATE SET bytes_in=bytes_in+?3, bytes_out=bytes_out+?4",
                params![host.host_key, bucket, host.bytes_in, host.bytes_out],
            )?;
            executions += 1;
            tx.execute(
                "INSERT INTO host_meta(host_key,remote_addr,host_name,country_code,country_name) \
                 VALUES(?1,?2,?3,?4,?5) \
                 ON CONFLICT(host_key) DO UPDATE SET remote_addr=?2, \
                   host_name=CASE WHEN ?3<>'' THEN ?3 ELSE host_name END, \
                   country_code=CASE WHEN ?4<>'' THEN ?4 ELSE country_code END, \
                   country_name=CASE WHEN ?5<>'' THEN ?5 ELSE country_name END",
                params![
                    host.host_key,
                    host.remote_address,
                    host.host_name,
                    host.country_code,
                    host.country_name
                ],
            )?;
            executions += 1;
            if !host.country_code.is_empty()
                && seen_countries.insert(host.country_code.to_lowercase())
            {
                countries.push(host.country_code.clone());
            }
        }
        for code in &countries {
            tx.execute(
                "INSERT INTO country_seen(code,first_seen,last_seen) VALUES(?1,?2,?2) \
                 ON CONFLICT(code) DO UPDATE SET last_seen=?2",
                params![code, now_unix],
            )?;
            executions += 1;
        }

        tx.commit()?;
        Ok(MinuteWriteResult {
            statement_executions: executions,
            app_rows: apps.len() as i64,
            host_rows: hosts.len() as i64,
            country_rows: countries.len() as i64,
            elapsed: timer.elapsed(),
        })
    }

    pub fn add_global_minute(&self, bucket: i64, bytes_in: i64, bytes_out: i64) -> Result<(), rusqlite::Error> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO traffic_min(bucket,bytes_in,bytes_out) VALUES(?1,?2,?3) \
             ON CONFLICT(bucket) DO UPDATE SET bytes_in=bytes_in+?2, bytes_out=bytes_out+?3",
            params![bucket, bytes_in, bytes_out],
        )?;
        Ok(())
    }

    pub fn add_app_minute(&self, app_id: &str, bucket: i64, bytes_in: i64, bytes_out: i64) -> Result<(), rusqlite::Error> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO usage_app(app_id,bucket,bytes_in,bytes_out) VALUES(?1,?2,?3,?4) \
             ON CONFLICT(app_id,bucket) DO UPDATE SET bytes_in=bytes_in+?3, bytes_out=bytes_out+?4",
            params![app_id, bucket, bytes_in, bytes_out],
        )?;
        Ok(())
    }

    pub fn add_host_minute(&self, host_key: &str, bucket: i64, bytes_in: i64, bytes_out: i64) -> Result<(), rusqlite::Error> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO usage_host(host_key,bucket,bytes_in,bytes_out) VALUES(?1,?2,?3,?4) \
             ON CONFLICT(host_key,bucket) DO UPDATE SET bytes_in=bytes_in+?3, bytes_out=bytes_out+?4",
            params![host_key, bucket, bytes_in, bytes_out],
        )?;
        Ok(())
    }

    pub fn add_global_day(&self, day: i64, bytes_in: i64, bytes_out: i64) -> Result<(), rusqlite::Error> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO traffic_day(day,bytes_in,bytes_out) VALUES(?1,?2,?3) \
             ON CONFLICT(day) DO UPDATE SET bytes_in=bytes_in+?2, bytes_out=bytes_out+?3",
            params![day, bytes_in, bytes_out],
        )?;
        Ok(())
    }

    pub fn add_app_day(&self, app_id: &str, day: i64, bytes_in: i64, bytes_out: i64) -> Result<(), rusqlite::Error> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO usage_app_day(app_id,day,bytes_in,bytes_out) VALUES(?1,?2,?3,?4) \
             ON CONFLICT(app_id,day) DO UPDATE SET bytes_in=bytes_in+?3, bytes_out=bytes_out+?4",
            params![app_id, day, bytes_in, bytes_out],
        )?;
        Ok(())
    }

    /// Record that `code` was contacted at `now_unix`.
    pub fn touch_country(&self, code: &str, now_unix: i64) -> Result<(), rusqlite::Error> {
        if code.is_empty() {
            return Ok(());
        }
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO country_seen(code,first_seen,last_seen) VALUES(?1,?2,?2) \
             ON CONFLICT(code) DO UPDATE SET last_seen=?2",
            params![code, now_unix],
        )?;
        Ok(())
    }

    pub fn upsert_app_meta(&self, app: &openwire_core::models::AppInfo) -> Result<(), rusqlite::Error> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO app_meta(app_id,name,path,publisher,version,is_signed) VALUES(?1,?2,?3,?4,?5,?6) \
             ON CONFLICT(app_id) DO UPDATE SET name=?2, path=?3, publisher=?4, version=?5, is_signed=?6",
            params![
                app.id,
                app.name,
                app.executable_path,
                app.publisher,
                app.version,
                if app.is_signed { 1 } else { 0 }
            ],
        )?;
        Ok(())
    }

    /// Stored metadata baseline for an app (publisher, version, signed-state).
    pub fn get_app_meta(&self, app_id: &str) -> Result<Option<(String, String, bool)>, rusqlite::Error> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare("SELECT publisher, version, is_signed FROM app_meta WHERE app_id=?1")?;
        let mut rows = stmt.query(params![app_id])?;
        if let Some(row) = rows.next()? {
            Ok(Some((
                row.get::<_, Option<String>>(0)?.unwrap_or_default(),
                row.get::<_, Option<String>>(1)?.unwrap_or_default(),
                row.get::<_, Option<i64>>(2)?.unwrap_or(0) != 0,
            )))
        } else {
            Ok(None)
        }
    }

    pub fn upsert_host_meta(
        &self,
        host_key: &str,
        remote_addr: &str,
        host_name: &str,
        geo: &openwire_core::models::GeoInfo,
    ) -> Result<(), rusqlite::Error> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO host_meta(host_key,remote_addr,host_name,country_code,country_name) VALUES(?1,?2,?3,?4,?5) \
             ON CONFLICT(host_key) DO UPDATE SET remote_addr=?2, \
               host_name=CASE WHEN ?3<>'' THEN ?3 ELSE host_name END, \
               country_code=CASE WHEN ?4<>'' THEN ?4 ELSE country_code END, \
               country_name=CASE WHEN ?5<>'' THEN ?5 ELSE country_name END",
            params![host_key, remote_addr, host_name, geo.country_code, geo.country_name],
        )?;
        Ok(())
    }
}

fn query_triples(
    conn: &Connection,
    sql: &str,
    params: &[&dyn rusqlite::ToSql],
) -> Result<Vec<(i64, i64, i64)>, rusqlite::Error> {
    let mut stmt = conn.prepare(sql)?;
    let rows = stmt.query_map(params, |r| {
        Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?))
    })?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

impl HistoryStore {
    /// Per-minute global traffic between two minute buckets (inclusive).
    pub fn query_global(&self, from_bucket: i64, to_bucket: i64) -> Result<Vec<(i64, i64, i64)>, rusqlite::Error> {
        let conn = self.conn.lock().unwrap();
        query_triples(
            &conn,
            "SELECT bucket,bytes_in,bytes_out FROM traffic_min WHERE bucket>=?1 AND bucket<=?2 ORDER BY bucket",
            &[&from_bucket, &to_bucket],
        )
    }

    /// Per-minute traffic for one application between two minute buckets (inclusive).
    pub fn query_app_minutes(&self, app_id: &str, from_bucket: i64, to_bucket: i64) -> Result<Vec<(i64, i64, i64)>, rusqlite::Error> {
        let conn = self.conn.lock().unwrap();
        query_triples(
            &conn,
            "SELECT bucket,bytes_in,bytes_out FROM usage_app WHERE app_id=?1 AND bucket>=?2 AND bucket<=?3 ORDER BY bucket",
            &[&app_id, &from_bucket, &to_bucket],
        )
    }

    pub fn query_usage_by_app(&self, from_bucket: i64, to_bucket: i64) -> Result<Vec<openwire_core::models::AppUsage>, rusqlite::Error> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT u.app_id, COALESCE(m.name,u.app_id), COALESCE(m.path,''), \
                    COALESCE(m.publisher,''), SUM(u.bytes_in), SUM(u.bytes_out) \
             FROM usage_app u LEFT JOIN app_meta m ON m.app_id=u.app_id \
             WHERE u.bucket>=?1 AND u.bucket<=?2 \
             GROUP BY u.app_id ORDER BY SUM(u.bytes_in)+SUM(u.bytes_out) DESC",
        )?;
        let rows = stmt.query_map(params![from_bucket, to_bucket], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, i64>(4)?,
                r.get::<_, i64>(5)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id, name, path, publisher, bytes_in, bytes_out) = row?;
            out.push(openwire_core::models::AppUsage {
                app: openwire_core::models::AppInfo {
                    id,
                    name,
                    executable_path: path,
                    publisher,
                    ..Default::default()
                },
                bytes_in,
                bytes_out,
                ..Default::default()
            });
        }
        Ok(out)
    }

    /// Per-application totals grouped by local hour-of-day (0..23).
    pub fn query_app_by_hour(&self, from_bucket: i64, to_bucket: i64) -> Result<Vec<(i64, String, String, i64, i64)>, rusqlite::Error> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT CAST(strftime('%H', u.bucket, 'unixepoch', 'localtime') AS INTEGER) AS hr, \
                    COALESCE(m.name,u.app_id), COALESCE(m.path,''), SUM(u.bytes_in), SUM(u.bytes_out) \
             FROM usage_app u LEFT JOIN app_meta m ON m.app_id=u.app_id \
             WHERE u.bucket>=?1 AND u.bucket<=?2 \
             GROUP BY hr, u.app_id",
        )?;
        let rows = stmt.query_map(params![from_bucket, to_bucket], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, i64>(4)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Per-application totals grouped by local calendar day ("yyyy-MM-dd").
    pub fn query_app_by_day(&self, from_bucket: i64, to_bucket: i64) -> Result<Vec<(String, String, String, i64, i64)>, rusqlite::Error> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT strftime('%Y-%m-%d', u.bucket, 'unixepoch', 'localtime') AS day, \
                    COALESCE(m.name,u.app_id), COALESCE(m.path,''), SUM(u.bytes_in), SUM(u.bytes_out) \
             FROM usage_app u LEFT JOIN app_meta m ON m.app_id=u.app_id \
             WHERE u.bucket>=?1 AND u.bucket<=?2 \
             GROUP BY day, u.app_id",
        )?;
        let rows = stmt.query_map(params![from_bucket, to_bucket], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, i64>(4)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn query_usage_by_host(&self, from_bucket: i64, to_bucket: i64) -> Result<Vec<openwire_core::models::HostUsage>, rusqlite::Error> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT COALESCE(NULLIF(h.host_name,''),h.remote_addr,u.host_key), COALESCE(h.remote_addr,u.host_key), \
                    COALESCE(h.country_code,''), COALESCE(h.country_name,''), \
                    SUM(u.bytes_in), SUM(u.bytes_out) \
             FROM usage_host u LEFT JOIN host_meta h ON h.host_key=u.host_key \
             WHERE u.bucket>=?1 AND u.bucket<=?2 \
             GROUP BY u.host_key ORDER BY SUM(u.bytes_in)+SUM(u.bytes_out) DESC LIMIT 500",
        )?;
        let rows = stmt.query_map(params![from_bucket, to_bucket], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, i64>(4)?,
                r.get::<_, i64>(5)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (host, remote_address, country_code, country_name, bytes_in, bytes_out) = row?;
            out.push(openwire_core::models::HostUsage {
                host,
                remote_address,
                geo: openwire_core::models::GeoInfo {
                    country_code,
                    country_name,
                    ..Default::default()
                },
                bytes_in,
                bytes_out,
                ..Default::default()
            });
        }
        Ok(out)
    }

    pub fn data_plan_used(&self, since_bucket: i64) -> Result<i64, rusqlite::Error> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT COALESCE(SUM(bytes_in+bytes_out),0) FROM traffic_min WHERE bucket>=?1",
            params![since_bucket],
            |r| r.get(0),
        )
    }

    /// Total bytes attributed to one app since a local-day boundary (daily rollup).
    pub fn app_used_since_day(&self, app_id: &str, since_day: i64) -> Result<i64, rusqlite::Error> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT COALESCE(SUM(bytes_in+bytes_out),0) FROM usage_app_day WHERE app_id=?1 AND day>=?2",
            params![app_id, since_day],
            |r| r.get(0),
        )
    }

    pub fn total_traffic(&self) -> Result<(i64, i64), rusqlite::Error> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT COALESCE(SUM(bytes_in),0), COALESCE(SUM(bytes_out),0) FROM traffic_min",
            [],
            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)),
        )
    }

    /// Per-local-day global totals between two day buckets (inclusive).
    pub fn query_global_daily(&self, from_day: i64, to_day: i64) -> Result<Vec<(i64, i64, i64)>, rusqlite::Error> {
        let conn = self.conn.lock().unwrap();
        query_triples(
            &conn,
            "SELECT day,bytes_in,bytes_out FROM traffic_day WHERE day>=?1 AND day<=?2 ORDER BY day",
            &[&from_day, &to_day],
        )
    }

    /// Per-app daily baseline over [from_day, to_day): (app_id, active_days, in, out).
    pub fn app_daily_baseline(&self, from_day: i64, to_day: i64) -> Result<Vec<(String, i64, i64, i64)>, rusqlite::Error> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT app_id, COUNT(*), SUM(bytes_in), SUM(bytes_out) \
             FROM usage_app_day WHERE day>=?1 AND day<?2 GROUP BY app_id",
        )?;
        let rows = stmt.query_map(params![from_day, to_day], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, i64>(3)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Countries whose very first contact happened at or after `cutoff_unix`.
    pub fn new_countries_since(&self, cutoff_unix: i64) -> Result<Vec<(String, i64)>, rusqlite::Error> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT code,first_seen FROM country_seen WHERE first_seen>=?1 AND code<>'' ORDER BY first_seen DESC",
        )?;
        let rows = stmt.query_map(params![cutoff_unix], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Resolve a country code to its friendly name from recorded host metadata.
    pub fn country_name(&self, code: &str) -> Result<String, rusqlite::Error> {
        if code.is_empty() {
            return Ok(String::new());
        }
        let conn = self.conn.lock().unwrap();
        let result: Option<String> = conn
            .query_row(
                "SELECT country_name FROM host_meta WHERE country_code=?1 AND country_name<>'' LIMIT 1",
                params![code],
                |r| r.get(0),
            )
            .ok();
        Ok(result.unwrap_or_else(|| code.to_string()))
    }

    /// Drop minute rows older than `minute_cutoff` and day rollups older than
    /// `day_cutoff`. Returns rows removed.
    pub fn prune_old_history(&self, minute_cutoff_unix: i64, day_cutoff_unix: i64) -> Result<i64, rusqlite::Error> {
        let conn = self.conn.lock().unwrap();
        let mut removed: i64 = 0;
        for (sql, cutoff) in [
            ("DELETE FROM traffic_min WHERE bucket<?1", minute_cutoff_unix),
            ("DELETE FROM usage_app WHERE bucket<?1", minute_cutoff_unix),
            ("DELETE FROM usage_host WHERE bucket<?1", minute_cutoff_unix),
            ("DELETE FROM traffic_day WHERE day<?1", day_cutoff_unix),
            ("DELETE FROM usage_app_day WHERE day<?1", day_cutoff_unix),
            ("DELETE FROM minute_batch_commit WHERE committed_at<?1", minute_cutoff_unix),
        ] {
            removed += conn.execute(sql, params![cutoff])? as i64;
        }
        removed += conn.execute(
            "DELETE FROM host_meta WHERE host_key NOT IN (SELECT DISTINCT host_key FROM usage_host)",
            [],
        )? as i64;
        Ok(removed)
    }
}

fn alert_kind_code(kind: openwire_core::models::AlertKind) -> i64 {
    use openwire_core::models::AlertKind as K;
    match kind {
        K::NewApp => 0,
        K::AppInfoChanged => 1,
        K::NewDevice => 2,
        K::DeviceLeft => 3,
        K::DnsServerChanged => 4,
        K::ArpSpoofing => 5,
        K::RdpConnection => 6,
        K::DataLimitReached => 7,
        K::AppBlocked => 8,
        K::HostsFileChanged => 9,
        K::BlockedAppAttempt => 10,
        K::Info => 11,
        K::UsageAnomaly => 12,
        K::ProxySettingsChanged => 13,
        K::InternetAccessChanged => 14,
        K::SuspiciousHost => 15,
        K::DataQuotaReached => 16,
        K::Lockdown => 17,
    }
}

fn alert_kind_from_code(code: i64) -> openwire_core::models::AlertKind {
    use openwire_core::models::AlertKind as K;
    match code {
        0 => K::NewApp,
        1 => K::AppInfoChanged,
        2 => K::NewDevice,
        3 => K::DeviceLeft,
        4 => K::DnsServerChanged,
        5 => K::ArpSpoofing,
        6 => K::RdpConnection,
        7 => K::DataLimitReached,
        8 => K::AppBlocked,
        9 => K::HostsFileChanged,
        10 => K::BlockedAppAttempt,
        11 => K::Info,
        12 => K::UsageAnomaly,
        13 => K::ProxySettingsChanged,
        14 => K::InternetAccessChanged,
        15 => K::SuspiciousHost,
        16 => K::DataQuotaReached,
        17 => K::Lockdown,
        _ => K::Info,
    }
}

fn severity_code(s: openwire_core::models::AlertSeverity) -> i64 {
    use openwire_core::models::AlertSeverity as S;
    match s {
        S::Info => 0,
        S::Warning => 1,
        S::Critical => 2,
    }
}

fn severity_from_code(code: i64) -> openwire_core::models::AlertSeverity {
    use openwire_core::models::AlertSeverity as S;
    match code {
        1 => S::Warning,
        2 => S::Critical,
        _ => S::Info,
    }
}

fn unix_to_dto(unix: i64) -> DateTime<FixedOffset> {
    DateTime::from_timestamp(unix, 0)
        .map(|d| d.with_timezone(&FixedOffset::east_opt(0).unwrap()))
        .unwrap_or_default()
}

impl HistoryStore {
    /// Insert an alert, assigning its id (mirrors the C# mutation of the passed alert).
    pub fn insert_alert(&self, alert: &mut openwire_core::models::Alert) -> Result<i64, rusqlite::Error> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO alerts(time,kind,severity,title,message,app_id,app_name,device_id,remote_host,ack) \
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,0)",
            params![
                alert.time.timestamp(),
                alert_kind_code(alert.kind),
                severity_code(alert.severity),
                alert.title,
                alert.message,
                alert.app_id,
                alert.app_name,
                alert.device_id,
                alert.remote_host
            ],
        )?;
        let id = conn.last_insert_rowid();
        alert.id = id;
        Ok(id)
    }

    pub fn get_alerts(&self, limit: i64) -> Result<Vec<openwire_core::models::Alert>, rusqlite::Error> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id,time,kind,severity,title,message,app_id,app_name,device_id,remote_host,ack \
             FROM alerts ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit], |r| {
            Ok(openwire_core::models::Alert {
                id: r.get(0)?,
                time: unix_to_dto(r.get::<_, i64>(1)?),
                kind: alert_kind_from_code(r.get::<_, i64>(2)?),
                severity: severity_from_code(r.get::<_, i64>(3)?),
                title: r.get(4)?,
                message: r.get(5)?,
                app_id: r.get(6)?,
                app_name: r.get(7)?,
                device_id: r.get(8)?,
                remote_host: r.get(9)?,
                acknowledged: r.get::<_, i64>(10)? != 0,
                ..Default::default()
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn unread_alert_count(&self) -> Result<i64, rusqlite::Error> {
        let conn = self.conn.lock().unwrap();
        conn.query_row("SELECT COUNT(*) FROM alerts WHERE ack=0", [], |r| r.get(0))
    }

    pub fn ack_alert(&self, id: i64) -> Result<(), rusqlite::Error> {
        let conn = self.conn.lock().unwrap();
        conn.execute("UPDATE alerts SET ack=1 WHERE id=?1", params![id])?;
        Ok(())
    }

    pub fn ack_all_alerts(&self) -> Result<(), rusqlite::Error> {
        let conn = self.conn.lock().unwrap();
        conn.execute("UPDATE alerts SET ack=1 WHERE ack=0", [])?;
        Ok(())
    }

    pub fn get_known_app_ids(&self) -> Result<Vec<String>, rusqlite::Error> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare("SELECT app_id FROM app_meta")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }
}

fn device_kind_code(kind: openwire_core::models::DeviceKind) -> i64 {
    use openwire_core::models::DeviceKind as K;
    match kind {
        K::Unknown => 0,
        K::ThisComputer => 1,
        K::Router => 2,
        K::Computer => 3,
        K::Phone => 4,
        K::Tablet => 5,
        K::Television => 6,
        K::GameConsole => 7,
        K::Printer => 8,
        K::Camera => 9,
        K::SmartHome => 10,
        K::Server => 11,
    }
}

fn device_kind_from_code(code: i64) -> openwire_core::models::DeviceKind {
    use openwire_core::models::DeviceKind as K;
    match code {
        1 => K::ThisComputer,
        2 => K::Router,
        3 => K::Computer,
        4 => K::Phone,
        5 => K::Tablet,
        6 => K::Television,
        7 => K::GameConsole,
        8 => K::Printer,
        9 => K::Camera,
        10 => K::SmartHome,
        11 => K::Server,
        _ => K::Unknown,
    }
}

impl HistoryStore {
    /// Create and verify a transactionally consistent SQLite backup.
    pub fn backup_to(&self, target_db_path: &Path) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        if target_db_path.exists() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "The temporary backup target already exists.",
            )
            .into());
        }
        if let Some(dir) = target_db_path.parent() {
            if !dir.as_os_str().is_empty() {
                std::fs::create_dir_all(dir)?;
            }
        }
        {
            let conn = self.conn.lock().unwrap();
            conn.execute("VACUUM INTO ?1", params![target_db_path.to_string_lossy().as_ref()])?;
        }
        let target = Connection::open(target_db_path)?;
        let result: String = target.query_row("PRAGMA quick_check", [], |r| r.get(0))?;
        if !result.eq_ignore_ascii_case("ok") {
            return Err(format!("SQLite backup verification failed: {result}").into());
        }
        Ok(())
    }

    /// Flush WAL (equivalent of the C# Dispose checkpoint before close).
    pub fn close(&self) {
        self.checkpoint();
    }

    pub fn upsert_device(&self, d: &openwire_core::models::Device) -> Result<(), rusqlite::Error> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO devices(id,name,ip,mac,vendor,kind,is_gateway,is_this,first_seen,last_seen,online,description,os) \
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13) \
             ON CONFLICT(id) DO UPDATE SET name=?2, ip=?3, vendor=?5, kind=?6, \
               is_gateway=?7, last_seen=?10, online=?11, description=?12, os=?13",
            params![
                d.id,
                d.name,
                d.ip_address,
                d.mac_address,
                d.vendor,
                device_kind_code(d.kind),
                if d.is_gateway { 1 } else { 0 },
                if d.is_this_device { 1 } else { 0 },
                d.first_seen.timestamp(),
                d.last_seen.timestamp(),
                if d.is_online { 1 } else { 0 },
                d.description,
                d.operating_system
            ],
        )?;
        Ok(())
    }

    pub fn mark_devices_offline(&self, online_ids: &[String]) -> Result<(), rusqlite::Error> {
        let conn = self.conn.lock().unwrap();
        let online: std::collections::HashSet<String> =
            online_ids.iter().map(|s| s.to_lowercase()).collect();
        let mut stmt = conn.prepare("SELECT id FROM devices WHERE online=1")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut to_offline = Vec::new();
        for row in rows {
            let id = row?;
            if !online.contains(&id.to_lowercase()) {
                to_offline.push(id);
            }
        }
        drop(stmt);
        for id in &to_offline {
            conn.execute("UPDATE devices SET online=0 WHERE id=?1", params![id])?;
        }
        Ok(())
    }

    pub fn get_devices(&self) -> Result<Vec<openwire_core::models::Device>, rusqlite::Error> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id,COALESCE(NULLIF(custom_name,''),name),ip,mac,vendor,kind,is_gateway,is_this,first_seen,last_seen,online, \
                    COALESCE(description,''),COALESCE(os,'') \
             FROM devices ORDER BY online DESC, is_this DESC, last_seen DESC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(openwire_core::models::Device {
                id: r.get(0)?,
                name: r.get(1)?,
                ip_address: r.get(2)?,
                mac_address: r.get(3)?,
                vendor: r.get(4)?,
                kind: device_kind_from_code(r.get::<_, i64>(5)?),
                is_gateway: r.get::<_, i64>(6)? != 0,
                is_this_device: r.get::<_, i64>(7)? != 0,
                first_seen: unix_to_dto(r.get::<_, i64>(8)?),
                last_seen: unix_to_dto(r.get::<_, i64>(9)?),
                is_online: r.get::<_, i64>(10)? != 0,
                description: r.get(11)?,
                operating_system: r.get(12)?,
                ..Default::default()
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn get_known_device_ids(&self) -> Result<Vec<String>, rusqlite::Error> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare("SELECT id FROM devices")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn rename_device(&self, id: &str, name: &str) -> Result<(), rusqlite::Error> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE devices SET custom_name=?1 WHERE id=?2",
            params![name, id],
        )?;
        Ok(())
    }

    pub fn forget_device(&self, id: &str) -> Result<(), rusqlite::Error> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM devices WHERE id=?1", params![id])?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openwire_core::models::{AlertKind, FirewallMode};

    fn temp_store(tag: &str) -> (HistoryStore, PathBuf) {
        let dir = std::env::temp_dir().join(format!("ow-store-test-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("openwire.db");
        (HistoryStore::open(&path).unwrap(), path)
    }

    #[test]
    fn schema_and_settings_roundtrip_storage_format() {
        let (store, path) = temp_store("settings");
        let mut settings = AppSettings::default();
        settings.firewall_mode = FirewallMode::AskToConnect;
        settings.theme = "Oscuro".to_string();
        settings.history_retention_days = 42;
        settings.virus_total_api_key = "test-key".to_string();
        settings.enabled_alerts.insert(AlertKind::NewApp, false);
        settings.enabled_alerts.insert(AlertKind::Lockdown, true);
        store.save_settings(&settings).unwrap();

        // Raw stored JSON uses the .NET-default shape (PascalCase, numeric enums).
        let raw = store.get_state_value("settings").unwrap();
        assert!(raw.contains("\"FirewallMode\":2"), "raw: {raw}");
        assert!(raw.contains("\"EnabledAlerts\":{\"0\":false,\"17\":true}"), "raw: {raw}");
        assert!(raw.contains("\"HistoryRetentionDays\":42"), "raw: {raw}");
        assert!(raw.contains("\"VirusTotalApiKey\":\"dpapi:v1:"), "raw: {raw}");

        let loaded = store.load_settings();
        assert_eq!(loaded.firewall_mode, FirewallMode::AskToConnect);
        assert_eq!(loaded.theme, "Oscuro");
        assert_eq!(loaded.history_retention_days, 42);
        assert_eq!(loaded.virus_total_api_key, "test-key");
        assert_eq!(loaded.enabled_alerts.get(&AlertKind::NewApp), Some(&false));
        assert_eq!(loaded.enabled_alerts.get(&AlertKind::Lockdown), Some(&true));

        // Tables from the C# schema exist.
        let conn = store.conn.lock().unwrap();
        for table in ["kv", "app_meta", "traffic_min", "usage_app", "usage_host", "traffic_day", "usage_app_day", "country_seen", "minute_batch_commit", "host_meta", "alerts", "devices", "blocklist_entry"] {
            let n: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?1",
                    params![table],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(n, 1, "missing table {table}");
        }
        drop(conn);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn blocklist_entries_and_state() {
        use crate::engine::blocklist_matcher::EntryKind;
        let (store, path) = temp_store("blocklist");
        store.set_state_value("k", "v").unwrap();
        assert_eq!(store.get_state_value("k").as_deref(), Some("v"));

        store
            .replace_blocklist_entries(
                "list1",
                &[
                    (EntryKind::Domain, "evil.example.com".to_string()),
                    (EntryKind::Ip, "203.0.113.7".to_string()),
                    (EntryKind::Domain, "evil.example.com".to_string()),
                ],
            )
            .unwrap();
        let loaded = store.load_blocklist_entries("list1").unwrap();
        assert_eq!(loaded.len(), 2);
        assert!(loaded.contains(&(EntryKind::Domain, "evil.example.com".to_string())));
        assert!(loaded.contains(&(EntryKind::Ip, "203.0.113.7".to_string())));

        store.delete_blocklist_entries("list1").unwrap();
        assert!(store.load_blocklist_entries("list1").unwrap().is_empty());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn minute_batch_idempotent_and_counts() {
        let (store, path) = temp_store("batch");
        let apps = vec![AppMinuteWrite { app_id: "a1".into(), bytes_in: 10, bytes_out: 5 }];
        let hosts = vec![
            HostMinuteWrite {
                host_key: "example.com".into(),
                remote_address: "93.184.216.34".into(),
                host_name: "example.com".into(),
                country_code: "US".into(),
                country_name: "United States".into(),
                bytes_in: 7,
                bytes_out: 3,
            },
            HostMinuteWrite {
                host_key: "other.example.com".into(),
                remote_address: "93.184.216.35".into(),
                host_name: String::new(),
                country_code: "us".into(),
                country_name: String::new(),
                bytes_in: 1,
                bytes_out: 1,
            },
        ];
        let batch = "0123456789abcdef0123456789abcdef";
        let first = store
            .write_minute_batch(batch, 1000, 20000, 100, 50, &apps, &hosts, 1700000000)
            .unwrap();
        // marker 1 + global 2 + app 2 + hosts 2*2 + country 1 (US/us deduped)
        assert_eq!(first.statement_executions, 10);
        assert_eq!(first.app_rows, 1);
        assert_eq!(first.host_rows, 2);
        assert_eq!(first.country_rows, 1);

        let second = store
            .write_minute_batch(batch, 1000, 20000, 100, 50, &apps, &hosts, 1700000000)
            .unwrap();
        assert_eq!(second.statement_executions, 1);
        assert_eq!(second.app_rows, 0);

        let conn = store.conn.lock().unwrap();
        let (bin, bout): (i64, i64) = conn
            .query_row("SELECT bytes_in, bytes_out FROM traffic_min WHERE bucket=1000", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .unwrap();
        assert_eq!((bin, bout), (100, 50));
        let day_in: i64 = conn
            .query_row("SELECT bytes_in FROM traffic_day WHERE day=20000", [], |r| r.get(0))
            .unwrap();
        assert_eq!(day_in, 100);
        let app_in: i64 = conn
            .query_row("SELECT bytes_in FROM usage_app WHERE app_id='a1' AND bucket=1000", [], |r| r.get(0))
            .unwrap();
        assert_eq!(app_in, 10);
        let country_first: i64 = conn
            .query_row("SELECT first_seen FROM country_seen WHERE code='US'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(country_first, 1700000000);
        drop(conn);

        // Additive singles.
        store.add_global_minute(1000, 1, 2).unwrap();
        store.add_app_minute("a1", 1000, 1, 1).unwrap();
        store.add_host_minute("example.com", 1000, 2, 2).unwrap();
        store.add_global_day(20000, 3, 4).unwrap();
        store.add_app_day("a1", 20000, 5, 6).unwrap();
        store.touch_country("", 5).unwrap();

        // App/host meta.
        let app = openwire_core::models::AppInfo {
            id: "a1".into(),
            name: "App".into(),
            publisher: "Pub".into(),
            version: "1.0".into(),
            is_signed: true,
            ..Default::default()
        };
        store.upsert_app_meta(&app).unwrap();
        assert_eq!(store.get_app_meta("a1").unwrap(), Some(("Pub".into(), "1.0".into(), true)));
        assert_eq!(store.get_app_meta("missing").unwrap(), None);

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn usage_queries_and_prune() {
        let (store, path) = temp_store("queries");
        let app = openwire_core::models::AppInfo {
            id: "a1".into(),
            name: "App".into(),
            executable_path: "C:\\a.exe".into(),
            ..Default::default()
        };
        store.upsert_app_meta(&app).unwrap();
        store.add_global_minute(1000, 10, 5).unwrap();
        store.add_global_minute(1060, 20, 5).unwrap();
        store.add_app_minute("a1", 1000, 10, 5).unwrap();
        store.add_app_minute("a1", 1060, 20, 5).unwrap();
        store.add_host_minute("example.com", 1000, 10, 5).unwrap();
        store.upsert_host_meta("example.com", "1.2.3.4", "example.com", &openwire_core::models::GeoInfo {
            country_code: "US".into(),
            country_name: "United States".into(),
            ..Default::default()
        }).unwrap();
        store.add_global_day(20000, 30, 10).unwrap();
        store.add_app_day("a1", 20000, 30, 10).unwrap();
        store.touch_country("US", 1700000000).unwrap();

        assert_eq!(store.query_global(0, 2000).unwrap(), vec![(1000, 10, 5), (1060, 20, 5)]);
        assert_eq!(store.query_app_minutes("a1", 0, 2000).unwrap().len(), 2);
        let by_app = store.query_usage_by_app(0, 2000).unwrap();
        assert_eq!(by_app.len(), 1);
        assert_eq!(by_app[0].app.name, "App");
        assert_eq!(by_app[0].total(), 40);
        let by_host = store.query_usage_by_host(0, 2000).unwrap();
        assert_eq!(by_host.len(), 1);
        assert_eq!(by_host[0].host, "example.com");
        assert_eq!(by_host[0].geo.country_code, "US");
        assert_eq!(store.data_plan_used(0).unwrap(), 40);
        assert_eq!(store.app_used_since_day("a1", 0).unwrap(), 40);
        assert_eq!(store.total_traffic().unwrap(), (30, 10));
        assert_eq!(store.query_global_daily(0, 30000).unwrap(), vec![(20000, 30, 10)]);
        assert_eq!(store.app_daily_baseline(0, 30000).unwrap(), vec![("a1".to_string(), 1, 30, 10)]);
        assert_eq!(store.new_countries_since(1600000000).unwrap(), vec![("US".to_string(), 1700000000)]);
        assert_eq!(store.country_name("US").unwrap(), "United States");
        assert_eq!(store.country_name("ZZ").unwrap(), "ZZ");
        assert!(!store.query_app_by_hour(0, 2000).unwrap().is_empty());
        assert!(!store.query_app_by_day(0, 2000).unwrap().is_empty());

        // Prune minute rows before 1030, keep day rollups.
        let removed = store.prune_old_history(1030, 0).unwrap();
        assert!(removed >= 3, "removed={removed}");
        assert_eq!(store.query_global(0, 2000).unwrap(), vec![(1060, 20, 5)]);
        // host_meta for example.com dropped (its only usage row was pruned)
        assert_eq!(store.country_name("US").unwrap(), "US");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn alerts_and_devices_and_backup() {
        use openwire_core::models::{Alert, AlertKind, AlertSeverity, Device, DeviceKind};
        let (store, path) = temp_store("alerts");
        let mut alert = Alert {
            time: DateTime::from_timestamp(1700000000, 0).unwrap().with_timezone(&FixedOffset::east_opt(3600).unwrap()),
            kind: AlertKind::NewApp,
            severity: AlertSeverity::Warning,
            title: "New app".into(),
            message: "Chrome connected".into(),
            app_id: Some("a1".into()),
            ..Default::default()
        };
        let id = store.insert_alert(&mut alert).unwrap();
        assert!(id > 0);
        assert_eq!(alert.id, id);
        let mut alert2 = Alert { title: "Second".into(), ..Default::default() };
        store.insert_alert(&mut alert2).unwrap();
        assert_eq!(store.unread_alert_count().unwrap(), 2);

        let alerts = store.get_alerts(10).unwrap();
        assert_eq!(alerts.len(), 2);
        assert_eq!(alerts[0].title, "Second"); // newest first
        assert_eq!(alerts[1].kind, AlertKind::NewApp);
        assert_eq!(alerts[1].severity, AlertSeverity::Warning);
        assert_eq!(alerts[1].time.timestamp(), 1700000000);
        assert_eq!(alerts[1].app_id.as_deref(), Some("a1"));
        assert_eq!(alerts[1].app_name, None);

        store.ack_alert(id).unwrap();
        assert_eq!(store.unread_alert_count().unwrap(), 1);
        store.ack_all_alerts().unwrap();
        assert_eq!(store.unread_alert_count().unwrap(), 0);

        // Devices.
        let t = DateTime::from_timestamp(1700000000, 0).unwrap().with_timezone(&FixedOffset::east_opt(0).unwrap());
        let device = Device {
            id: "AA:BB:CC:DD:EE:FF".into(),
            name: "Router".into(),
            ip_address: "192.168.1.1".into(),
            mac_address: "AA:BB:CC:DD:EE:FF".into(),
            vendor: "ACME".into(),
            kind: DeviceKind::Router,
            is_gateway: true,
            is_online: true,
            first_seen: t,
            last_seen: t,
            ..Default::default()
        };
        store.upsert_device(&device).unwrap();
        store.rename_device("AA:BB:CC:DD:EE:FF", "My Router").unwrap();
        let devices = store.get_devices().unwrap();
        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].name, "My Router");
        assert_eq!(devices[0].kind, DeviceKind::Router);
        assert!(devices[0].is_gateway);
        assert!(devices[0].is_online);
        assert_eq!(store.get_known_device_ids().unwrap(), vec!["AA:BB:CC:DD:EE:FF".to_string()]);

        store.mark_devices_offline(&[]).unwrap();
        assert!(!store.get_devices().unwrap()[0].is_online);

        store.forget_device("AA:BB:CC:DD:EE:FF").unwrap();
        assert!(store.get_devices().unwrap().is_empty());
        assert!(store.get_known_app_ids().unwrap().is_empty());

        // Backup.
        let backup_path = path.with_file_name("backup.db");
        let _ = std::fs::remove_file(&backup_path);
        store.backup_to(&backup_path).unwrap();
        assert!(backup_path.exists());
        assert!(store.backup_to(&backup_path).is_err());
        let restored = HistoryStore::open(&backup_path).unwrap();
        assert_eq!(restored.get_alerts(10).unwrap().len(), 2);
        drop(restored);
        let _ = std::fs::remove_file(&backup_path);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn clear_data_and_oldest() {
        let (store, path) = temp_store("clear");
        assert!(store.oldest_record_utc().is_none());
        store.clear_data(ClearDataMode::MinuteHistory).unwrap();
        assert!(store.database_bytes() > 0);
        let _ = std::fs::remove_file(&path);
    }
}
