use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::time::Duration;

use chrono::{Datelike, Local, NaiveDate, TimeZone};

use openwire_core::ipc::{DeviceChangedEvent, IpcMessage};
use openwire_core::models::{Alert, AlertKind, AppSettings, Device, StorageInfo};

use super::monitor_engine::{local_day_start, utc_now, MonitorEngine};
use super::monitor_firewall::normalize_profile_rules;

impl MonitorEngine {
    pub(crate) fn run_periodic_checks(&self) {
        let settings = self.settings_snapshot();
        if settings.monitor_dns_changes {
            let dns_servers = self.scanner.get_local_info().dns_servers;
            if let Some(a) = self.alerts.lock().unwrap().check_dns_servers(&dns_servers) {
                self.persist(a);
            }
        }
        if settings.monitor_hosts_file {
            if let Some(a) = self.integrity.lock().unwrap().check_hosts_file() {
                self.persist(a);
            }
        }
        if settings.monitor_arp_spoofing {
            let alerts = self.integrity.lock().unwrap().check_gateway_arp();
            for a in alerts {
                self.persist(a);
            }
        }
        if settings.monitor_proxy_changes {
            if let Some(a) = self.integrity.lock().unwrap().check_proxy() {
                self.persist(a);
            }
        }
        if settings.monitor_internet_access {
            if let Some(a) = self.integrity.lock().unwrap().check_internet_access() {
                self.persist(a);
            }
        }
        if settings.monitor_app_info {
            self.check_app_info_changes();
        }
        if settings.data_plan.enabled {
            let used = self.store.data_plan_used(self.cycle_start_bucket()).unwrap_or(0);
            let plan = {
                let mut guard = self.settings.lock().unwrap();
                guard.data_plan.used_bytes = used;
                guard.data_plan.clone()
            };
            if let Some(a) = self.alerts.lock().unwrap().check_data_plan(&plan) {
                self.persist(a);
            }
        }
        self.check_app_quotas();
        self.reconcile_quota_blocks();
        self.retry_quota_cleanup();
        self.retry_blocklist_cleanup();
        self.refresh_network();
        self.refresh_firewall_cache();
        self.evict_idle_apps();
    }

    fn check_app_info_changes(&self) {
        let apps: Vec<(String, String)> = {
            let store = self.app_store.lock().unwrap();
            store
                .values()
                .filter(|u| !u.app.executable_path.is_empty())
                .map(|u| (u.app.id.clone(), u.app.executable_path.clone()))
                .collect()
        };
        for (app_id, path) in apps {
            let metadata = match std::fs::metadata(&path) {
                Ok(m) => m,
                Err(_) => continue,
            };
            let Ok(modified) = metadata.modified() else {
                continue;
            };
            let mtime = modified
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos() as i64 / 100 + 116_444_736_000_000_000)
                .unwrap_or(0);
            let key = path.to_lowercase();
            let prev = {
                let mut map = self.app_file_mtime.lock().unwrap();
                match map.get(&key) {
                    None => {
                        map.insert(key, mtime);
                        continue;
                    }
                    Some(p) => *p,
                }
            };
            if mtime == prev {
                continue;
            }
            self.app_file_mtime.lock().unwrap().insert(key, mtime);
            let baseline = self.store.get_app_meta(&app_id).unwrap_or(None);
            let fresh = self.processes.read_fresh(&path);
            let _ = self.store.upsert_app_meta(&fresh);
            let Some((publisher, version, signed)) = baseline else {
                continue;
            };
            if !self.with_settings(|s| s.is_alert_enabled(AlertKind::AppInfoChanged)) {
                continue;
            }
            if let Some(alert) = self
                .alerts
                .lock()
                .unwrap()
                .check_app_info(&fresh, &publisher, &version, signed)
            {
                self.persist(alert);
            }
        }
    }

    fn evict_idle_apps(&self) {
        let cutoff = utc_now() - chrono::Duration::minutes(15);
        self.app_store.lock().unwrap().retain(|_, u| {
            !(!u.is_active && u.active_connections == 0 && u.last_seen < cutoff)
        });
    }

    pub(crate) fn prune_history(&self) {
        let settings = self.settings_snapshot();
        let days = settings.history_retention_days;
        if days <= 0 {
            return;
        }
        let now = utc_now().timestamp();
        let mut minute_cutoff = now - days * 86_400;
        if settings.data_plan.enabled {
            minute_cutoff = minute_cutoff.min(self.cycle_start_bucket());
        }
        let day_cutoff = local_day_start(now) - days.max(730) * 86_400;
        match self.store.prune_old_history(minute_cutoff, day_cutoff) {
            Ok(removed) => {
                if removed > 0 {
                    self.mark_status_db_dirty();
                    eprintln!("[Engine] pruned {removed} history rows older than {days}d.");
                }
            }
            Err(ex) => eprintln!("[Engine] prune: {ex}"),
        }
    }

    fn refresh_network(&self) {
        let network = super::network_identity::current();
        if network.fingerprint.is_empty() {
            *self.network.lock().unwrap() = network;
            return;
        }
        let fingerprint = network.fingerprint.clone();
        *self.network.lock().unwrap() = network;
        let to_activate = {
            let settings = self.settings.lock().unwrap();
            let active = self.active_profile_obj_locked(&settings);
            if let Some(active) = &active {
                if active
                    .auto_activate_on_network
                    .eq_ignore_ascii_case(&fingerprint)
                {
                    return;
                }
            }
            settings
                .firewall_profiles
                .iter()
                .find(|p| {
                    !p.auto_activate_on_network.is_empty()
                        && p.auto_activate_on_network.eq_ignore_ascii_case(&fingerprint)
                })
                .filter(|p| !p.name.eq_ignore_ascii_case(&settings.active_profile))
                .map(|p| p.name.clone())
        };
        if let Some(name) = to_activate {
            if let Err(ex) = self.activate_profile(&name) {
                eprintln!("[Engine] network refresh: {ex}");
            }
        }
    }

    // ---- alerts / devices ----

    pub fn get_alerts(&self, limit: i64) -> Vec<Alert> {
        self.store.get_alerts(limit).unwrap_or_default()
    }

    pub fn ack_alert(&self, id: i64, all: bool) {
        if all {
            let _ = self.store.ack_all_alerts();
        } else {
            let _ = self.store.ack_alert(id);
        }
        self.mark_status_db_dirty();
    }

    pub fn get_devices(&self) -> Vec<Device> {
        self.store.get_devices().unwrap_or_default()
    }

    pub fn rescan_devices(&self) {
        if self.scanning.swap(true, Ordering::Relaxed) {
            return;
        }
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.rescan_devices_inner();
        }));
        if result.is_err() {
            eprintln!("[Engine] device scan: panicked");
        }
        self.scanning.store(false, Ordering::Relaxed);
    }

    fn rescan_devices_inner(&self) {
        *self.last_device_scan.lock().unwrap() = utc_now();
        let found = self.scanner.scan();
        for d in &found {
            let _ = self.store.upsert_device(d);
        }
        let ids: Vec<String> = found.iter().map(|d| d.id.clone()).collect();
        let _ = self.store.mark_devices_offline(&ids);
        if self.with_settings(|s| s.monitor_new_devices) {
            let new_alerts = self.alerts.lock().unwrap().check_devices(&found);
            for a in new_alerts {
                self.persist(a);
            }
        }
        let online = found.iter().filter(|d| d.is_online).count() as i64;
        for d in &found {
            self.emit(IpcMessage::DeviceChangedEvent(DeviceChangedEvent {
                device: d.clone(),
                ..Default::default()
            }));
        }
        self.status.lock().unwrap().online_device_count = online;
    }

    pub fn rename_device(&self, id: &str, name: &str) {
        let _ = self.store.rename_device(id, name);
    }

    pub fn forget_device(&self, id: &str) {
        let _ = self.store.forget_device(id);
    }

    // ---- settings / storage ----

    pub fn get_settings(&self) -> AppSettings {
        self.settings_snapshot()
    }

    pub fn set_settings(&self, settings: AppSettings) -> Result<(), String> {
        let mut settings = settings;
        for profile in settings.firewall_profiles.iter_mut() {
            normalize_profile_rules(profile);
        }
        {
            let mut guard = self.settings.lock().unwrap();
            self.store.save_settings(&settings).map_err(|e| e.to_string())?;
            *guard = settings.clone();
        }
        self.dns.set_enabled(settings.resolve_host_names);
        self.reputation.set_api_key(Some(&settings.virus_total_api_key));
        if settings.data_plan.enabled {
            let used = self.store.data_plan_used(self.cycle_start_bucket()).unwrap_or(0);
            self.settings.lock().unwrap().data_plan.used_bytes = used;
        }
        self.blocklist.configure(settings.blocklists.clone());
        if !settings.blocklist_enforce {
            self.clear_blocklist_enforcement();
        }
        self.reconcile_quota_blocks();
        self.set_firewall_mode(settings.firewall_mode)
    }

    pub fn get_storage_info(&self) -> StorageInfo {
        StorageInfo {
            data_directory: self.data_dir.to_string_lossy().into_owned(),
            database_bytes: self.store.database_bytes(),
            free_bytes: disk_free_space(&self.data_dir),
            oldest_record: self.store.oldest_record_utc(),
            restart_required: false,
        }
    }

    pub fn clear_data(&self, mode: openwire_core::models::ClearDataMode) -> StorageInfo {
        let _ = self.store.clear_data(mode);
        self.mark_status_db_dirty();
        self.get_storage_info()
    }

    pub fn relocate_storage(&self, new_dir: &str) -> Result<StorageInfo, String> {
        let mut info = self.get_storage_info();
        if new_dir.trim().is_empty() {
            return Ok(info);
        }
        let prepared =
            crate::storage::storage_security::prepare_data_directory(new_dir)?;
        if prepared.to_string_lossy().eq_ignore_ascii_case(&self.data_dir.to_string_lossy()) {
            return Ok(info);
        }
        let target_db = prepared.join("openwire.db");
        let temp_db = prepared.join(format!(
            ".openwire.{}.tmp",
            super::monitor_engine::random_guid_n()
        ));
        let mut relocate = || -> Result<(), String> {
            self.store
                .backup_to(&temp_db)
                .map_err(|e| e.to_string())?;
            crate::storage::storage_security::reject_reparse_file(&target_db)?;
            delete_stale_sidecar(&target_db.with_extension("db-wal"))?;
            delete_stale_sidecar(&target_db.with_extension("db-shm"))?;
            if target_db.exists() {
                std::fs::remove_file(&target_db).map_err(|e| e.to_string())?;
            }
            std::fs::rename(&temp_db, &target_db).map_err(|e| e.to_string())?;
            crate::storage::storage_security::ensure_private_file(&target_db)?;
            let target_bytes = std::fs::metadata(&target_db).map(|m| m.len() as i64).unwrap_or(0);
            crate::storage::storage_security::write_private_text_file_atomic(
                &data_dir_pointer_path(),
                &prepared.to_string_lossy(),
            )?;
            info.data_directory = prepared.to_string_lossy().into_owned();
            info.database_bytes = target_bytes;
            info.restart_required = true;
            Ok(())
        };
        if let Err(ex) = relocate() {
            eprintln!("[storage] relocate failed: {ex}");
        }
        let _ = std::fs::remove_file(&temp_db);
        Ok(info)
    }

    pub(crate) fn cycle_start_bucket(&self) -> i64 {
        let now_local = Local::now();
        let day = self
            .with_settings(|s| s.data_plan.billing_cycle_start_day)
            .clamp(1, 28);
        let today = now_local.date_naive();
        let mut candidate = NaiveDate::from_ymd_opt(today.year(), today.month(), day as u32)
            .unwrap_or(today);
        if candidate > today {
            let first = today.with_day(1).unwrap_or(today);
            candidate = first - chrono::Duration::days(1) + chrono::Duration::days(day as i64 - 1);
        }
        let midnight = candidate.and_hms_opt(0, 0, 0);
        let start_unix = midnight
            .and_then(|dt| Local.from_local_datetime(&dt).single())
            .map(|d| d.timestamp())
            .unwrap_or_else(|| local_day_start(now_local.timestamp()));
        start_unix / 60 * 60
    }

    pub fn dispose(&self) {
        if self.disposed.swap(true, Ordering::Relaxed) {
            return;
        }
        if let Some(handle) = self.tick_thread.lock().unwrap().take() {
            let _ = handle.join();
        }
        let tasks: Vec<_> = self.background_tasks.lock().unwrap().drain(..).collect();
        for task in tasks {
            let _ = task.join();
        }
        // Never gate cleanup on the capability probe: retry lockdown removal.
        let mut last_error: Option<String> = None;
        for attempt in 1..=4u64 {
            match self.firewall.set_block_all(false) {
                Ok(()) if !self.firewall.is_block_all_active() => {
                    last_error = None;
                    break;
                }
                Ok(()) => {
                    last_error = Some("Lockdown rules remain active after removal.".to_string());
                }
                Err(ex) => {
                    last_error = Some(ex);
                }
            }
            if attempt < 4 {
                std::thread::sleep(Duration::from_millis(150 * attempt));
            }
        }
        if let Some(last) = last_error {
            eprintln!("[Firewall] CRITICAL: shutdown could not remove lockdown rules after 4 attempts: {last}");
        }
        let current_bucket = self.core.lock().unwrap().current_bucket;
        self.seal_minute(current_bucket);
        self.flush_queued_minutes(true);
        self.etw.stop();
        self.reputation.dispose();
        self.hardware.dispose();
        self.store.close();
    }
}

impl Drop for MonitorEngine {
    fn drop(&mut self) {
        self.dispose();
    }
}

fn delete_stale_sidecar(path: &Path) -> Result<(), String> {
    if !path.exists() {
        return Ok(());
    }
    crate::storage::storage_security::reject_reparse_file(path)?;
    std::fs::remove_file(path).map_err(|e| e.to_string())
}

pub fn data_dir_pointer_path() -> PathBuf {
    let base = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".to_string());
    PathBuf::from(base).join("OpenWire").join("datadir.txt")
}

fn disk_free_space(path: &Path) -> i64 {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetDiskFreeSpaceExW(
            directory: *const u16,
            free_available: *mut u64,
            total: *mut u64,
            total_free: *mut u64,
        ) -> i32;
    }
    let wide: Vec<u16> = path
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut avail: u64 = 0;
    let ok = unsafe {
        GetDiskFreeSpaceExW(
            wide.as_ptr(),
            &mut avail,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    if ok != 0 {
        avail as i64
    } else {
        0
    }
}

// Keep HashSet import used by retain callers in this file's scope.
#[allow(dead_code)]
fn _hashset_anchor(_: &HashSet<String>) {}
