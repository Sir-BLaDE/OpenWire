use std::collections::{HashMap, HashSet};
use std::sync::atomic::Ordering;

use chrono::{Datelike, Local, NaiveDate, TimeZone};

use openwire_core::ipc::{IpcMessage, StatusChangedEvent};
use openwire_core::models::{
    Alert, AlertKind, AlertSeverity, AppFirewallRule, AppFirewallStatus, AppQuota,
    BlocklistStatusItem, BlocklistSubscription, ConnectionInfo, FirewallMode, FirewallProfile,
    FirewallProfileRule, FirewallStatus, QuotaPeriod,
};
use openwire_core::util::byte_formatter;

use super::alert_engine::has_remote_peer;
use super::monitor_engine::{local_day_start, utc_now, MonitorEngine};

const MAX_BLOCKED_ADDRESSES: usize = 256;
const BLOCKED_ADDRESSES_KEY: &str = "blocklist.blocked";
const QUOTA_STATE_KEY: &str = "quota.state";
const QUOTA_BLOCKED_KEY: &str = "quota.blocked";
const PANIC_UNTIL_KEY: &str = "panic.until";
const QUOTA_WARN_FRACTION: f64 = 0.9;

const BLOCKLIST_PRESETS: [(&str, &str, &str); 3] = [
    (
        "urlhaus",
        "URLhaus malware hosts (abuse.ch)",
        "https://urlhaus.abuse.ch/downloads/hostfile/",
    ),
    (
        "stevenblack",
        "StevenBlack ads + malware",
        "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
    ),
    (
        "peterlowe",
        "Peter Lowe ad/tracking servers",
        "https://pgl.yoyo.org/adservers/serverlist.php?hostformat=hosts&showintro=0&mimetype=plaintext",
    ),
];

pub(crate) fn clone_profile(p: &FirewallProfile, active_name: &str) -> FirewallProfile {
    FirewallProfile {
        name: p.name.clone(),
        auto_activate_on_network: p.auto_activate_on_network.clone(),
        network_label: p.network_label.clone(),
        mode: p.mode,
        blocked_app_ids: p.blocked_apps.iter().map(|r| r.app_id.clone()).collect(),
        blocked_apps: p.blocked_apps.clone(),
        is_active: p.name.eq_ignore_ascii_case(active_name),
    }
}

pub(crate) fn normalize_profile_rules(profile: &mut FirewallProfile) -> bool {
    let mut changed = false;
    // Directional entries are authoritative when both wire formats contain an app.
    let mut normalized: Vec<FirewallProfileRule> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for rule in &profile.blocked_apps {
        if rule.app_id.trim().is_empty() || (!rule.block_incoming && !rule.block_outgoing) {
            changed = true;
            continue;
        }
        if !seen.insert(rule.app_id.to_lowercase()) {
            changed = true;
            continue;
        }
        normalized.push(rule.clone());
    }
    for app_id in &profile.blocked_app_ids {
        if app_id.trim().is_empty() {
            continue;
        }
        if seen.insert(app_id.to_lowercase()) {
            normalized.push(FirewallProfileRule {
                app_id: app_id.clone(),
                block_incoming: true,
                block_outgoing: true,
            });
            changed = true;
        }
    }
    if !profile.blocked_app_ids.is_empty() {
        changed = true;
    }
    profile.blocked_app_ids.clear();
    if profile.blocked_apps.len() != normalized.len()
        || profile.blocked_apps.iter().zip(normalized.iter()).any(|(a, b)| {
            !a.app_id.eq_ignore_ascii_case(&b.app_id)
                || a.block_incoming != b.block_incoming
                || a.block_outgoing != b.block_outgoing
        })
    {
        changed = true;
    }
    profile.blocked_apps = normalized;
    changed
}

fn is_path_fully_qualified(path: &str) -> bool {
    let bytes = path.as_bytes();
    if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
    {
        return true;
    }
    if path.starts_with(r"\\") {
        let rest = &path[2..];
        let mut parts = rest.split(['\\', '/']);
        let host_ok = parts.next().is_some_and(|s| !s.is_empty());
        let share_ok = parts.next().is_some_and(|s| !s.is_empty());
        return host_ok && share_ok;
    }
    false
}

impl MonitorEngine {
    pub(crate) fn active_profile_obj_locked(
        &self,
        settings: &openwire_core::models::AppSettings,
    ) -> Option<FirewallProfile> {
        settings
            .firewall_profiles
            .iter()
            .find(|p| p.name.eq_ignore_ascii_case(&settings.active_profile))
            .cloned()
    }

    pub(crate) fn ensure_profiles(&self) {
        let mut settings = self.settings.lock().unwrap();
        let mut changed = false;
        if settings.firewall_profiles.is_empty() {
            let mode = settings.firewall_mode;
            settings.firewall_profiles.push(FirewallProfile {
                name: "Default".to_string(),
                mode,
                ..Default::default()
            });
            changed = true;
        }
        for profile in settings.firewall_profiles.iter_mut() {
            changed |= normalize_profile_rules(profile);
        }
        if settings.active_profile.is_empty()
            || !settings
                .firewall_profiles
                .iter()
                .any(|p| p.name.eq_ignore_ascii_case(&settings.active_profile))
        {
            settings.active_profile = settings.firewall_profiles[0].name.clone();
            changed = true;
        }
        if changed {
            if let Err(ex) = self.store.save_settings(&settings) {
                eprintln!("[Engine] persist profiles: {ex}");
            }
        }
    }

    pub(crate) fn ensure_blocklist_presets(&self) {
        let mut settings = self.settings.lock().unwrap();
        let mut changed = false;
        for (id, name, url) in BLOCKLIST_PRESETS {
            match settings
                .blocklists
                .iter_mut()
                .find(|b| b.id.eq_ignore_ascii_case(id))
            {
                None => {
                    settings.blocklists.push(BlocklistSubscription {
                        id: id.to_string(),
                        name: name.to_string(),
                        url: url.to_string(),
                        enabled: false,
                        is_preset: true,
                    });
                    changed = true;
                }
                Some(existing) => {
                    if !existing.is_preset {
                        existing.is_preset = true;
                        changed = true;
                    }
                }
            }
        }
        if changed {
            if let Err(ex) = self.store.save_settings(&settings) {
                eprintln!("[Engine] persist blocklists: {ex}");
            }
        }
    }

    pub fn get_firewall(
        &self,
    ) -> (FirewallStatus, Vec<AppFirewallRule>, Vec<FirewallProfile>) {
        let lockdown = self.can_enforce_firewall() && self.firewall.is_block_all_active();
        let (status, profiles) = {
            let settings = self.settings.lock().unwrap();
            let network = self.network.lock().unwrap().clone();
            let status = FirewallStatus {
                mode: settings.firewall_mode,
                active_profile: settings.active_profile.clone(),
                network_name: network.name.clone(),
                network_fingerprint: network.fingerprint.clone(),
                blocked_app_count: self.firewall_cache.lock().unwrap().len() as i64,
                pending_app_count: self.pending_apps.lock().unwrap().len() as i64,
                can_enforce: self.can_enforce_firewall(),
                lockdown_active: lockdown,
                quota_exceeded_app_ids: self
                    .quota_exceeded
                    .lock()
                    .unwrap()
                    .iter()
                    .cloned()
                    .collect(),
                lockdown_until_unix: if lockdown {
                    self.panic_until.load(Ordering::Relaxed)
                } else {
                    0
                },
            };
            let profiles = settings
                .firewall_profiles
                .iter()
                .map(|p| clone_profile(p, &settings.active_profile))
                .collect();
            (status, profiles)
        };
        let rules: Vec<AppFirewallRule> = self
            .firewall_cache
            .lock()
            .unwrap()
            .values()
            .cloned()
            .collect();
        (status, rules, profiles)
    }

    pub fn save_profile(&self, profile: FirewallProfile) -> Result<(), String> {
        if profile.name.trim().is_empty() {
            return Ok(());
        }
        let mut profile = profile;
        normalize_profile_rules(&mut profile);
        let mut settings = self.settings.lock().unwrap();
        match settings
            .firewall_profiles
            .iter_mut()
            .find(|p| p.name.eq_ignore_ascii_case(&profile.name))
        {
            Some(existing) => *existing = profile,
            None => settings.firewall_profiles.push(profile),
        }
        self.store.save_settings(&settings).map_err(|e| e.to_string())
    }

    pub fn delete_profile(&self, name: &str) -> Result<(), String> {
        if name.is_empty() || name.eq_ignore_ascii_case("Default") {
            return Ok(());
        }
        let activate_default = {
            let mut settings = self.settings.lock().unwrap();
            settings
                .firewall_profiles
                .retain(|p| !p.name.eq_ignore_ascii_case(name));
            let activate = settings.active_profile.eq_ignore_ascii_case(name);
            if !activate {
                self.store.save_settings(&settings).map_err(|e| e.to_string())?;
            }
            activate
        };
        if activate_default {
            self.activate_profile("Default")?;
        }
        Ok(())
    }

    pub fn activate_profile(&self, name: &str) -> Result<(), String> {
        let profile = {
            let settings = self.settings.lock().unwrap();
            settings
                .firewall_profiles
                .iter()
                .find(|p| p.name.eq_ignore_ascii_case(name))
                .map(|found| clone_profile(found, &found.name))
        };
        let Some(profile) = profile else {
            return Ok(());
        };
        self.enforce_firewall_mode(profile.mode, Some(&profile))?;
        {
            let mut settings = self.settings.lock().unwrap();
            settings.active_profile = profile.name.clone();
            settings.firewall_mode = profile.mode;
            self.store.save_settings(&settings).map_err(|e| e.to_string())?;
        }
        let status = self.build_status(utc_now(), 0, 0);
        self.emit(IpcMessage::StatusChangedEvent(StatusChangedEvent {
            status,
            ..Default::default()
        }));
        Ok(())
    }

    fn apply_profile_blocks(&self, prof: &FirewallProfile) -> Result<(), String> {
        if !self.can_enforce_firewall() {
            return Ok(());
        }
        let mut desired: HashMap<String, FirewallProfileRule> = HashMap::new();
        for rule in &prof.blocked_apps {
            desired.insert(rule.app_id.to_lowercase(), rule.clone());
        }
        let current_rules = self.firewall.get_app_rules();
        let mut current: HashMap<String, AppFirewallRule> = HashMap::new();
        for rule in &current_rules {
            current.insert(rule.app_id.to_lowercase(), rule.clone());
        }
        for app_id in current.keys() {
            if !desired.contains_key(app_id) {
                self.firewall.unblock_app(app_id)?;
            }
        }
        for (key, wanted) in &desired {
            if let Some(existing) = current.get(key) {
                if existing.block_incoming == wanted.block_incoming
                    && existing.block_outgoing == wanted.block_outgoing
                {
                    continue;
                }
            }
            let (exe, name) = {
                let store = self.app_store.lock().unwrap();
                match store.get(key) {
                    Some(u) => (u.app.executable_path.clone(), u.app.name.clone()),
                    None => {
                        let exe = wanted.app_id.clone();
                        let name = file_name_without_extension(&exe);
                        (exe, name)
                    }
                }
            };
            if exe.trim().is_empty() || !is_path_fully_qualified(&exe) {
                return Err(format!(
                    "Cannot enforce profile rule for unresolved app '{}'.",
                    wanted.app_id
                ));
            }
            self.firewall.set_app_blocked(
                &exe,
                &wanted.app_id,
                &name,
                wanted.block_incoming,
                wanted.block_outgoing,
            )?;
        }
        let verified = self.firewall.get_app_rules();
        let converged = verified.len() == desired.len()
            && verified.iter().all(|rule| {
                desired
                    .get(&rule.app_id.to_lowercase())
                    .is_some_and(|w| {
                        rule.block_incoming == w.block_incoming
                            && rule.block_outgoing == w.block_outgoing
                    })
            });
        if !converged {
            return Err("Windows Firewall did not converge to the selected profile.".to_string());
        }
        self.replace_firewall_cache(verified);
        Ok(())
    }

    pub(crate) fn enforce_firewall_mode(
        &self,
        mode: FirewallMode,
        profile: Option<&FirewallProfile>,
    ) -> Result<(), String> {
        if !self.can_enforce_firewall() {
            return Ok(());
        }
        if mode == FirewallMode::Off {
            self.firewall.set_block_all(false)?;
            self.firewall.clear_app_rules()?;
            self.replace_firewall_cache(Vec::new());
            return Ok(());
        }
        if let Some(profile) = profile {
            self.apply_profile_blocks(profile)?;
        }
        Ok(())
    }

    fn replace_firewall_cache(&self, rules: Vec<AppFirewallRule>) {
        let mut next: HashMap<String, AppFirewallRule> = HashMap::new();
        for rule in rules {
            next.insert(rule.app_id.to_lowercase(), rule);
        }
        *self.firewall_cache.lock().unwrap() = next;
    }

    pub(crate) fn firewall_status_for(&self, app_id: &str) -> AppFirewallStatus {
        if self
            .pending_apps
            .lock()
            .unwrap()
            .contains_key(app_id)
        {
            return AppFirewallStatus::Pending;
        }
        if self
            .firewall_cache
            .lock()
            .unwrap()
            .contains_key(&app_id.to_lowercase())
        {
            return AppFirewallStatus::Blocked;
        }
        AppFirewallStatus::Allowed
    }
}

fn file_name_without_extension(path: &str) -> String {
    let file_name = path.rsplit(['\\', '/']).next().unwrap_or(path);
    match file_name.rfind('.') {
        Some(0) | None => file_name.to_string(),
        Some(idx) => file_name[..idx].to_string(),
    }
}

impl MonitorEngine {
    pub fn set_firewall_mode(&self, mode: FirewallMode) -> Result<(), String> {
        let mut profile = {
            let settings = self.settings.lock().unwrap();
            self.active_profile_obj_locked(&settings)
                .map(|active| clone_profile(&active, &active.name))
        };
        if let Some(p) = &mut profile {
            p.mode = mode;
        }
        if mode == FirewallMode::Off && self.can_enforce_firewall() {
            self.firewall.set_block_all(false)?;
            self.lockdown_active.store(false, Ordering::Relaxed);
            self.panic_until.store(0, Ordering::Relaxed);
            self.save_panic_until();
            self.firewall.clear_app_rules()?;
            self.replace_firewall_cache(Vec::new());
        } else {
            self.enforce_firewall_mode(mode, profile.as_ref())?;
        }
        {
            let mut settings = self.settings.lock().unwrap();
            settings.firewall_mode = mode;
            let active_name = settings.active_profile.clone();
            if let Some(active) = settings
                .firewall_profiles
                .iter_mut()
                .find(|p| p.name.eq_ignore_ascii_case(&active_name))
            {
                active.mode = mode;
            }
            self.store.save_settings(&settings).map_err(|e| e.to_string())?;
        }
        let status = self.build_status(utc_now(), 0, 0);
        self.emit(IpcMessage::StatusChangedEvent(StatusChangedEvent {
            status,
            ..Default::default()
        }));
        Ok(())
    }

    pub fn set_lockdown(&self, on: bool, duration_seconds: i64) -> Result<(), String> {
        if !self.can_enforce_firewall() {
            return Err("Windows Firewall enforcement is unavailable.".to_string());
        }
        self.firewall.set_block_all(on)?;
        if self.firewall.is_block_all_active() != on {
            return Err("Windows Firewall did not converge to the requested lockdown state.".to_string());
        }
        self.lockdown_active.store(on, Ordering::Relaxed);
        let now = utc_now().timestamp();
        self.panic_until.store(
            if on && duration_seconds > 0 {
                now + duration_seconds
            } else {
                0
            },
            Ordering::Relaxed,
        );
        self.save_panic_until();
        if self.with_settings(|s| s.is_alert_enabled(AlertKind::Lockdown)) {
            self.persist(Alert {
                time: utc_now(),
                kind: AlertKind::Lockdown,
                severity: if on {
                    AlertSeverity::Warning
                } else {
                    AlertSeverity::Info
                },
                title: if on {
                    "Network locked down".to_string()
                } else {
                    "Lock-down lifted".to_string()
                },
                message: if on {
                    if duration_seconds > 0 {
                        format!(
                            "Every app is blocked from the network for {}.",
                            format_duration(duration_seconds)
                        )
                    } else {
                        "Every app is blocked from the network until you lift it.".to_string()
                    }
                } else {
                    "Apps can reach the network again.".to_string()
                },
                ..Default::default()
            });
        }
        let status = self.build_status(utc_now(), 0, 0);
        self.emit(IpcMessage::StatusChangedEvent(StatusChangedEvent {
            status,
            ..Default::default()
        }));
        Ok(())
    }

    pub(crate) fn expire_panic_if_due(&self, now_unix: i64) {
        let until = self.panic_until.load(Ordering::Relaxed);
        if until <= 0 || now_unix < until {
            return;
        }
        if !self.can_enforce_firewall() {
            self.panic_until.store(0, Ordering::Relaxed);
            self.save_panic_until();
            return;
        }
        match self.firewall.set_block_all(false) {
            Ok(()) => {
                self.lockdown_active.store(false, Ordering::Relaxed);
                self.panic_until.store(0, Ordering::Relaxed);
                self.save_panic_until();
                if self.with_settings(|s| s.is_alert_enabled(AlertKind::Lockdown)) {
                    self.persist(Alert {
                        time: utc_now(),
                        kind: AlertKind::Lockdown,
                        severity: AlertSeverity::Info,
                        title: "Lock-down expired".to_string(),
                        message: "The timed lock-down ended; apps can reach the network again.".to_string(),
                        ..Default::default()
                    });
                }
                let status = self.build_status(utc_now(), 0, 0);
                self.emit(IpcMessage::StatusChangedEvent(StatusChangedEvent {
                    status,
                    ..Default::default()
                }));
            }
            Err(ex) => {
                eprintln!("[Engine] panic expiry lift failed (will retry): {ex}");
            }
        }
    }

    pub(crate) fn restore_panic_lockdown(&self) {
        let until = self.load_panic_until();
        let now = utc_now().timestamp();
        if self.with_settings(|s| s.firewall_mode == FirewallMode::Off) {
            self.panic_until.store(0, Ordering::Relaxed);
            self.lockdown_active.store(false, Ordering::Relaxed);
            return;
        }
        if until > now {
            match self.firewall.set_block_all(true) {
                Ok(()) => {
                    self.panic_until.store(until, Ordering::Relaxed);
                    self.lockdown_active.store(true, Ordering::Relaxed);
                    eprintln!("[Engine] resumed timed lock-down, {}s remaining", until - now);
                }
                Err(ex) => {
                    self.panic_until.store(0, Ordering::Relaxed);
                    self.save_panic_until();
                    eprintln!("[Engine] panic resume failed: {ex}");
                }
            }
        } else if until != 0 {
            self.panic_until.store(0, Ordering::Relaxed);
            self.save_panic_until();
        }
    }

    fn save_panic_until(&self) {
        let value = self.panic_until.load(Ordering::Relaxed).to_string();
        if let Err(ex) = self.store.set_state_value(PANIC_UNTIL_KEY, &value) {
            eprintln!("[Engine] persist panic timer: {ex}");
        }
    }

    fn load_panic_until(&self) -> i64 {
        match self.store.get_state_value(PANIC_UNTIL_KEY) {
            Some(raw) => raw.trim().parse::<i64>().unwrap_or(0),
            None => 0,
        }
    }

    pub fn set_app_blocked(
        &self,
        app_id: &str,
        exe_path: &str,
        block_in: bool,
        block_out: bool,
    ) -> Result<(), String> {
        let (mut exe, name) = {
            let store = self.app_store.lock().unwrap();
            match store.get(&app_id.to_lowercase()) {
                Some(u) => {
                    let exe = if exe_path.is_empty() {
                        u.app.executable_path.clone()
                    } else {
                        exe_path.to_string()
                    };
                    (exe, u.app.name.clone())
                }
                None => (
                    exe_path.to_string(),
                    file_name_without_extension(exe_path),
                ),
            }
        };
        if exe.is_empty() {
            exe = exe_path.to_string();
        }
        let mode = self.with_settings(|s| s.firewall_mode);
        if self.can_enforce_firewall() {
            if (!block_in && !block_out) || mode == FirewallMode::Off {
                self.firewall.unblock_app(app_id)?;
            } else {
                self.firewall
                    .set_app_blocked(&exe, app_id, &name, block_in, block_out)?;
            }
        }
        self.pending_apps.lock().unwrap().remove(app_id);
        self.refresh_firewall_cache();
        {
            let mut settings = self.settings.lock().unwrap();
            let active_name = settings.active_profile.clone();
            let found = {
                let prof = settings
                    .firewall_profiles
                    .iter_mut()
                    .find(|p| p.name.eq_ignore_ascii_case(&active_name));
                if let Some(prof) = prof {
                    prof.blocked_apps
                        .retain(|r| !r.app_id.eq_ignore_ascii_case(app_id));
                    if block_in || block_out {
                        prof.blocked_apps.push(FirewallProfileRule {
                            app_id: app_id.to_string(),
                            block_incoming: block_in,
                            block_outgoing: block_out,
                        });
                    }
                    true
                } else {
                    false
                }
            };
            if found {
                self.store.save_settings(&settings).map_err(|e| e.to_string())?;
            }
        }
        Ok(())
    }

    pub fn resolve_app_decision(
        &self,
        app_id: &str,
        allow: bool,
        remember: bool,
    ) -> Result<(), String> {
        if !self.pending_apps.lock().unwrap().contains_key(app_id) {
            return Ok(());
        }
        if remember {
            let mut settings = self.settings.lock().unwrap();
            let active_name = settings.active_profile.clone();
            let previous: Option<Vec<FirewallProfileRule>> = {
                let prof = settings
                    .firewall_profiles
                    .iter_mut()
                    .find(|p| p.name.eq_ignore_ascii_case(&active_name));
                match prof {
                    Some(prof) => {
                        let previous = prof.blocked_apps.clone();
                        prof.blocked_apps
                            .retain(|r| !r.app_id.eq_ignore_ascii_case(app_id));
                        if !allow {
                            prof.blocked_apps.push(FirewallProfileRule {
                                app_id: app_id.to_string(),
                                block_incoming: true,
                                block_outgoing: true,
                            });
                        }
                        Some(previous)
                    }
                    None => None,
                }
            };
            if let Some(previous) = previous {
                if let Err(ex) = self.store.save_settings(&settings) {
                    if let Some(prof) = settings
                        .firewall_profiles
                        .iter_mut()
                        .find(|p| p.name.eq_ignore_ascii_case(&active_name))
                    {
                        prof.blocked_apps = previous;
                    }
                    return Err(ex.to_string());
                }
            }
        }
        if allow {
            self.firewall.unblock_app(app_id)?;
        }
        // A one-time Block deliberately leaves the temporary rule installed.
        self.pending_apps.lock().unwrap().remove(app_id);
        self.refresh_firewall_cache();
        Ok(())
    }

    // ---- blocklist enforcement ----

    pub(crate) fn check_suspicious_hosts(&self, connections: &[ConnectionInfo]) {
        let today = local_day_start(utc_now().timestamp());
        if self.suspicious_day_stamp.load(Ordering::Relaxed) != today {
            self.suspicious_alerted.lock().unwrap().clear();
            self.suspicious_day_stamp.store(today, Ordering::Relaxed);
        }
        let enforce = self.with_settings(|s| s.blocklist_enforce);
        let monitor = self.with_settings(|s| s.monitor_suspicious_hosts);
        let alert_enabled = self.with_settings(|s| s.is_alert_enabled(AlertKind::SuspiciousHost));
        for c in connections {
            if !has_remote_peer(c) {
                continue;
            }
            let Some(hit) = self.blocklist.match_endpoint(&c.remote_address, &c.remote_host) else {
                continue;
            };
            let mut blocked = false;
            if enforce && self.can_enforce_firewall() {
                blocked = self.enforce_blocklist_address(&c.remote_address);
            }
            if !monitor || !alert_enabled {
                continue;
            }
            let key = format!("{}|{}", hit.matched, c.app_id).to_lowercase();
            if !self.suspicious_alerted.lock().unwrap().insert(key) {
                continue;
            }
            let host = if !c.remote_host.is_empty() {
                c.remote_host.clone()
            } else {
                c.remote_address.clone()
            };
            let app = if !c.app_name.is_empty() {
                c.app_name.clone()
            } else {
                "An application".to_string()
            };
            self.persist(Alert {
                time: utc_now(),
                kind: AlertKind::SuspiciousHost,
                severity: AlertSeverity::Warning,
                title: "Suspicious host contacted".to_string(),
                message: format!(
                    "{app} connected to {host} ({embedded}), which is listed on \"{}\".{}",
                    hit.list_name,
                    if blocked {
                        " Further traffic to this address is now blocked."
                    } else {
                        ""
                    },
                    embedded = c.remote_address
                ),
                app_id: if c.app_id.is_empty() {
                    None
                } else {
                    Some(c.app_id.clone())
                },
                app_name: if c.app_name.is_empty() {
                    None
                } else {
                    Some(c.app_name.clone())
                },
                remote_host: Some(host),
                ..Default::default()
            });
        }
    }

    fn enforce_blocklist_address(&self, address: &str) -> bool {
        if address.is_empty() {
            return false;
        }
        let mut blocked = self.blocked_addresses.lock().unwrap();
        if blocked.iter().any(|a| a.eq_ignore_ascii_case(address)) {
            return true;
        }
        blocked.push(address.to_string());
        while blocked.len() > MAX_BLOCKED_ADDRESSES {
            blocked.remove(0);
        }
        match self.firewall.set_blocklist_addresses(&blocked) {
            Ok(()) => {
                drop(blocked);
                self.save_blocked_addresses();
                true
            }
            Err(ex) => {
                if let Some(pos) = blocked.iter().position(|a| a == address) {
                    blocked.remove(pos);
                }
                eprintln!("[Engine] blocklist enforce: {ex}");
                false
            }
        }
    }

    pub(crate) fn clear_blocklist_enforcement(&self) {
        let mut blocked = self.blocked_addresses.lock().unwrap();
        self.blocklist_cleanup_pending.store(true, Ordering::Relaxed);
        if !self.can_enforce_firewall() {
            return;
        }
        match self.firewall.set_blocklist_addresses(&[]) {
            Ok(()) => {
                self.blocklist_cleanup_pending.store(false, Ordering::Relaxed);
                blocked.clear();
                drop(blocked);
                self.save_blocked_addresses();
            }
            Err(ex) => {
                eprintln!("[Engine] blocklist clear failed (will retry): {ex}");
            }
        }
    }

    pub(crate) fn retry_blocklist_cleanup(&self) {
        if self.with_settings(|s| s.blocklist_enforce)
            || !self.blocklist_cleanup_pending.load(Ordering::Relaxed)
        {
            return;
        }
        self.clear_blocklist_enforcement();
    }

    pub(crate) fn retry_quota_cleanup(&self) {
        if self.quota_cleanup_pending.load(Ordering::Relaxed) {
            self.reapply_quota_firewall();
        }
    }

    pub(crate) fn save_blocked_addresses(&self) {
        let json = {
            let blocked = self.blocked_addresses.lock().unwrap();
            serde_json::to_string(&*blocked).unwrap_or_else(|_| "[]".to_string())
        };
        if let Err(ex) = self.store.set_state_value(BLOCKED_ADDRESSES_KEY, &json) {
            eprintln!("[Engine] persist blocked addresses: {ex}");
        }
    }

    pub(crate) fn load_blocked_addresses(&self) {
        if let Some(json) = self.store.get_state_value(BLOCKED_ADDRESSES_KEY) {
            if let Ok(list) = serde_json::from_str::<Vec<String>>(&json) {
                *self.blocked_addresses.lock().unwrap() = list;
            }
        }
    }

    pub fn get_blocklist_status(
        &self,
    ) -> (Vec<BlocklistStatusItem>, bool, i64) {
        let blocked_count = self.blocked_addresses.lock().unwrap().len() as i64;
        (
            self.blocklist.get_status(),
            self.blocklist.refreshing(),
            blocked_count,
        )
    }

    /// Kick a forced re-download of the enabled blocklists (fire-and-forget).
    pub fn refresh_blocklists(&self, list_id: Option<String>) {
        let service = self.blocklist.clone();
        self.track_background(std::thread::spawn(move || {
            service.refresh(list_id.as_deref(), true);
        }));
    }

    // ---- per-app quotas ----

    pub(crate) fn check_app_quotas(&self) {
        let quotas: Vec<AppQuota> = self.with_settings(|s| s.app_quotas.clone());
        if quotas.is_empty() {
            self.quota_state.lock().unwrap().clear();
            self.quota_exceeded.lock().unwrap().clear();
            return;
        }
        let mut live: HashSet<String> = HashSet::new();
        for quota in &quotas {
            if quota.app_id.is_empty() || quota.limit_bytes <= 0 {
                continue;
            }
            let key = quota.app_id.to_lowercase();
            live.insert(key.clone());
            let period_start = quota_period_start_day(quota.period);
            let mut state_guard = self.quota_state.lock().unwrap();
            let state = state_guard
                .entry(key.clone())
                .or_insert_with(|| super::monitor_engine::QuotaState {
                    period_start,
                    ..Default::default()
                });
            if state.period_start != period_start {
                state.period_start = period_start;
                state.warned = false;
                state.exceeded = false;
                drop(state_guard);
                self.quota_exceeded.lock().unwrap().remove(&key);
                if self.quota_blocked.lock().unwrap().contains_key(&key) {
                    self.lift_quota_block(&quota.app_id);
                }
                state_guard = self.quota_state.lock().unwrap();
                // Re-acquire mutable state after possible re-lock.
                let _ = &state_guard;
            }
            let used = self
                .store
                .app_used_since_day(&quota.app_id, period_start)
                .unwrap_or(0);
            let fraction = used as f64 / quota.limit_bytes as f64;
            let name = if !quota.app_name.is_empty() {
                quota.app_name.clone()
            } else {
                quota.app_id.clone()
            };
            let period_label = quota_period_label(quota.period);
            let state = state_guard
                .entry(key.clone())
                .or_default();
            if fraction >= 1.0 {
                self.quota_exceeded.lock().unwrap().insert(key.clone());
                let mut blocked = false;
                let already_blocked = self.quota_blocked.lock().unwrap().contains_key(&key);
                if quota.auto_block && self.can_enforce_firewall() && !already_blocked {
                    blocked = self.apply_quota_block(quota);
                }
                if !state.exceeded {
                    state.exceeded = true;
                    state.warned = true;
                    if self.with_settings(|s| s.is_alert_enabled(AlertKind::DataQuotaReached)) {
                        let suffix = if quota.auto_block
                            && (blocked || self.quota_blocked.lock().unwrap().contains_key(&key))
                        {
                            " It is now blocked until the quota resets."
                        } else {
                            ""
                        };
                        self.persist(Alert {
                            time: utc_now(),
                            kind: AlertKind::DataQuotaReached,
                            severity: AlertSeverity::Warning,
                            title: "Data quota reached".to_string(),
                            message: format!(
                                "{name} reached its {period_label} data quota ({} of {}).{suffix}",
                                byte_formatter::bytes(used),
                                byte_formatter::bytes(quota.limit_bytes)
                            ),
                            app_id: Some(quota.app_id.clone()),
                            app_name: if quota.app_name.is_empty() {
                                None
                            } else {
                                Some(quota.app_name.clone())
                            },
                            ..Default::default()
                        });
                    }
                }
            } else if fraction >= QUOTA_WARN_FRACTION {
                self.quota_exceeded.lock().unwrap().remove(&key);
                if !state.warned {
                    state.warned = true;
                    if self.with_settings(|s| s.is_alert_enabled(AlertKind::DataQuotaReached)) {
                        self.persist(Alert {
                            time: utc_now(),
                            kind: AlertKind::DataQuotaReached,
                            severity: AlertSeverity::Info,
                            title: "Data quota almost reached".to_string(),
                            message: format!(
                                "{name} has used {:.0}% of its {period_label} data quota ({} of {}).",
                                fraction * 100.0,
                                byte_formatter::bytes(used),
                                byte_formatter::bytes(quota.limit_bytes)
                            ),
                            app_id: Some(quota.app_id.clone()),
                            app_name: if quota.app_name.is_empty() {
                                None
                            } else {
                                Some(quota.app_name.clone())
                            },
                            ..Default::default()
                        });
                    }
                }
            } else {
                self.quota_exceeded.lock().unwrap().remove(&key);
            }
            drop(state_guard);
        }
        self.quota_state
            .lock()
            .unwrap()
            .retain(|id, _| live.contains(id));
        self.quota_exceeded
            .lock()
            .unwrap()
            .retain(|id| live.contains(&id.to_lowercase()));
        let orphaned: Vec<String> = self
            .quota_blocked
            .lock()
            .unwrap()
            .keys()
            .filter(|id| !live.contains(&id.to_lowercase()))
            .cloned()
            .collect();
        for app_id in orphaned {
            self.lift_quota_block(&app_id);
        }
        self.save_quota_state();
    }

    fn apply_quota_block(&self, quota: &AppQuota) -> bool {
        let mut exe = quota.executable_path.clone();
        if exe.is_empty() {
            let store = self.app_store.lock().unwrap();
            if let Some(u) = store.get(&quota.app_id.to_lowercase()) {
                exe = u.app.executable_path.clone();
            }
        }
        if exe.trim().is_empty() || !is_path_fully_qualified(&exe) {
            return false;
        }
        self.quota_blocked
            .lock()
            .unwrap()
            .insert(quota.app_id.to_lowercase(), exe);
        if self.reapply_quota_firewall() {
            self.save_quota_blocked();
            return true;
        }
        self.quota_blocked
            .lock()
            .unwrap()
            .remove(&quota.app_id.to_lowercase());
        false
    }

    fn lift_quota_block(&self, app_id: &str) {
        let key = app_id.to_lowercase();
        let Some(path) = self.quota_blocked.lock().unwrap().remove(&key) else {
            return;
        };
        if self.reapply_quota_firewall() {
            self.save_quota_blocked();
            return;
        }
        self.quota_blocked.lock().unwrap().insert(key, path);
    }

    fn reapply_quota_firewall(&self) -> bool {
        if !self.can_enforce_firewall() {
            self.quota_cleanup_pending.store(true, Ordering::Relaxed);
            return false;
        }
        let paths: Vec<String> = self
            .quota_blocked
            .lock()
            .unwrap()
            .values()
            .cloned()
            .collect();
        match self.firewall.set_quota_blocked_apps(&paths) {
            Ok(()) => {
                self.quota_cleanup_pending.store(false, Ordering::Relaxed);
                true
            }
            Err(ex) => {
                self.quota_cleanup_pending.store(true, Ordering::Relaxed);
                eprintln!("[Engine] quota firewall reconcile failed: {ex}");
                false
            }
        }
    }

    pub(crate) fn reconcile_quota_blocks(&self) {
        let enforcing: HashSet<String> = self
            .with_settings(|s| {
                s.app_quotas
                    .iter()
                    .filter(|q| q.auto_block)
                    .map(|q| q.app_id.to_lowercase())
                    .collect()
            });
        let orphaned: Vec<String> = self
            .quota_blocked
            .lock()
            .unwrap()
            .keys()
            .filter(|id| !enforcing.contains(&id.to_lowercase()))
            .cloned()
            .collect();
        for app_id in orphaned {
            self.lift_quota_block(&app_id);
        }
    }

    pub(crate) fn reconcile_quota_blocks_on_startup(&self) {
        if self.quota_blocked.lock().unwrap().is_empty() {
            self.reapply_quota_firewall();
            return;
        }
        let quotas = self.with_settings(|s| s.app_quotas.clone());
        let mut by_id: HashMap<String, AppQuota> = HashMap::new();
        for q in &quotas {
            by_id.insert(q.app_id.to_lowercase(), q.clone());
        }
        let previous: HashMap<String, String> = self.quota_blocked.lock().unwrap().clone();
        {
            let mut blocked = self.quota_blocked.lock().unwrap();
            let keys: Vec<String> = blocked.keys().cloned().collect();
            for app_id in keys {
                let Some(quota) = by_id.get(&app_id.to_lowercase()) else {
                    blocked.remove(&app_id);
                    continue;
                };
                if !quota.auto_block || quota.limit_bytes <= 0 {
                    blocked.remove(&app_id);
                    continue;
                }
                let period_start = quota_period_start_day(quota.period);
                let used = self
                    .store
                    .app_used_since_day(&app_id, period_start)
                    .unwrap_or(0);
                if used < quota.limit_bytes {
                    blocked.remove(&app_id);
                }
            }
        }
        if self.reapply_quota_firewall() {
            self.save_quota_blocked();
            return;
        }
        *self.quota_blocked.lock().unwrap() = previous;
    }

    fn save_quota_blocked(&self) {
        let map = self.quota_blocked.lock().unwrap().clone();
        let json = serde_json::to_string(&map).unwrap_or_else(|_| "{}".to_string());
        if let Err(ex) = self.store.set_state_value(QUOTA_BLOCKED_KEY, &json) {
            eprintln!("[Engine] persist quota blocks: {ex}");
        }
    }

    pub(crate) fn load_quota_blocked(&self) {
        if let Some(json) = self.store.get_state_value(QUOTA_BLOCKED_KEY) {
            if let Ok(map) = serde_json::from_str::<HashMap<String, String>>(&json) {
                let lowered: HashMap<String, String> = map
                    .into_iter()
                    .map(|(k, v)| (k.to_lowercase(), v))
                    .collect();
                *self.quota_blocked.lock().unwrap() = lowered;
            }
        }
    }

    fn save_quota_state(&self) {
        let state = self.quota_state.lock().unwrap();
        let mut object = serde_json::Map::new();
        for (id, s) in state.iter() {
            object.insert(
                id.clone(),
                serde_json::json!({
                    "PeriodStart": s.period_start,
                    "Warned": s.warned,
                    "Exceeded": s.exceeded,
                }),
            );
        }
        let json = serde_json::Value::Object(object).to_string();
        if let Err(ex) = self.store.set_state_value(QUOTA_STATE_KEY, &json) {
            eprintln!("[Engine] persist quota state: {ex}");
        }
    }

    pub(crate) fn load_quota_state(&self) {
        if let Some(json) = self.store.get_state_value(QUOTA_STATE_KEY) {
            if let Ok(value) = serde_json::from_str::<serde_json::Value>(&json) {
                if let Some(object) = value.as_object() {
                    let mut loaded: HashMap<String, super::monitor_engine::QuotaState> = HashMap::new();
                    for (id, entry) in object {
                        loaded.insert(
                            id.to_lowercase(),
                            super::monitor_engine::QuotaState {
                                period_start: entry
                                    .get("PeriodStart")
                                    .and_then(|v| v.as_i64())
                                    .unwrap_or(0),
                                warned: entry
                                    .get("Warned")
                                    .and_then(|v| v.as_bool())
                                    .unwrap_or(false),
                                exceeded: entry
                                    .get("Exceeded")
                                    .and_then(|v| v.as_bool())
                                    .unwrap_or(false),
                            },
                        );
                    }
                    *self.quota_state.lock().unwrap() = loaded;
                }
            }
        }
    }
}

fn format_duration(seconds: i64) -> String {
    if seconds % 3600 == 0 && seconds >= 3600 {
        format!("{} h", seconds / 3600)
    } else if seconds >= 3600 {
        format!("{} h {} min", seconds / 3600, (seconds % 3600) / 60)
    } else {
        format!("{} min", (seconds / 60).max(1))
    }
}

fn quota_period_label(period: QuotaPeriod) -> &'static str {
    match period {
        QuotaPeriod::Daily => "daily",
        QuotaPeriod::Weekly => "weekly",
        QuotaPeriod::Monthly => "monthly",
    }
}

fn quota_period_start_day(period: QuotaPeriod) -> i64 {
    let today: NaiveDate = Local::now().date_naive();
    let start = match period {
        QuotaPeriod::Daily => today,
        QuotaPeriod::Weekly => {
            let days_since_monday = today.weekday().num_days_from_monday() as i64;
            today - chrono::Duration::days(days_since_monday)
        }
        QuotaPeriod::Monthly => today
            .with_day(1)
            .unwrap_or(today),
    };
    let midnight = start.and_hms_opt(0, 0, 0);
    match midnight {
        Some(dt) => Local
            .from_local_datetime(&dt)
            .single()
            .map(|d| d.timestamp())
            .unwrap_or_else(|| local_day_start(utc_now().timestamp())),
        None => local_day_start(utc_now().timestamp()),
    }
}
