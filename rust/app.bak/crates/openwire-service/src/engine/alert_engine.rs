use std::collections::{HashMap, HashSet};

use chrono::{DateTime, FixedOffset, Utc};

use openwire_core::models::{
    Alert, AlertKind, AlertSeverity, AppInfo, ConnectionInfo, DataPlan, Device,
    TransportProtocol,
};
use openwire_core::util::byte_formatter;

fn now() -> DateTime<FixedOffset> {
    Utc::now().with_timezone(&FixedOffset::east_opt(0).unwrap())
}

fn ci(s: &str) -> String {
    s.to_lowercase()
}

/// `ConnectionEnumerator.HasRemotePeer` (the pure predicate used by CheckRdp).
pub fn has_remote_peer(c: &ConnectionInfo) -> bool {
    if c.remote_address.is_empty() || c.remote_port == 0 {
        return false;
    }
    !matches!(c.remote_address.as_str(), "0.0.0.0" | "::" | "127.0.0.1" | "::1")
}

fn normalize(items: &[String]) -> Vec<String> {
    let mut out: Vec<String> = items
        .iter()
        .filter(|s| !s.trim().is_empty())
        .map(|s| s.trim().to_string())
        .collect();
    out.sort();
    out.dedup();
    out
}

fn show(s: &str) -> &str {
    if s.is_empty() {
        "(none)"
    } else {
        s
    }
}

fn format_percent0(fraction: f64) -> String {
    format!("{:.0}%", fraction * 100.0)
}

/// Stateful detector turning observed changes into alerts.
/// Port of `AlertEngine.cs`.
#[derive(Debug, Default)]
pub struct AlertEngine {
    known_apps: HashSet<String>,
    known_devices: HashSet<String>,
    online_devices: HashSet<String>,
    device_names: HashMap<String, String>,
    online_seeded: bool,
    active_rdp: HashSet<String>,
    last_dns: Option<Vec<String>>,
    data_warned: bool,
}

impl AlertEngine {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn seed_known_apps(&mut self, app_ids: &[String]) {
        for id in app_ids {
            self.known_apps.insert(ci(id));
        }
    }

    pub fn seed_known_devices(&mut self, device_ids: &[String]) {
        for id in device_ids {
            self.known_devices.insert(ci(id));
        }
    }

    pub fn seed_dns(&mut self, dns: &[String]) {
        self.last_dns = Some(normalize(dns));
    }

    /// First network activity from a previously-unseen application.
    pub fn check_new_app(&mut self, app: &AppInfo) -> Option<Alert> {
        if app.id.is_empty() || matches!(app.id.as_str(), "system" | "unknown") {
            return None;
        }
        if !self.known_apps.insert(ci(&app.id)) {
            return None;
        }
        Some(Alert {
            time: now(),
            kind: AlertKind::NewApp,
            severity: AlertSeverity::Info,
            title: "New app connected to the network".to_string(),
            message: format!("{} accessed the network for the first time.", app.name),
            app_id: Some(app.id.clone()),
            app_name: Some(app.name.clone()),
            ..Default::default()
        })
    }

    /// A known application's on-disk metadata changed versus the recorded baseline.
    pub fn check_app_info(
        &self,
        fresh: &AppInfo,
        prev_publisher: &str,
        prev_version: &str,
        prev_signed: bool,
    ) -> Option<Alert> {
        let now_pub = fresh.publisher.as_str();
        let now_ver = fresh.version.as_str();
        let mut changes: Vec<String> = Vec::new();
        if prev_version != now_ver && !(prev_version.is_empty() && now_ver.is_empty()) {
            changes.push(format!("version {} → {}", show(prev_version), show(now_ver)));
        }
        if prev_publisher != now_pub && !(prev_publisher.is_empty() && now_pub.is_empty()) {
            changes.push(format!(
                "publisher {} → {}",
                show(prev_publisher),
                show(now_pub)
            ));
        }
        if prev_signed != fresh.is_signed {
            changes.push(
                if fresh.is_signed {
                    "now digitally signed"
                } else {
                    "no longer digitally signed"
                }
                .to_string(),
            );
        }
        if changes.is_empty() {
            return None;
        }
        let lost_signature = prev_signed && !fresh.is_signed;
        Some(Alert {
            time: now(),
            kind: AlertKind::AppInfoChanged,
            severity: if lost_signature {
                AlertSeverity::Warning
            } else {
                AlertSeverity::Info
            },
            title: "Application changed".to_string(),
            message: format!(
                "{} changed on disk: {}. If you did not update this app, review it — a silent change to a trusted program can indicate tampering.",
                fresh.name,
                changes.join("; ")
            ),
            app_id: Some(fresh.id.clone()),
            app_name: Some(fresh.name.clone()),
            ..Default::default()
        })
    }

    /// Devices joining (new) or leaving the LAN since the last full scan.
    pub fn check_devices(&mut self, current: &[Device]) -> Vec<Alert> {
        let mut alerts = Vec::new();
        let mut now_online: HashSet<String> = HashSet::new();

        for d in current {
            if d.id.is_empty() {
                continue;
            }
            now_online.insert(ci(&d.id));
            let display = if d.name.trim().is_empty() {
                d.id.clone()
            } else {
                d.name.clone()
            };
            self.device_names.insert(ci(&d.id), display);
            if d.is_this_device {
                self.known_devices.insert(ci(&d.id));
                continue;
            }
            if !self.known_devices.insert(ci(&d.id)) {
                continue;
            }
            alerts.push(Alert {
                time: now(),
                kind: AlertKind::NewDevice,
                severity: AlertSeverity::Info,
                title: "New device on your network".to_string(),
                message: format!(
                    "A new device just joined your network: {} ({}, {}).",
                    d.name, d.ip_address, d.mac_address
                ),
                device_id: Some(d.id.clone()),
                ..Default::default()
            });
        }

        if self.online_seeded {
            for id in &self.online_devices {
                if now_online.contains(id) {
                    continue;
                }
                let name = self.device_names.get(id).cloned().unwrap_or_else(|| id.clone());
                alerts.push(Alert {
                    time: now(),
                    kind: AlertKind::DeviceLeft,
                    severity: AlertSeverity::Info,
                    title: "Device left your network".to_string(),
                    message: format!("A device left your network: {name}."),
                    device_id: Some(id.clone()),
                    ..Default::default()
                });
            }
        }

        self.online_devices = now_online;
        self.online_seeded = true;
        alerts
    }

    /// The system's configured DNS servers changed.
    pub fn check_dns_servers(&mut self, current: &[String]) -> Option<Alert> {
        let norm = normalize(current);
        let Some(last) = self.last_dns.take() else {
            self.last_dns = Some(norm);
            return None;
        };
        if last == norm {
            self.last_dns = Some(norm);
            return None;
        }
        let alert = Alert {
            time: now(),
            kind: AlertKind::DnsServerChanged,
            severity: AlertSeverity::Warning,
            title: "DNS server changed".to_string(),
            message: format!(
                "Your DNS servers changed from [{}] to [{}].",
                last.join(", "),
                norm.join(", ")
            ),
            ..Default::default()
        };
        self.last_dns = Some(norm);
        Some(alert)
    }

    /// A new inbound Remote Desktop session was established.
    pub fn check_rdp(&mut self, connections: &[ConnectionInfo]) -> Vec<Alert> {
        let mut alerts = Vec::new();
        let mut live: HashSet<String> = HashSet::new();

        for c in connections {
            let inbound_rdp = c.protocol == TransportProtocol::Tcp
                && c.local_port == 3389
                && c.state == "Established"
                && has_remote_peer(c);
            if !inbound_rdp {
                continue;
            }
            let key = ci(&c.remote_address);
            live.insert(key.clone());
            if !self.active_rdp.insert(key) {
                continue;
            }
            alerts.push(Alert {
                time: now(),
                kind: AlertKind::RdpConnection,
                severity: AlertSeverity::Warning,
                title: "Remote Desktop connection".to_string(),
                message: format!(
                    "An incoming RDP session was established from {}.",
                    c.remote_address
                ),
                remote_host: Some(c.remote_address.clone()),
                ..Default::default()
            });
        }

        self.active_rdp.retain(|k| live.contains(k));
        alerts
    }

    /// The monthly data plan crossed its warning threshold.
    pub fn check_data_plan(&mut self, plan: &DataPlan) -> Option<Alert> {
        if !plan.enabled || plan.limit_bytes <= 0 {
            self.data_warned = false;
            return None;
        }
        if plan.used_fraction() >= plan.warn_at_fraction {
            if self.data_warned {
                return None;
            }
            self.data_warned = true;
            return Some(Alert {
                time: now(),
                kind: AlertKind::DataLimitReached,
                severity: AlertSeverity::Warning,
                title: "Data plan limit approaching".to_string(),
                message: format!(
                    "You've used {} of your {} data plan ({}).",
                    byte_formatter::bytes(plan.used_bytes),
                    byte_formatter::bytes(plan.limit_bytes),
                    format_percent0(plan.used_fraction())
                ),
                ..Default::default()
            });
        }
        if plan.used_fraction() < plan.warn_at_fraction * 0.9 {
            self.data_warned = false;
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openwire_core::models::{AppInfo, ConnectionInfo, DataPlan, Device};

    #[test]
    fn new_app_once_and_skips_system() {
        let mut engine = AlertEngine::new();
        let app = AppInfo {
            id: "c:\\apps\\chrome.exe".into(),
            name: "Chrome".into(),
            ..Default::default()
        };
        let first = engine.check_new_app(&app).unwrap();
        assert_eq!(first.kind, AlertKind::NewApp);
        assert_eq!(first.message, "Chrome accessed the network for the first time.");
        assert!(engine.check_new_app(&app).is_none());
        // Case-insensitive known set.
        let mut upper = app.clone();
        upper.id = "C:\\APPS\\CHROME.EXE".into();
        assert!(engine.check_new_app(&upper).is_none());
        assert!(engine.check_new_app(&AppInfo::system()).is_none());
        assert!(engine.check_new_app(&AppInfo::unknown()).is_none());
        assert!(engine.check_new_app(&AppInfo::default()).is_none());
    }

    #[test]
    fn app_info_changes() {
        let engine = AlertEngine::new();
        let fresh = AppInfo {
            id: "a1".into(),
            name: "App".into(),
            publisher: "NewPub".into(),
            version: "2.0".into(),
            is_signed: false,
            ..Default::default()
        };
        let alert = engine.check_app_info(&fresh, "OldPub", "1.0", true).unwrap();
        assert_eq!(alert.kind, AlertKind::AppInfoChanged);
        assert_eq!(alert.severity, AlertSeverity::Warning); // lost signature
        assert!(alert.message.contains("version 1.0 → 2.0"));
        assert!(alert.message.contains("publisher OldPub → NewPub"));
        assert!(alert.message.contains("no longer digitally signed"));

        let same = engine.check_app_info(&fresh, "NewPub", "2.0", false);
        assert!(same.is_none());
    }

    #[test]
    fn devices_join_leave() {
        let mut engine = AlertEngine::new();
        let router = Device {
            id: "AA:BB".into(),
            name: "Router".into(),
            ip_address: "192.168.1.1".into(),
            mac_address: "AA:BB".into(),
            ..Default::default()
        };
        let alerts = engine.check_devices(&[router.clone()]);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].kind, AlertKind::NewDevice);
        assert!(engine.check_devices(&[router.clone()]).is_empty());

        let left = engine.check_devices(&[]);
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].kind, AlertKind::DeviceLeft);
        assert!(left[0].message.contains("Router"));
    }

    #[test]
    fn dns_change_and_rdp() {
        let mut engine = AlertEngine::new();
        engine.seed_dns(&["1.1.1.1".into()]);
        assert!(engine.check_dns_servers(&[" 1.1.1.1 ".to_string(), "".into()]).is_none());
        let alert = engine
            .check_dns_servers(&["8.8.8.8".into(), "1.1.1.1".into()])
            .unwrap();
        assert_eq!(alert.kind, AlertKind::DnsServerChanged);
        assert!(alert.message.contains("from [1.1.1.1] to [1.1.1.1, 8.8.8.8]"));

        let conn = ConnectionInfo {
            protocol: TransportProtocol::Tcp,
            local_port: 3389,
            remote_address: "203.0.113.5".into(),
            remote_port: 51555,
            state: "Established".into(),
            ..Default::default()
        };
        assert_eq!(engine.check_rdp(&[conn.clone()]).len(), 1);
        assert!(engine.check_rdp(&[conn.clone()]).is_empty());
        // Session closed -> forgotten; reconnect re-alerts.
        assert!(engine.check_rdp(&[]).is_empty());
        assert_eq!(engine.check_rdp(&[conn]).len(), 1);
    }

    #[test]
    fn data_plan_hysteresis() {
        let mut engine = AlertEngine::new();
        let mut plan = DataPlan {
            enabled: true,
            limit_bytes: 1000,
            used_bytes: 950,
            warn_at_fraction: 0.9,
            ..Default::default()
        };
        let alert = engine.check_data_plan(&plan).unwrap();
        assert_eq!(alert.kind, AlertKind::DataLimitReached);
        assert!(alert.message.contains("(95%)"), "{}", alert.message);
        assert!(engine.check_data_plan(&plan).is_none());
        plan.used_bytes = 100; // below 0.9*0.9 -> reset
        assert!(engine.check_data_plan(&plan).is_none());
        plan.used_bytes = 950;
        assert!(engine.check_data_plan(&plan).is_some());
        plan.enabled = false;
        assert!(engine.check_data_plan(&plan).is_none());
    }
}
