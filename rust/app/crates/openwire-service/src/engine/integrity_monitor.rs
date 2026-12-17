use std::collections::HashMap;
use std::ffi::c_void;
use std::path::PathBuf;

use chrono::{DateTime, FixedOffset, Utc};

use openwire_core::models::{Alert, AlertKind, AlertSeverity};

use crate::native::{adapters, arp, network_list, registry};

fn utc_now() -> DateTime<FixedOffset> {
    Utc::now().with_timezone(&FixedOffset::east_opt(0).unwrap())
}

fn system_hosts_path() -> PathBuf {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetSystemDirectoryW(buffer: *mut u16, size: u32) -> u32;
    }
    let mut buffer = vec![0u16; 260];
    let len = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) };
    if len == 0 || len as usize >= buffer.len() {
        return PathBuf::from(r"C:\Windows\System32\drivers\etc\hosts");
    }
    buffer.truncate(len as usize);
    let system_dir = String::from_utf16_lossy(&buffer);
    PathBuf::from(system_dir).join("drivers").join("etc").join("hosts")
}

/// Watches the hosts file, the default gateway's MAC, the WinINET proxy
/// settings and overall internet reachability. Port of `IntegrityMonitor.cs`.
/// Every read is guarded; an unreadable resource never false-alarms.
#[derive(Default)]
pub struct IntegrityMonitor {
    hosts_hash: Option<String>,
    hosts_seeded: bool,
    gateway_mac: HashMap<String, String>,
    proxy_state: Option<String>,
    proxy_seeded: bool,
    net_state: Option<String>,
    net_seeded: bool,
}

impl IntegrityMonitor {
    pub fn new() -> Self {
        Self::default()
    }

    /// Capture the current state as the baseline (no alerts on first run).
    pub fn seed(&mut self) {
        if let Some(h) = hash_hosts_file() {
            self.hosts_hash = Some(h);
            self.hosts_seeded = true;
        }
        for (ip, mac) in current_gateways() {
            self.gateway_mac.insert(ip.to_lowercase(), mac);
        }
        if let Some(p) = read_proxy_state() {
            self.proxy_state = Some(p);
            self.proxy_seeded = true;
        }
        if let Some(n) = network_list::read_state() {
            self.net_state = Some(n);
            self.net_seeded = true;
        }
    }

    /// The hosts file was modified since the last observation.
    pub fn check_hosts_file(&mut self) -> Option<Alert> {
        let now = hash_hosts_file()?;
        if !self.hosts_seeded {
            self.hosts_hash = Some(now);
            self.hosts_seeded = true;
            return None;
        }
        if self.hosts_hash.as_deref() == Some(now.as_str()) {
            return None;
        }
        self.hosts_hash = Some(now);
        Some(Alert {
            time: utc_now(),
            kind: AlertKind::HostsFileChanged,
            severity: AlertSeverity::Warning,
            title: "Hosts file changed".to_string(),
            message: format!(
                "The system hosts file was modified ({}). This file can silently redirect domain names; review it if you did not expect the change.",
                system_hosts_path().display()
            ),
            ..Default::default()
        })
    }

    /// The default gateway's MAC changed while its IP stayed the same.
    pub fn check_gateway_arp(&mut self) -> Vec<Alert> {
        let mut alerts = Vec::new();
        for (ip, mac) in current_gateways() {
            let key = ip.to_lowercase();
            if let Some(prev) = self.gateway_mac.get(&key) {
                if !prev.eq_ignore_ascii_case(&mac) {
                    alerts.push(Alert {
                        time: utc_now(),
                        kind: AlertKind::ArpSpoofing,
                        severity: AlertSeverity::Critical,
                        title: "Gateway MAC address changed".to_string(),
                        message: format!(
                            "The MAC address for gateway {ip} changed from {prev} to {mac}. This can indicate ARP spoofing (a man-in-the-middle on your local network)."
                        ),
                        remote_host: Some(ip.clone()),
                        ..Default::default()
                    });
                }
            }
            self.gateway_mac.insert(key, mac);
        }
        alerts
    }

    /// The system internet proxy configuration changed.
    pub fn check_proxy(&mut self) -> Option<Alert> {
        let now = read_proxy_state()?;
        if !self.proxy_seeded {
            self.proxy_state = Some(now);
            self.proxy_seeded = true;
            return None;
        }
        if self.proxy_state.as_deref() == Some(now.as_str()) {
            return None;
        }
        self.proxy_state = Some(now.clone());
        Some(Alert {
            time: utc_now(),
            kind: AlertKind::ProxySettingsChanged,
            severity: AlertSeverity::Warning,
            title: "Proxy settings changed".to_string(),
            message: format!(
                "Your system internet proxy configuration changed ({}). If you did not change it, review your proxy settings — malware can silently redirect traffic this way.",
                describe_proxy(&now)
            ),
            ..Default::default()
        })
    }

    /// Internet reachability was lost or restored since the last observation.
    pub fn check_internet_access(&mut self) -> Option<Alert> {
        let now = network_list::read_state()?;
        if !self.net_seeded {
            self.net_state = Some(now);
            self.net_seeded = true;
            return None;
        }
        let prev = self.net_state.take().unwrap_or_default();
        self.net_state = Some(now.clone());
        let was_up = network_list::is_internet_up(&prev);
        let is_up = network_list::is_internet_up(&now);
        if was_up == is_up {
            return None;
        }
        Some(Alert {
            time: utc_now(),
            kind: AlertKind::InternetAccessChanged,
            severity: if is_up {
                AlertSeverity::Info
            } else {
                AlertSeverity::Warning
            },
            title: if is_up {
                "Internet access restored".to_string()
            } else {
                "Internet access lost".to_string()
            },
            message: if is_up {
                "This computer regained internet access.".to_string()
            } else {
                "This computer lost internet access. If you did not expect this, check your connection — a dropped link, a captive portal, or a security tool may have cut it.".to_string()
            },
            ..Default::default()
        })
    }
}

/// Canonical WinINET proxy state string (enable|server|pac), or None if unreadable.
fn read_proxy_state() -> Option<String> {
    let subkey = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    let enabled = registry::read_dword_value(registry::HKEY_CURRENT_USER, subkey, "ProxyEnable")
        .unwrap_or(0);
    let server =
        registry::read_string_value(registry::HKEY_CURRENT_USER, subkey, "ProxyServer")
            .unwrap_or_default();
    let pac =
        registry::read_string_value(registry::HKEY_CURRENT_USER, subkey, "AutoConfigURL")
            .unwrap_or_default();
    Some(format!("{enabled}|{server}|{pac}"))
}

fn describe_proxy(state: &str) -> String {
    let parts: Vec<&str> = state.split('|').collect();
    let enabled = parts.first().copied().unwrap_or("0");
    let server = parts.get(1).copied().unwrap_or("");
    let pac = parts.get(2).copied().unwrap_or("");
    if enabled == "1" && !server.is_empty() {
        format!("now using proxy {server}")
    } else if !pac.is_empty() {
        "now using an auto-config script".to_string()
    } else {
        "proxy now disabled (direct connection)".to_string()
    }
}

fn hash_hosts_file() -> Option<String> {
    let path = system_hosts_path();
    if !path.exists() {
        return Some("absent".to_string());
    }
    let bytes = std::fs::read(&path).ok()?;
    let digest = crate::storage::settings_secret_protector::sha256_bcrypt(&bytes).ok()?;
    Some(
        digest
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<String>(),
    )
}

fn current_gateways() -> Vec<(String, String)> {
    let arp_table = arp::get_arp_table();
    let mut arp_by_ip: HashMap<String, String> = HashMap::new();
    for entry in &arp_table {
        arp_by_ip
            .entry(entry.address.to_string().to_lowercase())
            .or_insert_with(|| entry.mac.clone());
    }
    let mut result = Vec::new();
    for nic in adapters::get_adapters() {
        if nic.oper_status != 1 {
            continue; // OperationalStatus.Up
        }
        for gateway in &nic.gateways_ipv4 {
            let ip = gateway.to_string();
            if let Some(mac) = arp_by_ip.get(&ip.to_lowercase()) {
                result.push((ip, mac.clone()));
            }
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seed_and_clean_checks_no_false_alarms() {
        let mut monitor = IntegrityMonitor::new();
        monitor.seed();
        // Immediately re-checking a just-seeded monitor yields nothing.
        assert!(monitor.check_hosts_file().is_none());
        assert!(monitor.check_gateway_arp().is_empty());
        assert!(monitor.check_internet_access().is_none());
        // Proxy check is stateful on the real registry; seeded -> no change.
        assert!(monitor.check_proxy().is_none());
    }

    #[test]
    fn describe_proxy_cases() {
        assert_eq!(describe_proxy("1|proxy:8080|"), "now using proxy proxy:8080");
        assert_eq!(describe_proxy("0||https://x/pac"), "now using an auto-config script");
        assert_eq!(describe_proxy("0||"), "proxy now disabled (direct connection)");
    }
}
