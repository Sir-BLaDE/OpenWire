use serde::{Deserialize, Serialize, Serializer};
use serde::ser::SerializeMap;
use std::collections::HashMap;

use super::enums::{AlertKind, FirewallMode};
use super::firewall::FirewallProfile;
use super::quota_blocklist::{AppQuota, BlocklistSubscription};
use crate::serde_helpers::{
    default_90, default_billing_day, default_dark, default_profile, default_true,
    default_warn_fraction,
};

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct DataPlan {
    pub enabled: bool,
    pub limit_bytes: i64,
    #[serde(default = "default_billing_day")]
    pub billing_cycle_start_day: i64,
    pub used_bytes: i64,
    #[serde(default = "default_warn_fraction")]
    pub warn_at_fraction: f64,
}

impl Default for DataPlan {
    fn default() -> Self {
        Self {
            enabled: false,
            limit_bytes: 0,
            billing_cycle_start_day: 1,
            used_bytes: 0,
            warn_at_fraction: 0.9,
        }
    }
}

impl DataPlan {
    pub fn used_fraction(&self) -> f64 {
        if self.limit_bytes > 0 {
            ((self.used_bytes as f64) / (self.limit_bytes as f64)).min(1.0)
        } else {
            0.0
        }
    }
    pub fn remaining_bytes(&self) -> i64 {
        if self.limit_bytes > 0 {
            (self.limit_bytes - self.used_bytes).max(0)
        } else {
            0
        }
    }
}

impl Serialize for DataPlan {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut m = serializer.serialize_map(Some(7))?;
        m.serialize_entry("enabled", &self.enabled)?;
        m.serialize_entry("limitBytes", &self.limit_bytes)?;
        m.serialize_entry("billingCycleStartDay", &self.billing_cycle_start_day)?;
        m.serialize_entry("usedBytes", &self.used_bytes)?;
        m.serialize_entry("warnAtFraction", &self.warn_at_fraction)?;
        m.serialize_entry("usedFraction", &self.used_fraction())?;
        m.serialize_entry("remainingBytes", &self.remaining_bytes())?;
        m.end()
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AppSettings {
    pub firewall_mode: FirewallMode,
    pub launch_on_startup: bool,
    #[serde(default = "default_true")]
    pub minimize_to_tray: bool,
    #[serde(default = "default_true")]
    pub show_desktop_notifications: bool,
    #[serde(default = "default_dark")]
    pub theme: String,
    pub data_plan: DataPlan,
    pub firewall_profiles: Vec<FirewallProfile>,
    #[serde(default = "default_profile")]
    pub active_profile: String,
    pub enabled_alerts: HashMap<AlertKind, bool>,
    #[serde(default = "default_true")]
    pub auto_scan_devices: bool,
    #[serde(default = "default_true")]
    pub monitor_new_devices: bool,
    #[serde(default = "default_true")]
    pub monitor_dns_changes: bool,
    #[serde(default = "default_true")]
    pub monitor_arp_spoofing: bool,
    #[serde(default = "default_true")]
    pub monitor_hosts_file: bool,
    #[serde(default = "default_true")]
    pub monitor_rdp: bool,
    #[serde(default = "default_true")]
    pub monitor_proxy_changes: bool,
    #[serde(default = "default_true")]
    pub monitor_app_info: bool,
    #[serde(default = "default_true")]
    pub monitor_internet_access: bool,
    #[serde(default = "default_true")]
    pub monitor_suspicious_hosts: bool,
    pub blocklist_enforce: bool,
    pub blocklists: Vec<BlocklistSubscription>,
    pub app_quotas: Vec<AppQuota>,
    #[serde(default = "default_true")]
    pub monitor_usage_anomalies: bool,
    #[serde(default = "default_90")]
    pub history_retention_days: i64,
    #[serde(default = "default_true")]
    pub resolve_host_names: bool,
    #[serde(default = "default_true")]
    pub resolve_geo_ip: bool,
    pub geo_ip_auto_update: bool,
    pub geo_ip_last_update_unix: i64,
    pub virus_total_api_key: String,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self::from_defaults()
    }
}

impl AppSettings {
    pub fn from_defaults() -> Self {
        let t = true;
        Self {
            firewall_mode: FirewallMode::default(),
            launch_on_startup: false,
            minimize_to_tray: t,
            show_desktop_notifications: t,
            theme: default_dark(),
            data_plan: DataPlan::default(),
            firewall_profiles: Vec::new(),
            active_profile: default_profile(),
            enabled_alerts: HashMap::new(),
            auto_scan_devices: t,
            monitor_new_devices: t,
            monitor_dns_changes: t,
            monitor_arp_spoofing: t,
            monitor_hosts_file: t,
            monitor_rdp: t,
            monitor_proxy_changes: t,
            monitor_app_info: t,
            monitor_internet_access: t,
            monitor_suspicious_hosts: t,
            blocklist_enforce: false,
            blocklists: Vec::new(),
            app_quotas: Vec::new(),
            monitor_usage_anomalies: t,
            history_retention_days: 90,
            resolve_host_names: t,
            resolve_geo_ip: t,
            geo_ip_auto_update: false,
            geo_ip_last_update_unix: 0,
            virus_total_api_key: String::new(),
        }
    }

    pub fn is_alert_enabled(&self, kind: AlertKind) -> bool {
        self.enabled_alerts.get(&kind).copied().unwrap_or(true)
    }
}
