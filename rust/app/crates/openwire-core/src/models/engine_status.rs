use chrono::{DateTime, FixedOffset};
use serde::{Deserialize, Serialize};

use super::enums::FirewallMode;
use super::settings::DataPlan;
use crate::serde_helpers::default_dt;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct EngineStatus {
    pub machine_name: String,
    pub engine_version: String,
    pub firewall_mode: FirewallMode,
    pub download_bytes_per_sec: f64,
    pub upload_bytes_per_sec: f64,
    pub total_bytes_in: i64,
    pub total_bytes_out: i64,
    pub total_wan_bytes: i64,
    pub total_lan_bytes: i64,
    pub active_app_count: i64,
    pub active_connection_count: i64,
    pub online_device_count: i64,
    pub unread_alert_count: i64,
    #[serde(default = "default_dt", with = "crate::serde_helpers::dto")]
    pub monitoring_since: DateTime<FixedOffset>,
    pub data_plan: DataPlan,
    pub can_enforce_firewall: bool,
    pub lockdown_active: bool,
}

impl Default for EngineStatus {
    fn default() -> Self {
        Self {
            machine_name: String::new(),
            engine_version: String::new(),
            firewall_mode: FirewallMode::default(),
            download_bytes_per_sec: 0.0,
            upload_bytes_per_sec: 0.0,
            total_bytes_in: 0,
            total_bytes_out: 0,
            total_wan_bytes: 0,
            total_lan_bytes: 0,
            active_app_count: 0,
            active_connection_count: 0,
            online_device_count: 0,
            unread_alert_count: 0,
            monitoring_since: default_dt(),
            data_plan: DataPlan::default(),
            can_enforce_firewall: false,
            lockdown_active: false,
        }
    }
}
