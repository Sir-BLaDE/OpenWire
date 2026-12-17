use chrono::{DateTime, FixedOffset};
use serde::{Deserialize, Serialize, Serializer};
use serde::ser::SerializeMap;

use super::enums::AppFirewallStatus;
use super::reputation::AppReputation;
use crate::serde_helpers::default_dt;

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AppInfo {
    pub id: String,
    pub name: String,
    pub executable_path: String,
    pub publisher: String,
    pub version: String,
    pub description: String,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub icon_png_base64: Option<String>,
    pub is_signed: bool,
}

impl AppInfo {
    pub fn system() -> Self {
        Self {
            id: "system".to_string(),
            name: "System".to_string(),
            description: "Windows kernel & system".to_string(),
            publisher: "Microsoft Windows".to_string(),
            ..Default::default()
        }
    }
    pub fn unknown() -> Self {
        Self {
            id: "unknown".to_string(),
            name: "Unknown".to_string(),
            description: "Unidentified process".to_string(),
            ..Default::default()
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AppProcess {
    pub pid: i64,
    pub down_rate: f64,
    pub up_rate: f64,
    pub bytes_in: i64,
    pub bytes_out: i64,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AppUsage {
    pub app: AppInfo,
    pub bytes_in: i64,
    pub bytes_out: i64,
    pub down_rate: f64,
    pub up_rate: f64,
    #[serde(default = "default_dt", with = "crate::serde_helpers::dto")]
    pub first_seen: DateTime<FixedOffset>,
    #[serde(default = "default_dt", with = "crate::serde_helpers::dto")]
    pub last_seen: DateTime<FixedOffset>,
    pub firewall_status: AppFirewallStatus,
    pub active_connections: i64,
    pub is_active: bool,
    pub host_count: i64,
    pub primary_host: String,
    pub primary_host_country: String,
    pub processes: Vec<AppProcess>,
    pub rate_history: Vec<i64>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub reputation: Option<AppReputation>,
}

impl Default for AppUsage {
    fn default() -> Self {
        Self {
            app: AppInfo::default(),
            bytes_in: 0,
            bytes_out: 0,
            down_rate: 0.0,
            up_rate: 0.0,
            first_seen: default_dt(),
            last_seen: default_dt(),
            firewall_status: AppFirewallStatus::default(),
            active_connections: 0,
            is_active: false,
            host_count: 0,
            primary_host: String::new(),
            primary_host_country: String::new(),
            processes: Vec::new(),
            rate_history: Vec::new(),
            reputation: None,
        }
    }
}

impl AppUsage {
    pub fn total(&self) -> i64 {
        self.bytes_in + self.bytes_out
    }
}

impl Serialize for AppUsage {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut m = serializer.serialize_map(None)?;
        m.serialize_entry("app", &self.app)?;
        m.serialize_entry("bytesIn", &self.bytes_in)?;
        m.serialize_entry("bytesOut", &self.bytes_out)?;
        m.serialize_entry("total", &self.total())?;
        m.serialize_entry("downRate", &self.down_rate)?;
        m.serialize_entry("upRate", &self.up_rate)?;
        m.serialize_entry("firstSeen", &crate::serde_helpers::dto::format_dto(&self.first_seen))?;
        m.serialize_entry("lastSeen", &crate::serde_helpers::dto::format_dto(&self.last_seen))?;
        m.serialize_entry("firewallStatus", &self.firewall_status)?;
        m.serialize_entry("activeConnections", &self.active_connections)?;
        m.serialize_entry("isActive", &self.is_active)?;
        m.serialize_entry("hostCount", &self.host_count)?;
        m.serialize_entry("primaryHost", &self.primary_host)?;
        m.serialize_entry("primaryHostCountry", &self.primary_host_country)?;
        m.serialize_entry("processes", &self.processes)?;
        m.serialize_entry("rateHistory", &self.rate_history)?;
        if let Some(r) = &self.reputation {
            m.serialize_entry("reputation", r)?;
        }
        m.end()
    }
}
