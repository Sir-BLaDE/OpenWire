use serde::{Deserialize, Serialize};

use crate::models::{
    Alert, AppFirewallRule, AppSettings, AppUsage, BlocklistStatusItem, ConnectionInfo,
    CountryUsage, Device, EngineStatus, FirewallProfile, FirewallStatus, HardwareSnapshot,
    HostUsage, InsightsReport, StorageInfo, TrafficSeries, TrafficTypeUsage, GraphRange,
    UsageGroupBy,
};
use crate::serde_helpers::default_true;

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct HelloResponse {
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub correlation_id: Option<String>,
    pub engine_version: String,
    pub machine_name: String,
    pub can_enforce_firewall: bool,
    pub geo_ip_available: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct StatusResponse {
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub correlation_id: Option<String>,
    pub status: EngineStatus,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct GraphResponse {
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub correlation_id: Option<String>,
    pub series: TrafficSeries,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct UsageResponse {
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub correlation_id: Option<String>,
    pub group_by: UsageGroupBy,
    pub range: GraphRange,
    pub apps: Vec<AppUsage>,
    pub hosts: Vec<HostUsage>,
    pub types: Vec<TrafficTypeUsage>,
    pub countries: Vec<CountryUsage>,
    pub total_bytes_in: i64,
    pub total_bytes_out: i64,
}

impl Default for UsageResponse {
    fn default() -> Self {
        Self {
            correlation_id: None,
            group_by: UsageGroupBy::default(),
            range: GraphRange::default(),
            apps: Vec::new(),
            hosts: Vec::new(),
            types: Vec::new(),
            countries: Vec::new(),
            total_bytes_in: 0,
            total_bytes_out: 0,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct InsightsResponse {
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub correlation_id: Option<String>,
    pub report: InsightsReport,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ConnectionsResponse {
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub correlation_id: Option<String>,
    pub connections: Vec<ConnectionInfo>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct HardwareResponse {
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub correlation_id: Option<String>,
    pub hardware: HardwareSnapshot,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct StorageInfoResponse {
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub correlation_id: Option<String>,
    pub storage: StorageInfo,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct FirewallResponse {
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub correlation_id: Option<String>,
    pub status: FirewallStatus,
    pub rules: Vec<AppFirewallRule>,
    pub profiles: Vec<FirewallProfile>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AlertsResponse {
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub correlation_id: Option<String>,
    pub alerts: Vec<Alert>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct DevicesResponse {
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub correlation_id: Option<String>,
    pub devices: Vec<Device>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SettingsResponse {
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub correlation_id: Option<String>,
    pub settings: AppSettings,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct GeoIpStatusResponse {
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub correlation_id: Option<String>,
    pub available: bool,
    pub source: String,
    pub build_date: String,
    pub database_type: String,
    pub last_update_unix: i64,
    pub auto_update: bool,
    #[serde(default = "default_true")]
    pub success: bool,
    pub updated: bool,
    pub message: String,
}

impl Default for GeoIpStatusResponse {
    fn default() -> Self {
        Self {
            correlation_id: None,
            available: false,
            source: String::new(),
            build_date: String::new(),
            database_type: String::new(),
            last_update_unix: 0,
            auto_update: false,
            success: true,
            updated: false,
            message: String::new(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct BlocklistStatusResponse {
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub correlation_id: Option<String>,
    pub lists: Vec<BlocklistStatusItem>,
    pub refreshing: bool,
    pub blocked_address_count: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct OkResponse {
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub correlation_id: Option<String>,
    #[serde(default = "default_true")]
    pub success: bool,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub message: Option<String>,
}

impl Default for OkResponse {
    fn default() -> Self {
        Self {
            correlation_id: None,
            success: true,
            message: None,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ErrorResponse {
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub correlation_id: Option<String>,
    pub error: String,
}

