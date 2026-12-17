use serde::{Deserialize, Serialize};

use crate::models::{Alert, AppInfo, AppTrafficDelta, Device, EngineStatus, TrafficSample};

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct LiveTickEvent {
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub correlation_id: Option<String>,
    pub sample: TrafficSample,
    pub download_bytes_per_sec: f64,
    pub upload_bytes_per_sec: f64,
    pub active_connection_count: i64,
    pub active_app_count: i64,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub apps: Option<Vec<AppTrafficDelta>>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AlertRaisedEvent {
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub correlation_id: Option<String>,
    pub alert: Alert,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct FirewallPromptEvent {
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub correlation_id: Option<String>,
    pub app: AppInfo,
    pub remote_address: String,
    pub remote_port: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct DeviceChangedEvent {
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub correlation_id: Option<String>,
    pub device: Device,
    pub removed: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct StatusChangedEvent {
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub correlation_id: Option<String>,
    pub status: EngineStatus,
}
