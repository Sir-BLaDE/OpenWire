use chrono::{DateTime, FixedOffset};
use serde::{Deserialize, Serialize};

use super::enums::{AlertKind, AlertSeverity};
use crate::serde_helpers::default_dt;

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Alert {
    pub id: i64,
    #[serde(default = "default_dt", with = "crate::serde_helpers::dto")]
    pub time: DateTime<FixedOffset>,
    pub kind: AlertKind,
    pub severity: AlertSeverity,
    pub title: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub app_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub app_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub app_icon_png_base64: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub device_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub remote_host: Option<String>,
    pub acknowledged: bool,
}
