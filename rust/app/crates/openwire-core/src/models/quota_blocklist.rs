use serde::{Deserialize, Serialize};

use super::enums::QuotaPeriod;

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AppQuota {
    pub app_id: String,
    pub executable_path: String,
    pub app_name: String,
    pub limit_bytes: i64,
    pub period: QuotaPeriod,
    pub auto_block: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct BlocklistSubscription {
    pub id: String,
    pub name: String,
    pub url: String,
    pub enabled: bool,
    pub is_preset: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct BlocklistStatusItem {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub entry_count: i64,
    pub last_fetch_unix: i64,
    pub last_error: String,
}
