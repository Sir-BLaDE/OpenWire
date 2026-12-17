use chrono::{DateTime, FixedOffset};
use serde::{Deserialize, Serialize};

use super::enums::{AppFirewallStatus, FirewallMode};
use crate::serde_helpers::{default_dt, default_profile, default_true};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct FirewallStatus {
    pub mode: FirewallMode,
    #[serde(default = "default_profile")]
    pub active_profile: String,
    pub network_name: String,
    pub network_fingerprint: String,
    pub blocked_app_count: i64,
    pub pending_app_count: i64,
    pub can_enforce: bool,
    pub lockdown_active: bool,
    pub quota_exceeded_app_ids: Vec<String>,
    pub lockdown_until_unix: i64,
}

impl Default for FirewallStatus {
    fn default() -> Self {
        Self {
            mode: FirewallMode::default(),
            active_profile: default_profile(),
            network_name: String::new(),
            network_fingerprint: String::new(),
            blocked_app_count: 0,
            pending_app_count: 0,
            can_enforce: false,
            lockdown_active: false,
            quota_exceeded_app_ids: Vec::new(),
            lockdown_until_unix: 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AppFirewallRule {
    pub app_id: String,
    pub executable_path: String,
    pub status: AppFirewallStatus,
    pub block_incoming: bool,
    pub block_outgoing: bool,
    #[serde(default = "default_profile")]
    pub profile: String,
    #[serde(default = "default_dt", with = "crate::serde_helpers::dto")]
    pub updated: DateTime<FixedOffset>,
}

impl Default for AppFirewallRule {
    fn default() -> Self {
        Self {
            app_id: String::new(),
            executable_path: String::new(),
            status: AppFirewallStatus::default(),
            block_incoming: false,
            block_outgoing: false,
            profile: default_profile(),
            updated: default_dt(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct FirewallProfileRule {
    pub app_id: String,
    #[serde(default = "default_true")]
    pub block_incoming: bool,
    #[serde(default = "default_true")]
    pub block_outgoing: bool,
}

impl Default for FirewallProfileRule {
    fn default() -> Self {
        Self {
            app_id: String::new(),
            block_incoming: true,
            block_outgoing: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct FirewallProfile {
    #[serde(default = "default_profile")]
    pub name: String,
    pub auto_activate_on_network: String,
    pub network_label: String,
    pub mode: FirewallMode,
    pub blocked_app_ids: Vec<String>,
    pub blocked_apps: Vec<FirewallProfileRule>,
    pub is_active: bool,
}

impl Default for FirewallProfile {
    fn default() -> Self {
        Self {
            name: default_profile(),
            auto_activate_on_network: String::new(),
            network_label: String::new(),
            mode: FirewallMode::default(),
            blocked_app_ids: Vec::new(),
            blocked_apps: Vec::new(),
            is_active: false,
        }
    }
}
