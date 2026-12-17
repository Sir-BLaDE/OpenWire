use chrono::{DateTime, FixedOffset};
use serde::{Deserialize, Serialize};

use super::enums::DeviceKind;
use crate::serde_helpers::default_dt;

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Device {
    pub id: String,
    pub name: String,
    pub ip_address: String,
    pub mac_address: String,
    pub vendor: String,
    pub description: String,
    pub operating_system: String,
    pub kind: DeviceKind,
    pub is_online: bool,
    pub is_gateway: bool,
    pub is_this_device: bool,
    pub is_new: bool,
    #[serde(default = "default_dt", with = "crate::serde_helpers::dto")]
    pub first_seen: DateTime<FixedOffset>,
    #[serde(default = "default_dt", with = "crate::serde_helpers::dto")]
    pub last_seen: DateTime<FixedOffset>,
}
