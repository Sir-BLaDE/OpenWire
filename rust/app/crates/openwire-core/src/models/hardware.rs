use chrono::{DateTime, FixedOffset};
use serde::{Deserialize, Serialize};

use crate::serde_helpers::{default_dt, is_false, is_zero_i64};

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct HardwareSample {
    #[serde(skip_serializing_if = "is_zero_i64", default)]
    pub sequence: i64,
    #[serde(default = "default_dt", with = "crate::serde_helpers::dto")]
    pub time: DateTime<FixedOffset>,
    pub cpu_percent: f64,
    pub memory_percent: f64,
    pub disk_bytes_per_sec: f64,
    pub gpu_percent: f64,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ProcessResourceRow {
    pub pid: i64,
    pub name: String,
    pub executable_path: String,
    pub cpu_percent: f64,
    pub gpu_percent: f64,
    pub memory_bytes: i64,
    pub disk_bytes_per_sec: f64,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct HardwareResourceRow {
    pub kind: String,
    pub name: String,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub percent: Option<f64>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct HardwareSnapshot {
    pub cpu_percent: f64,
    pub memory_percent: f64,
    pub memory_used_bytes: i64,
    pub memory_total_bytes: i64,
    pub disk_read_bytes_per_sec: f64,
    pub disk_write_bytes_per_sec: f64,
    pub gpu_percent: f64,
    pub gpu_memory_used_bytes: i64,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub history_stream_id: Option<String>,
    #[serde(skip_serializing_if = "is_zero_i64", default)]
    pub latest_history_sequence: i64,
    #[serde(skip_serializing_if = "is_false", default)]
    pub history_reset: bool,
    pub history: Vec<HardwareSample>,
    pub processes: Vec<ProcessResourceRow>,
    pub resources: Vec<HardwareResourceRow>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct StorageInfo {
    pub data_directory: String,
    pub database_bytes: i64,
    pub free_bytes: i64,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub oldest_record: Option<DateTime<FixedOffset>>,
    pub restart_required: bool,
}
