use chrono::{DateTime, FixedOffset};
use serde::{Deserialize, Serialize, Serializer};
use serde::ser::SerializeMap;

use super::enums::GraphRange;
use crate::serde_helpers::default_dt;

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct TrafficSample {
    #[serde(default = "default_dt", with = "crate::serde_helpers::dto")]
    pub time: DateTime<FixedOffset>,
    pub bytes_in: i64,
    pub bytes_out: i64,
}

impl Default for TrafficSample {
    fn default() -> Self {
        Self { time: default_dt(), bytes_in: 0, bytes_out: 0 }
    }
}

impl TrafficSample {
    pub fn new(time: DateTime<FixedOffset>, bytes_in: i64, bytes_out: i64) -> Self {
        Self { time, bytes_in, bytes_out }
    }
    pub fn total(&self) -> i64 {
        self.bytes_in + self.bytes_out
    }
}

impl Serialize for TrafficSample {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut m = serializer.serialize_map(Some(4))?;
        m.serialize_entry("time", &crate::serde_helpers::dto::format_dto(&self.time))?;
        m.serialize_entry("bytesIn", &self.bytes_in)?;
        m.serialize_entry("bytesOut", &self.bytes_out)?;
        m.serialize_entry("total", &self.total())?;
        m.end()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AppTrafficDelta {
    pub app_id: String,
    pub bytes_in: i64,
    pub bytes_out: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct TrafficSeries {
    pub range: GraphRange,
    #[serde(default = "crate::serde_helpers::default_interval_1")]
    pub interval_seconds: i64,
    pub samples: Vec<TrafficSample>,
    pub peak_bytes: i64,
}

impl Default for TrafficSeries {
    fn default() -> Self {
        Self {
            range: GraphRange::default(),
            interval_seconds: 1,
            samples: Vec::new(),
            peak_bytes: 0,
        }
    }
}
