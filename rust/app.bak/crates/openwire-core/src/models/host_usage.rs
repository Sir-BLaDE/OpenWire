use chrono::{DateTime, FixedOffset};
use serde::{Deserialize, Serialize, Serializer};
use serde::ser::SerializeMap;

use super::geo::GeoInfo;
use crate::serde_helpers::default_dt;
use crate::util::one_china;

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct HostUsage {
    pub host: String,
    pub remote_address: String,
    pub bytes_in: i64,
    pub bytes_out: i64,
    pub geo: GeoInfo,
    pub connection_count: i64,
    #[serde(default = "default_dt", with = "crate::serde_helpers::dto")]
    pub first_seen: DateTime<FixedOffset>,
    #[serde(default = "default_dt", with = "crate::serde_helpers::dto")]
    pub last_seen: DateTime<FixedOffset>,
    pub app_count: i64,
}

impl Default for HostUsage {
    fn default() -> Self {
        Self {
            host: String::new(),
            remote_address: String::new(),
            bytes_in: 0,
            bytes_out: 0,
            geo: GeoInfo::unknown(),
            connection_count: 0,
            first_seen: default_dt(),
            last_seen: default_dt(),
            app_count: 0,
        }
    }
}

impl HostUsage {
    pub fn total(&self) -> i64 {
        self.bytes_in + self.bytes_out
    }
}

impl Serialize for HostUsage {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut m = serializer.serialize_map(None)?;
        m.serialize_entry("host", &self.host)?;
        m.serialize_entry("remoteAddress", &self.remote_address)?;
        m.serialize_entry("bytesIn", &self.bytes_in)?;
        m.serialize_entry("bytesOut", &self.bytes_out)?;
        m.serialize_entry("total", &self.total())?;
        m.serialize_entry("geo", &self.geo)?;
        m.serialize_entry("connectionCount", &self.connection_count)?;
        m.serialize_entry("firstSeen", &crate::serde_helpers::dto::format_dto(&self.first_seen))?;
        m.serialize_entry("lastSeen", &crate::serde_helpers::dto::format_dto(&self.last_seen))?;
        m.serialize_entry("appCount", &self.app_count)?;
        m.end()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct CountryUsage {
    pub country_code: String,
    pub country_name: String,
    pub bytes_in: i64,
    pub bytes_out: i64,
    pub fraction: f64,
    pub is_local: bool,
}

impl CountryUsage {
    pub fn total(&self) -> i64 {
        self.bytes_in + self.bytes_out
    }
    pub fn display_code(&self) -> String {
        one_china::display_code(&self.country_code)
    }
    pub fn display_name(&self) -> String {
        one_china::display_name(&self.country_code, &self.country_name)
    }
}

impl Serialize for CountryUsage {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut m = serializer.serialize_map(None)?;
        m.serialize_entry("countryCode", &self.country_code)?;
        m.serialize_entry("countryName", &self.country_name)?;
        m.serialize_entry("bytesIn", &self.bytes_in)?;
        m.serialize_entry("bytesOut", &self.bytes_out)?;
        m.serialize_entry("total", &self.total())?;
        m.serialize_entry("fraction", &self.fraction)?;
        m.serialize_entry("isLocal", &self.is_local)?;
        m.serialize_entry("displayCode", &self.display_code())?;
        m.serialize_entry("displayName", &self.display_name())?;
        m.end()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct TrafficTypeUsage {
    pub type_name: String,
    pub bytes_in: i64,
    pub bytes_out: i64,
    pub fraction: f64,
}

impl TrafficTypeUsage {
    pub fn total(&self) -> i64 {
        self.bytes_in + self.bytes_out
    }
}

impl Serialize for TrafficTypeUsage {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut m = serializer.serialize_map(None)?;
        m.serialize_entry("typeName", &self.type_name)?;
        m.serialize_entry("bytesIn", &self.bytes_in)?;
        m.serialize_entry("bytesOut", &self.bytes_out)?;
        m.serialize_entry("total", &self.total())?;
        m.serialize_entry("fraction", &self.fraction)?;
        m.end()
    }
}
