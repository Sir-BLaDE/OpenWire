use serde::{Deserialize, Serialize, Serializer};
use serde::ser::SerializeMap;

use super::enums::{AlertSeverity, AnomalyKind, GraphRange};

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct InsightsReport {
    pub range: GraphRange,
    pub total_bytes_in: i64,
    pub total_bytes_out: i64,
    pub previous_total_bytes: i64,
    pub change_fraction: f64,
    pub active_days: i64,
    pub active_apps: i64,
    #[serde(default = "crate::serde_helpers::default_minus_one")]
    pub busiest_hour: i64,
    pub average_per_active_day: i64,
    pub hour_of_day: Vec<HourUsage>,
    pub daily: Vec<DayUsage>,
    pub top_apps: Vec<AppShare>,
    pub anomalies: Vec<UsageAnomaly>,
    pub highlights: Vec<String>,
}

impl Default for InsightsReport {
    fn default() -> Self {
        Self {
            range: GraphRange::default(),
            total_bytes_in: 0,
            total_bytes_out: 0,
            previous_total_bytes: 0,
            change_fraction: 0.0,
            active_days: 0,
            active_apps: 0,
            busiest_hour: -1,
            average_per_active_day: 0,
            hour_of_day: Vec::new(),
            daily: Vec::new(),
            top_apps: Vec::new(),
            anomalies: Vec::new(),
            highlights: Vec::new(),
        }
    }
}

impl InsightsReport {
    pub fn total_bytes(&self) -> i64 {
        self.total_bytes_in + self.total_bytes_out
    }
}

impl Serialize for InsightsReport {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut m = serializer.serialize_map(None)?;
        m.serialize_entry("range", &self.range)?;
        m.serialize_entry("totalBytesIn", &self.total_bytes_in)?;
        m.serialize_entry("totalBytesOut", &self.total_bytes_out)?;
        m.serialize_entry("totalBytes", &self.total_bytes())?;
        m.serialize_entry("previousTotalBytes", &self.previous_total_bytes)?;
        m.serialize_entry("changeFraction", &self.change_fraction)?;
        m.serialize_entry("activeDays", &self.active_days)?;
        m.serialize_entry("activeApps", &self.active_apps)?;
        m.serialize_entry("busiestHour", &self.busiest_hour)?;
        m.serialize_entry("averagePerActiveDay", &self.average_per_active_day)?;
        m.serialize_entry("hourOfDay", &self.hour_of_day)?;
        m.serialize_entry("daily", &self.daily)?;
        m.serialize_entry("topApps", &self.top_apps)?;
        m.serialize_entry("anomalies", &self.anomalies)?;
        m.serialize_entry("highlights", &self.highlights)?;
        m.end()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct HourUsage {
    pub hour: i64,
    pub bytes_in: i64,
    pub bytes_out: i64,
    pub top_apps: Vec<AppShare>,
}

impl HourUsage {
    pub fn total(&self) -> i64 {
        self.bytes_in + self.bytes_out
    }
}

impl Serialize for HourUsage {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut m = serializer.serialize_map(None)?;
        m.serialize_entry("hour", &self.hour)?;
        m.serialize_entry("bytesIn", &self.bytes_in)?;
        m.serialize_entry("bytesOut", &self.bytes_out)?;
        m.serialize_entry("total", &self.total())?;
        m.serialize_entry("topApps", &self.top_apps)?;
        m.end()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct DayUsage {
    pub day_start_unix: i64,
    pub bytes_in: i64,
    pub bytes_out: i64,
    pub top_apps: Vec<AppShare>,
}

impl DayUsage {
    pub fn total(&self) -> i64 {
        self.bytes_in + self.bytes_out
    }
}

impl Serialize for DayUsage {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut m = serializer.serialize_map(None)?;
        m.serialize_entry("dayStartUnix", &self.day_start_unix)?;
        m.serialize_entry("bytesIn", &self.bytes_in)?;
        m.serialize_entry("bytesOut", &self.bytes_out)?;
        m.serialize_entry("total", &self.total())?;
        m.serialize_entry("topApps", &self.top_apps)?;
        m.end()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AppShare {
    pub app_id: String,
    pub name: String,
    pub executable_path: String,
    pub bytes_in: i64,
    pub bytes_out: i64,
    pub fraction: f64,
}

impl AppShare {
    pub fn total(&self) -> i64 {
        self.bytes_in + self.bytes_out
    }
}

impl Serialize for AppShare {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut m = serializer.serialize_map(None)?;
        m.serialize_entry("appId", &self.app_id)?;
        m.serialize_entry("name", &self.name)?;
        m.serialize_entry("executablePath", &self.executable_path)?;
        m.serialize_entry("bytesIn", &self.bytes_in)?;
        m.serialize_entry("bytesOut", &self.bytes_out)?;
        m.serialize_entry("total", &self.total())?;
        m.serialize_entry("fraction", &self.fraction)?;
        m.end()
    }
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct UsageAnomaly {
    pub kind: AnomalyKind,
    pub severity: AlertSeverity,
    pub title: String,
    pub detail: String,
    pub app_id: String,
    pub app_name: String,
    pub executable_path: String,
    pub country_code: String,
    #[serde(default = "crate::serde_helpers::default_minus_one")]
    pub hour: i64,
    pub observed_bytes: i64,
    pub baseline_bytes: i64,
    pub ratio: f64,
}

impl Default for UsageAnomaly {
    fn default() -> Self {
        Self {
            kind: AnomalyKind::default(),
            severity: AlertSeverity::Warning,
            title: String::new(),
            detail: String::new(),
            app_id: String::new(),
            app_name: String::new(),
            executable_path: String::new(),
            country_code: String::new(),
            hour: -1,
            observed_bytes: 0,
            baseline_bytes: 0,
            ratio: 0.0,
        }
    }
}

impl UsageAnomaly {
    pub fn dedupe_key(&self) -> String {
        format!(
            "{}|{}|{}|{}",
            kind_name(self.kind),
            self.app_id,
            self.country_code,
            self.hour
        )
    }
}

fn kind_name(k: AnomalyKind) -> &'static str {
    match k {
        AnomalyKind::VolumeSpike => "VolumeSpike",
        AnomalyKind::UploadHeavy => "UploadHeavy",
        AnomalyKind::NewCountry => "NewCountry",
        AnomalyKind::OddHour => "OddHour",
    }
}

impl Serialize for UsageAnomaly {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut m = serializer.serialize_map(None)?;
        m.serialize_entry("kind", &self.kind)?;
        m.serialize_entry("severity", &self.severity)?;
        m.serialize_entry("title", &self.title)?;
        m.serialize_entry("detail", &self.detail)?;
        m.serialize_entry("appId", &self.app_id)?;
        m.serialize_entry("appName", &self.app_name)?;
        m.serialize_entry("executablePath", &self.executable_path)?;
        m.serialize_entry("countryCode", &self.country_code)?;
        m.serialize_entry("hour", &self.hour)?;
        m.serialize_entry("observedBytes", &self.observed_bytes)?;
        m.serialize_entry("baselineBytes", &self.baseline_bytes)?;
        m.serialize_entry("ratio", &self.ratio)?;
        m.serialize_entry("dedupeKey", &self.dedupe_key())?;
        m.end()
    }
}
