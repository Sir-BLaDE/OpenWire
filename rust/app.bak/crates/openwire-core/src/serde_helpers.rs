use chrono::{DateTime, FixedOffset};
use serde::{Deserialize, Deserializer, Serializer};

pub fn default_dt() -> DateTime<FixedOffset> {
    DateTime::from_timestamp(0, 0)
        .map(|d| d.with_timezone(&FixedOffset::east_opt(0).unwrap()))
        .unwrap()
}

pub fn is_zero_i64(v: &i64) -> bool {
    *v == 0
}
pub fn is_false(v: &bool) -> bool {
    !*v
}
pub fn default_true() -> bool {
    true
}
pub fn default_minus_one() -> i64 {
    -1
}
pub fn default_dark() -> String {
    "Dark".to_string()
}
pub fn default_profile() -> String {
    "Default".to_string()
}
pub fn default_90() -> i64 {
    90
}
pub fn default_200() -> i64 {
    200
}
pub fn default_interval_1() -> i64 {
    1
}
pub fn default_billing_day() -> i64 {
    1
}
pub fn default_warn_fraction() -> f64 {
    0.9
}

/// DateTimeOffset wire format like .NET: fractional digits trimmed (never `Z`).
pub mod dto {
    use super::*;

    pub fn format_dto(d: &DateTime<FixedOffset>) -> String {
        let base = d.format("%Y-%m-%dT%H:%M:%S").to_string();
        let ns = d.timestamp_subsec_nanos();
        let frac = if ns == 0 {
            String::new()
        } else {
            let mut s = format!(".{:09}", ns);
            while s.ends_with('0') {
                s.pop();
            }
            s
        };
        let off = d.offset().local_minus_utc();
        let sign = if off < 0 { '-' } else { '+' };
        let a = off.abs();
        let (hh, mm, ss) = (a / 3600, (a % 3600) / 60, a % 60);
        if ss != 0 {
            format!("{base}{frac}{sign}{hh:02}:{mm:02}:{ss:02}")
        } else {
            format!("{base}{frac}{sign}{hh:02}:{mm:02}")
        }
    }

    pub fn serialize<S: Serializer>(
        value: &DateTime<FixedOffset>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&format_dto(value))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<DateTime<FixedOffset>, D::Error> {
        let s = String::deserialize(deserializer)?;
        DateTime::parse_from_rfc3339(&s).map_err(serde::de::Error::custom)
    }
}
