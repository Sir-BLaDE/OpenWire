use std::collections::HashMap;

use openwire_core::models::{
    AlertSeverity, AnomalyKind, AppUsage, HourUsage, UsageAnomaly,
};
use openwire_core::util::byte_formatter;

const APP_FLOOR_BYTES: i64 = 50 * 1024 * 1024;
const SPIKE_RATIO: f64 = 4.0;
const UPLOAD_FLOOR_BYTES: i64 = 30 * 1024 * 1024;
const UPLOAD_RATIO: f64 = 3.0;
const ODD_HOUR_FLOOR_BYTES: i64 = 20 * 1024 * 1024;

/// Per-app baseline aggregated over the trailing window (excluding today).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Baseline {
    pub app_id: String,
    pub active_days: i64,
    pub bytes_in: i64,
    pub bytes_out: i64,
}

impl Baseline {
    pub fn daily_average(&self) -> i64 {
        if self.active_days > 0 {
            (self.bytes_in + self.bytes_out) / self.active_days
        } else {
            0
        }
    }
}

/// A country and its friendly name whose first contact is recent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewCountry {
    pub code: String,
    pub name: String,
    pub first_seen_unix: i64,
}

/// .NET `{ratio:0.#}`: one decimal place, trailing `.0` suppressed.
fn format_ratio(ratio: f64) -> String {
    let s = format!("{ratio:.1}");
    s.strip_suffix(".0").map(|x| x.to_string()).unwrap_or(s)
}

fn severity_rank(s: AlertSeverity) -> i64 {
    match s {
        AlertSeverity::Info => 0,
        AlertSeverity::Warning => 1,
        AlertSeverity::Critical => 2,
    }
}

/// Turns recorded usage history into statistical anomalies. Pure and stateless.
/// Port of `AnomalyDetector.Detect`.
pub fn detect(
    today: &[AppUsage],
    baselines: &[Baseline],
    baseline_days: i64,
    new_countries: &[NewCountry],
    baseline_hours: &[HourUsage],
    today_hours: &[HourUsage],
) -> Vec<UsageAnomaly> {
    let mut result: Vec<UsageAnomaly> = Vec::new();
    let mut base_by_app: HashMap<String, Baseline> = HashMap::new();
    for b in baselines {
        base_by_app.insert(b.app_id.to_lowercase(), b.clone());
    }

    // 1) Per-app volume spikes vs the rolling daily average.
    for a in today {
        let total = a.total();
        if total < APP_FLOOR_BYTES {
            continue;
        }
        let Some(b) = base_by_app.get(&a.app.id.to_lowercase()) else {
            continue;
        };
        let avg = b.daily_average();
        if avg <= 0 {
            continue;
        }
        let ratio = total as f64 / avg as f64;
        if ratio < SPIKE_RATIO {
            continue;
        }
        result.push(UsageAnomaly {
            kind: AnomalyKind::VolumeSpike,
            severity: if ratio >= SPIKE_RATIO * 2.0 {
                AlertSeverity::Warning
            } else {
                AlertSeverity::Info
            },
            title: format!("{} traffic spike", a.app.name),
            detail: format!(
                "{} moved {} today — about {}× its {}-day average of {}/day.",
                a.app.name,
                byte_formatter::bytes(total),
                format_ratio(ratio),
                b.active_days,
                byte_formatter::bytes(avg)
            ),
            app_id: a.app.id.clone(),
            app_name: a.app.name.clone(),
            executable_path: a.app.executable_path.clone(),
            country_code: String::new(),
            hour: -1,
            observed_bytes: total,
            baseline_bytes: avg,
            ratio,
        });
    }

    // 2) Upload-heavy apps (bulk-upload / exfil shape).
    for a in today {
        if a.bytes_out < UPLOAD_FLOOR_BYTES {
            continue;
        }
        let down = a.bytes_in.max(1);
        let ratio = a.bytes_out as f64 / down as f64;
        if ratio < UPLOAD_RATIO {
            continue;
        }
        result.push(UsageAnomaly {
            kind: AnomalyKind::UploadHeavy,
            severity: AlertSeverity::Warning,
            title: format!("{} is upload-heavy", a.app.name),
            detail: format!(
                "{} uploaded {} today but only downloaded {} ({}× more up than down).",
                a.app.name,
                byte_formatter::bytes(a.bytes_out),
                byte_formatter::bytes(a.bytes_in),
                format_ratio(ratio)
            ),
            app_id: a.app.id.clone(),
            app_name: a.app.name.clone(),
            executable_path: a.app.executable_path.clone(),
            country_code: String::new(),
            hour: -1,
            observed_bytes: a.bytes_out,
            baseline_bytes: a.bytes_in,
            ratio,
        });
    }

    // 3) First contact with a country not seen before.
    for c in new_countries {
        result.push(UsageAnomaly {
            kind: AnomalyKind::NewCountry,
            severity: AlertSeverity::Info,
            title: format!("First contact with {}", name_or_code(c)),
            detail: format!(
                "Your computer exchanged traffic with {} for the first time in its recorded history.",
                name_or_code(c)
            ),
            country_code: c.code.clone(),
            ..UsageAnomaly::default()
        });
    }

    // 4) Significant traffic during a normally-idle hour.
    if baseline_days >= 2 && baseline_hours.len() == 24 && today_hours.len() == 24 {
        let peak_per_day = baseline_hours.iter().map(|h| h.total()).max().unwrap_or(0) / baseline_days;
        if peak_per_day > 0 {
            let quiet_threshold = (peak_per_day as f64 * 0.05) as i64;
            for th in today_hours {
                if th.total() < ODD_HOUR_FLOOR_BYTES {
                    continue;
                }
                let baseline_per_day = baseline_hours[th.hour as usize].total() / baseline_days;
                if baseline_per_day > quiet_threshold {
                    continue;
                }
                if th.total() < ODD_HOUR_FLOOR_BYTES.max(baseline_per_day * 3) {
                    continue;
                }
                result.push(UsageAnomaly {
                    kind: AnomalyKind::OddHour,
                    severity: AlertSeverity::Info,
                    title: format!("Activity at an unusual hour ({:02}:00)", th.hour),
                    detail: format!(
                        "{} of traffic around {:02}:00 today — a time your network is normally quiet.",
                        byte_formatter::bytes(th.total()),
                        th.hour
                    ),
                    hour: th.hour,
                    observed_bytes: th.total(),
                    baseline_bytes: baseline_per_day,
                    ..UsageAnomaly::default()
                });
            }
        }
    }

    // Most significant first: warnings above info, then by observed volume.
    result.sort_by(|x, y| {
        severity_rank(y.severity)
            .cmp(&severity_rank(x.severity))
            .then(y.observed_bytes.cmp(&x.observed_bytes))
    });
    result
}

fn name_or_code(c: &NewCountry) -> String {
    if c.name.trim().is_empty() || c.name == c.code {
        format!("country {}", c.code)
    } else {
        c.name.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openwire_core::models::AppInfo;

    fn app_usage(name: &str, bytes_in: i64, bytes_out: i64) -> AppUsage {
        AppUsage {
            app: AppInfo {
                id: format!("c:\\apps\\{name}.exe"),
                name: name.to_string(),
                executable_path: format!("C:\\Apps\\{name}.exe"),
                ..Default::default()
            },
            bytes_in,
            bytes_out,
            ..Default::default()
        }
    }

    const MB: i64 = 1024 * 1024;

    #[test]
    fn volume_spike_and_upload_heavy() {
        let today = vec![
            app_usage("Chrome", 100 * MB, 0),
            app_usage("Backup", 10 * MB, 100 * MB),
            app_usage("Quiet", 1 * MB, 0),
        ];
        let baselines = vec![
            Baseline { app_id: "c:\\apps\\chrome.exe".into(), active_days: 10, bytes_in: 100 * MB, bytes_out: 0 },
            Baseline { app_id: "c:\\apps\\backup.exe".into(), active_days: 10, bytes_in: 1000 * MB, bytes_out: 0 },
        ];
        let out = detect(&today, &baselines, 10, &[], &[], &[]);
        // Chrome: 100MB today vs 10MB/day avg -> ratio 10 (Warning). Backup: upload-heavy only.
        assert_eq!(out.len(), 2);
        // Both Warning at 100 MB observed: stable order keeps the spike (added first) first.
        assert_eq!(out[0].kind, AnomalyKind::VolumeSpike);
        assert_eq!(out[1].kind, AnomalyKind::UploadHeavy);
        assert_eq!(out[0].severity, AlertSeverity::Warning);
        assert_eq!(out[0].ratio, 10.0);
        assert!(out[0].detail.contains("10-day average"));
        assert_eq!(out[0].dedupe_key(), "VolumeSpike|c:\\apps\\Chrome.exe||-1");
    }

    #[test]
    fn below_floors_no_anomalies() {
        let today = vec![app_usage("Small", 40 * MB, 0)];
        let baselines = vec![Baseline { app_id: "c:\\apps\\small.exe".into(), active_days: 5, bytes_in: 5 * MB, bytes_out: 0 }];
        // 40MB < 50MB floor even though ratio is 40.
        assert!(detect(&today, &baselines, 5, &[], &[], &[]).is_empty());
    }

    #[test]
    fn new_country_names() {
        let countries = vec![
            NewCountry { code: "BR".into(), name: "Brazil".into(), first_seen_unix: 1 },
            NewCountry { code: "JP".into(), name: "".into(), first_seen_unix: 2 },
            NewCountry { code: "KR".into(), name: "KR".into(), first_seen_unix: 3 },
        ];
        let out = detect(&[], &[], 0, &countries, &[], &[]);
        assert_eq!(out.len(), 3);
        assert!(out.iter().all(|a| a.kind == AnomalyKind::NewCountry));
        assert_eq!(out[0].title, "First contact with Brazil");
        assert_eq!(out[1].title, "First contact with country JP");
        assert_eq!(out[2].title, "First contact with country KR");
    }

    fn hours(totals: &[(i64, i64)]) -> Vec<HourUsage> {
        (0..24)
            .map(|h| {
                let total = totals.iter().find(|(hour, _)| *hour == h).map(|(_, t)| *t).unwrap_or(0);
                HourUsage { hour: h, bytes_in: total, bytes_out: 0, ..Default::default() }
            })
            .collect()
    }

    #[test]
    fn odd_hour_detection() {
        // Baseline: hour 20 peaks at 100MB/day, hour 3 idle (0).
        let baseline_hours = hours(&[(20, 100 * MB)]);
        let today_hours = hours(&[(3, 25 * MB), (20, 90 * MB)]);
        let out = detect(&[], &[], 10, &[], &baseline_hours, &today_hours);
        // baseline totals here are window sums over baseline_days=10 -> need scaling:
        // peakPerDay = 10MB, quiet threshold 0.5MB; hour3 baseline 0 -> fires.
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].kind, AnomalyKind::OddHour);
        assert_eq!(out[0].hour, 3);
        assert_eq!(out[0].title, "Activity at an unusual hour (03:00)");
    }
}
