use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

use chrono::{DateTime, Datelike, FixedOffset};

use super::geo_ip_resolver::GeoIpResolver;

const URL_FORMAT: &str = "https://download.db-ip.com/free/dbip-country-lite-{yyyy-MM}.mmdb.gz";
const MIN_DB_BYTES: u64 = 100_000;
const MAX_DB_BYTES: u64 = 512 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq)]
pub struct UpdateResult {
    pub success: bool,
    pub updated: bool,
    pub message: String,
    pub build_date: Option<DateTime<FixedOffset>>,
}

/// Downloads the latest free DB-IP Lite country database and installs it.
/// Port of `GeoIpUpdater.cs` (synchronous; ureq enforces a 60 s global timeout).
pub struct GeoIpUpdater {
    data_dir: PathBuf,
    resolver: std::sync::Arc<GeoIpResolver>,
}

impl GeoIpUpdater {
    pub fn new(data_dir: PathBuf, resolver: std::sync::Arc<GeoIpResolver>) -> Self {
        Self { data_dir, resolver }
    }

    /// Where a downloaded database is installed (the resolver's top-priority candidate).
    pub fn installed_path(&self) -> PathBuf {
        self.data_dir.join("geoip-country.mmdb")
    }

    /// Fetch the newest monthly database; tries the current month, then the
    /// previous one. Validated before replacing anything.
    pub fn update(
        &self,
        utc_now: DateTime<FixedOffset>,
        current_build_date: Option<DateTime<FixedOffset>>,
    ) -> UpdateResult {
        let mut last_error: Option<String> = None;
        for months_back in 0..=1i32 {
            let target = add_months(utc_now, -months_back);
            let url = URL_FORMAT.replace(
                "{yyyy-MM}",
                &format!("{:04}-{:02}", target.year(), target.month()),
            );
            match self.try_one(&url, current_build_date) {
                Ok(result) => return result,
                Err(ex) => {
                    eprintln!("GeoIpUpdater: failed to download {url}: {ex}");
                    last_error = Some(ex);
                }
            }
        }
        UpdateResult {
            success: false,
            updated: false,
            message: last_error.unwrap_or_else(|| "download failed".to_string()),
            build_date: None,
        }
    }

    fn try_one(
        &self,
        url: &str,
        current_build_date: Option<DateTime<FixedOffset>>,
    ) -> Result<UpdateResult, String> {
        let installed = self.installed_path();
        let tmp_gz = PathBuf::from(format!("{}.gz.tmp", installed.display()));
        let tmp_db = PathBuf::from(format!("{}.tmp", installed.display()));
        let result = (|| -> Result<UpdateResult, String> {
            // 1) download the gzip to a temp file
            let agent = ureq::Agent::new_with_config(
                ureq::config::Config::builder()
                    .timeout_global(Some(Duration::from_secs(60)))
                    .build(),
            );
            let mut response = agent
                .get(url)
                .call()
                .map_err(|e| e.to_string())?;
            if response.status().is_client_error() || response.status().is_server_error() {
                return Err(format!("HTTP {}", response.status()));
            }
            let gz_bytes = response
                .body_mut()
                .read_to_vec()
                .map_err(|e| e.to_string())?;
            std::fs::write(&tmp_gz, &gz_bytes).map_err(|e| e.to_string())?;

            // 2) decompress -> temp mmdb
            let gz_file = std::fs::File::open(&tmp_gz).map_err(|e| e.to_string())?;
            let mut decoder = flate2::read::GzDecoder::new(gz_file);
            let mut db_bytes = Vec::new();
            decoder
                .read_to_end(&mut db_bytes)
                .map_err(|e| e.to_string())?;
            std::fs::write(&tmp_db, &db_bytes).map_err(|e| e.to_string())?;

            let size = db_bytes.len() as u64;
            if size < MIN_DB_BYTES || size > MAX_DB_BYTES {
                return Ok(UpdateResult {
                    success: false,
                    updated: false,
                    message: format!("unexpected database size ({size} bytes)"),
                    build_date: None,
                });
            }

            // 3) validate: open it and resolve a known public IP; read build date
            let reader =
                maxminddb::Reader::from_source(db_bytes).map_err(|e| e.to_string())?;
            #[derive(serde::Deserialize, Default)]
            #[allow(dead_code)]
            struct Probe {
                #[serde(default)]
                country: Option<serde_json::Value>,
            }
            let _: Probe = reader
                .lookup("8.8.8.8".parse().unwrap())
                .map_err(|e| e.to_string())?;
            let build_epoch = reader.metadata.build_epoch as i64;
            let build_date = DateTime::from_timestamp(build_epoch, 0)
                .map(|d| d.with_timezone(&FixedOffset::east_opt(0).unwrap()))
                .ok_or_else(|| "invalid build epoch in database metadata".to_string())?;

            // 4) don't replace a same-or-newer database with an older/equal one
            if let Some(cur) = current_build_date {
                if build_date <= cur {
                    return Ok(UpdateResult {
                        success: true,
                        updated: false,
                        message: "already up to date".to_string(),
                        build_date: Some(cur),
                    });
                }
            }

            // 5) install + hot-swap
            move_overwrite(&tmp_db, &installed)?;
            self.resolver.reinitialize();
            Ok(UpdateResult {
                success: true,
                updated: true,
                message: "updated".to_string(),
                build_date: Some(build_date),
            })
        })();
        let _ = std::fs::remove_file(&tmp_gz);
        let _ = std::fs::remove_file(&tmp_db);
        result
    }
}

fn move_overwrite(from: &Path, to: &Path) -> Result<(), String> {
    if to.exists() {
        std::fs::remove_file(to).map_err(|e| e.to_string())?;
    }
    std::fs::rename(from, to).map_err(|e| e.to_string())
}

fn add_months(date: DateTime<FixedOffset>, months: i32) -> DateTime<FixedOffset> {
    let total = date.year() * 12 + (date.month() as i32 - 1) + months;
    let year = total.div_euclid(12);
    let month = (total.rem_euclid(12) + 1) as u32;
    let day = date.day().min(days_in_month(year, month));
    date.with_day(1)
        .and_then(|d| d.with_year(year))
        .and_then(|d| d.with_month(month))
        .and_then(|d| d.with_day(day))
        .unwrap_or(date)
}

fn days_in_month(year: i32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 {
                29
            } else {
                28
            }
        }
        _ => 30,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn month_arithmetic() {
        let date = chrono::DateTime::from_timestamp(1711843200, 0).unwrap(); // 2024-03-31 UTC
        let local = date.with_timezone(&FixedOffset::east_opt(0).unwrap());
        assert_eq!(add_months(local, -1).month(), 2);
        assert_eq!(add_months(local, -1).day(), 29); // 2024 leap
        let jan = chrono::DateTime::from_timestamp(1705276800, 0).unwrap().with_timezone(&FixedOffset::east_opt(0).unwrap());
        assert_eq!(add_months(jan, -1).year(), 2023);
        assert_eq!(add_months(jan, -1).month(), 12);
    }

    #[test]
    fn url_format_shape() {
        let now = chrono::DateTime::from_timestamp(1728000000, 0).unwrap();
        let local = now.with_timezone(&FixedOffset::east_opt(0).unwrap());
        let url = URL_FORMAT.replace(
            "{yyyy-MM}",
            &format!("{:04}-{:02}", local.year(), local.month()),
        );
        assert_eq!(url, "https://download.db-ip.com/free/dbip-country-lite-2024-10.mmdb.gz");
    }
}
