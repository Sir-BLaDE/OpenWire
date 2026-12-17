use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Mutex;

use chrono::{DateTime, FixedOffset};
use serde::Deserialize;

use openwire_core::models::GeoInfo;

use super::local_address::is_local_address;

const MAX_ENTRIES: usize = 20_000;

#[derive(Debug, Clone, Default, Deserialize)]
struct CountryInfo {
    #[serde(default)]
    iso_code: Option<String>,
    #[serde(default)]
    names: Option<HashMap<String, String>>,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct CountryRecord {
    #[serde(default)]
    country: Option<CountryInfo>,
    #[serde(default)]
    registered_country: Option<CountryInfo>,
    // DB-IP flat schema fallbacks.
    #[serde(default)]
    country_code: Option<String>,
    #[serde(default)]
    country_name: Option<String>,
}

impl CountryRecord {
    fn to_geo_info(&self) -> GeoInfo {
        let pick = |info: &Option<CountryInfo>| -> Option<(String, String)> {
            let info = info.as_ref()?;
            let code = info.iso_code.clone().unwrap_or_default();
            let name = info
                .names
                .as_ref()
                .and_then(|names| names.get("en").cloned())
                .unwrap_or_default();
            Some((code, name))
        };
        let (code, name) = pick(&self.country)
            .filter(|(code, _)| !code.is_empty())
            .or_else(|| pick(&self.registered_country))
            .unwrap_or_else(|| {
                (
                    self.country_code.clone().unwrap_or_default(),
                    self.country_name.clone().unwrap_or_default(),
                )
            });
        GeoInfo {
            country_code: code,
            country_name: name,
            ..Default::default()
        }
    }
}

/// Maps remote IPs to a country via a MaxMind-format MMDB. Degrades to
/// `GeoInfo::Unknown` when no database is installed. Port of
/// `GeoIpResolver.cs`.
pub struct GeoIpResolver {
    candidate_paths: Vec<PathBuf>,
    reader: Mutex<Option<maxminddb::Reader<Vec<u8>>>>,
    current_path: Mutex<Option<PathBuf>>,
    cache: Mutex<HashMap<String, GeoInfo>>,
}

impl GeoIpResolver {
    pub fn new(candidate_paths: &[Option<&Path>]) -> Self {
        let resolver = Self {
            candidate_paths: candidate_paths
                .iter()
                .filter_map(|p| p.map(|p| p.to_path_buf()))
                .collect(),
            reader: Mutex::new(None),
            current_path: Mutex::new(None),
            cache: Mutex::new(HashMap::new()),
        };
        resolver.open();
        resolver
    }

    pub fn available(&self) -> bool {
        self.reader.lock().unwrap().is_some()
    }

    pub fn current_path(&self) -> Option<PathBuf> {
        self.current_path.lock().unwrap().clone()
    }

    /// Re-open the best available candidate, replacing any current reader.
    pub fn reinitialize(&self) {
        self.open();
    }

    fn open(&self) {
        let mut opened: Option<maxminddb::Reader<Vec<u8>>> = None;
        let mut opened_path: Option<PathBuf> = None;
        for path in &self.candidate_paths {
            if !path.exists() {
                continue;
            }
            match std::fs::read(path) {
                Ok(bytes) => match maxminddb::Reader::from_source(bytes) {
                    Ok(reader) => {
                        opened = Some(reader);
                        opened_path = Some(path.clone());
                        break;
                    }
                    Err(ex) => eprintln!("[GeoIP] failed to open '{}': {ex}", path.display()),
                },
                Err(ex) => eprintln!("[GeoIP] failed to open '{}': {ex}", path.display()),
            }
        }
        {
            let mut slot = self.reader.lock().unwrap();
            *slot = opened;
            *self.current_path.lock().unwrap() = opened_path;
        }
        self.cache.lock().unwrap().clear();
    }

    /// Build date of the active database, from its metadata, or None.
    pub fn build_date(&self) -> Option<DateTime<FixedOffset>> {
        let guard = self.reader.lock().unwrap();
        let reader = guard.as_ref()?;
        let epoch = reader.metadata.build_epoch as i64;
        DateTime::from_timestamp(epoch, 0)
            .map(|d| d.with_timezone(&FixedOffset::east_opt(0).unwrap()))
    }

    /// Raw metadata database type of the active database (e.g. "DBIP-Country-Lite").
    pub fn database_type(&self) -> String {
        let guard = self.reader.lock().unwrap();
        match guard.as_ref() {
            Some(reader) => reader.metadata.database_type.clone(),
            None => String::new(),
        }
    }

    pub fn resolve(&self, ip: &str) -> GeoInfo {
        if ip.is_empty() {
            return GeoInfo::unknown();
        }
        if is_local_address(ip) {
            return GeoInfo::local();
        }
        {
            let cache = self.cache.lock().unwrap();
            if let Some(found) = cache.get(ip) {
                return found.clone();
            }
        }
        let result = {
            let guard = self.reader.lock().unwrap();
            let Some(reader) = guard.as_ref() else {
                return GeoInfo::unknown();
            };
            let parsed_ip = match IpAddr::from_str(ip) {
                Ok(addr) => addr,
                Err(_) => return GeoInfo::unknown(),
            };
            match reader.lookup::<CountryRecord>(parsed_ip) {
                Ok(record) => record.to_geo_info(),
                _ => GeoInfo::unknown(),
            }
        };
        let mut cache = self.cache.lock().unwrap();
        if cache.len() >= MAX_ENTRIES {
            cache.clear();
        }
        cache.insert(ip.to_string(), result.clone());
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn no_database_degrades_to_unknown_and_local() {
        let resolver = GeoIpResolver::new(&[Some(Path::new("Z:\\nonexistent\\country.mmdb"))]);
        assert!(!resolver.available());
        assert_eq!(resolver.database_type(), "");
        assert_eq!(resolver.resolve("8.8.8.8"), GeoInfo::unknown());
        assert_eq!(resolver.resolve("192.168.1.5"), GeoInfo::local());
        assert_eq!(resolver.resolve(""), GeoInfo::unknown());
    }

    #[test]
    fn corrupt_database_is_skipped() {
        let dir = std::env::temp_dir().join(format!("ow-geo-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("bad.mmdb");
        std::fs::write(&path, b"not an mmdb").unwrap();
        let resolver = GeoIpResolver::new(&[Some(path.as_path())]);
        assert!(!resolver.available());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
