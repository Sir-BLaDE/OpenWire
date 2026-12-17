use std::collections::{HashMap, HashSet};
use std::sync::atomic::Ordering;
use std::time::Duration;

use chrono::{DateTime, FixedOffset, Local, TimeZone, Timelike};

use openwire_core::ipc::GeoIpStatusResponse;
use openwire_core::models::{
    Alert, AlertKind, AppShare, ConnectionInfo, CountryUsage, DayUsage, GraphRange, HourUsage,
    InsightsReport, TrafficSample, TrafficSeries, TrafficTypeUsage, UsageAnomaly, UsageGroupBy,
};
use openwire_core::{ipc::UsageResponse, util::byte_formatter};

use super::alert_engine::has_remote_peer;
use super::anomaly_detector::{self, Baseline, NewCountry};
use super::local_address::is_local_address;
use super::monitor_engine::{local_day_start, utc_now, MonitorEngine};
use super::traffic_classifier;

impl MonitorEngine {
    pub fn get_status(&self) -> openwire_core::models::EngineStatus {
        self.status.lock().unwrap().clone()
    }

    pub fn get_graph(&self, range: GraphRange, app_id: Option<&str>) -> TrafficSeries {
        let interval = range.interval_seconds();
        let to_sec = utc_now().timestamp();
        let from_sec = to_sec - range.duration_secs();
        let points = match app_id.filter(|s| !s.is_empty()) {
            None => self.global_points(range, from_sec, to_sec),
            Some(id) => self.app_points(id, range, from_sec, to_sec),
        };
        build_series(range, interval, from_sec, to_sec, &points)
    }

    fn global_points(
        &self,
        range: GraphRange,
        from_sec: i64,
        to_sec: i64,
    ) -> Vec<(i64, i64, i64)> {
        let mut points: Vec<(i64, i64, i64)> = Vec::new();
        if matches!(range, GraphRange::FiveMinutes | GraphRange::ThreeHours) {
            let snap: Vec<TrafficSample> = self.ring.lock().unwrap().ring.iter().cloned().collect();
            let mut ring_from = from_sec;
            if matches!(range, GraphRange::ThreeHours) {
                let start_sec = self.monitoring_since.lock().unwrap().timestamp();
                ring_from = from_sec.max((start_sec + 59) / 60 * 60);
                if from_sec < ring_from {
                    if let Ok(rows) = self.store.query_global(from_sec / 60 * 60, (ring_from - 1) / 60 * 60) {
                        for r in rows {
                            if r.0 < ring_from {
                                points.push(r);
                            }
                        }
                    }
                }
            }
            for s in snap {
                let t = s.time.timestamp();
                if t >= ring_from {
                    points.push((t, s.bytes_in, s.bytes_out));
                }
            }
            return points;
        }
        if let Ok(rows) = self.store.query_global(from_sec / 60 * 60, to_sec / 60 * 60) {
            points.extend(rows);
        }
        points
    }

    fn app_points(
        &self,
        app_id: &str,
        range: GraphRange,
        from_sec: i64,
        to_sec: i64,
    ) -> Vec<(i64, i64, i64)> {
        let mut points: Vec<(i64, i64, i64)> = Vec::new();
        let (snap, floor_sec) = {
            let ring = self.ring.lock().unwrap();
            let snap = ring
                .app_ring
                .get(&app_id.to_lowercase())
                .map(|q| q.iter().copied().collect::<Vec<_>>())
                .unwrap_or_default();
            (snap, ring.app_ring_floor_sec)
        };
        if matches!(range, GraphRange::FiveMinutes) {
            for p in snap {
                if p.0 >= from_sec {
                    points.push(p);
                }
            }
            return points;
        }
        let mut ring_from = i64::MAX;
        if matches!(range, GraphRange::ThreeHours) {
            let cover_start = self
                .monitoring_since
                .lock()
                .unwrap()
                .timestamp()
                .max(floor_sec);
            ring_from = ((from_sec + 59) / 60 * 60).max((cover_start + 59) / 60 * 60);
        }
        let last_bucket = if ring_from == i64::MAX {
            to_sec
        } else {
            ring_from - 1
        } / 60
            * 60;
        if let Ok(rows) = self
            .store
            .query_app_minutes(app_id, from_sec / 60 * 60, last_bucket)
        {
            for r in rows {
                if r.0 < ring_from {
                    points.push(r);
                }
            }
        }
        if ring_from != i64::MAX {
            for p in snap {
                if p.0 >= ring_from {
                    points.push(p);
                }
            }
        }
        points
    }

    pub fn get_usage(&self, range: GraphRange, group_by: UsageGroupBy) -> UsageResponse {
        let to_sec = utc_now().timestamp();
        let from_bucket = (to_sec - range.duration_secs()) / 60 * 60;
        let to_bucket = to_sec / 60 * 60;

        let mut apps = self
            .store
            .query_usage_by_app(from_bucket, to_bucket)
            .unwrap_or_default();
        let mut index_by_id: HashMap<String, usize> = HashMap::new();
        for (i, a) in apps.iter().enumerate() {
            index_by_id.insert(a.app.id.to_lowercase(), i);
        }
        {
            let live_store = self.app_store.lock().unwrap();
            for live in live_store.values() {
                let key = live.app.id.to_lowercase();
                let idx = match index_by_id.get(&key) {
                    Some(idx) => *idx,
                    None => {
                        apps.push(openwire_core::models::AppUsage {
                            app: live.app.clone(),
                            bytes_in: live.bytes_in,
                            bytes_out: live.bytes_out,
                            ..Default::default()
                        });
                        let idx = apps.len() - 1;
                        index_by_id.insert(key, idx);
                        idx
                    }
                };
                let a = &mut apps[idx];
                a.is_active = live.is_active;
                a.active_connections = live.active_connections;
                a.first_seen = live.first_seen;
                a.last_seen = live.last_seen;
                a.down_rate = live.down_rate;
                a.up_rate = live.up_rate;
                a.primary_host = live.primary_host.clone();
                a.primary_host_country = live.primary_host_country.clone();
                a.host_count = live.host_count;
                a.processes = live.processes.clone();
                a.rate_history = live.rate_history.clone();
            }
        }
        for a in apps.iter_mut() {
            a.firewall_status = self.firewall_status_for(&a.app.id);
            a.reputation = self.reputation.get(Some(&a.app.executable_path));
        }
        apps.sort_by(|x, y| y.total().cmp(&x.total()));

        let hosts = self
            .store
            .query_usage_by_host(from_bucket, to_bucket)
            .unwrap_or_default();
        let types = self.build_traffic_types(&hosts);
        let countries = self.build_countries(&hosts);
        let total_in: i64 = apps.iter().map(|a| a.bytes_in).sum();
        let total_out: i64 = apps.iter().map(|a| a.bytes_out).sum();

        UsageResponse {
            group_by,
            range,
            apps,
            hosts,
            types,
            countries,
            total_bytes_in: total_in,
            total_bytes_out: total_out,
            ..Default::default()
        }
    }

    fn build_countries(
        &self,
        hosts: &[openwire_core::models::HostUsage],
    ) -> Vec<CountryUsage> {
        let mut map: HashMap<String, CountryUsage> = HashMap::new();
        let mut order: Vec<String> = Vec::new();
        for h in hosts {
            let has_country = h.geo.has_country();
            let key = if has_country {
                h.geo.country_code.to_lowercase()
            } else {
                "??".to_string()
            };
            if !map.contains_key(&key) {
                order.push(key.clone());
                map.insert(
                    key.clone(),
                    CountryUsage {
                        country_code: if has_country {
                            h.geo.country_code.clone()
                        } else {
                            String::new()
                        },
                        country_name: if has_country {
                            h.geo.country_name.clone()
                        } else {
                            "Unknown".to_string()
                        },
                        ..Default::default()
                    },
                );
            }
            let cu = map.get_mut(&key).unwrap();
            cu.bytes_in += h.bytes_in;
            cu.bytes_out += h.bytes_out;
        }
        if self.etw_active.load(Ordering::Relaxed) && self.etw.is_running() {
            let (_, lan) = self.etw.counters.read_wan_lan();
            if lan > 0 {
                if !map.contains_key("__local") {
                    order.push("__local".to_string());
                }
                map.insert(
                    "__local".to_string(),
                    CountryUsage {
                        country_name: "Local network".to_string(),
                        is_local: true,
                        bytes_in: lan,
                        ..Default::default()
                    },
                );
            }
        }
        let total: i64 = map.values().map(|c| c.total()).sum();
        let mut out: Vec<CountryUsage> = map.into_values().collect();
        for c in out.iter_mut() {
            c.fraction = if total > 0 {
                c.total() as f64 / total as f64
            } else {
                0.0
            };
        }
        out.sort_by(|a, b| b.total().cmp(&a.total()));
        let _ = order;
        out
    }

    pub fn get_insights(
        &self,
        range: GraphRange,
        from_unix: i64,
        to_unix: i64,
    ) -> InsightsReport {
        let now_sec = utc_now().timestamp();
        let custom = from_unix > 0 && to_unix > from_unix;
        let window_sec = if custom {
            to_unix - from_unix
        } else {
            range.duration_secs()
        };
        let from_bucket = (if custom { from_unix } else { now_sec - window_sec }) / 60 * 60;
        let to_bucket = (if custom { to_unix } else { now_sec }) / 60 * 60;
        let today_start = local_day_start(now_sec);

        let mut report = InsightsReport {
            range,
            ..Default::default()
        };
        let rows = self
            .store
            .query_global(from_bucket, to_bucket)
            .unwrap_or_default();

        let mut hours_in = [0i64; 24];
        let mut hours_out = [0i64; 24];
        let mut day_map: std::collections::BTreeMap<i64, (i64, i64)> = std::collections::BTreeMap::new();
        for (bucket, in_b, out_b) in &rows {
            let hr = local_hour(*bucket) as usize;
            hours_in[hr] += in_b;
            hours_out[hr] += out_b;
            let day = local_day_start(*bucket);
            let entry = day_map.entry(day).or_default();
            entry.0 += in_b;
            entry.1 += out_b;
        }
        for h in 0..24 {
            report.hour_of_day.push(HourUsage {
                hour: h,
                bytes_in: hours_in[h as usize],
                bytes_out: hours_out[h as usize],
                ..Default::default()
            });
        }
        for (day, (i, o)) in &day_map {
            report.daily.push(DayUsage {
                day_start_unix: *day,
                bytes_in: *i,
                bytes_out: *o,
                ..Default::default()
            });
        }

        fn top4(mut items: Vec<(String, String, i64, i64)>) -> Vec<AppShare> {
            items.sort_by(|a, b| (b.2 + b.3).cmp(&(a.2 + a.3)));
            items
                .into_iter()
                .take(4)
                .map(|(name, path, i, o)| AppShare {
                    name,
                    executable_path: path,
                    bytes_in: i,
                    bytes_out: o,
                    ..Default::default()
                })
                .collect()
        }

        let mut by_hour: HashMap<i64, Vec<AppShare>> = HashMap::new();
        for (hour, name, path, i, o) in self
            .store
            .query_app_by_hour(from_bucket, to_bucket)
            .unwrap_or_default()
        {
            by_hour.entry(hour).or_default().push(AppShare {
                name,
                executable_path: path,
                bytes_in: i,
                bytes_out: o,
                ..Default::default()
            });
        }
        for hu in report.hour_of_day.iter_mut() {
            if let Some(list) = by_hour.get(&hu.hour) {
                let mut items: Vec<(String, String, i64, i64)> = list
                    .iter()
                    .map(|a| (a.name.clone(), a.executable_path.clone(), a.bytes_in, a.bytes_out))
                    .collect();
                hu.top_apps = top4(std::mem::take(&mut items));
            }
        }
        let mut by_day: HashMap<String, Vec<AppShare>> = HashMap::new();
        for (day, name, path, i, o) in self
            .store
            .query_app_by_day(from_bucket, to_bucket)
            .unwrap_or_default()
        {
            by_day.entry(day).or_default().push(AppShare {
                name,
                executable_path: path,
                bytes_in: i,
                bytes_out: o,
                ..Default::default()
            });
        }
        for du in report.daily.iter_mut() {
            let key = local_date_string(du.day_start_unix);
            if let Some(list) = by_day.get(&key) {
                let mut items: Vec<(String, String, i64, i64)> = list
                    .iter()
                    .map(|a| (a.name.clone(), a.executable_path.clone(), a.bytes_in, a.bytes_out))
                    .collect();
                du.top_apps = top4(std::mem::take(&mut items));
            }
        }

        report.total_bytes_in = rows.iter().map(|r| r.1).sum();
        report.total_bytes_out = rows.iter().map(|r| r.2).sum();
        report.active_days = day_map.len() as i64;
        report.average_per_active_day = if report.active_days > 0 {
            report.total_bytes() / report.active_days
        } else {
            0
        };

        let mut busiest = -1i64;
        let mut peak = 0i64;
        for h in 0..24 {
            let t = hours_in[h as usize] + hours_out[h as usize];
            if t > peak {
                peak = t;
                busiest = h;
            }
        }
        report.busiest_hour = busiest;

        let prev_from = from_bucket - window_sec;
        let prev_rows = self
            .store
            .query_global(prev_from, from_bucket - 60)
            .unwrap_or_default();
        report.previous_total_bytes = prev_rows.iter().map(|r| r.1 + r.2).sum();
        report.change_fraction = if report.previous_total_bytes > 0 {
            (report.total_bytes() - report.previous_total_bytes) as f64
                / report.previous_total_bytes as f64
        } else {
            0.0
        };

        let mut apps = self
            .store
            .query_usage_by_app(from_bucket, to_bucket)
            .unwrap_or_default();
        report.active_apps = apps.len() as i64;
        let app_grand: i64 = apps.iter().map(|a| a.total()).sum();
        apps.sort_by(|a, b| b.total().cmp(&a.total()));
        for a in apps.iter().take(8) {
            report.top_apps.push(AppShare {
                app_id: a.app.id.clone(),
                name: a.app.name.clone(),
                executable_path: a.app.executable_path.clone(),
                bytes_in: a.bytes_in,
                bytes_out: a.bytes_out,
                fraction: if app_grand > 0 {
                    a.total() as f64 / app_grand as f64
                } else {
                    0.0
                },
                ..Default::default()
            });
        }

        let window_includes_today = !custom || to_bucket >= today_start / 60 * 60;
        report.anomalies = if window_includes_today {
            self.compute_anomalies(now_sec, today_start, &rows)
        } else {
            Vec::new()
        };
        report.highlights = build_highlights(&report);
        report
    }

    pub(crate) fn compute_anomalies(
        &self,
        now_sec: i64,
        today_start: i64,
        window_rows: &[(i64, i64, i64)],
    ) -> Vec<UsageAnomaly> {
        let today_start_bucket = today_start / 60 * 60;
        let now_bucket = now_sec / 60 * 60;
        let today = self
            .store
            .query_usage_by_app(today_start_bucket, now_bucket)
            .unwrap_or_default();
        const BASELINE_DAYS: i64 = 14;
        let base_from_day = local_day_start(now_sec - BASELINE_DAYS * 86_400);
        let baselines: Vec<Baseline> = self
            .store
            .app_daily_baseline(base_from_day, today_start)
            .unwrap_or_default()
            .into_iter()
            .map(|(app_id, active_days, i, o)| Baseline {
                app_id,
                active_days,
                bytes_in: i,
                bytes_out: o,
            })
            .collect();
        let country_cutoff = now_sec - 86_400;
        let new_countries: Vec<NewCountry> = self
            .store
            .new_countries_since(country_cutoff)
            .unwrap_or_default()
            .into_iter()
            .map(|(code, first_seen)| NewCountry {
                code: code.clone(),
                name: self.store.country_name(&code).unwrap_or(code),
                first_seen_unix: first_seen,
            })
            .collect();

        let mut base_hours = new_hour_list();
        let mut today_hours = new_hour_list();
        let mut base_days: HashSet<i64> = HashSet::new();
        for (bucket, in_b, out_b) in window_rows {
            let hr = local_hour(*bucket) as usize;
            if *bucket >= today_start {
                today_hours[hr].bytes_in += in_b;
                today_hours[hr].bytes_out += out_b;
            } else {
                base_hours[hr].bytes_in += in_b;
                base_hours[hr].bytes_out += out_b;
                base_days.insert(local_day_start(*bucket));
            }
        }
        anomaly_detector::detect(
            &today,
            &baselines,
            base_days.len() as i64,
            &new_countries,
            &base_hours,
            &today_hours,
        )
    }

    pub fn get_geo_ip_status(&self) -> GeoIpStatusResponse {
        let settings = self.settings_snapshot();
        GeoIpStatusResponse {
            available: self.geo.available(),
            source: self.geo_source_label(),
            database_type: self.geo.database_type(),
            build_date: self
                .geo
                .build_date()
                .map(|d| d.format("%Y-%m-%d").to_string())
                .unwrap_or_default(),
            last_update_unix: settings.geo_ip_last_update_unix,
            auto_update: settings.geo_ip_auto_update,
            ..Default::default()
        }
    }

    fn geo_source_label(&self) -> String {
        let ty = self.geo.database_type();
        if ty.to_lowercase().contains("dbip") {
            "DB-IP Lite".to_string()
        } else if ty.to_lowercase().contains("geolite") {
            "MaxMind GeoLite2".to_string()
        } else if self.geo.available() {
            if ty.is_empty() {
                "GeoIP".to_string()
            } else {
                ty
            }
        } else {
            String::new()
        }
    }

    pub fn update_geo_ip(&self) -> GeoIpStatusResponse {
        if self.geo_updating.swap(true, Ordering::Relaxed) {
            let mut busy = self.get_geo_ip_status();
            busy.success = false;
            busy.message = "An update is already in progress.".to_string();
            return busy;
        }
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.update_geo_ip_inner()
        }));
        self.geo_updating.store(false, Ordering::Relaxed);
        match result {
            Ok(status) => status,
            Err(_) => {
                let mut status = self.get_geo_ip_status();
                status.success = false;
                status.message = "update failed".to_string();
                status
            }
        }
    }

    fn update_geo_ip_inner(&self) -> GeoIpStatusResponse {
        let test_file = self.data_dir.join(".write-test");
        if let Err(ex) = std::fs::write(&test_file, "ok") {
            let _ = std::fs::remove_file(&test_file);
            let mut status = self.get_geo_ip_status();
            status.success = false;
            status.message = format!(
                "Cannot write to the data directory ({}): {ex}. Run the engine as administrator.",
                self.data_dir.display()
            );
            eprintln!("GeoIP update aborted: no write access to {}: {ex}", self.data_dir.display());
            return status;
        }
        let _ = std::fs::remove_file(&test_file);
        let result = self
            .geo_updater
            .update(utc_now(), self.geo.build_date());
        if result.success {
            let mut settings = self.settings_snapshot();
            settings.geo_ip_last_update_unix = utc_now().timestamp();
            let _ = self.store.save_settings(&settings);
            *self.settings.lock().unwrap() = settings;
        }
        let mut status = self.get_geo_ip_status();
        status.success = result.success;
        status.updated = result.updated;
        status.message = result.message;
        status
    }

    pub(crate) fn auto_update_geo_ip(&self) {
        std::thread::sleep(Duration::from_secs(15));
        if self.disposed.load(Ordering::Relaxed) {
            return;
        }
        let last = self.with_settings(|s| s.geo_ip_last_update_unix);
        let now = utc_now().timestamp();
        if last > 0 && now - last < 25 * 86_400 {
            return;
        }
        let _ = self.update_geo_ip();
    }

    pub(crate) fn run_usage_anomaly_checks(&self) {
        if !self.with_settings(|s| s.monitor_usage_anomalies) {
            return;
        }
        let now_sec = utc_now().timestamp();
        let today_start = local_day_start(now_sec);
        let from_bucket = (now_sec - 14 * 86_400) / 60 * 60;
        let rows = self
            .store
            .query_global(from_bucket, now_sec / 60 * 60)
            .unwrap_or_default();
        let anomalies = self.compute_anomalies(now_sec, today_start, &rows);
        {
            let current_stamp = self.anomaly_day_stamp.load(Ordering::Relaxed);
            if current_stamp != today_start {
                self.anomalies_alerted.lock().unwrap().clear();
                self.anomaly_day_stamp.store(today_start, Ordering::Relaxed);
            }
        }
        for an in anomalies {
            let key = an.dedupe_key();
            let fresh = self.anomalies_alerted.lock().unwrap().insert(key);
            if !fresh {
                continue;
            }
            self.persist(Alert {
                time: utc_now(),
                kind: AlertKind::UsageAnomaly,
                severity: an.severity,
                title: an.title.clone(),
                message: an.detail.clone(),
                app_id: if an.app_id.is_empty() {
                    None
                } else {
                    Some(an.app_id.clone())
                },
                app_name: if an.app_name.is_empty() {
                    None
                } else {
                    Some(an.app_name.clone())
                },
                ..Default::default()
            });
        }
    }

    pub fn get_hardware(
        &self,
        history_stream_id: Option<&str>,
        after_history_sequence: i64,
        include_details: bool,
        include_history_metadata: bool,
    ) -> openwire_core::models::HardwareSnapshot {
        self.hardware.get_snapshot(
            history_stream_id,
            after_history_sequence,
            include_details,
            include_history_metadata,
        )
    }

    /// Throttle the high-frequency samplers when the UI isn't viewing them.
    pub fn set_ui_active(&self, active: bool) {
        self.hardware.set_ui_active(active);
    }

    fn build_traffic_types(
        &self,
        hosts: &[openwire_core::models::HostUsage],
    ) -> Vec<TrafficTypeUsage> {
        if self.etw_active.load(Ordering::Relaxed) && self.etw.is_running() {
            let classes = self.etw.counters.snapshot_port_classes();
            if !classes.is_empty() {
                let total: i64 = classes.iter().map(|c| c.1 + c.2).sum();
                let mut result: Vec<TrafficTypeUsage> = classes
                    .into_iter()
                    .map(|(name, i, o)| TrafficTypeUsage {
                        type_name: name,
                        bytes_in: i,
                        bytes_out: o,
                        ..Default::default()
                    })
                    .collect();
                result.sort_by(|a, b| b.total().cmp(&a.total()));
                for t in result.iter_mut() {
                    t.fraction = if total > 0 {
                        t.total() as f64 / total as f64
                    } else {
                        0.0
                    };
                }
                return result;
            }
        }
        let total_in: i64 = hosts.iter().map(|h| h.bytes_in).sum();
        let total_out: i64 = hosts.iter().map(|h| h.bytes_out).sum();
        let grand = total_in + total_out;
        let snapshot = self.connections_snapshot.lock().unwrap().clone();
        let mut by_class: HashMap<String, i64> = HashMap::new();
        let mut order: Vec<String> = Vec::new();
        for conn in snapshot.iter().filter(|c| has_remote_peer(c)) {
            let class = traffic_classifier::classify(conn.remote_port).to_string();
            if !by_class.contains_key(&class) {
                order.push(class.clone());
            }
            *by_class.entry(class).or_default() += 1;
        }
        let conns = by_class.values().sum::<i64>().max(1);
        let mut fb: Vec<TrafficTypeUsage> = order
            .into_iter()
            .map(|class| {
                let count = by_class[&class];
                TrafficTypeUsage {
                    type_name: class,
                    bytes_in: (total_in as f64 * (count as f64 / conns as f64)) as i64,
                    bytes_out: (total_out as f64 * (count as f64 / conns as f64)) as i64,
                    ..Default::default()
                }
            })
            .collect();
        fb.sort_by(|a, b| b.total().cmp(&a.total()));
        if fb.is_empty() {
            fb.push(TrafficTypeUsage {
                type_name: "Other".to_string(),
                bytes_in: total_in,
                bytes_out: total_out,
                ..Default::default()
            });
        }
        for t in fb.iter_mut() {
            t.fraction = if grand > 0 {
                t.total() as f64 / grand as f64
            } else {
                0.0
            };
        }
        fb
    }

    pub fn get_connections(&self) -> Vec<ConnectionInfo> {
        self.connections_snapshot
            .lock()
            .unwrap()
            .iter()
            .filter(|c| has_remote_peer(c))
            .cloned()
            .collect()
    }
}

fn build_series(
    range: GraphRange,
    interval: i64,
    from_sec: i64,
    to_sec: i64,
    points: &[(i64, i64, i64)],
) -> TrafficSeries {
    let mut buckets: HashMap<i64, (i64, i64)> = HashMap::new();
    for (sec, i, o) in points {
        let b = sec / interval * interval;
        let entry = buckets.entry(b).or_default();
        entry.0 += i;
        entry.1 += o;
    }
    let start = from_sec / interval * interval;
    let end = to_sec / interval * interval;
    let mut samples = Vec::new();
    let mut peak: i64 = 0;
    let mut b = start;
    while b <= end {
        let (i, o) = buckets.get(&b).copied().unwrap_or((0, 0));
        peak = peak.max(i + o);
        samples.push(TrafficSample::new(
            DateTime::from_timestamp(b, 0)
                .map(|d| d.with_timezone(&FixedOffset::east_opt(0).unwrap()))
                .unwrap_or_else(|| DateTime::from_timestamp(0, 0).unwrap().with_timezone(&FixedOffset::east_opt(0).unwrap())),
            i,
            o,
        ));
        b += interval;
    }
    TrafficSeries {
        range,
        interval_seconds: interval,
        samples,
        peak_bytes: peak,
    }
}

fn new_hour_list() -> Vec<HourUsage> {
    (0..24)
        .map(|h| HourUsage {
            hour: h,
            ..Default::default()
        })
        .collect()
}

fn build_highlights(r: &InsightsReport) -> Vec<String> {
    let mut h = Vec::new();
    if r.total_bytes() == 0 {
        h.push("No recorded network activity in this period yet.".to_string());
        return h;
    }
    if r.busiest_hour >= 0 {
        h.push(format!("Your network is busiest around {:02}:00.", r.busiest_hour));
    }
    if !r.top_apps.is_empty() && r.top_apps[0].fraction > 0.0 {
        h.push(format!(
            "{} accounts for {:.0}% of traffic ({}).",
            r.top_apps[0].name,
            r.top_apps[0].fraction * 100.0,
            byte_formatter::bytes(r.top_apps[0].total())
        ));
    }
    if r.previous_total_bytes > 0 {
        let dir = if r.change_fraction >= 0.0 { "up" } else { "down" };
        h.push(format!(
            "Usage is {dir} {:.0}% versus the previous {} ({} vs {}).",
            r.change_fraction.abs() * 100.0,
            r.range.label().to_lowercase(),
            byte_formatter::bytes(r.total_bytes()),
            byte_formatter::bytes(r.previous_total_bytes)
        ));
    }
    if r.active_days > 0 {
        h.push(format!(
            "Averaging {} per active day over {} day(s).",
            byte_formatter::bytes(r.average_per_active_day),
            r.active_days
        ));
    }
    if r.total_bytes_in > 0 && r.total_bytes_out > 0 {
        h.push(format!(
            "Split: {} down · {} up.",
            byte_formatter::bytes(r.total_bytes_in),
            byte_formatter::bytes(r.total_bytes_out)
        ));
    }
    if !r.anomalies.is_empty() {
        let noun = if r.anomalies.len() == 1 { "y" } else { "ies" };
        h.push(format!(
            "{} usage anomal{} detected — see below.",
            r.anomalies.len(),
            noun
        ));
    }
    h
}

fn local_hour(bucket: i64) -> u32 {
    Local
        .timestamp_opt(bucket, 0)
        .single()
        .map(|d| d.hour())
        .unwrap_or(0)
}

fn local_date_string(unix: i64) -> String {
    Local
        .timestamp_opt(unix, 0)
        .single()
        .map(|d| d.format("%Y-%m-%d").to_string())
        .unwrap_or_default()
}

// is_local_address is used by slice A through the module; keep the import
// anchored for the queries file (unused here is fine to reference).
#[allow(dead_code)]
fn _local_check(ip: &str) -> bool {
    is_local_address(ip)
}
