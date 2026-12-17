use std::collections::{HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::{DateTime, FixedOffset, Local, TimeZone, Timelike, Utc};

use openwire_core::ipc::{
    AlertRaisedEvent, FirewallPromptEvent, IpcMessage, LiveTickEvent, StatusChangedEvent,
};
use openwire_core::models::{
    Alert, AlertKind, AppFirewallRule, AppInfo, AppProcess, AppSettings, AppTrafficDelta,
    AppUsage, ConnectionInfo, EngineStatus, FirewallMode, GeoInfo, TrafficSample,
};

use super::monitor_firewall::clone_profile;

use crate::firewall::{ComBackend, FirewallManager};
use crate::native::etw::KernelNetworkMonitor;
use crate::storage::history_store::{
    AppMinuteWrite as StoreAppWrite, HistoryStore, HostMinuteWrite as StoreHostWrite,
};

use super::alert_engine::AlertEngine;
use super::blocklist_service::BlocklistService;
use super::connection_enumerator::ConnectionEnumerator;
use super::dns_resolver::DnsResolver;
use super::geo_ip_resolver::GeoIpResolver;
use super::geo_ip_updater::GeoIpUpdater;
use super::hardware_monitor::HardwareMonitor;
use super::integrity_monitor::IntegrityMonitor;
use super::interface_traffic_monitor::InterfaceTrafficMonitor;
use super::local_address::is_local_address;
use super::network_identity;
use super::oui_database::OuiDatabase;
use super::process_resolver::ProcessResolver;
use super::reputation_service::ReputationService;
use super::device_scanner::DeviceScanner;

pub const ENGINE_VERSION: &str = "0.1.2";
const RING_CAPACITY_SECONDS: usize = 3 * 60 * 60;
const SPARK_HISTORY_SECONDS: usize = 60;
const APP_RING_SECONDS: i64 = 330;
const STATUS_DB_REFRESH_MS: u64 = 30_000;

pub(crate) type Listener = Arc<dyn Fn(IpcMessage) + Send + Sync>;

#[derive(Default)]
pub(crate) struct RingState {
    pub ring: VecDeque<TrafficSample>,
    pub app_ring: HashMap<String, VecDeque<(i64, i64, i64)>>,
    pub app_ring_floor_sec: i64,
}

pub(crate) struct CoreState {
    pub prev_global: (i64, i64),
    pub have_baseline: bool,
    pub baseline_from_etw: bool,
    pub tick: i64,
    pub prev_per_pid: HashMap<i64, (i64, i64)>,
    pub prev_endpoints: HashMap<String, (i64, i64)>,
    pub pending_global_in: i64,
    pub pending_global_out: i64,
    pub queued_global_in: i64,
    pub queued_global_out: i64,
    pub pending_app: HashMap<String, (i64, i64)>,
    pub pending_host: HashMap<String, (i64, i64)>,
    pub minute_write_queue: VecDeque<PendingMinuteWrite>,
    pub next_minute_write_attempt: Instant,
    pub minute_write_failures: i64,
    pub current_bucket: i64,
}

#[derive(Clone)]
pub(crate) struct PendingMinuteWrite {
    pub batch_id: String,
    pub bucket: i64,
    pub day: i64,
    pub global_in: i64,
    pub global_out: i64,
    pub apps: Vec<StoreAppWrite>,
    pub hosts: Vec<StoreHostWrite>,
    pub seen_at_unix: i64,
}

pub(crate) struct StatusDbCache {
    pub total_in: i64,
    pub total_out: i64,
    pub unread_alerts: i64,
    pub next_refresh: Instant,
    pub dirty: bool,
}

impl Default for CoreState {
    fn default() -> Self {
        Self {
            prev_global: (0, 0),
            have_baseline: false,
            baseline_from_etw: false,
            tick: 0,
            prev_per_pid: HashMap::new(),
            prev_endpoints: HashMap::new(),
            pending_global_in: 0,
            pending_global_out: 0,
            queued_global_in: 0,
            queued_global_out: 0,
            pending_app: HashMap::new(),
            pending_host: HashMap::new(),
            minute_write_queue: VecDeque::new(),
            next_minute_write_attempt: Instant::now(),
            minute_write_failures: 0,
            current_bucket: 0,
        }
    }
}

impl Default for StatusDbCache {
    fn default() -> Self {
        Self {
            total_in: 0,
            total_out: 0,
            unread_alerts: 0,
            next_refresh: Instant::now(),
            dirty: true,
        }
    }
}

#[derive(Default)]
pub(crate) struct QuotaState {
    pub period_start: i64,
    pub warned: bool,
    pub exceeded: bool,
}

/// The OpenWire monitoring engine: capture, enrichment, firewall control,
/// alerting, device scanning and persistence, driven by a 1 Hz tick.
/// Port of `MonitorEngine.cs`, split across `monitor_engine.rs` (core tick),
/// `monitor_queries.rs`, `monitor_firewall.rs` and `monitor_misc.rs`.
pub struct MonitorEngine {
    pub(crate) processes: Arc<ProcessResolver>,
    pub(crate) connections: ConnectionEnumerator,
    pub(crate) etw: KernelNetworkMonitor,
    pub(crate) iface: InterfaceTrafficMonitor,
    pub(crate) hardware: HardwareMonitor,
    pub(crate) geo: Arc<GeoIpResolver>,
    pub(crate) dns: DnsResolver,
    pub(crate) scanner: DeviceScanner,
    pub(crate) firewall: FirewallManager<ComBackend>,
    pub(crate) alerts: Mutex<AlertEngine>,
    pub(crate) reputation: ReputationService,
    pub(crate) integrity: Mutex<IntegrityMonitor>,
    pub(crate) store: Arc<HistoryStore>,
    pub(crate) blocklist: Arc<BlocklistService>,
    pub(crate) geo_updater: GeoIpUpdater,

    pub(crate) ring: Mutex<RingState>,
    pub(crate) settings: Mutex<AppSettings>,
    pub(crate) app_store: Mutex<HashMap<String, AppUsage>>,
    pub(crate) app_file_mtime: Mutex<HashMap<String, i64>>,
    pub(crate) firewall_cache: Mutex<HashMap<String, AppFirewallRule>>,
    pub(crate) pending_apps: Mutex<HashMap<String, AppInfo>>,
    pub(crate) core: Mutex<CoreState>,
    pub(crate) connections_snapshot: Mutex<Vec<ConnectionInfo>>,
    pub(crate) status: Mutex<EngineStatus>,
    pub(crate) status_db: Mutex<StatusDbCache>,
    pub(crate) network: Mutex<network_identity::NetworkInfo>,
    pub(crate) monitoring_since: Mutex<DateTime<FixedOffset>>,
    pub(crate) last_device_scan: Mutex<DateTime<FixedOffset>>,
    pub(crate) etw_active: AtomicBool,
    pub(crate) tick_started: AtomicBool,
    pub(crate) scanning: AtomicBool,
    pub(crate) anomalies_alerted: Mutex<HashSet<String>>,
    pub(crate) anomaly_day_stamp: AtomicI64,
    pub(crate) suspicious_alerted: Mutex<HashSet<String>>,
    pub(crate) suspicious_day_stamp: AtomicI64,
    pub(crate) blocked_addresses: Mutex<Vec<String>>,
    pub(crate) quota_state: Mutex<HashMap<String, QuotaState>>,
    pub(crate) quota_exceeded: Mutex<HashSet<String>>,
    pub(crate) quota_blocked: Mutex<HashMap<String, String>>,
    pub(crate) quota_cleanup_pending: AtomicBool,
    pub(crate) blocklist_cleanup_pending: AtomicBool,
    pub(crate) panic_until: AtomicI64,
    pub(crate) lockdown_active: AtomicBool,
    pub(crate) geo_updating: AtomicBool,
    pub(crate) background_tasks: Mutex<Vec<std::thread::JoinHandle<()>>>,
    pub(crate) listeners: Mutex<Vec<Listener>>,
    pub(crate) disposed: AtomicBool,
    pub(crate) tick_thread: Mutex<Option<std::thread::JoinHandle<()>>>,
    pub(crate) can_enforce_firewall: AtomicBool,
    pub(crate) data_dir: PathBuf,
}

impl MonitorEngine {
    pub fn new(data_dir: PathBuf) -> Result<Self, String> {
        let store = Arc::new(
            HistoryStore::open(&data_dir.join("openwire.db")).map_err(|e| e.to_string())?,
        );
        let blocklist = Arc::new(BlocklistService::new(store.clone()));
        let exe_dir = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.to_path_buf()))
            .unwrap_or_else(|| data_dir.clone());
        let geo = Arc::new(GeoIpResolver::new(&[
            Some(data_dir.join("geoip-country.mmdb").as_path()),
            Some(data_dir.join("GeoLite2-Country.mmdb").as_path()),
            Some(exe_dir.join("Assets").join("dbip-country-lite.mmdb").as_path()),
        ]));
        let geo_updater = GeoIpUpdater::new(data_dir.clone(), geo.clone());
        let processes = Arc::new(ProcessResolver::new());
        let connections = ConnectionEnumerator::new(processes.clone());
        let scanner = DeviceScanner::new(Arc::new(OuiDatabase::new(Some(
            data_dir.join("manuf.txt").as_path(),
        ))));
        let now = utc_now();
        Ok(Self {
            processes,
            connections,
            etw: KernelNetworkMonitor::new(),
            iface: InterfaceTrafficMonitor::new(),
            hardware: HardwareMonitor::new(),
            geo,
            dns: DnsResolver::new(),
            scanner,
            firewall: FirewallManager::new(ComBackend::new()),
            alerts: Mutex::new(AlertEngine::new()),
            reputation: ReputationService::new(),
            integrity: Mutex::new(IntegrityMonitor::new()),
            store,
            blocklist,
            geo_updater,
            ring: Mutex::new(RingState::default()),
            settings: Mutex::new(AppSettings::default()),
            app_store: Mutex::new(HashMap::new()),
            app_file_mtime: Mutex::new(HashMap::new()),
            firewall_cache: Mutex::new(HashMap::new()),
            pending_apps: Mutex::new(HashMap::new()),
            core: Mutex::new(CoreState {
                next_minute_write_attempt: Instant::now(),
                ..Default::default()
            }),
            connections_snapshot: Mutex::new(Vec::new()),
            status: Mutex::new(EngineStatus::default()),
            status_db: Mutex::new(StatusDbCache {
                dirty: true,
                ..Default::default()
            }),
            network: Mutex::new(network_identity::NetworkInfo::none()),
            monitoring_since: Mutex::new(now),
            last_device_scan: Mutex::new(DateTime::from_timestamp(0, 0).unwrap().with_timezone(&FixedOffset::east_opt(0).unwrap())),
            etw_active: AtomicBool::new(false),
            tick_started: AtomicBool::new(false),
            scanning: AtomicBool::new(false),
            anomalies_alerted: Mutex::new(HashSet::new()),
            anomaly_day_stamp: AtomicI64::new(-1),
            suspicious_alerted: Mutex::new(HashSet::new()),
            suspicious_day_stamp: AtomicI64::new(-1),
            blocked_addresses: Mutex::new(Vec::new()),
            quota_state: Mutex::new(HashMap::new()),
            quota_exceeded: Mutex::new(HashSet::new()),
            quota_blocked: Mutex::new(HashMap::new()),
            quota_cleanup_pending: AtomicBool::new(false),
            blocklist_cleanup_pending: AtomicBool::new(false),
            panic_until: AtomicI64::new(0),
            lockdown_active: AtomicBool::new(false),
            geo_updating: AtomicBool::new(false),
            background_tasks: Mutex::new(Vec::new()),
            listeners: Mutex::new(Vec::new()),
            disposed: AtomicBool::new(false),
            tick_thread: Mutex::new(None),
            can_enforce_firewall: AtomicBool::new(false),
            data_dir,
        })
    }

    pub fn subscribe(&self, listener: Listener) {
        self.listeners.lock().unwrap().push(listener);
    }

    pub(crate) fn emit(&self, message: IpcMessage) {
        for listener in self.listeners.lock().unwrap().iter() {
            listener(message.clone());
        }
    }

    pub fn engine_version(&self) -> &'static str {
        ENGINE_VERSION
    }

    pub fn can_enforce_firewall(&self) -> bool {
        self.can_enforce_firewall.load(Ordering::Relaxed)
    }

    pub fn geo_ip_available(&self) -> bool {
        self.geo.available()
    }

    pub(crate) fn settings_snapshot(&self) -> AppSettings {
        self.settings.lock().unwrap().clone()
    }

    pub(crate) fn with_settings<R>(&self, f: impl FnOnce(&AppSettings) -> R) -> R {
        let guard = self.settings.lock().unwrap();
        f(&guard)
    }
}

pub(crate) fn utc_now() -> DateTime<FixedOffset> {
    Utc::now().with_timezone(&FixedOffset::east_opt(0).unwrap())
}

pub(crate) fn minute_bucket(t: DateTime<FixedOffset>) -> i64 {
    t.timestamp() / 60 * 60
}

pub(crate) fn local_day_start(unix_seconds: i64) -> i64 {
    let local = Local
        .timestamp_opt(unix_seconds, 0)
        .single()
        .unwrap_or_else(|| Utc.timestamp_opt(unix_seconds, 0).unwrap().with_timezone(&Local));
    let naive_date = local.date_naive();
    let midnight = naive_date
        .and_hms_opt(0, 0, 0)
        .map(|dt| Local.from_local_datetime(&dt).single())
        .flatten();
    match midnight {
        Some(dt) => dt.timestamp(),
        None => unix_seconds - (local.hour() as i64 * 3600 + local.minute() as i64 * 60 + local.second() as i64),
    }
}

impl MonitorEngine {
    pub fn start(&self) {
        {
            let mut settings = self.settings.lock().unwrap();
            *settings = self.store.load_settings();
        }
        if openwire_core::util::legacy_auto_start_task::remove_if_present() {
            let mut settings = self.settings.lock().unwrap();
            settings.launch_on_startup = true;
            let _ = self.store.save_settings(&settings);
        }
        let settings = self.settings_snapshot();
        self.dns.set_enabled(settings.resolve_host_names);
        self.reputation.set_api_key(Some(&settings.virus_total_api_key));
        self.ensure_profiles();
        *self.network.lock().unwrap() = network_identity::current();
        let now = utc_now();
        *self.monitoring_since.lock().unwrap() = now;
        self.core.lock().unwrap().current_bucket = minute_bucket(now);
        if settings.data_plan.enabled {
            let used = self.store.data_plan_used(self.cycle_start_bucket());
            self.settings.lock().unwrap().data_plan.used_bytes = used.unwrap_or(0);
        }

        self.alerts
            .lock()
            .unwrap()
            .seed_known_apps(&self.store.get_known_app_ids().unwrap_or_default());
        self.alerts
            .lock()
            .unwrap()
            .seed_known_devices(&self.store.get_known_device_ids().unwrap_or_default());
        self.alerts
            .lock()
            .unwrap()
            .seed_dns(&self.scanner.get_local_info().dns_servers);
        self.integrity.lock().unwrap().seed();
        self.ensure_blocklist_presets();
        self.blocklist.configure(self.settings_snapshot().blocklists);
        self.load_blocked_addresses();
        self.load_quota_blocked();
        self.load_quota_state();

        let mut can_enforce = self.firewall.can_enforce();
        if can_enforce {
            let startup_profile = {
                let guard = self.settings.lock().unwrap();
                self.active_profile_obj_locked(&guard)
                    .map(|p| clone_profile(&p, &p.name))
            };
            match self.firewall.set_block_all(false) {
                Ok(()) => {
                    if let Err(ex) = self.enforce_firewall_mode(settings.firewall_mode, startup_profile.as_ref()) {
                        can_enforce = false;
                        eprintln!("[Firewall] startup reconciliation failed: {ex}");
                    }
                }
                Err(ex) => {
                    can_enforce = false;
                    eprintln!("[Firewall] startup reconciliation failed: {ex}");
                }
            }
            if can_enforce {
                {
                    let enforce = self.with_settings(|s| s.blocklist_enforce);
                    let mut blocked_cleanup = false;
                    let result = if enforce {
                        let addresses = self.blocked_addresses.lock().unwrap().clone();
                        self.firewall.set_blocklist_addresses(&addresses)
                    } else {
                        blocked_cleanup = true;
                        self.firewall.set_blocklist_addresses(&[])
                    };
                    if blocked_cleanup && result.is_ok() {
                        self.blocked_addresses.lock().unwrap().clear();
                        self.save_blocked_addresses();
                    }
                    if let Err(ex) = result {
                        eprintln!("[Firewall] blocklist reconciliation failed: {ex}");
                    }
                }
                self.restore_panic_lockdown();
                self.reconcile_quota_blocks_on_startup();
            }
        }
        self.can_enforce_firewall.store(can_enforce, Ordering::Relaxed);
        self.blocklist_cleanup_pending.store(false, Ordering::Relaxed);

        let etw_active = self.etw.try_start();
        self.etw_active.store(etw_active, Ordering::Relaxed);
        self.hardware.start();
        self.refresh_firewall_cache();
        self.prune_history();
        eprintln!(
            "[Engine] started. ETW={etw_active}, firewall={}, geoip={}",
            self.can_enforce_firewall(),
            self.geo.available()
        );

        // Tick thread (1 Hz).
        if !self.tick_started.swap(true, Ordering::Relaxed) {
            let monitor_ptr = self as *const MonitorEngine as usize;
            let handle = std::thread::Builder::new()
                .name("OpenWire-Tick".to_string())
                .spawn(move || {
                    let monitor = unsafe { &*(monitor_ptr as *const MonitorEngine) };
                    monitor.tick_loop();
                });
            if let Ok(handle) = handle {
                *self.tick_thread.lock().unwrap() = Some(handle);
            }
        }
        // Background: initial device scan after 4 s; GeoIP auto-update if enabled.
        self.track_background({
            let monitor_ptr = self as *const MonitorEngine as usize;
            std::thread::spawn(move || {
                let monitor = unsafe { &*(monitor_ptr as *const MonitorEngine) };
                std::thread::sleep(Duration::from_secs(4));
                if !monitor.disposed.load(Ordering::Relaxed) {
                    monitor.rescan_devices();
                }
            })
        });
        if self.settings_snapshot().geo_ip_auto_update {
            self.track_background({
                let monitor_ptr = self as *const MonitorEngine as usize;
                std::thread::spawn(move || {
                    let monitor = unsafe { &*(monitor_ptr as *const MonitorEngine) };
                    monitor.auto_update_geo_ip();
                })
            });
        }
    }

    fn tick_loop(&self) {
        loop {
            std::thread::sleep(Duration::from_secs(1));
            if self.disposed.load(Ordering::Relaxed) {
                return;
            }
            if let Err(ex) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.tick())) {
                eprintln!("[Engine] tick error: {ex:?}");
            }
        }
    }

    pub(crate) fn track_background(&self, handle: std::thread::JoinHandle<()>) {
        self.background_tasks.lock().unwrap().push(handle);
    }

    pub(crate) fn tick(&self) {
        let now = utc_now();
        let tick = {
            let mut core = self.core.lock().unwrap();
            core.tick += 1;
            let bucket = minute_bucket(now);
            if bucket != core.current_bucket {
                let seal_bucket = core.current_bucket;
                core.current_bucket = bucket;
                drop(core);
                self.seal_minute(seal_bucket);
                self.core.lock().unwrap().tick
            } else {
                core.tick
            }
        };

        // 1) global throughput delta (same-source baseline only)
        let source_etw = self.etw_active.load(Ordering::Relaxed) && self.etw.is_running();
        let cur = if source_etw {
            let (i, o) = self.etw.counters.read_global();
            (i, o)
        } else {
            self.iface.read_global()
        };
        let (d_in, d_out) = {
            let mut core = self.core.lock().unwrap();
            let delta = if core.have_baseline && source_etw == core.baseline_from_etw {
                (
                    (cur.0 - core.prev_global.0).max(0),
                    (cur.1 - core.prev_global.1).max(0),
                )
            } else {
                (0, 0)
            };
            core.prev_global = cur;
            core.have_baseline = true;
            core.baseline_from_etw = source_etw;
            core.pending_global_in += delta.0;
            core.pending_global_out += delta.1;
            delta
        };

        let sample = TrafficSample::new(now, d_in, d_out);
        {
            let mut ring = self.ring.lock().unwrap();
            ring.ring.push_back(sample.clone());
            while ring.ring.len() > RING_CAPACITY_SECONDS {
                ring.ring.pop_front();
            }
        }

        // 2) per-process attribution (ETW only)
        let mut app_deltas: Vec<AppTrafficDelta> = Vec::new();
        if self.etw_active.load(Ordering::Relaxed) && self.etw.is_running() {
            app_deltas = self.attribute_per_app(now);
            self.attribute_per_host();
        }
        self.record_app_ring(now.timestamp(), &app_deltas);

        // 3) live connection table every 3 s
        if tick % 3 == 0 {
            self.refresh_connections();
        }

        // 4) minute rollup flush
        self.flush_queued_minutes(false);

        // 5) periodic security checks
        if tick % 30 == 0 {
            self.run_periodic_checks();
        }
        if tick % 600 == 0 {
            self.run_usage_anomaly_checks();
        }
        if tick % 3600 == 0 {
            self.prune_history();
            self.blocklist.refresh(None, false);
        }
        if tick % 60 == 0 {
            self.prune_process_caches();
        }

        // 5d) auto-lift a timed lock-down at its deadline
        let panic_until = self.panic_until.load(Ordering::Relaxed);
        if panic_until > 0 {
            self.expire_panic_if_due(now.timestamp());
        }

        // 6) scheduled device rescan
        if self.with_settings(|s| s.auto_scan_devices) {
            let last = *self.last_device_scan.lock().unwrap();
            if now.signed_duration_since(last).num_minutes() >= 30 {
                let monitor_ptr = self as *const MonitorEngine as usize;
                self.track_background(std::thread::spawn(move || {
                    let monitor = unsafe { &*(monitor_ptr as *const MonitorEngine) };
                    monitor.rescan_devices();
                }));
            }
        }

        // 7) rebuild status + broadcast tick
        let status = self.build_status(now, d_out, d_in);
        {
            let active_app_count = status.active_app_count;
            let connection_count = self.connections_snapshot.lock().unwrap().len() as i64;
            self.emit(IpcMessage::LiveTickEvent(LiveTickEvent {
                sample,
                download_bytes_per_sec: d_in as f64,
                upload_bytes_per_sec: d_out as f64,
                active_connection_count: connection_count,
                active_app_count,
                apps: if app_deltas.is_empty() {
                    None
                } else {
                    Some(app_deltas)
                },
                ..Default::default()
            }));
        }
        if tick % 5 == 0 {
            self.emit(IpcMessage::StatusChangedEvent(StatusChangedEvent {
                status,
                ..Default::default()
            }));
        }
    }

    fn attribute_per_app(&self, now: DateTime<FixedOffset>) -> Vec<AppTrafficDelta> {
        let snap = self.etw.counters.snapshot_per_pid();
        // Resolve apps and compute deltas without holding the app-store lock.
        struct Resolved {
            pid: i64,
            app: AppInfo,
            di: i64,
            dono: i64,
            cum_in: i64,
            cum_out: i64,
        }
        let mut resolved: Vec<Resolved> = Vec::new();
        {
            let mut core = self.core.lock().unwrap();
            let prev_snapshot = core.prev_per_pid.clone();
            core.prev_per_pid = snap.clone();
            drop(core);
            for (pid, (in_bytes, out_bytes)) in &snap {
                let app = self.processes.resolve(*pid);
                if app.id == "system" {
                    continue;
                }
                if in_bytes + out_bytes == 0 {
                    continue;
                }
                let prev = prev_snapshot.get(pid).copied().unwrap_or((0, 0));
                let di = (in_bytes - prev.0).max(0);
                let dono = (out_bytes - prev.1).max(0);
                resolved.push(Resolved {
                    pid: *pid,
                    app,
                    di,
                    dono,
                    cum_in: *in_bytes,
                    cum_out: *out_bytes,
                });
            }
        }

        let mut child_map: HashMap<String, Vec<AppProcess>> = HashMap::new();
        let mut newly_created: Vec<AppInfo> = Vec::new();
        let mut app_store = self.app_store.lock().unwrap();
        for usage in app_store.values_mut() {
            usage.down_rate = 0.0;
            usage.up_rate = 0.0;
        }
        {
            let existing_ids: HashSet<String> =
                app_store.keys().cloned().collect();
            for r in &resolved {
                let key = r.app.id.to_lowercase();
                if r.di == 0 && r.dono == 0 && !existing_ids.contains(&key) {
                    continue;
                }
                if !app_store.contains_key(&key) {
                    app_store.insert(
                        key.clone(),
                        AppUsage {
                            app: r.app.clone(),
                            first_seen: now,
                            ..Default::default()
                        },
                    );
                    newly_created.push(r.app.clone());
                }
            }
        }
        for app in &newly_created {
            self.create_app_side_effects(app);
        }
        // Apply deltas.
        {
            let mut pending_adds: Vec<(String, i64, i64)> = Vec::new();
            for r in &resolved {
                let key = r.app.id.to_lowercase();
                let Some(usage) = app_store.get_mut(&key) else {
                    continue;
                };
                if r.di > 0 || r.dono > 0 {
                    usage.bytes_in += r.di;
                    usage.bytes_out += r.dono;
                    usage.last_seen = now;
                    usage.is_active = true;
                    usage.down_rate += r.di as f64;
                    usage.up_rate += r.dono as f64;
                    pending_adds.push((r.app.id.clone(), r.di, r.dono));
                }
                child_map.entry(key).or_default().push(AppProcess {
                    pid: r.pid,
                    bytes_in: r.cum_in,
                    bytes_out: r.cum_out,
                    down_rate: r.di as f64,
                    up_rate: r.dono as f64,
                });
            }
            drop(app_store);
            // Accumulate pending minute bytes (core lock, no app-store lock held).
            if !pending_adds.is_empty() {
                let mut core = self.core.lock().unwrap();
                for (app_id, di, dono) in pending_adds {
                    accumulate(&mut core.pending_app, &app_id.to_lowercase(), di, dono);
                }
            }
            let mut app_store = self.app_store.lock().unwrap();
            for (key, mut list) in child_map {
                list.sort_by(|a, b| (b.bytes_in + b.bytes_out).cmp(&(a.bytes_in + a.bytes_out)));
                if let Some(usage) = app_store.get_mut(&key) {
                    usage.processes = list;
                }
            }
            let decay_cutoff = now - chrono::Duration::seconds(3);
            let mut moved: Vec<AppTrafficDelta> = Vec::new();
            for usage in app_store.values_mut() {
                if usage.last_seen < decay_cutoff {
                    usage.is_active = false;
                }
                let rate = ((usage.down_rate + usage.up_rate) as i64).clamp(0, i32::MAX as i64) as i64;
                let keep = usage.rate_history.len().min(SPARK_HISTORY_SECONDS - 1);
                let mut next: Vec<i64> = usage.rate_history[usage.rate_history.len() - keep..].to_vec();
                next.push(rate);
                usage.rate_history = next;
                let di = usage.down_rate as i64;
                let dono = usage.up_rate as i64;
                if di > 0 || dono > 0 {
                    moved.push(AppTrafficDelta {
                        app_id: usage.app.id.clone(),
                        bytes_in: di,
                        bytes_out: dono,
                    });
                }
            }
            return moved;
        }
    }

    fn record_app_ring(&self, now_sec: i64, deltas: &[AppTrafficDelta]) {
        let mut ring = self.ring.lock().unwrap();
        for d in deltas {
            ring.app_ring
                .entry(d.app_id.to_lowercase())
                .or_default()
                .push_back((now_sec, d.bytes_in, d.bytes_out));
        }
        let cutoff = now_sec - APP_RING_SECONDS;
        ring.app_ring_floor_sec = cutoff;
        let mut expired: Vec<String> = Vec::new();
        for (app_id, queue) in ring.app_ring.iter_mut() {
            while queue.front().is_some_and(|(sec, _, _)| *sec < cutoff) {
                queue.pop_front();
            }
            if queue.is_empty() {
                expired.push(app_id.clone());
            }
        }
        for app_id in expired {
            ring.app_ring.remove(&app_id);
        }
    }

    fn attribute_per_host(&self) {
        let endpoints = self.etw.counters.snapshot_endpoints();
        let mut core = self.core.lock().unwrap();
        let mut next: HashMap<String, (i64, i64)> = HashMap::with_capacity(endpoints.len());
        for (pid, remote, in_b, out_b) in &endpoints {
            let key = format!("{pid}|{remote}");
            next.insert(key.clone(), (*in_b, *out_b));
            let prev = core.prev_endpoints.get(&key).copied().unwrap_or((0, 0));
            let di = (in_b - prev.0).max(0);
            let dono = (out_b - prev.1).max(0);
            if di == 0 && dono == 0 {
                continue;
            }
            if is_local_address(remote) {
                continue;
            }
            accumulate(&mut core.pending_host, remote, di, dono);
        }
        core.prev_endpoints = next;
    }

    pub(crate) fn seal_minute(&self, bucket: i64) {
        let (global_in, global_out, pending_apps, pending_hosts) = {
            let mut core = self.core.lock().unwrap();
            if core.pending_global_in <= 0
                && core.pending_global_out <= 0
                && core.pending_app.is_empty()
                && core.pending_host.is_empty()
            {
                return;
            }
            let g_in = core.pending_global_in;
            let g_out = core.pending_global_out;
            let apps = std::mem::take(&mut core.pending_app);
            let hosts = std::mem::take(&mut core.pending_host);
            core.pending_global_in = 0;
            core.pending_global_out = 0;
            (g_in, g_out, apps, hosts)
        };
        let day = local_day_start(bucket);
        let now_unix = utc_now().timestamp();
        let apps: Vec<StoreAppWrite> = pending_apps
            .into_iter()
            .map(|(app_id, (i, o))| StoreAppWrite {
                app_id,
                bytes_in: i,
                bytes_out: o,
            })
            .collect();
        let resolve_geo = self.with_settings(|s| s.resolve_geo_ip);
        let mut hosts: Vec<StoreHostWrite> = Vec::with_capacity(pending_hosts.len());
        for (ip, (i, o)) in pending_hosts {
            let geo = if resolve_geo {
                self.geo.resolve(&ip)
            } else {
                GeoInfo::unknown()
            };
            let host = self.dns.resolve(&ip);
            hosts.push(StoreHostWrite {
                host_key: ip.clone(),
                remote_address: ip,
                host_name: host,
                country_code: geo.country_code,
                country_name: geo.country_name,
                bytes_in: i,
                bytes_out: o,
            });
        }
        let mut core = self.core.lock().unwrap();
        core.minute_write_queue.push_back(PendingMinuteWrite {
            batch_id: random_guid_n(),
            bucket,
            day,
            global_in,
            global_out,
            apps,
            hosts,
            seen_at_unix: now_unix,
        });
        core.queued_global_in += global_in;
        core.queued_global_out += global_out;
    }

    pub(crate) fn flush_queued_minutes(&self, drain_all: bool) {
        let mut remaining: usize = if drain_all { usize::MAX } else { 4 };
        loop {
            let batch = {
                let core = self.core.lock().unwrap();
                if core.minute_write_queue.is_empty() {
                    return;
                }
                if !drain_all && Instant::now() < core.next_minute_write_attempt {
                    return;
                }
                core.minute_write_queue.front().cloned()
            };
            let Some(batch) = batch else { return };
            if remaining == 0 {
                return;
            }
            remaining -= 1;
            match self.store.write_minute_batch(
                &batch.batch_id,
                batch.bucket,
                batch.day,
                batch.global_in,
                batch.global_out,
                &batch.apps,
                &batch.hosts,
                batch.seen_at_unix,
            ) {
                Ok(result) => {
                    {
                        let mut core = self.core.lock().unwrap();
                        if core
                            .minute_write_queue
                            .front()
                            .is_some_and(|f| f.batch_id == batch.batch_id)
                        {
                            core.minute_write_queue.pop_front();
                        }
                        core.queued_global_in -= batch.global_in;
                        core.queued_global_out -= batch.global_out;
                        core.minute_write_failures = 0;
                        core.next_minute_write_attempt = Instant::now();
                    }
                    self.mark_status_db_dirty();
                    if result.elapsed > Duration::from_millis(250) {
                        eprintln!(
                            "[Storage] minute batch: {} statements, {} apps, {} hosts in {} ms.",
                            result.statement_executions,
                            result.app_rows,
                            result.host_rows,
                            result.elapsed.as_millis()
                        );
                    }
                }
                Err(ex) => {
                    let mut core = self.core.lock().unwrap();
                    core.minute_write_failures += 1;
                    let shift = (core.minute_write_failures - 1).min(5);
                    let delay_seconds = (1i64 << shift).min(30);
                    core.next_minute_write_attempt =
                        Instant::now() + Duration::from_secs(delay_seconds as u64);
                    eprintln!(
                        "[Storage] minute batch failed; {} queued, retrying in {delay_seconds}s: {ex}",
                        core.minute_write_queue.len()
                    );
                    return;
                }
            }
        }
    }

    fn refresh_connections(&self) {
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.refresh_connections_inner();
        }));
        if let Err(ex) = result {
            eprintln!("[Engine] connection refresh: {ex:?}");
        }
    }

    fn refresh_connections_inner(&self) {
        let mut list = self.connections.snapshot();
        let resolve_geo = self.with_settings(|s| s.resolve_geo_ip);
        let resolve_hosts = self.with_settings(|s| s.resolve_host_names);
        for conn in list.iter_mut() {
            if super::alert_engine::has_remote_peer(conn) {
                if resolve_geo {
                    conn.geo = self.geo.resolve(&conn.remote_address);
                }
                if resolve_hosts {
                    conn.remote_host = self.dns.resolve(&conn.remote_address);
                }
            }
        }
        *self.connections_snapshot.lock().unwrap() = list.clone();

        let now = utc_now();
        // Group peers by app.
        let mut groups: HashMap<String, Vec<ConnectionInfo>> = HashMap::new();
        let mut order: Vec<String> = Vec::new();
        for conn in list.iter().filter(|c| super::alert_engine::has_remote_peer(c)) {
            let key = conn.app_id.to_lowercase();
            if !groups.contains_key(&key) {
                order.push(key.clone());
            }
            groups.entry(key).or_default().push(conn.clone());
        }
        let mut active_counts: HashMap<String, i64> = HashMap::new();
        let mut newly_created: Vec<AppInfo> = Vec::new();
        {
            let mut app_store = self.app_store.lock().unwrap();
            for key in &order {
                let group = &groups[key];
                if group[0].app_id.is_empty() || group[0].app_id == "system" {
                    continue;
                }
                active_counts.insert(key.clone(), group.len() as i64);
                if !app_store.contains_key(key) {
                    let app = self.processes.resolve(group[0].process_id);
                    if app.id == "system" || app.id == "unknown" {
                        continue;
                    }
                    app_store.insert(
                        key.clone(),
                        AppUsage {
                            app: app.clone(),
                            first_seen: now,
                            last_seen: now,
                            ..Default::default()
                        },
                    );
                    newly_created.push(app);
                }
                let usage = app_store.get_mut(key).unwrap();
                // Top host by connection count (first wins ties).
                let mut host_counts: HashMap<String, i64> = HashMap::new();
                for conn in group {
                    *host_counts.entry(conn.remote_display().to_string()).or_default() += 1;
                }
                let mut best_host: Option<(&String, i64)> = None;
                for (host, count) in &host_counts {
                    if best_host.is_none_or(|(_, c)| *count > c) {
                        best_host = Some((host, *count));
                    }
                }
                if let Some((top_host, _)) = best_host {
                    usage.primary_host = top_host.clone();
                    usage.primary_host_country = group
                        .iter()
                        .find(|c| c.remote_display() == top_host.as_str())
                        .map(|c| c.geo.country_code.clone())
                        .unwrap_or_default();
                }
                usage.host_count = host_counts.len() as i64;
                if usage.processes.is_empty() {
                    let mut pids: Vec<i64> = Vec::new();
                    for conn in group {
                        if !pids.contains(&conn.process_id) {
                            pids.push(conn.process_id);
                        }
                    }
                    usage.processes = pids
                        .into_iter()
                        .map(|pid| AppProcess {
                            pid,
                            ..Default::default()
                        })
                        .collect();
                }
            }
            for usage in app_store.values_mut() {
                usage.active_connections = active_counts
                    .get(&usage.app.id.to_lowercase())
                    .copied()
                    .unwrap_or(0);
            }
        }
        for app in &newly_created {
            self.create_app_side_effects(app);
        }

        if self.with_settings(|s| s.monitor_rdp) {
            let rdp_alerts = self.alerts.lock().unwrap().check_rdp(&list);
            for alert in rdp_alerts {
                self.persist(alert);
            }
        }
        if self.with_settings(|s| s.monitor_suspicious_hosts || s.blocklist_enforce) {
            self.check_suspicious_hosts(&list);
        }
    }

    fn prune_process_caches(&self) {
        let alive: HashSet<i64> = crate::native::process_info::enumerate_processes()
            .into_iter()
            .map(|p| p.pid)
            .collect();
        self.processes.prune_dead_pids(&alive);
        self.etw.counters.prune_pids(&alive);
    }

    /// Baseline compare + upsert + mtime seed + new-app raise for a freshly
    /// created app-store entry (the C# GetOrAdd factory body).
    pub(crate) fn create_app_side_effects(&self, app: &AppInfo) {
        if let Ok(Some((publisher, version, signed))) = self.store.get_app_meta(&app.id) {
            if self.with_settings(|s| s.is_alert_enabled(AlertKind::AppInfoChanged)) {
                let changed = self
                    .alerts
                    .lock()
                    .unwrap()
                    .check_app_info(app, &publisher, &version, signed);
                if let Some(alert) = changed {
                    self.persist(alert);
                }
            }
        }
        let _ = self.store.upsert_app_meta(app);
        if !app.executable_path.is_empty() {
            if let Ok(metadata) = std::fs::metadata(&app.executable_path) {
                if let Ok(modified) = metadata.modified() {
                    let ticks = modified
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_nanos() as i64 / 100 + 116_444_736_000_000_000)
                        .unwrap_or(0);
                    self.app_file_mtime
                        .lock()
                        .unwrap()
                        .insert(app.executable_path.to_lowercase(), ticks);
                }
            }
        }
        self.raise_new_app(app);
    }

    #[allow(dead_code)]
    pub(crate) fn get_or_create_app(
        &self,
        app: &AppInfo,
        now: DateTime<FixedOffset>,
    ) -> AppUsage {
        let key = app.id.to_lowercase();
        let existed = {
            let store = self.app_store.lock().unwrap();
            store.contains_key(&key)
        };
        if existed {
            return self.app_store.lock().unwrap().get(&key).unwrap().clone();
        }
        let usage = AppUsage {
            app: app.clone(),
            first_seen: now,
            ..Default::default()
        };
        {
            let mut store = self.app_store.lock().unwrap();
            store.entry(key).or_insert_with(|| usage.clone());
        }
        self.create_app_side_effects(app);
        self.app_store
            .lock()
            .unwrap()
            .get(&app.id.to_lowercase())
            .cloned()
            .unwrap_or(usage)
    }

    fn raise_new_app(&self, app: &AppInfo) {
        if !self.with_settings(|s| s.is_alert_enabled(AlertKind::NewApp)) {
            return;
        }
        let alert = self.alerts.lock().unwrap().check_new_app(app);
        let Some(alert) = alert else { return };
        self.persist(alert);
        let ask = self.with_settings(|s| s.firewall_mode == FirewallMode::AskToConnect);
        if ask && self.can_enforce_firewall() && !app.executable_path.is_empty() {
            match self.firewall.set_app_blocked(
                &app.executable_path,
                &app.id,
                &app.name,
                true,
                true,
            ) {
                Ok(()) => {
                    self.pending_apps
                        .lock()
                        .unwrap()
                        .insert(app.id.clone(), app.clone());
                    self.refresh_firewall_cache();
                    let snapshot = self.connections_snapshot.lock().unwrap().clone();
                    let mut triggers: Vec<&ConnectionInfo> = snapshot
                        .iter()
                        .filter(|c| {
                            c.app_id.eq_ignore_ascii_case(&app.id)
                                && super::alert_engine::has_remote_peer(c)
                        })
                        .collect();
                    triggers.sort_by(|a, b| {
                        a.remote_address
                            .to_lowercase()
                            .cmp(&b.remote_address.to_lowercase())
                            .then(a.remote_port.cmp(&b.remote_port))
                    });
                    let (addr, port) = triggers
                        .first()
                        .map(|c| (c.remote_address.clone(), c.remote_port))
                        .unwrap_or_default();
                    self.emit(IpcMessage::FirewallPromptEvent(FirewallPromptEvent {
                        app: app.clone(),
                        remote_address: addr,
                        remote_port: port,
                        ..Default::default()
                    }));
                }
                Err(ex) => eprintln!("[Engine] ask-to-connect block failed: {ex}"),
            }
        }
    }

    pub(crate) fn persist(&self, alert: Alert) {
        let mut alert = alert;
        let _ = self.store.insert_alert(&mut alert);
        self.mark_status_db_dirty();
        self.emit(IpcMessage::AlertRaisedEvent(AlertRaisedEvent {
            alert,
            ..Default::default()
        }));
    }

    pub(crate) fn refresh_firewall_cache(&self) {
        let rules = self.firewall.get_app_rules();
        let mut next: HashMap<String, AppFirewallRule> = HashMap::new();
        for rule in rules {
            next.insert(rule.app_id.to_lowercase(), rule);
        }
        *self.firewall_cache.lock().unwrap() = next;
    }

    pub(crate) fn mark_status_db_dirty(&self) {
        self.status_db.lock().unwrap().dirty = true;
    }

    fn refresh_status_db_cache(&self) {
        let now = Instant::now();
        {
            let mut cache = self.status_db.lock().unwrap();
            let dirty = std::mem::take(&mut cache.dirty);
            if !dirty && now < cache.next_refresh {
                return;
            }
            cache.next_refresh = now + Duration::from_millis(STATUS_DB_REFRESH_MS);
        }
        match (self.store.total_traffic(), self.store.unread_alert_count()) {
            (Ok((total_in, total_out)), Ok(unread)) => {
                let mut cache = self.status_db.lock().unwrap();
                cache.total_in = total_in;
                cache.total_out = total_out;
                cache.unread_alerts = unread;
            }
            (result, _) => {
                if let Err(ex) = result {
                    eprintln!("[Storage] status refresh failed: {ex}");
                }
            }
        }
    }

    pub(crate) fn build_status(
        &self,
        now: DateTime<FixedOffset>,
        up_bps: i64,
        down_bps: i64,
    ) -> EngineStatus {
        self.refresh_status_db_cache();
        let _ = now;
        let active = self
            .app_store
            .lock()
            .unwrap()
            .values()
            .filter(|u| u.is_active)
            .count() as i64;
        let plan = self.with_settings(|s| s.data_plan.clone());
        let (cached_in, cached_out, unread) = {
            let cache = self.status_db.lock().unwrap();
            (cache.total_in, cache.total_out, cache.unread_alerts)
        };
        let (queued_in, queued_out, pending_in, pending_out) = {
            let core = self.core.lock().unwrap();
            (
                core.queued_global_in,
                core.queued_global_out,
                core.pending_global_in,
                core.pending_global_out,
            )
        };
        let (wan, lan) =
            if self.etw_active.load(Ordering::Relaxed) && self.etw.is_running() {
                self.etw.counters.read_wan_lan()
            } else {
                (
                    cached_in + cached_out + queued_in + queued_out + pending_in + pending_out,
                    0,
                )
            };
        let prev_online = self.status.lock().unwrap().online_device_count;
        let status = EngineStatus {
            machine_name: machine_name(),
            engine_version: ENGINE_VERSION.to_string(),
            firewall_mode: self.with_settings(|s| s.firewall_mode),
            download_bytes_per_sec: down_bps as f64,
            upload_bytes_per_sec: up_bps as f64,
            total_bytes_in: cached_in + queued_in + pending_in,
            total_bytes_out: cached_out + queued_out + pending_out,
            total_wan_bytes: wan,
            total_lan_bytes: lan,
            active_app_count: active,
            active_connection_count: self
                .connections_snapshot
                .lock()
                .unwrap()
                .iter()
                .filter(|c| super::alert_engine::has_remote_peer(c))
                .count() as i64,
            online_device_count: prev_online,
            unread_alert_count: unread,
            monitoring_since: *self.monitoring_since.lock().unwrap(),
            data_plan: plan,
            can_enforce_firewall: self.can_enforce_firewall(),
            lockdown_active: self.lockdown_active.load(Ordering::Relaxed),
        };
        *self.status.lock().unwrap() = status.clone();
        status
    }
}

pub(crate) fn accumulate(map: &mut HashMap<String, (i64, i64)>, key: &str, i: i64, o: i64) {
    let entry = map.entry(key.to_string()).or_default();
    entry.0 += i;
    entry.1 += o;
}

pub(crate) fn random_guid_n() -> String {
    use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let counter = COUNTER.fetch_add(1, AtomicOrdering::Relaxed);
    let mut x = nanos ^ counter.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ ((std::process::id() as u64) << 17);
    let mut out = String::with_capacity(32);
    for _ in 0..4 {
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        let v = x.wrapping_mul(0x2545_F491_4F6C_DD1D);
        out.push_str(&format!("{v:08x}"));
    }
    out
}

pub(crate) fn machine_name() -> String {
    std::env::var("COMPUTERNAME").unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use openwire_core::models::{GraphRange, UsageGroupBy};

    #[test]
    fn engine_start_tick_and_queries() {
        let dir = std::env::temp_dir().join(format!("ow-engine-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let engine = MonitorEngine::new(dir.clone()).expect("engine construct");
        engine.start();
        // Let a couple of ticks run on the tick thread.
        std::thread::sleep(Duration::from_millis(1300));

        let status = engine.get_status();
        assert_eq!(status.engine_version, ENGINE_VERSION);
        let graph = engine.get_graph(GraphRange::FiveMinutes, None);
        assert!(!graph.samples.is_empty(), "5m graph should have samples");
        let usage = engine.get_usage(GraphRange::Day, UsageGroupBy::Apps);
        let _ = usage.apps.len();
        let insights = engine.get_insights(GraphRange::Day, 0, 0);
        assert_eq!(insights.hour_of_day.len(), 24);
        let geo = engine.get_geo_ip_status();
        let _ = geo.available;
        let conns = engine.get_connections();
        let _ = conns.len();
        let (_fw_status, _rules, profiles) = engine.get_firewall();
        assert!(!profiles.is_empty());
        assert!(profiles.iter().any(|p| p.is_active));

        engine.dispose();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
