use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex};
use std::time::Duration;

use chrono::{DateTime, FixedOffset, Utc};

use openwire_core::models::{
    HardwareResourceRow, HardwareSample, HardwareSnapshot,
};

use crate::native::pdh::{Counter, WildcardCounter};

use super::hardware_inventory;
use super::process_resource_monitor::ProcessResourceMonitor;

pub const SAMPLE_INTERVAL_MS: u64 = 250;
pub const IDLE_INTERVAL_MS: u64 = 1500;
const MAX_HISTORY: usize = 5 * 60 * 1000 / 250 + 20;
const HISTORY_WINDOW: Duration = Duration::from_secs(5 * 60 + 10);
const GPU_REFRESH_TICKS: u64 = 5000 / SAMPLE_INTERVAL_MS;

#[derive(Default)]
struct State {
    cpu_v: f64,
    disk_r: f64,
    disk_w: f64,
    gpu_v: f64,
    mem_used: i64,
    mem_total: i64,
    mem_pct: f64,
    gpu_mem_v: i64,
    gpu_by_luid: HashMap<String, f64>,
    disk_pct: HashMap<String, f64>,
    history: VecDeque<HardwareSample>,
    history_stream_id: String,
    history_sequence: i64,
    last_history_time: Option<DateTime<FixedOffset>>,
}

struct ThreadControl {
    period_ms: Mutex<u64>,
    condvar: Condvar,
}

/// Samples CPU/memory/disk/GPU utilisation adaptively (4 Hz while viewed,
/// 1.5 s while idle) with a short rolling history. Port of `HardwareMonitor.cs`.
/// Per-instance GPU/disk counters use PDH wildcard queries (values are
/// equivalent to the C# per-instance counter dictionaries).
pub struct HardwareMonitor {
    state: Mutex<State>,
    cpu: Option<Counter>,
    disk_read: Option<Counter>,
    disk_write: Option<Counter>,
    gpu_engine: Option<WildcardCounter>,
    gpu_memory: Option<WildcardCounter>,
    disk_busy: Option<WildcardCounter>,
    gpu_adapters: Mutex<Vec<hardware_inventory::GpuAdapter>>,
    gpu_tick: Mutex<u64>,
    sampling: AtomicBool,
    disposed: AtomicBool,
    control: Arc<ThreadControl>,
    thread: Mutex<Option<std::thread::JoinHandle<()>>>,
    procs: ProcessResourceMonitor,
}

type Arc<T> = std::sync::Arc<T>;

impl HardwareMonitor {
    pub fn new() -> Self {
        let cpu = Counter::new("Processor", "% Processor Time", Some("_Total"));
        if let Some(c) = &cpu {
            let _ = c.next_value();
        }
        let disk_read = Counter::new("PhysicalDisk", "Disk Read Bytes/sec", Some("_Total"));
        if let Some(c) = &disk_read {
            let _ = c.next_value();
        }
        let disk_write = Counter::new("PhysicalDisk", "Disk Write Bytes/sec", Some("_Total"));
        if let Some(c) = &disk_write {
            let _ = c.next_value();
        }
        let gpu_engine = WildcardCounter::new("GPU Engine", "Utilization Percentage");
        if let Some(c) = &gpu_engine {
            let _ = c.values();
        }
        let gpu_memory = WildcardCounter::new("GPU Adapter Memory", "Dedicated Usage");
        if let Some(c) = &gpu_memory {
            let _ = c.values();
        }
        let disk_busy = WildcardCounter::new("PhysicalDisk", "% Disk Time");
        if let Some(c) = &disk_busy {
            let _ = c.values();
        }
        Self {
            state: Mutex::new(State {
                history_stream_id: random_hex32(),
                ..Default::default()
            }),
            cpu,
            disk_read,
            disk_write,
            gpu_engine,
            gpu_memory,
            disk_busy,
            gpu_adapters: Mutex::new(hardware_inventory::enumerate_gpus()),
            gpu_tick: Mutex::new(0),
            sampling: AtomicBool::new(false),
            disposed: AtomicBool::new(false),
            control: Arc::new(ThreadControl {
                period_ms: Mutex::new(IDLE_INTERVAL_MS),
                condvar: Condvar::new(),
            }),
            thread: Mutex::new(None),
            procs: ProcessResourceMonitor::new(),
        }
    }

    pub fn process_monitor(&self) -> &ProcessResourceMonitor {
        &self.procs
    }

    pub fn start(&self) {
        {
            let slot = self.thread.lock().unwrap();
            if slot.is_some() {
                return;
            }
        }
        self.procs.start();
        self.procs.set_ui_active(false);
        let control = self.control.clone();
        let monitor_ptr = self as *const Self as usize;
        let handle = std::thread::Builder::new()
            .name("OpenWire-Hardware".to_string())
            .spawn(move || {
                let monitor = unsafe { &*(monitor_ptr as *const HardwareMonitor) };
                monitor_loop(monitor, &control);
            });
        if let Ok(handle) = handle {
            *self.thread.lock().unwrap() = Some(handle);
        }
    }

    /// Throttle samplers when the UI isn't actively viewing them.
    pub fn set_ui_active(&self, active: bool) {
        let period = if active { SAMPLE_INTERVAL_MS } else { IDLE_INTERVAL_MS };
        *self.control.period_ms.lock().unwrap() = period;
        self.control.condvar.notify_all();
        self.procs.set_ui_active(active);
    }

    pub fn sample_now(&self) {
        if self.sampling.swap(true, Ordering::Relaxed) {
            return;
        }
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.sample_inner();
        }));
        let _ = result;
        self.sampling.store(false, Ordering::Relaxed);
    }

    fn sample_inner(&self) {
        {
            let mut tick = self.gpu_tick.lock().unwrap();
            *tick += 1;
            if *tick >= GPU_REFRESH_TICKS {
                *tick = 0;
                *self.gpu_adapters.lock().unwrap() = hardware_inventory::enumerate_gpus();
            }
        }

        let cpu = self.cpu.as_ref().map(|c| c.next_value()).unwrap_or(0.0);
        let disk_r = self.disk_read.as_ref().map(|c| c.next_value()).unwrap_or(0.0);
        let disk_w = self.disk_write.as_ref().map(|c| c.next_value()).unwrap_or(0.0);

        let mut per_luid: HashMap<String, f64> = HashMap::new();
        let gpu = self.sample_gpu_utilization(&mut per_luid);

        let mut disk_pct: HashMap<String, f64> = HashMap::new();
        if let Some(counter) = &self.disk_busy {
            for (path, value) in counter.values() {
                let Some(instance) = instance_from_path(&path) else {
                    continue;
                };
                if instance.eq_ignore_ascii_case("_Total") {
                    continue;
                }
                disk_pct.insert(instance, value.clamp(0.0, 100.0));
            }
        }

        let gpu_mem = self
            .gpu_memory
            .as_ref()
            .map(|c| {
                c.values()
                    .into_iter()
                    .map(|(_, v)| v as i64)
                    .max()
                    .unwrap_or(0)
            })
            .unwrap_or(0)
            .max(0);

        let (used, total) = get_memory();
        let mem_pct = if total > 0 { used as f64 * 100.0 / total as f64 } else { 0.0 };

        let mut state = self.state.lock().unwrap();
        state.cpu_v = cpu;
        state.disk_r = disk_r;
        state.disk_w = disk_w;
        state.gpu_v = gpu;
        state.gpu_mem_v = gpu_mem;
        state.mem_used = used;
        state.mem_total = total;
        state.mem_pct = mem_pct;
        state.gpu_by_luid = per_luid;
        state.disk_pct = disk_pct;

        let sample_time = normalize_sample_time(&mut state, utc_now());
        state.history_sequence += 1;
        let sample = HardwareSample {
            sequence: state.history_sequence,
            time: sample_time,
            cpu_percent: cpu,
            memory_percent: mem_pct,
            disk_bytes_per_sec: disk_r + disk_w,
            gpu_percent: gpu,
        };
        state.history.push_back(sample);
        while state.history.len() > MAX_HISTORY
            || state
                .history
                .front()
                .is_some_and(|front| state.history.back().is_some_and(|back| back.time.signed_duration_since(front.time).to_std().map(|d| d > HISTORY_WINDOW).unwrap_or(false)))
        {
            state.history.pop_front();
        }
    }

    fn sample_gpu_utilization(&self, per_luid: &mut HashMap<String, f64>) -> f64 {
        let Some(counter) = &self.gpu_engine else {
            return 0.0;
        };
        let mut groups: HashMap<String, f64> = HashMap::new();
        let mut group_luid: HashMap<String, String> = HashMap::new();
        for (path, value) in counter.values() {
            if value <= 0.0 {
                continue;
            }
            let key = gpu_group_key(&path).to_lowercase();
            *groups.entry(key.clone()).or_default() += value;
            group_luid.insert(key, gpu_luid_key(&path));
        }
        let mut busiest = 0.0f64;
        per_luid.clear();
        for (key, value) in &groups {
            let clamped = value.clamp(0.0, 100.0);
            busiest = busiest.max(clamped);
            let luid = &group_luid[key];
            if luid.is_empty() {
                continue;
            }
            per_luid
                .entry(luid.to_lowercase())
                .and_modify(|cur| {
                    if clamped > *cur {
                        *cur = clamped;
                    }
                })
                .or_insert(clamped);
        }
        busiest
    }

    pub fn get_snapshot(
        &self,
        history_stream_id: Option<&str>,
        after_history_sequence: i64,
        include_details: bool,
        include_history_metadata: bool,
    ) -> HardwareSnapshot {
        let state = self.state.lock().unwrap();
        let oldest = state
            .history
            .front()
            .map(|s| s.sequence)
            .unwrap_or(state.history_sequence + 1);
        let can_delta = include_history_metadata
            && history_stream_id == Some(state.history_stream_id.as_str())
            && after_history_sequence >= oldest - 1
            && after_history_sequence <= state.history_sequence;
        let history: Vec<HardwareSample> = if !include_history_metadata {
            state
                .history
                .iter()
                .map(|s| HardwareSample {
                    sequence: 0,
                    ..s.clone()
                })
                .collect()
        } else if can_delta {
            state
                .history
                .iter()
                .filter(|s| s.sequence > after_history_sequence)
                .cloned()
                .collect()
        } else {
            state.history.iter().cloned().collect()
        };
        let resources = if include_details {
            self.build_resources(&state)
        } else {
            Vec::new()
        };
        HardwareSnapshot {
            cpu_percent: state.cpu_v,
            memory_percent: state.mem_pct,
            memory_used_bytes: state.mem_used,
            memory_total_bytes: state.mem_total,
            disk_read_bytes_per_sec: state.disk_r,
            disk_write_bytes_per_sec: state.disk_w,
            gpu_percent: state.gpu_v,
            gpu_memory_used_bytes: state.gpu_mem_v,
            history_stream_id: if include_history_metadata {
                Some(state.history_stream_id.clone())
            } else {
                None
            },
            latest_history_sequence: if include_history_metadata {
                state.history_sequence
            } else {
                0
            },
            history_reset: include_history_metadata && !can_delta,
            history,
            processes: if include_details {
                self.procs.snapshot()
            } else {
                Vec::new()
            },
            resources,
        }
    }

    fn build_resources(&self, state: &State) -> Vec<HardwareResourceRow> {
        let mut rows = vec![
            HardwareResourceRow {
                kind: "cpu".to_string(),
                name: hardware_inventory::cpu_name(),
                detail: String::new(),
                percent: Some(state.cpu_v),
            },
            HardwareResourceRow {
                kind: "memory".to_string(),
                name: String::new(),
                detail: String::new(),
                percent: Some(state.mem_pct),
            },
        ];
        let adapters = self.gpu_adapters.lock().unwrap();
        if !adapters.is_empty() {
            for (i, adapter) in adapters.iter().enumerate() {
                let pct = state
                    .gpu_by_luid
                    .get(&adapter.luid_key.to_lowercase())
                    .copied();
                rows.push(HardwareResourceRow {
                    kind: "gpu".to_string(),
                    name: adapter.name.clone(),
                    detail: i.to_string(),
                    percent: pct,
                });
            }
        } else if state.gpu_v > 0.0 {
            rows.push(HardwareResourceRow {
                kind: "gpu".to_string(),
                name: "GPU".to_string(),
                detail: String::new(),
                percent: Some(state.gpu_v),
            });
        }
        drop(adapters);
        let mut disk_instances: Vec<&String> = state.disk_pct.keys().collect();
        disk_instances.sort_by(|a, b| a.to_lowercase().cmp(&b.to_lowercase()));
        for instance in disk_instances {
            let (num, drives) = match instance.find(' ') {
                Some(sp) if sp > 0 => (
                    instance[..sp].to_string(),
                    instance[sp + 1..].trim().to_string(),
                ),
                _ => (instance.clone(), String::new()),
            };
            rows.push(HardwareResourceRow {
                kind: "disk".to_string(),
                name: drives,
                detail: num,
                percent: Some(state.disk_pct[instance]),
            });
        }
        rows
    }

    pub fn dispose(&self) {
        self.disposed.store(true, Ordering::Relaxed);
        self.control.condvar.notify_all();
        if let Some(handle) = self.thread.lock().unwrap().take() {
            let _ = handle.join();
        }
        self.procs.dispose();
    }
}

impl Drop for HardwareMonitor {
    fn drop(&mut self) {
        self.dispose();
    }
}

fn monitor_loop(monitor: &HardwareMonitor, control: &ThreadControl) {
    // First sample after the idle interval (C# Timer dueTime).
    let mut first = true;
    loop {
        if monitor.disposed.load(Ordering::Relaxed) {
            return;
        }
        let period = if first {
            first = false;
            IDLE_INTERVAL_MS
        } else {
            *control.period_ms.lock().unwrap()
        };
        let lock = control.period_ms.lock().unwrap();
        let (lock, timeout) = control
            .condvar
            .wait_timeout(lock, Duration::from_millis(period))
            .unwrap();
        drop(lock);
        if monitor.disposed.load(Ordering::Relaxed) {
            return;
        }
        if !timeout.timed_out() {
            continue; // period changed: re-wait the full new period
        }
        monitor.sample_now();
    }
}

fn utc_now() -> DateTime<FixedOffset> {
    Utc::now().with_timezone(&FixedOffset::east_opt(0).unwrap())
}

fn normalize_sample_time(
    state: &mut State,
    sample_time: DateTime<FixedOffset>,
) -> DateTime<FixedOffset> {
    let one_second = chrono::Duration::seconds(1);
    let mut sample_time = sample_time;
    match state.last_history_time {
        Some(last) if sample_time < last - one_second => {
            state.history.clear();
            state.history_sequence = 0;
            state.history_stream_id = random_hex32();
        }
        Some(last) if sample_time <= last => {
            sample_time = last + chrono::Duration::nanoseconds(100);
        }
        _ => {}
    }
    state.last_history_time = Some(sample_time);
    sample_time
}

fn random_hex32() -> String {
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

/// "pid_1234_luid_0x..._phys_0_engtype_3D" group key from a full PDH path:
/// the C# operates on the instance name, so strip "\Object(...)\Counter" first.
fn gpu_group_key(instance_path: &str) -> String {
    let instance = instance_from_path(instance_path).unwrap_or_else(|| instance_path.to_string());
    match instance.to_lowercase().find("luid_") {
        Some(i) => instance[i..].to_string(),
        None => instance,
    }
}

/// Adapter LUID key ("0x{high}_0x{low}") from a GPU Engine instance path.
fn gpu_luid_key(instance_path: &str) -> String {
    let lower = instance_path.to_lowercase();
    let Some(i) = lower.find("luid_") else {
        return String::new();
    };
    let start = i + 5;
    let rest = &instance_path[start..];
    match rest.to_lowercase().find("_phys") {
        Some(end) if end > 0 => rest[..end].to_string(),
        _ => rest.to_string(),
    }
}

/// Instance name from a PDH path: "\Object(Instance)\Counter".
fn instance_from_path(path: &str) -> Option<String> {
    let open = path.find('(')?;
    let close = path.rfind(')')?;
    if close <= open {
        return None;
    }
    Some(path[open + 1..close].to_string())
}

#[link(name = "kernel32")]
extern "system" {
    fn GlobalMemoryStatusEx(buffer: *mut u8) -> i32;
}

fn get_memory() -> (i64, i64) {
    // MEMORYSTATUSEX (64 bytes): dwLength@0, dwMemoryLoad@4, total@8, avail@16.
    let mut buffer = vec![0u8; 64];
    buffer[0..4].copy_from_slice(&64u32.to_le_bytes());
    let ok = unsafe { GlobalMemoryStatusEx(buffer.as_mut_ptr()) };
    if ok == 0 {
        return (0, 0);
    }
    let total = u64::from_le_bytes(buffer[8..16].try_into().unwrap());
    let avail = u64::from_le_bytes(buffer[16..24].try_into().unwrap());
    (total.saturating_sub(avail) as i64, total as i64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sample_and_snapshot_delta() {
        let monitor = HardwareMonitor::new();
        monitor.set_ui_active(true);
        monitor.sample_now();
        std::thread::sleep(Duration::from_millis(150));
        monitor.sample_now();

        let snap = monitor.get_snapshot(None, 0, true, true);
        assert!(snap.history_reset);
        assert!(snap.history_stream_id.is_some());
        assert_eq!(snap.latest_history_sequence, snap.history.len() as i64);
        assert!(snap.memory_total_bytes > 0, "{snap:?}");
        assert!(snap.resources.iter().any(|r| r.kind == "cpu"));
        assert!(snap.resources.iter().any(|r| r.kind == "memory"));
        assert!(!snap.resources.iter().find(|r| r.kind == "cpu").unwrap().name.is_empty());

        // Delta fetch with the stream id returns only newer points.
        let stream = snap.history_stream_id.clone().unwrap();
        let seq = snap.latest_history_sequence;
        std::thread::sleep(Duration::from_millis(20));
        monitor.sample_now();
        let delta = monitor.get_snapshot(Some(&stream), seq, false, true);
        assert!(!delta.history_reset);
        assert_eq!(delta.history.len(), 1);
        assert_eq!(delta.history[0].sequence, seq + 1);
        assert!(delta.processes.is_empty() && delta.resources.is_empty());

        // Wrong stream -> full reset snapshot with the whole retained history.
        let reset = monitor.get_snapshot(Some("bogus"), seq, true, true);
        assert!(reset.history_reset);
        assert!(reset.history.len() > delta.history.len());
    }

    #[test]
    fn gpu_key_parsing() {
        let path = r"\GPU Engine(pid_1234_luid_0x00000000_0x0000ABCD_phys_0_engtype_3D)\Utilization Percentage";
        assert_eq!(gpu_group_key(path), "luid_0x00000000_0x0000ABCD_phys_0_engtype_3D");
        assert_eq!(gpu_luid_key(path), "0x00000000_0x0000ABCD");
        assert_eq!(instance_from_path(path).as_deref(), Some("pid_1234_luid_0x00000000_0x0000ABCD_phys_0_engtype_3D"));
        assert_eq!(instance_from_path(r"\PhysicalDisk(0 C:)\% Disk Time").as_deref(), Some("0 C:"));
    }
}

