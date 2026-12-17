use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use openwire_core::models::ProcessResourceRow;

use crate::native::{pdh, process, process_info};

const SAMPLE_MS: u64 = 2000;
const TOP_N: usize = 40;

#[derive(Clone)]
struct Prev {
    cpu_ticks: u64,
    io_bytes: u64,
    stamp: Instant,
    start_stamp: u64,
}

struct Inner {
    prev: HashMap<i64, Prev>,
    latest: Vec<ProcessResourceRow>,
}

struct ThreadControl {
    period_ms: Mutex<Option<u64>>,
    condvar: Condvar,
}

impl ThreadControl {
    fn wait(&self, current_period: Option<u64>) -> bool {
        // Returns false when disposed/stopped externally via period None park
        // is handled by looping in the caller; here just sleep for the period.
        let lock = self.period_ms.lock().unwrap();
        match current_period {
            Some(ms) => {
                drop(self.condvar.wait_timeout(lock, Duration::from_millis(ms)));
                true
            }
            None => {
                drop(self.condvar.wait(lock));
                true
            }
        }
    }
    fn set_period(&self, period: Option<u64>) {
        *self.period_ms.lock().unwrap() = period;
        self.condvar.notify_all();
    }
    fn period(&self) -> Option<u64> {
        *self.period_ms.lock().unwrap()
    }
}

/// Samples per-process CPU/memory/disk/GPU on a slow timer and keeps the
/// latest top-N rows. Port of `ProcessResourceMonitor.cs`.
pub struct ProcessResourceMonitor {
    cores: f64,
    inner: Mutex<Inner>,
    sampling: AtomicBool,
    prime_next: AtomicBool,
    disposed: AtomicBool,
    control: Arc<ThreadControl>,
    thread: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl Default for ProcessResourceMonitor {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessResourceMonitor {
    pub fn new() -> Self {
        Self {
            cores: std::thread::available_parallelism()
                .map(|n| n.get() as f64)
                .unwrap_or(1.0),
            inner: Mutex::new(Inner {
                prev: HashMap::new(),
                latest: Vec::new(),
            }),
            sampling: AtomicBool::new(false),
            prime_next: AtomicBool::new(false),
            disposed: AtomicBool::new(false),
            control: Arc::new(ThreadControl {
                period_ms: Mutex::new(None),
                condvar: Condvar::new(),
            }),
            thread: Mutex::new(None),
        }
    }

    pub fn start(&self) {
        {
            let slot = self.thread.lock().unwrap();
            if slot.is_some() {
                return;
            }
        }
        self.control.set_period(Some(SAMPLE_MS));
        let control = self.control.clone();
        // The thread needs a strong reference that outlives the wait; it is
        // joined in dispose()/Drop before the monitor can be dropped.
        let monitor_ptr = self as *const Self as usize;
        let handle = std::thread::Builder::new()
            .name("OpenWire-ProcRes".to_string())
            .spawn(move || {
                let monitor = unsafe { &*(monitor_ptr as *const ProcessResourceMonitor) };
                // First sample after 1 s (C# dueTime), then every period.
                let _ = control.period();
                monitor_sample_loop(monitor, &control);
            });
        if let Ok(handle) = handle {
            *self.thread.lock().unwrap() = Some(handle);
        }
    }

    /// Pause entirely when the UI isn't viewing the process table.
    pub fn set_ui_active(&self, active: bool) {
        if active {
            self.prime_next.store(true, Ordering::Relaxed);
        }
        if self.disposed.load(Ordering::Relaxed) {
            return;
        }
        self.control
            .set_period(if active { Some(SAMPLE_MS) } else { None });
    }

    pub fn snapshot(&self) -> Vec<ProcessResourceRow> {
        self.inner.lock().unwrap().latest.clone()
    }

    /// Run one sample synchronously (also used by tests; the timer thread
    /// calls the same code path).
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
        let now = Instant::now();
        let gpu_by_pid = sample_gpu_by_pid();
        let processes = process_info::enumerate_processes();
        let mut rows: Vec<ProcessResourceRow> = Vec::with_capacity(256);
        let mut seen: HashSet<i64> = HashSet::new();

        let mut inner = self.inner.lock().unwrap();
        for entry in &processes {
            let pid = entry.pid;
            if pid <= 0 {
                continue;
            }
            seen.insert(pid);
            let Some(times) = process_info::read_process_times(pid) else {
                continue;
            };
            let (mut cpu_pct, mut disk_rate) = (0.0f64, 0.0f64);
            if let Some(prev) = inner.prev.get(&pid) {
                if prev.start_stamp != 0 && prev.start_stamp == times.start_stamp {
                    let elapsed = now.duration_since(prev.stamp).as_secs_f64();
                    if (0.05..30.0).contains(&elapsed) {
                        let cpu_sec = (times.cpu_ticks as f64 - prev.cpu_ticks as f64) / 10_000_000.0;
                        cpu_pct = (cpu_sec / (elapsed * self.cores) * 100.0).clamp(0.0, 100.0);
                        if times.io_bytes >= prev.io_bytes {
                            disk_rate = (times.io_bytes - prev.io_bytes) as f64 / elapsed;
                        }
                    }
                }
            }
            inner.prev.insert(
                pid,
                Prev {
                    cpu_ticks: times.cpu_ticks,
                    io_bytes: times.io_bytes,
                    stamp: now,
                    start_stamp: times.start_stamp,
                },
            );
            let gpu = gpu_by_pid.get(&pid).copied().unwrap_or(0.0);
            rows.push(ProcessResourceRow {
                pid,
                name: file_name_without_extension(&entry.exe_file_name),
                executable_path: process::get_process_image_path(pid).unwrap_or_default(),
                cpu_percent: cpu_pct,
                gpu_percent: gpu,
                memory_bytes: times.working_set_bytes,
                disk_bytes_per_sec: disk_rate,
            });
        }
        inner.prev.retain(|pid, _| seen.contains(pid));

        rows.sort_by(|a, b| {
            b.cpu_percent
                .partial_cmp(&a.cpu_percent)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then(b.memory_bytes.cmp(&a.memory_bytes))
        });
        rows.truncate(TOP_N);

        if self.prime_next.swap(false, Ordering::Relaxed) {
            return; // keep previous table for this interval
        }
        inner.latest = rows;
    }

    pub fn dispose(&self) {
        self.disposed.store(true, Ordering::Relaxed);
        self.control.condvar.notify_all();
        if let Some(handle) = self.thread.lock().unwrap().take() {
            let _ = handle.join();
        }
    }
}

impl Drop for ProcessResourceMonitor {
    fn drop(&mut self) {
        self.dispose();
    }
}

fn monitor_sample_loop(monitor: &ProcessResourceMonitor, control: &ThreadControl) {
    // Initial 1 s delay (C# Timer dueTime), interruptible by dispose via
    // period notifications is not essential; keep simple sleep segments.
    let mut first = true;
    loop {
        if monitor.disposed.load(Ordering::Relaxed) {
            return;
        }
        let period = if first {
            first = false;
            Some(1000)
        } else {
            control.period()
        };
        let _ = control.wait(period);
        if monitor.disposed.load(Ordering::Relaxed) {
            return;
        }
        if control.period().is_none() {
            continue;
        }
        monitor.sample_now();
    }
}

fn file_name_without_extension(file_name: &str) -> String {
    match file_name.rfind('.') {
        Some(0) | None => file_name.to_string(),
        Some(idx) => file_name[..idx].to_string(),
    }
}

/// "pid_1234_luid_0x..._engtype_3D" -> pid (mirrors `ParsePid`).
pub fn parse_pid(instance: &str) -> i64 {
    let lower = instance.to_lowercase();
    let Some(start) = lower.find("pid_") else {
        return -1;
    };
    let rest = &lower[start + 4..];
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse::<i64>().unwrap_or(-1)
}

/// Per-PID GPU utilisation: max over engine types per PID, primed twice
/// like the C# single-shot counters.
fn sample_gpu_by_pid() -> HashMap<i64, f64> {
    let mut result: HashMap<i64, f64> = HashMap::new();
    let Some(counter) = pdh::WildcardCounter::new("GPU Engine", "Utilization Percentage") else {
        return result;
    };
    let _ = counter.values();
    for (path, value) in counter.values() {
        let pid = parse_pid(&path);
        if pid < 0 {
            continue;
        }
        let clamped = value.clamp(0.0, 100.0);
        result
            .entry(pid)
            .and_modify(|cur| {
                if clamped > *cur {
                    *cur = clamped;
                }
            })
            .or_insert(clamped);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sample_twice_produces_rows() {
        let monitor = ProcessResourceMonitor::new();
        monitor.sample_now();
        let first = monitor.snapshot();
        assert!(!first.is_empty(), "expected process rows after first sample");
        assert!(first.len() <= TOP_N);
        assert!(first.iter().all(|r| r.pid > 0 && r.memory_bytes >= 0));
        // CPU% only becomes non-zero after a second sample with elapsed time.
        std::thread::sleep(std::time::Duration::from_millis(120));
        monitor.sample_now();
        let second = monitor.snapshot();
        assert!(!second.is_empty());
        assert!(second.iter().all(|r| (0.0..=100.0).contains(&r.cpu_percent)));
    }

    #[test]
    fn parse_pid_from_instance() {
        assert_eq!(parse_pid("pid_1234_luid_0x00000000_0x0000ABCD_phys_0_engtype_3D"), 1234);
        assert_eq!(parse_pid("PID_42_x"), 42);
        assert_eq!(parse_pid("nope"), -1);
        assert_eq!(parse_pid("pid_abc"), -1);
    }
}
