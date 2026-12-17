use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Mutex;

use super::local_address::is_local_ip;
use super::traffic_classifier;

const MAX_ENDPOINTS: usize = 20_000;

#[derive(Default)]
struct Counter {
    in_bytes: AtomicI64,
    out_bytes: AtomicI64,
}

/// Cumulative ETW counters, diffed once per second by the aggregator.
/// Port of the accumulation half of `EtwNetworkMonitor.cs`.
#[derive(Default)]
pub struct EtwCounters {
    global_in: AtomicI64,
    global_out: AtomicI64,
    wan_bytes: AtomicI64,
    lan_bytes: AtomicI64,
    per_pid: Mutex<HashMap<i64, std::sync::Arc<Counter>>>,
    per_endpoint: Mutex<HashMap<(i64, IpAddr), std::sync::Arc<Counter>>>,
    per_port_class: Mutex<HashMap<&'static str, std::sync::Arc<Counter>>>,
}

impl EtwCounters {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record one send/receive observation (the C# `Record`).
    pub fn record(&self, pid: i64, size: i64, incoming: bool, remote: Option<IpAddr>, remote_port: i64) {
        if size <= 0 {
            return;
        }
        if incoming {
            self.global_in.fetch_add(size, Ordering::Relaxed);
        } else {
            self.global_out.fetch_add(size, Ordering::Relaxed);
        }

        let local = remote.is_some_and(is_local_ip);
        if remote.is_some() {
            if local {
                self.lan_bytes.fetch_add(size, Ordering::Relaxed);
            } else {
                self.wan_bytes.fetch_add(size, Ordering::Relaxed);
            }
        }

        if !local && remote_port > 0 {
            let class = traffic_classifier::classify(remote_port);
            let counter = self
                .per_port_class
                .lock()
                .unwrap()
                .entry(class)
                .or_default()
                .clone();
            if incoming {
                counter.in_bytes.fetch_add(size, Ordering::Relaxed);
            } else {
                counter.out_bytes.fetch_add(size, Ordering::Relaxed);
            }
        }

        if pid > 0 {
            let counter = {
                let mut map = self.per_pid.lock().unwrap();
                map.entry(pid).or_default().clone()
            };
            if incoming {
                counter.in_bytes.fetch_add(size, Ordering::Relaxed);
            } else {
                counter.out_bytes.fetch_add(size, Ordering::Relaxed);
            }

            if !local {
                if let Some(remote) = remote {
                    let key = (pid, remote);
                    let existing = self.per_endpoint.lock().unwrap().get(&key).cloned();
                    let counter = match existing {
                        Some(counter) => Some(counter),
                        None => {
                            let mut map = self.per_endpoint.lock().unwrap();
                            if map.len() < MAX_ENDPOINTS {
                                Some(map.entry(key).or_default().clone())
                            } else {
                                None
                            }
                        }
                    };
                    if let Some(counter) = counter {
                        if incoming {
                            counter.in_bytes.fetch_add(size, Ordering::Relaxed);
                        } else {
                            counter.out_bytes.fetch_add(size, Ordering::Relaxed);
                        }
                    }
                }
            }
        }
    }

    pub fn read_global(&self) -> (i64, i64) {
        (
            self.global_in.load(Ordering::Relaxed),
            self.global_out.load(Ordering::Relaxed),
        )
    }

    pub fn read_wan_lan(&self) -> (i64, i64) {
        (
            self.wan_bytes.load(Ordering::Relaxed),
            self.lan_bytes.load(Ordering::Relaxed),
        )
    }

    pub fn snapshot_port_classes(&self) -> Vec<(String, i64, i64)> {
        self.per_port_class
            .lock()
            .unwrap()
            .iter()
            .map(|(name, counter)| {
                (
                    name.to_string(),
                    counter.in_bytes.load(Ordering::Relaxed),
                    counter.out_bytes.load(Ordering::Relaxed),
                )
            })
            .collect()
    }

    pub fn snapshot_per_pid(&self) -> HashMap<i64, (i64, i64)> {
        self.per_pid
            .lock()
            .unwrap()
            .iter()
            .map(|(pid, counter)| {
                (
                    *pid,
                    (
                        counter.in_bytes.load(Ordering::Relaxed),
                        counter.out_bytes.load(Ordering::Relaxed),
                    ),
                )
            })
            .collect()
    }

    pub fn snapshot_endpoints(&self) -> Vec<(i64, String, i64, i64)> {
        self.per_endpoint
            .lock()
            .unwrap()
            .iter()
            .map(|((pid, remote), counter)| {
                (
                    *pid,
                    remote.to_string(),
                    counter.in_bytes.load(Ordering::Relaxed),
                    counter.out_bytes.load(Ordering::Relaxed),
                )
            })
            .collect()
    }

    /// Drop per-PID and per-endpoint counters whose owning process is gone.
    pub fn prune_pids(&self, alive_pids: &HashSet<i64>) {
        self.per_pid.lock().unwrap().retain(|pid, _| alive_pids.contains(pid));
        self.per_endpoint
            .lock()
            .unwrap()
            .retain(|(pid, _), _| alive_pids.contains(pid));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn record_and_snapshots() {
        let counters = EtwCounters::new();
        counters.record(10, 100, true, Some(ip("93.184.216.34")), 443);
        counters.record(10, 40, false, Some(ip("93.184.216.34")), 443);
        counters.record(10, 10, true, Some(ip("192.168.1.1")), 53);
        counters.record(0, 7, true, None, 0);
        counters.record(10, 0, true, Some(ip("8.8.8.8")), 53); // ignored size<=0

        assert_eq!(counters.read_global(), (117, 40));
        assert_eq!(counters.read_wan_lan(), (140, 10));
        assert_eq!(counters.snapshot_per_pid().get(&10), Some(&(110, 40)));

        let classes = counters.snapshot_port_classes();
        assert_eq!(classes.len(), 1);
        assert!(classes[0].0.contains("HTTPS"));
        assert_eq!((classes[0].1, classes[0].2), (100, 40));

        let endpoints = counters.snapshot_endpoints();
        assert_eq!(endpoints.len(), 1);
        assert_eq!(endpoints[0].0, 10);
        assert_eq!(endpoints[0].1, "93.184.216.34");
        assert_eq!((endpoints[0].2, endpoints[0].3), (100, 40));
    }

    #[test]
    fn prune_drops_dead_pids() {
        let counters = EtwCounters::new();
        counters.record(10, 5, true, Some(ip("8.8.8.8")), 53);
        counters.record(11, 5, true, Some(ip("8.8.4.4")), 53);
        counters.prune_pids(&[11].into_iter().collect());
        assert!(!counters.snapshot_per_pid().contains_key(&10));
        assert!(counters.snapshot_per_pid().contains_key(&11));
        assert_eq!(counters.snapshot_endpoints().len(), 1);
    }
}
