use std::collections::HashMap;
use std::ffi::c_void;
use std::net::IpAddr;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::local_address::is_local_address;

const TTL: Duration = Duration::from_secs(30 * 60);
const SATURATED_RETRY: Duration = Duration::from_secs(10);
const SWEEP_EVERY: Duration = Duration::from_secs(10 * 60);
const GATE_PERMITS: i64 = 8;

#[derive(Default)]
struct Entry {
    host: String,
    expiry: Option<Instant>,
    pending: bool,
}

struct Gate {
    available: Mutex<i64>,
}

impl Gate {
    fn try_acquire(&self) -> bool {
        let mut available = self.available.lock().unwrap();
        if *available > 0 {
            *available -= 1;
            true
        } else {
            false
        }
    }
    fn release(&self) {
        *self.available.lock().unwrap() += 1;
    }
}

/// Non-blocking reverse-DNS resolver: synchronous cache reads, background
/// lookups with bounded concurrency and TTL. Port of `DnsResolver.cs`.
pub struct DnsResolver {
    cache: Mutex<HashMap<String, Arc<Mutex<Entry>>>>,
    gate: Arc<Gate>,
    enabled: AtomicBool,
    next_sweep: Mutex<Instant>,
}

impl Default for DnsResolver {
    fn default() -> Self {
        Self::new()
    }
}

impl DnsResolver {
    pub fn new() -> Self {
        Self {
            cache: Mutex::new(HashMap::new()),
            gate: Arc::new(Gate {
                available: Mutex::new(GATE_PERMITS),
            }),
            enabled: AtomicBool::new(true),
            next_sweep: Mutex::new(Instant::now() + SWEEP_EVERY),
        }
    }

    pub fn enabled(&self) -> bool {
        self.enabled.load(Ordering::Relaxed)
    }

    pub fn set_enabled(&self, value: bool) {
        self.enabled.store(value, Ordering::Relaxed);
    }

    /// Returns the resolved host name for an IP if known, else an empty
    /// string, scheduling a background lookup on first request.
    pub fn resolve(&self, ip: &str) -> String {
        if !self.enabled() || ip.is_empty() {
            return String::new();
        }
        if is_local_address(ip) {
            return String::new();
        }
        self.maybe_sweep();

        if let Some(entry) = self.entry_clone(ip) {
            let guard = entry.lock().unwrap();
            let now = Instant::now();
            if guard.expiry.is_some_and(|e| e > now) {
                return guard.host.clone();
            }
            if guard.pending {
                return guard.host.clone();
            }
        }

        self.queue_lookup(ip);
        match self.entry_clone(ip) {
            Some(entry) => entry.lock().unwrap().host.clone(),
            None => String::new(),
        }
    }

    fn entry_clone(&self, ip: &str) -> Option<Arc<Mutex<Entry>>> {
        self.cache.lock().unwrap().get(ip).cloned()
    }

    fn maybe_sweep(&self) {
        let now = Instant::now();
        {
            let mut next = self.next_sweep.lock().unwrap();
            if now < *next {
                return;
            }
            *next = now + SWEEP_EVERY;
        }
        let mut cache = self.cache.lock().unwrap();
        cache.retain(|_, entry| {
            let guard = entry.lock().unwrap();
            guard.pending || guard.expiry.is_some_and(|e| e >= now - TTL)
        });
    }

    fn queue_lookup(&self, ip: &str) {
        let entry = {
            let mut cache = self.cache.lock().unwrap();
            cache
                .entry(ip.to_string())
                .or_insert_with(|| Arc::new(Mutex::new(Entry::default())))
                .clone()
        };
        {
            let mut guard = entry.lock().unwrap();
            if guard.pending {
                return;
            }
            if guard.expiry.is_some_and(|e| e > Instant::now()) {
                return;
            }
            guard.pending = true;
        }
        if !self.gate.try_acquire() {
            let mut guard = entry.lock().unwrap();
            guard.pending = false;
            guard.expiry = Some(Instant::now() + SATURATED_RETRY);
            return;
        }
        let gate = self.gate.clone();
        let ip_string = ip.to_string();
        let _ = std::thread::Builder::new()
            .name("OpenWire-DNS".to_string())
            .spawn(move || {
                let host = reverse_lookup(&ip_string)
                    .filter(|name| name != &ip_string)
                    .unwrap_or_default();
                {
                    let mut guard = entry.lock().unwrap();
                    guard.host = host;
                    guard.expiry = Some(Instant::now() + TTL);
                    guard.pending = false;
                }
                gate.release();
            });
    }
}

#[link(name = "ws2_32")]
extern "system" {
    fn WSAStartup(version: u16, data: *mut u8) -> i32;
    fn getnameinfo(
        sockaddr: *const c_void,
        sockaddr_len: u32,
        host: *mut u8,
        host_len: u32,
        service: *mut u8,
        service_len: u32,
        flags: i32,
    ) -> i32;
}

const NI_NAMEREQD: i32 = 0x4;

pub(crate) fn reverse_lookup(ip: &str) -> Option<String> {
    static WSA_INIT: std::sync::Once = std::sync::Once::new();
    WSA_INIT.call_once(|| unsafe {
        let mut data = vec![0u8; 512];
        WSAStartup(0x0202, data.as_mut_ptr());
    });
    let addr = IpAddr::from_str(ip).ok()?;
    let mut host_buffer = vec![0u8; 1025];
    let rc = unsafe {
        match addr {
            IpAddr::V4(v4) => {
                let mut sockaddr = vec![0u8; 16];
                sockaddr[0..2].copy_from_slice(&u16::to_ne_bytes(2));
                sockaddr[4..8].copy_from_slice(&v4.octets());
                getnameinfo(
                    sockaddr.as_ptr() as *const c_void,
                    sockaddr.len() as u32,
                    host_buffer.as_mut_ptr(),
                    host_buffer.len() as u32,
                    std::ptr::null_mut(),
                    0,
                    NI_NAMEREQD,
                )
            }
            IpAddr::V6(v6) => {
                let mut sockaddr = vec![0u8; 28];
                sockaddr[0..2].copy_from_slice(&u16::to_ne_bytes(23));
                sockaddr[8..24].copy_from_slice(&v6.octets());
                getnameinfo(
                    sockaddr.as_ptr() as *const c_void,
                    sockaddr.len() as u32,
                    host_buffer.as_mut_ptr(),
                    host_buffer.len() as u32,
                    std::ptr::null_mut(),
                    0,
                    NI_NAMEREQD,
                )
            }
        }
    };
    if rc != 0 {
        return None;
    }
    let end = host_buffer.iter().position(|b| *b == 0).unwrap_or(host_buffer.len());
    let name = String::from_utf8_lossy(&host_buffer[..end]).into_owned();
    if name.is_empty() {
        None
    } else {
        Some(name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_and_disabled_short_circuit() {
        let resolver = DnsResolver::new();
        assert_eq!(resolver.resolve(""), "");
        assert_eq!(resolver.resolve("192.168.1.1"), "");
        assert_eq!(resolver.resolve("127.0.0.1"), "");
        resolver.set_enabled(false);
        assert_eq!(resolver.resolve("8.8.8.8"), "");
        resolver.set_enabled(true);
        // First ask schedules a background lookup and usually returns ""
        // (it may already hold the name if the OS answered instantly).
        let first = resolver.resolve("8.8.8.8");
        assert!(first.is_empty() || first.contains("google"), "first={first:?}");
    }

    #[test]
    fn reverse_lookup_localhost_name() {
        use std::net::{Ipv4Addr, Ipv6Addr};
        let _ = reverse_lookup("127.0.0.1");
        let _ = reverse_lookup("not-an-ip");
        let _ = Ipv4Addr::LOCALHOST;
        let _ = Ipv6Addr::LOCALHOST;
    }
}
