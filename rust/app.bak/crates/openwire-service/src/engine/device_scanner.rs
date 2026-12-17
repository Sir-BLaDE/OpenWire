use std::collections::HashSet;
use std::ffi::c_void;
use std::net::Ipv4Addr;
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use chrono::{DateTime, FixedOffset, Utc};

use openwire_core::models::{Device, DeviceKind};

use crate::native::{adapters, arp};

use super::dns_resolver::reverse_lookup;
use super::local_address::is_local_address;
use super::oui_database::OuiDatabase;

pub const IF_TYPE_LOOPBACK: i64 = 24;

/// Own-machine network facts for the Things "network info" panel.
#[derive(Debug, Clone, PartialEq)]
pub struct LocalNetworkInfo {
    pub local_addresses: Vec<String>,
    pub mac_address: String,
    pub gateways: Vec<String>,
    pub dns_servers: Vec<String>,
    pub machine_name: String,
}

fn utc_now() -> DateTime<FixedOffset> {
    Utc::now().with_timezone(&FixedOffset::east_opt(0).unwrap())
}

fn machine_name() -> String {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetComputerNameW(buffer: *mut u16, size: *mut u32) -> i32;
    }
    let mut buffer = vec![0u16; 256];
    let mut size: u32 = buffer.len() as u32;
    let ok = unsafe { GetComputerNameW(buffer.as_mut_ptr(), &mut size) };
    if ok == 0 {
        return std::env::var("COMPUTERNAME").unwrap_or_default();
    }
    buffer.truncate(size as usize);
    String::from_utf16_lossy(&buffer)
}

fn distinct_preserving(items: Vec<String>) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for item in items {
        if seen.insert(item.clone()) {
            out.push(item);
        }
    }
    out
}

/// Discovers devices on the local subnet: ping-sweeps the /24, reads the ARP
/// table, resolves vendors from the OUI and classifies device kinds.
/// Port of `DeviceScanner.cs` (synchronous scan; callers run it on a worker).
pub struct DeviceScanner {
    oui: std::sync::Arc<OuiDatabase>,
}

impl DeviceScanner {
    pub fn new(oui: std::sync::Arc<OuiDatabase>) -> Self {
        Self { oui }
    }

    pub fn get_local_info(&self) -> LocalNetworkInfo {
        let mut addrs = Vec::new();
        let mut gateways = Vec::new();
        let mut dns = Vec::new();
        let mut mac = String::new();
        for nic in adapters::get_adapters() {
            if nic.oper_status != 1 || nic.if_type == IF_TYPE_LOOPBACK {
                continue;
            }
            for addr in &nic.unicast_ipv4 {
                addrs.push(addr.to_string());
            }
            for gw in &nic.gateways_ipv4 {
                gateways.push(gw.to_string());
            }
            for server in &nic.dns_servers {
                dns.push(server.clone());
            }
            if mac.is_empty() {
                if let Some(bytes) = &nic.physical_address {
                    mac = bytes
                        .iter()
                        .map(|b| format!("{b:02X}"))
                        .collect::<Vec<_>>()
                        .join(":");
                }
            }
        }
        LocalNetworkInfo {
            local_addresses: distinct_preserving(addrs),
            mac_address: mac,
            gateways: distinct_preserving(gateways),
            dns_servers: distinct_preserving(dns),
            machine_name: machine_name(),
        }
    }

    pub fn scan(&self) -> Vec<Device> {
        let mut gateways: HashSet<String> = HashSet::new();
        let mut self_ips: Vec<String> = Vec::new();
        let mut self_mac = String::new();
        let mut targets: HashSet<Ipv4Addr> = HashSet::new();

        for nic in adapters::get_adapters() {
            if nic.oper_status != 1 || nic.if_type == IF_TYPE_LOOPBACK {
                continue;
            }
            for gw in &nic.gateways_ipv4 {
                gateways.insert(gw.to_string());
            }
            for addr in &nic.unicast_ipv4 {
                self_ips.push(addr.to_string());
                if self_mac.is_empty() {
                    if let Some(bytes) = &nic.physical_address {
                        self_mac = bytes
                            .iter()
                            .map(|b| format!("{b:02X}"))
                            .collect::<Vec<_>>()
                            .join(":");
                    }
                }
                let octets = addr.octets();
                for host in 1..=254u8 {
                    targets.insert(Ipv4Addr::new(octets[0], octets[1], octets[2], host));
                }
            }
        }

        ping_sweep(&targets);

        let now = utc_now();
        let mut seen_macs: HashSet<String> = HashSet::new();
        let mut entries: Vec<arp::ArpEntry> = Vec::new();
        for entry in arp::get_arp_table() {
            let ip = entry.address.to_string();
            if entry.address == Ipv4Addr::UNSPECIFIED || ip.ends_with(".255") {
                continue;
            }
            if !seen_macs.insert(entry.mac.to_lowercase()) {
                continue;
            }
            entries.push(entry);
        }

        let hosts = resolve_hosts(&entries);

        let mut devices: Vec<Device> = Vec::with_capacity(entries.len() + 1);
        for (entry, host) in entries.iter().zip(hosts.iter()) {
            let ip = entry.address.to_string();
            let vendor = self.oui.lookup(&entry.mac);
            let is_gateway = gateways.contains(&ip);
            let kind = if is_gateway {
                DeviceKind::Router
            } else {
                self.oui.guess_kind(&vendor, host)
            };
            devices.push(Device {
                id: entry.mac.clone(),
                name: if !host.is_empty() {
                    host.clone()
                } else if !vendor.is_empty() {
                    vendor.clone()
                } else {
                    "Generic device".to_string()
                },
                ip_address: ip,
                mac_address: entry.mac.clone(),
                vendor: vendor.clone(),
                description: if !vendor.is_empty() {
                    vendor.clone()
                } else {
                    "Generic device".to_string()
                },
                operating_system: guess_os(&vendor, host, kind),
                kind,
                is_online: true,
                is_gateway,
                is_this_device: false,
                first_seen: now,
                last_seen: now,
                ..Default::default()
            });
        }

        let self_ip = self_ips
            .iter()
            .find(|ip| !is_local_address(ip))
            .cloned()
            .or_else(|| self_ips.first().cloned())
            .unwrap_or_default();
        devices.insert(
            0,
            Device {
                id: if !self_mac.is_empty() {
                    self_mac.clone()
                } else {
                    "this-device".to_string()
                },
                name: machine_name(),
                ip_address: self_ip,
                mac_address: self_mac.clone(),
                vendor: self.oui.lookup(&self_mac),
                description: "This computer".to_string(),
                operating_system: "Windows".to_string(),
                kind: DeviceKind::ThisComputer,
                is_online: true,
                is_gateway: false,
                is_this_device: true,
                first_seen: now,
                last_seen: now,
                ..Default::default()
            },
        );
        devices
    }
}

fn guess_os(vendor: &str, host: &str, kind: DeviceKind) -> String {
    let v = vendor.to_lowercase();
    let h = host.to_lowercase();
    if v.contains("raspberry") || v.contains("synology") || v.contains("qnap") || v.contains("espressif") {
        return "Linux".to_string();
    }
    if v.contains("apple") {
        return "macOS / iOS".to_string();
    }
    if h.contains("android") || v.contains("xiaomi") || v.contains("huawei") || v.contains("oneplus") {
        return "Android".to_string();
    }
    if kind == DeviceKind::Computer
        && (v.contains("dell")
            || v.contains("hewlett")
            || v.contains("lenovo")
            || v.contains("intel")
            || v.contains("micro-star")
            || v.contains("asustek"))
    {
        return "Windows".to_string();
    }
    if kind == DeviceKind::Router {
        return "Router OS".to_string();
    }
    String::new()
}

fn resolve_hosts(entries: &[arp::ArpEntry]) -> Vec<String> {
    let mut handles = Vec::with_capacity(entries.len());
    for entry in entries {
        let ip = entry.address.to_string();
        handles.push(std::thread::spawn(move || {
            match reverse_lookup(&ip) {
                Some(name) if name != ip => name,
                _ => String::new(),
            }
        }));
    }
    handles
        .into_iter()
        .map(|h| h.join().unwrap_or_default())
        .collect()
}

// ---- ICMP ping sweep (iphlpapi IcmpSendEcho, gate 128 like the C#) ----

#[link(name = "iphlpapi")]
extern "system" {
    fn IcmpCreateFile() -> *mut c_void;
    fn IcmpCloseHandle(handle: *mut c_void) -> i32;
    fn IcmpSendEcho(
        handle: *mut c_void,
        dest: u32,
        send_data: *const u8,
        send_len: u16,
        options: *const c_void,
        reply_buffer: *mut u8,
        reply_size: u32,
        timeout_ms: u32,
    ) -> u32;
}

struct Semaphore {
    available: Mutex<i64>,
    condvar: Condvar,
}

impl Semaphore {
    fn acquire(&self) {
        let mut available = self.available.lock().unwrap();
        while *available <= 0 {
            available = self.condvar.wait(available).unwrap();
        }
        *available -= 1;
    }
    fn release(&self) {
        *self.available.lock().unwrap() += 1;
        self.condvar.notify_one();
    }
}

fn ping_sweep(targets: &HashSet<Ipv4Addr>) {
    if targets.is_empty() {
        return;
    }
    let gate = Arc::new(Semaphore {
        available: Mutex::new(128),
        condvar: Condvar::new(),
    });
    let mut threads = Vec::with_capacity(targets.len());
    for target in targets {
        gate.acquire();
        let gate = gate.clone();
        let dest = *target;
        threads.push(std::thread::spawn(move || {
            let handle = unsafe { IcmpCreateFile() };
            if !handle.is_null() && handle as isize != -1 {
                let send_data = [0u8; 32];
                let mut reply = vec![0u8; 64];
                unsafe {
                    let _ = IcmpSendEcho(
                        handle,
                        u32::from_le_bytes(dest.octets()),
                        send_data.as_ptr(),
                        send_data.len() as u16,
                        std::ptr::null(),
                        reply.as_mut_ptr(),
                        reply.len() as u32,
                        300,
                    );
                    IcmpCloseHandle(handle);
                }
            }
            gate.release();
        }));
    }
    for thread in threads {
        let _ = thread.join();
    }
    let _ = Duration::from_millis(0);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_info_and_scan_shape() {
        let scanner = DeviceScanner::new(Arc::new(OuiDatabase::default()));
        let info = scanner.get_local_info();
        assert!(!info.local_addresses.is_empty(), "{info:?}");
        assert!(!info.machine_name.is_empty());
        let devices = scanner.scan();
        assert!(!devices.is_empty());
        assert!(devices[0].is_this_device);
        assert_eq!(devices[0].kind, DeviceKind::ThisComputer);
        for device in &devices[1..] {
            assert!(!device.mac_address.is_empty());
            assert!(!device.ip_address.is_empty());
        }
    }
}
