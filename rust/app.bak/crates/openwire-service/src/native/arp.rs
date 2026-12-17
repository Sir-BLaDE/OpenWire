use std::ffi::c_void;
use std::net::Ipv4Addr;

#[link(name = "iphlpapi")]
extern "system" {
    fn GetIpNetTable(table: *mut c_void, size: *mut i32, sort: i32) -> u32;
    fn SendARP(dest_ip: u32, source_ip: u32, mac_addr: *mut u8, mac_len: *mut u32) -> u32;
}

#[derive(Debug, Clone, PartialEq)]
pub struct ArpEntry {
    pub address: Ipv4Addr,
    pub mac: String,
    pub entry_type: i64,
}

// MIB_IPNETROW (24 bytes): dwIndex@0, dwPhysAddrLen@4, mac[8]@8, dwAddr@16, dwType@20.
const ROW_SIZE: usize = 24;
const ROW_PHYS_LEN: usize = 4;
const ROW_MAC: usize = 8;
const ROW_ADDR: usize = 16;
const ROW_TYPE: usize = 20;

/// The system ARP (IPv4) table, filtered like the C# `ArpInterop.GetArpTable`.
pub fn get_arp_table() -> Vec<ArpEntry> {
    let mut result = Vec::new();
    let mut size: i32 = 0;
    unsafe {
        GetIpNetTable(std::ptr::null_mut(), &mut size, 0);
    }
    if size <= 0 {
        return result;
    }
    let mut buffer = vec![0u8; size as usize];
    let rc = unsafe { GetIpNetTable(buffer.as_mut_ptr() as *mut c_void, &mut size, 0) };
    if rc != 0 {
        return result;
    }
    if buffer.len() < 4 {
        return result;
    }
    let count = u32::from_le_bytes(buffer[0..4].try_into().unwrap()) as usize;
    let available = (buffer.len() - 4) / ROW_SIZE;
    for i in 0..count.min(available) {
        let base = 4 + i * ROW_SIZE;
        let phys_len = i32::from_le_bytes(buffer[base + ROW_PHYS_LEN..base + ROW_PHYS_LEN + 4].try_into().unwrap());
        let entry_type = i32::from_le_bytes(buffer[base + ROW_TYPE..base + ROW_TYPE + 4].try_into().unwrap());
        if phys_len != 6 {
            continue;
        }
        if entry_type == 2 {
            continue; // invalid
        }
        let mac_bytes: [u8; 6] = buffer[base + ROW_MAC..base + ROW_MAC + 6].try_into().unwrap();
        if mac_bytes.iter().all(|b| *b == 0) {
            continue;
        }
        if mac_bytes.iter().all(|b| *b == 0xFF) {
            continue;
        }
        if mac_bytes[0] & 0x01 != 0 {
            continue; // multicast bit
        }
        let mac = mac_bytes
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<Vec<_>>()
            .join(":");
        let address = Ipv4Addr::new(
            buffer[base + ROW_ADDR],
            buffer[base + ROW_ADDR + 1],
            buffer[base + ROW_ADDR + 2],
            buffer[base + ROW_ADDR + 3],
        );
        result.push(ArpEntry {
            address,
            mac,
            entry_type: entry_type as i64,
        });
    }
    result
}

/// Resolve an IPv4 to MAC via SendARP (used by the device scanner probes).
pub fn send_arp(dest: &Ipv4Addr) -> Option<[u8; 6]> {
    let dest_u32 = u32::from_le_bytes(dest.octets());
    let mut mac = [0u8; 6];
    let mut len: u32 = 6;
    let rc = unsafe { SendARP(dest_u32, 0, mac.as_mut_ptr(), &mut len) };
    if rc == 0 && len >= 6 && mac.iter().any(|b| *b != 0) {
        Some(mac)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arp_table_reads() {
        let table = get_arp_table();
        // A normal LAN machine has at least the gateway/broadcast-ish entries
        // or an empty table; either way no crash and shapes are sane.
        for entry in &table {
            assert_eq!(entry.mac.split(':').count(), 6);
        }
    }
}
