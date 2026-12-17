use std::collections::HashMap;
use std::ffi::c_void;
use std::net::Ipv4Addr;

#[link(name = "iphlpapi")]
extern "system" {
    fn GetAdaptersAddresses(
        family: u32,
        flags: u32,
        reserved: *mut c_void,
        addresses: *mut u8,
        size_pointer: *mut u32,
    ) -> u32;
    fn GetIfTable2(table: *mut *mut c_void) -> u32;
    fn FreeMibTable(table: *const c_void);
}

const AF_INET: u32 = 2;
const GAA_FLAG_INCLUDE_GATEWAYS: u32 = 0x80;
const ERROR_BUFFER_OVERFLOW: u32 = 111;
const NO_ERROR: u32 = 0;

// IP_ADAPTER_ADDRESSES_LH offsets (x64, from iptypes.h).
const ADDR_IF_INDEX: usize = 4;
const ADDR_NEXT: usize = 8;
const ADDR_ADAPTER_NAME: usize = 16;
const ADDR_FRIENDLY_NAME: usize = 72;
const ADDR_FIRST_UNICAST: usize = 24;
const ADDR_FIRST_DNS: usize = 48;
const ADDR_PHYSICAL: usize = 80;
const ADDR_PHYSICAL_LEN: usize = 88;
const ADDR_IF_TYPE: usize = 100;
const ADDR_OPER_STATUS: usize = 104;
const ADDR_FIRST_GATEWAY: usize = 208;
// IP_ADAPTER_GATEWAY_ADDRESS_LH offsets.
const GW_NEXT: usize = 8;
const GW_SOCKADDR: usize = 16;

#[derive(Debug, Clone, PartialEq)]
pub struct AdapterInfo {
    pub if_index: i64,
    /// GUID-style adapter name ("{...}") from AdapterName.
    pub adapter_name: String,
    /// Friendly name (the .NET `NetworkInterface.Name`).
    pub friendly_name: String,
    pub if_type: i64,
    pub oper_status: i64,
    pub gateways_ipv4: Vec<Ipv4Addr>,
    pub unicast_ipv4: Vec<Ipv4Addr>,
    pub dns_servers: Vec<String>,
    pub physical_address: Option<[u8; 6]>,
}

fn read_u32(buffer: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(buffer[offset..offset + 4].try_into().unwrap())
}
fn read_usize(buffer: &[u8], offset: usize) -> usize {
    u64::from_le_bytes(buffer[offset..offset + 8].try_into().unwrap()) as usize
}
fn read_c_string(ptr: usize) -> String {
    if ptr == 0 {
        return String::new();
    }
    let mut bytes = Vec::new();
    let mut i = 0;
    loop {
        let b = unsafe { *(ptr as *const u8).add(i) };
        if b == 0 {
            break;
        }
        bytes.push(b);
        i += 1;
        if i > 1024 {
            break;
        }
    }
    String::from_utf8_lossy(&bytes).into_owned()
}
fn read_wide_string(ptr: usize) -> String {
    if ptr == 0 {
        return String::new();
    }
    let mut units = Vec::new();
    let mut i = 0;
    loop {
        let u = unsafe { *(ptr as *const u16).add(i) };
        if u == 0 {
            break;
        }
        units.push(u);
        i += 1;
        if i > 1024 {
            break;
        }
    }
    String::from_utf16_lossy(&units)
}

fn parse_gateways(buffer: &[u8], base: usize) -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    let mut node = read_usize(buffer, base + ADDR_FIRST_GATEWAY);
    let mut guard = 0;
    while node != 0 && guard < 64 {
        guard += 1;
        // Gateway node lives inside the same allocation; read via raw ptr.
        let length = unsafe { u32::from_ne_bytes(std::ptr::read((node + 0) as *const [u8; 4])) };
        let next = unsafe { std::ptr::read((node + GW_NEXT) as *const usize) };
        let sockaddr_ptr = unsafe { std::ptr::read((node + GW_SOCKADDR) as *const usize) };
        if sockaddr_ptr != 0 {
            let family = unsafe { u16::from_ne_bytes(std::ptr::read((sockaddr_ptr) as *const [u8; 2])) };
            if family as u32 == AF_INET {
                let octets: [u8; 4] = unsafe {
                    std::ptr::read((sockaddr_ptr + 4) as *const [u8; 4])
                };
                out.push(Ipv4Addr::from(octets));
            }
        }
        if length == 0 {
            break;
        }
        node = next;
    }
    out
}

fn parse_address_list(first_ptr: usize) -> Vec<std::net::IpAddr> {
    let mut out = Vec::new();
    let mut node = first_ptr;
    let mut guard = 0;
    while node != 0 && guard < 64 {
        guard += 1;
        let next = unsafe { std::ptr::read((node + 8) as *const usize) };
        let sockaddr_ptr = unsafe { std::ptr::read((node + 16) as *const usize) };
        if sockaddr_ptr != 0 {
            let family = unsafe { u16::from_ne_bytes(std::ptr::read(sockaddr_ptr as *const [u8; 2])) };
            if family == 2 {
                let octets: [u8; 4] = unsafe { std::ptr::read((sockaddr_ptr + 4) as *const [u8; 4]) };
                out.push(std::net::IpAddr::V4(Ipv4Addr::from(octets)));
            } else if family == 23 {
                let octets: [u8; 16] = unsafe { std::ptr::read((sockaddr_ptr + 8) as *const [u8; 16]) };
                out.push(std::net::IpAddr::V6(std::net::Ipv6Addr::from(octets)));
            }
        }
        node = next;
    }
    out
}

/// Enumerate adapters with friendly name, type, status and IPv4 gateways
/// (the subset of `NetworkInterface.GetAllNetworkInterfaces` OpenWire uses).
pub fn get_adapters() -> Vec<AdapterInfo> {
    let mut size: u32 = 0;
    let rc = unsafe {
        GetAdaptersAddresses(
            AF_INET,
            GAA_FLAG_INCLUDE_GATEWAYS,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut size,
        )
    };
    if rc != ERROR_BUFFER_OVERFLOW || size == 0 {
        return Vec::new();
    }
    let mut buffer = vec![0u8; size as usize];
    let rc = unsafe {
        GetAdaptersAddresses(
            AF_INET,
            GAA_FLAG_INCLUDE_GATEWAYS,
            std::ptr::null_mut(),
            buffer.as_mut_ptr(),
            &mut size,
        )
    };
    if rc != NO_ERROR {
        return Vec::new();
    }
    let buf_len = buffer.len();
    let mut out = Vec::new();
    let mut offset: usize = 0;
    let mut guard = 0;
    loop {
        if offset + 8 > buf_len || guard > 256 {
            break;
        }
        guard += 1;
        let length = read_u32(&buffer, offset) as usize;
        if length < ADDR_FIRST_GATEWAY + 8 {
            break;
        }
        let next_offset = read_usize(&buffer, offset + ADDR_NEXT);
        out.push(AdapterInfo {
            if_index: read_u32(&buffer, offset + ADDR_IF_INDEX) as i64,
            adapter_name: read_c_string(read_usize(&buffer, offset + ADDR_ADAPTER_NAME)),
            friendly_name: read_wide_string(read_usize(&buffer, offset + ADDR_FRIENDLY_NAME)),
            if_type: read_u32(&buffer, offset + ADDR_IF_TYPE) as i64,
            oper_status: read_u32(&buffer, offset + ADDR_OPER_STATUS) as i64,
            gateways_ipv4: parse_gateways(&buffer, offset),
            unicast_ipv4: parse_address_list(read_usize(&buffer, offset + ADDR_FIRST_UNICAST))
                .into_iter()
                .filter_map(|a| match a {
                    std::net::IpAddr::V4(v4) => Some(v4),
                    _ => None,
                })
                .collect(),
            dns_servers: parse_address_list(read_usize(&buffer, offset + ADDR_FIRST_DNS))
                .iter()
                .map(|a| a.to_string())
                .collect(),
            physical_address: {
                let len = read_u32(&buffer, offset + ADDR_PHYSICAL_LEN);
                if len == 6 {
                    let bytes: [u8; 6] = buffer[offset + ADDR_PHYSICAL..offset + ADDR_PHYSICAL + 6]
                        .try_into()
                        .unwrap();
                    Some(bytes)
                } else {
                    None
                }
            },
        });
        if next_offset == 0 {
            break;
        }
        // Nodes are contiguous in the allocation.
        offset += length;
    }
    out
}

// MIB_IF_ROW2 (x64, from netioapi.h): InterfaceIndex@8, InOctets@1208,
// OutOctets@1280, row size 1352. MIB_IF_TABLE2 rows begin at offset 8.
const IF_ROW_INDEX: usize = 8;
const IF_ROW_IN_OCTETS: usize = 1208;
const IF_ROW_OUT_OCTETS: usize = 1280;
const IF_ROW_SIZE: usize = 1352;

/// Per-interface (InOctets, OutOctets) by interface index, via GetIfTable2.
pub fn get_interface_stats() -> HashMap<i64, (u64, u64)> {
    let mut stats = HashMap::new();
    let mut table: *mut c_void = std::ptr::null_mut();
    let rc = unsafe { GetIfTable2(&mut table) };
    if rc != NO_ERROR || table.is_null() {
        return stats;
    }
    let base = table as *const u8;
    let count = unsafe { u32::from_ne_bytes(std::ptr::read(base as *const [u8; 4])) } as usize;
    for i in 0..count {
        let row = unsafe { base.add(8 + i * IF_ROW_SIZE) };
        let index = unsafe { u32::from_ne_bytes(std::ptr::read(row.add(IF_ROW_INDEX) as *const [u8; 4])) };
        let in_octets = unsafe { u64::from_ne_bytes(std::ptr::read(row.add(IF_ROW_IN_OCTETS) as *const [u8; 8])) };
        let out_octets = unsafe { u64::from_ne_bytes(std::ptr::read(row.add(IF_ROW_OUT_OCTETS) as *const [u8; 8])) };
        stats.insert(index as i64, (in_octets, out_octets));
    }
    unsafe {
        FreeMibTable(table);
    }
    stats
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn real_adapters_enumerate() {
        let adapters = get_adapters();
        assert!(!adapters.is_empty(), "expected at least one adapter");
        let up: Vec<_> = adapters.iter().filter(|a| a.oper_status == 1).collect();
        assert!(!up.is_empty(), "expected an up adapter: {adapters:?}");
        // Stats table should have rows for real interfaces with counters.
        let stats = get_interface_stats();
        assert!(!stats.is_empty());
        let any_counter = stats.values().any(|(i, o)| *i > 0 || *o > 0);
        assert!(any_counter, "expected some interface counters: {stats:?}");
        // At least one up adapter index should appear in the stats table.
        assert!(up.iter().any(|a| stats.contains_key(&a.if_index)));
    }
}

