use std::ffi::c_void;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const AF_INET: i32 = 2;
const AF_INET6: i32 = 23;
const TCP_TABLE_OWNER_PID_ALL: i32 = 5;
const UDP_TABLE_OWNER_PID: i32 = 1;

#[link(name = "iphlpapi")]
extern "system" {
    fn GetExtendedTcpTable(
        table: *mut c_void,
        size: *mut i32,
        sort: i32,
        address_family: i32,
        table_class: i32,
        reserved: u32,
    ) -> u32;
    fn GetExtendedUdpTable(
        table: *mut c_void,
        size: *mut i32,
        sort: i32,
        address_family: i32,
        table_class: i32,
        reserved: u32,
    ) -> u32;
}

/// A single connection-table row in managed, protocol-neutral form.
#[derive(Debug, Clone, PartialEq)]
pub struct Endpoint {
    pub is_tcp: bool,
    pub local_address: IpAddr,
    pub local_port: i64,
    pub remote_address: IpAddr,
    pub remote_port: i64,
    pub state: i64,
    pub process_id: i64,
}

fn parse_port(net_order_low_word: u32) -> i64 {
    (((net_order_low_word & 0xFF) << 8) | ((net_order_low_word >> 8) & 0xFF)) as i64
}

fn read_u32_le(buffer: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        buffer[offset],
        buffer[offset + 1],
        buffer[offset + 2],
        buffer[offset + 3],
    ])
}

fn fetch_table(tcp: bool, address_family: i32) -> Option<Vec<u8>> {
    let mut size: i32 = 0;
    let call = |ptr: *mut c_void, size: &mut i32| -> u32 {
        if tcp {
            unsafe {
                GetExtendedTcpTable(
                    ptr,
                    size,
                    0,
                    address_family,
                    TCP_TABLE_OWNER_PID_ALL,
                    0,
                )
            }
        } else {
            unsafe {
                GetExtendedUdpTable(ptr, size, 0, address_family, UDP_TABLE_OWNER_PID, 0)
            }
        }
    };
    call(std::ptr::null_mut(), &mut size);
    if size <= 0 {
        return None;
    }
    let mut buffer = vec![0u8; size as usize];
    if call(buffer.as_mut_ptr() as *mut c_void, &mut size) != 0 {
        return None;
    }
    Some(buffer)
}

const TCP4_ROW: usize = 24;
const TCP6_ROW: usize = 56;
const UDP4_ROW: usize = 12;
const UDP6_ROW: usize = 28;

fn parse_tcp(buffer: &[u8], ipv6: bool) -> Vec<Endpoint> {
    let mut out = Vec::new();
    if buffer.len() < 4 {
        return out;
    }
    let count = read_u32_le(buffer, 0) as usize;
    let row_size = if ipv6 { TCP6_ROW } else { TCP4_ROW };
    let available = (buffer.len() - 4) / row_size;
    for i in 0..count.min(available) {
        let base = 4 + i * row_size;
        let ep = if ipv6 {
            let local: [u8; 16] = buffer[base..base + 16].try_into().unwrap();
            let local_port = parse_port(read_u32_le(buffer, base + 20));
            let remote: [u8; 16] = buffer[base + 24..base + 40].try_into().unwrap();
            let remote_port = parse_port(read_u32_le(buffer, base + 44));
            let state = read_u32_le(buffer, base + 48) as i64;
            let pid = read_u32_le(buffer, base + 52) as i64;
            Endpoint {
                is_tcp: true,
                local_address: IpAddr::V6(Ipv6Addr::from(local)),
                local_port,
                remote_address: IpAddr::V6(Ipv6Addr::from(remote)),
                remote_port,
                state,
                process_id: pid,
            }
        } else {
            let local = Ipv4Addr::new(
                buffer[base + 4],
                buffer[base + 5],
                buffer[base + 6],
                buffer[base + 7],
            );
            let local_port = parse_port(read_u32_le(buffer, base + 8));
            let remote = Ipv4Addr::new(
                buffer[base + 12],
                buffer[base + 13],
                buffer[base + 14],
                buffer[base + 15],
            );
            let remote_port = parse_port(read_u32_le(buffer, base + 16));
            Endpoint {
                is_tcp: true,
                local_address: IpAddr::V4(local),
                local_port,
                remote_address: IpAddr::V4(remote),
                remote_port,
                state: read_u32_le(buffer, base) as i64,
                process_id: read_u32_le(buffer, base + 20) as i64,
            }
        };
        out.push(ep);
    }
    out
}

fn parse_udp(buffer: &[u8], ipv6: bool) -> Vec<Endpoint> {
    let mut out = Vec::new();
    if buffer.len() < 4 {
        return out;
    }
    let count = read_u32_le(buffer, 0) as usize;
    let row_size = if ipv6 { UDP6_ROW } else { UDP4_ROW };
    let available = (buffer.len() - 4) / row_size;
    for i in 0..count.min(available) {
        let base = 4 + i * row_size;
        let ep = if ipv6 {
            let local: [u8; 16] = buffer[base..base + 16].try_into().unwrap();
            Endpoint {
                is_tcp: false,
                local_address: IpAddr::V6(Ipv6Addr::from(local)),
                local_port: parse_port(read_u32_le(buffer, base + 20)),
                remote_address: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                remote_port: 0,
                state: 0,
                process_id: read_u32_le(buffer, base + 24) as i64,
            }
        } else {
            Endpoint {
                is_tcp: false,
                local_address: IpAddr::V4(Ipv4Addr::new(
                    buffer[base],
                    buffer[base + 1],
                    buffer[base + 2],
                    buffer[base + 3],
                )),
                local_port: parse_port(read_u32_le(buffer, base + 4)),
                remote_address: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                remote_port: 0,
                state: 0,
                process_id: read_u32_le(buffer, base + 8) as i64,
            }
        };
        out.push(ep);
    }
    out
}

/// Snapshot every TCP/UDP endpoint (IPv4 + IPv6) with owning PID.
pub fn get_all_endpoints() -> Vec<Endpoint> {
    let mut result = Vec::with_capacity(512);
    if let Some(buffer) = fetch_table(true, AF_INET) {
        result.extend(parse_tcp(&buffer, false));
    }
    if let Some(buffer) = fetch_table(true, AF_INET6) {
        result.extend(parse_tcp(&buffer, true));
    }
    if let Some(buffer) = fetch_table(false, AF_INET) {
        result.extend(parse_udp(&buffer, false));
    }
    if let Some(buffer) = fetch_table(false, AF_INET6) {
        result.extend(parse_udp(&buffer, true));
    }
    result
}

/// Map a MIB_TCP_STATE value to its display name.
pub fn tcp_state_name(state: i64) -> &'static str {
    match state {
        1 => "Closed",
        2 => "Listen",
        3 => "SynSent",
        4 => "SynReceived",
        5 => "Established",
        6 => "FinWait1",
        7 => "FinWait2",
        8 => "CloseWait",
        9 => "Closing",
        10 => "LastAck",
        11 => "TimeWait",
        12 => "DeleteTcb",
        _ => "-",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_synthetic_tables() {
        // TCPv4: state=5, 192.168.1.10:54321 -> 93.184.216.34:443 pid 4242
        let mut buf = Vec::new();
        buf.extend_from_slice(&1u32.to_le_bytes());
        buf.extend_from_slice(&5u32.to_le_bytes()); // state
        buf.extend_from_slice(&[192, 168, 1, 10]);
        buf.extend_from_slice(&54321u16.to_be_bytes());
        buf.extend_from_slice(&[0, 0]);
        buf.extend_from_slice(&[93, 184, 216, 34]);
        buf.extend_from_slice(&443u16.to_be_bytes());
        buf.extend_from_slice(&[0, 0]);
        buf.extend_from_slice(&4242u32.to_le_bytes());
        let rows = parse_tcp(&buf, false);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].local_address.to_string(), "192.168.1.10");
        assert_eq!(rows[0].local_port, 54321);
        assert_eq!(rows[0].remote_address.to_string(), "93.184.216.34");
        assert_eq!(rows[0].remote_port, 443);
        assert_eq!(rows[0].state, 5);
        assert_eq!(rows[0].process_id, 4242);

        // UDPv6: [::1]:5353 pid 99
        let mut buf = Vec::new();
        buf.extend_from_slice(&1u32.to_le_bytes());
        buf.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        buf.extend_from_slice(&0u32.to_le_bytes()); // scope
        buf.extend_from_slice(&5353u16.to_be_bytes());
        buf.extend_from_slice(&[0, 0]);
        buf.extend_from_slice(&99u32.to_le_bytes());
        let rows = parse_udp(&buf, true);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].local_address.to_string(), "::1");
        assert_eq!(rows[0].local_port, 5353);
        assert_eq!(rows[0].remote_port, 0);
        assert_eq!(rows[0].process_id, 99);
    }

    #[test]
    fn state_names() {
        assert_eq!(tcp_state_name(5), "Established");
        assert_eq!(tcp_state_name(2), "Listen");
        assert_eq!(tcp_state_name(99), "-");
        assert_eq!(tcp_state_name(0), "-");
    }

    #[test]
    fn real_endpoints_snapshot() {
        // On this machine IP Helper must return something (at least listeners).
        let endpoints = get_all_endpoints();
        assert!(!endpoints.is_empty());
        for ep in &endpoints {
            assert!(ep.local_port >= 0 && ep.local_port <= 65535);
        }
    }
}
