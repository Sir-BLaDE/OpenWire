//! Raw Win32 FFI for network identity: adapter list (iphlpapi), gateway MAC
//! (SendARP), Wi-Fi SSID (wlanapi). Ported from `app.bak/crates/openwire-service/src/native/`.
//!
//! Best-effort: every call degrades to empty/None on failure, like the C#
//! `NetworkIdentity.Current` guards.

use std::ffi::c_void;

// ---------------------------------------------------------------------------
// iphlpapi: adapter enumeration
// ---------------------------------------------------------------------------

#[link(name = "iphlpapi")]
// SAFETY: iphlpapi is linked at build time; the declarations match the SDK signatures.
unsafe extern "system" {
    fn GetAdaptersAddresses(
        family: u32,
        flags: u32,
        reserved: *mut c_void,
        addresses: *mut u8,
        size_pointer: *mut u32,
    ) -> u32;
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
const ADDR_PHYSICAL: usize = 80;
const ADDR_PHYSICAL_LEN: usize = 88;
const ADDR_IF_TYPE: usize = 100;
const ADDR_OPER_STATUS: usize = 104;
const ADDR_FIRST_GATEWAY: usize = 208;
// IP_ADAPTER_GATEWAY_ADDRESSES_LH: Next@8, GatewayAddress (sockaddr_in)@16.
const GW_NEXT: usize = 8;
const GW_SOCKADDR: usize = 16;
const NLA_IF_OPER_STATUS_IF_OPERATIONAL: u32 = 1;
const IF_TYPE_ETHERNET_CSMACD: u32 = 6;
const IF_TYPE_IEEE80211: u32 = 71;

// ---------------------------------------------------------------------------
// iphlpapi: ARP (gateway MAC)
// ---------------------------------------------------------------------------

#[link(name = "iphlpapi")]
// SAFETY: iphlpapi is linked at build time; the declaration matches the SDK signature.
unsafe extern "system" {
    fn SendARP(dest_ip: u32, source_ip: u32, mac_addr: *mut u8, mac_len: *mut u32) -> u32;
}

// ---------------------------------------------------------------------------
// wlanapi: SSID of the connected interface
// ---------------------------------------------------------------------------

#[link(name = "wlanapi")]
// SAFETY: wlanapi is linked at build time; the declarations match the SDK signatures.
unsafe extern "system" {
    fn WlanOpenHandle(
        client_version: u32,
        reserved: *mut c_void,
        negotiated_version: *mut u32,
        client_handle: *mut *mut c_void,
    ) -> u32;
    fn WlanEnumInterfaces(
        client: *mut c_void,
        reserved: *mut c_void,
        list: *mut *mut c_void,
    ) -> u32;
    fn WlanQueryInterface(
        client: *mut c_void,
        interface_guid: *const u8,
        opcode: u32,
        reserved: *mut c_void,
        data_size: *mut u32,
        data: *mut *mut c_void,
        value_type: *mut c_void,
    ) -> u32;
    fn WlanFreeMemory(memory: *mut c_void);
    fn WlanCloseHandle(client: *mut c_void, reserved: *mut c_void) -> u32;
}

const WLAN_INTERFACE_STATE_CONNECTED: u32 = 1;
const WLAN_INTF_OPCODE_CURRENT_CONNECTION: u32 = 7;
// WLAN_INTERFACE_INFO: Guid(16) + description WCHAR[256] + isState u32.
const WLAN_INFO_STATE: usize = 16 + 256 * 2;
const WLAN_INFO_SIZE: usize = WLAN_INFO_STATE + 4;
// WLAN_CONNECTION_ATTRIBUTES: If(16) + State u32@16 + CurrentConnection (variable).
const WLAN_CONN_STATE: usize = 16;
// WLAN_CONNECTION_ATTRIBUTES.CurrentConnection -> WLAN_ASSOCIATION_ATTRIBUTES:
// Bssid(6) + Ssid { Length u16 + Data pointer } @ 32.
const WLAN_SSID_LEN: usize = 32;
const WLAN_SSID_DATA: usize = 36;
// WLAN_BSS_TYPE: Dot11 = 1.
const WLAN_BSS_DOT11: u32 = 1;
const WLAN_BSS_DOT11_ADHOC: u32 = 2;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Read a NUL-terminated wide string from a pointer.
///
/// # Safety
/// `p` must be null or point to readable memory.
// SAFETY: callers uphold the contract above; the loop stops at NUL or 1024 chars.
unsafe fn read_wide_ptr(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    let mut out = Vec::new();
    let mut i = 0;
    loop {
        // SAFETY: `p` is non-null and readable until the NUL terminator (bounded by 1024).
        let ch = unsafe { *p.add(i) };
        if ch == 0 {
            break;
        }
        out.push(ch);
        i += 1;
        if i > 1024 {
            break;
        }
    }
    String::from_utf16_lossy(&out)
}

/// Read a little-endian u32 at `base + offset`.
///
/// # Safety
/// `base` must point to readable memory of at least `offset + 4` bytes.
// SAFETY: callers uphold the contract above.
unsafe fn read_u32(base: *const u8, offset: usize) -> u32 {
    // SAFETY: `base + offset` is within the readable region per the contract.
    unsafe { base.add(offset).cast::<u32>().read_unaligned() }
}

/// Read a little-endian pointer at `base + offset`.
///
/// # Safety
/// `base` must point to readable memory of at least `offset + 8` bytes.
// SAFETY: callers uphold the contract above.
unsafe fn read_ptr(base: *const u8, offset: usize) -> *mut c_void {
    // SAFETY: `base + offset` is within the readable region per the contract.
    unsafe { base.add(offset).cast::<*mut c_void>().read_unaligned() }
}

/// Format a MAC address as `XX-XX-XX-XX-XX-XX` (uppercase, hyphenated).
fn format_mac(mac: &[u8]) -> String {
    mac.iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join("-")
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// A connected adapter: friendly name, gateway IPv4, gateway MAC, interface type.
pub struct AdapterInfo {
    pub name: String,
    pub gateway_ip: Option<u32>,
    pub gateway_mac: Option<String>,
    pub if_type: u32,
    pub oper_status: u32,
    pub if_index: u32,
}

/// Enumerate connected adapters with gateways, like the C# `NetworkIdentity.Current`
/// wired path. Best-effort: empty on failure.
pub fn connected_adapters() -> Vec<AdapterInfo> {
    let mut result = Vec::new();
    let mut size: u32 = 0;
    // SAFETY: null buffer asks iphlpapi for the required size; `size` is a local.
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
        return result;
    }
    let mut buffer = vec![0u8; size as usize];
    // SAFETY: `buffer` is exactly `size` bytes, matching the first call's report.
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
        return result;
    }

    let base = buffer.as_ptr();
    let mut offset = 0usize;
    loop {
        if offset + 8 > buffer.len() {
            break;
        }
        // Struct fields are inline in the buffer at `offset`; pointer fields
        // (Next, AdapterName, FriendlyName, FirstUnicast, FirstGateway) hold
        // absolute addresses and are dereferenced directly.
        // SAFETY: `offset + 8` is within the buffer per the bounds check above.
        let if_index = unsafe { read_u32(base, offset + ADDR_IF_INDEX) };
        // SAFETY: `ADDR_IF_TYPE` is within the struct layout, inside the buffer.
        let if_type = unsafe { read_u32(base, offset + ADDR_IF_TYPE) };
        // SAFETY: `ADDR_OPER_STATUS` is within the struct layout, inside the buffer.
        let oper_status = unsafe { read_u32(base, offset + ADDR_OPER_STATUS) };
        // SAFETY: `ADDR_NEXT` is within the struct layout, inside the buffer.
        let next = unsafe { read_ptr(base, offset + ADDR_NEXT) } as usize;

        // SAFETY: `ADDR_FRIENDLY_NAME` is within the struct layout; the pointer field
        // points to a NUL-terminated wide string owned by the adapter list.
        let ptr = unsafe { read_ptr(base, offset + ADDR_FRIENDLY_NAME) } as *const u16;
        // SAFETY: `ptr` is non-null or null; `read_wide_ptr` handles both.
        let friendly_name = unsafe { read_wide_ptr(ptr) };
        // SAFETY: `ADDR_ADAPTER_NAME` is within the struct layout; the pointer field
        // points to a NUL-terminated wide string owned by the adapter list.
        let ptr = unsafe { read_ptr(base, offset + ADDR_ADAPTER_NAME) } as *const u16;
        // SAFETY: `ptr` is non-null or null; `read_wide_ptr` handles both.
        let adapter_name = unsafe { read_wide_ptr(ptr) };

        // First unicast address (sockaddr_in: Family u16, Port u16, Addr u32).
        let mut gateway_ip = None;
        // SAFETY: `ADDR_FIRST_UNICAST` is within the struct layout; the pointer field
        // points to a sockaddr_in owned by the adapter list.
        let unicast_ptr = unsafe { read_ptr(base, offset + ADDR_FIRST_UNICAST) } as usize;
        if unicast_ptr != 0 {
            // SAFETY: `unicast_ptr` is non-null; the sockaddr_in family is a readable u16.
            let family = unsafe { *(unicast_ptr as *const u16) };
            if family == AF_INET as u16 {
                // SAFETY: `unicast_ptr + 4` is within the sockaddr_in layout.
                let addr = unsafe { read_u32(unicast_ptr as *const u8, 4) };
                gateway_ip = Some(addr);
            }
        }

        // First gateway (IP_ADAPTER_GATEWAY_ADDRESSES_LH: Next@8, sockaddr@16).
        let mut gw_ip = None;
        // SAFETY: `ADDR_FIRST_GATEWAY` is within the struct layout; the pointer field
        // points to a gateway node owned by the adapter list.
        let mut node = unsafe { read_ptr(base, offset + ADDR_FIRST_GATEWAY) } as usize;
        let mut guard = 0;
        while node != 0 && guard < 64 {
            guard += 1;
            // SAFETY: `node` is non-null; `GW_SOCKADDR` is within the node layout.
            let sockaddr_ptr = unsafe { read_ptr(node as *const u8, GW_SOCKADDR) } as usize;
            if sockaddr_ptr != 0 {
                // SAFETY: `sockaddr_ptr` is non-null; the sockaddr family is a readable u16.
                let family = unsafe { *(sockaddr_ptr as *const u16) };
                if family == AF_INET as u16 {
                    // SAFETY: `sockaddr_ptr + 4` is within the sockaddr_in layout.
                    let addr = unsafe { read_u32(sockaddr_ptr as *const u8, 4) };
                    gw_ip = Some(addr);
                    break;
                }
            }
            // SAFETY: `node` is non-null; `GW_NEXT` is within the node layout.
            let next_node = unsafe { read_ptr(node as *const u8, GW_NEXT) } as usize;
            if next_node == 0 {
                break;
            }
            node = next_node;
        }

        // Physical address (MAC), inline in the struct.
        let mut gateway_mac = None;
        // SAFETY: `ADDR_PHYSICAL_LEN` is within the struct layout, inside the buffer.
        let phys_len = unsafe { read_u32(base, offset + ADDR_PHYSICAL_LEN) } as usize;
        if phys_len >= 6 && ADDR_PHYSICAL + offset + 6 <= buffer.len() {
            // SAFETY: the bounds check above guarantees 6 readable bytes at
            // `ADDR_PHYSICAL + offset`.
            let mac = unsafe { std::slice::from_raw_parts(base.add(ADDR_PHYSICAL + offset), 6) };
            gateway_mac = Some(format_mac(mac));
        }

        if oper_status == NLA_IF_OPER_STATUS_IF_OPERATIONAL
            && (if_type == IF_TYPE_ETHERNET_CSMACD || if_type == IF_TYPE_IEEE80211)
        {
            result.push(AdapterInfo {
                name: if friendly_name.is_empty() {
                    adapter_name
                } else {
                    friendly_name
                },
                gateway_ip: gw_ip.or(gateway_ip),
                gateway_mac,
                if_type,
                oper_status,
                if_index,
            });
        }

        if next == 0 || next <= offset {
            break;
        }
        offset = next;
    }
    result
}

/// Resolve the MAC of `ip` via SendARP. Best-effort: None on failure.
pub fn send_arp(ip: u32) -> Option<String> {
    let mut mac = [0u8; 8];
    let mut len: u32 = 6;
    // SAFETY: `mac` is exactly `len` bytes; SendARP writes at most `len` bytes.
    let rc = unsafe { SendARP(ip, 0, mac.as_mut_ptr(), &mut len) };
    if rc != NO_ERROR || len == 0 {
        return None;
    }
    let n = len as usize;
    Some(format_mac(&mac[..n.min(6)]))
}

/// The SSID of the first connected Wi-Fi interface, via wlanapi.
/// Best-effort: None when wlanapi is unavailable or nothing is connected.
pub fn connected_ssid() -> Option<String> {
    let mut handle: *mut c_void = std::ptr::null_mut();
    let mut negotiated: u32 = 0;
    // SAFETY: wlanapi is linked; `handle`/`negotiated` are valid out-params.
    let rc = unsafe { WlanOpenHandle(2, std::ptr::null_mut(), &mut negotiated, &mut handle) };
    if rc != NO_ERROR || handle.is_null() {
        return None;
    }

    let mut list: *mut c_void = std::ptr::null_mut();
    // SAFETY: `handle` is a valid session handle; `list` is a valid out-param.
    let rc = unsafe { WlanEnumInterfaces(handle, std::ptr::null_mut(), &mut list) };
    if rc != NO_ERROR || list.is_null() {
        // SAFETY: `handle` is still valid here.
        unsafe { WlanCloseHandle(handle, std::ptr::null_mut()) };
        return None;
    }

    // WLAN_INTERFACE_INFO_LIST: dwNumberOfItems u32 + dwIndex u32 + items[].
    let list_base = list as *const u8;
    // SAFETY: the list header (count + index) is readable at the list base.
    let count = unsafe { read_u32(list_base, 0) } as usize;
    let mut ssid = None;
    for i in 0..count {
        // SAFETY: `list_base + 8 + i * WLAN_INFO_SIZE` is within the list buffer.
        let info = unsafe { list_base.add(8 + i * WLAN_INFO_SIZE) };
        // SAFETY: `WLAN_INFO_STATE` is within the info struct layout.
        let state = unsafe { read_u32(info, WLAN_INFO_STATE) };
        if state != WLAN_INTERFACE_STATE_CONNECTED {
            continue;
        }
        let guid = info;

        let mut data: *mut c_void = std::ptr::null_mut();
        let mut data_size: u32 = 0;
        // SAFETY: `handle`/`guid` are valid; `data`/`data_size` are valid out-params.
        let rc = unsafe {
            WlanQueryInterface(
                handle,
                guid,
                WLAN_INTF_OPCODE_CURRENT_CONNECTION,
                std::ptr::null_mut(),
                &mut data_size,
                &mut data,
                std::ptr::null_mut(),
            )
        };
        if rc != NO_ERROR || data.is_null() {
            continue;
        }

        // WLAN_CONNECTION_ATTRIBUTES: State@16 must be connected (1).
        // SAFETY: `WLAN_CONN_STATE` is within the connection-attributes layout.
        let conn_state = unsafe { read_u32(data as *const u8, WLAN_CONN_STATE) };
        if conn_state == WLAN_INTERFACE_STATE_CONNECTED {
            // CurrentConnection -> WLAN_ASSOCIATION_ATTRIBUTES:
            // bssType@0, Bssid(6)@8, Ssid.Length@32, Ssid.Data@36.
            // SAFETY: the association pointer field is readable within the attributes.
            let assoc = unsafe { read_ptr(data as *const u8, 16 + 4 + 4) };
            if !assoc.is_null() {
                // SAFETY: `bssType` is the first field of the association struct.
                let bss_type = unsafe { read_u32(assoc as *const u8, 0) };
                if bss_type == WLAN_BSS_DOT11 || bss_type == WLAN_BSS_DOT11_ADHOC {
                    // SAFETY: `WLAN_SSID_LEN` is within the association layout.
                    let ssid_len = unsafe { read_u32(assoc as *const u8, WLAN_SSID_LEN) } as usize;
                    // SAFETY: `WLAN_SSID_DATA` is within the association layout.
                    let ssid_data = unsafe { read_ptr(assoc as *const u8, WLAN_SSID_DATA) };
                    let ssid_data = ssid_data as *const u8;
                    if ssid_len > 0 && !ssid_data.is_null() {
                        // SAFETY: `ssid_data` is non-null and `ssid_len` bytes are readable.
                        let bytes = unsafe { std::slice::from_raw_parts(ssid_data, ssid_len) };
                        ssid = Some(String::from_utf8_lossy(bytes).to_string());
                        break;
                    }
                }
            }
        }
        // SAFETY: `data` was allocated by WlanQueryInterface and is freed here.
        unsafe { WlanFreeMemory(data) };
    }

    // SAFETY: `list` was allocated by WlanEnumInterfaces and is freed here.
    unsafe { WlanFreeMemory(list) };
    // SAFETY: `handle` was opened by WlanOpenHandle and is closed here.
    unsafe { WlanCloseHandle(handle, std::ptr::null_mut()) };
    ssid
}
