//! Raw Win32 FFI for network identity: adapter enumeration (iphlpapi
//! `GetAdaptersAddresses`), gateway MAC (iphlpapi `SendARP`), and the connected
//! Wi-Fi SSID (wlanapi). Ported from `src/OpenWire.Service/Engine/NetworkIdentity.cs`.
//!
//! `GetAdaptersAddresses` is used because .NET's `NetworkInterface` is backed by it,
//! so the adapter order and field values match the C# source exactly.

use std::ffi::c_void;

// ---------------------------------------------------------------------------
// Constants from the SDK headers (ipifcons.h, ifdef.h, ws2def.h, IPTypes.h)
// ---------------------------------------------------------------------------

/// `IF_TYPE_ETHERNET_CSMACD` (ipifcons.h:49).
pub const IF_TYPE_ETHERNET_CSMACD: u32 = 6;
/// `IF_TYPE_IEEE80211` (ipifcons.h:114), .NET `NetworkInterfaceType.Wireless80211`.
pub const IF_TYPE_IEEE80211: u32 = 71;
/// `IF_TYPE_SOFTWARE_LOOPBACK` (ipifcons.h:67).
pub const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;
/// `IF_TYPE_TUNNEL` (ipifcons.h:131).
pub const IF_TYPE_TUNNEL: u32 = 131;
/// `NET_IF_OPER_STATUS_UP` (ifdef.h:35).
pub const IF_OPER_STATUS_UP: u32 = 1;
/// `AF_INET` (ws2def.h:98).
const AF_INET: u32 = 2;
/// `GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_INCLUDE_GATEWAYS`
/// (IPTypes.h:403-409).
const GAA_FLAGS: u32 = 0x2 | 0x4 | 0x80;
/// `MAX_ADAPTER_ADDRESS_LENGTH` (IPTypes.h:38).
const MAX_ADAPTER_ADDRESS_LENGTH: usize = 8;
/// Returned by `GetAdaptersAddresses` when the buffer is too small.
const ERROR_BUFFER_OVERFLOW: u32 = 111;

// ---------------------------------------------------------------------------
// Raw SDK layouts (IPTypes.h, ws2def.h)
// ---------------------------------------------------------------------------

/// `SOCKET_ADDRESS` (ws2def.h:264): a `sockaddr` pointer plus its length.
#[repr(C)]
pub struct SocketAddress {
    pub lp_sockaddr: *const SockAddr,
    pub i_sockaddr_length: i32,
}

/// `SOCKADDR` (ws2def.h:246): address family plus 14 bytes of data.
#[repr(C)]
pub struct SockAddr {
    pub sa_family: u16,
    pub sa_data: [i8; 14],
}

/// `IP_ADAPTER_UNICAST_ADDRESS_LH` (IPTypes.h:113). Only the fields up to
/// `Address` matter; the rest is walked via `Length`.
#[repr(C)]
pub struct IpAdapterUnicastAddressLh {
    /// `union { ULONGLONG Alignment; struct { ULONG Length; DWORD Flags } }`.
    length: u32,
    flags: u32,
    next: *mut IpAdapterUnicastAddressLh,
    address: SocketAddress,
}

/// `IP_ADAPTER_GATEWAY_ADDRESS_LH` (IPTypes.h:234).
#[repr(C)]
pub struct IpAdapterGatewayAddressLh {
    /// `union { ULONGLONG Alignment; struct { ULONG Length; DWORD Reserved } }`.
    pub length: u32,
    pub reserved: u32,
    pub next: *mut IpAdapterGatewayAddressLh,
    pub address: SocketAddress,
}

/// `IP_ADAPTER_ADDRESSES_LH` (IPTypes.h:286-350). Declared in full through
/// `FirstGatewayAddress` so the `#[repr(C)]` layout matches the SDK exactly
/// (`size_of = 448`, `FirstGatewayAddress` at offset 208).
#[repr(C)]
pub struct IpAdapterAddressesLh {
    /// `union { ULONGLONG Alignment; struct { ULONG Length; ULONG IfIndex } }`.
    pub length: u32,
    /// `IfIndex` (IF_INDEX, ULONG).
    pub if_index: u32,
    pub next: *mut IpAdapterAddressesLh,
    pub adapter_name: *const i8,
    pub first_unicast_address: *mut IpAdapterUnicastAddressLh,
    /// FirstAnycastAddress, FirstMulticastAddress, FirstDnsServerAddress,
    /// DnsSuffix, Description — pointers into the buffer, not read by the port.
    first_anycast_address: *mut c_void,
    first_multicast_address: *mut c_void,
    first_dns_server_address: *mut c_void,
    dns_suffix: *const u16,
    description: *const u16,
    pub friendly_name: *const u16,
    pub physical_address: [u8; MAX_ADAPTER_ADDRESS_LENGTH],
    pub physical_address_length: u32,
    pub flags: u32,
    pub mtu: u32,
    pub if_type: u32,
    pub oper_status: u32,
    /// `Ipv6IfIndex` (IF_INDEX, ULONG).
    ipv6_if_index: u32,
    /// `ZoneIndices[16]` (ULONG each).
    zone_indices: [u32; 16],
    first_prefix: *mut c_void,
    transmit_link_speed: u64,
    receive_link_speed: u64,
    first_wins_server_address: *mut c_void,
    pub first_gateway_address: *mut IpAdapterGatewayAddressLh,
}

impl IpAdapterAddressesLh {
    /// Reads the NUL-terminated wide `FriendlyName` string.
    pub fn friendly_name_str(&self) -> String {
        if self.friendly_name.is_null() {
            return String::new();
        }
        // SAFETY: friendly_name points into the adapter buffer, NUL-terminated.
        let slice = unsafe { std::slice::from_raw_parts(self.friendly_name, 1024) };
        let end = slice.iter().position(|&w| w == 0).unwrap_or(slice.len());
        String::from_utf16_lossy(&slice[..end])
    }

    /// The IPv4 gateway address of the first gateway entry, or `None` when the
    /// adapter has no gateways.
    pub fn first_gateway_v4(&self) -> Option<[u8; 4]> {
        // Walk the gateway chain starting from FirstGatewayAddress.
        let mut node = self.first_gateway_address;
        while !node.is_null() {
            // SAFETY: node points inside the adapter buffer.
            let gw = unsafe { &*node };
            if !gw.address.lp_sockaddr.is_null() && gw.address.i_sockaddr_length >= 4 {
                // SAFETY: lp_sockaddr points at a sockaddr_in inside the buffer.
                let sa = unsafe { &*gw.address.lp_sockaddr };
                if sa.sa_family as u32 == AF_INET {
                    // sockaddr_in: family(2) + port(2) + addr(4); addr is at offset 4.
                    // SAFETY: the sockaddr_in has at least 8 bytes (family+port+addr).
                    let bytes = unsafe {
                        std::slice::from_raw_parts((sa as *const SockAddr).cast::<u8>().add(4), 4)
                    };
                    return Some([bytes[0], bytes[1], bytes[2], bytes[3]]);
                }
            }
            if gw.next.is_null() {
                break;
            }
            // SAFETY: node.next chains inside the same buffer.
            node = gw.next;
        }
        None
    }
}

/// Offset of `FirstGatewayAddress` inside `IP_ADAPTER_ADDRESSES_LH` — kept for
/// reference; the field is now declared directly in the struct.
///
/// Derived from the SDK layout (IPTypes.h:286-350):
///   union{ULONGLONG; struct{ULONG Length; ULONG IfIndex}}  -> 8
///   *Next                                                    -> 8  (off 8)
///   PCHAR AdapterName                                        -> 8  (off 16)
///   PIP_ADAPTER_UNICAST_ADDRESS_LH FirstUnicastAddress       -> 8  (off 24)
///   PIP_ADAPTER_ANYCAST_ADDRESS_XP FirstAnycastAddress       -> 8  (off 32)
///   PIP_ADAPTER_MULTICAST_ADDRESS_XP FirstMulticastAddress   -> 8  (off 40)
///   PIP_ADAPTER_DNS_SERVER_ADDRESS_XP FirstDnsServerAddress  -> 8  (off 48)
///   PWCHAR DnsSuffix                                         -> 8  (off 56)
///   PWCHAR Description                                       -> 8  (off 64)
///   PWCHAR FriendlyName                                      -> 8  (off 72)
///   BYTE PhysicalAddress[8]                                  -> 8  (off 80)
///   ULONG PhysicalAddressLength                              -> 4  (off 88)
///   ULONG Flags                                              -> 4  (off 92)
///   ULONG Mtu                                                -> 4  (off 96)
///   IFTYPE IfType                                            -> 4  (off 100)
///   IF_OPER_STATUS OperStatus                                -> 4  (off 104)
///   IF_INDEX Ipv6IfIndex                                     -> 4  (off 108)
///   ULONG ZoneIndices[16]                                    -> 64 (off 112)
///   PIP_ADAPTER_PREFIX_XP FirstPrefix                        -> 8  (off 176)
///   ULONG64 TransmitLinkSpeed                                -> 8  (off 184)
///   ULONG64 ReceiveLinkSpeed                                 -> 8  (off 192)
///   PIP_ADAPTER_WINS_SERVER_ADDRESS_LH FirstWinsServerAddress -> 8 (off 200)
///   PIP_ADAPTER_GATEWAY_ADDRESS_LH FirstGatewayAddress       -> 8  (off 208)
///
/// `IP_ADAPTER_GATEWAY_ADDRESS_LH` layout (IPTypes.h:234-244):
///   union{ULONGLONG; struct{ULONG Length; DWORD Reserved}}   -> 8  (off 0)
///   *Next                                                     -> 8  (off 8)
///   SOCKET_ADDRESS Address                                    ->12  (off 16)
///     .lp_sockaddr                                             -> 8  (off 16)
///     .i_sockaddr_length                                       -> 4  (off 24)
const _OFF_FIRST_GATEWAY_ADDRESS: usize = 208;

/// One adapter as seen by the port, mirroring the fields `NetworkIdentity.cs`
/// reads from `NetworkInterface`.
pub struct AdapterInfo {
    /// `IfIndex` (IF_INDEX, ULONG).
    pub if_index: u32,
    /// `NetworkInterface.Id` fallback: the interface index as a decimal string.
    pub id: String,
    /// `NetworkInterface.Name` (`FriendlyName`).
    pub name: String,
    /// `NetworkInterface.OperationalStatus == OperationalStatus.Up`.
    pub operational_status_up: bool,
    /// `NetworkInterface.NetworkInterfaceType` (`IfType`).
    pub if_type: u32,
    /// `NetworkInterface.GetPhysicalAddress()` (MAC bytes).
    pub physical_address: Vec<u8>,
    /// The first IPv4 gateway address (4 bytes), or `None` when absent.
    pub first_gateway_v4: Option<[u8; 4]>,
}

// ---------------------------------------------------------------------------
// GetAdaptersAddresses (iphlpapi)
// ---------------------------------------------------------------------------

#[link(name = "iphlpapi")]
// SAFETY: iphlpapi is linked at build time; the declaration matches the SDK signature.
unsafe extern "system" {
    /// Raw entry point used by the staged tests; also used internally.
    pub fn GetAdaptersAddresses(
        family: u32,
        flags: u32,
        reserved: *mut c_void,
        adapter_addresses: *mut IpAdapterAddressesLh,
        size_pointer: *mut u32,
    ) -> u32;
}

/// Low-level raw call exposing the FFI entry point for tests.
pub fn get_adapters_addresses_raw(buf: *mut u8, size: &mut u32) -> u32 {
    // SAFETY: buf points to a valid allocation of at least *size bytes,
    // size points to a valid u32, and null_mut is a valid DNS server list.
    unsafe {
        GetAdaptersAddresses(
            AF_INET,
            GAA_FLAGS,
            std::ptr::null_mut(),
            buf as *mut IpAdapterAddressesLh,
            size,
        )
    }
}

/// Enumerates adapters with `GetAdaptersAddresses`, growing the buffer on
/// overflow. Returns `Err(())` when the API fails outright.
#[allow(clippy::result_unit_err)]
pub fn get_adapters_addresses() -> Result<Vec<AdapterInfo>, ()> {
    let mut size: u32 = 16 * 1024;
    loop {
        // Aligned to 8 bytes: the leading union of IP_ADAPTER_ADDRESSES_LH
        // requires 8-byte alignment, but Vec<u8> only guarantees align 1.
        let layout = std::alloc::Layout::from_size_align(size as usize, 8).unwrap();
        // SAFETY: layout has non-zero size; alloc returns a valid pointer or null.
        let buf = unsafe { std::alloc::alloc(layout) };
        if buf.is_null() {
            return Err(());
        }
        // SAFETY: buf is initialized to `size` bytes; GetAdaptersAddresses writes at
        // most `size` bytes and updates `size` on ERROR_BUFFER_OVERFLOW.
        let (rc,) = unsafe {
            (GetAdaptersAddresses(
                AF_INET,
                GAA_FLAGS,
                std::ptr::null_mut(),
                buf as *mut IpAdapterAddressesLh,
                &mut size,
            ),)
        };
        if rc == 0 {
            let mut adapters = Vec::new();
            let mut cursor = buf as *mut IpAdapterAddressesLh;
            while !cursor.is_null() {
                // SAFETY: cursor points into `buf`, laid out as IpAdapterAddressesLh.
                let info = unsafe { &*cursor };
                adapters.push(adapter_from_raw(info));
                cursor = info.next;
            }
            // SAFETY: buf was allocated with `layout` and is no longer in use.
            unsafe { std::alloc::dealloc(buf, layout) };
            return Ok(adapters);
        }
        // SAFETY: buf was allocated with `layout` and is no longer in use.
        unsafe { std::alloc::dealloc(buf, layout) };
        if rc != ERROR_BUFFER_OVERFLOW {
            return Err(());
        }
        size = size.saturating_mul(2).max(16 * 1024);
    }
}

/// Reads one raw adapter entry into the port's representation.
fn adapter_from_raw(raw: &IpAdapterAddressesLh) -> AdapterInfo {
    // IfIndex is the second ULONG in the leading union (after Length).
    let if_index = {
        let base = raw as *const IpAdapterAddressesLh as *const u8;
        // SAFETY: IfIndex sits at offset 4, within the leading union.
        let ptr = unsafe { base.add(4) } as *const u32;
        // SAFETY: the slot is initialized by GetAdaptersAddresses.
        unsafe { *ptr }
    };
    let physical_len = usize::min(
        raw.physical_address_length as usize,
        MAX_ADAPTER_ADDRESS_LENGTH,
    );
    AdapterInfo {
        if_index,
        id: if_index.to_string(),
        name: raw.friendly_name_str(),
        operational_status_up: raw.oper_status == IF_OPER_STATUS_UP,
        if_type: raw.if_type,
        physical_address: raw.physical_address[..physical_len].to_vec(),
        first_gateway_v4: raw.first_gateway_v4(),
    }
}

// ---------------------------------------------------------------------------
// Gateway MAC: SendARP (iphlpapi)
// ---------------------------------------------------------------------------

#[link(name = "iphlpapi")]
// SAFETY: iphlpapi is linked at build time; the declaration matches the SDK signature.
unsafe extern "system" {
    fn SendARP(dest_ip: u32, src_ip: u32, mac_addr: *mut u8, mac_addr_len: *mut u32) -> i32;
}

/// Resolves `dest` to a MAC address, returning `"XX-XX-XX-XX-XX-XX"` like the C#
/// `GatewayMac`, or `None` when SendARP fails or returns an all-zero MAC.
pub fn gateway_mac(dest: [u8; 4]) -> Option<String> {
    let mut mac = [0u8; 6];
    let mut len: u32 = 6;
    let dest_u32 = u32::from_le_bytes(dest);
    // SAFETY: mac and len are valid for the call; SendARP writes at most 6 bytes.
    let (rc,) = unsafe { (SendARP(dest_u32, 0, mac.as_mut_ptr(), &mut len),) };
    if rc != 0 || len < 6 || mac.iter().all(|&b| b == 0) {
        return None;
    }
    Some(mac_string(&mac))
}

/// Builds the `"XX-XX-XX-XX-XX-XX"` MAC string from 6 bytes.
pub fn mac_string(mac: &[u8]) -> String {
    mac.iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join("-")
}

// ---------------------------------------------------------------------------
// WLAN API (wlanapi) — SSID of the connected wireless interface
// ---------------------------------------------------------------------------

/// `WLAN_INTF_OPCODE_CURRENT_CONNECTION`.
const WLAN_INTF_OPCODE_CURRENT_CONNECTION: u32 = 7;
/// `wlan_interface_state_connected`.
const WLAN_INTERFACE_STATE_CONNECTED: u32 = 1;

/// `WLAN_INTERFACE_INFO`: GUID, description (256 wide chars), state.
#[repr(C)]
struct WlanInterfaceInfo {
    interface_guid: [u8; 16],
    str_interface_description: [u16; 256],
    is_state: u32,
}

/// Truncated `WLAN_CONNECTION_ATTRIBUTES` up to the association SSID — the fields
/// past the SSID are not read, so the shorter layout is sufficient.
#[repr(C)]
struct WlanConnectionAttributesHead {
    is_state: u32,
    wlan_connection_mode: u32,
    str_profile_name: [u16; 256],
    dot11_ssid_length: u32,
    uc_ssid: [u8; 32],
}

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
        client_handle: *mut c_void,
        reserved: *mut c_void,
        interface_list: *mut *mut c_void,
    ) -> u32;
    fn WlanQueryInterface(
        client_handle: *mut c_void,
        interface_guid: *const [u8; 16],
        opcode: u32,
        reserved: *mut c_void,
        data_size: *mut u32,
        data: *mut *mut c_void,
        value_type: *mut c_void,
    ) -> u32;
    fn WlanFreeMemory(memory: *mut c_void);
    fn WlanCloseHandle(client_handle: *mut c_void, reserved: *mut c_void) -> u32;
}

/// Returns the SSID of the first connected wireless interface, or `None` when the
/// API fails, no interface is connected, or the SSID is empty.
pub fn try_get_ssid() -> Option<String> {
    let mut negotiated: u32 = 0;
    let mut client: *mut c_void = std::ptr::null_mut();
    // SAFETY: client is initialized; the API writes the handle on success.
    let (open_rc,) = unsafe {
        (WlanOpenHandle(
            2,
            std::ptr::null_mut(),
            &mut negotiated,
            &mut client,
        ),)
    };
    if open_rc != 0 {
        return None;
    }

    let mut list: *mut c_void = std::ptr::null_mut();
    // SAFETY: list is initialized; the API writes the list pointer on success.
    let (enum_rc,) = unsafe { (WlanEnumInterfaces(client, std::ptr::null_mut(), &mut list),) };
    if enum_rc != 0 || list.is_null() {
        // SAFETY: client was opened by WlanOpenHandle.
        let (_,) = unsafe { (WlanCloseHandle(client, std::ptr::null_mut()),) };
        return None;
    }

    let mut ssid: Option<String> = None;
    // SAFETY: list points to WLAN_INTERFACE_INFO_LIST; dwNumberOfItems and dwIndex
    // precede the entries, exactly as the C# reads them.
    let (count,) = unsafe { (*(list as *const u32),) };
    // SAFETY: `list` is WlanFreeMemory-able and the interface entries start at
    // offset 8 (after the 4-byte interface count).
    let entries: *const WlanInterfaceInfo = unsafe {
        // SAFETY: `list` is WlanFreeMemory-able; entries start 8 bytes in.
        (list as *const u8).add(8) as *const WlanInterfaceInfo
    };
    for i in 0..count as usize {
        // SAFETY: entries are contiguous WlanInterfaceInfo records inside `list`.
        let info = unsafe { &*entries.add(i) };
        if info.is_state != WLAN_INTERFACE_STATE_CONNECTED {
            continue;
        }
        let mut data_size: u32 = 0;
        let mut data: *mut c_void = std::ptr::null_mut();
        // SAFETY: client is open; data is initialized by the call.
        let (query_rc,) = unsafe {
            (WlanQueryInterface(
                client,
                &info.interface_guid,
                WLAN_INTF_OPCODE_CURRENT_CONNECTION,
                std::ptr::null_mut(),
                &mut data_size,
                &mut data,
                std::ptr::null_mut(),
            ),)
        };
        if query_rc != 0 || data.is_null() {
            continue;
        }
        // SAFETY: data points to a WLAN_CONNECTION_ATTRIBUTES buffer.
        let conn = unsafe { &*(data as *const WlanConnectionAttributesHead) };
        let len = usize::min(conn.dot11_ssid_length as usize, 32);
        if len > 0 {
            ssid = Some(String::from_utf8_lossy(&conn.uc_ssid[..len]).into_owned());
        }
        // SAFETY: data was allocated by WlanQueryInterface.
        let (_,) = unsafe { (WlanFreeMemory(data),) };
        if ssid.is_some() {
            break;
        }
    }

    // SAFETY: list was allocated by WlanEnumInterfaces.
    let (_,) = unsafe { (WlanFreeMemory(list),) };
    // SAFETY: client was opened by WlanOpenHandle.
    let (_,) = unsafe { (WlanCloseHandle(client, std::ptr::null_mut()),) };
    ssid.filter(|s| !s.is_empty())
}
