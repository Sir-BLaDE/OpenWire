use std::ffi::c_void;

#[link(name = "wlanapi")]
extern "system" {
    fn WlanOpenHandle(
        client_version: u32,
        reserved: *mut c_void,
        negotiated_version: *mut u32,
        client_handle: *mut *mut c_void,
    ) -> u32;
    fn WlanEnumInterfaces(client: *mut c_void, reserved: *mut c_void, list: *mut *mut c_void) -> u32;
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
const WLAN_INFO_GUID: usize = 0;
const WLAN_INFO_STATE: usize = 16 + 256 * 2;
const WLAN_INFO_SIZE: usize = WLAN_INFO_STATE + 4;
// WLAN_CONNECTION_ATTRIBUTES_HEAD offsets.
const CONN_SSID_LENGTH: usize = 8 + 256 * 2;
const CONN_SSID: usize = CONN_SSID_LENGTH + 4;

/// SSID of the connected wireless interface, if any. Port of the wlanapi
/// half of `NetworkIdentity.TryGetSsid`. Fully guarded: None on any failure.
pub fn try_get_ssid() -> Option<String> {
    unsafe {
        let mut client: *mut c_void = std::ptr::null_mut();
        if WlanOpenHandle(2, std::ptr::null_mut(), std::ptr::null_mut(), &mut client) != 0
            || client.is_null()
        {
            return None;
        }
        let result = try_get_ssid_with_client(client);
        WlanCloseHandle(client, std::ptr::null_mut());
        result
    }
}

fn try_get_ssid_with_client(client: *mut c_void) -> Option<String> {
    unsafe {
        let mut list: *mut c_void = std::ptr::null_mut();
        if WlanEnumInterfaces(client, std::ptr::null_mut(), &mut list) != 0 || list.is_null() {
            return None;
        }
        let result = ssid_from_list(client, list);
        WlanFreeMemory(list);
        result
    }
}

fn ssid_from_list(client: *mut c_void, list: *mut c_void) -> Option<String> {
    unsafe {
        let count = u32::from_ne_bytes(std::ptr::read(list as *const [u8; 4])) as usize;
        let first = (list as *const u8).add(8);
        for i in 0..count {
            let info = first.add(i * WLAN_INFO_SIZE);
            let state = u32::from_ne_bytes(std::ptr::read(info.add(WLAN_INFO_STATE) as *const [u8; 4]));
            if state != WLAN_INTERFACE_STATE_CONNECTED {
                continue;
            }
            let mut data: *mut c_void = std::ptr::null_mut();
            let mut data_size: u32 = 0;
            let rc = WlanQueryInterface(
                client,
                info.add(WLAN_INFO_GUID),
                WLAN_INTF_OPCODE_CURRENT_CONNECTION,
                std::ptr::null_mut(),
                &mut data_size,
                &mut data,
                std::ptr::null_mut(),
            );
            if rc != 0 || data.is_null() {
                continue;
            }
            let ssid = read_ssid(data as *const u8);
            WlanFreeMemory(data);
            if let Some(ssid) = ssid {
                if !ssid.is_empty() {
                    return Some(ssid);
                }
            }
        }
        None
    }
}

fn read_ssid(data: *const u8) -> Option<String> {
    unsafe {
        let len = u32::from_ne_bytes(std::ptr::read(data.add(CONN_SSID_LENGTH) as *const [u8; 4])) as usize;
        let len = len.min(32);
        if len == 0 {
            return None;
        }
        let bytes = std::slice::from_raw_parts(data.add(CONN_SSID), len);
        Some(String::from_utf8_lossy(bytes).into_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssid_probe_never_crashes() {
        // May be None on a wired-only machine; must not crash either way.
        let _ = try_get_ssid();
    }
}
