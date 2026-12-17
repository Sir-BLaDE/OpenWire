use std::ffi::c_void;

#[link(name = "advapi32")]
extern "system" {
    fn RegOpenKeyExW(
        key: usize,
        sub_key: *const u16,
        options: u32,
        sam_desired: u32,
        result_key: *mut usize,
    ) -> i32;
    fn RegQueryValueExW(
        key: usize,
        value_name: *const u16,
        reserved: *mut c_void,
        value_type: *mut u32,
        data: *mut u8,
        data_len: *mut u32,
    ) -> i32;
    fn RegCloseKey(key: usize) -> i32;
    fn RegSetValueExW(
        key: usize,
        value_name: *const u16,
        reserved: u32,
        value_type: u32,
        data: *const u8,
        data_len: u32,
    ) -> i32;
    fn RegDeleteValueW(key: usize, value_name: *const u16) -> i32;
    fn RegCreateKeyExW(
        key: usize,
        sub_key: *const u16,
        reserved: u32,
        class: *const u16,
        options: u32,
        sam_desired: u32,
        security_attributes: *mut c_void,
        result_key: *mut usize,
        disposition: *mut u32,
    ) -> i32;
}

const KEY_SET_VALUE: u32 = 0x0002;

/// Create-or-open a key for writing. Returns handle or 0.
fn open_key_for_write(root: usize, sub_key_path: &str) -> usize {
    let wide = wide(sub_key_path);
    let mut key: usize = 0;
    let rc = unsafe {
        RegCreateKeyExW(
            root,
            wide.as_ptr(),
            0,
            std::ptr::null(),
            0,
            KEY_SET_VALUE,
            std::ptr::null_mut(),
            &mut key,
            std::ptr::null_mut(),
        )
    };
    if rc != 0 {
        0
    } else {
        key
    }
}

/// Set a REG_SZ value. True on success.
pub fn set_string_value(root: usize, sub_key_path: &str, value_name: &str, value: &str) -> bool {
    let key = open_key_for_write(root, sub_key_path);
    if key == 0 {
        return false;
    }
    let name_wide = wide(value_name);
    let mut data_wide: Vec<u16> = value.encode_utf16().collect();
    data_wide.push(0);
    let bytes: Vec<u8> = data_wide
        .iter()
        .flat_map(|u| u.to_le_bytes())
        .collect();
    let rc = unsafe {
        RegSetValueExW(
            key,
            name_wide.as_ptr(),
            0,
            REG_SZ,
            bytes.as_ptr(),
            bytes.len() as u32,
        )
    };
    unsafe {
        RegCloseKey(key);
    }
    rc == 0
}

/// Delete a value. True on success (or already absent handled by caller checks).
pub fn delete_value(root: usize, sub_key_path: &str, value_name: &str) -> bool {
    let key = open_key_for_write(root, sub_key_path);
    if key == 0 {
        return false;
    }
    let name_wide = wide(value_name);
    let rc = unsafe { RegDeleteValueW(key, name_wide.as_ptr()) };
    unsafe {
        RegCloseKey(key);
    }
    rc == 0
}

pub const HKEY_LOCAL_MACHINE: usize = 0x8000_0002usize;
pub const HKEY_CURRENT_USER: usize = 0x8000_0001usize;
const KEY_QUERY_VALUE: u32 = 0x0001;
const ERROR_SUCCESS: i32 = 0;
const REG_SZ: u32 = 1;
const REG_EXPAND_SZ: u32 = 2;
const REG_MULTI_SZ: u32 = 7;

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Read a string registry value (REG_SZ/REG_EXPAND_SZ decoded as UTF-16LE;
/// REG_MULTI_SZ joined with '\n'). None on any failure.
pub fn read_string_value(root: usize, sub_key_path: &str, value_name: &str) -> Option<String> {
    let path_wide = wide(sub_key_path);
    let mut key: usize = 0;
    let rc = unsafe {
        RegOpenKeyExW(root, path_wide.as_ptr(), 0, KEY_QUERY_VALUE, &mut key)
    };
    if rc != ERROR_SUCCESS || key == 0 {
        return None;
    }
    let result = read_string_value_open_key(key, value_name);
    unsafe {
        RegCloseKey(key);
    }
    result
}

fn read_string_value_open_key(key: usize, value_name: &str) -> Option<String> {
    let name_wide = wide(value_name);
    let mut value_type: u32 = 0;
    let mut data_len: u32 = 0;
    let rc = unsafe {
        RegQueryValueExW(
            key,
            name_wide.as_ptr(),
            std::ptr::null_mut(),
            &mut value_type,
            std::ptr::null_mut(),
            &mut data_len,
        )
    };
    if rc != ERROR_SUCCESS || data_len == 0 {
        return None;
    }
    let mut buffer = vec![0u8; data_len as usize];
    let rc = unsafe {
        RegQueryValueExW(
            key,
            name_wide.as_ptr(),
            std::ptr::null_mut(),
            &mut value_type,
            buffer.as_mut_ptr(),
            &mut data_len,
        )
    };
    if rc != ERROR_SUCCESS {
        return None;
    }
    buffer.truncate(data_len as usize);
    match value_type {
        REG_SZ | REG_EXPAND_SZ => {
            let units: Vec<u16> = buffer
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            Some(
                String::from_utf16_lossy(&units)
                    .trim_matches('\0')
                    .to_string(),
            )
        }
        REG_MULTI_SZ => {
            let units: Vec<u16> = buffer
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            let joined = units
                .split(|u| *u == 0)
                .filter(|part| !part.is_empty())
                .map(|part| String::from_utf16_lossy(part))
                .collect::<Vec<_>>()
                .join("\n");
            Some(joined)
        }
        _ => None,
    }
}

/// Read a DWORD registry value. None on any failure.
pub fn read_dword_value(root: usize, sub_key_path: &str, value_name: &str) -> Option<u32> {
    let path_wide = wide(sub_key_path);
    let mut key: usize = 0;
    let rc = unsafe { RegOpenKeyExW(root, path_wide.as_ptr(), 0, KEY_QUERY_VALUE, &mut key) };
    if rc != ERROR_SUCCESS || key == 0 {
        return None;
    }
    let name_wide = wide(value_name);
    let mut value_type: u32 = 0;
    let mut data: u32 = 0;
    let mut data_len: u32 = 4;
    let rc = unsafe {
        RegQueryValueExW(
            key,
            name_wide.as_ptr(),
            std::ptr::null_mut(),
            &mut value_type,
            &mut data as *mut u32 as *mut u8,
            &mut data_len,
        )
    };
    unsafe {
        RegCloseKey(key);
    }
    if rc == ERROR_SUCCESS && value_type == 4 {
        Some(data)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpu_name_registry_read() {
        let name = read_string_value(
            HKEY_LOCAL_MACHINE,
            r"HARDWARE\DESCRIPTION\System\CentralProcessor\0",
            "ProcessorNameString",
        );
        assert!(name.is_some_and(|n| !n.trim().is_empty()));
    }
}
