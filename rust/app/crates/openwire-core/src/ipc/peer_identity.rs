use std::ffi::c_void;
use std::path::Path;

#[derive(Debug, Clone, PartialEq)]
pub struct IpcPeerProcessInfo {
    pub process_id: i64,
    pub image_path: String,
    pub user_sid: String,
    pub user_name: String,
    pub is_elevated: bool,
}

const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
const TOKEN_QUERY: u32 = 0x0008;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
const TOKEN_USER: u32 = 1;
const TOKEN_ELEVATION: u32 = 20;

#[link(name = "kernel32")]
extern "system" {
    fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut c_void;
    fn CloseHandle(handle: *mut c_void) -> i32;
    fn QueryFullProcessImageNameW(
        process: *mut c_void,
        flags: u32,
        name: *mut u16,
        size: *mut u32,
    ) -> i32;
    fn GetNamedPipeClientProcessId(pipe: *mut c_void, pid: *mut u32) -> i32;
    fn GetNamedPipeServerProcessId(pipe: *mut c_void, pid: *mut u32) -> i32;
    fn GetLastError() -> u32;
}

#[link(name = "advapi32")]
extern "system" {
    fn OpenProcessToken(
        process: *mut c_void,
        desired_access: u32,
        token: *mut *mut c_void,
    ) -> i32;
    fn GetTokenInformation(
        token: *mut c_void,
        class: u32,
        buffer: *mut c_void,
        buffer_len: u32,
        return_len: *mut u32,
    ) -> i32;
    fn LookupAccountSidW(
        system_name: *const u16,
        sid: *const u8,
        name: *mut u16,
        name_len: *mut u32,
        referenced_domain: *mut u16,
        domain_len: *mut u32,
        account_type: *mut u32,
    ) -> i32;
}

/// Identity of the process at the other end of a pipe handle.
pub fn try_get_client_process_info(pipe_handle: usize) -> Option<IpcPeerProcessInfo> {
    let mut pid: u32 = 0;
    let ok = unsafe {
        GetNamedPipeClientProcessId(pipe_handle as *mut c_void, &mut pid)
    };
    if ok == 0 || pid > i32::MAX as u32 {
        return None;
    }
    try_get_process_info(pid as i64)
}

pub fn try_get_server_process_info(pipe_handle: usize) -> Option<IpcPeerProcessInfo> {
    let mut pid: u32 = 0;
    let ok = unsafe {
        GetNamedPipeServerProcessId(pipe_handle as *mut c_void, &mut pid)
    };
    if ok == 0 || pid > i32::MAX as u32 {
        return None;
    }
    try_get_process_info(pid as i64)
}

pub fn try_get_process_info(process_id: i64) -> Option<IpcPeerProcessInfo> {
    if process_id <= 0 {
        return None;
    }
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, process_id as u32) };
    if process.is_null() {
        return None;
    }
    let result = try_get_process_info_open(process, process_id);
    unsafe {
        CloseHandle(process);
    }
    result
}

fn try_get_process_info_open(
    process: *mut c_void,
    process_id: i64,
) -> Option<IpcPeerProcessInfo> {
    // Image path.
    let mut capacity: u32 = 1024;
    let image_path = loop {
        let mut buffer = vec![0u16; capacity as usize];
        let mut size = capacity;
        let ok = unsafe {
            QueryFullProcessImageNameW(process, 0, buffer.as_mut_ptr(), &mut size)
        };
        if ok != 0 {
            buffer.truncate(size as usize);
            break String::from_utf16_lossy(&buffer);
        }
        if unsafe { GetLastError() } != ERROR_INSUFFICIENT_BUFFER || capacity >= 32_768 {
            return None;
        }
        capacity *= 2;
    };
    let mut token: *mut c_void = std::ptr::null_mut();
    let ok = unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) };
    if ok == 0 || token.is_null() {
        return None;
    }
    let result = read_token_info(token, process_id, image_path);
    unsafe {
        CloseHandle(token);
    }
    result
}

fn read_token_info(
    token: *mut c_void,
    process_id: i64,
    image_path: String,
) -> Option<IpcPeerProcessInfo> {
    let (sid_string, user_name) = try_read_user(token)?;
    let elevated = try_read_elevation(token)?;
    Some(IpcPeerProcessInfo {
        process_id,
        image_path,
        user_sid: sid_string,
        user_name,
        is_elevated: elevated,
    })
}

fn try_read_user(token: *mut c_void) -> Option<(String, String)> {
    let mut needed: u32 = 0;
    let ok = unsafe {
        GetTokenInformation(token, TOKEN_USER, std::ptr::null_mut(), 0, &mut needed)
    };
    if needed == 0 || (ok == 0 && unsafe { GetLastError() } != ERROR_INSUFFICIENT_BUFFER) {
        // Still proceed if a size was reported.
        if needed == 0 {
            return None;
        }
    }
    let mut buffer = vec![0u8; needed as usize];
    let ok = unsafe {
        GetTokenInformation(
            token,
            TOKEN_USER,
            buffer.as_mut_ptr() as *mut c_void,
            needed,
            &mut needed,
        )
    };
    if ok == 0 {
        return None;
    }
    // TOKEN_USER { SID_AND_ATTRIBUTES User }: Sid pointer at offset 0.
    let sid_ptr = usize::from_le_bytes(buffer[0..8].try_into().unwrap());
    if sid_ptr == 0 {
        return None;
    }
    let sid_bytes = sid_bytes(sid_ptr);
    let sid_string = sid_to_string(&sid_bytes)?;
    let name = lookup_account_name(&sid_bytes).unwrap_or_else(|| sid_string.clone());
    Some((sid_string, name))
}

fn try_read_elevation(token: *mut c_void) -> Option<bool> {
    let mut buffer = [0u8; 4];
    let mut returned: u32 = 0;
    let ok = unsafe {
        GetTokenInformation(
            token,
            TOKEN_ELEVATION,
            buffer.as_mut_ptr() as *mut c_void,
            4,
            &mut returned,
        )
    };
    let _ = returned;
    if ok == 0 {
        return None;
    }
    Some(i32::from_le_bytes(buffer) != 0)
}

fn sid_bytes(sid_ptr: usize) -> Vec<u8> {
    unsafe {
        let revision = *(sid_ptr as *const u8);
        let _ = revision;
        let count = *(sid_ptr as *const u8).add(1) as usize;
        let len = 8 + count * 4;
        std::slice::from_raw_parts(sid_ptr as *const u8, len).to_vec()
    }
}

fn sid_to_string(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 8 {
        return None;
    }
    let revision = bytes[0];
    let count = bytes[1] as usize;
    if bytes.len() < 8 + count * 4 {
        return None;
    }
    let authority = bytes[2..8].iter().fold(0u64, |acc, b| (acc << 8) | *b as u64);
    let mut out = format!("S-{revision}-{authority}");
    for i in 0..count {
        let sub = u32::from_le_bytes(bytes[8 + i * 4..12 + i * 4].try_into().unwrap());
        out.push_str(&format!("-{sub}"));
    }
    Some(out)
}

fn lookup_account_name(sid_bytes: &[u8]) -> Option<String> {
    let mut name_len: u32 = 0;
    let mut domain_len: u32 = 0;
    let mut account_type: u32 = 0;
    let first = unsafe {
        LookupAccountSidW(
            std::ptr::null(),
            sid_bytes.as_ptr(),
            std::ptr::null_mut(),
            &mut name_len,
            std::ptr::null_mut(),
            &mut domain_len,
            &mut account_type,
        )
    };
    if first != 0 || name_len == 0 {
        return None;
    }
    let mut name = vec![0u16; name_len as usize];
    let mut domain = vec![0u16; domain_len.max(1) as usize];
    let ok = unsafe {
        LookupAccountSidW(
            std::ptr::null(),
            sid_bytes.as_ptr(),
            name.as_mut_ptr(),
            &mut name_len,
            domain.as_mut_ptr(),
            &mut domain_len,
            &mut account_type,
        )
    };
    if ok == 0 {
        return None;
    }
    name.truncate((name_len as usize).saturating_sub(1));
    Some(String::from_utf16_lossy(&name))
}

/// Lexical full-path equality (case-insensitive), mirroring `PathsEqual`.
pub fn paths_equal(left: &str, right: &str) -> bool {
    match (absolutize(left), absolutize(right)) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
}

fn absolutize(path: &str) -> Option<String> {
    let p = Path::new(path);
    let joined = if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir().ok()?.join(p)
    };
    let mut out = PathBuf::new();
    for comp in joined.components() {
        match comp {
            std::path::Component::Prefix(prefix) => out.push(prefix.as_os_str()),
            std::path::Component::RootDir => out.push(Path::new("/")),
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                out.pop();
            }
            std::path::Component::Normal(name) => out.push(name),
        }
    }
    Some(out.to_string_lossy().to_lowercase())
}

use std::path::PathBuf;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn own_process_identity() {
        let info = try_get_process_info(std::process::id() as i64).expect("own identity");
        assert!(info.image_path.to_lowercase().ends_with(".exe"), "{info:?}");
        assert!(info.user_sid.starts_with("S-1-5-"), "{info:?}");
        // Domain/user SIDs are S-1-5-21-<a>-<b>-<c>-<rid>: guards against
        // byte-swapped sub-authority parsing.
        let parts: Vec<&str> = info.user_sid.split('-').collect();
        assert_eq!(parts.len(), 8, "{info:?}");
        assert_eq!(parts[3], "21", "{info:?}");
        assert!(!info.user_name.is_empty());
    }

    #[test]
    fn sid_roundtrip_and_paths() {
        // S-1-5-32-544 (Administrators); sub-authorities are little-endian.
        let bytes: [u8; 16] = [
            1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 32, 2, 0, 0,
        ];
        assert_eq!(sid_to_string(&bytes).unwrap(), "S-1-5-32-544");
        assert!(paths_equal(r"C:\Apps\..\Apps\chrome.exe", "c:/apps/chrome.exe"));
        assert!(!paths_equal(r"C:\Apps\chrome.exe", r"C:\Apps\firefox.exe"));
    }
}
