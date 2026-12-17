use std::ffi::c_void;

const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

#[link(name = "kernel32")]
extern "system" {
    fn OpenProcess(access: u32, inherit_handle: i32, process_id: u32) -> *mut c_void;
    fn QueryFullProcessImageNameW(
        process: *mut c_void,
        flags: u32,
        exe_name: *mut u16,
        size: *mut u32,
    ) -> i32;
    fn CloseHandle(handle: *mut c_void) -> i32;
    fn GetLastError() -> u32;
}

/// Return the full image path for a PID, or None if it can't be read.
/// Port of `ProcessNative.GetProcessImagePath`.
pub fn get_process_image_path(pid: i64) -> Option<String> {
    if pid <= 0 {
        return None;
    }
    let handle = unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION,
            0,
            pid as u32,
        )
    };
    if handle.is_null() {
        return None;
    }
    let result = query_image_path(handle);
    unsafe {
        CloseHandle(handle);
    }
    result
}

fn query_image_path(handle: *mut c_void) -> Option<String> {
    let mut capacity: u32 = 1024;
    loop {
        let mut buffer = vec![0u16; capacity as usize];
        let mut size = capacity;
        let ok = unsafe {
            QueryFullProcessImageNameW(handle, 0, buffer.as_mut_ptr(), &mut size)
        };
        if ok != 0 {
            buffer.truncate(size as usize);
            return Some(String::from_utf16_lossy(&buffer));
        }
        if unsafe { GetLastError() } != ERROR_INSUFFICIENT_BUFFER || capacity >= 32_768 {
            return None;
        }
        capacity *= 2;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn own_process_path_resolves() {
        let path = get_process_image_path(std::process::id() as i64).expect("own pid path");
        assert!(path.to_lowercase().ends_with(".exe"), "path: {path}");
        assert_eq!(get_process_image_path(0), None);
        assert_eq!(get_process_image_path(-3), None);
    }
}
