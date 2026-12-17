use std::ffi::c_void;

#[link(name = "version")]
extern "system" {
    fn GetFileVersionInfoSizeW(file_name: *const u16, handle: *mut u32) -> u32;
    fn GetFileVersionInfoW(
        file_name: *const u16,
        handle: u32,
        buffer_len: u32,
        buffer: *mut c_void,
    ) -> i32;
    fn VerQueryValueW(
        block: *const c_void,
        sub_block: *const u16,
        buffer: *mut *mut c_void,
        length: *mut u32,
    ) -> i32;
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VersionInfo {
    pub product_name: String,
    pub file_description: String,
    pub file_version: String,
    pub product_version: String,
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn query_raw<'a>(block: *const c_void, sub_block: &str) -> Option<(*const u16, u32)> {
    let sub_wide = wide(sub_block);
    let mut ptr: *mut c_void = std::ptr::null_mut();
    let mut len: u32 = 0;
    let ok = unsafe { VerQueryValueW(block, sub_wide.as_ptr(), &mut ptr, &mut len) };
    if ok == 0 || ptr.is_null() {
        return None;
    }
    Some((ptr as *const u16, len))
}

fn query_string(block: *const c_void, lang: u16, codepage: u16, name: &str) -> Option<String> {
    let sub = format!(r"\StringFileInfo\{lang:04x}{codepage:04x}\{name}");
    let (ptr, len) = query_raw(block, &sub)?;
    if len == 0 {
        return None;
    }
    let slice = unsafe { std::slice::from_raw_parts(ptr, len as usize) };
    let text = String::from_utf16_lossy(slice);
    let trimmed = text.trim_matches('\0').trim().to_string();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
}

fn first_string(block: *const c_void, candidates: &[(u16, u16)], name: &str) -> String {
    for &(lang, cp) in candidates {
        if let Some(value) = query_string(block, lang, cp, name) {
            return value;
        }
    }
    String::new()
}

/// Read the PE version resource strings (like `FileVersionInfo.GetVersionInfo`).
pub fn get_version_info(path: &str) -> Option<VersionInfo> {
    let wide_name = wide(path);
    let size = unsafe { GetFileVersionInfoSizeW(wide_name.as_ptr(), std::ptr::null_mut()) };
    if size == 0 {
        return None;
    }
    let mut buffer = vec![0u8; size as usize];
    let ok = unsafe {
        GetFileVersionInfoW(
            wide_name.as_ptr(),
            0,
            size,
            buffer.as_mut_ptr() as *mut c_void,
        )
    };
    if ok == 0 {
        return None;
    }
    let block = buffer.as_ptr() as *const c_void;

    let mut candidates: Vec<(u16, u16)> = Vec::new();
    if let Some((ptr, _len)) = query_raw(block, r"\VarFileInfo\Translation") {
        unsafe {
            let lang = std::ptr::read(ptr);
            let cp = std::ptr::read(ptr.add(1));
            candidates.push((lang, cp));
        }
    }
    candidates.push((0x0409, 0x04B0));
    candidates.push((0x0409, 0x04E4));
    candidates.push((0x0000, 0x04B0));
    candidates.dedup();

    Some(VersionInfo {
        product_name: first_string(block, &candidates, "ProductName"),
        file_description: first_string(block, &candidates, "FileDescription"),
        file_version: first_string(block, &candidates, "FileVersion"),
        product_version: first_string(block, &candidates, "ProductVersion"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn own_binary_has_version_info() {
        // The test binary itself is a PE with our crate version resource? Rust
        // binaries may lack VS_VERSION_INFO; instead probe a system binary.
        let path = r"C:\Windows\System32\kernel32.dll";
        let info = get_version_info(path).expect("kernel32 version info");
        assert!(
            !info.file_version.is_empty() || !info.product_version.is_empty(),
            "expected a version string: {info:?}"
        );
    }
}
