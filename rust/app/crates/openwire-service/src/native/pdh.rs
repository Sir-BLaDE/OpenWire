use std::ffi::c_void;

#[link(name = "pdh")]
extern "system" {
    fn PdhOpenQueryW(data_source: *const u16, user_data: usize, query: *mut *mut c_void) -> u32;
    fn PdhCloseQuery(query: *mut c_void) -> u32;
    fn PdhAddCounterW(
        query: *mut c_void,
        full_path: *const u16,
        user_data: usize,
        counter: *mut *mut c_void,
    ) -> u32;
    fn PdhAddEnglishCounterW(
        query: *mut c_void,
        full_path: *const u16,
        user_data: usize,
        counter: *mut *mut c_void,
    ) -> u32;
    fn PdhRemoveCounter(counter: *mut c_void) -> u32;
    fn PdhCollectQueryData(query: *mut c_void) -> u32;
    fn PdhGetFormattedCounterValue(
        counter: *mut c_void,
        format: u32,
        value_type: *mut u32,
        value: *mut u8,
    ) -> u32;
    fn PdhGetFormattedCounterArrayW(
        counter: *mut c_void,
        format: u32,
        buffer_size: *mut u32,
        count: *mut u32,
        items: *mut u8,
    ) -> u32;
    fn PdhExpandWildcardPathW(
        data_source: *const u16,
        path: *const u16,
        buffer: *mut u16,
        buffer_len: *mut u32,
        flags: u32,
    ) -> u32;
}

const ERROR_SUCCESS: u32 = 0;
const PDH_FMT_DOUBLE: u32 = 0x200;

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// One PDH counter with its own query (mirrors a .NET `PerformanceCounter`:
/// `next_value` collects then reads, so the first call primes a rate).
pub struct Counter {
    query: *mut c_void,
    handle: *mut c_void,
}

impl Counter {
    pub fn new(category: &str, counter_name: &str, instance: Option<&str>) -> Option<Self> {
        let path = match instance {
            Some(inst) => format!(r"\{category}({inst})\{counter_name}"),
            None => format!(r"\{category}\{counter_name}"),
        };
        let wide_path = wide(&path);
        let mut query: *mut c_void = std::ptr::null_mut();
        if unsafe { PdhOpenQueryW(std::ptr::null(), 0, &mut query) } != ERROR_SUCCESS {
            return None;
        }
        let mut handle: *mut c_void = std::ptr::null_mut();
        // English counter names work on any locale (what .NET uses internally).
        let rc = unsafe { PdhAddEnglishCounterW(query, wide_path.as_ptr(), 0, &mut handle) };
        if rc != ERROR_SUCCESS || handle.is_null() {
            unsafe {
                PdhCloseQuery(query);
            }
            return None;
        }
        Some(Self { query, handle })
    }

    /// Current formatted value; 0.0 on any PDH error (the C# `SafeNext` shape).
    pub fn next_value(&self) -> f64 {
        if unsafe { PdhCollectQueryData(self.query) } != ERROR_SUCCESS {
            return 0.0;
        }
        let mut buffer = [0u8; 16];
        let rc = unsafe {
            PdhGetFormattedCounterValue(
                self.handle,
                PDH_FMT_DOUBLE,
                std::ptr::null_mut(),
                buffer.as_mut_ptr(),
            )
        };
        if rc != ERROR_SUCCESS {
            return 0.0;
        }
        let status = u32::from_le_bytes(buffer[0..4].try_into().unwrap());
        if status != ERROR_SUCCESS {
            return 0.0;
        }
        f64::from_le_bytes(buffer[8..16].try_into().unwrap())
    }
}

impl Drop for Counter {
    fn drop(&mut self) {
        unsafe {
            PdhRemoveCounter(self.handle);
            PdhCloseQuery(self.query);
        }
    }
}

/// Wildcard counter over all instances of a category/counter pair.
/// Instance enumeration via `PdhEnumObjectItemsW` fails for English object
/// names on non-English locales, so per-instance values come from
/// `PdhGetFormattedCounterArrayW` on a wildcard English counter instead
/// (each item's name is the full counter path).
pub struct WildcardCounter {
    query: *mut c_void,
    handle: *mut c_void,
}

impl WildcardCounter {
    pub fn new(category: &str, counter_name: &str) -> Option<Self> {
        let path = format!(r"\{category}(*)\{counter_name}");
        let wide_path = wide(&path);
        let mut query: *mut c_void = std::ptr::null_mut();
        if unsafe { PdhOpenQueryW(std::ptr::null(), 0, &mut query) } != ERROR_SUCCESS {
            return None;
        }
        let mut handle: *mut c_void = std::ptr::null_mut();
        let rc = unsafe { PdhAddEnglishCounterW(query, wide_path.as_ptr(), 0, &mut handle) };
        if rc != ERROR_SUCCESS || handle.is_null() {
            unsafe {
                PdhCloseQuery(query);
            }
            return None;
        }
        Some(Self { query, handle })
    }

    /// Collect then read every instance: (full counter path, value).
    pub fn values(&self) -> Vec<(String, f64)> {
        if unsafe { PdhCollectQueryData(self.query) } != ERROR_SUCCESS {
            return Vec::new();
        }
        const PDH_MORE_DATA: u32 = 0x8000_07D2;
        let mut size: u32 = 0;
        let mut count: u32 = 0;
        let _ = unsafe {
            PdhGetFormattedCounterArrayW(
                self.handle,
                PDH_FMT_DOUBLE,
                &mut size,
                &mut count,
                std::ptr::null_mut(),
            )
        };
        if size == 0 {
            return Vec::new();
        }
        // Buffer holds items (24 bytes each) followed by the name strings.
        let mut buffer = vec![0u8; size as usize];
        let mut rc = 0u32;
        for _ in 0..4 {
            let mut capacity_count = (buffer.len() / 24) as u32;
            let mut call_size = buffer.len() as u32;
            rc = unsafe {
                PdhGetFormattedCounterArrayW(
                    self.handle,
                    PDH_FMT_DOUBLE,
                    &mut call_size,
                    &mut capacity_count,
                    buffer.as_mut_ptr(),
                )
            };
            count = capacity_count;
            size = call_size;
            if rc == ERROR_SUCCESS {
                break;
            }
            if rc == PDH_MORE_DATA && size as usize > buffer.len() {
                buffer = vec![0u8; size as usize];
                continue;
            }
            break;
        }
        if rc != ERROR_SUCCESS {
            return Vec::new();
        }
        // PDH_FMT_COUNTERVALUE_ITEM_W (x64): szName@0, CStatus@8, double@16; stride 24.
        const STRIDE: usize = 24;
        let mut out = Vec::with_capacity(count as usize);
        for i in 0..count as usize {
            let base = i * STRIDE;
            if base + STRIDE > buffer.len() {
                break;
            }
            let name_ptr = usize::from_le_bytes(buffer[base..base + 8].try_into().unwrap());
            let status = u32::from_le_bytes(buffer[base + 8..base + 12].try_into().unwrap());
            let value = f64::from_le_bytes(buffer[base + 16..base + 24].try_into().unwrap());
            let name = if name_ptr == 0 {
                String::new()
            } else {
                let mut units = Vec::new();
                let mut j = 0;
                loop {
                    let u = unsafe { *(name_ptr as *const u16).add(j) };
                    if u == 0 {
                        break;
                    }
                    units.push(u);
                    j += 1;
                    if j > 4096 {
                        break;
                    }
                }
                String::from_utf16_lossy(&units)
            };
            out.push((name, if status == ERROR_SUCCESS { value } else { 0.0 }));
        }
        out
    }
}

impl Drop for WildcardCounter {
    fn drop(&mut self) {
        unsafe {
            PdhRemoveCounter(self.handle);
            PdhCloseQuery(self.query);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpu_counter_and_instances() {
        let counter = Counter::new("Processor", "% Processor Time", Some("_Total"))
            .expect("cpu counter");
        let _ = counter.next_value(); // prime
        std::thread::sleep(std::time::Duration::from_millis(50));
        let value = counter.next_value();
        assert!(value.is_finite() && value >= 0.0, "cpu={value}");
        let wildcard = WildcardCounter::new("Processor", "% Processor Time").expect("wildcard");
        let _ = wildcard.values(); // prime
        std::thread::sleep(std::time::Duration::from_millis(50));
        let values = wildcard.values();
        assert!(
            values.iter().any(|(path, _)| path.contains("_Total")),
            "{values:?}"
        );
        assert!(WildcardCounter::new("NoSuchObjectXYZ", "Nope").is_none());
    }
}
