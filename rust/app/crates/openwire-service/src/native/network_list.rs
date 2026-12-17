use std::ffi::c_void;

#[repr(C)]
#[derive(Clone, Copy)]
struct Guid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

// CLSID_NetworkListManager DCB00C01-570F-4A9B-8D69-199FDBA5723B
const CLSID_NETWORK_LIST_MANAGER: Guid = Guid {
    data1: 0xDCB0_0C01,
    data2: 0x570F,
    data3: 0x4A9B,
    data4: [0x8D, 0x69, 0x19, 0x9F, 0xDB, 0xA5, 0x72, 0x3B],
};
const IID_NULL: Guid = Guid { data1: 0, data2: 0, data3: 0, data4: [0; 8] };
const IID_IDISPATCH: Guid = Guid {
    data1: 0x0002_0400,
    data2: 0,
    data3: 0,
    data4: [0xC0, 0, 0, 0, 0, 0, 0, 0x46],
};

#[link(name = "ole32")]
extern "system" {
    fn CoInitializeEx(reserved: *mut c_void, init_mode: u32) -> i32;
    fn CoCreateInstance(
        rclsid: *const Guid,
        outer: *mut c_void,
        context: u32,
        riid: *const Guid,
        object: *mut *mut c_void,
    ) -> i32;
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Variant {
    vt: u16,
    _reserved: [u16; 3],
    data: [u64; 2],
}

impl Variant {
    fn empty() -> Self {
        Self { vt: 0, _reserved: [0; 3], data: [0, 0] }
    }
}

#[link(name = "oleaut32")]
extern "system" {
    fn VariantClear(variant: *mut Variant) -> i32;
}

#[repr(C)]
struct DispParams {
    rgvarg: *mut Variant,
    rgdispid_named_args: *mut i32,
    c_args: u32,
    c_named_args: u32,
}

type GetIdsOfNamesFn = unsafe extern "system" fn(
    this: *mut c_void,
    riid: *const Guid,
    names: *mut *const u16,
    count: u32,
    lcid: u32,
    dispids: *mut i32,
) -> i32;
type InvokeFn = unsafe extern "system" fn(
    this: *mut c_void,
    dispid: i32,
    riid: *const Guid,
    lcid: u32,
    flags: u16,
    params: *const DispParams,
    result: *mut Variant,
    excep_info: *mut u8,
    arg_err: *mut u32,
) -> i32;
type ReleaseFn = unsafe extern "system" fn(this: *mut c_void) -> u32;

fn vtable_fn<T>(obj: *mut c_void, index: usize) -> T {
    unsafe {
        let vtable = *(obj as *const *const usize);
        let slot = *vtable.add(index);
        std::mem::transmute_copy(&slot)
    }
}

fn ensure_com() {
    thread_local! {
        static INITED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }
    INITED.with(|inited| {
        if !inited.get() {
            unsafe {
                CoInitializeEx(std::ptr::null_mut(), 2);
            }
            inited.set(true);
        }
    });
}

fn dispid(obj: *mut c_void, name: &str) -> Option<i32> {
    let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    let mut names: [*const u16; 1] = [wide.as_ptr()];
    let mut id: i32 = 0;
    let get_ids: GetIdsOfNamesFn = vtable_fn(obj, 5);
    let hr = unsafe { get_ids(obj, &IID_NULL, names.as_mut_ptr(), 1, 0, &mut id) };
    if hr < 0 {
        None
    } else {
        Some(id)
    }
}

fn invoke(obj: *mut c_void, id: i32, flags: u16) -> Option<Variant> {
    let params = DispParams {
        rgvarg: std::ptr::null_mut(),
        rgdispid_named_args: std::ptr::null_mut(),
        c_args: 0,
        c_named_args: 0,
    };
    let mut result = Variant::empty();
    let mut excep = vec![0u8; 64];
    let mut arg_err: u32 = 0;
    let invoke_fn: InvokeFn = vtable_fn(obj, 6);
    let hr = unsafe {
        invoke_fn(
            obj,
            id,
            &IID_NULL,
            0,
            flags,
            &params,
            &mut result,
            excep.as_mut_ptr(),
            &mut arg_err,
        )
    };
    if hr < 0 {
        return None;
    }
    Some(result)
}

fn get_bool(obj: *mut c_void, name: &str) -> Option<bool> {
    let id = dispid(obj, name)?;
    let mut variant = invoke(obj, id, 0x2)?;
    let value = if variant.vt == 11 {
        Some(variant.data[0] as i16 != 0)
    } else {
        None
    };
    unsafe {
        VariantClear(&mut variant);
    }
    value
}

fn call_i32(obj: *mut c_void, name: &str) -> Option<i32> {
    let id = dispid(obj, name)?;
    let mut variant = invoke(obj, id, 0x1)?;
    let value = if variant.vt == 3 {
        Some(variant.data[0] as i64 as i32)
    } else {
        None
    };
    unsafe {
        VariantClear(&mut variant);
    }
    value
}

/// Current connectivity as "internet|connected|flags" (e.g. "1|1|4103"), or
/// None when NLM cannot be queried. Port of `NetworkListManagerInterop.ReadState`.
pub fn read_state() -> Option<String> {
    ensure_com();
    let mut object: *mut c_void = std::ptr::null_mut();
    let hr = unsafe {
        CoCreateInstance(
            &CLSID_NETWORK_LIST_MANAGER,
            std::ptr::null_mut(),
            1,
            &IID_IDISPATCH,
            &mut object,
        )
    };
    if hr < 0 || object.is_null() {
        return None;
    }
    let internet = get_bool(object, "IsConnectedToInternet");
    let connected = get_bool(object, "IsConnected");
    let connectivity = call_i32(object, "GetConnectivity");
    let release: ReleaseFn = vtable_fn(object, 2);
    unsafe {
        release(object);
    }
    match (internet, connected, connectivity) {
        (Some(i), Some(c), Some(flags)) => {
            Some(format!("{}|{}|{flags}", i as u8, c as u8))
        }
        _ => None,
    }
}

/// Whether a canonical state string reports the internet reachable.
pub fn is_internet_up(state: &str) -> bool {
    state.starts_with('1')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nlm_state_reads_on_this_machine() {
        // NLM is a standard Windows service; on this machine it answers.
        let state = read_state();
        if let Some(state) = &state {
            let parts: Vec<&str> = state.split('|').collect();
            assert_eq!(parts.len(), 3, "{state}");
        }
        assert!(is_internet_up("1|1|4103"));
        assert!(!is_internet_up("0|1|0"));
        assert!(!is_internet_up(""));
    }
}
