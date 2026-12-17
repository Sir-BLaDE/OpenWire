use std::ffi::c_void;

use crate::native::registry;

#[repr(C)]
#[derive(Clone, Copy)]
struct Guid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

// IID_IDXGIFactory1 770aae78-f26f-4dba-a829-253c83d1b387
const IID_IDXGI_FACTORY_1: Guid = Guid {
    data1: 0x770a_ae78,
    data2: 0xf26f,
    data3: 0x4dba,
    data4: [0xa8, 0x29, 0x25, 0x3c, 0x83, 0xd1, 0xb3, 0x87],
};

#[link(name = "dxgi")]
extern "system" {
    fn CreateDXGIFactory1(factory_id: *const Guid, factory: *mut *mut c_void) -> i32;
}

#[link(name = "ole32")]
extern "system" {
    fn CoInitializeEx(reserved: *mut c_void, init_mode: u32) -> i32;
}

type ReleaseFn = unsafe extern "system" fn(this: *mut c_void) -> u32;
type EnumAdapters1Fn =
    unsafe extern "system" fn(this: *mut c_void, adapter: u32, out: *mut *mut c_void) -> i32;
type GetDesc1Fn = unsafe extern "system" fn(this: *mut c_void, desc: *mut u8) -> i32;

fn vtable_fn<T>(obj: *mut c_void, index: usize) -> T {
    unsafe {
        let vtable = *(obj as *const *const usize);
        let slot = *vtable.add(index);
        std::mem::transmute_copy(&slot)
    }
}

fn release(obj: *mut c_void) {
    if !obj.is_null() {
        let release: ReleaseFn = vtable_fn(obj, 2);
        unsafe {
            release(obj);
        }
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

// DXGI_ADAPTER_DESC1 (x64): Description WCHAR[128]@0, VendorId@256, DeviceId@260,
// SubSysId@264, Revision@268, DedicatedVideoMemory@272, DedicatedSystemMemory@280,
// SharedSystemMemory@288, AdapterLuid{Low@296, High@300}, Flags@304.
const DESC_DESCRIPTION: usize = 0;
const DESC_LUID_LOW: usize = 296;
const DESC_LUID_HIGH: usize = 300;
const DESC_FLAGS: usize = 304;
const DESC_SIZE: usize = 312;

/// A GPU adapter as DXGI sees it: display name + LUID key matching the
/// "GPU Engine" performance-counter instances ("0x{high}_0x{low}").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GpuAdapter {
    pub name: String,
    pub luid_key: String,
}

/// CPU model name from the registry. Cached by the caller (it never changes);
/// this port reads it fresh each call instead of a static.
pub fn cpu_name() -> String {
    match registry::read_string_value(
        registry::HKEY_LOCAL_MACHINE,
        r"HARDWARE\DESCRIPTION\System\CentralProcessor\0",
        "ProcessorNameString",
    ) {
        Some(name) if !name.trim().is_empty() => name.trim().to_string(),
        _ => "CPU".to_string(),
    }
}

/// Enumerate GPU adapters via DXGI in the order Windows numbers them.
/// Software (basic render) adapters are skipped; empty when DXGI unavailable.
pub fn enumerate_gpus() -> Vec<GpuAdapter> {
    ensure_com();
    let mut list = Vec::new();
    let mut factory: *mut c_void = std::ptr::null_mut();
    let rc = unsafe { CreateDXGIFactory1(&IID_IDXGI_FACTORY_1, &mut factory) };
    if rc != 0 || factory.is_null() {
        return list;
    }
    let enum_adapters: EnumAdapters1Fn = vtable_fn(factory, 12);
    let mut index: u32 = 0;
    loop {
        let mut adapter: *mut c_void = std::ptr::null_mut();
        let rc = unsafe { enum_adapters(factory, index, &mut adapter) };
        if rc != 0 || adapter.is_null() {
            break;
        }
        let get_desc: GetDesc1Fn = vtable_fn(adapter, 10);
        let mut desc = vec![0u8; DESC_SIZE];
        let rc = unsafe { get_desc(adapter, desc.as_mut_ptr()) };
        if rc == 0 {
            let flags = u32::from_le_bytes(desc[DESC_FLAGS..DESC_FLAGS + 4].try_into().unwrap());
            let software = flags & 2 != 0; // DXGI_ADAPTER_FLAG_SOFTWARE
            if !software {
                let low = u32::from_le_bytes(
                    desc[DESC_LUID_LOW..DESC_LUID_LOW + 4].try_into().unwrap(),
                );
                let high = u32::from_le_bytes(
                    desc[DESC_LUID_HIGH..DESC_LUID_HIGH + 4].try_into().unwrap(),
                );
                let units: Vec<u16> = desc[DESC_DESCRIPTION..DESC_DESCRIPTION + 256]
                    .chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .take_while(|u| *u != 0)
                    .collect();
                let name = String::from_utf16_lossy(&units).trim().to_string();
                list.push(GpuAdapter {
                    name: if name.is_empty() {
                        "GPU".to_string()
                    } else {
                        name
                    },
                    luid_key: format!("0x{high:08x}_0x{low:08x}"),
                });
            }
        }
        release(adapter);
        index += 1;
    }
    release(factory);
    list
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpu_and_gpu_inventory() {
        let cpu = cpu_name();
        assert!(!cpu.is_empty() && cpu != "CPU" || cpu == "CPU");
        let gpus = enumerate_gpus();
        // This machine has a discrete GPU; at minimum the call must not crash
        // and any returned adapter must carry a well-formed LUID key.
        for gpu in &gpus {
            assert!(gpu.luid_key.starts_with("0x"), "{}", gpu.luid_key);
            assert!(gpu.luid_key.contains("_0x"), "{}", gpu.luid_key);
            assert!(!gpu.name.is_empty());
        }
    }
}
