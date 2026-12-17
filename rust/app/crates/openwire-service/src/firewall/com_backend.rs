use std::ffi::c_void;

use super::manager::FirewallBackend;
use super::rules::{RuleInfo, RuleSpec, ACTION_BLOCK, PROFILE_ALL, PROTOCOL_ANY};

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
struct Guid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

const IID_NULL: Guid = Guid { data1: 0, data2: 0, data3: 0, data4: [0; 8] };
const IID_IDISPATCH: Guid = Guid {
    data1: 0x0002_0400,
    data2: 0,
    data3: 0,
    data4: [0xC0, 0, 0, 0, 0, 0, 0, 0x46],
};
const CLSCTX_INPROC_SERVER: u32 = 1;
const COINIT_APARTMENTTHREADED: u32 = 2;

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
    fn CLSIDFromProgID(prog_id: *const u16, clsid: *mut Guid) -> i32;
}

#[link(name = "oleaut32")]
extern "system" {
    fn SysAllocString(input: *const u16) -> *mut u16;
    fn SysFreeString(bstr: *mut u16);
    fn SysStringLen(bstr: *const u16) -> u32;
    fn VariantClear(variant: *mut Variant) -> i32;
}

const VT_EMPTY: u16 = 0;
const VT_I4: u16 = 3;
const VT_BSTR: u16 = 8;
const VT_DISPATCH: u16 = 9;
const VT_BOOL: u16 = 11;
const VT_UNKNOWN: u16 = 13;
const VT_TRUE: i16 = -1;

#[repr(C)]
#[derive(Clone, Copy)]
struct Variant {
    vt: u16,
    _reserved: [u16; 3],
    data: [u64; 2],
}

impl Variant {
    fn empty() -> Self {
        Self { vt: VT_EMPTY, _reserved: [0; 3], data: [0, 0] }
    }
    fn i4(v: i32) -> Self {
        let mut variant = Self::empty();
        variant.vt = VT_I4;
        variant.data[0] = v as i64 as u64;
        variant
    }
    fn boolean(v: bool) -> Self {
        let mut variant = Self::empty();
        variant.vt = VT_BOOL;
        variant.data[0] = if v { VT_TRUE as i64 as u64 } else { 0 };
        variant
    }
    fn bstr(s: &str) -> Self {
        let mut variant = Self::empty();
        variant.vt = VT_BSTR;
        let wide: Vec<u16> = s.encode_utf16().chain(std::iter::once(0)).collect();
        variant.data[0] = unsafe { SysAllocString(wide.as_ptr()) } as u64;
        variant
    }
    fn dispatch(ptr: *mut c_void) -> Self {
        let mut variant = Self::empty();
        variant.vt = VT_DISPATCH;
        variant.data[0] = ptr as u64;
        variant
    }
    fn as_bstr_string(&self) -> Option<String> {
        if self.vt != VT_BSTR || self.data[0] == 0 {
            return None;
        }
        unsafe {
            let bstr = self.data[0] as *const u16;
            let len = SysStringLen(bstr) as usize;
            let slice = std::slice::from_raw_parts(bstr, len);
            Some(String::from_utf16_lossy(slice))
        }
    }
    fn as_i32(&self) -> Option<i32> {
        if self.vt == VT_I4 {
            Some(self.data[0] as i64 as i32)
        } else {
            None
        }
    }
    fn as_bool(&self) -> Option<bool> {
        if self.vt == VT_BOOL {
            Some(self.data[0] as i16 != 0)
        } else {
            None
        }
    }
    fn as_dispatch(&self) -> Option<*mut c_void> {
        if matches!(self.vt, VT_DISPATCH | VT_UNKNOWN) && self.data[0] != 0 {
            Some(self.data[0] as *mut c_void)
        } else {
            None
        }
    }
    fn clear(&mut self) {
        unsafe {
            VariantClear(self);
        }
        *self = Self::empty();
    }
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

struct Dispatch(*mut c_void);

impl Dispatch {
    fn release(&mut self) {
        if !self.0.is_null() {
            let release: ReleaseFn = vtable_fn(self.0, 2);
            unsafe {
                release(self.0);
            }
            self.0 = std::ptr::null_mut();
        }
    }
    fn dispid(&self, name: &str) -> Result<i32, String> {
        let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        let mut names: [*const u16; 1] = [wide.as_ptr()];
        let mut dispid: i32 = 0;
        let get_ids: GetIdsOfNamesFn = vtable_fn(self.0, 5);
        let hr = unsafe {
            get_ids(
                self.0,
                &IID_NULL,
                names.as_mut_ptr(),
                1,
                0,
                &mut dispid,
            )
        };
        if hr < 0 {
            return Err(format!("GetIDsOfNames({name}) failed: 0x{hr:08X}"));
        }
        Ok(dispid)
    }
}

impl Drop for Dispatch {
    fn drop(&mut self) {
        self.release();
    }
}

const DISPATCH_METHOD: u16 = 0x1;
const DISPATCH_PROPERTYGET: u16 = 0x2;
const DISPATCH_PROPERTYPUT: u16 = 0x4;
const DISPID_PROPERTYPUT: i32 = -3;
const DISPID_NEWENUM: i32 = -4;

thread_local! {
    static COM_INITED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn ensure_com() {
    COM_INITED.with(|inited| {
        if !inited.get() {
            unsafe {
                CoInitializeEx(std::ptr::null_mut(), COINIT_APARTMENTTHREADED);
            }
            inited.set(true);
        }
    });
}

fn create_from_prog_id(prog_id: &str) -> Result<Dispatch, String> {
    ensure_com();
    let wide: Vec<u16> = prog_id.encode_utf16().chain(std::iter::once(0)).collect();
    let mut clsid = IID_NULL;
    let hr = unsafe { CLSIDFromProgID(wide.as_ptr(), &mut clsid) };
    if hr < 0 {
        return Err(format!("CLSIDFromProgID({prog_id}) failed: 0x{hr:08X}"));
    }
    let mut object: *mut c_void = std::ptr::null_mut();
    let hr = unsafe {
        CoCreateInstance(
            &clsid,
            std::ptr::null_mut(),
            CLSCTX_INPROC_SERVER,
            &IID_IDISPATCH,
            &mut object,
        )
    };
    if hr < 0 || object.is_null() {
        return Err(format!("CoCreateInstance({prog_id}) failed: 0x{hr:08X}"));
    }
    Ok(Dispatch(object))
}

fn invoke(
    obj: *mut c_void,
    dispid: i32,
    flags: u16,
    args: Vec<Variant>,
    named_put: bool,
) -> Result<Variant, String> {
    // DISPPARAMS args are in reverse order; our callers pass at most one.
    let (mut arg_array, mut named_array): (Vec<Variant>, Vec<i32>) = (args, Vec::new());
    if named_put {
        named_array.push(DISPID_PROPERTYPUT);
    }
    let params = DispParams {
        rgvarg: if arg_array.is_empty() {
            std::ptr::null_mut()
        } else {
            arg_array.as_mut_ptr()
        },
        rgdispid_named_args: if named_array.is_empty() {
            std::ptr::null_mut()
        } else {
            named_array.as_mut_ptr()
        },
        c_args: arg_array.len() as u32,
        c_named_args: named_array.len() as u32,
    };
    let mut result = Variant::empty();
    let mut excep = vec![0u8; 64];
    let mut arg_err: u32 = 0;
    let invoke_fn: InvokeFn = vtable_fn(obj, 6);
    let hr = unsafe {
        invoke_fn(
            obj,
            dispid,
            &IID_NULL,
            0,
            flags,
            &params,
            &mut result,
            excep.as_mut_ptr(),
            &mut arg_err,
        )
    };
    // Values were passed by value; freeing our copies would be wrong for
    // IDispatch (AddRef'ed by callee). BSTR args ARE consumed by value-copy
    // semantics: the callee copies the string. Free our BSTRs.
    for arg in &mut arg_array {
        if arg.vt == VT_BSTR && arg.data[0] != 0 {
            unsafe {
                SysFreeString(arg.data[0] as *mut u16);
            }
        }
        let _ = arg;
    }
    if hr < 0 {
        result.clear();
        // EXCEPINFO (64-bit layout): description BSTR at offset 16, scode at 56.
        let description = if excep.len() >= 64 {
            let ptr = u64::from_ne_bytes(excep[16..24].try_into().unwrap()) as *const u16;
            if ptr.is_null() {
                String::new()
            } else {
                let len = unsafe { SysStringLen(ptr) } as usize;
                let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
                String::from_utf16_lossy(slice)
            }
        } else {
            String::new()
        };
        let scode = if excep.len() >= 64 {
            u32::from_ne_bytes(excep[56..60].try_into().unwrap())
        } else {
            0
        };
        return Err(format!(
            "Invoke(dispid={dispid}) failed: 0x{hr:08X} scode=0x{scode:08X} {description}"
        ));
    }
    Ok(result)
}

fn get_property(obj: *mut c_void, name: &str) -> Result<Variant, String> {
    // DISPID via a temporary Dispatch view (no ownership transfer).
    let view = Dispatch(std::ptr::null_mut());
    let dispid = {
        let tmp = std::mem::ManuallyDrop::new(Dispatch(obj));
        // SAFETY: we only borrow the pointer for the call; tmp will not release.
        tmp.dispid(name)
    };
    let _ = view;
    let dispid = dispid?;
    invoke(obj, dispid, DISPATCH_PROPERTYGET, Vec::new(), false)
}

fn set_property(obj: *mut c_void, name: &str, value: Variant) -> Result<(), String> {
    let dispid = {
        let tmp = std::mem::ManuallyDrop::new(Dispatch(obj));
        tmp.dispid(name)?
    };
    invoke(obj, dispid, DISPATCH_PROPERTYPUT, vec![value], true)
        .map_err(|e| format!("set {name}: {e}"))?;
    Ok(())
}

fn call_method(obj: *mut c_void, name: &str, arg: Option<Variant>) -> Result<(), String> {
    let dispid = {
        let tmp = std::mem::ManuallyDrop::new(Dispatch(obj));
        tmp.dispid(name)?
    };
    let args: Vec<Variant> = arg.into_iter().collect();
    let mut result = invoke(obj, dispid, DISPATCH_METHOD, args, false)?;
    result.clear();
    Ok(())
}

fn get_string_prop(obj: *mut c_void, name: &str) -> Option<String> {
    let mut variant = get_property(obj, name).ok()?;
    let value = variant.as_bstr_string();
    variant.clear();
    value
}

fn get_i32_prop(obj: *mut c_void, name: &str) -> Option<i32> {
    let mut variant = get_property(obj, name).ok()?;
    let value = variant.as_i32();
    variant.clear();
    value
}

fn get_bool_prop(obj: *mut c_void, name: &str) -> Option<bool> {
    let mut variant = get_property(obj, name).ok()?;
    let value = variant.as_bool();
    variant.clear();
    value
}

type EnumNextFn =
    unsafe extern "system" fn(this: *mut c_void, count: u32, items: *mut Variant, fetched: *mut u32) -> i32;

#[allow(unused_assignments)]
fn policy_rules(policy: &Dispatch) -> Result<Dispatch, String> {
    let mut variant = get_property(policy.0, "Rules")?;
    let ptr = variant
        .as_dispatch()
        .ok_or_else(|| "Rules property is not a dispatch".to_string())?;
    variant.data[0] = 0; // ownership transferred to Dispatch
    variant.vt = VT_EMPTY;
    Ok(Dispatch(ptr))
}

fn rule_info_from(ptr: *mut c_void) -> RuleInfo {
    RuleInfo {
        name: get_string_prop(ptr, "Name"),
        description: get_string_prop(ptr, "Description").unwrap_or_default(),
        grouping: get_string_prop(ptr, "Grouping"),
        application_name: get_string_prop(ptr, "ApplicationName").unwrap_or_default(),
        direction: get_i32_prop(ptr, "Direction").unwrap_or(0) as i64,
        enabled: get_bool_prop(ptr, "Enabled").unwrap_or(false),
        action: get_i32_prop(ptr, "Action").unwrap_or(0) as i64,
        profiles: get_i32_prop(ptr, "Profiles").unwrap_or(0) as i64,
    }
}

/// Windows COM backend (HNetCfg.FwPolicy2 via IDispatch), mirroring the C#
/// late-bound `dynamic` calls. See `rust/research/firewall-com.md`.
pub struct ComBackend;

impl ComBackend {
    pub fn new() -> Self {
        Self
    }
}

impl Default for ComBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl FirewallBackend for ComBackend {
    fn can_enforce(&self) -> bool {
        create_from_prog_id("HNetCfg.FwPolicy2").is_ok()
    }

    #[allow(unused_assignments)]
    fn list_rules(&self) -> Result<Vec<RuleInfo>, String> {
        let policy = create_from_prog_id("HNetCfg.FwPolicy2")?;
        let rules = policy_rules(&policy)?;
        let mut enum_variant = invoke(rules.0, DISPID_NEWENUM, DISPATCH_PROPERTYGET, Vec::new(), false)?;
        let enum_ptr = enum_variant
            .as_dispatch()
            .ok_or_else(|| "_NewEnum is not a dispatch".to_string())?;
        enum_variant.data[0] = 0;
        enum_variant.vt = VT_EMPTY;
        let enumerator = Dispatch(enum_ptr);
        let next_fn: EnumNextFn = vtable_fn(enumerator.0, 3);
        let mut out = Vec::new();
        loop {
            let mut item = Variant::empty();
            let mut fetched: u32 = 0;
            let hr = unsafe { next_fn(enumerator.0, 1, &mut item, &mut fetched) };
            if hr == 1 {
                break; // S_FALSE: no more items
            }
            if hr < 0 {
                item.clear();
                return Err(format!("IEnumVARIANT.Next failed: 0x{hr:08X}"));
            }
            if fetched == 0 {
                item.clear();
                break;
            }
            if let Some(ptr) = item.as_dispatch() {
                out.push(rule_info_from(ptr));
            }
            item.clear();
        }
        Ok(out)
    }

    fn add_rule(&self, spec: &RuleSpec) -> Result<(), String> {
        let policy = create_from_prog_id("HNetCfg.FwPolicy2")?;
        let rule = create_from_prog_id("HNetCfg.FWRule")?;
        set_property(rule.0, "Name", Variant::bstr(&spec.name))?;
        set_property(rule.0, "Description", Variant::bstr(&spec.description))?;
        set_property(rule.0, "Grouping", Variant::bstr(&spec.grouping))?;
        if let Some(app) = &spec.application_name {
            set_property(rule.0, "ApplicationName", Variant::bstr(app))?;
        }
        if let Some(remote) = &spec.remote_addresses {
            set_property(rule.0, "RemoteAddresses", Variant::bstr(remote))?;
        }
        set_property(rule.0, "Protocol", Variant::i4(PROTOCOL_ANY as i32))?;
        set_property(rule.0, "Action", Variant::i4(ACTION_BLOCK as i32))?;
        set_property(rule.0, "Direction", Variant::i4(spec.direction as i32))?;
        set_property(rule.0, "Enabled", Variant::boolean(true))?;
        set_property(rule.0, "Profiles", Variant::i4(PROFILE_ALL as i32))?;
        set_property(rule.0, "InterfaceTypes", Variant::bstr("All"))?;
        let rules = policy_rules(&policy)?;
        call_method(rules.0, "Add", Some(Variant::dispatch(rule.0)))
    }

    fn remove_rule(&self, name: &str) -> Result<(), String> {
        let policy = create_from_prog_id("HNetCfg.FwPolicy2")?;
        let rules = policy_rules(&policy)?;
        call_method(rules.0, "Remove", Some(Variant::bstr(name)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn com_policy_available() {
        // Real COM probe on this (Windows) machine: HNetCfg.FwPolicy2 must
        // instantiate and its rule collection must enumerate.
        let backend = ComBackend::new();
        assert!(backend.can_enforce(), "HNetCfg.FwPolicy2 should be creatable");
        let rules = backend.list_rules().expect("list_rules should succeed");
        for rule in &rules {
            let _ = rule.name_str();
        }
    }
}
