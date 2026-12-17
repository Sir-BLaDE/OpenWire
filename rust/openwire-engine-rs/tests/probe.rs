#[test]
fn probe_adapters() {
    let v = openwire_engine_rs::native::connected_adapters();
    println!("adapters: {}", v.len());
    for a in &v {
        println!(
            "  {} type={} status={} gw={:?}",
            a.name, a.if_type, a.oper_status, a.gateway_ip
        );
    }
}

#[test]
fn probe_arp() {
    let v = openwire_engine_rs::native::connected_adapters();
    let Some(a) = v.first() else {
        return;
    };
    let Some(ip) = a.gateway_ip else {
        return;
    };
    let mac = openwire_engine_rs::native::send_arp(ip);
    println!("arp: {:?}", mac);
}

#[test]
fn probe_ssid() {
    let ssid = openwire_engine_rs::native::connected_ssid();
    println!("ssid: {:?}", ssid);
}

#[test]
fn probe_call() {
    let name = "Current".as_ptr() as *const std::ffi::c_char;
    let args = "[]".as_ptr() as *const std::ffi::c_char;
    // SAFETY: `name`/`args` are NUL-terminated literals valid for the call duration.
    let result = unsafe { openwire_engine_rs::rust_anything_call(name, args) };
    // SAFETY: `result` is a NUL-terminated C string owned by the dispatcher.
    let s = unsafe { std::ffi::CStr::from_ptr(result) };
    println!("call result: {}", s.to_string_lossy());
    // SAFETY: `result` is freed exactly once here, after the last read.
    unsafe { openwire_engine_rs::rust_anything_free(result) };
}
