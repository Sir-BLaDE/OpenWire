use std::ffi::c_void;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use crate::engine::etw_counters::EtwCounters;

// advapi32 ETW consumer/producer APIs. Struct layouts are the x64 Windows
// layouts from the SDK headers (evntrace.h / evntcons.h / wmistr.h); all
// buffers are zeroed byte arrays addressed by documented field offsets.

#[link(name = "advapi32")]
extern "system" {
    fn StartTraceW(trace_id: *mut u64, instance_name: *const u16, properties: *mut u8) -> u32;
    fn ControlTraceW(
        trace_handle: u64,
        instance_name: *const u16,
        properties: *mut u8,
        control_code: u32,
    ) -> u32;
    fn EnableTraceEx2(
        trace_handle: u64,
        provider_id: *const u8,
        control_code: u32,
        level: u8,
        match_any_keyword: u64,
        match_all_keyword: u64,
        timeout: u32,
        enable_parameters: *mut c_void,
    ) -> u32;
    fn OpenTraceW(logfile: *mut u8) -> u64;
    fn ProcessTrace(handles: *mut u64, handle_count: u32, start_time: *const c_void, end_time: *const c_void) -> u32;
    fn CloseTrace(trace_handle: u64) -> u32;
}

const ERROR_SUCCESS: u32 = 0;
const EVENT_TRACE_CONTROL_STOP: u32 = 1;
const EVENT_CONTROL_CODE_ENABLE_PROVIDER: u32 = 1;
const EVENT_TRACE_REAL_TIME_MODE: u32 = 0x0000_0100;
const PROCESS_TRACE_MODE_EVENT_RECORD: u32 = 0x1000_0000;
const EVENT_TRACE_FLAG_NETWORK_TCPIP: u64 = 0x0001_0000;
const WNODE_FLAG_TRACED_GUID: u32 = 0x0002_0000;

// EVENT_TRACE_PROPERTIES (x64): WNODE_HEADER is 48 bytes.
const PROP_BUFFER_SIZE: usize = 48;
const PROP_MIN_BUFFERS: usize = 52;
const PROP_MAX_BUFFERS: usize = 56;
const PROP_LOG_FILE_MODE: usize = 64;
const PROP_ENABLE_FLAGS: usize = 72;
const PROP_LOG_FILE_NAME_OFFSET: usize = 112;
const PROP_LOGGER_NAME_OFFSET: usize = 116;
const PROP_STRUCT_SIZE: usize = 120;
const PROP_TOTAL_SIZE: usize = 512;

// SystemTraceControlGuid 9e814aad-3204-11d2-9a82-006008a86939 (wire bytes).
const SYSTEM_TRACE_PROVIDER: [u8; 16] = [
    0xAD, 0x4A, 0x81, 0x9E, 0x04, 0x32, 0xD2, 0x11, 0x9A, 0x82, 0x00, 0x60, 0x08, 0xA8, 0x69, 0x39,
];
// Microsoft-Windows-Kernel-Network 7dd42a49-5329-4832-8dfd-43d979153a88.
const KERNEL_NETWORK_GUID: [u8; 16] = [
    0x49, 0x2A, 0xD4, 0x7D, 0x29, 0x53, 0x32, 0x48, 0x8D, 0xFD, 0x43, 0xD9, 0x79, 0x15, 0x3A, 0x88,
];

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn put_u32(buffer: &mut [u8], offset: usize, value: u32) {
    buffer[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}
fn put_u64(buffer: &mut [u8], offset: usize, value: u64) {
    buffer[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}
fn put_ptr(buffer: &mut [u8], offset: usize, value: usize) {
    put_u64(buffer, offset, value as u64);
}
fn put_wide(buffer: &mut [u8], offset: usize, text: &str) -> usize {
    let wide = wide(text);
    let bytes = wide.len() * 2;
    buffer[offset..offset + bytes].copy_from_slice(unsafe {
        std::slice::from_raw_parts(wide.as_ptr() as *const u8, bytes)
    });
    bytes
}

fn build_properties() -> Vec<u8> {
    let mut buffer = vec![0u8; PROP_TOTAL_SIZE];
    put_u32(&mut buffer, 0, PROP_TOTAL_SIZE as u32); // Wnode.BufferSize
    put_u32(&mut buffer, 44, WNODE_FLAG_TRACED_GUID); // Wnode.Flags
    put_u32(&mut buffer, PROP_BUFFER_SIZE, 256); // 256 KB buffers
    put_u32(&mut buffer, PROP_MIN_BUFFERS, 32);
    put_u32(&mut buffer, PROP_MAX_BUFFERS, 64);
    put_u32(&mut buffer, PROP_LOG_FILE_MODE, EVENT_TRACE_REAL_TIME_MODE);
    put_u32(
        &mut buffer,
        PROP_ENABLE_FLAGS,
        EVENT_TRACE_FLAG_NETWORK_TCPIP as u32,
    );
    put_u32(&mut buffer, PROP_LOGGER_NAME_OFFSET, PROP_STRUCT_SIZE as u32);
    let name_bytes = put_wide(&mut buffer, PROP_STRUCT_SIZE, "NT Kernel Logger");
    put_u32(
        &mut buffer,
        PROP_LOG_FILE_NAME_OFFSET,
        (PROP_STRUCT_SIZE + name_bytes) as u32,
    );
    buffer
}

fn control_stop() -> u32 {
    let mut properties = build_properties();
    let name = wide("NT Kernel Logger");
    unsafe {
        ControlTraceW(
            0,
            name.as_ptr(),
            properties.as_mut_ptr(),
            EVENT_TRACE_CONTROL_STOP,
        )
    }
}

/// Parsed observation handed to the counters.
#[derive(Debug, Clone, PartialEq)]
pub struct ParsedEvent {
    pub process_id: i64,
    pub size: i64,
    pub incoming: bool,
    pub remote: IpAddr,
    pub remote_port: i64,
}

/// Pure payload parser for Kernel-Network send/recv events (see
/// `rust/research/etw-kernel-network.md` for the adopted layouts).
pub fn parse_kernel_network_event(
    process_id: i64,
    event_id: u16,
    user_data: &[u8],
) -> Option<ParsedEvent> {
    let (incoming, ipv6) = match event_id {
        10 | 42 => (false, false), // TcpIpSend / UdpIpSend
        11 | 43 => (true, false),   // TcpIpRecv / UdpIpRecv
        26 | 58 => (false, true),   // TcpIpSendIPV6 / UdpIpSendIPV6
        27 | 59 => (true, true),    // TcpIpRecvIPV6 / UdpIpRecvIPV6
        _ => return None,
    };
    if user_data.len() < 4 {
        return None;
    }
    let size = u32::from_le_bytes(user_data[0..4].try_into().unwrap()) as i64;
    if ipv6 {
        if user_data.len() < 22 {
            return None;
        }
        let mut addr = [0u8; 16];
        addr.copy_from_slice(&user_data[4..20]);
        let port = u16::from_le_bytes(user_data[20..22].try_into().unwrap()) as i64;
        Some(ParsedEvent {
            process_id,
            size,
            incoming,
            remote: IpAddr::V6(Ipv6Addr::from(addr)),
            remote_port: port,
        })
    } else {
        if user_data.len() < 10 {
            return None;
        }
        let addr = Ipv4Addr::new(
            user_data[4],
            user_data[5],
            user_data[6],
            user_data[7],
        );
        let port = u16::from_le_bytes(user_data[8..10].try_into().unwrap()) as i64;
        Some(ParsedEvent {
            process_id,
            size,
            incoming,
            remote: IpAddr::V4(addr),
            remote_port: port,
        })
    }
}

// EVENT_RECORD (x64) offsets, from evntcons.h.
const REC_PROCESS_ID: usize = 12;
const REC_PROVIDER_ID: usize = 24;
const REC_EVENT_ID: usize = 40;
const REC_USER_DATA_LENGTH: usize = 90;
const REC_USER_DATA: usize = 104;
const REC_USER_CONTEXT: usize = 112;

// EVENT_TRACE_LOGFILEW (x64) offsets, computed from evntrace.h layouts.
const LOGFILE_LOGGER_NAME: usize = 8;
const LOGFILE_PROCESS_TRACE_MODE: usize = 28;
const LOGFILE_EVENT_RECORD_CALLBACK: usize = 432;
const LOGFILE_CONTEXT: usize = 448;
const LOGFILE_BUFFER_SIZE: usize = 1024;
const INVALID_PROCESSTRACE_HANDLE: u64 = u64::MAX;

extern "system" fn on_event_record(record: *const u8) {
    if record.is_null() {
        return;
    }
    unsafe {
        let provider: &[u8] = std::slice::from_raw_parts(record.add(REC_PROVIDER_ID), 16);
        if provider != KERNEL_NETWORK_GUID {
            return;
        }
        let context = std::ptr::read(record.add(REC_USER_CONTEXT) as *const *const EtwCounters);
        if context.is_null() {
            return;
        }
        let process_id = u32::from_ne_bytes(
            std::ptr::read(record.add(REC_PROCESS_ID) as *const [u8; 4]),
        ) as i64;
        let event_id = u16::from_ne_bytes(
            std::ptr::read(record.add(REC_EVENT_ID) as *const [u8; 2]),
        );
        let user_data_len = u16::from_ne_bytes(
            std::ptr::read(record.add(REC_USER_DATA_LENGTH) as *const [u8; 2]),
        ) as usize;
        let user_data =
            std::ptr::read(record.add(REC_USER_DATA) as *const *const u8);
        if user_data.is_null() || user_data_len == 0 {
            return;
        }
        let data = std::slice::from_raw_parts(user_data, user_data_len);
        if let Some(parsed) = parse_kernel_network_event(process_id, event_id, data) {
            (*context).record(
                parsed.process_id,
                parsed.size,
                parsed.incoming,
                Some(parsed.remote),
                parsed.remote_port,
            );
        }
    }
}

/// Kernel ETW session feeding `EtwCounters`. Port of `EtwNetworkMonitor`.
pub struct KernelNetworkMonitor {
    pub counters: Arc<EtwCounters>,
    running: AtomicBool,
    pump: std::sync::Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl Default for KernelNetworkMonitor {
    fn default() -> Self {
        Self::new()
    }
}

impl KernelNetworkMonitor {
    pub fn new() -> Self {
        Self {
            counters: Arc::new(EtwCounters::new()),
            running: AtomicBool::new(false),
            pump: std::sync::Mutex::new(None),
        }
    }

    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::Relaxed)
    }

    /// Attempt to start the kernel ETW session. Returns false if unavailable
    /// (e.g. not elevated), matching the C# TryStart contract.
    pub fn try_start(&self) -> bool {
        if self.running.load(Ordering::Relaxed) {
            return true;
        }
        // Clear any stale session of the same name (StopOnDispose semantics).
        let _ = control_stop();

        let mut properties = build_properties();
        let instance = wide("NT Kernel Logger");
        let mut trace_id: u64 = 0;
        let rc = unsafe {
            StartTraceW(
                &mut trace_id,
                instance.as_ptr(),
                properties.as_mut_ptr(),
            )
        };
        if rc != ERROR_SUCCESS {
            eprintln!("[ETW] StartTrace failed: {rc}");
            return false;
        }
        let enable_rc = unsafe {
            EnableTraceEx2(
                trace_id,
                SYSTEM_TRACE_PROVIDER.as_ptr(),
                EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                0,
                EVENT_TRACE_FLAG_NETWORK_TCPIP,
                0,
                0,
                std::ptr::null_mut(),
            )
        };
        if enable_rc != ERROR_SUCCESS {
            eprintln!("[ETW] EnableTraceEx2(NETWORK_TCPIP) failed: {enable_rc} (continuing with StartTrace EnableFlags)");
        }
        self.running.store(true, Ordering::Relaxed);
        let counters = self.counters.clone();
        let running = &self.running;
        // SAFETY of the raw pointer: the pump thread borrows `running` only
        // through an Arc-free atomic reference tied to session lifetime;
        // stop() joins the pump before the monitor can be dropped.
        let running_ptr = running as *const AtomicBool as usize;
        let handle = std::thread::Builder::new()
            .name("OpenWire-ETW".to_string())
            .spawn(move || {
                let running_ref = unsafe { &*(running_ptr as *const AtomicBool) };
                pump_loop(&counters, running_ref);
            });
        match handle {
            Ok(handle) => {
                *self.pump.lock().unwrap() = Some(handle);
                true
            }
            Err(_) => {
                self.running.store(false, Ordering::Relaxed);
                let _ = control_stop();
                false
            }
        }
    }

    pub fn stop(&self) {
        if !self.running.swap(false, Ordering::Relaxed) && self.pump.lock().unwrap().is_none() {
            return;
        }
        let _ = control_stop();
        if let Some(handle) = self.pump.lock().unwrap().take() {
            let _ = handle.join();
        }
    }
}

impl Drop for KernelNetworkMonitor {
    fn drop(&mut self) {
        self.stop();
    }
}

fn pump_loop(counters: &Arc<EtwCounters>, running: &AtomicBool) {
    let mut logfile = vec![0u8; LOGFILE_BUFFER_SIZE];
    let logger_name = wide("NT Kernel Logger");
    put_ptr(&mut logfile, LOGFILE_LOGGER_NAME, logger_name.as_ptr() as usize);
    put_u32(
        &mut logfile,
        LOGFILE_PROCESS_TRACE_MODE,
        EVENT_TRACE_REAL_TIME_MODE | PROCESS_TRACE_MODE_EVENT_RECORD,
    );
    put_ptr(
        &mut logfile,
        LOGFILE_EVENT_RECORD_CALLBACK,
        on_event_record as *const () as usize,
    );
    put_ptr(
        &mut logfile,
        LOGFILE_CONTEXT,
        Arc::as_ptr(counters) as usize,
    );
    let handle = unsafe { OpenTraceW(logfile.as_mut_ptr()) };
    if handle == INVALID_PROCESSTRACE_HANDLE {
        running.store(false, Ordering::Relaxed);
        eprintln!("[ETW] OpenTrace failed");
        return;
    }
    let mut handles = [handle];
    let rc = unsafe {
        ProcessTrace(
            handles.as_mut_ptr(),
            1,
            std::ptr::null(),
            std::ptr::null(),
        )
    };
    if rc != ERROR_SUCCESS {
        eprintln!("[ETW] ProcessTrace stopped: {rc}");
    }
    unsafe {
        CloseTrace(handle);
    }
    running.store(false, Ordering::Relaxed);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_send_recv_payloads() {
        // v4 send: size=512, dst 93.184.216.34, dport 443, sport 54321
        let mut send = Vec::new();
        send.extend_from_slice(&512u32.to_le_bytes());
        send.extend_from_slice(&[93, 184, 216, 34]);
        send.extend_from_slice(&443u16.to_le_bytes());
        send.extend_from_slice(&54321u16.to_le_bytes());
        let parsed = parse_kernel_network_event(4242, 10, &send).unwrap();
        assert_eq!(parsed.process_id, 4242);
        assert_eq!(parsed.size, 512);
        assert!(!parsed.incoming);
        assert_eq!(parsed.remote.to_string(), "93.184.216.34");
        assert_eq!(parsed.remote_port, 443);

        // v4 recv: size=1024, src 1.2.3.4, sport 53, dport 5353
        let mut recv = Vec::new();
        recv.extend_from_slice(&1024u32.to_le_bytes());
        recv.extend_from_slice(&[1, 2, 3, 4]);
        recv.extend_from_slice(&53u16.to_le_bytes());
        recv.extend_from_slice(&5353u16.to_le_bytes());
        let parsed = parse_kernel_network_event(7, 11, &recv).unwrap();
        assert!(parsed.incoming);
        assert_eq!(parsed.remote_port, 53);

        // v6 udp send: id 58
        let mut send6 = Vec::new();
        send6.extend_from_slice(&64u32.to_le_bytes());
        send6.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        send6.extend_from_slice(&5353u16.to_le_bytes());
        send6.extend_from_slice(&1234u16.to_le_bytes());
        let parsed = parse_kernel_network_event(9, 58, &send6).unwrap();
        assert_eq!(parsed.remote.to_string(), "::1");
        assert_eq!(parsed.remote_port, 5353);

        // Unrelated ids and short payloads are ignored.
        assert!(parse_kernel_network_event(1, 12, &send).is_none());
        assert!(parse_kernel_network_event(1, 10, &[1, 2]).is_none());
    }

    #[test]
    fn try_start_graceful_without_elevation() {
        let monitor = KernelNetworkMonitor::new();
        let started = monitor.try_start();
        if started {
            assert!(monitor.is_running());
            monitor.stop();
            assert!(!monitor.is_running());
        }
        // Unelevated shells land here: StartTrace fails and we stay stopped.
    }
}
