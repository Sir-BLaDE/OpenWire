#![windows_subsystem = "windows"]

use std::ffi::c_void;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use openwire_core::ipc::peer_identity;
use openwire_core::models::{GraphRange, UsageGroupBy};
use openwire_core::util::byte_formatter;

use openwire_service::engine::monitor_engine::MonitorEngine;
use openwire_service::ipc::server::IpcServer;
use openwire_service::storage::storage_security;

static CTRL_C: AtomicBool = AtomicBool::new(false);
static SHUTDOWN: AtomicBool = AtomicBool::new(false);

extern "system" fn console_ctrl_handler(_control_type: u32) -> i32 {
    CTRL_C.store(true, Ordering::Relaxed);
    SHUTDOWN.store(true, Ordering::Relaxed);
    1 // TRUE: handled
}

#[link(name = "kernel32")]
extern "system" {
    fn SetConsoleCtrlHandler(handler: Option<extern "system" fn(u32) -> i32>, add: i32) -> i32;
    fn CreateMutexW(
        attributes: *mut c_void,
        initial_owner: i32,
        name: *const u16,
    ) -> *mut c_void;
    fn CloseHandle(handle: *mut c_void) -> i32;
    fn SetLastError(code: u32);
    fn GetLastError() -> u32;
    fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut c_void;
    fn GetExitCodeProcess(handle: *mut c_void, exit_code: *mut u32) -> i32;
}

#[link(name = "shell32")]
extern "system" {
    fn ShellExecuteW(
        hwnd: *mut c_void,
        verb: *const u16,
        file: *const u16,
        parameters: *const u16,
        directory: *const u16,
        show_cmd: i32,
    ) -> isize;
}

const ERROR_ALREADY_EXISTS: u32 = 183;
const ERROR_CANCELLED: u32 = 1223;
const STILL_ACTIVE: u32 = 259;

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn is_elevated() -> bool {
    peer_identity::try_get_process_info(std::process::id() as i64)
        .map(|info| info.is_elevated)
        .unwrap_or(false)
}

fn quote_arg(arg: &str) -> String {
    if arg.contains(' ') || arg.contains('"') {
        format!("\"{}\"", arg.replace('"', "\\\""))
    } else {
        arg.to_string()
    }
}

fn try_relaunch_elevated(args: &[String]) -> i32 {
    let exe = std::env::current_exe()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|_| "OpenWire.Service.exe".to_string());
    let verb = wide("runas");
    let file = wide(&exe);
    let params_text = args.iter().map(|a| quote_arg(a)).collect::<Vec<_>>().join(" ");
    let params = wide(&params_text);
    unsafe { SetLastError(0) };
    let result = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            file.as_ptr(),
            params.as_ptr(),
            std::ptr::null(),
            10, // SW_SHOWDEFAULT
        )
    };
    if result <= 32 {
        let err = unsafe { GetLastError() };
        if err == ERROR_CANCELLED {
            eprintln!("Administrator rights are required to run the OpenWire engine.");
        } else {
            eprintln!("Failed to elevate: ShellExecute failed with error {err}");
        }
        1
    } else {
        0
    }
}

fn print_banner() {
    println!("  ___                 _      ___");
    println!(" / _ \\ _ __  ___ _ _ | | /| / (_)_ _ ___");
    println!("| (_) | '_ \\/ -_) ' \\| |/ |/ / (_)_ _ ___");
    println!(" \\___/| .__/\\___|_|\\_\\ |_\\ |_/\\___/|_| \\___|   engine 0.1.0");
    println!("      |_|   open-source network monitor + firewall");
    println!();
}

fn parse_parent_pid(args: &[String]) -> i64 {
    for i in 0..args.len().saturating_sub(1) {
        if args[i] == "--parent-app" {
            if let Ok(pid) = args[i + 1].parse::<i64>() {
                if pid > 0 {
                    return pid;
                }
            }
        }
    }
    0
}

fn is_expected_app_path(path: &str) -> bool {
    let base_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_default();
    let local = base_dir.join("OpenWire.App.exe");
    if peer_identity::paths_equal(path, &local.to_string_lossy()) {
        return true;
    }
    let base_text = base_dir.to_string_lossy();
    let config = if base_text.to_lowercase().contains("release") {
        "Release"
    } else {
        "Debug"
    };
    let dev = format!(
        "{}\\..\\..\\..\\..\\OpenWire.App\\bin\\{config}\\net9.0-windows\\OpenWire.App.exe",
        base_dir.display()
    );
    peer_identity::paths_equal(path, &dev)
}

fn resolve_data_dir(args: &[String]) -> Result<PathBuf, String> {
    for i in 0..args.len().saturating_sub(1) {
        if args[i] == "--data" || args[i] == "-d" {
            return storage_security::normalize_local_directory(&args[i + 1]);
        }
    }
    let default_dir = PathBuf::from(
        std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".to_string()),
    )
    .join("OpenWire");
    // Pointer override (written on storage relocation), guarded like the C#.
    if storage_security::ensure_private_directory(&default_dir).is_ok() {
        let pointer = openwire_service::engine::monitor_misc::data_dir_pointer_path();
        if pointer.exists() {
            let pointer_ok = storage_security::reject_reparse_file(&pointer)
                .and_then(|_| storage_security::ensure_private_file(&pointer));
            if pointer_ok.is_ok() {
                if let Ok(text) = std::fs::read_to_string(&pointer) {
                    let dir = text.trim();
                    if !dir.is_empty() && PathBuf::from(dir).exists() {
                        if let Ok(normalized) =
                            storage_security::normalize_local_directory(dir)
                        {
                            return Ok(normalized);
                        }
                    }
                }
            }
        }
    }
    Ok(default_dir)
}

fn process_exists(pid: i64) -> bool {
    let handle = unsafe { OpenProcess(0x1000, 0, pid as u32) };
    if handle.is_null() {
        return false;
    }
    let mut code: u32 = 0;
    let ok = unsafe { GetExitCodeProcess(handle, &mut code) };
    unsafe {
        CloseHandle(handle);
    }
    ok != 0 && code == STILL_ACTIVE
}

fn request_shutdown() {
    SHUTDOWN.store(true, Ordering::Relaxed);
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();

    if !is_elevated() && !args.iter().any(|a| a == "--no-elevate") {
        std::process::exit(try_relaunch_elevated(&args));
    }

    print_banner();

    let parent_pid = parse_parent_pid(&args);
    let daemon = args.iter().any(|a| a == "--daemon");
    let self_test = args.iter().any(|a| a == "--selftest");
    if parent_pid == 0 && !daemon && !self_test {
        eprintln!("OpenWire.Service requires --parent-app <pid>, --daemon, or --selftest.");
        std::process::exit(2);
    }

    let mut expected_client_sid: Option<String> = None;
    if parent_pid > 0 {
        match peer_identity::try_get_process_info(parent_pid) {
            Some(info) if is_expected_app_path(&info.image_path) => {
                expected_client_sid = Some(info.user_sid.clone());
            }
            _ => {
                eprintln!("The requested parent is not the expected OpenWire.App executable.");
                std::process::exit(3);
            }
        }
    }
    let authorized_sid = match expected_client_sid {
        Some(sid) => sid,
        None => match peer_identity::try_get_process_info(std::process::id() as i64) {
            Some(info) => info.user_sid,
            None => {
                eprintln!("Unable to determine the IPC user SID.");
                std::process::exit(1);
            }
        },
    };

    // Singleton: one engine per machine.
    let mutex_name = wide(r"Global\OpenWire.Engine.Singleton");
    unsafe { SetLastError(0) };
    let mutex = unsafe { CreateMutexW(std::ptr::null_mut(), 0, mutex_name.as_ptr()) };
    if mutex.is_null() {
        eprintln!("Failed to create the singleton mutex: error {}", unsafe { GetLastError() });
        std::process::exit(1);
    }
    if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
        println!("Another OpenWire engine is already running - exiting.");
        unsafe {
            CloseHandle(mutex);
        }
        std::process::exit(0);
    }

    let data_dir = match resolve_data_dir(&args)
        .and_then(|dir| storage_security::ensure_private_directory(&dir))
    {
        Ok(dir) => dir,
        Err(ex) => {
            eprintln!("Invalid or insecure data directory: {ex}");
            std::process::exit(4);
        }
    };
    println!("Data directory : {}", data_dir.display());
    println!("Elevated       : {}", is_elevated());
    if !is_elevated() {
        println!("  ! Not elevated - per-app ETW capture and firewall control are disabled (global graph still works).");
    }
    println!();

    let exit_when_idle = !daemon;
    unsafe {
        SetConsoleCtrlHandler(Some(console_ctrl_handler), 1);
    }

    let engine = match MonitorEngine::new(data_dir.clone()) {
        Ok(engine) => Arc::new(engine),
        Err(ex) => {
            eprintln!("Failed to create engine: {ex}");
            std::process::exit(1);
        }
    };
    engine.start();

    if self_test {
        let code = run_self_test(&engine);
        engine.dispose();
        unsafe {
            CloseHandle(mutex);
        }
        std::process::exit(code);
    }

    if parent_pid > 0 {
        std::thread::spawn(move || loop {
            std::thread::sleep(Duration::from_millis(500));
            if SHUTDOWN.load(Ordering::Relaxed) {
                return;
            }
            if !process_exists(parent_pid) {
                request_shutdown();
                return;
            }
        });
    }

    let shutdown_flag: Arc<dyn Fn() + Send + Sync> = Arc::new(request_shutdown);
    let server = IpcServer::new(
        engine.clone(),
        exit_when_idle,
        shutdown_flag,
        parent_pid,
        authorized_sid,
    );
    server.start();
    println!(r"Listening on named pipe: \\.\pipe\OpenWire.Engine");
    println!("Engine running. Press Ctrl+C to stop.\n");

    while !SHUTDOWN.load(Ordering::Relaxed) {
        std::thread::sleep(Duration::from_millis(200));
    }
    println!("Shutting down...");
    server.dispose();
    engine.dispose();
    unsafe {
        CloseHandle(mutex);
    }
}

fn run_self_test(engine: &MonitorEngine) -> i32 {
    println!("Running self-test for ~10 seconds (generate some network activity)...\n");
    for i in 0..10 {
        if SHUTDOWN.load(Ordering::Relaxed) {
            return 130;
        }
        std::thread::sleep(Duration::from_secs(1));
        let s = engine.get_status();
        println!(
            "  t+{:2}s  down {:>12}   up {:>12}   apps:{:3}  conns:{:3}",
            i + 1,
            byte_formatter::rate(s.download_bytes_per_sec),
            byte_formatter::rate(s.upload_bytes_per_sec),
            s.active_app_count,
            s.active_connection_count
        );
    }
    let graph = engine.get_graph(GraphRange::FiveMinutes, None);
    println!(
        "\nGraph (5 min): {} points, peak {}/interval",
        graph.samples.len(),
        byte_formatter::bytes(graph.peak_bytes)
    );
    let usage = engine.get_usage(GraphRange::Day, UsageGroupBy::Apps);
    let filter_app = usage
        .apps
        .first()
        .map(|a| a.app.id.clone())
        .unwrap_or_else(|| "selftest-no-such-app".to_string());
    let app_graph = engine.get_graph(GraphRange::ThreeHours, Some(&filter_app));
    println!(
        "Graph (3 h, filtered to '{}'): {} points, peak {}/interval",
        filter_app,
        app_graph.samples.len(),
        byte_formatter::bytes(app_graph.peak_bytes)
    );
    println!("\nTop apps today:");
    for a in usage.apps.iter().take(8) {
        println!(
            "  {:<28} down {:>10}  up {:>10}  [{:?}]",
            a.app.name,
            byte_formatter::bytes(a.bytes_in),
            byte_formatter::bytes(a.bytes_out),
            a.firewall_status
        );
    }
    let insights = engine.get_insights(GraphRange::Week, 0, 0);
    let busiest = if insights.busiest_hour < 0 {
        "n/a".to_string()
    } else {
        format!("{}:00", insights.busiest_hour)
    };
    println!(
        "\nInsights (week): {} total, {} apps, {} active day(s), busiest hour {}, {} anomal(ies)",
        byte_formatter::bytes(insights.total_bytes()),
        insights.active_apps,
        insights.active_days,
        busiest,
        insights.anomalies.len()
    );
    for hl in &insights.highlights {
        println!("  \u{2022} {hl}");
    }
    for an in insights.anomalies.iter().take(5) {
        println!("  ! [{:?}] {}", an.kind, an.title);
    }
    let conns = engine.get_connections();
    println!("\nActive connections: {}", conns.len());
    for c in conns.iter().take(10) {
        println!(
            "  {:<24} {}:{:<5} {:<3} [{}]",
            c.app_name,
            c.remote_display(),
            c.remote_port,
            c.geo.country_code,
            c.state
        );
    }
    let hw = engine.get_hardware(None, 0, true, true);
    println!(
        "\nHardware: CPU {:.0}%  Mem {} ({:.0}%)  Disk R {} W {}  GPU {:.0}%  history:{}",
        hw.cpu_percent,
        byte_formatter::bytes(hw.memory_used_bytes),
        hw.memory_percent,
        byte_formatter::rate(hw.disk_read_bytes_per_sec),
        byte_formatter::rate(hw.disk_write_bytes_per_sec),
        hw.gpu_percent,
        hw.history.len()
    );
    println!("\nSelf-test complete.");
    0
}
