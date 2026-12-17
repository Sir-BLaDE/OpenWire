#![windows_subsystem = "windows"]

use std::collections::VecDeque;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::Arc;
use std::time::{Duration, Instant};

use egui::{Color32, RichText, Stroke};

use openwire_core::ipc::{
    AckAlertRequest, ActivateFirewallProfileRequest, ClearDataRequest, FirewallResponse as FirewallResponseMsg,
    GetAlertsRequest, GetConnectionsRequest, GetDevicesRequest, GetFirewallRequest, GetGraphRequest,
    GetHardwareRequest, GetInsightsRequest, GetSettingsRequest, GetStatusRequest, GetStorageInfoRequest,
    GetUsageRequest, HelloRequest, HelloResponse, IpcChannel, IpcMessage, RenameDeviceRequest,
    ResolveAppDecisionRequest, SetAppBlockedRequest, SetFirewallModeRequest, SetLockdownRequest,
    SetSettingsRequest, SetStorageLocationRequest, SetUiActiveRequest, SubscribeLiveRequest,
    UsageResponse,
};
use openwire_core::models::{
    Alert, AppSettings, ClearDataMode, ConnectionInfo, Device, EngineStatus, FirewallMode,
    GraphRange, HardwareSnapshot, InsightsReport, StorageInfo, TrafficSeries, UsageGroupBy,
};

#[derive(Debug, Clone)]
struct FirewallPrompt {
    app_id: String,
    app_name: String,
    remote_address: String,
    remote_port: i64,
}
use openwire_core::ipc::{connect_pipe_client, PipeIo, PIPE_NAME};

use tray_icon::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem, Submenu};
use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};

// Balloon notifications go through tray_balloon() (Shell_NotifyIconW on the
// tray window; see its uid note there).
struct TrayHandles {
    icon: TrayIcon,
    resume_item: MenuItem,
    lift_item: MenuItem,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Traffic,
    Usage,
    Firewall,
    Things,
    Alerts,
    Analytics,
    Hardware,
    Settings,
}

impl Tab {
    fn label(self) -> &'static str {
        match self {
            Tab::Traffic => "Tráfico",
            Tab::Usage => "Uso",
            Tab::Firewall => "Firewall",
            Tab::Things => "Dispositivos",
            Tab::Alerts => "Alertas",
            Tab::Analytics => "Analíticas",
            Tab::Hardware => "Hardware",
            Tab::Settings => "Ajustes",
        }
    }
    fn all() -> [Tab; 8] {
        [
            Tab::Traffic,
            Tab::Usage,
            Tab::Firewall,
            Tab::Things,
            Tab::Alerts,
            Tab::Analytics,
            Tab::Hardware,
            Tab::Settings,
        ]
    }
}

struct OpenWireApp {
    tab: Tab,
    channel: Option<Arc<IpcChannel<PipeIo>>>,
    channel_rx: Receiver<Arc<IpcChannel<PipeIo>>>,
    rx: Receiver<IpcMessage>,
    hello: Option<HelloResponse>,
    status: Option<EngineStatus>,
    graph: Option<TrafficSeries>,
    usage: Option<UsageResponse>,
    usage_range: GraphRange,
    usage_group: UsageGroupBy,
    connections: Vec<ConnectionInfo>,
    alerts: Vec<Alert>,
    devices: Vec<Device>,
    hardware: Option<HardwareSnapshot>,
    hardware_stream: Option<(String, i64)>,
    insights: Option<InsightsReport>,
    insights_range: GraphRange,
    firewall: Option<FirewallResponseMsg>,
    settings_edit: Option<AppSettings>,
    prompt: Option<FirewallPrompt>,
    prompt_remember: bool,
    renaming_device: Option<String>,
    rename_text: String,
    tray: Option<TrayHandles>,
    exiting: bool,
    snoozed_until: Option<Instant>,
    tray_lift_shown: bool,
    minimize_to_tray_cached: bool,
    notify_cached: bool,
    graph_app_filter: String,
    autostart_error: Option<String>,
    profile_name_draft: String,
    quota_app_id: String,
    quota_exe: String,
    quota_limit: i64,
    quota_period: openwire_core::models::QuotaPeriod,
    quota_auto_block: bool,
    list_name: String,
    list_url: String,
    storage: Option<StorageInfo>,
    confirm_clear_all: bool,
    relocate_dir: String,
    range: GraphRange,
    down_history: VecDeque<f64>,
    up_history: VecDeque<f64>,
    last_poll: Instant,
    next_corr: u64,
}

impl OpenWireApp {
    fn new() -> Self {
        let (tx, rx) = channel::<IpcMessage>();
        let (channel_tx, channel_rx) = channel::<Arc<IpcChannel<PipeIo>>>();
        std::thread::Builder::new()
            .name("OpenWire-UIIpc".to_string())
            .spawn(move || connection_loop(tx, channel_tx))
            .ok();
        Self {
            tab: Tab::Traffic,
            channel: None,
            channel_rx,
            rx,
            hello: None,
            status: None,
            graph: None,
            usage: None,
            usage_range: GraphRange::Day,
            usage_group: UsageGroupBy::Apps,
            connections: Vec::new(),
            alerts: Vec::new(),
            devices: Vec::new(),
            hardware: None,
            hardware_stream: None,
            insights: None,
            insights_range: GraphRange::Week,
            firewall: None,
            settings_edit: None,
            prompt: None,
            prompt_remember: true,
            renaming_device: None,
            rename_text: String::new(),
            tray: build_tray(),
            exiting: false,
            snoozed_until: None,
            tray_lift_shown: false,
            minimize_to_tray_cached: true,
            notify_cached: true,
            graph_app_filter: String::new(),
            autostart_error: None,
            profile_name_draft: String::new(),
            quota_app_id: String::new(),
            quota_exe: String::new(),
            quota_limit: 1_000_000_000,
            quota_period: openwire_core::models::QuotaPeriod::Monthly,
            quota_auto_block: false,
            list_name: String::new(),
            list_url: String::new(),
            storage: None,
            confirm_clear_all: false,
            relocate_dir: String::new(),
            range: GraphRange::FiveMinutes,
            down_history: VecDeque::new(),
            up_history: VecDeque::new(),
            last_poll: Instant::now() - Duration::from_secs(10),
            next_corr: 1,
        }
    }

    fn send(&mut self, mut message: IpcMessage) {
        let Some(channel) = &self.channel else {
            return;
        };
        let corr = format!("ui-{}", self.next_corr);
        self.next_corr += 1;
        message.set_correlation_id(Some(corr));
        let _ = channel.send(&message);
    }

    fn poll(&mut self) {
        if self.channel.is_none() {
            return;
        }
        if self.last_poll.elapsed() < Duration::from_secs(2) {
            return;
        }
        self.last_poll = Instant::now();
        self.send(IpcMessage::GetStatusRequest(GetStatusRequest::default()));
        self.send(IpcMessage::GetGraphRequest(GetGraphRequest {
            correlation_id: None,
            range: self.range,
            app_id: if self.graph_app_filter.trim().is_empty() {
                None
            } else {
                Some(self.graph_app_filter.trim().to_string())
            },
        }));
        match self.tab {
            Tab::Traffic => {
                self.send(IpcMessage::GetConnectionsRequest(
                    GetConnectionsRequest::default(),
                ));
            }
            Tab::Usage => {
                self.send(IpcMessage::GetUsageRequest(GetUsageRequest {
                    correlation_id: None,
                    range: self.usage_range,
                    group_by: self.usage_group,
                }));
            }
            Tab::Alerts => {
                self.send(IpcMessage::GetAlertsRequest(GetAlertsRequest {
                    correlation_id: None,
                    limit: 200,
                }));
            }
            Tab::Things => {
                self.send(IpcMessage::GetDevicesRequest(GetDevicesRequest::default()));
            }
            Tab::Analytics => {
                self.send(IpcMessage::GetInsightsRequest(GetInsightsRequest {
                    correlation_id: None,
                    range: self.insights_range,
                    from_unix: 0,
                    to_unix: 0,
                }));
            }
            Tab::Firewall => {
                self.send(IpcMessage::GetFirewallRequest(GetFirewallRequest::default()));
            }
            Tab::Settings => {
                if self.settings_edit.is_none() {
                    self.send(IpcMessage::GetSettingsRequest(GetSettingsRequest::default()));
                }
                self.send(IpcMessage::GetStorageInfoRequest(
                    GetStorageInfoRequest::default(),
                ));
            }
            Tab::Hardware => {
                let (stream_id, after) = self
                    .hardware_stream
                    .clone()
                    .map(|(id, seq)| (Some(id), seq))
                    .unwrap_or((None, 0));
                self.send(IpcMessage::GetHardwareRequest(GetHardwareRequest {
                    correlation_id: None,
                    history_stream_id: stream_id,
                    after_history_sequence: after,
                    omit_details: false,
                }));
            }
        }
    }

    fn drain_messages(&mut self) {
        while let Ok(announced) = self.channel_rx.try_recv() {
            self.channel = Some(announced);
            self.last_poll = Instant::now() - Duration::from_secs(10);
        }
        while let Ok(message) = self.rx.try_recv() {
            self.apply(message);
        }
    }

    fn apply(&mut self, message: IpcMessage) {
        match message {
            IpcMessage::HelloResponse(resp) => self.hello = Some(resp),
            IpcMessage::StatusResponse(resp) => self.status = Some(resp.status),
            IpcMessage::StatusChangedEvent(evt) => self.status = Some(evt.status),
            IpcMessage::GraphResponse(resp) => self.graph = Some(resp.series),
            IpcMessage::UsageResponse(resp) => self.usage = Some(resp),
            IpcMessage::ConnectionsResponse(resp) => self.connections = resp.connections,
            IpcMessage::AlertsResponse(resp) => self.alerts = resp.alerts,
            IpcMessage::DevicesResponse(resp) => self.devices = resp.devices,
            IpcMessage::InsightsResponse(resp) => self.insights = Some(resp.report),
            IpcMessage::HardwareResponse(resp) => {
                if let Some(id) = &resp.hardware.history_stream_id {
                    self.hardware_stream = Some((id.clone(), resp.hardware.latest_history_sequence));
                }
                match &mut self.hardware {
                    Some(existing) if !resp.hardware.history_reset => {
                        existing.cpu_percent = resp.hardware.cpu_percent;
                        existing.memory_percent = resp.hardware.memory_percent;
                        existing.memory_used_bytes = resp.hardware.memory_used_bytes;
                        existing.memory_total_bytes = resp.hardware.memory_total_bytes;
                        existing.disk_read_bytes_per_sec = resp.hardware.disk_read_bytes_per_sec;
                        existing.disk_write_bytes_per_sec = resp.hardware.disk_write_bytes_per_sec;
                        existing.gpu_percent = resp.hardware.gpu_percent;
                        existing.gpu_memory_used_bytes = resp.hardware.gpu_memory_used_bytes;
                        existing.history_stream_id = resp.hardware.history_stream_id.clone();
                        existing.latest_history_sequence = resp.hardware.latest_history_sequence;
                        existing.processes = resp.hardware.processes.clone();
                        existing.resources = resp.hardware.resources.clone();
                        existing.history.extend(resp.hardware.history.clone());
                    }
                    _ => self.hardware = Some(resp.hardware),
                }
            }
            IpcMessage::FirewallResponse(resp) => self.firewall = Some(resp),
            IpcMessage::StorageInfoResponse(resp) => self.storage = Some(resp.storage),
            IpcMessage::SettingsResponse(resp) => {
                self.minimize_to_tray_cached = resp.settings.minimize_to_tray;
                self.notify_cached = resp.settings.show_desktop_notifications;
                if self.settings_edit.is_none() {
                    let mut settings = resp.settings;
                    settings.launch_on_startup = autostart_is_enabled();
                    self.settings_edit = Some(settings);
                }
            }
            IpcMessage::FirewallPromptEvent(evt) => {
                self.prompt_remember = true;
                self.prompt = Some(FirewallPrompt {
                    app_id: evt.app.id.clone(),
                    app_name: evt.app.name.clone(),
                    remote_address: evt.remote_address.clone(),
                    remote_port: evt.remote_port,
                });
            }
            IpcMessage::AlertRaisedEvent(evt) => {
                let should_notify = self.notify_cached
                    && self
                        .snoozed_until
                        .is_none_or(|until| Instant::now() >= until)
                    && evt.alert.severity != openwire_core::models::AlertSeverity::Info;
                if should_notify {
                    if let Some(tray) = &self.tray {
                        tray_balloon(
                            tray.icon.window_handle() as usize,
                            &evt.alert.title,
                            &evt.alert.message,
                            evt.alert.severity
                                == openwire_core::models::AlertSeverity::Critical,
                        );
                    }
                }
                self.alerts.insert(0, evt.alert);
                self.alerts.truncate(200);
            }
            IpcMessage::DeviceChangedEvent(evt) => {
                if let Some(existing) = self
                    .devices
                    .iter_mut()
                    .find(|d| d.id.eq_ignore_ascii_case(&evt.device.id))
                {
                    *existing = evt.device;
                } else if !evt.removed {
                    self.devices.push(evt.device);
                }
            }
            IpcMessage::LiveTickEvent(tick) => {
                self.down_history.push_back(tick.download_bytes_per_sec);
                self.up_history.push_back(tick.upload_bytes_per_sec);
                while self.down_history.len() > 300 {
                    self.down_history.pop_front();
                    self.up_history.pop_front();
                }
            }
            _ => {}
        }
    }
}

const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const RUN_VALUE: &str = "OpenWire";

fn expected_autostart_command() -> Option<String> {
    let exe = std::env::current_exe().ok()?;
    if !exe.exists() {
        return None;
    }
    Some(format!("\"{}\"", exe.display()))
}

fn autostart_is_enabled() -> bool {
    let Some(expected) = expected_autostart_command() else {
        return false;
    };
    match openwire_core::native::registry::read_string_value(
        openwire_core::native::registry::HKEY_CURRENT_USER,
        RUN_KEY,
        RUN_VALUE,
    ) {
        Some(actual) => actual.eq_ignore_ascii_case(&expected),
        None => false,
    }
}

fn autostart_configure(enabled: bool) -> (bool, Option<String>) {
    if enabled {
        let Some(command) = expected_autostart_command() else {
            return (false, Some("No se localizó el ejecutable de OpenWire.".to_string()));
        };
        if !openwire_core::native::registry::set_string_value(
            openwire_core::native::registry::HKEY_CURRENT_USER,
            RUN_KEY,
            RUN_VALUE,
            &command,
        ) {
            return (autostart_is_enabled(), Some("No se pudo escribir la clave Run.".to_string()));
        }
    } else {
        let _ = openwire_core::native::registry::delete_value(
            openwire_core::native::registry::HKEY_CURRENT_USER,
            RUN_KEY,
            RUN_VALUE,
        );
    }
    let actual = autostart_is_enabled();
    (actual, None)
}

fn tray_rgba() -> (Vec<u8>, u32, u32) {
    // 32x32 transparent canvas with an orange ring + center dot (drawn at runtime, like the C# glyph).
    let size = 32u32;
    let mut rgba = vec![0u8; (size * size * 4) as usize];
    for y in 0..size {
        for x in 0..size {
            let dx = x as f64 - 15.5;
            let dy = y as f64 - 15.5;
            let dist = (dx * dx + dy * dy).sqrt();
            let on_ring = (9.0..13.5).contains(&dist);
            let on_dot = dist < 3.5;
            if on_ring || on_dot {
                let i = ((y * size + x) * 4) as usize;
                rgba[i] = 240;
                rgba[i + 1] = 140;
                rgba[i + 2] = 40;
                rgba[i + 3] = 255;
            }
        }
    }
    (rgba, size, size)
}

fn make_tray_icon() -> Icon {
    let (rgba, width, height) = tray_rgba();
    Icon::from_rgba(rgba, width, height).unwrap_or_else(|_| {
        Icon::from_rgba(vec![240, 140, 40, 255], 1, 1).expect("1x1 icon")
    })
}

fn build_tray() -> Option<TrayHandles> {
    let menu = Menu::new();
    let open = MenuItem::with_id("ow-open", "Abrir OpenWire", true, None);
    let snooze_menu = Submenu::new("Silenciar notificaciones", true);
    let _ = snooze_menu.append(&MenuItem::with_id("ow-snooze-30m", "30 min", true, None));
    let _ = snooze_menu.append(&MenuItem::with_id("ow-snooze-1h", "1 hora", true, None));
    let _ = snooze_menu.append(&MenuItem::with_id("ow-snooze-8h", "8 horas", true, None));
    let resume = MenuItem::with_id("ow-resume", "Reanudar notificaciones", false, None);
    let panic_menu = Submenu::new("Lockdown temporal", true);
    let _ = panic_menu.append(&MenuItem::with_id("ow-panic-15m", "15 min", true, None));
    let _ = panic_menu.append(&MenuItem::with_id("ow-panic-1h", "1 hora", true, None));
    let _ = panic_menu.append(&MenuItem::with_id("ow-panic-until", "Hasta levantar", true, None));
    let lift = MenuItem::with_id("ow-lift", "Levantar lockdown", false, None);
    let exit = MenuItem::with_id("ow-exit", "Salir", true, None);
    for item in [
        &open as &dyn tray_icon::menu::IsMenuItem,
        &PredefinedMenuItem::separator(),
        &snooze_menu,
        &resume,
        &panic_menu,
        &lift,
        &PredefinedMenuItem::separator(),
        &exit,
    ] {
        if let Err(ex) = menu.append(item) {
            eprintln!("[Tray] menu append failed: {ex}");
        }
    }
    match TrayIconBuilder::new()
        .with_menu(Box::new(menu))
        .with_icon(make_tray_icon())
        .with_tooltip("OpenWire")
        .with_menu_on_left_click(false)
        .build()
    {
        Ok(icon) => Some(TrayHandles {
            icon,
            resume_item: resume,
            lift_item: lift,
        }),
        Err(ex) => {
            eprintln!("[Tray] creation failed: {ex}");
            None
        }
    }
}

/// Balloon notification via Shell_NotifyIconW on the tray-icon window.
/// tray-icon 0.22 exposes no notification API; the NotifyIcon uid it assigns
/// internally is 2 when this is the process's first TrayIconBuilder
/// (counter starts at 1: Builder::new consumes 1 for its id, the platform
/// icon takes 2). If that ever changes, NIM_MODIFY simply fails silently.
fn tray_balloon(hwnd: usize, title: &str, message: &str, warning: bool) {
    #[link(name = "shell32")]
    extern "system" {
        fn Shell_NotifyIconW(dw_message: u32, data: *const u8) -> i32;
    }
    const NIM_MODIFY: u32 = 1;
    const NIF_INFO: u32 = 0x10;
    const NIIF_INFO: u32 = 0x1;
    const NIIF_WARNING: u32 = 0x2;
    let mut buf = vec![0u8; 1024];
    let put_u32 = |buf: &mut [u8], offset: usize, value: u32| {
        buf[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    };
    put_u32(&mut buf, 0, 976); // NOTIFYICONDATAW size (V2)
    buf[8..16].copy_from_slice(&(hwnd as u64).to_le_bytes());
    put_u32(&mut buf, 16, 2); // uID (see note above)
    put_u32(&mut buf, 20, NIF_INFO);
    put_u32(&mut buf, 816, 6000); // uTimeout ms
    put_u32(&mut buf, 948, if warning { NIIF_WARNING } else { NIIF_INFO });
    let write_wide = |buf: &mut [u8], offset: usize, text: &str, max_chars: usize| {
        let units: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
        let count = units.len().min(max_chars + 1);
        for (i, unit) in units.iter().take(count).enumerate() {
            buf[offset + i * 2..offset + i * 2 + 2].copy_from_slice(&unit.to_le_bytes());
        }
    };
    write_wide(&mut buf, 820, title, 63); // szInfoTitle
    write_wide(&mut buf, 304, message, 255); // szInfo
    unsafe {
        Shell_NotifyIconW(NIM_MODIFY, buf.as_ptr());
    }
}

fn try_launch_engine() {
    use std::os::windows::process::CommandExt;
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let Some(dir) = exe.parent() else {
        return;
    };
    let service = ["OpenWire.Service.exe", "openwire-service.exe"]
        .iter()
        .map(|name| dir.join(name))
        .find(|candidate| candidate.exists());
    let Some(service) = service else {
        return;
    };
    let pid = std::process::id().to_string();
    let mut cmd = std::process::Command::new(service);
    cmd.arg("--parent-app")
        .arg(pid)
        .creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    match cmd.spawn() {
        Ok(_) => eprintln!("[UI] motor lanzado (elevado por UAC si procede)"),
        Err(ex) => eprintln!("[UI] no se pudo lanzar el motor: {ex}"),
    }
}

fn connection_loop(tx: Sender<IpcMessage>, channel_tx: Sender<Arc<IpcChannel<PipeIo>>>) {
    // If the engine is not reachable at startup, launch it elevated once
    // (it self-elevates via runas and validates our --parent-app identity).
    if connect_pipe_client(PIPE_NAME, 500).is_err() {
        try_launch_engine();
    }
    loop {
        let channel = match connect_pipe_client(PIPE_NAME, 3000) {
            Ok(channel) => Arc::new(channel),
            Err(_) => {
                std::thread::sleep(Duration::from_secs(1));
                continue;
            }
        };
        let mut hello = HelloRequest {
            correlation_id: Some("hello-ui".to_string()),
            client_version: "1.0.1".to_string(),
        };
        let _ = channel.send(&IpcMessage::HelloRequest(std::mem::take(&mut hello)));
        let _ = channel.send(&IpcMessage::SubscribeLiveRequest(SubscribeLiveRequest {
            correlation_id: Some("sub-ui".to_string()),
            subscribe: true,
        }));
        if channel_tx.send(channel.clone()).is_err() {
            return;
        }
        // Forward messages to the UI until the pipe closes.
        loop {
            match channel.receive() {
                Ok(Some(message)) => {
                    if tx.send(message).is_err() {
                        return;
                    }
                }
                Ok(None) => break,
                Err(_) => break,
            }
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

impl OpenWireApp {
    fn handle_tray(&mut self, ctx: &egui::Context) {
        // Snooze expiry.
        if let Some(until) = self.snoozed_until {
            if Instant::now() >= until {
                self.resume_notifications();
            }
        }
        if self.tray.is_none() {
            return;
        }
        // Icon clicks: left click (up) / double click opens the window.
        let tray_receiver = TrayIconEvent::receiver();
        while let Ok(event) = tray_receiver.try_recv() {
            let open = match &event {
                TrayIconEvent::Click {
                    button: MouseButton::Left,
                    button_state: MouseButtonState::Up,
                    ..
                } => true,
                TrayIconEvent::DoubleClick {
                    button: MouseButton::Left,
                    ..
                } => true,
                _ => false,
            };
            if open {
                ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
            }
        }
        // Menu actions.
        let menu_receiver = MenuEvent::receiver();
        while let Ok(event) = menu_receiver.try_recv() {
            match event.id().as_ref() {
                "ow-open" => {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                    ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
                }
                "ow-exit" => {
                    self.exiting = true;
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
                "ow-snooze-30m" => self.snooze(Duration::from_secs(30 * 60)),
                "ow-snooze-1h" => self.snooze(Duration::from_secs(3600)),
                "ow-snooze-8h" => self.snooze(Duration::from_secs(8 * 3600)),
                "ow-resume" => self.resume_notifications(),
                "ow-panic-15m" => self.set_lockdown_command(true, 900),
                "ow-panic-1h" => self.set_lockdown_command(true, 3600),
                "ow-panic-until" => self.set_lockdown_command(true, 0),
                "ow-lift" => self.set_lockdown_command(false, 0),
                _ => {}
            }
        }
        // Keep the lift item in sync with engine lockdown state.
        let locked = self
            .status
            .as_ref()
            .map(|s| s.lockdown_active)
            .unwrap_or(false);
        if locked != self.tray_lift_shown {
            self.tray_lift_shown = locked;
            if let Some(tray) = &self.tray {
                tray.lift_item.set_enabled(locked);
            }
        }
        // Close-to-tray.
        if self.tray.is_some() && self.minimize_to_tray_cached && !self.exiting {
            let close_requested = ctx.input(|i| i.viewport().close_requested());
            if close_requested {
                ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
                ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            }
        }
    }

    fn snooze(&mut self, duration: Duration) {
        self.snoozed_until = Some(Instant::now() + duration);
        if let Some(tray) = &self.tray {
            tray.resume_item.set_enabled(true);
            let _ = tray.icon.set_tooltip(Some("OpenWire (notificaciones silenciadas)"));
        }
    }

    fn resume_notifications(&mut self) {
        self.snoozed_until = None;
        if let Some(tray) = &self.tray {
            tray.resume_item.set_enabled(false);
            let _ = tray.icon.set_tooltip(Some("OpenWire"));
        }
    }

    fn set_lockdown_command(&mut self, on: bool, duration_seconds: i64) {
        self.send(IpcMessage::SetLockdownRequest(SetLockdownRequest {
            correlation_id: None,
            on,
            duration_seconds,
        }));
        self.last_poll = Instant::now() - Duration::from_secs(10);
    }
}

impl eframe::App for OpenWireApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.drain_messages();
        self.poll();
        let theme = self
            .settings_edit
            .as_ref()
            .map(|s| s.theme.clone())
            .unwrap_or_default();
        if theme.eq_ignore_ascii_case("light") || theme.eq_ignore_ascii_case("claro") {
            ctx.set_visuals(egui::Visuals::light());
        } else {
            ctx.set_visuals(egui::Visuals::dark());
        }
        self.handle_tray(ctx);
        ctx.request_repaint_after(Duration::from_millis(250));

        egui::SidePanel::left("nav")
            .default_width(170.0)
            .resizable(false)
            .show(ctx, |ui| {
                ui.add_space(8.0);
                ui.label(RichText::new("OpenWire").strong().size(20.0));
                ui.label(
                    RichText::new(if self.channel.is_some() {
                        "conectado"
                    } else {
                        "sin conexión al motor"
                    })
                    .color(if self.channel.is_some() {
                        Color32::from_rgb(90, 200, 120)
                    } else {
                        Color32::from_rgb(230, 120, 110)
                    }),
                );
                ui.add_space(12.0);
                for tab in Tab::all() {
                    let selected = self.tab == tab;
                    if ui.selectable_label(selected, tab.label()).clicked() {
                        self.tab = tab;
                        self.last_poll = Instant::now() - Duration::from_secs(10);
                        let active = tab == Tab::Hardware;
                        self.send(IpcMessage::SetUiActiveRequest(SetUiActiveRequest {
                            correlation_id: None,
                            active,
                        }));
                    }
                }
                ui.with_layout(egui::Layout::bottom_up(egui::Align::LEFT), |ui| {
                    if let Some(status) = &self.status {
                        ui.label(format!("↓ {}", fmt_rate(status.download_bytes_per_sec)));
                        ui.label(format!("↑ {}", fmt_rate(status.upload_bytes_per_sec)));
                    }
                });
            });

        egui::CentralPanel::default().show(ctx, |ui| match self.tab {
            Tab::Traffic => self.show_traffic(ui),
            Tab::Usage => self.show_usage(ui),
            Tab::Firewall => self.show_firewall(ui),
            Tab::Things => self.show_things(ui),
            Tab::Alerts => self.show_alerts(ui),
            Tab::Analytics => self.show_analytics(ui),
            Tab::Hardware => self.show_hardware(ui),
            Tab::Settings => self.show_settings(ui),
        });

        self.show_prompt(ctx);
    }
}

fn fmt_rate(bytes_per_sec: f64) -> String {
    openwire_core::util::byte_formatter::rate(bytes_per_sec.round_ties_even())
}

impl OpenWireApp {
    fn show_traffic(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.heading("Tráfico");
            ui.add_space(16.0);
            for (label, range) in [
                ("5 min", GraphRange::FiveMinutes),
                ("3 h", GraphRange::ThreeHours),
                ("Día", GraphRange::Day),
                ("Semana", GraphRange::Week),
                ("Mes", GraphRange::Month),
            ] {
                if ui.selectable_label(self.range == range, label).clicked() {
                    self.range = range;
                    self.last_poll = Instant::now() - Duration::from_secs(10);
                }
            }
            ui.add_space(12.0);
            ui.label("App:");
            ui.add(
                egui::TextEdit::singleline(&mut self.graph_app_filter)
                    .hint_text("id de app (vacío = todas)")
                    .desired_width(220.0),
            );
            if ui.button("×").clicked() {
                self.graph_app_filter.clear();
                self.last_poll = Instant::now() - Duration::from_secs(10);
            }
        });

        if let Some(status) = &self.status {
            ui.horizontal(|ui| {
                ui.label(format!(
                    "Descarga {} · Subida {}",
                    fmt_rate(status.download_bytes_per_sec),
                    fmt_rate(status.upload_bytes_per_sec)
                ));
                ui.label(format!(
                    "Total ↓ {} ↑ {}",
                    fmt_bytes(status.total_bytes_in),
                    fmt_bytes(status.total_bytes_out)
                ));
                ui.label(format!("Apps activas: {}", status.active_app_count));
                ui.label(format!("Conexiones: {}", status.active_connection_count));
            });
        }

        ui.add_space(8.0);
        let (rect, _response) =
            ui.allocate_exact_size(egui::vec2(ui.available_width(), 320.0), egui::Sense::hover());
        draw_series(ui, rect, self);

        if self.channel.is_none() {
            ui.label(
                RichText::new("Esperando al motor (pipe OpenWire.Engine)… Arranca el servicio OpenWire.")
                    .color(Color32::GRAY),
            );
        }
        ui.add_space(12.0);
        self.show_connections(ui);
    }

    fn show_connections(&mut self, ui: &mut egui::Ui) {
        ui.heading(format!("Conexiones activas ({})", self.connections.len()));
        egui::ScrollArea::vertical().max_height(260.0).show(ui, |ui| {
            for conn in &self.connections {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(&conn.app_name).strong());
                    ui.label(format!("{}:{}", conn.remote_display(), conn.remote_port));
                    if conn.geo.has_country() {
                        ui.label(&conn.geo.country_code);
                    }
                    ui.label(&conn.state);
                });
            }
            if self.connections.is_empty() {
                ui.label("Sin conexiones con remoto (o aún sin datos).");
            }
        });
    }

    fn show_usage(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.heading("Uso");
            ui.add_space(12.0);
            for (label, range) in [
                ("3 h", GraphRange::ThreeHours),
                ("Día", GraphRange::Day),
                ("Semana", GraphRange::Week),
                ("Mes", GraphRange::Month),
            ] {
                if ui.selectable_label(self.usage_range == range, label).clicked() {
                    self.usage_range = range;
                    self.last_poll = Instant::now() - Duration::from_secs(10);
                }
            }
            ui.add_space(12.0);
            for (label, group) in [
                ("Apps", UsageGroupBy::Apps),
                ("Hosts", UsageGroupBy::Hosts),
                ("Tipos", UsageGroupBy::TrafficType),
                ("Países", UsageGroupBy::Country),
            ] {
                if ui.selectable_label(self.usage_group == group, label).clicked() {
                    self.usage_group = group;
                    self.last_poll = Instant::now() - Duration::from_secs(10);
                }
            }
        });
        let Some(usage) = self.usage.clone() else {
            ui.label("Sin datos todavía.");
            return;
        };
        ui.label(format!(
            "Total ↓ {} · ↑ {}",
            fmt_bytes(usage.total_bytes_in),
            fmt_bytes(usage.total_bytes_out)
        ));
        let mut clicked_app: Option<String> = None;
        egui::ScrollArea::vertical().show(ui, |ui| match self.usage_group {
            UsageGroupBy::Apps => {
                for app in &usage.apps {
                    ui.horizontal(|ui| {
                        let name = if app.app.name.is_empty() {
                            app.app.id.clone()
                        } else {
                            app.app.name.clone()
                        };
                        if ui.selectable_label(false, RichText::new(name).strong()).clicked() {
                            clicked_app = Some(app.app.id.clone());
                        }
                        if app.is_active {
                            ui.label(RichText::new("●").color(Color32::from_rgb(90, 200, 120)));
                        }
                        ui.label(format!("↓ {}", fmt_bytes(app.bytes_in)));
                        ui.label(format!("↑ {}", fmt_bytes(app.bytes_out)));
                        ui.label(fmt_rate(app.down_rate + app.up_rate));
                        ui.label(format!("{:?}", app.firewall_status));
                        if let Some(rep) = &app.reputation {
                            ui.label(format!("{:?} ({}/{})", rep.state, rep.malicious, rep.total));
                        }
                    });
                }
                if usage.apps.is_empty() {
                    ui.label("Sin aplicaciones con tráfico en el rango.");
                }
            }
            UsageGroupBy::Hosts => {
                for host in &usage.hosts {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(&host.host).strong());
                        ui.label(format!("↓ {} ↑ {}", fmt_bytes(host.bytes_in), fmt_bytes(host.bytes_out)));
                        if host.geo.has_country() {
                            ui.label(&host.geo.country_code);
                        }
                    });
                }
            }
            UsageGroupBy::TrafficType => {
                for t in &usage.types {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(&t.type_name).strong());
                        ui.label(format!("{:.0}%", t.fraction * 100.0));
                        ui.label(format!("↓ {} ↑ {}", fmt_bytes(t.bytes_in), fmt_bytes(t.bytes_out)));
                    });
                }
            }
            UsageGroupBy::Country => {
                for c in &usage.countries {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(c.display_name()).strong());
                        ui.label(format!("{:.0}%", c.fraction * 100.0));
                        ui.label(fmt_bytes(c.total()));
                    });
                }
            }
        });
        if let Some(app_id) = clicked_app {
            self.graph_app_filter = app_id;
            self.tab = Tab::Traffic;
            self.last_poll = Instant::now() - Duration::from_secs(10);
        }
    }

    fn show_alerts(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.heading("Alertas");
            ui.add_space(12.0);
            if ui.button("Marcar todas como leídas").clicked() {
                self.send(IpcMessage::AckAlertRequest(AckAlertRequest {
                    correlation_id: None,
                    alert_id: 0,
                    all: true,
                }));
                self.last_poll = Instant::now() - Duration::from_secs(10);
            }
        });
        egui::ScrollArea::vertical().show(ui, |ui| {
            for alert in self.alerts.clone() {
                ui.horizontal(|ui| {
                    if !alert.acknowledged {
                        if ui.button("✓").clicked() {
                            self.send(IpcMessage::AckAlertRequest(AckAlertRequest {
                                correlation_id: None,
                                alert_id: alert.id,
                                all: false,
                            }));
                            self.last_poll = Instant::now() - Duration::from_secs(10);
                        }
                    }
                    let sev_color = match alert.severity {
                        openwire_core::models::AlertSeverity::Critical => {
                            Color32::from_rgb(240, 100, 90)
                        }
                        openwire_core::models::AlertSeverity::Warning => {
                            Color32::from_rgb(240, 190, 90)
                        }
                        openwire_core::models::AlertSeverity::Info => {
                            Color32::from_rgb(120, 180, 255)
                        }
                    };
                    ui.label(RichText::new(format!("{:?}", alert.severity)).color(sev_color));
                    ui.label(RichText::new(&alert.title).strong());
                    ui.label(alert.time.format("%H:%M:%S").to_string());
                });
                ui.label(RichText::new(&alert.message).color(Color32::GRAY));
                ui.separator();
            }
            if self.alerts.is_empty() {
                ui.label("Sin alertas.");
            }
        });
    }

    fn show_things(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.heading("Dispositivos");
            ui.add_space(12.0);
            if ui.button("Reescanear LAN").clicked() {
                self.send(IpcMessage::GetDevicesRequest(GetDevicesRequest {
                    correlation_id: None,
                    rescan: true,
                }));
            }
        });
        let devices = self.devices.clone();
        egui::ScrollArea::vertical().show(ui, |ui| {
            for device in &devices {
                ui.horizontal(|ui| {
                    let dot = if device.is_online { "●" } else { "○" };
                    let color = if device.is_online {
                        Color32::from_rgb(90, 200, 120)
                    } else {
                        Color32::GRAY
                    };
                    ui.label(RichText::new(dot).color(color));
                    ui.label(RichText::new(&device.name).strong());
                    ui.label(&device.ip_address);
                    ui.label(&device.mac_address);
                    if !device.vendor.is_empty() {
                        ui.label(&device.vendor);
                    }
                    ui.label(format!("{:?}", device.kind));
                    if device.is_gateway {
                        ui.label("(gateway)");
                    }
                    if device.is_this_device {
                        ui.label("(este equipo)");
                    }
                    if ui.button("Renombrar").clicked() {
                        self.renaming_device = Some(device.id.clone());
                        self.rename_text = device.name.clone();
                    }
                });
                if self.renaming_device.as_deref() == Some(device.id.as_str()) {
                    ui.horizontal(|ui| {
                        ui.add(egui::TextEdit::singleline(&mut self.rename_text));
                        if ui.button("Guardar").clicked() {
                            self.send(IpcMessage::RenameDeviceRequest(RenameDeviceRequest {
                                correlation_id: None,
                                device_id: device.id.clone(),
                                name: self.rename_text.clone(),
                            }));
                            self.renaming_device = None;
                            self.last_poll = Instant::now() - Duration::from_secs(10);
                        }
                        if ui.button("Cancelar").clicked() {
                            self.renaming_device = None;
                        }
                    });
                }
            }
            if devices.is_empty() {
                ui.label("Escaneando la red local…");
            }
        });
    }
}

impl OpenWireApp {
    fn show_hardware(&mut self, ui: &mut egui::Ui) {
        ui.heading("Hardware");
        let Some(hw) = &self.hardware else {
            ui.label("Sin datos todavía.");
            return;
        };
        let hw = hw.clone();
        bar_row(ui, "CPU", hw.cpu_percent);
        bar_row(ui, "Memoria", hw.memory_percent);
        bar_row(ui, "GPU", hw.gpu_percent);
        ui.horizontal(|ui| {
            ui.label(format!(
                "RAM {} / {}",
                fmt_bytes(hw.memory_used_bytes),
                fmt_bytes(hw.memory_total_bytes)
            ));
            ui.label(format!(
                "Disco ↓ {} ↑ {}",
                fmt_rate(hw.disk_read_bytes_per_sec),
                fmt_rate(hw.disk_write_bytes_per_sec)
            ));
            ui.label(format!("VRAM {}", fmt_bytes(hw.gpu_memory_used_bytes)));
        });
        ui.add_space(6.0);
        for res in &hw.resources {
            ui.horizontal(|ui| {
                ui.label(RichText::new(format!("[{}]", res.kind)).strong());
                ui.label(&res.name);
                if !res.detail.is_empty() {
                    ui.label(RichText::new(&res.detail).color(Color32::GRAY));
                }
                if let Some(pct) = res.percent {
                    ui.label(format!("{pct:.0}%"));
                }
            });
        }
        ui.add_space(8.0);
        ui.heading("Procesos por recursos");
        egui::ScrollArea::vertical().show(ui, |ui| {
            for proc in &hw.processes {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(&proc.name).strong());
                    ui.label(format!("CPU {:.0}%", proc.cpu_percent));
                    ui.label(format!("RAM {}", fmt_bytes(proc.memory_bytes)));
                    if proc.gpu_percent > 0.0 {
                        ui.label(format!("GPU {:.0}%", proc.gpu_percent));
                    }
                    if proc.disk_bytes_per_sec > 0.0 {
                        ui.label(fmt_rate(proc.disk_bytes_per_sec));
                    }
                });
            }
            if hw.processes.is_empty() {
                ui.label("Sin procesos (detalles omitidos).");
            }
        });
    }

    fn show_analytics(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.heading("Analíticas");
            ui.add_space(12.0);
            for (label, range) in [
                ("Día", GraphRange::Day),
                ("Semana", GraphRange::Week),
                ("Mes", GraphRange::Month),
            ] {
                if ui.selectable_label(self.insights_range == range, label).clicked() {
                    self.insights_range = range;
                    self.last_poll = Instant::now() - Duration::from_secs(10);
                }
            }
        });
        let Some(report) = &self.insights else {
            ui.label("Sin datos todavía.");
            return;
        };
        let report = report.clone();
        ui.label(format!(
            "Total {} (↓ {} · ↑ {}) · Apps {} · Días activos {}",
            fmt_bytes(report.total_bytes()),
            fmt_bytes(report.total_bytes_in),
            fmt_bytes(report.total_bytes_out),
            report.active_apps,
            report.active_days
        ));
        if report.previous_total_bytes > 0 {
            ui.label(format!(
                "Vs. periodo anterior: {:.0}% ({})",
                report.change_fraction * 100.0,
                fmt_bytes(report.previous_total_bytes)
            ));
        }
        if report.busiest_hour >= 0 {
            ui.label(format!("Hora más activa: {:02}:00", report.busiest_hour));
        }
        ui.add_space(6.0);
        // Hour-of-day bars (only hours with traffic).
        let peak = report
            .hour_of_day
            .iter()
            .map(|h| h.total() as f64)
            .fold(1.0f64, f64::max);
        for hour in &report.hour_of_day {
            if hour.total() == 0 {
                continue;
            }
            ui.horizontal(|ui| {
                ui.label(format!("{:02}:00", hour.hour));
                ui.add(
                    egui::ProgressBar::new((hour.total() as f64 / peak) as f32)
                        .desired_width(220.0),
                );
                ui.label(fmt_bytes(hour.total()));
            });
        }
        ui.add_space(6.0);
        ui.heading("Apps principales");
        for app in &report.top_apps {
            ui.horizontal(|ui| {
                ui.label(RichText::new(&app.name).strong());
                ui.add(
                    egui::ProgressBar::new(app.fraction as f32)
                        .desired_width(180.0)
                        .text(format!("{:.0}%", app.fraction * 100.0)),
                );
                ui.label(fmt_bytes(app.total()));
            });
        }
        ui.add_space(6.0);
        for hl in &report.highlights {
            ui.label(format!("\u{2022} {hl}"));
        }
        if !report.anomalies.is_empty() {
            ui.add_space(6.0);
            ui.heading("Anomalías");
            for an in &report.anomalies {
                ui.label(RichText::new(&an.title).strong());
                ui.label(RichText::new(&an.detail).color(Color32::GRAY));
            }
        }
    }
}

fn bar_row(ui: &mut egui::Ui, label: &str, percent: f64) {
    ui.horizontal(|ui| {
        ui.label(label);
        ui.add(
            egui::ProgressBar::new((percent.clamp(0.0, 100.0) / 100.0) as f32)
                .desired_width(260.0)
                .text(format!("{percent:.0}%")),
        );
    });
}

impl OpenWireApp {
    fn show_firewall(&mut self, ui: &mut egui::Ui) {
        ui.heading("Firewall");
        let Some(fw) = self.firewall.clone() else {
            ui.label("Sin datos todavía.");
            return;
        };
        ui.horizontal(|ui| {
            ui.label("Modo:");
            for (label, mode) in [
                ("Desactivado", FirewallMode::Off),
                ("Bloquear al clic", FirewallMode::ClickToBlock),
                ("Preguntar", FirewallMode::AskToConnect),
            ] {
                if ui.selectable_label(fw.status.mode == mode, label).clicked() {
                    self.send(IpcMessage::SetFirewallModeRequest(SetFirewallModeRequest {
                        correlation_id: None,
                        mode,
                    }));
                    self.last_poll = Instant::now() - Duration::from_secs(10);
                }
            }
        });
        ui.horizontal(|ui| {
            ui.label(format!("Perfil activo: {}", fw.status.active_profile));
            if !fw.status.network_name.is_empty() {
                ui.label(format!("Red: {}", fw.status.network_name));
            }
            ui.label(format!("Bloqueadas: {}", fw.status.blocked_app_count));
            ui.label(format!("Pendientes: {}", fw.status.pending_app_count));
            if !fw.status.can_enforce {
                ui.label(RichText::new("(sin capacidad de enforcement)").color(Color32::GRAY));
            }
        });
        ui.horizontal(|ui| {
            if fw.status.lockdown_active {
                if ui.button("Levantar lockdown").clicked() {
                    self.send(IpcMessage::SetLockdownRequest(SetLockdownRequest {
                        correlation_id: None,
                        on: false,
                        duration_seconds: 0,
                    }));
                    self.last_poll = Instant::now() - Duration::from_secs(10);
                }
                ui.label(format!(
                    "Lockdown activo{}",
                    if fw.status.lockdown_until_unix > 0 {
                        format!(" hasta {}", fw.status.lockdown_until_unix)
                    } else {
                        String::new()
                    }
                ));
            } else if ui.button("Lockdown total (60 s)").clicked() {
                self.send(IpcMessage::SetLockdownRequest(SetLockdownRequest {
                    correlation_id: None,
                    on: true,
                    duration_seconds: 60,
                }));
                self.last_poll = Instant::now() - Duration::from_secs(10);
            }
        });
        ui.add_space(6.0);
        ui.heading("Perfiles");
        for profile in &fw.profiles {
            ui.horizontal(|ui| {
                if profile.is_active {
                    ui.label(RichText::new("●").color(Color32::from_rgb(90, 200, 120)));
                }
                ui.label(RichText::new(&profile.name).strong());
                ui.label(format!("{:?}", profile.mode));
                ui.label(format!("{} bloqueadas", profile.blocked_apps.len()));
                if !profile.is_active && ui.button("Activar").clicked() {
                    let name = profile.name.clone();
                    self.send(IpcMessage::ActivateFirewallProfileRequest(
                        ActivateFirewallProfileRequest {
                            correlation_id: None,
                            name,
                        },
                    ));
                    self.last_poll = Instant::now() - Duration::from_secs(10);
                }
                if !profile.name.eq_ignore_ascii_case("Default") && ui.button("Borrar").clicked() {
                    let name = profile.name.clone();
                    self.send(IpcMessage::DeleteFirewallProfileRequest(
                        openwire_core::ipc::DeleteFirewallProfileRequest {
                            correlation_id: None,
                            name,
                        },
                    ));
                    self.last_poll = Instant::now() - Duration::from_secs(10);
                }
            });
        }
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut self.profile_name_draft)
                    .hint_text("Nombre del nuevo perfil")
                    .desired_width(200.0),
            );
            if ui.button("Guardar perfil con el modo y bloqueos actuales").clicked() {
                let name = self.profile_name_draft.trim().to_string();
                if !name.is_empty() {
                    let profile = openwire_core::models::FirewallProfile {
                        name: name.clone(),
                        mode: fw.status.mode,
                        blocked_apps: fw
                            .rules
                            .iter()
                            .map(|r| openwire_core::models::FirewallProfileRule {
                                app_id: r.app_id.clone(),
                                block_incoming: r.block_incoming,
                                block_outgoing: r.block_outgoing,
                            })
                            .collect(),
                        ..Default::default()
                    };
                    self.send(IpcMessage::SaveFirewallProfileRequest(
                        openwire_core::ipc::SaveFirewallProfileRequest {
                            correlation_id: None,
                            profile,
                        },
                    ));
                    self.profile_name_draft = name;
                    self.last_poll = Instant::now() - Duration::from_secs(10);
                }
            }
        });
        ui.add_space(6.0);
        ui.heading("Aplicaciones");
        egui::ScrollArea::vertical().show(ui, |ui| {
            for rule in &fw.rules.clone() {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(&rule.app_id).strong());
                    ui.label(format!(
                        "in:{} out:{}",
                        rule.block_incoming, rule.block_outgoing
                    ));
                    let blocked = rule.block_incoming || rule.block_outgoing;
                    if ui
                        .button(if blocked { "Desbloquear" } else { "Bloquear" })
                        .clicked()
                    {
                        self.send(IpcMessage::SetAppBlockedRequest(SetAppBlockedRequest {
                            correlation_id: None,
                            app_id: rule.app_id.clone(),
                            executable_path: rule.executable_path.clone(),
                            block_incoming: !blocked,
                            block_outgoing: !blocked,
                        }));
                        self.last_poll = Instant::now() - Duration::from_secs(10);
                    }
                });
            }
            if fw.rules.is_empty() {
                ui.label("Sin reglas de bloqueo aplicadas.");
            }
        });
    }

    fn show_settings(&mut self, ui: &mut egui::Ui) {
        ui.heading("Ajustes");
        if self.settings_edit.is_none() {
            ui.label("Sin datos todavía.");
            return;
        }
        let mut save_clicked = false;
        let mut geoip_clicked = false;
        {
            let s = self.settings_edit.as_mut().unwrap();
            ui.checkbox(&mut s.launch_on_startup, "Iniciar con Windows");
            ui.checkbox(&mut s.minimize_to_tray, "Minimizar a la bandeja al cerrar");
            ui.checkbox(&mut s.show_desktop_notifications, "Notificaciones de escritorio");
            ui.horizontal(|ui| {
                ui.label("Tema:");
                ui.text_edit_singleline(&mut s.theme);
                ui.label("(Dark / Oscuro)");
            });
            ui.separator();
            ui.label(RichText::new("Monitorización").strong());
            ui.checkbox(&mut s.monitor_new_devices, "Dispositivos nuevos");
            ui.checkbox(&mut s.monitor_dns_changes, "Cambios de DNS");
            ui.checkbox(&mut s.monitor_arp_spoofing, "ARP spoofing");
            ui.checkbox(&mut s.monitor_hosts_file, "Fichero hosts");
            ui.checkbox(&mut s.monitor_rdp, "Conexiones RDP entrantes");
            ui.checkbox(&mut s.monitor_proxy_changes, "Cambios de proxy");
            ui.checkbox(&mut s.monitor_app_info, "Cambios en binarios de apps");
            ui.checkbox(&mut s.monitor_internet_access, "Acceso a internet");
            ui.checkbox(&mut s.monitor_suspicious_hosts, "Hosts sospechosos (blocklists)");
            ui.checkbox(&mut s.monitor_usage_anomalies, "Anomalías de uso");
            ui.checkbox(&mut s.blocklist_enforce, "Bloquear hosts de blocklists (enforcement)");
            ui.checkbox(&mut s.auto_scan_devices, "Escaneo LAN automático");
            ui.separator();
            ui.label(RichText::new("Resolución").strong());
            ui.checkbox(&mut s.resolve_host_names, "Resolver nombres DNS inversos");
            ui.checkbox(&mut s.resolve_geo_ip, "Resolución GeoIP");
            ui.checkbox(&mut s.geo_ip_auto_update, "Actualizar GeoIP automáticamente");
            ui.horizontal(|ui| {
                ui.label("Retención de historial (días, 0 = nunca):");
                ui.add(egui::DragValue::new(&mut s.history_retention_days).range(0..=3650));
            });
            ui.separator();
            ui.label(RichText::new("Plan de datos").strong());
            ui.checkbox(&mut s.data_plan.enabled, "Activar plan de datos");
            ui.horizontal(|ui| {
                ui.label("Límite (bytes):");
                ui.add(egui::DragValue::new(&mut s.data_plan.limit_bytes));
            });
            ui.horizontal(|ui| {
                ui.label("Día de inicio del ciclo (1–28):");
                ui.add(egui::DragValue::new(&mut s.data_plan.billing_cycle_start_day).range(1..=28));
            });
            ui.horizontal(|ui| {
                ui.label("Avisar al:");
                let pct = format!("{:.0}%", s.data_plan.warn_at_fraction * 100.0);
                ui.add(
                    egui::Slider::new(&mut s.data_plan.warn_at_fraction, 0.1..=1.0).text(pct),
                );
            });
            ui.separator();
            ui.horizontal(|ui| {
                ui.label("Clave VirusTotal:");
                ui.add(
                    egui::TextEdit::singleline(&mut s.virus_total_api_key)
                        .password(true)
                        .desired_width(280.0),
                );
            });
            ui.separator();
            ui.label(RichText::new("Cuotas por aplicación").strong());
            let mut remove_quota: Vec<usize> = Vec::new();
            for (idx, quota) in s.app_quotas.iter_mut().enumerate() {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(&quota.app_name).strong());
                    ui.add(egui::DragValue::new(&mut quota.limit_bytes));
                    egui::ComboBox::from_id_salt(format!("quota-period-{idx}"))
                        .selected_text(format!("{:?}", quota.period))
                        .show_ui(ui, |ui| {
                            for period in [
                                openwire_core::models::QuotaPeriod::Daily,
                                openwire_core::models::QuotaPeriod::Weekly,
                                openwire_core::models::QuotaPeriod::Monthly,
                            ] {
                                ui.selectable_value(&mut quota.period, period, format!("{period:?}"));
                            }
                        });
                    ui.checkbox(&mut quota.auto_block, "bloquear al superar");
                    if ui.button("×").clicked() {
                        remove_quota.push(idx);
                    }
                });
            }
            for idx in remove_quota.iter().rev() {
                s.app_quotas.remove(*idx);
            }
            ui.horizontal(|ui| {
                ui.add(egui::TextEdit::singleline(&mut self.quota_app_id).hint_text("appId (ruta exe en minúsculas)"));
                ui.add(egui::TextEdit::singleline(&mut self.quota_exe).hint_text(r"Ruta exe completa"));
                ui.add(egui::DragValue::new(&mut self.quota_limit).range(1..=i64::MAX));
                egui::ComboBox::from_id_salt("quota-new-period")
                    .selected_text(format!("{:?}", self.quota_period))
                    .show_ui(ui, |ui| {
                        for period in [
                            openwire_core::models::QuotaPeriod::Daily,
                            openwire_core::models::QuotaPeriod::Weekly,
                            openwire_core::models::QuotaPeriod::Monthly,
                        ] {
                            ui.selectable_value(&mut self.quota_period, period, format!("{period:?}"));
                        }
                    });
                ui.checkbox(&mut self.quota_auto_block, "auto-bloquear");
                if ui.button("Añadir cuota").clicked() {
                    let app_id = self.quota_app_id.trim().to_string();
                    if !app_id.is_empty() {
                        let exe = self.quota_exe.trim().to_string();
                        s.app_quotas.push(openwire_core::models::AppQuota {
                            app_id: app_id.to_lowercase(),
                            app_name: exe
                                .rsplit(['\\', '/'])
                                .next()
                                .unwrap_or("App")
                                .trim_end_matches(".exe")
                                .to_string(),
                            executable_path: exe,
                            limit_bytes: self.quota_limit.max(1),
                            period: self.quota_period,
                            auto_block: self.quota_auto_block,
                        });
                        self.quota_app_id.clear();
                        self.quota_exe.clear();
                    }
                }
            });
            ui.separator();
            ui.label(RichText::new("Listas de bloqueo (hosts)").strong());
            let mut remove_list: Vec<usize> = Vec::new();
            for (idx, list) in s.blocklists.iter_mut().enumerate() {
                ui.horizontal(|ui| {
                    ui.checkbox(&mut list.enabled, "");
                    ui.label(RichText::new(&list.name).strong());
                    ui.add(egui::TextEdit::singleline(&mut list.url).desired_width(360.0));
                    if list.is_preset {
                        ui.label(RichText::new("preset").color(Color32::GRAY));
                    } else if ui.button("×").clicked() {
                        remove_list.push(idx);
                    }
                });
            }
            for idx in remove_list.iter().rev() {
                s.blocklists.remove(*idx);
            }
            ui.horizontal(|ui| {
                ui.add(egui::TextEdit::singleline(&mut self.list_name).hint_text("Nombre"));
                ui.add(egui::TextEdit::singleline(&mut self.list_url).hint_text("https://…/hosts"));
                if ui.button("Añadir lista").clicked() {
                    let url = self.list_url.trim().to_string();
                    let name = self.list_name.trim().to_string();
                    if url.starts_with("https://") && !name.is_empty() {
                        let id = format!("custom-{}", s.blocklists.len() + 1);
                        s.blocklists.push(openwire_core::models::BlocklistSubscription {
                            id,
                            name,
                            url,
                            enabled: true,
                            is_preset: false,
                        });
                        self.list_name.clear();
                        self.list_url.clear();
                    }
                }
            });
        }
        ui.separator();
        ui.label(RichText::new("Almacenamiento").strong());
        if let Some(storage) = self.storage.clone() {
            ui.label(format!("Directorio: {}", storage.data_directory));
            ui.label(format!(
                "Base de datos: {} · Libre: {}",
                fmt_bytes(storage.database_bytes),
                fmt_bytes(storage.free_bytes)
            ));
            if let Some(oldest) = storage.oldest_record {
                ui.label(format!("Registro más antiguo: {}", oldest.format("%Y-%m-%d %H:%M")));
            }
            if storage.restart_required {
                ui.label(RichText::new("La reubicación se aplica al reiniciar el motor.").color(Color32::from_rgb(240, 190, 90)));
            }
        }
        ui.horizontal(|ui| {
            if ui.button("Borrar historial por minutos").clicked() {
                self.send(IpcMessage::ClearDataRequest(ClearDataRequest {
                    correlation_id: None,
                    mode: ClearDataMode::MinuteHistory,
                }));
            }
            if self.confirm_clear_all {
                if ui.button("Confirmar: borrar TODO el historial").clicked() {
                    self.send(IpcMessage::ClearDataRequest(ClearDataRequest {
                        correlation_id: None,
                        mode: ClearDataMode::AllHistory,
                    }));
                    self.confirm_clear_all = false;
                }
                if ui.button("Cancelar").clicked() {
                    self.confirm_clear_all = false;
                }
            } else if ui.button("Borrar TODO el historial").clicked() {
                self.confirm_clear_all = true;
            }
        });
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut self.relocate_dir)
                    .hint_text(r"C:\Datos\OpenWire")
                    .desired_width(300.0),
            );
            if ui.button("Mover base de datos…").clicked() {
                let dir = self.relocate_dir.clone();
                if !dir.trim().is_empty() {
                    self.send(IpcMessage::SetStorageLocationRequest(SetStorageLocationRequest {
                        correlation_id: None,
                        new_directory: dir,
                    }));
                }
            }
        });
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            if ui.button("Guardar ajustes").clicked() {
                save_clicked = true;
            }
            if ui.button("Actualizar base GeoIP").clicked() {
                geoip_clicked = true;
            }
        });
        if geoip_clicked {
            self.send(IpcMessage::UpdateGeoIpRequest(
                openwire_core::ipc::UpdateGeoIpRequest::default(),
            ));
        }
        if save_clicked {
            if let Some(settings) = self.settings_edit.clone() {
                let launch = settings.launch_on_startup;
                self.minimize_to_tray_cached = settings.minimize_to_tray;
                self.notify_cached = settings.show_desktop_notifications;
                self.send(IpcMessage::SetSettingsRequest(SetSettingsRequest {
                    correlation_id: None,
                    settings,
                }));
                let (actual, error) = autostart_configure(launch);
                self.autostart_error = error.or_else(|| {
                    if actual != launch {
                        Some("Windows no conservó el ajuste de arranque.".to_string())
                    } else {
                        None
                    }
                });
                self.settings_edit = None;
                self.last_poll = Instant::now() - Duration::from_secs(10);
            }
        }
        if let Some(error) = &self.autostart_error {
            ui.label(RichText::new(error).color(Color32::from_rgb(240, 140, 120)));
        }
    }

    fn show_prompt(&mut self, ctx: &egui::Context) {
        let Some(prompt) = self.prompt.clone() else {
            return;
        };
        let mut decision: Option<bool> = None;
        egui::Window::new("Nueva aplicación")
            .collapsible(false)
            .resizable(false)
            .show(ctx, |ui| {
                ui.label(format!("{} quiere acceder a la red.", prompt.app_name));
                if !prompt.remote_address.is_empty() {
                    ui.label(format!("Destino: {}:{}", prompt.remote_address, prompt.remote_port));
                }
                ui.checkbox(&mut self.prompt_remember, "Recordar mi decisión");
                ui.horizontal(|ui| {
                    if ui.button("Permitir").clicked() {
                        decision = Some(true);
                    }
                    if ui.button("Bloquear").clicked() {
                        decision = Some(false);
                    }
                });
            });
        if let Some(allow) = decision {
            self.send(IpcMessage::ResolveAppDecisionRequest(ResolveAppDecisionRequest {
                correlation_id: None,
                app_id: prompt.app_id.clone(),
                allow,
                remember: self.prompt_remember,
            }));
            self.prompt = None;
            self.last_poll = Instant::now() - Duration::from_secs(10);
        }
    }
}

fn fmt_bytes(bytes: i64) -> String {
    openwire_core::util::byte_formatter::bytes(bytes)
}

fn draw_series(ui: &egui::Ui, rect: egui::Rect, app: &OpenWireApp) {
    let painter = ui.painter_at(rect);
    painter.rect_filled(rect, 4.0, Color32::from_rgb(18, 20, 26));
    let points: Vec<(f64, f64)> = match &app.graph {
        Some(series) if !series.samples.is_empty() => {
            let max = series.samples.iter().map(|s| s.total() as f64).fold(1.0f64, f64::max);
            let n = series.samples.len();
            series
                .samples
                .iter()
                .enumerate()
                .map(|(i, s)| {
                    let x = if n > 1 {
                        i as f64 / (n - 1) as f64
                    } else {
                        0.0
                    };
                    (x, s.total() as f64 / max)
                })
                .collect()
        }
        _ => app
            .down_history
            .iter()
            .zip(app.up_history.iter())
            .enumerate()
            .map(|(i, (down, _))| {
                let x = i as f64 / 299.0;
                let max = app.down_history.iter().copied().fold(1.0f64, f64::max);
                (x, *down / max)
            })
            .collect(),
    };
    if points.len() < 2 {
        painter.text(
            rect.center(),
            egui::Align2::CENTER_CENTER,
            "Sin datos todavía",
            egui::FontId::proportional(16.0),
            Color32::GRAY,
        );
        return;
    }
    let map = |p: (f64, f64)| {
        egui::pos2(
            rect.left() + 8.0 + p.0 as f32 * (rect.width() - 16.0),
            rect.bottom() - 8.0 - p.1 as f32 * (rect.height() - 16.0),
        )
    };
    let line: Vec<egui::Pos2> = points.iter().map(|p| map(*p)).collect();
    painter.add(egui::Shape::line(
        line,
        Stroke::new(2.0_f32, Color32::from_rgb(80, 170, 255)),
    ));
}

fn main() -> eframe::Result<()> {
    let (pixels, width, height) = tray_rgba();
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1240.0, 820.0])
            .with_icon(egui::IconData {
                rgba: pixels,
                width,
                height,
            })
            .with_title("OpenWire"),
        ..Default::default()
    };
    eframe::run_native(
        "OpenWire",
        options,
        Box::new(|cc| {
            cc.egui_ctx.set_visuals(egui::Visuals::dark());
            Ok(Box::new(OpenWireApp::new()))
        }),
    )
}
