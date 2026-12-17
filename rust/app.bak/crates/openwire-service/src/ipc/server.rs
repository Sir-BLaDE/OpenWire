use std::collections::{HashMap, VecDeque};
use std::ffi::c_void;

use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use openwire_core::ipc::{
    peer_identity, IpcChannel, IpcMessage, LiveTickEvent,
};

use crate::engine::monitor_engine::MonitorEngine;

use super::request_validator;
use super::transport::{connect_client, PipeIo, PipeServer, PIPE_NAME};

const IDLE_GRACE: Duration = Duration::from_secs(8);
const STARTUP_GRACE: Duration = Duration::from_secs(45);
const MAX_CLIENTS: i64 = 4;
const OUTBOUND_CAPACITY: usize = 256;

struct OutboundQueue {
    queue: Mutex<VecDeque<IpcMessage>>,
    condvar: Condvar,
    closed: AtomicBool,
}

impl OutboundQueue {
    fn new() -> Self {
        Self {
            queue: Mutex::new(VecDeque::new()),
            condvar: Condvar::new(),
            closed: AtomicBool::new(false),
        }
    }
    fn enqueue(&self, message: IpcMessage) {
        if self.closed.load(Ordering::Relaxed) {
            return;
        }
        let mut queue = self.queue.lock().unwrap();
        if queue.len() >= OUTBOUND_CAPACITY {
            queue.pop_front(); // DropOldest
        }
        queue.push_back(message);
        self.condvar.notify_one();
    }
    fn pop_blocking(&self) -> Option<IpcMessage> {
        let mut queue = self.queue.lock().unwrap();
        loop {
            if let Some(message) = queue.pop_front() {
                return Some(message);
            }
            if self.closed.load(Ordering::Relaxed) {
                return None;
            }
            queue = self.condvar.wait(queue).unwrap();
        }
    }
    fn close(&self) {
        self.closed.store(true, Ordering::Relaxed);
        self.condvar.notify_all();
    }
}

struct ClientState {
    id: u64,
    channel: Arc<IpcChannel<PipeIo>>,
    reader_handle: usize,
    writer_handle: usize,
    subscribed: AtomicBool,
    wants_ui_active: AtomicBool,
    supports_hardware_delta: AtomicBool,
    supports_app_traffic: AtomicBool,
    cancelled: AtomicBool,
    outbound: Arc<OutboundQueue>,
}

impl ClientState {
    fn enqueue(&self, message: IpcMessage) {
        self.outbound.enqueue(message);
    }
}

#[derive(Default)]
struct WatchdogState {
    startup_deadline: Option<Instant>,
    startup_arm_seq: i64,
    idle_deadline: Option<Instant>,
    idle_arm_seq: i64,
}

pub struct Inner {
    engine: Arc<MonitorEngine>,
    clients: Mutex<HashMap<u64, Arc<ClientState>>>,
    next_client_id: AtomicU64,
    slots: Mutex<i64>,
    expected_client_pid: i64,
    authorized_sid: String,
    exit_when_idle: bool,
    request_shutdown: Arc<dyn Fn() + Send + Sync>,
    disposed: AtomicBool,
    connect_seq: AtomicI64,
    had_client: AtomicBool,
    watchdog: Mutex<WatchdogState>,
    shutdown_fired: AtomicBool,
    ui_lock: Mutex<()>,
    accept_thread: Mutex<Option<std::thread::JoinHandle<()>>>,
    handler_threads: Mutex<Vec<std::thread::JoinHandle<()>>>,
    first_instance_claimed: AtomicBool,
    current_user_not_elevated: bool,
    current_sid: Option<String>,
}

/// Named-pipe IPC server exposing the engine to UI clients, with per-client
/// decoupled writer threads and an idle-shutdown watchdog.
/// Port of `IpcServer.cs`.
pub struct IpcServer {
    inner: Arc<Inner>,
}

impl std::ops::Deref for IpcServer {
    type Target = Inner;
    fn deref(&self) -> &Inner {
        &self.inner
    }
}

impl IpcServer {
    pub fn new(
        engine: Arc<MonitorEngine>,
        exit_when_idle: bool,
        request_shutdown: Arc<dyn Fn() + Send + Sync>,
        expected_client_pid: i64,
        authorized_sid: String,
    ) -> Self {
        let inner = Arc::new(Inner {
            engine: engine.clone(),
            clients: Mutex::new(HashMap::new()),
            next_client_id: AtomicU64::new(1),
            slots: Mutex::new(MAX_CLIENTS),
            expected_client_pid,
            authorized_sid,
            exit_when_idle,
            request_shutdown,
            disposed: AtomicBool::new(false),
            connect_seq: AtomicI64::new(0),
            had_client: AtomicBool::new(false),
            watchdog: Mutex::new(WatchdogState::default()),
            shutdown_fired: AtomicBool::new(false),
            ui_lock: Mutex::new(()),
            accept_thread: Mutex::new(None),
            handler_threads: Mutex::new(Vec::new()),
            first_instance_claimed: AtomicBool::new(false),
            current_user_not_elevated: crate::native::security::current_user()
                .map(|(_, elevated)| !elevated)
                .unwrap_or(false),
            current_sid: crate::native::security::current_user().map(|(sid, _)| sid),
        });
        let event_inner = inner.clone();
        engine.subscribe(Arc::new(move |msg| {
            event_inner.on_engine_event(msg);
        }));
        Self { inner }
    }

    pub fn start(&self) {
        if self.exit_when_idle {
            {
                let mut wd = self.watchdog.lock().unwrap();
                wd.startup_arm_seq = self.connect_seq.load(Ordering::Relaxed);
                wd.startup_deadline = Some(Instant::now() + STARTUP_GRACE);
            }
            let inner = self.inner.clone();
            std::thread::Builder::new()
                .name("OpenWire-IpcWatchdog".to_string())
                .spawn(move || inner.watchdog_loop())
                .ok();
        }
        let inner = self.inner.clone();
        let handle = std::thread::Builder::new()
            .name("OpenWire-IpcAccept".to_string())
            .spawn(move || inner.accept_loop());
        if let Ok(handle) = handle {
            *self.accept_thread.lock().unwrap() = Some(handle);
        }
    }
}

#[link(name = "kernel32")]
extern "system" {
    fn CancelIoEx(handle: *mut c_void, overlapped: *mut c_void) -> i32;
}

fn cancel_io(handle: usize) {
    if handle != 0 {
        unsafe {
            CancelIoEx(handle as *mut c_void, std::ptr::null_mut());
        }
    }
}

impl Inner {
    fn accept_loop(self: &Arc<Self>) {
        while !self.disposed.load(Ordering::Relaxed) {
            let first = !self.first_instance_claimed.swap(true, Ordering::Relaxed);
            let server = match PipeServer::create_secured(
                PIPE_NAME,
                first,
                &self.authorized_sid,
                self.current_user_not_elevated,
                self.current_sid.as_deref(),
            ) {
                Ok(server) => server,
                Err(ex) => {
                    if first {
                        self.first_instance_claimed.store(false, Ordering::Relaxed);
                    }
                    eprintln!("[IPC] accept error: {ex}");
                    std::thread::sleep(Duration::from_millis(200));
                    continue;
                }
            };
            if let Err(ex) = server.connect() {
                eprintln!("[IPC] accept error: {ex}");
                std::thread::sleep(Duration::from_millis(200));
                continue;
            }
            let handler = {
                let inner = self.clone();
                std::thread::Builder::new()
                    .name("OpenWire-IpcClient".to_string())
                    .spawn(move || inner.handle_client(server))
            };
            match handler {
                Ok(handle) => self.handler_threads.lock().unwrap().push(handle),
                Err(_) => {
                    eprintln!("[IPC] failed to spawn client handler");
                }
            }
        }
    }

    fn watchdog_loop(&self) {
        loop {
            std::thread::sleep(Duration::from_millis(200));
            if self.disposed.load(Ordering::Relaxed) {
                return;
            }
            let fire = {
                let wd = self.watchdog.lock().unwrap();
                let now = Instant::now();
                let clients_empty = self.clients.lock().unwrap().is_empty();
                let startup_due = wd
                    .startup_deadline
                    .is_some_and(|d| now >= d)
                    && !self.had_client.load(Ordering::Relaxed)
                    && clients_empty
                    && self.connect_seq.load(Ordering::Relaxed) == wd.startup_arm_seq;
                let idle_due = wd
                    .idle_deadline
                    .is_some_and(|d| now >= d)
                    && self.had_client.load(Ordering::Relaxed)
                    && clients_empty
                    && self.connect_seq.load(Ordering::Relaxed) == wd.idle_arm_seq;
                startup_due || idle_due
            };
            if fire && !self.shutdown_fired.swap(true, Ordering::Relaxed) {
                (self.request_shutdown)();
            }
        }
    }

    fn on_client_connected(&self) {
        {
            let mut wd = self.watchdog.lock().unwrap();
            if self.disposed.load(Ordering::Relaxed) {
                return;
            }
            self.had_client.store(true, Ordering::Relaxed);
            wd.idle_deadline = None;
            wd.startup_deadline = None;
        }
        self.recompute_ui_active();
    }

    fn on_client_disconnected(&self) {
        if self.exit_when_idle && !self.disposed.load(Ordering::Relaxed) {
            let mut wd = self.watchdog.lock().unwrap();
            if self.had_client.load(Ordering::Relaxed)
                && self.clients.lock().unwrap().is_empty()
            {
                wd.idle_arm_seq = self.connect_seq.load(Ordering::Relaxed);
                wd.idle_deadline = Some(Instant::now() + IDLE_GRACE);
            }
        }
        self.recompute_ui_active();
    }

    fn recompute_ui_active(&self) {
        let _guard = self.ui_lock.lock().unwrap();
        let any_active = self
            .clients
            .lock()
            .unwrap()
            .values()
            .any(|c| c.wants_ui_active.load(Ordering::Relaxed));
        self.engine.set_ui_active(any_active);
    }

    fn on_engine_event(&self, evt: IpcMessage) {
        if self.disposed.load(Ordering::Relaxed) {
            return;
        }
        let mut stripped: Option<IpcMessage> = None;
        let clients: Vec<Arc<ClientState>> =
            self.clients.lock().unwrap().values().cloned().collect();
        for client in clients {
            if !client.subscribed.load(Ordering::Relaxed) {
                continue;
            }
            if let IpcMessage::LiveTickEvent(tick) = &evt {
                let has_apps = tick.apps.as_ref().is_some_and(|a| !a.is_empty());
                if has_apps && !client.supports_app_traffic.load(Ordering::Relaxed) {
                    if stripped.is_none() {
                        stripped = Some(IpcMessage::LiveTickEvent(LiveTickEvent {
                            sample: tick.sample.clone(),
                            download_bytes_per_sec: tick.download_bytes_per_sec,
                            upload_bytes_per_sec: tick.upload_bytes_per_sec,
                            active_connection_count: tick.active_connection_count,
                            active_app_count: tick.active_app_count,
                            ..Default::default()
                        }));
                    }
                    client.enqueue(stripped.clone().unwrap());
                    continue;
                }
            }
            client.enqueue(evt.clone());
        }
    }

    fn handle_client(&self, server: PipeServer) {
        // Authorization happens against the still-owned server handle.
        let Some(info) = server_client_info(&server) else {
            eprintln!("[IPC] rejected an unauthorized local client.");
            return;
        };
        if self.expected_client_pid > 0 && info.process_id != self.expected_client_pid {
            eprintln!("[IPC] rejected an unauthorized local client.");
            return;
        }
        if !info.user_sid.eq_ignore_ascii_case(&self.authorized_sid) {
            eprintln!("[IPC] rejected an unauthorized local client.");
            return;
        }
        {
            let mut slots = self.slots.lock().unwrap();
            if *slots <= 0 {
                eprintln!("[IPC] rejected a client because the connection limit was reached.");
                return;
            }
            *slots -= 1;
        }
        self.connect_seq.fetch_add(1, Ordering::Relaxed);
        let channel = Arc::new(server.into_channel());
        let (reader_handle, writer_handle) = {
            let reader_guard = channel.reader_stream();
            let reader = reader_guard.raw_handle();
            drop(reader_guard);
            let writer_guard = channel.writer_stream();
            let writer = writer_guard.raw_handle();
            drop(writer_guard);
            (reader, writer)
        };
        let client = Arc::new(ClientState {
            id: self.next_client_id.fetch_add(1, Ordering::Relaxed),
            channel,
            reader_handle,
            writer_handle,
            subscribed: AtomicBool::new(false),
            wants_ui_active: AtomicBool::new(false),
            supports_hardware_delta: AtomicBool::new(false),
            supports_app_traffic: AtomicBool::new(false),
            cancelled: AtomicBool::new(false),
            outbound: Arc::new(OutboundQueue::new()),
        });
        self.clients.lock().unwrap().insert(client.id, client.clone());
        self.on_client_connected();

        let writer_client = client.clone();
        let mut writer_thread = std::thread::Builder::new()
            .name("OpenWire-IpcWriter".to_string())
            .spawn(move || writer_loop(&writer_client))
            .ok();

        let mut handler_error: Option<String> = None;
        while !client.cancelled.load(Ordering::Relaxed)
            && !self.disposed.load(Ordering::Relaxed)
        {
            match client.channel.receive() {
                Ok(Some(request)) => {
                    let corr_len = request
                        .correlation_id()
                        .map(|s| s.chars().count())
                        .unwrap_or(0);
                    if corr_len > 64 {
                        handler_error =
                            Some("IPC correlation id exceeds 64 characters.".to_string());
                        break;
                    }
                    match self.dispatch(request.clone(), &client) {
                        DispatchOutcome::Respond(mut response) => {
                            response.set_correlation_id(
                                request.correlation_id().map(|s| s.to_string()),
                            );
                            client.enqueue(response);
                        }
                        DispatchOutcome::NoReply => {}
                    }
                }
                Ok(None) => break,
                Err(ex) => {
                    handler_error = Some(ex);
                    break;
                }
            }
        }
        if let Some(ex) = handler_error {
            eprintln!("[IPC] client {} dropped: {ex}", client.id);
        }
        self.clients.lock().unwrap().remove(&client.id);
        self.on_client_disconnected();
        client.cancelled.store(true, Ordering::Relaxed);
        client.outbound.close();
        cancel_io(client.reader_handle);
        cancel_io(client.writer_handle);
        if let Some(handle) = writer_thread.take() {
            let _ = handle.join();
        }
        *self.slots.lock().unwrap() += 1;
    }

    pub fn dispose(&self) {
        if self.disposed.swap(true, Ordering::Relaxed) {
            return;
        }
        // Wake the accept loop with dummy connections until it notices the
        // disposed flag and exits (each wake lets it loop back to its check).
        // The dummy client ends are kept and dropped below so their server
        // readers see EOF promptly.
        let mut dummies: Vec<IpcChannel<PipeIo>> = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let finished = self
                .accept_thread
                .lock()
                .unwrap()
                .as_ref()
                .map(|h| h.is_finished())
                .unwrap_or(true);
            if finished || Instant::now() >= deadline {
                break;
            }
            if let Ok(dummy) = connect_client(PIPE_NAME, 100) {
                dummies.push(dummy);
            }
            std::thread::sleep(Duration::from_millis(30));
        }
        if let Some(handle) = self.accept_thread.lock().unwrap().take() {
            let _ = handle.join();
        }
        drop(dummies);
        // Cancel every client (repeatedly, to catch late-registered dummy
        // handlers) until all handler threads have finished. Synchronous
        // pipe reads cannot always be interrupted, so after the grace
        // period unfinished handlers are detached, mirroring the C#
        // WaitAsync(20s) timeout instead of hanging forever.
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let clients: Vec<Arc<ClientState>> =
                self.clients.lock().unwrap().values().cloned().collect();
            for client in &clients {
                client.cancelled.store(true, Ordering::Relaxed);
                client.outbound.close();
                cancel_io(client.reader_handle);
                cancel_io(client.writer_handle);
            }
            let all_done = self
                .handler_threads
                .lock()
                .unwrap()
                .iter()
                .all(|h| h.is_finished());
            if all_done || Instant::now() >= deadline {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let handlers: Vec<_> = self.handler_threads.lock().unwrap().drain(..).collect();
        for handle in handlers {
            if handle.is_finished() {
                let _ = handle.join();
            } else {
                eprintln!("[IPC] client handler did not stop within 5 seconds; detaching.");
                drop(handle);
            }
        }
        self.clients.lock().unwrap().clear();
    }
}

fn server_client_info(server: &PipeServer) -> Option<peer_identity::IpcPeerProcessInfo> {
    peer_identity::try_get_client_process_info(server.handle())
}

fn writer_loop(client: &ClientState) {
    while let Some(message) = client.outbound.pop_blocking() {
        if client.channel.send(&message).is_err() {
            break;
        }
    }
    client.cancelled.store(true, Ordering::Relaxed);
    cancel_io(client.reader_handle);
}

enum DispatchOutcome {
    Respond(IpcMessage),
    NoReply,
}

fn parse_version(text: &str) -> Option<(i64, i64, i64, i64)> {
    let mut parts = [0i64; 4];
    let mut count = 0;
    for part in text.split('.') {
        if count >= 4 {
            return None;
        }
        if part.is_empty() || !part.chars().all(|c| c.is_ascii_digit()) {
            return None;
        }
        parts[count] = part.parse().ok()?;
        count += 1;
    }
    if count == 0 {
        return None;
    }
    Some((parts[0], parts[1], parts[2], parts[3]))
}

impl Inner {
    fn dispatch(&self, request: IpcMessage, client: &Arc<ClientState>) -> DispatchOutcome {
        if let Err(validation_error) = request_validator::try_validate(&request) {
            return DispatchOutcome::Respond(IpcMessage::ErrorResponse(
                openwire_core::ipc::ErrorResponse {
                    error: validation_error,
                    ..Default::default()
                },
            ));
        }
        let result: Result<DispatchOutcome, String> = (|| {
            use openwire_core::ipc::IpcMessage as M;
            match &request {
                M::HelloRequest(hello) => {
                    let version = parse_version(&hello.client_version);
                    client.supports_hardware_delta.store(
                        version.is_some_and(|v| v >= (0, 1, 1, 0)),
                        Ordering::Relaxed,
                    );
                    client.supports_app_traffic.store(
                        version.is_some_and(|v| v >= (0, 1, 2, 0)),
                        Ordering::Relaxed,
                    );
                    Ok(DispatchOutcome::Respond(IpcMessage::HelloResponse(
                        openwire_core::ipc::HelloResponse {
                            engine_version: self.engine.engine_version().to_string(),
                            machine_name: crate::engine::monitor_engine::machine_name(),
                            can_enforce_firewall: self.engine.can_enforce_firewall(),
                            geo_ip_available: self.engine.geo_ip_available(),
                            ..Default::default()
                        },
                    )))
                }
                M::GetStatusRequest(_) => Ok(DispatchOutcome::Respond(
                    IpcMessage::StatusResponse(openwire_core::ipc::StatusResponse {
                        status: self.engine.get_status(),
                        ..Default::default()
                    }),
                )),
                M::GetGraphRequest(g) => Ok(DispatchOutcome::Respond(IpcMessage::GraphResponse(
                    openwire_core::ipc::GraphResponse {
                        series: self.engine.get_graph(g.range, g.app_id.as_deref()),
                        ..Default::default()
                    },
                ))),
                M::SubscribeLiveRequest(sub) => {
                    client.subscribed.store(sub.subscribe, Ordering::Relaxed);
                    Ok(ok_response())
                }
                M::GetUsageRequest(u) => Ok(DispatchOutcome::Respond(IpcMessage::UsageResponse(
                    self.engine.get_usage(u.range, u.group_by),
                ))),
                M::GetInsightsRequest(gi) => Ok(DispatchOutcome::Respond(
                    IpcMessage::InsightsResponse(openwire_core::ipc::InsightsResponse {
                        report: self.engine.get_insights(gi.range, gi.from_unix, gi.to_unix),
                        ..Default::default()
                    }),
                )),
                M::GetConnectionsRequest(_) => Ok(DispatchOutcome::Respond(
                    IpcMessage::ConnectionsResponse(openwire_core::ipc::ConnectionsResponse {
                        connections: self.engine.get_connections(),
                        ..Default::default()
                    }),
                )),
                M::GetHardwareRequest(hw) => Ok(DispatchOutcome::Respond(
                    IpcMessage::HardwareResponse(openwire_core::ipc::HardwareResponse {
                        hardware: self.engine.get_hardware(
                            hw.history_stream_id.as_deref(),
                            hw.after_history_sequence,
                            !hw.omit_details,
                            client.supports_hardware_delta.load(Ordering::Relaxed),
                        ),
                        ..Default::default()
                    }),
                )),
                M::GetFirewallRequest(_) => {
                    let (status, rules, profiles) = self.engine.get_firewall();
                    Ok(DispatchOutcome::Respond(IpcMessage::FirewallResponse(
                        openwire_core::ipc::FirewallResponse {
                            status,
                            rules,
                            profiles,
                            ..Default::default()
                        },
                    )))
                }
                M::SetFirewallModeRequest(fm) => {
                    self.engine.set_firewall_mode(fm.mode)?;
                    Ok(ok_response())
                }
                M::SetLockdownRequest(ld) => {
                    self.engine.set_lockdown(ld.on, ld.duration_seconds)?;
                    Ok(ok_response())
                }
                M::SetAppBlockedRequest(ab) => {
                    self.engine.set_app_blocked(
                        &ab.app_id,
                        &ab.executable_path,
                        ab.block_incoming,
                        ab.block_outgoing,
                    )?;
                    Ok(ok_response())
                }
                M::ResolveAppDecisionRequest(rd) => {
                    self.engine
                        .resolve_app_decision(&rd.app_id, rd.allow, rd.remember)?;
                    Ok(ok_response())
                }
                M::SaveFirewallProfileRequest(sp) => {
                    self.engine.save_profile(sp.profile.clone())?;
                    Ok(ok_response())
                }
                M::DeleteFirewallProfileRequest(dp) => {
                    self.engine.delete_profile(&dp.name)?;
                    Ok(ok_response())
                }
                M::ActivateFirewallProfileRequest(ap) => {
                    self.engine.activate_profile(&ap.name)?;
                    Ok(ok_response())
                }
                M::GetAlertsRequest(a) => Ok(DispatchOutcome::Respond(
                    IpcMessage::AlertsResponse(openwire_core::ipc::AlertsResponse {
                        alerts: self.engine.get_alerts(a.limit),
                        ..Default::default()
                    }),
                )),
                M::AckAlertRequest(ack) => {
                    self.engine.ack_alert(ack.alert_id, ack.all);
                    Ok(ok_response())
                }
                M::GetDevicesRequest(d) => {
                    if d.rescan {
                        let engine = self.engine.clone();
                        self.engine.track_background(std::thread::spawn(move || {
                            engine.rescan_devices();
                        }));
                    }
                    Ok(DispatchOutcome::Respond(IpcMessage::DevicesResponse(
                        openwire_core::ipc::DevicesResponse {
                            devices: self.engine.get_devices(),
                            ..Default::default()
                        },
                    )))
                }
                M::RenameDeviceRequest(rn) => {
                    self.engine.rename_device(&rn.device_id, &rn.name);
                    Ok(ok_response())
                }
                M::ForgetDeviceRequest(fd) => {
                    self.engine.forget_device(&fd.device_id);
                    Ok(ok_response())
                }
                M::GetSettingsRequest(_) => Ok(DispatchOutcome::Respond(
                    IpcMessage::SettingsResponse(openwire_core::ipc::SettingsResponse {
                        settings: self.engine.get_settings(),
                        ..Default::default()
                    }),
                )),
                M::SetSettingsRequest(ss) => {
                    self.engine.set_settings(ss.settings.clone())?;
                    Ok(ok_response())
                }
                M::GetBlocklistStatusRequest(_) => {
                    let (lists, refreshing, blocked_count) = self.engine.get_blocklist_status();
                    Ok(DispatchOutcome::Respond(IpcMessage::BlocklistStatusResponse(
                        openwire_core::ipc::BlocklistStatusResponse {
                            lists,
                            refreshing,
                            blocked_address_count: blocked_count,
                            ..Default::default()
                        },
                    )))
                }
                M::RefreshBlocklistsRequest(rb) => {
                    self.engine.refresh_blocklists(rb.list_id.clone());
                    Ok(ok_response())
                }
                M::GetGeoIpStatusRequest(_) => {
                    Ok(DispatchOutcome::Respond(IpcMessage::GeoIpStatusResponse(
                        self.engine.get_geo_ip_status(),
                    )))
                }
                M::UpdateGeoIpRequest(_) => {
                    // Slow download runs off the read loop; reply is enqueued correlated.
                    let engine = self.engine.clone();
                    let client_clone = client.clone();
                    let correlation = request.correlation_id().map(|s| s.to_string());
                    self.engine.track_background(std::thread::spawn(move || {
                        let mut resp = IpcMessage::GeoIpStatusResponse(engine.update_geo_ip());
                        resp.set_correlation_id(correlation);
                        client_clone.enqueue(resp);
                    }));
                    Ok(DispatchOutcome::NoReply)
                }
                M::SetUiActiveRequest(ua) => {
                    client.wants_ui_active.store(ua.active, Ordering::Relaxed);
                    self.recompute_ui_active();
                    Ok(DispatchOutcome::NoReply)
                }
                M::GetStorageInfoRequest(_) => Ok(DispatchOutcome::Respond(
                    IpcMessage::StorageInfoResponse(openwire_core::ipc::StorageInfoResponse {
                        storage: self.engine.get_storage_info(),
                        ..Default::default()
                    }),
                )),
                M::SetStorageLocationRequest(sl) => Ok(DispatchOutcome::Respond(
                    IpcMessage::StorageInfoResponse(openwire_core::ipc::StorageInfoResponse {
                        storage: self
                            .engine
                            .relocate_storage(&sl.new_directory)
                            .map_err(|e| e)?,
                        ..Default::default()
                    }),
                )),
                M::ClearDataRequest(cd) => Ok(DispatchOutcome::Respond(
                    IpcMessage::StorageInfoResponse(openwire_core::ipc::StorageInfoResponse {
                        storage: self.engine.clear_data(cd.mode),
                        ..Default::default()
                    }),
                )),
                other => Err(format!("Unknown request: {}", other.type_name())),
            }
        })();
        match result {
            Ok(outcome) => outcome,
            Err(ex) => DispatchOutcome::Respond(IpcMessage::ErrorResponse(
                openwire_core::ipc::ErrorResponse {
                    error: ex,
                    ..Default::default()
                },
            )),
        }
    }
}

fn ok_response() -> DispatchOutcome {
    DispatchOutcome::Respond(IpcMessage::OkResponse(Default::default()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::monitor_engine::MonitorEngine;
    use openwire_core::ipc::{
        GetStatusRequest, HelloRequest, HelloResponse, IpcMessage as M,
    };

    #[test]
    fn real_pipe_hello_and_status() {
        let dir = std::env::temp_dir().join(format!("ow-ipc-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let engine = Arc::new(MonitorEngine::new(dir.clone()).expect("engine"));
        engine.start();
        let own = peer_identity::try_get_process_info(std::process::id() as i64)
            .expect("own identity");
        let server = IpcServer::new(
            engine.clone(),
            false,
            Arc::new(|| {}),
            own.process_id,
            own.user_sid.clone(),
        );
        server.start();

        // Connect client (retry until pipe appears).
        let mut channel = None;
        for _ in 0..50 {
            match connect_client(PIPE_NAME, 200) {
                Ok(c) => {
                    channel = Some(c);
                    break;
                }
                Err(_) => std::thread::sleep(Duration::from_millis(100)),
            }
        }
        let channel = channel.expect("client connects");
        channel
            .send(&M::HelloRequest(HelloRequest {
                correlation_id: Some("h1".into()),
                client_version: "1.0.1".into(),
            }))
            .unwrap();
        let reply = channel.receive().unwrap().expect("hello reply");
        assert_eq!(reply.type_name(), "helloResp");
        assert_eq!(reply.correlation_id(), Some("h1"));
        if let M::HelloResponse(HelloResponse { engine_version, .. }) = &reply {
            assert_eq!(engine_version, "0.1.2");
        } else {
            panic!("unexpected reply {reply:?}");
        }
        channel
            .send(&M::GetStatusRequest(GetStatusRequest {
                correlation_id: Some("s1".into()),
            }))
            .unwrap();
        let reply = channel.receive().unwrap().expect("status reply");
        assert_eq!(reply.type_name(), "statusResp");
        assert_eq!(reply.correlation_id(), Some("s1"));

        drop(channel);
        server.dispose();
        engine.dispose();
        let _ = std::fs::remove_dir_all(&dir);
    }
}

