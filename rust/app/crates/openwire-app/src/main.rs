use std::collections::VecDeque;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::Arc;
use std::time::{Duration, Instant};

use egui::{Color32, RichText, Stroke};

use openwire_core::ipc::{
    AckAlertRequest, GetAlertsRequest, GetConnectionsRequest, GetDevicesRequest, GetGraphRequest,
    GetStatusRequest, GetUsageRequest, HelloRequest, HelloResponse, IpcChannel, IpcMessage,
    SubscribeLiveRequest, UsageResponse,
};
use openwire_core::models::{
    Alert, ConnectionInfo, Device, EngineStatus, GraphRange, TrafficSeries, UsageGroupBy,
};
use openwire_service::ipc::transport::{connect_client, PipeIo, PIPE_NAME};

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
            app_id: None,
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
            _ => {}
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
            IpcMessage::AlertRaisedEvent(evt) => {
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

fn connection_loop(tx: Sender<IpcMessage>, channel_tx: Sender<Arc<IpcChannel<PipeIo>>>) {
    loop {
        let channel = match connect_client(PIPE_NAME, 3000) {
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

impl eframe::App for OpenWireApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.drain_messages();
        self.poll();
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
            Tab::Firewall => placeholder(ui, "Firewall", "Perfiles y reglas del firewall llegan en el siguiente incremento."),
            Tab::Things => self.show_things(ui),
            Tab::Alerts => self.show_alerts(ui),
            Tab::Analytics => placeholder(ui, "Analíticas", "Informes y anomalías llegan en el siguiente incremento."),
            Tab::Hardware => placeholder(ui, "Hardware", "CPU/memoria/GPU/disco llegan en el siguiente incremento."),
            Tab::Settings => placeholder(ui, "Ajustes", "Los ajustes llegan en el siguiente incremento."),
        });
    }
}

fn placeholder(ui: &mut egui::Ui, title: &str, text: &str) {
    ui.heading(title);
    ui.add_space(8.0);
    ui.label(text);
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
        let Some(usage) = &self.usage else {
            ui.label("Sin datos todavía.");
            return;
        };
        ui.label(format!(
            "Total ↓ {} · ↑ {}",
            fmt_bytes(usage.total_bytes_in),
            fmt_bytes(usage.total_bytes_out)
        ));
        egui::ScrollArea::vertical().show(ui, |ui| match self.usage_group {
            UsageGroupBy::Apps => {
                for app in &usage.apps {
                    ui.horizontal(|ui| {
                        let name = if app.app.name.is_empty() {
                            &app.app.id
                        } else {
                            &app.app.name
                        };
                        ui.label(RichText::new(name).strong());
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
        egui::ScrollArea::vertical().show(ui, |ui| {
            for device in &self.devices {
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
                });
            }
            if self.devices.is_empty() {
                ui.label("Escaneando la red local…");
            }
        });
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
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1240.0, 820.0])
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
