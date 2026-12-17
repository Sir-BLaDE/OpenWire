use std::collections::VecDeque;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::Arc;
use std::time::{Duration, Instant};

use egui::{Color32, RichText, Stroke};

use openwire_core::ipc::{
    GetGraphRequest, GetStatusRequest, HelloRequest, HelloResponse, IpcChannel, IpcMessage,
    SubscribeLiveRequest,
};
use openwire_core::models::{EngineStatus, GraphRange, TrafficSeries};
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
            Tab::Usage => placeholder(ui, "Uso", "La tabla de uso por aplicación llega en el siguiente incremento."),
            Tab::Firewall => placeholder(ui, "Firewall", "Perfiles y reglas del firewall llegan en el siguiente incremento."),
            Tab::Things => placeholder(ui, "Dispositivos", "La lista de dispositivos de la LAN llega en el siguiente incremento."),
            Tab::Alerts => placeholder(ui, "Alertas", "El registro de alertas llega en el siguiente incremento."),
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
