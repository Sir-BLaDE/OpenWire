# Port rules

Behavior the port must keep exactly, learned from corrections. Every agent prompt rust-anything writes includes these rules. Edit them by hand, or add one with `rust-anything rules --add`.

- UI Rust (egui) es reescritura, no port: equivalencia = comportamiento + wire/DB formats (ADR-005). No buscar XAML/ViewModels como unit de port.
- El polling de la UI Rust es por pestana activa (~2s entre polls), NO intervalos fijos por tipo de peticion como el C# Timer de cada View.
- NO existe GetFirewallLogRequest en C# ni en Rust: la pestana Firewall solo pide GetFirewallRequest. No reintroducir 'firewall log' como IPC.
- Balloon de bandeja via Shell_NotifyIconW crudo (tray-icon 0.22 no expone API de notificacion); uid interno 2 es fragil, NIM_MODIFY puede fallar en silencio.
- El driver de rust-anything usa ImplicitUsings=disable en C#: los GlobalUsings.cs del port son obligatorios.
