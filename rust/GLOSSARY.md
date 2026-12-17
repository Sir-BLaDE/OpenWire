# Glossary - C# term -> Rust name

Same name in Rust unless listed; modules mirror the C# layout.

| C# | Rust |
|---|---|
| `OpenWire.Core.Models.*` | `openwire_core::models::*` (serde structs, camelCase JSON) |
| `TrafficDirection`, `TransportProtocol`, `FirewallMode`, `AppFirewallStatus`, `GraphRange`, `UsageGroupBy`, `AlertKind`, `QuotaPeriod`, `AlertSeverity`, `DeviceKind`, `AnomalyKind`, `ReputationState`, `ClearDataMode` | same names in `models::enums` (string-serialized like `JsonStringEnumConverter`) |
| `ByteFormatter.Bytes/Rate/BitRate` | `util::byte_formatter::bytes / rate / bit_rate` (ported: `rust/byte-formatter-rs`) |
| `OneChina.DisplayCode/DisplayName/FlagCode` | `util::one_china::display_code / display_name / flag_code` (ported: `rust/one-china-rs`) |
| `GraphRangeExtensions.Duration/IntervalSeconds/Label` | `models::enums::GraphRange::{duration_secs, interval_seconds, label}` (extension methods become inherent methods) |
| `IpcMessage` + `$type` tags (hello, getStatus, liveTick, ...) | `ipc::IpcMessage` serde internally-tagged enum, same tag strings (ADR-005) |
| `TrafficSample`, `AppTrafficDelta`, `TrafficSeries` | `models::traffic::...` |
| `GeoInfo` | `models::geo::GeoInfo` |
| engine (service) | `openwire_service` binary crate (named-pipe server + monitors) |
| app (UI) | `openwire_app` binary crate (framework per ADR-004) |
