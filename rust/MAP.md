# OpenWire -> Rust port map

Goal: a standalone pure-Rust OpenWire (GlassWire clone): engine service + desktop UI,
replacing the C#/.NET 9 WPF app. The C# code stays in `src/` as reference until lift.
Skill: `rust-anything` (whole-app), end-state `scaffold` per unit (bindings deleted at lift).
Full `analyze --whole-app` output: `rust/analyze-plan.md`.

## Waves (plan order from analyze; dependencies first)

| Wave | Unit (C#) | Lines | State |
|---|---|---:|---|
| 0 | `src/OpenWire.Core/Util/ByteFormatter.cs` -> `rust/byte-formatter-rs` | 33 | **done** 2026-12-17, gate pass, 67/67 |
| 0 | `src/OpenWire.Core/Util/OneChina.cs` -> `rust/one-china-rs` | 24 | **done** 2026-12-17, gate pass, 654/654 |
| 1 | `src/OpenWire.Core/Models/` (POCOs) | 542 | **done** 2026-12-17 in `rust/app/crates/openwire-core/src/models/` - serde structs, camelCase, enums as PascalCase strings, nulls omitted, computed get-only fields (`total`, `hasCountry`, `displayCode`, ...) serialized via manual `Serialize` impls, .NET DateTimeOffset format (never `Z`) |
| 1 | `src/OpenWire.Core/Util/GraphRangeExtensions.cs` | ~40 | **done** as inherent methods on `GraphRange` (`duration_secs`, `interval_seconds`, `label`) in `models/enums.rs` |
| 1 | `src/OpenWire.Core/Ipc/` (protocol) | 649 | **done (message types)** 2026-12-17 in `src/ipc/` - all 47 `$type` discriminators, requests/responses/events structs, `serialize_message`/`deserialize_message`; transport (named pipes) lands with wave 3 Service IPC. Verified: 35/35 real C#-generated JSON fixtures round-trip (20 models + 15 IPC messages) |
| 1 | `src/OpenWire.Service/Native/` (P/Invoke decls) | 296 | open - re-express via `windows` crate, not via bridge |
| 2 | `src/OpenWire.Service/Storage/` (SQLite history, DPAPI) | 1177 | **done** 2026-12-17 in `openwire-service/src/storage/`: `HistoryStore` full port on `rusqlite` (bundled), exact C# schema, WAL pragmas, transactional idempotent `WriteMinuteBatch`, all queries/alerts/devices/blocklist cache/prune/backup (`VACUUM INTO`); settings JSON uses the C# stored shape (PascalCase, integer enums, enabledAlerts ordinal-string keys). `SettingsSecretProtector` DPAPI **done** via direct FFI (crypt32+bcrypt), interop verified both directions vs C#. `StorageSecurity`: path validation + atomic writes ported; private-DACL application still TODO (see `rust/research/storage-security-dpapi.md`) |
| 2 | `src/OpenWire.Service/Firewall/` | 495 | **done** 2026-12-17 in `openwire-service/src/firewall/`: `FirewallManager` logic over a `FirewallBackend` trait (owner tags, generational add-before-remove swaps with rollback, lockdown/blocklist/quota, legacy `OWID=` rules) + `ComBackend` via raw IDispatch FFI to `HNetCfg.FwPolicy2`/`FWRule` (see `rust/research/firewall-com.md`). Verified against the real local firewall: policy creation + rule enumeration parse existing C#-created OpenWire rules; add/remove return E_ACCESSDENIED (0x80070005) unelevated, as expected (service runs elevated) |
| 2 | `src/OpenWire.Service/Engine/` pure logic first: `TrafficClassifier`, `AnomalyDetector`, `AlertEngine` rules, `OuiDatabase`, `BlocklistService` matching | part of 4674 | **done** 2026-12-17: all five ported in `openwire-service/src/engine/` with unit tests (classifier, OUI lookup/guess-kind/manuf override, anomaly detection incl. odd-hour, blocklist parse/match, alert rules incl. data-plan hysteresis) |
| 3 | `src/OpenWire.Service/Engine/` Windows-native: `EtwNetworkMonitor`, `ConnectionEnumerator`, `ProcessResolver`, `GeoIpResolver/Updater`, `HardwareMonitor/Inventory`, `DeviceScanner`, monitors | rest of 4674 | **in progress**: done = `ConnectionEnumerator` (IP Helper tables), `ProcessResolver` (+version info +Authenticode signer), `GeoIpResolver` (maxminddb), `EtwNetworkMonitor` counters + kernel session pump (payload layouts pending elevated-capture verification), `InterfaceTrafficMonitor` fallback, `NetworkIdentity` (adapters/SendARP/wlanapi SSID). Open = `GeoIpUpdater`, `HardwareMonitor/Inventory`, `DeviceScanner`, `IntegrityMonitor`, DNS/ARP/hosts/RDP/proxy monitors, `ReputationService`, `BlocklistService` fetch/meta, `MonitorEngine` orchestration. Live network input is not recordable; verify by behavior tests against recorded fixtures |
| 3 | `src/OpenWire.Service/Ipc/` + `Program.cs` | 649+217 | open. Named-pipe server in Rust; same wire format (ADR-005) |
| 4 | `src/OpenWire.App/` (Controls/Services/Util/ViewModels/Views tangled + 26 XAML, 5318 lines) | 6106+5318 | open - **rewrite, not port** (rust-anything does not port XAML/WPF). GUI framework decision pending: ADR-004 (proposed egui) |
| 5 | `rust/app` front door + `app lift` | - | open. Lift when fallback=0, all gates pass, obligations clean |

## Claims

- `byte-formatter-rs`: closed (gate pass baseline saved); also copied into `openwire-core` `util::byte_formatter` (plain `String` API, 3 unit tests).
- `one-china-rs`: closed (gate pass baseline saved); also copied into `openwire-core` `util::one_china`.
- Wave 1 core crate (`openwire-core`: models + IPC protocol): closed 2026-12-17, `cargo test --workspace` green, 35/35 wire fixtures round-trip.
- Wave 2 Storage + pure Engine logic: closed 2026-12-17 (`cargo test --workspace` green, 34 tests). `StorageSecurity` DACL application remains TODO.
- Next claim suggestion: wave 2 `Firewall/` (Windows Firewall APIs) or wave 3 research (`ETW`, GeoIP) - unclaimed as of 2026-12-17.

## Open questions

- GUI framework (ADR-004) - blocks wave 4 only, not waves 1-3.
- SQLite schema + settings-file compatibility detail (ADR-005) - confirm when porting Storage.
- GeoIP `.mmdb` reader crate choice (ADR-006 research).
- ETW consumption in Rust: `windows` crate ETW APIs vs parsing ETW via `fltmc`/WPR config - research before wave 3 ETW unit.

## Out of scope

- Keeping CommunityToolkit.Mvvm patterns as-is (UI is a rewrite).
- Byte-identical WPF visuals; equivalence bar is behavior + wire/DB formats (ADR-005).
