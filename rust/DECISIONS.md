# Decisions (ADRs) for the OpenWire Rust port

## ADR-001: Whole-app port, end-state scaffold
Status: accepted (2026-12-17, user chose "port completo desde ya")
Context: OpenWire is C#/.NET 9 (WPF app + Windows service engine, 146 .cs, ~19.9k lines + 5.3k XAML). User wants a full Rust port, using rust-anything as verification method.
Decision: Port unit by unit with rust-anything (analyze -> bridge --end-state scaffold -> record -> port -> build -> diff -> gate), then build `rust/app` and `app lift` to a standalone pure-Rust app. Original C# remains reference until lift.
Consequences: No unit is "done" without gate pass; UI (WPF/XAML) cannot be bridged and is a rewrite (ADR-004).

## ADR-002: Explicit GlobalUsings.cs in OpenWire.Core
Status: accepted (2026-12-17)
Context: rust-anything's generated C# recording driver compiles the project's sources with `ImplicitUsings=disable`; OpenWire.Core relied on SDK implicit usings from `Directory.Build.props`, so recording failed with 58 CS0246 errors. Editing the generated driver does not survive (record regenerates it). The tool is designed to compile an explicit `global using` source file if present.
Decision: Added `src/OpenWire.Core/GlobalUsings.cs` mirroring the SDK implicit usings. Behavior-neutral; `dotnet build` of OpenWire.Core still passes with 0 warnings/errors. Expect the same need in OpenWire.Service when bridging its units.
Consequences: Recording driver works for Core units. GlobalUsings.cs is part of the reference sources going forward.

## ADR-003: Port .NET semantics faithfully, bugs included
Status: accepted (2026-12-17)
Context: ByteFormatter leans on .NET formatting: custom formats round to 15 significant digits then half-away (2.675 -> "2.68", 9007199254740992 -> "9007199254740990", Infinity -> "Infinity"); `Math.Round` is ties-to-even. OneChina leans on `ToUpperInvariant`: multi-char uppercase left unchanged (ß), dotless ı unchanged, ſ -> S.
Decision: Replicate those semantics in Rust (decimal-string formatting; per-char simple case mapping with the ı exception). Each was probed against the local .NET runtime and is locked by unit tests + recorded cases.
Consequences: Ports can be larger than the C# (size gate) - fold repeated code instead of dropping behavior.

## ADR-004: Desktop UI framework
Status: accepted (2026-12-17, user chose egui; waves 0-3 closed beforehand)
Context: The WPF UI (26 XAML files, custom controls, themes, tray, graphs) must be rewritten in Rust; rust-anything cannot port XAML. Candidates: egui (immediate-mode, excellent graphs/dashboards, single native binary, fastest to write), iced, Slint (declarative, closest to XAML), Tauri (web UI + Rust backend, heaviest).
Decision: egui for the GlassWire-style dashboard/graphs and single-binary distribution (accepted 2026-12-17).
Consequences: Waves 1-3 (Core/Service) do not depend on this; the App rewrite starts after the engine speaks the same IPC.

## ADR-005: Keep wire and on-disk formats compatible
Status: proposed (2026-12-17, confirm during wave 1-2 porting)
Context: App and engine communicate over a named pipe with JSON (`IpcJson`): camelCase properties, enums as strings (`allowIntegerValues: false`), `$type` discriminators per message (hello, getStatus, liveTick, ...), nulls omitted, unknown members disallowed, max depth 32. History lives in a SQLite DB (`openwire.db`).
Decision: PROPOSED: the Rust core/service keep the same IPC JSON shape and SQLite schema, so old C# UI and new Rust engine (and vice versa) can inter-operate during migration, and existing user data carries over.
Consequences: Serde types must mirror field names, `$type` tags and string enums exactly; storage port verifies against the existing schema.

## ADR-006: Windows-native dependencies need research first
Status: accepted as process (2026-12-17)
Context: analyze flagged MaxMind.GeoIP2/Db, TraceEvent (ETW), PerformanceCounter and ProtectedData (DPAPI) as unknown-fit. Known good: SQLite -> `rusqlite`. Windows APIs (IP Helper, ETW, Firewall, PDH, DPAPI) are available via the `windows` crate.
Decision: Before porting any wave-3 unit that uses one of these, write `rust/research/<topic>.md` from primary sources (docs.rs / crate repo / Microsoft docs) and read it before coding that unit.
Consequences: GeoIP resolution expected via a `.mmdb` reader crate (e.g. `maxminddb`) - to be confirmed by research, like-for-like against GeoIpResolver behavior.
