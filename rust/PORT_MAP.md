# Port map: OpenWire-new

2 of 15 units have a Rust port; no original changed since it was recorded.

| Stage | Done | Progress |
| --- | ---: | --- |
| Ported | 2 of 15 units | `███░░░░░░░░░░░░░░░░░` 13% |
| Recorded | 2 of 2 ports | `████████████████████` 100% |
| Matching the original | 2 of 2 ports | `████████████████████` 100% |
| Gate passed | 2 of 2 ports | `████████████████████` 100% |

**Next:** `src/OpenWire.Core/Util/ByteFormatter.cs` (gate passed): measure the speedup with `rust-anything report rust/byte-formatter-rs`. 1 more port has a next step in the table below.

## Ports

| Unit | Crate | Status | Cases | Last diff | Last gate | Next step |
| --- | --- | --- | ---: | ---: | --- | --- |
| [`src/OpenWire.Core/Util/ByteFormatter.cs`](../src/OpenWire.Core/Util/ByteFormatter.cs) | [`rust/byte-formatter-rs`](../rust/byte-formatter-rs) | gate passed | 67 | 67/67 | passed | measure the speedup with `rust-anything report rust/byte-formatter-rs` |
| [`src/OpenWire.Core/Util/OneChina.cs`](../src/OpenWire.Core/Util/OneChina.cs) | [`rust/one-china-rs`](../rust/one-china-rs) | gate passed | 654 | 654/654 | passed | measure the speedup with `rust-anything report rust/one-china-rs` |

## Not ported yet

In the order `analyze` suggests.

| Unit | Status | Lines | Exports | Readiness |
| --- | --- | ---: | ---: | ---: |
| [`src/OpenWire.Service/Storage/`](../src/OpenWire.Service/Storage/) | caution | 1177 | 9 | 27 |
| [`src/OpenWire.Service/Engine/`](../src/OpenWire.Service/Engine/) | caution | 4674 | 6 | 0 |
| [`src/OpenWire.Service/Program.cs`](../src/OpenWire.Service/Program.cs) | ready | 217 | 0 | 71 |
| [`src/OpenWire.App/AssemblyInfo.cs`](../src/OpenWire.App/AssemblyInfo.cs) | ready | 5 | 0 | 100 |
| [`src/OpenWire.Core/GlobalUsings.cs`](../src/OpenWire.Core/GlobalUsings.cs) | ready | 7 | 0 | 97 |
| [`src/OpenWire.App/MainWindow.xaml.cs`](../src/OpenWire.App/MainWindow.xaml.cs) | ready | 16 | 0 | 92 |
| [`src/OpenWire.Core/Models/`](../src/OpenWire.Core/Models/) | ready | 542 | 0 | 70 |
| [`src/OpenWire.Service/Native/`](../src/OpenWire.Service/Native/) | ready | 296 | 0 | 64 |
| [`src/OpenWire.App/App.xaml.cs`](../src/OpenWire.App/App.xaml.cs) | caution | 295 | 0 | 38 |
| [`src/OpenWire.Service/Firewall/`](../src/OpenWire.Service/Firewall/) | caution | 495 | 0 | 24 |
| [`src/OpenWire.Core/Ipc/`](../src/OpenWire.Core/Ipc/) | caution | 649 | 8 | 36 |
| [`src/OpenWire.Service/Ipc/`](../src/OpenWire.Service/Ipc/) | caution | 649 | 0 | 23 |
| [`src/OpenWire.App/Controls/`](../src/OpenWire.App/Controls/) | caution | 6106 | 19 | 0 |

## Port details

### `src/OpenWire.Core/Util/ByteFormatter.cs` in `rust/byte-formatter-rs`

- **Status:** gate passed
- **Next step:** measure the speedup with `rust-anything report rust/byte-formatter-rs`
- **Source:** [`src/OpenWire.Core/Util/ByteFormatter.cs`](../src/OpenWire.Core/Util/ByteFormatter.cs)
- **Crate:** [`rust/byte-formatter-rs`](../rust/byte-formatter-rs), C# (`ffi`): [`src/port.rs`](../rust/byte-formatter-rs/src/port.rs), [`cases.jsonl`](../rust/byte-formatter-rs/cases.jsonl), [`rust-anything.json`](../rust/byte-formatter-rs/rust-anything.json)
- **Recording:** 67 cases, 4.0 KB
- **Original:** unchanged
- **Last diff:** 67/67 cases match, 2026-12-17
- **Last gate:** passed, 67/67 cases match, 2026-12-17
- **Speed:** not measured (`rust-anything report` measures it)
- **In Rust:** `Bytes`, `Rate`, `BitRate`
- **Kept in the original:** -
- **Switched on:** `enable` does not switch a C# `ffi` crate
- **Last change:** none

### `src/OpenWire.Core/Util/OneChina.cs` in `rust/one-china-rs`

- **Status:** gate passed
- **Next step:** measure the speedup with `rust-anything report rust/one-china-rs`
- **Source:** [`src/OpenWire.Core/Util/OneChina.cs`](../src/OpenWire.Core/Util/OneChina.cs)
- **Crate:** [`rust/one-china-rs`](../rust/one-china-rs), C# (`ffi`): [`src/port.rs`](../rust/one-china-rs/src/port.rs), [`cases.jsonl`](../rust/one-china-rs/cases.jsonl), [`rust-anything.json`](../rust/one-china-rs/rust-anything.json)
- **Recording:** 654 cases, 58.0 KB
- **Original:** unchanged
- **Last diff:** 654/654 cases match, 2026-12-17
- **Last gate:** passed, 654/654 cases match, 2026-12-17
- **Speed:** not measured (`rust-anything report` measures it)
- **In Rust:** `DisplayCode`, `DisplayName`, `FlagCode`
- **Kept in the original:** -
- **Switched on:** `enable` does not switch a C# `ffi` crate
- **Last change:** none

Regenerate with `rust-anything map --write`. Commit this file: when the original changes upstream, the next map marks every port whose recording it outdated.
