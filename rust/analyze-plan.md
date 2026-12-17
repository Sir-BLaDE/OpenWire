# Rust migration plan: OpenWire-new (C#)

3 packages, 112 source files (15257 lines), 0 test files, 0 UI files, grouped into 13 units.

| Ready | Caution | Blocked | Keep in source language |
| ---: | ---: | ---: | ---: |
| 6 | 7 | 0 | 0 |

## Start here

Check runtime dependencies and side effects before porting. Priority combines readiness, loops, tests and size. Test counts show direct runtime imports.

| # | Unit | Status | Next step | Lines | Priority | Readiness | Tests | Bridge | Main risks |
| ---: | --- | --- | --- | ---: | ---: | ---: | ---: | --- | --- |
| 1 | `src/OpenWire.Core/Util/` | ready | review | 136 | 54 | 78 | 0 | P/Invoke (C ABI) | Integer width and overflow (8); Dynamic typing (1); State outside the arguments (globals, environment) (1) |
| 2 | `src/OpenWire.Service/Storage/` | caution | review | 1177 | 22 | 27 | 0 | P/Invoke (C ABI) | Hash iteration order (1); Concurrency (48); Dynamic typing (16) |
| 3 | `src/OpenWire.Service/Engine/` | caution | review | 4674 | 11 | 0 | 0 | P/Invoke (C ABI) | Hash iteration order (61); String offsets and slicing (26); Callback-shaped APIs (136) |

### `src/OpenWire.Core/Util/`

136 lines in 4 files, full import wave 1, priority 54, readiness 78, bridge **P/Invoke (C ABI)**.

- No tests found: write characterization tests against the original code first.
- Check the runtime boundary with `src/OpenWire.Core/Models/` before porting.
- Integer width and overflow x8: `src/OpenWire.Core/Util/ByteFormatter.cs:32`, `src/OpenWire.Core/Util/GraphRangeExtensions.cs:16`, `src/OpenWire.Core/Util/GraphRangeExtensions.cs:25`
- Dynamic typing x1: `src/OpenWire.Core/Util/ByteFormatter.cs:27`
- State outside the arguments (globals, environment) x1: `src/OpenWire.Core/Util/LegacyAutoStartTask.cs:23`
- Exceptions x4: `src/OpenWire.Core/Util/LegacyAutoStartTask.cs:21`, `src/OpenWire.Core/Util/LegacyAutoStartTask.cs:44`, `src/OpenWire.Core/Util/LegacyAutoStartTask.cs:47`

### `src/OpenWire.Service/Storage/`

1177 lines in 3 files, full import wave 1, priority 22, readiness 27, bridge **P/Invoke (C ABI)**.

- No tests found: write characterization tests against the original code first.
- Check the runtime boundary with `src/OpenWire.Core/Models/` before porting.
- Status caution: read its risks before you pick it.
- Hash iteration order x1: `src/OpenWire.Service/Storage/HistoryStore.cs:439`
- Concurrency x48: `src/OpenWire.Service/Storage/HistoryStore.cs:77`, `src/OpenWire.Service/Storage/HistoryStore.cs:94`, `src/OpenWire.Service/Storage/HistoryStore.cs:100`
- Dynamic typing x16: `src/OpenWire.Service/Storage/HistoryStore.cs:84`, `src/OpenWire.Service/Storage/HistoryStore.cs:869`, `src/OpenWire.Service/Storage/HistoryStore.cs:918`
- Null references x11: `src/OpenWire.Service/Storage/HistoryStore.cs:87`, `src/OpenWire.Service/Storage/HistoryStore.cs:618`, `src/OpenWire.Service/Storage/HistoryStore.cs:946`
- Class inheritance x1: `src/OpenWire.Service/Storage/HistoryStore.cs:34`
- State outside the arguments (globals, environment) x1: `src/OpenWire.Service/Storage/StorageSecurity.cs:26`
- Exceptions x36: `src/OpenWire.Service/Storage/HistoryStore.cs:68`, `src/OpenWire.Service/Storage/HistoryStore.cs:69`, `src/OpenWire.Service/Storage/HistoryStore.cs:79`
- Clock and random numbers x2: `src/OpenWire.Service/Storage/HistoryStore.cs:370`, `src/OpenWire.Service/Storage/StorageSecurity.cs:94`

### `src/OpenWire.Service/Engine/`

4674 lines in 20 files, full import wave 2, priority 11, readiness 0, bridge **P/Invoke (C ABI)**.

- 2 NuGet dependencies not in the crate table: check them by hand.
- No tests found: write characterization tests against the original code first.
- Check the runtime boundary with `src/OpenWire.Core/Ipc/`, `src/OpenWire.Core/Models/`, `src/OpenWire.Core/Util/`, `src/OpenWire.Service/Firewall/`, `src/OpenWire.Service/Native/`, `src/OpenWire.Service/Storage/` before porting.
- Status caution: read its risks before you pick it.
- Hash iteration order x61: `src/OpenWire.Service/Engine/AlertEngine.cs:14`, `src/OpenWire.Service/Engine/AlertEngine.cs:15`, `src/OpenWire.Service/Engine/AlertEngine.cs:16`
- String offsets and slicing x26: `src/OpenWire.Service/Engine/BlocklistService.cs:88`, `src/OpenWire.Service/Engine/BlocklistService.cs:157`, `src/OpenWire.Service/Engine/BlocklistService.cs:232`
- Callback-shaped APIs x136: `src/OpenWire.Service/Engine/AlertEngine.cs:227`, `src/OpenWire.Service/Engine/AnomalyDetector.cs:128`, `src/OpenWire.Service/Engine/AnomalyDetector.cs:155`
- Null references x121: `src/OpenWire.Service/Engine/AlertEngine.cs:38`, `src/OpenWire.Service/Engine/AlertEngine.cs:39`, `src/OpenWire.Service/Engine/AlertEngine.cs:40`
- Dynamic typing x106: `src/OpenWire.Service/Engine/AlertEngine.cs:39`, `src/OpenWire.Service/Engine/AlertEngine.cs:145`, `src/OpenWire.Service/Engine/AnomalyDetector.cs:69`
- Concurrency x60: `src/OpenWire.Service/Engine/BlocklistService.cs:51`, `src/OpenWire.Service/Engine/BlocklistService.cs:75`, `src/OpenWire.Service/Engine/BlocklistService.cs:112`
- Division and modulo x57: `src/OpenWire.Service/Engine/AnomalyDetector.cs:32`, `src/OpenWire.Service/Engine/AnomalyDetector.cs:69`, `src/OpenWire.Service/Engine/AnomalyDetector.cs:92`
- Integer width and overflow x55: `src/OpenWire.Service/Engine/AlertEngine.cs:220`, `src/OpenWire.Service/Engine/AnomalyDetector.cs:17`, `src/OpenWire.Service/Engine/AnomalyDetector.cs:23`
- Async and promises x50: `src/OpenWire.Service/Engine/BlocklistService.cs:106`, `src/OpenWire.Service/Engine/BlocklistService.cs:124`, `src/OpenWire.Service/Engine/BlocklistService.cs:190`
- Reflection and prototypes x13: `src/OpenWire.Service/Engine/EtwNetworkMonitor.cs:77`, `src/OpenWire.Service/Engine/MonitorEngine.cs:387`, `src/OpenWire.Service/Engine/MonitorEngine.cs:397`
- State outside the arguments (globals, environment) x9: `src/OpenWire.Service/Engine/DeviceScanner.cs:59`, `src/OpenWire.Service/Engine/DeviceScanner.cs:146`, `src/OpenWire.Service/Engine/IntegrityMonitor.cs:20`
- Class inheritance x7: `src/OpenWire.Service/Engine/BlocklistService.cs:14`, `src/OpenWire.Service/Engine/EtwNetworkMonitor.cs:21`, `src/OpenWire.Service/Engine/GeoIpResolver.cs:16`
- Exceptions x203: `src/OpenWire.Service/Engine/BlocklistService.cs:109`, `src/OpenWire.Service/Engine/BlocklistService.cs:127`, `src/OpenWire.Service/Engine/BlocklistService.cs:192`
- Clock and random numbers x58: `src/OpenWire.Service/Engine/AlertEngine.cs:44`, `src/OpenWire.Service/Engine/AlertEngine.cs:78`, `src/OpenWire.Service/Engine/AlertEngine.cs:108`

## Why these picks, and what is left to decide

- `src/OpenWire.Core/Util/`: Pick 1 of 3: priority 54, readiness 78, 136 lines, status ready. Runtime wave 1. Check `src/OpenWire.Core/Models/` first. Review the flagged boundaries before recording.
  - Check for shared state on this path. Compare repeated calls and a fresh run.
  - 3 of 10 exports cannot cross the bridge as declared: `bridge` keeps them in the original and says why.
  - Look at `src/OpenWire.Core/Util/LegacyAutoStartTask.cs:23`.
- `src/OpenWire.Service/Storage/`: Pick 2 of 3: priority 22, readiness 27, 1177 lines, status caution. Runtime wave 1. Check `src/OpenWire.Core/Models/` first. Review the flagged boundaries before recording.
  - Check for shared state on this path. Compare repeated calls and a fresh run.
  - Check for time or randomness on this path. Pin those inputs before recording.
  - Check concurrent access and verify ordering under repeated runs.
  - 4 of 9 exports cannot cross the bridge as declared: `bridge` keeps them in the original and says why.
  - Look at `src/OpenWire.Service/Storage/StorageSecurity.cs:26`, `src/OpenWire.Service/Storage/HistoryStore.cs:370`, `src/OpenWire.Service/Storage/HistoryStore.cs:77`, `src/OpenWire.Service/Storage/HistoryStore.cs:439`.
- `src/OpenWire.Service/Engine/`: Pick 3 of 3: priority 11, readiness 0, 4674 lines, status caution. Runtime wave 2. Check `src/OpenWire.Core/Ipc/`, `src/OpenWire.Core/Models/`, `src/OpenWire.Core/Util/`, `src/OpenWire.Service/Firewall/` and 2 more first. Review the flagged boundaries before recording.
  - Check for shared state on this path. Compare repeated calls and a fresh run.
  - Check for time or randomness on this path. Pin those inputs before recording.
  - Check concurrent access and verify ordering under repeated runs.
  - No Rust crate is known for `MaxMind.Db`, `MaxMind.GeoIP2`: find one, or port them first.
  - 4 of 6 exports cannot cross the bridge as declared: `bridge` keeps them in the original and says why.
  - Look at `src/OpenWire.Service/Engine/DeviceScanner.cs:59`, `src/OpenWire.Service/Engine/AlertEngine.cs:44`, `src/OpenWire.Service/Engine/BlocklistService.cs:51`, `src/OpenWire.Service/Engine/AlertEngine.cs:14`, `src/OpenWire.Service/Engine/AlertEngine.cs:15`.
- `src/OpenWire.App/Controls/`: Defer this unit until the checks below are resolved. Runtime wave 2. The import cycle includes `src/OpenWire.App/Services/`, `src/OpenWire.App/Util/`, `src/OpenWire.App/ViewModels/`, `src/OpenWire.App/Views/`. Check `src/OpenWire.Core/Ipc/`, `src/OpenWire.Core/Models/`, `src/OpenWire.Core/Util/` first.
  - `Apply` is defined twice. Rename one export. If they are in separate files, you can bridge a file alone.
  - Trace one entry through the cycle and test that boundary before splitting it.
  - Check for shared state on this path. Compare repeated calls and a fresh run.
  - Check for time or randomness on this path. Pin those inputs before recording.
  - Check concurrent access and verify ordering under repeated runs.
  - No Rust crate is known for `CommunityToolkit.Mvvm`: find one, or port it first.
  - 12 of 19 exports cannot cross the bridge as declared: `bridge` keeps them in the original and says why.
  - Look at `src/OpenWire.App/Services/LangManager.cs:55`, `src/OpenWire.App/Services/ThemeManager.cs:50`, `src/OpenWire.App/Controls/BarChart.cs:191`, `src/OpenWire.App/Controls/MetricGraph.cs:185`, `src/OpenWire.App/Services/EngineClient.cs:24`.

## Order by package

The full import wave includes type-only dependencies. Use the runtime plan under Start here for port order.

### 1. OpenWire.App (`src/OpenWire.App`, portable, 0 test files)

| Full import wave | Unit | Status | Lines | Readiness | Bridge | Main risks |
| ---: | --- | --- | ---: | ---: | --- | --- |
| 0 | `src/OpenWire.App/AssemblyInfo.cs` | ready | 5 | 100 | P/Invoke (C ABI) | - |
| 2 | `src/OpenWire.App/Controls/` | caution | 6106 | 0 | P/Invoke (C ABI) | Pointers and manual memory (10); Hash iteration order (9) |
| 3 | `src/OpenWire.App/MainWindow.xaml.cs` | ready | 16 | 92 | P/Invoke (C ABI) | Callback-shaped APIs (2); Class inheritance (1) |
| 3 | `src/OpenWire.App/App.xaml.cs` | caution | 295 | 38 | P/Invoke (C ABI) | String offsets and slicing (1); Hash iteration order (1) |

### 2. OpenWire.Core (`src/OpenWire.Core`, portable, 0 test files)

| Full import wave | Unit | Status | Lines | Readiness | Bridge | Main risks |
| ---: | --- | --- | ---: | ---: | --- | --- |
| 0 | `src/OpenWire.Core/Models/` | ready | 542 | 70 | P/Invoke (C ABI) | Dynamic typing (1); Division and modulo (1) |
| 1 | `src/OpenWire.Core/Util/` | ready | 136 | 78 | P/Invoke (C ABI) | Integer width and overflow (8); Dynamic typing (1) |
| 1 | `src/OpenWire.Core/Ipc/` | caution | 649 | 36 | P/Invoke (C ABI) | Class inheritance (53); Async and promises (10) |

### 3. OpenWire.Service (`src/OpenWire.Service`, portable, 0 test files)

| Full import wave | Unit | Status | Lines | Readiness | Bridge | Main risks |
| ---: | --- | --- | ---: | ---: | --- | --- |
| 0 | `src/OpenWire.Service/Native/` | ready | 296 | 64 | P/Invoke (C ABI) | Dynamic typing (15); Null references (10) |
| 1 | `src/OpenWire.Service/Storage/` | caution | 1177 | 27 | P/Invoke (C ABI) | Hash iteration order (1); Concurrency (48) |
| 1 | `src/OpenWire.Service/Firewall/` | caution | 495 | 24 | P/Invoke (C ABI) | Hash iteration order (5); String offsets and slicing (1) |
| 2 | `src/OpenWire.Service/Engine/` | caution | 4674 | 0 | P/Invoke (C ABI) | Hash iteration order (61); String offsets and slicing (26) |
| 3 | `src/OpenWire.Service/Ipc/` | caution | 649 | 23 | P/Invoke (C ABI) | Hash iteration order (2); Dynamic typing (29) |
| 4 | `src/OpenWire.Service/Program.cs` | ready | 217 | 71 | P/Invoke (C ABI) | Async and promises (6); State outside the arguments (globals, environment) (4) |

## NuGet dependencies

| Package | Units | Rust | Fit | Note |
| --- | ---: | --- | --- | --- |
| `CommunityToolkit.Mvvm` | 1 | ? | unknown |  |
| `MaxMind.Db` | 1 | ? | unknown |  |
| `MaxMind.GeoIP2` | 1 | ? | unknown |  |

## Risk guide

- **String offsets and slicing** (High): Rust slices strings at UTF-8 byte offsets that fall on character boundaries. Convert offsets from the source's indexing units as needed and test with non-ASCII text.
- **Regex features the `regex` crate lacks** (High): Lookaround, backreferences and the `y` flag are not in the `regex` crate. Use `fancy-regex` for those patterns, or rewrite them, and test them on non-ASCII text: `\w`, `\b` and case-insensitive matching differ between engines even where a pattern compiles. JS `/i` without `u` never matches a non-ASCII letter to an ASCII one, Rust `(?i)` does (`ſ` matches `s`, the Kelvin sign `K` matches `k`): write `(?i-u)` or compare with `eq_ignore_ascii_case`.
- **Dynamic typing** (Medium): Values whose shape is checked at runtime need an explicit Rust enum or `serde_json::Value`.
- **Exceptions** (Low): Represent source exceptions with `Result`. Preserve the original exception type and message when errors cross the bridge.
- **Async and promises** (Medium): Promises become futures. Bridge with napi-rs `async fn` or `wasm-bindgen-futures`, or keep the async shell in JS and port the sync core.
- **Class inheritance** (Medium): Class hierarchies become traits plus composition; `instanceof` checks become enums.
- **Reflection and prototypes** (Medium): Proxy, Reflect, Symbol and prototype tricks need a redesign, not a translation.
- **Callback-shaped APIs** (Medium): Function-typed parameters and methods cross the bridge on every call. Keep boundaries coarse: pass data in, get data out.
- **Integer width and overflow** (Medium): Python ints never overflow; C, Go and Java ints wrap or are undefined on overflow. Pick i64, i128 or a bignum crate deliberately, and use wrapping_* where the source wraps.
- **Division and modulo** (Medium): C# integer `/` and `%` truncate toward zero and the remainder takes the sign of the dividend, like Rust: do not add a floor correction or switch to `div_euclid`, each changes some results when an operand is negative. An integer or `decimal` zero divisor throws DivideByZeroException, and `int.MinValue / -1` and `int.MinValue % -1` throw OverflowException on .NET, also in `unchecked`: return `Err` for both, with `checked_div` and `checked_rem` at the source's width (`i32` for `int`, `short` and `sbyte`, which C# divides as `int`, and `i64` for `long`). `double` and `float` division by zero gives an infinity or NaN, as in Rust.
- **Hash iteration order** (High): Set and map iteration order comes from the source language's hash function. A port cannot reproduce it: sort before output, or make the order part of the contract.
- **Pointers and manual memory** (High): Pointer arithmetic and manual memory become slices, indices and owned types. Code that exposes pointers across the boundary needs `unsafe`, isolated and explained.
- **Concurrency** (Medium): Threads, goroutines and locks need a design in Rust (channels, Send/Sync), not a line-by-line translation; keep concurrency in the caller where possible.
- **Null references** (Medium): Any reference may be null in the source: decide per parameter whether it is `Option` and what null means, instead of mapping every value to `Option`.
- **Clock and random numbers** (Low): Results that depend on the time or on random numbers differ on every run, so a recording cannot pin them down, and `record` cannot fix the clock or the seed of a C# original. `bridge` keeps a function that takes nothing and reads the clock or randomness in C#, since its one recorded case is one moment. For the others, pass the time and the seed in as parameters, so the same arguments give the same result in the original and in the port.
- **State outside the arguments (globals, environment)** (Medium): A function that reads or changes a module, package or global variable, or reads the environment, does not depend on its arguments alone: a port owns a second copy of the variable (other code of the source module no longer sees its changes) and a recording holds this machine's value. `bridge` keeps such an export in the source language; port it together with the state, or pass the state in as a parameter.

## Whole app

Shape: **cli**.

| Entry point | Kind | Found from |
| --- | --- | --- |
| `src/OpenWire.Service/Program.cs` | cli | `static async Task<int> Main(` at src/OpenWire.Service/Program.cs:16 |

### Every dependency

| Dependency | Declared | Used by | Rust | Fit | Note |
| --- | --- | --- | --- | --- | --- |
| `CommunityToolkit.Mvvm` | yes | 1 | ? | unknown |  |
| `MaxMind.Db` | no | 1 | ? | unknown |  |
| `MaxMind.GeoIP2` | yes | 1 | ? | unknown |  |
| `Microsoft.Diagnostics.Tracing.TraceEvent` | yes | 0 | ? | unknown |  |
| `SQLitePCLRaw.lib.e_sqlite3` | yes | 0 | ? | unknown |  |
| `System.Diagnostics.PerformanceCounter` | yes | 0 | ? | unknown |  |
| `System.Security.Cryptography.ProtectedData` | yes | 0 | ? | unknown |  |
| `Microsoft.Data.Sqlite` | yes | 0 | rusqlite | good |  |

### Pieces, in port order

- wave 0: `src/OpenWire.App/AssemblyInfo.cs` (5 lines)
- wave 0: `src/OpenWire.Core/Models/` (542 lines)
- wave 0: `src/OpenWire.Service/Native/` (296 lines)
- wave 1: `src/OpenWire.Core/Ipc/` (649 lines)
- wave 1: `src/OpenWire.Core/Util/` (136 lines)
- wave 1: `src/OpenWire.Service/Firewall/` (495 lines)
- wave 1: `src/OpenWire.Service/Storage/` (1177 lines)
- wave 2: `src/OpenWire.App/Controls/`, `src/OpenWire.App/Services/`, `src/OpenWire.App/Util/`, `src/OpenWire.App/ViewModels/`, `src/OpenWire.App/Views/`, tangled: one piece (6106 lines)
- wave 2: `src/OpenWire.Service/Engine/` (4674 lines)
- wave 3: `src/OpenWire.App/App.xaml.cs` (295 lines)
- wave 3: `src/OpenWire.App/MainWindow.xaml.cs` (16 lines)
- wave 3: `src/OpenWire.Service/Ipc/` (649 lines)
- wave 4: `src/OpenWire.Service/Program.cs` (217 lines)

### Decisions for the user

**D1** (shape): The app is a cli, entered through src/OpenWire.Service/Program.cs. Port every entry point, in that shape?

> Yes: a clap front door (`app front-door`) takes every command over first

**D2** (error text): `app replay` compares the original's error messages (standard error) byte for byte. Is their exact wording part of the contract (scripts or users match on it)?

> Keep it exact (the default) when anything reads the messages; otherwise record with `--stderr status-only`, so a case that fails with the original's exit code or status passes on other wording

**D3** (dependency CommunityToolkit.Mvvm): Which crate replaces CommunityToolkit.Mvvm (used by 1 unit)?

> Research it against primary sources into rust/research/CommunityToolkit.Mvvm.md before porting what uses it

**D4** (dependency MaxMind.Db): Which crate replaces MaxMind.Db (used by 1 unit)?

> Research it against primary sources into rust/research/MaxMind.Db.md before porting what uses it

**D5** (dependency MaxMind.GeoIP2): Which crate replaces MaxMind.GeoIP2 (used by 1 unit)?

> Research it against primary sources into rust/research/MaxMind.GeoIP2.md before porting what uses it

**D6** (dependency Microsoft.Diagnostics.Tracing.TraceEvent): Which crate replaces Microsoft.Diagnostics.Tracing.TraceEvent (declared, no unit imports it)?

> Research it against primary sources into rust/research/Microsoft.Diagnostics.Tracing.TraceEvent.md before porting what uses it

**D7** (dependency SQLitePCLRaw.lib.e_sqlite3): Which crate replaces SQLitePCLRaw.lib.e_sqlite3 (declared, no unit imports it)?

> Research it against primary sources into rust/research/SQLitePCLRaw.lib.e_sqlite3.md before porting what uses it

**D8** (dependency System.Diagnostics.PerformanceCounter): Which crate replaces System.Diagnostics.PerformanceCounter (declared, no unit imports it)?

> Research it against primary sources into rust/research/System.Diagnostics.PerformanceCounter.md before porting what uses it

**D9** (dependency System.Security.Cryptography.ProtectedData): Which crate replaces System.Security.Cryptography.ProtectedData (declared, no unit imports it)?

> Research it against primary sources into rust/research/System.Security.Cryptography.ProtectedData.md before porting what uses it

**D10** (tangled units): src/OpenWire.App/Controls/, src/OpenWire.App/Services/, src/OpenWire.App/Util/, src/OpenWire.App/ViewModels/, src/OpenWire.App/Views/ import each other (6106 lines). Port them as one piece?

> Yes: one piece in wave 2, no glue between its parts

