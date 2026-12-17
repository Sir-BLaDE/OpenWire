## `openwire-storage-rs` in Rust

![openwire-storage-rs report card](card.svg)

| | |
| --- | --- |
| Unit | `src/OpenWire.Service/Storage/` (C#) |
| Comparison | loosened: 631 known failures in known-failures.txt |
| Recorded cases matched | 424 / 1055 |
| Speedup, call included | 39x slower (geometric mean) |
| Fallback to the original | 0.0% (0 of 1055 recorded cases) |
| Switched on | not switched by `enable` |
| End state | scaffold: delete the bindings at cut-over |

Note: error messages not compared: 129 recorded errors checked by class only ('record --messages' compares the text too)

| Function | Cases | Original per call | Rust per call | Speedup |
| --- | ---: | ---: | ---: | ---: |
| `IsProtected` | 211 | 102 ns | 2.8 µs | 27x slower |
| `Protect` | 211 | 223.8 µs | 258.7 µs | left out: cases do not match |
| `Unprotect` | 211 | 64 ns | 3.6 µs | 56x slower |
| `PrepareDataDirectory` | 211 | 933.5 µs | 632.1 µs | left out: cases do not match |
| `EnsurePrivateDirectory` | 211 | 620.3 µs | 519.7 µs | left out: cases do not match |

### Remaining differences

| Cases | Id | Difference |
| ---: | --- | --- |
| 209 | `630c802a` | `Protect: return $ (value)` |
| 148 | `443f4058` | `EnsurePrivateDirectory: return $ (value)` |
| 145 | `171f23d7` | `PrepareDataDirectory: return $ (value)` |
| 66 | `9c03f3ae` | `PrepareDataDirectory: throw $ (value, error class)` |
| 63 | `badaf91e` | `EnsurePrivateDirectory: throw $ (value, error class)` |

### Kept in C#

| Export | Where | Reason |
| --- | --- | --- |
| `NormalizeLocalDirectory` | `src/OpenWire.Service/Storage/StorageSecurity.cs:21` | reads the environment ('Path.GetFullPath'): the recording would hold this machine's value |
| `EnsurePrivateFile` | `src/OpenWire.Service/Storage/StorageSecurity.cs:68` | returns nothing: the recording only compares return values, so a port that does nothing would pass |
| `WritePrivateTextFileAtomic` | `src/OpenWire.Service/Storage/StorageSecurity.cs:88` | returns nothing: the recording only compares return values, so a port that does nothing would pass |
| `RejectReparseFile` | `src/OpenWire.Service/Storage/StorageSecurity.cs:120` | returns nothing: the recording only compares return values, so a port that does nothing would pass |

Measured with `rust-anything report` on x86_64, 16 cores, Windows: `diff` replays every recorded case, `bench` times them on both sides as callers call them. Reproduce: `rust-anything diff` and `rust-anything bench` in the crate folder.
