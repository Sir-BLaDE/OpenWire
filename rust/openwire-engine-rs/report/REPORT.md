## `openwire-engine-rs` in Rust

![openwire-engine-rs report card](card.svg)

| | |
| --- | --- |
| Unit | `src/OpenWire.Service/Engine/NetworkIdentity.cs` (C#) |
| Comparison | exact |
| Recorded cases matched | 1 / 1 |
| Speedup, call included | 1.0x (geometric mean) |
| Fallback to the original | 0.0% (0 of 1 recorded case) |
| Switched on | not switched by `enable` |
| End state | scaffold: delete the bindings at cut-over |

| Function | Cases | Original per call | Rust per call | Speedup |
| --- | ---: | ---: | ---: | ---: |
| `Current` | 1 | 15.4 ms | 15.0 ms | 1.0x |

Measured with `rust-anything report` on x86_64, 16 cores, Windows: `diff` replays every recorded case, `bench` times them on both sides as callers call them. Reproduce: `rust-anything diff` and `rust-anything bench` in the crate folder.
