# Research: ETW kernel network monitor

C# reference: `EtwNetworkMonitor.cs` via TraceEvent `TraceEventSession`
("OpenWireKernelNet"), `EnableKernelProvider(Keywords.NetworkTCPIP)`, kernel
parser events TcpIp{Udp}Ip{Send,Recv}{,IPV6}.

## Provider / session facts (verified on this machine)
- Provider `Microsoft-Windows-Kernel-Network` GUID
  `7dd42a49-5329-4832-8dfd-43d979153a88` (via `wevtutil gp`).
- Events (value/opcode, task): TCP v4 ids 10-18 opcodes 10-18 (Send=10,
  Recv=11, Connect=12, Disconnect=13, Retransmit=14, Accept=15,
  Reconnect=16, Fail=17, TcpCopy=18); tags with opcode 18 = TcpCopy.
  v6 TCP ids 26-32 (opcodes 10-16) + 34 (opcode 18). UDP v4 ids 42/43
  opcodes 42/43 (SendUDP/RecvUDP); UDP v6 ids 58/59 opcodes 42/43.
  Event 49 (opcode 49) unused by OpenWire.
- Kernel session: `StartTraceW` on the NT Kernel Logger with
  `SystemTraceControlGuid` (`9e814aad-3204-11d2-9a82-006008a86939`, in SDK
  `shared/evntrace.h`), then `EnableTraceEx2` for that provider with
  MatchAnyKeyword = `EVENT_TRACE_FLAG_NETWORK_TCPIP` (0x00010000, evntrace.h).
  Requires elevation; unelevated `TryStart` must return false gracefully.
- Consumption: `OpenTraceW` + `ProcessTrace` on a pump thread; stop via
  `ControlTraceW(EVENT_TRACE_CONTROL_STOP)` / `CloseTrace`.

## Payload layouts (adopted; parser isolated in `native/etw.rs`)
EVENT_RECORD header carries ProcessId; UserData starts:
- v4 Send:  u32 size, u32 daddr (network-order bytes), u16 dport, u16 sport
- v4 Recv:  u32 size, u32 saddr, u16 sport, u16 dport
- v6 Send:  u32 size, u8[16] daddr, u16 dport, u16 sport
- v6 Recv:  u32 size, u8[16] saddr, u16 sport, u16 dport
- UDP same shapes.
Open question: exact port field order/endianness could not be confirmed
from local artifacts (SDK headers lack these templates; TraceEvent dll
strings only confirm field names daddr/saddr/dport/sport exist). Verify on
an elevated capture before relying on port classes - byte counters only
need size + the address field, which are layout-certain.

## Aggregation core
`engine/etw_counters.rs` ports the C# accumulation semantics exactly
(global, WAN/LAN by IsLocalAddress, per-PID, per-endpoint capped at 20,000,
per-port-class only for non-local remotePort>0) independent of the pump.
