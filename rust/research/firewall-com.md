# Research: Windows Firewall via COM (HNetCfg.FwPolicy2)

C# reference: `src/OpenWire.Service/Firewall/FirewallManager.cs` uses late-bound
COM (`dynamic`): ProgIDs `HNetCfg.FwPolicy2` and `HNetCfg.FWRule`.

## Operations used
- Create policy/rule objects; set rule props: Name, Description, Grouping,
  ApplicationName, RemoteAddresses, Protocol (256=ANY), Action (0=BLOCK),
  Direction (1=IN, 2=OUT), Enabled, Profiles (0x7FFFFFFF=ALL), InterfaceTypes ("All").
- `policy.Rules.Add(rule)`, `policy.Rules.Remove(name)`.
- Enumerate `policy.Rules` reading Name/Description/Grouping/ApplicationName/
  Direction/Enabled/Action/Profiles (best-effort per property).

## Rust plan
Direct IDispatch FFI (own `extern "system"` decls, link `ole32`/`oleaut32`),
mirroring the C# dynamic calls:
- `CLSIDFromProgID` + `CoCreateInstance` (CLSCTX_INPROC_SERVER) -> `IDispatch`.
- `GetIDsOfNames` / `Invoke` with `DISPATCH_PROPERTYGET|PUT|METHOD`,
  DISPID_PROPERTYPUT named arg for puts.
- Rule collection enumeration via `DISPID_NEWENUM` (-4) -> `IEnumVARIANT::Next`.
- VARIANT helpers for BSTR (SysAllocString/SysFreeString via oleaut32),
  VT_I4, VT_BOOL; `VariantClear` on results.
- `CoInitializeEx` apartment on the calling thread (manager holds a lock;
  create the policy per operation like C# does, on the caller's thread).

Alternative considered: typed `INetFwPolicy2` from the `windows` crate.
Rejected for now: IDispatch matches the C# semantics exactly (including
best-effort property reads) and avoids version-specific generated signatures;
enumeration still needs IEnumVARIANT either way.

## Ownership model to port faithfully
- Managed rules: Grouping `OpenWire.Managed.v1`, Description
  `OpenWire.ManagedRule/v1;Tag=<tag>` where app tag = first 16 bytes of
  SHA256(lower(appId)) hex-uppercase; special tags LOCKDOWN/BLOCKLIST/QUOTA.
- Legacy rules: Grouping `OpenWire`, Description `OWID=<appId>` (or `OWID=lockdown`).
- Generational swap: add new rules first, roll back by name+description on
  failure, then remove previous generation (except just-added names).
- Postconditions: removals verified by re-counting; failure -> error.
