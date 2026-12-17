//! The Rust port of `src/OpenWire.Service/Engine/NetworkIdentity.cs`.
//!
//! Replace each `unimplemented!` with the port of the source function. Return `Err` where
//! the source throws or raises: the caller gets an error there too. After changing a
//! signature, run `rust-anything refresh` to regenerate the bindings. `rust-anything diff` checks
//! behavior against what the source recorded.

#![forbid(unsafe_code)]

use serde_json::json;

/// Port of `Current` (`src/OpenWire.Service/Engine/NetworkIdentity.cs:26`).
///
/// Best-effort: Wi-Fi SSID first, then the primary gateway adapter (name +
/// gateway MAC via SendARP). Degrades to `NetworkInfo.None` (empty strings)
/// when offline or when every guard fails, like the C# source.
pub fn current() -> Result<serde_json::Value, String> {
    let info = crate::native::connected_adapters()
        .into_iter()
        .find(|a| a.oper_status == 1)
        .map(|a| {
            let name = a.name.clone();
            let fingerprint = a
                .gateway_ip
                .and_then(crate::native::send_arp)
                .map(|mac| format!("eth:{mac}"))
                .unwrap_or_else(|| format!("eth:{name}"));
            json!({ "Name": name, "Fingerprint": fingerprint })
        });

    Ok(info.unwrap_or_else(|| json!({ "Name": "", "Fingerprint": "" })))
}
