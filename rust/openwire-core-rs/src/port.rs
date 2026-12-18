//! The Rust port of `src/OpenWire.Service/Engine/`.
//!
//! Replace each `unimplemented!` with the port of the source function. Return `Err` where
//! the source throws or raises: the caller gets an error there too. After changing a
//! signature, run `rust-anything refresh` to regenerate the bindings. `rust-anything diff` checks
//! behavior against what the source recorded.

#![forbid(unsafe_code)]

use serde_json::json;

use crate::native;

/// Port of `Current` (`src/OpenWire.Service/Engine/NetworkIdentity.cs:26`).
///
/// C# semantics (NetworkIdentity.cs:26-49):
/// - `PrimaryInterface()` → first adapter with `OperStatus == Up`, type not
///   Loopback/Tunnel, and a non-Any IPv4 gateway address; null → `NetworkInfo.None`.
/// - Wireless (IEEE80211) → SSID via wlanapi; non-empty → `{Name: ssid, Fingerprint: "wifi:"+ssid}`.
/// - Otherwise `GatewayMac(nic)`: label = FriendlyName or "Wired network";
///   fingerprint = `eth:MAC` when SendARP resolves, else `nic:<id>`.
/// - Any failure → `{"Name": "", "Fingerprint": ""}`.
pub fn current() -> Result<serde_json::Value, String> {
    // C#: `PrimaryInterface()` returns null on any failure → `NetworkInfo.None`.
    let adapters = match native::get_adapters_addresses() {
        Ok(a) => a,
        Err(_) => return Ok(network_info_none()),
    };
    let adapter = adapters.iter().find(|a| {
        a.operational_status_up
            && a.if_type != native::IF_TYPE_SOFTWARE_LOOPBACK
            && a.if_type != native::IF_TYPE_TUNNEL
            && a.first_gateway_v4.is_some_and(|gw| gw != [0, 0, 0, 0])
    });
    let Some(adapter) = adapter else {
        return Ok(network_info_none());
    };

    if adapter.if_type == native::IF_TYPE_IEEE80211 {
        // C#: empty/failed SSID falls through to the wired path.
        if let Some(ssid) = native::try_get_ssid()
            && !ssid.is_empty()
        {
            return Ok(json!({ "Name": ssid, "Fingerprint": format!("wifi:{ssid}") }));
        }
    }
    wired_fingerprint(adapter)
}

/// `NetworkInfo.None` = `{"Name": "", "Fingerprint": ""}` (NetworkIdentity.cs:24).
fn network_info_none() -> serde_json::Value {
    json!({ "Name": "", "Fingerprint": "" })
}

/// The non-wireless identity path: label from the friendly name, fingerprint from
/// the gateway MAC (SendARP) or the adapter index as a last resort.
fn wired_fingerprint(adapter: &native::AdapterInfo) -> Result<serde_json::Value, String> {
    let label = if adapter.name.is_empty() {
        "Wired network".to_string()
    } else {
        adapter.name.clone()
    };
    let fingerprint = match adapter.first_gateway_v4 {
        Some(gw) => match native::gateway_mac(gw) {
            Some(mac) => format!("eth:{mac}"),
            None => format!("nic:{}", adapter.id),
        },
        None => format!("nic:{}", adapter.id),
    };
    Ok(json!({ "Name": label, "Fingerprint": fingerprint }))
}

/// Port of `Classify` (`src/OpenWire.Service/Engine/TrafficClassifier.cs:7`).
pub fn classify(port: i64) -> Result<String, String> {
    let name = match port {
        443 | 8443 => "Hypertext Transfer Protocol over TLS/SSL (HTTPS)",
        80 | 8080 | 8000 => "Hypertext Transfer Protocol (HTTP)",
        53 => "Domain Name System (DNS)",
        5353 => "Multicast DNS (mDNS)",
        5355 => "Link-Local Multicast Name Resolution (LLMNR)",
        22 => "Secure Shell (SSH)",
        23 => "Telnet",
        21 | 20 => "File Transfer Protocol (FTP)",
        25 | 465 | 587 => "Simple Mail Transfer Protocol (SMTP)",
        110 | 995 => "Post Office Protocol (POP3)",
        143 | 993 => "Internet Message Access Protocol (IMAP)",
        3389 => "Remote Desktop Protocol (RDP)",
        3390 => "Intel Remote Desktop Management",
        123 => "Network Time Protocol (NTP)",
        137..=139 => "NetBIOS",
        445 => "Server Message Block (SMB)",
        67 | 68 => "Dynamic Host Configuration Protocol (DHCP)",
        1900 => "Simple Service Discovery Protocol (SSDP)",
        5060 | 5061 => "Session Initiation Protocol (SIP)",
        1935 => "Real-Time Messaging Protocol (RTMP)",
        3478 | 3479 => "STUN / TURN",
        161 | 162 => "Simple Network Management Protocol (SNMP)",
        389 | 636 => "Lightweight Directory Access Protocol (LDAP)",
        1433 => "Microsoft SQL Server",
        3306 => "MySQL",
        5432 => "PostgreSQL",
        6379 => "Redis",
        27017 => "MongoDB",
        1883 | 8883 => "MQTT",
        _ => "Other",
    };
    Ok(name.to_string())
}
