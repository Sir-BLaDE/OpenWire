use std::net::Ipv4Addr;

use crate::native::{adapters, arp, wlan};

use super::interface_traffic_monitor::{IF_OPER_STATUS_UP, IF_TYPE_LOOPBACK, IF_TYPE_TUNNEL};

const IF_TYPE_WIRELESS_80211: i64 = 71;

/// Identity of the network the machine is currently attached to.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NetworkInfo {
    /// Friendly label — the Wi-Fi SSID, else the adapter name.
    pub name: String,
    /// Stable key for auto-activating a profile (`wifi:SSID` on wireless,
    /// `eth:GATEWAY-MAC` on wired). Empty if offline.
    pub fingerprint: String,
}

impl NetworkInfo {
    pub fn none() -> Self {
        Self::default()
    }
}

/// Best-effort detection of the active network. Port of `NetworkIdentity.cs`.
pub fn current() -> NetworkInfo {
    let all = adapters::get_adapters();
    let Some(nic) = primary_interface(&all) else {
        return NetworkInfo::none();
    };

    if nic.if_type == IF_TYPE_WIRELESS_80211 {
        if let Some(ssid) = wlan::try_get_ssid() {
            if !ssid.is_empty() {
                return NetworkInfo {
                    name: ssid.clone(),
                    fingerprint: format!("wifi:{ssid}"),
                };
            }
        }
    }

    let mac = gateway_mac(nic);
    let label = if nic.friendly_name.is_empty() {
        "Wired network".to_string()
    } else {
        nic.friendly_name.clone()
    };
    let fp = match &mac {
        Some(mac) => format!("eth:{mac}"),
        None => format!("nic:{}", nic.adapter_name),
    };
    NetworkInfo {
        name: label,
        fingerprint: fp,
    }
}

/// The up, non-loopback adapter that owns a real IPv4 default gateway.
fn primary_interface(adapters: &[adapters::AdapterInfo]) -> Option<&adapters::AdapterInfo> {
    adapters.iter().find(|nic| {
        if nic.oper_status != IF_OPER_STATUS_UP {
            return false;
        }
        if nic.if_type == IF_TYPE_LOOPBACK || nic.if_type == IF_TYPE_TUNNEL {
            return false;
        }
        nic.gateways_ipv4.iter().any(|g| *g != Ipv4Addr::UNSPECIFIED)
    })
}

fn gateway_mac(nic: &adapters::AdapterInfo) -> Option<String> {
    let gateway = nic.gateways_ipv4.first().copied()?;
    let mac = arp::send_arp(&gateway)?;
    Some(
        mac.iter()
            .map(|b| format!("{b:02X}"))
            .collect::<Vec<_>>()
            .join("-"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn current_identity_shape() {
        let info = current();
        // This machine is online via a gateway adapter.
        assert!(!info.name.is_empty(), "{info:?}");
        assert!(
            info.fingerprint.starts_with("wifi:")
                || info.fingerprint.starts_with("eth:")
                || info.fingerprint.starts_with("nic:"),
            "{info:?}"
        );
    }
}
