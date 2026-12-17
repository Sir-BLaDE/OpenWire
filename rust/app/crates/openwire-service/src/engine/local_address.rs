use std::net::{IpAddr, Ipv4Addr};
use std::str::FromStr;

/// Best-effort test of whether an address is private/loopback/link-local.
/// Port of `ConnectionEnumerator.IsLocalAddress`. Unparseable input counts as
/// local (matching the C# `!TryParse || IsLocal(ip)` shape).
pub fn is_local_address(address: &str) -> bool {
    match IpAddr::from_str(address) {
        Ok(ip) => is_local_ip(ip),
        Err(_) => true,
    }
}

pub fn is_local_ip(ip: IpAddr) -> bool {
    if ip.is_loopback() {
        return true;
    }
    match ip {
        IpAddr::V4(v4) => is_local_ipv4(v4),
        IpAddr::V6(v6) => {
            if v6.is_unspecified() {
                return true; // IPv6Any
            }
            let segments = v6.segments();
            let first = segments[0];
            if (first & 0xffc0) == 0xfe80 {
                return true; // fe80::/10 link-local
            }
            if (first & 0xffc0) == 0xfec0 {
                return true; // fec0::/10 site-local (deprecated)
            }
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_local_ipv4(v4);
            }
            (v6.octets()[0] & 0xFE) == 0xFC // fc00::/7 unique local
        }
    }
}

fn is_local_ipv4(v4: Ipv4Addr) -> bool {
    let b = v4.octets();
    b[0] == 10
        || (b[0] == 172 && (16..=31).contains(&b[1]))
        || (b[0] == 192 && b[1] == 168)
        || (b[0] == 169 && b[1] == 254)
        || b[0] == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_and_public() {
        for local in [
            "10.0.0.5",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.1",
            "169.254.1.1",
            "127.0.0.1",
            "0.0.0.0",
            "::1",
            "::",
            "fe80::1",
            "febf::1",
            "fec0::1",
            "fd00::1",
            "fc00::1",
            "::ffff:192.168.0.1",
            "not-an-ip",
            "",
        ] {
            assert!(is_local_address(local), "{local} should be local");
        }
        for public in ["8.8.8.8", "172.32.0.1", "172.15.0.1", "192.167.1.1", "169.253.1.1", "93.184.216.34", "::ffff:8.8.8.8", "2606:4700:4700::1111"] {
            assert!(!is_local_address(public), "{public} should be public");
        }
    }
}
