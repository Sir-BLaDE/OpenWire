/// Maps a remote port to a human-readable protocol / traffic-type name
/// (GlassWire-style), used for the Usage "traffic types" breakdown.
/// Port of `TrafficClassifier.cs`.
pub fn classify(port: i64) -> &'static str {
    match port {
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
        137 | 138 | 139 => "NetBIOS",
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
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_ports() {
        assert_eq!(classify(443), "Hypertext Transfer Protocol over TLS/SSL (HTTPS)");
        assert_eq!(classify(8443), "Hypertext Transfer Protocol over TLS/SSL (HTTPS)");
        assert_eq!(classify(80), "Hypertext Transfer Protocol (HTTP)");
        assert_eq!(classify(53), "Domain Name System (DNS)");
        assert_eq!(classify(3389), "Remote Desktop Protocol (RDP)");
        assert_eq!(classify(5432), "PostgreSQL");
        assert_eq!(classify(8883), "MQTT");
    }

    #[test]
    fn unknown_ports_are_other() {
        assert_eq!(classify(0), "Other");
        assert_eq!(classify(1), "Other");
        assert_eq!(classify(9999), "Other");
        assert_eq!(classify(-1), "Other");
    }
}
