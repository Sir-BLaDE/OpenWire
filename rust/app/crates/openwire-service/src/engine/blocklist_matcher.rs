use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::str::FromStr;

pub const MAX_ENTRIES_PER_LIST: usize = 500_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    Domain,
    Ip,
}

impl EntryKind {
    /// Stored kind codes in the C# HistoryStore (`KindDomain=0`, `KindIp=1`).
    pub fn code(self) -> i64 {
        match self {
            Self::Domain => 0,
            Self::Ip => 1,
        }
    }
    pub fn from_code(code: i64) -> Self {
        if code == 1 {
            Self::Ip
        } else {
            Self::Domain
        }
    }
}

const SKIP_HOSTS: &[&str] = &[
    "localhost",
    "localhost.localdomain",
    "local",
    "broadcasthost",
    "ip6-localhost",
    "ip6-loopback",
    "ip6-localnet",
    "ip6-mcastprefix",
    "ip6-allnodes",
    "ip6-allrouters",
    "ip6-allhosts",
];

fn is_null_redirect(ip: &str) -> bool {
    matches!(ip, "0.0.0.0" | "127.0.0.1" | "::" | "::1")
}

/// Parses hosts-file, plain-domain-list and plain-IP-list text into block
/// entries. Port of `BlocklistService.ParseEntries`.
pub fn parse_entries(text: &str) -> Vec<(EntryKind, String)> {
    let mut entries: Vec<(EntryKind, String)> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    for raw_line in text.lines() {
        if entries.len() >= MAX_ENTRIES_PER_LIST {
            break;
        }
        let without_comment = match raw_line.find('#') {
            Some(hash) => &raw_line[..hash],
            None => raw_line,
        };
        let span = without_comment.trim();
        if span.is_empty() || span.starts_with('!') {
            continue;
        }
        let tokens: Vec<&str> = span.split_whitespace().collect();
        let candidates: &[&str] = if tokens.len() >= 2 && IpAddr::from_str(tokens[0]).is_ok() {
            // hosts-file format: only null/loopback redirect forms are block entries.
            if !is_null_redirect(tokens[0]) {
                continue;
            }
            &tokens[1..]
        } else if tokens.len() == 1 {
            &tokens[..]
        } else {
            continue;
        };

        for candidate in candidates {
            if entries.len() >= MAX_ENTRIES_PER_LIST {
                break;
            }
            if let Ok(ip) = IpAddr::from_str(candidate) {
                let value = ip.to_string();
                if is_null_redirect(&value) {
                    continue;
                }
                if seen.insert(format!("i{value}")) {
                    entries.push((EntryKind::Ip, value));
                }
                continue;
            }
            let domain = candidate.trim_matches('.').to_lowercase();
            if domain.is_empty() || domain.chars().count() > 253 {
                continue;
            }
            if !domain.contains('.') {
                continue;
            }
            if SKIP_HOSTS.contains(&domain.as_str()) {
                continue;
            }
            if !domain
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
            {
                continue;
            }
            if seen.insert(format!("d{domain}")) {
                entries.push((EntryKind::Domain, domain));
            }
        }
    }
    entries
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlocklistMatch {
    pub list_id: String,
    pub list_name: String,
    pub matched: String,
}

/// In-memory first-wins index over enabled lists. Port of the private
/// `MatchIndex` + `RebuildIndex`/`Match` logic.
#[derive(Debug, Clone, Default)]
pub struct MatchIndex {
    domains: HashMap<String, String>,
    ips: HashMap<String, String>,
    list_names: HashMap<String, String>,
}

impl MatchIndex {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_empty(&self) -> bool {
        self.ips.is_empty() && self.domains.is_empty()
    }

    pub fn add_list(&mut self, list_id: &str, list_name: &str, entries: &[(EntryKind, String)]) {
        self.list_names
            .insert(list_id.to_string(), list_name.to_string());
        for (kind, value) in entries {
            match kind {
                EntryKind::Domain => {
                    self.domains.entry(value.clone()).or_insert_with(|| list_id.to_string());
                }
                EntryKind::Ip => {
                    self.ips.entry(value.clone()).or_insert_with(|| list_id.to_string());
                }
            }
        }
    }

    fn list_name(&self, list_id: &str) -> String {
        self.list_names
            .get(list_id)
            .cloned()
            .unwrap_or_else(|| list_id.to_string())
    }

    /// IP entries match exactly; the host name and all its parent domains match
    /// domain entries. Returns the citing list, or None.
    pub fn match_host(&self, remote_address: &str, remote_host: &str) -> Option<BlocklistMatch> {
        if self.is_empty() {
            return None;
        }
        if !remote_address.is_empty() {
            if let Some(ip_list) = self.ips.get(remote_address) {
                return Some(BlocklistMatch {
                    list_id: ip_list.clone(),
                    list_name: self.list_name(ip_list),
                    matched: remote_address.to_string(),
                });
            }
        }
        if !remote_host.is_empty() {
            let mut host = remote_host.trim_end_matches('.').to_lowercase();
            while !host.is_empty() {
                if let Some(domain_list) = self.domains.get(&host) {
                    return Some(BlocklistMatch {
                        list_id: domain_list.clone(),
                        list_name: self.list_name(domain_list),
                        matched: host.clone(),
                    });
                }
                match host.find('.') {
                    Some(dot) => host = host[dot + 1..].to_string(),
                    None => break,
                }
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_hosts_and_plain_lists() {
        let text = "\
# comment\n\
0.0.0.0 ads.example.com tracker.example.net\n\
127.0.0.1\tlocalhost\n\
192.168.1.1 router.example.com\n\
plain.example.org\n\
10.0.0.5\n\
! another comment\n\
0.0.0.0 0.0.0.0\n\
ADS.EXAMPLE.COM\n\
nodot\n\
.bad..dots.example.com.\n";
        let entries = parse_entries(text);
        assert_eq!(
            entries,
            vec![
                (EntryKind::Domain, "ads.example.com".to_string()),
                (EntryKind::Domain, "tracker.example.net".to_string()),
                (EntryKind::Domain, "plain.example.org".to_string()),
                (EntryKind::Ip, "10.0.0.5".to_string()),
                (EntryKind::Domain, "bad..dots.example.com".to_string()),
            ]
        );
    }

    #[test]
    fn match_ip_and_parent_domains() {
        let mut index = MatchIndex::new();
        index.add_list(
            "list1",
            "URLhaus",
            &[
                (EntryKind::Domain, "evil.example.com".to_string()),
                (EntryKind::Ip, "203.0.113.7".to_string()),
            ],
        );
        index.add_list(
            "list2",
            "Other",
            &[(EntryKind::Domain, "evil.example.com".to_string())],
        );

        let m = index.match_host("203.0.113.7", "").unwrap();
        assert_eq!(m.list_id, "list1");
        assert_eq!(m.list_name, "URLhaus");
        assert_eq!(m.matched, "203.0.113.7");

        let m = index.match_host("198.51.100.9", "sub.evil.example.com.").unwrap();
        assert_eq!(m.list_id, "list1");
        assert_eq!(m.matched, "evil.example.com");

        assert!(index.match_host("198.51.100.9", "good.example.com").is_none());
        assert!(index.match_host("", "").is_none());
        assert!(MatchIndex::new().match_host("203.0.113.7", "evil.example.com").is_none());
    }
}
