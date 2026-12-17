//! Rule identity model of `FirewallManager.cs`: owner markers, tags, names
//! and ownership predicates over a snapshot of a firewall rule.

pub const GROUP: &str = "OpenWire.Managed.v1";
pub const LEGACY_GROUP: &str = "OpenWire";
pub const OWNER_PREFIX: &str = "OpenWire.ManagedRule/v1;Tag=";
pub const LOCKDOWN_TAG: &str = "LOCKDOWN";
pub const BLOCKLIST_TAG: &str = "BLOCKLIST";
pub const QUOTA_TAG: &str = "QUOTA";
pub const ACTION_BLOCK: i64 = 0;
pub const DIR_IN: i64 = 1;
pub const DIR_OUT: i64 = 2;
pub const PROFILE_ALL: i64 = 0x7FFF_FFFF;
pub const PROTOCOL_ANY: i64 = 256;

/// Snapshot of the rule properties the manager reads. Property-read failures
/// in C# become defaults (null name, "" strings, false/0); `name` stays
/// Option because RemoveWhere/CountWhere skip rules whose name read failed.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct RuleInfo {
    pub name: Option<String>,
    pub description: String,
    pub grouping: Option<String>,
    pub application_name: String,
    pub direction: i64,
    pub enabled: bool,
    pub action: i64,
    pub profiles: i64,
}

impl RuleInfo {
    pub fn name_str(&self) -> &str {
        self.name.as_deref().unwrap_or("")
    }
}

/// A rule to create. Backend fills the common fields (Protocol ANY, Action
/// BLOCK, Enabled, Profiles ALL, InterfaceTypes "All") like C# Add* helpers.
#[derive(Debug, Clone, PartialEq)]
pub struct RuleSpec {
    pub name: String,
    pub description: String,
    pub grouping: String,
    pub application_name: Option<String>,
    pub remote_addresses: Option<String>,
    pub direction: i64,
}

/// 128-bit application tag: first 16 bytes of SHA256(lower(appId)), hex upper.
pub fn tag(app_id: &str) -> String {
    let hash = crate::storage::settings_secret_protector::sha256_bcrypt(
        app_id.to_lowercase().as_bytes(),
    )
    .unwrap_or_default();
    hash.iter()
        .take(16)
        .map(|b| format!("{b:02X}"))
        .collect()
}

pub fn owned_description(tag: &str) -> String {
    format!("{OWNER_PREFIX}{tag}")
}

pub fn sanitize_display_name(value: &str) -> String {
    let cleaned: String = value
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let joined = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    let joined = if joined.is_empty() {
        "Application".to_string()
    } else {
        joined
    };
    joined.chars().take(96).collect()
}

pub fn rule_name(display_name: &str, tag: &str, dir: i64, generation: &str) -> String {
    format!(
        "OpenWire: {} [{}] #{tag}.{generation}",
        sanitize_display_name(display_name),
        if dir == DIR_IN { "In" } else { "Out" }
    )
}

pub fn is_effective_block_rule(rule: &RuleInfo) -> bool {
    rule.enabled
        && rule.action == ACTION_BLOCK
        && rule.profiles != 0
        && matches!(rule.direction, DIR_IN | DIR_OUT)
}

/// Mirrors `TryGetOwnedAppId`: returns (appId, path) for owned app rules.
pub fn owned_app_id(rule: &RuleInfo) -> Option<(String, String)> {
    let path = rule.application_name.clone();
    let grouping = rule.grouping.as_deref();
    let desc = rule.description.as_str();
    let name = rule.name_str();

    if grouping == Some(GROUP)
        && desc.starts_with(OWNER_PREFIX)
        && desc != owned_description(LOCKDOWN_TAG)
        && desc != owned_description(QUOTA_TAG)
        && !path.trim().is_empty()
    {
        let app_id = path.to_lowercase();
        if desc == owned_description(&tag(&app_id)) {
            return Some((app_id, path));
        }
        return None;
    }

    if grouping == Some(LEGACY_GROUP)
        && name.starts_with("OpenWire:")
        && desc.starts_with("OWID=")
        && !desc.eq_ignore_ascii_case("OWID=lockdown")
    {
        let app_id = &desc["OWID=".len()..];
        if !app_id.is_empty() {
            return Some((app_id.to_string(), path));
        }
    }
    None
}

pub fn is_owned_app_rule(rule: &RuleInfo) -> bool {
    owned_app_id(rule).is_some()
}

pub fn is_managed_app_rule(rule: &RuleInfo) -> bool {
    let grouping = rule.grouping.as_deref();
    let desc = rule.description.as_str();
    let name = rule.name_str();
    if grouping == Some(GROUP)
        && name.starts_with("OpenWire:")
        && desc.starts_with(OWNER_PREFIX)
        && desc != owned_description(LOCKDOWN_TAG)
        && desc != owned_description(BLOCKLIST_TAG)
        && desc != owned_description(QUOTA_TAG)
    {
        return true;
    }
    is_owned_app_rule(rule)
}

pub fn is_owned_lockdown_rule(rule: &RuleInfo) -> bool {
    let grouping = rule.grouping.as_deref();
    let desc = rule.description.as_str();
    let name = rule.name_str();
    (grouping == Some(GROUP)
        && desc == owned_description(LOCKDOWN_TAG)
        && name.starts_with("OpenWire: Lockdown "))
        || (grouping == Some(LEGACY_GROUP)
            && desc.eq_ignore_ascii_case("OWID=lockdown")
            && matches!(name, "OpenWire: Lockdown [Out] #ALL" | "OpenWire: Lockdown [In] #ALL"))
}

pub fn is_owned_blocklist_rule(rule: &RuleInfo) -> bool {
    rule.grouping.as_deref() == Some(GROUP)
        && rule.description == owned_description(BLOCKLIST_TAG)
        && rule.name_str().starts_with("OpenWire: Blocklist ")
}

pub fn is_owned_quota_rule(rule: &RuleInfo) -> bool {
    rule.grouping.as_deref() == Some(GROUP)
        && rule.description == owned_description(QUOTA_TAG)
        && rule.name_str().starts_with("OpenWire: Quota ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(
        name: &str,
        description: &str,
        grouping: Option<&str>,
        app: &str,
        dir: i64,
    ) -> RuleInfo {
        RuleInfo {
            name: Some(name.to_string()),
            description: description.to_string(),
            grouping: grouping.map(|s| s.to_string()),
            application_name: app.to_string(),
            direction: dir,
            enabled: true,
            action: ACTION_BLOCK,
            profiles: PROFILE_ALL,
        }
    }

    #[test]
    fn tag_and_names() {
        let t = tag("C:\\Apps\\Chrome.EXE");
        assert_eq!(t.len(), 32);
        assert_eq!(t, tag("c:\\apps\\chrome.exe"));
        assert!(t.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_lowercase()));
        assert_eq!(owned_description("X"), "OpenWire.ManagedRule/v1;Tag=X");
        assert_eq!(sanitize_display_name("  a\t b\n\nc  "), "a b c");
        assert_eq!(sanitize_display_name(""), "Application");
        assert_eq!(sanitize_display_name(&"x".repeat(200)).chars().count(), 96);
        assert_eq!(
            rule_name("Chrome", "AB12", DIR_OUT, "DEADBEEF"),
            "OpenWire: Chrome [Out] #AB12.DEADBEEF"
        );
    }

    #[test]
    fn ownership_predicates() {
        let app_id = "c:\\apps\\chrome.exe";
        let owned = rule(
            "OpenWire: Chrome [Out] #x.AABBCCDD",
            &owned_description(&tag(app_id)),
            Some(GROUP),
            "C:\\Apps\\chrome.exe",
            DIR_OUT,
        );
        assert_eq!(
            owned_app_id(&owned),
            Some((app_id.to_string(), "C:\\Apps\\chrome.exe".to_string()))
        );
        assert!(is_managed_app_rule(&owned));
        assert!(is_effective_block_rule(&owned));

        let mut wrong_tag = owned.clone();
        wrong_tag.description = owned_description("00");
        assert!(owned_app_id(&wrong_tag).is_none());

        let lockdown = rule(
            "OpenWire: Lockdown [Out] #AABBCCDD",
            &owned_description(LOCKDOWN_TAG),
            Some(GROUP),
            "",
            DIR_OUT,
        );
        assert!(is_owned_lockdown_rule(&lockdown));
        assert!(owned_app_id(&lockdown).is_none());
        assert!(!is_managed_app_rule(&lockdown));

        let legacy = rule("OpenWire: X [In] #1", "OWID=c:\\apps\\x.exe", Some(LEGACY_GROUP), "", DIR_IN);
        assert_eq!(owned_app_id(&legacy).map(|(id, _)| id), Some("c:\\apps\\x.exe".to_string()));

        let legacy_lockdown = rule("OpenWire: Lockdown [In] #ALL", "owid=LOCKDOWN", Some(LEGACY_GROUP), "", DIR_IN);
        assert!(is_owned_lockdown_rule(&legacy_lockdown));
        assert!(owned_app_id(&legacy_lockdown).is_none());

        let blocklist = rule(
            "OpenWire: Blocklist [In] #AABBCCDD",
            &owned_description(BLOCKLIST_TAG),
            Some(GROUP),
            "",
            DIR_IN,
        );
        assert!(is_owned_blocklist_rule(&blocklist));
        assert!(!is_managed_app_rule(&blocklist));

        let quota = rule(
            "OpenWire: Quota ABCD [In] #AABBCCDD",
            &owned_description(QUOTA_TAG),
            Some(GROUP),
            "C:\\a.exe",
            DIR_IN,
        );
        assert!(is_owned_quota_rule(&quota));
        assert!(owned_app_id(&quota).is_none());

        let mut disabled = owned.clone();
        disabled.enabled = false;
        assert!(!is_effective_block_rule(&disabled));
    }
}
