use std::collections::HashSet;

use openwire_core::ipc::IpcMessage;
use openwire_core::models::{AppSettings, FirewallProfile};

const MAX_SHORT_TEXT: usize = 64;
const MAX_PATH: usize = 32_767;
const MAX_PROFILES: usize = 32;
const MAX_BLOCKED_APPS_PER_PROFILE: usize = 5_000;
const MAX_BLOCKLISTS: usize = 32;
const MAX_QUOTAS: usize = 500;

/// Rejects malformed or resource-amplifying requests before they reach engine
/// state. Port of `IpcRequestValidator.cs`.
///
/// Note: with closed Rust enums, the C# `Enum.IsDefined` checks cannot fail
/// (unknown enum names are already rejected by the JSON layer), and non-null
/// Rust fields make the null checks vacuous; both are kept as comments
/// rather than dead branches.
pub fn try_validate(message: &IpcMessage) -> Result<(), String> {
    match message {
        IpcMessage::HelloRequest(m) => text(&m.client_version, MAX_SHORT_TEXT, true, "clientVersion"),

        IpcMessage::GetStatusRequest(_)
        | IpcMessage::GetConnectionsRequest(_)
        | IpcMessage::GetFirewallRequest(_)
        | IpcMessage::GetSettingsRequest(_)
        | IpcMessage::GetGeoIpStatusRequest(_)
        | IpcMessage::UpdateGeoIpRequest(_)
        | IpcMessage::GetStorageInfoRequest(_)
        | IpcMessage::GetBlocklistStatusRequest(_)
        | IpcMessage::SubscribeLiveRequest(_)
        | IpcMessage::GetDevicesRequest(_)
        | IpcMessage::SetUiActiveRequest(_) => Ok(()),

        IpcMessage::RefreshBlocklistsRequest(m) => match &m.list_id {
            None => Ok(()),
            Some(id) => text(id, MAX_SHORT_TEXT, false, "listId"),
        },

        IpcMessage::GetHardwareRequest(m) => {
            if m.after_history_sequence < 0 {
                return Err("Hardware history sequence cannot be negative.".to_string());
            }
            match &m.history_stream_id {
                None => Ok(()),
                Some(id) => text(id, MAX_SHORT_TEXT, true, "historyStreamId"),
            }
        }

        IpcMessage::GetGraphRequest(m) => match &m.app_id {
            None => Ok(()),
            Some(id) => text(id, MAX_PATH, true, "appId"),
        },

        IpcMessage::GetUsageRequest(_) => Ok(()),

        IpcMessage::GetInsightsRequest(m) => {
            if m.from_unix == 0 && m.to_unix == 0 {
                return Ok(());
            }
            if m.from_unix < 0 || m.to_unix <= m.from_unix {
                return Err("Custom insight bounds must be a positive, increasing interval.".to_string());
            }
            if m.to_unix - m.from_unix > 3650 * 86_400 {
                return Err("Custom insight range is too large.".to_string());
            }
            Ok(())
        }

        IpcMessage::SetFirewallModeRequest(_) => Ok(()),

        IpcMessage::SetLockdownRequest(m) => {
            if (0..=86_400).contains(&m.duration_seconds) {
                Ok(())
            } else {
                Err("Lock-down duration must be between 0 and 86400 seconds.".to_string())
            }
        }

        IpcMessage::SetAppBlockedRequest(m) => {
            text(&m.app_id, MAX_PATH, false, "appId")?;
            text(&m.executable_path, MAX_PATH, true, "executablePath")?;
            if (m.block_incoming || m.block_outgoing) && m.executable_path.trim().is_empty() {
                return Err("A full executable path is required when creating a block rule.".to_string());
            }
            if !m.executable_path.is_empty() && !is_path_fully_qualified(&m.executable_path) {
                return Err("Executable path must be fully qualified.".to_string());
            }
            Ok(())
        }

        IpcMessage::SaveFirewallProfileRequest(m) => validate_profile(&m.profile),

        IpcMessage::DeleteFirewallProfileRequest(m) => text(&m.name, MAX_SHORT_TEXT, false, "name"),
        IpcMessage::ActivateFirewallProfileRequest(m) => text(&m.name, MAX_SHORT_TEXT, false, "name"),

        IpcMessage::ResolveAppDecisionRequest(m) => text(&m.app_id, MAX_PATH, false, "appId"),

        IpcMessage::GetAlertsRequest(m) => {
            if (1..=1000).contains(&m.limit) {
                Ok(())
            } else {
                Err("Alert limit must be between 1 and 1000.".to_string())
            }
        }

        IpcMessage::AckAlertRequest(m) => {
            if m.all || m.alert_id > 0 {
                Ok(())
            } else {
                Err("A positive alert id is required.".to_string())
            }
        }

        IpcMessage::RenameDeviceRequest(m) => {
            text(&m.device_id, 256, false, "deviceId")?;
            text(&m.name, MAX_SHORT_TEXT, false, "name")
        }

        IpcMessage::ForgetDeviceRequest(m) => text(&m.device_id, 256, false, "deviceId"),

        IpcMessage::SetStorageLocationRequest(m) => text(&m.new_directory, 1024, false, "newDirectory"),

        IpcMessage::ClearDataRequest(_) => Ok(()),

        IpcMessage::SetSettingsRequest(m) => validate_settings(&m.settings),

        _ => Err("This message type is not accepted from IPC clients.".to_string()),
    }
}

fn validate_settings(settings: &AppSettings) -> Result<(), String> {
    text(&settings.theme, 32, false, "theme")?;
    text(&settings.active_profile, MAX_SHORT_TEXT, false, "activeProfile")?;
    if !(0..=3650).contains(&settings.history_retention_days) {
        return Err("History retention must be between 0 and 3650 days.".to_string());
    }
    text(&settings.virus_total_api_key, 1024, true, "virusTotalApiKey")?;
    if settings.geo_ip_last_update_unix < 0 {
        return Err("GeoIP update timestamp cannot be negative.".to_string());
    }

    let plan = &settings.data_plan;
    if plan.limit_bytes < 0 || plan.used_bytes < 0 {
        return Err("Data plan byte values cannot be negative.".to_string());
    }
    if !(1..=28).contains(&plan.billing_cycle_start_day) {
        return Err("Billing cycle day must be between 1 and 28.".to_string());
    }
    if !plan.warn_at_fraction.is_finite() || !(0.1..=1.0).contains(&plan.warn_at_fraction) {
        return Err("Data plan warning fraction must be between 0.1 and 1.0.".to_string());
    }

    if settings.firewall_profiles.is_empty() || settings.firewall_profiles.len() > MAX_PROFILES {
        return Err(format!(
            "Firewall profiles must contain between 1 and {MAX_PROFILES} entries."
        ));
    }
    let mut names: HashSet<String> = HashSet::new();
    for profile in &settings.firewall_profiles {
        validate_profile(profile)?;
        if !names.insert(profile.name.to_lowercase()) {
            return Err("Firewall profile names must be unique.".to_string());
        }
    }
    if !names.contains("default") {
        return Err("The Default firewall profile is required.".to_string());
    }
    if !names.contains(&settings.active_profile.to_lowercase()) {
        return Err("The active firewall profile does not exist.".to_string());
    }

    if settings.blocklists.len() > MAX_BLOCKLISTS {
        return Err(format!("At most {MAX_BLOCKLISTS} blocklist subscriptions are allowed."));
    }
    let mut list_ids: HashSet<String> = HashSet::new();
    for list in &settings.blocklists {
        text(&list.id, MAX_SHORT_TEXT, false, "blocklist.id")?;
        text(&list.name, MAX_SHORT_TEXT, false, "blocklist.name")?;
        text(&list.url, 2048, false, "blocklist.url")?;
        // Require HTTPS: the list body is fed into firewall block rules when
        // enforcement is on, so plaintext transport would let an on-path
        // attacker inject destinations to cut.
        if !is_absolute_https(&list.url) {
            return Err("Blocklist URLs must be absolute https addresses.".to_string());
        }
        if !list_ids.insert(list.id.to_lowercase()) {
            return Err("Blocklist ids must be unique.".to_string());
        }
    }

    if settings.app_quotas.len() > MAX_QUOTAS {
        return Err(format!("At most {MAX_QUOTAS} app quotas are allowed."));
    }
    for quota in &settings.app_quotas {
        text(&quota.app_id, MAX_PATH, false, "quota.appId")?;
        text(&quota.executable_path, MAX_PATH, true, "quota.executablePath")?;
        text(&quota.app_name, MAX_SHORT_TEXT, true, "quota.appName")?;
        if quota.limit_bytes <= 0 {
            return Err("Quota limit must be positive.".to_string());
        }
        if quota.auto_block
            && !quota.executable_path.is_empty()
            && !is_path_fully_qualified(&quota.executable_path)
        {
            return Err("Quota executable path must be fully qualified when auto-block is on.".to_string());
        }
    }
    Ok(())
}

fn validate_profile(profile: &FirewallProfile) -> Result<(), String> {
    text(&profile.name, MAX_SHORT_TEXT, false, "profile.name")?;
    text(&profile.auto_activate_on_network, 512, true, "profile.autoActivateOnNetwork")?;
    text(&profile.network_label, 256, true, "profile.networkLabel")?;
    let mut distinct: HashSet<String> = HashSet::new();
    for id in &profile.blocked_app_ids {
        distinct.insert(id.to_lowercase());
    }
    for rule in &profile.blocked_apps {
        distinct.insert(rule.app_id.to_lowercase());
    }
    if distinct.len() > MAX_BLOCKED_APPS_PER_PROFILE {
        return Err(format!(
            "A profile may contain at most {MAX_BLOCKED_APPS_PER_PROFILE} blocked apps."
        ));
    }
    for app_id in &profile.blocked_app_ids {
        text(app_id, MAX_PATH, false, "profile.blockedAppIds")?;
    }
    for rule in &profile.blocked_apps {
        text(&rule.app_id, MAX_PATH, false, "profile.blockedApps.appId")?;
        if !rule.block_incoming && !rule.block_outgoing {
            return Err("A profile app rule must block at least one direction.".to_string());
        }
    }
    Ok(())
}

fn text(value: &str, max: usize, allow_empty: bool, field: &str) -> Result<(), String> {
    // .NET string.Length counts UTF-16 code units.
    if value.encode_utf16().count() > max {
        return Err(format!("{field} exceeds {max} characters."));
    }
    if !allow_empty && value.trim().is_empty() {
        return Err(format!("{field} is required."));
    }
    if value.chars().any(|c| c.is_control()) {
        return Err(format!("{field} contains control characters."));
    }
    Ok(())
}

/// Mirrors `Path.IsPathFullyQualified` for the common cases: drive-rooted
/// (`C:\...`, `C:/...`) or UNC (`\\host\share\...`) paths.
fn is_path_fully_qualified(path: &str) -> bool {
    let bytes = path.as_bytes();
    if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
    {
        return true;
    }
    if path.starts_with(r"\\") {
        let rest = &path[2..];
        let mut parts = rest.split(['\\', '/']);
        let host_ok = parts.next().is_some_and(|s| !s.is_empty());
        let share_ok = parts.next().is_some_and(|s| !s.is_empty());
        return host_ok && share_ok;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use openwire_core::ipc::{
        GetAlertsRequest, HelloRequest, HelloResponse, ResolveAppDecisionRequest,
        SetAppBlockedRequest, SetLockdownRequest, SetSettingsRequest,
    };
    use openwire_core::models::{AppSettings, FirewallProfile};

    fn valid_settings() -> AppSettings {
        AppSettings {
            firewall_profiles: vec![FirewallProfile::default()],
            ..Default::default()
        }
    }

    #[test]
    fn request_rules() {
        assert!(try_validate(&IpcMessage::HelloRequest(HelloRequest::default())).is_ok());
        assert!(try_validate(&IpcMessage::HelloRequest(HelloRequest {
            client_version: "x".repeat(65),
            ..Default::default()
        }))
        .is_err());

        // Responses/events are not accepted from clients.
        assert!(try_validate(&IpcMessage::HelloResponse(HelloResponse::default())).is_err());

        assert!(try_validate(&IpcMessage::GetAlertsRequest(GetAlertsRequest { limit: 0, ..Default::default() })).is_err());
        assert!(try_validate(&IpcMessage::GetAlertsRequest(GetAlertsRequest { limit: 1000, ..Default::default() })).is_ok());
        assert!(try_validate(&IpcMessage::GetAlertsRequest(GetAlertsRequest { limit: 1001, ..Default::default() })).is_err());

        assert!(try_validate(&IpcMessage::SetLockdownRequest(SetLockdownRequest { correlation_id: None, on: true, duration_seconds: 86_401 })).is_err());
        assert!(try_validate(&IpcMessage::SetLockdownRequest(SetLockdownRequest { correlation_id: None, on: true, duration_seconds: 86_400 })).is_ok());

        // Block rule needs a fully-qualified path.
        let relative = SetAppBlockedRequest {
            correlation_id: None,
            app_id: "a".into(),
            executable_path: "apps\\a.exe".into(),
            block_incoming: true,
            block_outgoing: false,
        };
        assert_eq!(
            try_validate(&IpcMessage::SetAppBlockedRequest(relative)).unwrap_err(),
            "Executable path must be fully qualified."
        );
        let qualified = SetAppBlockedRequest {
            correlation_id: None,
            app_id: "a".into(),
            executable_path: "C:\\Apps\\a.exe".into(),
            block_incoming: true,
            block_outgoing: false,
        };
        assert!(try_validate(&IpcMessage::SetAppBlockedRequest(qualified)).is_ok());

        assert!(try_validate(&IpcMessage::ResolveAppDecisionRequest(ResolveAppDecisionRequest {
            correlation_id: None,
            app_id: "".into(),
            allow: true,
            remember: true,
        }))
        .is_err());
    }

    fn wrap(settings: AppSettings) -> IpcMessage {
        IpcMessage::SetSettingsRequest(SetSettingsRequest {
            correlation_id: None,
            settings,
        })
    }

    #[test]
    fn settings_rules() {
        assert!(try_validate(&wrap(valid_settings())).is_ok());

        let mut no_default = valid_settings();
        no_default.firewall_profiles = vec![FirewallProfile { name: "Work".into(), ..Default::default() }];
        assert_eq!(
            try_validate(&wrap(no_default)).unwrap_err(),
            "The Default firewall profile is required."
        );

        let mut http_list = valid_settings();
        http_list.blocklists = vec![openwire_core::models::BlocklistSubscription {
            id: "l1".into(),
            name: "List".into(),
            url: "http://example.com/list.txt".into(),
            ..Default::default()
        }];
        assert!(try_validate(&wrap(http_list)).is_err());

        let mut bad_plan = valid_settings();
        bad_plan.data_plan.warn_at_fraction = 0.05;
        assert!(try_validate(&wrap(bad_plan)).is_err());
    }

    #[test]
    fn path_and_url_helpers() {
        assert!(is_path_fully_qualified("C:\\Apps\\a.exe"));
        assert!(is_path_fully_qualified("c:/apps/a.exe"));
        assert!(is_path_fully_qualified(r"\\server\share\a.exe"));
        assert!(!is_path_fully_qualified(r"\Apps\a.exe"));
        assert!(!is_path_fully_qualified("Apps\\a.exe"));
        assert!(!is_path_fully_qualified("C:Apps\\a.exe"));

        assert!(is_absolute_https("https://example.com/list.txt"));
        assert!(is_absolute_https("HTTPS://user@example.com:8443/l"));
        assert!(!is_absolute_https("http://example.com/l"));
        assert!(!is_absolute_https("https://"));
        assert!(!is_absolute_https("/relative/path"));
    }
}

fn is_absolute_https(url: &str) -> bool {
    let Some((scheme, rest)) = url.split_once(':') else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("https") || rest.is_empty() {
        return false;
    }
    if let Some(after_slashes) = rest.strip_prefix("//") {
        let host = after_slashes
            .split(['/', '?', '#'])
            .next()
            .unwrap_or("");
        let host = host.rsplit('@').next().unwrap_or(host);
        let host = host.split(':').next().unwrap_or(host);
        !host.is_empty()
    } else {
        true
    }
}
