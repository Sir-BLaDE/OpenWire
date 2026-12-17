use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use openwire_core::models::{AppFirewallRule, AppFirewallStatus};

use super::rules::*;

/// Storage/programming backend for firewall rules (COM in production,
/// in-memory fake in tests).
pub trait FirewallBackend: Send + Sync {
    fn can_enforce(&self) -> bool;
    fn list_rules(&self) -> Result<Vec<RuleInfo>, String>;
    fn add_rule(&self, spec: &RuleSpec) -> Result<(), String>;
    fn remove_rule(&self, name: &str) -> Result<(), String>;
}

static GENERATION_COUNTER: AtomicU64 = AtomicU64::new(0);

fn generation() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let counter = GENERATION_COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut x = nanos ^ ((counter + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15)) ^ ((std::process::id() as u64) << 17);
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    let v = x.wrapping_mul(0x2545_F491_4F6C_DD1D);
    format!("{v:08X}")
}

/// Programs Windows Defender Firewall through HNetCfg.FwPolicy2.
/// Port of `FirewallManager.cs`.
pub struct FirewallManager<B: FirewallBackend> {
    backend: B,
    lock: Mutex<()>,
}

impl<B: FirewallBackend> FirewallManager<B> {
    pub fn new(backend: B) -> Self {
        Self {
            backend,
            lock: Mutex::new(()),
        }
    }

    pub fn backend(&self) -> &B {
        &self.backend
    }

    pub fn can_enforce(&self) -> bool {
        self.backend.can_enforce()
    }

    fn list(&self) -> Result<Vec<RuleInfo>, String> {
        self.backend.list_rules()
    }

    fn count_where(
        &self,
        predicate: &dyn Fn(&RuleInfo) -> bool,
        except_names: Option<&HashSet<String>>,
    ) -> Result<i64, String> {
        let mut count = 0;
        for rule in self.list()? {
            let Some(name) = &rule.name else { continue };
            if let Some(except) = except_names {
                if except.contains(name) {
                    continue;
                }
            }
            if predicate(&rule) {
                count += 1;
            }
        }
        Ok(count)
    }

    fn remove_where(
        &self,
        predicate: &dyn Fn(&RuleInfo) -> bool,
        except_names: Option<&HashSet<String>>,
    ) -> Result<i64, String> {
        let mut names = Vec::new();
        for rule in self.list()? {
            let Some(name) = &rule.name else { continue };
            if let Some(except) = except_names {
                if except.contains(name) {
                    continue;
                }
            }
            if predicate(&rule) {
                names.push(name.clone());
            }
        }
        let mut removed = 0;
        for name in &names {
            match self.backend.remove_rule(name) {
                Ok(()) => removed += 1,
                Err(ex) => eprintln!("FirewallManager: failed to remove rule '{name}': {ex}"),
            }
        }
        Ok(removed)
    }

    fn remove_owned_names(&self, names: &HashSet<String>, description: &str) {
        let wanted = names.clone();
        let desc = description.to_string();
        let _ = self.remove_where(
            &|rule: &RuleInfo| {
                rule.grouping.as_deref() == Some(GROUP)
                    && rule.description == desc
                    && rule.name.as_ref().is_some_and(|n| wanted.contains(n))
            },
            None,
        );
    }

    fn remove_app_rules(
        &self,
        app_id: &str,
        except_names: Option<&HashSet<String>>,
    ) -> Result<(), String> {
        let description = owned_description(&tag(app_id));
        let legacy_description = format!("OWID={app_id}");
        let predicate = |rule: &RuleInfo| {
            (rule.grouping.as_deref() == Some(GROUP) && rule.description == description)
                || (rule.grouping.as_deref() == Some(LEGACY_GROUP)
                    && rule.name_str().starts_with("OpenWire:")
                    && rule.description.eq_ignore_ascii_case(&legacy_description))
        };
        self.remove_where(&predicate, except_names)?;
        if self.count_where(&predicate, except_names)? != 0 {
            return Err("One or more previous app rules could not be removed.".to_string());
        }
        Ok(())
    }

    fn add_rule(&self, spec: RuleSpec) -> Result<(), String> {
        self.backend.add_rule(&spec)
    }

    /// Atomically replace one application's managed block rules.
    pub fn set_app_blocked(
        &self,
        exe_path: &str,
        app_id: &str,
        display_name: &str,
        block_in: bool,
        block_out: bool,
    ) -> Result<(), String> {
        let _guard = self.lock.lock().unwrap();
        if !block_in && !block_out {
            return self.remove_app_rules(app_id, None);
        }
        let app_tag = tag(app_id);
        let gen = generation();
        let mut added: HashSet<String> = HashSet::new();
        let add_one = |dir: i64, added: &mut HashSet<String>| -> Result<(), String> {
            let name = rule_name(display_name, &app_tag, dir, &gen);
            self.add_rule(RuleSpec {
                name: name.clone(),
                description: owned_description(&app_tag),
                grouping: GROUP.to_string(),
                application_name: Some(exe_path.to_string()),
                remote_addresses: None,
                direction: dir,
            })?;
            added.insert(name);
            Ok(())
        };
        let result = (|| {
            if block_out {
                add_one(DIR_OUT, &mut added)?;
            }
            if block_in {
                add_one(DIR_IN, &mut added)?;
            }
            Ok(())
        })();
        if let Err(ex) = result {
            self.remove_owned_names(&added, &owned_description(&app_tag));
            return Err(ex);
        }
        self.remove_app_rules(app_id, Some(&added))
    }

    pub fn unblock_app(&self, app_id: &str) -> Result<(), String> {
        let _guard = self.lock.lock().unwrap();
        self.remove_app_rules(app_id, None)
    }

    pub fn clear_app_rules(&self) -> Result<i64, String> {
        let _guard = self.lock.lock().unwrap();
        let removed = self.remove_where(&is_managed_app_rule, None)?;
        if self.count_where(&is_managed_app_rule, None)? != 0 {
            return Err("One or more OpenWire app rules could not be removed.".to_string());
        }
        Ok(removed)
    }

    /// Global lock-down overlay. Both rules are added before the previous generation is removed.
    pub fn set_block_all(&self, on: bool) -> Result<(), String> {
        let _guard = self.lock.lock().unwrap();
        if !on {
            self.remove_where(&is_owned_lockdown_rule, None)?;
            if self.count_where(&is_owned_lockdown_rule, None)? != 0 {
                return Err("One or more lockdown rules could not be removed.".to_string());
            }
            return Ok(());
        }
        let gen = generation();
        let mut added: HashSet<String> = HashSet::new();
        let result = (|| {
            for dir in [DIR_OUT, DIR_IN] {
                let name = format!(
                    "OpenWire: Lockdown [{}] #{gen}",
                    if dir == DIR_IN { "In" } else { "Out" }
                );
                self.add_rule(RuleSpec {
                    name: name.clone(),
                    description: owned_description(LOCKDOWN_TAG),
                    grouping: GROUP.to_string(),
                    application_name: None,
                    remote_addresses: None,
                    direction: dir,
                })?;
                added.insert(name);
            }
            Ok(())
        })();
        if let Err(ex) = result {
            self.remove_owned_names(&added, &owned_description(LOCKDOWN_TAG));
            return Err(ex);
        }
        self.remove_where(&is_owned_lockdown_rule, Some(&added))?;
        Ok(())
    }

    /// Replace the blocklist rules with a pair blocking exactly `addresses`.
    pub fn set_blocklist_addresses(&self, addresses: &[String]) -> Result<(), String> {
        let _guard = self.lock.lock().unwrap();
        if addresses.is_empty() {
            self.remove_where(&is_owned_blocklist_rule, None)?;
            if self.count_where(&is_owned_blocklist_rule, None)? != 0 {
                return Err("One or more blocklist rules could not be removed.".to_string());
            }
            return Ok(());
        }
        let remote_addresses = addresses.join(",");
        let gen = generation();
        let mut added: HashSet<String> = HashSet::new();
        let result = (|| {
            for dir in [DIR_OUT, DIR_IN] {
                let name = format!(
                    "OpenWire: Blocklist [{}] #{gen}",
                    if dir == DIR_IN { "In" } else { "Out" }
                );
                self.add_rule(RuleSpec {
                    name: name.clone(),
                    description: owned_description(BLOCKLIST_TAG),
                    grouping: GROUP.to_string(),
                    application_name: None,
                    remote_addresses: Some(remote_addresses.clone()),
                    direction: dir,
                })?;
                added.insert(name);
            }
            Ok(())
        })();
        if let Err(ex) = result {
            self.remove_owned_names(&added, &owned_description(BLOCKLIST_TAG));
            return Err(ex);
        }
        self.remove_where(&is_owned_blocklist_rule, Some(&added))?;
        Ok(())
    }

    /// Replace the per-app data-quota block rules for exactly the given executables.
    pub fn set_quota_blocked_apps(&self, exe_paths: &[String]) -> Result<(), String> {
        let _guard = self.lock.lock().unwrap();
        let mut paths: Vec<String> = Vec::new();
        for p in exe_paths {
            if p.trim().is_empty() {
                continue;
            }
            if !paths.iter().any(|x| x.eq_ignore_ascii_case(p)) {
                paths.push(p.clone());
            }
        }
        if paths.is_empty() {
            self.remove_where(&is_owned_quota_rule, None)?;
            if self.count_where(&is_owned_quota_rule, None)? != 0 {
                return Err("One or more quota rules could not be removed.".to_string());
            }
            return Ok(());
        }
        let gen = generation();
        let mut added: HashSet<String> = HashSet::new();
        let result = (|| {
            for exe in &paths {
                let quota_tag = tag(&exe.to_lowercase());
                for dir in [DIR_OUT, DIR_IN] {
                    let name = format!(
                        "OpenWire: Quota {quota_tag} [{}] #{gen}",
                        if dir == DIR_IN { "In" } else { "Out" }
                    );
                    self.add_rule(RuleSpec {
                        name: name.clone(),
                        description: owned_description(QUOTA_TAG),
                        grouping: GROUP.to_string(),
                        application_name: Some(exe.clone()),
                        remote_addresses: None,
                        direction: dir,
                    })?;
                    added.insert(name);
                }
            }
            Ok(())
        })();
        if let Err(ex) = result {
            self.remove_owned_names(&added, &owned_description(QUOTA_TAG));
            return Err(ex);
        }
        self.remove_where(&is_owned_quota_rule, Some(&added))?;
        Ok(())
    }

    pub fn get_app_rules(&self) -> Vec<AppFirewallRule> {
        let _guard = self.lock.lock().unwrap();
        let rules = match self.list() {
            Ok(rules) => rules,
            Err(_) => return Vec::new(),
        };
        let mut order: Vec<String> = Vec::new();
        let mut by_app: std::collections::HashMap<String, AppFirewallRule> =
            std::collections::HashMap::new();
        for rule in &rules {
            let Some((app_id, path)) = owned_app_id(rule) else {
                continue;
            };
            if !is_effective_block_rule(rule) {
                continue;
            }
            let key = app_id.to_lowercase();
            if !by_app.contains_key(&key) {
                order.push(key.clone());
                by_app.insert(
                    key.clone(),
                    AppFirewallRule {
                        app_id,
                        executable_path: path,
                        status: AppFirewallStatus::Blocked,
                        ..Default::default()
                    },
                );
            }
            let entry = by_app.get_mut(&key).unwrap();
            if rule.direction == DIR_IN {
                entry.block_incoming = true;
            }
            if rule.direction == DIR_OUT {
                entry.block_outgoing = true;
            }
        }
        order
            .into_iter()
            .filter_map(|k| by_app.remove(&k))
            .collect()
    }

    pub fn is_block_all_active(&self) -> bool {
        let _guard = self.lock.lock().unwrap();
        let rules = match self.list() {
            Ok(rules) => rules,
            Err(_) => return false,
        };
        let (mut inbound, mut outbound) = (false, false);
        for rule in &rules {
            if !is_owned_lockdown_rule(rule) || !is_effective_block_rule(rule) {
                continue;
            }
            if rule.direction == DIR_IN {
                inbound = true;
            }
            if rule.direction == DIR_OUT {
                outbound = true;
            }
        }
        inbound && outbound
    }

    pub fn cleanup_all_rules(&self) -> i64 {
        let _guard = self.lock.lock().unwrap();
        if self.list().is_err() {
            return 0;
        }
        self.remove_where(
            &|rule: &RuleInfo| {
                is_managed_app_rule(rule)
                    || is_owned_lockdown_rule(rule)
                    || is_owned_blocklist_rule(rule)
                    || is_owned_quota_rule(rule)
            },
            None,
        )
        .unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex as StdMutex;

    #[derive(Default)]
    struct FakeBackend {
        rules: StdMutex<Vec<RuleInfo>>,
        fail_on_add: StdMutex<Option<String>>,
    }

    impl FakeBackend {
        fn names(&self) -> Vec<String> {
            self.rules
                .lock()
                .unwrap()
                .iter()
                .filter_map(|r| r.name.clone())
                .collect()
        }
    }

    impl FirewallBackend for FakeBackend {
        fn can_enforce(&self) -> bool {
            true
        }
        fn list_rules(&self) -> Result<Vec<RuleInfo>, String> {
            Ok(self.rules.lock().unwrap().clone())
        }
        fn add_rule(&self, spec: &RuleSpec) -> Result<(), String> {
            if let Some(fragment) = self.fail_on_add.lock().unwrap().as_ref() {
                if spec.name.contains(fragment.as_str()) {
                    return Err("simulated add failure".to_string());
                }
            }
            self.rules.lock().unwrap().push(RuleInfo {
                name: Some(spec.name.clone()),
                description: spec.description.clone(),
                grouping: Some(spec.grouping.clone()),
                application_name: spec.application_name.clone().unwrap_or_default(),
                direction: spec.direction,
                enabled: true,
                action: ACTION_BLOCK,
                profiles: PROFILE_ALL,
            });
            Ok(())
        }
        fn remove_rule(&self, name: &str) -> Result<(), String> {
            self.rules.lock().unwrap().retain(|r| r.name.as_deref() != Some(name));
            Ok(())
        }
    }

    fn manager() -> FirewallManager<FakeBackend> {
        FirewallManager::new(FakeBackend::default())
    }

    #[test]
    fn set_app_blocked_generational_swap() {
        let m = manager();
        m.set_app_blocked("C:\\Apps\\chrome.exe", "c:\\apps\\chrome.exe", "Chrome", true, true)
            .unwrap();
        assert_eq!(m.backend().names().len(), 2);
        let rules = m.get_app_rules();
        assert_eq!(rules.len(), 1);
        assert!(rules[0].block_incoming && rules[0].block_outgoing);
        assert_eq!(rules[0].app_id, "c:\\apps\\chrome.exe");

        // Replace with outbound only: old generation removed.
        m.set_app_blocked("C:\\Apps\\chrome.exe", "c:\\apps\\chrome.exe", "Chrome", false, true)
            .unwrap();
        assert_eq!(m.backend().names().len(), 1);
        let rules = m.get_app_rules();
        assert!(rules[0].block_outgoing && !rules[0].block_incoming);

        // Unblock removes everything.
        m.set_app_blocked("C:\\Apps\\chrome.exe", "c:\\apps\\chrome.exe", "Chrome", false, false)
            .unwrap();
        assert!(m.backend().names().is_empty());
        assert!(m.get_app_rules().is_empty());
    }

    #[test]
    fn add_failure_rolls_back_new_names() {
        let m = manager();
        *m.backend().fail_on_add.lock().unwrap() = Some("[In]".to_string());
        let result = m.set_app_blocked("C:\\a.exe", "c:\\a.exe", "A", true, true);
        assert!(result.is_err());
        // The outbound rule added before the failure was rolled back.
        assert!(m.backend().names().is_empty(), "{:?}", m.backend().names());
    }

    #[test]
    fn lockdown_blocklist_quota_lifecycle() {
        let m = manager();
        m.set_block_all(true).unwrap();
        assert!(m.is_block_all_active());
        assert_eq!(m.backend().names().len(), 2);
        m.set_block_all(true).unwrap(); // new generation replaces old
        assert_eq!(m.backend().names().len(), 2);
        m.set_block_all(false).unwrap();
        assert!(!m.is_block_all_active());
        assert!(m.backend().names().is_empty());

        m.set_blocklist_addresses(&["203.0.113.7".into(), "198.51.100.9".into()])
            .unwrap();
        assert_eq!(m.backend().names().len(), 2);
        assert!(m.backend().names().iter().all(|n| n.starts_with("OpenWire: Blocklist ")));
        m.set_blocklist_addresses(&[]).unwrap();
        assert!(m.backend().names().is_empty());

        m.set_quota_blocked_apps(&["C:\\a.exe".into(), "c:\\A.EXE".into(), "  ".into()])
            .unwrap();
        // Duplicates (OrdinalIgnoreCase) collapsed to one app -> 2 rules.
        assert_eq!(m.backend().names().len(), 2);
        m.set_quota_blocked_apps(&[]).unwrap();
        assert!(m.backend().names().is_empty());
    }

    #[test]
    fn clear_and_cleanup() {
        let m = manager();
        m.set_app_blocked("C:\\a.exe", "c:\\a.exe", "A", true, false).unwrap();
        m.set_block_all(true).unwrap();
        assert_eq!(m.backend().names().len(), 3);
        assert_eq!(m.clear_app_rules().unwrap(), 1);
        assert_eq!(m.backend().names().len(), 2);
        assert_eq!(m.cleanup_all_rules(), 2);
        assert!(m.backend().names().is_empty());
    }
}

