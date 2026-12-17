use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

use openwire_core::models::AppInfo;

use crate::native::{process, version_info};

/// Resolves a process id to a rich `AppInfo` and caches the results.
/// Port of `ProcessResolver.cs`, including Authenticode signer extraction
/// via crypt32 (see `native::authenticode`).
#[derive(Default)]
pub struct ProcessResolver {
    by_pid: Mutex<HashMap<i64, AppInfo>>,
    by_path: Mutex<HashMap<String, AppInfo>>,
}

impl ProcessResolver {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn resolve(&self, pid: i64) -> AppInfo {
        if pid <= 0 || pid == 4 {
            return AppInfo::system();
        }
        if let Some(cached) = self.by_pid.lock().unwrap().get(&pid) {
            return cached.clone();
        }
        let info = self.resolve_uncached(pid);
        self.by_pid.lock().unwrap().insert(pid, info.clone());
        info
    }

    /// Return the stable AppId for a PID.
    pub fn resolve_id(&self, pid: i64) -> String {
        self.resolve(pid).id
    }

    fn resolve_uncached(&self, pid: i64) -> AppInfo {
        let path = process::get_process_image_path(pid);
        let Some(path) = path.filter(|p| !p.is_empty()) else {
            return AppInfo {
                id: format!("pid:{pid}"),
                name: format!("Process {pid}"),
                description: "Unresolved process".to_string(),
                ..Default::default()
            };
        };
        let key = path.to_lowercase();
        if let Some(cached) = self.by_path.lock().unwrap().get(&key) {
            return cached.clone();
        }
        let info = build_from_path(&path);
        self.by_path.lock().unwrap().insert(key, info.clone());
        info
    }

    /// Re-read a path's metadata from disk, bypassing the path cache.
    pub fn read_fresh(&self, path: &str) -> AppInfo {
        let info = build_from_path(path);
        self.by_path
            .lock()
            .unwrap()
            .insert(path.to_lowercase(), info.clone());
        info
    }

    /// Drop cache entries for PIDs that are no longer alive.
    pub fn prune_dead_pids(&self, alive_pids: &HashSet<i64>) {
        self.by_pid.lock().unwrap().retain(|pid, _| alive_pids.contains(pid));
    }
}

fn file_name_without_extension(path: &str) -> String {
    let file_name = path
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(path);
    match file_name.rfind('.') {
        Some(0) | None => file_name.to_string(),
        Some(idx) => file_name[..idx].to_string(),
    }
}

fn first_non_empty<'a>(values: &[&'a str]) -> Option<&'a str> {
    values.iter().find(|v| !v.trim().is_empty()).copied()
}

fn build_from_path(path: &str) -> AppInfo {
    let mut info = AppInfo {
        id: path.to_lowercase(),
        executable_path: path.to_string(),
        name: file_name_without_extension(path),
        ..Default::default()
    };
    if let Some(vi) = version_info::get_version_info(path) {
        if let Some(name) = first_non_empty(&[&vi.product_name, &vi.file_description, &info.name]) {
            info.name = name.trim().to_string();
        }
        info.description = vi.file_description.trim().to_string();
        let version = first_non_empty(&[&vi.file_version, &vi.product_version]).unwrap_or("");
        info.version = version.trim().to_string();
    }
    if let Some(dn) = crate::native::authenticode::signer_subject_dn(path) {
        info.is_signed = true;
        info.publisher = crate::native::authenticode::extract_common_name(&dn);
    }
    info
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_and_self_resolution() {
        let resolver = ProcessResolver::new();
        assert_eq!(resolver.resolve(0).id, "system");
        assert_eq!(resolver.resolve(4).id, "system");
        assert_eq!(resolver.resolve(-1).id, "system");

        let me = resolver.resolve(std::process::id() as i64);
        assert!(me.executable_path.to_lowercase().ends_with(".exe"), "{me:?}");
        assert_eq!(me.id, me.executable_path.to_lowercase());
        assert!(!me.name.is_empty());
        // Cached second resolve returns the same metadata.
        assert_eq!(resolver.resolve(std::process::id() as i64), me);
        assert_eq!(resolver.resolve_id(std::process::id() as i64), me.id);
    }

    #[test]
    fn unresolved_pid_shape() {
        let resolver = ProcessResolver::new();
        let info = resolver.resolve(999_999);
        assert_eq!(info.id, "pid:999999");
        assert_eq!(info.name, "Process 999999");
    }

    #[test]
    fn build_from_system_binary() {
        let resolver = ProcessResolver::new();
        let info = resolver.read_fresh(r"C:\Windows\System32\kernel32.dll");
        assert_eq!(info.id, r"c:\windows\system32\kernel32.dll");
        assert!(!info.version.is_empty(), "{info:?}");
        assert!(info.is_signed, "{info:?}");
        assert!(info.publisher.to_lowercase().contains("microsoft"), "{info:?}");
    }
}
