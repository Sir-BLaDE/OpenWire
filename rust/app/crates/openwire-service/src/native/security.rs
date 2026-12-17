use std::ffi::c_void;

#[link(name = "advapi32")]
extern "system" {
    fn InitializeAcl(acl: *mut c_void, buffer_size: u32, revision: u32) -> i32;
    fn AddAccessAllowedAceEx(
        acl: *mut c_void,
        revision: u32,
        ace_flags: u32,
        access_mask: u32,
        sid: *const u8,
    ) -> i32;
    fn AddAccessDeniedAceEx(
        acl: *mut c_void,
        revision: u32,
        ace_flags: u32,
        access_mask: u32,
        sid: *const u8,
    ) -> i32;
    fn InitializeSecurityDescriptor(descriptor: *mut c_void, revision: u32) -> i32;
    fn SetSecurityDescriptorDacl(
        descriptor: *mut c_void,
        dacl_present: i32,
        dacl: *mut c_void,
        dacl_defaulted: i32,
    ) -> i32;
    fn SetNamedSecurityInfoW(
        object_name: *const u16,
        object_type: u32,
        security_info: u32,
        owner: *mut c_void,
        group: *mut c_void,
        dacl: *mut c_void,
        sacl: *mut c_void,
    ) -> u32;
}

#[link(name = "ntdll")]
extern "system" {
    fn RtlAbsoluteToSelfRelativeSD(
        absolute: *mut c_void,
        self_relative: *mut c_void,
        buffer_size: *mut u32,
    ) -> i32;
}

const ACL_REVISION: u32 = 2;
const SE_FILE_OBJECT: u32 = 1;
const SE_KERNEL_OBJECT: u32 = 2;
const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;

pub const ACE_FLAG_OBJECT_INHERIT: u32 = 0x01;
pub const ACE_FLAG_CONTAINER_INHERIT: u32 = 0x02;

/// Full control mask used for files/directories (FILE_GENERIC_* plus
/// READ_CONTROL/WRITE_DAC/WRITE_OWNER/SYNCHRONIZE, like .NET FullControl).
pub const FULL_CONTROL_MASK: u32 = 0x001F_01FF;
/// Pipe read/write (GENERIC_READ | GENERIC_WRITE), as .NET writes it:
/// for pipe objects the generic bits are what the ACE comparison uses.
pub const PIPE_READ_WRITE_MASK: u32 = 0xC000_0000;
/// Pipe full control (GENERIC_ALL), as .NET writes it.
pub const PIPE_FULL_CONTROL_MASK: u32 = 0x1000_0000;

fn sid_bytes(revision: u8, authority: u64, sub_auths: &[u32]) -> Vec<u8> {
    let mut bytes = vec![revision, sub_auths.len() as u8];
    bytes.extend_from_slice(&authority.to_be_bytes()[2..]);
    for sub in sub_auths {
        bytes.extend_from_slice(&sub.to_le_bytes());
    }
    bytes
}

/// Well-known SID bytes for SIDs given as strings ("S-1-5-32-544").
pub fn sid_bytes_from_string(sid: &str) -> Option<Vec<u8>> {
    let mut parts = sid.split('-');
    if parts.next()? != "S" {
        return None;
    }
    let revision: u8 = parts.next()?.parse().ok()?;
    let authority: u64 = parts.next()?.parse().ok()?;
    let mut subs = Vec::new();
    for part in parts {
        subs.push(part.parse::<u32>().ok()?);
    }
    Some(sid_bytes(revision, authority, &subs))
}

pub fn system_sid() -> Vec<u8> {
    sid_bytes(1, 5, &[18])
}

pub fn administrators_sid() -> Vec<u8> {
    sid_bytes(1, 5, &[32, 544])
}

pub fn network_sid() -> Vec<u8> {
    sid_bytes(1, 5, &[2])
}

/// Current process token SID + elevation (via the core peer-identity helper).
pub fn current_user() -> Option<(String, bool)> {
    let info = openwire_core::ipc::peer_identity::try_get_process_info(
        std::process::id() as i64,
    )?;
    Some((info.user_sid, info.is_elevated))
}

#[derive(Debug, Clone, PartialEq)]
pub enum AceKind {
    Allow,
    Deny,
}

#[derive(Debug, Clone)]
pub struct AceSpec {
    pub kind: AceKind,
    pub mask: u32,
    pub flags: u32,
    pub sid: Vec<u8>,
}

impl AceSpec {
    pub fn allow(mask: u32, flags: u32, sid: Vec<u8>) -> Self {
        Self { kind: AceKind::Allow, mask, flags, sid }
    }
    pub fn deny(mask: u32, flags: u32, sid: Vec<u8>) -> Self {
        Self { kind: AceKind::Deny, mask, flags, sid }
    }
}

/// Build a self-relative security descriptor whose DACL holds exactly the
/// given ACEs (no inheritance), like the C# `SetAccessRuleProtection(true, false)`.
pub fn build_security_descriptor(aces: &[AceSpec]) -> Result<Vec<u8>, String> {
    // Absolute SD fields are offsets from the SD start, so SD and ACL must
    // live in ONE allocation: SD header at 0, ACL at offset 1024.
    const SD_OFFSET: usize = 0;
    const ACL_OFFSET: usize = 1024;
    const ACL_SIZE: usize = 4096;
    const TOTAL: usize = ACL_OFFSET + ACL_SIZE;
    let mut combined = vec![0u8; TOTAL];
    let sd_ptr = unsafe { combined.as_mut_ptr().add(SD_OFFSET) };
    let acl_ptr = unsafe { combined.as_mut_ptr().add(ACL_OFFSET) };
    let rc = unsafe { InitializeAcl(acl_ptr as *mut c_void, ACL_SIZE as u32, ACL_REVISION) };
    if rc == 0 {
        return Err("InitializeAcl failed (0)".to_string());
    }
    for ace in aces {
        let rc = unsafe {
            match ace.kind {
                AceKind::Allow => AddAccessAllowedAceEx(
                    acl_ptr as *mut c_void,
                    ACL_REVISION,
                    ace.flags,
                    ace.mask,
                    ace.sid.as_ptr(),
                ),
                AceKind::Deny => AddAccessDeniedAceEx(
                    acl_ptr as *mut c_void,
                    ACL_REVISION,
                    ace.flags,
                    ace.mask,
                    ace.sid.as_ptr(),
                ),
            }
        };
        if rc == 0 {
            return Err("AddAccess*Ace failed (0)".to_string());
        }
    }
    let rc = unsafe { InitializeSecurityDescriptor(sd_ptr as *mut c_void, 1) };
    if rc == 0 {
        return Err("InitializeSecurityDescriptor failed (0)".to_string());
    }
    let rc = unsafe { SetSecurityDescriptorDacl(sd_ptr as *mut c_void, 1, acl_ptr as *mut c_void, 0) };
    if rc == 0 {
        return Err("SetSecurityDescriptorDacl failed (0)".to_string());
    }
    let mut self_rel = vec![0u8; TOTAL];
    let mut size = TOTAL as u32;
    let status = unsafe {
        RtlAbsoluteToSelfRelativeSD(
            sd_ptr as *mut c_void,
            self_rel.as_mut_ptr() as *mut c_void,
            &mut size,
        )
    };
    if status != 0 {
        return Err(format!(
            "RtlAbsoluteToSelfRelativeSD failed: 0x{status:08X}"
        ));
    }
    self_rel.truncate(size as usize);
    Ok(self_rel)
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn apply_sd(object_name_wide: &[u16], object_type: u32, sd: &[u8]) -> Result<(), String> {
    let mut sd_copy = sd.to_vec();
    let rc = unsafe {
        SetNamedSecurityInfoW(
            object_name_wide.as_ptr(),
            object_type,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            sd_copy.as_mut_ptr() as *mut c_void,
            std::ptr::null_mut(),
        )
    };
    if rc != 0 {
        return Err(format!("SetNamedSecurityInfoW failed: error {rc}"));
    }
    Ok(())
}

/// The C# private-file/directory ACE set: SYSTEM + Administrators full
/// control, plus the current user when the process is not elevated.
pub fn private_file_aces(include_current_user: bool, current_sid: Option<&str>) -> Vec<AceSpec> {
    let mut aces = vec![
        AceSpec::allow(FULL_CONTROL_MASK, 0, system_sid()),
        AceSpec::allow(FULL_CONTROL_MASK, 0, administrators_sid()),
    ];
    if include_current_user {
        if let Some(sid) = current_sid {
            if let Some(bytes) = sid_bytes_from_string(sid) {
                aces.push(AceSpec::allow(FULL_CONTROL_MASK, 0, bytes));
            }
        }
    }
    aces
}

/// Directory variant: same ACEs with container+object inheritance flags.
pub fn private_directory_aces(include_current_user: bool, current_sid: Option<&str>) -> Vec<AceSpec> {
    let flags = ACE_FLAG_CONTAINER_INHERIT | ACE_FLAG_OBJECT_INHERIT;
    let mut aces = private_file_aces(include_current_user, current_sid);
    for ace in aces.iter_mut() {
        ace.flags = flags;
    }
    aces
}

/// Apply the private DACL to a file or directory path (fail-closed).
pub fn apply_private_dacl(path: &std::path::Path, is_directory: bool) -> Result<(), String> {
    let (sid, elevated) = current_user().unwrap_or_default();
    let include_current = !elevated;
    let aces = if is_directory {
        private_directory_aces(include_current, Some(&sid))
    } else {
        private_file_aces(include_current, Some(&sid))
    };
    let sd = build_security_descriptor(&aces)?;
    let name = wide(&path.to_string_lossy());
    apply_sd(&name, SE_FILE_OBJECT, &sd)
}

/// Pipe ACE set mirroring `IpcTransport.CreateServerStream`:
/// deny Network read/write, authorized user read/write, Administrators and
/// SYSTEM full control, plus current user when not elevated.
pub fn pipe_aces(include_current_user: bool, current_sid: Option<&str>, authorized_sid: &str) -> Vec<AceSpec> {
    let mut aces = vec![AceSpec::deny(
        PIPE_READ_WRITE_MASK,
        0,
        network_sid(),
    )];
    if let Some(bytes) = sid_bytes_from_string(authorized_sid) {
        aces.push(AceSpec::allow(PIPE_READ_WRITE_MASK, 0, bytes));
    }
    aces.push(AceSpec::allow(
        PIPE_FULL_CONTROL_MASK,
        0,
        administrators_sid(),
    ));
    aces.push(AceSpec::allow(PIPE_FULL_CONTROL_MASK, 0, system_sid()));
    if include_current_user {
        if let Some(sid) = current_sid {
            if sid_bytes_from_string(sid).is_some_and(|b| {
                !aces.iter().any(|a| a.sid == b)
            }) {
                aces.push(AceSpec::allow(
                    PIPE_FULL_CONTROL_MASK,
                    0,
                    sid_bytes_from_string(sid).unwrap(),
                ));
            }
        }
    }
    aces
}

/// Apply a DACL to a named pipe object by name (for completeness/tests).
pub fn apply_pipe_dacl(pipe_name: &str, sd: &[u8]) -> Result<(), String> {
    let full = format!(r"\\.\pipe\{pipe_name}");
    let name = wide(&full);
    apply_sd(&name, SE_KERNEL_OBJECT, sd)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Read back a self-relative SD's DACL entries as (kind, mask, sid-string).
    fn parse_dacl(sd: &[u8]) -> Vec<(u8, u32, String)> {
        // SECURITY_DESCRIPTOR_HEADER (self-relative): Revision(1) Sbz1(1) Control(2)
        // Owner(4) Group(4) Sacl(4) Dacl(4) = 20 bytes; offsets are relative.
        let dacl_offset = u32::from_le_bytes(sd[16..20].try_into().unwrap()) as usize;
        let acl = &sd[dacl_offset..];
        let count = u16::from_le_bytes(acl[4..6].try_into().unwrap()) as usize;
        let mut out = Vec::new();
        let mut offset = 8usize;
        for _ in 0..count {
            let ace_type = acl[offset];
            let ace_size = u16::from_le_bytes(acl[offset + 2..offset + 4].try_into().unwrap()) as usize;
            let mask = u32::from_le_bytes(acl[offset + 4..offset + 8].try_into().unwrap());
            let sid = &acl[offset + 8..offset + ace_size];
            out.push((ace_type, mask, sid_to_string(sid)));
            offset += ace_size;
        }
        out
    }

    fn sid_to_string(bytes: &[u8]) -> String {
        let revision = bytes[0];
        let count = bytes[1] as usize;
        let authority = bytes[2..8].iter().fold(0u64, |a, b| (a << 8) | *b as u64);
        let mut out = format!("S-{revision}-{authority}");
        for i in 0..count {
            let sub = u32::from_le_bytes(bytes[8 + i * 4..12 + i * 4].try_into().unwrap());
            out.push_str(&format!("-{sub}"));
        }
        out
    }

    #[test]
    fn private_sd_roundtrips_entries() {
        let aces = private_directory_aces(true, Some("S-1-5-21-100-200-300-1001"));
        let sd = build_security_descriptor(&aces).unwrap();
        let parsed = parse_dacl(&sd);
        assert_eq!(parsed.len(), 3, "{parsed:?}");
        assert!(parsed.iter().any(|(_, _, s)| s == "S-1-5-18"));
        assert!(parsed.iter().any(|(_, _, s)| s == "S-1-5-32-544"));
        assert!(parsed
            .iter()
            .any(|(_, _, s)| s == "S-1-5-21-100-200-300-1001"));
        assert!(parsed.iter().all(|(t, _, _)| *t == 0)); // ACCESS_ALLOWED
    }

    #[test]
    fn pipe_sd_has_deny_first() {
        let aces = pipe_aces(false, None, "S-1-5-21-1-2-3-1001");
        let sd = build_security_descriptor(&aces).unwrap();
        let parsed = parse_dacl(&sd);
        assert_eq!(parsed[0].0, 1); // ACCESS_DENIED first
        assert_eq!(parsed[0].2, "S-1-5-2"); // Network
        assert!(parsed.iter().any(|(_, _, s)| s == "S-1-5-21-1-2-3-1001"));
    }

    #[test]
    fn sid_string_roundtrip() {
        let bytes = sid_bytes_from_string("S-1-5-32-544").unwrap();
        assert_eq!(sid_to_string(&bytes), "S-1-5-32-544");
        assert_eq!(system_sid(), sid_bytes_from_string("S-1-5-18").unwrap());
    }

    #[test]
    fn apply_private_dacl_to_temp_dir() {
        let dir = std::env::temp_dir().join(format!("ow-acl-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        apply_private_dacl(&dir, true).expect("apply dir dacl");
        let file = dir.join("probe.txt");
        std::fs::write(&file, "x").unwrap();
        apply_private_dacl(&file, false).expect("apply file dacl");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
