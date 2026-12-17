//! Raw Win32 FFI for storage security: DPAPI (crypt32/bcrypt), DACL (advapi32/ntdll),
//! drive type (kernel32), and peer identity (kernel32/advapi32). Ported from
//! `app.bak/crates/openwire-service/src/storage/` and `app.bak/crates/openwire-core/src/ipc/peer_identity.rs`.

use std::ffi::c_void;
use std::path::{Component, Path, PathBuf};

// ---------------------------------------------------------------------------
// DPAPI: CryptProtectData / CryptUnprotectData (crypt32)
// ---------------------------------------------------------------------------

#[repr(C)]
struct DataBlob {
    cb_data: u32,
    pb_data: *mut u8,
}

#[link(name = "crypt32")]
// SAFETY: crypt32 is linked at build time; the declarations match the SDK signatures.
unsafe extern "system" {
    fn CryptProtectData(
        data_in: *const DataBlob,
        description: *const u16,
        entropy: *const DataBlob,
        reserved: *mut c_void,
        prompt: *mut c_void,
        flags: u32,
        data_out: *mut DataBlob,
    ) -> i32;
    fn CryptUnprotectData(
        data_in: *const DataBlob,
        description: *mut *const u16,
        entropy: *const DataBlob,
        reserved: *mut c_void,
        prompt: *mut c_void,
        flags: u32,
        data_out: *mut DataBlob,
    ) -> i32;
}

#[link(name = "kernel32")]
// SAFETY: kernel32 is linked at build time.
unsafe extern "system" {
    fn LocalFree(memory: *mut c_void) -> *mut c_void;
}

const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x01;

pub const PREFIX: &str = "dpapi:v1:";
const ENTROPY_TEXT: &[u8] = b"OpenWire.Settings.VirusTotalApiKey.v1";

fn dpapi_call(input: &[u8], protect: bool) -> Result<Vec<u8>, DpapiError> {
    let entropy_hash = sha256_bcrypt(ENTROPY_TEXT)?;
    let in_blob = DataBlob {
        cb_data: input.len() as u32,
        pb_data: input.as_ptr() as *mut u8,
    };
    let entropy_blob = DataBlob {
        cb_data: entropy_hash.len() as u32,
        pb_data: entropy_hash.as_ptr() as *mut u8,
    };
    let mut out_blob = DataBlob {
        cb_data: 0,
        pb_data: std::ptr::null_mut(),
    };
    let ok = if protect {
        // SAFETY: all pointers are valid for the call; out_blob is initialized.
        unsafe {
            CryptProtectData(
                &in_blob,
                std::ptr::null(),
                &entropy_blob,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
        }
    } else {
        // SAFETY: all pointers are valid for the call; out_blob is initialized.
        unsafe {
            CryptUnprotectData(
                &in_blob,
                std::ptr::null_mut(),
                &entropy_blob,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
        }
    };
    if ok == 0 || out_blob.pb_data.is_null() {
        return Err(DpapiError);
    }
    // SAFETY: out_blob.pb_data points to cb_data bytes allocated by DPAPI.
    let (result,) = unsafe {
        (std::slice::from_raw_parts(out_blob.pb_data, out_blob.cb_data as usize).to_vec(),)
    };
    // SAFETY: out_blob.pb_data was allocated by DPAPI and is freed here.
    unsafe {
        LocalFree(out_blob.pb_data as *mut c_void);
    }
    Ok(result)
}

pub fn dpapi_protect(input: &[u8]) -> Result<Vec<u8>, DpapiError> {
    dpapi_call(input, true)
}

pub fn dpapi_unprotect(input: &[u8]) -> Result<Vec<u8>, DpapiError> {
    dpapi_call(input, false)
}

#[derive(Debug)]
pub struct DpapiError;

// ---------------------------------------------------------------------------
// BCrypt SHA-256 (for DPAPI entropy)
// ---------------------------------------------------------------------------

#[link(name = "bcrypt")]
// SAFETY: bcrypt is linked at build time; the declarations match the SDK signatures.
unsafe extern "system" {
    fn BCryptOpenAlgorithmProvider(
        algorithm: *mut usize,
        alg_id: *const u16,
        implementation: *const u16,
        flags: u32,
    ) -> i32;
    fn BCryptGetProperty(
        object: usize,
        property: *const u16,
        output: *mut u8,
        output_len: u32,
        result_len: *mut u32,
        flags: u32,
    ) -> i32;
    fn BCryptCreateHash(
        algorithm: usize,
        hash: *mut usize,
        object: *mut u8,
        object_len: u32,
        secret: *const u8,
        secret_len: u32,
        flags: u32,
    ) -> i32;
    fn BCryptHashData(hash: usize, input: *const u8, input_len: u32, flags: u32) -> i32;
    fn BCryptFinishHash(hash: usize, output: *mut u8, output_len: u32, flags: u32) -> i32;
    fn BCryptDestroyHash(hash: usize) -> i32;
    fn BCryptCloseAlgorithmProvider(algorithm: usize, flags: u32) -> i32;
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn sha256_bcrypt(data: &[u8]) -> Result<Vec<u8>, DpapiError> {
    let alg_id = wide("SHA256");
    let mut algorithm: usize = 0;
    // SAFETY: alg_id is a valid NUL-terminated wide string; algorithm is initialized.
    if unsafe { BCryptOpenAlgorithmProvider(&mut algorithm, alg_id.as_ptr(), std::ptr::null(), 0) }
        != 0
    {
        return Err(DpapiError);
    }
    let prop = wide("ObjectLength");
    let mut object_len: u32 = 0;
    let mut written: u32 = 0;
    // SAFETY: prop is valid; object_len is written by BCrypt.
    let status = unsafe {
        BCryptGetProperty(
            algorithm,
            prop.as_ptr(),
            &mut object_len as *mut u32 as *mut u8,
            4,
            &mut written,
            0,
        )
    };
    if status != 0 {
        // SAFETY: algorithm was opened above.
        unsafe { BCryptCloseAlgorithmProvider(algorithm, 0) };
        return Err(DpapiError);
    }
    let mut object = vec![0u8; object_len as usize];
    let mut hash: usize = 0;
    // SAFETY: algorithm is open; object buffer is valid for object_len bytes.
    let status = unsafe {
        BCryptCreateHash(
            algorithm,
            &mut hash,
            object.as_mut_ptr(),
            object_len,
            std::ptr::null(),
            0,
            0,
        )
    };
    if status != 0 {
        // SAFETY: algorithm was opened above.
        unsafe { BCryptCloseAlgorithmProvider(algorithm, 0) };
        return Err(DpapiError);
    }
    // SAFETY: hash is valid; data is valid for data.len() bytes.
    if unsafe { BCryptHashData(hash, data.as_ptr(), data.len() as u32, 0) } != 0 {
        // SAFETY: hash and algorithm are valid.
        unsafe {
            BCryptDestroyHash(hash);
            BCryptCloseAlgorithmProvider(algorithm, 0);
        }
        return Err(DpapiError);
    }
    let mut digest = vec![0u8; 32];
    // SAFETY: hash is valid; digest is valid for 32 bytes.
    let ok = unsafe { BCryptFinishHash(hash, digest.as_mut_ptr(), digest.len() as u32, 0) } == 0;
    // SAFETY: hash and algorithm are valid.
    unsafe {
        BCryptDestroyHash(hash);
        BCryptCloseAlgorithmProvider(algorithm, 0);
    }
    if ok { Ok(digest) } else { Err(DpapiError) }
}

// ---------------------------------------------------------------------------
// Base64 STANDARD encoding/decoding (no crate dependency)
// ---------------------------------------------------------------------------

const B64_CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

#[derive(Debug)]
pub struct Base64Error;

pub fn base64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64_CHARS[(n >> 18) as usize & 0x3F] as char);
        out.push(B64_CHARS[(n >> 12) as usize & 0x3F] as char);
        if chunk.len() > 1 {
            out.push(B64_CHARS[(n >> 6) as usize & 0x3F] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(B64_CHARS[n as usize & 0x3F] as char);
        } else {
            out.push('=');
        }
    }
    out
}

pub fn base64_decode(s: &str) -> Result<Vec<u8>, Base64Error> {
    fn rev(c: u8) -> Result<u32, Base64Error> {
        B64_CHARS
            .iter()
            .position(|&x| x == c)
            .map(|p| p as u32)
            .ok_or(Base64Error)
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for chunk in bytes.chunks(4) {
        if chunk.len() < 4 {
            break;
        }
        let pad = if chunk[3] == b'=' {
            1
        } else if chunk[2] == b'=' {
            2
        } else {
            0
        };
        let d0 = rev(if chunk[0] == b'=' { b'A' } else { chunk[0] })?;
        let d1 = rev(if chunk[1] == b'=' { b'A' } else { chunk[1] })?;
        let d2 = rev(if chunk[2] == b'=' { b'A' } else { chunk[2] })?;
        let d3 = rev(if chunk[3] == b'=' { b'A' } else { chunk[3] })?;
        let n = (d0 << 18) | (d1 << 12) | (d2 << 6) | d3;
        out.push((n >> 16) as u8);
        if pad < 2 {
            out.push((n >> 8) as u8);
        }
        if pad < 1 {
            out.push(n as u8);
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Drive type (kernel32)
// ---------------------------------------------------------------------------

#[link(name = "kernel32")]
// SAFETY: kernel32 is linked at build time.
unsafe extern "system" {
    fn GetDriveTypeW(root_path: *const u16) -> u32;
}

fn drive_type_of(root: &Path) -> u32 {
    let wide: Vec<u16> = root
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    // SAFETY: wide is a valid NUL-terminated wide string.
    unsafe { GetDriveTypeW(wide.as_ptr()) }
}

// ---------------------------------------------------------------------------
// Path normalization (port of storage_security.rs)
// ---------------------------------------------------------------------------

fn absolutize(path: &str) -> Result<PathBuf, String> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return Err("Storage directory is required.".to_string());
    }
    let p = PathBuf::from(trimmed);
    let joined = if p.is_absolute() {
        p
    } else {
        std::env::current_dir().map_err(|e| e.to_string())?.join(p)
    };
    let raw = joined.to_string_lossy();
    if raw.starts_with(r"\\") {
        return Err("Storage must use a fully-qualified local file-system path.".to_string());
    }
    // Normalize: walk components to resolve `.` and `..` while preserving
    // the original path string for the root prefix so separators stay `\`.
    let mut out = PathBuf::new();
    let mut seen_root = false;
    for comp in joined.components() {
        match comp {
            Component::Prefix(prefix) => {
                out.push(prefix.as_os_str());
            }
            Component::RootDir => {
                out.push("\\");
                seen_root = true;
            }
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(name) => out.push(name),
        }
    }
    // If no root was seen (e.g. "a:b:c" where `a:` is a prefix but no `\`),
    // C# Path.GetFullPath resolves against the current directory and the
    // resulting path never resolves — C# throws IOException. Mimic by
    // returning an empty path so callers fail with the same error class.
    if !seen_root {
        return Ok(PathBuf::new());
    }
    Ok(out)
}

pub fn root_of(path: &Path) -> PathBuf {
    let mut root = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => root.push(p.as_os_str()),
            Component::RootDir => root.push("\\"),
            _ => break,
        }
    }
    root
}

pub fn reject_existing_reparse_points(full: &Path, root: &Path) -> Result<(), String> {
    let relative = full.strip_prefix(root).unwrap_or(full);
    let mut current = root.to_path_buf();
    for part in relative.components() {
        if let Component::Normal(name) = part {
            current.push(name);
            if let Ok(meta) = std::fs::symlink_metadata(&current)
                && meta.file_type().is_symlink()
            {
                return Err(format!(
                    "Storage path traverses a reparse point: {}",
                    current.display()
                ));
            }
        }
    }
    Ok(())
}

pub fn normalize_local_directory(path: &str) -> Result<PathBuf, String> {
    let full = absolutize(path)?;
    let root = root_of(&full);
    if full == root {
        return Err("A volume root cannot be used as the OpenWire data directory.".to_string());
    }
    let drive_type = drive_type_of(&root);
    if drive_type == 0 || drive_type == 4 {
        return Err("Network-backed storage is not allowed for the privileged engine.".to_string());
    }
    reject_existing_reparse_points(&full, &root)?;
    Ok(full)
}

// ---------------------------------------------------------------------------
// DACL: advapi32 + ntdll (port of native/security.rs)
// ---------------------------------------------------------------------------

#[link(name = "advapi32")]
// SAFETY: advapi32 is linked at build time; the declarations match the SDK signatures.
unsafe extern "system" {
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
// SAFETY: ntdll is linked at build time.
unsafe extern "system" {
    fn RtlAbsoluteToSelfRelativeSD(
        absolute: *mut c_void,
        self_relative: *mut c_void,
        buffer_size: *mut u32,
    ) -> i32;
}

const ACL_REVISION: u32 = 2;
const SE_FILE_OBJECT: u32 = 1;
const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
const FULL_CONTROL_MASK: u32 = 0x001F_01FF;
const ACE_FLAG_OBJECT_INHERIT: u32 = 0x01;
const ACE_FLAG_CONTAINER_INHERIT: u32 = 0x02;

fn sid_bytes(revision: u8, authority: u64, sub_auths: &[u32]) -> Vec<u8> {
    let mut bytes = vec![revision, sub_auths.len() as u8];
    bytes.extend_from_slice(&authority.to_be_bytes()[2..]);
    for sub in sub_auths {
        bytes.extend_from_slice(&sub.to_le_bytes());
    }
    bytes
}

fn sid_bytes_from_string(sid: &str) -> Option<Vec<u8>> {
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

fn system_sid() -> Vec<u8> {
    sid_bytes(1, 5, &[18])
}

fn administrators_sid() -> Vec<u8> {
    sid_bytes(1, 5, &[32, 544])
}

// ---------------------------------------------------------------------------
// Peer identity: OpenProcessToken / GetTokenInformation (port of peer_identity.rs)
// ---------------------------------------------------------------------------

const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
const TOKEN_QUERY: u32 = 0x0008;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
const TOKEN_USER: u32 = 1;
const TOKEN_ELEVATION: u32 = 20;

#[link(name = "kernel32")]
// SAFETY: kernel32 is linked at build time.
unsafe extern "system" {
    fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut c_void;
    fn CloseHandle(handle: *mut c_void) -> i32;
    fn GetLastError() -> u32;
}

#[link(name = "advapi32")]
// SAFETY: advapi32 is linked at build time.
unsafe extern "system" {
    fn OpenProcessToken(process: *mut c_void, desired_access: u32, token: *mut *mut c_void) -> i32;
    fn GetTokenInformation(
        token: *mut c_void,
        class: u32,
        buffer: *mut c_void,
        buffer_len: u32,
        return_len: *mut u32,
    ) -> i32;
}

fn current_user() -> Option<(String, bool)> {
    let pid: u32 = std::process::id();
    // SAFETY: pid is valid; process handle is closed below.
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if process.is_null() {
        return None;
    }
    // SAFETY: process is a valid handle.
    let result = read_token_info(process);
    // SAFETY: process is closed.
    unsafe {
        CloseHandle(process);
    }
    result
}

fn read_token_info(process: *mut c_void) -> Option<(String, bool)> {
    let mut token: *mut c_void = std::ptr::null_mut();
    // SAFETY: process is valid; token is written by OpenProcessToken.
    let ok = unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) };
    if ok == 0 || token.is_null() {
        return None;
    }
    let result = read_token(token);
    // SAFETY: token is closed.
    unsafe {
        CloseHandle(token);
    }
    result
}

fn read_token(token: *mut c_void) -> Option<(String, bool)> {
    // Read TOKEN_USER to get the SID.
    let mut needed: u32 = 0;
    // SAFETY: token is valid; needed is written by GetTokenInformation.
    let (ok,) = unsafe {
        (GetTokenInformation(
            token,
            TOKEN_USER,
            std::ptr::null_mut(),
            0,
            &mut needed,
        ),)
    };
    // SAFETY: ok==0 means the call failed; GetLastError is valid then.
    let err = if ok == 0 {
        // SAFETY: ok==0 means the call failed; GetLastError is valid then.
        let (last,) = unsafe { (GetLastError(),) };
        Some(last)
    } else {
        None
    };
    if needed == 0 || err == Some(ERROR_INSUFFICIENT_BUFFER) {
        return None;
    }
    let mut buffer = vec![0u8; needed as usize];
    // SAFETY: token is valid; buffer is valid for needed bytes.
    let ok = unsafe {
        GetTokenInformation(
            token,
            TOKEN_USER,
            buffer.as_mut_ptr() as *mut c_void,
            needed,
            &mut needed,
        )
    };
    if ok == 0 {
        return None;
    }
    let sid_ptr = usize::from_le_bytes(buffer[0..8].try_into().ok()?);
    if sid_ptr == 0 {
        return None;
    }
    // SAFETY: sid_ptr points to a SID with revision at offset 0, count at offset 1.
    let sid_bytes = unsafe {
        let count = *(sid_ptr as *const u8).add(1) as usize;
        let len = 8 + count * 4;
        std::slice::from_raw_parts(sid_ptr as *const u8, len).to_vec()
    };
    let sid_string = sid_to_string(&sid_bytes)?;

    // Read TOKEN_ELEVATION.
    let mut elevation_buf = [0u8; 4];
    let mut returned: u32 = 0;
    // SAFETY: token is valid; elevation_buf is valid for 4 bytes.
    let ok = unsafe {
        GetTokenInformation(
            token,
            TOKEN_ELEVATION,
            elevation_buf.as_mut_ptr() as *mut c_void,
            4,
            &mut returned,
        )
    };
    let elevated = if ok == 0 {
        false
    } else {
        i32::from_le_bytes(elevation_buf) != 0
    };

    Some((sid_string, elevated))
}

fn sid_to_string(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 8 {
        return None;
    }
    let revision = bytes[0];
    let count = bytes[1] as usize;
    if bytes.len() < 8 + count * 4 {
        return None;
    }
    let authority = bytes[2..8]
        .iter()
        .fold(0u64, |acc, b| (acc << 8) | *b as u64);
    let mut out = format!("S-{revision}-{authority}");
    for i in 0..count {
        let sub = u32::from_le_bytes(bytes[8 + i * 4..12 + i * 4].try_into().ok()?);
        out.push_str(&format!("-{sub}"));
    }
    Some(out)
}

// ---------------------------------------------------------------------------
// DACL application (port of native/security.rs)
// ---------------------------------------------------------------------------

fn build_security_descriptor(aces: &[(bool, u32, u32, Vec<u8>)]) -> Result<Vec<u8>, String> {
    const SD_OFFSET: usize = 0;
    const ACL_OFFSET: usize = 1024;
    const ACL_SIZE: usize = 4096;
    const TOTAL: usize = ACL_OFFSET + ACL_SIZE;
    let mut combined = vec![0u8; TOTAL];
    // SAFETY: combined is valid for TOTAL bytes; sd_ptr and acl_ptr are within bounds.
    let sd_ptr = unsafe { combined.as_mut_ptr().add(SD_OFFSET) };
    // SAFETY: combined is valid for TOTAL bytes; acl_ptr is within bounds.
    let acl_ptr = unsafe { combined.as_mut_ptr().add(ACL_OFFSET) };
    // SAFETY: acl_ptr is valid for ACL_SIZE bytes.
    let rc = unsafe { InitializeAcl(acl_ptr as *mut c_void, ACL_SIZE as u32, ACL_REVISION) };
    if rc == 0 {
        return Err("InitializeAcl failed (0)".to_string());
    }
    for &(is_allow, flags, mask, ref sid) in aces {
        // SAFETY: acl_ptr is valid; sid is valid for sid.len() bytes.
        let rc = unsafe {
            if is_allow {
                AddAccessAllowedAceEx(
                    acl_ptr as *mut c_void,
                    ACL_REVISION,
                    flags,
                    mask,
                    sid.as_ptr(),
                )
            } else {
                AddAccessDeniedAceEx(
                    acl_ptr as *mut c_void,
                    ACL_REVISION,
                    flags,
                    mask,
                    sid.as_ptr(),
                )
            }
        };
        if rc == 0 {
            return Err("AddAccess*Ace failed (0)".to_string());
        }
    }
    // SAFETY: sd_ptr is valid.
    let rc = unsafe { InitializeSecurityDescriptor(sd_ptr as *mut c_void, 1) };
    if rc == 0 {
        return Err("InitializeSecurityDescriptor failed (0)".to_string());
    }
    // SAFETY: sd_ptr and acl_ptr are valid.
    let (rc,) = unsafe {
        (SetSecurityDescriptorDacl(
            sd_ptr as *mut c_void,
            1,
            acl_ptr as *mut c_void,
            0,
        ),)
    };
    if rc == 0 {
        return Err("SetSecurityDescriptorDacl failed (0)".to_string());
    }
    let mut self_rel = vec![0u8; TOTAL];
    let mut size = TOTAL as u32;
    // SAFETY: sd_ptr and self_rel are valid; size is written by RtlAbsoluteToSelfRelativeSD.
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

pub fn ensure_private_directory(path: &Path) -> Result<PathBuf, String> {
    let full = normalize_local_directory(&path.to_string_lossy())?;
    std::fs::create_dir_all(&full).map_err(|e| e.to_string())?;
    reject_existing_reparse_points(&full, &root_of(&full))?;
    apply_private_dacl(&full, true)?;
    Ok(full)
}

fn apply_sd(object_name_wide: &[u16], object_type: u32, sd: &[u8]) -> Result<(), String> {
    let mut sd_copy = sd.to_vec();
    // SAFETY: object_name_wide is a valid NUL-terminated wide string; sd_copy is valid.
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

pub fn apply_private_dacl(path: &Path, is_directory: bool) -> Result<(), String> {
    let (sid, elevated) = current_user().unwrap_or_default();
    let include_current = !elevated;
    let flags = if is_directory {
        ACE_FLAG_CONTAINER_INHERIT | ACE_FLAG_OBJECT_INHERIT
    } else {
        0
    };
    let mut aces: Vec<(bool, u32, u32, Vec<u8>)> = vec![
        (true, flags, FULL_CONTROL_MASK, system_sid()),
        (true, flags, FULL_CONTROL_MASK, administrators_sid()),
    ];
    if include_current && let Some(bytes) = sid_bytes_from_string(&sid) {
        aces.push((true, flags, FULL_CONTROL_MASK, bytes));
    }
    let sd = build_security_descriptor(&aces)?;
    let name = wide(&path.to_string_lossy());
    apply_sd(&name, SE_FILE_OBJECT, &sd)
}
