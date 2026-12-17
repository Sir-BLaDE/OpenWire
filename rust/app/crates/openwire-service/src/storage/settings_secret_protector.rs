//! DPAPI protection for secrets embedded in the persisted settings document.
//! Port of `SettingsSecretProtector.cs` (prefix `"dpapi:v1:"`, entropy
//! SHA256("OpenWire.Settings.VirusTotalApiKey.v1"), CurrentUser scope).
//! Implemented with direct FFI to crypt32/bcrypt (no `windows` crate), so
//! values stay interchangeable with the C# build on the same user profile.

const PREFIX: &str = "dpapi:v1:";
const ENTROPY_TEXT: &[u8] = b"OpenWire.Settings.VirusTotalApiKey.v1";

pub fn is_protected(value: &str) -> bool {
    value.starts_with(PREFIX)
}

pub fn protect(plaintext: &str) -> String {
    if plaintext.is_empty() {
        return String::new();
    }
    match dpapi_protect(plaintext.as_bytes()) {
        Ok(bytes) => {
            use base64::{engine::general_purpose::STANDARD, Engine as _};
            format!("{PREFIX}{}", STANDARD.encode(bytes))
        }
        Err(_) => plaintext.to_string(),
    }
}

pub fn unprotect(persisted: &str) -> String {
    if persisted.is_empty() {
        return String::new();
    }
    if !is_protected(persisted) {
        return persisted.to_string();
    }
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    let Ok(bytes) = STANDARD.decode(persisted[PREFIX.len()..].as_bytes()) else {
        return String::new();
    };
    match dpapi_unprotect(&bytes) {
        Ok(plain) => String::from_utf8_lossy(&plain).into_owned(),
        Err(_) => String::new(),
    }
}

#[repr(C)]
struct DataBlob {
    cb_data: u32,
    pb_data: *mut u8,
}

#[link(name = "crypt32")]
extern "system" {
    fn CryptProtectData(
        data_in: *const DataBlob,
        description: *const u16,
        entropy: *const DataBlob,
        reserved: *mut std::ffi::c_void,
        prompt: *mut std::ffi::c_void,
        flags: u32,
        data_out: *mut DataBlob,
    ) -> i32;
    fn CryptUnprotectData(
        data_in: *const DataBlob,
        description: *mut *const u16,
        entropy: *const DataBlob,
        reserved: *mut std::ffi::c_void,
        prompt: *mut std::ffi::c_void,
        flags: u32,
        data_out: *mut DataBlob,
    ) -> i32;
}

#[link(name = "kernel32")]
extern "system" {
    fn LocalFree(memory: *mut std::ffi::c_void) -> *mut std::ffi::c_void;
}

const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x01;

fn dpapi_call(
    input: &[u8],
    protect: bool,
) -> Result<Vec<u8>, ()> {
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
        return Err(());
    }
    let result = unsafe {
        std::slice::from_raw_parts(out_blob.pb_data, out_blob.cb_data as usize).to_vec()
    };
    unsafe {
        LocalFree(out_blob.pb_data as *mut std::ffi::c_void);
    }
    Ok(result)
}

fn dpapi_protect(input: &[u8]) -> Result<Vec<u8>, ()> {
    dpapi_call(input, true)
}

fn dpapi_unprotect(input: &[u8]) -> Result<Vec<u8>, ()> {
    dpapi_call(input, false)
}

#[link(name = "bcrypt")]
extern "system" {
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

/// Streaming SHA-256 via BCrypt (for hashing large files without loading
/// them whole). DigestLength is not queryable on the provider handle; the
/// SHA-256 digest is 32 bytes.
pub(crate) struct Sha256Bcrypt {
    algorithm: usize,
    hash: usize,
    object: Vec<u8>,
    finished: bool,
}

impl Sha256Bcrypt {
    pub(crate) fn new() -> Result<Self, ()> {
        unsafe {
            let alg_id = wide("SHA256");
            let mut algorithm: usize = 0;
            if BCryptOpenAlgorithmProvider(&mut algorithm, alg_id.as_ptr(), std::ptr::null(), 0) != 0 {
                return Err(());
            }
            let prop = wide("ObjectLength");
            let mut object_len: u32 = 0;
            let mut written: u32 = 0;
            let status = BCryptGetProperty(
                algorithm,
                prop.as_ptr(),
                &mut object_len as *mut u32 as *mut u8,
                4,
                &mut written,
                0,
            );
            if status != 0 {
                BCryptCloseAlgorithmProvider(algorithm, 0);
                return Err(());
            }
            let mut object = vec![0u8; object_len as usize];
            let mut hash: usize = 0;
            let status = BCryptCreateHash(
                algorithm,
                &mut hash,
                object.as_mut_ptr(),
                object_len,
                std::ptr::null(),
                0,
                0,
            );
            if status != 0 {
                BCryptCloseAlgorithmProvider(algorithm, 0);
                return Err(());
            }
            Ok(Self {
                algorithm,
                hash,
                object,
                finished: false,
            })
        }
    }

    pub(crate) fn update(&self, data: &[u8]) -> Result<(), ()> {
        if unsafe { BCryptHashData(self.hash, data.as_ptr(), data.len() as u32, 0) } == 0 {
            Ok(())
        } else {
            Err(())
        }
    }

    pub(crate) fn finish(mut self) -> Result<Vec<u8>, ()> {
        let mut digest = vec![0u8; 32];
        let ok = unsafe {
            BCryptFinishHash(self.hash, digest.as_mut_ptr(), digest.len() as u32, 0) == 0
        };
        self.finished = true;
        if ok {
            Ok(digest)
        } else {
            Err(())
        }
    }
}

impl Drop for Sha256Bcrypt {
    fn drop(&mut self) {
        unsafe {
            if self.hash != 0 {
                BCryptDestroyHash(self.hash);
            }
            if self.algorithm != 0 {
                BCryptCloseAlgorithmProvider(self.algorithm, 0);
            }
        }
        let _ = self.finished;
        let _ = &self.object;
    }
}

pub(crate) fn sha256_bcrypt(data: &[u8]) -> Result<Vec<u8>, ()> {
    let hasher = Sha256Bcrypt::new()?;
    hasher.update(data)?;
    hasher.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_known_vector() {
        // Vector for the entropy text, cross-checkable with any SHA-256 tool.
        let digest = sha256_bcrypt(ENTROPY_TEXT).unwrap();
        assert_eq!(digest.len(), 32);
        let empty = sha256_bcrypt(b"").unwrap();
        let hex: String = empty.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn protect_unprotect_roundtrip() {
        let protected = protect("my-api-key");
        assert!(protected.starts_with("dpapi:v1:"), "got: {protected}");
        assert!(is_protected(&protected));
        assert_eq!(unprotect(&protected), "my-api-key");
        // Legacy plaintext passes through; garbage protected value -> empty.
        assert_eq!(unprotect("legacy-plain"), "legacy-plain");
        assert_eq!(unprotect("dpapi:v1:not-base64!!!"), "");
        assert_eq!(protect(""), "");
        assert_eq!(unprotect(""), "");
    }
}
