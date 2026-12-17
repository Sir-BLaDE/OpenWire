use std::ffi::c_void;

#[link(name = "crypt32")]
extern "system" {
    fn CryptQueryObject(
        object_type: u32,
        object: *const c_void,
        content_flags: u32,
        format_flags: u32,
        flags: u32,
        encoding_type: *mut u32,
        content_type: *mut u32,
        format_type: *mut u32,
        store: *mut *mut c_void,
        msg: *mut *mut c_void,
        context: *mut *mut c_void,
    ) -> i32;
    fn CryptMsgClose(msg: *mut c_void);
    fn CryptMsgGetParam(
        msg: *mut c_void,
        param_type: u32,
        index: u32,
        data: *mut c_void,
        data_len: *mut u32,
    ) -> i32;
    fn CertCreateCertificateContext(
        encoding_type: u32,
        cert_encoded: *const u8,
        cert_encoded_len: u32,
    ) -> *mut c_void;
    fn CertFreeCertificateContext(cert_context: *mut c_void) -> i32;
    fn CertGetNameStringW(
        cert_context: *mut c_void,
        name_type: u32,
        flags: u32,
        type_para: *mut c_void,
        name: *mut u16,
        name_len: *mut u32,
    ) -> u32;
}

#[link(name = "kernel32")]
extern "system" {
    fn LocalAlloc(flags: u32, bytes: usize) -> *mut c_void;
    fn LocalFree(memory: *mut c_void) -> *mut c_void;
}

const CERT_QUERY_OBJECT_FILE: u32 = 1;
const CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED: u32 = 1 << 10;
const CERT_QUERY_FORMAT_FLAG_BINARY: u32 = 1 << 1;
const CMSG_SIGNER_COUNT_PARAM: u32 = 5;
const CMSG_SIGNER_INFO_PARAM: u32 = 6;
const CMSG_CERT_COUNT_PARAM: u32 = 11;
const CMSG_CERT_PARAM: u32 = 12;
const X509_ASN_ENCODING: u32 = 1;
const CERT_NAME_RDN_TYPE: u32 = 2;

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Data blob view (cbData u32, padding, pbData ptr) at a byte offset.
fn blob_at(base: *const u8, offset: usize) -> (usize, *const u8) {
    unsafe {
        let cb = u32::from_ne_bytes(
            std::ptr::read(base.add(offset) as *const [u8; 4]),
        ) as usize;
        let pb = std::ptr::read(base.add(offset + 8) as *const *const u8);
        (cb, pb)
    }
}

fn bytes_equal(a: *const u8, a_len: usize, b: *const u8, b_len: usize) -> bool {
    if a_len != b_len {
        return false;
    }
    if a_len == 0 {
        return true;
    }
    unsafe { std::slice::from_raw_parts(a, a_len) == std::slice::from_raw_parts(b, b_len) }
}

/// Returns the subject DN of the Authenticode signer certificate embedded in
/// the file at `path`, or None when the file carries no embedded signature
/// (mirrors `X509Certificate.CreateFromSignedFile` succeeding/failing).
pub fn signer_subject_dn(path: &str) -> Option<String> {
    let wide_name = wide(path);
    let mut msg: *mut c_void = std::ptr::null_mut();
    let ok = unsafe {
        CryptQueryObject(
            CERT_QUERY_OBJECT_FILE,
            wide_name.as_ptr() as *const c_void,
            CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
            CERT_QUERY_FORMAT_FLAG_BINARY,
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut msg,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 || msg.is_null() {
        return None;
    }
    let dn = signer_subject_dn_from_msg(msg);
    unsafe {
        CryptMsgClose(msg);
    }
    dn
}

fn msg_param_count(msg: *mut c_void, param_type: u32) -> Option<u32> {
    let mut count: u32 = 0;
    let mut size: u32 = std::mem::size_of::<u32>() as u32;
    let ok = unsafe {
        CryptMsgGetParam(
            msg,
            param_type,
            0,
            &mut count as *mut u32 as *mut c_void,
            &mut size,
        )
    };
    if ok == 0 {
        None
    } else {
        Some(count)
    }
}

/// Fetch a CryptMsg param into a LocalAlloc buffer the caller must LocalFree.
/// Returns (buffer, byte length written).
fn msg_param_buffer(msg: *mut c_void, param_type: u32, index: u32) -> Option<(*mut u8, usize)> {
    let mut size: u32 = 0;
    let ok = unsafe { CryptMsgGetParam(msg, param_type, index, std::ptr::null_mut(), &mut size) };
    if ok == 0 || size == 0 {
        return None;
    }
    let buffer = unsafe { LocalAlloc(0, size as usize) } as *mut u8;
    if buffer.is_null() {
        return None;
    }
    let ok = unsafe { CryptMsgGetParam(msg, param_type, index, buffer as *mut c_void, &mut size) };
    if ok == 0 {
        unsafe {
            LocalFree(buffer as *mut c_void);
        }
        return None;
    }
    Some((buffer, size as usize))
}

fn free_local(ptr: *mut u8) {
    if !ptr.is_null() {
        unsafe {
            LocalFree(ptr as *mut c_void);
        }
    }
}

fn signer_subject_dn_from_msg(msg: *mut c_void) -> Option<String> {
    let signer_count = msg_param_count(msg, CMSG_SIGNER_COUNT_PARAM)?;
    if signer_count == 0 {
        return None;
    }
    let (signer_info, _signer_info_len) = msg_param_buffer(msg, CMSG_SIGNER_INFO_PARAM, 0)?;
    // CMSG_SIGNER_INFO (x64): Issuer blob @8, SerialNumber blob @24.
    let (issuer_len, issuer_ptr) = blob_at(signer_info, 8);
    let (serial_len, serial_ptr) = blob_at(signer_info, 24);

    let cert_count = msg_param_count(msg, CMSG_CERT_COUNT_PARAM).unwrap_or(0);
    let mut result: Option<String> = None;
    for index in 0..cert_count {
        let Some((cert_blob, cert_len)) = msg_param_buffer(msg, CMSG_CERT_PARAM, index) else {
            continue;
        };
        // CMSG_CERT_PARAM returns the encoded certificate bytes directly.
        let cert_ptr = cert_blob;
        let ctx = unsafe { CertCreateCertificateContext(X509_ASN_ENCODING, cert_ptr, cert_len as u32) };
        if !ctx.is_null() {
            // CERT_CONTEXT pCertInfo ptr at offset 24; CERT_INFO serial @8, issuer @48.
            let p_cert_info = unsafe { std::ptr::read(ctx.add(24) as *const *const u8) };
            if !p_cert_info.is_null() {
                let (cert_serial_len, cert_serial_ptr) = blob_at(p_cert_info, 8);
                let (cert_issuer_len, cert_issuer_ptr) = blob_at(p_cert_info, 48);
                if bytes_equal(cert_issuer_ptr, cert_issuer_len, issuer_ptr, issuer_len)
                    && bytes_equal(cert_serial_ptr, cert_serial_len, serial_ptr, serial_len)
                {
                    result = cert_subject_dn(ctx);
                }
            }
            unsafe {
                CertFreeCertificateContext(ctx);
            }
        }
        free_local(cert_blob);
        if result.is_some() {
            break;
        }
    }
    free_local(signer_info);
    result
}

fn cert_subject_dn(ctx: *mut c_void) -> Option<String> {
    let mut size: u32 = 0;
    let written = unsafe {
        CertGetNameStringW(
            ctx,
            CERT_NAME_RDN_TYPE,
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut size,
        )
    };
    // With a null buffer the required length (incl. terminator) is returned.
    let capacity = if size > 0 { size } else { written };
    if capacity == 0 {
        return None;
    }
    let mut buffer = vec![0u16; capacity as usize];
    size = capacity;
    let written = unsafe {
        CertGetNameStringW(
            ctx,
            CERT_NAME_RDN_TYPE,
            0,
            std::ptr::null_mut(),
            buffer.as_mut_ptr(),
            &mut size,
        )
    };
    if written == 0 {
        return None;
    }
    buffer.truncate(written as usize);
    let text = String::from_utf16_lossy(&buffer);
    Some(text.trim_matches('\0').to_string())
}

/// Extract `CN=...` from an X.500 subject DN (port of `ExtractCommonName`).
pub fn extract_common_name(distinguished_name: &str) -> String {
    for part in distinguished_name.split(',') {
        let part = part.trim();
        if part.len() >= 3 && part[..3].eq_ignore_ascii_case("CN=") {
            return part[3..].trim_matches('"').to_string();
        }
    }
    distinguished_name.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kernel32_is_signed_by_microsoft() {
        let dn = signer_subject_dn(r"C:\Windows\System32\kernel32.dll")
            .expect("kernel32 has an embedded signature");
        let cn = extract_common_name(&dn);
        assert!(cn.to_lowercase().contains("microsoft"), "CN={cn} DN={dn}");
    }

    #[test]
    fn unsigned_binary_has_no_signer() {
        let exe = std::env::current_exe().unwrap();
        assert!(signer_subject_dn(&exe.to_string_lossy()).is_none());
        assert!(signer_subject_dn(r"C:\nonexistent\nope.dll").is_none());
    }

    #[test]
    fn cn_extraction() {
        assert_eq!(
            extract_common_name("CN=Microsoft Windows, O=Microsoft Corporation, C=US"),
            "Microsoft Windows"
        );
        assert_eq!(extract_common_name("O=No CN Org"), "O=No CN Org");
        assert_eq!(extract_common_name("cn=\"Quoted Name\", O=X"), "Quoted Name");
    }
}
