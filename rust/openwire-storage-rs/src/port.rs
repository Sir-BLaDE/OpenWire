//! The Rust port of `src/OpenWire.Service/Storage/`.
//!
//! Replace each `unimplemented!` with the port of the source function. Return `Err` where
//! the source throws or raises: the caller gets an error there too. After changing a
//! signature, run `rust-anything refresh` to regenerate the bindings. `rust-anything diff` checks
//! behavior against what the source recorded.

#![forbid(unsafe_code)]

/// Port of `IsProtected` (`src/OpenWire.Service/Storage/SettingsSecretProtector.cs:13`).
pub fn is_protected(value: String) -> Result<bool, String> {
    Ok(value.starts_with(crate::native::PREFIX))
}

/// Port of `Protect` (`src/OpenWire.Service/Storage/SettingsSecretProtector.cs:16`).
pub fn protect(plaintext: Option<String>) -> Result<String, String> {
    let text = plaintext.unwrap_or_default();
    if text.is_empty() {
        return Ok(String::new());
    }
    match crate::native::dpapi_protect(text.as_bytes()) {
        Ok(bytes) => {
            let b64 = crate::native::base64_encode(&bytes);
            Ok(format!("{}{}", crate::native::PREFIX, b64))
        }
        Err(_) => Ok(text),
    }
}

/// Port of `Unprotect` (`src/OpenWire.Service/Storage/SettingsSecretProtector.cs:31`).
pub fn unprotect(persisted: Option<String>) -> Result<String, String> {
    let text = persisted.unwrap_or_default();
    if text.is_empty() {
        return Ok(String::new());
    }
    if !text.starts_with(crate::native::PREFIX) {
        return Ok(text);
    }
    let encoded = &text[crate::native::PREFIX.len()..];
    let Ok(bytes) = crate::native::base64_decode(encoded) else {
        return Ok(String::new());
    };
    match crate::native::dpapi_unprotect(&bytes) {
        Ok(plain) => Ok(String::from_utf8_lossy(&plain).into_owned()),
        Err(_) => Ok(String::new()),
    }
}

/// Port of `PrepareDataDirectory` (`src/OpenWire.Service/Storage/StorageSecurity.cs:11`).
pub fn prepare_data_directory(selected_directory: String) -> Result<String, String> {
    let selected = crate::native::normalize_local_directory(&selected_directory)?;
    let leaf_is_openwire = selected
        .file_name()
        .map(|n| n.to_string_lossy().eq_ignore_ascii_case("OpenWire"))
        .unwrap_or(false);
    let data_directory = if leaf_is_openwire {
        selected
    } else {
        selected.join("OpenWire")
    };
    crate::native::ensure_private_directory(&data_directory)?;
    Ok(data_directory.to_string_lossy().into_owned())
}

/// Port of `EnsurePrivateDirectory` (`src/OpenWire.Service/Storage/StorageSecurity.cs:53`).
pub fn ensure_private_directory(path: String) -> Result<String, String> {
    let full = crate::native::normalize_local_directory(&path)?;
    std::fs::create_dir_all(&full).map_err(|e| e.to_string())?;
    crate::native::reject_existing_reparse_points(&full, &crate::native::root_of(&full))?;
    crate::native::apply_private_dacl(&full, true)?;
    Ok(full.to_string_lossy().into_owned())
}
