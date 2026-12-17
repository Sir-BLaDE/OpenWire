use std::path::{Component, Path, PathBuf};

/// Validates local storage paths and applies a private Windows DACL.
/// Port of `StorageSecurity.cs` (DACL via `native::security`, SYSTEM +
/// Administrators FullControl, inheritance off, current user when
/// non-elevated; fail-closed on error like the C#).

fn absolutize(path: &str) -> Result<PathBuf, String> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return Err("Storage directory is required.".to_string());
    }
    let p = PathBuf::from(trimmed);
    let joined = if p.is_absolute() {
        p
    } else {
        std::env::current_dir()
            .map_err(|e| e.to_string())?
            .join(p)
    };
    // UNC / device paths are not local volumes.
    let raw = joined.to_string_lossy();
    if raw.starts_with(r"\\") {
        return Err("Storage must use a fully-qualified local file-system path.".to_string());
    }
    let mut out = PathBuf::new();
    for comp in joined.components() {
        match comp {
            Component::Prefix(prefix) => {
                out.push(prefix.as_os_str());
            }
            Component::RootDir => out.push(Path::new("/")),
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(name) => out.push(name),
        }
    }
    Ok(out)
}

fn root_of(path: &Path) -> PathBuf {
    let mut root = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => root.push(p.as_os_str()),
            Component::RootDir => root.push(Path::new("/")),
            _ => break,
        }
    }
    root
}

fn reject_existing_reparse_points(full: &Path, root: &Path) -> Result<(), String> {
    let relative = full.strip_prefix(root).unwrap_or(full);
    let mut current = root.to_path_buf();
    for part in relative.components() {
        if let Component::Normal(name) = part {
            current.push(name);
            if let Ok(meta) = std::fs::symlink_metadata(&current) {
                if meta.file_type().is_symlink() {
                    return Err(format!(
                        "Storage path traverses a reparse point: {}",
                        current.display()
                    ));
                }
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
        // DRIVE_NO_ROOT_DIRECTORY / DRIVE_NETWORK (mirrors the C# DriveInfo check)
        return Err("Network-backed storage is not allowed for the privileged engine.".to_string());
    }
    reject_existing_reparse_points(&full, &root)?;
    Ok(full)
}

#[link(name = "kernel32")]
extern "system" {
    fn GetDriveTypeW(root_path: *const u16) -> u32;
}

fn drive_type_of(root: &Path) -> u32 {
    let wide: Vec<u16> = root
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    unsafe { GetDriveTypeW(wide.as_ptr()) }
}

pub fn prepare_data_directory(selected_directory: &str) -> Result<PathBuf, String> {
    let selected = normalize_local_directory(selected_directory)?;
    let leaf_is_openwire = selected
        .file_name()
        .map(|n| n.to_string_lossy().eq_ignore_ascii_case("OpenWire"))
        .unwrap_or(false);
    let data_directory = if leaf_is_openwire {
        selected
    } else {
        selected.join("OpenWire")
    };
    ensure_private_directory(&data_directory)
}

pub fn ensure_private_directory(path: &Path) -> Result<PathBuf, String> {
    let full = normalize_local_directory(&path.to_string_lossy())?;
    std::fs::create_dir_all(&full).map_err(|e| e.to_string())?;
    reject_existing_reparse_points(&full, &root_of(&full))?;
    crate::native::security::apply_private_dacl(&full, true)?;
    Ok(full)
}

pub fn reject_reparse_file(path: &Path) -> Result<(), String> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(format!("Refusing reparse-point storage file: {}", path.display()));
        }
    }
    Ok(())
}

pub fn ensure_private_file(path: &Path) -> Result<(), String> {
    if !path.exists() {
        return Ok(());
    }
    reject_reparse_file(path)?;
    crate::native::security::apply_private_dacl(path, false)
}

fn random_hex32() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let mut x = nanos ^ ((std::process::id() as u64) << 32) ^ 0x9E37_79B9_7F4A_7C15;
    let mut out = String::with_capacity(32);
    for _ in 0..4 {
        // xorshift64*
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        let v = x.wrapping_mul(0x2545_F491_4F6C_DD1D);
        out.push_str(&format!("{v:08x}"));
    }
    out
}

pub fn write_private_text_file_atomic(path: &Path, contents: &str) -> Result<(), String> {
    let dir = path.parent().ok_or("Storage file path has no parent directory.")?;
    let directory = ensure_private_directory(dir)?;
    let file_name = path
        .file_name()
        .ok_or("Storage file path has no file name.")?
        .to_string_lossy()
        .into_owned();
    let final_path = directory.join(&file_name);
    reject_reparse_file(&final_path)?;
    let temp_path = directory.join(format!(".{file_name}.{}.tmp", random_hex32()));
    let result = (|| -> Result<(), String> {
        use std::io::Write;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        let mut file = opts.open(&temp_path).map_err(|e| e.to_string())?;
        file.write_all(contents.as_bytes()).map_err(|e| e.to_string())?;
        file.sync_all().map_err(|e| e.to_string())?;
        drop(file);
        ensure_private_file(&temp_path)?;
        std::fs::rename(&temp_path, &final_path).map_err(|e| e.to_string())?;
        ensure_private_file(&final_path)?;
        Ok(())
    })();
    if temp_path.exists() {
        let _ = std::fs::remove_file(&temp_path);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_rejects_root_empty_and_unc() {
        assert!(normalize_local_directory("").is_err());
        assert!(normalize_local_directory("   ").is_err());
        assert!(normalize_local_directory(r"\\server\share\OpenWire").is_err());
        assert!(normalize_local_directory("C:\\").is_err());
        let ok = normalize_local_directory("C:\\Data\\OpenWire").unwrap();
        assert!(ok.ends_with("OpenWire"));
    }

    #[test]
    fn prepare_adds_openwire_leaf() {
        let base = std::env::temp_dir().join("ow-sec-test");
        let dir = prepare_data_directory(&base.to_string_lossy()).unwrap();
        assert!(dir.ends_with("OpenWire"));
        assert!(dir.is_dir());
        let again = prepare_data_directory(&dir.to_string_lossy()).unwrap();
        assert_eq!(again, dir);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn atomic_write_roundtrip() {
        let dir = std::env::temp_dir().join("ow-sec-atomic");
        let target = dir.join("note.txt");
        write_private_text_file_atomic(&target, "hello").unwrap();
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "hello");
        write_private_text_file_atomic(&target, "bye").unwrap();
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "bye");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
