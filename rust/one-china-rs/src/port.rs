//! The Rust port of `src/OpenWire.Core/Util/OneChina.cs`.
#![forbid(unsafe_code)]

/// .NET `ToUpperInvariant` simple case mapping per character: chars whose full
/// uppercase is multi-char (ß, ﬀ, ...) stay unchanged in .NET, unlike Rust.
fn upper_invariant(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if c == '\u{0131}' {
            // .NET ToUpperInvariant leaves dotless ı unchanged; Rust maps it to 'I'.
            out.push(c);
            continue;
        }
        let mut iter = c.to_uppercase();
        match (iter.next(), iter.next()) {
            (Some(up), None) => out.push(up),
            _ => out.push(c),
        }
    }
    out
}

/// Port of `DisplayCode` (`OneChina.cs:12`).
pub fn display_code(iso: Option<String>) -> Result<String, String> {
    let raw = iso.as_deref().unwrap_or("");
    let upper = upper_invariant(raw);
    Ok(match upper.as_str() {
        "TW" => "CN-TW".to_string(),
        "HK" => "CN-HK".to_string(),
        "MO" => "CN-MO".to_string(),
        _ => raw.to_string(),
    })
}

/// Port of `DisplayName` (`OneChina.cs:21`).
pub fn display_name(iso: Option<String>, fallback: Option<String>) -> Result<String, String> {
    let raw = iso.as_deref().unwrap_or("");
    let upper = upper_invariant(raw);
    Ok(match upper.as_str() {
        "TW" => "Taiwan, China".to_string(),
        "HK" => "Hong Kong, China".to_string(),
        "MO" => "Macao, China".to_string(),
        _ => match fallback.as_deref() {
            Some(f) if !f.is_empty() => f.to_string(),
            _ => raw.to_string(),
        },
    })
}

/// Port of `FlagCode` (`OneChina.cs:33`).
pub fn flag_code(iso: Option<String>) -> Result<String, String> {
    let upper = upper_invariant(iso.as_deref().unwrap_or(""));
    let stripped = upper.strip_prefix("CN-").unwrap_or(&upper);
    Ok(if stripped == "TW" {
        "CN".to_string()
    } else {
        stripped.to_string()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_code_normalizes_one_china() {
        assert_eq!(display_code(Some("TW".into())).unwrap(), "CN-TW");
        assert_eq!(display_code(Some("hk".into())).unwrap(), "CN-HK");
        assert_eq!(display_code(Some("MO".into())).unwrap(), "CN-MO");
        assert_eq!(display_code(Some("us".into())).unwrap(), "us");
        assert_eq!(display_code(None).unwrap(), "");
        assert_eq!(display_code(Some("".into())).unwrap(), "");
    }

    #[test]
    fn display_name_and_flag_code() {
        assert_eq!(
            display_name(Some("TW".into()), Some("Taiwan".into())).unwrap(),
            "Taiwan, China"
        );
        assert_eq!(
            display_name(Some("DE".into()), Some("Germany".into())).unwrap(),
            "Germany"
        );
        assert_eq!(
            display_name(Some("DE".into()), Some("".into())).unwrap(),
            "DE"
        );
        assert_eq!(display_name(None, None).unwrap(), "");
        assert_eq!(flag_code(Some("TW".into())).unwrap(), "CN");
        assert_eq!(flag_code(Some("CN-TW".into())).unwrap(), "CN");
        assert_eq!(flag_code(Some("cn-tw".into())).unwrap(), "CN");
        assert_eq!(flag_code(Some("US".into())).unwrap(), "US");
        assert_eq!(flag_code(None).unwrap(), "");
        assert_eq!(flag_code(Some("ılık ırmak".into())).unwrap(), "ıLıK ıRMAK");
    }
}
