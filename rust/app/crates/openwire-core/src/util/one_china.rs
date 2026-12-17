/// .NET ToUpperInvariant simple case mapping (see gated port one-china-rs).
fn upper_invariant(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if c == '\u{0131}' {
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

pub fn display_code(iso: &str) -> String {
    match upper_invariant(iso).as_str() {
        "TW" => "CN-TW".to_string(),
        "HK" => "CN-HK".to_string(),
        "MO" => "CN-MO".to_string(),
        _ => iso.to_string(),
    }
}

pub fn display_name(iso: &str, fallback: &str) -> String {
    match upper_invariant(iso).as_str() {
        "TW" => "Taiwan, China".to_string(),
        "HK" => "Hong Kong, China".to_string(),
        "MO" => "Macao, China".to_string(),
        _ => {
            if !fallback.is_empty() {
                fallback.to_string()
            } else {
                iso.to_string()
            }
        }
    }
}

pub fn flag_code(iso: &str) -> String {
    let upper = upper_invariant(iso);
    let stripped = upper.strip_prefix("CN-").unwrap_or(&upper);
    if stripped == "TW" {
        "CN".to_string()
    } else {
        stripped.to_string()
    }
}
