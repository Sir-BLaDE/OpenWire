//! The Rust port of `src/OpenWire.Core/Util/ByteFormatter.cs`.
#![forbid(unsafe_code)]

const SIZE_UNITS: [&str; 6] = ["B", "KB", "MB", "GB", "TB", "PB"];
const BIT_UNITS: [&str; 4] = ["bps", "Kbps", "Mbps", "Gbps"];
// .NET custom formats round to 15 significant digits first, then half-away.
fn format_value(value: f64, decimals: usize) -> String {
    if value.is_nan() {
        return "NaN".into();
    }
    if value.is_infinite() {
        return if value > 0.0 {
            "Infinity".into()
        } else {
            "-Infinity".into()
        };
    }
    let sci = format!("{:e}", value.abs());
    let (mantissa, exp_str) = sci.split_once('e').unwrap_or((sci.as_str(), "0"));
    let mut exp10: i32 = exp_str.parse().unwrap_or(0);
    let mut digits: Vec<char> = mantissa.chars().filter(|c| *c != '.').collect();
    if digits.len() > 15 {
        let round_up = digits[15] >= '5';
        digits.truncate(15);
        if round_up && increment(&mut digits) {
            digits.clear();
            digits.push('1');
            exp10 += 1;
        }
    }
    while digits.len() > 1 && digits[digits.len() - 1] == '0' {
        digits.pop();
    }
    let point = exp10 + 1;
    let mut int_digits: Vec<char> = Vec::new();
    let mut frac: Vec<char> = Vec::new();
    if point > 0 {
        for i in 0..point {
            int_digits.push(digits.get(i as usize).copied().unwrap_or('0'));
        }
        frac.extend(digits.iter().skip(point as usize));
    } else {
        int_digits.push('0');
        frac.extend(std::iter::repeat_n('0', (-point) as usize));
        frac.extend(digits.iter());
    }
    if frac.len() > decimals {
        let round_up = frac[decimals] >= '5';
        frac.truncate(decimals);
        if round_up {
            int_digits.extend(frac.iter());
            if increment(&mut int_digits) {
                int_digits.insert(0, '1');
            }
            frac = int_digits.split_off(int_digits.len() - decimals);
        }
    }
    frac.resize(decimals, '0');
    let int_str: String = int_digits.iter().collect();
    let frac_str: String = frac.iter().collect();
    let sign = if value.is_sign_negative() { "-" } else { "" };
    if decimals > 0 {
        format!("{sign}{int_str}.{frac_str}")
    } else {
        format!("{sign}{int_str}")
    }
}
fn increment(digits: &mut [char]) -> bool {
    for i in (0..digits.len()).rev() {
        if digits[i] < '9' {
            digits[i] =
                char::from_digit(digits[i].to_digit(10).unwrap_or(0) + 1, 10).unwrap_or('0');
            return false;
        }
        digits[i] = '0';
    }
    true
}
fn scale(mut value: f64, base: f64, units: usize) -> (f64, usize) {
    let mut unit = 0usize;
    while value >= base && unit < units - 1 {
        value /= base;
        unit += 1;
    }
    (value, unit)
}
fn decimals(value: f64, unit: usize) -> usize {
    match (unit, value >= 100.0, value >= 10.0) {
        (0, _, _) | (_, true, _) => 0,
        (_, _, true) => 1,
        _ => 2,
    }
}
pub fn bytes(bytes: i64) -> Result<String, String> {
    let (value, unit) = scale(bytes as f64, 1024.0, SIZE_UNITS.len());
    let decimals = decimals(value, unit);
    Ok(format!(
        "{} {}",
        format_value(value, decimals),
        SIZE_UNITS[unit]
    ))
}
pub fn rate(bytes_per_second: f64) -> Result<String, String> {
    Ok(format!(
        "{}/s",
        bytes(bytes_per_second.round_ties_even() as i64)?
    ))
}
pub fn bit_rate(bytes_per_second: f64) -> Result<String, String> {
    let (bits, unit) = scale(bytes_per_second * 8.0, 1000.0, BIT_UNITS.len());
    let decimals = decimals(bits, 1);
    Ok(format!(
        "{} {}",
        format_value(bits, decimals),
        BIT_UNITS[unit]
    ))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bytes_scales_by_1024() {
        assert_eq!(bytes(0).unwrap(), "0 B");
        assert_eq!(bytes(512).unwrap(), "512 B");
        assert_eq!(bytes(1024).unwrap(), "1.00 KB");
        assert_eq!(bytes(1536).unwrap(), "1.50 KB");
        assert_eq!(bytes(10 * 1024).unwrap(), "10.0 KB");
        assert_eq!(bytes(100 * 1024).unwrap(), "100 KB");
    }
    #[test]
    fn rate_and_bit_rate() {
        assert_eq!(rate(2.5).unwrap(), "2 B/s");
        assert_eq!(rate(3.5).unwrap(), "4 B/s");
        assert_eq!(rate(0.0).unwrap(), "0 B/s");
        assert_eq!(bit_rate(0.0).unwrap(), "0.00 bps");
        assert_eq!(bit_rate(125.0).unwrap(), "1.00 Kbps");
        assert_eq!(bit_rate(1_250_000.0).unwrap(), "10.0 Mbps");
    }
    #[test]
    fn dotnet_format_semantics() {
        assert_eq!(format_value(2.675, 2), "2.68");
        assert_eq!(format_value(0.125, 2), "0.13");
        assert_eq!(format_value(2.5, 0), "3");
        assert_eq!(format_value(16.235, 1), "16.2");
        assert_eq!(format_value(9007199254740992.0, 0), "9007199254740990");
        assert_eq!(format_value(f64::INFINITY, 0), "Infinity");
        assert_eq!(format_value(f64::NEG_INFINITY, 2), "-Infinity");
        assert_eq!(format_value(f64::NAN, 2), "NaN");
        assert_eq!(bytes(i64::MIN).unwrap(), "-9223372036854780000 B");
    }
}
