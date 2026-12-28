//! Sizes and counts as text, the same everywhere in Vigil.

/// 1536 -> "1.5 KB" (binary units, as Explorer shows them).
pub fn format_size(size: f64) -> String {
    let mut value = size;
    for unit in ["bytes", "KB", "MB", "GB", "TB"] {
        if value.abs() < 1024.0 || unit == "TB" {
            return if unit == "bytes" {
                format!("{} {unit}", grouped(&format!("{value:.0}")))
            } else {
                format!("{} {unit}", grouped(&format!("{value:.1}")))
            };
        }
        value /= 1024.0;
    }
    String::new()
}

/// "1234567.8" -> "1,234,567.8".
fn grouped(number: &str) -> String {
    let (sign, rest) = number.strip_prefix('-').map_or(("", number), |r| ("-", r));
    let (int, frac) = rest.split_once('.').map_or((rest, None), |(i, f)| (i, Some(f)));
    let mut grouped = String::new();
    for (index, ch) in int.chars().enumerate() {
        if index > 0 && (int.len() - index) % 3 == 0 {
            grouped.push(',');
        }
        grouped.push(ch);
    }
    match frac {
        Some(frac) => format!("{sign}{grouped}.{frac}"),
        None => format!("{sign}{grouped}"),
    }
}

/// 1234567 -> "1,234,567".
pub fn thousands(value: u64) -> String {
    grouped(&value.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_sizes() {
        assert_eq!(format_size(512.0), "512 bytes");
        assert_eq!(format_size(1536.0), "1.5 KB");
        assert_eq!(format_size(3.0 * 1024f64.powi(3)), "3.0 GB");
        assert_eq!(format_size(5.0 * 1024f64.powi(5)), "5,120.0 TB");
        assert_eq!(thousands(1_234_567), "1,234,567");
        assert_eq!(thousands(12), "12");
    }
}
