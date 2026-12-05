//! Strict input validation and ambiguity-free Crockford Base32 CSPRNG generator
//! for `DATA_XXXXXXXX` directory names, NTFS volume labels, and 2-step confirmation.

use rand::rngs::OsRng;
use rand::RngCore;

/// Unambiguous Crockford-derived alphabet strictly excluding `0`, `O`, `1`, `I`, `L`, and `U`
/// (30 symbols; 240 = 30 * 8 enables rejection-sampled zero-modulo-bias generation).
const UNAMBIGUOUS_ALPHABET: &[u8; 30] = b"23456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Windows DOS reserved device names (case-insensitive, with or without extension).
const WINDOWS_RESERVED_DEVICES: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "CLOCK$", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7",
    "COM8", "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// Reserved Windows/system/tool directory and file names forbidden as `DATA_*` target.
const FORBIDDEN_SYSTEM_NAMES: &[&str] = &[
    "RECYCLER",
    "$RECYCLE.BIN",
    "SYSTEM VOLUME INFORMATION",
    "AUTORUN.INF",
    "ATTT.ICO",
    "USBAT-MANIFEST.JSON",
    "USBAT-MANIFEST.SIG",
    "MTEXT.BIN",
    "INF.BIN",
];

/// Generate a cryptographically random `DATA_XXXXXXXX` directory name using OS CSPRNG
/// (`BCryptGenRandom` on Windows / `getrandom` on Linux) with zero visually ambiguous chars (`0/O/1/I/L`).
pub fn generate_data_dir_name() -> String {
    let mut out = String::with_capacity(13);
    out.push_str("DATA_");

    let mut buf = [0u8; 32];
    let mut generated = 0usize;
    let limit = (256usize / UNAMBIGUOUS_ALPHABET.len()) * UNAMBIGUOUS_ALPHABET.len(); // 240

    while generated < 8 {
        OsRng.fill_bytes(&mut buf);
        for &byte in &buf {
            if (byte as usize) < limit {
                let idx = (byte as usize) % UNAMBIGUOUS_ALPHABET.len();
                out.push(UNAMBIGUOUS_ALPHABET[idx] as char);
                generated += 1;
                if generated == 8 {
                    break;
                }
            }
        }
    }

    out
}

/// Strictly validate a user-provided or generated data directory name (`DATA_*`).
///
/// Rejects empty values, path traversal (`..`), Windows forbidden path characters
/// (`\ / : * ? " < > |`), control/whitespace chars, Windows reserved device names
/// (`CON/PRN/AUX/NUL/COM1-9/LPT1-9`), and protected system/tool names
/// (`RECYCLER`, `$RECYCLE.BIN`, `System Volume Information`).
pub fn validate_data_dir_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.trim().is_empty() {
        return Err("Tên thư mục dữ liệu không được để trống.".to_string());
    }

    if name != name.trim() {
        return Err("Tên thư mục dữ liệu không được chứa khoảng trắng ở đầu hoặc cuối.".to_string());
    }

    if name.ends_with('.') || name.starts_with('.') {
        return Err("Tên thư mục dữ liệu không được bắt đầu hoặc kết thúc bằng dấu chấm '.'.".to_string());
    }

    if name.contains("..") {
        return Err("Tên thư mục dữ liệu không được chứa chuỗi di chuyển đường dẫn ('..').".to_string());
    }

    // Explicit Windows forbidden path & shell characters check
    const FORBIDDEN_CHARS: &[char] = &['\\', '/', ':', '*', '?', '"', '<', '>', '|'];
    if let Some(bad) = name.chars().find(|c| FORBIDDEN_CHARS.contains(c) || c.is_control()) {
        return Err(format!(
            "Tên thư mục dữ liệu chứa ký tự cấm của Windows hoặc ký tự điều khiển: '{:?}'.",
            bad
        ));
    }

    let upper = name.to_ascii_uppercase();

    // Reject reserved system / tool folder & file names before generic whitelist check
    if FORBIDDEN_SYSTEM_NAMES.contains(&upper.as_str()) {
        return Err(format!(
            "Tên '{}' trùng với thư mục/tệp hệ thống được bảo vệ và không được phép dùng làm thư mục dữ liệu.",
            name
        ));
    }

    // Reject Windows reserved device names (including dotted forms like "CON.txt")
    let stem = upper.split('.').next().unwrap_or(upper.as_str());
    if WINDOWS_RESERVED_DEVICES.contains(&stem) {
        return Err(format!(
            "Tên '{}' là tên thiết bị bảo lưu của Windows (CON/PRN/AUX/NUL/COM/LPT) và không hợp lệ.",
            name
        ));
    }

    // Enforce length bounds [3..=32]
    let len = name.len();
    if !(3..=32).contains(&len) {
        return Err(format!(
            "Độ dài tên thư mục dữ liệu phải từ 3 đến 32 ký tự ASCII (hiện tại: {}).",
            len
        ));
    }

    // Strict ASCII whitelist: starts with alphanumeric, rest [A-Za-z0-9_-]
    let mut chars = name.chars();
    if let Some(first) = chars.next() {
        if !first.is_ascii_alphanumeric() {
            return Err("Tên thư mục dữ liệu phải bắt đầu bằng chữ cái hoặc chữ số ASCII.".to_string());
        }
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err(
            "Tên thư mục dữ liệu chỉ được phép chứa ký tự ASCII [A-Za-z0-9_-] (không dấu cách, không ký tự đặc biệt)."
                .to_string(),
        );
    }

    Ok(())
}

/// Strictly validate an NTFS Volume Label (<= 32 Unicode / UTF-16 code units,
/// non-empty, no control characters, no shell metacharacters `& | ; ^ % "`).
pub fn validate_volume_label(label: &str) -> Result<(), String> {
    if label.is_empty() || label.trim().is_empty() {
        return Err("Nhãn USB (Volume Label) không được để trống.".to_string());
    }

    let char_count = label.chars().count();
    let utf16_len = label.encode_utf16().count();
    if char_count > 32 || utf16_len > 32 {
        return Err(format!(
            "Nhãn USB vượt quá giới hạn tối đa 32 ký tự của hệ thống tệp NTFS (hiện tại: {} ký tự).",
            char_count
        ));
    }

    // Block control chars, shell metacharacters, and Windows path separators
    const BLOCKED_LABEL_CHARS: &[char] = &[
        '&', '|', ';', '^', '%', '"', '\'', '`', '$', '<', '>', '*', '?', '\\', '/', ':',
    ];

    for c in label.chars() {
        if c.is_control() {
            return Err("Nhãn USB không được chứa ký tự điều khiển (control characters).".to_string());
        }
        if BLOCKED_LABEL_CHARS.contains(&c) {
            return Err(format!(
                "Nhãn USB chứa ký tự không an toàn hoặc ký tự điều hướng shell: '{}'.",
                c
            ));
        }
    }

    Ok(())
}

/// Verify explicit 2-step destructive confirmation drive letter matches the selected target drive.
pub fn validate_confirmation_drive(target: char, confirmed: char) -> Result<(), String> {
    let t = target.to_ascii_uppercase();
    let c = confirmed.to_ascii_uppercase();

    if !t.is_ascii_alphabetic() {
        return Err(format!("Ký tự ổ đĩa đích không hợp lệ: '{}'.", target));
    }
    if !c.is_ascii_alphabetic() {
        return Err("Chưa nhập ký tự ổ đĩa xác nhận hợp lệ (A-Z).".to_string());
    }
    if t != c {
        return Err(format!(
            "Ký tự ổ đĩa xác nhận '{}:' không khớp với ổ đĩa đích đã chọn '{}:'. Đã hủy thao tác để bảo vệ dữ liệu.",
            c, t
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_names_exclude_ambiguous_characters() {
        const AMBIGUOUS: &[char] = &['0', 'O', '1', 'I', 'L'];
        for _ in 0..2000 {
            let name = generate_data_dir_name();
            assert!(name.starts_with("DATA_"));
            assert_eq!(name.len(), 13);
            let suffix = &name[5..];
            for ch in suffix.chars() {
                assert!(!AMBIGUOUS.contains(&ch), "Found ambiguous char {} in {}", ch, name);
            }
            assert!(validate_data_dir_name(&name).is_ok());
        }
    }

    #[test]
    fn label_allows_vietnamese_unicode_within_32_chars() {
        assert!(validate_volume_label("USB An Toàn v3.0").is_ok());
        assert!(validate_volume_label("USB_ANTOAN").is_ok());
        assert!(validate_volume_label("A&whoami").is_err());
        assert!(validate_volume_label("%PATH%").is_err());
        assert!(validate_volume_label(&"A".repeat(33)).is_err());
    }
}
