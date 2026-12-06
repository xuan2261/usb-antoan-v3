//! Platform storage, NTFS ACL, Restart Manager, BitLocker, and Event Log backend abstraction.

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::acl::AclTargetSpec;
use crate::model::{BitLockerConfig, DriveInfo, FormatMode, LockingProcess};

pub mod mock;
#[cfg(windows)]
pub mod win32;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VolumeFsInfo {
    pub filesystem: String,
    pub persistent_acls: bool,
    pub volume_label: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectiveAccessProbe {
    pub root_everyone_can_list: bool,
    pub root_everyone_can_write: bool,
    pub data_everyone_can_write: bool,
    pub data_everyone_can_delete_self: bool,
    pub data_everyone_can_execute: bool,
    pub recycle_bin_everyone_blocked: bool,
    pub svi_everyone_blocked: bool,
    #[serde(default)]
    pub volume_readonly: bool,
}

pub trait SystemBackend: Send + Sync {
    fn is_elevated_admin(&self) -> Result<bool, String>;
    fn enumerate_drives(&self) -> Result<Vec<DriveInfo>, String>;
    fn lock_and_dismount_volume(&self, drive_letter: char) -> Result<(), Vec<LockingProcess>>;
    fn format_ntfs(
        &self,
        drive_letter: char,
        label: &str,
        mode: FormatMode,
        on_percent: &mut dyn FnMut(u8),
    ) -> Result<(), (u32, String)>;
    fn get_volume_fs_info(&self, drive_letter: char) -> Result<VolumeFsInfo, String>;
    fn create_directory(&self, drive_letter: char, rel_path: &str) -> Result<(), String>;
    fn write_file(&self, drive_letter: char, rel_path: &str, content: &[u8]) -> Result<(), String>;
    fn read_file(&self, drive_letter: char, rel_path: &str) -> Result<Vec<u8>, String>;
    fn list_root_entries(&self, drive_letter: char) -> Result<Vec<String>, String>;
    fn apply_acl_spec(&self, drive_letter: char, spec: &AclTargetSpec) -> Result<(), String>;
    fn read_sddl(&self, drive_letter: char, rel_path: &str) -> Result<String, String>;
    fn probe_effective_access(
        &self,
        drive_letter: char,
        data_dir: &str,
    ) -> Result<EffectiveAccessProbe, String>;
    fn is_non_reparse_directory(&self, _path: &Path) -> Result<bool, String> {
        Ok(false)
    }
    fn enable_bitlocker_to_go(
        &self,
        drive_letter: char,
        cfg: &BitLockerConfig,
    ) -> Result<String, String>; // returns recovery key last4 hint
    fn set_volume_readonly(&self, drive_letter: char, readonly: bool) -> Result<(), String>;
    fn write_os_event_log(&self, event_id: &str, severity: &str, message: &str)
        -> Result<(), String>;
    fn acquire_provision_lock(&self) -> Result<Box<dyn std::any::Any>, String> {
        Ok(Box::new(()))
    }
}

/// Return the platform-native `SystemBackend`:
/// - On Windows: `Win32Backend` (real Win32 IOCTLs, `fmifs.dll` FormatEx, Restart Manager, SDDL ACLs, Event Log).
/// - On non-Windows hosts (Linux CI / unit / CLI dry-run demo): `MockBackend` empty/demo instance.
pub fn default_backend() -> Box<dyn SystemBackend> {
    #[cfg(windows)]
    {
        Box::new(win32::Win32Backend::new())
    }
    #[cfg(not(windows))]
    {
        Box::new(mock::MockBackend::new_demo())
    }
}

/// Extract a 48-digit BitLocker recovery password (`\d{6}-\d{6}-\d{6}-\d{6}-\d{6}-\d{6}-\d{6}-\d{6}`)
/// from `manage-bde -on` stdout (returns `None` if absent or malformed).
pub fn parse_bitlocker_recovery_password(stdout: &str) -> Option<String> {
    for raw_tok in stdout.split_whitespace() {
        let tok = raw_tok.trim_matches(|c: char| !c.is_ascii_digit() && c != '-');
        if tok.len() == 55 {
            let mut segs = tok.split('-');
            let valid = (0..8).all(|_| {
                segs.next()
                    .is_some_and(|s| s.len() == 6 && s.bytes().all(|b| b.is_ascii_digit()))
            }) && segs.next().is_none();
            if valid {
                return Some(tok.to_string());
            }
        }
    }
    None
}

/// Strip Windows verbatim `\\?\` prefix for drive-letter comparison.
fn strip_verbatim_drive_prefix(s: &str) -> &str {
    s.strip_prefix(r"\\?\").unwrap_or(s)
}

/// Pre-validate BitLocker recovery receipt path before formatting/encrypting:
/// - rejects paths on `target_drive_letter` (both raw `X:` and canonicalized parent!)
/// - canonicalizes parent directory (fail-closed if missing)
/// - rejects existing symlinks or directory targets
/// - optionally test-creates and removes a probe file in the canonical parent directory
pub fn prevalidate_bitlocker_save_path(
    save_path_raw: &str,
    target_drive_letter: char,
    write_probe: bool,
) -> Result<std::path::PathBuf, String> {
    use std::fs::{self, OpenOptions};
    use std::path::Path;

    let trimmed = save_path_raw.trim();
    if trimmed.is_empty() {
        return Err("Thiếu đường dẫn lưu BitLocker Recovery Key.".to_string());
    }

    let target_upper = target_drive_letter.to_ascii_uppercase();
    let raw_check = strip_verbatim_drive_prefix(trimmed);
    let raw_bytes = raw_check.as_bytes();
    if raw_bytes.len() >= 2
        && (raw_bytes[0] as char).to_ascii_uppercase() == target_upper
        && raw_bytes[1] == b':'
    {
        return Err(format!(
            "Đường dẫn lưu BitLocker Recovery Key không được nằm trên chính USB đích ({}:).",
            target_upper
        ));
    }

    let save_path = Path::new(trimmed);
    if let Ok(meta) = fs::symlink_metadata(save_path) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "Đường dẫn lưu BitLocker Recovery Key '{}' là liên kết tượng trưng (symlink) không hợp lệ.",
                trimmed
            ));
        }
        if meta.is_dir() {
            return Err(format!(
                "Đường dẫn lưu BitLocker Recovery Key '{}' là thư mục, không phải tệp.",
                trimmed
            ));
        }
    }

    let raw_parent = save_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let canon_parent = fs::canonicalize(raw_parent).map_err(|e| {
        format!(
            "Thư mục lưu BitLocker Recovery Key '{}' không tồn tại hoặc không thể truy cập: {}",
            raw_parent.display(),
            e
        )
    })?;

    let canon_str = canon_parent.to_string_lossy();
    let canon_clean = strip_verbatim_drive_prefix(&canon_str);
    let canon_bytes = canon_clean.as_bytes();
    if canon_bytes.len() >= 2
        && (canon_bytes[0] as char).to_ascii_uppercase() == target_upper
        && canon_bytes[1] == b':'
    {
        return Err(format!(
            "Thư mục lưu BitLocker Recovery Key sau chuẩn hóa nằm trên chính USB đích ({}:) — đã chặn!",
            target_upper
        ));
    }

    let fname = save_path
        .file_name()
        .filter(|n| !n.is_empty())
        .ok_or_else(|| "Đường dẫn lưu BitLocker Recovery Key thiếu tên tệp hợp lệ.".to_string())?;
    let validated_path = canon_parent.join(fname);

    if write_probe {
        let probe_name = format!(".usbat_bl_probe_{}.tmp", std::process::id());
        let probe_path = canon_parent.join(probe_name);
        let probe_res = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&probe_path);
        match probe_res {
            Ok(f) => {
                drop(f);
                let _ = fs::remove_file(&probe_path);
            }
            Err(e) => {
                return Err(format!(
                    "Không thể ghi thử vào thư mục lưu BitLocker Recovery Key '{}': {}",
                    canon_parent.display(),
                    e
                ));
            }
        }
    }

    Ok(validated_path)
}
