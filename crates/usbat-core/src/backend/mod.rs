//! Platform storage, NTFS ACL, Restart Manager, BitLocker, and Event Log backend abstraction.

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
    fn enable_bitlocker_to_go(
        &self,
        drive_letter: char,
        cfg: &BitLockerConfig,
    ) -> Result<String, String>; // returns recovery key last4 hint
    fn set_volume_readonly(&self, drive_letter: char, readonly: bool) -> Result<(), String>;
    fn write_os_event_log(&self, event_id: &str, severity: &str, message: &str)
        -> Result<(), String>;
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
