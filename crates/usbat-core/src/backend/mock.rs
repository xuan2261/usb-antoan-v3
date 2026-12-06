//! Stateful in-memory `MockBackend` with deterministic fault injection for testing all
//! provisioning, safety guard, ACL, tamper detection, and failure cascade scenarios (`SC-01`..`SC-34`).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Mutex;

use crate::acl::{evaluate_effective_access_from_sddls, AclTargetSpec};
use crate::backend::{EffectiveAccessProbe, SystemBackend, VolumeFsInfo};
use crate::model::{BitLockerConfig, BusType, DriveInfo, FormatMode, LockingProcess};

const DEFAULT_UNHARDENED_NTFS_SDDL: &str =
    "O:S-1-5-32-544G:S-1-5-32-544D:(A;OICI;FA;;;S-1-1-0)(A;OICI;FA;;;S-1-5-18)(A;OICI;FA;;;S-1-5-32-544)";

#[derive(Debug, Clone)]
pub struct MockFaultConfig {
    pub is_admin: bool,
    pub lock_fail_processes: Option<Vec<LockingProcess>>,
    pub format_error: Option<(u32, String)>,
    /// Simulate silent format failure leaving the drive on a non-NTFS filesystem (e.g. `"FAT32"`).
    pub format_silent_leave_fs: Option<String>,
    pub unplug_at_create_dir: bool,
    pub unplug_at_write_file: bool,
    pub unplug_on_file_name: Option<String>,
    /// Simulate truncated 0-byte file write (tests SC-25 read-back verification).
    pub truncate_write_file_name: Option<String>,
    pub unplug_at_acl: bool,
    /// Fail `apply_acl_spec` when `spec.relative_path` matches (or `"*"` for any target).
    pub acl_fail_target: Option<String>,
    /// Silently corrupt Root SDDL right after Root ACL application (tests ERR-14 Post-Flight Auto-Verify gate).
    pub post_lock_corrupt_root_sddl: Option<String>,
    pub bitlocker_error: Option<String>,
    pub set_readonly_error: Option<String>,
    pub event_log_error: Option<String>,
}

impl Default for MockFaultConfig {
    fn default() -> Self {
        Self {
            is_admin: true,
            lock_fail_processes: None,
            format_error: None,
            format_silent_leave_fs: None,
            unplug_at_create_dir: false,
            unplug_at_write_file: false,
            unplug_on_file_name: None,
            truncate_write_file_name: None,
            unplug_at_acl: false,
            acl_fail_target: None,
            post_lock_corrupt_root_sddl: None,
            bitlocker_error: None,
            set_readonly_error: None,
            event_log_error: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct MockVolumeState {
    pub drive_info: DriveInfo,
    pub fs_info: VolumeFsInfo,
    pub dirs: BTreeSet<String>,
    pub reparse_dirs: BTreeSet<String>,
    pub files: BTreeMap<String, Vec<u8>>,
    pub acls: BTreeMap<String, AclTargetSpec>,
    pub raw_sddl_overrides: BTreeMap<String, String>,
    pub readonly_volume: bool,
    pub bitlocker_enabled: bool,
}

impl MockVolumeState {
    pub fn from_drive(drive: DriveInfo) -> Self {
        let persistent_acls = drive.current_filesystem.eq_ignore_ascii_case("NTFS");
        let fs_info = VolumeFsInfo {
            filesystem: drive.current_filesystem.clone(),
            persistent_acls,
            volume_label: drive.current_label.clone(),
        };
        let mut dirs = BTreeSet::new();
        dirs.insert(String::new());

        let mut raw_sddl_overrides = BTreeMap::new();
        if persistent_acls {
            raw_sddl_overrides.insert(String::new(), DEFAULT_UNHARDENED_NTFS_SDDL.to_string());
        }

        Self {
            drive_info: drive,
            fs_info,
            dirs,
            reparse_dirs: BTreeSet::new(),
            files: BTreeMap::new(),
            acls: BTreeMap::new(),
            raw_sddl_overrides,
            readonly_volume: false,
            bitlocker_enabled: false,
        }
    }
}

#[derive(Debug, Default)]
struct MockInner {
    volumes: BTreeMap<char, MockVolumeState>,
    faults: MockFaultConfig,
    event_logs: Vec<(String, String, String)>,
}

pub struct MockBackend {
    inner: Mutex<MockInner>,
}

impl Default for MockBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl MockBackend {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(MockInner {
                volumes: BTreeMap::new(),
                faults: MockFaultConfig::default(),
                event_logs: Vec::new(),
            }),
        }
    }

    /// Demo instance returned by `default_backend()` on non-Windows hosts so CLI `inspect` works cleanly.
    pub fn new_demo() -> Self {
        Self::new()
    }

    pub fn with_drives(drives: Vec<DriveInfo>) -> Self {
        let backend = Self::new();
        for d in drives {
            backend.add_drive(d);
        }
        backend
    }

    /// Construct a standard clean 32 GiB Removable USB Flash fixture for tests.
    pub fn sample_removable_usb(drive_letter: char) -> DriveInfo {
        let letter = drive_letter.to_ascii_uppercase();
        DriveInfo {
            drive_letter: letter,
            volume_guid: format!(
                "\\\\?\\Volume{{11111111-2222-3333-4444-{:012}}}",
                letter as u32
            ),
            physical_disk_number: 2,
            bus_type: BusType::Usb,
            removable_media: true,
            incurs_seek_penalty: false,
            size_bytes: 32 * 1024 * 1024 * 1024,
            vendor: "SanDisk".to_string(),
            model: "Ultra USB 3.0".to_string(),
            vid_pid: "0781:5581".to_string(),
            serial_number: format!("4C5300012345{:02X}", letter as u8),
            current_label: "SANDISK32".to_string(),
            current_filesystem: "FAT32".to_string(),
            partition_count: 1,
            is_system_or_boot: false,
            has_pagefile_or_hiber: false,
            is_writable: true,
            bitlocker_locked: false,
            existing_file_count: Some(0),
            existing_used_bytes: Some(0),
        }
    }

    pub fn add_drive(&self, drive: DriveInfo) {
        let mut guard = self.inner.lock().expect("MockBackend mutex poisoned");
        let letter = drive.drive_letter.to_ascii_uppercase();
        guard
            .volumes
            .insert(letter, MockVolumeState::from_drive(drive));
    }

    pub fn remove_drive(&self, drive_letter: char) {
        let mut guard = self.inner.lock().expect("MockBackend mutex poisoned");
        guard
            .volumes
            .remove(&drive_letter.to_ascii_uppercase());
    }

    pub fn swap_drive(&self, new_drive: DriveInfo) {
        self.add_drive(new_drive);
    }

    pub fn set_faults(&self, faults: MockFaultConfig) {
        let mut guard = self.inner.lock().expect("MockBackend mutex poisoned");
        guard.faults = faults;
    }

    pub fn modify_faults<F: FnOnce(&mut MockFaultConfig)>(&self, f: F) {
        let mut guard = self.inner.lock().expect("MockBackend mutex poisoned");
        f(&mut guard.faults);
    }

    /// Simulate plugging the USB into Linux/macOS/WinPE (NTFS ACLs bypassed!) and adding a file at Root.
    pub fn simulate_linux_offline_add_file(
        &self,
        drive_letter: char,
        rel_path: &str,
        content: &[u8],
    ) {
        let mut guard = self.inner.lock().expect("MockBackend mutex poisoned");
        if let Some(vol) = guard.volumes.get_mut(&drive_letter.to_ascii_uppercase()) {
            vol.files
                .insert(normalize_rel_path(rel_path), content.to_vec());
        }
    }

    /// Simulate Linux/macOS/WinPE offline modification of an existing file (e.g., `AUTORUN.INF` or `usbat-manifest.json`).
    pub fn simulate_linux_offline_modify_file(
        &self,
        drive_letter: char,
        rel_path: &str,
        content: &[u8],
    ) {
        self.simulate_linux_offline_add_file(drive_letter, rel_path, content);
    }

    /// Inject a tampered or Orphan-SID SDDL directly onto a path (simulating `SC-18` or `SC-28`).
    pub fn inject_sddl(&self, drive_letter: char, rel_path: &str, sddl: &str) {
        let mut guard = self.inner.lock().expect("MockBackend mutex poisoned");
        if let Some(vol) = guard.volumes.get_mut(&drive_letter.to_ascii_uppercase()) {
            let key = normalize_rel_path(rel_path);
            vol.raw_sddl_overrides.insert(key, sddl.to_string());
        }
    }

    /// Inject a simulated reparse point / junction directory for VerifyEngine testing (`CHK-09`).
    pub fn inject_reparse_dir(&self, drive_letter: char, rel_path: &str) {
        let mut guard = self.inner.lock().expect("MockBackend mutex poisoned");
        if let Some(vol) = guard.volumes.get_mut(&drive_letter.to_ascii_uppercase()) {
            let key = normalize_rel_path(rel_path);
            vol.dirs.insert(key.clone());
            vol.reparse_dirs.insert(key);
        }
    }

    /// Inject a volume label override directly (simulating post-provision label tampering).
    pub fn inject_volume_label(&self, drive_letter: char, label: &str) {
        let mut guard = self.inner.lock().expect("MockBackend mutex poisoned");
        if let Some(vol) = guard.volumes.get_mut(&drive_letter.to_ascii_uppercase()) {
            vol.fs_info.volume_label = label.to_string();
            vol.drive_info.current_label = label.to_string();
        }
    }

    /// Inject a hardware serial number override directly without wiping files/manifest (simulating cloned manifest onto another USB).
    pub fn inject_serial_number(&self, drive_letter: char, serial: &str) {
        let mut guard = self.inner.lock().expect("MockBackend mutex poisoned");
        if let Some(vol) = guard.volumes.get_mut(&drive_letter.to_ascii_uppercase()) {
            vol.drive_info.serial_number = serial.to_string();
        }
    }

    pub fn volume_readonly(&self, drive_letter: char) -> bool {
        let guard = self.inner.lock().expect("MockBackend mutex poisoned");
        guard
            .volumes
            .get(&drive_letter.to_ascii_uppercase())
            .map(|v| v.readonly_volume)
            .unwrap_or(false)
    }

    pub fn event_logs(&self) -> Vec<(String, String, String)> {
        let guard = self.inner.lock().expect("MockBackend mutex poisoned");
        guard.event_logs.clone()
    }
}

fn normalize_rel_path(rel_path: &str) -> String {
    rel_path
        .trim()
        .trim_start_matches(['\\', '/'])
        .replace('/', "\\")
}

fn lookup_sddl(vol: &MockVolumeState, rel_path: &str) -> Option<String> {
    let key = normalize_rel_path(rel_path);
    if let Some(override_sddl) = vol.raw_sddl_overrides.get(&key) {
        return Some(override_sddl.clone());
    }
    if let Some(spec) = vol.acls.get(&key) {
        return Some(spec.sddl.clone());
    }
    if vol.fs_info.persistent_acls && (vol.dirs.contains(&key) || vol.files.contains_key(&key)) {
        return Some(DEFAULT_UNHARDENED_NTFS_SDDL.to_string());
    }
    None
}

impl SystemBackend for MockBackend {
    fn is_elevated_admin(&self) -> Result<bool, String> {
        let guard = self.inner.lock().expect("MockBackend mutex poisoned");
        Ok(guard.faults.is_admin)
    }

    fn enumerate_drives(&self) -> Result<Vec<DriveInfo>, String> {
        let guard = self.inner.lock().expect("MockBackend mutex poisoned");
        Ok(guard
            .volumes
            .values()
            .map(|v| v.drive_info.clone())
            .collect())
    }

    fn lock_and_dismount_volume(&self, drive_letter: char) -> Result<(), Vec<LockingProcess>> {
        let guard = self.inner.lock().expect("MockBackend mutex poisoned");
        let letter = drive_letter.to_ascii_uppercase();
        if !guard.volumes.contains_key(&letter) {
            return Err(vec![LockingProcess {
                pid: 0,
                name: "DEVICE_MISSING".to_string(),
                description: format!("Ổ đĩa {}: không còn kết nối.", letter),
            }]);
        }
        if let Some(ref procs) = guard.faults.lock_fail_processes {
            return Err(procs.clone());
        }
        Ok(())
    }

    fn format_ntfs(
        &self,
        drive_letter: char,
        label: &str,
        _mode: FormatMode,
        on_percent: &mut dyn FnMut(u8),
    ) -> Result<(), (u32, String)> {
        let mut guard = self.inner.lock().expect("MockBackend mutex poisoned");
        let letter = drive_letter.to_ascii_uppercase();

        if let Some((code, ref msg)) = guard.faults.format_error {
            return Err((code, msg.clone()));
        }

        let silent_fs = guard.faults.format_silent_leave_fs.clone();
        let Some(vol) = guard.volumes.get_mut(&letter) else {
            return Err((1167, format!("Ổ đĩa {}: không còn tồn tại (unplugged).", letter)));
        };

        if !vol.drive_info.is_writable {
            return Err((19, "ERROR_WRITE_PROTECT: Media chống ghi phần cứng.".to_string()));
        }

        on_percent(10);
        on_percent(40);
        on_percent(75);

        if let Some(leftover_fs) = silent_fs {
            // Silent format failure: format claims Ok(()) without converting volume to NTFS!
            vol.fs_info.filesystem = leftover_fs.clone();
            vol.fs_info.persistent_acls = leftover_fs.eq_ignore_ascii_case("NTFS");
            vol.drive_info.current_filesystem = leftover_fs;
            on_percent(100);
            return Ok(());
        }

        // Clean format to NTFS 3.1 wiping all old files, dirs, and stale ACLs (idempotent re-hardening!)
        vol.dirs.clear();
        vol.dirs.insert(String::new());
        vol.reparse_dirs.clear();
        vol.files.clear();
        vol.acls.clear();
        vol.raw_sddl_overrides.clear();
        vol.raw_sddl_overrides
            .insert(String::new(), DEFAULT_UNHARDENED_NTFS_SDDL.to_string());
        vol.readonly_volume = false;
        vol.bitlocker_enabled = false;

        vol.fs_info = VolumeFsInfo {
            filesystem: "NTFS".to_string(),
            persistent_acls: true,
            volume_label: label.to_string(),
        };
        vol.drive_info.current_filesystem = "NTFS".to_string();
        vol.drive_info.current_label = label.to_string();
        vol.drive_info.bitlocker_locked = false;
        vol.drive_info.existing_file_count = Some(0);
        vol.drive_info.existing_used_bytes = Some(0);

        on_percent(100);
        Ok(())
    }

    fn get_volume_fs_info(&self, drive_letter: char) -> Result<VolumeFsInfo, String> {
        let guard = self.inner.lock().expect("MockBackend mutex poisoned");
        let letter = drive_letter.to_ascii_uppercase();
        guard
            .volumes
            .get(&letter)
            .map(|v| v.fs_info.clone())
            .ok_or_else(|| format!("ERROR_DEVICE_NOT_CONNECTED: Không tìm thấy ổ đĩa {}:", letter))
    }

    fn create_directory(&self, drive_letter: char, rel_path: &str) -> Result<(), String> {
        let mut guard = self.inner.lock().expect("MockBackend mutex poisoned");
        let letter = drive_letter.to_ascii_uppercase();
        if guard.faults.unplug_at_create_dir {
            guard.volumes.remove(&letter);
            return Err(format!(
                "ERROR_DEVICE_NOT_CONNECTED (1167): USB {}: bị rút đột ngột khi tạo thư mục '{}'.",
                letter, rel_path
            ));
        }
        let vol = guard
            .volumes
            .get_mut(&letter)
            .ok_or_else(|| format!("ERROR_DEVICE_NOT_CONNECTED: Ổ đĩa {}: không tồn tại.", letter))?;
        let key = normalize_rel_path(rel_path);
        vol.dirs.insert(key);
        Ok(())
    }

    fn write_file(&self, drive_letter: char, rel_path: &str, content: &[u8]) -> Result<(), String> {
        let mut guard = self.inner.lock().expect("MockBackend mutex poisoned");
        let letter = drive_letter.to_ascii_uppercase();
        let key = normalize_rel_path(rel_path);

        let should_unplug = guard.faults.unplug_at_write_file
            || guard
                .faults
                .unplug_on_file_name
                .as_deref()
                .map(|n| n.eq_ignore_ascii_case(&key))
                .unwrap_or(false);
        if should_unplug {
            guard.volumes.remove(&letter);
            return Err(format!(
                "ERROR_DEVICE_NOT_CONNECTED (1167): USB {}: mất kết nối khi đang ghi tệp '{}'.",
                letter, key
            ));
        }

        let should_truncate = guard
            .faults
            .truncate_write_file_name
            .as_deref()
            .map(|n| n.eq_ignore_ascii_case(&key))
            .unwrap_or(false);

        let vol = guard
            .volumes
            .get_mut(&letter)
            .ok_or_else(|| format!("ERROR_DEVICE_NOT_CONNECTED: Ổ đĩa {}: không tồn tại.", letter))?;
        if should_truncate {
            vol.files.insert(key, Vec::new());
        } else {
            vol.files.insert(key, content.to_vec());
        }
        Ok(())
    }

    fn read_file(&self, drive_letter: char, rel_path: &str) -> Result<Vec<u8>, String> {
        let guard = self.inner.lock().expect("MockBackend mutex poisoned");
        let letter = drive_letter.to_ascii_uppercase();
        let key = normalize_rel_path(rel_path);
        let vol = guard
            .volumes
            .get(&letter)
            .ok_or_else(|| format!("ERROR_DEVICE_NOT_CONNECTED: Ổ đĩa {}: không tồn tại.", letter))?;
        vol.files
            .get(&key)
            .cloned()
            .ok_or_else(|| format!("ERROR_FILE_NOT_FOUND: Không tìm thấy tệp '{}:\\{}'.", letter, key))
    }

    fn list_root_entries(&self, drive_letter: char) -> Result<Vec<String>, String> {
        let guard = self.inner.lock().expect("MockBackend mutex poisoned");
        let letter = drive_letter.to_ascii_uppercase();
        let vol = guard
            .volumes
            .get(&letter)
            .ok_or_else(|| format!("ERROR_DEVICE_NOT_CONNECTED: Ổ đĩa {}: không tồn tại.", letter))?;

        let mut entries = BTreeSet::new();
        for dir in &vol.dirs {
            if !dir.is_empty() && !dir.contains('\\') {
                entries.insert(dir.clone());
            }
        }
        for file in vol.files.keys() {
            if !file.is_empty() && !file.contains('\\') {
                entries.insert(file.clone());
            }
        }
        Ok(entries.into_iter().collect())
    }

    fn apply_acl_spec(&self, drive_letter: char, spec: &AclTargetSpec) -> Result<(), String> {
        let mut guard = self.inner.lock().expect("MockBackend mutex poisoned");
        let letter = drive_letter.to_ascii_uppercase();
        let key = normalize_rel_path(&spec.relative_path);

        if guard.faults.unplug_at_acl {
            guard.volumes.remove(&letter);
            return Err(format!(
                "ERROR_DEVICE_NOT_CONNECTED (1167): USB {}: bị rút đột ngột khi áp dụng NTFS ACL.",
                letter
            ));
        }

        if let Some(ref fail_target) = guard.faults.acl_fail_target {
            if fail_target == "*" || fail_target.eq_ignore_ascii_case(&key) {
                return Err(format!(
                    "Injected ACL failure on '{}:\\{}' (ERROR_ACCESS_DENIED).",
                    letter, key
                ));
            }
        }

        let corrupt_root = if key.is_empty() {
            guard.faults.post_lock_corrupt_root_sddl.clone()
        } else {
            None
        };

        let vol = guard
            .volumes
            .get_mut(&letter)
            .ok_or_else(|| format!("ERROR_DEVICE_NOT_CONNECTED: Ổ đĩa {}: không tồn tại.", letter))?;

        if !vol.fs_info.persistent_acls {
            return Err(format!(
                "Hệ thống tệp '{}' trên {}: không hỗ trợ NTFS Persistent ACLs.",
                vol.fs_info.filesystem, letter
            ));
        }

        if !key.is_empty() && !vol.dirs.contains(&key) && !vol.files.contains_key(&key) {
            return Err(format!(
                "ERROR_FILE_NOT_FOUND: Đối tượng '{}:\\{}' chưa tồn tại khi áp ACL.",
                letter, key
            ));
        }

        vol.raw_sddl_overrides.remove(&key);
        vol.acls.insert(key.clone(), spec.clone());
        if let Some(corrupted) = corrupt_root {
            vol.raw_sddl_overrides.insert(key, corrupted);
        }
        Ok(())
    }

    fn read_sddl(&self, drive_letter: char, rel_path: &str) -> Result<String, String> {
        let guard = self.inner.lock().expect("MockBackend mutex poisoned");
        let letter = drive_letter.to_ascii_uppercase();
        let vol = guard
            .volumes
            .get(&letter)
            .ok_or_else(|| format!("ERROR_DEVICE_NOT_CONNECTED: Ổ đĩa {}: không tồn tại.", letter))?;
        lookup_sddl(vol, rel_path).ok_or_else(|| {
            format!(
                "Không đọc được Security Descriptor (SDDL) cho '{}:\\{}'.",
                letter, rel_path
            )
        })
    }

    fn probe_effective_access(
        &self,
        drive_letter: char,
        data_dir: &str,
    ) -> Result<EffectiveAccessProbe, String> {
        let guard = self.inner.lock().expect("MockBackend mutex poisoned");
        let letter = drive_letter.to_ascii_uppercase();
        let vol = guard
            .volumes
            .get(&letter)
            .ok_or_else(|| format!("ERROR_DEVICE_NOT_CONNECTED: Ổ đĩa {}: không tồn tại.", letter))?;

        let root_sddl = lookup_sddl(vol, "").unwrap_or_default();
        let data_sddl = lookup_sddl(vol, data_dir).unwrap_or_default();
        let recycle_sddl = lookup_sddl(vol, "$RECYCLE.BIN").unwrap_or_default();
        let svi_sddl = lookup_sddl(vol, "System Volume Information").unwrap_or_default();

        Ok(evaluate_effective_access_from_sddls(
            &root_sddl,
            &data_sddl,
            &recycle_sddl,
            &svi_sddl,
            vol.readonly_volume,
        ))
    }

    fn is_non_reparse_directory(&self, path: &Path) -> Result<bool, String> {
        let guard = self.inner.lock().expect("MockBackend mutex poisoned");
        let raw = path.to_string_lossy();
        let trimmed = raw.trim().strip_prefix(r"\\?\").unwrap_or(raw.trim());
        let bytes = trimmed.as_bytes();
        if bytes.len() < 2 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' {
            return Err(format!(
                "Đường dẫn '{}' không phải đường dẫn ổ đĩa hợp lệ.",
                path.display()
            ));
        }

        let letter = (bytes[0] as char).to_ascii_uppercase();
        let vol = guard
            .volumes
            .get(&letter)
            .ok_or_else(|| format!("ERROR_DEVICE_NOT_CONNECTED: Ổ đĩa {}: không tồn tại.", letter))?;

        let rel = normalize_rel_path(&trimmed[2..]);
        let rel = rel.trim_end_matches('\\').to_string();
        if vol.reparse_dirs.contains("") {
            return Ok(false);
        }
        if !rel.is_empty() {
            let mut acc = String::new();
            for seg in rel.split('\\').filter(|s| !s.is_empty()) {
                if !acc.is_empty() {
                    acc.push('\\');
                }
                acc.push_str(seg);
                if vol.reparse_dirs.contains(&acc) {
                    return Ok(false);
                }
            }
        }
        Ok(vol.dirs.contains(&rel) && !vol.reparse_dirs.contains(&rel))
    }

    fn enable_bitlocker_to_go(
        &self,
        drive_letter: char,
        cfg: &BitLockerConfig,
    ) -> Result<String, String> {
        let mut guard = self.inner.lock().expect("MockBackend mutex poisoned");
        let letter = drive_letter.to_ascii_uppercase();

        if let Some(ref err) = guard.faults.bitlocker_error {
            return Err(err.clone());
        }

        let Some(last4) = cfg.recovery_key_confirmed_last4.as_deref() else {
            return Err("Chưa xác nhận 4 ký tự cuối của BitLocker Recovery Key.".to_string());
        };
        if cfg
            .recovery_key_saved_path
            .as_deref()
            .map(|p| p.trim().is_empty())
            .unwrap_or(true)
        {
            return Err("Chưa cung cấp đường dẫn lưu tệp BitLocker Recovery Key.".to_string());
        }

        let vol = guard
            .volumes
            .get_mut(&letter)
            .ok_or_else(|| format!("ERROR_DEVICE_NOT_CONNECTED: Ổ đĩa {}: không tồn tại.", letter))?;
        vol.bitlocker_enabled = true;
        Ok(format!("****-{}", last4.trim()))
    }

    fn set_volume_readonly(&self, drive_letter: char, readonly: bool) -> Result<(), String> {
        let mut guard = self.inner.lock().expect("MockBackend mutex poisoned");
        let letter = drive_letter.to_ascii_uppercase();

        if let Some(ref err) = guard.faults.set_readonly_error {
            return Err(err.clone());
        }

        let vol = guard
            .volumes
            .get_mut(&letter)
            .ok_or_else(|| format!("ERROR_DEVICE_NOT_CONNECTED: Ổ đĩa {}: không tồn tại.", letter))?;
        vol.readonly_volume = readonly;
        Ok(())
    }

    fn write_os_event_log(
        &self,
        event_id: &str,
        severity: &str,
        message: &str,
    ) -> Result<(), String> {
        let mut guard = self.inner.lock().expect("MockBackend mutex poisoned");
        if let Some(ref err) = guard.faults.event_log_error {
            return Err(err.clone());
        }
        guard.event_logs.push((
            event_id.to_string(),
            severity.to_string(),
            message.to_string(),
        ));
        Ok(())
    }
}
