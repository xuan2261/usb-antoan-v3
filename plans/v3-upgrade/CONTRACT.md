# Frozen Cross-Crate Rust API Contract (`usbat-core` v3.0.0)

Both `core-engine` (implementor) and `cli-gui-win` (consumer) MUST adhere strictly to these exact symbol names, types, fields, and signatures so all crates compile cleanly together on the first build.

## Root Exports (`crates/usbat-core/src/lib.rs`)
```rust
pub const TOOL_VERSION: &str = "3.0.0";
pub const PUBLISHER: &str = "USBAnToan";
pub const MANIFEST_FILENAME: &str = "usbat-manifest.json";
pub const MANIFEST_SIG_FILENAME: &str = "usbat-manifest.sig";

pub mod model;
pub mod validation;
pub mod safety;
pub mod acl;
pub mod manifest;
pub mod audit;
pub mod backend;
pub mod pipeline;
```

## 1. `usbat_core::model`
```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BusType {
    Usb,
    Sata,
    Nvme,
    Scsi,
    Raid,
    Virtual,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriveInfo {
    pub drive_letter: char,              // uppercase 'D'..'Z'
    pub volume_guid: String,             // e.g. "\\\\?\\Volume{...}\\"
    pub physical_disk_number: u32,
    pub bus_type: BusType,
    pub removable_media: bool,
    pub incurs_seek_penalty: bool,       // true => spinning HDD (hard block!)
    pub size_bytes: u64,
    pub vendor: String,
    pub model: String,
    pub vid_pid: String,                 // e.g. "0781:5581"
    pub serial_number: String,
    pub current_label: String,
    pub current_filesystem: String,      // "FAT32", "exFAT", "NTFS", "RAW"
    pub partition_count: u32,
    pub is_system_or_boot: bool,
    pub has_pagefile_or_hiber: bool,
    pub is_writable: bool,
    pub bitlocker_locked: bool,
    pub existing_file_count: Option<u64>,
    pub existing_used_bytes: Option<u64>,
}

impl DriveInfo {
    pub fn display_summary(&self) -> String; // e.g. "[E:] SanDisk Ultra | 32.0 GB | S/N: ... | FAT32"
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProvisionProfile {
    DataOnlyNoExec,        // Default Tier-2: Root locked + DATA_* writable No-Exec + $RECYCLE.BIN/SVI locked
    StandardWritable,      // Root locked + DATA_* writable (allows exec if policy requires)
    ReadOnlyDistribution,  // One-way distribution: entire volume read-only after staging
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FormatMode {
    QuickNtfs,
    SecureZeroFillNtfs,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BitLockerConfig {
    pub enabled: bool,
    pub used_space_only: bool,
    pub passphrase: Option<String>,
    pub recovery_key_saved_path: Option<String>,
    pub recovery_key_confirmed_last4: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvisionRequest {
    pub target_drive_letter: char,
    pub expected_volume_guid: String,
    pub expected_serial: String,
    pub confirmed_drive_letter: char,
    pub volume_label: String,
    pub data_dir_name: String,
    pub profile: ProvisionProfile,
    pub format_mode: FormatMode,
    pub allow_fixed_usb_override: bool,
    pub include_autorun_icon: bool,
    pub bitlocker: Option<BitLockerConfig>,
    pub signing_key_hex: Option<String>, // 32-byte Ed25519 secret seed hex (64 hex chars); if None, ephemeral or unsigned warning
    pub operator_id: String,
    pub workstation_name: String,
    pub unit_id: String,
    pub dry_run: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum StageId {
    PreFlightPrivilege,
    DeviceSafetyGuard,
    InputValidation,
    VolumeLockDismount,
    NativeNtfsFormat,
    ProvisionStructure,
    ApplyCanonicalAcls,
    SignManifestAndBitLocker,
    PostFlightAutoVerify,
    CommitAuditLog,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StageProgress {
    pub stage: StageId,
    pub percent: u8,
    pub message_vi: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockingProcess {
    pub pid: u32,
    pub name: String,
    pub description: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ErrorCode {
    Err01InsufficientPrivilege,
    Err02InvalidInput,
    Err03UnsafeDriveBlocked,
    Err04ConfirmationMismatch,
    Err05DeviceChangedOrMissing,
    Err06MediaWriteProtected,
    Err07VolumeLockedByProcess,
    Err08FormatFailed,
    Err09PostFormatNotNtfs,
    Err10ProvisionIoFailed,
    Err11AclApplicationFailed,
    Err12CryptoOrManifestFailed,
    Err13BitLockerRecoveryGuard,
    Err14PostFlightVerifyFailed,
    Err15AuditLogFailed,
}

impl ErrorCode {
    pub fn as_str(&self) -> &'static str; // "ERR-01" .. "ERR-15"
}

#[derive(Debug, Clone, thiserror::Error, Serialize, Deserialize)]
#[error("[{code:?}] {message_vi}")]
pub struct CoreError {
    pub code: ErrorCode,
    pub stage: StageId,
    pub message_vi: String,
    pub remediation_vi: String,
    pub win32_code: Option<u32>,
    pub locking_processes: Vec<LockingProcess>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum VerifyStatus {
    Pass,
    Fail,
    Tampered,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyCheckItem {
    pub check_id: String,
    pub title_vi: String,
    pub passed: bool,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyReport {
    pub drive_letter: char,
    pub status: VerifyStatus,
    pub checked_at_utc: String,
    pub tool_version: String,
    pub data_dir_detected: Option<String>,
    pub manifest_verified: Option<bool>,
    pub checks: Vec<VerifyCheckItem>,
    pub summary_vi: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvisionResult {
    pub success: bool,
    pub dry_run: bool,
    pub drive_letter: char,
    pub volume_label: String,
    pub data_dir_name: String,
    pub profile: ProvisionProfile,
    pub format_mode: FormatMode,
    pub elapsed_ms: u64,
    pub manifest_sha256: Option<String>,
    pub verifying_key_hex: Option<String>,
    pub recovery_key_hint: Option<String>,
    pub verify_report: Option<VerifyReport>,
    pub audit_entry_hash: Option<String>,
}
```

## 2. `usbat_core::validation`
```rust
pub fn generate_data_dir_name() -> String; // "DATA_" + 8 Crockford Base32 chars (no 0/O/1/I/L)
pub fn validate_data_dir_name(name: &str) -> Result<(), String>;
pub fn validate_volume_label(label: &str) -> Result<(), String>;
pub fn validate_confirmation_drive(target: char, confirmed: char) -> Result<(), String>;
```

## 3. `usbat_core::safety`
```rust
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SafetyPolicy {
    pub max_default_size_bytes: u64,     // default 256 GiB
    pub allow_fixed_usb_override: bool,  // default false
    pub block_spinning_hdd: bool,        // default true (never allow spinning HDD)
    pub require_single_partition_warning: bool,
}
impl Default for SafetyPolicy { ... }

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DriveSafetyVerdict {
    Allowed { warnings: Vec<String> },
    Blocked { reasons: Vec<String> },
}

pub fn evaluate_drive_safety(drive: &DriveInfo, policy: &SafetyPolicy) -> DriveSafetyVerdict;
pub fn filter_safe_drives(drives: &[DriveInfo], policy: &SafetyPolicy) -> Vec<(DriveInfo, DriveSafetyVerdict)>;
```

## 4. `usbat_core::acl`
```rust
pub const SID_SYSTEM: &str = "S-1-5-18";
pub const SID_ADMINISTRATORS: &str = "S-1-5-32-544";
pub const SID_EVERYONE: &str = "S-1-1-0";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AclTargetSpec {
    pub relative_path: String, // "", "DATA_XXXXXXXX", "$RECYCLE.BIN", "System Volume Information", "usbat-manifest.json", ...
    pub owner_sid: String,
    pub sddl: String,          // Canonical Windows SDDL with binary well-known SIDs, protected DACL P, Deny before Allow
    pub hidden: bool,
    pub system: bool,
    pub readonly: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AclPolicyMatrix {
    pub profile: ProvisionProfile,
    pub data_dir_name: String,
    pub targets: Vec<AclTargetSpec>,
}

pub fn build_canonical_acl_matrix(data_dir_name: &str, profile: ProvisionProfile, include_autorun_icon: bool) -> AclPolicyMatrix;
pub fn contains_orphan_local_sid(sddl: &str) -> bool;
pub fn verify_sddl_matches(expected: &str, actual: &str) -> bool;
```

## 5. `usbat_core::manifest`
```rust
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsbManifest {
    pub schema_version: u32,
    pub tool_version: String,
    pub unit_id: String,
    pub provisioned_at_utc: String,
    pub workstation_name: String,
    pub operator_id: String,
    pub usb_vid_pid: String,
    pub usb_serial_sha256: String,
    pub volume_label: String,
    pub data_dir_name: String,
    pub profile: ProvisionProfile,
    pub bitlocker_enabled: bool,
    pub root_files_sha256: std::collections::BTreeMap<String, String>,
    pub expected_sddl: std::collections::BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyPairHex {
    pub signing_key_hex: String,    // 64 hex chars (32 bytes)
    pub verifying_key_hex: String,  // 64 hex chars (32 bytes)
}

pub fn generate_ed25519_keypair() -> KeyPairHex;
pub fn sha256_hex(data: &[u8]) -> String;
pub fn canonical_manifest_bytes(manifest: &UsbManifest) -> Result<Vec<u8>, String>;
pub fn sign_manifest(manifest: &UsbManifest, signing_key_hex: &str) -> Result<(Vec<u8>, String, String), String>; // (canonical_json_bytes, signature_hex, verifying_key_hex)
pub fn verify_manifest_signature(canonical_json: &[u8], signature_hex: &str, verifying_key_hex: &str) -> Result<UsbManifest, String>;
```

## 6. `usbat_core::audit`
```rust
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    pub sequence: u64,
    pub timestamp_utc: String,
    pub event_id: String,
    pub tool_version: String,
    pub operator_id: String,
    pub workstation: String,
    pub drive_letter: char,
    pub usb_serial_sha256: String,
    pub outcome: String, // "PASS" | "FAIL" | "TAMPERED" | "DRY_RUN"
    pub error_code: Option<String>,
    pub detail: String,
    pub prev_hash: String,
    pub entry_hash: String,
}

pub struct AuditLogger { ... }
impl AuditLogger {
    pub fn open(path: impl AsRef<std::path::Path>) -> Result<Self, String>;
    pub fn append(&mut self, event_id: &str, operator_id: &str, workstation: &str, drive_letter: char, usb_serial_sha256: &str, outcome: &str, error_code: Option<&str>, detail: &str) -> Result<AuditEntry, String>;
}
pub fn verify_audit_chain(path: impl AsRef<std::path::Path>) -> Result<usize, String>;
```

## 7. `usbat_core::backend`
```rust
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
    fn format_ntfs(&self, drive_letter: char, label: &str, mode: FormatMode, on_percent: &mut dyn FnMut(u8)) -> Result<(), (u32, String)>;
    fn get_volume_fs_info(&self, drive_letter: char) -> Result<VolumeFsInfo, String>;
    fn create_directory(&self, drive_letter: char, rel_path: &str) -> Result<(), String>;
    fn write_file(&self, drive_letter: char, rel_path: &str, content: &[u8]) -> Result<(), String>;
    fn read_file(&self, drive_letter: char, rel_path: &str) -> Result<Vec<u8>, String>;
    fn list_root_entries(&self, drive_letter: char) -> Result<Vec<String>, String>;
    fn apply_acl_spec(&self, drive_letter: char, spec: &AclTargetSpec) -> Result<(), String>;
    fn read_sddl(&self, drive_letter: char, rel_path: &str) -> Result<String, String>;
    fn probe_effective_access(&self, drive_letter: char, data_dir: &str) -> Result<EffectiveAccessProbe, String>;
    fn enable_bitlocker_to_go(&self, drive_letter: char, cfg: &BitLockerConfig) -> Result<String, String>; // returns recovery key last4 hint
    fn set_volume_readonly(&self, drive_letter: char, readonly: bool) -> Result<(), String>;
    fn write_os_event_log(&self, event_id: &str, severity: &str, message: &str) -> Result<(), String>;
}

pub fn default_backend() -> Box<dyn SystemBackend>; // Win32Backend on Windows; MockBackend (empty demo) on non-Windows for CLI/unit use
```

## 8. `usbat_core::pipeline`
```rust
pub struct ProvisionPipeline;
impl ProvisionPipeline {
    pub fn execute<F>(
        backend: &dyn SystemBackend,
        req: &ProvisionRequest,
        audit_log_path: Option<&std::path::Path>,
        mut on_progress: F,
    ) -> Result<ProvisionResult, CoreError>
    where
        F: FnMut(StageProgress);
}

pub struct VerifyEngine;
impl VerifyEngine {
    pub fn verify(
        backend: &dyn SystemBackend,
        drive_letter: char,
        verifying_key_hex: Option<&str>,
    ) -> VerifyReport;
}
```
