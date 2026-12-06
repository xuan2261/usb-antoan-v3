//! Core domain models, error codes, progress events, and result structures
//! conforming strictly to the frozen `usbat-core` v3.0.0 contract.

use serde::{Deserialize, Serialize};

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
    pub drive_letter: char, // uppercase 'D'..'Z'
    pub volume_guid: String, // e.g. "\\\\?\\Volume{...}\\"
    pub physical_disk_number: u32,
    pub bus_type: BusType,
    pub removable_media: bool,
    pub incurs_seek_penalty: bool, // true => spinning HDD (hard block!)
    pub size_bytes: u64,
    pub vendor: String,
    pub model: String,
    pub vid_pid: String, // e.g. "0781:5581"
    pub serial_number: String,
    pub current_label: String,
    pub current_filesystem: String, // "FAT32", "exFAT", "NTFS", "RAW"
    pub partition_count: u32,
    pub is_system_or_boot: bool,
    pub has_pagefile_or_hiber: bool,
    pub is_writable: bool,
    pub bitlocker_locked: bool,
    pub existing_file_count: Option<u64>,
    pub existing_used_bytes: Option<u64>,
}

impl DriveInfo {
    /// Human-readable single-line device summary containing Drive Letter, Model,
    /// Capacity, Serial, Filesystem, and safety badges (never bare drive letters).
    pub fn display_summary(&self) -> String {
        let vendor = self.vendor.trim();
        let model = self.model.trim();
        let device_name = match (vendor, model) {
            ("", "") => "Unknown USB Device".to_string(),
            ("", m) => m.to_string(),
            (v, "") => v.to_string(),
            (v, m) if m.to_ascii_lowercase().starts_with(&v.to_ascii_lowercase()) => m.to_string(),
            (v, m) => format!("{} {}", v, m),
        };

        let size_str = if self.size_bytes >= 1024 * 1024 * 1024 {
            format!(
                "{:.1} GB",
                self.size_bytes as f64 / (1024.0 * 1024.0 * 1024.0)
            )
        } else {
            format!("{:.1} MB", self.size_bytes as f64 / (1024.0 * 1024.0))
        };

        let serial = if self.serial_number.trim().is_empty() {
            "N/A"
        } else {
            self.serial_number.trim()
        };

        let fs = if self.current_filesystem.trim().is_empty() {
            "RAW"
        } else {
            self.current_filesystem.trim()
        };

        let mut summary = format!(
            "[{}:] {} | {} | S/N: {} | {}",
            self.drive_letter.to_ascii_uppercase(),
            device_name,
            size_str,
            serial,
            fs
        );

        if !self.current_label.trim().is_empty() {
            summary.push_str(&format!(" | Nhãn: {}", self.current_label.trim()));
        }
        if self.bitlocker_locked {
            summary.push_str(" [BitLocker Locked]");
        }
        if !self.is_writable {
            summary.push_str(" [Write-Protected]");
        }
        summary
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProvisionProfile {
    DataOnlyNoExec,       // Default Tier-2: Root locked + DATA_* writable No-Exec + $RECYCLE.BIN/SVI locked
    StandardWritable,     // Root locked + DATA_* writable (allows exec if policy requires)
    ReadOnlyDistribution, // One-way distribution: entire volume read-only after staging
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
    #[serde(default)]
    pub allow_lab_vhdx_bus: bool,
    pub include_autorun_icon: bool,
    pub bitlocker: Option<BitLockerConfig>,
    pub signing_key_hex: Option<String>, // 32-byte Ed25519 secret seed hex (64 hex chars)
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
    pub fn as_str(&self) -> &'static str {
        match self {
            ErrorCode::Err01InsufficientPrivilege => "ERR-01",
            ErrorCode::Err02InvalidInput => "ERR-02",
            ErrorCode::Err03UnsafeDriveBlocked => "ERR-03",
            ErrorCode::Err04ConfirmationMismatch => "ERR-04",
            ErrorCode::Err05DeviceChangedOrMissing => "ERR-05",
            ErrorCode::Err06MediaWriteProtected => "ERR-06",
            ErrorCode::Err07VolumeLockedByProcess => "ERR-07",
            ErrorCode::Err08FormatFailed => "ERR-08",
            ErrorCode::Err09PostFormatNotNtfs => "ERR-09",
            ErrorCode::Err10ProvisionIoFailed => "ERR-10",
            ErrorCode::Err11AclApplicationFailed => "ERR-11",
            ErrorCode::Err12CryptoOrManifestFailed => "ERR-12",
            ErrorCode::Err13BitLockerRecoveryGuard => "ERR-13",
            ErrorCode::Err14PostFlightVerifyFailed => "ERR-14",
            ErrorCode::Err15AuditLogFailed => "ERR-15",
        }
    }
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

impl CoreError {
    pub fn new(
        code: ErrorCode,
        stage: StageId,
        message_vi: impl Into<String>,
        remediation_vi: impl Into<String>,
    ) -> Self {
        Self {
            code,
            stage,
            message_vi: message_vi.into(),
            remediation_vi: remediation_vi.into(),
            win32_code: None,
            locking_processes: Vec::new(),
        }
    }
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
