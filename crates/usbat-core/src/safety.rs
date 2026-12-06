//! Pre-Flight Drive Safety Guard preventing accidental destruction of system/boot
//! drives, internal SATA/NVMe volumes, spinning HDDs, write-protected media, or
//! oversized external drives.

use serde::{Deserialize, Serialize};

use crate::model::{BusType, DriveInfo};

/// Default maximum USB capacity allowed without explicit override (256 GiB).
pub const DEFAULT_MAX_USB_SIZE_BYTES: u64 = 256 * 1024 * 1024 * 1024;

/// Maximum virtual disk capacity allowed when `allow_lab_vhdx_bus` is explicitly enabled (2 GiB).
pub const MAX_LAB_VHDX_SIZE_BYTES: u64 = 2 * 1024 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SafetyPolicy {
    pub max_default_size_bytes: u64,    // default 256 GiB
    pub allow_fixed_usb_override: bool, // default false
    #[serde(default)]
    pub allow_lab_vhdx_bus: bool,       // default false
    pub block_spinning_hdd: bool,       // default true (never allow spinning HDD)
    pub require_single_partition_warning: bool,
}

impl Default for SafetyPolicy {
    fn default() -> Self {
        Self {
            max_default_size_bytes: DEFAULT_MAX_USB_SIZE_BYTES,
            allow_fixed_usb_override: false,
            allow_lab_vhdx_bus: false,
            block_spinning_hdd: true,
            require_single_partition_warning: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DriveSafetyVerdict {
    Allowed { warnings: Vec<String> },
    Blocked { reasons: Vec<String> },
}

/// Evaluate whether a candidate drive is safe to format and provision under `policy`.
///
/// Hard blocks (never bypassed by `allow_fixed_usb_override`):
/// - Non-USB bus (`SATA`, `NVMe`, `SCSI`, `RAID`, `Unknown`, and `Virtual` unless `allow_lab_vhdx_bus` for non-system `<= 2 GiB` test VHDX)
/// - System/Boot/EFI drive or `C:`
/// - Drive hosting Pagefile or Hibernation file
/// - Spinning HDD (`incurs_seek_penalty == true` when `block_spinning_hdd == true`)
/// - Hardware write-protected / read-only media (`is_writable == false`)
/// - Zero-byte / uninitialized media
///
/// Conditional blocks (overridable ONLY with `allow_fixed_usb_override = true` + red warning):
/// - USB Fixed Media (`removable_media == false`)
/// - Capacity > `max_default_size_bytes` (default 256 GiB)
///
/// Warnings (allowed with explicit operator notice):
/// - Multi-partition USB (`partition_count > 1`)
/// - BitLocker-locked volume (`bitlocker_locked == true`)
/// - Existing data present (`existing_file_count > 0` or `existing_used_bytes > 0`)
pub fn evaluate_drive_safety(drive: &DriveInfo, policy: &SafetyPolicy) -> DriveSafetyVerdict {
    let mut reasons = Vec::new();
    let mut warnings = Vec::new();

    let letter = drive.drive_letter.to_ascii_uppercase();

    // 1. Hard-block System/Boot/EFI & C:
    if drive.is_system_or_boot || letter == 'C' {
        reasons.push(format!(
            "Ổ đĩa [{}:] là phân vùng hệ thống/khởi động (System/Boot/EFI) — bị chặn cứng.",
            letter
        ));
    }

    // 2. Hard-block Pagefile / Hibernation volumes
    if drive.has_pagefile_or_hiber {
        reasons.push(format!(
            "Ổ đĩa [{}:] chứa tệp Pagefile/Hibernation của Windows — bị chặn cứng.",
            letter
        ));
    }

    // 3. Hard-block Non-USB Bus (with narrow bounded CI lab VHDX exception for non-system Virtual <= 2 GiB)
    if drive.bus_type != BusType::Usb {
        if drive.bus_type == BusType::Virtual
            && policy.allow_lab_vhdx_bus
            && !drive.is_system_or_boot
            && letter != 'C'
            && !drive.has_pagefile_or_hiber
            && drive.size_bytes > 0
            && drive.size_bytes <= MAX_LAB_VHDX_SIZE_BYTES
        {
            warnings.push(format!(
                "CẢNH BÁO LAB VHDX: Đang cho phép ổ đĩa ảo kiểm thử [{}:] (BusType=Virtual, <= 2 GiB) theo cờ --allow-lab-vhdx-bus.",
                letter
            ));
        } else {
            reasons.push(format!(
                "Ổ đĩa [{}:] không kết nối qua giao tiếp USB (BusType={:?}) — bị chặn cứng.",
                letter, drive.bus_type
            ));
        }
    }

    // 4. Hard-block Spinning HDD (seek penalty)
    if drive.incurs_seek_penalty && policy.block_spinning_hdd {
        reasons.push(format!(
            "Ổ đĩa [{}:] là ổ cứng cơ quay (Spinning HDD, incurs_seek_penalty=true) — bị chặn cứng để tránh mất dữ liệu sao lưu.",
            letter
        ));
    }

    // 5. Hard-block Write-Protected media
    if !drive.is_writable {
        reasons.push(format!(
            "Ổ đĩa [{}:] đang bị khóa chống ghi phần cứng (Write-Protected / Read-Only).",
            letter
        ));
    }

    // 6. Hard-block zero capacity
    if drive.size_bytes == 0 {
        reasons.push(format!(
            "Ổ đĩa [{}:] có dung lượng 0 bytes hoặc chưa có media hợp lệ.",
            letter
        ));
    }

    // 7. Conditional block: Fixed USB Media (e.g., USB SSD / Fixed Flash)
    if !drive.removable_media {
        if policy.allow_fixed_usb_override {
            warnings.push(format!(
                "CẢNH BÁO ĐỎ: Ổ USB [{}:] báo kiểu Fixed Media (không phải Removable) — đang chạy với cờ mở khóa nâng cao!",
                letter
            ));
        } else {
            reasons.push(format!(
                "Ổ đĩa [{}:] là thiết bị Fixed Media (không phải Removable USB Flash) — bị chặn mặc định; bật cờ mở khóa nâng cao nếu chắc chắn là USB SSD/Flash.",
                letter
            ));
        }
    }

    // 8. Conditional block: Oversized volume (> max_default_size_bytes, default 256 GiB)
    if drive.size_bytes > policy.max_default_size_bytes {
        let gib = drive.size_bytes as f64 / (1024.0 * 1024.0 * 1024.0);
        let limit_gib = policy.max_default_size_bytes as f64 / (1024.0 * 1024.0 * 1024.0);
        if policy.allow_fixed_usb_override {
            warnings.push(format!(
                "CẢNH BÁO ĐỎ: Dung lượng ổ [{}:] ({:.1} GiB) vượt ngưỡng an toàn mặc định ({:.0} GiB) — đã bật mở khóa tường minh!",
                letter, gib, limit_gib
            ));
        } else {
            reasons.push(format!(
                "Dung lượng ổ [{}:] ({:.1} GiB) vượt ngưỡng an toàn mặc định ({:.0} GiB) — nghi ngờ ổ cứng di động, bị chặn mặc định.",
                letter, gib, limit_gib
            ));
        }
    }

    // 9. Multi-partition warning (SC-14)
    if drive.partition_count > 1 && policy.require_single_partition_warning {
        warnings.push(format!(
            "CẢNH BÁO: USB [{}:] có {} phân vùng trên đĩa vật lý — cần kiểm tra để tránh bỏ sót phân vùng chưa bảo vệ.",
            letter, drive.partition_count
        ));
    }

    // 10. BitLocker-locked warning (SC-22)
    if drive.bitlocker_locked {
        warnings.push(format!(
            "CẢNH BÁO [BitLocker Locked]: Phân vùng [{}:] đang được mã hóa BitLocker To Go; định dạng sẽ xóa vĩnh viễn dữ liệu đã mã hóa.",
            letter
        ));
    }

    // 11. Existing data warning (SC-02)
    if drive.existing_file_count.unwrap_or(0) > 0 || drive.existing_used_bytes.unwrap_or(0) > 0 {
        let used_mb = drive.existing_used_bytes.unwrap_or(0) as f64 / (1024.0 * 1024.0);
        warnings.push(format!(
            "CẢNH BÁO DỮ LIỆU: Ổ [{}:] hiện đang có dữ liệu (~{:.1} MB) — thao tác cấp phát sẽ XÓA SẠCH toàn bộ dữ liệu cũ.",
            letter, used_mb
        ));
    }

    if reasons.is_empty() {
        DriveSafetyVerdict::Allowed { warnings }
    } else {
        DriveSafetyVerdict::Blocked { reasons }
    }
}

/// Pair every enumerated drive with its evaluated `DriveSafetyVerdict`.
pub fn filter_safe_drives(
    drives: &[DriveInfo],
    policy: &SafetyPolicy,
) -> Vec<(DriveInfo, DriveSafetyVerdict)> {
    drives
        .iter()
        .map(|d| (d.clone(), evaluate_drive_safety(d, policy)))
        .collect()
}
