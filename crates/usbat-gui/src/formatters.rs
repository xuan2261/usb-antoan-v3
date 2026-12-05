use std::fs;
use std::path::Path;

use usbat_core::model::{
    BusType, CoreError, DriveInfo, FormatMode, ProvisionProfile, ProvisionResult, StageId,
    VerifyReport, VerifyStatus,
};
use usbat_core::safety::DriveSafetyVerdict;

pub const SECURITY_BOUNDARY_BANNER_VI: &str =
    "RANH GIỚI BẢO VỆ (TIER-2): Cứng hóa NTFS ACL (Well-Known SIDs) + Khóa Root/$RECYCLE.BIN/SVI + Chữ ký Ed25519 + Tự kiểm định. Không thay thế USB mã hóa phần cứng FIPS 140-3 cho tài liệu MẬT; không chống Local Admin takeown hoặc gắn ngoại tuyến trên Linux/macOS/WinPE.";

pub fn format_bytes_human(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    const TIB: f64 = GIB * 1024.0;
    let b = bytes as f64;
    if b >= TIB {
        format!("{:.2} TiB", b / TIB)
    } else if b >= GIB {
        format!("{:.1} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

pub fn bus_type_name(bus: BusType) -> &'static str {
    match bus {
        BusType::Usb => "USB",
        BusType::Sata => "SATA",
        BusType::Nvme => "NVMe",
        BusType::Scsi => "SCSI",
        BusType::Raid => "RAID",
        BusType::Virtual => "Virtual",
        BusType::Unknown => "Unknown",
    }
}

pub fn profile_display_vi(profile: ProvisionProfile) -> &'static str {
    match profile {
        ProvisionProfile::DataOnlyNoExec => "Data-Only No-Exec (Mặc định)",
        ProvisionProfile::StandardWritable => "Standard Writable",
        ProvisionProfile::ReadOnlyDistribution => "Read-Only Distribution",
    }
}

pub fn format_mode_display_vi(mode: FormatMode) -> &'static str {
    match mode {
        FormatMode::QuickNtfs => "Định dạng nhanh NTFS (~15s)",
        FormatMode::SecureZeroFillNtfs => "Xóa trắng 1-Pass Zero-Fill + NTFS",
    }
}

pub fn stage_name_vi(stage: StageId) -> &'static str {
    match stage {
        StageId::PreFlightPrivilege => "Giai đoạn 1: Kiểm tra quyền Administrator",
        StageId::DeviceSafetyGuard => "Giai đoạn 2: Kiểm tra an toàn thiết bị (Safety Guard)",
        StageId::InputValidation => "Giai đoạn 3: Kiểm tra tham số đầu vào",
        StageId::VolumeLockDismount => "Giai đoạn 4: Khóa & tháo gắn phân vùng (Lock/Dismount)",
        StageId::NativeNtfsFormat => "Giai đoạn 5: Định dạng NTFS nguyên bản",
        StageId::ProvisionStructure => "Giai đoạn 6: Khởi tạo cấu trúc thư mục USB An Toàn",
        StageId::ApplyCanonicalAcls => "Giai đoạn 7: Áp đặt NTFS ACL chuẩn (Well-Known SIDs)",
        StageId::SignManifestAndBitLocker => "Giai đoạn 8: Ký số Manifest Ed25519 & BitLocker",
        StageId::PostFlightAutoVerify => "Giai đoạn 9: Tự kiểm định sau cấp phát (Auto-Verify)",
        StageId::CommitAuditLog => "Giai đoạn 10: Ghi nhật ký kiểm toán Hash-Chain",
    }
}

/// Formats a rich, unambiguous dropdown label for a drive — never a bare drive letter.
pub fn format_drive_dropdown_item(drive: &DriveInfo, verdict: &DriveSafetyVerdict) -> String {
    let model = if drive.model.trim().is_empty() {
        "Thiết bị không rõ model"
    } else {
        drive.model.trim()
    };
    let vid_pid = if drive.vid_pid.trim().is_empty() {
        "N/A"
    } else {
        drive.vid_pid.trim()
    };
    let serial = if drive.serial_number.trim().is_empty() {
        "N/A"
    } else {
        drive.serial_number.trim()
    };
    let fs = if drive.current_filesystem.trim().is_empty() {
        "RAW"
    } else {
        drive.current_filesystem.trim()
    };

    let status_tag = match verdict {
        DriveSafetyVerdict::Allowed { warnings } if warnings.is_empty() => "HỢP LỆ".to_string(),
        DriveSafetyVerdict::Allowed { warnings } => {
            format!("HỢP LỆ ({} cảnh báo)", warnings.len())
        }
        DriveSafetyVerdict::Blocked { reasons } => {
            format!("BỊ CHẶN ({} lý do)", reasons.len())
        }
    };

    format!(
        "[{}:] {} | {} | VID:PID {} | S/N: {} | {} | {}",
        drive.drive_letter,
        model,
        format_bytes_human(drive.size_bytes),
        vid_pid,
        serial,
        fs,
        status_tag
    )
}

/// Formats the safety verdict detail banner below the drive dropdown.
pub fn format_drive_verdict_banner(drive: &DriveInfo, verdict: &DriveSafetyVerdict) -> String {
    let existing = match (drive.existing_file_count, drive.existing_used_bytes) {
        (Some(files), Some(used)) => format!(
            " | Hiện có ~{} tệp ({})",
            files,
            format_bytes_human(used)
        ),
        _ => String::new(),
    };
    match verdict {
        DriveSafetyVerdict::Allowed { warnings } if warnings.is_empty() => format!(
            "HỢP LỆ: Disk #{} ({}) | Label: '{}'{} — Sẵn sàng cấp phát hoặc kiểm tra.",
            drive.physical_disk_number,
            bus_type_name(drive.bus_type),
            if drive.current_label.is_empty() {
                "<Trống>"
            } else {
                &drive.current_label
            },
            existing
        ),
        DriveSafetyVerdict::Allowed { warnings } => format!(
            "CẢNH BÁO ({} mục): {}{}",
            warnings.len(),
            warnings.join(" • "),
            existing
        ),
        DriveSafetyVerdict::Blocked { reasons } => format!(
            "BỊ CHẶN BỞI SAFETY GUARD: {}",
            reasons.join(" • ")
        ),
    }
}

/// Formats the destructive 2-step confirmation summary shown before formatting.
pub fn format_confirmation_summary(
    drive: &DriveInfo,
    verdict: &DriveSafetyVerdict,
    volume_label: &str,
    data_dir: &str,
    profile: ProvisionProfile,
    format_mode: FormatMode,
    bitlocker_enabled: bool,
    dry_run: bool,
) -> String {
    let mut lines = Vec::new();
    if dry_run {
        lines.push("CHẾ ĐỘ GIẢ LẬP (DRY-RUN): Không xóa/ghi dữ liệu thực tế.".to_string());
    } else {
        lines.push("TOÀN BỘ DỮ LIỆU TRÊN Ổ ĐĨA SAU SẼ BỊ XÓA VĨNH VIỄN:".to_string());
    }
    lines.push(format!("  • Thiết bị    : {}", drive.display_summary()));
    lines.push(format!(
        "  • Phần cứng   : Disk #{} | Bus {} | VID:PID {} | S/N: {}",
        drive.physical_disk_number,
        bus_type_name(drive.bus_type),
        if drive.vid_pid.is_empty() { "N/A" } else { &drive.vid_pid },
        if drive.serial_number.is_empty() { "N/A" } else { &drive.serial_number }
    ));
    lines.push(format!("  • Volume GUID : {}", drive.volume_guid));
    if let (Some(files), Some(used)) = (drive.existing_file_count, drive.existing_used_bytes) {
        lines.push(format!(
            "  • Dữ liệu cũ  : ~{} tệp ({} đang chiếm dụng)",
            files,
            format_bytes_human(used)
        ));
    }
    lines.push(format!(
        "  • Cấu hình    : Nhãn '{}' | Thư mục '{}' | {}",
        volume_label,
        data_dir,
        profile_display_vi(profile)
    ));
    lines.push(format!(
        "  • Định dạng   : {} | BitLocker: {}",
        format_mode_display_vi(format_mode),
        if bitlocker_enabled { "BẬT" } else { "Tắt" }
    ));
    if let DriveSafetyVerdict::Allowed { warnings } = verdict {
        if !warnings.is_empty() {
            lines.push(format!("  • Cảnh báo    : {}", warnings.join("; ")));
        }
    }
    lines.join("\r\n")
}

/// Parses a user-typed drive confirmation string such as "E", "e:", "E:\\".
pub fn parse_typed_drive_letter(input: &str) -> Option<char> {
    let trimmed = input
        .trim()
        .trim_end_matches(['\\', '/'])
        .trim_end_matches(':');
    let mut chars = trimmed.chars();
    match (chars.next(), chars.next()) {
        (Some(ch), None) if ch.is_ascii_alphabetic() => Some(ch.to_ascii_uppercase()),
        _ => None,
    }
}

/// Reads and validates a 32-byte (64 hex chars) Ed25519 key from either raw hex or a file path.
pub fn resolve_optional_hex_key(input: &str, label: &str) -> Result<Option<String>, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }

    let raw_hex = if Path::new(trimmed).is_file() {
        fs::read_to_string(trimmed)
            .map_err(|e| format!("Không thể đọc tệp {label} '{trimmed}': {e}"))?
    } else {
        trimmed.to_string()
    };

    let cleaned = raw_hex.trim().to_ascii_lowercase();
    if cleaned.len() != 64 || !cleaned.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "{label} không hợp lệ: phải là đường dẫn tệp khóa tồn tại hoặc đúng 64 ký tự hex (32 byte Ed25519)."
        ));
    }
    Ok(Some(cleaned))
}

/// Formats a detailed Restart Manager lock diagnostic or standard CoreError message.
pub fn format_core_error_dialog(err: &CoreError) -> (String, String) {
    let title = if !err.locking_processes.is_empty() {
        format!(
            "[{}] Ổ đĩa đang bị tiến trình khác khóa — USB An Toàn v3.0",
            err.code.as_str()
        )
    } else {
        format!("[{}] Cấp phát USB thất bại — USB An Toàn v3.0", err.code.as_str())
    };

    let mut body = Vec::new();
    body.push(format!("Mã lỗi      : {}", err.code.as_str()));
    body.push(format!("Giai đoạn   : {}", stage_name_vi(err.stage)));
    body.push(format!("Nguyên nhân : {}", err.message_vi));
    if let Some(w32) = err.win32_code {
        body.push(format!("Mã Win32    : {} (0x{:08X})", w32, w32));
    }
    if !err.locking_processes.is_empty() {
        body.push(String::new());
        body.push("DANH SÁCH TIẾN TRÌNH ĐANG GIỮ KHÓA Ổ ĐĨA (Restart Manager):".to_string());
        for p in &err.locking_processes {
            body.push(format!("  • PID {:<6} | {} — {}", p.pid, p.name, p.description));
        }
    }
    body.push(String::new());
    body.push(format!("Hướng dẫn khắc phục:\r\n{}", err.remediation_vi));
    (title, body.join("\r\n"))
}

/// Formats a complete VerifyReport breakdown for both log panel and summary popup.
pub fn format_verify_report_text(report: &VerifyReport) -> String {
    let badge = match report.status {
        VerifyStatus::Pass => "ĐẠT (PASS)",
        VerifyStatus::Fail => "KHÔNG ĐẠT (FAIL)",
        VerifyStatus::Tampered => "CẢNH BÁO GIẢ MẠO (TAMPERED)",
    };
    let passed = report.checks.iter().filter(|c| c.passed).count();
    let total = report.checks.len();

    let mut lines = Vec::new();
    lines.push(format!(
        "=== KẾT QUẢ GIÁM ĐỊNH USB [{}:] — {} ({}/{} tiêu chí đạt) ===",
        report.drive_letter, badge, passed, total
    ));
    lines.push(format!(
        "Thời điểm UTC : {} | Phiên bản: {}",
        report.checked_at_utc, report.tool_version
    ));
    lines.push(format!(
        "Thư mục DATA  : {}",
        report
            .data_dir_detected
            .as_deref()
            .unwrap_or("<Không tìm thấy>")
    ));
    lines.push(format!(
        "Chữ ký Ed25519: {}",
        match report.manifest_verified {
            Some(true) => "HỢP LỆ (Verified)",
            Some(false) => "KHÔNG HỢP LỆ / GIẢ MẠO",
            None => "Không kiểm chứng khóa công khai",
        }
    ));
    for item in &report.checks {
        let icon = if item.passed { "[PASS]" } else { "[FAIL]" };
        lines.push(format!(
            "  {} {:<10} | {} — {}",
            icon, item.check_id, item.title_vi, item.detail
        ));
    }
    lines.push(format!("Tóm tắt       : {}", report.summary_vi));
    lines.join("\r\n")
}

/// Formats a ProvisionResult summary for the log panel and completion dialog.
pub fn format_provision_result_text(res: &ProvisionResult) -> String {
    let mut lines = Vec::new();
    if res.dry_run {
        lines.push("=== HOÀN TẤT KIỂM TRA GIẢ LẬP (DRY-RUN) ===".to_string());
    } else {
        lines.push("=== CẤP PHÁT USB AN TOÀN THÀNH CÔNG ===".to_string());
    }
    lines.push(format!("Ổ đĩa           : {}:", res.drive_letter));
    lines.push(format!("Nhãn volume     : {}", res.volume_label));
    lines.push(format!("Thư mục dữ liệu : {}", res.data_dir_name));
    lines.push(format!("Hồ sơ ACL       : {}", profile_display_vi(res.profile)));
    lines.push(format!(
        "Chế độ định dạng: {}",
        format_mode_display_vi(res.format_mode)
    ));
    lines.push(format!(
        "Thời gian       : {:.2} giây",
        res.elapsed_ms as f64 / 1000.0
    ));
    if let Some(ref sha) = res.manifest_sha256 {
        lines.push(format!("Manifest SHA-256: {sha}"));
    }
    if let Some(ref vk) = res.verifying_key_hex {
        lines.push(format!("Verifying Key   : {vk}"));
    }
    if let Some(ref rk) = res.recovery_key_hint {
        lines.push(format!("BitLocker Hint  : ****-{rk}"));
    }
    if let Some(ref ah) = res.audit_entry_hash {
        lines.push(format!("Audit Hash      : {ah}"));
    }
    if let Some(ref vr) = res.verify_report {
        lines.push(String::new());
        lines.push(format_verify_report_text(vr));
    }
    lines.join("\r\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use usbat_core::model::{ErrorCode, LockingProcess, VerifyCheckItem};

    fn sample_drive() -> DriveInfo {
        DriveInfo {
            drive_letter: 'E',
            volume_guid: r"\\?\Volume{11111111-2222-3333-4444-555555555555}\".to_string(),
            physical_disk_number: 2,
            bus_type: BusType::Usb,
            removable_media: true,
            incurs_seek_penalty: false,
            size_bytes: 32_000_000_000,
            vendor: "SanDisk".to_string(),
            model: "SanDisk Ultra USB 3.0".to_string(),
            vid_pid: "0781:5581".to_string(),
            serial_number: "4C53000112091211".to_string(),
            current_label: "SANDISK".to_string(),
            current_filesystem: "FAT32".to_string(),
            partition_count: 1,
            is_system_or_boot: false,
            has_pagefile_or_hiber: false,
            is_writable: true,
            bitlocker_locked: false,
            existing_file_count: Some(12),
            existing_used_bytes: Some(50_000_000),
        }
    }

    #[test]
    fn drive_dropdown_never_bare_letter() {
        let drive = sample_drive();
        let verdict = DriveSafetyVerdict::Allowed { warnings: vec![] };
        let item = format_drive_dropdown_item(&drive, &verdict);
        assert!(item.contains("[E:]"));
        assert!(item.contains("SanDisk Ultra USB 3.0"));
        assert!(item.contains("0781:5581"));
        assert!(item.contains("4C53000112091211"));
        assert!(item.contains("FAT32"));
        assert!(item.contains("HỢP LỆ"));
    }

    #[test]
    fn parse_typed_confirmation_handles_variants() {
        assert_eq!(parse_typed_drive_letter("E"), Some('E'));
        assert_eq!(parse_typed_drive_letter("e:"), Some('E'));
        assert_eq!(parse_typed_drive_letter(" E:\\ "), Some('E'));
        assert_eq!(parse_typed_drive_letter(""), None);
        assert_eq!(parse_typed_drive_letter("EE"), None);
    }

    #[test]
    fn err07_dialog_lists_all_locking_processes() {
        let err = CoreError {
            code: ErrorCode::Err07VolumeLockedByProcess,
            stage: StageId::VolumeLockDismount,
            message_vi: "Không thể khóa ổ đĩa E:".to_string(),
            remediation_vi: "Đóng các ứng dụng đang mở tệp trên USB và thử lại.".to_string(),
            win32_code: Some(5),
            locking_processes: vec![
                LockingProcess {
                    pid: 4120,
                    name: "WINWORD.EXE".to_string(),
                    description: "Microsoft Word".to_string(),
                },
                LockingProcess {
                    pid: 8824,
                    name: "explorer.exe".to_string(),
                    description: "Windows Explorer".to_string(),
                },
            ],
        };
        let (title, body) = format_core_error_dialog(&err);
        assert!(title.contains("ERR-07"));
        assert!(title.contains("USB An Toàn v3.0"));
        assert!(body.contains("4120"));
        assert!(body.contains("WINWORD.EXE"));
        assert!(body.contains("8824"));
        assert!(body.contains("explorer.exe"));
    }

    #[test]
    fn verify_report_formats_tampered_checks_cleanly() {
        let report = VerifyReport {
            drive_letter: 'E',
            status: VerifyStatus::Tampered,
            checked_at_utc: "2026-12-05T10:00:00Z".to_string(),
            tool_version: "3.0.0".to_string(),
            data_dir_detected: Some("DATA_ABCD1234".to_string()),
            manifest_verified: Some(false),
            checks: vec![
                VerifyCheckItem {
                    check_id: "CHK-FS".to_string(),
                    title_vi: "Hệ thống tệp NTFS".to_string(),
                    passed: true,
                    detail: "NTFS".to_string(),
                },
                VerifyCheckItem {
                    check_id: "CHK-SIG".to_string(),
                    title_vi: "Chữ ký Ed25519".to_string(),
                    passed: false,
                    detail: "Chữ ký không khớp".to_string(),
                },
            ],
            summary_vi: "Phát hiện giả mạo chữ ký manifest!".to_string(),
        };
        let txt = format_verify_report_text(&report);
        assert!(txt.contains("TAMPERED"));
        assert!(txt.contains("1/2 tiêu chí đạt"));
        assert!(txt.contains("[PASS] CHK-FS"));
        assert!(txt.contains("[FAIL] CHK-SIG"));
    }

    #[test]
    fn resolve_hex_key_accepts_valid_and_rejects_bad() {
        assert_eq!(resolve_optional_hex_key("   ", "key").unwrap(), None);
        let good = "ab".repeat(32);
        assert_eq!(
            resolve_optional_hex_key(&good, "key").unwrap().as_deref(),
            Some(good.as_str())
        );
        assert!(resolve_optional_hex_key("1234", "key").is_err());
    }
}
