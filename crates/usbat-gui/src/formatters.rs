use std::fs;
use std::path::{Path, PathBuf};

use usbat_core::model::{
    BusType, CoreError, DriveInfo, FormatMode, ProvisionProfile, ProvisionResult, StageId,
    VerifyReport, VerifyStatus,
};
use usbat_core::safety::DriveSafetyVerdict;
use usbat_core::shield::{ThreatFinding, ThreatKind, ThreatSeverity};
use usbat_core::vault::{
    default_personal_key_dir, CleanReport, QuarantinedItem, RestoreReport, SafeCopyReport,
    ScanReport, ScanVerdict, SealReport,
};
use usbat_core::TOOL_VERSION;

pub const SECURITY_BOUNDARY_BANNER_VI: &str =
    "USB AN TOÀN v3.2.0 (CÁ NHÂN & ĐA HĐH): Auto-Guard tự quét khi cắm USB + Niêm phong Ed25519 + Quét sâu (.lnk/.url/.zip/.svg/PE/Office/PDF) + Kho Cách Ly/Khôi phục + Chép An Toàn CDR. Chỉ khóa chống ghi phần cứng mới chặn tuyệt đối máy lạ ghi lên USB.";

pub fn format_window_title() -> String {
    format!("USB An Toàn v{TOOL_VERSION} — Bảo vệ USB Cá nhân & Đa hệ điều hành")
}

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
            "[{}] Ổ đĩa đang bị tiến trình khác khóa — USB An Toàn v{TOOL_VERSION}",
            err.code.as_str()
        )
    } else {
        format!(
            "[{}] Cấp phát USB thất bại — USB An Toàn v{TOOL_VERSION}",
            err.code.as_str()
        )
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

// ============================================================================
// v3.2.0 Personal Cross-OS Shield, Auto-Guard & Quarantine Formatters
// ============================================================================

pub fn threat_severity_vi(sev: ThreatSeverity) -> &'static str {
    match sev {
        ThreatSeverity::Critical => "NGUY HIỂM (CRITICAL)",
        ThreatSeverity::High => "CAO (HIGH)",
        ThreatSeverity::Medium => "TRUNG BÌNH (MEDIUM)",
    }
}

pub fn threat_kind_vi(kind: ThreatKind) -> &'static str {
    match kind {
        ThreatKind::ExecutableBinary => "Tệp thực thi (PE/ELF/Mach-O)",
        ThreatKind::MaliciousShortcutLnk => "Shortcut độc hại (.lnk)",
        ThreatKind::DangerousScript => "Kịch bản thực thi nguy hiểm",
        ThreatKind::BidiFilenameSpoof => "Giả mạo tên tệp Unicode BiDi (RLO)",
        ThreatKind::DoubleExtensionSpoof => "Giả mạo phần mở rộng kép",
        ThreatKind::OfficeMacroOrActive => "Office chứa Macro/VBA/OLE/External Link",
        ThreatKind::PdfActiveContent => "PDF chứa nội dung chủ động (/JS /Launch)",
        ThreatKind::ZipBombOrEncrypted => "Zip Bomb hoặc tệp nén đặt mật khẩu",
        ThreatKind::HiddenSuspiciousFile => "Tệp/thư mục bị ẩn đáng ngờ",
        ThreatKind::InjectedUnauthorizedFile => "Tệp lạ chèn ngoài niêm phong",
        ThreatKind::ModifiedOrRansomwareFile => "Tệp bị sửa đổi sai lệch SHA-256",
        ThreatKind::DeletedSealedFile => "Tệp đã niêm phong bị xóa mất",
        ThreatKind::TamperedVaultManifest => "Hồ sơ/chữ ký niêm phong bị giả mạo",
    }
}

pub fn scan_verdict_vi(verdict: ScanVerdict) -> &'static str {
    match verdict {
        ScanVerdict::Clean => "SẠCH (CLEAN)",
        ScanVerdict::Suspicious => "NGHI NGỜ (SUSPICIOUS)",
        ScanVerdict::Infected => "NHIỄM MÃ ĐỘC (INFECTED)",
        ScanVerdict::Tampered => "BỊ XÂM PHẠM / GIẢ MẠO (TAMPERED)",
    }
}

fn append_threat_lines(lines: &mut Vec<String>, findings: &[ThreatFinding]) {
    if findings.is_empty() {
        return;
    }
    lines.push(format!("Danh sách mối đe dọa ({} mục):", findings.len()));
    for (idx, f) in findings.iter().enumerate() {
        let magic = f
            .detected_magic
            .as_deref()
            .map(|m| format!(" [Magic: {m}]"))
            .unwrap_or_default();
        lines.push(format!(
            "  {}. [{}] {} — {}{}",
            idx + 1,
            threat_severity_vi(f.severity),
            threat_kind_vi(f.kind),
            f.relative_path,
            magic
        ));
        lines.push(format!("     Chi tiết: {}", f.detail_vi));
    }
}

/// Formats a Personal Seal report for log panel and completion popup.
pub fn format_seal_report_text(report: &SealReport) -> String {
    let mut lines = Vec::new();
    if report.sealed {
        lines.push(format!(
            "=== NIÊM PHONG USB THÀNH CÔNG ({}) ===",
            report.mount_path
        ));
    } else {
        lines.push(format!(
            "=== TỪ CHỐI NIÊM PHONG — PHÁT HIỆN MỐI ĐE DỌA ({}) ===",
            report.mount_path
        ));
    }
    lines.push(format!("Số tệp niêm phong: {} tệp", report.files_sealed));
    lines.push(format!(
        "Tổng dung lượng  : {}",
        format_bytes_human(report.total_bytes)
    ));
    lines.push(format!("Khóa công khai   : {}", report.verifying_key_hex));
    if !report.manifest_sha256.is_empty() {
        lines.push(format!("Manifest SHA-256 : {}", report.manifest_sha256));
    }
    append_threat_lines(&mut lines, &report.threats_found);
    lines.push(format!("Tóm tắt          : {}", report.summary_vi));
    lines.join("\r\n")
}

/// Formats a Personal Scan report for log panel and popup dialog.
pub fn format_scan_report_text(report: &ScanReport) -> String {
    let mut lines = Vec::new();
    lines.push(format!(
        "=== KẾT QUẢ QUÉT MÃ ĐỘC & NIÊM PHONG ({}) — {} ===",
        report.mount_path,
        scan_verdict_vi(report.verdict)
    ));
    lines.push(format!(
        "Thời điểm UTC    : {} | Phiên bản: {}",
        report.scanned_at_utc, report.tool_version
    ));
    lines.push(format!(
        "Tổng tệp đã quét : {} tệp",
        report.total_files_scanned
    ));
    lines.push(format!(
        "Hồ sơ niêm phong : {} | Chữ ký Ed25519: {}",
        if report.manifest_present {
            "Có (usbat-vault.json)"
        } else {
            "Không có"
        },
        match report.manifest_signature_valid {
            Some(true) => "HỢP LỆ (Verified)",
            Some(false) => "KHÔNG HỢP LỆ / GIẢ MẠO",
            None => "Chưa đối chiếu khóa công khai",
        }
    ));
    append_threat_lines(&mut lines, &report.findings);
    lines.push(format!("Tóm tắt          : {}", report.summary_vi));
    lines.join("\r\n")
}

/// Formats a Personal Clean (Quarantine & Unhide) report for log panel and popup dialog.
pub fn format_clean_report_text(report: &CleanReport) -> String {
    let mut lines = Vec::new();
    lines.push(format!(
        "=== KẾT QUẢ CÁCH LY MÃ ĐỘC & KHÔI PHỤC ({}) ===",
        report.mount_path
    ));
    lines.push(format!("Đã cách ly mã độc: {} mục", report.quarantined_count));
    lines.push(format!("Đã khôi phục ẩn  : {} mục", report.unhidden_count));
    lines.push(format!(
        "Trạng thái sau quét: {}",
        scan_verdict_vi(report.post_scan_verdict)
    ));
    if !report.actions.is_empty() {
        lines.push(format!("Chi tiết xử lý ({} mục):", report.actions.len()));
        for (idx, act) in report.actions.iter().enumerate() {
            let dest = act
                .destination
                .as_deref()
                .map(|d| format!(" -> {d}"))
                .unwrap_or_default();
            lines.push(format!(
                "  {}. [{}] {}{}",
                idx + 1,
                act.action,
                act.original_path,
                dest
            ));
            lines.push(format!("     {}", act.detail_vi));
        }
    }
    lines.push(format!("Tóm tắt          : {}", report.summary_vi));
    lines.join("\r\n")
}

/// Formats a Personal Safe-Copy (CDR) report for log panel and popup dialog.
pub fn format_safe_copy_report_text(report: &SafeCopyReport) -> String {
    let mut lines = Vec::new();
    lines.push(format!(
        "=== KẾT QUẢ CHÉP AN TOÀN VỀ MÁY (SAFE-COPY CDR) ==="
    ));
    lines.push(format!("USB nguồn        : {}", report.source_mount));
    lines.push(format!("Thư mục đích sạch: {}", report.dest_dir));
    lines.push(format!(
        "Thống kê         : Chép sạch: {} | Tước mã độc Office: {} | Đã chặn: {}",
        report.copied_count, report.disarmed_count, report.blocked_count
    ));
    if !report.items.is_empty() {
        lines.push(format!("Chi tiết tệp ({} mục):", report.items.len()));
        for (idx, item) in report.items.iter().enumerate() {
            let dest = item
                .dest_rel
                .as_deref()
                .map(|d| format!(" -> {d}"))
                .unwrap_or_default();
            lines.push(format!(
                "  {}. [{}] {}{}",
                idx + 1,
                item.status,
                item.source_rel,
                dest
            ));
            lines.push(format!("     {}", item.detail_vi));
        }
    }
    lines.push(format!("Tóm tắt          : {}", report.summary_vi));
    lines.join("\r\n")
}

/// Builds the safe-copy destination path `%USERPROFILE%\Desktop\USBAnToan_Clean_<YYYYMMDD_HHMMSS>`.
pub fn build_safe_copy_dest_dir(user_profile: &Path, timestamp: &str) -> PathBuf {
    user_profile
        .join("Desktop")
        .join(format!("USBAnToan_Clean_{timestamp}"))
}

/// Resolves the Ed25519 verifying key from an explicit GUI input (hex or file path),
/// falling back to `<key_dir>/personal.pub` (or `default_personal_key_dir()/personal.pub`) if present.
pub fn resolve_personal_verifying_key(
    explicit_input: &str,
    key_dir: Option<&Path>,
) -> Result<Option<String>, String> {
    if let Some(explicit) = resolve_optional_hex_key(explicit_input, "Khóa kiểm định Ed25519")? {
        return Ok(Some(explicit));
    }
    let dir = key_dir
        .map(PathBuf::from)
        .unwrap_or_else(default_personal_key_dir);
    let pub_path = dir.join("personal.pub");
    if pub_path.is_file() {
        return resolve_optional_hex_key(
            &pub_path.to_string_lossy(),
            "Khóa công khai cá nhân Ed25519",
        );
    }
    Ok(None)
}

/// Detects newly arrived non-system USB drives by comparing current enumerated drives
/// against previously known uppercase drive letters.
pub fn detect_newly_arrived_drives(
    previous_letters: &[char],
    current_drives: &[(DriveInfo, DriveSafetyVerdict)],
) -> Vec<DriveInfo> {
    let mut arrived = Vec::new();
    let mut seen_new = Vec::new();
    for (drive, _verdict) in current_drives {
        if drive.is_system_or_boot || drive.has_pagefile_or_hiber {
            continue;
        }
        let letter = drive.drive_letter.to_ascii_uppercase();
        let was_known = previous_letters
            .iter()
            .any(|p| p.to_ascii_uppercase() == letter);
        if !was_known && !seen_new.contains(&letter) {
            seen_new.push(letter);
            arrived.push(drive.clone());
        }
    }
    arrived
}

/// Picks the most recently modified item inside `.usbat_quarantine` (deterministic tie-break by name).
pub fn select_most_recent_quarantined_item(items: &[QuarantinedItem]) -> Option<&QuarantinedItem> {
    items.iter().max_by(|a, b| {
        a.modified_utc
            .cmp(&b.modified_utc)
            .then_with(|| a.quarantine_name.cmp(&b.quarantine_name))
    })
}

/// Formats the contents of `.usbat_quarantine` for log panel and dialog display.
pub fn format_quarantine_list_text(mount_path: &str, items: &[QuarantinedItem]) -> String {
    const MAX_DISPLAY_ITEMS: usize = 12;

    let mut lines = Vec::new();
    lines.push(format!(
        "=== KHO CÁCH LY (.usbat_quarantine) — {mount_path} ==="
    ));
    if items.is_empty() {
        lines.push(
            "Hiện không có tệp nào trong Kho Cách Ly (.usbat_quarantine).".to_string(),
        );
        return lines.join("\r\n");
    }

    lines.push(format!("Tổng số tệp đang cách ly: {} tệp", items.len()));
    for (idx, item) in items.iter().take(MAX_DISPLAY_ITEMS).enumerate() {
        let hash_preview = if item.sha256.len() > 16 {
            format!("{}...", &item.sha256[..16])
        } else if item.sha256.is_empty() {
            "N/A".to_string()
        } else {
            item.sha256.clone()
        };
        lines.push(format!(
            "  {}. {} -> đề xuất: {}",
            idx + 1,
            item.quarantine_name,
            item.suggested_restore_name
        ));
        lines.push(format!(
            "     Kích thước: {} | Thời điểm UTC: {} | SHA-256: {}",
            format_bytes_human(item.size_bytes),
            item.modified_utc,
            hash_preview
        ));
    }
    if items.len() > MAX_DISPLAY_ITEMS {
        lines.push(format!(
            "  ... và còn {} tệp khác trong .usbat_quarantine.",
            items.len() - MAX_DISPLAY_ITEMS
        ));
    }
    lines.join("\r\n")
}

/// Formats the confirmation prompt shown before safely restoring the most recent quarantined item.
pub fn format_quarantine_restore_prompt(
    mount_path: &str,
    items: &[QuarantinedItem],
    target: &QuarantinedItem,
) -> String {
    let list_text = format_quarantine_list_text(mount_path, items);
    format!(
        "{list_text}\r\n\r\nTệp cách ly gần nhất: {}\r\nĐề xuất khôi phục về: {}\r\n\r\nLƯU Ý AN TOÀN: Chỉ khôi phục tệp nếu bạn chắc chắn đó là tệp sạch bị cách ly nhầm.\r\nHệ thống sẽ tự đổi tên nếu trùng tệp sẵn có (không ghi đè).\r\nBạn có muốn nhấn YES để khôi phục tệp gần nhất này không?",
        target.quarantine_name, target.suggested_restore_name
    )
}

/// Formats a Quarantine RestoreReport for log panel and completion popup.
pub fn format_restore_report_text(report: &RestoreReport) -> String {
    let mut lines = Vec::new();
    lines.push(format!(
        "=== KHÔI PHỤC TỪ KHO CÁCH LY THÀNH CÔNG ({}) ===",
        report.mount_path
    ));
    lines.push(format!("Tệp cách ly      : {}", report.quarantine_name));
    lines.push(format!("Đã khôi phục về  : {}", report.restored_to));
    lines.push(format!("Chi tiết         : {}", report.detail_vi));
    lines.push(
        "Lưu ý an toàn    : Hãy chạy \"Quét & Diệt Virus\" hoặc \"Niêm phong (Seal)\" lại nếu cần cập nhật hồ sơ niêm phong.".to_string(),
    );
    lines.join("\r\n")
}

/// Formats a CoreError returned by quarantine listing or restore operations.
pub fn format_quarantine_error_text(action_vi: &str, err: &CoreError) -> String {
    format!(
        "Không thể {action_vi} [{}]: {}\r\nHướng dẫn khắc phục: {}",
        err.code.as_str(),
        err.message_vi,
        err.remediation_vi
    )
}

/// Formats the live log entry when Auto-Guard detects a newly plugged-in USB drive.
pub fn format_auto_guard_arrival_log(drive: &DriveInfo) -> String {
    format!(
        "[AUTO-GUARD] Phát hiện USB mới cắm vào: {} — Tự động quét chỉ-đọc (không ghi/sửa USB)...",
        drive.display_summary()
    )
}

/// Formats the Auto-Guard plug-in scan notification `(title, body)`.
pub fn format_auto_guard_notification(report: &ScanReport) -> (String, String) {
    let details = format_scan_report_text(report);
    if report.verdict == ScanVerdict::Clean {
        let title = format!("USB An Toàn v{TOOL_VERSION} — Auto-Guard: USB Sạch (CLEAN)");
        let body = format!(
            "[AUTO-GUARD] USB {} đã được tự động quét chỉ-đọc ({} tệp) — KẾT QUẢ: SẠCH (CLEAN).\r\n{}",
            report.mount_path, report.total_files_scanned, report.summary_vi
        );
        (title, body)
    } else {
        let title = format!(
            "USB An Toàn v{TOOL_VERSION} — CẢNH BÁO AUTO-GUARD ({})",
            scan_verdict_vi(report.verdict)
        );
        let body = format!(
            "AUTO-GUARD PHÁT HIỆN MỐI ĐE DỌA / DẤU HIỆU XÂM PHẠM NGAY KHI CẮM USB!\r\nKhông mở trực tiếp tệp lạ trên USB trước khi xử lý.\r\n\r\n{details}\r\n\r\nBạn có muốn nhấn YES để thực hiện \"Cách ly mã độc (Clean)\" ngay bây giờ không?"
        );
        (title, body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use usbat_core::model::{ErrorCode, LockingProcess, VerifyCheckItem};
    use usbat_core::vault::{CleanAction, SafeCopyItem};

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
        assert!(title.contains(&format!("USB An Toàn v{TOOL_VERSION}")));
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
            tool_version: TOOL_VERSION.to_string(),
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

    #[test]
    fn seal_report_formats_sealed_and_refused_states() {
        let ok_report = SealReport {
            mount_path: "E:\\".to_string(),
            files_sealed: 14,
            total_bytes: 2_097_152,
            verifying_key_hex: "aa".repeat(32),
            manifest_sha256: "bb".repeat(32),
            threats_found: vec![],
            sealed: true,
            summary_vi: "Đã niêm phong 14 tệp thành công.".to_string(),
        };
        let ok_txt = format_seal_report_text(&ok_report);
        assert!(ok_txt.contains("NIÊM PHONG USB THÀNH CÔNG"));
        assert!(ok_txt.contains("14 tệp"));
        assert!(ok_txt.contains("2.0 MiB"));

        let blocked_report = SealReport {
            mount_path: "E:\\".to_string(),
            files_sealed: 0,
            total_bytes: 0,
            verifying_key_hex: "aa".repeat(32),
            manifest_sha256: String::new(),
            threats_found: vec![ThreatFinding {
                relative_path: "HopDong.pdf".to_string(),
                kind: ThreatKind::ExecutableBinary,
                severity: ThreatSeverity::Critical,
                detail_vi: "Phát hiện tệp thực thi PE giả danh PDF.".to_string(),
                detected_magic: Some("PE/Windows".to_string()),
                quarantine_recommended: true,
                disarmable_ooxml: false,
            }],
            sealed: false,
            summary_vi: "Từ chối niêm phong vì có mã độc.".to_string(),
        };
        let blocked_txt = format_seal_report_text(&blocked_report);
        assert!(blocked_txt.contains("TỪ CHỐI NIÊM PHONG"));
        assert!(blocked_txt.contains("HopDong.pdf"));
        assert!(blocked_txt.contains("PE/Windows"));
        assert!(blocked_txt.contains("CRITICAL"));
    }

    #[test]
    fn scan_report_formats_clean_and_infected_findings() {
        let clean = ScanReport {
            mount_path: "F:\\".to_string(),
            verdict: ScanVerdict::Clean,
            scanned_at_utc: "2026-12-05T12:00:00Z".to_string(),
            tool_version: TOOL_VERSION.to_string(),
            total_files_scanned: 8,
            manifest_present: true,
            manifest_signature_valid: Some(true),
            findings: vec![],
            summary_vi: "USB hoàn toàn sạch và nguyên vẹn.".to_string(),
        };
        let clean_txt = format_scan_report_text(&clean);
        assert!(clean_txt.contains("SẠCH (CLEAN)"));
        assert!(clean_txt.contains("HỢP LỆ (Verified)"));
        assert!(clean_txt.contains("8 tệp"));

        let infected = ScanReport {
            mount_path: "F:\\".to_string(),
            verdict: ScanVerdict::Infected,
            scanned_at_utc: "2026-12-05T12:05:00Z".to_string(),
            tool_version: TOOL_VERSION.to_string(),
            total_files_scanned: 10,
            manifest_present: true,
            manifest_signature_valid: Some(true),
            findings: vec![ThreatFinding {
                relative_path: "TaiLieu.lnk".to_string(),
                kind: ThreatKind::MaliciousShortcutLnk,
                severity: ThreatSeverity::Critical,
                detail_vi: "Shortcut gọi cmd.exe / powershell.".to_string(),
                detected_magic: Some("Windows LNK".to_string()),
                quarantine_recommended: true,
                disarmable_ooxml: false,
            }],
            summary_vi: "Phát hiện 1 mã độc nguy hiểm.".to_string(),
        };
        let inf_txt = format_scan_report_text(&infected);
        assert!(inf_txt.contains("NHIỄM MÃ ĐỘC (INFECTED)"));
        assert!(inf_txt.contains("TaiLieu.lnk"));
        assert!(inf_txt.contains("Shortcut độc hại (.lnk)"));
    }

    #[test]
    fn clean_report_formats_quarantine_and_unhide_summary() {
        let report = CleanReport {
            mount_path: "E:\\".to_string(),
            quarantined_count: 2,
            unhidden_count: 1,
            actions: vec![
                CleanAction {
                    original_path: "Folder.lnk".to_string(),
                    action: "QUARANTINED".to_string(),
                    destination: Some(".usbat_quarantine/20261205/abc_Folder.quarantined".to_string()),
                    detail_vi: "Đã chuyển shortcut độc hại vào khu cách ly.".to_string(),
                },
                CleanAction {
                    original_path: "BaoCao".to_string(),
                    action: "UNHIDDEN".to_string(),
                    destination: None,
                    detail_vi: "Đã gỡ thuộc tính ẩn do virus shortcut đặt.".to_string(),
                },
            ],
            post_scan_verdict: ScanVerdict::Clean,
            summary_vi: "Đã cách ly 2 mối đe dọa và khôi phục 1 thư mục.".to_string(),
        };
        let txt = format_clean_report_text(&report);
        assert!(txt.contains("Đã cách ly mã độc: 2 mục"));
        assert!(txt.contains("Đã khôi phục ẩn  : 1 mục"));
        assert!(txt.contains("[QUARANTINED] Folder.lnk"));
        assert!(txt.contains("[UNHIDDEN] BaoCao"));
        assert!(txt.contains("SẠCH (CLEAN)"));
    }

    #[test]
    fn safe_copy_report_and_dest_dir_format_cleanly() {
        let dest = build_safe_copy_dest_dir(Path::new("/home/user"), "20261205_143000");
        assert_eq!(
            dest,
            PathBuf::from("/home/user")
                .join("Desktop")
                .join("USBAnToan_Clean_20261205_143000")
        );

        let report = SafeCopyReport {
            source_mount: "E:\\".to_string(),
            dest_dir: r"C:\Users\User\Desktop\USBAnToan_Clean_20261205_143000".to_string(),
            copied_count: 3,
            disarmed_count: 1,
            blocked_count: 2,
            items: vec![
                SafeCopyItem {
                    source_rel: "KeHoach.docm".to_string(),
                    dest_rel: Some("KeHoach.docx".to_string()),
                    status: "DISARMED_OFFICE".to_string(),
                    detail_vi: "Đã tước vbaProject.bin và chuyển sang .docx sạch.".to_string(),
                },
                SafeCopyItem {
                    source_rel: "Virus.lnk".to_string(),
                    dest_rel: None,
                    status: "BLOCKED".to_string(),
                    detail_vi: "Chặn tuyệt đối shortcut .lnk.".to_string(),
                },
            ],
            summary_vi: "Chép an toàn hoàn tất: 3 sạch, 1 đã tước macro, 2 bị chặn.".to_string(),
        };
        let txt = format_safe_copy_report_text(&report);
        assert!(txt.contains("Chép sạch: 3 | Tước mã độc Office: 1 | Đã chặn: 2"));
        assert!(txt.contains("[DISARMED_OFFICE] KeHoach.docm -> KeHoach.docx"));
        assert!(txt.contains("[BLOCKED] Virus.lnk"));
    }

    #[test]
    fn resolve_personal_verifying_key_falls_back_to_key_dir() {
        let test_dir = std::env::temp_dir().join(format!(
            "usbat_gui_fmt_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&test_dir);
        fs::create_dir_all(&test_dir).expect("create temp key dir");

        // No personal.pub yet -> Ok(None)
        assert_eq!(
            resolve_personal_verifying_key("", Some(&test_dir)).unwrap(),
            None
        );

        // Write valid personal.pub -> auto-loaded
        let pub_hex = "cd".repeat(32);
        fs::write(test_dir.join("personal.pub"), format!("{pub_hex}\n")).expect("write pub");
        assert_eq!(
            resolve_personal_verifying_key("   ", Some(&test_dir))
                .unwrap()
                .as_deref(),
            Some(pub_hex.as_str())
        );

        // Explicit key overrides personal.pub
        let explicit_hex = "ef".repeat(32);
        assert_eq!(
            resolve_personal_verifying_key(&explicit_hex, Some(&test_dir))
                .unwrap()
                .as_deref(),
            Some(explicit_hex.as_str())
        );

        let _ = fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn window_title_and_banner_reference_v320() {
        assert!(SECURITY_BOUNDARY_BANNER_VI.contains("v3.2.0"));
        assert!(SECURITY_BOUNDARY_BANNER_VI.contains("Auto-Guard"));
        assert!(SECURITY_BOUNDARY_BANNER_VI.contains("Kho Cách Ly"));
        let title = format_window_title();
        assert_eq!(
            title,
            format!("USB An Toàn v{TOOL_VERSION} — Bảo vệ USB Cá nhân & Đa hệ điều hành")
        );
    }

    #[test]
    fn detect_newly_arrived_drives_filters_known_and_system_drives() {
        let existing_e = sample_drive();

        let mut new_f = sample_drive();
        new_f.drive_letter = 'f';
        new_f.model = "Kingston DataTraveler".to_string();

        let mut sys_c = sample_drive();
        sys_c.drive_letter = 'C';
        sys_c.is_system_or_boot = true;

        let mut hiber_d = sample_drive();
        hiber_d.drive_letter = 'D';
        hiber_d.has_pagefile_or_hiber = true;

        let current = vec![
            (sys_c, DriveSafetyVerdict::Blocked { reasons: vec!["System".into()] }),
            (hiber_d, DriveSafetyVerdict::Blocked { reasons: vec!["Pagefile".into()] }),
            (existing_e, DriveSafetyVerdict::Allowed { warnings: vec![] }),
            (new_f.clone(), DriveSafetyVerdict::Allowed { warnings: vec![] }),
            (new_f, DriveSafetyVerdict::Allowed { warnings: vec![] }),
        ];

        let arrived = detect_newly_arrived_drives(&['E'], &current);
        assert_eq!(arrived.len(), 1);
        assert_eq!(arrived[0].drive_letter, 'f');
        assert_eq!(arrived[0].model, "Kingston DataTraveler");

        // Once F is known (even uppercase), it is no longer reported as newly arrived.
        assert!(detect_newly_arrived_drives(&['E', 'F'], &current).is_empty());
    }

    #[test]
    fn quarantine_listing_selection_and_restore_prompt_format_cleanly() {
        let empty_txt = format_quarantine_list_text("E:\\", &[]);
        assert!(empty_txt.contains("KHO CÁCH LY (.usbat_quarantine) — E:\\"));
        assert!(empty_txt.contains("Hiện không có tệp nào"));
        assert!(select_most_recent_quarantined_item(&[]).is_none());

        let items = vec![
            QuarantinedItem {
                quarantine_name: "20261205_090000_aaa_OldDoc.lnk.quarantined".to_string(),
                suggested_restore_name: "OldDoc.lnk".to_string(),
                size_bytes: 2048,
                sha256: "11".repeat(32),
                modified_utc: "2026-12-05T09:00:00Z".to_string(),
            },
            QuarantinedItem {
                quarantine_name: "20261205_113000_bbb_BaoCao.pdf.quarantined".to_string(),
                suggested_restore_name: "BaoCao.pdf".to_string(),
                size_bytes: 1_572_864,
                sha256: "ab".repeat(32),
                modified_utc: "2026-12-05T11:30:00Z".to_string(),
            },
        ];

        let most_recent = select_most_recent_quarantined_item(&items).expect("has item");
        assert_eq!(most_recent.suggested_restore_name, "BaoCao.pdf");

        let list_txt = format_quarantine_list_text("E:\\", &items);
        assert!(list_txt.contains("Tổng số tệp đang cách ly: 2 tệp"));
        assert!(list_txt.contains("20261205_113000_bbb_BaoCao.pdf.quarantined -> đề xuất: BaoCao.pdf"));
        assert!(list_txt.contains("1.5 MiB"));
        assert!(list_txt.contains("abababababababab..."));

        let prompt = format_quarantine_restore_prompt("E:\\", &items, most_recent);
        assert!(prompt.contains("Tệp cách ly gần nhất: 20261205_113000_bbb_BaoCao.pdf.quarantined"));
        assert!(prompt.contains("Đề xuất khôi phục về: BaoCao.pdf"));
        assert!(prompt.contains("không ghi đè"));
    }

    #[test]
    fn restore_report_and_quarantine_error_format_cleanly() {
        let report = RestoreReport {
            mount_path: "E:\\".to_string(),
            quarantine_name: "20261205_113000_bbb_BaoCao.pdf.quarantined".to_string(),
            restored_to: "BaoCao.pdf".to_string(),
            detail_vi: "Đã khôi phục an toàn về gốc USB.".to_string(),
        };
        let txt = format_restore_report_text(&report);
        assert!(txt.contains("KHÔI PHỤC TỪ KHO CÁCH LY THÀNH CÔNG (E:\\)"));
        assert!(txt.contains("20261205_113000_bbb_BaoCao.pdf.quarantined"));
        assert!(txt.contains("BaoCao.pdf"));
        assert!(txt.contains("Đã khôi phục an toàn về gốc USB."));

        let err = CoreError::new(
            ErrorCode::Err02InvalidInput,
            StageId::InputValidation,
            "Tên tệp cách ly chứa ký tự điều hướng đường dẫn không hợp lệ.",
            "Chỉ chọn tên tệp nằm trực tiếp trong .usbat_quarantine.",
        );
        let err_txt = format_quarantine_error_text("khôi phục từ Kho Cách Ly", &err);
        assert!(err_txt.contains("ERR-02"));
        assert!(err_txt.contains("khôi phục từ Kho Cách Ly"));
        assert!(err_txt.contains("Hướng dẫn khắc phục"));
    }

    #[test]
    fn auto_guard_arrival_and_notifications_cover_clean_and_threat_verdicts() {
        let drive = sample_drive();
        let arrival = format_auto_guard_arrival_log(&drive);
        assert!(arrival.contains("[AUTO-GUARD]"));
        assert!(arrival.contains("SanDisk Ultra USB 3.0"));
        assert!(arrival.contains("chỉ-đọc"));

        let clean = ScanReport {
            mount_path: "E:\\".to_string(),
            verdict: ScanVerdict::Clean,
            scanned_at_utc: "2026-12-05T12:15:00Z".to_string(),
            tool_version: TOOL_VERSION.to_string(),
            total_files_scanned: 6,
            manifest_present: true,
            manifest_signature_valid: Some(true),
            findings: vec![],
            summary_vi: "Không phát hiện mã độc.".to_string(),
        };
        let (clean_title, clean_body) = format_auto_guard_notification(&clean);
        assert!(clean_title.contains(&format!("USB An Toàn v{TOOL_VERSION}")));
        assert!(clean_title.contains("Auto-Guard"));
        assert!(clean_body.contains("SẠCH (CLEAN)"));
        assert!(clean_body.contains("6 tệp"));

        let tampered = ScanReport {
            mount_path: "F:\\".to_string(),
            verdict: ScanVerdict::Tampered,
            scanned_at_utc: "2026-12-05T12:20:00Z".to_string(),
            tool_version: TOOL_VERSION.to_string(),
            total_files_scanned: 9,
            manifest_present: true,
            manifest_signature_valid: Some(false),
            findings: vec![ThreatFinding {
                relative_path: "Invoice.url".to_string(),
                kind: ThreatKind::MaliciousShortcutLnk,
                severity: ThreatSeverity::Critical,
                detail_vi: "Phát hiện đường dẫn UNC/NTLM rò rỉ trong tệp .url.".to_string(),
                detected_magic: None,
                quarantine_recommended: true,
                disarmable_ooxml: false,
            }],
            summary_vi: "Phát hiện giả mạo và liên kết UNC độc hại.".to_string(),
        };
        let (warn_title, warn_body) = format_auto_guard_notification(&tampered);
        assert!(warn_title.contains("CẢNH BÁO AUTO-GUARD"));
        assert!(warn_title.contains("TAMPERED"));
        assert!(warn_body.contains("AUTO-GUARD PHÁT HIỆN MỐI ĐE DỌA"));
        assert!(warn_body.contains("Invoice.url"));
        assert!(warn_body.contains("Cách ly mã độc (Clean)"));
    }
}

