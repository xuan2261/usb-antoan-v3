use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use usbat_core::model::{
    BusType, CoreError, DriveInfo, FormatMode, ProvisionProfile, ProvisionResult, StageId,
    VerifyReport, VerifyStatus,
};
use usbat_core::mount::MountedUsbInfo;
use usbat_core::safety::DriveSafetyVerdict;
use usbat_core::shield::{ThreatFinding, ThreatKind, ThreatSeverity};
use usbat_core::validation::generate_data_dir_name;
use usbat_core::vault::{
    default_personal_key_dir, CleanReport, OneClickCleanReport, OneClickProtectReport,
    OneClickSafeCopyReport, QuarantinedItem, RestoreReport, SafeCopyReport, ScanReport,
    ScanVerdict, SealReport,
};
use usbat_core::TOOL_VERSION;

pub const HEADER_TITLE_SIMPLE_VI: &str = "USB An Toàn v3.3.5 — Đơn giản, An toàn, 1 Chạm";
pub const HEADER_SUBTITLE_SIMPLE_VI: &str =
    "Cắm USB → Chọn ổ → Bấm 1 nút là xong  •  Tự quét an toàn khi cắm USB";
pub const HEADER_SUBTITLE_ADVANCED_VI: &str =
    "Chế độ Nâng cao  •  Kho Cách Ly • NTFS ACL • BitLocker • Ed25519";

pub const SECURITY_BOUNDARY_BANNER_VI: &str =
    "USB AN TOÀN v3.3.5 (ĐƠN GIẢN 1-CHẠM & NÂNG CAO): Auto-Guard tự quét khi cắm USB + Bảo vệ chống giả mạo + Kho Cách Ly/Khôi phục + Lấy tài liệu sạch + Cấp phát NTFS ACL. Chỉ khóa chống ghi phần cứng mới chặn tuyệt đối máy lạ ghi lên USB.";

#[allow(dead_code)]
pub fn format_header_title_simple() -> String {
    format!("USB An Toàn v{TOOL_VERSION} — Đơn giản, An toàn, 1 Chạm")
}

pub fn format_window_title() -> String {
    format!("USB An Toàn v{TOOL_VERSION} — Bảo vệ USB Đơn giản & An toàn")
}

// ============================================================================
// v3.3.5 Shared Simple (660x470) & Expanded Advanced (860x740) DIP Layout
// ============================================================================

pub const SIMPLE_CLIENT_W: i32 = 660;
pub const SIMPLE_CLIENT_H: i32 = 470;
pub const ADVANCED_CLIENT_W: i32 = 860;
pub const ADVANCED_CLIENT_H: i32 = 740;

pub const HEADER_BANNER_H: i32 = 48;
pub const HEADER_TRIM_H: i32 = 3;
pub const COMBO_DRIVE_DROP_H: i32 = 240;
pub const COMBO_PROFILE_DROP_H: i32 = 160;
pub const COMBO_FORMAT_DROP_H: i32 = 140;

#[inline]
pub fn scale_dip(px: i32, dpi: u32) -> i32 {
    (px * dpi as i32 + 48) / 96
}

/// Computes vertical scrollbar bounds `(max_scroll_y, clamped_scroll_y, needs_vscroll)`
/// for a scaled layout height (`content_h_px`) inside a client viewport (`viewport_h_px`).
pub fn compute_vertical_scroll_metrics(
    content_h_px: i32,
    viewport_h_px: i32,
    current_scroll_y: i32,
) -> (i32, i32, bool) {
    let max_scroll_y = content_h_px.saturating_sub(viewport_h_px).max(0);
    let clamped_scroll_y = current_scroll_y.clamp(0, max_scroll_y);
    let needs_vscroll = max_scroll_y > 0;
    (max_scroll_y, clamped_scroll_y, needs_vscroll)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DipRect {
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
}

impl DipRect {
    pub const fn new(x: i32, y: i32, w: i32, h: i32) -> Self {
        Self { x, y, w, h }
    }

    #[allow(dead_code)]
    pub const fn right(self) -> i32 {
        self.x + self.w
    }

    #[allow(dead_code)]
    pub const fn bottom(self) -> i32 {
        self.y + self.h
    }

    #[allow(dead_code)]
    pub fn scaled(self, dpi: u32) -> Self {
        Self {
            x: scale_dip(self.x, dpi),
            y: scale_dip(self.y, dpi),
            w: scale_dip(self.w, dpi),
            h: scale_dip(self.h, dpi),
        }
    }

    #[allow(dead_code)]
    pub const fn overlaps(self, other: Self) -> bool {
        self.x < other.right()
            && other.x < self.right()
            && self.y < other.bottom()
            && other.y < self.bottom()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MainLayout {
    pub client_w: i32,
    pub client_h: i32,

    // Khu 1: Chọn USB
    pub grp_usb: DipRect,
    pub combo_drive: DipRect,
    pub btn_refresh: DipRect,
    pub chk_auto_guard: DipRect,
    pub chk_autostart: DipRect,
    pub lbl_auto_guard_hint: DipRect,
    pub lbl_verdict: DipRect,

    // Khu 2: Thao tác 1 chạm (4 nút lớn)
    pub grp_actions: DipRect,
    pub btn_simple_clean: DipRect,
    pub btn_simple_protect: DipRect,
    pub btn_simple_safecopy: DipRect,
    pub btn_simple_format: DipRect,

    // Khu 3: Tiến trình & Kết quả + Thanh chuyển đổi Nâng cao
    pub grp_result: DipRect,
    pub progress_bar: DipRect,
    pub lbl_stage: DipRect,
    pub edit_log: DipRect,
    pub lbl_simple_note: DipRect,
    pub btn_toggle_advanced: DipRect,

    // Khu 4: Tùy chọn nâng cao (chỉ hiện khi advanced_expanded == true)
    pub grp_advanced: DipRect,
    pub btn_personal_quarantine: DipRect,
    pub btn_verify: DipRect,
    pub btn_provision_adv: DipRect,
    pub btn_clear_log: DipRect,
    pub chk_fixed_usb: DipRect,

    pub lbl_label: DipRect,
    pub edit_label: DipRect,
    pub lbl_datadir: DipRect,
    pub edit_datadir: DipRect,
    pub btn_regen_dir: DipRect,

    pub lbl_profile: DipRect,
    pub combo_profile: DipRect,
    pub lbl_format: DipRect,
    pub combo_format: DipRect,

    pub chk_bitlocker: DipRect,
    pub lbl_bl_path: DipRect,
    pub edit_bl_path: DipRect,
    pub btn_bl_browse: DipRect,

    pub lbl_bl_last4: DipRect,
    pub edit_bl_last4: DipRect,
    pub lbl_sign_key: DipRect,
    pub edit_sign_key: DipRect,
    pub btn_sign_browse: DipRect,

    pub lbl_verify_key: DipRect,
    pub edit_verify_key: DipRect,
    pub btn_verify_browse: DipRect,
    pub chk_dry_run: DipRect,

    pub security_banner: DipRect,
}

/// Computes exact zero-overlap DIP coordinates for both Simple Mode (660x470)
/// and Expanded Advanced Mode (860x740).
pub const fn compute_main_layout(advanced_expanded: bool) -> MainLayout {
    let client_w = if advanced_expanded {
        ADVANCED_CLIENT_W
    } else {
        SIMPLE_CLIENT_W
    };
    let client_h = if advanced_expanded {
        ADVANCED_CLIENT_H
    } else {
        SIMPLE_CLIENT_H
    };

    let grp_w = client_w - 32;
    let inner_w = client_w - 56;
    let col_gap = 12;
    let btn_w = (inner_w - col_gap) / 2;
    let right_col_x = 28 + btn_w + col_gap;

    MainLayout {
        client_w,
        client_h,

        // Khu 1: Chọn USB (y: 56..166)
        grp_usb: DipRect::new(16, 56, grp_w, 110),
        combo_drive: DipRect::new(28, 75, client_w - 160, 24),
        btn_refresh: DipRect::new(client_w - 124, 74, 96, 26),
        chk_auto_guard: DipRect::new(28, 103, 210, 20),
        chk_autostart: DipRect::new(248, 103, 290, 20),
        lbl_auto_guard_hint: DipRect::new(544, 104, client_w - 572, 20),
        lbl_verdict: DipRect::new(28, 127, inner_w, 34),

        // Khu 2: Thao tác 1 chạm (y: 172..276)
        grp_actions: DipRect::new(16, 172, grp_w, 104),
        btn_simple_clean: DipRect::new(28, 191, btn_w, 36),
        btn_simple_protect: DipRect::new(right_col_x, 191, btn_w, 36),
        btn_simple_safecopy: DipRect::new(28, 232, btn_w, 36),
        btn_simple_format: DipRect::new(right_col_x, 232, btn_w, 36),

        // Khu 3: Tiến trình & Kết quả (y: 282..424) + Footer toggle (y: 430..464)
        grp_result: DipRect::new(16, 282, grp_w, 142),
        progress_bar: DipRect::new(28, 302, inner_w, 15),
        lbl_stage: DipRect::new(28, 321, inner_w, 19),
        edit_log: DipRect::new(28, 343, inner_w, 73),
        lbl_simple_note: DipRect::new(16, 430, client_w - 216, 34),
        btn_toggle_advanced: DipRect::new(client_w - 192, 433, 176, 28),

        // Khu 4: Tùy chọn nâng cao (y: 470..686) + Security Banner (y: 692..732)
        grp_advanced: DipRect::new(16, 470, ADVANCED_CLIENT_W - 32, 216),
        btn_personal_quarantine: DipRect::new(28, 490, 176, 28),
        btn_verify: DipRect::new(212, 490, 164, 28),
        btn_provision_adv: DipRect::new(384, 490, 186, 28),
        btn_clear_log: DipRect::new(578, 490, 104, 28),
        chk_fixed_usb: DipRect::new(692, 493, 140, 22),

        lbl_label: DipRect::new(28, 528, 122, 20),
        edit_label: DipRect::new(154, 526, 216, 24),
        lbl_datadir: DipRect::new(384, 528, 112, 20),
        edit_datadir: DipRect::new(500, 526, 214, 24),
        btn_regen_dir: DipRect::new(722, 525, 110, 26),

        lbl_profile: DipRect::new(28, 560, 122, 20),
        combo_profile: DipRect::new(154, 558, 276, 24),
        lbl_format: DipRect::new(444, 560, 116, 20),
        combo_format: DipRect::new(564, 558, 268, 24),

        chk_bitlocker: DipRect::new(28, 591, 246, 22),
        lbl_bl_path: DipRect::new(282, 592, 126, 20),
        edit_bl_path: DipRect::new(412, 590, 302, 24),
        btn_bl_browse: DipRect::new(722, 589, 110, 26),

        lbl_bl_last4: DipRect::new(28, 624, 122, 20),
        edit_bl_last4: DipRect::new(154, 622, 114, 24),
        lbl_sign_key: DipRect::new(282, 624, 148, 20),
        edit_sign_key: DipRect::new(434, 622, 280, 24),
        btn_sign_browse: DipRect::new(722, 621, 110, 26),

        lbl_verify_key: DipRect::new(28, 656, 172, 20),
        edit_verify_key: DipRect::new(204, 654, 362, 24),
        btn_verify_browse: DipRect::new(574, 653, 102, 26),
        chk_dry_run: DipRect::new(688, 655, 144, 22),

        security_banner: DipRect::new(16, 692, ADVANCED_CLIENT_W - 32, 40),
    }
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
#[allow(clippy::too_many_arguments)]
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
// Personal Cross-OS Shield, Auto-Guard & Quarantine Formatters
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

pub const MAX_AUTOGUARD_DIALOG_FINDINGS: usize = 10;

fn append_threat_lines_limited(
    lines: &mut Vec<String>,
    findings: &[ThreatFinding],
    limit: Option<usize>,
) {
    if findings.is_empty() {
        return;
    }
    lines.push(format!("Danh sách mối đe dọa ({} mục):", findings.len()));
    let shown = limit.map_or(findings.len(), |max| findings.len().min(max));
    for (idx, f) in findings.iter().take(shown).enumerate() {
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
    if findings.len() > shown {
        lines.push(format!(
            "  ... và còn {} mối đe dọa khác (xem chi tiết đầy đủ tại khung Nhật ký).",
            findings.len() - shown
        ));
    }
}

fn append_threat_lines(lines: &mut Vec<String>, findings: &[ThreatFinding]) {
    append_threat_lines_limited(lines, findings, None);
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
    lines.push("=== KẾT QUẢ CHÉP AN TOÀN VỀ MÁY (SAFE-COPY CDR) ===".to_string());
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

/// Detects newly arrived non-system USB drives (`bus_type == BusType::Usb`) by comparing
/// current enumerated drives against previously known uppercase drive letters.
#[allow(dead_code)]
pub fn detect_newly_arrived_drives(
    previous_letters: &[char],
    current_drives: &[(DriveInfo, DriveSafetyVerdict)],
) -> Vec<DriveInfo> {
    let mut arrived = Vec::new();
    let mut seen_new = Vec::new();
    for (drive, _verdict) in current_drives {
        if drive.bus_type != BusType::Usb
            || drive.is_system_or_boot
            || drive.has_pagefile_or_hiber
        {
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

pub type UsbDriveIdentity = (char, String, String, u64);

/// Extracts a normalized `(drive_letter, volume_guid, serial_number, size_bytes)` identity tuple
/// so same-letter USB swaps (e.g. SanDisk 32GB -> Kingston 64GB on `E:`) are distinguished cleanly.
pub fn usb_drive_identity(drive: &DriveInfo) -> UsbDriveIdentity {
    (
        drive.drive_letter.to_ascii_uppercase(),
        drive.volume_guid.trim().to_ascii_uppercase(),
        drive.serial_number.trim().to_ascii_uppercase(),
        drive.size_bytes,
    )
}

pub fn usb_drive_identity_matches(a: &UsbDriveIdentity, b: &UsbDriveIdentity) -> bool {
    a.0.eq_ignore_ascii_case(&b.0)
        && a.1.trim().eq_ignore_ascii_case(b.1.trim())
        && a.2.trim().eq_ignore_ascii_case(b.2.trim())
        && a.3 == b.3
}

/// Re-verifies right before an Auto-Guard clean that the live drive at `expected.0`
/// is still a non-system `BusType::Usb` drive matching `expected` (`volume_guid`,
/// `serial_number`, `size_bytes`) so a swapped drive at the same letter cannot be cleaned mistakenly.
pub fn verify_live_usb_drive_identity<'a>(
    expected: &UsbDriveIdentity,
    live_drives: &'a [DriveInfo],
) -> Result<&'a DriveInfo, String> {
    let target_letter = expected.0.to_ascii_uppercase();
    let Some(live) = live_drives
        .iter()
        .find(|d| d.drive_letter.to_ascii_uppercase() == target_letter)
    else {
        return Err(format!(
            "Từ chối làm sạch tự động: Ổ USB [{target_letter}:] đã bị rút ra hoặc ngắt kết nối trước khi xử lý."
        ));
    };

    if live.bus_type != BusType::Usb || live.is_system_or_boot || live.has_pagefile_or_hiber {
        return Err(format!(
            "Từ chối làm sạch tự động: Ổ đĩa [{target_letter}:] không còn là USB ngoài hợp lệ (Bus: {}).",
            bus_type_name(live.bus_type)
        ));
    }

    let actual = usb_drive_identity(live);
    if !usb_drive_identity_matches(expected, &actual) {
        return Err(format!(
            "CẢNH BÁO AN TOÀN: Ổ đĩa [{target_letter}:] đã bị tráo đổi sang thiết bị USB khác (không khớp Volume GUID / Serial / dung lượng với thiết bị vừa quét). Đã hủy làm sạch tự động."
        ));
    }

    Ok(live)
}

/// Detects newly arrived or swapped non-system USB drives (`bus_type == BusType::Usb`)
/// using full hardware identity `(drive_letter, volume_guid, serial_number, size_bytes)`,
/// deduplicated by identity.
pub fn detect_newly_arrived_usb_identities(
    previous: &[UsbDriveIdentity],
    current_drives: &[(DriveInfo, DriveSafetyVerdict)],
) -> Vec<DriveInfo> {
    let mut arrived = Vec::new();
    let mut seen_new: Vec<UsbDriveIdentity> = Vec::new();
    for (drive, _verdict) in current_drives {
        if drive.bus_type != BusType::Usb
            || drive.is_system_or_boot
            || drive.has_pagefile_or_hiber
        {
            continue;
        }
        let id = usb_drive_identity(drive);
        let was_known = previous
            .iter()
            .any(|prev| usb_drive_identity_matches(prev, &id));
        if !was_known
            && !seen_new
                .iter()
                .any(|seen| usb_drive_identity_matches(seen, &id))
        {
            seen_new.push(id);
            arrived.push(drive.clone());
        }
    }
    arrived
}

fn mounted_usb_identity_key(u: &MountedUsbInfo) -> (String, String, Option<u64>) {
    (
        u.mount_path
            .trim()
            .trim_end_matches(['\\', '/'])
            .to_ascii_uppercase(),
        u.label.clone(),
        u.total_bytes,
    )
}

/// Detects newly mounted USBs across `--watch-bg` snapshots keyed on `(mount_path, label, total_bytes)`.
pub fn detect_newly_mounted_usbs(
    previous: &[MountedUsbInfo],
    current: &[MountedUsbInfo],
) -> Vec<MountedUsbInfo> {
    current
        .iter()
        .filter(|curr| {
            let key = mounted_usb_identity_key(curr);
            !previous
                .iter()
                .any(|prev| mounted_usb_identity_key(prev) == key)
        })
        .cloned()
        .collect()
}

/// Strips control characters and caps length for Win32 `Shell_NotifyIconW` balloon fields.
pub fn sanitize_balloon_text(raw: &str, max_chars: usize) -> String {
    raw.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(max_chars)
        .collect::<String>()
        .trim()
        .to_string()
}

/// Formats `(title, body, is_critical)` for Win32 `Shell_NotifyIconW` `NIF_INFO` balloon alerts.
pub fn format_watch_bg_balloon(
    usb: &MountedUsbInfo,
    report: &ScanReport,
) -> (String, String, bool) {
    let is_critical = matches!(report.verdict, ScanVerdict::Infected | ScanVerdict::Tampered);
    let title = sanitize_balloon_text(&format!("USB An Toàn — Cảnh báo {}", usb.label), 63);
    let body = sanitize_balloon_text(
        &format!(
            "Phát hiện {} mối đe dọa ({}) trên {}. KHÔNG mở tệp trước khi Quét & Làm sạch USB!",
            report.findings.len(),
            scan_verdict_vi(report.verdict),
            usb.mount_path
        ),
        255,
    );
    (title, body, is_critical)
}

// ============================================================================
// Windows Startup Auto-Guard Helpers (Zero-Admin, Cross-OS Testable)
// ============================================================================

const WINDOWS_STARTUP_SUBDIRS: [&str; 5] = [
    "Microsoft",
    "Windows",
    "Start Menu",
    "Programs",
    "Startup",
];
pub const WINDOWS_STARTUP_CMD_FILENAME: &str = "USBAnToan_AutoGuard.cmd";

#[cfg_attr(not(windows), allow(dead_code))]
pub fn windows_appdata_dir() -> Option<PathBuf> {
    std::env::var_os("APPDATA")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("USERPROFILE")
                .filter(|v| !v.is_empty())
                .map(|p| PathBuf::from(p).join("AppData").join("Roaming"))
        })
}

pub fn windows_startup_cmd_path(appdata: &Path) -> PathBuf {
    let mut path = appdata.to_path_buf();
    for seg in WINDOWS_STARTUP_SUBDIRS {
        path.push(seg);
    }
    path.push(WINDOWS_STARTUP_CMD_FILENAME);
    path
}

fn ensure_no_symlink_in_startup_ancestors(appdata: &Path) -> Result<(), String> {
    let mut cur = appdata.to_path_buf();
    for seg in WINDOWS_STARTUP_SUBDIRS {
        cur.push(seg);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(format!(
                        "Từ chối thao tác qua thư mục liên kết tượng trưng (symlink): '{}'.",
                        cur.display()
                    ));
                }
                if !meta.is_dir() {
                    return Err(format!(
                        "Đường dẫn thư mục Startup không hợp lệ (không phải thư mục): '{}'.",
                        cur.display()
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
            Err(e) => {
                return Err(format!(
                    "Không thể kiểm tra thư mục Startup '{}': {e}",
                    cur.display()
                ));
            }
        }
    }
    Ok(())
}

pub fn render_windows_autostart_cmd(gui_exe: &Path) -> Result<String, String> {
    let raw = gui_exe.to_string_lossy();
    if raw.chars().any(char::is_control) {
        return Err("Đường dẫn tệp thực thi chứa ký tự điều khiển không hợp lệ.".to_string());
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Đường dẫn tệp USBAnToan_v3.exe không được để trống.".to_string());
    }
    if trimmed.contains('"') {
        return Err("Đường dẫn tệp thực thi không được chứa dấu ngoặc kép (\").".to_string());
    }
    let escaped = trimmed.replace('%', "%%");
    Ok(format!(
        "@echo off\r\nsetlocal DisableDelayedExpansion\r\nchcp 65001 >nul\r\nif exist \"{escaped}\" start \"\" \"{escaped}\" --watch-bg\r\n"
    ))
}

pub fn windows_autostart_status_in(appdata: &Path) -> bool {
    if ensure_no_symlink_in_startup_ancestors(appdata).is_err() {
        return false;
    }
    let path = windows_startup_cmd_path(appdata);
    fs::symlink_metadata(&path)
        .map(|meta| meta.file_type().is_file())
        .unwrap_or(false)
}

pub fn set_windows_autostart_in(
    appdata: &Path,
    gui_exe: &Path,
    enabled: bool,
) -> Result<bool, String> {
    ensure_no_symlink_in_startup_ancestors(appdata)?;
    let path = windows_startup_cmd_path(appdata);

    let existing_meta = match fs::symlink_metadata(&path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "Từ chối thao tác trên liên kết tượng trưng (symlink) tại '{}'.",
                    path.display()
                ));
            }
            if meta.is_dir() {
                return Err(format!(
                    "Đường dẫn mục tiêu '{}' đang là thư mục, không phải tệp cấu hình.",
                    path.display()
                ));
            }
            Some(meta)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => {
            return Err(format!(
                "Không thể kiểm tra cấu hình tự chạy tại '{}': {e}",
                path.display()
            ));
        }
    };

    if enabled {
        let content = render_windows_autostart_cmd(gui_exe)?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| {
                format!(
                    "Không thể tạo thư mục Startup '{}': {e}",
                    parent.display()
                )
            })?;
        }
        ensure_no_symlink_in_startup_ancestors(appdata)?;
        if existing_meta.is_some() {
            fs::write(&path, content.as_bytes()).map_err(|e| {
                format!(
                    "Không thể cập nhật cấu hình tự chạy tại '{}': {e}",
                    path.display()
                )
            })?;
        } else {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
                .map_err(|e| {
                    format!(
                        "Không thể tạo tệp tự chạy tại '{}': {e}",
                        path.display()
                    )
                })?;
            file.write_all(content.as_bytes()).map_err(|e| {
                format!(
                    "Không thể ghi cấu hình tự chạy tại '{}': {e}",
                    path.display()
                )
            })?;
        }
        Ok(true)
    } else {
        if existing_meta.is_some() {
            fs::remove_file(&path).map_err(|e| {
                format!(
                    "Không thể xóa cấu hình tự chạy tại '{}': {e}",
                    path.display()
                )
            })?;
        }
        Ok(false)
    }
}

fn sanitize_single_line(raw: &str) -> String {
    raw.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .trim()
        .to_string()
}

/// Formats a single crisp row inside the Win32 Quarantine Picker `LISTBOX`.
pub fn format_quarantine_picker_row(item: &QuarantinedItem) -> String {
    let restore_name = sanitize_single_line(&item.suggested_restore_name);
    let q_name = sanitize_single_line(&item.quarantine_name);
    let display_name = if restore_name.is_empty() {
        q_name.as_str()
    } else {
        restore_name.as_str()
    };
    let size = format_bytes_human(item.size_bytes);
    let modified = sanitize_single_line(&item.modified_utc);
    let modified_disp = if modified.is_empty() {
        "N/A"
    } else {
        modified.as_str()
    };
    format!("{display_name}  |  {size}  |  {modified_disp}  |  {q_name}")
}

/// Formats the final brief safety confirmation prompt shown ONLY after the user picks an item.
pub fn format_quarantine_selected_confirm_prompt(
    mount_path: &str,
    item: &QuarantinedItem,
) -> String {
    let hash_preview = if item.sha256.len() > 16 {
        format!("{}...", &item.sha256[..16])
    } else if item.sha256.is_empty() {
        "N/A".to_string()
    } else {
        item.sha256.clone()
    };
    format!(
        "USB mục tiêu     : {mount_path}\r\nTệp trong kho    : {}\r\nKhôi phục thành  : {}\r\nKích thước       : {} (SHA-256: {hash_preview})\r\n\r\nLƯU Ý AN TOÀN: Chỉ khôi phục nếu bạn chắc chắn đây là tệp sạch bị cách ly nhầm.\r\nHệ thống sẽ tự đổi tên nếu trùng tệp sẵn có (không ghi đè).\r\nBạn có chắc chắn muốn khôi phục tệp này không?",
        item.quarantine_name,
        item.suggested_restore_name,
        format_bytes_human(item.size_bytes),
    )
}

/// Picks the most recently modified item inside `.usbat_quarantine` (deterministic tie-break by name).
#[allow(dead_code)]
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
#[allow(dead_code)]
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
        "Lưu ý an toàn    : Hãy bấm \"Quét & Làm sạch USB\" hoặc \"Bảo vệ USB này\" lại nếu cần cập nhật hồ sơ bảo vệ.".to_string(),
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
/// Caps non-clean threat listings at `MAX_AUTOGUARD_DIALOG_FINDINGS` (`10`) so `MessageBoxW`
/// stays compact on screen while full threat details are logged to `edit_log`.
pub fn format_auto_guard_notification(report: &ScanReport) -> (String, String) {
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
        let mut detail_lines = Vec::new();
        detail_lines.push(format!(
            "=== KẾT QUẢ QUÉT MÃ ĐỘC & NIÊM PHONG ({}) — {} ===",
            report.mount_path,
            scan_verdict_vi(report.verdict)
        ));
        detail_lines.push(format!(
            "Thời điểm UTC    : {} | Tổng tệp đã quét: {} tệp",
            report.scanned_at_utc, report.total_files_scanned
        ));
        detail_lines.push(format!(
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
        append_threat_lines_limited(
            &mut detail_lines,
            &report.findings,
            Some(MAX_AUTOGUARD_DIALOG_FINDINGS),
        );
        detail_lines.push(format!("Tóm tắt          : {}", report.summary_vi));
        let details = detail_lines.join("\r\n");

        let body = format!(
            "AUTO-GUARD PHÁT HIỆN MỐI ĐE DỌA / DẤU HIỆU XÂM PHẠM NGAY KHI CẮM USB!\r\nKhông mở trực tiếp tệp lạ trên USB trước khi xử lý.\r\n\r\n{details}\r\n\r\nBạn có muốn nhấn YES để thực hiện \"Quét & Làm sạch USB\" ngay bây giờ không?"
        );
        (title, body)
    }
}

// ============================================================================
// v3.3.5 Simple 1-Click Mode Plain-Vietnamese Formatters & Provision Defaults
// ============================================================================

pub const EMPTY_DRIVE_VERDICT_VI: &str =
    "Chưa thấy USB nào — cắm USB vào máy, phần mềm sẽ tự nhận ngay.";

/// Returns the calm Vietnamese empty-state message when zero USB drives are connected.
pub fn format_empty_drive_status() -> &'static str {
    EMPTY_DRIVE_VERDICT_VI
}

/// Keeps only non-system USB drives for UI selection so internal OS/SATA/NVMe drives
/// never trigger false system-blocked alerts when no USB is connected.
pub fn filter_usb_display_drives(
    evaluated: Vec<(DriveInfo, DriveSafetyVerdict)>,
) -> Vec<(DriveInfo, DriveSafetyVerdict)> {
    evaluated
        .into_iter()
        .filter(|(drive, _)| {
            drive.bus_type == BusType::Usb
                && !drive.is_system_or_boot
                && !drive.has_pagefile_or_hiber
        })
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimpleProvisionDefaults {
    pub volume_label: String,
    pub data_dir_name: String,
    pub profile: ProvisionProfile,
    pub format_mode: FormatMode,
    pub allow_fixed_usb_override: bool,
    pub bitlocker_enabled: bool,
    pub dry_run: bool,
}

/// Returns v2.6-style 1-click NTFS hardening defaults for Simple Mode:
/// label `"USB_ANTOAN"`, fresh `DATA_*` folder name, `DataOnlyNoExec` + `QuickNtfs`.
pub fn default_simple_provision_defaults() -> SimpleProvisionDefaults {
    SimpleProvisionDefaults {
        volume_label: "USB_ANTOAN".to_string(),
        data_dir_name: generate_data_dir_name(),
        profile: ProvisionProfile::DataOnlyNoExec,
        format_mode: FormatMode::QuickNtfs,
        allow_fixed_usb_override: false,
        bitlocker_enabled: false,
        dry_run: false,
    }
}

/// Formats a calm, everyday-Vietnamese drive status line for Compact Simple Mode.
pub fn format_simple_drive_status(drive: &DriveInfo, verdict: &DriveSafetyVerdict) -> String {
    let model = if drive.model.trim().is_empty() {
        "Ổ USB"
    } else {
        drive.model.trim()
    };
    let size = format_bytes_human(drive.size_bytes);
    let fs = if drive.current_filesystem.trim().is_empty() {
        "chưa định dạng"
    } else {
        drive.current_filesystem.trim()
    };
    match verdict {
        DriveSafetyVerdict::Allowed { warnings } if warnings.is_empty() => format!(
            "Sẵn sàng: Ổ {}: ({model}, {size}, {fs}) — Bấm 1 nút bên dưới để thực hiện.",
            drive.drive_letter
        ),
        DriveSafetyVerdict::Allowed { warnings } => format!(
            "Lưu ý ({} cảnh báo): Ổ {}: ({model}, {size}) — {}",
            warnings.len(),
            drive.drive_letter,
            warnings.join(" • ")
        ),
        DriveSafetyVerdict::Blocked { reasons } => {
            if drive.is_system_or_boot || drive.has_pagefile_or_hiber {
                format!(
                    "Đã khóa bảo vệ ổ hệ thống {}: — Không thực hiện thao tác lên ổ này.",
                    drive.drive_letter
                )
            } else {
                format!(
                    "Ổ {}: không cho phép định dạng tự động ({}). Vẫn có thể Quét hoặc Lấy tài liệu sạch.",
                    drive.drive_letter,
                    reasons.join(" • ")
                )
            }
        }
    }
}

/// Formats a `OneClickProtectReport` in plain everyday Vietnamese (no SHA-256 hex or crypto jargon).
pub fn format_oneclick_protect_simple(report: &OneClickProtectReport) -> String {
    let badge = match report.status.as_str() {
        "PROTECTED" => "ĐÃ BẢO VỆ USB AN TOÀN",
        "CLEANED_AND_PROTECTED" => "ĐÃ LÀM SẠCH & BẢO VỆ USB AN TOÀN",
        _ => "CẦN LƯU Ý THÊM",
    };

    let mut lines = Vec::new();
    lines.push(format!("=== {badge} ({}) ===", report.mount_path));
    if !report.headline_vi.trim().is_empty() {
        lines.push(report.headline_vi.trim().to_string());
    }
    if !report.detail_vi.trim().is_empty() {
        lines.push(report.detail_vi.trim().to_string());
    }
    lines.push(format!(
        "  • Số tài liệu đã được bảo vệ : {} tệp",
        report.files_protected
    ));
    if report.threats_cleaned > 0 {
        lines.push(format!(
            "  • Tệp độc hại đã gom cách ly : {} mục",
            report.threats_cleaned
        ));
    }
    if report.unhidden_count > 0 {
        lines.push(format!(
            "  • Thư mục/tệp ẩn đã hiện lại : {} mục",
            report.unhidden_count
        ));
    }
    lines.join("\r\n")
}

/// Formats a `OneClickCleanReport` in plain everyday Vietnamese (no SHA-256 hex or crypto jargon).
pub fn format_oneclick_clean_simple(report: &OneClickCleanReport) -> String {
    const MAX_FRIENDLY_LINES: usize = 12;

    let badge = match report.status.as_str() {
        "CLEAN" => "USB SẠCH — AN TOÀN ĐỂ SỬ DỤNG",
        "CLEANED" => "ĐÃ QUÉT & LÀM SẠCH USB XONG",
        _ => "PHÁT HIỆN MỤC CẦN KIỂM TRA THÊM",
    };

    let mut lines = Vec::new();
    lines.push(format!("=== {badge} ({}) ===", report.mount_path));
    if !report.headline_vi.trim().is_empty() {
        lines.push(report.headline_vi.trim().to_string());
    }
    if !report.detail_vi.trim().is_empty() {
        lines.push(report.detail_vi.trim().to_string());
    }
    if report.threats_found == 0 {
        lines.push("  • Không phát hiện tệp độc hại hay dấu hiệu bất thường.".to_string());
    } else {
        lines.push(format!(
            "  • Tổng số mục nghi vấn       : {} mục",
            report.threats_found
        ));
        lines.push(format!(
            "  • Đã gom cách ly an toàn     : {} mục",
            report.threats_cleaned
        ));
        if report.unhidden_count > 0 {
            lines.push(format!(
                "  • Thư mục/tệp ẩn đã hiện lại : {} mục",
                report.unhidden_count
            ));
        }
    }
    if !report.friendly_findings.is_empty() {
        lines.push("Chi tiết dễ hiểu:".to_string());
        for (idx, item) in report
            .friendly_findings
            .iter()
            .take(MAX_FRIENDLY_LINES)
            .enumerate()
        {
            lines.push(format!("  {}. {}", idx + 1, item));
        }
        if report.friendly_findings.len() > MAX_FRIENDLY_LINES {
            lines.push(format!(
                "  ... và còn {} mục khác.",
                report.friendly_findings.len() - MAX_FRIENDLY_LINES
            ));
        }
    }
    lines.join("\r\n")
}

/// Formats a `OneClickSafeCopyReport` in plain everyday Vietnamese (no SHA-256 hex or crypto jargon).
pub fn format_oneclick_safe_copy_simple(report: &OneClickSafeCopyReport) -> String {
    let mut lines = Vec::new();
    lines.push(format!(
        "=== ĐÃ LẤY TÀI LIỆU SẠCH VỀ MÁY ({}) ===",
        report.source_mount
    ));
    if !report.headline_vi.trim().is_empty() {
        lines.push(report.headline_vi.trim().to_string());
    }
    if !report.detail_vi.trim().is_empty() {
        lines.push(report.detail_vi.trim().to_string());
    }
    lines.push(format!(
        "  • Thư mục lưu trên máy tính  : {}",
        report.dest_dir
    ));
    lines.push(format!(
        "  • Tài liệu sạch đã chép      : {} tệp",
        report.copied_count
    ));
    if report.disarmed_count > 0 {
        lines.push(format!(
            "  • Tài liệu đã lọc sạch mã lạ : {} tệp",
            report.disarmed_count
        ));
    }
    if report.blocked_count > 0 {
        lines.push(format!(
            "  • Tệp nguy hiểm đã chặn lại  : {} tệp",
            report.blocked_count
        ));
    }
    if report.folder_opened {
        lines.push("  • Đã tự động mở thư mục tài liệu sạch cho bạn.".to_string());
    }
    lines.join("\r\n")
}

/// Formats a `ProvisionResult` in plain everyday Vietnamese for Simple Mode (hiding hex hashes/keys).
pub fn format_provision_result_simple(res: &ProvisionResult) -> String {
    let mut lines = Vec::new();
    lines.push(format!(
        "=== TẠO MỚI USB AN TOÀN THÀNH CÔNG ({}:) ===",
        res.drive_letter
    ));
    lines.push(format!(
        "USB [{}:] đã được tạo mới an toàn và sẵn sàng sử dụng ngay.",
        res.drive_letter
    ));
    lines.push(format!("  • Tên ổ USB        : {}", res.volume_label));
    lines.push(format!(
        "  • Thư mục lưu tệp  : {}:\\{}",
        res.drive_letter, res.data_dir_name
    ));
    lines.push(format!(
        "  • Thời gian tạo    : {:.1} giây",
        res.elapsed_ms as f64 / 1000.0
    ));
    lines.push(
        "  • Gợi ý sử dụng    : Hãy lưu tài liệu của bạn vào bên trong thư mục lưu tệp ở trên."
            .to_string(),
    );
    lines.join("\r\n")
}

/// Formats a friendly plain-Vietnamese error dialog `(title, body)` for 1-click actions.
pub fn format_simple_error_dialog(action_vi: &str, err: &CoreError) -> (String, String) {
    let title = format!("USB An Toàn v{TOOL_VERSION} — Không thể {action_vi}");
    let mut lines = Vec::new();
    lines.push(format!("Chưa thể hoàn tất thao tác {action_vi}."));
    lines.push(format!("Lý do: {}", err.message_vi));
    if !err.locking_processes.is_empty() {
        lines.push(String::new());
        lines.push("Các ứng dụng đang mở tệp trên USB:".to_string());
        for p in &err.locking_processes {
            lines.push(format!("  • {} ({})", p.name, p.description));
        }
    }
    if !err.remediation_vi.trim().is_empty() {
        lines.push(String::new());
        lines.push(format!("Cách khắc phục:\r\n{}", err.remediation_vi));
    }
    (title, lines.join("\r\n"))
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
    fn safe_copy_report_formats_cleanly() {
        let report = SafeCopyReport {
            source_mount: "E:\\".to_string(),
            dest_dir: r"C:\Users\User\Desktop\USBAnToan_TaiLieuSach\20261205_143000".to_string(),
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
    fn window_title_and_banner_reference_v335() {
        assert_eq!(TOOL_VERSION, "3.3.5");
        assert!(SECURITY_BOUNDARY_BANNER_VI.contains("v3.3.5"));
        assert!(SECURITY_BOUNDARY_BANNER_VI.contains("Auto-Guard"));
        assert!(SECURITY_BOUNDARY_BANNER_VI.contains("Kho Cách Ly"));
        assert_eq!(
            HEADER_TITLE_SIMPLE_VI,
            "USB An Toàn v3.3.5 — Đơn giản, An toàn, 1 Chạm"
        );
        assert_eq!(format_header_title_simple(), HEADER_TITLE_SIMPLE_VI);
        assert_eq!(
            HEADER_SUBTITLE_SIMPLE_VI,
            "Cắm USB → Chọn ổ → Bấm 1 nút là xong  •  Tự quét an toàn khi cắm USB"
        );
        let title = format_window_title();
        assert_eq!(
            title,
            format!("USB An Toàn v{TOOL_VERSION} — Bảo vệ USB Đơn giản & An toàn")
        );
    }

    #[test]
    fn detect_newly_arrived_drives_filters_known_system_and_non_usb_drives() {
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

        let mut sata_g = sample_drive();
        sata_g.drive_letter = 'G';
        sata_g.bus_type = BusType::Sata;

        let mut virtual_h = sample_drive();
        virtual_h.drive_letter = 'H';
        virtual_h.bus_type = BusType::Virtual;

        let current = vec![
            (sys_c, DriveSafetyVerdict::Blocked { reasons: vec!["System".into()] }),
            (hiber_d, DriveSafetyVerdict::Blocked { reasons: vec!["Pagefile".into()] }),
            (sata_g, DriveSafetyVerdict::Blocked { reasons: vec!["SATA".into()] }),
            (virtual_h, DriveSafetyVerdict::Blocked { reasons: vec!["Virtual".into()] }),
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
    fn detect_newly_mounted_usbs_and_watch_bg_balloon_work() {
        let usb_e1 = MountedUsbInfo {
            mount_path: "E:\\".to_string(),
            label: "USB_OLD".to_string(),
            filesystem: "FAT32".to_string(),
            total_bytes: Some(8_000_000_000),
            free_bytes: Some(4_000_000_000),
            removable: true,
            sealed: false,
            platform: "windows".to_string(),
        };
        let usb_e2_swapped = MountedUsbInfo {
            mount_path: "E:\\".to_string(),
            label: "USB_NEW\n\x1b[31m".to_string(),
            filesystem: "exFAT".to_string(),
            total_bytes: Some(32_000_000_000),
            free_bytes: Some(16_000_000_000),
            removable: true,
            sealed: false,
            platform: "windows".to_string(),
        };
        assert!(detect_newly_mounted_usbs(
            std::slice::from_ref(&usb_e1),
            std::slice::from_ref(&usb_e1),
        )
        .is_empty());
        let swapped = detect_newly_mounted_usbs(
            std::slice::from_ref(&usb_e1),
            std::slice::from_ref(&usb_e2_swapped),
        );
        assert_eq!(swapped.len(), 1);

        let infected = ScanReport {
            mount_path: "E:\\".to_string(),
            verdict: ScanVerdict::Infected,
            scanned_at_utc: "2026-12-05T12:20:00Z".to_string(),
            tool_version: TOOL_VERSION.to_string(),
            total_files_scanned: 4,
            manifest_present: false,
            manifest_signature_valid: None,
            findings: vec![ThreatFinding {
                relative_path: "Virus.lnk".to_string(),
                kind: ThreatKind::MaliciousShortcutLnk,
                severity: ThreatSeverity::Critical,
                detail_vi: "LNK độc hại.".to_string(),
                detected_magic: None,
                quarantine_recommended: true,
                disarmable_ooxml: false,
            }],
            summary_vi: "Nhiễm mã độc.".to_string(),
        };
        let (title, body, is_critical) = format_watch_bg_balloon(&usb_e2_swapped, &infected);
        assert!(is_critical);
        assert!(!title.contains('\n'));
        assert!(!title.contains('\x1b'));
        assert!(title.chars().count() <= 63);
        assert!(body.chars().count() <= 255);
        assert!(body.contains("Quét & Làm sạch USB"));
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
        assert!(txt.contains("Quét & Làm sạch USB"));
        assert!(txt.contains("Bảo vệ USB này"));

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
        assert!(warn_body.contains("Quét & Làm sạch USB"));
    }

    fn assert_no_crypto_jargon_or_hex(text: &str) {
        let lower = text.to_ascii_lowercase();
        for forbidden in [
            "sha-256",
            "sha256",
            "ed25519",
            "manifest",
            "verifying key",
            "audit hash",
            "ooxml",
        ] {
            assert!(
                !lower.contains(forbidden),
                "Simple summary must not contain crypto jargon '{forbidden}':\n{text}"
            );
        }
        // Reject any 32+ continuous hex run (e.g. SHA-256 / Ed25519 key leak)
        let mut hex_run = 0usize;
        for ch in text.chars() {
            if ch.is_ascii_hexdigit() {
                hex_run += 1;
                assert!(
                    hex_run < 32,
                    "Simple summary must not leak long hex hashes/keys:\n{text}"
                );
            } else {
                hex_run = 0;
            }
        }
    }

    fn sample_clean_scan(mount: &str) -> ScanReport {
        ScanReport {
            mount_path: mount.to_string(),
            verdict: ScanVerdict::Clean,
            scanned_at_utc: "2026-12-05T14:00:00Z".to_string(),
            tool_version: TOOL_VERSION.to_string(),
            total_files_scanned: 12,
            manifest_present: true,
            manifest_signature_valid: Some(true),
            findings: vec![],
            summary_vi: "USB sạch và an toàn.".to_string(),
        }
    }

    #[test]
    fn oneclick_protect_simple_formats_plain_vietnamese_without_crypto_jargon() {
        let report = OneClickProtectReport {
            mount_path: "E:\\".to_string(),
            status: "CLEANED_AND_PROTECTED".to_string(),
            files_protected: 24,
            threats_cleaned: 2,
            unhidden_count: 1,
            headline_vi: "Đã làm sạch và bật bảo vệ cho USB E:\\.".to_string(),
            detail_vi: "2 tệp đáng ngờ đã được gom riêng, 24 tài liệu của bạn đã được bảo vệ."
                .to_string(),
            scan_before: sample_clean_scan("E:\\"),
            clean: None,
            seal: Some(SealReport {
                mount_path: "E:\\".to_string(),
                files_sealed: 24,
                total_bytes: 4_194_304,
                verifying_key_hex: "aa".repeat(32),
                manifest_sha256: "bb".repeat(32),
                threats_found: vec![],
                sealed: true,
                summary_vi: "Sealed".to_string(),
            }),
        };

        let txt = format_oneclick_protect_simple(&report);
        assert!(txt.contains("ĐÃ LÀM SẠCH & BẢO VỆ USB AN TOÀN (E:\\)"));
        assert!(txt.contains("24 tệp"));
        assert!(txt.contains("2 mục"));
        assert!(txt.contains("1 mục"));
        assert_no_crypto_jargon_or_hex(&txt);
    }

    #[test]
    fn oneclick_clean_simple_formats_clean_cleaned_and_truncates_long_findings() {
        let clean_report = OneClickCleanReport {
            mount_path: "F:\\".to_string(),
            status: "CLEAN".to_string(),
            threats_found: 0,
            threats_cleaned: 0,
            unhidden_count: 0,
            headline_vi: "USB F:\\ hoàn toàn sạch, bạn cứ yên tâm dùng.".to_string(),
            detail_vi: "Không phát hiện tệp nguy hiểm nào.".to_string(),
            friendly_findings: vec![],
            scan: sample_clean_scan("F:\\"),
            clean: None,
        };
        let clean_txt = format_oneclick_clean_simple(&clean_report);
        assert!(clean_txt.contains("USB SẠCH — AN TOÀN ĐỂ SỬ DỤNG (F:\\)"));
        assert!(clean_txt.contains("Không phát hiện tệp độc hại"));
        assert_no_crypto_jargon_or_hex(&clean_txt);

        let findings: Vec<String> = (1..=15)
            .map(|i| format!("Lối tắt giả mạo TaiLieu_{i}.lnk đã được gom vào kho cách ly."))
            .collect();
        let cleaned_report = OneClickCleanReport {
            mount_path: "F:\\".to_string(),
            status: "CLEANED".to_string(),
            threats_found: 15,
            threats_cleaned: 15,
            unhidden_count: 3,
            headline_vi: "Đã quét và làm sạch 15 tệp nguy hiểm trên USB F:\\.".to_string(),
            detail_vi: "Các thư mục bị ẩn đã được hiện lại bình thường.".to_string(),
            friendly_findings: findings,
            scan: sample_clean_scan("F:\\"),
            clean: None,
        };
        let cleaned_txt = format_oneclick_clean_simple(&cleaned_report);
        assert!(cleaned_txt.contains("ĐÃ QUÉT & LÀM SẠCH USB XONG (F:\\)"));
        assert!(cleaned_txt.contains("15 mục"));
        assert!(cleaned_txt.contains("3 mục"));
        assert!(cleaned_txt.contains("12. Lối tắt giả mạo TaiLieu_12.lnk"));
        assert!(cleaned_txt.contains("... và còn 3 mục khác."));
        assert_no_crypto_jargon_or_hex(&cleaned_txt);
    }

    #[test]
    fn oneclick_safe_copy_simple_formats_counts_and_folder_opened() {
        let report = OneClickSafeCopyReport {
            source_mount: "E:\\".to_string(),
            dest_dir: r"C:\Users\User\Desktop\USBAnToan_TaiLieuSach\20261205_150000".to_string(),
            copied_count: 7,
            disarmed_count: 2,
            blocked_count: 1,
            folder_opened: true,
            headline_vi: "Đã chép 9 tài liệu sạch về máy tính và chặn 1 tệp nguy hiểm."
                .to_string(),
            detail_vi: "Bạn có thể mở tài liệu an toàn trong thư mục vừa tạo.".to_string(),
            copy: SafeCopyReport {
                source_mount: "E:\\".to_string(),
                dest_dir: r"C:\Users\User\Desktop\USBAnToan_TaiLieuSach\20261205_150000"
                    .to_string(),
                copied_count: 7,
                disarmed_count: 2,
                blocked_count: 1,
                items: vec![],
                summary_vi: "Done".to_string(),
            },
        };

        let txt = format_oneclick_safe_copy_simple(&report);
        assert!(txt.contains("ĐÃ LẤY TÀI LIỆU SẠCH VỀ MÁY (E:\\)"));
        assert!(txt.contains("7 tệp"));
        assert!(txt.contains("2 tệp"));
        assert!(txt.contains("1 tệp"));
        assert!(txt.contains("ĐÃ LẤY TÀI LIỆU SẠCH"));
        assert!(txt.contains("tự động mở thư mục"));
        assert_no_crypto_jargon_or_hex(&txt);
    }

    #[test]
    fn default_simple_provision_defaults_matches_v26_ntfs_hardening() {
        let defs = default_simple_provision_defaults();
        assert_eq!(defs.volume_label, "USB_ANTOAN");
        assert!(defs.data_dir_name.starts_with("DATA_"));
        assert!(usbat_core::validation::validate_data_dir_name(&defs.data_dir_name).is_ok());
        assert_eq!(defs.profile, ProvisionProfile::DataOnlyNoExec);
        assert_eq!(defs.format_mode, FormatMode::QuickNtfs);
        assert!(!defs.allow_fixed_usb_override);
        assert!(!defs.bitlocker_enabled);
        assert!(!defs.dry_run);
    }

    #[test]
    fn format_provision_result_simple_hides_hashes_and_keys() {
        let res = ProvisionResult {
            success: true,
            drive_letter: 'E',
            volume_label: "USB_ANTOAN".to_string(),
            data_dir_name: "DATA_AB12CD34".to_string(),
            profile: ProvisionProfile::DataOnlyNoExec,
            format_mode: FormatMode::QuickNtfs,
            dry_run: false,
            elapsed_ms: 14_200,
            manifest_sha256: Some("cc".repeat(32)),
            verifying_key_hex: Some("dd".repeat(32)),
            recovery_key_hint: None,
            audit_entry_hash: Some("ee".repeat(32)),
            verify_report: None,
        };
        let txt = format_provision_result_simple(&res);
        assert!(txt.contains("TẠO MỚI USB AN TOÀN THÀNH CÔNG (E:)"));
        assert!(txt.contains("USB_ANTOAN"));
        assert!(txt.contains("E:\\DATA_AB12CD34"));
        assert!(txt.contains("14.2 giây"));
        assert_no_crypto_jargon_or_hex(&txt);
    }

    #[test]
    fn simple_drive_status_and_error_dialog_format_cleanly() {
        let mut drive = sample_drive();
        let ok = format_simple_drive_status(&drive, &DriveSafetyVerdict::Allowed { warnings: vec![] });
        assert!(ok.contains("Sẵn sàng: Ổ E:"));
        assert!(ok.contains("SanDisk Ultra USB 3.0"));

        let blocked_non_sys = format_simple_drive_status(
            &drive,
            &DriveSafetyVerdict::Blocked {
                reasons: vec!["Ổ cứng di động Fixed-USB".to_string()],
            },
        );
        assert!(blocked_non_sys.contains("không cho phép định dạng tự động"));
        assert!(blocked_non_sys.contains("Vẫn có thể Quét"));

        drive.is_system_or_boot = true;
        let blocked_sys = format_simple_drive_status(
            &drive,
            &DriveSafetyVerdict::Blocked {
                reasons: vec!["System".to_string()],
            },
        );
        assert!(blocked_sys.contains("Đã khóa bảo vệ ổ hệ thống"));

        let err = CoreError {
            code: ErrorCode::Err07VolumeLockedByProcess,
            stage: StageId::VolumeLockDismount,
            message_vi: "Ổ đĩa E: đang được mở bởi chương trình khác.".to_string(),
            remediation_vi: "Đóng các cửa sổ đang mở tệp trên USB rồi bấm lại.".to_string(),
            win32_code: Some(5),
            locking_processes: vec![LockingProcess {
                pid: 2048,
                name: "EXCEL.EXE".to_string(),
                description: "Microsoft Excel".to_string(),
            }],
        };
        let (title, body) = format_simple_error_dialog("quét & làm sạch USB", &err);
        assert!(title.contains(&format!("USB An Toàn v{TOOL_VERSION}")));
        assert!(title.contains("quét & làm sạch USB"));
        assert!(body.contains("EXCEL.EXE"));
        assert!(body.contains("Cách khắc phục"));
        assert_no_crypto_jargon_or_hex(&body);
    }

    #[test]
    fn win32_layout_simple_and_advanced_have_zero_overlap_across_dpis() {
        let simple = compute_main_layout(false);
        assert_eq!(simple.client_w, 660);
        assert_eq!(simple.client_h, 470);

        let advanced = compute_main_layout(true);
        assert_eq!(advanced.client_w, 860);
        assert_eq!(advanced.client_h, 740);

        let check_layout = |layout: &MainLayout, expanded: bool, dpi: u32| {
            let max_w = scale_dip(layout.client_w, dpi);
            let max_h = scale_dip(layout.client_h, dpi);
            let header_bottom = scale_dip(HEADER_BANNER_H + HEADER_TRIM_H, dpi);

            let simple_siblings: Vec<(&str, DipRect)> = vec![
                ("combo_drive", layout.combo_drive),
                ("btn_refresh", layout.btn_refresh),
                ("chk_auto_guard", layout.chk_auto_guard),
                ("chk_autostart", layout.chk_autostart),
                ("lbl_auto_guard_hint", layout.lbl_auto_guard_hint),
                ("lbl_verdict", layout.lbl_verdict),
                ("btn_simple_clean", layout.btn_simple_clean),
                ("btn_simple_protect", layout.btn_simple_protect),
                ("btn_simple_safecopy", layout.btn_simple_safecopy),
                ("btn_simple_format", layout.btn_simple_format),
                ("progress_bar", layout.progress_bar),
                ("lbl_stage", layout.lbl_stage),
                ("edit_log", layout.edit_log),
                ("lbl_simple_note", layout.lbl_simple_note),
                ("btn_toggle_advanced", layout.btn_toggle_advanced),
            ];

            let mut all_siblings = simple_siblings;
            let mut groupboxes: Vec<(&str, DipRect)> = vec![
                ("grp_usb", layout.grp_usb),
                ("grp_actions", layout.grp_actions),
                ("grp_result", layout.grp_result),
            ];

            if expanded {
                groupboxes.push(("grp_advanced", layout.grp_advanced));
                all_siblings.extend([
                    ("btn_personal_quarantine", layout.btn_personal_quarantine),
                    ("btn_verify", layout.btn_verify),
                    ("btn_provision_adv", layout.btn_provision_adv),
                    ("btn_clear_log", layout.btn_clear_log),
                    ("chk_fixed_usb", layout.chk_fixed_usb),
                    ("lbl_label", layout.lbl_label),
                    ("edit_label", layout.edit_label),
                    ("lbl_datadir", layout.lbl_datadir),
                    ("edit_datadir", layout.edit_datadir),
                    ("btn_regen_dir", layout.btn_regen_dir),
                    ("lbl_profile", layout.lbl_profile),
                    ("combo_profile", layout.combo_profile),
                    ("lbl_format", layout.lbl_format),
                    ("combo_format", layout.combo_format),
                    ("chk_bitlocker", layout.chk_bitlocker),
                    ("lbl_bl_path", layout.lbl_bl_path),
                    ("edit_bl_path", layout.edit_bl_path),
                    ("btn_bl_browse", layout.btn_bl_browse),
                    ("lbl_bl_last4", layout.lbl_bl_last4),
                    ("edit_bl_last4", layout.edit_bl_last4),
                    ("lbl_sign_key", layout.lbl_sign_key),
                    ("edit_sign_key", layout.edit_sign_key),
                    ("btn_sign_browse", layout.btn_sign_browse),
                    ("lbl_verify_key", layout.lbl_verify_key),
                    ("edit_verify_key", layout.edit_verify_key),
                    ("btn_verify_browse", layout.btn_verify_browse),
                    ("chk_dry_run", layout.chk_dry_run),
                    ("security_banner", layout.security_banner),
                ]);
                assert_eq!(all_siblings.len() + groupboxes.len(), 47);
            }

            // 1. Groupboxes never overlap each other and stay inside client bounds below header.
            for (i, (name_a, raw_a)) in groupboxes.iter().enumerate() {
                let a = raw_a.scaled(dpi);
                assert!(
                    a.x >= 0 && a.y >= header_bottom && a.right() <= max_w && a.bottom() <= max_h,
                    "GroupBox {name_a} out of bounds at {dpi} DPI (expanded={expanded}): {a:?} vs {max_w}x{max_h}"
                );
                for (name_b, raw_b) in &groupboxes[(i + 1)..] {
                    let b = raw_b.scaled(dpi);
                    assert!(
                        !a.overlaps(b),
                        "GroupBox overlap {name_a} vs {name_b} at {dpi} DPI: {a:?} vs {b:?}"
                    );
                }
                if expanded {
                    let banner = layout.security_banner.scaled(dpi);
                    assert!(
                        !a.overlaps(banner),
                        "GroupBox {name_a} overlaps painted security_banner at {dpi} DPI"
                    );
                }
            }

            // 2. Every interactive/static sibling stays inside client bounds and has ZERO pairwise overlap.
            for (i, (name_a, raw_a)) in all_siblings.iter().enumerate() {
                let a = raw_a.scaled(dpi);
                assert!(
                    a.x >= 0 && a.y >= header_bottom && a.right() <= max_w && a.bottom() <= max_h,
                    "Control {name_a} out of bounds at {dpi} DPI (expanded={expanded}): {a:?} vs {max_w}x{max_h}"
                );
                for (name_b, raw_b) in &all_siblings[(i + 1)..] {
                    let b = raw_b.scaled(dpi);
                    assert!(
                        !a.overlaps(b),
                        "Control overlap {name_a} vs {name_b} at {dpi} DPI (expanded={expanded}): {a:?} vs {b:?}"
                    );
                }
            }
        };

        assert!(simple.lbl_verdict.h >= 32);
        assert!(simple.lbl_simple_note.h >= 32);
        assert!(advanced.lbl_verdict.h >= 32);
        assert!(advanced.lbl_simple_note.h >= 32);

        for dpi in [96u32, 120, 144, 168, 192] {
            check_layout(&simple, false, dpi);
            check_layout(&advanced, true, dpi);
        }
    }

    fn unique_test_dir(prefix: &str) -> PathBuf {
        static SEQ: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(1);
        let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("{prefix}_{}_{}", std::process::id(), n));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp test dir");
        dir
    }

    #[test]
    fn windows_autostart_enable_status_disable_roundtrip_and_escaping() {
        let appdata = unique_test_dir("usbat_gui_autostart_rt");
        let gui_exe = Path::new(r"C:\Program Files\USB An Toan\100%Clean\USBAnToan_v3.exe");

        let expected_path = windows_startup_cmd_path(&appdata);
        assert!(expected_path.ends_with(
            Path::new("Microsoft")
                .join("Windows")
                .join("Start Menu")
                .join("Programs")
                .join("Startup")
                .join("USBAnToan_AutoGuard.cmd")
        ));
        assert!(!windows_autostart_status_in(&appdata));

        let enabled = set_windows_autostart_in(&appdata, gui_exe, true)
            .expect("enable windows autostart");
        assert!(enabled);
        assert!(windows_autostart_status_in(&appdata));
        assert!(expected_path.is_file());

        let content = fs::read_to_string(&expected_path).expect("read startup cmd");
        assert_eq!(
            content,
            "@echo off\r\nsetlocal DisableDelayedExpansion\r\nchcp 65001 >nul\r\nif exist \"C:\\Program Files\\USB An Toan\\100%%Clean\\USBAnToan_v3.exe\" start \"\" \"C:\\Program Files\\USB An Toan\\100%%Clean\\USBAnToan_v3.exe\" --watch-bg\r\n"
        );

        let disabled = set_windows_autostart_in(&appdata, gui_exe, false)
            .expect("disable windows autostart");
        assert!(!disabled);
        assert!(!windows_autostart_status_in(&appdata));
        assert!(!expected_path.exists());

        // Idempotent second disable succeeds calmly.
        assert!(!set_windows_autostart_in(&appdata, gui_exe, false)
            .expect("idempotent disable"));

        let _ = fs::remove_dir_all(&appdata);
    }

    #[test]
    fn windows_autostart_preserves_exclamation_and_guards_missing_exe() {
        let exe = Path::new(r"C:\Users\Dev!\Tools\100%Safe!App\USBAnToan_v3.exe");
        let cmd = render_windows_autostart_cmd(exe).expect("render cmd with ! and %");
        assert!(cmd.contains("setlocal DisableDelayedExpansion\r\n"));
        assert!(cmd.contains("chcp 65001 >nul\r\n"));
        assert!(cmd.contains(
            "if exist \"C:\\Users\\Dev!\\Tools\\100%%Safe!App\\USBAnToan_v3.exe\" start \"\" \"C:\\Users\\Dev!\\Tools\\100%%Safe!App\\USBAnToan_v3.exe\" --watch-bg\r\n"
        ));
    }

    #[test]
    fn windows_autostart_rejects_control_chars_quotes_and_empty_exe() {
        for bad in [
            Path::new(""),
            Path::new("   "),
            Path::new("C:\\bad\0\\USBAnToan_v3.exe"),
            Path::new("C:\\bad\r\\USBAnToan_v3.exe"),
            Path::new("C:\\bad\n\\USBAnToan_v3.exe"),
            Path::new("C:\\bad\\USBAnToan_v3.exe\n"),
            Path::new("C:\\bad\t\\USBAnToan_v3.exe"),
            Path::new("C:\\bad\"quote\\USBAnToan_v3.exe"),
        ] {
            assert!(
                render_windows_autostart_cmd(bad).is_err(),
                "Expected error for path {bad:?}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn windows_autostart_refuses_symlink_target_and_symlink_parent() {
        use std::os::unix::fs::symlink;

        let appdata = unique_test_dir("usbat_gui_autostart_sym");
        let target_cmd = windows_startup_cmd_path(&appdata);
        let parent = target_cmd.parent().expect("startup parent");
        fs::create_dir_all(parent).expect("create startup dir");

        let decoy = appdata.join("decoy.txt");
        fs::write(&decoy, b"untouched").expect("write decoy");
        symlink(&decoy, &target_cmd).expect("create symlink target");

        assert!(!windows_autostart_status_in(&appdata));
        let err_enable = set_windows_autostart_in(
            &appdata,
            Path::new(r"C:\USBAnToan\USBAnToan_v3.exe"),
            true,
        )
        .expect_err("must refuse symlink target on enable");
        assert!(err_enable.contains("symlink"));
        assert_eq!(fs::read_to_string(&decoy).unwrap(), "untouched");

        let err_disable = set_windows_autostart_in(
            &appdata,
            Path::new(r"C:\USBAnToan\USBAnToan_v3.exe"),
            false,
        )
        .expect_err("must refuse symlink target on disable");
        assert!(err_disable.contains("symlink"));
        assert_eq!(fs::read_to_string(&decoy).unwrap(), "untouched");

        // Also refuse a symlinked Startup parent directory.
        let appdata2 = unique_test_dir("usbat_gui_autostart_sym_dir");
        let cmd2 = windows_startup_cmd_path(&appdata2);
        let startup_dir = cmd2.parent().expect("startup parent");
        fs::create_dir_all(startup_dir.parent().expect("programs dir")).expect("create Programs");
        let decoy_dir = appdata2.join("decoy_dir");
        fs::create_dir_all(&decoy_dir).expect("create decoy dir");
        symlink(&decoy_dir, startup_dir).expect("create symlinked Startup");

        assert!(!windows_autostart_status_in(&appdata2));
        assert!(set_windows_autostart_in(
            &appdata2,
            Path::new(r"C:\USBAnToan\USBAnToan_v3.exe"),
            true,
        )
        .is_err());

        let _ = fs::remove_dir_all(&appdata);
        let _ = fs::remove_dir_all(&appdata2);
    }

    #[test]
    fn empty_drive_state_and_usb_filter_handle_zero_and_non_usb_drives_calmly() {
        assert_eq!(
            format_empty_drive_status(),
            "Chưa thấy USB nào — cắm USB vào máy, phần mềm sẽ tự nhận ngay."
        );

        let mut sys_c = sample_drive();
        sys_c.drive_letter = 'C';
        sys_c.bus_type = BusType::Nvme;
        sys_c.is_system_or_boot = true;

        let mut sata_d = sample_drive();
        sata_d.drive_letter = 'D';
        sata_d.bus_type = BusType::Sata;

        let usb_e = sample_drive();

        let only_internal = filter_usb_display_drives(vec![
            (
                sys_c.clone(),
                DriveSafetyVerdict::Blocked {
                    reasons: vec!["System".into()],
                },
            ),
            (
                sata_d.clone(),
                DriveSafetyVerdict::Blocked {
                    reasons: vec!["SATA".into()],
                },
            ),
        ]);
        assert!(only_internal.is_empty());

        let with_usb = filter_usb_display_drives(vec![
            (
                sys_c,
                DriveSafetyVerdict::Blocked {
                    reasons: vec!["System".into()],
                },
            ),
            (sata_d, DriveSafetyVerdict::Blocked { reasons: vec!["SATA".into()] }),
            (usb_e, DriveSafetyVerdict::Allowed { warnings: vec![] }),
        ]);
        assert_eq!(with_usb.len(), 1);
        assert_eq!(with_usb[0].0.drive_letter, 'E');
    }

    #[test]
    fn quarantine_picker_row_and_confirm_prompt_format_cleanly() {
        let item = QuarantinedItem {
            quarantine_name: "20261205_113000_bbb_BaoCao\nMoi.pdf.quarantined".to_string(),
            suggested_restore_name: "BaoCao\rMoi.pdf".to_string(),
            size_bytes: 1_572_864,
            sha256: "cd".repeat(32),
            modified_utc: "2026-12-05T11:30:00Z".to_string(),
        };

        let row = format_quarantine_picker_row(&item);
        assert!(!row.contains('\n'));
        assert!(!row.contains('\r'));
        assert!(row.contains("BaoCao Moi.pdf"));
        assert!(row.contains("1.5 MiB"));
        assert!(row.contains("2026-12-05T11:30:00Z"));
        assert!(row.contains("20261205_113000_bbb_BaoCao Moi.pdf.quarantined"));

        let fallback_item = QuarantinedItem {
            quarantine_name: "20261205_120000_ccc_Doc.docx.quarantined".to_string(),
            suggested_restore_name: "   ".to_string(),
            size_bytes: 4096,
            sha256: String::new(),
            modified_utc: String::new(),
        };
        let fallback_row = format_quarantine_picker_row(&fallback_item);
        assert!(fallback_row.contains("20261205_120000_ccc_Doc.docx.quarantined"));
        assert!(fallback_row.contains("4.0 KiB"));
        assert!(fallback_row.contains("N/A"));

        let confirm = format_quarantine_selected_confirm_prompt("E:\\", &fallback_item);
        assert!(confirm.contains("E:\\"));
        assert!(confirm.contains("20261205_120000_ccc_Doc.docx.quarantined"));
        assert!(confirm.contains("4.0 KiB"));
        assert!(confirm.contains("không ghi đè"));
    }

    #[test]
    fn auto_guard_notification_caps_findings_at_10_while_scan_report_keeps_all() {
        assert_eq!(MAX_AUTOGUARD_DIALOG_FINDINGS, 10);

        let findings: Vec<ThreatFinding> = (1..=30)
            .map(|i| ThreatFinding {
                relative_path: format!("Threat_{i:02}.lnk"),
                kind: ThreatKind::MaliciousShortcutLnk,
                severity: ThreatSeverity::Critical,
                detail_vi: format!("Shortcut độc hại số {i}."),
                detected_magic: Some("Windows LNK".to_string()),
                quarantine_recommended: true,
                disarmable_ooxml: false,
            })
            .collect();

        let report_30 = ScanReport {
            mount_path: "E:\\".to_string(),
            verdict: ScanVerdict::Infected,
            scanned_at_utc: "2026-12-06T06:00:00Z".to_string(),
            tool_version: TOOL_VERSION.to_string(),
            total_files_scanned: 45,
            manifest_present: false,
            manifest_signature_valid: None,
            findings,
            summary_vi: "Phát hiện 30 mối đe dọa trên USB.".to_string(),
        };

        let (title, body) = format_auto_guard_notification(&report_30);
        assert!(title.contains("CẢNH BÁO AUTO-GUARD"));
        assert!(title.contains("INFECTED"));
        assert!(body.contains("Threat_01.lnk"));
        assert!(body.contains("Threat_10.lnk"));
        assert!(!body.contains("Threat_11.lnk"));
        assert!(!body.contains("Threat_30.lnk"));
        assert!(body.contains(
            "... và còn 20 mối đe dọa khác (xem chi tiết đầy đủ tại khung Nhật ký)."
        ));

        // Full log formatter still retains all 30 items without truncation.
        let full_log = format_scan_report_text(&report_30);
        assert!(full_log.contains("Danh sách mối đe dọa (30 mục):"));
        assert!(full_log.contains("Threat_01.lnk"));
        assert!(full_log.contains("Threat_11.lnk"));
        assert!(full_log.contains("Threat_30.lnk"));
        assert!(!full_log.contains("xem chi tiết đầy đủ tại khung Nhật ký"));

        // Exact boundary (10 findings) shows all 10 without overflow suffix.
        let mut report_10 = report_30;
        report_10.findings.truncate(10);
        let (_, body_10) = format_auto_guard_notification(&report_10);
        assert!(body_10.contains("Threat_10.lnk"));
        assert!(!body_10.contains("và còn"));
    }

    #[test]
    fn detect_newly_arrived_usb_identities_catches_same_letter_usb_swap() {
        let mut sandisk_32gb = sample_drive();
        sandisk_32gb.drive_letter = 'E';
        sandisk_32gb.model = "SANDISK Ultra 32GB".to_string();
        sandisk_32gb.current_label = "SANDISK".to_string();
        sandisk_32gb.size_bytes = 32_000_000_000;
        sandisk_32gb.volume_guid = r"\\?\Volume{11111111-2222-3333-4444-555555555555}\".to_string();
        sandisk_32gb.serial_number = "4C53000112091211".to_string();

        let mut kingston_64gb = sample_drive();
        kingston_64gb.drive_letter = 'E';
        kingston_64gb.vendor = "Kingston".to_string();
        kingston_64gb.model = "KINGSTON DataTraveler 64GB".to_string();
        kingston_64gb.current_label = "KINGSTON".to_string();
        kingston_64gb.size_bytes = 64_000_000_000;
        kingston_64gb.volume_guid = r"\\?\Volume{99999999-8888-7777-6666-555555555555}\".to_string();
        kingston_64gb.serial_number = "KINGSTON64GB0001".to_string();

        let prev = vec![usb_drive_identity(&sandisk_32gb)];

        // Identical SanDisk drive (even with case/whitespace differences) is NOT treated as new.
        let mut sandisk_variant = sandisk_32gb;
        sandisk_variant.drive_letter = 'e';
        sandisk_variant.volume_guid =
            r" \\?\volume{11111111-2222-3333-4444-555555555555}\ ".to_string();
        sandisk_variant.serial_number = " 4c53000112091211 ".to_string();
        assert!(detect_newly_arrived_usb_identities(
            &prev,
            &[(sandisk_variant, DriveSafetyVerdict::Allowed { warnings: vec![] })],
        )
        .is_empty());

        // Non-USB / system / pagefile drives must always be filtered out, while swapped KINGSTON 64GB on E: is returned once.
        let mut sys_c = sample_drive();
        sys_c.drive_letter = 'C';
        sys_c.is_system_or_boot = true;

        let mut hiber_d = sample_drive();
        hiber_d.drive_letter = 'D';
        hiber_d.has_pagefile_or_hiber = true;

        let mut virtual_h = sample_drive();
        virtual_h.drive_letter = 'H';
        virtual_h.bus_type = BusType::Virtual;

        let current_after_swap = vec![
            (sys_c, DriveSafetyVerdict::Blocked { reasons: vec!["System".into()] }),
            (hiber_d, DriveSafetyVerdict::Blocked { reasons: vec!["Pagefile".into()] }),
            (virtual_h, DriveSafetyVerdict::Blocked { reasons: vec!["Virtual".into()] }),
            (
                kingston_64gb.clone(),
                DriveSafetyVerdict::Allowed { warnings: vec![] },
            ),
            (
                kingston_64gb.clone(),
                DriveSafetyVerdict::Allowed { warnings: vec![] },
            ),
        ];

        let arrived = detect_newly_arrived_usb_identities(&prev, &current_after_swap);
        assert_eq!(arrived.len(), 1);
        assert_eq!(arrived[0].drive_letter, 'E');
        assert_eq!(arrived[0].model, "KINGSTON DataTraveler 64GB");
        assert_eq!(arrived[0].size_bytes, 64_000_000_000);

        // Once Kingston is recorded, subsequent polls return empty.
        let next_prev = vec![usb_drive_identity(&kingston_64gb)];
        assert!(detect_newly_arrived_usb_identities(&next_prev, &current_after_swap).is_empty());
    }

    #[test]
    fn vertical_scroll_metrics_cover_hidpi_and_small_displays() {
        // 1920x1080 @ 150% (144 DPI): Advanced client height = 1110px > ~960px viewport -> needs VSCROLL.
        let adv_h_144 = scale_dip(ADVANCED_CLIENT_H, 144);
        assert_eq!(adv_h_144, 1110);
        assert_eq!(compute_vertical_scroll_metrics(adv_h_144, 960, 0), (150, 0, true));
        assert_eq!(compute_vertical_scroll_metrics(adv_h_144, 960, 64), (150, 64, true));
        assert_eq!(compute_vertical_scroll_metrics(adv_h_144, 960, 500), (150, 150, true));
        assert_eq!(compute_vertical_scroll_metrics(adv_h_144, 960, -25), (150, 0, true));

        // 1366x768 @ 100% (96 DPI): Advanced client height = 740px > ~680px viewport -> needs VSCROLL.
        let adv_h_96 = scale_dip(ADVANCED_CLIENT_H, 96);
        assert_eq!(adv_h_96, 740);
        assert_eq!(compute_vertical_scroll_metrics(adv_h_96, 680, 0), (60, 0, true));
        assert_eq!(compute_vertical_scroll_metrics(adv_h_96, 680, 999), (60, 60, true));

        // 1920x1080 @ 100% (96 DPI): Advanced client height = 740px fits cleanly -> no VSCROLL & scroll_y resets to 0.
        assert_eq!(compute_vertical_scroll_metrics(adv_h_96, 980, 120), (0, 0, false));
        assert_eq!(compute_vertical_scroll_metrics(adv_h_96, 740, 48), (0, 0, false));

        // Simple Mode @ 144 DPI (705px) fits cleanly inside 960px viewport -> no VSCROLL.
        let simple_h_144 = scale_dip(SIMPLE_CLIENT_H, 144);
        assert_eq!(simple_h_144, 705);
        assert_eq!(compute_vertical_scroll_metrics(simple_h_144, 960, 90), (0, 0, false));
    }

    #[test]
    fn verify_live_usb_drive_identity_blocks_swap_disconnect_and_non_usb() {
        let sandisk = sample_drive();
        let expected = usb_drive_identity(&sandisk);

        // 1. Same physical USB (even with case/whitespace differences) passes.
        let mut sandisk_live = sandisk.clone();
        sandisk_live.drive_letter = 'e';
        sandisk_live.volume_guid = format!(" {} ", sandisk.volume_guid.to_ascii_lowercase());
        sandisk_live.serial_number = format!(" {} ", sandisk.serial_number.to_ascii_lowercase());
        let verified = verify_live_usb_drive_identity(&expected, std::slice::from_ref(&sandisk_live))
            .expect("matching live USB must verify");
        assert_eq!(verified.size_bytes, sandisk.size_bytes);

        // 2. Disconnected USB at E: fails.
        let mut other_f = sample_drive();
        other_f.drive_letter = 'F';
        let err_missing = verify_live_usb_drive_identity(&expected, &[other_f])
            .expect_err("missing drive letter must fail");
        assert!(err_missing.contains("[E:]"));

        // 3. Swapped Kingston USB on E: fails (prevents cleaning wrong physical USB).
        let mut kingston_swapped = sample_drive();
        kingston_swapped.drive_letter = 'E';
        kingston_swapped.volume_guid =
            r"\\?\Volume{99999999-8888-7777-6666-555555555555}\".to_string();
        kingston_swapped.serial_number = "KINGSTON64GB".to_string();
        kingston_swapped.size_bytes = 64_000_000_000;
        let err_swap = verify_live_usb_drive_identity(&expected, &[kingston_swapped])
            .expect_err("swapped USB on same letter must be blocked");
        assert!(err_swap.contains("tráo đổi"));

        // 4. Non-USB / system drive reassigned to E: fails.
        let mut non_usb = sandisk;
        non_usb.bus_type = BusType::Sata;
        assert!(verify_live_usb_drive_identity(&expected, &[non_usb]).is_err());
    }
}



