mod autostart;
mod watch;
mod webui;
mod webui_html;

use std::env;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand, ValueEnum};
use serde::Serialize;

use usbat_core::audit::verify_audit_chain;
use usbat_core::backend::default_backend;
use usbat_core::manifest::generate_ed25519_keypair;
use usbat_core::model::{
    BitLockerConfig, BusType, CoreError, DriveInfo, ErrorCode, FormatMode, ProvisionProfile,
    ProvisionRequest, ProvisionResult, StageId, StageProgress, VerifyReport, VerifyStatus,
};
use usbat_core::mount::{discover_mounted_usbs, resolve_target_usb_path, MountedUsbInfo};
use usbat_core::pipeline::{ProvisionPipeline, VerifyEngine};
use usbat_core::safety::{filter_safe_drives, DriveSafetyVerdict, SafetyPolicy};
use usbat_core::shield::{ThreatFinding, ThreatKind, ThreatSeverity};
use usbat_core::validation::generate_data_dir_name;
use usbat_core::vault::{
    clean_usb, default_personal_key_dir, ensure_personal_keypair, list_quarantine,
    restore_from_quarantine, safe_copy_from_usb, scan_usb, seal_usb, selftest_hardware_ro,
    CdrMode, CleanReport, HardwareRoTestReport, QuarantinedItem, RestoreReport, SafeCopyOptions,
    SafeCopyReport, ScanReport, ScanVerdict, SealReport,
};
use usbat_core::{Zeroizing, PUBLISHER, TOOL_VERSION};

// Standardized process exit codes for automation & SIEM/PowerShell scripts.
pub(crate) const EXIT_OK: u8 = 0;
pub(crate) const EXIT_ERROR: u8 = 1;
pub(crate) const EXIT_VERIFY_FAIL: u8 = 2;
pub(crate) const EXIT_TAMPERED: u8 = 3;
pub(crate) const EXIT_POLICY_OR_PREFLIGHT: u8 = 4;
pub(crate) const EXIT_VOLUME_LOCKED: u8 = 5;

#[derive(Parser, Debug)]
#[command(
    name = "usbat-cli",
    version = TOOL_VERSION,
    author = "USBAnToan Project",
    about = "USB An Toàn v3.3 — Siêu Đơn Giản (Bấm đúp mở giao diện 1 chạm, Bảo vệ/Quét/Lấy tài liệu sạch, Auto-Guard & Autostart) & Cấp phát/Giám định NTFS ACL",
    after_help = "CHẠY NHANH:\n  Bấm đúp tệp usbat-cli (hoặc chạy không tham số) để mở ngay Giao diện 1 Chạm.\n\nMÃ THOÁT CHUẨN (EXIT CODES):\n  0  Thành công / Đạt kiểm định (PASS) / USB sạch (Clean)\n  1  Lỗi hệ thống / tham số / IO\n  2  Không đạt / Nghi ngờ / Nhiễm mã độc (FAIL / Suspicious / Infected / ERR-14)\n  3  Phát hiện giả mạo / xâm phạm toàn vẹn (TAMPERED)\n  4  Bị chặn bởi Safety Guard / thiếu quyền / sai xác nhận (ERR-01..06, ERR-13)\n  5  Ổ đĩa đang bị tiến trình khác khóa (ERR-07)"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Khởi chạy Bảng điều khiển Web 1 chạm cục bộ (127.0.0.1, Windows/macOS/Linux, không cần quyền Admin)
    Ui(webui::UiArgs),
    /// Bật/tắt hoặc kiểm tra tự khởi động Auto-Guard khi mở máy (không cần quyền Admin/root)
    Autostart(AutostartArgs),
    /// Giám sát & tự động quét chỉ đọc khi cắm USB mới (Auto-Guard thời gian thực đa hệ điều hành)
    Watch(watch::WatchArgs),
    /// Liệt kê các ổ USB rời tự động nhận diện (không cần quyền Admin)
    ListUsb(ListUsbArgs),
    /// Niêm phong toàn bộ tệp trên USB cá nhân (exFAT/NTFS/FAT32, Win/Linux/macOS) bằng chữ ký Ed25519
    Seal(SealArgs),
    /// Quét mã độc (PE/ELF/Mach-O, .lnk/.url/.scf, .zip ẩn, BiDi, Office Macro, PDF JS, $RECYCLE.BIN) và kiểm tra niêm phong
    Scan(ScanArgs),
    /// Cách ly mã độc vào .usbat_quarantine (vô hiệu hóa thực thi) và khôi phục tệp/thư mục bị ẩn
    Clean(CleanArgs),
    /// Chép an toàn tài liệu từ USB về máy, chặn mã độc và tự động tước bỏ Office Macro/OLE (CDR)
    SafeCopy(SafeCopyArgs),
    /// Liệt kê các tệp đang cách ly trong Kho Cách Ly (.usbat_quarantine)
    Quarantine(QuarantineArgs),
    /// Khôi phục an toàn một tệp cụ thể từ Kho Cách Ly (.usbat_quarantine)
    Restore(RestoreArgs),
    /// Kiểm thử phần cứng/HĐH của USB có thực sự cưỡng chế chống ghi (Read-Only) hay không
    SelftestRo(SelftestRoArgs),
    /// Liệt kê các thiết bị lưu trữ và đánh giá Pre-Flight Drive Safety Guard
    Inspect(InspectArgs),
    /// Cấp phát và cứng hóa USB An Toàn theo quy trình 9 giai đoạn fail-closed
    Provision(Box<ProvisionArgs>),
    /// Giám định tính toàn vẹn USB An Toàn (chạy không cần quyền Administrator)
    Verify(VerifyArgs),
    /// Tạo cặp khóa ký số Ed25519 cho tổ chức cấp phát
    Keygen(KeygenArgs),
    /// Kiểm tra tính toàn vẹn chuỗi băm (hash-chain) của nhật ký kiểm toán JSONL
    AuditVerify(AuditVerifyArgs),
}

#[derive(Args, Debug)]
struct InspectArgs {
    /// Xuất kết quả dạng JSON chuẩn máy đọc
    #[arg(long)]
    json: bool,

    /// Cho phép ghi đè cảnh báo với USB SSD cố định (Fixed-USB; vẫn chặn cứng HDD quay và ổ hệ thống)
    #[arg(long)]
    allow_fixed_usb: bool,
}

#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
enum CliProfile {
    #[value(name = "data-only-noexec")]
    DataOnlyNoExec,
    #[value(name = "standard")]
    Standard,
    #[value(name = "read-only")]
    ReadOnly,
}

impl From<CliProfile> for ProvisionProfile {
    fn from(value: CliProfile) -> Self {
        match value {
            CliProfile::DataOnlyNoExec => ProvisionProfile::DataOnlyNoExec,
            CliProfile::Standard => ProvisionProfile::StandardWritable,
            CliProfile::ReadOnly => ProvisionProfile::ReadOnlyDistribution,
        }
    }
}

#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
enum CliFormatMode {
    #[value(name = "quick")]
    Quick,
    #[value(name = "zero-fill")]
    ZeroFill,
}

impl From<CliFormatMode> for FormatMode {
    fn from(value: CliFormatMode) -> Self {
        match value {
            CliFormatMode::Quick => FormatMode::QuickNtfs,
            CliFormatMode::ZeroFill => FormatMode::SecureZeroFillNtfs,
        }
    }
}

#[derive(Args, Debug)]
struct ProvisionArgs {
    /// Ký tự ổ đĩa USB mục tiêu (ví dụ: E hoặc E:)
    #[arg(long, value_parser = parse_drive_letter)]
    drive: char,

    /// Xác nhận lại ký tự ổ đĩa mục tiêu (bắt buộc khớp với --drive)
    #[arg(long, value_parser = parse_drive_letter)]
    confirm_drive: char,

    /// Nhãn volume NTFS (tối đa 32 ký tự hợp lệ)
    #[arg(long, default_value = "USB_ANTOAN")]
    label: String,

    /// Tên thư mục dữ liệu DATA_* (bỏ trống để tự động sinh bằng CSPRNG Crockford Base32)
    #[arg(long)]
    data_dir: Option<String>,

    /// Hồ sơ cứng hóa ACL
    #[arg(long, value_enum, default_value_t = CliProfile::DataOnlyNoExec)]
    profile: CliProfile,

    /// Chế độ định dạng NTFS
    #[arg(long, value_enum, default_value_t = CliFormatMode::Quick)]
    format: CliFormatMode,

    /// Cho phép ghi đè với USB SSD cố định (Fixed-USB)
    #[arg(long)]
    allow_fixed_usb: bool,

    /// [LAB-ONLY] Cho phép ổ đĩa ảo kiểm thử VHDX (BusType=Virtual, <= 2 GiB)
    #[arg(long, hide = true, default_value_t = false)]
    allow_lab_vhdx_bus: bool,

    /// Ghi kèm tệp biểu tượng autorun tùy chọn (mặc định tắt để giảm bề mặt tấn công)
    #[arg(long)]
    include_autorun_icon: bool,

    /// Bật mã hóa BitLocker To Go (XTS-AES-256)
    #[arg(long)]
    bitlocker: bool,

    /// Mã hóa toàn bộ không gian ổ đĩa thay vì chỉ phần đã dùng (khi dùng --bitlocker)
    #[arg(long)]
    bitlocker_full: bool,

    /// Mật khẩu BitLocker To Go tùy chọn
    #[arg(long, hide = true)]
    bitlocker_passphrase: Option<String>,

    /// Đường dẫn lưu phiếu khóa phục hồi BitLocker Recovery Key (bắt buộc khi dùng --bitlocker)
    #[arg(long)]
    recovery_key_path: Option<PathBuf>,

    /// 4 ký tự cuối xác nhận đã lưu phiếu BitLocker Recovery Key
    #[arg(long)]
    confirm_recovery_last4: Option<String>,

    /// Đường dẫn tệp chứa khóa bí mật Ed25519 (64 ký tự hex) để ký usbat-manifest.sig
    #[arg(long)]
    signing_key_file: Option<PathBuf>,

    /// Đường dẫn tệp nhật ký kiểm toán JSONL nối chuỗi băm (ví dụ: %ProgramData%\USBAnToan\Logs\audit.jsonl)
    #[arg(long)]
    audit_log: Option<PathBuf>,

    /// Volume GUID kỳ vọng (tùy chọn, mặc định lấy từ thiết bị thực tế để chống TOCTOU)
    #[arg(long)]
    expected_guid: Option<String>,

    /// Số Serial kỳ vọng (tùy chọn, mặc định lấy từ thiết bị thực tế để chống TOCTOU)
    #[arg(long)]
    expected_serial: Option<String>,

    /// Định danh người vận hành (mặc định lấy từ tài khoản đăng nhập hiện tại)
    #[arg(long)]
    operator_id: Option<String>,

    /// Tên máy trạm cấp phát (mặc định lấy từ COMPUTERNAME/HOSTNAME)
    #[arg(long)]
    workstation: Option<String>,

    /// Mã tổ chức / đơn vị cấp phát
    #[arg(long, default_value = "ORG-DEFAULT")]
    unit_id: String,

    /// Chạy giả lập kiểm tra tiền điều kiện, KHÔNG định dạng hoặc ghi dữ liệu
    #[arg(long)]
    dry_run: bool,

    /// Xuất kết quả dạng JSON chuẩn máy đọc
    #[arg(long)]
    json: bool,
}

#[derive(Args, Debug)]
struct VerifyArgs {
    /// Ký tự ổ đĩa USB cần giám định (ví dụ: E hoặc E:)
    #[arg(long, value_parser = parse_drive_letter)]
    drive: char,

    /// Khóa công khai Ed25519 dạng hex (64 ký tự) để kiểm chứng chữ ký manifest
    #[arg(long, conflicts_with = "verifying_key_file")]
    verifying_key_hex: Option<String>,

    /// Tệp chứa khóa công khai Ed25519 (64 ký tự hex)
    #[arg(long, conflicts_with = "verifying_key_hex")]
    verifying_key_file: Option<PathBuf>,

    /// Xuất báo cáo giám định dạng JSON chuẩn máy đọc
    #[arg(long)]
    json: bool,
}

#[derive(Args, Debug)]
struct KeygenArgs {
    /// Đường dẫn xuất tệp khóa bí mật Ed25519 (giữ kín tuyệt đối)
    #[arg(long)]
    out_private: PathBuf,

    /// Đường dẫn xuất tệp khóa công khai Ed25519 (phân phối cho trạm kiểm định)
    #[arg(long)]
    out_public: PathBuf,

    /// Ghi đè nếu tệp khóa đã tồn tại
    #[arg(long)]
    force: bool,

    /// Xuất kết quả dạng JSON (KHÔNG in khóa bí mật ra màn hình)
    #[arg(long)]
    json: bool,
}

#[derive(Args, Debug)]
struct AuditVerifyArgs {
    /// Đường dẫn tệp nhật ký kiểm toán JSONL
    #[arg(long)]
    log: PathBuf,

    /// Xuất kết quả dạng JSON chuẩn máy đọc
    #[arg(long)]
    json: bool,
}

#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
enum AutostartAction {
    /// Kiểm tra trạng thái tự chạy Auto-Guard khi bật máy
    Status,
    /// Bật tự chạy Auto-Guard khi đăng nhập (không cần quyền Admin/root)
    Enable,
    /// Tắt tự chạy Auto-Guard khi bật máy
    Disable,
}

#[derive(Args, Debug)]
struct AutostartArgs {
    /// Hành động cần thực hiện: status, enable hoặc disable
    #[arg(value_enum)]
    action: AutostartAction,

    /// Xuất kết quả dạng JSON chuẩn máy đọc
    #[arg(long)]
    json: bool,
}

#[derive(Args, Debug)]
struct ListUsbArgs {
    /// Xuất kết quả dạng JSON chuẩn máy đọc
    #[arg(long)]
    json: bool,
}

#[derive(Args, Debug)]
struct SealArgs {
    /// Đường dẫn thư mục gốc ổ đĩa USB (bỏ trống để tự chọn nếu chỉ cắm 1 USB rời)
    path: Option<PathBuf>,

    /// Nhãn nhận diện lưu trong hồ sơ niêm phong usbat-vault.json
    #[arg(long, default_value = "USB_ANTOAN")]
    label: String,

    /// Thư mục chứa khóa cá nhân Ed25519 (mặc định: ~/.usbat hoặc %USERPROFILE%\.usbat)
    #[arg(long)]
    key_dir: Option<PathBuf>,

    /// Bắt buộc niêm phong kể cả khi phát hiện cảnh báo/mối đe dọa (KHÔNG khuyến nghị)
    #[arg(long)]
    force: bool,

    /// Xuất kết quả dạng JSON chuẩn máy đọc
    #[arg(long)]
    json: bool,
}

#[derive(Args, Debug)]
struct ScanArgs {
    /// Đường dẫn thư mục gốc ổ đĩa USB cần quét virus (bỏ trống để tự chọn nếu chỉ cắm 1 USB rời)
    path: Option<PathBuf>,

    /// Thư mục chứa khóa cá nhân Ed25519 (mặc định tự nạp personal.pub nếu có)
    #[arg(long)]
    key_dir: Option<PathBuf>,

    /// Khóa công khai Ed25519 dạng hex (64 ký tự) để kiểm chứng chữ ký usbat-vault.sig
    #[arg(long)]
    verifying_key_hex: Option<String>,

    /// Xuất kết quả dạng JSON chuẩn máy đọc
    #[arg(long)]
    json: bool,
}

#[derive(Args, Debug)]
struct CleanArgs {
    /// Đường dẫn thư mục gốc ổ đĩa USB cần cách ly mã độc (bỏ trống để tự chọn nếu chỉ cắm 1 USB rời)
    path: Option<PathBuf>,

    /// Thư mục chứa khóa cá nhân Ed25519 (mặc định tự nạp personal.pub nếu có)
    #[arg(long)]
    key_dir: Option<PathBuf>,

    /// Khóa công khai Ed25519 dạng hex (64 ký tự) để phát hiện tệp chèn trái phép ngoài niêm phong
    #[arg(long)]
    verifying_key_hex: Option<String>,

    /// Xuất kết quả dạng JSON chuẩn máy đọc
    #[arg(long)]
    json: bool,
}

#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
enum CliCdrMode {
    #[value(name = "office")]
    Office,
    #[value(name = "dangerzone")]
    Dangerzone,
    #[value(name = "none")]
    None,
}

impl From<CliCdrMode> for CdrMode {
    fn from(value: CliCdrMode) -> Self {
        match value {
            CliCdrMode::Office => CdrMode::OfficeStructuralDisarm,
            CliCdrMode::Dangerzone => CdrMode::DangerzoneSubprocess,
            CliCdrMode::None => CdrMode::None,
        }
    }
}

#[derive(Args, Debug)]
struct SafeCopyArgs {
    /// Đường dẫn thư mục gốc ổ đĩa USB nguồn
    usb_path: PathBuf,

    /// Thư mục đích sạch trên máy tính cá nhân
    dest_dir: PathBuf,

    /// Chế độ giải giáp tài liệu CDR (mặc định: office — tự tước VBA/ActiveX/OLE/External Link)
    #[arg(long, value_enum, default_value_t = CliCdrMode::Office)]
    cdr: CliCdrMode,

    /// Cho phép sao chép PDF có nội dung chủ động (/JavaScript, /Launch, /OpenAction) — KHÔNG khuyến nghị
    #[arg(long)]
    allow_pdf_active: bool,

    /// Thư mục chứa khóa cá nhân Ed25519 để đối chiếu niêm phong trước khi chép
    #[arg(long)]
    key_dir: Option<PathBuf>,

    /// Xuất kết quả dạng JSON chuẩn máy đọc
    #[arg(long)]
    json: bool,
}

#[derive(Args, Debug)]
struct QuarantineArgs {
    /// Đường dẫn thư mục gốc ổ đĩa USB (bỏ trống để tự chọn nếu chỉ cắm 1 USB rời)
    path: Option<PathBuf>,

    /// Xuất kết quả dạng JSON chuẩn máy đọc
    #[arg(long)]
    json: bool,
}

#[derive(Args, Debug)]
struct RestoreArgs {
    /// Tên tệp nằm trong thư mục .usbat_quarantine cần khôi phục
    quarantine_name: String,

    /// Đường dẫn thư mục gốc ổ đĩa USB (bỏ trống để tự chọn nếu chỉ cắm 1 USB rời)
    path: Option<PathBuf>,

    /// Đường dẫn tương đối đích trên USB (mặc định khôi phục về tên gốc tại thư mục gốc USB)
    #[arg(long)]
    dest: Option<String>,

    /// Xuất kết quả dạng JSON chuẩn máy đọc
    #[arg(long)]
    json: bool,
}

#[derive(Args, Debug)]
struct SelftestRoArgs {
    /// Đường dẫn thư mục gốc ổ đĩa USB cần kiểm thử chống ghi phần cứng/HĐH (bỏ trống để tự chọn nếu chỉ cắm 1 USB rời)
    path: Option<PathBuf>,

    /// Xuất kết quả dạng JSON chuẩn máy đọc
    #[arg(long)]
    json: bool,
}

#[derive(Serialize)]
struct AutostartCliOutput {
    ok: bool,
    tool_version: String,
    action: &'static str,
    #[serde(flatten)]
    status: autostart::AutostartStatus,
}

#[derive(Serialize)]
struct ListUsbOutput {
    tool_version: String,
    publisher: String,
    count: usize,
    usbs: Vec<MountedUsbInfo>,
}

#[derive(Serialize)]
struct QuarantineListOutput {
    mount_path: String,
    count: usize,
    items: Vec<QuarantinedItem>,
}

#[derive(Serialize)]
struct InspectOutput {
    tool_version: String,
    publisher: String,
    allow_fixed_usb_override: bool,
    total_drives: usize,
    allowed_count: usize,
    blocked_count: usize,
    drives: Vec<InspectedDriveRecord>,
}

#[derive(Serialize)]
struct InspectedDriveRecord {
    summary: String,
    drive: DriveInfo,
    verdict: DriveSafetyVerdict,
}

#[derive(Serialize)]
struct KeygenOutput {
    algorithm: &'static str,
    tool_version: String,
    out_private: String,
    out_public: String,
    verifying_key_hex: String,
}

#[derive(Serialize)]
struct AuditVerifyOutput {
    valid: bool,
    log_path: String,
    entry_count: usize,
    error: Option<String>,
}

#[derive(Serialize)]
struct SimpleErrorOutput {
    ok: bool,
    error: String,
}

fn filter_launch_args<I>(args: I) -> Vec<std::ffi::OsString>
where
    I: IntoIterator<Item = std::ffi::OsString>,
{
    let mut iter = args.into_iter();
    let mut filtered = Vec::new();
    if let Some(prog) = iter.next() {
        filtered.push(prog);
    }
    for arg in iter {
        if arg.to_str().is_some_and(|s| s.starts_with("-psn_")) {
            continue;
        }
        filtered.push(arg);
    }
    filtered
}

fn main() -> ExitCode {
    let cli = Cli::parse_from(filter_launch_args(env::args_os()));
    let code = match cli.command {
        None => webui::run_ui_with_console_detach(webui::UiArgs::default(), true),
        Some(Commands::Ui(args)) => webui::run_ui(args),
        Some(Commands::Autostart(args)) => run_autostart(args),
        Some(Commands::Watch(args)) => watch::run_watch(args),
        Some(Commands::ListUsb(args)) => run_list_usb(args),
        Some(Commands::Seal(args)) => run_seal(args),
        Some(Commands::Scan(args)) => run_scan(args),
        Some(Commands::Clean(args)) => run_clean(args),
        Some(Commands::SafeCopy(args)) => run_safe_copy(args),
        Some(Commands::Quarantine(args)) => run_quarantine(args),
        Some(Commands::Restore(args)) => run_restore(args),
        Some(Commands::SelftestRo(args)) => run_selftest_ro(args),
        Some(Commands::Inspect(args)) => run_inspect(args),
        Some(Commands::Provision(args)) => run_provision(*args),
        Some(Commands::Verify(args)) => run_verify(args),
        Some(Commands::Keygen(args)) => run_keygen(args),
        Some(Commands::AuditVerify(args)) => run_audit_verify(args),
    };
    ExitCode::from(code)
}

fn run_autostart(args: AutostartArgs) -> u8 {
    let (action_str, result) = match args.action {
        AutostartAction::Status => ("status", Ok(autostart::autostart_status())),
        AutostartAction::Enable => ("enable", autostart::set_autostart(true)),
        AutostartAction::Disable => ("disable", autostart::set_autostart(false)),
    };

    match result {
        Ok(status) => {
            if args.json {
                let out = AutostartCliOutput {
                    ok: true,
                    tool_version: TOOL_VERSION.to_string(),
                    action: action_str,
                    status,
                };
                println!(
                    "{}",
                    serde_json::to_string_pretty(&out).expect("serialize AutostartCliOutput JSON")
                );
            } else {
                println!(
                    "=== USB An Toàn v{TOOL_VERSION} — Tự khởi động Auto-Guard (Zero-Admin) ==="
                );
                println!("  Hệ điều hành : {}", status.platform);
                println!(
                    "  Trạng thái   : {}",
                    if status.enabled {
                        "[ĐANG BẬT - ENABLED]"
                    } else {
                        "[ĐANG TẮT - DISABLED]"
                    }
                );
                if let Some(ref p) = status.entry_path {
                    println!("  Tệp cấu hình : {p}");
                }
                println!("  Chi tiết     : {}", status.detail_vi);
            }
            EXIT_OK
        }
        Err(err) => {
            emit_simple_error(args.json, &err);
            EXIT_ERROR
        }
    }
}

fn parse_drive_letter(raw: &str) -> Result<char, String> {
    let trimmed = raw.trim().trim_end_matches(['\\', '/']).trim_end_matches(':');
    let mut chars = trimmed.chars();
    match (chars.next(), chars.next()) {
        (Some(ch), None) if ch.is_ascii_alphabetic() => Ok(ch.to_ascii_uppercase()),
        _ => Err(format!(
            "Ký tự ổ đĩa không hợp lệ '{}'. Hãy nhập một ký tự A-Z (ví dụ: E hoặc E:).",
            raw
        )),
    }
}

fn validate_and_normalize_hex_key(raw: &str, label: &str) -> Result<Zeroizing<String>, String> {
    let cleaned = Zeroizing::new(raw.trim().to_ascii_lowercase());
    let decoded = Zeroizing::new(
        hex::decode(cleaned.as_str())
            .map_err(|e| format!("{label} không phải chuỗi hex hợp lệ: {e}"))?,
    );
    if decoded.len() != 32 {
        return Err(format!(
            "{label} phải có đúng 32 byte (64 ký tự hex), nhận được {} byte.",
            decoded.len()
        ));
    }
    Ok(cleaned)
}

fn read_hex_key_file(path: &Path, label: &str) -> Result<Zeroizing<String>, String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("Không thể đọc tệp {label} '{}': {e}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "Từ chối đọc tệp {label} '{}': đường dẫn là liên kết tượng trưng (symlink).",
            path.display()
        ));
    }
    if !meta.file_type().is_file() {
        return Err(format!(
            "Đường dẫn tệp {label} '{}' không phải tệp hợp lệ.",
            path.display()
        ));
    }

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(usbat_core::audit::unix_o_nofollow_flag());
    }
    let file = opts
        .open(path)
        .map_err(|e| format!("Không thể đọc tệp {label} '{}': {e}", path.display()))?;
    let fd_meta = file
        .metadata()
        .map_err(|e| format!("Không thể kiểm tra tệp {label} '{}': {e}", path.display()))?;
    if !fd_meta.is_file() {
        return Err(format!(
            "Đường dẫn tệp {label} '{}' không phải tệp hợp lệ.",
            path.display()
        ));
    }

    const MAX_KEY_FILE_BYTES: u64 = 4096;
    let mut raw = Zeroizing::new(String::new());
    file.take(MAX_KEY_FILE_BYTES + 1)
        .read_to_string(&mut raw)
        .map_err(|e| format!("Không thể đọc tệp {label} '{}': {e}", path.display()))?;
    if raw.len() as u64 > MAX_KEY_FILE_BYTES {
        return Err(format!(
            "Tệp {label} '{}' vượt quá kích thước cho phép ({MAX_KEY_FILE_BYTES} byte).",
            path.display()
        ));
    }
    validate_and_normalize_hex_key(&raw, label)
}

fn default_operator_id() -> String {
    env::var("USERNAME")
        .or_else(|_| env::var("USER"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "operator".to_string())
}

fn default_workstation_name() -> String {
    env::var("COMPUTERNAME")
        .or_else(|_| env::var("HOSTNAME"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "workstation".to_string())
}

fn format_bytes_human(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    const TIB: f64 = GIB * 1024.0;
    let b = bytes as f64;
    if b >= TIB {
        format!("{:.2} TiB", b / TIB)
    } else if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

fn bus_type_label(bus: BusType) -> &'static str {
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

fn profile_label(profile: ProvisionProfile) -> &'static str {
    match profile {
        ProvisionProfile::DataOnlyNoExec => "Data-Only No-Exec (Tier-2 Mặc định)",
        ProvisionProfile::StandardWritable => "Standard Writable",
        ProvisionProfile::ReadOnlyDistribution => "Read-Only Distribution",
    }
}

fn format_mode_label(mode: FormatMode) -> &'static str {
    match mode {
        FormatMode::QuickNtfs => "Định dạng nhanh NTFS (~15s)",
        FormatMode::SecureZeroFillNtfs => "Xóa trắng 1-Pass Zero-Fill + NTFS",
    }
}

fn stage_label(stage: StageId) -> &'static str {
    match stage {
        StageId::PreFlightPrivilege => "01/PreFlightPrivilege",
        StageId::DeviceSafetyGuard => "02/DeviceSafetyGuard",
        StageId::InputValidation => "03/InputValidation",
        StageId::VolumeLockDismount => "04/VolumeLockDismount",
        StageId::NativeNtfsFormat => "05/NativeNtfsFormat",
        StageId::ProvisionStructure => "06/ProvisionStructure",
        StageId::ApplyCanonicalAcls => "07/ApplyCanonicalAcls",
        StageId::SignManifestAndBitLocker => "08/SignManifestAndBitLocker",
        StageId::PostFlightAutoVerify => "09/PostFlightAutoVerify",
        StageId::CommitAuditLog => "10/CommitAuditLog",
    }
}

fn exit_code_for_core_error(code: ErrorCode) -> u8 {
    match code {
        ErrorCode::Err01InsufficientPrivilege
        | ErrorCode::Err02InvalidInput
        | ErrorCode::Err03UnsafeDriveBlocked
        | ErrorCode::Err04ConfirmationMismatch
        | ErrorCode::Err05DeviceChangedOrMissing
        | ErrorCode::Err06MediaWriteProtected
        | ErrorCode::Err13BitLockerRecoveryGuard => EXIT_POLICY_OR_PREFLIGHT,
        ErrorCode::Err07VolumeLockedByProcess => EXIT_VOLUME_LOCKED,
        ErrorCode::Err14PostFlightVerifyFailed => EXIT_VERIFY_FAIL,
        ErrorCode::Err12CryptoOrManifestFailed => EXIT_TAMPERED,
        ErrorCode::Err08FormatFailed
        | ErrorCode::Err09PostFormatNotNtfs
        | ErrorCode::Err10ProvisionIoFailed
        | ErrorCode::Err11AclApplicationFailed
        | ErrorCode::Err15AuditLogFailed => EXIT_ERROR,
    }
}

fn exit_code_for_verify_status(status: &VerifyStatus) -> u8 {
    match status {
        VerifyStatus::Pass => EXIT_OK,
        VerifyStatus::Fail => EXIT_VERIFY_FAIL,
        VerifyStatus::Tampered => EXIT_TAMPERED,
    }
}

pub(crate) fn emit_simple_error(json: bool, message: &str) {
    if json {
        let out = SimpleErrorOutput {
            ok: false,
            error: message.to_string(),
        };
        println!(
            "{}",
            serde_json::to_string_pretty(&out).unwrap_or_else(|_| format!("{{\"ok\":false,\"error\":\"{message}\"}}"))
        );
    } else {
        eprintln!("[LỖI] {message}");
    }
}

fn run_inspect(args: InspectArgs) -> u8 {
    let backend = default_backend();
    let drives = match backend.enumerate_drives() {
        Ok(d) => d,
        Err(err) => {
            emit_simple_error(args.json, &format!("Không thể liệt kê ổ đĩa: {err}"));
            return EXIT_ERROR;
        }
    };

    let policy = SafetyPolicy {
        allow_fixed_usb_override: args.allow_fixed_usb,
        ..Default::default()
    };

    let evaluated = filter_safe_drives(&drives, &policy);
    let mut allowed_count = 0usize;
    let mut blocked_count = 0usize;
    let mut records = Vec::with_capacity(evaluated.len());

    for (drive, verdict) in evaluated {
        match &verdict {
            DriveSafetyVerdict::Allowed { .. } => allowed_count += 1,
            DriveSafetyVerdict::Blocked { .. } => blocked_count += 1,
        }
        let summary = drive.display_summary();
        records.push(InspectedDriveRecord {
            summary,
            drive,
            verdict,
        });
    }

    if args.json {
        let payload = InspectOutput {
            tool_version: TOOL_VERSION.to_string(),
            publisher: PUBLISHER.to_string(),
            allow_fixed_usb_override: args.allow_fixed_usb,
            total_drives: records.len(),
            allowed_count,
            blocked_count,
            drives: records,
        };
        println!(
            "{}",
            serde_json::to_string_pretty(&payload).expect("serialize inspect JSON")
        );
        return EXIT_OK;
    }

    println!(
        "=== USB An Toàn v{TOOL_VERSION} — Kiểm tra thiết bị (Pre-Flight Safety Guard) ==="
    );
    println!(
        "Tổng số ổ đĩa phát hiện: {} | Hợp lệ: {} | Bị chặn: {}{}",
        records.len(),
        allowed_count,
        blocked_count,
        if args.allow_fixed_usb {
            " (Đã bật --allow-fixed-usb)"
        } else {
            ""
        }
    );

    if records.is_empty() {
        println!("\nKhông phát hiện ổ đĩa USB/lưu trữ nào.");
        return EXIT_OK;
    }

    for rec in &records {
        let d = &rec.drive;
        println!("\n------------------------------------------------------------------------");
        println!("Thiết bị : {}", rec.summary);
        println!(
            "  Chi tiết: Disk #{} | Bus: {} | Removable: {} | HDD quay: {} | Phân vùng: {}",
            d.physical_disk_number,
            bus_type_label(d.bus_type),
            if d.removable_media { "Có" } else { "Không" },
            if d.incurs_seek_penalty { "CÓ (Chặn cứng)" } else { "Không" },
            d.partition_count
        );
        println!(
            "  Nhãn/FS : '{}' ({}) | Dung lượng: {} | VID:PID: {} | S/N: {}",
            if d.current_label.is_empty() {
                "<Không nhãn>"
            } else {
                &d.current_label
            },
            d.current_filesystem,
            format_bytes_human(d.size_bytes),
            if d.vid_pid.is_empty() { "N/A" } else { &d.vid_pid },
            if d.serial_number.is_empty() {
                "N/A"
            } else {
                &d.serial_number
            }
        );
        println!(
            "  Volume  : {} | Ghi được: {} | BitLocker khóa: {}",
            d.volume_guid,
            if d.is_writable { "Có" } else { "KHÔNG (Write-Protected)" },
            if d.bitlocker_locked { "Có" } else { "Không" }
        );
        if let (Some(files), Some(used)) = (d.existing_file_count, d.existing_used_bytes) {
            println!(
                "  Dữ liệu : ~{} tệp hiện có ({} đã sử dụng)",
                files,
                format_bytes_human(used)
            );
        }
        match &rec.verdict {
            DriveSafetyVerdict::Allowed { warnings } => {
                println!("  Kết luận: [HỢP LỆ - ALLOWED]");
                for w in warnings {
                    println!("    [!] Cảnh báo: {w}");
                }
            }
            DriveSafetyVerdict::Blocked { reasons } => {
                println!("  Kết luận: [BỊ CHẶN - BLOCKED]");
                for r in reasons {
                    println!("    [X] Lý do chặn: {r}");
                }
            }
        }
    }
    println!("\n------------------------------------------------------------------------");
    EXIT_OK
}

fn run_provision(args: ProvisionArgs) -> u8 {
    let signing_key_hex = match &args.signing_key_file {
        Some(path) => match read_hex_key_file(path, "Khóa ký số Ed25519") {
            Ok(hex_key) => Some((*hex_key).clone()),
            Err(err) => {
                emit_simple_error(args.json, &err);
                return EXIT_POLICY_OR_PREFLIGHT;
            }
        },
        None => None,
    };

    let backend = default_backend();

    // Locate live drive metadata for anti-TOCTOU binding unless explicitly overridden.
    let live_drive = backend
        .enumerate_drives()
        .ok()
        .and_then(|list| {
            list.into_iter()
                .find(|d| d.drive_letter.eq_ignore_ascii_case(&args.drive))
        });

    let expected_volume_guid = args
        .expected_guid
        .clone()
        .or_else(|| live_drive.as_ref().map(|d| d.volume_guid.clone()))
        .unwrap_or_default();
    let expected_serial = args
        .expected_serial
        .clone()
        .or_else(|| live_drive.as_ref().map(|d| d.serial_number.clone()))
        .unwrap_or_default();

    let data_dir_name = args
        .data_dir
        .clone()
        .unwrap_or_else(generate_data_dir_name);

    let bitlocker = if args.bitlocker {
        Some(BitLockerConfig {
            enabled: true,
            used_space_only: !args.bitlocker_full,
            passphrase: args.bitlocker_passphrase.clone(),
            recovery_key_saved_path: args
                .recovery_key_path
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned()),
            recovery_key_confirmed_last4: args.confirm_recovery_last4.clone(),
        })
    } else {
        None
    };

    let req = ProvisionRequest {
        target_drive_letter: args.drive,
        expected_volume_guid,
        expected_serial,
        confirmed_drive_letter: args.confirm_drive,
        volume_label: args.label.clone(),
        data_dir_name: data_dir_name.clone(),
        profile: args.profile.into(),
        format_mode: args.format.into(),
        allow_fixed_usb_override: args.allow_fixed_usb,
        allow_lab_vhdx_bus: args.allow_lab_vhdx_bus,
        include_autorun_icon: args.include_autorun_icon,
        bitlocker,
        signing_key_hex,
        operator_id: args.operator_id.unwrap_or_else(default_operator_id),
        workstation_name: args.workstation.unwrap_or_else(default_workstation_name),
        unit_id: args.unit_id,
        dry_run: args.dry_run,
    };

    if !args.json {
        println!(
            "=== USB An Toàn v{TOOL_VERSION} — Cấp phát USB An Toàn {}===",
            if req.dry_run { "[DRY-RUN] " } else { "" }
        );
        if let Some(d) = &live_drive {
            println!("Thiết bị mục tiêu : {}", d.display_summary());
        } else {
            println!(
                "Thiết bị mục tiêu : [{}:] (Đang kiểm tra trạng thái thiết bị...)",
                req.target_drive_letter
            );
        }
        println!("Nhãn volume       : {}", req.volume_label);
        println!("Thư mục dữ liệu   : {}", req.data_dir_name);
        println!("Hồ sơ ACL         : {}", profile_label(req.profile));
        println!("Chế độ định dạng  : {}", format_mode_label(req.format_mode));
        println!(
            "BitLocker To Go   : {}",
            if req.bitlocker.is_some() { "BẬT (XTS-AES-256)" } else { "Tắt" }
        );
        println!("Ranh giới bảo vệ  : Tier-2 (NTFS ACL + Signed Manifest + Verify; không thay thế FIPS 140-3 cho tài liệu MẬT)\n");
    }

    let json_mode = args.json;
    let result = ProvisionPipeline::execute(
        backend.as_ref(),
        &req,
        args.audit_log.as_deref(),
        |progress: StageProgress| {
            if !json_mode {
                eprintln!(
                    "[{:3}%] [{}] {}",
                    progress.percent,
                    stage_label(progress.stage),
                    progress.message_vi
                );
            }
        },
    );

    match result {
        Ok(res) => {
            print_provision_success(&res, args.json);
            if let Some(ref vr) = res.verify_report {
                if vr.status != VerifyStatus::Pass {
                    return exit_code_for_verify_status(&vr.status);
                }
            }
            EXIT_OK
        }
        Err(err) => {
            print_core_error(&err, args.json);
            exit_code_for_core_error(err.code)
        }
    }
}

fn print_provision_success(res: &ProvisionResult, json: bool) {
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(res).expect("serialize ProvisionResult JSON")
        );
        return;
    }

    println!("\n========================================================================");
    if res.dry_run {
        println!("[OK - DRY-RUN] Kiểm tra tiền điều kiện THÀNH CÔNG (chưa ghi/định dạng ổ đĩa).");
    } else {
        println!("[THÀNH CÔNG] Cấp phát USB An Toàn HOÀN TẤT!");
    }
    println!("  Ổ đĩa           : {}:", res.drive_letter);
    println!("  Nhãn volume     : {}", res.volume_label);
    println!("  Thư mục dữ liệu : {}", res.data_dir_name);
    println!("  Hồ sơ ACL       : {}", profile_label(res.profile));
    println!("  Chế độ định dạng: {}", format_mode_label(res.format_mode));
    println!(
        "  Thời gian       : {:.2} giây ({} ms)",
        res.elapsed_ms as f64 / 1000.0,
        res.elapsed_ms
    );
    if let Some(ref sha) = res.manifest_sha256 {
        println!("  Manifest SHA256 : {sha}");
    }
    if let Some(ref vk) = res.verifying_key_hex {
        println!("  Verifying Key   : {vk}");
    }
    if let Some(ref rk) = res.recovery_key_hint {
        println!("  BitLocker Hint  : ****-{rk}");
    }
    if let Some(ref ah) = res.audit_entry_hash {
        println!("  Audit Hash      : {ah}");
    }
    if let Some(ref report) = res.verify_report {
        println!("\n--- Kết quả Tự kiểm định sau cấp phát (Post-Flight Auto-Verify) ---");
        print_verify_human_body(report);
    }
    println!("========================================================================");
}

fn print_core_error(err: &CoreError, json: bool) {
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(err).expect("serialize CoreError JSON")
        );
        return;
    }

    eprintln!("\n========================================================================");
    eprintln!(
        "[THẤT BẠI - {}] Giai đoạn: {}",
        err.code.as_str(),
        stage_label(err.stage)
    );
    eprintln!("  Nguyên nhân  : {}", err.message_vi);
    if let Some(w32) = err.win32_code {
        eprintln!("  Mã lỗi Win32 : {} (0x{:08X})", w32, w32);
    }
    if !err.locking_processes.is_empty() {
        eprintln!("  Tiến trình đang khóa ổ đĩa (Restart Manager):");
        for proc_info in &err.locking_processes {
            eprintln!(
                "    - PID {:<6} | {} ({})",
                proc_info.pid, proc_info.name, proc_info.description
            );
        }
    }
    eprintln!("  Khắc phục    : {}", err.remediation_vi);
    eprintln!("========================================================================");
}

fn run_verify(args: VerifyArgs) -> u8 {
    let verifying_key = if let Some(hex_str) = &args.verifying_key_hex {
        match validate_and_normalize_hex_key(hex_str, "Khóa công khai Ed25519") {
            Ok(v) => Some((*v).clone()),
            Err(err) => {
                emit_simple_error(args.json, &err);
                return EXIT_POLICY_OR_PREFLIGHT;
            }
        }
    } else if let Some(path) = &args.verifying_key_file {
        match read_hex_key_file(path, "Khóa công khai Ed25519") {
            Ok(v) => Some((*v).clone()),
            Err(err) => {
                emit_simple_error(args.json, &err);
                return EXIT_POLICY_OR_PREFLIGHT;
            }
        }
    } else {
        None
    };

    let backend = default_backend();
    let report = VerifyEngine::verify(backend.as_ref(), args.drive, verifying_key.as_deref());

    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).expect("serialize VerifyReport JSON")
        );
    } else {
        println!(
            "=== USB An Toàn v{TOOL_VERSION} — Giám định toàn vẹn USB (Verify Mode) ==="
        );
        print_verify_human_body(&report);
    }

    exit_code_for_verify_status(&report.status)
}

fn print_verify_human_body(report: &VerifyReport) {
    let badge = match report.status {
        VerifyStatus::Pass => "ĐẠT (PASS)",
        VerifyStatus::Fail => "KHÔNG ĐẠT (FAIL)",
        VerifyStatus::Tampered => "CẢNH BÁO GIẢ MẠO (TAMPERED)",
    };
    println!("  Kết luận       : [{badge}]");
    println!("  Ổ đĩa          : {}:", report.drive_letter);
    println!("  Thời điểm UTC  : {}", report.checked_at_utc);
    println!("  Phiên bản      : {}", report.tool_version);
    println!(
        "  Thư mục DATA   : {}",
        report
            .data_dir_detected
            .as_deref()
            .unwrap_or("<Không tìm thấy>")
    );
    println!(
        "  Chữ ký Manifest: {}",
        match report.manifest_verified {
            Some(true) => "HỢP LỆ (Ed25519 Verified)",
            Some(false) => "KHÔNG HỢP LỆ / GIẢ MẠO",
            None => "Chưa kiểm chứng khóa công khai (không cung cấp --verifying-key)",
        }
    );
    println!("  Chi tiết kiểm tra ({} hạng mục):", report.checks.len());
    for item in &report.checks {
        let mark = if item.passed { "PASS" } else { "FAIL" };
        println!("    [{mark}] {:<12} | {} — {}", item.check_id, item.title_vi, item.detail);
    }
    println!("  Tóm tắt        : {}", report.summary_vi);
}

fn strip_windows_verbatim_prefix(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    if let Some(rest) = raw.strip_prefix(r"\\?\UNC\") {
        return PathBuf::from(format!(r"\\{rest}"));
    }
    if let Some(rest) = raw.strip_prefix(r"\\?\") {
        return PathBuf::from(rest);
    }
    path.to_path_buf()
}

fn normalize_key_output_path(path: &Path) -> Result<PathBuf, String> {
    let abs = if path.is_relative() {
        env::current_dir()
            .map_err(|e| format!("Không thể xác định thư mục làm việc hiện tại: {e}"))?
            .join(path)
    } else {
        path.to_path_buf()
    };

    let mut cur = PathBuf::new();
    let mut missing_started = false;
    for comp in abs.components() {
        match comp {
            Component::Prefix(p) => cur.push(p.as_os_str()),
            Component::RootDir => cur.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !missing_started {
                    let next = cur.join("..");
                    if next.exists() {
                        cur = fs::canonicalize(&next).map_err(|e| {
                            format!("Không thể chuẩn hóa đường dẫn '{}': {e}", path.display())
                        })?;
                    } else {
                        cur.pop();
                    }
                } else {
                    cur.pop();
                    if cur.exists() {
                        cur = fs::canonicalize(&cur).map_err(|e| {
                            format!("Không thể chuẩn hóa đường dẫn '{}': {e}", path.display())
                        })?;
                        missing_started = false;
                    }
                }
            }
            Component::Normal(seg) => {
                let next = cur.join(seg);
                if !missing_started && next.exists() {
                    cur = fs::canonicalize(&next).map_err(|e| {
                        format!("Không thể chuẩn hóa đường dẫn '{}': {e}", next.display())
                    })?;
                } else {
                    missing_started = true;
                    cur = next;
                }
            }
        }
    }
    if !missing_started && cur.exists() {
        cur = fs::canonicalize(&cur)
            .map_err(|e| format!("Không thể chuẩn hóa đường dẫn '{}': {e}", path.display()))?;
    }
    Ok(strip_windows_verbatim_prefix(&cur))
}

fn key_paths_refer_to_same_file(priv_path: &Path, pub_path: &Path) -> Result<bool, String> {
    let norm_priv = normalize_key_output_path(priv_path)?;
    let norm_pub = normalize_key_output_path(pub_path)?;

    if norm_priv == norm_pub {
        return Ok(true);
    }
    if cfg!(any(windows, target_os = "macos"))
        && norm_priv
            .to_string_lossy()
            .eq_ignore_ascii_case(&norm_pub.to_string_lossy())
    {
        return Ok(true);
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let (Ok(m1), Ok(m2)) = (fs::symlink_metadata(priv_path), fs::symlink_metadata(pub_path)) {
            if m1.dev() == m2.dev() && m1.ino() == m2.ino() {
                return Ok(true);
            }
        }
    }

    Ok(false)
}

fn run_keygen(args: KeygenArgs) -> u8 {
    if let Err(err) = reject_key_symlink_or_parent(&args.out_private) {
        emit_simple_error(
            args.json,
            &format!("Không thể ghi tệp khóa bí mật: {err}"),
        );
        return EXIT_ERROR;
    }
    if let Err(err) = reject_key_symlink_or_parent(&args.out_public) {
        emit_simple_error(
            args.json,
            &format!("Không thể ghi tệp khóa công khai: {err}"),
        );
        return EXIT_ERROR;
    }

    match key_paths_refer_to_same_file(&args.out_private, &args.out_public) {
        Ok(true) => {
            emit_simple_error(
                args.json,
                &format!(
                    "Đường dẫn --out-private ('{}') và --out-public ('{}') không được trỏ tới cùng một tệp.",
                    args.out_private.display(),
                    args.out_public.display()
                ),
            );
            return EXIT_ERROR;
        }
        Ok(false) => {}
        Err(err) => {
            emit_simple_error(args.json, &err);
            return EXIT_ERROR;
        }
    }

    if !args.force {
        if args.out_private.exists() {
            emit_simple_error(
                args.json,
                &format!(
                    "Tệp khóa bí mật '{}' đã tồn tại. Dùng --force nếu muốn ghi đè.",
                    args.out_private.display()
                ),
            );
            return EXIT_POLICY_OR_PREFLIGHT;
        }
        if args.out_public.exists() {
            emit_simple_error(
                args.json,
                &format!(
                    "Tệp khóa công khai '{}' đã tồn tại. Dùng --force nếu muốn ghi đè.",
                    args.out_public.display()
                ),
            );
            return EXIT_POLICY_OR_PREFLIGHT;
        }
    }

    let keypair = generate_ed25519_keypair();
    let signing_key_hex = Zeroizing::new(keypair.signing_key_hex);

    if let Err(err) = write_restricted_key_file(&args.out_private, &signing_key_hex) {
        emit_simple_error(
            args.json,
            &format!("Không thể ghi tệp khóa bí mật: {err}"),
        );
        return EXIT_ERROR;
    }

    if let Err(err) = write_public_key_file(&args.out_public, &keypair.verifying_key_hex) {
        emit_simple_error(
            args.json,
            &format!("Không thể ghi tệp khóa công khai: {err}"),
        );
        return EXIT_ERROR;
    }

    if args.json {
        let out = KeygenOutput {
            algorithm: "Ed25519",
            tool_version: TOOL_VERSION.to_string(),
            out_private: args.out_private.to_string_lossy().into_owned(),
            out_public: args.out_public.to_string_lossy().into_owned(),
            verifying_key_hex: keypair.verifying_key_hex,
        };
        println!(
            "{}",
            serde_json::to_string_pretty(&out).expect("serialize KeygenOutput JSON")
        );
    } else {
        println!(
            "=== USB An Toàn v{TOOL_VERSION} — Tạo cặp khóa ký số Ed25519 ==="
        );
        println!("  [OK] Đã tạo cặp khóa Ed25519 thành công:");
        println!("  Khóa bí mật (PRIVATE) : {}", args.out_private.display());
        println!("  Khóa công khai (PUB)  : {}", args.out_public.display());
        println!("  Verifying Key (Hex)   : {}", keypair.verifying_key_hex);
        println!("  [!] LƯU Ý BẢO MẬT     : Khóa bí mật KHÔNG hiển thị trên màn hình. Lưu trữ ngoại tuyến và giới hạn ACL chỉ cho Administrators.");
    }

    EXIT_OK
}

#[cfg(target_os = "macos")]
fn is_macos_system_root_symlink(ancestor: &Path) -> bool {
    matches!(ancestor.to_str(), Some("/var") | Some("/tmp") | Some("/etc"))
        && matches!(
            fs::read_link(ancestor)
                .ok()
                .as_deref()
                .and_then(|t| t.to_str()),
            Some("private/var")
                | Some("/private/var")
                | Some("private/tmp")
                | Some("/private/tmp")
                | Some("private/etc")
                | Some("/private/etc")
        )
}

fn reject_key_symlink_or_parent(path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "Từ chối ghi khóa vào liên kết tượng trưng (symlink) '{}'.",
                    path.display()
                ));
            }
            if meta.is_dir() {
                return Err(format!(
                    "Đường dẫn khóa '{}' đang là thư mục, không thể ghi tệp.",
                    path.display()
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(format!(
                "Không thể kiểm tra đường dẫn khóa '{}': {e}",
                path.display()
            ));
        }
    }

    let mut cur = path.parent();
    while let Some(ancestor) = cur {
        if ancestor.as_os_str().is_empty() {
            break;
        }
        match fs::symlink_metadata(ancestor) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    #[cfg(target_os = "macos")]
                    if is_macos_system_root_symlink(ancestor) {
                        cur = ancestor.parent();
                        continue;
                    }
                    return Err(format!(
                        "Từ chối ghi khóa qua thư mục cha liên kết tượng trưng (symlink) '{}'.",
                        ancestor.display()
                    ));
                }
                if !meta.is_dir() {
                    return Err(format!(
                        "Thành phần đường dẫn cha '{}' không phải thư mục hợp lệ.",
                        ancestor.display()
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(format!(
                    "Không thể kiểm tra thư mục cha của khóa '{}': {e}",
                    ancestor.display()
                ));
            }
        }
        cur = ancestor.parent();
    }

    Ok(())
}

fn ensure_parent_dir(path: &Path) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("Không thể tạo thư mục cha '{}': {e}", parent.display()))?;
        }
    }
    Ok(())
}

fn write_restricted_key_file(path: &Path, key_hex: &str) -> Result<(), String> {
    reject_key_symlink_or_parent(path)?;
    ensure_parent_dir(path)?;
    reject_key_symlink_or_parent(path)?;

    let payload = Zeroizing::new(format!("{key_hex}\n"));

    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .custom_flags(usbat_core::audit::unix_o_nofollow_flag())
            .open(path)
            .map_err(|e| format!("Mở tệp '{}' thất bại: {e}", path.display()))?;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("Thiết lập quyền 0600 cho '{}' thất bại: {e}", path.display()))?;
        file.write_all(payload.as_bytes())
            .map_err(|e| format!("Ghi tệp '{}' thất bại: {e}", path.display()))?;
        file.sync_all()
            .map_err(|e| format!("Đồng bộ tệp '{}' thất bại: {e}", path.display()))?;
    }

    #[cfg(not(unix))]
    {
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)
            .map_err(|e| format!("Mở tệp '{}' thất bại: {e}", path.display()))?;
        file.write_all(payload.as_bytes())
            .map_err(|e| format!("Ghi tệp '{}' thất bại: {e}", path.display()))?;
        file.sync_all()
            .map_err(|e| format!("Đồng bộ tệp '{}' thất bại: {e}", path.display()))?;
        drop(file);
        #[cfg(windows)]
        {
            usbat_core::vault::apply_windows_owner_only_dacl(path, false)?;
        }
    }

    Ok(())
}

fn write_public_key_file(path: &Path, key_hex: &str) -> Result<(), String> {
    reject_key_symlink_or_parent(path)?;
    ensure_parent_dir(path)?;
    reject_key_symlink_or_parent(path)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o644)
            .custom_flags(usbat_core::audit::unix_o_nofollow_flag())
            .open(path)
            .map_err(|e| format!("Mở tệp '{}' thất bại: {e}", path.display()))?;
        file.write_all(format!("{key_hex}\n").as_bytes())
            .map_err(|e| format!("Ghi tệp '{}' thất bại: {e}", path.display()))?;
        file.sync_all()
            .map_err(|e| format!("Đồng bộ tệp '{}' thất bại: {e}", path.display()))?;
    }

    #[cfg(not(unix))]
    {
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)
            .map_err(|e| format!("Mở tệp '{}' thất bại: {e}", path.display()))?;
        file.write_all(format!("{key_hex}\n").as_bytes())
            .map_err(|e| format!("Ghi tệp '{}' thất bại: {e}", path.display()))?;
        file.sync_all()
            .map_err(|e| format!("Đồng bộ tệp '{}' thất bại: {e}", path.display()))?;
    }

    Ok(())
}

fn run_audit_verify(args: AuditVerifyArgs) -> u8 {
    match verify_audit_chain(&args.log) {
        Ok(entry_count) => {
            if args.json {
                let out = AuditVerifyOutput {
                    valid: true,
                    log_path: args.log.to_string_lossy().into_owned(),
                    entry_count,
                    error: None,
                };
                println!(
                    "{}",
                    serde_json::to_string_pretty(&out).expect("serialize AuditVerifyOutput JSON")
                );
            } else {
                println!(
                    "[PASS] Chuỗi nhật ký kiểm toán '{}' HỢP LỆ ({} bản ghi, hash-chain nguyên vẹn).",
                    args.log.display(),
                    entry_count
                );
            }
            EXIT_OK
        }
        Err(err) => {
            if args.json {
                let out = AuditVerifyOutput {
                    valid: false,
                    log_path: args.log.to_string_lossy().into_owned(),
                    entry_count: 0,
                    error: Some(err),
                };
                println!(
                    "{}",
                    serde_json::to_string_pretty(&out).expect("serialize AuditVerifyOutput JSON")
                );
            } else {
                eprintln!(
                    "[TAMPERED] Chuỗi nhật ký kiểm toán '{}' KHÔNG HỢP LỆ: {}",
                    args.log.display(),
                    err
                );
            }
            EXIT_TAMPERED
        }
    }
}

pub(crate) fn exit_code_for_scan_verdict(verdict: ScanVerdict) -> u8 {
    match verdict {
        ScanVerdict::Clean => EXIT_OK,
        ScanVerdict::Suspicious | ScanVerdict::Infected => EXIT_VERIFY_FAIL,
        ScanVerdict::Tampered => EXIT_TAMPERED,
    }
}

pub(crate) fn resolve_personal_verifying_key(
    explicit_hex: Option<&str>,
    key_dir: Option<&Path>,
) -> Result<Option<String>, String> {
    if let Some(hex_str) = explicit_hex {
        return validate_and_normalize_hex_key(hex_str, "Khóa công khai Ed25519")
            .map(|v| Some((*v).clone()));
    }
    let dir = key_dir
        .map(PathBuf::from)
        .unwrap_or_else(default_personal_key_dir);
    let pub_path = dir.join("personal.pub");
    if pub_path.is_file() {
        return read_hex_key_file(&pub_path, "Khóa công khai cá nhân Ed25519")
            .map(|v| Some((*v).clone()));
    }
    Ok(None)
}

fn threat_severity_badge(sev: ThreatSeverity) -> &'static str {
    match sev {
        ThreatSeverity::Critical => "CRITICAL",
        ThreatSeverity::High => "HIGH",
        ThreatSeverity::Medium => "MEDIUM",
    }
}

fn threat_kind_label(kind: ThreatKind) -> &'static str {
    match kind {
        ThreatKind::ExecutableBinary => "Tệp thực thi (PE/ELF/Mach-O)",
        ThreatKind::MaliciousShortcutLnk => "Shortcut / liên kết độc hại (.lnk/.url/.scf)",
        ThreatKind::DangerousScript => "Kịch bản / container nguy hiểm",
        ThreatKind::BidiFilenameSpoof => "Giả mạo tên tệp Unicode BiDi (RLO)",
        ThreatKind::DoubleExtensionSpoof => "Giả mạo phần mở rộng kép",
        ThreatKind::OfficeMacroOrActive => "Office chứa Macro/VBA/OLE/External Link",
        ThreatKind::PdfActiveContent => "PDF chứa nội dung chủ động (/JS /Launch)",
        ThreatKind::ZipBombOrEncrypted => "Zip Bomb / Zip-Slip hoặc tệp nén đặt mật khẩu",
        ThreatKind::HiddenSuspiciousFile => "Tệp/thư mục bị ẩn đáng ngờ",
        ThreatKind::InjectedUnauthorizedFile => "Tệp lạ chèn ngoài hồ sơ niêm phong",
        ThreatKind::ModifiedOrRansomwareFile => "Tệp bị sửa đổi sai lệch SHA-256",
        ThreatKind::DeletedSealedFile => "Tệp đã niêm phong bị xóa mất",
        ThreatKind::TamperedVaultManifest => "Hồ sơ/chữ ký niêm phong bị giả mạo",
    }
}

pub(crate) fn scan_verdict_badge(verdict: ScanVerdict) -> &'static str {
    match verdict {
        ScanVerdict::Clean => "SẠCH (CLEAN)",
        ScanVerdict::Suspicious => "NGHI NGỜ (SUSPICIOUS)",
        ScanVerdict::Infected => "NHIỄM MÃ ĐỘC (INFECTED)",
        ScanVerdict::Tampered => "BỊ XÂM PHẠM / GIẢ MẠO (TAMPERED)",
    }
}

pub(crate) fn print_threat_findings(findings: &[ThreatFinding]) {
    if findings.is_empty() {
        return;
    }
    println!("  Danh sách phát hiện ({} mục):", findings.len());
    for (idx, f) in findings.iter().enumerate() {
        let magic = f
            .detected_magic
            .as_deref()
            .map(|m| format!(" [Magic: {m}]"))
            .unwrap_or_default();
        let flags = match (f.quarantine_recommended, f.disarmable_ooxml) {
            (true, true) => " [Cách ly / Tước Macro CDR]",
            (true, false) => " [Đề xuất cách ly]",
            (false, true) => " [Có thể tước Macro khi safe-copy]",
            (false, false) => "",
        };
        println!(
            "    {:>2}. [{}] {} — {}{}{}",
            idx + 1,
            threat_severity_badge(f.severity),
            threat_kind_label(f.kind),
            f.relative_path,
            magic,
            flags
        );
        println!("        Chi tiết: {}", f.detail_vi);
    }
}

fn run_list_usb(args: ListUsbArgs) -> u8 {
    let usbs = discover_mounted_usbs();
    if args.json {
        let out = ListUsbOutput {
            tool_version: TOOL_VERSION.to_string(),
            publisher: PUBLISHER.to_string(),
            count: usbs.len(),
            usbs,
        };
        println!(
            "{}",
            serde_json::to_string_pretty(&out).expect("serialize ListUsbOutput JSON")
        );
        return EXIT_OK;
    }

    println!("=== USB An Toàn v{TOOL_VERSION} — Danh sách USB rời tự động nhận diện (Zero-Admin) ===");
    if usbs.is_empty() {
        println!("  Không phát hiện ổ USB rời nào đang gắn trên hệ thống.");
        println!("  Gợi ý: Cắm USB vào máy hoặc truyền đường dẫn thủ công (ví dụ: usbat-cli scan <ĐƯỜNG_DẪN>).");
        return EXIT_OK;
    }

    println!("  Tổng số ổ USB phát hiện: {}", usbs.len());
    for (idx, usb) in usbs.iter().enumerate() {
        let cap = match (usb.free_bytes, usb.total_bytes) {
            (Some(free), Some(total)) => {
                format!("{} trống / {}", format_bytes_human(free), format_bytes_human(total))
            }
            (None, Some(total)) => format_bytes_human(total),
            _ => "N/A".to_string(),
        };
        println!(
            "  {:>2}. {} | Nhãn: '{}' | FS: {} | {} | Niêm phong: {} | HĐH: {}",
            idx + 1,
            usb.mount_path,
            usb.label,
            usb.filesystem,
            cap,
            if usb.sealed { "ĐÃ NIÊM PHONG" } else { "Chưa niêm phong" },
            usb.platform
        );
    }
    EXIT_OK
}

fn print_seal_human(report: &SealReport, newly_created: bool, pub_key_path: &Path) {
    println!("=== USB An Toàn v{TOOL_VERSION} — Niêm phong USB Cá nhân (Personal Seal) ===");
    if newly_created {
        println!(
            "  [MỚI] Đã tự động tạo khóa cá nhân Ed25519 (khóa công khai: {}).",
            pub_key_path.display()
        );
    }
    println!("  Đường dẫn USB  : {}", report.mount_path);
    println!(
        "  Kết quả        : {}",
        if report.sealed {
            "[ĐÃ NIÊM PHONG - SEALED]"
        } else {
            "[TỪ CHỐI NIÊM PHONG - PHÁT HIỆN MỐI ĐE DỌA]"
        }
    );
    println!("  Số tệp niêm phong: {}", report.files_sealed);
    println!("  Tổng dung lượng: {}", format_bytes_human(report.total_bytes));
    println!("  Verifying Key  : {}", report.verifying_key_hex);
    if !report.manifest_sha256.is_empty() {
        println!("  Manifest SHA256: {}", report.manifest_sha256);
    }
    print_threat_findings(&report.threats_found);
    println!("  Tóm tắt        : {}", report.summary_vi);
}

fn run_seal(args: SealArgs) -> u8 {
    let target_path = match resolve_target_usb_path(args.path) {
        Ok(p) => p,
        Err(err) => {
            emit_simple_error(args.json, &err);
            return EXIT_ERROR;
        }
    };

    let keypaths = match ensure_personal_keypair(args.key_dir.as_deref()) {
        Ok(k) => k,
        Err(err) => {
            emit_simple_error(
                args.json,
                &format!("Không thể tạo hoặc nạp khóa cá nhân Ed25519: {err}"),
            );
            return EXIT_ERROR;
        }
    };

    let report = match seal_usb(
        &target_path,
        &keypaths.signing_key_hex,
        &args.label,
        args.force,
    ) {
        Ok(r) => r,
        Err(err) => {
            emit_simple_error(args.json, &format!("Niêm phong USB thất bại: {err}"));
            return EXIT_ERROR;
        }
    };

    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).expect("serialize SealReport JSON")
        );
    } else {
        print_seal_human(&report, keypaths.newly_created, &keypaths.public_key_path);
    }

    if report.sealed {
        EXIT_OK
    } else {
        EXIT_VERIFY_FAIL
    }
}

fn print_scan_human(report: &ScanReport) {
    println!("=== USB An Toàn v{TOOL_VERSION} — Quét Mã độc & Kiểm tra Niêm phong (Personal Scan) ===");
    println!("  Kết luận       : [{}]", scan_verdict_badge(report.verdict));
    println!("  Đường dẫn USB  : {}", report.mount_path);
    println!("  Thời điểm UTC  : {} | Phiên bản: {}", report.scanned_at_utc, report.tool_version);
    println!("  Tổng tệp đã quét: {}", report.total_files_scanned);
    println!(
        "  Hồ sơ niêm phong: {} | Chữ ký Ed25519: {}",
        if report.manifest_present { "Có (usbat-vault.json)" } else { "Không có" },
        match report.manifest_signature_valid {
            Some(true) => "HỢP LỆ (Verified)",
            Some(false) => "KHÔNG HỢP LỆ / GIẢ MẠO",
            None => "Chưa đối chiếu khóa công khai",
        }
    );
    print_threat_findings(&report.findings);
    println!("  Tóm tắt        : {}", report.summary_vi);
}

fn run_scan(args: ScanArgs) -> u8 {
    let target_path = match resolve_target_usb_path(args.path) {
        Ok(p) => p,
        Err(err) => {
            emit_simple_error(args.json, &err);
            return EXIT_ERROR;
        }
    };

    let verifying_key = match resolve_personal_verifying_key(
        args.verifying_key_hex.as_deref(),
        args.key_dir.as_deref(),
    ) {
        Ok(k) => k,
        Err(err) => {
            emit_simple_error(args.json, &err);
            return EXIT_POLICY_OR_PREFLIGHT;
        }
    };

    let report = match scan_usb(&target_path, verifying_key.as_deref()) {
        Ok(r) => r,
        Err(err) => {
            emit_simple_error(args.json, &format!("Quét USB thất bại: {err}"));
            return EXIT_ERROR;
        }
    };

    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).expect("serialize ScanReport JSON")
        );
    } else {
        print_scan_human(&report);
    }

    exit_code_for_scan_verdict(report.verdict)
}

fn print_clean_human(report: &CleanReport) {
    println!("=== USB An Toàn v{TOOL_VERSION} — Cách ly Mã độc & Khôi phục Tệp bị ẩn (Clean) ===");
    println!("  Đường dẫn USB     : {}", report.mount_path);
    println!("  Đã cách ly mã độc : {} mục", report.quarantined_count);
    println!("  Đã khôi phục ẩn   : {} mục", report.unhidden_count);
    println!(
        "  Trạng thái sau dọn: [{}]",
        scan_verdict_badge(report.post_scan_verdict)
    );
    if !report.actions.is_empty() {
        println!("  Chi tiết hành động ({} mục):", report.actions.len());
        for (idx, act) in report.actions.iter().enumerate() {
            let dest = act
                .destination
                .as_deref()
                .map(|d| format!(" -> {d}"))
                .unwrap_or_default();
            println!(
                "    {:>2}. [{}] {}{}",
                idx + 1,
                act.action,
                act.original_path,
                dest
            );
            println!("        {}", act.detail_vi);
        }
    }
    println!("  Tóm tắt           : {}", report.summary_vi);
}

fn run_clean(args: CleanArgs) -> u8 {
    let target_path = match resolve_target_usb_path(args.path) {
        Ok(p) => p,
        Err(err) => {
            emit_simple_error(args.json, &err);
            return EXIT_ERROR;
        }
    };

    let verifying_key = match resolve_personal_verifying_key(
        args.verifying_key_hex.as_deref(),
        args.key_dir.as_deref(),
    ) {
        Ok(k) => k,
        Err(err) => {
            emit_simple_error(args.json, &err);
            return EXIT_POLICY_OR_PREFLIGHT;
        }
    };

    let report = match clean_usb(&target_path, verifying_key.as_deref()) {
        Ok(r) => r,
        Err(err) => {
            emit_simple_error(args.json, &format!("Cách ly mã độc thất bại: {err}"));
            return EXIT_ERROR;
        }
    };

    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).expect("serialize CleanReport JSON")
        );
    } else {
        print_clean_human(&report);
    }

    exit_code_for_scan_verdict(report.post_scan_verdict)
}

fn print_safe_copy_human(report: &SafeCopyReport) {
    println!("=== USB An Toàn v{TOOL_VERSION} — Chép An Toàn về máy (Safe-Copy CDR) ===");
    println!("  USB nguồn        : {}", report.source_mount);
    println!("  Thư mục đích sạch: {}", report.dest_dir);
    println!(
        "  Kết quả          : Chép sạch: {} | Tước mã độc Office/CDR: {} | Đã chặn: {}",
        report.copied_count, report.disarmed_count, report.blocked_count
    );
    if !report.items.is_empty() {
        println!("  Chi tiết tệp ({} mục):", report.items.len());
        for (idx, item) in report.items.iter().enumerate() {
            let dest = item
                .dest_rel
                .as_deref()
                .map(|d| format!(" -> {d}"))
                .unwrap_or_default();
            println!(
                "    {:>2}. [{}] {}{}",
                idx + 1,
                item.status,
                item.source_rel,
                dest
            );
            println!("        {}", item.detail_vi);
        }
    }
    println!("  Tóm tắt          : {}", report.summary_vi);
}

fn run_safe_copy(args: SafeCopyArgs) -> u8 {
    let verifying_key = match resolve_personal_verifying_key(None, args.key_dir.as_deref()) {
        Ok(k) => k,
        Err(err) => {
            emit_simple_error(args.json, &err);
            return EXIT_POLICY_OR_PREFLIGHT;
        }
    };

    let options = SafeCopyOptions {
        cdr_mode: args.cdr.into(),
        block_pdf_active: !args.allow_pdf_active,
        verifying_key_hex: verifying_key,
    };

    let report = match safe_copy_from_usb(&args.usb_path, &args.dest_dir, &options) {
        Ok(r) => r,
        Err(err) => {
            emit_simple_error(args.json, &format!("Chép an toàn từ USB thất bại: {err}"));
            return EXIT_ERROR;
        }
    };

    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).expect("serialize SafeCopyReport JSON")
        );
    } else {
        print_safe_copy_human(&report);
    }

    EXIT_OK
}

fn run_quarantine(args: QuarantineArgs) -> u8 {
    let target_path = match resolve_target_usb_path(args.path) {
        Ok(p) => p,
        Err(err) => {
            emit_simple_error(args.json, &err);
            return EXIT_ERROR;
        }
    };

    let items = match list_quarantine(&target_path) {
        Ok(list) => list,
        Err(err) => {
            emit_simple_error(args.json, &format!("Không thể liệt kê Kho Cách Ly: {err}"));
            return EXIT_ERROR;
        }
    };

    if args.json {
        let out = QuarantineListOutput {
            mount_path: target_path.to_string_lossy().into_owned(),
            count: items.len(),
            items,
        };
        println!(
            "{}",
            serde_json::to_string_pretty(&out).expect("serialize QuarantineListOutput JSON")
        );
    } else {
        println!(
            "=== USB An Toàn v{TOOL_VERSION} — Kho Cách Ly (.usbat_quarantine) ==="
        );
        println!("  Đường dẫn USB  : {}", target_path.display());
        println!("  Số tệp cách ly : {}", items.len());
        if items.is_empty() {
            println!("  Kho Cách Ly hiện đang trống.");
        } else {
            for (idx, item) in items.iter().enumerate() {
                println!(
                    "  {:>2}. {} ({})",
                    idx + 1,
                    item.quarantine_name,
                    format_bytes_human(item.size_bytes)
                );
                println!(
                    "      Tên khôi phục dự kiến: {} | Cập nhật: {}",
                    item.suggested_restore_name, item.modified_utc
                );
                println!("      SHA-256: {}", item.sha256);
            }
        }
    }

    EXIT_OK
}

fn print_restore_human(report: &RestoreReport) {
    println!("=== USB An Toàn v{TOOL_VERSION} — Khôi phục từ Kho Cách Ly (Restore) ===");
    println!("  Đường dẫn USB    : {}", report.mount_path);
    println!("  Tệp cách ly      : {}", report.quarantine_name);
    println!("  Đã khôi phục về  : {}", report.restored_to);
    println!("  Chi tiết         : {}", report.detail_vi);
}

fn run_restore(args: RestoreArgs) -> u8 {
    let target_path = match resolve_target_usb_path(args.path) {
        Ok(p) => p,
        Err(err) => {
            emit_simple_error(args.json, &err);
            return EXIT_ERROR;
        }
    };

    let report = match restore_from_quarantine(
        &target_path,
        &args.quarantine_name,
        args.dest.as_deref(),
    ) {
        Ok(r) => r,
        Err(err) => {
            emit_simple_error(
                args.json,
                &format!("Khôi phục từ Kho Cách Ly thất bại: {err}"),
            );
            return EXIT_ERROR;
        }
    };

    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).expect("serialize RestoreReport JSON")
        );
    } else {
        print_restore_human(&report);
    }

    EXIT_OK
}

fn print_selftest_ro_human(report: &HardwareRoTestReport) {
    println!("=== USB An Toàn v{TOOL_VERSION} — Kiểm thử Chống ghi Phần cứng/HĐH (Read-Only Self-Test) ===");
    println!("  Đường dẫn USB  : {}", report.mount_path);
    println!(
        "  Trạng thái RO  : {}",
        if report.is_hardware_readonly {
            "[BẢO VỆ READ-ONLY THỰC SỰ — KHÔNG THỂ GHI]"
        } else {
            "[CHO PHÉP GHI (WRITABLE) — KHÔNG CÓ KHÓA CỨNG READ-ONLY]"
        }
    );
    println!("  Chi tiết       : {}", report.detail_vi);
}

fn run_selftest_ro(args: SelftestRoArgs) -> u8 {
    let target_path = match resolve_target_usb_path(args.path) {
        Ok(p) => p,
        Err(err) => {
            emit_simple_error(args.json, &err);
            return EXIT_ERROR;
        }
    };

    if !target_path.exists() {
        emit_simple_error(
            args.json,
            &format!("Đường dẫn '{}' không tồn tại.", target_path.display()),
        );
        return EXIT_ERROR;
    }

    let report = selftest_hardware_ro(&target_path);

    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).expect("serialize HardwareRoTestReport JSON")
        );
    } else {
        print_selftest_ro_human(&report);
    }

    EXIT_OK
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;
    use usbat_core::audit::AuditLogger;

    #[test]
    fn parse_drive_letter_accepts_common_formats() {
        assert_eq!(parse_drive_letter("e").unwrap(), 'E');
        assert_eq!(parse_drive_letter("E:").unwrap(), 'E');
        assert_eq!(parse_drive_letter("E:\\").unwrap(), 'E');
        assert_eq!(parse_drive_letter(" g:/ ").unwrap(), 'G');
        assert!(parse_drive_letter("").is_err());
        assert!(parse_drive_letter("1:").is_err());
        assert!(parse_drive_letter("EF").is_err());
    }

    #[test]
    fn clap_zero_args_and_macos_psn_args_default_to_none_for_double_click_ui() {
        let cli = Cli::try_parse_from(["usbat-cli"]).expect("zero-arg double-click parse");
        assert!(cli.command.is_none());
        let psn_filtered = filter_launch_args([
            std::ffi::OsString::from("usbat-cli"),
            std::ffi::OsString::from("-psn_0_987654"),
        ]);
        let cli_psn = Cli::try_parse_from(psn_filtered).expect("LaunchServices -psn_* parse");
        assert!(cli_psn.command.is_none());

        let default_ui = webui::UiArgs::default();
        assert_eq!(default_ui.port, 0);
        assert!(!default_ui.no_open);
        assert!(!default_ui.no_idle_exit);
        assert!(!default_ui.smoke_test);
    }

    #[test]
    fn clap_parses_all_subcommands_cleanly() {
        let cli = Cli::try_parse_from(["usbat-cli", "inspect", "--json", "--allow-fixed-usb"])
            .expect("inspect parse");
        assert!(matches!(
            cli.command,
            Some(Commands::Inspect(InspectArgs {
                json: true,
                allow_fixed_usb: true
            }))
        ));

        let cli = Cli::try_parse_from([
            "usbat-cli",
            "provision",
            "--drive",
            "E:",
            "--confirm-drive",
            "e",
            "--label",
            "USB_AT_01",
            "--profile",
            "data-only-noexec",
            "--format",
            "zero-fill",
            "--bitlocker",
            "--recovery-key-path",
            "C:\\Recovery\\key.txt",
            "--confirm-recovery-last4",
            "9876",
            "--dry-run",
            "--json",
        ])
        .expect("provision parse");
        match cli.command {
            Some(Commands::Provision(p)) => {
                assert_eq!(p.drive, 'E');
                assert_eq!(p.confirm_drive, 'E');
                assert_eq!(p.label, "USB_AT_01");
                assert_eq!(p.profile, CliProfile::DataOnlyNoExec);
                assert_eq!(p.format, CliFormatMode::ZeroFill);
                assert!(p.bitlocker);
                assert_eq!(p.confirm_recovery_last4.as_deref(), Some("9876"));
                assert!(p.dry_run);
                assert!(p.json);
                assert!(!p.allow_lab_vhdx_bus);
            }
            _ => panic!("expected provision"),
        }

        let cli = Cli::try_parse_from([
            "usbat-cli",
            "verify",
            "--drive",
            "F",
            "--verifying-key-hex",
            &"aa".repeat(32),
            "--json",
        ])
        .expect("verify parse");
        assert!(matches!(
            cli.command,
            Some(Commands::Verify(VerifyArgs {
                drive: 'F',
                json: true,
                ..
            }))
        ));

        let cli = Cli::try_parse_from([
            "usbat-cli",
            "keygen",
            "--out-private",
            "unit.key",
            "--out-public",
            "unit.pub",
        ])
        .expect("keygen parse");
        assert!(matches!(cli.command, Some(Commands::Keygen(_))));

        let cli = Cli::try_parse_from([
            "usbat-cli",
            "audit-verify",
            "--log",
            "audit.jsonl",
            "--json",
        ])
        .expect("audit-verify parse");
        assert!(matches!(cli.command, Some(Commands::AuditVerify(_))));
    }

    #[test]
    fn clap_parses_all_personal_subcommands_cleanly() {
        // 1. seal (explicit path)
        let cli = Cli::try_parse_from([
            "usbat-cli",
            "seal",
            "/mnt/usb",
            "--label",
            "MY_USB",
            "--key-dir",
            "/tmp/keys",
            "--force",
            "--json",
        ])
        .expect("seal parse");
        match cli.command {
            Some(Commands::Seal(s)) => {
                assert_eq!(s.path, Some(PathBuf::from("/mnt/usb")));
                assert_eq!(s.label, "MY_USB");
                assert_eq!(s.key_dir, Some(PathBuf::from("/tmp/keys")));
                assert!(s.force);
                assert!(s.json);
            }
            _ => panic!("expected seal"),
        }

        // seal default label + omitted optional path
        let cli = Cli::try_parse_from(["usbat-cli", "seal"]).expect("seal omitted path");
        match cli.command {
            Some(Commands::Seal(s)) => {
                assert!(s.path.is_none());
                assert_eq!(s.label, "USB_ANTOAN");
                assert!(!s.force);
                assert!(!s.json);
                assert!(s.key_dir.is_none());
            }
            _ => panic!("expected seal"),
        }

        // 2. scan (explicit + omitted path)
        let pub_hex = "bb".repeat(32);
        let cli = Cli::try_parse_from([
            "usbat-cli",
            "scan",
            "/Volumes/USB",
            "--key-dir",
            "/tmp/k",
            "--verifying-key-hex",
            &pub_hex,
            "--json",
        ])
        .expect("scan parse");
        match cli.command {
            Some(Commands::Scan(s)) => {
                assert_eq!(s.path, Some(PathBuf::from("/Volumes/USB")));
                assert_eq!(s.key_dir, Some(PathBuf::from("/tmp/k")));
                assert_eq!(s.verifying_key_hex.as_deref(), Some(pub_hex.as_str()));
                assert!(s.json);
            }
            _ => panic!("expected scan"),
        }
        let cli = Cli::try_parse_from(["usbat-cli", "scan", "--json"]).expect("scan omitted path");
        match cli.command {
            Some(Commands::Scan(s)) => {
                assert!(s.path.is_none());
                assert!(s.json);
            }
            _ => panic!("expected scan"),
        }

        // 3. clean (explicit + omitted path)
        let cli = Cli::try_parse_from([
            "usbat-cli",
            "clean",
            "/media/user/USB",
            "--key-dir",
            "/tmp/k",
            "--verifying-key-hex",
            &pub_hex,
            "--json",
        ])
        .expect("clean parse");
        match cli.command {
            Some(Commands::Clean(c)) => {
                assert_eq!(c.path, Some(PathBuf::from("/media/user/USB")));
                assert_eq!(c.key_dir, Some(PathBuf::from("/tmp/k")));
                assert_eq!(c.verifying_key_hex.as_deref(), Some(pub_hex.as_str()));
                assert!(c.json);
            }
            _ => panic!("expected clean"),
        }
        let cli = Cli::try_parse_from(["usbat-cli", "clean"]).expect("clean omitted path");
        assert!(matches!(
            cli.command,
            Some(Commands::Clean(CleanArgs { path: None, .. }))
        ));

        // 4. safe-copy (defaults + explicit options)
        let cli = Cli::try_parse_from(["usbat-cli", "safe-copy", "/mnt/usb", "/tmp/clean_out"])
            .expect("safe-copy defaults");
        match cli.command {
            Some(Commands::SafeCopy(sc)) => {
                assert_eq!(sc.usb_path, PathBuf::from("/mnt/usb"));
                assert_eq!(sc.dest_dir, PathBuf::from("/tmp/clean_out"));
                assert_eq!(sc.cdr, CliCdrMode::Office);
                assert_eq!(CdrMode::from(sc.cdr), CdrMode::OfficeStructuralDisarm);
                assert!(!sc.allow_pdf_active);
                assert!(sc.key_dir.is_none());
                assert!(!sc.json);
            }
            _ => panic!("expected safe-copy"),
        }

        let cli = Cli::try_parse_from([
            "usbat-cli",
            "safe-copy",
            "E:\\",
            "C:\\Clean",
            "--cdr",
            "dangerzone",
            "--allow-pdf-active",
            "--key-dir",
            "C:\\keys",
            "--json",
        ])
        .expect("safe-copy custom");
        match cli.command {
            Some(Commands::SafeCopy(sc)) => {
                assert_eq!(sc.cdr, CliCdrMode::Dangerzone);
                assert_eq!(CdrMode::from(sc.cdr), CdrMode::DangerzoneSubprocess);
                assert!(sc.allow_pdf_active);
                assert_eq!(sc.key_dir, Some(PathBuf::from("C:\\keys")));
                assert!(sc.json);
            }
            _ => panic!("expected safe-copy"),
        }

        let cli = Cli::try_parse_from([
            "usbat-cli",
            "safe-copy",
            "/mnt/usb",
            "/tmp/out",
            "--cdr",
            "none",
        ])
        .expect("safe-copy none");
        match cli.command {
            Some(Commands::SafeCopy(sc)) => {
                assert_eq!(CdrMode::from(sc.cdr), CdrMode::None);
            }
            _ => panic!("expected safe-copy"),
        }

        // 5. selftest-ro (explicit + omitted path)
        let cli = Cli::try_parse_from(["usbat-cli", "selftest-ro", "/mnt/usb", "--json"])
            .expect("selftest-ro parse");
        match cli.command {
            Some(Commands::SelftestRo(ro)) => {
                assert_eq!(ro.path, Some(PathBuf::from("/mnt/usb")));
                assert!(ro.json);
            }
            _ => panic!("expected selftest-ro"),
        }
        let cli = Cli::try_parse_from(["usbat-cli", "selftest-ro"]).expect("selftest-ro omitted");
        assert!(matches!(
            cli.command,
            Some(Commands::SelftestRo(SelftestRoArgs { path: None, .. }))
        ));

        // 6. list-usb
        let cli = Cli::try_parse_from(["usbat-cli", "list-usb", "--json"]).expect("list-usb parse");
        assert!(matches!(
            cli.command,
            Some(Commands::ListUsb(ListUsbArgs { json: true }))
        ));

        // 7. watch
        let cli = Cli::try_parse_from([
            "usbat-cli",
            "watch",
            "--interval-ms",
            "2000",
            "--once",
            "--auto-clean",
            "--json",
        ])
        .expect("watch parse");
        match cli.command {
            Some(Commands::Watch(w)) => {
                assert_eq!(w.interval_ms, 2000);
                assert!(w.once);
                assert!(w.auto_clean);
                assert!(w.json);
            }
            _ => panic!("expected watch"),
        }

        // 8. quarantine
        let cli = Cli::try_parse_from(["usbat-cli", "quarantine", "/mnt/usb", "--json"])
            .expect("quarantine parse");
        match cli.command {
            Some(Commands::Quarantine(q)) => {
                assert_eq!(q.path, Some(PathBuf::from("/mnt/usb")));
                assert!(q.json);
            }
            _ => panic!("expected quarantine"),
        }
        let cli = Cli::try_parse_from(["usbat-cli", "quarantine"]).expect("quarantine omitted");
        assert!(matches!(
            cli.command,
            Some(Commands::Quarantine(QuarantineArgs {
                path: None,
                json: false
            }))
        ));

        // 9. restore
        let cli = Cli::try_parse_from([
            "usbat-cli",
            "restore",
            "Doc.pdf.quarantined",
            "/mnt/usb",
            "--dest",
            "Recovered/Doc.pdf",
            "--json",
        ])
        .expect("restore parse");
        match cli.command {
            Some(Commands::Restore(r)) => {
                assert_eq!(r.quarantine_name, "Doc.pdf.quarantined");
                assert_eq!(r.path, Some(PathBuf::from("/mnt/usb")));
                assert_eq!(r.dest.as_deref(), Some("Recovered/Doc.pdf"));
                assert!(r.json);
            }
            _ => panic!("expected restore"),
        }

        // 10. ui
        let cli = Cli::try_parse_from([
            "usbat-cli",
            "ui",
            "--port",
            "8765",
            "--no-open",
            "--smoke-test",
        ])
        .expect("ui parse");
        match cli.command {
            Some(Commands::Ui(u)) => {
                assert_eq!(u.port, 8765);
                assert!(u.no_open);
                assert!(u.smoke_test);
            }
            _ => panic!("expected ui"),
        }

        // 11. autostart (status | enable | disable)
        let cli = Cli::try_parse_from(["usbat-cli", "autostart", "status", "--json"])
            .expect("autostart status parse");
        assert!(matches!(
            cli.command,
            Some(Commands::Autostart(AutostartArgs {
                action: AutostartAction::Status,
                json: true
            }))
        ));
        let cli = Cli::try_parse_from(["usbat-cli", "autostart", "enable"])
            .expect("autostart enable parse");
        assert!(matches!(
            cli.command,
            Some(Commands::Autostart(AutostartArgs {
                action: AutostartAction::Enable,
                json: false
            }))
        ));
        let cli = Cli::try_parse_from(["usbat-cli", "autostart", "disable", "--json"])
            .expect("autostart disable parse");
        assert!(matches!(
            cli.command,
            Some(Commands::Autostart(AutostartArgs {
                action: AutostartAction::Disable,
                json: true
            }))
        ));
        assert_eq!(
            run_autostart(AutostartArgs {
                action: AutostartAction::Status,
                json: true
            }),
            EXIT_OK
        );
    }

    #[test]
    fn keygen_writes_valid_ed25519_files_and_protects_overwrite() {
        let dir = tempdir().expect("tempdir");
        let priv_path = dir.path().join("keys/unit_ed25519.key");
        let pub_path = dir.path().join("keys/unit_ed25519.pub");

        let code = run_keygen(KeygenArgs {
            out_private: priv_path.clone(),
            out_public: pub_path.clone(),
            force: false,
            json: true,
        });
        assert_eq!(code, EXIT_OK);

        let priv_hex = read_hex_key_file(&priv_path, "private").expect("valid private hex");
        let pub_hex = read_hex_key_file(&pub_path, "public").expect("valid public hex");
        assert_eq!(priv_hex.len(), 64);
        assert_eq!(pub_hex.len(), 64);
        assert_ne!(priv_hex, pub_hex);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&priv_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Refuses overwrite without --force
        let second = run_keygen(KeygenArgs {
            out_private: priv_path,
            out_public: pub_path,
            force: false,
            json: true,
        });
        assert_eq!(second, EXIT_POLICY_OR_PREFLIGHT);
    }

    #[cfg(unix)]
    #[test]
    fn keygen_refuses_symlink_target_even_with_force() {
        use std::os::unix::fs::symlink;

        let dir = tempdir().expect("tempdir");

        // 1. Symlink destination for out_private pointing to an existing sentinel file
        let victim_priv = dir.path().join("victim_priv.txt");
        fs::write(&victim_priv, b"SENTINEL_PRIVATE_UNTOUCHED").expect("write victim_priv");
        let sym_priv = dir.path().join("sym_priv.key");
        symlink(&victim_priv, &sym_priv).expect("create symlink out_private");
        let normal_pub = dir.path().join("normal.pub");

        let rc_priv = run_keygen(KeygenArgs {
            out_private: sym_priv,
            out_public: normal_pub.clone(),
            force: true,
            json: true,
        });
        assert_ne!(rc_priv, EXIT_OK);
        assert_eq!(
            fs::read(&victim_priv).expect("read victim_priv"),
            b"SENTINEL_PRIVATE_UNTOUCHED"
        );
        assert!(!normal_pub.exists());

        // 2. Symlink destination for out_public pointing to an existing sentinel file
        let victim_pub = dir.path().join("victim_pub.txt");
        fs::write(&victim_pub, b"SENTINEL_PUBLIC_UNTOUCHED").expect("write victim_pub");
        let sym_pub = dir.path().join("sym_pub.pub");
        symlink(&victim_pub, &sym_pub).expect("create symlink out_public");
        let normal_priv = dir.path().join("normal.key");

        let rc_pub = run_keygen(KeygenArgs {
            out_private: normal_priv.clone(),
            out_public: sym_pub,
            force: true,
            json: true,
        });
        assert_ne!(rc_pub, EXIT_OK);
        assert_eq!(
            fs::read(&victim_pub).expect("read victim_pub"),
            b"SENTINEL_PUBLIC_UNTOUCHED"
        );
        assert!(!normal_priv.exists());

        // 3. Symlink parent/ancestor directory (even with non-existent child subdir)
        let real_dir = dir.path().join("real_target_dir");
        fs::create_dir(&real_dir).expect("create real_dir");
        let sym_dir = dir.path().join("sym_dir");
        symlink(&real_dir, &sym_dir).expect("create symlink dir");
        let rc_parent = run_keygen(KeygenArgs {
            out_private: sym_dir.join("nested/force.key"),
            out_public: sym_dir.join("nested/force.pub"),
            force: true,
            json: true,
        });
        assert_ne!(rc_parent, EXIT_OK);
        assert!(!real_dir.join("nested").exists());

        // 4. Dangling symlink destination
        let dangling_target = dir.path().join("dangling_victim.txt");
        let dangling_sym = dir.path().join("dangling.key");
        symlink(&dangling_target, &dangling_sym).expect("create dangling symlink");
        let rc_dangling = run_keygen(KeygenArgs {
            out_private: dangling_sym,
            out_public: dir.path().join("after_dangling.pub"),
            force: true,
            json: true,
        });
        assert_ne!(rc_dangling, EXIT_OK);
        assert!(!dangling_target.exists());
    }

    #[test]
    fn keygen_rejects_identical_private_and_public_paths() {
        let dir = tempdir().expect("tempdir");

        // 1. Exact identical paths (fresh directory, force=false)
        let same_path = dir.path().join("org.key");
        let rc_exact = run_keygen(KeygenArgs {
            out_private: same_path.clone(),
            out_public: same_path.clone(),
            force: false,
            json: true,
        });
        assert_ne!(rc_exact, EXIT_OK);
        assert!(!same_path.exists());

        // 2. Relative/normalized equivalent paths (with non-existent subdir traversal + '.')
        let nested_a = dir.path().join("sub_a/nested/../org2.key");
        let nested_b = dir.path().join("./sub_a/./org2.key");
        let rc_norm = run_keygen(KeygenArgs {
            out_private: nested_a,
            out_public: nested_b,
            force: true,
            json: true,
        });
        assert_ne!(rc_norm, EXIT_OK);
        assert!(!dir.path().join("sub_a").exists());

        // 3. Bare relative vs ./ equivalence
        assert!(
            key_paths_refer_to_same_file(Path::new("unit_same.key"), Path::new("./unit_same.key"))
                .expect("bare relative equivalence")
        );

        // 4. Existing sentinel file is untouched even when --force is passed
        let sentinel = dir.path().join("existing.key");
        fs::write(&sentinel, b"EXISTING_PRIVATE_SENTINEL").expect("write sentinel");
        let rc_force = run_keygen(KeygenArgs {
            out_private: sentinel.clone(),
            out_public: dir.path().join("./existing.key"),
            force: true,
            json: true,
        });
        assert_ne!(rc_force, EXIT_OK);
        assert_eq!(
            fs::read(&sentinel).expect("read sentinel"),
            b"EXISTING_PRIVATE_SENTINEL"
        );

        // 5. Hardlink sharing the same inode on Unix must also be rejected
        #[cfg(unix)]
        {
            let link_a = dir.path().join("hl_a.key");
            let link_b = dir.path().join("hl_b.pub");
            fs::write(&link_a, b"HARDLINK_SENTINEL").expect("write hl_a");
            fs::hard_link(&link_a, &link_b).expect("create hard_link");
            let rc_hl = run_keygen(KeygenArgs {
                out_private: link_a.clone(),
                out_public: link_b,
                force: true,
                json: true,
            });
            assert_ne!(rc_hl, EXIT_OK);
            assert_eq!(
                fs::read(&link_a).expect("read hl_a"),
                b"HARDLINK_SENTINEL"
            );
        }
    }

    #[test]
    fn read_hex_key_file_rejects_symlinks_and_oversized_files() {
        let dir = tempdir().expect("tempdir");

        let valid_key = dir.path().join("valid.key");
        let valid_hex = "ab".repeat(32);
        fs::write(&valid_key, format!("{}\n", valid_hex.to_ascii_uppercase())).expect("write valid");
        let parsed = read_hex_key_file(&valid_key, "test key").expect("valid key succeeds");
        assert_eq!(parsed.as_str(), valid_hex);

        let oversized = dir.path().join("oversized.key");
        fs::write(&oversized, "a".repeat(8192)).expect("write oversized");
        assert!(read_hex_key_file(&oversized, "oversized key").is_err());

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let sym_key = dir.path().join("sym.key");
            symlink(&valid_key, &sym_key).expect("symlink key");
            let err = read_hex_key_file(&sym_key, "symlink key")
                .expect_err("must reject symlink key file");
            assert!(err.contains("symlink"));
        }
    }

    #[test]
    fn audit_verify_detects_valid_and_tampered_chains() {
        let dir = tempdir().expect("tempdir");
        let log_path = dir.path().join("usbat_audit.jsonl");

        let mut logger = AuditLogger::open(&log_path).expect("open audit logger");
        logger
            .append(
                "PROVISION_OK",
                "op01",
                "WS-ORG-01",
                'E',
                &"11".repeat(32),
                "PASS",
                None,
                "Provisioned USB_AT_01",
            )
            .expect("append entry 1");
        logger
            .append(
                "VERIFY_OK",
                "op01",
                "WS-ORG-01",
                'E',
                &"11".repeat(32),
                "PASS",
                None,
                "Verified manifest",
            )
            .expect("append entry 2");
        drop(logger);

        let valid_code = run_audit_verify(AuditVerifyArgs {
            log: log_path.clone(),
            json: true,
        });
        assert_eq!(valid_code, EXIT_OK);

        // Tamper one character in log
        let original = fs::read_to_string(&log_path).expect("read log");
        let tampered = original.replacen("USB_AT_01", "USB_AT_99", 1);
        fs::write(&log_path, tampered).expect("write tampered log");

        let tampered_code = run_audit_verify(AuditVerifyArgs {
            log: log_path,
            json: true,
        });
        assert_eq!(tampered_code, EXIT_TAMPERED);
    }

    #[test]
    fn provision_defaults_use_neutral_branding() {
        let cli = Cli::try_parse_from([
            "usbat-cli",
            "provision",
            "--drive",
            "E",
            "--confirm-drive",
            "E",
        ])
        .expect("provision default parse");
        match cli.command {
            Some(Commands::Provision(p)) => {
                assert_eq!(p.label, "USB_ANTOAN");
                assert_eq!(p.unit_id, "ORG-DEFAULT");
                assert!(!p.allow_lab_vhdx_bus);
            }
            _ => panic!("expected provision"),
        }
    }

    #[test]
    fn verify_and_scan_exit_codes_match_contract() {
        assert_eq!(TOOL_VERSION, "3.3.5");
        assert_eq!(exit_code_for_verify_status(&VerifyStatus::Pass), 0);
        assert_eq!(exit_code_for_verify_status(&VerifyStatus::Fail), 2);
        assert_eq!(exit_code_for_verify_status(&VerifyStatus::Tampered), 3);
        assert_eq!(exit_code_for_scan_verdict(ScanVerdict::Clean), 0);
        assert_eq!(exit_code_for_scan_verdict(ScanVerdict::Suspicious), 2);
        assert_eq!(exit_code_for_scan_verdict(ScanVerdict::Infected), 2);
        assert_eq!(exit_code_for_scan_verdict(ScanVerdict::Tampered), 3);
        assert_eq!(exit_code_for_core_error(ErrorCode::Err07VolumeLockedByProcess), 5);
        assert_eq!(exit_code_for_core_error(ErrorCode::Err03UnsafeDriveBlocked), 4);
    }

    #[test]
    fn provision_help_hides_bitlocker_passphrase_while_preserving_err13_parsing() {
        use clap::CommandFactory;

        let mut cmd = Cli::command();
        let provision = cmd
            .find_subcommand_mut("provision")
            .expect("provision subcommand");
        let short_help = provision.render_help().to_string();
        let long_help = provision.render_long_help().to_string();
        assert!(!short_help.contains("bitlocker-passphrase"));
        assert!(!long_help.contains("bitlocker-passphrase"));
        assert!(!short_help.contains("allow-lab-vhdx-bus"));
        assert!(!long_help.contains("allow-lab-vhdx-bus"));

        let parsed = Cli::try_parse_from([
            "usbat-cli",
            "provision",
            "--drive",
            "E",
            "--confirm-drive",
            "E",
            "--bitlocker",
            "--bitlocker-passphrase",
            "secret",
            "--recovery-key-path",
            "C:\\Recovery\\key.txt",
            "--confirm-recovery-last4",
            "1234",
        ])
        .expect("hidden --bitlocker-passphrase still parses for ERR-13");
        match parsed.command {
            Some(Commands::Provision(p)) => {
                assert!(p.bitlocker);
                assert_eq!(p.bitlocker_passphrase.as_deref(), Some("secret"));
                assert!(!p.allow_lab_vhdx_bus);
            }
            _ => panic!("expected provision"),
        }

        let parsed_lab = Cli::try_parse_from([
            "usbat-cli",
            "provision",
            "--drive",
            "E",
            "--confirm-drive",
            "E",
            "--allow-lab-vhdx-bus",
        ])
        .expect("hidden --allow-lab-vhdx-bus still parses explicitly");
        match parsed_lab.command {
            Some(Commands::Provision(p)) => {
                assert!(p.allow_lab_vhdx_bus);
            }
            _ => panic!("expected provision"),
        }
    }

    #[test]
    fn clean_returns_nonzero_when_threats_remain_after_clean() {
        let dir = tempdir().expect("clean fail tempdir");
        // PDF with active JS is Suspicious (quarantine_recommended == false), so clean leaves it
        // intact and post_scan_verdict remains Suspicious -> exit code 2 (EXIT_VERIFY_FAIL).
        fs::write(
            dir.path().join("Active.pdf"),
            b"%PDF-1.7\n1 0 obj << /OpenAction << /JavaScript (app.alert(1)) >> >>\n%%EOF",
        )
        .expect("write active pdf");

        let code = run_clean(CleanArgs {
            path: Some(dir.path().to_path_buf()),
            key_dir: None,
            verifying_key_hex: None,
            json: true,
        });
        assert_eq!(code, EXIT_VERIFY_FAIL);
    }

    #[test]
    fn personal_cli_lifecycle_seal_scan_clean_quarantine_restore_safecopy_selftest() {
        let usb_dir = tempdir().expect("usb tempdir");
        let key_dir = tempdir().expect("key tempdir");
        let dest_dir = tempdir().expect("dest tempdir");

        fs::write(usb_dir.path().join("BaoCao.txt"), b"Noi dung tai lieu sach")
            .expect("write clean file");

        // 0. list-usb runs cleanly zero-admin
        assert_eq!(run_list_usb(ListUsbArgs { json: true }), EXIT_OK);

        // 1. Seal clean USB
        let seal_code = run_seal(SealArgs {
            path: Some(usb_dir.path().to_path_buf()),
            label: "USB_PERSONAL".to_string(),
            key_dir: Some(key_dir.path().to_path_buf()),
            force: false,
            json: true,
        });
        assert_eq!(seal_code, EXIT_OK);

        // 2. Scan clean sealed USB -> 0
        let scan_clean = run_scan(ScanArgs {
            path: Some(usb_dir.path().to_path_buf()),
            key_dir: Some(key_dir.path().to_path_buf()),
            verifying_key_hex: None,
            json: true,
        });
        assert_eq!(scan_clean, EXIT_OK);

        // 3. Drop malicious shortcut + fake executable disguised as PDF
        let mut fake_lnk = vec![
            0x4C, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
        ];
        fake_lnk.extend_from_slice(b"cmd.exe /c powershell -enc AAAA");
        fs::write(usb_dir.path().join("Documents.lnk"), &fake_lnk).expect("write lnk");
        fs::write(usb_dir.path().join("FakeDoc.pdf"), b"\x7fELFmalicious")
            .expect("write fake elf");

        // 4. Scan detects infection/tampering (exit 2 or 3)
        let scan_bad = run_scan(ScanArgs {
            path: Some(usb_dir.path().to_path_buf()),
            key_dir: Some(key_dir.path().to_path_buf()),
            verifying_key_hex: None,
            json: true,
        });
        assert!(scan_bad == EXIT_VERIFY_FAIL || scan_bad == EXIT_TAMPERED);

        // 5. Safe-copy blocks malware and copies only clean file
        let copy_code = run_safe_copy(SafeCopyArgs {
            usb_path: usb_dir.path().to_path_buf(),
            dest_dir: dest_dir.path().to_path_buf(),
            cdr: CliCdrMode::Office,
            allow_pdf_active: false,
            key_dir: Some(key_dir.path().to_path_buf()),
            json: true,
        });
        assert_eq!(copy_code, EXIT_OK);
        assert!(dest_dir.path().join("BaoCao.txt").is_file());
        assert!(!dest_dir.path().join("Documents.lnk").exists());
        assert!(!dest_dir.path().join("FakeDoc.pdf").exists());

        // 6. Clean quarantines threats
        let clean_code = run_clean(CleanArgs {
            path: Some(usb_dir.path().to_path_buf()),
            key_dir: Some(key_dir.path().to_path_buf()),
            verifying_key_hex: None,
            json: true,
        });
        assert_eq!(clean_code, EXIT_OK);
        assert!(!usb_dir.path().join("Documents.lnk").exists());
        assert!(!usb_dir.path().join("FakeDoc.pdf").exists());
        assert!(usb_dir.path().join("BaoCao.txt").is_file());

        // 7. Quarantine list & restore round-trip
        let q_code = run_quarantine(QuarantineArgs {
            path: Some(usb_dir.path().to_path_buf()),
            json: true,
        });
        assert_eq!(q_code, EXIT_OK);
        let q_items = list_quarantine(usb_dir.path()).expect("list_quarantine");
        assert!(q_items.len() >= 2);

        let restore_code = run_restore(RestoreArgs {
            quarantine_name: q_items[0].quarantine_name.clone(),
            path: Some(usb_dir.path().to_path_buf()),
            dest: Some("Restored/item.bin".to_string()),
            json: true,
        });
        assert_eq!(restore_code, EXIT_OK);
        assert!(usb_dir.path().join("Restored/item.bin").is_file());

        // 8. Selftest-RO runs cleanly on writable dir
        let ro_code = run_selftest_ro(SelftestRoArgs {
            path: Some(usb_dir.path().to_path_buf()),
            json: true,
        });
        assert_eq!(ro_code, EXIT_OK);
    }
}


