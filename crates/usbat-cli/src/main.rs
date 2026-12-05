use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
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
use usbat_core::pipeline::{ProvisionPipeline, VerifyEngine};
use usbat_core::safety::{filter_safe_drives, DriveSafetyVerdict, SafetyPolicy};
use usbat_core::validation::generate_data_dir_name;
use usbat_core::{PUBLISHER, TOOL_VERSION};

// Standardized process exit codes for automation & SIEM/PowerShell scripts.
const EXIT_OK: u8 = 0;
const EXIT_ERROR: u8 = 1;
const EXIT_VERIFY_FAIL: u8 = 2;
const EXIT_TAMPERED: u8 = 3;
const EXIT_POLICY_OR_PREFLIGHT: u8 = 4;
const EXIT_VOLUME_LOCKED: u8 = 5;

#[derive(Parser, Debug)]
#[command(
    name = "usbat-cli",
    version = TOOL_VERSION,
    author = "USBAnToan Project",
    about = "USB An Toàn v3.0 — Công cụ dòng lệnh cấp phát, cứng hóa NTFS ACL và giám định toàn vẹn USB",
    after_help = "MÃ THOÁT CHUẨN (EXIT CODES):\n  0  Thành công / Đạt kiểm định (PASS)\n  1  Lỗi hệ thống / tham số / IO\n  2  Giám định KHÔNG ĐẠT (FAIL / ERR-14)\n  3  Phát hiện giả mạo / xâm phạm toàn vẹn (TAMPERED)\n  4  Bị chặn bởi Safety Guard / thiếu quyền / sai xác nhận (ERR-01..06, ERR-13)\n  5  Ổ đĩa đang bị tiến trình khác khóa (ERR-07)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Liệt kê các thiết bị lưu trữ và đánh giá Pre-Flight Drive Safety Guard
    Inspect(InspectArgs),
    /// Cấp phát và cứng hóa USB An Toàn theo quy trình 9 giai đoạn fail-closed
    Provision(ProvisionArgs),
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
    #[arg(long)]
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

fn main() -> ExitCode {
    let cli = Cli::parse();
    let code = match cli.command {
        Commands::Inspect(args) => run_inspect(args),
        Commands::Provision(args) => run_provision(args),
        Commands::Verify(args) => run_verify(args),
        Commands::Keygen(args) => run_keygen(args),
        Commands::AuditVerify(args) => run_audit_verify(args),
    };
    ExitCode::from(code)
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

fn validate_and_normalize_hex_key(raw: &str, label: &str) -> Result<String, String> {
    let cleaned: String = raw.trim().to_ascii_lowercase();
    let decoded = hex::decode(&cleaned)
        .map_err(|e| format!("{label} không phải chuỗi hex hợp lệ: {e}"))?;
    if decoded.len() != 32 {
        return Err(format!(
            "{label} phải có đúng 32 byte (64 ký tự hex), nhận được {} byte.",
            decoded.len()
        ));
    }
    Ok(cleaned)
}

fn read_hex_key_file(path: &Path, label: &str) -> Result<String, String> {
    let content = fs::read_to_string(path)
        .map_err(|e| format!("Không thể đọc tệp {label} '{}': {e}", path.display()))?;
    validate_and_normalize_hex_key(&content, label)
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

fn emit_simple_error(json: bool, message: &str) {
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

    let mut policy = SafetyPolicy::default();
    policy.allow_fixed_usb_override = args.allow_fixed_usb;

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
            Ok(hex_key) => Some(hex_key),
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
            Ok(v) => Some(v),
            Err(err) => {
                emit_simple_error(args.json, &err);
                return EXIT_POLICY_OR_PREFLIGHT;
            }
        }
    } else if let Some(path) = &args.verifying_key_file {
        match read_hex_key_file(path, "Khóa công khai Ed25519") {
            Ok(v) => Some(v),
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

fn run_keygen(args: KeygenArgs) -> u8 {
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

    if let Err(err) = write_restricted_key_file(&args.out_private, &keypair.signing_key_hex) {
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
    ensure_parent_dir(path)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| format!("Mở tệp '{}' thất bại: {e}", path.display()))?;
        file.write_all(format!("{key_hex}\n").as_bytes())
            .map_err(|e| format!("Ghi tệp '{}' thất bại: {e}", path.display()))?;
        file.sync_all()
            .map_err(|e| format!("Đồng bộ tệp '{}' thất bại: {e}", path.display()))?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("Thiết lập quyền 0600 cho '{}' thất bại: {e}", path.display()))?;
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

fn write_public_key_file(path: &Path, key_hex: &str) -> Result<(), String> {
    ensure_parent_dir(path)?;
    fs::write(path, format!("{key_hex}\n"))
        .map_err(|e| format!("Ghi tệp '{}' thất bại: {e}", path.display()))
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
    fn clap_parses_all_subcommands_cleanly() {
        let cli = Cli::try_parse_from(["usbat-cli", "inspect", "--json", "--allow-fixed-usb"])
            .expect("inspect parse");
        assert!(matches!(
            cli.command,
            Commands::Inspect(InspectArgs {
                json: true,
                allow_fixed_usb: true
            })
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
            Commands::Provision(p) => {
                assert_eq!(p.drive, 'E');
                assert_eq!(p.confirm_drive, 'E');
                assert_eq!(p.label, "USB_AT_01");
                assert_eq!(p.profile, CliProfile::DataOnlyNoExec);
                assert_eq!(p.format, CliFormatMode::ZeroFill);
                assert!(p.bitlocker);
                assert_eq!(p.confirm_recovery_last4.as_deref(), Some("9876"));
                assert!(p.dry_run);
                assert!(p.json);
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
        assert!(matches!(cli.command, Commands::Verify(VerifyArgs { drive: 'F', json: true, .. })));

        let cli = Cli::try_parse_from([
            "usbat-cli",
            "keygen",
            "--out-private",
            "unit.key",
            "--out-public",
            "unit.pub",
        ])
        .expect("keygen parse");
        assert!(matches!(cli.command, Commands::Keygen(_)));

        let cli = Cli::try_parse_from([
            "usbat-cli",
            "audit-verify",
            "--log",
            "audit.jsonl",
            "--json",
        ])
        .expect("audit-verify parse");
        assert!(matches!(cli.command, Commands::AuditVerify(_)));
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
            Commands::Provision(p) => {
                assert_eq!(p.label, "USB_ANTOAN");
                assert_eq!(p.unit_id, "ORG-DEFAULT");
            }
            _ => panic!("expected provision"),
        }
    }

    #[test]
    fn verify_status_exit_codes_match_contract() {
        assert_eq!(exit_code_for_verify_status(&VerifyStatus::Pass), 0);
        assert_eq!(exit_code_for_verify_status(&VerifyStatus::Fail), 2);
        assert_eq!(exit_code_for_verify_status(&VerifyStatus::Tampered), 3);
        assert_eq!(exit_code_for_core_error(ErrorCode::Err07VolumeLockedByProcess), 5);
        assert_eq!(exit_code_for_core_error(ErrorCode::Err03UnsafeDriveBlocked), 4);
    }
}
