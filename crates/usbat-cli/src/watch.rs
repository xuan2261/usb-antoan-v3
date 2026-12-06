//! Cross-OS Real-Time USB Auto-Guard (`usbat-cli watch`) for **USB An Toàn v3.3**.
//!
//! Polls `usbat_core::mount::discover_mounted_usbs()` and diffs mounts keyed on
//! `(mount_path, label, total_bytes)`, automatically scans newly attached removable USBs
//! read-only by default (optional `--auto-clean`), enforces a per-user single-instance
//! lockfile in continuous mode, and dispatches best-effort non-blocking native desktop
//! notifications on Windows (`Shell_NotifyIconW`), macOS (`osascript`), and Linux (`notify-send`).

use std::collections::HashSet;
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
#[cfg(unix)]
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;
#[cfg(windows)]
use std::time::Instant;

use chrono::{SecondsFormat, Utc};
use clap::Args;
use serde::Serialize;

use usbat_core::mount::{discover_mounted_usbs, MountedUsbInfo};
use usbat_core::shield::{ThreatFinding, ThreatKind};
use usbat_core::vault::{clean_usb_filtered, scan_usb, CleanReport, ScanReport, ScanVerdict};
use usbat_core::TOOL_VERSION;

use crate::{
    emit_simple_error, exit_code_for_scan_verdict, print_threat_findings,
    resolve_personal_verifying_key, scan_verdict_badge, EXIT_ERROR, EXIT_OK,
    EXIT_POLICY_OR_PREFLIGHT, EXIT_TAMPERED, EXIT_VERIFY_FAIL,
};

const MIN_POLL_INTERVAL_MS: u64 = 250;

#[derive(Args, Debug, Clone)]
pub struct WatchArgs {
    /// Chu kỳ kiểm tra USB mới cắm (mili-giây, tối thiểu 250ms)
    #[arg(long, default_value_t = 1500)]
    pub interval_ms: u64,

    /// Chỉ quét một lượt các ổ USB đang cắm hiện tại rồi thoát
    #[arg(long)]
    pub once: bool,

    /// Tự động cách ly mã độc rõ ràng & mở ẩn khi phát hiện mối đe dọa (mặc định tắt: chỉ quét chỉ đọc)
    #[arg(long)]
    pub auto_clean: bool,

    /// Cũng tự động cách ly tệp thực thi/trình cài đặt trên USB chưa niêm phong khi bật --auto-clean
    #[arg(long)]
    pub auto_clean_all: bool,

    /// Thư mục chứa khóa cá nhân Ed25519 (mặc định tự nạp personal.pub nếu có)
    #[arg(long)]
    pub key_dir: Option<PathBuf>,

    /// Khóa công khai Ed25519 dạng hex (64 ký tự) để kiểm chứng chữ ký usbat-vault.sig
    #[arg(long)]
    pub verifying_key_hex: Option<String>,

    /// Xuất sự kiện dạng JSON (JSON tổng hợp khi dùng --once, hoặc NDJSON theo dòng khi chạy liên tục)
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct WatchEvent {
    pub event: String, // "usb_scanned" | "usb_removed" | "scan_error"
    pub timestamp_utc: String,
    pub mount_path: String,
    pub label: String,
    pub filesystem: String,
    pub verdict: Option<ScanVerdict>,
    pub threats_count: usize,
    pub auto_cleaned: bool,
    pub scan_report: Option<ScanReport>,
    pub clean_report: Option<CleanReport>,
    pub error: Option<String>,
}

#[derive(Debug, Serialize)]
struct WatchOnceSummary {
    tool_version: String,
    mode: &'static str,
    checked_at_utc: String,
    auto_clean: bool,
    usb_count: usize,
    threats_detected: usize,
    events: Vec<WatchEvent>,
}

#[derive(Debug, Serialize)]
struct WatchStartNotice {
    event: &'static str,
    tool_version: String,
    timestamp_utc: String,
    interval_ms: u64,
    auto_clean: bool,
}

#[cfg(unix)]
mod unix_flock {
    use std::fs::File;
    use std::io;
    use std::os::unix::io::AsRawFd;

    const LOCK_EX: std::ffi::c_int = 2;
    const LOCK_NB: std::ffi::c_int = 4;
    const LOCK_UN: std::ffi::c_int = 8;

    unsafe extern "C" {
        fn flock(fd: std::ffi::c_int, operation: std::ffi::c_int) -> std::ffi::c_int;
    }

    pub(super) fn try_lock_exclusive_nonblocking(file: &File) -> Result<bool, io::Error> {
        let fd = file.as_raw_fd();
        loop {
            let rc = unsafe { flock(fd, LOCK_EX | LOCK_NB) };
            if rc == 0 {
                return Ok(true);
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if err.kind() == io::ErrorKind::WouldBlock {
                return Ok(false);
            }
            return Err(err);
        }
    }

    pub(super) fn unlock(file: &File) {
        unsafe {
            let _ = flock(file.as_raw_fd(), LOCK_UN);
        }
    }
}

#[derive(Debug)]
struct WatchInstanceLock {
    path: PathBuf,
    _file: File,
}

impl Drop for WatchInstanceLock {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            unix_flock::unlock(&self._file);
        }
        // Keep the lockfile inode in place on drop so concurrent openers synchronize cleanly
        // on the OS lock without unlink races; the kernel also releases flock on crash/signal.
        let _ = &self.path;
    }
}

fn default_watch_lock_path() -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(dir) = env::var_os("LOCALAPPDATA")
            .filter(|v| !v.is_empty())
            .or_else(|| env::var_os("APPDATA").filter(|v| !v.is_empty()))
        {
            return PathBuf::from(dir).join("USBAnToan").join("watch.lock");
        }
        if let Some(profile) = env::var_os("USERPROFILE").filter(|v| !v.is_empty()) {
            return PathBuf::from(profile).join(".usbat").join("watch.lock");
        }
    }

    #[cfg(not(windows))]
    {
        if let Some(runtime_dir) = env::var_os("XDG_RUNTIME_DIR")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
        {
            if let Ok(meta) = fs::symlink_metadata(&runtime_dir) {
                if !meta.file_type().is_symlink() && meta.is_dir() {
                    return runtime_dir.join("usbat_watch.lock");
                }
            }
        }
        if let Some(home) = env::var_os("HOME").filter(|v| !v.is_empty()) {
            return PathBuf::from(home).join(".usbat").join("watch.lock");
        }
    }

    let raw_user = env::var("USERNAME")
        .or_else(|_| env::var("USER"))
        .unwrap_or_else(|_| "user".to_string());
    let sanitized: String = raw_user
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .take(32)
        .collect();
    let tag = if sanitized.is_empty() {
        "user"
    } else {
        sanitized.as_str()
    };
    env::temp_dir().join(format!("usbat_watch_{tag}.lock"))
}

fn acquire_watch_lock_at(lock_path: &Path) -> Result<WatchInstanceLock, String> {
    if let Some(parent) = lock_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        if let Ok(meta) = fs::symlink_metadata(parent) {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "Từ chối khóa phiên Auto-Guard vì thư mục chứa '{}' là liên kết tượng trưng (symlink).",
                    parent.display()
                ));
            }
        }
        let _ = fs::create_dir_all(parent);
        if let Ok(meta) = fs::symlink_metadata(parent) {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(format!(
                    "Thư mục chứa khóa phiên Auto-Guard '{}' không hợp lệ.",
                    parent.display()
                ));
            }
        }
        #[cfg(unix)]
        if parent.file_name().and_then(|s| s.to_str()) == Some(".usbat") {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }

    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        if let Ok(meta) = fs::symlink_metadata(lock_path) {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "Từ chối khóa phiên Auto-Guard vì '{}' là liên kết tượng trưng (symlink).",
                    lock_path.display()
                ));
            }
        }
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .share_mode(0)
            .open(lock_path)
            .map_err(|_| {
                "Auto-Guard (usbat-cli watch) đã có một phiên khác đang chạy cho người dùng này."
                    .to_string()
            })?;
        let _ = writeln!(file, "{}", std::process::id());
        let _ = file.flush();
        Ok(WatchInstanceLock {
            path: lock_path.to_path_buf(),
            _file: file,
        })
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

        if let Ok(meta) = fs::symlink_metadata(lock_path) {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "Từ chối khóa phiên Auto-Guard vì '{}' là liên kết tượng trưng (symlink).",
                    lock_path.display()
                ));
            }
            if meta.is_dir() {
                return Err(format!(
                    "Khóa phiên Auto-Guard '{}' đang là thư mục, không thể mở khóa tệp.",
                    lock_path.display()
                ));
            }
        }

        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(usbat_core::audit::unix_o_nofollow_flag())
            .open(lock_path)
            .map_err(|e| {
                format!(
                    "Không thể mở tệp khóa phiên Auto-Guard '{}': {e}",
                    lock_path.display()
                )
            })?;

        let meta = file.metadata().map_err(|e| {
            format!(
                "Không thể kiểm tra tệp khóa phiên Auto-Guard '{}': {e}",
                lock_path.display()
            )
        })?;
        if !meta.is_file() {
            return Err(format!(
                "Tệp khóa phiên Auto-Guard '{}' không phải tệp hợp lệ.",
                lock_path.display()
            ));
        }

        match unix_flock::try_lock_exclusive_nonblocking(&file) {
            Ok(true) => {
                let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
                let _ = file.set_len(0);
                let _ = file.seek(SeekFrom::Start(0));
                let _ = writeln!(file, "{}", std::process::id());
                let _ = file.flush();
                let _ = file.sync_all();
                Ok(WatchInstanceLock {
                    path: lock_path.to_path_buf(),
                    _file: file,
                })
            }
            Ok(false) => {
                let mut raw = String::new();
                let _ = file.seek(SeekFrom::Start(0));
                let _ = std::io::Read::by_ref(&mut file).take(64).read_to_string(&mut raw);
                let pid_note = raw
                    .lines()
                    .next()
                    .and_then(|s| s.trim().parse::<u32>().ok())
                    .map(|pid| format!(" (PID {pid})"))
                    .unwrap_or_default();
                Err(format!(
                    "Auto-Guard (usbat-cli watch) đã có phiên khác đang chạy{pid_note}."
                ))
            }
            Err(e) => Err(format!(
                "Không thể khóa độc quyền (flock) tệp phiên Auto-Guard '{}': {e}",
                lock_path.display()
            )),
        }
    }
}

pub fn run_watch(args: WatchArgs) -> u8 {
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

    let interval_ms = args.interval_ms.max(MIN_POLL_INTERVAL_MS);
    let enable_notifications = !args.json;

    if args.once {
        let current = discover_mounted_usbs();
        let (events, notify_handles) = process_mount_diff_internal(
            &[],
            &current,
            verifying_key.as_deref(),
            args.auto_clean,
            args.auto_clean_all,
            enable_notifications,
        );
        let threats_detected: usize = events.iter().map(|e| e.threats_count).sum();
        let exit_code = aggregate_exit_code(&events);

        if args.json {
            let summary = WatchOnceSummary {
                tool_version: TOOL_VERSION.to_string(),
                mode: "once",
                checked_at_utc: now_utc_iso(),
                auto_clean: args.auto_clean,
                usb_count: current.len(),
                threats_detected,
                events,
            };
            println!(
                "{}",
                serde_json::to_string_pretty(&summary).expect("serialize WatchOnceSummary JSON")
            );
        } else {
            println!(
                "=== USB An Toàn v{TOOL_VERSION} — Auto-Guard (Chế độ kiểm tra 1 lượt) ==="
            );
            if current.is_empty() {
                println!("  Không phát hiện ổ USB rời nào đang gắn trên hệ thống.");
            } else {
                println!(
                    "  Phát hiện {} ổ USB | Tự động cách ly: {}",
                    current.len(),
                    if args.auto_clean { "BẬT" } else { "Tắt (Chỉ đọc)" }
                );
                for ev in &events {
                    print_watch_event_human(ev);
                }
            }
        }

        // Join notification worker threads in `--once` so notifications aren't killed on exit.
        for handle in notify_handles {
            let _ = handle.join();
        }
        return exit_code;
    }

    let _instance_lock = match acquire_watch_lock_at(&default_watch_lock_path()) {
        Ok(lock) => lock,
        Err(err) => {
            emit_simple_error(args.json, &err);
            return EXIT_POLICY_OR_PREFLIGHT;
        }
    };

    // Continuous Auto-Guard monitoring loop
    if args.json {
        let start = WatchStartNotice {
            event: "watch_started",
            tool_version: TOOL_VERSION.to_string(),
            timestamp_utc: now_utc_iso(),
            interval_ms,
            auto_clean: args.auto_clean,
        };
        emit_ndjson_line(&start);
    } else {
        println!(
            "=== USB An Toàn v{TOOL_VERSION} — Auto-Guard Thời gian thực (Nhấn Ctrl+C để dừng) ==="
        );
        println!(
            "  Chu kỳ giám sát : {} ms | Chế độ: {}",
            interval_ms,
            if args.auto_clean {
                "Quét & Tự động Cách ly (--auto-clean)"
            } else {
                "Quét Chỉ đọc an toàn (mặc định)"
            }
        );
        println!("  Đang lắng nghe thiết bị USB mới cắm...");
        let _ = io::stdout().flush();
    }

    let mut previous: Vec<MountedUsbInfo> = Vec::new();
    loop {
        let current = discover_mounted_usbs();
        let (events, _handles) = process_mount_diff_internal(
            &previous,
            &current,
            verifying_key.as_deref(),
            args.auto_clean,
            args.auto_clean_all,
            enable_notifications,
        );

        for ev in &events {
            if args.json {
                emit_ndjson_line(ev);
            } else {
                print_watch_event_human(ev);
                let _ = io::stdout().flush();
            }
        }

        previous = current;
        thread::sleep(Duration::from_millis(interval_ms));
    }
}

fn normalize_mount_path_key(mount_path: &str) -> String {
    let trimmed = mount_path.trim();
    let bytes = trimmed.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        let rest = &trimmed[2..];
        if rest.is_empty() || rest == "\\" || rest == "/" {
            return format!("{}:\\", (bytes[0] as char).to_ascii_uppercase());
        }
        return trimmed
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_ascii_uppercase();
    }
    if trimmed == "/" {
        return "/".to_string();
    }
    trimmed.trim_end_matches(['/', '\\']).to_string()
}

fn mount_identity_key(usb: &MountedUsbInfo) -> (String, String, Option<u64>) {
    (
        normalize_mount_path_key(&usb.mount_path),
        usb.label.clone(),
        usb.total_bytes,
    )
}

/// Evaluate added & removed USB mounts between two snapshots (keyed on `(mount_path, label, total_bytes)`),
/// running read-only `scan_usb` (and selective `clean_usb_filtered` if `auto_clean` is true and
/// policy-approved `quarantine_recommended` threats are found).
#[cfg(test)]
pub fn process_mount_diff(
    previous: &[MountedUsbInfo],
    current: &[MountedUsbInfo],
    verifying_key_hex: Option<&str>,
    auto_clean: bool,
    enable_notifications: bool,
) -> Vec<WatchEvent> {
    let (events, _) = process_mount_diff_internal(
        previous,
        current,
        verifying_key_hex,
        auto_clean,
        false,
        enable_notifications,
    );
    events
}

fn process_mount_diff_internal(
    previous: &[MountedUsbInfo],
    current: &[MountedUsbInfo],
    verifying_key_hex: Option<&str>,
    auto_clean: bool,
    auto_clean_all: bool,
    enable_notifications: bool,
) -> (Vec<WatchEvent>, Vec<thread::JoinHandle<()>>) {
    let prev_keys: HashSet<(String, String, Option<u64>)> =
        previous.iter().map(mount_identity_key).collect();
    let curr_keys: HashSet<(String, String, Option<u64>)> =
        current.iter().map(mount_identity_key).collect();

    let added: Vec<&MountedUsbInfo> = current
        .iter()
        .filter(|u| !prev_keys.contains(&mount_identity_key(u)))
        .collect();
    let removed: Vec<&MountedUsbInfo> = previous
        .iter()
        .filter(|u| !curr_keys.contains(&mount_identity_key(u)))
        .collect();

    let mut events = Vec::with_capacity(added.len() + removed.len());
    let mut notify_handles = Vec::new();

    for usb in added {
        let (ev, maybe_handle) = inspect_attached_usb(
            usb,
            verifying_key_hex,
            auto_clean,
            auto_clean_all,
            enable_notifications,
        );
        events.push(ev);
        if let Some(h) = maybe_handle {
            notify_handles.push(h);
        }
    }

    for usb in removed {
        events.push(WatchEvent {
            event: "usb_removed".to_string(),
            timestamp_utc: now_utc_iso(),
            mount_path: usb.mount_path.clone(),
            label: usb.label.clone(),
            filesystem: usb.filesystem.clone(),
            verdict: None,
            threats_count: 0,
            auto_cleaned: false,
            scan_report: None,
            clean_report: None,
            error: None,
        });
    }

    (events, notify_handles)
}

fn has_expected_binary_or_installer_ext(rel_path: &str) -> bool {
    let ext = Path::new(rel_path)
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase());
    matches!(
        ext.as_deref(),
        Some(
            "exe"
                | "msi"
                | "msp"
                | "dll"
                | "so"
                | "dylib"
                | "sh"
                | "bash"
                | "zsh"
                | "command"
                | "dmg"
                | "pkg"
                | "app"
                | "iso"
                | "img"
        )
    )
}

fn should_auto_quarantine_finding(
    finding: &ThreatFinding,
    manifest_present: bool,
    auto_clean_all: bool,
) -> bool {
    if !finding.quarantine_recommended {
        return false;
    }
    if auto_clean_all {
        return true;
    }

    // Never silently quarantine newly added user documents on a sealed USB unless explicit.
    if finding.kind == ThreatKind::InjectedUnauthorizedFile {
        return false;
    }

    // Always auto-quarantine worm traps inside $RECYCLE.BIN / SVI / .Trashes and root AUTORUN.INF.
    if finding.detail_vi.contains("thùng rác")
        || finding.relative_path.eq_ignore_ascii_case("autorun.inf")
    {
        return true;
    }

    // On unsealed USBs, warn rather than silently quarantining plain binaries/installers whose
    // extension honestly reflects an executable/installer (disguised binaries like Report.pdf -> true!).
    if !manifest_present
        && matches!(
            finding.kind,
            ThreatKind::ExecutableBinary | ThreatKind::DangerousScript
        )
        && finding.detected_magic.as_deref() != Some("SVG/Script")
        && has_expected_binary_or_installer_ext(&finding.relative_path)
    {
        return false;
    }

    true
}

fn inspect_attached_usb(
    usb: &MountedUsbInfo,
    verifying_key_hex: Option<&str>,
    auto_clean: bool,
    auto_clean_all: bool,
    enable_notifications: bool,
) -> (WatchEvent, Option<thread::JoinHandle<()>>) {
    let ts = now_utc_iso();
    let path = Path::new(&usb.mount_path);

    match scan_usb(path, verifying_key_hex) {
        Ok(scan_report) => {
            let threats_count = scan_report.findings.len();
            let initial_verdict = scan_report.verdict;
            let mut clean_report: Option<CleanReport> = None;
            let mut auto_cleaned = false;
            let mut clean_err: Option<String> = None;

            let manifest_present = scan_report.manifest_present;
            let should_run_clean = auto_clean
                && initial_verdict != ScanVerdict::Clean
                && scan_report.findings.iter().any(|f| {
                    should_auto_quarantine_finding(f, manifest_present, auto_clean_all)
                });

            if should_run_clean {
                match clean_usb_filtered(path, verifying_key_hex, |finding| {
                    should_auto_quarantine_finding(finding, manifest_present, auto_clean_all)
                }) {
                    Ok(cr) => {
                        auto_cleaned = true;
                        clean_report = Some(cr);
                    }
                    Err(e) => {
                        clean_err = Some(format!("Tự động cách ly thất bại: {e}"));
                    }
                }
            }

            let effective_verdict = clean_report
                .as_ref()
                .map(|c| c.post_scan_verdict)
                .unwrap_or(initial_verdict);

            let mut notify_handle = None;
            if enable_notifications && initial_verdict != ScanVerdict::Clean {
                let title = format!("USB An Toàn — Cảnh báo ổ {}", usb.label);
                let q_count = clean_report
                    .as_ref()
                    .map(|c| c.quarantined_count)
                    .unwrap_or(0);
                let body = if auto_cleaned && q_count > 0 {
                    format!(
                        "Phát hiện {} mối đe dọa trên {}. Đã tự động cách ly {} mục.",
                        threats_count, usb.mount_path, q_count
                    )
                } else if let Some(ref err) = clean_err {
                    format!(
                        "Phát hiện {} mối đe dọa trên {} ({err}). KHÔNG mở tệp trên USB!",
                        threats_count, usb.mount_path
                    )
                } else {
                    format!(
                        "Phát hiện {} cảnh báo ({}) trên {}. KHÔNG mở tệp trước khi kiểm tra/cách ly!",
                        threats_count,
                        scan_verdict_badge(initial_verdict),
                        usb.mount_path
                    )
                };
                notify_handle = send_desktop_notification_nonblocking(&title, &body);
            }

            (
                WatchEvent {
                    event: "usb_scanned".to_string(),
                    timestamp_utc: ts,
                    mount_path: usb.mount_path.clone(),
                    label: usb.label.clone(),
                    filesystem: usb.filesystem.clone(),
                    verdict: Some(effective_verdict),
                    threats_count,
                    auto_cleaned,
                    scan_report: Some(scan_report),
                    clean_report,
                    error: clean_err,
                },
                notify_handle,
            )
        }
        Err(err) => (
            WatchEvent {
                event: "scan_error".to_string(),
                timestamp_utc: ts,
                mount_path: usb.mount_path.clone(),
                label: usb.label.clone(),
                filesystem: usb.filesystem.clone(),
                verdict: None,
                threats_count: 0,
                auto_cleaned: false,
                scan_report: None,
                clean_report: None,
                error: Some(err.to_string()),
            },
            None,
        ),
    }
}

fn aggregate_exit_code(events: &[WatchEvent]) -> u8 {
    let mut worst = EXIT_OK;
    for ev in events {
        if let Some(verdict) = ev.verdict {
            let code = exit_code_for_scan_verdict(verdict);
            if code == EXIT_TAMPERED {
                return EXIT_TAMPERED;
            }
            if code == EXIT_VERIFY_FAIL {
                worst = EXIT_VERIFY_FAIL;
            }
        } else if ev.error.is_some() && worst == EXIT_OK {
            worst = EXIT_ERROR;
        }
    }
    worst
}

fn print_watch_event_human(ev: &WatchEvent) {
    match ev.event.as_str() {
        "usb_removed" => {
            println!(
                "\n[{}] [ĐÃ RÚT USB] {} ({})",
                ev.timestamp_utc, ev.mount_path, ev.label
            );
        }
        "scan_error" => {
            eprintln!(
                "\n[{}] [LỖI QUÉT] {} ({}): {}",
                ev.timestamp_utc,
                ev.mount_path,
                ev.label,
                ev.error.as_deref().unwrap_or("Lỗi không xác định")
            );
        }
        _ => {
            let badge = ev
                .verdict
                .map(scan_verdict_badge)
                .unwrap_or("KHÔNG XÁC ĐỊNH");
            println!(
                "\n[{}] [AUTO-GUARD] {} ({}, {}) => [{}]",
                ev.timestamp_utc, ev.mount_path, ev.label, ev.filesystem, badge
            );
            if let Some(ref scan) = ev.scan_report {
                println!(
                    "  Tổng tệp quét: {} | Phát hiện: {}",
                    scan.total_files_scanned,
                    scan.findings.len()
                );
                print_threat_findings(&scan.findings);
                println!("  Tóm tắt quét : {}", scan.summary_vi);
            }
            if let Some(ref clean) = ev.clean_report {
                println!(
                    "  [AUTO-CLEAN] Đã cách ly: {} | Mở ẩn: {} | Hậu kiểm: [{}]",
                    clean.quarantined_count,
                    clean.unhidden_count,
                    scan_verdict_badge(clean.post_scan_verdict)
                );
            }
            if let Some(ref err) = ev.error {
                eprintln!("  [CẢNH BÁO] {err}");
            }
        }
    }
}

fn emit_ndjson_line<T: Serialize>(value: &T) {
    if let Ok(line) = serde_json::to_string(value) {
        println!("{line}");
        let _ = io::stdout().flush();
    }
}

fn now_utc_iso() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true)
}

/// Sanitize notification text: strip control characters and bound length to prevent
/// terminal/notification daemon abuse from adversarial volume labels.
pub fn sanitize_notification_text(raw: &str, max_chars: usize) -> String {
    raw.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(max_chars)
        .collect::<String>()
        .trim()
        .to_string()
}

/// Best-effort non-blocking native desktop notification when threats are detected.
/// Uses strictly parameterized argument passing (zero shell/AppleScript string interpolation)
/// on macOS/Linux and `Shell_NotifyIconW` (`NIF_INFO` + hidden `HWND_MESSAGE`) on Windows.
fn send_desktop_notification_nonblocking(
    title: &str,
    body: &str,
) -> Option<thread::JoinHandle<()>> {
    let clean_title = sanitize_notification_text(title, 60);
    let clean_body = sanitize_notification_text(body, 240);

    #[cfg(target_os = "macos")]
    {
        thread::Builder::new()
            .name("usbat-notify".to_string())
            .spawn(move || {
                let _ = std::process::Command::new("/usr/bin/osascript")
                    .args([
                        "-e",
                        "on run argv",
                        "-e",
                        "display notification (item 2 of argv) with title (item 1 of argv)",
                        "-e",
                        "end run",
                        "--",
                        &clean_title,
                        &clean_body,
                    ])
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .status();
            })
            .ok()
    }

    #[cfg(target_os = "linux")]
    {
        thread::Builder::new()
            .name("usbat-notify".to_string())
            .spawn(move || {
                let _ = std::process::Command::new("notify-send")
                    .args([
                        "--urgency=critical",
                        "--app-name=USB An Toan",
                        "--",
                        &clean_title,
                        &clean_body,
                    ])
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .status();
            })
            .ok()
    }

    #[cfg(windows)]
    {
        thread::Builder::new()
            .name("usbat-notify-win".to_string())
            .spawn(move || {
                show_windows_tray_balloon(&clean_title, &clean_body);
            })
            .ok()
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
    {
        let _ = (clean_title, clean_body);
        None
    }
}

#[cfg(windows)]
fn copy_utf16_fixed<const N: usize>(buf: &mut [u16; N], text: &str) {
    buf.fill(0);
    if N == 0 {
        return;
    }
    let max_units = N - 1;
    let mut idx = 0usize;
    for ch in text.chars() {
        let needed = ch.len_utf16();
        if idx + needed > max_units {
            break;
        }
        let mut tmp = [0u16; 2];
        for unit in ch.encode_utf16(&mut tmp).iter().copied() {
            buf[idx] = unit;
            idx += 1;
        }
    }
}

#[cfg(windows)]
fn show_windows_tray_balloon(title: &str, body: &str) {
    use std::ptr::{null, null_mut};
    use std::sync::Once;
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::UI::Shell::{
        Shell_NotifyIconW, NIF_ICON, NIF_INFO, NIF_TIP, NIIF_WARNING, NIM_ADD, NIM_DELETE,
        NOTIFYICONDATAW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, LoadIconW, PeekMessageW,
        RegisterClassExW, TranslateMessage, HWND_MESSAGE, IDI_WARNING, MSG, PM_REMOVE, WNDCLASSEXW,
    };

    static CLASS_ONCE: Once = Once::new();
    let class_w: Vec<u16> = "USBAnToan_WatchNotify_v3\0".encode_utf16().collect();
    let hinstance = unsafe { GetModuleHandleW(null()) };

    CLASS_ONCE.call_once(|| {
        let wc = WNDCLASSEXW {
            cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
            style: 0,
            lpfnWndProc: Some(DefWindowProcW),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinstance,
            hIcon: null_mut(),
            hCursor: null_mut(),
            hbrBackground: null_mut(),
            lpszMenuName: null(),
            lpszClassName: class_w.as_ptr(),
            hIconSm: null_mut(),
        };
        unsafe {
            let _ = RegisterClassExW(&wc);
        }
    });

    let title_w: Vec<u16> = "USB An Toan Auto-Guard\0".encode_utf16().collect();
    let hwnd = unsafe {
        CreateWindowExW(
            0,
            class_w.as_ptr(),
            title_w.as_ptr(),
            0,
            0,
            0,
            0,
            0,
            HWND_MESSAGE,
            null_mut(),
            hinstance,
            null(),
        )
    };
    if hwnd.is_null() {
        return;
    }

    let mut nid: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
    nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
    nid.hWnd = hwnd;
    nid.uID = 1;
    nid.uFlags = NIF_ICON | NIF_TIP | NIF_INFO;
    nid.hIcon = unsafe { LoadIconW(null_mut(), IDI_WARNING) };
    copy_utf16_fixed(&mut nid.szTip, "USB An Toan - Auto-Guard");
    copy_utf16_fixed(&mut nid.szInfoTitle, title);
    copy_utf16_fixed(&mut nid.szInfo, body);
    nid.Anonymous.uTimeout = 6000;
    nid.dwInfoFlags = NIIF_WARNING;

    let added = unsafe { Shell_NotifyIconW(NIM_ADD, &nid) };
    if added != 0 {
        let started = Instant::now();
        let mut msg: MSG = unsafe { std::mem::zeroed() };
        while started.elapsed() < Duration::from_secs(6) {
            unsafe {
                while PeekMessageW(&mut msg, hwnd, 0, 0, PM_REMOVE) != 0 {
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
            }
            thread::sleep(Duration::from_millis(100));
        }
        unsafe {
            let _ = Shell_NotifyIconW(NIM_DELETE, &nid);
        }
    }

    unsafe {
        let _ = DestroyWindow(hwnd);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;

    fn fake_usb(path: &Path, label: &str) -> MountedUsbInfo {
        MountedUsbInfo {
            mount_path: path.to_string_lossy().into_owned(),
            label: label.to_string(),
            filesystem: "exFAT".to_string(),
            total_bytes: Some(16 * 1024 * 1024 * 1024),
            free_bytes: Some(8 * 1024 * 1024 * 1024),
            removable: true,
            sealed: false,
            platform: "linux".to_string(),
        }
    }

    #[test]
    fn sanitize_notification_text_strips_controls_and_caps_length() {
        let dirty = "USB\n\"evil\"\x1b[31m\tlabel\0tail";
        let clean = sanitize_notification_text(dirty, 15);
        assert!(!clean.contains('\n'));
        assert!(!clean.contains('\0'));
        assert!(!clean.contains('\x1b'));
        assert!(clean.chars().count() <= 15);
    }

    #[test]
    fn process_mount_diff_detects_clean_infected_autoclean_and_removal() {
        let dir_clean = tempdir().expect("clean usb tempdir");
        let dir_bad = tempdir().expect("infected usb tempdir");
        fs::write(dir_clean.path().join("Notes.txt"), b"Clean notes").expect("write clean");

        // Drop a fake ELF disguised as PDF into dir_bad
        fs::write(dir_bad.path().join("Good.txt"), b"Safe doc").expect("write good");
        fs::write(dir_bad.path().join("Report.pdf"), b"\x7fELFmalicious").expect("write bad");

        let usb_clean = fake_usb(dir_clean.path(), "CLEAN_USB");
        let usb_bad = fake_usb(dir_bad.path(), "INFECTED_USB");

        // 1. Plug in clean USB
        let ev1 = process_mount_diff(&[], std::slice::from_ref(&usb_clean), None, false, false);
        assert_eq!(ev1.len(), 1);
        assert_eq!(ev1[0].event, "usb_scanned");
        assert_eq!(ev1[0].verdict, Some(ScanVerdict::Clean));
        assert_eq!(ev1[0].threats_count, 0);
        assert!(!ev1[0].auto_cleaned);
        assert_eq!(aggregate_exit_code(&ev1), EXIT_OK);

        // 2. Plug in infected USB (read-only mode: does NOT mutate)
        let ev2 = process_mount_diff(
            std::slice::from_ref(&usb_clean),
            &[usb_clean.clone(), usb_bad.clone()],
            None,
            false,
            false,
        );
        assert_eq!(ev2.len(), 1);
        assert_eq!(ev2[0].event, "usb_scanned");
        assert_ne!(ev2[0].verdict, Some(ScanVerdict::Clean));
        assert!(ev2[0].threats_count >= 1);
        assert!(!ev2[0].auto_cleaned);
        assert!(dir_bad.path().join("Report.pdf").exists());
        assert_eq!(aggregate_exit_code(&ev2), EXIT_VERIFY_FAIL);

        // 3. Auto-clean mode quarantines disguised malware automatically
        let ev3 = process_mount_diff(&[], std::slice::from_ref(&usb_bad), None, true, false);
        assert_eq!(ev3.len(), 1);
        assert!(ev3[0].auto_cleaned);
        assert!(ev3[0].clean_report.as_ref().unwrap().quarantined_count >= 1);
        assert!(!dir_bad.path().join("Report.pdf").exists());
        assert!(dir_bad.path().join("Good.txt").exists());

        // 4. Unplug usb_bad -> usb_removed event
        let ev4 = process_mount_diff(&[usb_clean.clone(), usb_bad], &[usb_clean], None, false, false);
        assert_eq!(ev4.len(), 1);
        assert_eq!(ev4[0].event, "usb_removed");
    }

    #[test]
    fn mount_diff_detects_same_mount_path_usb_swap_by_label_and_capacity() {
        let dir = tempdir().expect("swap usb tempdir");
        fs::write(dir.path().join("Doc.txt"), b"Clean doc").expect("write clean");

        let usb_a = fake_usb(dir.path(), "WORK_16G");
        let mut usb_b = fake_usb(dir.path(), "PERSONAL_32G");
        usb_b.total_bytes = Some(32 * 1024 * 1024 * 1024);

        let ev = process_mount_diff(&[usb_a], &[usb_b], None, false, false);
        assert_eq!(ev.len(), 2);
        assert!(ev.iter().any(|e| e.event == "usb_scanned" && e.label == "PERSONAL_32G"));
        assert!(ev.iter().any(|e| e.event == "usb_removed" && e.label == "WORK_16G"));
    }

    #[test]
    fn autoclean_skips_non_quarantinable_and_unsealed_benign_binaries_unless_explicit() {
        let dir = tempdir().expect("unsealed binary tempdir");
        fs::write(dir.path().join("Installer.sh"), b"#!/bin/sh\necho hi\n").expect("write sh");
        let usb = fake_usb(dir.path(), "TOOLS_USB");

        let ev = process_mount_diff(&[], std::slice::from_ref(&usb), None, true, false);
        assert_eq!(ev.len(), 1);
        assert!(!ev[0].auto_cleaned);
        assert!(dir.path().join("Installer.sh").exists());

        // Explicit --auto-clean-all does quarantine when requested.
        let (ev_explicit, _) = process_mount_diff_internal(&[], &[usb], None, true, true, false);
        assert_eq!(ev_explicit.len(), 1);
        assert!(ev_explicit[0].auto_cleaned);
        assert!(!dir.path().join("Installer.sh").exists());
    }

    #[test]
    fn autoclean_uses_clean_usb_filtered_to_preserve_disallowed_items_alongside_malware() {
        // 1. Unsealed USB with BOTH a legitimate installer (`Installer.sh`) and a worm trap (`autorun.inf`):
        //    --auto-clean (without --auto-clean-all) must quarantine ONLY `autorun.inf` and keep `Installer.sh`.
        let dir_unsealed = tempdir().expect("unsealed mixed tempdir");
        fs::write(dir_unsealed.path().join("Installer.sh"), b"#!/bin/sh\necho ok\n")
            .expect("write Installer.sh");
        fs::write(
            dir_unsealed.path().join("autorun.inf"),
            b"[AutoRun]\nopen=worm.exe\nshellexecute=worm.exe\n",
        )
        .expect("write malicious autorun.inf");
        let usb_unsealed = fake_usb(dir_unsealed.path(), "MIXED_UNSEALED");

        let ev_unsealed = process_mount_diff(&[], &[usb_unsealed], None, true, false);
        assert_eq!(ev_unsealed.len(), 1);
        assert!(ev_unsealed[0].auto_cleaned);
        let cr_unsealed = ev_unsealed[0].clean_report.as_ref().expect("clean report");
        assert_eq!(cr_unsealed.quarantined_count, 1);
        assert!(!dir_unsealed.path().join("autorun.inf").exists());
        assert!(dir_unsealed.path().join("Installer.sh").is_file());

        // 2. Sealed USB with BOTH a newly added clean document (`BaoCao.txt`, InjectedUnauthorizedFile)
        //    and a malicious shortcut (`Trap.lnk`): --auto-clean must quarantine ONLY `Trap.lnk`
        //    and preserve `BaoCao.txt` and sealed `Original.txt`.
        let dir_sealed = tempdir().expect("sealed mixed tempdir");
        fs::write(dir_sealed.path().join("Original.txt"), b"Sealed doc").expect("write Original.txt");
        let kp = usbat_core::manifest::generate_ed25519_keypair();
        let sealed = usbat_core::vault::seal_usb(
            dir_sealed.path(),
            &kp.signing_key_hex,
            "SEALED_MIXED",
            false,
        )
        .expect("seal_usb");
        assert!(sealed.sealed);

        fs::write(dir_sealed.path().join("BaoCao.txt"), b"New user document")
            .expect("write BaoCao.txt");
        let mut trap_lnk = vec![
            0x4C, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
        ];
        trap_lnk.extend_from_slice(b"cmd.exe /c calc.exe");
        fs::write(dir_sealed.path().join("Trap.lnk"), &trap_lnk).expect("write Trap.lnk");

        let mut usb_sealed = fake_usb(dir_sealed.path(), "SEALED_MIXED");
        usb_sealed.sealed = true;
        let ev_sealed = process_mount_diff(
            &[],
            &[usb_sealed],
            Some(&kp.verifying_key_hex),
            true,
            false,
        );
        assert_eq!(ev_sealed.len(), 1);
        assert!(ev_sealed[0].auto_cleaned);
        let cr_sealed = ev_sealed[0].clean_report.as_ref().expect("sealed clean report");
        assert_eq!(cr_sealed.quarantined_count, 1);
        assert!(!dir_sealed.path().join("Trap.lnk").exists());
        assert!(dir_sealed.path().join("BaoCao.txt").is_file());
        assert!(dir_sealed.path().join("Original.txt").is_file());
    }

    #[test]
    fn watch_single_instance_lock_prevents_double_run_and_recovers_stale_lock() {
        let dir = tempdir().expect("lock tempdir");
        let lock_path = dir.path().join("watch_test.lock");

        let guard = acquire_watch_lock_at(&lock_path).expect("first lock succeeds");
        assert!(acquire_watch_lock_at(&lock_path).is_err());
        drop(guard);

        // Stale PID files (dead PID or reused live PID without an active flock) recover cleanly on Unix.
        #[cfg(unix)]
        {
            fs::write(&lock_path, "99999999\n").expect("write stale dead pid");
            let guard2 = acquire_watch_lock_at(&lock_path).expect("stale dead pid recovers");
            assert!(acquire_watch_lock_at(&lock_path).is_err());
            drop(guard2);

            // Simulate PID reuse after crash/reboot: PID 1 or current PID written on disk, no active flock.
            fs::write(&lock_path, format!("{}\n", std::process::id())).expect("write stale live pid");
            let guard3 = acquire_watch_lock_at(&lock_path).expect("stale live pid without flock recovers");
            drop(guard3);

            // Symlink at lockfile path itself must be rejected (O_NOFOLLOW + symlink_metadata).
            let target = dir.path().join("victim.txt");
            fs::write(&target, b"SENTINEL").expect("write victim");
            let sym_lock = dir.path().join("sym.lock");
            std::os::unix::fs::symlink(&target, &sym_lock).expect("create symlink lock");
            let err = acquire_watch_lock_at(&sym_lock).expect_err("must reject symlink lockfile");
            assert!(err.contains("symlink"));
            assert_eq!(fs::read(&target).expect("victim untouched"), b"SENTINEL");
        }
    }

    #[test]
    fn default_watch_lock_path_prefers_user_private_dir_and_rejects_symlink_parent() {
        let p = default_watch_lock_path();
        assert!(p.is_absolute());
        assert_ne!(
            p.parent().map(|d| d.to_path_buf()),
            Some(env::temp_dir()),
            "lockfile must prefer user-private directory over shared temp_dir when HOME/LOCALAPPDATA is available: {}",
            p.display()
        );

        #[cfg(unix)]
        {
            let dir = tempdir().expect("symlink parent tempdir");
            let real_dir = dir.path().join("real");
            let link_dir = dir.path().join("link_parent");
            fs::create_dir_all(&real_dir).expect("mkdir real");
            std::os::unix::fs::symlink(&real_dir, &link_dir).expect("symlink parent");
            let err = acquire_watch_lock_at(&link_dir.join("watch.lock"))
                .expect_err("must reject symlink parent");
            assert!(err.contains("symlink"));
        }
    }
}
