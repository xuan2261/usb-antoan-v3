//! Cross-OS Real-Time USB Auto-Guard (`usbat-cli watch`) for **USB An Toàn v3.2**.
//!
//! Polls `usbat_core::mount::discover_mounted_usbs()` + `diff_mounted_usbs()`, automatically
//! scans newly attached removable USBs read-only by default (optional `--auto-clean`), and
//! dispatches best-effort non-blocking native desktop notifications on macOS/Linux when
//! threats or seal tampering are detected.

use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

use chrono::{SecondsFormat, Utc};
use clap::Args;
use serde::Serialize;

use usbat_core::mount::{diff_mounted_usbs, discover_mounted_usbs, MountedUsbInfo};
use usbat_core::vault::{clean_usb, scan_usb, CleanReport, ScanReport, ScanVerdict};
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

    /// Tự động cách ly mã độc & mở ẩn khi phát hiện mối đe dọa (mặc định tắt: chỉ quét chỉ đọc)
    #[arg(long)]
    pub auto_clean: bool,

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

    if args.once {
        let current = discover_mounted_usbs();
        let events = process_mount_diff(
            &[],
            &current,
            verifying_key.as_deref(),
            args.auto_clean,
            true,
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
        return exit_code;
    }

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
        let events = process_mount_diff(
            &previous,
            &current,
            verifying_key.as_deref(),
            args.auto_clean,
            true,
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

/// Evaluate added & removed USB mounts between two snapshots, running read-only `scan_usb`
/// (and optional `clean_usb` if `auto_clean` is true and threats/tampering are found).
pub fn process_mount_diff(
    previous: &[MountedUsbInfo],
    current: &[MountedUsbInfo],
    verifying_key_hex: Option<&str>,
    auto_clean: bool,
    enable_notifications: bool,
) -> Vec<WatchEvent> {
    let diff = diff_mounted_usbs(previous, current);
    let mut events = Vec::with_capacity(diff.added.len() + diff.removed.len());

    for usb in diff.added {
        let ev = inspect_attached_usb(&usb, verifying_key_hex, auto_clean, enable_notifications);
        events.push(ev);
    }

    for usb in diff.removed {
        events.push(WatchEvent {
            event: "usb_removed".to_string(),
            timestamp_utc: now_utc_iso(),
            mount_path: usb.mount_path,
            label: usb.label,
            filesystem: usb.filesystem,
            verdict: None,
            threats_count: 0,
            auto_cleaned: false,
            scan_report: None,
            clean_report: None,
            error: None,
        });
    }

    events
}

fn inspect_attached_usb(
    usb: &MountedUsbInfo,
    verifying_key_hex: Option<&str>,
    auto_clean: bool,
    enable_notifications: bool,
) -> WatchEvent {
    let ts = now_utc_iso();
    let path = Path::new(&usb.mount_path);

    match scan_usb(path, verifying_key_hex) {
        Ok(scan_report) => {
            let threats_count = scan_report.findings.len();
            let initial_verdict = scan_report.verdict;
            let mut clean_report: Option<CleanReport> = None;
            let mut auto_cleaned = false;
            let mut clean_err: Option<String> = None;

            if auto_clean && initial_verdict != ScanVerdict::Clean {
                match clean_usb(path, verifying_key_hex) {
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

            if enable_notifications && initial_verdict != ScanVerdict::Clean {
                let title = format!("USB An Toàn — Cảnh báo ổ {}", usb.label);
                let body = if auto_cleaned {
                    let q_count = clean_report.as_ref().map(|c| c.quarantined_count).unwrap_or(0);
                    format!(
                        "Phát hiện {} mối đe dọa trên {}. Đã tự động cách ly {} mục.",
                        threats_count, usb.mount_path, q_count
                    )
                } else {
                    format!(
                        "Phát hiện {} mối đe dọa ({}) trên {}. KHÔNG mở tệp trước khi cách ly!",
                        threats_count,
                        scan_verdict_badge(initial_verdict),
                        usb.mount_path
                    )
                };
                send_desktop_notification_nonblocking(&title, &body);
            }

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
            }
        }
        Err(err) => WatchEvent {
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
/// Uses strictly parameterized argument passing (zero shell/AppleScript string interpolation).
fn send_desktop_notification_nonblocking(title: &str, body: &str) {
    let clean_title = sanitize_notification_text(title, 120);
    let clean_body = sanitize_notification_text(body, 280);

    #[cfg(target_os = "macos")]
    {
        let _ = thread::Builder::new()
            .name("usbat-notify".to_string())
            .spawn(move || {
                let _ = std::process::Command::new("osascript")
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
            });
    }

    #[cfg(target_os = "linux")]
    {
        let _ = thread::Builder::new()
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
            });
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (clean_title, clean_body);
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
        let ev1 = process_mount_diff(&[], &[usb_clean.clone()], None, false, false);
        assert_eq!(ev1.len(), 1);
        assert_eq!(ev1[0].event, "usb_scanned");
        assert_eq!(ev1[0].verdict, Some(ScanVerdict::Clean));
        assert_eq!(ev1[0].threats_count, 0);
        assert!(!ev1[0].auto_cleaned);
        assert_eq!(aggregate_exit_code(&ev1), EXIT_OK);

        // 2. Plug in infected USB (read-only mode: does NOT mutate)
        let ev2 = process_mount_diff(
            &[usb_clean.clone()],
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

        // 3. Auto-clean mode quarantines malware automatically
        let ev3 = process_mount_diff(&[], &[usb_bad.clone()], None, true, false);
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
}
