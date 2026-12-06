//! Zero-Admin Cross-OS User-Level Autostart Manager (`usbat-cli autostart`) for **USB An Toàn v3.3**.
//!
//! Pure Rust `std` implementation — zero extra crates, zero Admin/root privileges:
//! - Windows: `%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup\USBAnToan_AutoGuard.cmd`
//! - macOS:   `~/Library/LaunchAgents/vn.usbantoan.guard.plist`
//! - Linux:   `~/.config/autostart/usb-antoan-guard.desktop`

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use serde::Serialize;

const WINDOWS_STARTUP_FILENAME: &str = "USBAnToan_AutoGuard.cmd";
const MACOS_PLIST_FILENAME: &str = "vn.usbantoan.guard.plist";
const LINUX_DESKTOP_FILENAME: &str = "usb-antoan-guard.desktop";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutostartPlatform {
    Windows,
    MacOs,
    Linux,
}

impl AutostartPlatform {
    pub fn as_str(self) -> &'static str {
        match self {
            AutostartPlatform::Windows => "windows",
            AutostartPlatform::MacOs => "macos",
            AutostartPlatform::Linux => "linux",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AutostartStatus {
    pub supported: bool,
    pub enabled: bool,
    pub platform: String,
    pub entry_path: Option<String>,
    pub detail_vi: String,
}

/// Detect the current target platform for user-level autostart management.
pub fn current_platform() -> AutostartPlatform {
    if cfg!(target_os = "windows") {
        AutostartPlatform::Windows
    } else if cfg!(target_os = "macos") {
        AutostartPlatform::MacOs
    } else {
        AutostartPlatform::Linux
    }
}

/// Compute the user-writable autostart entry path relative to a platform base directory:
/// - Windows: `<base_dir>\Microsoft\Windows\Start Menu\Programs\Startup\USBAnToan_AutoGuard.cmd`
/// - macOS:   `<base_dir>/Library/LaunchAgents/vn.usbantoan.guard.plist`
/// - Linux:   `<base_dir>/autostart/usb-antoan-guard.desktop`
pub fn entry_path_for(platform: AutostartPlatform, base_dir: &Path) -> PathBuf {
    match platform {
        AutostartPlatform::Windows => base_dir
            .join("Microsoft")
            .join("Windows")
            .join("Start Menu")
            .join("Programs")
            .join("Startup")
            .join(WINDOWS_STARTUP_FILENAME),
        AutostartPlatform::MacOs => base_dir
            .join("Library")
            .join("LaunchAgents")
            .join(MACOS_PLIST_FILENAME),
        AutostartPlatform::Linux => base_dir.join("autostart").join(LINUX_DESKTOP_FILENAME),
    }
}

/// Resolve the default user-level base directory for the current OS (never requires Admin/root).
fn default_base_dir(platform: AutostartPlatform) -> Option<PathBuf> {
    match platform {
        AutostartPlatform::Windows => env::var_os("APPDATA")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(|| {
                env::var_os("USERPROFILE")
                    .filter(|v| !v.is_empty())
                    .map(|p| PathBuf::from(p).join("AppData").join("Roaming"))
            }),
        AutostartPlatform::MacOs => env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from),
        AutostartPlatform::Linux => env::var_os("XDG_CONFIG_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .or_else(|| {
                env::var_os("HOME")
                    .filter(|v| !v.is_empty())
                    .map(|p| PathBuf::from(p).join(".config"))
            }),
    }
}

/// Query user-level autostart status for the current OS without modifying any files.
pub fn autostart_status() -> AutostartStatus {
    let platform = current_platform();
    match default_base_dir(platform) {
        Some(base_dir) => autostart_status_in(platform, &base_dir),
        None => AutostartStatus {
            supported: false,
            enabled: false,
            platform: platform.as_str().to_string(),
            entry_path: None,
            detail_vi: "Không tìm thấy thư mục cấu hình cá nhân của người dùng để bật tự chạy."
                .to_string(),
        },
    }
}

/// Resolve the preferred Windows Auto-Guard target executable:
/// prefers sibling `USBAnToan_v3.exe` (`--watch-bg`, zero console) and falls back to `cli_exe`.
pub fn resolve_windows_autostart_exe(cli_exe: &Path) -> PathBuf {
    let sibling = cli_exe.with_file_name("USBAnToan_v3.exe");
    if sibling.is_file() {
        sibling
    } else {
        cli_exe.to_path_buf()
    }
}

/// Enable or disable user-level autostart for the current OS (zero Admin/root).
pub fn set_autostart(enabled: bool) -> Result<AutostartStatus, String> {
    let platform = current_platform();
    let base_dir = default_base_dir(platform).ok_or_else(|| {
        "Không tìm thấy thư mục cấu hình cá nhân của người dùng (APPDATA/HOME).".to_string()
    })?;
    let exe_path = env::current_exe()
        .map_err(|e| format!("Không thể xác định đường dẫn tệp chạy hiện tại: {e}"))?;
    let target_exe = if platform == AutostartPlatform::Windows {
        resolve_windows_autostart_exe(&exe_path)
    } else {
        exe_path
    };

    #[cfg(target_os = "macos")]
    let mut status = set_autostart_in(platform, &base_dir, &target_exe, enabled)?;
    #[cfg(not(target_os = "macos"))]
    let status = set_autostart_in(platform, &base_dir, &target_exe, enabled)?;

    #[cfg(target_os = "macos")]
    {
        if let Some(entry_path) = status.entry_path.as_deref() {
            if let Some(detail) = sync_macos_launchd(enabled, Path::new(entry_path))? {
                status.detail_vi = detail;
            }
        }
    }

    Ok(status)
}

#[cfg(target_os = "macos")]
fn current_macos_uid() -> Option<String> {
    let output = std::process::Command::new("/usr/bin/id")
        .arg("-u")
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let uid = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if !uid.is_empty() && uid.bytes().all(|b| b.is_ascii_digit()) {
        Some(uid)
    } else {
        None
    }
}

#[cfg(target_os = "macos")]
fn sync_macos_launchd(enabled: bool, plist_path: &Path) -> Result<Option<String>, String> {
    let Some(uid) = current_macos_uid() else {
        return Ok(None);
    };
    let domain = format!("gui/{uid}");
    let service = format!("gui/{uid}/vn.usbantoan.guard");

    // Always attempt bootout first (ignore "not loaded" errors on disable or before re-bootstrap).
    let _ = std::process::Command::new("/bin/launchctl")
        .args(["bootout", &service])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();

    if enabled {
        let out = std::process::Command::new("/bin/launchctl")
            .args(["bootstrap", &domain])
            .arg(plist_path)
            .stdin(std::process::Stdio::null())
            .output()
            .map_err(|e| format!("Không thể chạy /bin/launchctl bootstrap: {e}"))?;
        if out.status.success() {
            return Ok(Some(
                "Đã bật và kích hoạt ngay: Phần mềm sẽ tự chạy bảo vệ USB ngay bây giờ và mỗi khi bạn mở máy."
                    .to_string(),
            ));
        }
        let stderr = String::from_utf8_lossy(&out.stderr);
        if stderr.contains("Input/output error") || stderr.contains("Could not find domain") {
            return Ok(Some(
                "Đã lưu cấu hình tự chạy (sẽ kích hoạt khi đăng nhập phiên đồ họa macOS)."
                    .to_string(),
            ));
        }
        return Err(format!(
            "Không thể nạp LaunchAgent bằng launchctl bootstrap ({}): {}",
            out.status,
            stderr.trim()
        ));
    }

    Ok(Some(
        "Đã tắt và dừng tự chạy Auto-Guard trên macOS.".to_string(),
    ))
}

/// Pure testable helper: inspect autostart state under an injected `base_dir`.
pub fn autostart_status_in(platform: AutostartPlatform, base_dir: &Path) -> AutostartStatus {
    let path = entry_path_for(platform, base_dir);
    let enabled = fs::symlink_metadata(&path)
        .map(|meta| meta.file_type().is_file())
        .unwrap_or(false);
    let detail_vi = if enabled {
        "Đang bật: Phần mềm sẽ tự chạy bảo vệ USB mỗi khi bạn mở máy.".to_string()
    } else {
        "Đang tắt: Bạn có thể bật để phần mềm tự bảo vệ ngay khi cắm USB.".to_string()
    };

    AutostartStatus {
        supported: true,
        enabled,
        platform: platform.as_str().to_string(),
        entry_path: Some(path.to_string_lossy().into_owned()),
        detail_vi,
    }
}

/// Pure testable helper: enable or disable autostart under an injected `base_dir` and `exe_path`.
pub fn set_autostart_in(
    platform: AutostartPlatform,
    base_dir: &Path,
    exe_path: &Path,
    enabled: bool,
) -> Result<AutostartStatus, String> {
    let path = entry_path_for(platform, base_dir);

    if enabled {
        let content = render_entry_content(platform, exe_path)?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| {
                format!(
                    "Không thể tạo thư mục khởi động cùng hệ thống '{}': {e}",
                    parent.display()
                )
            })?;
        }
        // Never follow an existing symlink at the target entry location.
        if let Ok(meta) = fs::symlink_metadata(&path) {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "Từ chối ghi đè liên kết tượng trưng (symlink) tại '{}'.",
                    path.display()
                ));
            }
            if meta.is_dir() {
                return Err(format!(
                    "Đường dẫn mục tiêu '{}' đang là thư mục, không thể ghi tệp tự chạy.",
                    path.display()
                ));
            }
        }
        fs::write(&path, content.as_bytes()).map_err(|e| {
            format!(
                "Không thể ghi cấu hình tự chạy tại '{}': {e}",
                path.display()
            )
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o644));
        }

        Ok(AutostartStatus {
            supported: true,
            enabled: true,
            platform: platform.as_str().to_string(),
            entry_path: Some(path.to_string_lossy().into_owned()),
            detail_vi: "Đã bật: Phần mềm sẽ tự chạy bảo vệ USB mỗi khi bạn mở máy.".to_string(),
        })
    } else {
        match fs::symlink_metadata(&path) {
            Ok(meta) => {
                if meta.is_dir() {
                    return Err(format!(
                        "Không thể xóa mục tự chạy vì '{}' là thư mục.",
                        path.display()
                    ));
                }
                fs::remove_file(&path).map_err(|e| {
                    format!(
                        "Không thể xóa cấu hình tự chạy tại '{}': {e}",
                        path.display()
                    )
                })?;
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(format!(
                    "Không thể kiểm tra cấu hình tự chạy tại '{}': {err}",
                    path.display()
                ));
            }
        }

        Ok(AutostartStatus {
            supported: true,
            enabled: false,
            platform: platform.as_str().to_string(),
            entry_path: Some(path.to_string_lossy().into_owned()),
            detail_vi: "Đã tắt tự chạy khi khởi động máy.".to_string(),
        })
    }
}

/// Render platform-specific autostart entry contents with strict escaping.
pub fn render_entry_content(
    platform: AutostartPlatform,
    exe_path: &Path,
) -> Result<String, String> {
    let raw = exe_path.to_string_lossy();
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Đường dẫn tệp thực thi không được để trống.".to_string());
    }
    if trimmed.chars().any(char::is_control) {
        return Err("Đường dẫn tệp thực thi chứa ký tự điều khiển không hợp lệ.".to_string());
    }

    match platform {
        AutostartPlatform::Windows => {
            if trimmed.contains('"') {
                return Err("Đường dẫn Windows không được chứa dấu ngoặc kép (\").".to_string());
            }
            // Escape '%' as '%%' inside .cmd batch files so env-var expansion cannot trigger.
            let escaped = trimmed.replace('%', "%%");
            let is_gui_binary = trimmed
                .trim_end_matches(['\\', '/'])
                .rsplit(['\\', '/'])
                .next()
                .is_some_and(|n| n.eq_ignore_ascii_case("USBAnToan_v3.exe"));
            let launch_line = if is_gui_binary {
                format!("if exist \"{escaped}\" start \"\" \"{escaped}\" --watch-bg\r\n")
            } else {
                format!("if exist \"{escaped}\" start \"\" /min \"{escaped}\" watch\r\n")
            };
            Ok(format!(
                "@echo off\r\nsetlocal DisableDelayedExpansion\r\nchcp 65001 >nul\r\nREM USB An Toan v3.3 - Auto-Guard user-level startup (zero-admin)\r\n{launch_line}"
            ))
        }
        AutostartPlatform::MacOs => {
            let escaped = xml_escape(trimmed);
            Ok(format!(
                concat!(
                    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n",
                    "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n",
                    "<plist version=\"1.0\">\n",
                    "<dict>\n",
                    "  <key>Label</key>\n",
                    "  <string>vn.usbantoan.guard</string>\n",
                    "  <key>ProgramArguments</key>\n",
                    "  <array>\n",
                    "    <string>{escaped}</string>\n",
                    "    <string>watch</string>\n",
                    "  </array>\n",
                    "  <key>RunAtLoad</key>\n",
                    "  <true/>\n",
                    "  <key>KeepAlive</key>\n",
                    "  <false/>\n",
                    "</dict>\n",
                    "</plist>\n"
                ),
                escaped = escaped
            ))
        }
        AutostartPlatform::Linux => {
            let escaped = xdg_escape_exec_arg(trimmed);
            Ok(format!(
                "[Desktop Entry]\n\
                 Type=Application\n\
                 Version=1.0\n\
                 Name=USB An Toan Auto-Guard\n\
                 Comment=Tu dong quet an toan khi cam USB moi (USB An Toan v3.3)\n\
                 Exec=\"{escaped}\" watch\n\
                 Terminal=false\n\
                 X-GNOME-Autostart-enabled=true\n"
            ))
        }
    }
}

fn xml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    out
}

/// Escape an argument inside double quotes for the XDG Desktop Entry `Exec=` key.
/// Accounts for string-value unescaping (`\\` -> `\`) running prior to `Exec=` quote unescaping.
fn xdg_escape_exec_arg(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str("\\\\\\\\"),
            '"' => out.push_str("\\\\\""),
            '`' => out.push_str("\\\\`"),
            '$' => out.push_str("\\\\$"),
            '%' => out.push_str("%%"),
            other => out.push(other),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn windows_autostart_enable_status_disable_roundtrip() {
        let dir = tempdir().expect("tempdir");
        let exe = Path::new(r"C:\Program Files\USB An Toan\100%Clean\usbat-cli.exe");

        let before = autostart_status_in(AutostartPlatform::Windows, dir.path());
        assert!(before.supported);
        assert!(!before.enabled);
        assert_eq!(before.platform, "windows");

        let enabled = set_autostart_in(AutostartPlatform::Windows, dir.path(), exe, true)
            .expect("enable windows autostart");
        assert!(enabled.enabled);
        let entry = PathBuf::from(enabled.entry_path.as_deref().expect("entry_path"));
        assert!(entry.is_file());
        assert!(entry
            .to_string_lossy()
            .ends_with(WINDOWS_STARTUP_FILENAME));

        let content = fs::read_to_string(&entry).expect("read cmd");
        assert!(content.starts_with("@echo off\r\nsetlocal DisableDelayedExpansion\r\nchcp 65001 >nul\r\n"));
        assert!(content.contains(
            "if exist \"C:\\Program Files\\USB An Toan\\100%%Clean\\usbat-cli.exe\" start \"\" /min \"C:\\Program Files\\USB An Toan\\100%%Clean\\usbat-cli.exe\" watch\r\n"
        ));

        let checked = autostart_status_in(AutostartPlatform::Windows, dir.path());
        assert!(checked.enabled);

        let disabled = set_autostart_in(AutostartPlatform::Windows, dir.path(), exe, false)
            .expect("disable windows autostart");
        assert!(!disabled.enabled);
        assert!(!entry.exists());

        // Idempotent second disable
        let disabled_again = set_autostart_in(AutostartPlatform::Windows, dir.path(), exe, false)
            .expect("disable idempotent");
        assert!(!disabled_again.enabled);

        let after = autostart_status_in(AutostartPlatform::Windows, dir.path());
        assert!(!after.enabled);
    }

    #[test]
    fn windows_autostart_prefers_sibling_gui_watch_bg_without_console() {
        let bin_dir = tempdir().expect("bin tempdir");
        let cli = bin_dir.path().join("usbat-cli.exe");
        let gui = bin_dir.path().join("USBAnToan_v3.exe");
        fs::write(&cli, b"cli").expect("write cli");
        assert_eq!(resolve_windows_autostart_exe(&cli), cli);

        fs::write(&gui, b"gui").expect("write gui");
        let resolved = resolve_windows_autostart_exe(&cli);
        assert_eq!(resolved, gui);

        let content = render_entry_content(AutostartPlatform::Windows, &resolved)
            .expect("render gui autostart");
        assert!(content.starts_with("@echo off\r\nsetlocal DisableDelayedExpansion\r\nchcp 65001 >nul\r\n"));
        assert!(content.contains("if exist \""));
        assert!(content.contains("--watch-bg\r\n"));
        assert!(!content.contains(" /b "));
        assert!(!content.contains(" /min "));
    }

    #[test]
    fn windows_autostart_preserves_exclamation_escapes_percent_and_guards_if_exist() {
        let gui_exe = Path::new(r"C:\Users\Dev!\Tools\USBAnToan_v3.exe");
        let gui_cmd = render_entry_content(AutostartPlatform::Windows, gui_exe)
            .expect("render windows gui cmd with !");
        assert_eq!(
            gui_cmd,
            "@echo off\r\n\
             setlocal DisableDelayedExpansion\r\n\
             chcp 65001 >nul\r\n\
             REM USB An Toan v3.3 - Auto-Guard user-level startup (zero-admin)\r\n\
             if exist \"C:\\Users\\Dev!\\Tools\\USBAnToan_v3.exe\" start \"\" \"C:\\Users\\Dev!\\Tools\\USBAnToan_v3.exe\" --watch-bg\r\n"
        );

        let cli_exe = Path::new(r"C:\Users\Dev!\100%Tools\usbat-cli.exe");
        let cli_cmd = render_entry_content(AutostartPlatform::Windows, cli_exe)
            .expect("render windows cli cmd with ! and %");
        assert_eq!(
            cli_cmd,
            "@echo off\r\n\
             setlocal DisableDelayedExpansion\r\n\
             chcp 65001 >nul\r\n\
             REM USB An Toan v3.3 - Auto-Guard user-level startup (zero-admin)\r\n\
             if exist \"C:\\Users\\Dev!\\100%%Tools\\usbat-cli.exe\" start \"\" /min \"C:\\Users\\Dev!\\100%%Tools\\usbat-cli.exe\" watch\r\n"
        );
    }

    #[test]
    fn macos_autostart_enable_status_disable_roundtrip_and_xml_escape() {
        let dir = tempdir().expect("tempdir");
        let exe = Path::new("/Applications/USB & An <Toan>.app/Contents/MacOS/usbat-cli");

        assert!(!autostart_status_in(AutostartPlatform::MacOs, dir.path()).enabled);

        let enabled = set_autostart_in(AutostartPlatform::MacOs, dir.path(), exe, true)
            .expect("enable macos autostart");
        assert!(enabled.enabled);
        assert_eq!(enabled.platform, "macos");
        let entry = PathBuf::from(enabled.entry_path.as_deref().expect("entry_path"));
        assert!(entry.is_file());
        assert!(entry.to_string_lossy().ends_with(MACOS_PLIST_FILENAME));

        let content = fs::read_to_string(&entry).expect("read plist");
        assert!(content.contains("<string>vn.usbantoan.guard</string>"));
        assert!(content.contains(
            "<string>/Applications/USB &amp; An &lt;Toan&gt;.app/Contents/MacOS/usbat-cli</string>"
        ));
        assert!(content.contains("<string>watch</string>"));
        assert!(content.contains("<key>RunAtLoad</key>\n  <true/>"));
        assert!(content.contains("<key>KeepAlive</key>\n  <false/>"));

        assert!(autostart_status_in(AutostartPlatform::MacOs, dir.path()).enabled);

        let disabled = set_autostart_in(AutostartPlatform::MacOs, dir.path(), exe, false)
            .expect("disable macos autostart");
        assert!(!disabled.enabled);
        assert!(!entry.exists());
        assert!(!autostart_status_in(AutostartPlatform::MacOs, dir.path()).enabled);
    }

    #[test]
    fn linux_autostart_enable_status_disable_roundtrip_and_xdg_escape() {
        let dir = tempdir().expect("tempdir");
        let exe = Path::new("/opt/USB An Toan/$HOME/\"`\\100%/usbat-cli");

        assert!(!autostart_status_in(AutostartPlatform::Linux, dir.path()).enabled);

        let enabled = set_autostart_in(AutostartPlatform::Linux, dir.path(), exe, true)
            .expect("enable linux autostart");
        assert!(enabled.enabled);
        assert_eq!(enabled.platform, "linux");
        let entry = PathBuf::from(enabled.entry_path.as_deref().expect("entry_path"));
        assert!(entry.is_file());
        assert!(entry.to_string_lossy().ends_with(LINUX_DESKTOP_FILENAME));

        let content = fs::read_to_string(&entry).expect("read desktop");
        assert!(content.contains("[Desktop Entry]\n"));
        assert!(content.contains("Type=Application\n"));
        assert!(content.contains(
            "Exec=\"/opt/USB An Toan/\\\\$HOME/\\\\\"\\\\`\\\\\\\\100%%/usbat-cli\" watch\n"
        ));
        assert!(content.contains("Terminal=false\n"));

        assert!(autostart_status_in(AutostartPlatform::Linux, dir.path()).enabled);

        let disabled = set_autostart_in(AutostartPlatform::Linux, dir.path(), exe, false)
            .expect("disable linux autostart");
        assert!(!disabled.enabled);
        assert!(!entry.exists());
        assert!(!autostart_status_in(AutostartPlatform::Linux, dir.path()).enabled);
    }

    #[test]
    fn autostart_rejects_control_characters_in_exe_path() {
        for bad in [
            Path::new("/tmp/usbat-cli\ncalc.exe"),
            Path::new("/tmp/usbat-cli\tcalc.exe"),
            Path::new("/tmp/usbat-cli\x1b[31mcalc.exe"),
            Path::new("/tmp/usbat-cli\rcalc.exe"),
        ] {
            assert!(render_entry_content(AutostartPlatform::Linux, bad).is_err());
            assert!(render_entry_content(AutostartPlatform::MacOs, bad).is_err());
            assert!(render_entry_content(AutostartPlatform::Windows, bad).is_err());
        }

        let bad_quote_win = Path::new("C:\\bad\"path\\usbat-cli.exe");
        assert!(render_entry_content(AutostartPlatform::Windows, bad_quote_win).is_err());
    }

    #[test]
    fn live_autostart_status_is_readonly_and_matches_current_platform() {
        let st = autostart_status();
        assert_eq!(st.platform, current_platform().as_str());
        assert!(!st.detail_vi.is_empty());
    }
}
