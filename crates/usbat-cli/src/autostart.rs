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

/// Enable or disable user-level autostart for the current OS (zero Admin/root).
pub fn set_autostart(enabled: bool) -> Result<AutostartStatus, String> {
    let platform = current_platform();
    let base_dir = default_base_dir(platform).ok_or_else(|| {
        "Không tìm thấy thư mục cấu hình cá nhân của người dùng (APPDATA/HOME).".to_string()
    })?;
    let exe_path = env::current_exe()
        .map_err(|e| format!("Không thể xác định đường dẫn tệp chạy hiện tại: {e}"))?;
    set_autostart_in(platform, &base_dir, &exe_path, enabled)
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
    if trimmed
        .chars()
        .any(|c| c == '\0' || c == '\r' || c == '\n')
    {
        return Err("Đường dẫn tệp thực thi chứa ký tự điều khiển không hợp lệ.".to_string());
    }

    match platform {
        AutostartPlatform::Windows => {
            if trimmed.contains('"') {
                return Err("Đường dẫn Windows không được chứa dấu ngoặc kép (\").".to_string());
            }
            // Escape '%' as '%%' inside .cmd batch files so env-var expansion cannot trigger.
            let escaped = trimmed.replace('%', "%%");
            Ok(format!(
                "@echo off\r\nREM USB An Toan v3.3 - Auto-Guard user-level startup (zero-admin)\r\nstart \"\" /b \"{escaped}\" watch\r\n"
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
fn xdg_escape_exec_arg(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '`' => out.push_str("\\`"),
            '$' => out.push_str("\\$"),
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
        assert!(content.contains("@echo off\r\n"));
        assert!(content.contains(
            "start \"\" /b \"C:\\Program Files\\USB An Toan\\100%%Clean\\usbat-cli.exe\" watch\r\n"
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
        let exe = Path::new("/opt/USB An Toan/$HOME/100%/usbat-cli");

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
        assert!(content.contains("Exec=\"/opt/USB An Toan/\\$HOME/100%%/usbat-cli\" watch\n"));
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
        let bad_nl = Path::new("/tmp/usbat-cli\ncalc.exe");
        assert!(render_entry_content(AutostartPlatform::Linux, bad_nl).is_err());
        assert!(render_entry_content(AutostartPlatform::MacOs, bad_nl).is_err());
        assert!(render_entry_content(AutostartPlatform::Windows, bad_nl).is_err());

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
