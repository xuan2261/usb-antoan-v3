#![cfg_attr(all(windows, not(test)), windows_subsystem = "windows")]

#[cfg_attr(not(windows), allow(dead_code))]
mod formatters;

#[cfg(windows)]
mod win32_ui;

#[derive(Debug, Default, PartialEq, Eq)]
struct LaunchOptions {
    watch_bg: bool,
    elevated_format_drive: Option<char>,
}

fn parse_launch_args<I, S>(args: I) -> LaunchOptions
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut opts = LaunchOptions::default();
    let mut iter = args.into_iter().skip(1);

    while let Some(raw_arg) = iter.next() {
        let arg = raw_arg.as_ref().trim();
        if arg == "--watch-bg" {
            opts.watch_bg = true;
        } else if arg == "--elevated-format" {
            if let Some(val) = iter.next() {
                if let Some(ch) = formatters::parse_typed_drive_letter(val.as_ref()) {
                    opts.elevated_format_drive = Some(ch);
                }
            }
        } else if let Some(val) = arg.strip_prefix("--elevated-format=") {
            if let Some(ch) = formatters::parse_typed_drive_letter(val) {
                opts.elevated_format_drive = Some(ch);
            }
        }
    }

    opts
}

fn main() {
    let opts = parse_launch_args(std::env::args());

    #[cfg(windows)]
    {
        if opts.watch_bg {
            win32_ui::run_watch_bg();
        } else {
            win32_ui::run(opts.elevated_format_drive);
        }
    }

    #[cfg(not(windows))]
    {
        let _ = &opts;
        eprintln!(
            "USB An Toàn v{} ({}, USBAnToan_v3) là ứng dụng giao diện Native Win32 Unicode chỉ chạy trên Windows x64 (Windows 10 LTSC 1809+ / Windows 11).",
            usbat_core::TOOL_VERSION,
            usbat_core::PUBLISHER
        );
        eprintln!(
            "Trên Linux/macOS, hãy dùng `usbat-cli` hoặc biên dịch chéo sang Windows x64 bằng: cargo build --release --target x86_64-pc-windows-gnu"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_launch_args_defaults_and_flags() {
        assert_eq!(
            parse_launch_args(["USBAnToan_v3.exe"]),
            LaunchOptions {
                watch_bg: false,
                elevated_format_drive: None,
            }
        );

        assert_eq!(
            parse_launch_args(["USBAnToan_v3.exe", "--watch-bg"]),
            LaunchOptions {
                watch_bg: true,
                elevated_format_drive: None,
            }
        );

        assert_eq!(
            parse_launch_args(["USBAnToan_v3.exe", "--elevated-format", "e:"]),
            LaunchOptions {
                watch_bg: false,
                elevated_format_drive: Some('E'),
            }
        );

        assert_eq!(
            parse_launch_args(["USBAnToan_v3.exe", "--elevated-format=f:\\"]),
            LaunchOptions {
                watch_bg: false,
                elevated_format_drive: Some('F'),
            }
        );

        assert_eq!(
            parse_launch_args(["USBAnToan_v3.exe", "--elevated-format", "invalid"]),
            LaunchOptions {
                watch_bg: false,
                elevated_format_drive: None,
            }
        );
    }
}
