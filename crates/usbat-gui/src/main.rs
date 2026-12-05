#![cfg_attr(all(windows, not(test)), windows_subsystem = "windows")]

#[cfg_attr(not(windows), allow(dead_code))]
mod formatters;

#[cfg(windows)]
mod win32_ui;

fn main() {
    #[cfg(windows)]
    {
        win32_ui::run();
    }

    #[cfg(not(windows))]
    {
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
