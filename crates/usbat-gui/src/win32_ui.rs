use std::env;
use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::path::PathBuf;
use std::ptr::{null, null_mut};
use std::thread;

use chrono::Local;
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, COLORREF, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, FALSE, HANDLE,
    HWND, LPARAM, LRESULT, RECT, TRUE, WPARAM,
};
use windows_sys::Win32::Graphics::Gdi::{
    BeginPaint, CreateFontW, CreateSolidBrush, DeleteObject, DrawTextW, EndPaint, FillRect,
    InvalidateRect, SelectObject, SetBkColor, SetBkMode, SetTextColor, UpdateWindow,
    CLEARTYPE_QUALITY, CLIP_DEFAULT_PRECIS, DEFAULT_CHARSET, DEFAULT_PITCH, DT_LEFT, DT_NOPREFIX,
    DT_SINGLELINE, DT_VCENTER, DT_WORDBREAK, FF_DONTCARE, FW_BOLD, FW_NORMAL, FW_SEMIBOLD, HBRUSH,
    HDC, HFONT, OPAQUE, OUT_DEFAULT_PRECIS, PAINTSTRUCT, TRANSPARENT,
};
use windows_sys::Win32::System::LibraryLoader::{
    GetModuleHandleW, SetDefaultDllDirectories, LOAD_LIBRARY_SEARCH_SYSTEM32,
};
use windows_sys::Win32::System::Threading::CreateMutexW;
use windows_sys::Win32::UI::Controls::Dialogs::{
    GetOpenFileNameW, GetSaveFileNameW, OFN_FILEMUSTEXIST, OFN_NOCHANGEDIR, OFN_OVERWRITEPROMPT,
    OFN_PATHMUSTEXIST, OPENFILENAMEW,
};
use windows_sys::Win32::UI::Controls::{
    InitCommonControlsEx, BST_CHECKED, EM_REPLACESEL, EM_SETLIMITTEXT, EM_SETSEL,
    ICC_PROGRESS_CLASS, ICC_STANDARD_CLASSES, INITCOMMONCONTROLSEX, PBM_SETPOS, PBM_SETRANGE32,
    PBM_SETSTATE, PBST_ERROR, PBST_NORMAL, PROGRESS_CLASSW,
};
use windows_sys::Win32::UI::HiDpi::{
    GetDpiForWindow, SetProcessDpiAwarenessContext, DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{EnableWindow, SetFocus};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AdjustWindowRectEx, CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW,
    FindWindowW, GetClientRect, GetMessageW, GetSystemMetrics, GetWindowLongPtrW, GetWindowRect,
    GetWindowTextLengthW, GetWindowTextW, IsDialogMessageW, LoadCursorW, LoadImageW, MessageBoxW,
    PostMessageW, PostQuitMessage, RegisterClassExW, SendMessageW, SetForegroundWindow,
    SetWindowLongPtrW, SetWindowPos, SetWindowTextW, ShowWindow, TranslateMessage, BM_GETCHECK,
    BN_CLICKED, BS_AUTOCHECKBOX, BS_DEFPUSHBUTTON, BS_GROUPBOX, BS_PUSHBUTTON, CBN_SELCHANGE,
    CBS_DROPDOWNLIST, CB_ADDSTRING, CB_GETCURSEL, CB_RESETCONTENT, CB_SETCURSEL, CS_HREDRAW,
    CS_VREDRAW, DBT_DEVICEARRIVAL, DBT_DEVICEREMOVECOMPLETE, DBT_DEVNODES_CHANGED, ES_AUTOHSCROLL,
    ES_AUTOVSCROLL, ES_MULTILINE, ES_READONLY, ES_UPPERCASE, GWLP_USERDATA, HICON, HMENU,
    IDC_ARROW, IMAGE_ICON, LR_DEFAULTSIZE, LR_SHARED, MB_ICONERROR, MB_ICONINFORMATION,
    MB_ICONWARNING, MB_OK, MSG, SM_CXSCREEN, SM_CYSCREEN, SWP_NOACTIVATE, SWP_NOZORDER, SW_RESTORE,
    SW_SHOW, WM_APP, WM_CLOSE, WM_COMMAND, WM_CREATE, WM_CTLCOLORSTATIC, WM_DESTROY,
    WM_DEVICECHANGE, WM_DPICHANGED, WM_PAINT, WM_SETFONT, WNDCLASSEXW, WS_BORDER, WS_CAPTION,
    WS_CHILD, WS_CLIPCHILDREN, WS_EX_CLIENTEDGE, WS_EX_DLGMODALFRAME, WS_MINIMIZEBOX,
    WS_OVERLAPPED, WS_POPUP, WS_SYSMENU, WS_TABSTOP, WS_VISIBLE, WS_VSCROLL,
};

use usbat_core::backend::default_backend;
use usbat_core::model::{
    BitLockerConfig, CoreError, DriveInfo, ErrorCode, FormatMode, ProvisionProfile,
    ProvisionRequest, ProvisionResult, StageProgress, VerifyReport, VerifyStatus,
};
use usbat_core::pipeline::{ProvisionPipeline, VerifyEngine};
use usbat_core::safety::{filter_safe_drives, DriveSafetyVerdict, SafetyPolicy};
use usbat_core::validation::{
    generate_data_dir_name, validate_confirmation_drive, validate_data_dir_name,
    validate_volume_label,
};
use usbat_core::TOOL_VERSION;

use crate::formatters::{
    format_confirmation_summary, format_core_error_dialog, format_drive_dropdown_item,
    format_drive_verdict_banner, format_provision_result_text, format_verify_report_text,
    parse_typed_drive_letter, resolve_optional_hex_key, stage_name_vi,
    SECURITY_BOUNDARY_BANNER_VI,
};

// Custom thread-safe application messages posted from background workers to the UI thread.
const WM_APP_PROGRESS: u32 = WM_APP + 1;
const WM_APP_PROVISION_DONE: u32 = WM_APP + 2;
const WM_APP_VERIFY_DONE: u32 = WM_APP + 3;

// Main window control identifiers.
const ID_COMBO_DRIVE: u16 = 1001;
const ID_BTN_REFRESH: u16 = 1002;
const ID_CHK_FIXED_USB: u16 = 1003;
const ID_LBL_VERDICT: u16 = 1004;

const ID_EDIT_LABEL: u16 = 1101;
const ID_EDIT_DATADIR: u16 = 1102;
const ID_BTN_REGEN_DIR: u16 = 1103;
const ID_COMBO_PROFILE: u16 = 1104;
const ID_COMBO_FORMAT: u16 = 1105;
const ID_CHK_BITLOCKER: u16 = 1106;
const ID_EDIT_BL_PATH: u16 = 1107;
const ID_BTN_BL_BROWSE: u16 = 1108;
const ID_EDIT_BL_LAST4: u16 = 1109;
const ID_EDIT_SIGN_KEY: u16 = 1110;
const ID_BTN_SIGN_BROWSE: u16 = 1111;
const ID_EDIT_VERIFY_KEY: u16 = 1112;
const ID_BTN_VERIFY_BROWSE: u16 = 1113;
const ID_CHK_DRY_RUN: u16 = 1114;

const ID_BTN_PROVISION: u16 = 1201;
const ID_BTN_VERIFY: u16 = 1202;
const ID_BTN_CLEAR_LOG: u16 = 1203;

const ID_PROGRESS: u16 = 1301;
const ID_LBL_STAGE: u16 = 1302;
const ID_EDIT_LOG: u16 = 1303;

// Confirmation modal dialog control identifiers.
const ID_DLG_INPUT: u16 = 2001;
const ID_DLG_OK: u16 = 2002;
const ID_DLG_CANCEL: u16 = 2003;

// Window class names and single-instance named mutex (SC-11).
const MAIN_WND_CLASS: &str = "USBAnToan_MainWnd_v3";
const CONFIRM_DLG_CLASS: &str = "USBAnToan_ConfirmDlg_v3";
const SINGLE_INSTANCE_MUTEX: &str = "Global\\USBAnToan_v3_GUI";

struct SingleInstanceGuard(HANDLE);

impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

// Logical DIP window dimensions.
const CLIENT_W: i32 = 840;
const CLIENT_H: i32 = 716;

// Cohesive enterprise-security color palette (COLORREF = 0x00BBGGRR).
const fn rgb(r: u8, g: u8, b: u8) -> COLORREF {
    (r as u32) | ((g as u32) << 8) | ((b as u32) << 16)
}

const CLR_BG_MAIN: COLORREF = rgb(243, 246, 250);
const CLR_HEADER_NAVY: COLORREF = rgb(15, 41, 66);
const CLR_ACCENT_GOLD: COLORREF = rgb(217, 155, 24);
const CLR_BANNER_BG: COLORREF = rgb(255, 248, 230);
const CLR_BANNER_BORDER: COLORREF = rgb(217, 119, 6);
const CLR_BANNER_TEXT: COLORREF = rgb(124, 45, 18);
const CLR_WHITE: COLORREF = rgb(255, 255, 255);
const CLR_SUBTITLE: COLORREF = rgb(191, 219, 254);
const CLR_TEXT_PRIMARY: COLORREF = rgb(17, 24, 39);
const CLR_TEXT_OK: COLORREF = rgb(22, 101, 52);
const CLR_TEXT_WARN: COLORREF = rgb(154, 52, 18);
const CLR_TEXT_DANGER: COLORREF = rgb(185, 28, 28);
const CLR_DANGER_BG: COLORREF = rgb(254, 242, 242);

#[derive(Clone, Copy, PartialEq, Eq)]
enum VerdictTone {
    Neutral,
    Safe,
    Warning,
    Blocked,
}

#[derive(Clone, Copy)]
struct SendHwnd(usize);

impl SendHwnd {
    fn from_hwnd(hwnd: HWND) -> Self {
        Self(hwnd as usize)
    }

    fn as_hwnd(self) -> HWND {
        self.0 as HWND
    }
}

struct AppState {
    hinstance: *mut c_void,
    dpi: u32,
    busy: bool,
    verdict_tone: VerdictTone,
    drives: Vec<(DriveInfo, DriveSafetyVerdict)>,

    // GDI resources owned by main window
    font_title: HFONT,
    font_subtitle: HFONT,
    font_bold: HFONT,
    font_ui: HFONT,
    font_mono: HFONT,
    brush_bg: HBRUSH,
    brush_navy: HBRUSH,
    brush_gold: HBRUSH,
    brush_banner_bg: HBRUSH,
    brush_banner_border: HBRUSH,

    // Control handles
    combo_drive: HWND,
    btn_refresh: HWND,
    chk_fixed_usb: HWND,
    lbl_verdict: HWND,

    edit_label: HWND,
    edit_datadir: HWND,
    btn_regen_dir: HWND,
    combo_profile: HWND,
    combo_format: HWND,
    chk_bitlocker: HWND,
    edit_bl_path: HWND,
    btn_bl_browse: HWND,
    edit_bl_last4: HWND,
    edit_sign_key: HWND,
    btn_sign_browse: HWND,
    edit_verify_key: HWND,
    btn_verify_browse: HWND,
    chk_dry_run: HWND,

    btn_provision: HWND,
    btn_verify: HWND,
    btn_clear_log: HWND,

    progress_bar: HWND,
    lbl_stage: HWND,
    edit_log: HWND,
}

impl AppState {
    fn destroy_gdi(&mut self) {
        unsafe {
            for f in [
                self.font_title,
                self.font_subtitle,
                self.font_bold,
                self.font_ui,
                self.font_mono,
            ] {
                if !f.is_null() {
                    DeleteObject(f);
                }
            }
            for b in [
                self.brush_bg,
                self.brush_navy,
                self.brush_gold,
                self.brush_banner_bg,
                self.brush_banner_border,
            ] {
                if !b.is_null() {
                    DeleteObject(b);
                }
            }
        }
    }
}

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

#[inline]
fn loword(val: usize) -> u16 {
    (val & 0xFFFF) as u16
}

#[inline]
fn hiword(val: usize) -> u16 {
    ((val >> 16) & 0xFFFF) as u16
}

#[inline]
fn scale(px: i32, dpi: u32) -> i32 {
    (px * dpi as i32 + 48) / 96
}

unsafe fn create_font(face: &str, px_96: i32, weight: u32, dpi: u32) -> HFONT {
    let face_w = to_wide(face);
    CreateFontW(
        -scale(px_96, dpi),
        0,
        0,
        0,
        weight as i32,
        0,
        0,
        0,
        DEFAULT_CHARSET as u32,
        OUT_DEFAULT_PRECIS as u32,
        CLIP_DEFAULT_PRECIS as u32,
        CLEARTYPE_QUALITY as u32,
        (DEFAULT_PITCH | FF_DONTCARE) as u32,
        face_w.as_ptr(),
    )
}

unsafe fn set_font(hwnd: HWND, font: HFONT) {
    SendMessageW(hwnd, WM_SETFONT, font as WPARAM, 1);
}

unsafe fn set_text(hwnd: HWND, text: &str) {
    let w = to_wide(text);
    SetWindowTextW(hwnd, w.as_ptr());
}

unsafe fn get_text(hwnd: HWND) -> String {
    let len = GetWindowTextLengthW(hwnd);
    if len <= 0 {
        return String::new();
    }
    let mut buf = vec![0u16; (len + 1) as usize];
    let read = GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32);
    String::from_utf16_lossy(&buf[..read.max(0) as usize])
}

unsafe fn is_checked(hwnd: HWND) -> bool {
    SendMessageW(hwnd, BM_GETCHECK, 0, 0) as u32 == BST_CHECKED
}

unsafe fn combo_index(hwnd: HWND) -> Option<usize> {
    let idx = SendMessageW(hwnd, CB_GETCURSEL, 0, 0);
    if idx >= 0 {
        Some(idx as usize)
    } else {
        None
    }
}

unsafe fn combo_add(hwnd: HWND, text: &str) {
    let w = to_wide(text);
    SendMessageW(hwnd, CB_ADDSTRING, 0, w.as_ptr() as LPARAM);
}

unsafe fn show_msg(parent: HWND, title: &str, body: &str, flags: u32) {
    let t = to_wide(title);
    let b = to_wide(body);
    MessageBoxW(parent, b.as_ptr(), t.as_ptr(), flags);
}

unsafe fn append_log(state: &AppState, line: &str) {
    let ts = Local::now().format("%H:%M:%S");
    let formatted = format!("[{ts}] {line}\r\n");
    let len = GetWindowTextLengthW(state.edit_log);
    SendMessageW(state.edit_log, EM_SETSEL, len as WPARAM, len as LPARAM);
    let w = to_wide(&formatted);
    SendMessageW(state.edit_log, EM_REPLACESEL, 0, w.as_ptr() as LPARAM);
}

unsafe fn make_control(
    ex_style: u32,
    class_name: &str,
    text: &str,
    style: u32,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    parent: HWND,
    id: u16,
    hinstance: *mut c_void,
    dpi: u32,
    font: HFONT,
) -> HWND {
    let cls_w = to_wide(class_name);
    let txt_w = to_wide(text);
    let hwnd = CreateWindowExW(
        ex_style,
        cls_w.as_ptr(),
        txt_w.as_ptr(),
        style,
        scale(x, dpi),
        scale(y, dpi),
        scale(w, dpi),
        scale(h, dpi),
        parent,
        id as usize as HMENU,
        hinstance,
        null(),
    );
    if !hwnd.is_null() && !font.is_null() {
        set_font(hwnd, font);
    }
    hwnd
}

pub fn run() {
    unsafe {
        // Restrict DLL search path to System32 to block DLL search-order hijacking.
        let _ = SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);

        // Enforce single GUI instance via Global named mutex (SC-11) to prevent concurrent USB mutation.
        let mutex_name = to_wide(SINGLE_INSTANCE_MUTEX);
        let mutex_handle = CreateMutexW(null(), FALSE, mutex_name.as_ptr());
        let mutex_err = GetLastError();
        let class_name = to_wide(MAIN_WND_CLASS);

        if (!mutex_handle.is_null() && mutex_err == ERROR_ALREADY_EXISTS)
            || (mutex_handle.is_null() && mutex_err == ERROR_ACCESS_DENIED)
        {
            if !mutex_handle.is_null() {
                CloseHandle(mutex_handle);
            }
            let existing = FindWindowW(class_name.as_ptr(), null());
            if !existing.is_null() {
                ShowWindow(existing, SW_RESTORE);
                SetForegroundWindow(existing);
            }
            show_msg(
                existing,
                &format!("USB An Toàn v{TOOL_VERSION} — Đang chạy"),
                &format!(
                    "Một phiên bản USB An Toàn v{TOOL_VERSION} khác đang hoạt động trên hệ thống.\r\nKhông cho phép mở đồng thời hai phiên cấp phát để tránh xung đột khóa và hỏng phân vùng USB."
                ),
                MB_OK | MB_ICONWARNING,
            );
            return;
        }
        let _instance_guard = SingleInstanceGuard(mutex_handle);

        // Ensure PerMonitorV2 DPI awareness even if invoked without manifest in debug runs.
        SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);

        let icc = INITCOMMONCONTROLSEX {
            dwSize: size_of::<INITCOMMONCONTROLSEX>() as u32,
            dwICC: ICC_STANDARD_CLASSES | ICC_PROGRESS_CLASS,
        };
        InitCommonControlsEx(&icc);

        let hinstance = GetModuleHandleW(null());
        let title = to_wide(&format!(
            "USB An Toàn v{TOOL_VERSION} — Cấp phát & Giám định"
        ));

        let app_icon = LoadImageW(
            hinstance,
            1usize as *const u16,
            IMAGE_ICON,
            0,
            0,
            LR_DEFAULTSIZE | LR_SHARED,
        ) as HICON;

        let brush_bg = CreateSolidBrush(CLR_BG_MAIN);

        let wc = WNDCLASSEXW {
            cbSize: size_of::<WNDCLASSEXW>() as u32,
            style: CS_HREDRAW | CS_VREDRAW,
            lpfnWndProc: Some(main_wnd_proc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinstance,
            hIcon: app_icon,
            hCursor: LoadCursorW(null_mut(), IDC_ARROW),
            hbrBackground: brush_bg,
            lpszMenuName: null(),
            lpszClassName: class_name.as_ptr(),
            hIconSm: app_icon,
        };

        if RegisterClassExW(&wc) == 0 {
            DeleteObject(brush_bg);
            return;
        }

        let style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_CLIPCHILDREN;
        let mut rect = RECT {
            left: 0,
            top: 0,
            right: CLIENT_W,
            bottom: CLIENT_H,
        };
        AdjustWindowRectEx(&mut rect, style, FALSE, 0);
        let win_w = rect.right - rect.left;
        let win_h = rect.bottom - rect.top;

        let screen_w = GetSystemMetrics(SM_CXSCREEN);
        let screen_h = GetSystemMetrics(SM_CYSCREEN);
        let pos_x = ((screen_w - win_w) / 2).max(24);
        let pos_y = ((screen_h - win_h) / 2).max(24);

        let hwnd = CreateWindowExW(
            0,
            class_name.as_ptr(),
            title.as_ptr(),
            style,
            pos_x,
            pos_y,
            win_w,
            win_h,
            null_mut(),
            null_mut(),
            hinstance,
            null(),
        );

        if hwnd.is_null() {
            DeleteObject(brush_bg);
            return;
        }

        // Adjust outer size cleanly for actual monitor DPI (> 96 DPI HiDPI displays).
        let actual_dpi = GetDpiForWindow(hwnd);
        if actual_dpi > 96 {
            let mut dpi_rect = RECT {
                left: 0,
                top: 0,
                right: scale(CLIENT_W, actual_dpi),
                bottom: scale(CLIENT_H, actual_dpi),
            };
            AdjustWindowRectEx(&mut dpi_rect, style, FALSE, 0);
            let dw = dpi_rect.right - dpi_rect.left;
            let dh = dpi_rect.bottom - dpi_rect.top;
            let dx = ((screen_w - dw) / 2).max(16);
            let dy = ((screen_h - dh) / 2).max(16);
            SetWindowPos(hwnd, null_mut(), dx, dy, dw, dh, SWP_NOZORDER | SWP_NOACTIVATE);
        }

        ShowWindow(hwnd, SW_SHOW);
        UpdateWindow(hwnd);

        let mut msg: MSG = zeroed();
        while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
            if IsDialogMessageW(hwnd, &msg) == 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
    }
}

unsafe fn get_state_mut(hwnd: HWND) -> Option<&'static mut AppState> {
    let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut AppState;
    if ptr.is_null() {
        None
    } else {
        Some(&mut *ptr)
    }
}

unsafe fn init_main_window(hwnd: HWND) {
    let hinstance = GetModuleHandleW(null());
    let dpi = GetDpiForWindow(hwnd).max(96);

    let font_title = create_font("Segoe UI", 18, FW_BOLD, dpi);
    let font_subtitle = create_font("Segoe UI", 12, FW_NORMAL, dpi);
    let font_bold = create_font("Segoe UI", 13, FW_SEMIBOLD, dpi);
    let font_ui = create_font("Segoe UI", 13, FW_NORMAL, dpi);
    let font_mono = create_font("Consolas", 12, FW_NORMAL, dpi);

    let brush_bg = CreateSolidBrush(CLR_BG_MAIN);
    let brush_navy = CreateSolidBrush(CLR_HEADER_NAVY);
    let brush_gold = CreateSolidBrush(CLR_ACCENT_GOLD);
    let brush_banner_bg = CreateSolidBrush(CLR_BANNER_BG);
    let brush_banner_border = CreateSolidBrush(CLR_BANNER_BORDER);

    // Section 1: USB Target Device & Safety Guard (y: 118..214)
    make_control(
        0,
        "BUTTON",
        " 1. Thiết bị USB mục tiêu (Pre-Flight Drive Safety Guard) ",
        WS_CHILD | WS_VISIBLE | BS_GROUPBOX as u32,
        16,
        118,
        808,
        96,
        hwnd,
        0,
        hinstance,
        dpi,
        font_bold,
    );

    let combo_drive = make_control(
        0,
        "COMBOBOX",
        "",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | WS_VSCROLL | CBS_DROPDOWNLIST as u32,
        30,
        142,
        556,
        240,
        hwnd,
        ID_COMBO_DRIVE,
        hinstance,
        dpi,
        font_ui,
    );

    let btn_refresh = make_control(
        0,
        "BUTTON",
        "Làm mới",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON as u32,
        596,
        141,
        92,
        26,
        hwnd,
        ID_BTN_REFRESH,
        hinstance,
        dpi,
        font_ui,
    );

    let chk_fixed_usb = make_control(
        0,
        "BUTTON",
        "Cho phép Fixed-USB",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX as u32,
        696,
        144,
        120,
        22,
        hwnd,
        ID_CHK_FIXED_USB,
        hinstance,
        dpi,
        font_ui,
    );

    let lbl_verdict = make_control(
        0,
        "STATIC",
        "Đang quét danh sách ổ đĩa USB...",
        WS_CHILD | WS_VISIBLE,
        30,
        176,
        782,
        30,
        hwnd,
        ID_LBL_VERDICT,
        hinstance,
        dpi,
        font_bold,
    );

    // Section 2: Provisioning & Verification Configuration (y: 222..416)
    make_control(
        0,
        "BUTTON",
        " 2. Cấu hình Cấp phát, Cứng hóa & Khóa kiểm định ",
        WS_CHILD | WS_VISIBLE | BS_GROUPBOX as u32,
        16,
        222,
        808,
        194,
        hwnd,
        0,
        hinstance,
        dpi,
        font_bold,
    );

    // Row 1: Volume Label + Data Dir + Regenerate
    make_control(
        0,
        "STATIC",
        "Nhãn volume NTFS:",
        WS_CHILD | WS_VISIBLE,
        30,
        248,
        126,
        20,
        hwnd,
        0,
        hinstance,
        dpi,
        font_ui,
    );
    let edit_label = make_control(
        WS_EX_CLIENTEDGE,
        "EDIT",
        "USB_ANTOAN",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL as u32,
        160,
        245,
        206,
        24,
        hwnd,
        ID_EDIT_LABEL,
        hinstance,
        dpi,
        font_ui,
    );
    SendMessageW(edit_label, EM_SETLIMITTEXT, 32, 0);

    make_control(
        0,
        "STATIC",
        "Thư mục dữ liệu:",
        WS_CHILD | WS_VISIBLE,
        384,
        248,
        112,
        20,
        hwnd,
        0,
        hinstance,
        dpi,
        font_ui,
    );
    let initial_data_dir = generate_data_dir_name();
    let edit_datadir = make_control(
        WS_EX_CLIENTEDGE,
        "EDIT",
        &initial_data_dir,
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL as u32,
        500,
        245,
        198,
        24,
        hwnd,
        ID_EDIT_DATADIR,
        hinstance,
        dpi,
        font_mono,
    );
    let btn_regen_dir = make_control(
        0,
        "BUTTON",
        "Tạo ngẫu nhiên",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON as u32,
        706,
        244,
        106,
        26,
        hwnd,
        ID_BTN_REGEN_DIR,
        hinstance,
        dpi,
        font_ui,
    );

    // Row 2: Profile + Format Mode
    make_control(
        0,
        "STATIC",
        "Hồ sơ bảo vệ ACL:",
        WS_CHILD | WS_VISIBLE,
        30,
        282,
        126,
        20,
        hwnd,
        0,
        hinstance,
        dpi,
        font_ui,
    );
    let combo_profile = make_control(
        0,
        "COMBOBOX",
        "",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | CBS_DROPDOWNLIST as u32,
        160,
        279,
        262,
        160,
        hwnd,
        ID_COMBO_PROFILE,
        hinstance,
        dpi,
        font_ui,
    );
    combo_add(combo_profile, "Data-Only No-Exec (Mặc định)");
    combo_add(combo_profile, "Standard Writable");
    combo_add(combo_profile, "Read-Only Distribution");
    SendMessageW(combo_profile, CB_SETCURSEL, 0, 0);

    make_control(
        0,
        "STATIC",
        "Chế độ định dạng:",
        WS_CHILD | WS_VISIBLE,
        438,
        282,
        118,
        20,
        hwnd,
        0,
        hinstance,
        dpi,
        font_ui,
    );
    let combo_format = make_control(
        0,
        "COMBOBOX",
        "",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | CBS_DROPDOWNLIST as u32,
        560,
        279,
        252,
        140,
        hwnd,
        ID_COMBO_FORMAT,
        hinstance,
        dpi,
        font_ui,
    );
    combo_add(combo_format, "Định dạng nhanh (~15s)");
    combo_add(combo_format, "Xóa trắng 1-Pass Zero-Fill");
    SendMessageW(combo_format, CB_SETCURSEL, 0, 0);

    // Row 3: BitLocker To Go + Recovery Key Path
    let chk_bitlocker = make_control(
        0,
        "BUTTON",
        "Bật BitLocker To Go (XTS-AES-256)",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX as u32,
        30,
        316,
        244,
        22,
        hwnd,
        ID_CHK_BITLOCKER,
        hinstance,
        dpi,
        font_bold,
    );
    make_control(
        0,
        "STATIC",
        "Lưu phiếu Recovery:",
        WS_CHILD | WS_VISIBLE,
        286,
        317,
        126,
        20,
        hwnd,
        0,
        hinstance,
        dpi,
        font_ui,
    );
    let edit_bl_path = make_control(
        WS_EX_CLIENTEDGE,
        "EDIT",
        "",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL as u32,
        416,
        314,
        282,
        24,
        hwnd,
        ID_EDIT_BL_PATH,
        hinstance,
        dpi,
        font_ui,
    );
    let btn_bl_browse = make_control(
        0,
        "BUTTON",
        "Chọn nơi lưu...",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON as u32,
        706,
        313,
        106,
        26,
        hwnd,
        ID_BTN_BL_BROWSE,
        hinstance,
        dpi,
        font_ui,
    );
    EnableWindow(edit_bl_path, FALSE);
    EnableWindow(btn_bl_browse, FALSE);

    // Row 4: Recovery Last-4 + Ed25519 Signing Key File
    make_control(
        0,
        "STATIC",
        "Xác nhận 4 số cuối:",
        WS_CHILD | WS_VISIBLE,
        30,
        350,
        126,
        20,
        hwnd,
        0,
        hinstance,
        dpi,
        font_ui,
    );
    let edit_bl_last4 = make_control(
        WS_EX_CLIENTEDGE,
        "EDIT",
        "",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL as u32,
        160,
        347,
        108,
        24,
        hwnd,
        ID_EDIT_BL_LAST4,
        hinstance,
        dpi,
        font_mono,
    );
    SendMessageW(edit_bl_last4, EM_SETLIMITTEXT, 8, 0);
    EnableWindow(edit_bl_last4, FALSE);

    make_control(
        0,
        "STATIC",
        "Khóa ký Ed25519 (.key):",
        WS_CHILD | WS_VISIBLE,
        286,
        350,
        144,
        20,
        hwnd,
        0,
        hinstance,
        dpi,
        font_ui,
    );
    let edit_sign_key = make_control(
        WS_EX_CLIENTEDGE,
        "EDIT",
        "",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL as u32,
        434,
        347,
        264,
        24,
        hwnd,
        ID_EDIT_SIGN_KEY,
        hinstance,
        dpi,
        font_ui,
    );
    let btn_sign_browse = make_control(
        0,
        "BUTTON",
        "Chọn tệp...",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON as u32,
        706,
        346,
        106,
        26,
        hwnd,
        ID_BTN_SIGN_BROWSE,
        hinstance,
        dpi,
        font_ui,
    );

    // Row 5: Verification Public Key + Dry-Run
    make_control(
        0,
        "STATIC",
        "Khóa kiểm định (.pub / hex):",
        WS_CHILD | WS_VISIBLE,
        30,
        384,
        172,
        20,
        hwnd,
        0,
        hinstance,
        dpi,
        font_ui,
    );
    let edit_verify_key = make_control(
        WS_EX_CLIENTEDGE,
        "EDIT",
        "",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL as u32,
        206,
        381,
        340,
        24,
        hwnd,
        ID_EDIT_VERIFY_KEY,
        hinstance,
        dpi,
        font_ui,
    );
    let btn_verify_browse = make_control(
        0,
        "BUTTON",
        "Chọn khóa...",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON as u32,
        554,
        380,
        96,
        26,
        hwnd,
        ID_BTN_VERIFY_BROWSE,
        hinstance,
        dpi,
        font_ui,
    );
    let chk_dry_run = make_control(
        0,
        "BUTTON",
        "Giả lập (Dry-Run)",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX as u32,
        664,
        383,
        148,
        22,
        hwnd,
        ID_CHK_DRY_RUN,
        hinstance,
        dpi,
        font_ui,
    );

    // Action Buttons Row (y: 424..460)
    let btn_provision = make_control(
        0,
        "BUTTON",
        "Cấp phát USB An Toàn",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON as u32,
        16,
        424,
        226,
        36,
        hwnd,
        ID_BTN_PROVISION,
        hinstance,
        dpi,
        font_bold,
    );

    let btn_verify = make_control(
        0,
        "BUTTON",
        "Kiểm tra USB (Verify)",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON as u32,
        254,
        424,
        214,
        36,
        hwnd,
        ID_BTN_VERIFY,
        hinstance,
        dpi,
        font_bold,
    );

    let btn_clear_log = make_control(
        0,
        "BUTTON",
        "Xóa nhật ký",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON as u32,
        712,
        427,
        112,
        30,
        hwnd,
        ID_BTN_CLEAR_LOG,
        hinstance,
        dpi,
        font_ui,
    );

    // Section 3: Progress & Live Log Panel (y: 468..702)
    make_control(
        0,
        "BUTTON",
        " 3. Tiến trình thực thi & Nhật ký giám định ",
        WS_CHILD | WS_VISIBLE | BS_GROUPBOX as u32,
        16,
        468,
        808,
        234,
        hwnd,
        0,
        hinstance,
        dpi,
        font_bold,
    );

    let progress_bar = CreateWindowExW(
        0,
        PROGRESS_CLASSW,
        null(),
        WS_CHILD | WS_VISIBLE,
        scale(30, dpi),
        scale(492, dpi),
        scale(782, dpi),
        scale(20, dpi),
        hwnd,
        ID_PROGRESS as usize as HMENU,
        hinstance,
        null(),
    );
    SendMessageW(progress_bar, PBM_SETRANGE32, 0, 100);
    SendMessageW(progress_bar, PBM_SETPOS, 0, 0);

    let lbl_stage = make_control(
        0,
        "STATIC",
        "Sẵn sàng — Chọn thiết bị USB để cấp phát hoặc nhấn \"Kiểm tra USB (Verify)\".",
        WS_CHILD | WS_VISIBLE,
        30,
        518,
        782,
        20,
        hwnd,
        ID_LBL_STAGE,
        hinstance,
        dpi,
        font_bold,
    );

    let edit_log = make_control(
        WS_EX_CLIENTEDGE,
        "EDIT",
        "",
        WS_CHILD
            | WS_VISIBLE
            | WS_VSCROLL
            | WS_BORDER
            | ES_MULTILINE as u32
            | ES_READONLY as u32
            | ES_AUTOVSCROLL as u32,
        30,
        542,
        782,
        148,
        hwnd,
        ID_EDIT_LOG,
        hinstance,
        dpi,
        font_mono,
    );

    let state = Box::new(AppState {
        hinstance,
        dpi,
        busy: false,
        verdict_tone: VerdictTone::Neutral,
        drives: Vec::new(),
        font_title,
        font_subtitle,
        font_bold,
        font_ui,
        font_mono,
        brush_bg,
        brush_navy,
        brush_gold,
        brush_banner_bg,
        brush_banner_border,
        combo_drive,
        btn_refresh,
        chk_fixed_usb,
        lbl_verdict,
        edit_label,
        edit_datadir,
        btn_regen_dir,
        combo_profile,
        combo_format,
        chk_bitlocker,
        edit_bl_path,
        btn_bl_browse,
        edit_bl_last4,
        edit_sign_key,
        btn_sign_browse,
        edit_verify_key,
        btn_verify_browse,
        chk_dry_run,
        btn_provision,
        btn_verify,
        btn_clear_log,
        progress_bar,
        lbl_stage,
        edit_log,
    });

    let state_ptr = Box::into_raw(state);
    SetWindowLongPtrW(hwnd, GWLP_USERDATA, state_ptr as isize);

    let st = &mut *state_ptr;
    append_log(
        st,
        &format!(
            "Khởi chạy USB An Toàn v{TOOL_VERSION} (Native Win32 Unicode, PerMonitorV2)."
        ),
    );
    refresh_drives(hwnd, st);
}

unsafe fn set_controls_busy(state: &mut AppState, busy: bool) {
    state.busy = busy;
    let en = if busy { FALSE } else { TRUE };
    for h in [
        state.combo_drive,
        state.btn_refresh,
        state.chk_fixed_usb,
        state.edit_label,
        state.edit_datadir,
        state.btn_regen_dir,
        state.combo_profile,
        state.combo_format,
        state.chk_bitlocker,
        state.edit_sign_key,
        state.btn_sign_browse,
        state.edit_verify_key,
        state.btn_verify_browse,
        state.chk_dry_run,
        state.btn_verify,
        state.btn_clear_log,
    ] {
        EnableWindow(h, en);
    }

    let bl_en = if !busy && is_checked(state.chk_bitlocker) {
        TRUE
    } else {
        FALSE
    };
    EnableWindow(state.edit_bl_path, bl_en);
    EnableWindow(state.btn_bl_browse, bl_en);
    EnableWindow(state.edit_bl_last4, bl_en);

    if busy {
        EnableWindow(state.btn_provision, FALSE);
    } else {
        update_selected_drive_status(state);
    }
}

unsafe fn refresh_drives(hwnd: HWND, state: &mut AppState) {
    let prev_letter = combo_index(state.combo_drive)
        .and_then(|idx| state.drives.get(idx))
        .map(|(d, _)| d.drive_letter);

    SendMessageW(state.combo_drive, CB_RESETCONTENT, 0, 0);
    state.drives.clear();

    let backend = default_backend();
    let allow_fixed = is_checked(state.chk_fixed_usb);
    let mut policy = SafetyPolicy::default();
    policy.allow_fixed_usb_override = allow_fixed;

    match backend.enumerate_drives() {
        Ok(list) => {
            let evaluated = filter_safe_drives(&list, &policy);
            let mut restore_idx: Option<usize> = None;
            let mut first_allowed_idx: Option<usize> = None;

            for (i, (drive, verdict)) in evaluated.iter().enumerate() {
                let label = format_drive_dropdown_item(drive, verdict);
                combo_add(state.combo_drive, &label);
                if Some(drive.drive_letter) == prev_letter {
                    restore_idx = Some(i);
                }
                if first_allowed_idx.is_none()
                    && matches!(verdict, DriveSafetyVerdict::Allowed { .. })
                {
                    first_allowed_idx = Some(i);
                }
            }
            state.drives = evaluated;

            if !state.drives.is_empty() {
                let pick = restore_idx.or(first_allowed_idx).unwrap_or(0);
                SendMessageW(state.combo_drive, CB_SETCURSEL, pick as WPARAM, 0);
                append_log(
                    state,
                    &format!("Đã quét {} thiết bị lưu trữ khả dụng.", state.drives.len()),
                );
            } else {
                append_log(state, "Không phát hiện thiết bị USB nào đang kết nối.");
            }
        }
        Err(err) => {
            append_log(state, &format!("[LỖI] Không thể liệt kê ổ đĩa: {err}"));
            set_text(
                state.lbl_verdict,
                &format!("Lỗi quét thiết bị lưu trữ: {err}"),
            );
            state.verdict_tone = VerdictTone::Blocked;
        }
    }

    update_selected_drive_status(state);
    InvalidateRect(hwnd, null(), FALSE);
}

unsafe fn update_selected_drive_status(state: &mut AppState) {
    let Some(idx) = combo_index(state.combo_drive) else {
        set_text(
            state.lbl_verdict,
            "Chưa có thiết bị USB — Hãy cắm USB và nhấn \"Làm mới\".",
        );
        state.verdict_tone = VerdictTone::Neutral;
        EnableWindow(state.btn_provision, FALSE);
        EnableWindow(state.btn_verify, FALSE);
        InvalidateRect(state.lbl_verdict, null(), TRUE);
        return;
    };

    let Some((drive, verdict)) = state.drives.get(idx) else {
        return;
    };

    let text = format_drive_verdict_banner(drive, verdict);
    set_text(state.lbl_verdict, &text);

    match verdict {
        DriveSafetyVerdict::Allowed { warnings } => {
            state.verdict_tone = if warnings.is_empty() {
                VerdictTone::Safe
            } else {
                VerdictTone::Warning
            };
            EnableWindow(state.btn_provision, if state.busy { FALSE } else { TRUE });
        }
        DriveSafetyVerdict::Blocked { .. } => {
            state.verdict_tone = VerdictTone::Blocked;
            EnableWindow(state.btn_provision, FALSE);
        }
    }
    EnableWindow(state.btn_verify, if state.busy { FALSE } else { TRUE });
    InvalidateRect(state.lbl_verdict, null(), TRUE);
}

unsafe fn browse_open_file(parent: HWND, title: &str, filter: &[u16]) -> Option<String> {
    let mut file_buf = vec![0u16; 520];
    let title_w = to_wide(title);
    let mut ofn: OPENFILENAMEW = zeroed();
    ofn.lStructSize = size_of::<OPENFILENAMEW>() as u32;
    ofn.hwndOwner = parent;
    ofn.lpstrFilter = filter.as_ptr();
    ofn.lpstrFile = file_buf.as_mut_ptr();
    ofn.nMaxFile = file_buf.len() as u32;
    ofn.lpstrTitle = title_w.as_ptr();
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;

    if GetOpenFileNameW(&mut ofn) != 0 {
        let end = file_buf.iter().position(|&c| c == 0).unwrap_or(file_buf.len());
        Some(String::from_utf16_lossy(&file_buf[..end]))
    } else {
        None
    }
}

unsafe fn browse_save_file(parent: HWND, title: &str, default_name: &str, filter: &[u16]) -> Option<String> {
    let mut file_buf = vec![0u16; 520];
    let def_w = to_wide(default_name);
    let copy_len = def_w.len().min(file_buf.len());
    file_buf[..copy_len].copy_from_slice(&def_w[..copy_len]);

    let title_w = to_wide(title);
    let ext_w = to_wide("txt");
    let mut ofn: OPENFILENAMEW = zeroed();
    ofn.lStructSize = size_of::<OPENFILENAMEW>() as u32;
    ofn.hwndOwner = parent;
    ofn.lpstrFilter = filter.as_ptr();
    ofn.lpstrFile = file_buf.as_mut_ptr();
    ofn.nMaxFile = file_buf.len() as u32;
    ofn.lpstrTitle = title_w.as_ptr();
    ofn.lpstrDefExt = ext_w.as_ptr();
    ofn.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;

    if GetSaveFileNameW(&mut ofn) != 0 {
        let end = file_buf.iter().position(|&c| c == 0).unwrap_or(file_buf.len());
        Some(String::from_utf16_lossy(&file_buf[..end]))
    } else {
        None
    }
}

fn filter_key_files() -> Vec<u16> {
    "Khóa Ed25519 (*.key;*.pub;*.txt)\0*.key;*.pub;*.txt\0Tất cả tệp (*.*)\0*.*\0\0"
        .encode_utf16()
        .collect()
}

fn filter_txt_files() -> Vec<u16> {
    "Phiếu Recovery Key (*.txt)\0*.txt\0Tất cả tệp (*.*)\0*.*\0\0"
        .encode_utf16()
        .collect()
}

fn default_audit_log_path() -> Option<PathBuf> {
    let base = env::var_os("ProgramData")
        .map(PathBuf::from)
        .unwrap_or_else(env::temp_dir);
    let dir = base.join("USBAnToan").join("Logs");
    if std::fs::create_dir_all(&dir).is_ok() {
        Some(dir.join("audit.jsonl"))
    } else {
        None
    }
}

fn selected_profile(hwnd: HWND) -> ProvisionProfile {
    unsafe {
        match combo_index(hwnd).unwrap_or(0) {
            1 => ProvisionProfile::StandardWritable,
            2 => ProvisionProfile::ReadOnlyDistribution,
            _ => ProvisionProfile::DataOnlyNoExec,
        }
    }
}

fn selected_format_mode(hwnd: HWND) -> FormatMode {
    unsafe {
        match combo_index(hwnd).unwrap_or(0) {
            1 => FormatMode::SecureZeroFillNtfs,
            _ => FormatMode::QuickNtfs,
        }
    }
}

unsafe fn start_provision_flow(hwnd: HWND, state: &mut AppState) {
    if state.busy {
        return;
    }

    let Some(idx) = combo_index(state.combo_drive) else {
        show_msg(
            hwnd,
            "Chưa chọn thiết bị",
            "Vui lòng cắm và chọn thiết bị USB mục tiêu trước khi cấp phát.",
            MB_OK | MB_ICONWARNING,
        );
        return;
    };

    let (drive, verdict) = state.drives[idx].clone();
    if let DriveSafetyVerdict::Blocked { reasons } = &verdict {
        show_msg(
            hwnd,
            "Thiết bị bị chặn bởi Safety Guard",
            &format!(
                "Không thể cấp phát ổ đĩa {}:\r\n• {}",
                drive.drive_letter,
                reasons.join("\r\n• ")
            ),
            MB_OK | MB_ICONERROR,
        );
        return;
    }

    let volume_label = get_text(state.edit_label).trim().to_string();
    if let Err(err) = validate_volume_label(&volume_label) {
        show_msg(
            hwnd,
            "Nhãn volume không hợp lệ",
            &format!("Nhãn volume NTFS không hợp lệ: {err}"),
            MB_OK | MB_ICONERROR,
        );
        return;
    }

    let data_dir_name = get_text(state.edit_datadir).trim().to_string();
    if let Err(err) = validate_data_dir_name(&data_dir_name) {
        show_msg(
            hwnd,
            "Tên thư mục dữ liệu không hợp lệ",
            &format!("Tên thư mục DATA_* không hợp lệ: {err}"),
            MB_OK | MB_ICONERROR,
        );
        return;
    }

    let signing_key_input = get_text(state.edit_sign_key);
    let signing_key_hex = match resolve_optional_hex_key(&signing_key_input, "Khóa ký Ed25519") {
        Ok(k) => k,
        Err(err) => {
            show_msg(hwnd, "Lỗi khóa ký số", &err, MB_OK | MB_ICONERROR);
            return;
        }
    };

    let profile = selected_profile(state.combo_profile);
    let format_mode = selected_format_mode(state.combo_format);
    let allow_fixed_usb = is_checked(state.chk_fixed_usb);
    let dry_run = is_checked(state.chk_dry_run);
    let bitlocker_enabled = is_checked(state.chk_bitlocker);

    let bitlocker = if bitlocker_enabled {
        let rec_path = get_text(state.edit_bl_path).trim().to_string();
        if rec_path.is_empty() {
            show_msg(
                hwnd,
                "Thiếu đường dẫn phiếu Recovery Key",
                "Khi bật BitLocker To Go, bắt buộc phải chọn đường dẫn lưu phiếu khóa phục hồi Recovery Key (ERR-13).",
                MB_OK | MB_ICONWARNING,
            );
            return;
        }
        let last4 = get_text(state.edit_bl_last4).trim().to_string();
        Some(BitLockerConfig {
            enabled: true,
            used_space_only: true,
            passphrase: None,
            recovery_key_saved_path: Some(rec_path),
            recovery_key_confirmed_last4: if last4.is_empty() { None } else { Some(last4) },
        })
    } else {
        None
    };

    // Mandatory 2-Step Destructive Confirmation Dialog requiring explicit drive-letter typing!
    let summary = format_confirmation_summary(
        &drive,
        &verdict,
        &volume_label,
        &data_dir_name,
        profile,
        format_mode,
        bitlocker_enabled,
        dry_run,
    );

    let Some(confirmed_drive_letter) =
        show_destructive_confirm_dialog(hwnd, state, drive.drive_letter, &summary)
    else {
        append_log(
            state,
            &format!("Người vận hành đã hủy xác nhận cấp phát ổ đĩa {}:", drive.drive_letter),
        );
        return;
    };

    let operator_id = env::var("USERNAME").unwrap_or_else(|_| "operator".to_string());
    let workstation_name = env::var("COMPUTERNAME").unwrap_or_else(|_| "workstation".to_string());

    let req = ProvisionRequest {
        target_drive_letter: drive.drive_letter,
        expected_volume_guid: drive.volume_guid.clone(),
        expected_serial: drive.serial_number.clone(),
        confirmed_drive_letter,
        volume_label,
        data_dir_name,
        profile,
        format_mode,
        allow_fixed_usb_override: allow_fixed_usb,
        include_autorun_icon: false,
        bitlocker,
        signing_key_hex,
        operator_id,
        workstation_name,
        unit_id: "ORG-DEFAULT".to_string(),
        dry_run,
    };

    set_controls_busy(state, true);
    SendMessageW(state.progress_bar, PBM_SETSTATE, PBST_NORMAL as WPARAM, 0);
    SendMessageW(state.progress_bar, PBM_SETPOS, 2, 0);
    set_text(
        state.lbl_stage,
        &format!(
            "Đang khởi chạy quy trình cấp phát USB [{}:]...",
            req.target_drive_letter
        ),
    );
    append_log(
        state,
        &format!(
            "Bắt đầu cấp phát {} ({}) — Hồ sơ: {:?}, Chế độ: {:?}{}",
            drive.display_summary(),
            req.data_dir_name,
            req.profile,
            req.format_mode,
            if req.dry_run { " [DRY-RUN]" } else { "" }
        ),
    );

    let target_hwnd = SendHwnd::from_hwnd(hwnd);
    let audit_path = default_audit_log_path();

    thread::spawn(move || {
        let backend = default_backend();
        let res = ProvisionPipeline::execute(
            backend.as_ref(),
            &req,
            audit_path.as_deref(),
            |progress: StageProgress| {
                let boxed = Box::into_raw(Box::new(progress));
                unsafe {
                    PostMessageW(target_hwnd.as_hwnd(), WM_APP_PROGRESS, 0, boxed as LPARAM);
                }
            },
        );
        let boxed_res = Box::into_raw(Box::new(res));
        unsafe {
            PostMessageW(
                target_hwnd.as_hwnd(),
                WM_APP_PROVISION_DONE,
                0,
                boxed_res as LPARAM,
            );
        }
    });
}

unsafe fn start_verify_flow(hwnd: HWND, state: &mut AppState) {
    if state.busy {
        return;
    }

    let Some(idx) = combo_index(state.combo_drive) else {
        show_msg(
            hwnd,
            "Chưa chọn thiết bị",
            "Vui lòng cắm và chọn thiết bị USB cần giám định.",
            MB_OK | MB_ICONWARNING,
        );
        return;
    };

    let drive = state.drives[idx].0.clone();
    let key_input = get_text(state.edit_verify_key);
    let verifying_key = match resolve_optional_hex_key(&key_input, "Khóa kiểm định Ed25519") {
        Ok(k) => k,
        Err(err) => {
            show_msg(hwnd, "Lỗi khóa kiểm định", &err, MB_OK | MB_ICONERROR);
            return;
        }
    };

    set_controls_busy(state, true);
    SendMessageW(state.progress_bar, PBM_SETSTATE, PBST_NORMAL as WPARAM, 0);
    SendMessageW(state.progress_bar, PBM_SETPOS, 35, 0);
    set_text(
        state.lbl_stage,
        &format!("Đang giám định toàn vẹn USB [{}:]...", drive.drive_letter),
    );
    append_log(
        state,
        &format!(
            "Bắt đầu kiểm tra (Verify Mode) thiết bị {}...",
            drive.display_summary()
        ),
    );

    let target_hwnd = SendHwnd::from_hwnd(hwnd);
    let drive_letter = drive.drive_letter;

    thread::spawn(move || {
        let backend = default_backend();
        let report = VerifyEngine::verify(backend.as_ref(), drive_letter, verifying_key.as_deref());
        let boxed = Box::into_raw(Box::new(report));
        unsafe {
            PostMessageW(target_hwnd.as_hwnd(), WM_APP_VERIFY_DONE, 0, boxed as LPARAM);
        }
    });
}

// ============================================================================
// 2-Step Destructive Confirmation Modal Window
// ============================================================================

struct ConfirmDialogState {
    target_drive: char,
    confirmed: Option<char>,
    closed: bool,
    dpi: u32,
    font_bold: HFONT,
    brush_bg: HBRUSH,
    brush_danger_bg: HBRUSH,
    edit_input: HWND,
}

unsafe fn show_destructive_confirm_dialog(
    parent: HWND,
    app: &AppState,
    target_drive: char,
    summary_text: &str,
) -> Option<char> {
    let class_name = to_wide(CONFIRM_DLG_CLASS);
    let brush_bg = CreateSolidBrush(CLR_BG_MAIN);
    let brush_danger_bg = CreateSolidBrush(CLR_DANGER_BG);

    let wc = WNDCLASSEXW {
        cbSize: size_of::<WNDCLASSEXW>() as u32,
        style: CS_HREDRAW | CS_VREDRAW,
        lpfnWndProc: Some(confirm_dlg_proc),
        cbClsExtra: 0,
        cbWndExtra: 0,
        hInstance: app.hinstance,
        hIcon: null_mut(),
        hCursor: LoadCursorW(null_mut(), IDC_ARROW),
        hbrBackground: brush_bg,
        lpszMenuName: null(),
        lpszClassName: class_name.as_ptr(),
        hIconSm: null_mut(),
    };
    RegisterClassExW(&wc);

    let dpi = app.dpi;
    let dlg_style = WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_CLIPCHILDREN;
    let mut dlg_rc = RECT {
        left: 0,
        top: 0,
        right: scale(566, dpi),
        bottom: scale(348, dpi),
    };
    AdjustWindowRectEx(&mut dlg_rc, dlg_style, FALSE, WS_EX_DLGMODALFRAME);
    let dlg_w = dlg_rc.right - dlg_rc.left;
    let dlg_h = dlg_rc.bottom - dlg_rc.top;

    let mut parent_rc: RECT = zeroed();
    GetWindowRect(parent, &mut parent_rc);
    let x = parent_rc.left + ((parent_rc.right - parent_rc.left) - dlg_w) / 2;
    let y = parent_rc.top + ((parent_rc.bottom - parent_rc.top) - dlg_h) / 2;

    let title_w = to_wide(&format!(
        "Xác nhận xóa dữ liệu & Cấp phát ổ đĩa [{target_drive}:]"
    ));
    let dlg_hwnd = CreateWindowExW(
        WS_EX_DLGMODALFRAME,
        class_name.as_ptr(),
        title_w.as_ptr(),
        dlg_style,
        x.max(20),
        y.max(20),
        dlg_w,
        dlg_h,
        parent,
        null_mut(),
        app.hinstance,
        null(),
    );

    if dlg_hwnd.is_null() {
        DeleteObject(brush_bg);
        DeleteObject(brush_danger_bg);
        return None;
    }

    // Create child controls inside confirmation modal.
    make_control(
        WS_EX_CLIENTEDGE,
        "EDIT",
        summary_text,
        WS_CHILD
            | WS_VISIBLE
            | WS_VSCROLL
            | ES_MULTILINE as u32
            | ES_READONLY as u32
            | ES_AUTOVSCROLL as u32,
        18,
        56,
        530,
        158,
        dlg_hwnd,
        0,
        app.hinstance,
        dpi,
        app.font_mono,
    );

    make_control(
        0,
        "STATIC",
        &format!(
            "XÁC NHẬN BƯỚC 2: Nhập chính xác ký tự ổ đĩa mục tiêu (ví dụ: {target_drive}:) để tiếp tục:"
        ),
        WS_CHILD | WS_VISIBLE,
        18,
        226,
        530,
        22,
        dlg_hwnd,
        0,
        app.hinstance,
        dpi,
        app.font_bold,
    );

    let edit_input = make_control(
        WS_EX_CLIENTEDGE,
        "EDIT",
        "",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_UPPERCASE as u32 | ES_AUTOHSCROLL as u32,
        18,
        252,
        140,
        28,
        dlg_hwnd,
        ID_DLG_INPUT,
        app.hinstance,
        dpi,
        app.font_bold,
    );
    SendMessageW(edit_input, EM_SETLIMITTEXT, 4, 0);

    make_control(
        0,
        "STATIC",
        &format!("(Bắt buộc khớp với {target_drive}:)"),
        WS_CHILD | WS_VISIBLE,
        168,
        257,
        240,
        20,
        dlg_hwnd,
        0,
        app.hinstance,
        dpi,
        app.font_ui,
    );

    make_control(
        0,
        "BUTTON",
        "Xác nhận Cấp phát",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON as u32,
        286,
        296,
        156,
        34,
        dlg_hwnd,
        ID_DLG_OK,
        app.hinstance,
        dpi,
        app.font_bold,
    );

    make_control(
        0,
        "BUTTON",
        "Hủy bỏ",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON as u32,
        452,
        296,
        96,
        34,
        dlg_hwnd,
        ID_DLG_CANCEL,
        app.hinstance,
        dpi,
        app.font_ui,
    );

    let mut dlg_state = ConfirmDialogState {
        target_drive,
        confirmed: None,
        closed: false,
        dpi,
        font_bold: app.font_bold,
        brush_bg,
        brush_danger_bg,
        edit_input,
    };

    SetWindowLongPtrW(
        dlg_hwnd,
        GWLP_USERDATA,
        &mut dlg_state as *mut ConfirmDialogState as isize,
    );

    EnableWindow(parent, FALSE);
    ShowWindow(dlg_hwnd, SW_SHOW);
    UpdateWindow(dlg_hwnd);
    SetFocus(edit_input);

    let mut msg: MSG = zeroed();
    while !dlg_state.closed && GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
        if IsDialogMessageW(dlg_hwnd, &msg) == 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }

    EnableWindow(parent, TRUE);
    SetFocus(parent);
    DeleteObject(brush_bg);
    DeleteObject(brush_danger_bg);

    dlg_state.confirmed
}

unsafe extern "system" fn confirm_dlg_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut ConfirmDialogState;

    match msg {
        WM_PAINT => {
            let mut ps: PAINTSTRUCT = zeroed();
            let hdc = BeginPaint(hwnd, &mut ps);
            if !ptr.is_null() {
                let st = &*ptr;
                let mut client: RECT = zeroed();
                GetClientRect(hwnd, &mut client);
                let header_rc = RECT {
                    left: 0,
                    top: 0,
                    right: client.right,
                    bottom: scale(44, st.dpi),
                };
                FillRect(hdc, &header_rc, st.brush_danger_bg);
                SetBkMode(hdc, TRANSPARENT as i32);
                SetTextColor(hdc, CLR_TEXT_DANGER);
                SelectObject(hdc, st.font_bold);
                let mut text_rc = RECT {
                    left: scale(18, st.dpi),
                    top: scale(10, st.dpi),
                    right: client.right - scale(18, st.dpi),
                    bottom: scale(36, st.dpi),
                };
                let warn = to_wide("CẢNH BÁO HỦY DỮ LIỆU — XÁC NHẬN 2 BƯỚC TRƯỚC KHI ĐỊNH DẠNG");
                DrawTextW(
                    hdc,
                    warn.as_ptr(),
                    -1,
                    &mut text_rc,
                    DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX,
                );
            }
            EndPaint(hwnd, &ps);
            0
        }
        WM_CTLCOLORSTATIC => {
            if !ptr.is_null() {
                let st = &*ptr;
                let hdc = wparam as HDC;
                SetBkMode(hdc, TRANSPARENT as i32);
                SetTextColor(hdc, CLR_TEXT_PRIMARY);
                return st.brush_bg as LRESULT;
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }
        WM_COMMAND => {
            if !ptr.is_null() {
                let st = &mut *ptr;
                let id = loword(wparam);
                let code = hiword(wparam) as u32;
                if id == ID_DLG_OK && code == BN_CLICKED {
                    let typed_raw = get_text(st.edit_input);
                    match parse_typed_drive_letter(&typed_raw) {
                        Some(ch) if validate_confirmation_drive(st.target_drive, ch).is_ok() => {
                            st.confirmed = Some(ch);
                            st.closed = true;
                            DestroyWindow(hwnd);
                        }
                        _ => {
                            show_msg(
                                hwnd,
                                "Sai ký tự xác nhận (ERR-04)",
                                &format!(
                                    "Ký tự xác nhận '{}' không khớp với ổ đĩa mục tiêu '{}:'.\r\nVui lòng nhập chính xác '{}:' để tiếp tục.",
                                    typed_raw.trim(),
                                    st.target_drive,
                                    st.target_drive
                                ),
                                MB_OK | MB_ICONWARNING,
                            );
                            SetFocus(st.edit_input);
                        }
                    }
                    return 0;
                } else if (id == ID_DLG_CANCEL && code == BN_CLICKED) || id == 2 {
                    st.confirmed = None;
                    st.closed = true;
                    DestroyWindow(hwnd);
                    return 0;
                }
            }
            0
        }
        WM_CLOSE => {
            if !ptr.is_null() {
                let st = &mut *ptr;
                st.confirmed = None;
                st.closed = true;
            }
            DestroyWindow(hwnd);
            0
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

// ============================================================================
// Main Window Procedure
// ============================================================================

unsafe extern "system" fn main_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_CREATE => {
            init_main_window(hwnd);
            0
        }
        WM_PAINT => {
            let mut ps: PAINTSTRUCT = zeroed();
            let hdc = BeginPaint(hwnd, &mut ps);
            if let Some(state) = get_state_mut(hwnd) {
                paint_banners(hwnd, hdc, state);
            }
            EndPaint(hwnd, &ps);
            0
        }
        WM_CTLCOLORSTATIC => {
            if let Some(state) = get_state_mut(hwnd) {
                let hdc = wparam as HDC;
                let ctrl = lparam as HWND;
                SetBkMode(hdc, OPAQUE as i32);
                SetBkColor(hdc, CLR_BG_MAIN);
                if ctrl == state.lbl_verdict {
                    let color = match state.verdict_tone {
                        VerdictTone::Safe => CLR_TEXT_OK,
                        VerdictTone::Warning => CLR_TEXT_WARN,
                        VerdictTone::Blocked => CLR_TEXT_DANGER,
                        VerdictTone::Neutral => CLR_TEXT_PRIMARY,
                    };
                    SetTextColor(hdc, color);
                } else {
                    SetTextColor(hdc, CLR_TEXT_PRIMARY);
                }
                return state.brush_bg as LRESULT;
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }
        WM_DEVICECHANGE => {
            let event = wparam as u32;
            if event == DBT_DEVICEARRIVAL
                || event == DBT_DEVICEREMOVECOMPLETE
                || event == DBT_DEVNODES_CHANGED
            {
                if let Some(state) = get_state_mut(hwnd) {
                    if !state.busy {
                        append_log(
                            state,
                            "Phát hiện thay đổi thiết bị USB (WM_DEVICECHANGE) — Tự động làm mới danh sách...",
                        );
                        refresh_drives(hwnd, state);
                    }
                }
            }
            1
        }
        WM_DPICHANGED => {
            if let Some(state) = get_state_mut(hwnd) {
                let new_dpi = loword(wparam) as u32;
                if new_dpi >= 96 {
                    state.dpi = new_dpi;
                }
                let suggested = lparam as *const RECT;
                if !suggested.is_null() {
                    let rc = &*suggested;
                    SetWindowPos(
                        hwnd,
                        null_mut(),
                        rc.left,
                        rc.top,
                        rc.right - rc.left,
                        rc.bottom - rc.top,
                        SWP_NOZORDER | SWP_NOACTIVATE,
                    );
                }
            }
            0
        }
        WM_COMMAND => {
            if let Some(state) = get_state_mut(hwnd) {
                let id = loword(wparam);
                let notif = hiword(wparam) as u32;
                handle_command(hwnd, state, id, notif);
            }
            0
        }
        WM_APP_PROGRESS => {
            let progress = Box::from_raw(lparam as *mut StageProgress);
            if let Some(state) = get_state_mut(hwnd) {
                SendMessageW(state.progress_bar, PBM_SETPOS, progress.percent as WPARAM, 0);
                let line = format!(
                    "[{:3}%] {} — {}",
                    progress.percent,
                    stage_name_vi(progress.stage),
                    progress.message_vi
                );
                set_text(state.lbl_stage, &line);
                append_log(state, &line);
            }
            0
        }
        WM_APP_PROVISION_DONE => {
            let outcome = Box::from_raw(lparam as *mut Result<ProvisionResult, CoreError>);
            if let Some(state) = get_state_mut(hwnd) {
                set_controls_busy(state, false);
                match *outcome {
                    Ok(res) => {
                        SendMessageW(state.progress_bar, PBM_SETSTATE, PBST_NORMAL as WPARAM, 0);
                        SendMessageW(state.progress_bar, PBM_SETPOS, 100, 0);
                        let summary_text = format_provision_result_text(&res);
                        set_text(
                            state.lbl_stage,
                            if res.dry_run {
                                "Hoàn tất kiểm tra giả lập (Dry-Run) — ĐẠT."
                            } else {
                                "HOÀN TẤT — Cấp phát & Tự kiểm định USB An Toàn thành công!"
                            },
                        );
                        append_log(state, &summary_text);
                        show_msg(
                            hwnd,
                            &format!("USB An Toàn v{TOOL_VERSION} — Thành công"),
                            &summary_text,
                            MB_OK | MB_ICONINFORMATION,
                        );
                        refresh_drives(hwnd, state);
                    }
                    Err(err) => {
                        SendMessageW(state.progress_bar, PBM_SETSTATE, PBST_ERROR as WPARAM, 0);
                        let (title, body) = format_core_error_dialog(&err);
                        set_text(
                            state.lbl_stage,
                            &format!(
                                "THẤT BẠI [{}]: {}",
                                err.code.as_str(),
                                err.message_vi
                            ),
                        );
                        append_log(state, &format!("=== LỖI CẤP PHÁT ===\r\n{body}"));
                        let icon = if err.code == ErrorCode::Err07VolumeLockedByProcess {
                            MB_ICONWARNING
                        } else {
                            MB_ICONERROR
                        };
                        show_msg(hwnd, &title, &body, MB_OK | icon);
                    }
                }
            }
            0
        }
        WM_APP_VERIFY_DONE => {
            let report = Box::from_raw(lparam as *mut VerifyReport);
            if let Some(state) = get_state_mut(hwnd) {
                set_controls_busy(state, false);
                SendMessageW(state.progress_bar, PBM_SETPOS, 100, 0);
                let text = format_verify_report_text(&report);
                append_log(state, &text);

                let (bar_state, icon, status_line, title) = match report.status {
                    VerifyStatus::Pass => (
                        PBST_NORMAL,
                        MB_ICONINFORMATION,
                        format!(
                            "GIÁM ĐỊNH ĐẠT (PASS) — Ổ đĩa [{}:] toàn vẹn hợp lệ.",
                            report.drive_letter
                        ),
                        format!("Kết quả giám định USB [{}:] — ĐẠT (PASS)", report.drive_letter),
                    ),
                    VerifyStatus::Fail => (
                        PBST_ERROR,
                        MB_ICONWARNING,
                        format!(
                            "GIÁM ĐỊNH KHÔNG ĐẠT (FAIL) — Ổ đĩa [{}:] không đáp ứng đủ tiêu chí.",
                            report.drive_letter
                        ),
                        format!(
                            "Kết quả giám định USB [{}:] — KHÔNG ĐẠT (FAIL)",
                            report.drive_letter
                        ),
                    ),
                    VerifyStatus::Tampered => (
                        PBST_ERROR,
                        MB_ICONERROR,
                        format!(
                            "CẢNH BÁO GIẢ MẠO (TAMPERED) — Ổ đĩa [{}:] có dấu hiệu bị sửa đổi!",
                            report.drive_letter
                        ),
                        format!(
                            "CẢNH BÁO GIẢ MẠO USB [{}:] — TAMPERED",
                            report.drive_letter
                        ),
                    ),
                };

                SendMessageW(state.progress_bar, PBM_SETSTATE, bar_state as WPARAM, 0);
                set_text(state.lbl_stage, &status_line);
                show_msg(hwnd, &title, &text, MB_OK | icon);
            }
            0
        }
        WM_CLOSE => {
            if let Some(state) = get_state_mut(hwnd) {
                if state.busy {
                    show_msg(
                        hwnd,
                        "Đang thực thi tác vụ USB",
                        "Hệ thống đang định dạng/áp đặt ACL hoặc kiểm định USB. Vui lòng đợi hoàn tất trước khi đóng ứng dụng để tránh hỏng phân vùng.",
                        MB_OK | MB_ICONWARNING,
                    );
                    return 0;
                }
            }
            DestroyWindow(hwnd);
            0
        }
        WM_DESTROY => {
            let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut AppState;
            if !ptr.is_null() {
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                let mut state = Box::from_raw(ptr);
                state.destroy_gdi();
            }
            PostQuitMessage(0);
            0
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

unsafe fn paint_banners(hwnd: HWND, hdc: HDC, state: &AppState) {
    let mut client: RECT = zeroed();
    GetClientRect(hwnd, &mut client);
    let dpi = state.dpi;

    // 1. Deep Navy Header Banner (y: 0..54) + Gold Trim (y: 54..57)
    let header_rc = RECT {
        left: 0,
        top: 0,
        right: client.right,
        bottom: scale(54, dpi),
    };
    FillRect(hdc, &header_rc, state.brush_navy);

    let trim_rc = RECT {
        left: 0,
        top: scale(54, dpi),
        right: client.right,
        bottom: scale(57, dpi),
    };
    FillRect(hdc, &trim_rc, state.brush_gold);

    SetBkMode(hdc, TRANSPARENT as i32);
    SetTextColor(hdc, CLR_WHITE);
    SelectObject(hdc, state.font_title);
    let mut title_rc = RECT {
        left: scale(18, dpi),
        top: scale(7, dpi),
        right: client.right - scale(18, dpi),
        bottom: scale(31, dpi),
    };
    let header_title = to_wide(&format!(
        "USB An Toàn v{TOOL_VERSION} — Cấp phát & Giám định Toàn vẹn"
    ));
    DrawTextW(
        hdc,
        header_title.as_ptr(),
        -1,
        &mut title_rc,
        DT_LEFT | DT_SINGLELINE | DT_NOPREFIX,
    );

    SetTextColor(hdc, CLR_SUBTITLE);
    SelectObject(hdc, state.font_subtitle);
    let mut sub_rc = RECT {
        left: scale(18, dpi),
        top: scale(32, dpi),
        right: client.right - scale(18, dpi),
        bottom: scale(50, dpi),
    };
    let header_sub = to_wide(
        "Native NTFS ACL (Well-Known SIDs)  •  Ed25519 Signed Manifest  •  Auto-Verify  •  Zero Runtime",
    );
    DrawTextW(
        hdc,
        header_sub.as_ptr(),
        -1,
        &mut sub_rc,
        DT_LEFT | DT_SINGLELINE | DT_NOPREFIX,
    );

    // 2. Tier-2 Security Boundary Callout Banner (y: 65..110)
    let banner_rc = RECT {
        left: scale(16, dpi),
        top: scale(65, dpi),
        right: client.right - scale(16, dpi),
        bottom: scale(110, dpi),
    };
    FillRect(hdc, &banner_rc, state.brush_banner_bg);

    let stripe_rc = RECT {
        left: scale(16, dpi),
        top: scale(65, dpi),
        right: scale(21, dpi),
        bottom: scale(110, dpi),
    };
    FillRect(hdc, &stripe_rc, state.brush_banner_border);

    SetTextColor(hdc, CLR_BANNER_TEXT);
    SelectObject(hdc, state.font_subtitle);
    let mut btext_rc = RECT {
        left: scale(28, dpi),
        top: scale(69, dpi),
        right: client.right - scale(24, dpi),
        bottom: scale(108, dpi),
    };
    let banner_w = to_wide(SECURITY_BOUNDARY_BANNER_VI);
    DrawTextW(
        hdc,
        banner_w.as_ptr(),
        -1,
        &mut btext_rc,
        DT_LEFT | DT_WORDBREAK | DT_NOPREFIX,
    );
}

unsafe fn handle_command(hwnd: HWND, state: &mut AppState, id: u16, notif: u32) {
    match id {
        ID_COMBO_DRIVE if notif == CBN_SELCHANGE => {
            update_selected_drive_status(state);
        }
        ID_BTN_REFRESH if notif == BN_CLICKED => {
            if !state.busy {
                refresh_drives(hwnd, state);
            }
        }
        ID_CHK_FIXED_USB if notif == BN_CLICKED => {
            if !state.busy {
                refresh_drives(hwnd, state);
            }
        }
        ID_BTN_REGEN_DIR if notif == BN_CLICKED => {
            if !state.busy {
                let fresh = generate_data_dir_name();
                set_text(state.edit_datadir, &fresh);
                append_log(state, &format!("Đã tạo ngẫu nhiên thư mục dữ liệu: {fresh}"));
            }
        }
        ID_CHK_BITLOCKER if notif == BN_CLICKED => {
            let enabled = if is_checked(state.chk_bitlocker) && !state.busy {
                TRUE
            } else {
                FALSE
            };
            EnableWindow(state.edit_bl_path, enabled);
            EnableWindow(state.btn_bl_browse, enabled);
            EnableWindow(state.edit_bl_last4, enabled);
        }
        ID_BTN_BL_BROWSE if notif == BN_CLICKED => {
            let filter = filter_txt_files();
            if let Some(path) = browse_save_file(
                hwnd,
                "Chọn nơi lưu phiếu khóa phục hồi BitLocker Recovery Key",
                "BitLocker_RecoveryKey_USBAnToan.txt",
                &filter,
            ) {
                set_text(state.edit_bl_path, &path);
            }
        }
        ID_BTN_SIGN_BROWSE if notif == BN_CLICKED => {
            let filter = filter_key_files();
            if let Some(path) =
                browse_open_file(hwnd, "Chọn tệp khóa ký bí mật Ed25519 (.key)", &filter)
            {
                set_text(state.edit_sign_key, &path);
            }
        }
        ID_BTN_VERIFY_BROWSE if notif == BN_CLICKED => {
            let filter = filter_key_files();
            if let Some(path) =
                browse_open_file(hwnd, "Chọn tệp khóa công khai Ed25519 (.pub)", &filter)
            {
                set_text(state.edit_verify_key, &path);
            }
        }
        ID_BTN_PROVISION if notif == BN_CLICKED => {
            start_provision_flow(hwnd, state);
        }
        ID_BTN_VERIFY if notif == BN_CLICKED => {
            start_verify_flow(hwnd, state);
        }
        ID_BTN_CLEAR_LOG if notif == BN_CLICKED => {
            set_text(state.edit_log, "");
            SendMessageW(state.progress_bar, PBM_SETPOS, 0, 0);
            SendMessageW(state.progress_bar, PBM_SETSTATE, PBST_NORMAL as WPARAM, 0);
        }
        _ => {}
    }
}
