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
    MoveWindow, PostMessageW, PostQuitMessage, RegisterClassExW, SendMessageW, SetForegroundWindow,
    SetWindowLongPtrW, SetWindowPos, SetWindowTextW, ShowWindow, TranslateMessage, BM_GETCHECK,
    BM_SETCHECK, BN_CLICKED, BS_AUTOCHECKBOX, BS_DEFPUSHBUTTON, BS_GROUPBOX, BS_PUSHBUTTON,
    CBN_SELCHANGE, CBS_DROPDOWNLIST, CB_ADDSTRING, CB_GETCURSEL, CB_RESETCONTENT, CB_SETCURSEL,
    CS_HREDRAW, CS_VREDRAW, DBT_DEVICEARRIVAL, DBT_DEVICEREMOVECOMPLETE, DBT_DEVNODES_CHANGED,
    ES_AUTOHSCROLL, ES_AUTOVSCROLL, ES_MULTILINE, ES_READONLY, ES_UPPERCASE, GWLP_USERDATA, HICON,
    HMENU, IDC_ARROW, IDYES, IMAGE_ICON, LR_DEFAULTSIZE, LR_SHARED, MB_DEFBUTTON1, MB_DEFBUTTON2,
    MB_ICONERROR, MB_ICONINFORMATION, MB_ICONWARNING, MB_OK, MB_YESNO, MSG, SM_CXSCREEN,
    SM_CYSCREEN, SWP_NOACTIVATE, SWP_NOZORDER, SW_HIDE, SW_RESTORE, SW_SHOW, WM_APP, WM_CLOSE,
    WM_COMMAND, WM_CREATE, WM_CTLCOLORSTATIC, WM_DESTROY, WM_DEVICECHANGE, WM_DPICHANGED, WM_PAINT,
    WM_SETFONT, WNDCLASSEXW, WS_BORDER, WS_CAPTION, WS_CHILD, WS_CLIPCHILDREN, WS_EX_CLIENTEDGE,
    WS_EX_DLGMODALFRAME, WS_MINIMIZEBOX, WS_OVERLAPPED, WS_POPUP, WS_SYSMENU, WS_TABSTOP,
    WS_VISIBLE, WS_VSCROLL,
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
use usbat_core::vault::{
    ensure_personal_keypair, list_quarantine, oneclick_protect, oneclick_safe_copy,
    oneclick_scan_and_clean, restore_from_quarantine, scan_usb, OneClickCleanReport,
    OneClickProtectReport, OneClickSafeCopyReport, QuarantinedItem, RestoreReport, ScanReport,
    ScanVerdict,
};
use usbat_core::TOOL_VERSION;

use crate::formatters::{
    compute_main_layout, default_simple_provision_defaults, detect_newly_arrived_drives,
    format_auto_guard_arrival_log, format_auto_guard_notification, format_clean_report_text,
    format_confirmation_summary, format_core_error_dialog, format_drive_dropdown_item,
    format_drive_verdict_banner, format_oneclick_clean_simple, format_oneclick_protect_simple,
    format_oneclick_safe_copy_simple, format_provision_result_simple, format_provision_result_text,
    format_quarantine_error_text, format_quarantine_list_text, format_quarantine_restore_prompt,
    format_restore_report_text, format_safe_copy_report_text, format_scan_report_text,
    format_seal_report_text, format_simple_drive_status, format_simple_error_dialog,
    format_verify_report_text, format_window_title, parse_typed_drive_letter,
    resolve_optional_hex_key, resolve_personal_verifying_key, scale_dip,
    select_most_recent_quarantined_item, stage_name_vi, DipRect, COMBO_DRIVE_DROP_H,
    COMBO_FORMAT_DROP_H, COMBO_PROFILE_DROP_H, HEADER_BANNER_H, HEADER_SUBTITLE_ADVANCED_VI,
    HEADER_SUBTITLE_SIMPLE_VI, HEADER_TITLE_SIMPLE_VI, HEADER_TRIM_H, SECURITY_BOUNDARY_BANNER_VI,
    SIMPLE_CLIENT_H, SIMPLE_CLIENT_W,
};

// Custom thread-safe application messages posted from background workers to the UI thread.
const WM_APP_PROGRESS: u32 = WM_APP + 1;
const WM_APP_PROVISION_DONE: u32 = WM_APP + 2;
const WM_APP_VERIFY_DONE: u32 = WM_APP + 3;
const WM_APP_ONECLICK_PROTECT_DONE: u32 = WM_APP + 4;
const WM_APP_ONECLICK_CLEAN_DONE: u32 = WM_APP + 5;
const WM_APP_ONECLICK_SAFECOPY_DONE: u32 = WM_APP + 6;
const WM_APP_AUTOGUARD_SCAN_DONE: u32 = WM_APP + 7;
const WM_APP_QUARANTINE_LIST_DONE: u32 = WM_APP + 8;
const WM_APP_RESTORE_DONE: u32 = WM_APP + 9;

// Main window control identifiers — Simple Mode (always visible).
const ID_COMBO_DRIVE: u16 = 1001;
const ID_BTN_REFRESH: u16 = 1002;
const ID_CHK_AUTO_GUARD: u16 = 1003;
const ID_LBL_VERDICT: u16 = 1004;

const ID_BTN_SIMPLE_CLEAN: u16 = 1401;
const ID_BTN_SIMPLE_PROTECT: u16 = 1402;
const ID_BTN_SIMPLE_SAFECOPY: u16 = 1403;
const ID_BTN_SIMPLE_FORMAT: u16 = 1404;

const ID_PROGRESS: u16 = 1301;
const ID_LBL_STAGE: u16 = 1302;
const ID_EDIT_LOG: u16 = 1303;
const ID_BTN_TOGGLE_ADVANCED: u16 = 1304;

// Main window control identifiers — Collapsible Advanced Panel (hidden on startup).
const ID_BTN_PERSONAL_QUARANTINE: u16 = 1405;
const ID_CHK_FIXED_USB: u16 = 1005;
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

const ID_BTN_PROVISION_ADV: u16 = 1201;
const ID_BTN_VERIFY: u16 = 1202;
const ID_BTN_CLEAR_LOG: u16 = 1203;

// Confirmation modal dialog control identifiers.
const ID_DLG_INPUT: u16 = 2001;
const ID_DLG_OK: u16 = 2002;
const ID_DLG_CANCEL: u16 = 2003;

// Window class names, styles, and single-instance named mutex (SC-11).
const MAIN_WND_CLASS: &str = "USBAnToan_MainWnd_v3";
const CONFIRM_DLG_CLASS: &str = "USBAnToan_ConfirmDlg_v3";
const SINGLE_INSTANCE_MUTEX: &str = "Global\\USBAnToan_v3_GUI";
const MAIN_WND_STYLE: u32 =
    WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_CLIPCHILDREN;

const TOGGLE_EXPAND_LABEL_VI: &str = "Tùy chọn nâng cao ▸";
const TOGGLE_COLLAPSE_LABEL_VI: &str = "Thu gọn ▾";
const SIMPLE_NOTE_COLLAPSED_VI: &str =
    "Chế độ Đơn giản 1-Chạm — Bấm \"Tùy chọn nâng cao\" để mở NTFS ACL, BitLocker & Kho Cách Ly.";
const SIMPLE_NOTE_EXPANDED_VI: &str =
    "Đang mở Tùy chọn nâng cao — Bấm \"Thu gọn\" để quay lại giao diện gọn nhẹ.";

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
const CLR_TEXT_MUTED: COLORREF = rgb(75, 85, 99);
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
    advanced_expanded: bool,
    verdict_tone: VerdictTone,
    stage_tone: VerdictTone,
    drives: Vec<(DriveInfo, DriveSafetyVerdict)>,
    known_drive_letters: Vec<char>,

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

    // Simple Mode controls (always visible)
    grp_usb: HWND,
    combo_drive: HWND,
    btn_refresh: HWND,
    chk_auto_guard: HWND,
    lbl_auto_guard_hint: HWND,
    lbl_verdict: HWND,

    grp_actions: HWND,
    btn_simple_clean: HWND,
    btn_simple_protect: HWND,
    btn_simple_safecopy: HWND,
    btn_simple_format: HWND,

    grp_result: HWND,
    progress_bar: HWND,
    lbl_stage: HWND,
    edit_log: HWND,
    lbl_simple_note: HWND,
    btn_toggle_advanced: HWND,

    // Collapsible Advanced Panel controls (SW_HIDE on startup)
    grp_advanced: HWND,
    btn_personal_quarantine: HWND,
    btn_verify: HWND,
    btn_provision_adv: HWND,
    btn_clear_log: HWND,
    chk_fixed_usb: HWND,

    lbl_label: HWND,
    edit_label: HWND,
    lbl_datadir: HWND,
    edit_datadir: HWND,
    btn_regen_dir: HWND,

    lbl_profile: HWND,
    combo_profile: HWND,
    lbl_format: HWND,
    combo_format: HWND,

    chk_bitlocker: HWND,
    lbl_bl_path: HWND,
    edit_bl_path: HWND,
    btn_bl_browse: HWND,

    lbl_bl_last4: HWND,
    edit_bl_last4: HWND,
    lbl_sign_key: HWND,
    edit_sign_key: HWND,
    btn_sign_browse: HWND,

    lbl_verify_key: HWND,
    edit_verify_key: HWND,
    btn_verify_browse: HWND,
    chk_dry_run: HWND,
}

impl AppState {
    fn advanced_handles(&self) -> [HWND; 28] {
        [
            self.grp_advanced,
            self.btn_personal_quarantine,
            self.btn_verify,
            self.btn_provision_adv,
            self.btn_clear_log,
            self.chk_fixed_usb,
            self.lbl_label,
            self.edit_label,
            self.lbl_datadir,
            self.edit_datadir,
            self.btn_regen_dir,
            self.lbl_profile,
            self.combo_profile,
            self.lbl_format,
            self.combo_format,
            self.chk_bitlocker,
            self.lbl_bl_path,
            self.edit_bl_path,
            self.btn_bl_browse,
            self.lbl_bl_last4,
            self.edit_bl_last4,
            self.lbl_sign_key,
            self.edit_sign_key,
            self.btn_sign_browse,
            self.lbl_verify_key,
            self.edit_verify_key,
            self.btn_verify_browse,
            self.chk_dry_run,
        ]
    }

    fn destroy_fonts(&mut self) {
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
        }
        self.font_title = null_mut();
        self.font_subtitle = null_mut();
        self.font_bold = null_mut();
        self.font_ui = null_mut();
        self.font_mono = null_mut();
    }

    fn destroy_gdi(&mut self) {
        self.destroy_fonts();
        unsafe {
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
    scale_dip(px, dpi)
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
    if !hwnd.is_null() && !font.is_null() {
        SendMessageW(hwnd, WM_SETFONT, font as WPARAM, 1);
    }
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

unsafe fn ask_yes_no(parent: HWND, title: &str, body: &str, flags: u32) -> bool {
    let t = to_wide(title);
    let b = to_wide(body);
    MessageBoxW(parent, b.as_ptr(), t.as_ptr(), MB_YESNO | flags) == IDYES
}

fn drive_root_path(drive_letter: char) -> PathBuf {
    PathBuf::from(format!("{}:\\", drive_letter.to_ascii_uppercase()))
}

unsafe fn set_stage_status(state: &mut AppState, text: &str, tone: VerdictTone) {
    state.stage_tone = tone;
    set_text(state.lbl_stage, text);
    InvalidateRect(state.lbl_stage, null(), TRUE);
}

unsafe fn append_log(state: &AppState, line: &str) {
    let ts = Local::now().format("%H:%M:%S");
    let formatted = format!("[{ts}] {line}\r\n");
    let len = GetWindowTextLengthW(state.edit_log);
    SendMessageW(state.edit_log, EM_SETSEL, len as WPARAM, len as LPARAM);
    let w = to_wide(&formatted);
    SendMessageW(state.edit_log, EM_REPLACESEL, 0, w.as_ptr() as LPARAM);
}

unsafe fn move_ctrl(hwnd: HWND, rect: DipRect, dpi: u32, height_override: Option<i32>) {
    if hwnd.is_null() {
        return;
    }
    let h_dip = height_override.unwrap_or(rect.h);
    MoveWindow(
        hwnd,
        scale(rect.x, dpi),
        scale(rect.y, dpi),
        scale(rect.w, dpi),
        scale(h_dip, dpi),
        TRUE,
    );
}

unsafe fn make_control(
    ex_style: u32,
    class_name: &str,
    text: &str,
    style: u32,
    rect: DipRect,
    height_override: Option<i32>,
    parent: HWND,
    id: u16,
    hinstance: *mut c_void,
    dpi: u32,
    font: HFONT,
) -> HWND {
    let cls_w = to_wide(class_name);
    let txt_w = to_wide(text);
    let h_dip = height_override.unwrap_or(rect.h);
    let hwnd = CreateWindowExW(
        ex_style,
        cls_w.as_ptr(),
        txt_w.as_ptr(),
        style,
        scale(rect.x, dpi),
        scale(rect.y, dpi),
        scale(rect.w, dpi),
        scale(h_dip, dpi),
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
                    "Một phiên bản USB An Toàn v{TOOL_VERSION} khác đang hoạt động trên hệ thống.\r\nKhông cho phép mở đồng thời hai cửa sổ để tránh xung đột khóa và hỏng phân vùng USB."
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
        let title = to_wide(&format_window_title());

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

        // Start in Compact Simple Mode (660x470 DIPs) — clean & effortless like v2.6.
        let mut rect = RECT {
            left: 0,
            top: 0,
            right: SIMPLE_CLIENT_W,
            bottom: SIMPLE_CLIENT_H,
        };
        AdjustWindowRectEx(&mut rect, MAIN_WND_STYLE, FALSE, 0);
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
            MAIN_WND_STYLE,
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
                right: scale(SIMPLE_CLIENT_W, actual_dpi),
                bottom: scale(SIMPLE_CLIENT_H, actual_dpi),
            };
            AdjustWindowRectEx(&mut dpi_rect, MAIN_WND_STYLE, FALSE, 0);
            let dw = dpi_rect.right - dpi_rect.left;
            let dh = dpi_rect.bottom - dpi_rect.top;
            let dx = ((screen_w - dw) / 2).max(16);
            let dy = ((screen_h - dh) / 2).max(16);
            SetWindowPos(
                hwnd,
                null_mut(),
                dx,
                dy,
                dw,
                dh,
                SWP_NOZORDER | SWP_NOACTIVATE,
            );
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
    let layout = compute_main_layout(false);

    let font_title = create_font("Segoe UI", 17, FW_BOLD, dpi);
    let font_subtitle = create_font("Segoe UI", 12, FW_NORMAL, dpi);
    let font_bold = create_font("Segoe UI", 13, FW_SEMIBOLD, dpi);
    let font_ui = create_font("Segoe UI", 13, FW_NORMAL, dpi);
    let font_mono = create_font("Consolas", 12, FW_NORMAL, dpi);

    let brush_bg = CreateSolidBrush(CLR_BG_MAIN);
    let brush_navy = CreateSolidBrush(CLR_HEADER_NAVY);
    let brush_gold = CreateSolidBrush(CLR_ACCENT_GOLD);
    let brush_banner_bg = CreateSolidBrush(CLR_BANNER_BG);
    let brush_banner_border = CreateSolidBrush(CLR_BANNER_BORDER);

    // =========================================================================
    // Khu 1 — Chọn USB (always visible)
    // =========================================================================
    let grp_usb = make_control(
        0,
        "BUTTON",
        " 1. Chọn USB ",
        WS_CHILD | WS_VISIBLE | BS_GROUPBOX as u32,
        layout.grp_usb,
        None,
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
        layout.combo_drive,
        Some(COMBO_DRIVE_DROP_H),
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
        layout.btn_refresh,
        None,
        hwnd,
        ID_BTN_REFRESH,
        hinstance,
        dpi,
        font_ui,
    );

    let chk_auto_guard = make_control(
        0,
        "BUTTON",
        "Tự quét khi cắm USB",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX as u32,
        layout.chk_auto_guard,
        None,
        hwnd,
        ID_CHK_AUTO_GUARD,
        hinstance,
        dpi,
        font_bold,
    );
    SendMessageW(chk_auto_guard, BM_SETCHECK, BST_CHECKED as WPARAM, 0);

    let lbl_auto_guard_hint = make_control(
        0,
        "STATIC",
        "Chỉ đọc an toàn khi cắm USB mới (cảnh báo ngay nếu có virus).",
        WS_CHILD | WS_VISIBLE,
        layout.lbl_auto_guard_hint,
        None,
        hwnd,
        0,
        hinstance,
        dpi,
        font_subtitle,
    );

    let lbl_verdict = make_control(
        0,
        "STATIC",
        "Đang tìm ổ USB...",
        WS_CHILD | WS_VISIBLE,
        layout.lbl_verdict,
        None,
        hwnd,
        ID_LBL_VERDICT,
        hinstance,
        dpi,
        font_bold,
    );

    // =========================================================================
    // Khu 2 — Thao tác 1 chạm (đúng 4 nút lớn, rõ nghĩa, không ô kỹ thuật)
    // =========================================================================
    let grp_actions = make_control(
        0,
        "BUTTON",
        " 2. Thao tác 1 chạm ",
        WS_CHILD | WS_VISIBLE | BS_GROUPBOX as u32,
        layout.grp_actions,
        None,
        hwnd,
        0,
        hinstance,
        dpi,
        font_bold,
    );

    let btn_simple_clean = make_control(
        0,
        "BUTTON",
        "Quét & Làm sạch USB",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON as u32,
        layout.btn_simple_clean,
        None,
        hwnd,
        ID_BTN_SIMPLE_CLEAN,
        hinstance,
        dpi,
        font_bold,
    );

    let btn_simple_protect = make_control(
        0,
        "BUTTON",
        "Bảo vệ USB này",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON as u32,
        layout.btn_simple_protect,
        None,
        hwnd,
        ID_BTN_SIMPLE_PROTECT,
        hinstance,
        dpi,
        font_bold,
    );

    let btn_simple_safecopy = make_control(
        0,
        "BUTTON",
        "Lấy tài liệu sạch",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON as u32,
        layout.btn_simple_safecopy,
        None,
        hwnd,
        ID_BTN_SIMPLE_SAFECOPY,
        hinstance,
        dpi,
        font_bold,
    );

    let btn_simple_format = make_control(
        0,
        "BUTTON",
        "Tạo mới USB An Toàn (Format)",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON as u32,
        layout.btn_simple_format,
        None,
        hwnd,
        ID_BTN_SIMPLE_FORMAT,
        hinstance,
        dpi,
        font_bold,
    );

    // =========================================================================
    // Khu 3 — Tiến trình & Kết quả + Nút Tùy chọn nâng cao
    // =========================================================================
    let grp_result = make_control(
        0,
        "BUTTON",
        " 3. Tiến trình & Kết quả ",
        WS_CHILD | WS_VISIBLE | BS_GROUPBOX as u32,
        layout.grp_result,
        None,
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
        scale(layout.progress_bar.x, dpi),
        scale(layout.progress_bar.y, dpi),
        scale(layout.progress_bar.w, dpi),
        scale(layout.progress_bar.h, dpi),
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
        "Sẵn sàng — Hãy chọn USB rồi bấm 1 nút phía trên.",
        WS_CHILD | WS_VISIBLE,
        layout.lbl_stage,
        None,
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
        layout.edit_log,
        None,
        hwnd,
        ID_EDIT_LOG,
        hinstance,
        dpi,
        font_mono,
    );

    let lbl_simple_note = make_control(
        0,
        "STATIC",
        SIMPLE_NOTE_COLLAPSED_VI,
        WS_CHILD | WS_VISIBLE,
        layout.lbl_simple_note,
        None,
        hwnd,
        0,
        hinstance,
        dpi,
        font_subtitle,
    );

    let btn_toggle_advanced = make_control(
        0,
        "BUTTON",
        TOGGLE_EXPAND_LABEL_VI,
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON as u32,
        layout.btn_toggle_advanced,
        None,
        hwnd,
        ID_BTN_TOGGLE_ADVANCED,
        hinstance,
        dpi,
        font_bold,
    );

    // =========================================================================
    // Khu 4 — Tùy chọn nâng cao (CREATED HIDDEN — SW_HIDE on startup!)
    // =========================================================================
    let adv_layout = compute_main_layout(true);

    let grp_advanced = make_control(
        0,
        "BUTTON",
        " 4. Tùy chọn nâng cao (Kho Cách Ly, NTFS ACL, BitLocker & Khóa Ed25519) ",
        WS_CHILD | BS_GROUPBOX as u32,
        adv_layout.grp_advanced,
        None,
        hwnd,
        0,
        hinstance,
        dpi,
        font_bold,
    );

    let btn_personal_quarantine = make_control(
        0,
        "BUTTON",
        "Kho Cách Ly / Khôi phục",
        WS_CHILD | WS_TABSTOP | BS_PUSHBUTTON as u32,
        adv_layout.btn_personal_quarantine,
        None,
        hwnd,
        ID_BTN_PERSONAL_QUARANTINE,
        hinstance,
        dpi,
        font_bold,
    );

    let btn_verify = make_control(
        0,
        "BUTTON",
        "Kiểm tra USB (Verify)",
        WS_CHILD | WS_TABSTOP | BS_PUSHBUTTON as u32,
        adv_layout.btn_verify,
        None,
        hwnd,
        ID_BTN_VERIFY,
        hinstance,
        dpi,
        font_bold,
    );

    let btn_provision_adv = make_control(
        0,
        "BUTTON",
        "Cấp phát NTFS (Nâng cao)",
        WS_CHILD | WS_TABSTOP | BS_PUSHBUTTON as u32,
        adv_layout.btn_provision_adv,
        None,
        hwnd,
        ID_BTN_PROVISION_ADV,
        hinstance,
        dpi,
        font_bold,
    );

    let btn_clear_log = make_control(
        0,
        "BUTTON",
        "Xóa nhật ký",
        WS_CHILD | WS_TABSTOP | BS_PUSHBUTTON as u32,
        adv_layout.btn_clear_log,
        None,
        hwnd,
        ID_BTN_CLEAR_LOG,
        hinstance,
        dpi,
        font_ui,
    );

    let chk_fixed_usb = make_control(
        0,
        "BUTTON",
        "Cho phép Fixed-USB",
        WS_CHILD | WS_TABSTOP | BS_AUTOCHECKBOX as u32,
        adv_layout.chk_fixed_usb,
        None,
        hwnd,
        ID_CHK_FIXED_USB,
        hinstance,
        dpi,
        font_ui,
    );

    // Row 2: Volume Label + Data Dir + Regenerate
    let lbl_label = make_control(
        0,
        "STATIC",
        "Nhãn volume NTFS:",
        WS_CHILD,
        adv_layout.lbl_label,
        None,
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
        WS_CHILD | WS_TABSTOP | ES_AUTOHSCROLL as u32,
        adv_layout.edit_label,
        None,
        hwnd,
        ID_EDIT_LABEL,
        hinstance,
        dpi,
        font_ui,
    );
    SendMessageW(edit_label, EM_SETLIMITTEXT, 32, 0);

    let lbl_datadir = make_control(
        0,
        "STATIC",
        "Thư mục dữ liệu:",
        WS_CHILD,
        adv_layout.lbl_datadir,
        None,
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
        WS_CHILD | WS_TABSTOP | ES_AUTOHSCROLL as u32,
        adv_layout.edit_datadir,
        None,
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
        WS_CHILD | WS_TABSTOP | BS_PUSHBUTTON as u32,
        adv_layout.btn_regen_dir,
        None,
        hwnd,
        ID_BTN_REGEN_DIR,
        hinstance,
        dpi,
        font_ui,
    );

    // Row 3: ACL Profile + Format Mode
    let lbl_profile = make_control(
        0,
        "STATIC",
        "Hồ sơ bảo vệ ACL:",
        WS_CHILD,
        adv_layout.lbl_profile,
        None,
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
        WS_CHILD | WS_TABSTOP | CBS_DROPDOWNLIST as u32,
        adv_layout.combo_profile,
        Some(COMBO_PROFILE_DROP_H),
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

    let lbl_format = make_control(
        0,
        "STATIC",
        "Chế độ định dạng:",
        WS_CHILD,
        adv_layout.lbl_format,
        None,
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
        WS_CHILD | WS_TABSTOP | CBS_DROPDOWNLIST as u32,
        adv_layout.combo_format,
        Some(COMBO_FORMAT_DROP_H),
        hwnd,
        ID_COMBO_FORMAT,
        hinstance,
        dpi,
        font_ui,
    );
    combo_add(combo_format, "Định dạng nhanh (~15s)");
    combo_add(combo_format, "Xóa trắng 1-Pass Zero-Fill");
    SendMessageW(combo_format, CB_SETCURSEL, 0, 0);

    // Row 4: BitLocker To Go + Recovery Key Path
    let chk_bitlocker = make_control(
        0,
        "BUTTON",
        "Bật BitLocker To Go (XTS-AES-256)",
        WS_CHILD | WS_TABSTOP | BS_AUTOCHECKBOX as u32,
        adv_layout.chk_bitlocker,
        None,
        hwnd,
        ID_CHK_BITLOCKER,
        hinstance,
        dpi,
        font_bold,
    );
    let lbl_bl_path = make_control(
        0,
        "STATIC",
        "Lưu phiếu Recovery:",
        WS_CHILD,
        adv_layout.lbl_bl_path,
        None,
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
        WS_CHILD | WS_TABSTOP | ES_AUTOHSCROLL as u32,
        adv_layout.edit_bl_path,
        None,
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
        WS_CHILD | WS_TABSTOP | BS_PUSHBUTTON as u32,
        adv_layout.btn_bl_browse,
        None,
        hwnd,
        ID_BTN_BL_BROWSE,
        hinstance,
        dpi,
        font_ui,
    );
    EnableWindow(edit_bl_path, FALSE);
    EnableWindow(btn_bl_browse, FALSE);

    // Row 5: Recovery Last-4 + Ed25519 Signing Key File
    let lbl_bl_last4 = make_control(
        0,
        "STATIC",
        "Xác nhận 4 số cuối:",
        WS_CHILD,
        adv_layout.lbl_bl_last4,
        None,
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
        WS_CHILD | WS_TABSTOP | ES_AUTOHSCROLL as u32,
        adv_layout.edit_bl_last4,
        None,
        hwnd,
        ID_EDIT_BL_LAST4,
        hinstance,
        dpi,
        font_mono,
    );
    SendMessageW(edit_bl_last4, EM_SETLIMITTEXT, 8, 0);
    EnableWindow(edit_bl_last4, FALSE);

    let lbl_sign_key = make_control(
        0,
        "STATIC",
        "Khóa ký Ed25519 (.key):",
        WS_CHILD,
        adv_layout.lbl_sign_key,
        None,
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
        WS_CHILD | WS_TABSTOP | ES_AUTOHSCROLL as u32,
        adv_layout.edit_sign_key,
        None,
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
        WS_CHILD | WS_TABSTOP | BS_PUSHBUTTON as u32,
        adv_layout.btn_sign_browse,
        None,
        hwnd,
        ID_BTN_SIGN_BROWSE,
        hinstance,
        dpi,
        font_ui,
    );

    // Row 6: Verification Public Key + Dry-Run
    let lbl_verify_key = make_control(
        0,
        "STATIC",
        "Khóa kiểm định (.pub / hex):",
        WS_CHILD,
        adv_layout.lbl_verify_key,
        None,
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
        WS_CHILD | WS_TABSTOP | ES_AUTOHSCROLL as u32,
        adv_layout.edit_verify_key,
        None,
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
        WS_CHILD | WS_TABSTOP | BS_PUSHBUTTON as u32,
        adv_layout.btn_verify_browse,
        None,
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
        WS_CHILD | WS_TABSTOP | BS_AUTOCHECKBOX as u32,
        adv_layout.chk_dry_run,
        None,
        hwnd,
        ID_CHK_DRY_RUN,
        hinstance,
        dpi,
        font_ui,
    );

    let state = Box::new(AppState {
        hinstance,
        dpi,
        busy: false,
        advanced_expanded: false,
        verdict_tone: VerdictTone::Neutral,
        stage_tone: VerdictTone::Neutral,
        drives: Vec::new(),
        known_drive_letters: Vec::new(),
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
        grp_usb,
        combo_drive,
        btn_refresh,
        chk_auto_guard,
        lbl_auto_guard_hint,
        lbl_verdict,
        grp_actions,
        btn_simple_clean,
        btn_simple_protect,
        btn_simple_safecopy,
        btn_simple_format,
        grp_result,
        progress_bar,
        lbl_stage,
        edit_log,
        lbl_simple_note,
        btn_toggle_advanced,
        grp_advanced,
        btn_personal_quarantine,
        btn_verify,
        btn_provision_adv,
        btn_clear_log,
        chk_fixed_usb,
        lbl_label,
        edit_label,
        lbl_datadir,
        edit_datadir,
        btn_regen_dir,
        lbl_profile,
        combo_profile,
        lbl_format,
        combo_format,
        chk_bitlocker,
        lbl_bl_path,
        edit_bl_path,
        btn_bl_browse,
        lbl_bl_last4,
        edit_bl_last4,
        lbl_sign_key,
        edit_sign_key,
        btn_sign_browse,
        lbl_verify_key,
        edit_verify_key,
        btn_verify_browse,
        chk_dry_run,
    });

    let state_ptr = Box::into_raw(state);
    SetWindowLongPtrW(hwnd, GWLP_USERDATA, state_ptr as isize);

    let st = &mut *state_ptr;
    set_advanced_visibility(st, false);
    append_log(
        st,
        &format!(
            "Sẵn sàng: USB An Toàn v{TOOL_VERSION} — Chọn USB và bấm 1 nút để bắt đầu."
        ),
    );
    // Initial snapshot populates known_drive_letters without triggering unsolicited Auto-Guard.
    let _ = refresh_drives(hwnd, st);
}

unsafe fn set_advanced_visibility(state: &AppState, visible: bool) {
    let cmd = if visible { SW_SHOW } else { SW_HIDE };
    for h in state.advanced_handles() {
        if !h.is_null() {
            ShowWindow(h, cmd);
        }
    }
}

unsafe fn rebuild_fonts(state: &mut AppState) {
    state.destroy_fonts();
    let dpi = state.dpi;
    state.font_title = create_font("Segoe UI", 17, FW_BOLD, dpi);
    state.font_subtitle = create_font("Segoe UI", 12, FW_NORMAL, dpi);
    state.font_bold = create_font("Segoe UI", 13, FW_SEMIBOLD, dpi);
    state.font_ui = create_font("Segoe UI", 13, FW_NORMAL, dpi);
    state.font_mono = create_font("Consolas", 12, FW_NORMAL, dpi);

    for h in [
        state.grp_usb,
        state.chk_auto_guard,
        state.lbl_verdict,
        state.grp_actions,
        state.btn_simple_clean,
        state.btn_simple_protect,
        state.btn_simple_safecopy,
        state.btn_simple_format,
        state.grp_result,
        state.lbl_stage,
        state.btn_toggle_advanced,
        state.grp_advanced,
        state.btn_personal_quarantine,
        state.btn_verify,
        state.btn_provision_adv,
        state.chk_bitlocker,
    ] {
        set_font(h, state.font_bold);
    }
    for h in [
        state.combo_drive,
        state.btn_refresh,
        state.btn_clear_log,
        state.chk_fixed_usb,
        state.lbl_label,
        state.edit_label,
        state.lbl_datadir,
        state.btn_regen_dir,
        state.lbl_profile,
        state.combo_profile,
        state.lbl_format,
        state.combo_format,
        state.lbl_bl_path,
        state.edit_bl_path,
        state.btn_bl_browse,
        state.lbl_bl_last4,
        state.lbl_sign_key,
        state.edit_sign_key,
        state.btn_sign_browse,
        state.lbl_verify_key,
        state.edit_verify_key,
        state.btn_verify_browse,
        state.chk_dry_run,
    ] {
        set_font(h, state.font_ui);
    }
    for h in [state.lbl_auto_guard_hint, state.lbl_simple_note] {
        set_font(h, state.font_subtitle);
    }
    for h in [state.edit_log, state.edit_datadir, state.edit_bl_last4] {
        set_font(h, state.font_mono);
    }
}

unsafe fn apply_layout(state: &AppState) {
    let layout = compute_main_layout(state.advanced_expanded);
    let dpi = state.dpi;

    // Simple Mode controls (always positioned cleanly for current mode width)
    move_ctrl(state.grp_usb, layout.grp_usb, dpi, None);
    move_ctrl(
        state.combo_drive,
        layout.combo_drive,
        dpi,
        Some(COMBO_DRIVE_DROP_H),
    );
    move_ctrl(state.btn_refresh, layout.btn_refresh, dpi, None);
    move_ctrl(state.chk_auto_guard, layout.chk_auto_guard, dpi, None);
    move_ctrl(
        state.lbl_auto_guard_hint,
        layout.lbl_auto_guard_hint,
        dpi,
        None,
    );
    move_ctrl(state.lbl_verdict, layout.lbl_verdict, dpi, None);

    move_ctrl(state.grp_actions, layout.grp_actions, dpi, None);
    move_ctrl(state.btn_simple_clean, layout.btn_simple_clean, dpi, None);
    move_ctrl(
        state.btn_simple_protect,
        layout.btn_simple_protect,
        dpi,
        None,
    );
    move_ctrl(
        state.btn_simple_safecopy,
        layout.btn_simple_safecopy,
        dpi,
        None,
    );
    move_ctrl(state.btn_simple_format, layout.btn_simple_format, dpi, None);

    move_ctrl(state.grp_result, layout.grp_result, dpi, None);
    move_ctrl(state.progress_bar, layout.progress_bar, dpi, None);
    move_ctrl(state.lbl_stage, layout.lbl_stage, dpi, None);
    move_ctrl(state.edit_log, layout.edit_log, dpi, None);
    move_ctrl(state.lbl_simple_note, layout.lbl_simple_note, dpi, None);
    move_ctrl(
        state.btn_toggle_advanced,
        layout.btn_toggle_advanced,
        dpi,
        None,
    );

    // Advanced Mode controls (always kept in sync with current DPI)
    move_ctrl(state.grp_advanced, layout.grp_advanced, dpi, None);
    move_ctrl(
        state.btn_personal_quarantine,
        layout.btn_personal_quarantine,
        dpi,
        None,
    );
    move_ctrl(state.btn_verify, layout.btn_verify, dpi, None);
    move_ctrl(state.btn_provision_adv, layout.btn_provision_adv, dpi, None);
    move_ctrl(state.btn_clear_log, layout.btn_clear_log, dpi, None);
    move_ctrl(state.chk_fixed_usb, layout.chk_fixed_usb, dpi, None);

    move_ctrl(state.lbl_label, layout.lbl_label, dpi, None);
    move_ctrl(state.edit_label, layout.edit_label, dpi, None);
    move_ctrl(state.lbl_datadir, layout.lbl_datadir, dpi, None);
    move_ctrl(state.edit_datadir, layout.edit_datadir, dpi, None);
    move_ctrl(state.btn_regen_dir, layout.btn_regen_dir, dpi, None);

    move_ctrl(state.lbl_profile, layout.lbl_profile, dpi, None);
    move_ctrl(
        state.combo_profile,
        layout.combo_profile,
        dpi,
        Some(COMBO_PROFILE_DROP_H),
    );
    move_ctrl(state.lbl_format, layout.lbl_format, dpi, None);
    move_ctrl(
        state.combo_format,
        layout.combo_format,
        dpi,
        Some(COMBO_FORMAT_DROP_H),
    );

    move_ctrl(state.chk_bitlocker, layout.chk_bitlocker, dpi, None);
    move_ctrl(state.lbl_bl_path, layout.lbl_bl_path, dpi, None);
    move_ctrl(state.edit_bl_path, layout.edit_bl_path, dpi, None);
    move_ctrl(state.btn_bl_browse, layout.btn_bl_browse, dpi, None);

    move_ctrl(state.lbl_bl_last4, layout.lbl_bl_last4, dpi, None);
    move_ctrl(state.edit_bl_last4, layout.edit_bl_last4, dpi, None);
    move_ctrl(state.lbl_sign_key, layout.lbl_sign_key, dpi, None);
    move_ctrl(state.edit_sign_key, layout.edit_sign_key, dpi, None);
    move_ctrl(state.btn_sign_browse, layout.btn_sign_browse, dpi, None);

    move_ctrl(state.lbl_verify_key, layout.lbl_verify_key, dpi, None);
    move_ctrl(state.edit_verify_key, layout.edit_verify_key, dpi, None);
    move_ctrl(state.btn_verify_browse, layout.btn_verify_browse, dpi, None);
    move_ctrl(state.chk_dry_run, layout.chk_dry_run, dpi, None);
}

unsafe fn resize_main_window_for_mode(hwnd: HWND, state: &AppState) {
    let layout = compute_main_layout(state.advanced_expanded);
    let mut rc = RECT {
        left: 0,
        top: 0,
        right: scale(layout.client_w, state.dpi),
        bottom: scale(layout.client_h, state.dpi),
    };
    AdjustWindowRectEx(&mut rc, MAIN_WND_STYLE, FALSE, 0);
    let new_w = rc.right - rc.left;
    let new_h = rc.bottom - rc.top;

    let mut cur_rc: RECT = zeroed();
    GetWindowRect(hwnd, &mut cur_rc);
    let screen_w = GetSystemMetrics(SM_CXSCREEN);
    let screen_h = GetSystemMetrics(SM_CYSCREEN);
    let new_x = cur_rc.left.min((screen_w - new_w).max(0)).max(0);
    let new_y = cur_rc.top.min((screen_h - new_h).max(0)).max(0);

    SetWindowPos(
        hwnd,
        null_mut(),
        new_x,
        new_y,
        new_w,
        new_h,
        SWP_NOZORDER | SWP_NOACTIVATE,
    );
}

unsafe fn toggle_advanced_mode(hwnd: HWND, state: &mut AppState) {
    if state.busy {
        return;
    }
    state.advanced_expanded = !state.advanced_expanded;
    if state.advanced_expanded {
        set_text(state.btn_toggle_advanced, TOGGLE_COLLAPSE_LABEL_VI);
        set_text(state.lbl_simple_note, SIMPLE_NOTE_EXPANDED_VI);
    } else {
        set_text(state.btn_toggle_advanced, TOGGLE_EXPAND_LABEL_VI);
        set_text(state.lbl_simple_note, SIMPLE_NOTE_COLLAPSED_VI);
    }
    resize_main_window_for_mode(hwnd, state);
    set_advanced_visibility(state, state.advanced_expanded);
    apply_layout(state);
    update_selected_drive_status(state);
    InvalidateRect(hwnd, null(), TRUE);
    UpdateWindow(hwnd);
}

unsafe fn set_controls_busy(state: &mut AppState, busy: bool) {
    state.busy = busy;
    let en = if busy { FALSE } else { TRUE };
    for h in [
        state.combo_drive,
        state.btn_refresh,
        state.chk_auto_guard,
        state.btn_toggle_advanced,
        state.btn_simple_clean,
        state.btn_simple_protect,
        state.btn_simple_safecopy,
        state.btn_personal_quarantine,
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
        EnableWindow(state.btn_simple_format, FALSE);
        EnableWindow(state.btn_provision_adv, FALSE);
    } else {
        update_selected_drive_status(state);
    }
}

unsafe fn refresh_drives(hwnd: HWND, state: &mut AppState) -> Vec<DriveInfo> {
    let prev_letter = combo_index(state.combo_drive)
        .and_then(|idx| state.drives.get(idx))
        .map(|(d, _)| d.drive_letter);
    let prev_known = state.known_drive_letters.clone();

    SendMessageW(state.combo_drive, CB_RESETCONTENT, 0, 0);
    state.drives.clear();

    let backend = default_backend();
    let allow_fixed = is_checked(state.chk_fixed_usb);
    let mut policy = SafetyPolicy::default();
    policy.allow_fixed_usb_override = allow_fixed;

    let mut newly_arrived = Vec::new();

    match backend.enumerate_drives() {
        Ok(list) => {
            let evaluated = filter_safe_drives(&list, &policy);
            newly_arrived = detect_newly_arrived_drives(&prev_known, &evaluated);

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
            state.known_drive_letters = evaluated
                .iter()
                .map(|(d, _)| d.drive_letter.to_ascii_uppercase())
                .collect();
            state.drives = evaluated;

            if !state.drives.is_empty() {
                let pick = restore_idx.or(first_allowed_idx).unwrap_or(0);
                SendMessageW(state.combo_drive, CB_SETCURSEL, pick as WPARAM, 0);
                append_log(
                    state,
                    &format!("Đã tìm thấy {} ổ đĩa khả dụng.", state.drives.len()),
                );
            } else {
                append_log(state, "Chưa thấy ổ USB nào. Hãy cắm USB rồi bấm \"Làm mới\".");
            }
        }
        Err(err) => {
            append_log(state, &format!("[LỖI] Không thể đọc danh sách ổ USB: {err}"));
            set_text(
                state.lbl_verdict,
                &format!("Không đọc được danh sách ổ USB: {err}"),
            );
            state.verdict_tone = VerdictTone::Blocked;
        }
    }

    update_selected_drive_status(state);
    InvalidateRect(hwnd, null(), FALSE);
    newly_arrived
}

unsafe fn update_selected_drive_status(state: &mut AppState) {
    let Some(idx) = combo_index(state.combo_drive) else {
        set_text(
            state.lbl_verdict,
            "Chưa có ổ USB — Hãy cắm USB vào máy rồi bấm \"Làm mới\".",
        );
        state.verdict_tone = VerdictTone::Neutral;
        for h in [
            state.btn_simple_clean,
            state.btn_simple_protect,
            state.btn_simple_safecopy,
            state.btn_simple_format,
            state.btn_provision_adv,
            state.btn_personal_quarantine,
            state.btn_verify,
        ] {
            EnableWindow(h, FALSE);
        }
        InvalidateRect(state.lbl_verdict, null(), TRUE);
        return;
    };

    let Some((drive, verdict)) = state.drives.get(idx) else {
        return;
    };

    let text = if state.advanced_expanded {
        format_drive_verdict_banner(drive, verdict)
    } else {
        format_simple_drive_status(drive, verdict)
    };
    set_text(state.lbl_verdict, &text);

    let format_allowed = match verdict {
        DriveSafetyVerdict::Allowed { warnings } => {
            state.verdict_tone = if warnings.is_empty() {
                VerdictTone::Safe
            } else {
                VerdictTone::Warning
            };
            !state.busy
        }
        DriveSafetyVerdict::Blocked { .. } => {
            state.verdict_tone = VerdictTone::Blocked;
            false
        }
    };
    let format_en = if format_allowed { TRUE } else { FALSE };
    EnableWindow(state.btn_simple_format, format_en);
    EnableWindow(state.btn_provision_adv, format_en);

    // 1-click protection works on ANY non-system USB (NTFS, exFAT, FAT32, hardware RO).
    let allow_personal =
        !state.busy && !drive.is_system_or_boot && !drive.has_pagefile_or_hiber;
    let personal_en = if allow_personal { TRUE } else { FALSE };
    EnableWindow(state.btn_simple_clean, personal_en);
    EnableWindow(state.btn_simple_protect, personal_en);
    EnableWindow(state.btn_simple_safecopy, personal_en);
    EnableWindow(state.btn_personal_quarantine, personal_en);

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

unsafe fn browse_save_file(
    parent: HWND,
    title: &str,
    default_name: &str,
    filter: &[u16],
) -> Option<String> {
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

// ============================================================================
// v3.3.0 1-Click Simple Mode Flows + Provision / Verify / Quarantine
// ============================================================================

unsafe fn selected_personal_usb(hwnd: HWND, state: &AppState) -> Option<DriveInfo> {
    let Some(idx) = combo_index(state.combo_drive) else {
        show_msg(
            hwnd,
            "Chưa chọn ổ USB",
            "Vui lòng cắm USB và chọn ổ USB trong danh sách trước khi thực hiện.",
            MB_OK | MB_ICONWARNING,
        );
        return None;
    };

    let drive = state.drives[idx].0.clone();
    if drive.is_system_or_boot || drive.has_pagefile_or_hiber {
        show_msg(
            hwnd,
            "Chặn thao tác trên ổ đĩa hệ thống",
            &format!(
                "Ổ đĩa [{}:] là ổ hệ thống của máy tính. USB An Toàn chỉ thao tác trên ổ USB cắm ngoài.",
                drive.drive_letter
            ),
            MB_OK | MB_ICONERROR,
        );
        return None;
    }
    Some(drive)
}

unsafe fn start_oneclick_clean_flow(hwnd: HWND, state: &mut AppState) {
    if state.busy {
        return;
    }
    let Some(drive) = selected_personal_usb(hwnd, state) else {
        return;
    };

    set_controls_busy(state, true);
    SendMessageW(state.progress_bar, PBM_SETSTATE, PBST_NORMAL as WPARAM, 0);
    SendMessageW(state.progress_bar, PBM_SETPOS, 35, 0);
    set_stage_status(
        state,
        &format!("Đang quét và làm sạch USB [{}:]...", drive.drive_letter),
        VerdictTone::Neutral,
    );
    append_log(
        state,
        &format!("Bắt đầu Quét & Làm sạch USB [{}:]...", drive.drive_letter),
    );

    let target_hwnd = SendHwnd::from_hwnd(hwnd);
    let mount_path = drive_root_path(drive.drive_letter);

    thread::spawn(move || {
        let outcome = oneclick_scan_and_clean(&mount_path, None);
        let boxed = Box::into_raw(Box::new(outcome));
        unsafe {
            PostMessageW(
                target_hwnd.as_hwnd(),
                WM_APP_ONECLICK_CLEAN_DONE,
                0,
                boxed as LPARAM,
            );
        }
    });
}

unsafe fn start_oneclick_protect_flow(hwnd: HWND, state: &mut AppState) {
    if state.busy {
        return;
    }
    let Some(drive) = selected_personal_usb(hwnd, state) else {
        return;
    };

    let label = if state.advanced_expanded {
        let raw = get_text(state.edit_label);
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        }
    } else {
        None
    };

    set_controls_busy(state, true);
    SendMessageW(state.progress_bar, PBM_SETSTATE, PBST_NORMAL as WPARAM, 0);
    SendMessageW(state.progress_bar, PBM_SETPOS, 30, 0);
    set_stage_status(
        state,
        &format!("Đang kiểm tra và bật bảo vệ cho USB [{}:]...", drive.drive_letter),
        VerdictTone::Neutral,
    );
    append_log(
        state,
        &format!("Bắt đầu Bảo vệ USB [{}:]...", drive.drive_letter),
    );

    let target_hwnd = SendHwnd::from_hwnd(hwnd);
    let mount_path = drive_root_path(drive.drive_letter);

    thread::spawn(move || {
        let outcome = oneclick_protect(&mount_path, None, label.as_deref());
        let boxed = Box::into_raw(Box::new(outcome));
        unsafe {
            PostMessageW(
                target_hwnd.as_hwnd(),
                WM_APP_ONECLICK_PROTECT_DONE,
                0,
                boxed as LPARAM,
            );
        }
    });
}

unsafe fn start_oneclick_safecopy_flow(hwnd: HWND, state: &mut AppState) {
    if state.busy {
        return;
    }
    let Some(drive) = selected_personal_usb(hwnd, state) else {
        return;
    };

    set_controls_busy(state, true);
    SendMessageW(state.progress_bar, PBM_SETSTATE, PBST_NORMAL as WPARAM, 0);
    SendMessageW(state.progress_bar, PBM_SETPOS, 40, 0);
    set_stage_status(
        state,
        &format!(
            "Đang chép tài liệu sạch từ USB [{}:] về máy tính...",
            drive.drive_letter
        ),
        VerdictTone::Neutral,
    );
    append_log(
        state,
        &format!(
            "Bắt đầu Lấy tài liệu sạch từ USB [{}:] (sẽ tự mở thư mục khi xong)...",
            drive.drive_letter
        ),
    );

    let target_hwnd = SendHwnd::from_hwnd(hwnd);
    let mount_path = drive_root_path(drive.drive_letter);

    thread::spawn(move || {
        let outcome = oneclick_safe_copy(&mount_path, None, None, true);
        let boxed = Box::into_raw(Box::new(outcome));
        unsafe {
            PostMessageW(
                target_hwnd.as_hwnd(),
                WM_APP_ONECLICK_SAFECOPY_DONE,
                0,
                boxed as LPARAM,
            );
        }
    });
}

unsafe fn start_provision_flow(hwnd: HWND, state: &mut AppState, simple_mode: bool) {
    if state.busy {
        return;
    }

    let Some(idx) = combo_index(state.combo_drive) else {
        show_msg(
            hwnd,
            "Chưa chọn ổ USB",
            "Vui lòng cắm và chọn ổ USB trước khi tạo mới.",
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
                "Không thể định dạng ổ đĩa {}:\r\n• {}",
                drive.drive_letter,
                reasons.join("\r\n• ")
            ),
            MB_OK | MB_ICONERROR,
        );
        return;
    }

    let (
        volume_label,
        data_dir_name,
        profile,
        format_mode,
        allow_fixed_usb,
        dry_run,
        bitlocker_enabled,
        bitlocker,
    ) = if simple_mode {
        // 1-click v2.6-style NTFS hardening: zero technical input required.
        let defaults = default_simple_provision_defaults();
        let existing_dir = get_text(state.edit_datadir).trim().to_string();
        let data_dir = if !existing_dir.is_empty() && validate_data_dir_name(&existing_dir).is_ok() {
            existing_dir
        } else {
            set_text(state.edit_datadir, &defaults.data_dir_name);
            defaults.data_dir_name
        };
        if get_text(state.edit_label).trim().is_empty() {
            set_text(state.edit_label, &defaults.volume_label);
        }
        (
            defaults.volume_label,
            data_dir,
            defaults.profile,
            defaults.format_mode,
            defaults.allow_fixed_usb_override,
            defaults.dry_run,
            defaults.bitlocker_enabled,
            None,
        )
    } else {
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

        let mut data_dir_name = get_text(state.edit_datadir).trim().to_string();
        if data_dir_name.is_empty() {
            data_dir_name = generate_data_dir_name();
            set_text(state.edit_datadir, &data_dir_name);
        }
        if let Err(err) = validate_data_dir_name(&data_dir_name) {
            show_msg(
                hwnd,
                "Tên thư mục dữ liệu không hợp lệ",
                &format!("Tên thư mục DATA_* không hợp lệ: {err}"),
                MB_OK | MB_ICONERROR,
            );
            return;
        }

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

        (
            volume_label,
            data_dir_name,
            profile,
            format_mode,
            allow_fixed_usb,
            dry_run,
            bitlocker_enabled,
            bitlocker,
        )
    };

    // Use configured org key if present; otherwise auto-load/create personal Ed25519 keypair silently.
    let signing_key_input = get_text(state.edit_sign_key);
    let signing_key_hex = match resolve_optional_hex_key(&signing_key_input, "Khóa ký Ed25519") {
        Ok(Some(org_hex)) => Some(org_hex),
        Ok(None) => match ensure_personal_keypair(None) {
            Ok(keys) => Some(keys.signing_key_hex),
            Err(err) => {
                show_msg(
                    hwnd,
                    "Không thể khởi tạo khóa bảo vệ cá nhân",
                    &err,
                    MB_OK | MB_ICONERROR,
                );
                return;
            }
        },
        Err(err) => {
            show_msg(hwnd, "Lỗi khóa ký số", &err, MB_OK | MB_ICONERROR);
            return;
        }
    };

    // Mandatory safe drive-letter confirmation dialog before formatting!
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
            &format!("Đã hủy thao tác tạo mới ổ USB [{}:].", drive.drive_letter),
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
    set_stage_status(
        state,
        &format!("Đang tạo mới USB An Toàn [{}:]...", req.target_drive_letter),
        VerdictTone::Neutral,
    );
    if simple_mode {
        append_log(
            state,
            &format!(
                "Bắt đầu Tạo mới USB An Toàn [{}:] (thư mục {})...",
                req.target_drive_letter, req.data_dir_name
            ),
        );
    } else {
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
    }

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
    let verifying_key = match resolve_personal_verifying_key(&key_input, None) {
        Ok(k) => k,
        Err(err) => {
            show_msg(hwnd, "Lỗi khóa kiểm định", &err, MB_OK | MB_ICONERROR);
            return;
        }
    };

    set_controls_busy(state, true);
    SendMessageW(state.progress_bar, PBM_SETSTATE, PBST_NORMAL as WPARAM, 0);
    SendMessageW(state.progress_bar, PBM_SETPOS, 35, 0);
    set_stage_status(
        state,
        &format!("Đang giám định toàn vẹn USB [{}:]...", drive.drive_letter),
        VerdictTone::Neutral,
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

unsafe fn start_auto_guard_scan_flow(hwnd: HWND, state: &mut AppState, drive: DriveInfo) {
    if state.busy {
        return;
    }

    let arrived_letter = drive.drive_letter.to_ascii_uppercase();
    if let Some(pos) = state
        .drives
        .iter()
        .position(|(d, _)| d.drive_letter.to_ascii_uppercase() == arrived_letter)
    {
        SendMessageW(state.combo_drive, CB_SETCURSEL, pos as WPARAM, 0);
        update_selected_drive_status(state);
    }

    let key_input = get_text(state.edit_verify_key);
    let verifying_key = match resolve_personal_verifying_key(&key_input, None) {
        Ok(k) => k,
        Err(err) => {
            append_log(
                state,
                &format!(
                    "[AUTO-GUARD] Bỏ qua khóa kiểm định tùy chọn không hợp lệ ({err}); tiếp tục quét mã độc."
                ),
            );
            None
        }
    };

    set_controls_busy(state, true);
    SendMessageW(state.progress_bar, PBM_SETSTATE, PBST_NORMAL as WPARAM, 0);
    SendMessageW(state.progress_bar, PBM_SETPOS, 35, 0);
    set_stage_status(
        state,
        &format!("Đang tự quét an toàn USB mới cắm [{arrived_letter}:]..."),
        VerdictTone::Neutral,
    );
    append_log(state, &format_auto_guard_arrival_log(&drive));

    let target_hwnd = SendHwnd::from_hwnd(hwnd);
    let mount_path = drive_root_path(arrived_letter);

    thread::spawn(move || {
        let outcome = scan_usb(&mount_path, verifying_key.as_deref());
        let boxed = Box::into_raw(Box::new(outcome));
        unsafe {
            PostMessageW(
                target_hwnd.as_hwnd(),
                WM_APP_AUTOGUARD_SCAN_DONE,
                0,
                boxed as LPARAM,
            );
        }
    });
}

unsafe fn start_personal_quarantine_flow(hwnd: HWND, state: &mut AppState) {
    if state.busy {
        return;
    }
    let Some(drive) = selected_personal_usb(hwnd, state) else {
        return;
    };

    set_controls_busy(state, true);
    SendMessageW(state.progress_bar, PBM_SETSTATE, PBST_NORMAL as WPARAM, 0);
    SendMessageW(state.progress_bar, PBM_SETPOS, 35, 0);
    set_stage_status(
        state,
        &format!(
            "Đang kiểm tra Kho Cách Ly (.usbat_quarantine) trên USB [{}:]...",
            drive.drive_letter
        ),
        VerdictTone::Neutral,
    );
    append_log(
        state,
        &format!(
            "Kiểm tra danh sách Kho Cách Ly (.usbat_quarantine) trên thiết bị {}...",
            drive.display_summary()
        ),
    );

    let target_hwnd = SendHwnd::from_hwnd(hwnd);
    let mount_path = drive_root_path(drive.drive_letter);

    thread::spawn(move || {
        let outcome = list_quarantine(&mount_path);
        let payload: (PathBuf, Result<Vec<QuarantinedItem>, CoreError>) = (mount_path, outcome);
        let boxed = Box::into_raw(Box::new(payload));
        unsafe {
            PostMessageW(
                target_hwnd.as_hwnd(),
                WM_APP_QUARANTINE_LIST_DONE,
                0,
                boxed as LPARAM,
            );
        }
    });
}

unsafe fn start_personal_restore_flow(
    hwnd: HWND,
    state: &mut AppState,
    mount_path: PathBuf,
    quarantine_name: String,
) {
    if state.busy {
        return;
    }

    set_controls_busy(state, true);
    SendMessageW(state.progress_bar, PBM_SETSTATE, PBST_NORMAL as WPARAM, 0);
    SendMessageW(state.progress_bar, PBM_SETPOS, 50, 0);
    set_stage_status(
        state,
        &format!("Đang khôi phục tệp '{quarantine_name}' từ Kho Cách Ly..."),
        VerdictTone::Warning,
    );
    append_log(
        state,
        &format!(
            "Bắt đầu khôi phục an toàn '{}' từ Kho Cách Ly trên {}...",
            quarantine_name,
            mount_path.display()
        ),
    );

    let target_hwnd = SendHwnd::from_hwnd(hwnd);

    thread::spawn(move || {
        let outcome = restore_from_quarantine(&mount_path, &quarantine_name, None);
        let boxed = Box::into_raw(Box::new(outcome));
        unsafe {
            PostMessageW(
                target_hwnd.as_hwnd(),
                WM_APP_RESTORE_DONE,
                0,
                boxed as LPARAM,
            );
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
        "Xác nhận xóa dữ liệu & Tạo mới ổ USB [{target_drive}:]"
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
        DipRect::new(18, 56, 530, 158),
        None,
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
            "XÁC NHẬN AN TOÀN: Nhập đúng ký tự ổ USB mục tiêu (ví dụ: {target_drive}:) để tiếp tục:"
        ),
        WS_CHILD | WS_VISIBLE,
        DipRect::new(18, 226, 530, 22),
        None,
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
        DipRect::new(18, 252, 140, 28),
        None,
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
        DipRect::new(168, 257, 240, 20),
        None,
        dlg_hwnd,
        0,
        app.hinstance,
        dpi,
        app.font_ui,
    );

    make_control(
        0,
        "BUTTON",
        "Xác nhận Tạo mới",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON as u32,
        DipRect::new(286, 296, 156, 34),
        None,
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
        DipRect::new(452, 296, 96, 34),
        None,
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
                let warn = to_wide("CẢNH BÁO XÓA DỮ LIỆU — XÁC NHẬN KÝ TỰ Ổ USB TRƯỚC KHI FORMAT");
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
                } else if ctrl == state.lbl_stage {
                    let color = match state.stage_tone {
                        VerdictTone::Safe => CLR_TEXT_OK,
                        VerdictTone::Warning => CLR_TEXT_WARN,
                        VerdictTone::Blocked => CLR_TEXT_DANGER,
                        VerdictTone::Neutral => CLR_TEXT_PRIMARY,
                    };
                    SetTextColor(hdc, color);
                } else if ctrl == state.lbl_auto_guard_hint || ctrl == state.lbl_simple_note {
                    SetTextColor(hdc, CLR_TEXT_MUTED);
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
                            "Phát hiện cắm/rút USB — Tự động cập nhật danh sách...",
                        );
                        let newly_arrived = refresh_drives(hwnd, state);
                        let is_arrival_event =
                            event == DBT_DEVICEARRIVAL || event == DBT_DEVNODES_CHANGED;
                        if is_arrival_event && is_checked(state.chk_auto_guard) {
                            if let Some(arrived_drive) = newly_arrived.into_iter().next() {
                                start_auto_guard_scan_flow(hwnd, state, arrived_drive);
                            }
                        }
                    }
                }
            }
            1
        }
        WM_DPICHANGED => {
            if let Some(state) = get_state_mut(hwnd) {
                let new_dpi = loword(wparam) as u32;
                if new_dpi >= 96 && new_dpi != state.dpi {
                    state.dpi = new_dpi;
                    rebuild_fonts(state);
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
                } else {
                    resize_main_window_for_mode(hwnd, state);
                }
                apply_layout(state);
                InvalidateRect(hwnd, null(), TRUE);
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
                SendMessageW(
                    state.progress_bar,
                    PBM_SETPOS,
                    progress.percent as WPARAM,
                    0,
                );
                let line = if state.advanced_expanded {
                    format!(
                        "[{:3}%] {} — {}",
                        progress.percent,
                        stage_name_vi(progress.stage),
                        progress.message_vi
                    )
                } else {
                    format!("[{:3}%] {}", progress.percent, progress.message_vi)
                };
                set_stage_status(state, &line, VerdictTone::Neutral);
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
                        let summary_text = if state.advanced_expanded || res.dry_run {
                            format_provision_result_text(&res)
                        } else {
                            format_provision_result_simple(&res)
                        };
                        set_stage_status(
                            state,
                            if res.dry_run {
                                "Hoàn tất kiểm tra giả lập (Dry-Run) — ĐẠT."
                            } else {
                                "HOÀN TẤT — Tạo mới USB An Toàn thành công!"
                            },
                            VerdictTone::Safe,
                        );
                        append_log(state, &summary_text);
                        show_msg(
                            hwnd,
                            &format!("USB An Toàn v{TOOL_VERSION} — Thành công"),
                            &summary_text,
                            MB_OK | MB_ICONINFORMATION,
                        );
                        let _ = refresh_drives(hwnd, state);
                    }
                    Err(err) => {
                        SendMessageW(state.progress_bar, PBM_SETSTATE, PBST_ERROR as WPARAM, 0);
                        let (title, body) = if state.advanced_expanded {
                            format_core_error_dialog(&err)
                        } else {
                            format_simple_error_dialog("tạo mới USB An Toàn", &err)
                        };
                        set_stage_status(
                            state,
                            &format!("THẤT BẠI: {}", err.message_vi),
                            VerdictTone::Blocked,
                        );
                        append_log(state, &format!("=== LỖI TẠO MỚI USB ===\r\n{body}"));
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

                let (bar_state, tone, icon, status_line, title) = match report.status {
                    VerifyStatus::Pass => (
                        PBST_NORMAL,
                        VerdictTone::Safe,
                        MB_ICONINFORMATION,
                        format!(
                            "GIÁM ĐỊNH ĐẠT (PASS) — Ổ đĩa [{}:] toàn vẹn hợp lệ.",
                            report.drive_letter
                        ),
                        format!(
                            "Kết quả giám định USB [{}:] — ĐẠT (PASS)",
                            report.drive_letter
                        ),
                    ),
                    VerifyStatus::Fail => (
                        PBST_ERROR,
                        VerdictTone::Warning,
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
                        VerdictTone::Blocked,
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
                set_stage_status(state, &status_line, tone);
                show_msg(hwnd, &title, &text, MB_OK | icon);
            }
            0
        }
        WM_APP_ONECLICK_PROTECT_DONE => {
            let outcome = Box::from_raw(lparam as *mut Result<OneClickProtectReport, CoreError>);
            if let Some(state) = get_state_mut(hwnd) {
                set_controls_busy(state, false);
                SendMessageW(state.progress_bar, PBM_SETPOS, 100, 0);
                match *outcome {
                    Ok(report) => {
                        let simple_text = format_oneclick_protect_simple(&report);
                        append_log(state, &simple_text);
                        if state.advanced_expanded {
                            if let Some(ref clean) = report.clean {
                                append_log(state, &format_clean_report_text(clean));
                            }
                            if let Some(ref seal) = report.seal {
                                append_log(state, &format_seal_report_text(seal));
                            }
                        }
                        let ok_status = report.status == "PROTECTED"
                            || report.status == "CLEANED_AND_PROTECTED";
                        let (bar_state, tone, icon) = if ok_status {
                            (PBST_NORMAL, VerdictTone::Safe, MB_ICONINFORMATION)
                        } else {
                            (PBST_ERROR, VerdictTone::Warning, MB_ICONWARNING)
                        };
                        SendMessageW(state.progress_bar, PBM_SETSTATE, bar_state as WPARAM, 0);
                        set_stage_status(state, &report.headline_vi, tone);
                        show_msg(
                            hwnd,
                            &format!("USB An Toàn v{TOOL_VERSION} — Bảo vệ USB"),
                            &simple_text,
                            MB_OK | icon,
                        );
                    }
                    Err(err) => {
                        SendMessageW(state.progress_bar, PBM_SETSTATE, PBST_ERROR as WPARAM, 0);
                        let (title, body) = format_simple_error_dialog("bảo vệ USB", &err);
                        set_stage_status(
                            state,
                            &format!("Chưa bảo vệ được USB: {}", err.message_vi),
                            VerdictTone::Blocked,
                        );
                        append_log(state, &body);
                        show_msg(hwnd, &title, &body, MB_OK | MB_ICONERROR);
                    }
                }
            }
            0
        }
        WM_APP_ONECLICK_CLEAN_DONE => {
            let outcome = Box::from_raw(lparam as *mut Result<OneClickCleanReport, CoreError>);
            if let Some(state) = get_state_mut(hwnd) {
                set_controls_busy(state, false);
                SendMessageW(state.progress_bar, PBM_SETPOS, 100, 0);
                match *outcome {
                    Ok(report) => {
                        let simple_text = format_oneclick_clean_simple(&report);
                        append_log(state, &simple_text);
                        if state.advanced_expanded {
                            append_log(state, &format_scan_report_text(&report.scan));
                            if let Some(ref clean) = report.clean {
                                append_log(state, &format_clean_report_text(clean));
                            }
                        }
                        let ok_status = report.status == "CLEAN" || report.status == "CLEANED";
                        let (bar_state, tone, icon) = if ok_status {
                            (PBST_NORMAL, VerdictTone::Safe, MB_ICONINFORMATION)
                        } else {
                            (PBST_ERROR, VerdictTone::Warning, MB_ICONWARNING)
                        };
                        SendMessageW(state.progress_bar, PBM_SETSTATE, bar_state as WPARAM, 0);
                        set_stage_status(state, &report.headline_vi, tone);
                        show_msg(
                            hwnd,
                            &format!("USB An Toàn v{TOOL_VERSION} — Quét & Làm sạch USB"),
                            &simple_text,
                            MB_OK | icon,
                        );
                    }
                    Err(err) => {
                        SendMessageW(state.progress_bar, PBM_SETSTATE, PBST_ERROR as WPARAM, 0);
                        let (title, body) = format_simple_error_dialog("quét & làm sạch USB", &err);
                        set_stage_status(
                            state,
                            &format!("Chưa quét/làm sạch được USB: {}", err.message_vi),
                            VerdictTone::Blocked,
                        );
                        append_log(state, &body);
                        show_msg(hwnd, &title, &body, MB_OK | MB_ICONERROR);
                    }
                }
            }
            0
        }
        WM_APP_ONECLICK_SAFECOPY_DONE => {
            let outcome = Box::from_raw(lparam as *mut Result<OneClickSafeCopyReport, CoreError>);
            if let Some(state) = get_state_mut(hwnd) {
                set_controls_busy(state, false);
                SendMessageW(state.progress_bar, PBM_SETPOS, 100, 0);
                match *outcome {
                    Ok(report) => {
                        let simple_text = format_oneclick_safe_copy_simple(&report);
                        append_log(state, &simple_text);
                        if state.advanced_expanded {
                            append_log(state, &format_safe_copy_report_text(&report.copy));
                        }
                        SendMessageW(state.progress_bar, PBM_SETSTATE, PBST_NORMAL as WPARAM, 0);
                        set_stage_status(state, &report.headline_vi, VerdictTone::Safe);
                        show_msg(
                            hwnd,
                            &format!("USB An Toàn v{TOOL_VERSION} — Lấy tài liệu sạch"),
                            &simple_text,
                            MB_OK | MB_ICONINFORMATION,
                        );
                    }
                    Err(err) => {
                        SendMessageW(state.progress_bar, PBM_SETSTATE, PBST_ERROR as WPARAM, 0);
                        let (title, body) = format_simple_error_dialog("lấy tài liệu sạch", &err);
                        set_stage_status(
                            state,
                            &format!("Chưa lấy được tài liệu sạch: {}", err.message_vi),
                            VerdictTone::Blocked,
                        );
                        append_log(state, &body);
                        show_msg(hwnd, &title, &body, MB_OK | MB_ICONERROR);
                    }
                }
            }
            0
        }
        WM_APP_AUTOGUARD_SCAN_DONE => {
            let outcome = Box::from_raw(lparam as *mut Result<ScanReport, String>);
            if let Some(state) = get_state_mut(hwnd) {
                set_controls_busy(state, false);
                SendMessageW(state.progress_bar, PBM_SETPOS, 100, 0);
                match *outcome {
                    Ok(report) => {
                        if state.advanced_expanded {
                            append_log(state, &format_scan_report_text(&report));
                        }
                        let (title, body) = format_auto_guard_notification(&report);
                        if report.verdict == ScanVerdict::Clean {
                            SendMessageW(
                                state.progress_bar,
                                PBM_SETSTATE,
                                PBST_NORMAL as WPARAM,
                                0,
                            );
                            set_stage_status(
                                state,
                                &format!(
                                    "Tự quét USB {}: Sạch & an toàn ({} tệp).",
                                    report.mount_path, report.total_files_scanned
                                ),
                                VerdictTone::Safe,
                            );
                            append_log(state, &body);
                        } else {
                            SendMessageW(
                                state.progress_bar,
                                PBM_SETSTATE,
                                PBST_ERROR as WPARAM,
                                0,
                            );
                            let tone = if report.verdict == ScanVerdict::Suspicious {
                                VerdictTone::Warning
                            } else {
                                VerdictTone::Blocked
                            };
                            set_stage_status(
                                state,
                                &format!(
                                    "CẢNH BÁO — Phát hiện {} mục đáng ngờ trên USB {}!",
                                    report.findings.len(),
                                    report.mount_path
                                ),
                                tone,
                            );
                            ShowWindow(hwnd, SW_RESTORE);
                            SetForegroundWindow(hwnd);
                            if ask_yes_no(
                                hwnd,
                                &title,
                                &body,
                                MB_ICONWARNING | MB_DEFBUTTON1,
                            ) {
                                start_oneclick_clean_flow(hwnd, state);
                            }
                        }
                    }
                    Err(err) => {
                        SendMessageW(state.progress_bar, PBM_SETSTATE, PBST_ERROR as WPARAM, 0);
                        set_stage_status(
                            state,
                            &format!("Không thể tự quét USB mới: {err}"),
                            VerdictTone::Warning,
                        );
                        append_log(state, &format!("[LỖI AUTO-GUARD] {err}"));
                    }
                }
            }
            0
        }
        WM_APP_QUARANTINE_LIST_DONE => {
            let payload =
                Box::from_raw(lparam as *mut (PathBuf, Result<Vec<QuarantinedItem>, CoreError>));
            let (mount_path, outcome) = *payload;
            if let Some(state) = get_state_mut(hwnd) {
                set_controls_busy(state, false);
                SendMessageW(state.progress_bar, PBM_SETPOS, 100, 0);
                let mount_str = mount_path.to_string_lossy().into_owned();
                match outcome {
                    Ok(items) => {
                        let list_text = format_quarantine_list_text(&mount_str, &items);
                        append_log(state, &list_text);
                        SendMessageW(state.progress_bar, PBM_SETSTATE, PBST_NORMAL as WPARAM, 0);
                        if let Some(target) = select_most_recent_quarantined_item(&items).cloned() {
                            set_stage_status(
                                state,
                                &format!(
                                    "KHO CÁCH LY — Có {} tệp trên {} (gần nhất: {}).",
                                    items.len(),
                                    mount_str,
                                    target.suggested_restore_name
                                ),
                                VerdictTone::Warning,
                            );
                            let prompt =
                                format_quarantine_restore_prompt(&mount_str, &items, &target);
                            if ask_yes_no(
                                hwnd,
                                &format!(
                                    "USB An Toàn v{TOOL_VERSION} — Kho Cách Ly / Khôi phục tệp"
                                ),
                                &prompt,
                                MB_ICONWARNING | MB_DEFBUTTON2,
                            ) {
                                start_personal_restore_flow(
                                    hwnd,
                                    state,
                                    mount_path,
                                    target.quarantine_name,
                                );
                            }
                        } else {
                            set_stage_status(
                                state,
                                &format!(
                                    "KHO CÁCH LY TRỐNG — Không có tệp nào bị cách ly trên {mount_str}."
                                ),
                                VerdictTone::Safe,
                            );
                            show_msg(
                                hwnd,
                                &format!("USB An Toàn v{TOOL_VERSION} — Kho Cách Ly trống"),
                                &list_text,
                                MB_OK | MB_ICONINFORMATION,
                            );
                        }
                    }
                    Err(err) => {
                        let msg = format_quarantine_error_text("đọc Kho Cách Ly", &err);
                        SendMessageW(state.progress_bar, PBM_SETSTATE, PBST_ERROR as WPARAM, 0);
                        set_stage_status(
                            state,
                            &format!(
                                "LỖI ĐỌC KHO CÁCH LY [{}]: {}",
                                err.code.as_str(),
                                err.message_vi
                            ),
                            VerdictTone::Blocked,
                        );
                        append_log(state, &format!("[LỖI QUARANTINE] {msg}"));
                        show_msg(
                            hwnd,
                            &format!("USB An Toàn v{TOOL_VERSION} — Lỗi Kho Cách Ly"),
                            &msg,
                            MB_OK | MB_ICONERROR,
                        );
                    }
                }
            }
            0
        }
        WM_APP_RESTORE_DONE => {
            let outcome = Box::from_raw(lparam as *mut Result<RestoreReport, CoreError>);
            if let Some(state) = get_state_mut(hwnd) {
                set_controls_busy(state, false);
                SendMessageW(state.progress_bar, PBM_SETPOS, 100, 0);
                match *outcome {
                    Ok(report) => {
                        let text = format_restore_report_text(&report);
                        append_log(state, &text);
                        SendMessageW(state.progress_bar, PBM_SETSTATE, PBST_NORMAL as WPARAM, 0);
                        set_stage_status(
                            state,
                            &format!(
                                "KHÔI PHỤC THÀNH CÔNG — {} -> {}",
                                report.quarantine_name, report.restored_to
                            ),
                            VerdictTone::Safe,
                        );
                        show_msg(
                            hwnd,
                            &format!(
                                "USB An Toàn v{TOOL_VERSION} — Khôi phục từ Kho Cách Ly thành công"
                            ),
                            &text,
                            MB_OK | MB_ICONINFORMATION,
                        );
                    }
                    Err(err) => {
                        let msg = format_quarantine_error_text("khôi phục từ Kho Cách Ly", &err);
                        SendMessageW(state.progress_bar, PBM_SETSTATE, PBST_ERROR as WPARAM, 0);
                        set_stage_status(
                            state,
                            &format!("LỖI KHÔI PHỤC [{}]: {}", err.code.as_str(), err.message_vi),
                            VerdictTone::Blocked,
                        );
                        append_log(state, &format!("[LỖI RESTORE] {msg}"));
                        show_msg(
                            hwnd,
                            &format!("USB An Toàn v{TOOL_VERSION} — Lỗi khôi phục tệp"),
                            &msg,
                            MB_OK | MB_ICONERROR,
                        );
                    }
                }
            }
            0
        }
        WM_CLOSE => {
            if let Some(state) = get_state_mut(hwnd) {
                if state.busy {
                    show_msg(
                        hwnd,
                        "Đang thực thi tác vụ USB",
                        "Hệ thống đang xử lý USB. Vui lòng đợi hoàn tất trước khi đóng ứng dụng.",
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

    // 1. Deep Navy Header Banner (y: 0..48) + Gold Trim (y: 48..51)
    let header_rc = RECT {
        left: 0,
        top: 0,
        right: client.right,
        bottom: scale(HEADER_BANNER_H, dpi),
    };
    FillRect(hdc, &header_rc, state.brush_navy);

    let trim_rc = RECT {
        left: 0,
        top: scale(HEADER_BANNER_H, dpi),
        right: client.right,
        bottom: scale(HEADER_BANNER_H + HEADER_TRIM_H, dpi),
    };
    FillRect(hdc, &trim_rc, state.brush_gold);

    SetBkMode(hdc, TRANSPARENT as i32);
    SetTextColor(hdc, CLR_WHITE);
    SelectObject(hdc, state.font_title);
    let mut title_rc = RECT {
        left: scale(16, dpi),
        top: scale(5, dpi),
        right: client.right - scale(16, dpi),
        bottom: scale(26, dpi),
    };
    let header_title = to_wide(HEADER_TITLE_SIMPLE_VI);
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
        left: scale(16, dpi),
        top: scale(27, dpi),
        right: client.right - scale(16, dpi),
        bottom: scale(45, dpi),
    };
    let header_sub = to_wide(if state.advanced_expanded {
        HEADER_SUBTITLE_ADVANCED_VI
    } else {
        HEADER_SUBTITLE_SIMPLE_VI
    });
    DrawTextW(
        hdc,
        header_sub.as_ptr(),
        -1,
        &mut sub_rc,
        DT_LEFT | DT_SINGLELINE | DT_NOPREFIX,
    );

    // 2. Security Boundary Callout Banner (only painted in Expanded Advanced Mode, below grp_advanced)
    if state.advanced_expanded {
        let layout = compute_main_layout(true);
        let b = layout.security_banner;
        let banner_rc = RECT {
            left: scale(b.x, dpi),
            top: scale(b.y, dpi),
            right: client.right - scale(16, dpi),
            bottom: scale(b.y + b.h, dpi),
        };
        FillRect(hdc, &banner_rc, state.brush_banner_bg);

        let stripe_rc = RECT {
            left: scale(b.x, dpi),
            top: scale(b.y, dpi),
            right: scale(b.x + 5, dpi),
            bottom: scale(b.y + b.h, dpi),
        };
        FillRect(hdc, &stripe_rc, state.brush_banner_border);

        SetTextColor(hdc, CLR_BANNER_TEXT);
        SelectObject(hdc, state.font_subtitle);
        let mut btext_rc = RECT {
            left: scale(b.x + 12, dpi),
            top: scale(b.y + 3, dpi),
            right: client.right - scale(24, dpi),
            bottom: scale(b.y + b.h - 2, dpi),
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
}

unsafe fn handle_command(hwnd: HWND, state: &mut AppState, id: u16, notif: u32) {
    match id {
        ID_COMBO_DRIVE if notif == CBN_SELCHANGE => {
            update_selected_drive_status(state);
        }
        ID_BTN_REFRESH if notif == BN_CLICKED => {
            if !state.busy {
                let _ = refresh_drives(hwnd, state);
            }
        }
        ID_CHK_AUTO_GUARD if notif == BN_CLICKED => {
            if is_checked(state.chk_auto_guard) {
                append_log(state, "Đã BẬT chế độ tự quét an toàn khi cắm USB mới.");
            } else {
                append_log(state, "Đã TẮT chế độ tự quét khi cắm USB mới.");
            }
        }
        ID_BTN_SIMPLE_CLEAN if notif == BN_CLICKED => {
            start_oneclick_clean_flow(hwnd, state);
        }
        ID_BTN_SIMPLE_PROTECT if notif == BN_CLICKED => {
            start_oneclick_protect_flow(hwnd, state);
        }
        ID_BTN_SIMPLE_SAFECOPY if notif == BN_CLICKED => {
            start_oneclick_safecopy_flow(hwnd, state);
        }
        ID_BTN_SIMPLE_FORMAT if notif == BN_CLICKED => {
            start_provision_flow(hwnd, state, !state.advanced_expanded);
        }
        ID_BTN_TOGGLE_ADVANCED if notif == BN_CLICKED => {
            toggle_advanced_mode(hwnd, state);
        }
        ID_CHK_FIXED_USB if notif == BN_CLICKED => {
            if !state.busy {
                let _ = refresh_drives(hwnd, state);
            }
        }
        ID_BTN_PERSONAL_QUARANTINE if notif == BN_CLICKED => {
            start_personal_quarantine_flow(hwnd, state);
        }
        ID_BTN_PROVISION_ADV if notif == BN_CLICKED => {
            start_provision_flow(hwnd, state, false);
        }
        ID_BTN_VERIFY if notif == BN_CLICKED => {
            start_verify_flow(hwnd, state);
        }
        ID_BTN_CLEAR_LOG if notif == BN_CLICKED => {
            set_text(state.edit_log, "");
            SendMessageW(state.progress_bar, PBM_SETPOS, 0, 0);
            SendMessageW(state.progress_bar, PBM_SETSTATE, PBST_NORMAL as WPARAM, 0);
            set_stage_status(
                state,
                "Sẵn sàng — Hãy chọn USB rồi bấm 1 nút phía trên.",
                VerdictTone::Neutral,
            );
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
        _ => {}
    }
}
