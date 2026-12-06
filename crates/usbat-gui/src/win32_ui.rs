use std::cell::RefCell;
use std::collections::VecDeque;
use std::env;
use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::path::PathBuf;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use chrono::Local;
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, COLORREF, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS,
    ERROR_CANCELLED, FALSE, HANDLE, HWND, LPARAM, LRESULT, POINT, RECT, TRUE, WPARAM,
};
use windows_sys::Win32::Graphics::Gdi::{
    BeginPaint, CreateFontW, CreateSolidBrush, DeleteObject, DrawTextW, EndPaint, FillRect,
    GetMonitorInfoW, InvalidateRect, MonitorFromRect, MonitorFromWindow, RedrawWindow,
    ScreenToClient, SelectObject, SetBkColor, SetBkMode, SetTextColor, UpdateWindow,
    CLEARTYPE_QUALITY, CLIP_DEFAULT_PRECIS, DEFAULT_CHARSET, DEFAULT_PITCH, DT_LEFT, DT_NOPREFIX,
    DT_SINGLELINE, DT_VCENTER, DT_WORDBREAK, FF_DONTCARE, FW_BOLD, FW_NORMAL, FW_SEMIBOLD, HBRUSH,
    HDC, HFONT, MONITORINFO, MONITOR_DEFAULTTONEAREST, OPAQUE, OUT_DEFAULT_PRECIS, PAINTSTRUCT,
    RDW_ALLCHILDREN, RDW_ERASE, RDW_INVALIDATE, RDW_UPDATENOW, TRANSPARENT,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
};
use windows_sys::Win32::System::LibraryLoader::{
    GetModuleFileNameW, GetModuleHandleW, SetDefaultDllDirectories, LOAD_LIBRARY_SEARCH_SYSTEM32,
};
use windows_sys::Win32::System::Threading::{CreateMutexW, GetCurrentProcess, OpenProcessToken};
use windows_sys::Win32::UI::Controls::Dialogs::{
    GetOpenFileNameW, GetSaveFileNameW, OFN_FILEMUSTEXIST, OFN_NOCHANGEDIR, OFN_OVERWRITEPROMPT,
    OFN_PATHMUSTEXIST, OPENFILENAMEW,
};
use windows_sys::Win32::UI::Controls::{
    InitCommonControlsEx, SetScrollInfo, BCM_SETSHIELD, BST_CHECKED, BST_UNCHECKED, EM_REPLACESEL,
    EM_SETLIMITTEXT, EM_SETSEL, ICC_PROGRESS_CLASS, ICC_STANDARD_CLASSES, INITCOMMONCONTROLSEX,
    PBM_SETPOS, PBM_SETRANGE32, PBM_SETSTATE, PBST_ERROR, PBST_NORMAL, PROGRESS_CLASSW,
};
use windows_sys::Win32::UI::HiDpi::{
    AdjustWindowRectExForDpi, GetDpiForWindow, GetSystemMetricsForDpi, SetProcessDpiAwarenessContext,
    DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    EnableWindow, GetFocus, SetFocus, VK_NEXT, VK_PRIOR,
};
use windows_sys::Win32::UI::Shell::{
    ShellExecuteW, Shell_NotifyIconW, NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_TIP, NIIF_ERROR,
    NIIF_WARNING, NIM_ADD, NIM_DELETE, NIM_MODIFY, NIN_BALLOONUSERCLICK, NOTIFYICONDATAW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    BeginDeferWindowPos, CreateWindowExW, DefWindowProcW, DeferWindowPos, DestroyWindow,
    DispatchMessageW, EndDeferWindowPos, FindWindowW, GetClassNameW, GetClientRect, GetDlgCtrlID,
    GetMessageW, GetScrollInfo, GetSystemMetrics, GetWindowLongPtrW, GetWindowLongW, GetWindowRect,
    GetWindowTextLengthW, GetWindowTextW, IsChild, IsDialogMessageW, IsWindow, KillTimer,
    LoadCursorW, LoadImageW, MessageBoxW, MoveWindow, PostMessageW, PostQuitMessage,
    RegisterClassExW, SendMessageW, SetForegroundWindow, SetTimer, SetWindowLongPtrW,
    SetWindowLongW, SetWindowPos, SetWindowTextW, ShowWindow, TranslateMessage, UnregisterClassW,
    BM_GETCHECK, BM_SETCHECK, BN_CLICKED, BS_AUTOCHECKBOX, BS_DEFPUSHBUTTON, BS_GROUPBOX,
    BS_PUSHBUTTON, BS_TYPEMASK, CBN_SELCHANGE, CBS_DROPDOWNLIST, CB_ADDSTRING, CB_GETCURSEL,
    CB_GETDROPPEDSTATE, CB_RESETCONTENT, CB_SETCURSEL, CREATESTRUCTW, CS_HREDRAW, CS_VREDRAW,
    DBT_DEVICEARRIVAL, DBT_DEVICEREMOVECOMPLETE, DBT_DEVTYP_VOLUME, DC_HASDEFID,
    DEV_BROADCAST_HDR, DEV_BROADCAST_VOLUME, DM_GETDEFID, ES_AUTOHSCROLL, ES_AUTOVSCROLL,
    ES_MULTILINE, ES_READONLY, ES_UPPERCASE, GWLP_USERDATA, GWL_STYLE, HICON, HMENU, IDCANCEL,
    IDC_ARROW, IDOK, IDYES, IMAGE_ICON, LBN_DBLCLK, LBS_NOINTEGRALHEIGHT, LBS_NOTIFY, LB_ADDSTRING,
    LB_GETCURSEL, LB_SETHORIZONTALEXTENT, LB_SETCURSEL, LR_DEFAULTSIZE, LR_SHARED, MB_DEFBUTTON1,
    MB_DEFBUTTON2, MB_ICONERROR, MB_ICONINFORMATION, MB_ICONWARNING, MB_OK, MB_YESNO, MSG,
    SB_BOTTOM, SB_LINEDOWN, SB_LINEUP, SB_PAGEDOWN, SB_PAGEUP, SB_THUMBPOSITION, SB_THUMBTRACK,
    SB_TOP, SB_VERT, SCROLLINFO, SIF_PAGE, SIF_POS, SIF_RANGE, SIF_TRACKPOS, SIZE_MINIMIZED,
    SM_CXSCREEN, SM_CXVSCROLL, SM_CYSCREEN, SWP_FRAMECHANGED, SWP_NOACTIVATE, SWP_NOMOVE,
    SWP_NOSIZE, SWP_NOZORDER, SW_HIDE, SW_RESTORE, SW_SHOW, SW_SHOWNORMAL, WHEEL_DELTA, WM_APP,
    WM_CLOSE, WM_COMMAND, WM_CREATE, WM_CTLCOLORSTATIC, WM_DESTROY, WM_DEVICECHANGE, WM_DPICHANGED,
    WM_ENDSESSION, WM_KEYDOWN, WM_MOUSEWHEEL, WM_PAINT, WM_SETFONT, WM_SIZE, WM_TIMER, WM_VSCROLL,
    WNDCLASSEXW, WS_BORDER, WS_CAPTION, WS_CHILD, WS_CLIPCHILDREN, WS_EX_CLIENTEDGE,
    WS_EX_DLGMODALFRAME, WS_EX_TRANSPARENT, WS_HSCROLL, WS_MINIMIZEBOX, WS_OVERLAPPED, WS_POPUP,
    WS_SYSMENU, WS_TABSTOP, WS_VISIBLE, WS_VSCROLL,
};

use usbat_core::backend::default_backend;
use usbat_core::model::{
    BitLockerConfig, CoreError, DriveInfo, ErrorCode, FormatMode, ProvisionProfile,
    ProvisionRequest, ProvisionResult, StageProgress, VerifyReport, VerifyStatus,
};
use usbat_core::mount::{discover_mounted_usbs, MountedUsbInfo};
use usbat_core::pipeline::{ProvisionPipeline, VerifyEngine};
use usbat_core::safety::{filter_safe_drives, DriveSafetyVerdict, SafetyPolicy};
use usbat_core::validation::{
    generate_data_dir_name, validate_confirmation_drive, validate_data_dir_name,
    validate_volume_label,
};
use usbat_core::vault::{
    clean_usb, ensure_personal_keypair, list_quarantine, oneclick_protect, oneclick_safe_copy,
    oneclick_scan_and_clean, restore_from_quarantine, scan_usb, CleanReport, OneClickCleanReport,
    OneClickProtectReport, OneClickSafeCopyReport, QuarantinedItem, RestoreReport, ScanReport,
    ScanVerdict,
};
use usbat_core::TOOL_VERSION;

use crate::formatters::{
    compute_main_layout, compute_vertical_scroll_metrics, default_simple_provision_defaults,
    detect_newly_arrived_usb_identities, detect_newly_mounted_usbs, filter_usb_display_drives,
    format_auto_guard_arrival_log, format_auto_guard_notification, format_clean_report_text,
    format_confirmation_summary, format_core_error_dialog, format_drive_dropdown_item,
    format_drive_verdict_banner, format_empty_drive_status, format_oneclick_clean_simple,
    format_oneclick_protect_simple, format_oneclick_safe_copy_simple,
    format_provision_result_simple, format_provision_result_text, format_quarantine_error_text,
    format_quarantine_list_text, format_quarantine_picker_row,
    format_quarantine_selected_confirm_prompt, format_restore_report_text,
    format_safe_copy_report_text, format_scan_report_text, format_seal_report_text,
    format_simple_drive_status, format_simple_error_dialog, format_verify_report_text,
    format_watch_bg_balloon, format_window_title, parse_typed_drive_letter,
    resolve_optional_hex_key, resolve_personal_verifying_key, scale_dip, set_windows_autostart_in,
    stage_name_vi, usb_drive_identity, verify_live_usb_drive_identity, windows_appdata_dir,
    windows_autostart_status_in, DipRect, UsbDriveIdentity, COMBO_DRIVE_DROP_H,
    COMBO_FORMAT_DROP_H, COMBO_PROFILE_DROP_H, HEADER_BANNER_H, HEADER_SUBTITLE_ADVANCED_VI,
    HEADER_SUBTITLE_SIMPLE_VI, HEADER_TITLE_SIMPLE_VI, HEADER_TRIM_H, SECURITY_BOUNDARY_BANNER_VI,
    SIMPLE_CLIENT_H, SIMPLE_CLIENT_W,
};

// Single parameterless wake-up signal paired with Arc<Mutex<VecDeque<UiEvent>>>.
const WM_APP_DRAIN: u32 = WM_APP + 1;
// Background watch-bg alerts and tray icon callbacks.
const WM_APP_BG_ALERT: u32 = WM_APP + 10;
const WM_APP_BG_TRAY: u32 = WM_APP + 11;

const TIMER_DEVICE_DEBOUNCE: usize = 101;
const TIMER_WATCH_BG_HIDE: usize = 201;

// Main window control identifiers — Simple Mode (always visible).
const ID_COMBO_DRIVE: u16 = 1001;
const ID_BTN_REFRESH: u16 = 1002;
const ID_CHK_AUTO_GUARD: u16 = 1003;
const ID_LBL_VERDICT: u16 = 1004;
const ID_CHK_AUTOSTART: u16 = 1006;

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

// Modal dialog control identifiers (`IDOK` = 1, `IDCANCEL` = 2 so Enter/Esc work natively).
const ID_DLG_INPUT: u16 = 2001;
const ID_QDLG_LIST: u16 = 2101;
const ID_DLG_OK: u16 = IDOK as u16;
const ID_DLG_CANCEL: u16 = IDCANCEL as u16;

// Window class names, styles, and single-instance named mutexes.
const MAIN_WND_CLASS: &str = "USBAnToan_MainWnd_v3";
const CONFIRM_DLG_CLASS: &str = "USBAnToan_ConfirmDlg_v3";
const QUARANTINE_DLG_CLASS: &str = "USBAnToan_QuarantineDlg_v3";
const WATCH_BG_WND_CLASS: &str = "USBAnToan_WatchBg_v3";
const SINGLE_INSTANCE_MUTEX: &str = "Global\\USBAnToan_v3_GUI";
const WATCH_BG_MUTEX: &str = "Local\\USBAnToan_v3_WatchBg";
const MAIN_WND_STYLE: u32 =
    WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_CLIPCHILDREN;

const TOGGLE_EXPAND_LABEL_VI: &str = "Tùy chọn nâng cao ▸";
const TOGGLE_COLLAPSE_LABEL_VI: &str = "Thu gọn ▾";
const SIMPLE_NOTE_COLLAPSED_VI: &str =
    "Chế độ Đơn giản 1-Chạm — Bấm \"Tùy chọn nâng cao\" để mở Cách Ly, NTFS ACL & BitLocker.";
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

enum UiEvent {
    Progress(StageProgress),
    ProvisionDone(Box<Result<ProvisionResult, CoreError>>),
    VerifyDone(Box<VerifyReport>),
    OneClickProtectDone(Box<Result<OneClickProtectReport, CoreError>>),
    OneClickCleanDone(Box<Result<OneClickCleanReport, CoreError>>),
    OneClickSafeCopyDone(Box<Result<OneClickSafeCopyReport, CoreError>>),
    AutoGuardScanDone {
        expected_identity: UsbDriveIdentity,
        outcome: Box<Result<ScanReport, String>>,
    },
    AutoGuardCleanDone(Box<Result<CleanReport, String>>),
    QuarantineListDone {
        mount_path: PathBuf,
        outcome: Box<Result<Vec<QuarantinedItem>, CoreError>>,
    },
    RestoreDone(Box<Result<RestoreReport, CoreError>>),
}

struct InitWindowParams {
    single_instance: Option<SingleInstanceGuard>,
    elevated_format_drive: Option<char>,
    elevated: bool,
}

struct AppState {
    hinstance: *mut c_void,
    dpi: u32,
    elevated: bool,
    single_instance: Option<SingleInstanceGuard>,
    busy: bool,
    modal_depth: u32,
    draining_events: bool,
    pending_device_change: bool,
    pending_device_arrival: bool,
    pending_autoguard_queue: VecDeque<char>,
    advanced_expanded: bool,
    scroll_y: i32,
    max_scroll_y: i32,
    verdict_tone: VerdictTone,
    stage_tone: VerdictTone,
    drives: Vec<(DriveInfo, DriveSafetyVerdict)>,
    known_drive_identities: Vec<UsbDriveIdentity>,
    event_queue: Arc<Mutex<VecDeque<UiEvent>>>,

    // GDI resources owned by main window (and reused cleanly across dialogs)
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
    brush_danger_bg: HBRUSH,

    // Simple Mode controls (always visible)
    grp_usb: HWND,
    combo_drive: HWND,
    btn_refresh: HWND,
    chk_auto_guard: HWND,
    chk_autostart: HWND,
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
                self.brush_danger_bg,
            ] {
                if !b.is_null() {
                    DeleteObject(b);
                }
            }
        }
        self.font_title = null_mut();
        self.font_subtitle = null_mut();
        self.font_bold = null_mut();
        self.font_ui = null_mut();
        self.font_mono = null_mut();
        self.brush_bg = null_mut();
        self.brush_navy = null_mut();
        self.brush_gold = null_mut();
        self.brush_banner_bg = null_mut();
        self.brush_banner_border = null_mut();
        self.brush_danger_bg = null_mut();
    }
}

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn copy_wide_truncated(dest: &mut [u16], s: &str) {
    if dest.is_empty() {
        return;
    }
    dest.fill(0);
    let max_units = dest.len() - 1;
    let mut idx = 0usize;
    for ch in s.chars() {
        let mut buf = [0u16; 2];
        let units = ch.encode_utf16(&mut buf);
        if idx + units.len() > max_units {
            break;
        }
        dest[idx..idx + units.len()].copy_from_slice(units);
        idx += units.len();
    }
    dest[idx] = 0;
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

unsafe fn is_current_process_elevated() -> bool {
    let mut token: HANDLE = null_mut();
    if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 || token.is_null() {
        return false;
    }
    let mut elev: TOKEN_ELEVATION = zeroed();
    let mut ret_len: u32 = 0;
    let ok = GetTokenInformation(
        token,
        TokenElevation,
        &mut elev as *mut TOKEN_ELEVATION as *mut c_void,
        size_of::<TOKEN_ELEVATION>() as u32,
        &mut ret_len,
    );
    CloseHandle(token);
    ok != 0 && elev.TokenIsElevated != 0
}

unsafe fn current_exe_wide_path() -> Option<Vec<u16>> {
    let mut buf = vec![0u16; 32_768];
    let len = GetModuleFileNameW(null_mut(), buf.as_mut_ptr(), buf.len() as u32) as usize;
    if len == 0 || len >= buf.len() {
        return None;
    }
    buf.truncate(len + 1);
    buf[len] = 0;
    Some(buf)
}

unsafe fn get_monitor_work_area(hwnd: HWND) -> RECT {
    let hmon = MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST);
    if !hmon.is_null() {
        let mut mi: MONITORINFO = zeroed();
        mi.cbSize = size_of::<MONITORINFO>() as u32;
        if GetMonitorInfoW(hmon, &mut mi) != 0 {
            return mi.rcWork;
        }
    }
    RECT {
        left: 0,
        top: 0,
        right: GetSystemMetrics(SM_CXSCREEN).max(640),
        bottom: GetSystemMetrics(SM_CYSCREEN).max(480),
    }
}

unsafe fn get_monitor_work_area_for_rect(rect: &RECT, fallback_hwnd: HWND) -> RECT {
    let hmon = MonitorFromRect(rect, MONITOR_DEFAULTTONEAREST);
    if !hmon.is_null() {
        let mut mi: MONITORINFO = zeroed();
        mi.cbSize = size_of::<MONITORINFO>() as u32;
        if GetMonitorInfoW(hmon, &mut mi) != 0 {
            return mi.rcWork;
        }
    }
    get_monitor_work_area(fallback_hwnd)
}

fn clamp_to_work_area(x: i32, y: i32, w: i32, h: i32, work: RECT) -> (i32, i32) {
    let max_x = (work.right - w).max(work.left);
    let max_y = (work.bottom - h).max(work.top);
    (x.min(max_x).max(work.left), y.min(max_y).max(work.top))
}

unsafe fn vscroll_width_for_dpi(dpi: u32) -> i32 {
    let sys = GetSystemMetricsForDpi(SM_CXVSCROLL, dpi);
    if sys > 0 {
        sys
    } else {
        scale(17, dpi)
    }
}

/// Computes clamped outer window `(width, height, needs_vscroll)` within `work`.
/// When vertical clamping activates `WS_VSCROLL`, expands outer width by `vscroll_w`
/// before clamping to workarea width so right-side GroupBox borders are never clipped.
fn compute_clamped_outer_window_size(
    base_outer_w: i32,
    base_outer_h: i32,
    vscroll_w: i32,
    work: RECT,
) -> (i32, i32, bool) {
    let max_w = (work.right - work.left).max(360);
    let max_h = (work.bottom - work.top).max(320);
    let clamped_h = base_outer_h.clamp(1, max_h);
    let needs_vscroll = clamped_h < base_outer_h;
    let desired_w = if needs_vscroll {
        base_outer_w.max(1) + vscroll_w.max(0)
    } else {
        base_outer_w.max(1)
    };
    let clamped_w = desired_w.min(max_w);
    (clamped_w, clamped_h, needs_vscroll)
}

unsafe fn outer_window_size_for_mode(expanded: bool, dpi: u32, work: RECT) -> (i32, i32, bool) {
    let layout = compute_main_layout(expanded);
    let mut rc = RECT {
        left: 0,
        top: 0,
        right: scale(layout.client_w, dpi),
        bottom: scale(layout.client_h, dpi),
    };
    AdjustWindowRectExForDpi(&mut rc, MAIN_WND_STYLE, FALSE, 0, dpi);
    let vscroll_w = vscroll_width_for_dpi(dpi);
    compute_clamped_outer_window_size(
        rc.right - rc.left,
        rc.bottom - rc.top,
        vscroll_w,
        work,
    )
}

fn compute_scroll_for_child_visibility(
    ctrl_top: i32,
    ctrl_bottom: i32,
    client_h: i32,
    cur_scroll_y: i32,
    max_scroll_y: i32,
    margin: i32,
) -> Option<i32> {
    if max_scroll_y <= 0 || client_h <= 0 {
        return None;
    }
    let m = margin.clamp(0, client_h / 4);
    let desired = if ctrl_top < m {
        cur_scroll_y + (ctrl_top - m)
    } else if ctrl_bottom > client_h - m {
        let shift_down = ctrl_bottom - (client_h - m);
        let max_shift = (ctrl_top - m).max(0);
        cur_scroll_y + shift_down.min(max_shift)
    } else {
        return None;
    };
    let clamped = desired.clamp(0, max_scroll_y);
    if clamped == cur_scroll_y {
        None
    } else {
        Some(clamped)
    }
}

unsafe fn ensure_child_visible_in_viewport(hwnd: HWND, focus_hwnd: HWND) {
    if focus_hwnd.is_null() || focus_hwnd == hwnd || IsChild(hwnd, focus_hwnd) == 0 {
        return;
    }
    let Some((dpi, cur_scroll_y, max_scroll_y)) =
        with_state(hwnd, |s| (s.dpi, s.scroll_y, s.max_scroll_y))
    else {
        return;
    };
    if max_scroll_y <= 0 {
        return;
    }
    let mut client: RECT = zeroed();
    if GetClientRect(hwnd, &mut client) == 0 || client.bottom <= 0 {
        return;
    }
    let mut ctrl_rc: RECT = zeroed();
    if GetWindowRect(focus_hwnd, &mut ctrl_rc) == 0 {
        return;
    }
    let mut tl = POINT {
        x: ctrl_rc.left,
        y: ctrl_rc.top,
    };
    let mut br = POINT {
        x: ctrl_rc.right,
        y: ctrl_rc.bottom,
    };
    if ScreenToClient(hwnd, &mut tl) == 0 || ScreenToClient(hwnd, &mut br) == 0 {
        return;
    }
    let margin = scale(16, dpi);
    if let Some(next_y) = compute_scroll_for_child_visibility(
        tl.y,
        br.y,
        client.bottom,
        cur_scroll_y,
        max_scroll_y,
        margin,
    ) {
        apply_scroll_position(hwnd, next_y);
    }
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

unsafe fn set_font(hwnd: HWND, font: HFONT, redraw: bool) {
    if !hwnd.is_null() && !font.is_null() {
        SendMessageW(
            hwnd,
            WM_SETFONT,
            font as WPARAM,
            if redraw { 1 } else { 0 },
        );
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

unsafe fn with_state<R>(hwnd: HWND, f: impl FnOnce(&AppState) -> R) -> Option<R> {
    let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const RefCell<AppState>;
    if ptr.is_null() {
        return None;
    }
    let cell = &*ptr;
    cell.try_borrow().ok().map(|guard| f(&guard))
}

unsafe fn with_state_mut<R>(hwnd: HWND, f: impl FnOnce(&mut AppState) -> R) -> Option<R> {
    let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const RefCell<AppState>;
    if ptr.is_null() {
        return None;
    }
    let cell = &*ptr;
    cell.try_borrow_mut().ok().map(|mut guard| f(&mut guard))
}

unsafe fn run_modal_op<R>(hwnd: HWND, f: impl FnOnce() -> R) -> R {
    let _ = with_state_mut(hwnd, |s| {
        s.modal_depth = s.modal_depth.saturating_add(1);
    });
    let res = f();
    let should_kick_pending = with_state_mut(hwnd, |s| {
        s.modal_depth = s.modal_depth.saturating_sub(1);
        s.modal_depth == 0
            && !s.busy
            && (s.pending_device_change || !s.pending_autoguard_queue.is_empty())
    })
    .unwrap_or(false);
    if should_kick_pending && IsWindow(hwnd) != 0 {
        SetTimer(hwnd, TIMER_DEVICE_DEBOUNCE, 250, None);
    }
    res
}

fn post_ui_event(queue: &Arc<Mutex<VecDeque<UiEvent>>>, target_hwnd: SendHwnd, event: UiEvent) {
    if let Ok(mut q) = queue.lock() {
        q.push_back(event);
    }
    unsafe {
        let _ = PostMessageW(target_hwnd.as_hwnd(), WM_APP_DRAIN, 0, 0);
    }
}

unsafe fn set_stage_status(hwnd: HWND, text: &str, tone: VerdictTone) {
    let lbl = with_state_mut(hwnd, |s| {
        s.stage_tone = tone;
        s.lbl_stage
    });
    if let Some(lbl_stage) = lbl {
        set_text(lbl_stage, text);
        InvalidateRect(lbl_stage, null(), TRUE);
    }
}

unsafe fn append_log(hwnd: HWND, line: &str) {
    let Some(edit_log) = with_state(hwnd, |s| s.edit_log) else {
        return;
    };
    let ts = Local::now().format("%H:%M:%S");
    let formatted = format!("[{ts}] {line}\r\n");
    let len = GetWindowTextLengthW(edit_log);
    SendMessageW(edit_log, EM_SETSEL, len as WPARAM, len as LPARAM);
    let w = to_wide(&formatted);
    SendMessageW(edit_log, EM_REPLACESEL, 0, w.as_ptr() as LPARAM);
}

#[allow(clippy::too_many_arguments)]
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
        set_font(hwnd, font, true);
    }
    hwnd
}

unsafe fn acquire_single_instance_mutex(retry_for_handoff: bool) -> Result<SingleInstanceGuard, bool> {
    let mutex_name = to_wide(SINGLE_INSTANCE_MUTEX);
    let attempts = if retry_for_handoff { 20 } else { 1 };
    for idx in 0..attempts {
        let mutex_handle = CreateMutexW(null(), FALSE, mutex_name.as_ptr());
        let mutex_err = GetLastError();
        if !mutex_handle.is_null() && mutex_err != ERROR_ALREADY_EXISTS {
            return Ok(SingleInstanceGuard(mutex_handle));
        }
        if !mutex_handle.is_null() {
            CloseHandle(mutex_handle);
        }
        let collision =
            mutex_err == ERROR_ALREADY_EXISTS || (mutex_handle.is_null() && mutex_err == ERROR_ACCESS_DENIED);
        if collision && idx + 1 < attempts {
            thread::sleep(Duration::from_millis(100));
            continue;
        }
        return Err(collision);
    }
    Err(true)
}

pub fn run(elevated_format_drive: Option<char>) {
    unsafe {
        // Restrict DLL search path to System32 to block DLL search-order hijacking.
        let _ = SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);

        let class_name = to_wide(MAIN_WND_CLASS);
        let confirm_class_name = to_wide(CONFIRM_DLG_CLASS);
        let quarantine_class_name = to_wide(QUARANTINE_DLG_CLASS);

        // Enforce single GUI instance via Global named mutex (SC-11) to prevent concurrent USB mutation.
        let single_instance = match acquire_single_instance_mutex(elevated_format_drive.is_some()) {
            Ok(guard) => guard,
            Err(_) => {
                let existing = FindWindowW(class_name.as_ptr(), null());
                if !existing.is_null() {
                    ShowWindow(existing, SW_RESTORE);
                    SetForegroundWindow(existing);
                }
                show_msg(
                    null_mut(),
                    &format!("USB An Toàn v{TOOL_VERSION} — Đang chạy"),
                    &format!(
                        "Một phiên bản USB An Toàn v{TOOL_VERSION} khác đang hoạt động trên hệ thống.\r\nKhông cho phép mở đồng thời hai cửa sổ để tránh xung đột khóa và hỏng phân vùng USB."
                    ),
                    MB_OK | MB_ICONWARNING,
                );
                return;
            }
        };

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
            std::ptr::without_provenance(1),
            IMAGE_ICON,
            0,
            0,
            LR_DEFAULTSIZE | LR_SHARED,
        ) as HICON;

        let wnd_brush_bg = CreateSolidBrush(CLR_BG_MAIN);

        let wc = WNDCLASSEXW {
            cbSize: size_of::<WNDCLASSEXW>() as u32,
            style: CS_HREDRAW | CS_VREDRAW,
            lpfnWndProc: Some(main_wnd_proc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinstance,
            hIcon: app_icon,
            hCursor: LoadCursorW(null_mut(), IDC_ARROW),
            hbrBackground: wnd_brush_bg,
            lpszMenuName: null(),
            lpszClassName: class_name.as_ptr(),
            hIconSm: app_icon,
        };

        if RegisterClassExW(&wc) == 0 {
            DeleteObject(wnd_brush_bg);
            return;
        }

        // Register confirmation & quarantine modal window classes ONCE sharing wnd_brush_bg (never deleted per dialog).
        let dlg_wc = WNDCLASSEXW {
            cbSize: size_of::<WNDCLASSEXW>() as u32,
            style: CS_HREDRAW | CS_VREDRAW,
            lpfnWndProc: Some(confirm_dlg_proc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinstance,
            hIcon: app_icon,
            hCursor: LoadCursorW(null_mut(), IDC_ARROW),
            hbrBackground: wnd_brush_bg,
            lpszMenuName: null(),
            lpszClassName: confirm_class_name.as_ptr(),
            hIconSm: app_icon,
        };
        if RegisterClassExW(&dlg_wc) == 0 {
            let _ = UnregisterClassW(class_name.as_ptr(), hinstance);
            DeleteObject(wnd_brush_bg);
            return;
        }

        let q_dlg_wc = WNDCLASSEXW {
            cbSize: size_of::<WNDCLASSEXW>() as u32,
            style: CS_HREDRAW | CS_VREDRAW,
            lpfnWndProc: Some(quarantine_dlg_proc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinstance,
            hIcon: app_icon,
            hCursor: LoadCursorW(null_mut(), IDC_ARROW),
            hbrBackground: wnd_brush_bg,
            lpszMenuName: null(),
            lpszClassName: quarantine_class_name.as_ptr(),
            hIconSm: app_icon,
        };
        if RegisterClassExW(&q_dlg_wc) == 0 {
            let _ = UnregisterClassW(confirm_class_name.as_ptr(), hinstance);
            let _ = UnregisterClassW(class_name.as_ptr(), hinstance);
            DeleteObject(wnd_brush_bg);
            return;
        }

        let elevated = is_current_process_elevated();
        let init_params = Box::into_raw(Box::new(InitWindowParams {
            single_instance: Some(single_instance),
            elevated_format_drive,
            elevated,
        }));

        // Start in Compact Simple Mode (660x470 DIPs) — clean & effortless.
        let mut rect = RECT {
            left: 0,
            top: 0,
            right: SIMPLE_CLIENT_W,
            bottom: SIMPLE_CLIENT_H,
        };
        AdjustWindowRectExForDpi(&mut rect, MAIN_WND_STYLE, FALSE, 0, 96);
        let win_w = rect.right - rect.left;
        let win_h = rect.bottom - rect.top;

        let hwnd = CreateWindowExW(
            0,
            class_name.as_ptr(),
            title.as_ptr(),
            MAIN_WND_STYLE,
            0,
            0,
            win_w,
            win_h,
            null_mut(),
            null_mut(),
            hinstance,
            init_params as *const c_void,
        );

        if hwnd.is_null() {
            let _ = Box::from_raw(init_params);
            let _ = UnregisterClassW(quarantine_class_name.as_ptr(), hinstance);
            let _ = UnregisterClassW(confirm_class_name.as_ptr(), hinstance);
            let _ = UnregisterClassW(class_name.as_ptr(), hinstance);
            DeleteObject(wnd_brush_bg);
            return;
        }

        // Adjust outer size cleanly for actual monitor DPI & center within monitor work area.
        let actual_dpi = GetDpiForWindow(hwnd).max(96);
        let dpi_changed = with_state_mut(hwnd, |s| {
            if actual_dpi != s.dpi {
                s.dpi = actual_dpi;
                true
            } else {
                false
            }
        })
        .unwrap_or(false);
        if dpi_changed {
            rebuild_fonts(hwnd);
        }

        let work = get_monitor_work_area(hwnd);
        let (dw, dh, _) = outer_window_size_for_mode(false, actual_dpi, work);
        let center_x = work.left + ((work.right - work.left) - dw) / 2;
        let center_y = work.top + ((work.bottom - work.top) - dh) / 2;
        let (dx, dy) = clamp_to_work_area(center_x, center_y, dw, dh, work);
        SetWindowPos(
            hwnd,
            null_mut(),
            dx,
            dy,
            dw,
            dh,
            SWP_NOZORDER | SWP_NOACTIVATE,
        );
        sync_scroll_state(hwnd);
        apply_layout(hwnd);

        ShowWindow(hwnd, SW_SHOW);
        UpdateWindow(hwnd);

        let mut msg: MSG = zeroed();
        while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
            let prev_focus = GetFocus();
            let handled_page_scroll = if msg.message == WM_KEYDOWN
                && (msg.wParam == VK_PRIOR as WPARAM || msg.wParam == VK_NEXT as WPARAM)
            {
                if let Some((max_scroll_y, edit_log, combo_drive, combo_profile, combo_format)) =
                    with_state(hwnd, |s| {
                        (
                            s.max_scroll_y,
                            s.edit_log,
                            s.combo_drive,
                            s.combo_profile,
                            s.combo_format,
                        )
                    })
                {
                    let can_scroll_main = max_scroll_y > 0
                        && !prev_focus.is_null()
                        && (prev_focus == hwnd || IsChild(hwnd, prev_focus) != 0)
                        && prev_focus != edit_log
                        && prev_focus != combo_drive
                        && prev_focus != combo_profile
                        && prev_focus != combo_format
                        && SendMessageW(combo_drive, CB_GETDROPPEDSTATE, 0, 0) == 0
                        && SendMessageW(combo_profile, CB_GETDROPPEDSTATE, 0, 0) == 0
                        && SendMessageW(combo_format, CB_GETDROPPEDSTATE, 0, 0) == 0;
                    if can_scroll_main {
                        let sb = if msg.wParam == VK_PRIOR as WPARAM {
                            SB_PAGEUP
                        } else {
                            SB_PAGEDOWN
                        };
                        SendMessageW(hwnd, WM_VSCROLL, sb as WPARAM, 0);
                        true
                    } else {
                        false
                    }
                } else {
                    false
                }
            } else {
                false
            };

            if !handled_page_scroll && IsDialogMessageW(hwnd, &msg) == 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }

            let new_focus = GetFocus();
            if new_focus != prev_focus && !new_focus.is_null() {
                ensure_child_visible_in_viewport(hwnd, new_focus);
            }
        }

        let _ = UnregisterClassW(quarantine_class_name.as_ptr(), hinstance);
        let _ = UnregisterClassW(confirm_class_name.as_ptr(), hinstance);
        let _ = UnregisterClassW(class_name.as_ptr(), hinstance);
        DeleteObject(wnd_brush_bg);
    }
}

// ============================================================================
// Headless Zero-Window Auto-Guard Daemon (`--watch-bg`)
// ============================================================================

struct BgAlert {
    title: String,
    body: String,
    is_critical: bool,
}

struct WatchBgState {
    app_icon: HICON,
    tray_added: bool,
    stop_flag: Arc<AtomicBool>,
    alerts: Arc<Mutex<VecDeque<BgAlert>>>,
}

unsafe fn show_watch_bg_balloon(
    hwnd: HWND,
    app_icon: HICON,
    was_added: bool,
    alert: &BgAlert,
) -> bool {
    let mut nid: NOTIFYICONDATAW = zeroed();
    nid.cbSize = size_of::<NOTIFYICONDATAW>() as u32;
    nid.hWnd = hwnd;
    nid.uID = 1;
    nid.uFlags = NIF_ICON | NIF_TIP | NIF_INFO | NIF_MESSAGE;
    nid.uCallbackMessage = WM_APP_BG_TRAY;
    nid.hIcon = app_icon;
    nid.dwInfoFlags = if alert.is_critical {
        NIIF_ERROR
    } else {
        NIIF_WARNING
    };
    nid.Anonymous.uTimeout = 10_000;
    copy_wide_truncated(&mut nid.szTip, &format!("USB An Toàn v{TOOL_VERSION} — Auto-Guard"));
    copy_wide_truncated(&mut nid.szInfoTitle, &alert.title);
    copy_wide_truncated(&mut nid.szInfo, &alert.body);

    let now_added = if was_added {
        if Shell_NotifyIconW(NIM_MODIFY, &nid) == 0 {
            Shell_NotifyIconW(NIM_ADD, &nid) != 0
        } else {
            true
        }
    } else {
        Shell_NotifyIconW(NIM_ADD, &nid) != 0
    };
    if IsWindow(hwnd) != 0 {
        SetTimer(hwnd, TIMER_WATCH_BG_HIDE, 12_000, None);
    }
    now_added
}

unsafe fn remove_watch_bg_tray_icon(hwnd: HWND) {
    let mut nid: NOTIFYICONDATAW = zeroed();
    nid.cbSize = size_of::<NOTIFYICONDATAW>() as u32;
    nid.hWnd = hwnd;
    nid.uID = 1;
    let _ = Shell_NotifyIconW(NIM_DELETE, &nid);
}

unsafe extern "system" fn watch_bg_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_APP_BG_ALERT => {
            let meta = {
                let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const RefCell<WatchBgState>;
                ptr.as_ref().and_then(|cell| {
                    cell.try_borrow()
                        .ok()
                        .map(|st| (st.app_icon, Arc::clone(&st.alerts)))
                })
            };
            if let Some((app_icon, alerts_arc)) = meta {
                let drained: Vec<BgAlert> = alerts_arc
                    .lock()
                    .map(|mut q| q.drain(..).collect())
                    .unwrap_or_default();
                for alert in drained {
                    let was_added = {
                        let ptr =
                            GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const RefCell<WatchBgState>;
                        let Some(cell) = ptr.as_ref() else {
                            break;
                        };
                        cell.try_borrow().map(|st| st.tray_added).unwrap_or(false)
                    };
                    let now_added = show_watch_bg_balloon(hwnd, app_icon, was_added, &alert);
                    let ptr_after =
                        GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const RefCell<WatchBgState>;
                    let Some(cell_after) = ptr_after.as_ref() else {
                        break;
                    };
                    if let Ok(mut st) = cell_after.try_borrow_mut() {
                        st.tray_added = now_added;
                    }
                }
            }
            0
        }
        WM_APP_BG_TRAY => {
            if (lparam as u32) == NIN_BALLOONUSERCLICK {
                let had_tray = {
                    let ptr =
                        GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const RefCell<WatchBgState>;
                    ptr.as_ref()
                        .and_then(|cell| cell.try_borrow_mut().ok())
                        .map(|mut st| std::mem::replace(&mut st.tray_added, false))
                        .unwrap_or(false)
                };
                if had_tray {
                    remove_watch_bg_tray_icon(hwnd);
                }
                if let Some(exe_w) = current_exe_wide_path() {
                    let _ = ShellExecuteW(
                        null_mut(),
                        null(),
                        exe_w.as_ptr(),
                        null(),
                        null(),
                        SW_SHOWNORMAL,
                    );
                }
            }
            0
        }
        WM_TIMER => {
            if wparam == TIMER_WATCH_BG_HIDE {
                let _ = KillTimer(hwnd, TIMER_WATCH_BG_HIDE);
                let had_tray = {
                    let ptr =
                        GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const RefCell<WatchBgState>;
                    ptr.as_ref()
                        .and_then(|cell| cell.try_borrow_mut().ok())
                        .map(|mut st| std::mem::replace(&mut st.tray_added, false))
                        .unwrap_or(false)
                };
                if had_tray {
                    remove_watch_bg_tray_icon(hwnd);
                }
            }
            0
        }
        WM_CLOSE | WM_ENDSESSION => {
            DestroyWindow(hwnd);
            0
        }
        WM_DESTROY => {
            let _ = KillTimer(hwnd, TIMER_WATCH_BG_HIDE);
            let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut RefCell<WatchBgState>;
            if !ptr.is_null() {
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                let cell_box = Box::from_raw(ptr);
                let had_tray = match cell_box.try_borrow_mut() {
                    Ok(mut st) => {
                        st.stop_flag.store(true, Ordering::SeqCst);
                        std::mem::replace(&mut st.tray_added, false)
                    }
                    Err(_) => true,
                };
                drop(cell_box);
                if had_tray {
                    remove_watch_bg_tray_icon(hwnd);
                }
            }
            PostQuitMessage(0);
            0
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

pub fn run_watch_bg() {
    unsafe {
        let _ = SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);

        let mutex_name = to_wide(WATCH_BG_MUTEX);
        let mutex_handle = CreateMutexW(null(), FALSE, mutex_name.as_ptr());
        let mutex_err = GetLastError();
        if (!mutex_handle.is_null() && mutex_err == ERROR_ALREADY_EXISTS)
            || (mutex_handle.is_null() && mutex_err == ERROR_ACCESS_DENIED)
        {
            if !mutex_handle.is_null() {
                CloseHandle(mutex_handle);
            }
            return;
        }
        let _bg_guard = SingleInstanceGuard(mutex_handle);

        let hinstance = GetModuleHandleW(null());
        let class_name = to_wide(WATCH_BG_WND_CLASS);
        let app_icon = LoadImageW(
            hinstance,
            std::ptr::without_provenance(1),
            IMAGE_ICON,
            0,
            0,
            LR_DEFAULTSIZE | LR_SHARED,
        ) as HICON;

        let wc = WNDCLASSEXW {
            cbSize: size_of::<WNDCLASSEXW>() as u32,
            style: 0,
            lpfnWndProc: Some(watch_bg_wnd_proc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinstance,
            hIcon: app_icon,
            hCursor: null_mut(),
            hbrBackground: null_mut(),
            lpszMenuName: null(),
            lpszClassName: class_name.as_ptr(),
            hIconSm: app_icon,
        };
        if RegisterClassExW(&wc) == 0 {
            return;
        }

        // Hidden unshown window (never ShowWindow, no WS_VISIBLE) for reliable Shell_NotifyIconW delivery.
        let title_w = to_wide("USBAnToan_WatchBg");
        let hwnd = CreateWindowExW(
            0,
            class_name.as_ptr(),
            title_w.as_ptr(),
            WS_OVERLAPPED,
            0,
            0,
            0,
            0,
            null_mut(),
            null_mut(),
            hinstance,
            null(),
        );
        if hwnd.is_null() {
            let _ = UnregisterClassW(class_name.as_ptr(), hinstance);
            return;
        }

        let stop_flag = Arc::new(AtomicBool::new(false));
        let alerts = Arc::new(Mutex::new(VecDeque::new()));
        let bg_state = Box::new(RefCell::new(WatchBgState {
            app_icon,
            tray_added: false,
            stop_flag: Arc::clone(&stop_flag),
            alerts: Arc::clone(&alerts),
        }));
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, Box::into_raw(bg_state) as isize);

        let target_hwnd = SendHwnd::from_hwnd(hwnd);
        let stop_worker = Arc::clone(&stop_flag);
        let alerts_worker = Arc::clone(&alerts);

        let worker = thread::spawn(move || {
            let mut prev_usbs: Vec<MountedUsbInfo> = Vec::new();
            while !stop_worker.load(Ordering::SeqCst) {
                let current = discover_mounted_usbs();
                let newly_mounted = detect_newly_mounted_usbs(&prev_usbs, &current);
                if !newly_mounted.is_empty() {
                    let vk = resolve_personal_verifying_key("", None).ok().flatten();
                    for usb in newly_mounted {
                        if stop_worker.load(Ordering::SeqCst) {
                            break;
                        }
                        match scan_usb(PathBuf::from(&usb.mount_path).as_path(), vk.as_deref()) {
                            Ok(report) if report.verdict != ScanVerdict::Clean => {
                                let (title, body, is_critical) =
                                    format_watch_bg_balloon(&usb, &report);
                                if let Ok(mut q) = alerts_worker.lock() {
                                    q.push_back(BgAlert {
                                        title,
                                        body,
                                        is_critical,
                                    });
                                }
                                let _ = PostMessageW(target_hwnd.as_hwnd(), WM_APP_BG_ALERT, 0, 0);
                            }
                            _ => {}
                        }
                    }
                }
                prev_usbs = current;
                for _ in 0..6 {
                    if stop_worker.load(Ordering::SeqCst) {
                        break;
                    }
                    thread::sleep(Duration::from_millis(250));
                }
            }
        });

        let mut msg: MSG = zeroed();
        while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }

        stop_flag.store(true, Ordering::SeqCst);
        let _ = worker.join();
        let _ = UnregisterClassW(class_name.as_ptr(), hinstance);
    }
}

// ============================================================================
// Main Window Initialization, Layout & DPI
// ============================================================================

unsafe fn init_main_window(hwnd: HWND, init: InitWindowParams) {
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
    let brush_danger_bg = CreateSolidBrush(CLR_DANGER_BG);

    // =========================================================================
    // Khu 1 — Chọn USB (always visible)
    // =========================================================================
    let grp_usb = make_control(
        WS_EX_TRANSPARENT,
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

    let chk_autostart = make_control(
        0,
        "BUTTON",
        "Tự chạy nền khi bật Windows",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX as u32,
        layout.chk_autostart,
        None,
        hwnd,
        ID_CHK_AUTOSTART,
        hinstance,
        dpi,
        font_bold,
    );
    let autostart_enabled = windows_appdata_dir()
        .map(|dir| windows_autostart_status_in(&dir))
        .unwrap_or(false);
    SendMessageW(
        chk_autostart,
        BM_SETCHECK,
        if autostart_enabled {
            BST_CHECKED
        } else {
            BST_UNCHECKED
        } as WPARAM,
        0,
    );

    let lbl_auto_guard_hint = make_control(
        0,
        "STATIC",
        "Chỉ đọc USB",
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
    // Khu 2 — Thao tác 1 chạm
    // =========================================================================
    let grp_actions = make_control(
        WS_EX_TRANSPARENT,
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
        WS_EX_TRANSPARENT,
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
    // Remove default 30,000-character EDIT limit so long logs never silently stop appending.
    SendMessageW(edit_log, EM_SETLIMITTEXT, 0, 0);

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
        WS_EX_TRANSPARENT,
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

    // Show UAC shield icon on NTFS Format buttons when running unelevated (`asInvoker`).
    if !init.elevated {
        SendMessageW(btn_simple_format, BCM_SETSHIELD, 0, 1);
        SendMessageW(btn_provision_adv, BCM_SETSHIELD, 0, 1);
    }

    let elevated_drive = init.elevated_format_drive;
    let is_elevated = init.elevated;

    let state = Box::new(RefCell::new(AppState {
        hinstance,
        dpi,
        elevated: init.elevated,
        single_instance: init.single_instance,
        busy: false,
        modal_depth: 0,
        draining_events: false,
        pending_device_change: false,
        pending_device_arrival: false,
        pending_autoguard_queue: VecDeque::new(),
        advanced_expanded: false,
        scroll_y: 0,
        max_scroll_y: 0,
        verdict_tone: VerdictTone::Neutral,
        stage_tone: VerdictTone::Neutral,
        drives: Vec::new(),
        known_drive_identities: Vec::new(),
        event_queue: Arc::new(Mutex::new(VecDeque::new())),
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
        brush_danger_bg,
        grp_usb,
        combo_drive,
        btn_refresh,
        chk_auto_guard,
        chk_autostart,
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
    }));

    let state_ptr = Box::into_raw(state);
    SetWindowLongPtrW(hwnd, GWLP_USERDATA, state_ptr as isize);

    set_advanced_visibility(hwnd, false);
    append_log(
        hwnd,
        &format!(
            "Sẵn sàng: USB An Toàn v{TOOL_VERSION} — Chọn USB và bấm 1 nút để bắt đầu."
        ),
    );
    // Initial snapshot populates known_drive_identities without triggering unsolicited Auto-Guard.
    let _ = refresh_drives(hwnd, elevated_drive);

    if let Some(target_ch) = elevated_drive {
        let found = with_state(hwnd, |s| {
            s.drives
                .iter()
                .position(|(d, _)| d.drive_letter.to_ascii_uppercase() == target_ch)
        })
        .flatten();
        if found.is_some() {
            if is_elevated {
                set_stage_status(
                    hwnd,
                    &format!(
                        "Đã bật quyền Administrator cho ổ [{target_ch}:] — Bấm nút Format để xác nhận."
                    ),
                    VerdictTone::Safe,
                );
                append_log(
                    hwnd,
                    &format!(
                        "[QUẢN TRỊ] Đã nâng quyền Administrator và chọn sẵn ổ USB [{target_ch}:]. Hãy bấm \"Tạo mới USB An Toàn (Format)\" để xác nhận và thực hiện."
                    ),
                );
            } else {
                append_log(
                    hwnd,
                    &format!(
                        "[THÔNG BÁO] Đã chọn sẵn ổ USB [{target_ch}:] (chưa có quyền Administrator)."
                    ),
                );
            }
        } else {
            append_log(
                hwnd,
                &format!(
                    "[CẢNH BÁO] Không tìm thấy ổ USB [{target_ch}:] sau khi khởi chạy lại. Hãy kiểm tra kết nối và bấm \"Làm mới\"."
                ),
            );
        }
    }
}

unsafe fn set_advanced_visibility(hwnd: HWND, visible: bool) {
    let handles = with_state(hwnd, |s| s.advanced_handles());
    if let Some(handles) = handles {
        let cmd = if visible { SW_SHOW } else { SW_HIDE };
        for h in handles {
            if !h.is_null() {
                ShowWindow(h, cmd);
            }
        }
    }
}

unsafe fn rebuild_fonts(hwnd: HWND) {
    let Some((old_fonts, new_fonts, groups)) = with_state_mut(hwnd, |s| {
        let dpi = s.dpi;
        let old_fonts = [
            s.font_title,
            s.font_subtitle,
            s.font_bold,
            s.font_ui,
            s.font_mono,
        ];
        s.font_title = create_font("Segoe UI", 17, FW_BOLD, dpi);
        s.font_subtitle = create_font("Segoe UI", 12, FW_NORMAL, dpi);
        s.font_bold = create_font("Segoe UI", 13, FW_SEMIBOLD, dpi);
        s.font_ui = create_font("Segoe UI", 13, FW_NORMAL, dpi);
        s.font_mono = create_font("Consolas", 12, FW_NORMAL, dpi);

        let bold_ctrls = [
            s.grp_usb,
            s.chk_auto_guard,
            s.chk_autostart,
            s.lbl_verdict,
            s.grp_actions,
            s.btn_simple_clean,
            s.btn_simple_protect,
            s.btn_simple_safecopy,
            s.btn_simple_format,
            s.grp_result,
            s.lbl_stage,
            s.btn_toggle_advanced,
            s.grp_advanced,
            s.btn_personal_quarantine,
            s.btn_verify,
            s.btn_provision_adv,
            s.chk_bitlocker,
        ];
        let ui_ctrls = [
            s.combo_drive,
            s.btn_refresh,
            s.btn_clear_log,
            s.chk_fixed_usb,
            s.lbl_label,
            s.edit_label,
            s.lbl_datadir,
            s.btn_regen_dir,
            s.lbl_profile,
            s.combo_profile,
            s.lbl_format,
            s.combo_format,
            s.lbl_bl_path,
            s.edit_bl_path,
            s.btn_bl_browse,
            s.lbl_bl_last4,
            s.lbl_sign_key,
            s.edit_sign_key,
            s.btn_sign_browse,
            s.lbl_verify_key,
            s.edit_verify_key,
            s.btn_verify_browse,
            s.chk_dry_run,
        ];
        let sub_ctrls = [s.lbl_auto_guard_hint, s.lbl_simple_note];
        let mono_ctrls = [s.edit_log, s.edit_datadir, s.edit_bl_last4];
        (
            old_fonts,
            (s.font_bold, s.font_ui, s.font_subtitle, s.font_mono),
            (bold_ctrls, ui_ctrls, sub_ctrls, mono_ctrls),
        )
    }) else {
        return;
    };

    let (font_bold, font_ui, font_subtitle, font_mono) = new_fonts;
    let (bold_ctrls, ui_ctrls, sub_ctrls, mono_ctrls) = groups;

    // Assign new fonts to every child control with redraw=0 BEFORE deleting old HFONTs.
    for h in bold_ctrls {
        set_font(h, font_bold, false);
    }
    for h in ui_ctrls {
        set_font(h, font_ui, false);
    }
    for h in sub_ctrls {
        set_font(h, font_subtitle, false);
    }
    for h in mono_ctrls {
        set_font(h, font_mono, false);
    }

    for f in old_fonts {
        if !f.is_null() {
            DeleteObject(f);
        }
    }
    InvalidateRect(hwnd, null(), TRUE);
}

unsafe fn apply_layout(hwnd: HWND) {
    let Some((dpi, scroll_y, moves)) = with_state(hwnd, |s| {
        let layout = compute_main_layout(s.advanced_expanded);
        let moves = vec![
            (s.grp_usb, layout.grp_usb, None),
            (s.combo_drive, layout.combo_drive, Some(COMBO_DRIVE_DROP_H)),
            (s.btn_refresh, layout.btn_refresh, None),
            (s.chk_auto_guard, layout.chk_auto_guard, None),
            (s.chk_autostart, layout.chk_autostart, None),
            (s.lbl_auto_guard_hint, layout.lbl_auto_guard_hint, None),
            (s.lbl_verdict, layout.lbl_verdict, None),
            (s.grp_actions, layout.grp_actions, None),
            (s.btn_simple_clean, layout.btn_simple_clean, None),
            (s.btn_simple_protect, layout.btn_simple_protect, None),
            (s.btn_simple_safecopy, layout.btn_simple_safecopy, None),
            (s.btn_simple_format, layout.btn_simple_format, None),
            (s.grp_result, layout.grp_result, None),
            (s.progress_bar, layout.progress_bar, None),
            (s.lbl_stage, layout.lbl_stage, None),
            (s.edit_log, layout.edit_log, None),
            (s.lbl_simple_note, layout.lbl_simple_note, None),
            (s.btn_toggle_advanced, layout.btn_toggle_advanced, None),
            (s.grp_advanced, layout.grp_advanced, None),
            (s.btn_personal_quarantine, layout.btn_personal_quarantine, None),
            (s.btn_verify, layout.btn_verify, None),
            (s.btn_provision_adv, layout.btn_provision_adv, None),
            (s.btn_clear_log, layout.btn_clear_log, None),
            (s.chk_fixed_usb, layout.chk_fixed_usb, None),
            (s.lbl_label, layout.lbl_label, None),
            (s.edit_label, layout.edit_label, None),
            (s.lbl_datadir, layout.lbl_datadir, None),
            (s.edit_datadir, layout.edit_datadir, None),
            (s.btn_regen_dir, layout.btn_regen_dir, None),
            (s.lbl_profile, layout.lbl_profile, None),
            (s.combo_profile, layout.combo_profile, Some(COMBO_PROFILE_DROP_H)),
            (s.lbl_format, layout.lbl_format, None),
            (s.combo_format, layout.combo_format, Some(COMBO_FORMAT_DROP_H)),
            (s.chk_bitlocker, layout.chk_bitlocker, None),
            (s.lbl_bl_path, layout.lbl_bl_path, None),
            (s.edit_bl_path, layout.edit_bl_path, None),
            (s.btn_bl_browse, layout.btn_bl_browse, None),
            (s.lbl_bl_last4, layout.lbl_bl_last4, None),
            (s.edit_bl_last4, layout.edit_bl_last4, None),
            (s.lbl_sign_key, layout.lbl_sign_key, None),
            (s.edit_sign_key, layout.edit_sign_key, None),
            (s.btn_sign_browse, layout.btn_sign_browse, None),
            (s.lbl_verify_key, layout.lbl_verify_key, None),
            (s.edit_verify_key, layout.edit_verify_key, None),
            (s.btn_verify_browse, layout.btn_verify_browse, None),
            (s.chk_dry_run, layout.chk_dry_run, None),
        ];
        (s.dpi, s.scroll_y, moves)
    }) else {
        return;
    };

    let valid_moves: Vec<(HWND, i32, i32, i32, i32)> = moves
        .into_iter()
        .filter(|(ctrl, _, _)| !ctrl.is_null())
        .map(|(ctrl, rect, h_override)| {
            let h_dip = h_override.unwrap_or(rect.h);
            (
                ctrl,
                scale(rect.x, dpi),
                scale(rect.y, dpi) - scroll_y,
                scale(rect.w, dpi),
                scale(h_dip, dpi),
            )
        })
        .collect();

    if valid_moves.is_empty() {
        return;
    }

    let mut hdwp = BeginDeferWindowPos(valid_moves.len() as i32);
    let mut fallback_idx = if hdwp.is_null() { Some(0) } else { None };

    if !hdwp.is_null() {
        for (idx, &(ctrl, x, y, w, h)) in valid_moves.iter().enumerate() {
            let next = DeferWindowPos(
                hdwp,
                ctrl,
                null_mut(),
                x,
                y,
                w,
                h,
                SWP_NOZORDER | SWP_NOACTIVATE,
            );
            if next.is_null() {
                hdwp = null_mut();
                fallback_idx = Some(idx);
                break;
            }
            hdwp = next;
        }
        if !hdwp.is_null() && EndDeferWindowPos(hdwp) == 0 {
            fallback_idx = Some(0);
        }
    }

    if let Some(start) = fallback_idx {
        for &(ctrl, x, y, w, h) in &valid_moves[start..] {
            MoveWindow(ctrl, x, y, w, h, TRUE);
        }
    }
}

unsafe fn sync_scroll_state(hwnd: HWND) {
    let mut client: RECT = zeroed();
    if GetClientRect(hwnd, &mut client) == 0 || client.bottom <= 0 || client.right <= 0 {
        return;
    }

    let Some((dpi, expanded, cur_scroll_y)) =
        with_state(hwnd, |s| (s.dpi, s.advanced_expanded, s.scroll_y))
    else {
        return;
    };

    let content_h_px = scale(compute_main_layout(expanded).client_h, dpi);
    let (mut max_scroll_y, mut clamped_scroll_y, mut needs_vscroll) =
        compute_vertical_scroll_metrics(content_h_px, client.bottom, cur_scroll_y);
    if !expanded && !needs_vscroll {
        clamped_scroll_y = 0;
    }

    let style = GetWindowLongW(hwnd, GWL_STYLE) as u32;
    let has_vscroll = (style & WS_VSCROLL) != 0;
    if has_vscroll != needs_vscroll {
        let new_style = if needs_vscroll {
            style | WS_VSCROLL
        } else {
            style & !WS_VSCROLL
        };
        SetWindowLongW(hwnd, GWL_STYLE, new_style as i32);
        SetWindowPos(
            hwnd,
            null_mut(),
            0,
            0,
            0,
            0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_FRAMECHANGED,
        );
        if GetClientRect(hwnd, &mut client) == 0 || client.bottom <= 0 {
            return;
        }
        let updated = compute_vertical_scroll_metrics(content_h_px, client.bottom, cur_scroll_y);
        max_scroll_y = updated.0;
        clamped_scroll_y = updated.1;
        needs_vscroll = updated.2;
        if !expanded && !needs_vscroll {
            clamped_scroll_y = 0;
        }
    }

    let final_scroll_y = if needs_vscroll { clamped_scroll_y } else { 0 };
    let _ = with_state_mut(hwnd, |s| {
        s.scroll_y = final_scroll_y;
        s.max_scroll_y = max_scroll_y;
    });

    let mut si: SCROLLINFO = zeroed();
    si.cbSize = size_of::<SCROLLINFO>() as u32;
    si.fMask = SIF_RANGE | SIF_PAGE | SIF_POS;
    si.nMin = 0;
    si.nMax = if needs_vscroll {
        (content_h_px - 1).max(0)
    } else {
        0
    };
    si.nPage = if needs_vscroll {
        client.bottom.max(1) as u32
    } else {
        0
    };
    si.nPos = final_scroll_y;
    SetScrollInfo(hwnd, SB_VERT, &si, TRUE);
}

unsafe fn apply_scroll_position(hwnd: HWND, desired_y: i32) {
    let changed = with_state_mut(hwnd, |s| {
        let clamped = desired_y.clamp(0, s.max_scroll_y);
        if clamped == s.scroll_y {
            None
        } else {
            s.scroll_y = clamped;
            Some(clamped)
        }
    })
    .flatten();

    if let Some(pos) = changed {
        let mut si: SCROLLINFO = zeroed();
        si.cbSize = size_of::<SCROLLINFO>() as u32;
        si.fMask = SIF_POS;
        si.nPos = pos;
        SetScrollInfo(hwnd, SB_VERT, &si, TRUE);
        apply_layout(hwnd);
        RedrawWindow(
            hwnd,
            null(),
            null_mut(),
            RDW_ERASE | RDW_INVALIDATE | RDW_ALLCHILDREN | RDW_UPDATENOW,
        );
    }
}

unsafe fn resize_main_window_for_mode(hwnd: HWND) {
    let Some((dpi, expanded)) = with_state(hwnd, |s| (s.dpi, s.advanced_expanded)) else {
        return;
    };
    let work = get_monitor_work_area(hwnd);
    let (new_w, new_h, _) = outer_window_size_for_mode(expanded, dpi, work);

    let mut cur_rc: RECT = zeroed();
    GetWindowRect(hwnd, &mut cur_rc);
    let (new_x, new_y) = clamp_to_work_area(cur_rc.left, cur_rc.top, new_w, new_h, work);

    SetWindowPos(
        hwnd,
        null_mut(),
        new_x,
        new_y,
        new_w,
        new_h,
        SWP_NOZORDER | SWP_NOACTIVATE,
    );
    sync_scroll_state(hwnd);
}

unsafe fn toggle_advanced_mode(hwnd: HWND) {
    let Some((expanded, btn_toggle, lbl_note)) = with_state_mut(hwnd, |s| {
        if s.busy {
            return None;
        }
        s.advanced_expanded = !s.advanced_expanded;
        if !s.advanced_expanded {
            s.scroll_y = 0;
        }
        Some((
            s.advanced_expanded,
            s.btn_toggle_advanced,
            s.lbl_simple_note,
        ))
    })
    .flatten() else {
        return;
    };

    if expanded {
        set_text(btn_toggle, TOGGLE_COLLAPSE_LABEL_VI);
        set_text(lbl_note, SIMPLE_NOTE_EXPANDED_VI);
    } else {
        set_text(btn_toggle, TOGGLE_EXPAND_LABEL_VI);
        set_text(lbl_note, SIMPLE_NOTE_COLLAPSED_VI);
    }
    resize_main_window_for_mode(hwnd);
    set_advanced_visibility(hwnd, expanded);
    apply_layout(hwnd);
    update_selected_drive_status(hwnd);
    RedrawWindow(
        hwnd,
        null(),
        null_mut(),
        RDW_ERASE | RDW_INVALIDATE | RDW_ALLCHILDREN | RDW_UPDATENOW,
    );
}

unsafe fn set_controls_busy(hwnd: HWND, busy: bool) {
    let Some(ctrls) = with_state_mut(hwnd, |s| {
        s.busy = busy;
        (
            [
                s.combo_drive,
                s.btn_refresh,
                s.chk_auto_guard,
                s.chk_autostart,
                s.btn_toggle_advanced,
                s.btn_simple_clean,
                s.btn_simple_protect,
                s.btn_simple_safecopy,
                s.btn_personal_quarantine,
                s.chk_fixed_usb,
                s.edit_label,
                s.edit_datadir,
                s.btn_regen_dir,
                s.combo_profile,
                s.combo_format,
                s.chk_bitlocker,
                s.edit_sign_key,
                s.btn_sign_browse,
                s.edit_verify_key,
                s.btn_verify_browse,
                s.chk_dry_run,
                s.btn_verify,
                s.btn_clear_log,
            ],
            s.chk_bitlocker,
            s.edit_bl_path,
            s.btn_bl_browse,
            s.edit_bl_last4,
            s.btn_simple_format,
            s.btn_provision_adv,
        )
    }) else {
        return;
    };

    let (
        general_ctrls,
        chk_bitlocker,
        edit_bl_path,
        btn_bl_browse,
        edit_bl_last4,
        btn_simple_format,
        btn_provision_adv,
    ) = ctrls;

    let en = if busy { FALSE } else { TRUE };
    for h in general_ctrls {
        EnableWindow(h, en);
    }

    let bl_en = if !busy && is_checked(chk_bitlocker) {
        TRUE
    } else {
        FALSE
    };
    EnableWindow(edit_bl_path, bl_en);
    EnableWindow(btn_bl_browse, bl_en);
    EnableWindow(edit_bl_last4, bl_en);

    if busy {
        EnableWindow(btn_simple_format, FALSE);
        EnableWindow(btn_provision_adv, FALSE);
    } else {
        update_selected_drive_status(hwnd);
    }
}

unsafe fn refresh_drives(hwnd: HWND, preferred_drive_letter: Option<char>) -> Vec<DriveInfo> {
    let Some((combo_drive, chk_fixed_usb, chk_auto_guard, prev_known)) = with_state(hwnd, |s| {
        (
            s.combo_drive,
            s.chk_fixed_usb,
            s.chk_auto_guard,
            s.known_drive_identities.clone(),
        )
    }) else {
        return Vec::new();
    };

    let prev_idx = combo_index(combo_drive);
    let prev_letter = preferred_drive_letter
        .map(|c| c.to_ascii_uppercase())
        .or_else(|| {
            prev_idx.and_then(|idx| {
                with_state(hwnd, |s| {
                    s.drives
                        .get(idx)
                        .map(|(d, _)| d.drive_letter.to_ascii_uppercase())
                })
                .flatten()
            })
        });

    SendMessageW(combo_drive, CB_RESETCONTENT, 0, 0);
    let _ = with_state_mut(hwnd, |s| s.drives.clear());

    let backend = default_backend();
    let allow_fixed = is_checked(chk_fixed_usb);
    let auto_guard_enabled = is_checked(chk_auto_guard);
    let excluded_letter = preferred_drive_letter.map(|c| c.to_ascii_uppercase());
    let policy = SafetyPolicy {
        allow_fixed_usb_override: allow_fixed,
        ..Default::default()
    };

    let mut newly_arrived = Vec::new();

    match backend.enumerate_drives() {
        Ok(list) => {
            let evaluated = filter_safe_drives(&list, &policy);
            newly_arrived = detect_newly_arrived_usb_identities(&prev_known, &evaluated);
            let usb_drives = filter_usb_display_drives(evaluated);

            let mut restore_idx: Option<usize> = None;
            let mut first_allowed_idx: Option<usize> = None;
            let mut labels = Vec::with_capacity(usb_drives.len());

            for (i, (drive, verdict)) in usb_drives.iter().enumerate() {
                labels.push(format_drive_dropdown_item(drive, verdict));
                if Some(drive.drive_letter.to_ascii_uppercase()) == prev_letter {
                    restore_idx = Some(i);
                }
                if first_allowed_idx.is_none()
                    && matches!(verdict, DriveSafetyVerdict::Allowed { .. })
                {
                    first_allowed_idx = Some(i);
                }
            }

            let count = usb_drives.len();
            let has_drive = count > 0;
            let _ = with_state_mut(hwnd, |s| {
                s.known_drive_identities = usb_drives
                    .iter()
                    .map(|(d, _)| usb_drive_identity(d))
                    .collect();
                s.drives = usb_drives;
                if !auto_guard_enabled {
                    s.pending_autoguard_queue.clear();
                } else if s.pending_device_arrival
                    || s.busy
                    || !s.pending_autoguard_queue.is_empty()
                {
                    for d in &newly_arrived {
                        let ch = d.drive_letter.to_ascii_uppercase();
                        if Some(ch) != excluded_letter
                            && !s.pending_autoguard_queue.contains(&ch)
                        {
                            s.pending_autoguard_queue.push_back(ch);
                        }
                    }
                }
            });

            if has_drive {
                for label in &labels {
                    combo_add(combo_drive, label);
                }
                let pick = restore_idx.or(first_allowed_idx).unwrap_or(0);
                SendMessageW(combo_drive, CB_SETCURSEL, pick as WPARAM, 0);
                append_log(hwnd, &format!("Đã tìm thấy {count} ổ USB."));
            } else {
                combo_add(combo_drive, format_empty_drive_status());
                SendMessageW(combo_drive, CB_SETCURSEL, 0, 0);
                append_log(hwnd, format_empty_drive_status());
            }
            update_selected_drive_status(hwnd);
        }
        Err(err) => {
            append_log(hwnd, &format!("[LỖI] Không thể đọc danh sách ổ USB: {err}"));
            let err_ui = with_state_mut(hwnd, |s| {
                s.verdict_tone = VerdictTone::Blocked;
                (
                    s.lbl_verdict,
                    [
                        s.combo_drive,
                        s.btn_simple_clean,
                        s.btn_simple_protect,
                        s.btn_simple_safecopy,
                        s.btn_simple_format,
                        s.btn_provision_adv,
                        s.btn_personal_quarantine,
                        s.btn_verify,
                    ],
                )
            });
            if let Some((lbl, disable_all)) = err_ui {
                set_text(lbl, &format!("Không đọc được danh sách ổ USB: {err}"));
                for h in disable_all {
                    EnableWindow(h, FALSE);
                }
                InvalidateRect(lbl, null(), TRUE);
            }
        }
    }

    InvalidateRect(hwnd, null(), FALSE);
    newly_arrived
}

unsafe fn update_selected_drive_status(hwnd: HWND) {
    let Some(combo_drive) = with_state(hwnd, |s| s.combo_drive) else {
        return;
    };
    let idx_opt = combo_index(combo_drive);

    enum VerdictUpdate {
        NoSelection {
            lbl_verdict: HWND,
            disable_all: [HWND; 8],
        },
        Selected {
            lbl_verdict: HWND,
            combo_drive: HWND,
            combo_en: i32,
            text: String,
            format_en: i32,
            personal_en: i32,
            verify_en: i32,
            personal_ctrls: [HWND; 4],
            format_ctrls: [HWND; 2],
            btn_verify: HWND,
        },
    }

    let action = with_state_mut(hwnd, |s| {
        let idx = if s.drives.is_empty() { None } else { idx_opt };
        let Some(idx) = idx else {
            s.verdict_tone = VerdictTone::Neutral;
            return Some(VerdictUpdate::NoSelection {
                lbl_verdict: s.lbl_verdict,
                disable_all: [
                    s.combo_drive,
                    s.btn_simple_clean,
                    s.btn_simple_protect,
                    s.btn_simple_safecopy,
                    s.btn_simple_format,
                    s.btn_provision_adv,
                    s.btn_personal_quarantine,
                    s.btn_verify,
                ],
            });
        };

        let (drive, verdict) = s.drives.get(idx)?;

        let text = if s.advanced_expanded {
            format_drive_verdict_banner(drive, verdict)
        } else {
            format_simple_drive_status(drive, verdict)
        };

        let format_allowed = match verdict {
            DriveSafetyVerdict::Allowed { warnings } => {
                s.verdict_tone = if warnings.is_empty() {
                    VerdictTone::Safe
                } else {
                    VerdictTone::Warning
                };
                !s.busy
            }
            DriveSafetyVerdict::Blocked { .. } => {
                s.verdict_tone = VerdictTone::Blocked;
                false
            }
        };

        let allow_personal =
            !s.busy && !drive.is_system_or_boot && !drive.has_pagefile_or_hiber;

        Some(VerdictUpdate::Selected {
            lbl_verdict: s.lbl_verdict,
            combo_drive: s.combo_drive,
            combo_en: if s.busy { FALSE } else { TRUE },
            text,
            format_en: if format_allowed { TRUE } else { FALSE },
            personal_en: if allow_personal { TRUE } else { FALSE },
            verify_en: if s.busy { FALSE } else { TRUE },
            personal_ctrls: [
                s.btn_simple_clean,
                s.btn_simple_protect,
                s.btn_simple_safecopy,
                s.btn_personal_quarantine,
            ],
            format_ctrls: [s.btn_simple_format, s.btn_provision_adv],
            btn_verify: s.btn_verify,
        })
    })
    .flatten();

    match action {
        Some(VerdictUpdate::NoSelection {
            lbl_verdict,
            disable_all,
        }) => {
            set_text(lbl_verdict, format_empty_drive_status());
            for h in disable_all {
                EnableWindow(h, FALSE);
            }
            InvalidateRect(lbl_verdict, null(), TRUE);
        }
        Some(VerdictUpdate::Selected {
            lbl_verdict,
            combo_drive,
            combo_en,
            text,
            format_en,
            personal_en,
            verify_en,
            personal_ctrls,
            format_ctrls,
            btn_verify,
        }) => {
            set_text(lbl_verdict, &text);
            EnableWindow(combo_drive, combo_en);
            for h in format_ctrls {
                EnableWindow(h, format_en);
            }
            for h in personal_ctrls {
                EnableWindow(h, personal_en);
            }
            EnableWindow(btn_verify, verify_en);
            InvalidateRect(lbl_verdict, null(), TRUE);
        }
        None => {}
    }
}

unsafe fn browse_open_file(parent: HWND, title: &str, filter: &[u16]) -> Option<String> {
    run_modal_op(parent, || {
        let mut file_buf = vec![0u16; 4096];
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
    })
}

unsafe fn browse_save_file(
    parent: HWND,
    title: &str,
    default_name: &str,
    filter: &[u16],
) -> Option<String> {
    run_modal_op(parent, || {
        let mut file_buf = vec![0u16; 4096];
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
    })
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
// 1-Click Simple Mode Flows + Provision / Verify / Quarantine / On-Demand UAC
// ============================================================================

unsafe fn selected_personal_usb(hwnd: HWND) -> Option<DriveInfo> {
    let combo_drive = with_state(hwnd, |s| s.combo_drive)?;
    let drive_opt = combo_index(combo_drive)
        .and_then(|idx| with_state(hwnd, |s| s.drives.get(idx).map(|(d, _)| d.clone())).flatten());
    let Some(drive) = drive_opt else {
        run_modal_op(hwnd, || {
            show_msg(
                hwnd,
                "Chưa chọn ổ USB",
                "Vui lòng cắm USB và chọn ổ USB trong danh sách trước khi thực hiện.",
                MB_OK | MB_ICONWARNING,
            );
        });
        return None;
    };
    if drive.is_system_or_boot || drive.has_pagefile_or_hiber {
        run_modal_op(hwnd, || {
            show_msg(
                hwnd,
                "Chặn thao tác trên ổ đĩa hệ thống",
                &format!(
                    "Ổ đĩa [{}:] là ổ hệ thống của máy tính. USB An Toàn chỉ thao tác trên ổ USB cắm ngoài.",
                    drive.drive_letter
                ),
                MB_OK | MB_ICONERROR,
            );
        });
        return None;
    }
    Some(drive)
}

unsafe fn begin_progress_ui(hwnd: HWND, percent: i32, stage_text: &str, log_line: &str) {
    let progress_bar = with_state(hwnd, |s| s.progress_bar);
    set_controls_busy(hwnd, true);
    if let Some(bar) = progress_bar {
        SendMessageW(bar, PBM_SETSTATE, PBST_NORMAL as WPARAM, 0);
        SendMessageW(bar, PBM_SETPOS, percent as WPARAM, 0);
    }
    set_stage_status(hwnd, stage_text, VerdictTone::Neutral);
    append_log(hwnd, log_line);
}

unsafe fn start_oneclick_clean_flow(hwnd: HWND) {
    let is_busy = with_state(hwnd, |s| s.busy).unwrap_or(true);
    if is_busy {
        return;
    }
    let Some(drive) = selected_personal_usb(hwnd) else {
        return;
    };
    let Some(queue) = with_state(hwnd, |s| Arc::clone(&s.event_queue)) else {
        return;
    };

    begin_progress_ui(
        hwnd,
        35,
        &format!("Đang quét và làm sạch USB [{}:]...", drive.drive_letter),
        &format!("Bắt đầu Quét & Làm sạch USB [{}:]...", drive.drive_letter),
    );

    let target_hwnd = SendHwnd::from_hwnd(hwnd);
    let mount_path = drive_root_path(drive.drive_letter);

    thread::spawn(move || {
        let outcome = oneclick_scan_and_clean(&mount_path, None);
        post_ui_event(
            &queue,
            target_hwnd,
            UiEvent::OneClickCleanDone(Box::new(outcome)),
        );
    });
}

unsafe fn start_autoguard_clean_on_mount(
    hwnd: HWND,
    mount_path: PathBuf,
    expected_identity: UsbDriveIdentity,
) {
    let is_busy = with_state(hwnd, |s| s.busy).unwrap_or(true);
    if is_busy {
        return;
    }
    let Some((queue, advanced_expanded, edit_verify_key)) =
        with_state(hwnd, |s| (Arc::clone(&s.event_queue), s.advanced_expanded, s.edit_verify_key))
    else {
        return;
    };

    let key_input = if advanced_expanded {
        get_text(edit_verify_key)
    } else {
        String::new()
    };
    let verifying_key = resolve_personal_verifying_key(&key_input, None)
        .ok()
        .flatten();

    let mount_display = mount_path.display().to_string();
    begin_progress_ui(
        hwnd,
        40,
        &format!("Đang xác minh & cách ly mã độc trên USB {mount_display}..."),
        &format!("[AUTO-GUARD] Xác minh lại danh tính USB trước khi Clean {mount_display}..."),
    );

    let target_hwnd = SendHwnd::from_hwnd(hwnd);
    thread::spawn(move || {
        let outcome = match default_backend().enumerate_drives() {
            Ok(live_drives) => match verify_live_usb_drive_identity(&expected_identity, &live_drives) {
                Ok(_) => clean_usb(&mount_path, verifying_key.as_deref()),
                Err(err) => Err(err),
            },
            Err(err) => Err(format!(
                "Không thể xác minh lại danh tính USB [{}:] trước khi làm sạch: {err}",
                expected_identity.0.to_ascii_uppercase()
            )),
        };
        post_ui_event(
            &queue,
            target_hwnd,
            UiEvent::AutoGuardCleanDone(Box::new(outcome)),
        );
    });
}

unsafe fn start_oneclick_protect_flow(hwnd: HWND) {
    let Some((busy, advanced_expanded, edit_label, queue)) = with_state(hwnd, |s| {
        (
            s.busy,
            s.advanced_expanded,
            s.edit_label,
            Arc::clone(&s.event_queue),
        )
    }) else {
        return;
    };
    if busy {
        return;
    }
    let Some(drive) = selected_personal_usb(hwnd) else {
        return;
    };

    let label = if advanced_expanded {
        let raw = get_text(edit_label);
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        }
    } else {
        None
    };

    begin_progress_ui(
        hwnd,
        30,
        &format!("Đang kiểm tra và bật bảo vệ cho USB [{}:]...", drive.drive_letter),
        &format!("Bắt đầu Bảo vệ USB [{}:]...", drive.drive_letter),
    );

    let target_hwnd = SendHwnd::from_hwnd(hwnd);
    let mount_path = drive_root_path(drive.drive_letter);

    thread::spawn(move || {
        let outcome = oneclick_protect(&mount_path, None, label.as_deref());
        post_ui_event(
            &queue,
            target_hwnd,
            UiEvent::OneClickProtectDone(Box::new(outcome)),
        );
    });
}

unsafe fn start_oneclick_safecopy_flow(hwnd: HWND) {
    let is_busy = with_state(hwnd, |s| s.busy).unwrap_or(true);
    if is_busy {
        return;
    }
    let Some(drive) = selected_personal_usb(hwnd) else {
        return;
    };
    let Some(queue) = with_state(hwnd, |s| Arc::clone(&s.event_queue)) else {
        return;
    };

    begin_progress_ui(
        hwnd,
        40,
        &format!(
            "Đang chép tài liệu sạch từ USB [{}:] về máy tính...",
            drive.drive_letter
        ),
        &format!(
            "Bắt đầu Lấy tài liệu sạch từ USB [{}:] (sẽ tự mở thư mục khi xong)...",
            drive.drive_letter
        ),
    );

    let target_hwnd = SendHwnd::from_hwnd(hwnd);
    let mount_path = drive_root_path(drive.drive_letter);

    thread::spawn(move || {
        let outcome = oneclick_safe_copy(&mount_path, None, None, true);
        post_ui_event(
            &queue,
            target_hwnd,
            UiEvent::OneClickSafeCopyDone(Box::new(outcome)),
        );
    });
}

unsafe fn request_uac_elevation_for_format(hwnd: HWND, drive_letter: char) {
    let confirmed = run_modal_op(hwnd, || {
        ask_yes_no(
            hwnd,
            &format!("USB An Toàn v{TOOL_VERSION} — Yêu cầu quyền Quản trị viên"),
            &format!(
                "Thao tác Tạo mới USB (định dạng NTFS & thiết lập NTFS ACL) cần quyền Quản trị viên (Administrator).\r\n\r\nỨng dụng sẽ khởi chạy lại với hộp thoại xác nhận UAC và chọn sẵn ổ USB [{drive_letter}:].\r\nBạn có muốn tiếp tục không?"
            ),
            MB_ICONINFORMATION | MB_DEFBUTTON1,
        )
    });

    if !confirmed {
        append_log(
            hwnd,
            &format!("Đã hủy yêu cầu nâng quyền cho ổ USB [{drive_letter}:]."),
        );
        return;
    }

    let Some(exe_w) = current_exe_wide_path() else {
        run_modal_op(hwnd, || {
            show_msg(
                hwnd,
                "Không thể xác định đường dẫn ứng dụng",
                "Không thể đọc đường dẫn tệp USBAnToan_v3.exe để nâng quyền.",
                MB_OK | MB_ICONERROR,
            );
        });
        return;
    };

    // Release Global single-instance mutex BEFORE ShellExecuteW("runas", ...) so the elevated child
    // can acquire it cleanly; re-acquire immediately if user cancels UAC.
    let _ = with_state_mut(hwnd, |s| {
        s.single_instance = None;
    });

    let verb_w = to_wide("runas");
    let params_w = to_wide(&format!("--elevated-format {drive_letter}"));

    let exec_res = run_modal_op(hwnd, || {
        ShellExecuteW(
            hwnd,
            verb_w.as_ptr(),
            exe_w.as_ptr(),
            params_w.as_ptr(),
            null(),
            SW_SHOWNORMAL,
        )
    });

    if (exec_res as isize) > 32 {
        // Elevated child is launching; close this unelevated window cleanly.
        let can_close = with_state(hwnd, |s| !s.busy && s.modal_depth == 0).unwrap_or(false);
        if can_close {
            DestroyWindow(hwnd);
        } else {
            let _ = PostMessageW(hwnd, WM_CLOSE, 0, 0);
        }
    } else {
        let last_err = GetLastError();
        if let Ok(guard) = acquire_single_instance_mutex(false) {
            let _ = with_state_mut(hwnd, |s| {
                s.single_instance = Some(guard);
            });
        }
        if last_err == ERROR_CANCELLED || (exec_res as isize) == 5 {
            append_log(hwnd, "Đã hủy hộp thoại nâng quyền Administrator (UAC).");
        } else {
            run_modal_op(hwnd, || {
                show_msg(
                    hwnd,
                    "Không thể nâng quyền Administrator",
                    &format!(
                        "Không thể khởi chạy lại USBAnToan_v3.exe với quyền Quản trị viên (mã lỗi Win32: {last_err}).\r\nBạn có thể nhấp chuột phải vào ứng dụng và chọn 'Run as administrator'."
                    ),
                    MB_OK | MB_ICONERROR,
                );
            });
        }
    }
}

unsafe fn start_provision_flow(hwnd: HWND, simple_mode: bool) {
    let Some((
        busy,
        elevated,
        combo_drive,
        edit_label,
        edit_datadir,
        combo_profile,
        combo_format,
        chk_fixed_usb,
        chk_dry_run,
        chk_bitlocker,
        edit_bl_path,
        edit_bl_last4,
        edit_sign_key,
    )) = with_state(hwnd, |s| {
        (
            s.busy,
            s.elevated,
            s.combo_drive,
            s.edit_label,
            s.edit_datadir,
            s.combo_profile,
            s.combo_format,
            s.chk_fixed_usb,
            s.chk_dry_run,
            s.chk_bitlocker,
            s.edit_bl_path,
            s.edit_bl_last4,
            s.edit_sign_key,
        )
    }) else {
        return;
    };

    if busy {
        return;
    }

    let drive_opt = combo_index(combo_drive)
        .and_then(|idx| with_state(hwnd, |s| s.drives.get(idx).cloned()).flatten());
    let Some((drive, verdict)) = drive_opt else {
        run_modal_op(hwnd, || {
            show_msg(
                hwnd,
                "Chưa chọn ổ USB",
                "Vui lòng cắm và chọn ổ USB trước khi tạo mới.",
                MB_OK | MB_ICONWARNING,
            );
        });
        return;
    };
    if let DriveSafetyVerdict::Blocked { reasons } = &verdict {
        run_modal_op(hwnd, || {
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
        });
        return;
    }

    if !elevated {
        request_uac_elevation_for_format(hwnd, drive.drive_letter);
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
        // Strict Simple Mode 1-click NTFS hardening: ALWAYS fresh DATA_* dir & personal defaults,
        // completely ignoring all Advanced controls even if expanded.
        let defaults = default_simple_provision_defaults();
        (
            defaults.volume_label,
            defaults.data_dir_name,
            defaults.profile,
            defaults.format_mode,
            defaults.allow_fixed_usb_override,
            defaults.dry_run,
            defaults.bitlocker_enabled,
            None,
        )
    } else {
        let volume_label = get_text(edit_label).trim().to_string();
        if let Err(err) = validate_volume_label(&volume_label) {
            run_modal_op(hwnd, || {
                show_msg(
                    hwnd,
                    "Nhãn volume không hợp lệ",
                    &format!("Nhãn volume NTFS không hợp lệ: {err}"),
                    MB_OK | MB_ICONERROR,
                );
            });
            return;
        }

        let mut data_dir_name = get_text(edit_datadir).trim().to_string();
        if data_dir_name.is_empty() {
            data_dir_name = generate_data_dir_name();
            set_text(edit_datadir, &data_dir_name);
        }
        if let Err(err) = validate_data_dir_name(&data_dir_name) {
            run_modal_op(hwnd, || {
                show_msg(
                    hwnd,
                    "Tên thư mục dữ liệu không hợp lệ",
                    &format!("Tên thư mục DATA_* không hợp lệ: {err}"),
                    MB_OK | MB_ICONERROR,
                );
            });
            return;
        }

        let profile = selected_profile(combo_profile);
        let format_mode = selected_format_mode(combo_format);
        let allow_fixed_usb = is_checked(chk_fixed_usb);
        let dry_run = is_checked(chk_dry_run);
        let bitlocker_enabled = is_checked(chk_bitlocker);

        let bitlocker = if bitlocker_enabled {
            let rec_path = get_text(edit_bl_path).trim().to_string();
            if rec_path.is_empty() {
                run_modal_op(hwnd, || {
                    show_msg(
                        hwnd,
                        "Thiếu đường dẫn phiếu Recovery Key",
                        "Khi bật BitLocker To Go, bắt buộc phải chọn đường dẫn lưu phiếu khóa phục hồi Recovery Key (ERR-13).",
                        MB_OK | MB_ICONWARNING,
                    );
                });
                return;
            }
            let last4 = get_text(edit_bl_last4).trim().to_string();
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

    // Simple Mode strictly uses personal Ed25519 keypair and never reads hidden Advanced edit_sign_key.
    let signing_key_hex = if simple_mode {
        match ensure_personal_keypair(None) {
            Ok(keys) => Some(keys.signing_key_hex),
            Err(err) => {
                run_modal_op(hwnd, || {
                    show_msg(
                        hwnd,
                        "Không thể khởi tạo khóa bảo vệ cá nhân",
                        &err,
                        MB_OK | MB_ICONERROR,
                    );
                });
                return;
            }
        }
    } else {
        let signing_key_input = get_text(edit_sign_key);
        match resolve_optional_hex_key(&signing_key_input, "Khóa ký Ed25519") {
            Ok(Some(org_hex)) => Some(org_hex),
            Ok(None) => match ensure_personal_keypair(None) {
                Ok(keys) => Some(keys.signing_key_hex),
                Err(err) => {
                    run_modal_op(hwnd, || {
                        show_msg(
                            hwnd,
                            "Không thể khởi tạo khóa bảo vệ cá nhân",
                            &err,
                            MB_OK | MB_ICONERROR,
                        );
                    });
                    return;
                }
            },
            Err(err) => {
                run_modal_op(hwnd, || {
                    show_msg(hwnd, "Lỗi khóa ký số", &err, MB_OK | MB_ICONERROR);
                });
                return;
            }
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
        show_destructive_confirm_dialog(hwnd, drive.drive_letter, &summary)
    else {
        append_log(
            hwnd,
            &format!("Đã hủy thao tác tạo mới ổ USB [{}:].", drive.drive_letter),
        );
        return;
    };

    // Re-check busy & obtain queue after modal returns.
    let Some((still_idle, queue)) =
        with_state(hwnd, |s| (!s.busy, Arc::clone(&s.event_queue)))
    else {
        return;
    };
    if !still_idle {
        return;
    }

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
        allow_lab_vhdx_bus: false,
        include_autorun_icon: false,
        bitlocker,
        signing_key_hex,
        operator_id,
        workstation_name,
        unit_id: "ORG-DEFAULT".to_string(),
        dry_run,
    };

    let log_msg = if simple_mode {
        format!(
            "Bắt đầu Tạo mới USB An Toàn [{}:] (thư mục {})...",
            req.target_drive_letter, req.data_dir_name
        )
    } else {
        format!(
            "Bắt đầu cấp phát {} ({}) — Hồ sơ: {:?}, Chế độ: {:?}{}",
            drive.display_summary(),
            req.data_dir_name,
            req.profile,
            req.format_mode,
            if req.dry_run { " [DRY-RUN]" } else { "" }
        )
    };

    begin_progress_ui(
        hwnd,
        2,
        &format!("Đang tạo mới USB An Toàn [{}:]...", req.target_drive_letter),
        &log_msg,
    );

    let target_hwnd = SendHwnd::from_hwnd(hwnd);
    let audit_path = default_audit_log_path();

    thread::spawn(move || {
        let backend = default_backend();
        let queue_prog = Arc::clone(&queue);
        let res = ProvisionPipeline::execute(
            backend.as_ref(),
            &req,
            audit_path.as_deref(),
            |progress: StageProgress| {
                post_ui_event(&queue_prog, target_hwnd, UiEvent::Progress(progress));
            },
        );
        post_ui_event(&queue, target_hwnd, UiEvent::ProvisionDone(Box::new(res)));
    });
}

unsafe fn start_verify_flow(hwnd: HWND) {
    let Some((busy, combo_drive, edit_verify_key, queue)) = with_state(hwnd, |s| {
        (
            s.busy,
            s.combo_drive,
            s.edit_verify_key,
            Arc::clone(&s.event_queue),
        )
    }) else {
        return;
    };
    if busy {
        return;
    }

    let drive_opt = combo_index(combo_drive)
        .and_then(|idx| with_state(hwnd, |s| s.drives.get(idx).map(|(d, _)| d.clone())).flatten());
    let Some(drive) = drive_opt else {
        run_modal_op(hwnd, || {
            show_msg(
                hwnd,
                "Chưa chọn thiết bị",
                "Vui lòng cắm và chọn thiết bị USB cần giám định.",
                MB_OK | MB_ICONWARNING,
            );
        });
        return;
    };
    let key_input = get_text(edit_verify_key);
    let verifying_key = match resolve_personal_verifying_key(&key_input, None) {
        Ok(k) => k,
        Err(err) => {
            run_modal_op(hwnd, || {
                show_msg(hwnd, "Lỗi khóa kiểm định", &err, MB_OK | MB_ICONERROR);
            });
            return;
        }
    };

    begin_progress_ui(
        hwnd,
        35,
        &format!("Đang giám định toàn vẹn USB [{}:]...", drive.drive_letter),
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
        post_ui_event(&queue, target_hwnd, UiEvent::VerifyDone(Box::new(report)));
    });
}

unsafe fn maybe_start_next_autoguard(hwnd: HWND) {
    let Some(next_item) = with_state_mut(hwnd, |s| {
        if s.busy || s.modal_depth > 0 {
            return None;
        }
        while let Some(letter) = s.pending_autoguard_queue.pop_front() {
            if let Some((pos, (drive, _))) = s
                .drives
                .iter()
                .enumerate()
                .find(|(_, (d, _))| d.drive_letter.to_ascii_uppercase() == letter)
            {
                return Some((
                    pos,
                    drive.clone(),
                    s.combo_drive,
                    s.chk_auto_guard,
                    s.advanced_expanded,
                    s.edit_verify_key,
                    Arc::clone(&s.event_queue),
                ));
            }
        }
        None
    })
    .flatten() else {
        return;
    };

    let (pos, drive, combo_drive, chk_auto_guard, advanced_expanded, edit_verify_key, queue) =
        next_item;
    if !is_checked(chk_auto_guard) {
        let _ = with_state_mut(hwnd, |s| s.pending_autoguard_queue.clear());
        return;
    }

    SendMessageW(combo_drive, CB_SETCURSEL, pos as WPARAM, 0);
    update_selected_drive_status(hwnd);

    let arrived_letter = drive.drive_letter.to_ascii_uppercase();
    let expected_identity = usb_drive_identity(&drive);
    let key_input = if advanced_expanded {
        get_text(edit_verify_key)
    } else {
        String::new()
    };
    let verifying_key = match resolve_personal_verifying_key(&key_input, None) {
        Ok(k) => k,
        Err(err) => {
            append_log(
                hwnd,
                &format!(
                    "[AUTO-GUARD] Bỏ qua khóa kiểm định tùy chọn không hợp lệ ({err}); tiếp tục quét mã độc."
                ),
            );
            None
        }
    };

    begin_progress_ui(
        hwnd,
        35,
        &format!("Đang tự quét an toàn USB mới cắm [{arrived_letter}:]..."),
        &format_auto_guard_arrival_log(&drive),
    );

    let target_hwnd = SendHwnd::from_hwnd(hwnd);
    let mount_path = drive_root_path(arrived_letter);

    thread::spawn(move || {
        let outcome = scan_usb(&mount_path, verifying_key.as_deref());
        post_ui_event(
            &queue,
            target_hwnd,
            UiEvent::AutoGuardScanDone {
                expected_identity,
                outcome: Box::new(outcome),
            },
        );
    });
}

unsafe fn start_personal_quarantine_flow(hwnd: HWND) {
    let is_busy = with_state(hwnd, |s| s.busy).unwrap_or(true);
    if is_busy {
        return;
    }
    let Some(drive) = selected_personal_usb(hwnd) else {
        return;
    };
    let Some(queue) = with_state(hwnd, |s| Arc::clone(&s.event_queue)) else {
        return;
    };

    begin_progress_ui(
        hwnd,
        35,
        &format!(
            "Đang kiểm tra Kho Cách Ly (.usbat_quarantine) trên USB [{}:]...",
            drive.drive_letter
        ),
        &format!(
            "Kiểm tra danh sách Kho Cách Ly (.usbat_quarantine) trên thiết bị {}...",
            drive.display_summary()
        ),
    );

    let target_hwnd = SendHwnd::from_hwnd(hwnd);
    let mount_path = drive_root_path(drive.drive_letter);

    thread::spawn(move || {
        let outcome = list_quarantine(&mount_path);
        post_ui_event(
            &queue,
            target_hwnd,
            UiEvent::QuarantineListDone {
                mount_path,
                outcome: Box::new(outcome),
            },
        );
    });
}

unsafe fn start_personal_restore_flow(
    hwnd: HWND,
    mount_path: PathBuf,
    quarantine_name: String,
) {
    let Some((busy, queue, progress_bar)) =
        with_state(hwnd, |s| (s.busy, Arc::clone(&s.event_queue), s.progress_bar))
    else {
        return;
    };
    if busy {
        return;
    }

    set_controls_busy(hwnd, true);
    SendMessageW(progress_bar, PBM_SETSTATE, PBST_NORMAL as WPARAM, 0);
    SendMessageW(progress_bar, PBM_SETPOS, 50, 0);
    set_stage_status(
        hwnd,
        &format!("Đang khôi phục tệp '{quarantine_name}' từ Kho Cách Ly..."),
        VerdictTone::Warning,
    );
    append_log(
        hwnd,
        &format!(
            "Bắt đầu khôi phục an toàn '{}' từ Kho Cách Ly trên {}...",
            quarantine_name,
            mount_path.display()
        ),
    );

    let target_hwnd = SendHwnd::from_hwnd(hwnd);

    thread::spawn(move || {
        let outcome = restore_from_quarantine(&mount_path, &quarantine_name, None);
        post_ui_event(&queue, target_hwnd, UiEvent::RestoreDone(Box::new(outcome)));
    });
}

// ============================================================================
// 2-Step Destructive Confirmation Modal Window
// ============================================================================

struct ConfirmDialogState {
    parent: HWND,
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
    target_drive: char,
    summary_text: &str,
) -> Option<char> {
    let (hinstance, dpi, font_bold, font_mono, font_ui, brush_bg, brush_danger_bg) =
        with_state(parent, |s| {
            (
                s.hinstance,
                s.dpi,
                s.font_bold,
                s.font_mono,
                s.font_ui,
                s.brush_bg,
                s.brush_danger_bg,
            )
        })?;

    run_modal_op(parent, || {
        let class_name = to_wide(CONFIRM_DLG_CLASS);
        let dlg_style = WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_CLIPCHILDREN;
        let mut dlg_rc = RECT {
            left: 0,
            top: 0,
            right: scale(566, dpi),
            bottom: scale(348, dpi),
        };
        AdjustWindowRectExForDpi(&mut dlg_rc, dlg_style, FALSE, WS_EX_DLGMODALFRAME, dpi);
        let dlg_w = dlg_rc.right - dlg_rc.left;
        let dlg_h = dlg_rc.bottom - dlg_rc.top;

        let mut parent_rc: RECT = zeroed();
        GetWindowRect(parent, &mut parent_rc);
        let work = get_monitor_work_area(parent);
        let raw_x = parent_rc.left + ((parent_rc.right - parent_rc.left) - dlg_w) / 2;
        let raw_y = parent_rc.top + ((parent_rc.bottom - parent_rc.top) - dlg_h) / 2;
        let (x, y) = clamp_to_work_area(raw_x, raw_y, dlg_w, dlg_h, work);

        let title_w = to_wide(&format!(
            "Xác nhận xóa dữ liệu & Tạo mới ổ USB [{target_drive}:]"
        ));
        let dlg_hwnd = CreateWindowExW(
            WS_EX_DLGMODALFRAME,
            class_name.as_ptr(),
            title_w.as_ptr(),
            dlg_style,
            x,
            y,
            dlg_w,
            dlg_h,
            parent,
            null_mut(),
            hinstance,
            null(),
        );

        if dlg_hwnd.is_null() {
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
            hinstance,
            dpi,
            font_mono,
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
            hinstance,
            dpi,
            font_bold,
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
            hinstance,
            dpi,
            font_bold,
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
            hinstance,
            dpi,
            font_ui,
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
            hinstance,
            dpi,
            font_bold,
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
            hinstance,
            dpi,
            font_ui,
        );

        let mut dlg_state = ConfirmDialogState {
            parent,
            target_drive,
            confirmed: None,
            closed: false,
            dpi,
            font_bold,
            brush_bg,
            brush_danger_bg,
            edit_input,
        };

        let state_ptr: *mut ConfirmDialogState = &mut dlg_state;
        SetWindowLongPtrW(dlg_hwnd, GWLP_USERDATA, state_ptr as isize);

        EnableWindow(parent, FALSE);
        ShowWindow(dlg_hwnd, SW_SHOW);
        UpdateWindow(dlg_hwnd);
        SetFocus(edit_input);

        let mut msg: MSG = zeroed();
        let mut quit_wparam: Option<WPARAM> = None;
        loop {
            if (*state_ptr).closed {
                break;
            }
            let gm = GetMessageW(&mut msg, null_mut(), 0, 0);
            if gm <= 0 {
                if gm == 0 {
                    quit_wparam = Some(msg.wParam);
                }
                break;
            }
            if IsDialogMessageW(dlg_hwnd, &msg) == 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }

        EnableWindow(parent, TRUE);
        if IsWindow(dlg_hwnd) != 0 {
            DestroyWindow(dlg_hwnd);
        }
        SetFocus(parent);
        if let Some(wp) = quit_wparam {
            PostQuitMessage(wp as i32);
        }

        (*state_ptr).confirmed
    })
}

unsafe fn dialog_defid_for_focus(default_id: u16) -> LRESULT {
    let focused = GetFocus();
    let active_id = if !focused.is_null() && GetDlgCtrlID(focused) == ID_DLG_CANCEL as i32 {
        ID_DLG_CANCEL
    } else {
        default_id
    };
    ((DC_HASDEFID as LRESULT) << 16) | (active_id as LRESULT)
}

unsafe extern "system" fn confirm_dlg_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut ConfirmDialogState;

    match msg {
        DM_GETDEFID => dialog_defid_for_focus(ID_DLG_OK),
        WM_PAINT => {
            let mut ps: PAINTSTRUCT = zeroed();
            let hdc = BeginPaint(hwnd, &mut ps);
            if !ptr.is_null() {
                let (dpi, brush_danger_bg, font_bold) = {
                    let st = &*ptr;
                    (st.dpi, st.brush_danger_bg, st.font_bold)
                };
                let mut client: RECT = zeroed();
                GetClientRect(hwnd, &mut client);
                let header_rc = RECT {
                    left: 0,
                    top: 0,
                    right: client.right,
                    bottom: scale(44, dpi),
                };
                FillRect(hdc, &header_rc, brush_danger_bg);
                SetBkMode(hdc, TRANSPARENT as i32);
                SetTextColor(hdc, CLR_TEXT_DANGER);
                let prev_font = SelectObject(hdc, font_bold);
                let mut text_rc = RECT {
                    left: scale(18, dpi),
                    top: scale(10, dpi),
                    right: client.right - scale(18, dpi),
                    bottom: scale(36, dpi),
                };
                let warn = to_wide("CẢNH BÁO XÓA DỮ LIỆU — XÁC NHẬN KÝ TỰ Ổ USB TRƯỚC KHI FORMAT");
                DrawTextW(
                    hdc,
                    warn.as_ptr(),
                    -1,
                    &mut text_rc,
                    DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX,
                );
                if !prev_font.is_null() {
                    SelectObject(hdc, prev_font);
                }
            }
            EndPaint(hwnd, &ps);
            0
        }
        WM_CTLCOLORSTATIC => {
            if !ptr.is_null() {
                let brush_bg = (*ptr).brush_bg;
                let hdc = wparam as HDC;
                SetBkMode(hdc, OPAQUE as i32);
                SetBkColor(hdc, CLR_BG_MAIN);
                SetTextColor(hdc, CLR_TEXT_PRIMARY);
                return brush_bg as LRESULT;
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }
        WM_COMMAND => {
            if !ptr.is_null() {
                let id = loword(wparam);
                let code = hiword(wparam) as u32;
                let (target_drive, edit_input) = {
                    let st = &*ptr;
                    (st.target_drive, st.edit_input)
                };
                if id == ID_DLG_OK && code == BN_CLICKED {
                    let typed_raw = get_text(edit_input);
                    match parse_typed_drive_letter(&typed_raw) {
                        Some(ch) if validate_confirmation_drive(target_drive, ch).is_ok() => {
                            (*ptr).confirmed = Some(ch);
                            (*ptr).closed = true;
                            if !ptr.is_null() && !(*ptr).parent.is_null() {
                                EnableWindow((*ptr).parent, TRUE);
                            }
                            DestroyWindow(hwnd);
                        }
                        _ => {
                            show_msg(
                                hwnd,
                                "Sai ký tự xác nhận (ERR-04)",
                                &format!(
                                    "Ký tự xác nhận '{}' không khớp với ổ đĩa mục tiêu '{}:'.\r\nVui lòng nhập chính xác '{}:' để tiếp tục.",
                                    typed_raw.trim(),
                                    target_drive,
                                    target_drive
                                ),
                                MB_OK | MB_ICONWARNING,
                            );
                            SetFocus(edit_input);
                        }
                    }
                    return 0;
                } else if (id == ID_DLG_CANCEL && code == BN_CLICKED) || id == IDCANCEL as u16 {
                    (*ptr).confirmed = None;
                    (*ptr).closed = true;
                    if !ptr.is_null() && !(*ptr).parent.is_null() {
                        EnableWindow((*ptr).parent, TRUE);
                    }
                    DestroyWindow(hwnd);
                    return 0;
                }
            }
            0
        }
        WM_CLOSE => {
            if !ptr.is_null() {
                (*ptr).confirmed = None;
                (*ptr).closed = true;
                if !(*ptr).parent.is_null() {
                    EnableWindow((*ptr).parent, TRUE);
                }
            }
            DestroyWindow(hwnd);
            0
        }
        WM_DESTROY => {
            if !ptr.is_null() {
                (*ptr).closed = true;
            }
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            0
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

// ============================================================================
// Selectable Win32 Quarantine Picker Modal Dialog (`QUARANTINE_DLG_CLASS`)
// ============================================================================

struct QuarantineDialogState {
    parent: HWND,
    selected_index: Option<usize>,
    item_count: usize,
    closed: bool,
    dpi: u32,
    font_bold: HFONT,
    brush_bg: HBRUSH,
    brush_navy: HBRUSH,
    brush_gold: HBRUSH,
    listbox: HWND,
    lbl_note: HWND,
}

unsafe fn show_quarantine_picker_dialog(
    parent: HWND,
    mount_path: &str,
    items: &[QuarantinedItem],
) -> Option<QuarantinedItem> {
    if items.is_empty() {
        return None;
    }

    let (hinstance, dpi, font_bold, font_ui, font_subtitle, brush_bg, brush_navy, brush_gold) =
        with_state(parent, |s| {
            (
                s.hinstance,
                s.dpi,
                s.font_bold,
                s.font_ui,
                s.font_subtitle,
                s.brush_bg,
                s.brush_navy,
                s.brush_gold,
            )
        })?;

    run_modal_op(parent, || {
        let class_name = to_wide(QUARANTINE_DLG_CLASS);
        let dlg_style = WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_CLIPCHILDREN;
        let mut dlg_rc = RECT {
            left: 0,
            top: 0,
            right: scale(640, dpi),
            bottom: scale(344, dpi),
        };
        AdjustWindowRectExForDpi(&mut dlg_rc, dlg_style, FALSE, WS_EX_DLGMODALFRAME, dpi);
        let dlg_w = dlg_rc.right - dlg_rc.left;
        let dlg_h = dlg_rc.bottom - dlg_rc.top;

        let mut parent_rc: RECT = zeroed();
        GetWindowRect(parent, &mut parent_rc);
        let work = get_monitor_work_area(parent);
        let raw_x = parent_rc.left + ((parent_rc.right - parent_rc.left) - dlg_w) / 2;
        let raw_y = parent_rc.top + ((parent_rc.bottom - parent_rc.top) - dlg_h) / 2;
        let (x, y) = clamp_to_work_area(raw_x, raw_y, dlg_w, dlg_h, work);

        let title_w = to_wide(&format!(
            "USB An Toàn v{TOOL_VERSION} — Kho Cách Ly ({mount_path})"
        ));
        let dlg_hwnd = CreateWindowExW(
            WS_EX_DLGMODALFRAME,
            class_name.as_ptr(),
            title_w.as_ptr(),
            dlg_style,
            x,
            y,
            dlg_w,
            dlg_h,
            parent,
            null_mut(),
            hinstance,
            null(),
        );
        if dlg_hwnd.is_null() {
            return None;
        }

        make_control(
            0,
            "STATIC",
            &format!(
                "USB {mount_path} — Tìm thấy {} tệp trong Kho Cách Ly (nhấp đúp hoặc chọn rồi bấm Khôi phục):",
                items.len()
            ),
            WS_CHILD | WS_VISIBLE,
            DipRect::new(18, 56, 604, 20),
            None,
            dlg_hwnd,
            0,
            hinstance,
            dpi,
            font_bold,
        );

        let listbox = make_control(
            WS_EX_CLIENTEDGE,
            "LISTBOX",
            "",
            WS_CHILD
                | WS_VISIBLE
                | WS_TABSTOP
                | WS_VSCROLL
                | WS_HSCROLL
                | WS_BORDER
                | (LBS_NOTIFY as u32)
                | (LBS_NOINTEGRALHEIGHT as u32),
            DipRect::new(18, 80, 604, 176),
            None,
            dlg_hwnd,
            ID_QDLG_LIST,
            hinstance,
            dpi,
            font_ui,
        );

        let mut max_row_chars: usize = 0;
        for item in items {
            let row = format_quarantine_picker_row(item);
            max_row_chars = max_row_chars.max(row.chars().count());
            let row_w = to_wide(&row);
            SendMessageW(listbox, LB_ADDSTRING, 0, row_w.as_ptr() as LPARAM);
        }
        SendMessageW(
            listbox,
            LB_SETHORIZONTALEXTENT,
            scale(((max_row_chars.min(4096) as i32) * 8).max(580), dpi) as WPARAM,
            0,
        );
        SendMessageW(listbox, LB_SETCURSEL, 0, 0);

        let lbl_note = make_control(
            0,
            "STATIC",
            "Lưu ý an toàn: Chỉ khôi phục tệp nếu bạn chắc chắn đây là tệp sạch bị cách ly nhầm.",
            WS_CHILD | WS_VISIBLE,
            DipRect::new(18, 264, 604, 20),
            None,
            dlg_hwnd,
            0,
            hinstance,
            dpi,
            font_subtitle,
        );

        make_control(
            0,
            "BUTTON",
            "Khôi phục mục đã chọn",
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON as u32,
            DipRect::new(294, 294, 214, 34),
            None,
            dlg_hwnd,
            ID_DLG_OK,
            hinstance,
            dpi,
            font_bold,
        );

        make_control(
            0,
            "BUTTON",
            "Đóng",
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON as u32,
            DipRect::new(518, 294, 104, 34),
            None,
            dlg_hwnd,
            ID_DLG_CANCEL,
            hinstance,
            dpi,
            font_ui,
        );

        let mut dlg_state = QuarantineDialogState {
            parent,
            selected_index: None,
            item_count: items.len(),
            closed: false,
            dpi,
            font_bold,
            brush_bg,
            brush_navy,
            brush_gold,
            listbox,
            lbl_note,
        };

        let state_ptr: *mut QuarantineDialogState = &mut dlg_state;
        SetWindowLongPtrW(dlg_hwnd, GWLP_USERDATA, state_ptr as isize);

        EnableWindow(parent, FALSE);
        ShowWindow(dlg_hwnd, SW_SHOW);
        UpdateWindow(dlg_hwnd);
        SetFocus(listbox);

        let mut msg: MSG = zeroed();
        let mut quit_wparam: Option<WPARAM> = None;
        loop {
            if (*state_ptr).closed {
                break;
            }
            let gm = GetMessageW(&mut msg, null_mut(), 0, 0);
            if gm <= 0 {
                if gm == 0 {
                    quit_wparam = Some(msg.wParam);
                }
                break;
            }
            if IsDialogMessageW(dlg_hwnd, &msg) == 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }

        EnableWindow(parent, TRUE);
        if IsWindow(dlg_hwnd) != 0 {
            DestroyWindow(dlg_hwnd);
        }
        SetFocus(parent);
        if let Some(wp) = quit_wparam {
            PostQuitMessage(wp as i32);
        }

        (*state_ptr)
            .selected_index
            .and_then(|idx| items.get(idx).cloned())
    })
}

unsafe extern "system" fn quarantine_dlg_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut QuarantineDialogState;

    match msg {
        DM_GETDEFID => dialog_defid_for_focus(ID_DLG_OK),
        WM_PAINT => {
            let mut ps: PAINTSTRUCT = zeroed();
            let hdc = BeginPaint(hwnd, &mut ps);
            if !ptr.is_null() {
                let (dpi, brush_navy, brush_gold, font_bold) = {
                    let st = &*ptr;
                    (st.dpi, st.brush_navy, st.brush_gold, st.font_bold)
                };
                let mut client: RECT = zeroed();
                GetClientRect(hwnd, &mut client);
                let header_rc = RECT {
                    left: 0,
                    top: 0,
                    right: client.right,
                    bottom: scale(44, dpi),
                };
                FillRect(hdc, &header_rc, brush_navy);

                let trim_rc = RECT {
                    left: 0,
                    top: scale(44, dpi),
                    right: client.right,
                    bottom: scale(47, dpi),
                };
                FillRect(hdc, &trim_rc, brush_gold);

                SetBkMode(hdc, TRANSPARENT as i32);
                SetTextColor(hdc, CLR_WHITE);
                let prev_font = SelectObject(hdc, font_bold);
                let mut text_rc = RECT {
                    left: scale(18, dpi),
                    top: scale(8, dpi),
                    right: client.right - scale(18, dpi),
                    bottom: scale(36, dpi),
                };
                let title = to_wide("KHO CÁCH LY (.usbat_quarantine) — CHỌN TỆP CẦN KHÔI PHỤC");
                DrawTextW(
                    hdc,
                    title.as_ptr(),
                    -1,
                    &mut text_rc,
                    DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX,
                );
                if !prev_font.is_null() {
                    SelectObject(hdc, prev_font);
                }
            }
            EndPaint(hwnd, &ps);
            0
        }
        WM_CTLCOLORSTATIC => {
            if !ptr.is_null() {
                let st = &*ptr;
                let ctrl = lparam as HWND;
                let hdc = wparam as HDC;
                SetBkMode(hdc, OPAQUE as i32);
                SetBkColor(hdc, CLR_BG_MAIN);
                SetTextColor(
                    hdc,
                    if ctrl == st.lbl_note {
                        CLR_TEXT_MUTED
                    } else {
                        CLR_TEXT_PRIMARY
                    },
                );
                return st.brush_bg as LRESULT;
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }
        WM_COMMAND => {
            if !ptr.is_null() {
                let id = loword(wparam);
                let code = hiword(wparam) as u32;
                let (listbox, item_count) = {
                    let st = &*ptr;
                    (st.listbox, st.item_count)
                };
                if (id == ID_DLG_OK && code == BN_CLICKED)
                    || (id == ID_QDLG_LIST && code == LBN_DBLCLK)
                {
                    let sel = SendMessageW(listbox, LB_GETCURSEL, 0, 0);
                    if sel >= 0 && (sel as usize) < item_count {
                        (*ptr).selected_index = Some(sel as usize);
                        (*ptr).closed = true;
                        if !ptr.is_null() && !(*ptr).parent.is_null() {
                            EnableWindow((*ptr).parent, TRUE);
                        }
                        DestroyWindow(hwnd);
                    } else {
                        SetFocus(listbox);
                    }
                    return 0;
                } else if (id == ID_DLG_CANCEL && code == BN_CLICKED) || id == IDCANCEL as u16 {
                    (*ptr).selected_index = None;
                    (*ptr).closed = true;
                    if !ptr.is_null() && !(*ptr).parent.is_null() {
                        EnableWindow((*ptr).parent, TRUE);
                    }
                    DestroyWindow(hwnd);
                    return 0;
                }
            }
            0
        }
        WM_CLOSE => {
            if !ptr.is_null() {
                (*ptr).selected_index = None;
                (*ptr).closed = true;
                if !(*ptr).parent.is_null() {
                    EnableWindow((*ptr).parent, TRUE);
                }
            }
            DestroyWindow(hwnd);
            0
        }
        WM_DESTROY => {
            if !ptr.is_null() {
                (*ptr).closed = true;
            }
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            0
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

// ============================================================================
// Worker Event Drain Loop (`Arc<Mutex<VecDeque<UiEvent>>>` + `WM_APP_DRAIN`)
// ============================================================================

unsafe fn handle_ui_drain(hwnd: HWND) {
    let should_start = with_state_mut(hwnd, |s| {
        if s.draining_events {
            false
        } else {
            s.draining_events = true;
            true
        }
    })
    .unwrap_or(false);

    if !should_start {
        return;
    }

    loop {
        if IsWindow(hwnd) == 0 {
            break;
        }
        let next_event = with_state(hwnd, |s| s.event_queue.lock().ok().and_then(|mut q| q.pop_front()))
            .flatten();
        let Some(ev) = next_event else {
            break;
        };
        dispatch_ui_event(hwnd, ev);
    }

    let finish_state = with_state_mut(hwnd, |s| {
        s.draining_events = false;
        (
            s.modal_depth == 0 && !s.busy && s.pending_device_change,
            s.modal_depth == 0 && !s.busy && !s.pending_autoguard_queue.is_empty(),
        )
    });

    if let Some((need_refresh, need_autoguard)) = finish_state {
        if need_refresh && IsWindow(hwnd) != 0 {
            SetTimer(hwnd, TIMER_DEVICE_DEBOUNCE, 250, None);
        } else if need_autoguard {
            maybe_start_next_autoguard(hwnd);
        }
    }
}

unsafe fn dispatch_ui_event(hwnd: HWND, ev: UiEvent) {
    match ev {
        UiEvent::Progress(progress) => {
            let Some((progress_bar, advanced_expanded)) =
                with_state(hwnd, |s| (s.progress_bar, s.advanced_expanded))
            else {
                return;
            };
            SendMessageW(progress_bar, PBM_SETPOS, progress.percent as WPARAM, 0);
            let line = if advanced_expanded {
                format!(
                    "[{:3}%] {} — {}",
                    progress.percent,
                    stage_name_vi(progress.stage),
                    progress.message_vi
                )
            } else {
                format!("[{:3}%] {}", progress.percent, progress.message_vi)
            };
            set_stage_status(hwnd, &line, VerdictTone::Neutral);
            append_log(hwnd, &line);
        }
        UiEvent::ProvisionDone(boxed_res) => {
            set_controls_busy(hwnd, false);
            let Some((progress_bar, advanced_expanded, edit_datadir)) =
                with_state(hwnd, |s| (s.progress_bar, s.advanced_expanded, s.edit_datadir))
            else {
                return;
            };
            match *boxed_res {
                Ok(res) => {
                    SendMessageW(progress_bar, PBM_SETSTATE, PBST_NORMAL as WPARAM, 0);
                    SendMessageW(progress_bar, PBM_SETPOS, 100, 0);
                    let fresh_dir = generate_data_dir_name();
                    set_text(edit_datadir, &fresh_dir);
                    let summary_text = if advanced_expanded || res.dry_run {
                        format_provision_result_text(&res)
                    } else {
                        format_provision_result_simple(&res)
                    };
                    set_stage_status(
                        hwnd,
                        if res.dry_run {
                            "Hoàn tất kiểm tra giả lập (Dry-Run) — ĐẠT."
                        } else {
                            "HOÀN TẤT — Tạo mới USB An Toàn thành công!"
                        },
                        VerdictTone::Safe,
                    );
                    append_log(hwnd, &summary_text);
                    run_modal_op(hwnd, || {
                        show_msg(
                            hwnd,
                            &format!("USB An Toàn v{TOOL_VERSION} — Thành công"),
                            &summary_text,
                            MB_OK | MB_ICONINFORMATION,
                        );
                    });
                    let _ = refresh_drives(hwnd, Some(res.drive_letter));
                }
                Err(err) => {
                    SendMessageW(progress_bar, PBM_SETSTATE, PBST_ERROR as WPARAM, 0);
                    let (title, body) = if advanced_expanded {
                        format_core_error_dialog(&err)
                    } else {
                        format_simple_error_dialog("tạo mới USB An Toàn", &err)
                    };
                    set_stage_status(
                        hwnd,
                        &format!("THẤT BẠI: {}", err.message_vi),
                        VerdictTone::Blocked,
                    );
                    append_log(hwnd, &format!("=== LỖI TẠO MỚI USB ===\r\n{body}"));
                    let icon = if err.code == ErrorCode::Err07VolumeLockedByProcess {
                        MB_ICONWARNING
                    } else {
                        MB_ICONERROR
                    };
                    run_modal_op(hwnd, || {
                        show_msg(hwnd, &title, &body, MB_OK | icon);
                    });
                }
            }
        }
        UiEvent::VerifyDone(report) => {
            set_controls_busy(hwnd, false);
            let Some(progress_bar) = with_state(hwnd, |s| s.progress_bar) else {
                return;
            };
            SendMessageW(progress_bar, PBM_SETPOS, 100, 0);
            let text = format_verify_report_text(&report);
            append_log(hwnd, &text);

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

            SendMessageW(progress_bar, PBM_SETSTATE, bar_state as WPARAM, 0);
            set_stage_status(hwnd, &status_line, tone);
            run_modal_op(hwnd, || {
                show_msg(hwnd, &title, &text, MB_OK | icon);
            });
        }
        UiEvent::OneClickProtectDone(boxed_res) => {
            set_controls_busy(hwnd, false);
            let Some((progress_bar, advanced_expanded)) =
                with_state(hwnd, |s| (s.progress_bar, s.advanced_expanded))
            else {
                return;
            };
            SendMessageW(progress_bar, PBM_SETPOS, 100, 0);
            match *boxed_res {
                Ok(report) => {
                    let simple_text = format_oneclick_protect_simple(&report);
                    append_log(hwnd, &simple_text);
                    if advanced_expanded {
                        if let Some(ref clean) = report.clean {
                            append_log(hwnd, &format_clean_report_text(clean));
                        }
                        if let Some(ref seal) = report.seal {
                            append_log(hwnd, &format_seal_report_text(seal));
                        }
                    }
                    let ok_status =
                        report.status == "PROTECTED" || report.status == "CLEANED_AND_PROTECTED";
                    let (bar_state, tone, icon) = if ok_status {
                        (PBST_NORMAL, VerdictTone::Safe, MB_ICONINFORMATION)
                    } else {
                        (PBST_ERROR, VerdictTone::Warning, MB_ICONWARNING)
                    };
                    SendMessageW(progress_bar, PBM_SETSTATE, bar_state as WPARAM, 0);
                    set_stage_status(hwnd, &report.headline_vi, tone);
                    run_modal_op(hwnd, || {
                        show_msg(
                            hwnd,
                            &format!("USB An Toàn v{TOOL_VERSION} — Bảo vệ USB"),
                            &simple_text,
                            MB_OK | icon,
                        );
                    });
                }
                Err(err) => {
                    SendMessageW(progress_bar, PBM_SETSTATE, PBST_ERROR as WPARAM, 0);
                    let (title, body) = format_simple_error_dialog("bảo vệ USB", &err);
                    set_stage_status(
                        hwnd,
                        &format!("Chưa bảo vệ được USB: {}", err.message_vi),
                        VerdictTone::Blocked,
                    );
                    append_log(hwnd, &body);
                    run_modal_op(hwnd, || {
                        show_msg(hwnd, &title, &body, MB_OK | MB_ICONERROR);
                    });
                }
            }
        }
        UiEvent::OneClickCleanDone(boxed_res) => {
            set_controls_busy(hwnd, false);
            let Some((progress_bar, advanced_expanded)) =
                with_state(hwnd, |s| (s.progress_bar, s.advanced_expanded))
            else {
                return;
            };
            SendMessageW(progress_bar, PBM_SETPOS, 100, 0);
            match *boxed_res {
                Ok(report) => {
                    let simple_text = format_oneclick_clean_simple(&report);
                    append_log(hwnd, &simple_text);
                    if advanced_expanded {
                        append_log(hwnd, &format_scan_report_text(&report.scan));
                        if let Some(ref clean) = report.clean {
                            append_log(hwnd, &format_clean_report_text(clean));
                        }
                    }
                    let ok_status = report.status == "CLEAN" || report.status == "CLEANED";
                    let (bar_state, tone, icon) = if ok_status {
                        (PBST_NORMAL, VerdictTone::Safe, MB_ICONINFORMATION)
                    } else {
                        (PBST_ERROR, VerdictTone::Warning, MB_ICONWARNING)
                    };
                    SendMessageW(progress_bar, PBM_SETSTATE, bar_state as WPARAM, 0);
                    set_stage_status(hwnd, &report.headline_vi, tone);
                    run_modal_op(hwnd, || {
                        show_msg(
                            hwnd,
                            &format!("USB An Toàn v{TOOL_VERSION} — Quét & Làm sạch USB"),
                            &simple_text,
                            MB_OK | icon,
                        );
                    });
                }
                Err(err) => {
                    SendMessageW(progress_bar, PBM_SETSTATE, PBST_ERROR as WPARAM, 0);
                    let (title, body) = format_simple_error_dialog("quét & làm sạch USB", &err);
                    set_stage_status(
                        hwnd,
                        &format!("Chưa quét/làm sạch được USB: {}", err.message_vi),
                        VerdictTone::Blocked,
                    );
                    append_log(hwnd, &body);
                    run_modal_op(hwnd, || {
                        show_msg(hwnd, &title, &body, MB_OK | MB_ICONERROR);
                    });
                }
            }
        }
        UiEvent::OneClickSafeCopyDone(boxed_res) => {
            set_controls_busy(hwnd, false);
            let Some((progress_bar, advanced_expanded)) =
                with_state(hwnd, |s| (s.progress_bar, s.advanced_expanded))
            else {
                return;
            };
            SendMessageW(progress_bar, PBM_SETPOS, 100, 0);
            match *boxed_res {
                Ok(report) => {
                    let simple_text = format_oneclick_safe_copy_simple(&report);
                    append_log(hwnd, &simple_text);
                    if advanced_expanded {
                        append_log(hwnd, &format_safe_copy_report_text(&report.copy));
                    }
                    SendMessageW(progress_bar, PBM_SETSTATE, PBST_NORMAL as WPARAM, 0);
                    set_stage_status(hwnd, &report.headline_vi, VerdictTone::Safe);
                    run_modal_op(hwnd, || {
                        show_msg(
                            hwnd,
                            &format!("USB An Toàn v{TOOL_VERSION} — Lấy tài liệu sạch"),
                            &simple_text,
                            MB_OK | MB_ICONINFORMATION,
                        );
                    });
                }
                Err(err) => {
                    SendMessageW(progress_bar, PBM_SETSTATE, PBST_ERROR as WPARAM, 0);
                    let (title, body) = format_simple_error_dialog("lấy tài liệu sạch", &err);
                    set_stage_status(
                        hwnd,
                        &format!("Chưa lấy được tài liệu sạch: {}", err.message_vi),
                        VerdictTone::Blocked,
                    );
                    append_log(hwnd, &body);
                    run_modal_op(hwnd, || {
                        show_msg(hwnd, &title, &body, MB_OK | MB_ICONERROR);
                    });
                }
            }
        }
        UiEvent::AutoGuardScanDone {
            expected_identity,
            outcome,
        } => {
            set_controls_busy(hwnd, false);
            let Some((progress_bar, advanced_expanded)) =
                with_state(hwnd, |s| (s.progress_bar, s.advanced_expanded))
            else {
                return;
            };
            SendMessageW(progress_bar, PBM_SETPOS, 100, 0);
            match *outcome {
                Ok(report) => {
                    if advanced_expanded || report.verdict != ScanVerdict::Clean {
                        append_log(hwnd, &format_scan_report_text(&report));
                    }
                    let (title, body) = format_auto_guard_notification(&report);
                    if report.verdict == ScanVerdict::Clean {
                        SendMessageW(progress_bar, PBM_SETSTATE, PBST_NORMAL as WPARAM, 0);
                        set_stage_status(
                            hwnd,
                            &format!(
                                "Tự quét USB {}: Sạch & an toàn ({} tệp).",
                                report.mount_path, report.total_files_scanned
                            ),
                            VerdictTone::Safe,
                        );
                        append_log(hwnd, &body);
                    } else {
                        SendMessageW(progress_bar, PBM_SETSTATE, PBST_ERROR as WPARAM, 0);
                        let tone = if report.verdict == ScanVerdict::Suspicious {
                            VerdictTone::Warning
                        } else {
                            VerdictTone::Blocked
                        };
                        set_stage_status(
                            hwnd,
                            &format!(
                                "CẢNH BÁO — Phát hiện {} mục đáng ngờ trên USB {}!",
                                report.findings.len(),
                                report.mount_path
                            ),
                            tone,
                        );
                        // Capture exact mount path from the ScanReport before showing modal.
                        let target_mount = PathBuf::from(&report.mount_path);
                        let do_clean = run_modal_op(hwnd, || {
                            ShowWindow(hwnd, SW_RESTORE);
                            SetForegroundWindow(hwnd);
                            ask_yes_no(
                                hwnd,
                                &title,
                                &body,
                                MB_ICONWARNING | MB_DEFBUTTON1,
                            )
                        });
                        if do_clean {
                            start_autoguard_clean_on_mount(hwnd, target_mount, expected_identity);
                        }
                    }
                }
                Err(err) => {
                    SendMessageW(progress_bar, PBM_SETSTATE, PBST_ERROR as WPARAM, 0);
                    set_stage_status(
                        hwnd,
                        &format!("Không thể tự quét USB mới: {err}"),
                        VerdictTone::Warning,
                    );
                    append_log(hwnd, &format!("[LỖI AUTO-GUARD] {err}"));
                }
            }
        }
        UiEvent::AutoGuardCleanDone(boxed_res) => {
            set_controls_busy(hwnd, false);
            let Some(progress_bar) = with_state(hwnd, |s| s.progress_bar) else {
                return;
            };
            SendMessageW(progress_bar, PBM_SETPOS, 100, 0);
            match *boxed_res {
                Ok(report) => {
                    let clean_text = format_clean_report_text(&report);
                    append_log(hwnd, &clean_text);
                    let is_clean = report.post_scan_verdict == ScanVerdict::Clean;
                    let (bar_state, tone, icon) = if is_clean {
                        (PBST_NORMAL, VerdictTone::Safe, MB_ICONINFORMATION)
                    } else {
                        (PBST_ERROR, VerdictTone::Warning, MB_ICONWARNING)
                    };
                    SendMessageW(progress_bar, PBM_SETSTATE, bar_state as WPARAM, 0);
                    set_stage_status(hwnd, &report.summary_vi, tone);
                    run_modal_op(hwnd, || {
                        show_msg(
                            hwnd,
                            &format!("USB An Toàn v{TOOL_VERSION} — Auto-Guard: Kết quả làm sạch"),
                            &clean_text,
                            MB_OK | icon,
                        );
                    });
                }
                Err(err) => {
                    SendMessageW(progress_bar, PBM_SETSTATE, PBST_ERROR as WPARAM, 0);
                    set_stage_status(
                        hwnd,
                        &format!("Không thể làm sạch USB: {err}"),
                        VerdictTone::Blocked,
                    );
                    append_log(hwnd, &format!("[LỖI AUTO-GUARD CLEAN] {err}"));
                    run_modal_op(hwnd, || {
                        show_msg(
                            hwnd,
                            &format!("USB An Toàn v{TOOL_VERSION} — Lỗi làm sạch USB"),
                            &err,
                            MB_OK | MB_ICONERROR,
                        );
                    });
                }
            }
        }
        UiEvent::QuarantineListDone {
            mount_path,
            outcome,
        } => {
            set_controls_busy(hwnd, false);
            let Some(progress_bar) = with_state(hwnd, |s| s.progress_bar) else {
                return;
            };
            SendMessageW(progress_bar, PBM_SETPOS, 100, 0);
            let mount_str = mount_path.to_string_lossy().into_owned();
            match *outcome {
                Ok(items) => {
                    let list_text = format_quarantine_list_text(&mount_str, &items);
                    append_log(hwnd, &list_text);
                    SendMessageW(progress_bar, PBM_SETSTATE, PBST_NORMAL as WPARAM, 0);
                    if !items.is_empty() {
                        set_stage_status(
                            hwnd,
                            &format!(
                                "KHO CÁCH LY — Có {} tệp trên {mount_str}. Chọn tệp muốn khôi phục.",
                                items.len()
                            ),
                            VerdictTone::Warning,
                        );
                        if let Some(target) =
                            show_quarantine_picker_dialog(hwnd, &mount_str, &items)
                        {
                            let prompt =
                                format_quarantine_selected_confirm_prompt(&mount_str, &target);
                            let confirm_restore = run_modal_op(hwnd, || {
                                ask_yes_no(
                                    hwnd,
                                    &format!(
                                        "USB An Toàn v{TOOL_VERSION} — Xác nhận khôi phục tệp"
                                    ),
                                    &prompt,
                                    MB_ICONWARNING | MB_DEFBUTTON2,
                                )
                            });
                            if confirm_restore {
                                start_personal_restore_flow(
                                    hwnd,
                                    mount_path,
                                    target.quarantine_name,
                                );
                            } else {
                                append_log(
                                    hwnd,
                                    &format!(
                                        "Đã hủy khôi phục tệp '{}' từ Kho Cách Ly.",
                                        target.quarantine_name
                                    ),
                                );
                                set_stage_status(
                                    hwnd,
                                    "Đã hủy khôi phục — Tệp vẫn được giữ an toàn trong Kho Cách Ly.",
                                    VerdictTone::Neutral,
                                );
                            }
                        } else {
                            set_stage_status(
                                hwnd,
                                "Đã đóng Kho Cách Ly — Không khôi phục tệp nào.",
                                VerdictTone::Neutral,
                            );
                        }
                    } else {
                        set_stage_status(
                            hwnd,
                            &format!(
                                "KHO CÁCH LY TRỐNG — Không có tệp nào bị cách ly trên {mount_str}."
                            ),
                            VerdictTone::Safe,
                        );
                        run_modal_op(hwnd, || {
                            show_msg(
                                hwnd,
                                &format!("USB An Toàn v{TOOL_VERSION} — Kho Cách Ly trống"),
                                &list_text,
                                MB_OK | MB_ICONINFORMATION,
                            );
                        });
                    }
                }
                Err(err) => {
                    let msg = format_quarantine_error_text("đọc Kho Cách Ly", &err);
                    SendMessageW(progress_bar, PBM_SETSTATE, PBST_ERROR as WPARAM, 0);
                    set_stage_status(
                        hwnd,
                        &format!(
                            "LỖI ĐỌC KHO CÁCH LY [{}]: {}",
                            err.code.as_str(),
                            err.message_vi
                        ),
                        VerdictTone::Blocked,
                    );
                    append_log(hwnd, &format!("[LỖI QUARANTINE] {msg}"));
                    run_modal_op(hwnd, || {
                        show_msg(
                            hwnd,
                            &format!("USB An Toàn v{TOOL_VERSION} — Lỗi Kho Cách Ly"),
                            &msg,
                            MB_OK | MB_ICONERROR,
                        );
                    });
                }
            }
        }
        UiEvent::RestoreDone(boxed_res) => {
            set_controls_busy(hwnd, false);
            let Some(progress_bar) = with_state(hwnd, |s| s.progress_bar) else {
                return;
            };
            SendMessageW(progress_bar, PBM_SETPOS, 100, 0);
            match *boxed_res {
                Ok(report) => {
                    let text = format_restore_report_text(&report);
                    append_log(hwnd, &text);
                    SendMessageW(progress_bar, PBM_SETSTATE, PBST_NORMAL as WPARAM, 0);
                    set_stage_status(
                        hwnd,
                        &format!(
                            "KHÔI PHỤC THÀNH CÔNG — {} -> {}",
                            report.quarantine_name, report.restored_to
                        ),
                        VerdictTone::Safe,
                    );
                    run_modal_op(hwnd, || {
                        show_msg(
                            hwnd,
                            &format!(
                                "USB An Toàn v{TOOL_VERSION} — Khôi phục từ Kho Cách Ly thành công"
                            ),
                            &text,
                            MB_OK | MB_ICONINFORMATION,
                        );
                    });
                }
                Err(err) => {
                    let msg = format_quarantine_error_text("khôi phục từ Kho Cách Ly", &err);
                    SendMessageW(progress_bar, PBM_SETSTATE, PBST_ERROR as WPARAM, 0);
                    set_stage_status(
                        hwnd,
                        &format!("LỖI KHÔI PHỤC [{}]: {}", err.code.as_str(), err.message_vi),
                        VerdictTone::Blocked,
                    );
                    append_log(hwnd, &format!("[LỖI RESTORE] {msg}"));
                    run_modal_op(hwnd, || {
                        show_msg(
                            hwnd,
                            &format!("USB An Toàn v{TOOL_VERSION} — Lỗi khôi phục tệp"),
                            &msg,
                            MB_OK | MB_ICONERROR,
                        );
                    });
                }
            }
        }
    }
}

// ============================================================================
// Main Window Procedure
// ============================================================================

unsafe fn main_defid_for_focus(hwnd: HWND) -> LRESULT {
    let focused = GetFocus();
    if !focused.is_null() && IsChild(hwnd, focused) != 0 {
        let mut cls_buf = [0u16; 32];
        let len = GetClassNameW(focused, cls_buf.as_mut_ptr(), cls_buf.len() as i32);
        if len > 0 {
            let cls = String::from_utf16_lossy(&cls_buf[..len as usize]);
            if cls.eq_ignore_ascii_case("Button") {
                let btn_type = GetWindowLongW(focused, GWL_STYLE) & BS_TYPEMASK;
                if btn_type == BS_PUSHBUTTON || btn_type == BS_DEFPUSHBUTTON {
                    let ctrl_id = GetDlgCtrlID(focused);
                    if ctrl_id > 0 && ctrl_id <= u16::MAX as i32 {
                        return ((DC_HASDEFID as LRESULT) << 16) | (ctrl_id as LRESULT);
                    }
                }
            }
        }
    }
    ((DC_HASDEFID as LRESULT) << 16) | (ID_BTN_SIMPLE_CLEAN as LRESULT)
}

unsafe extern "system" fn main_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        DM_GETDEFID => main_defid_for_focus(hwnd),
        WM_CREATE => {
            let cs = lparam as *const CREATESTRUCTW;
            let init = if !cs.is_null() && !(*cs).lpCreateParams.is_null() {
                *Box::from_raw((*cs).lpCreateParams as *mut InitWindowParams)
            } else {
                InitWindowParams {
                    single_instance: None,
                    elevated_format_drive: None,
                    elevated: is_current_process_elevated(),
                }
            };
            init_main_window(hwnd, init);
            0
        }
        WM_PAINT => {
            let mut ps: PAINTSTRUCT = zeroed();
            let hdc = BeginPaint(hwnd, &mut ps);
            paint_banners(hwnd, hdc);
            EndPaint(hwnd, &ps);
            0
        }
        WM_CTLCOLORSTATIC => {
            let ctrl = lparam as HWND;
            let color_info = with_state(hwnd, |s| {
                let text_color = if ctrl == s.lbl_verdict {
                    match s.verdict_tone {
                        VerdictTone::Safe => CLR_TEXT_OK,
                        VerdictTone::Warning => CLR_TEXT_WARN,
                        VerdictTone::Blocked => CLR_TEXT_DANGER,
                        VerdictTone::Neutral => CLR_TEXT_PRIMARY,
                    }
                } else if ctrl == s.lbl_stage {
                    match s.stage_tone {
                        VerdictTone::Safe => CLR_TEXT_OK,
                        VerdictTone::Warning => CLR_TEXT_WARN,
                        VerdictTone::Blocked => CLR_TEXT_DANGER,
                        VerdictTone::Neutral => CLR_TEXT_PRIMARY,
                    }
                } else if ctrl == s.lbl_auto_guard_hint || ctrl == s.lbl_simple_note {
                    CLR_TEXT_MUTED
                } else {
                    CLR_TEXT_PRIMARY
                };
                (text_color, s.brush_bg)
            });
            if let Some((text_color, brush_bg)) = color_info {
                let hdc = wparam as HDC;
                SetBkMode(hdc, OPAQUE as i32);
                SetBkColor(hdc, CLR_BG_MAIN);
                SetTextColor(hdc, text_color);
                return brush_bg as LRESULT;
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }
        WM_DEVICECHANGE => {
            let event = wparam as u32;
            if (event == DBT_DEVICEARRIVAL || event == DBT_DEVICEREMOVECOMPLETE) && lparam != 0 {
                let hdr = &*(lparam as *const DEV_BROADCAST_HDR);
                if hdr.dbch_size >= size_of::<DEV_BROADCAST_VOLUME>() as u32
                    && hdr.dbch_devicetype == DBT_DEVTYP_VOLUME
                {
                    let vol = &*(lparam as *const DEV_BROADCAST_VOLUME);
                    if vol.dbcv_unitmask != 0 {
                        let arm_timer = with_state_mut(hwnd, |s| {
                            s.pending_device_change = true;
                            if event == DBT_DEVICEARRIVAL {
                                s.pending_device_arrival = true;
                            }
                            s.modal_depth == 0 && !s.busy
                        })
                        .unwrap_or(false);
                        if arm_timer {
                            SetTimer(hwnd, TIMER_DEVICE_DEBOUNCE, 500, None);
                        }
                    }
                }
            }
            1
        }
        WM_TIMER => {
            if wparam == TIMER_DEVICE_DEBOUNCE {
                let _ = KillTimer(hwnd, TIMER_DEVICE_DEBOUNCE);
                let ready = with_state_mut(hwnd, |s| {
                    if s.modal_depth > 0 || s.busy {
                        return None;
                    }
                    s.pending_device_change = false;
                    let had_arrival = s.pending_device_arrival;
                    s.pending_device_arrival = false;
                    Some(had_arrival)
                })
                .flatten();

                if let Some(had_arrival) = ready {
                    append_log(
                        hwnd,
                        "Phát hiện cắm/rút USB — Tự động cập nhật danh sách...",
                    );
                    let newly_arrived = refresh_drives(hwnd, None);
                    if had_arrival && !newly_arrived.is_empty() {
                        let enqueue_ok = with_state_mut(hwnd, |s| {
                            for d in &newly_arrived {
                                let ch = d.drive_letter.to_ascii_uppercase();
                                if !s.pending_autoguard_queue.contains(&ch) {
                                    s.pending_autoguard_queue.push_back(ch);
                                }
                            }
                            s.chk_auto_guard
                        });
                        if let Some(chk_auto_guard) = enqueue_ok {
                            if is_checked(chk_auto_guard) {
                                maybe_start_next_autoguard(hwnd);
                            } else {
                                let _ = with_state_mut(hwnd, |s| {
                                    s.pending_autoguard_queue.clear();
                                });
                            }
                        }
                    } else {
                        maybe_start_next_autoguard(hwnd);
                    }
                }
            }
            0
        }
        WM_SIZE => {
            if wparam != SIZE_MINIMIZED as usize {
                sync_scroll_state(hwnd);
                apply_layout(hwnd);
                InvalidateRect(hwnd, null(), TRUE);
            }
            0
        }
        WM_VSCROLL => {
            if lparam != 0 {
                return DefWindowProcW(hwnd, msg, wparam, lparam);
            }
            let Some((dpi, cur_scroll_y, max_scroll_y)) =
                with_state(hwnd, |s| (s.dpi, s.scroll_y, s.max_scroll_y))
            else {
                return 0;
            };
            if max_scroll_y <= 0 {
                return 0;
            }
            let mut client: RECT = zeroed();
            if GetClientRect(hwnd, &mut client) == 0 {
                return 0;
            }
            let line_step = scale(32, dpi).max(16);
            let page_step = (client.bottom - scale(32, dpi)).max(scale(48, dpi));
            let next_y = match loword(wparam) as i32 {
                SB_LINEUP => cur_scroll_y - line_step,
                SB_LINEDOWN => cur_scroll_y + line_step,
                SB_PAGEUP => cur_scroll_y - page_step,
                SB_PAGEDOWN => cur_scroll_y + page_step,
                SB_TOP => 0,
                SB_BOTTOM => max_scroll_y,
                SB_THUMBTRACK | SB_THUMBPOSITION => {
                    let mut si: SCROLLINFO = zeroed();
                    si.cbSize = size_of::<SCROLLINFO>() as u32;
                    si.fMask = SIF_TRACKPOS;
                    if GetScrollInfo(hwnd, SB_VERT, &mut si) != 0 {
                        si.nTrackPos
                    } else {
                        hiword(wparam) as i32
                    }
                }
                _ => return 0,
            };
            apply_scroll_position(hwnd, next_y);
            0
        }
        WM_MOUSEWHEEL => {
            let Some((dpi, edit_log, cur_scroll_y, max_scroll_y)) =
                with_state(hwnd, |s| (s.dpi, s.edit_log, s.scroll_y, s.max_scroll_y))
            else {
                return DefWindowProcW(hwnd, msg, wparam, lparam);
            };
            if max_scroll_y <= 0 || GetFocus() == edit_log {
                return DefWindowProcW(hwnd, msg, wparam, lparam);
            }
            let wheel_delta = (hiword(wparam) as i16) as i32;
            if wheel_delta == 0 {
                return 0;
            }
            let step = scale(48, dpi);
            let mut dy = -(wheel_delta * step) / (WHEEL_DELTA as i32);
            if dy == 0 {
                dy = -wheel_delta.signum();
            }
            apply_scroll_position(hwnd, cur_scroll_y + dy);
            0
        }
        WM_DPICHANGED => {
            let new_dpi = loword(wparam) as u32;
            let state_info = with_state_mut(hwnd, |s| {
                let target_dpi = if new_dpi >= 96 { new_dpi } else { s.dpi };
                let changed = target_dpi != s.dpi;
                s.dpi = target_dpi;
                (changed, target_dpi, s.advanced_expanded)
            });

            let Some((need_rebuild, target_dpi, expanded)) = state_info else {
                return 0;
            };

            if need_rebuild {
                rebuild_fonts(hwnd);
            }

            let suggested = lparam as *const RECT;
            if !suggested.is_null() {
                let rc = &*suggested;
                let work = get_monitor_work_area_for_rect(rc, hwnd);
                let (sw, sh, _) = outer_window_size_for_mode(expanded, target_dpi, work);
                let (sx, sy) = clamp_to_work_area(rc.left, rc.top, sw, sh, work);
                SetWindowPos(
                    hwnd,
                    null_mut(),
                    sx,
                    sy,
                    sw,
                    sh,
                    SWP_NOZORDER | SWP_NOACTIVATE,
                );
                sync_scroll_state(hwnd);
            } else {
                resize_main_window_for_mode(hwnd);
            }
            apply_layout(hwnd);
            RedrawWindow(
                hwnd,
                null(),
                null_mut(),
                RDW_ERASE | RDW_INVALIDATE | RDW_ALLCHILDREN | RDW_UPDATENOW,
            );
            0
        }
        WM_COMMAND => {
            let id = loword(wparam);
            let notif = hiword(wparam) as u32;
            handle_command(hwnd, id, notif);
            0
        }
        WM_APP_DRAIN => {
            handle_ui_drain(hwnd);
            0
        }
        WM_CLOSE => {
            let Some((modal_depth, busy)) = with_state(hwnd, |s| (s.modal_depth, s.busy)) else {
                DestroyWindow(hwnd);
                return 0;
            };
            if modal_depth > 0 {
                // Never destroy the main window while a nested modal dialog is active on stack.
                return 0;
            }
            if busy {
                run_modal_op(hwnd, || {
                    show_msg(
                        hwnd,
                        "Đang thực thi tác vụ USB",
                        "Hệ thống đang xử lý USB. Vui lòng đợi hoàn tất trước khi đóng ứng dụng.",
                        MB_OK | MB_ICONWARNING,
                    );
                });
                return 0;
            }
            DestroyWindow(hwnd);
            0
        }
        WM_DESTROY => {
            let _ = KillTimer(hwnd, TIMER_DEVICE_DEBOUNCE);
            let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut RefCell<AppState>;
            if !ptr.is_null() {
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                let mut state = Box::from_raw(ptr).into_inner();
                if let Ok(mut q) = state.event_queue.lock() {
                    q.clear();
                }
                state.single_instance = None;
                state.destroy_gdi();
            }
            PostQuitMessage(0);
            0
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

struct BannerPaintSnapshot {
    dpi: u32,
    scroll_y: i32,
    advanced_expanded: bool,
    brush_navy: HBRUSH,
    brush_gold: HBRUSH,
    brush_banner_bg: HBRUSH,
    brush_banner_border: HBRUSH,
    font_title: HFONT,
    font_subtitle: HFONT,
}

unsafe fn paint_banners(hwnd: HWND, hdc: HDC) {
    let Some(snap) = with_state(hwnd, |s| BannerPaintSnapshot {
        dpi: s.dpi,
        scroll_y: s.scroll_y,
        advanced_expanded: s.advanced_expanded,
        brush_navy: s.brush_navy,
        brush_gold: s.brush_gold,
        brush_banner_bg: s.brush_banner_bg,
        brush_banner_border: s.brush_banner_border,
        font_title: s.font_title,
        font_subtitle: s.font_subtitle,
    }) else {
        return;
    };

    let mut client: RECT = zeroed();
    GetClientRect(hwnd, &mut client);
    let dpi = snap.dpi;
    let sy = snap.scroll_y;

    // 1. Deep Navy Header Banner (y: 0..48) + Gold Trim (y: 48..51)
    let header_rc = RECT {
        left: 0,
        top: -sy,
        right: client.right,
        bottom: scale(HEADER_BANNER_H, dpi) - sy,
    };
    FillRect(hdc, &header_rc, snap.brush_navy);

    let trim_rc = RECT {
        left: 0,
        top: scale(HEADER_BANNER_H, dpi) - sy,
        right: client.right,
        bottom: scale(HEADER_BANNER_H + HEADER_TRIM_H, dpi) - sy,
    };
    FillRect(hdc, &trim_rc, snap.brush_gold);

    SetBkMode(hdc, TRANSPARENT as i32);
    SetTextColor(hdc, CLR_WHITE);
    let prev_font = SelectObject(hdc, snap.font_title);
    let mut title_rc = RECT {
        left: scale(16, dpi),
        top: scale(5, dpi) - sy,
        right: client.right - scale(16, dpi),
        bottom: scale(26, dpi) - sy,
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
    SelectObject(hdc, snap.font_subtitle);
    let mut sub_rc = RECT {
        left: scale(16, dpi),
        top: scale(27, dpi) - sy,
        right: client.right - scale(16, dpi),
        bottom: scale(45, dpi) - sy,
    };
    let header_sub = to_wide(if snap.advanced_expanded {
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
    if snap.advanced_expanded {
        let layout = compute_main_layout(true);
        let b = layout.security_banner;
        let banner_rc = RECT {
            left: scale(b.x, dpi),
            top: scale(b.y, dpi) - sy,
            right: client.right - scale(16, dpi),
            bottom: scale(b.y + b.h, dpi) - sy,
        };
        FillRect(hdc, &banner_rc, snap.brush_banner_bg);

        let stripe_rc = RECT {
            left: scale(b.x, dpi),
            top: scale(b.y, dpi) - sy,
            right: scale(b.x + 5, dpi),
            bottom: scale(b.y + b.h, dpi) - sy,
        };
        FillRect(hdc, &stripe_rc, snap.brush_banner_border);

        SetTextColor(hdc, CLR_BANNER_TEXT);
        SelectObject(hdc, snap.font_subtitle);
        let mut btext_rc = RECT {
            left: scale(b.x + 12, dpi),
            top: scale(b.y + 3, dpi) - sy,
            right: client.right - scale(24, dpi),
            bottom: scale(b.y + b.h - 2, dpi) - sy,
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

    if !prev_font.is_null() {
        SelectObject(hdc, prev_font);
    }
}

unsafe fn handle_command(hwnd: HWND, id: u16, notif: u32) {
    match id {
        ID_COMBO_DRIVE if notif == CBN_SELCHANGE => {
            update_selected_drive_status(hwnd);
        }
        ID_BTN_REFRESH if notif == BN_CLICKED => {
            let busy = with_state(hwnd, |s| s.busy).unwrap_or(true);
            if !busy {
                let _ = refresh_drives(hwnd, None);
                maybe_start_next_autoguard(hwnd);
            }
        }
        ID_CHK_AUTO_GUARD if notif == BN_CLICKED => {
            let Some(chk_auto_guard) = with_state(hwnd, |s| s.chk_auto_guard) else {
                return;
            };
            if is_checked(chk_auto_guard) {
                append_log(hwnd, "Đã BẬT chế độ tự quét an toàn khi cắm USB mới.");
            } else {
                let _ = with_state_mut(hwnd, |s| s.pending_autoguard_queue.clear());
                append_log(hwnd, "Đã TẮT chế độ tự quét khi cắm USB mới.");
            }
        }
        ID_CHK_AUTOSTART if notif == BN_CLICKED => {
            let Some((busy, chk_autostart)) =
                with_state(hwnd, |s| (s.busy, s.chk_autostart))
            else {
                return;
            };
            if busy {
                return;
            }
            let want = is_checked(chk_autostart);
            let revert = if want { BST_UNCHECKED } else { BST_CHECKED } as WPARAM;

            let Some(appdata) = windows_appdata_dir() else {
                SendMessageW(chk_autostart, BM_SETCHECK, revert, 0);
                let msg = "Không tìm thấy thư mục cấu hình cá nhân (%APPDATA%) để lưu tùy chọn tự chạy.";
                append_log(hwnd, &format!("[LỖI TỰ CHẠY] {msg}"));
                run_modal_op(hwnd, || {
                    show_msg(
                        hwnd,
                        &format!("USB An Toàn v{TOOL_VERSION} — Tự chạy nền"),
                        msg,
                        MB_OK | MB_ICONWARNING,
                    );
                });
                return;
            };

            let exe_path = match env::current_exe() {
                Ok(p) => p,
                Err(err) => {
                    SendMessageW(chk_autostart, BM_SETCHECK, revert, 0);
                    let msg = format!("Không thể xác định đường dẫn tệp chạy hiện tại: {err}");
                    append_log(hwnd, &format!("[LỖI TỰ CHẠY] {msg}"));
                    run_modal_op(hwnd, || {
                        show_msg(
                            hwnd,
                            &format!("USB An Toàn v{TOOL_VERSION} — Tự chạy nền"),
                            &msg,
                            MB_OK | MB_ICONWARNING,
                        );
                    });
                    return;
                }
            };

            match set_windows_autostart_in(&appdata, &exe_path, want) {
                Ok(true) => {
                    SendMessageW(chk_autostart, BM_SETCHECK, BST_CHECKED as WPARAM, 0);
                    append_log(
                        hwnd,
                        "Đã BẬT tự chạy nền Auto-Guard khi bật Windows (lưu vào thư mục Startup cá nhân, không cần quyền Admin).",
                    );
                }
                Ok(false) => {
                    SendMessageW(chk_autostart, BM_SETCHECK, BST_UNCHECKED as WPARAM, 0);
                    append_log(hwnd, "Đã TẮT tự chạy nền Auto-Guard khi bật Windows.");
                }
                Err(err) => {
                    SendMessageW(chk_autostart, BM_SETCHECK, revert, 0);
                    append_log(hwnd, &format!("[LỖI TỰ CHẠY] {err}"));
                    run_modal_op(hwnd, || {
                        show_msg(
                            hwnd,
                            &format!("USB An Toàn v{TOOL_VERSION} — Không thể cập nhật tự chạy"),
                            &err,
                            MB_OK | MB_ICONWARNING,
                        );
                    });
                }
            }
        }
        ID_BTN_SIMPLE_CLEAN if notif == BN_CLICKED => {
            start_oneclick_clean_flow(hwnd);
        }
        ID_BTN_SIMPLE_PROTECT if notif == BN_CLICKED => {
            start_oneclick_protect_flow(hwnd);
        }
        ID_BTN_SIMPLE_SAFECOPY if notif == BN_CLICKED => {
            start_oneclick_safecopy_flow(hwnd);
        }
        ID_BTN_SIMPLE_FORMAT if notif == BN_CLICKED => {
            // Simple Mode Format button MUST ALWAYS run simple_mode = true.
            start_provision_flow(hwnd, true);
        }
        ID_BTN_TOGGLE_ADVANCED if notif == BN_CLICKED => {
            toggle_advanced_mode(hwnd);
        }
        ID_CHK_FIXED_USB if notif == BN_CLICKED => {
            let busy = with_state(hwnd, |s| s.busy).unwrap_or(true);
            if !busy {
                let _ = refresh_drives(hwnd, None);
                maybe_start_next_autoguard(hwnd);
            }
        }
        ID_BTN_PERSONAL_QUARANTINE if notif == BN_CLICKED => {
            start_personal_quarantine_flow(hwnd);
        }
        ID_BTN_PROVISION_ADV if notif == BN_CLICKED => {
            start_provision_flow(hwnd, false);
        }
        ID_BTN_VERIFY if notif == BN_CLICKED => {
            start_verify_flow(hwnd);
        }
        ID_BTN_CLEAR_LOG if notif == BN_CLICKED => {
            let Some((edit_log, progress_bar)) =
                with_state(hwnd, |s| (s.edit_log, s.progress_bar))
            else {
                return;
            };
            set_text(edit_log, "");
            SendMessageW(progress_bar, PBM_SETPOS, 0, 0);
            SendMessageW(progress_bar, PBM_SETSTATE, PBST_NORMAL as WPARAM, 0);
            set_stage_status(
                hwnd,
                "Sẵn sàng — Hãy chọn USB rồi bấm 1 nút phía trên.",
                VerdictTone::Neutral,
            );
        }
        ID_BTN_REGEN_DIR if notif == BN_CLICKED => {
            let Some((busy, edit_datadir)) = with_state(hwnd, |s| (s.busy, s.edit_datadir)) else {
                return;
            };
            if !busy {
                let fresh = generate_data_dir_name();
                set_text(edit_datadir, &fresh);
                append_log(hwnd, &format!("Đã tạo ngẫu nhiên thư mục dữ liệu: {fresh}"));
            }
        }
        ID_CHK_BITLOCKER if notif == BN_CLICKED => {
            let Some((busy, chk_bitlocker, edit_bl_path, btn_bl_browse, edit_bl_last4)) =
                with_state(hwnd, |s| {
                    (
                        s.busy,
                        s.chk_bitlocker,
                        s.edit_bl_path,
                        s.btn_bl_browse,
                        s.edit_bl_last4,
                    )
                })
            else {
                return;
            };
            let enabled = if is_checked(chk_bitlocker) && !busy {
                TRUE
            } else {
                FALSE
            };
            EnableWindow(edit_bl_path, enabled);
            EnableWindow(btn_bl_browse, enabled);
            EnableWindow(edit_bl_last4, enabled);
        }
        ID_BTN_BL_BROWSE if notif == BN_CLICKED => {
            let Some(edit_bl_path) = with_state(hwnd, |s| s.edit_bl_path) else {
                return;
            };
            let filter = filter_txt_files();
            if let Some(path) = browse_save_file(
                hwnd,
                "Chọn nơi lưu phiếu khóa phục hồi BitLocker Recovery Key",
                "BitLocker_RecoveryKey_USBAnToan.txt",
                &filter,
            ) {
                set_text(edit_bl_path, &path);
            }
        }
        ID_BTN_SIGN_BROWSE if notif == BN_CLICKED => {
            let Some(edit_sign_key) = with_state(hwnd, |s| s.edit_sign_key) else {
                return;
            };
            let filter = filter_key_files();
            if let Some(path) =
                browse_open_file(hwnd, "Chọn tệp khóa ký bí mật Ed25519 (.key)", &filter)
            {
                set_text(edit_sign_key, &path);
            }
        }
        ID_BTN_VERIFY_BROWSE if notif == BN_CLICKED => {
            let Some(edit_verify_key) = with_state(hwnd, |s| s.edit_verify_key) else {
                return;
            };
            let filter = filter_key_files();
            if let Some(path) =
                browse_open_file(hwnd, "Chọn tệp khóa công khai Ed25519 (.pub)", &filter)
            {
                set_text(edit_verify_key, &path);
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const fn rect(left: i32, top: i32, right: i32, bottom: i32) -> RECT {
        RECT {
            left,
            top,
            right,
            bottom,
        }
    }

    #[test]
    fn compute_clamped_outer_window_size_accounts_for_vscroll_and_workarea() {
        // 1920x1080 @ 100% (96 DPI): Advanced fits vertically without scrollbar.
        let work_1080p_96 = rect(0, 0, 1920, 1040);
        assert_eq!(
            compute_clamped_outer_window_size(876, 779, 17, work_1080p_96),
            (876, 779, false)
        );
        assert_eq!(
            compute_clamped_outer_window_size(676, 509, 17, work_1080p_96),
            (676, 509, false)
        );

        // Exact vertical fit does NOT trigger scrollbar or widen outer frame.
        assert_eq!(
            compute_clamped_outer_window_size(876, 779, 17, rect(0, 0, 1366, 779)),
            (876, 779, false)
        );

        // 1366x768 @ 100% (96 DPI): Advanced height clamps to 728 -> WS_VSCROLL active -> +17px width.
        let work_768p_96 = rect(0, 0, 1366, 728);
        assert_eq!(
            compute_clamped_outer_window_size(876, 779, 17, work_768p_96),
            (893, 728, true)
        );

        // 1920x1080 @ 150% (144 DPI): Advanced 1314x1169 clamps to 1008 -> +26px scrollbar width.
        let work_1080p_144 = rect(0, 0, 1920, 1008);
        assert_eq!(
            compute_clamped_outer_window_size(1314, 1169, 26, work_1080p_144),
            (1340, 1008, true)
        );

        // Multi-monitor negative workarea coordinates work identically.
        let work_left_monitor = rect(-1920, 0, 0, 1008);
        assert_eq!(
            compute_clamped_outer_window_size(1314, 1169, 26, work_left_monitor),
            (1340, 1008, true)
        );

        // Narrow display clamps width cleanly even after adding vscroll_w.
        let narrow_work = rect(0, 0, 880, 700);
        assert_eq!(
            compute_clamped_outer_window_size(876, 779, 17, narrow_work),
            (880, 700, true)
        );
    }

    #[test]
    fn clamp_to_work_area_keeps_window_inside_target_monitor_bounds() {
        let work = rect(0, 0, 1920, 1008);
        // Dragging bottom edge below taskbar clamps y up cleanly.
        assert_eq!(clamp_to_work_area(120, 200, 1340, 1008, work), (120, 0));
        // Dragging right edge off monitor clamps x left cleanly.
        assert_eq!(clamp_to_work_area(800, 40, 1340, 700, work), (580, 40));
        // Negative origin clamps to work.left / work.top.
        assert_eq!(clamp_to_work_area(-50, -30, 876, 779, work), (0, 0));
    }

    #[test]
    fn compute_scroll_for_child_visibility_scrolls_only_when_offscreen() {
        // Control fully inside viewport -> None.
        assert_eq!(
            compute_scroll_for_child_visibility(100, 140, 600, 50, 200, 16),
            None
        );

        // Bottom control off-screen below viewport -> scrolls down to show bottom + margin.
        assert_eq!(
            compute_scroll_for_child_visibility(610, 646, 600, 0, 200, 16),
            Some(62)
        );

        // Top control scrolled off above viewport -> scrolls up to show top - margin.
        assert_eq!(
            compute_scroll_for_child_visibility(-30, 6, 600, 120, 200, 16),
            Some(74)
        );

        // No scrollable overflow -> None.
        assert_eq!(
            compute_scroll_for_child_visibility(610, 646, 600, 0, 0, 16),
            None
        );
    }
}
