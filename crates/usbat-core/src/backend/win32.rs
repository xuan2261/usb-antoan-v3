//! Native Windows x64 (`#[cfg(windows)]`) `SystemBackend` implementation using `windows-sys 0.59`.
//!
//! Zero shell-out (`cmd.exe` / `format.com` / `icacls.exe` / `diskpart.exe` / `powershell.exe`)
//! for storage enumeration, safety inspection, volume locking (with Restart Manager diagnostics),
//! native NTFS formatting (`fmifs.dll!FormatEx`), locale-independent SDDL ACL application,
//! disk read-only locking, sleep prevention (`SetThreadExecutionState`), and Windows Event Log.

#![cfg(windows)]

use std::cell::RefCell;
use std::ffi::c_void;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::ptr::{null, null_mut};
use std::thread;
use std::time::Duration;

use windows_sys::Win32::Foundation::{
    CloseHandle, FreeLibrary, GetLastError, LocalFree, ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND,
    ERROR_INVALID_OWNER, ERROR_MORE_DATA, ERROR_PATH_NOT_FOUND, ERROR_SUCCESS, ERROR_WRITE_PROTECT,
    GENERIC_READ, GENERIC_WRITE, HANDLE, HLOCAL, HMODULE, INVALID_HANDLE_VALUE, LUID, MAX_PATH,
    WAIT_ABANDONED, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW,
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetNamedSecurityInfoW, SDDL_REVISION_1,
    SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    AdjustTokenPrivileges, GetSecurityDescriptorDacl, GetSecurityDescriptorGroup,
    GetSecurityDescriptorOwner, GetTokenInformation, LookupPrivilegeValueW,
    SetKernelObjectSecurity, TokenElevation, ACL, DACL_SECURITY_INFORMATION,
    GROUP_SECURITY_INFORMATION, LUID_AND_ATTRIBUTES, OWNER_SECURITY_INFORMATION,
    PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, SE_PRIVILEGE_ENABLED,
    TOKEN_ADJUST_PRIVILEGES, TOKEN_ELEVATION, TOKEN_PRIVILEGES, TOKEN_QUERY,
};
use windows_sys::Win32::Storage::FileSystem::{
    BusTypeFileBackedVirtual, BusTypeNvme, BusTypeRAID, BusTypeSas, BusTypeSata, BusTypeScsi,
    BusTypeUsb, BusTypeVirtual, BusTypeiScsi, CreateFileW, FindClose, FindFirstFileW,
    GetDiskFreeSpaceExW, GetDriveTypeW, GetFileAttributesW, GetFileInformationByHandle,
    GetLogicalDrives, GetVolumeInformationW, GetVolumeNameForVolumeMountPointW, ReadFile,
    SetFileAttributesW, BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_READONLY,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_SYSTEM, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    INVALID_FILE_ATTRIBUTES, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, OPEN_EXISTING, READ_CONTROL,
    WIN32_FIND_DATAW,
};
use windows_sys::Win32::System::EventLog::{
    DeregisterEventSource, RegisterEventSourceW, ReportEventW, EVENTLOG_ERROR_TYPE,
    EVENTLOG_INFORMATION_TYPE, EVENTLOG_WARNING_TYPE,
};
use windows_sys::Win32::System::Ioctl::{
    PropertyStandardQuery, StorageDeviceProperty, StorageDeviceSeekPenaltyProperty,
    DEVICE_SEEK_PENALTY_DESCRIPTOR, DISK_ATTRIBUTE_READ_ONLY, DRIVE_LAYOUT_INFORMATION_EX,
    FSCTL_DISMOUNT_VOLUME, FSCTL_LOCK_VOLUME, GET_LENGTH_INFORMATION,
    IOCTL_DISK_GET_DRIVE_LAYOUT_EX, IOCTL_DISK_GET_LENGTH_INFO, IOCTL_DISK_IS_WRITABLE,
    IOCTL_DISK_SET_DISK_ATTRIBUTES, IOCTL_STORAGE_QUERY_PROPERTY, PARTITION_INFORMATION_EX,
    SET_DISK_ATTRIBUTES, STORAGE_DEVICE_DESCRIPTOR, STORAGE_PROPERTY_QUERY, VOLUME_DISK_EXTENTS,
};
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LoadLibraryExW, SetDefaultDllDirectories, LOAD_LIBRARY_SEARCH_SYSTEM32,
};
use windows_sys::Win32::System::Power::{
    SetThreadExecutionState, ES_CONTINUOUS, ES_SYSTEM_REQUIRED,
};
use windows_sys::Win32::System::RestartManager::{
    RmEndSession, RmGetList, RmRegisterResources, RmStartSession, CCH_RM_SESSION_KEY,
    RM_PROCESS_INFO,
};
use windows_sys::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;
use windows_sys::Win32::System::Threading::{
    CreateMutexW, GetCurrentProcess, OpenProcessToken, ReleaseMutex, WaitForSingleObject,
};
use windows_sys::Win32::System::IO::DeviceIoControl;

use crate::acl::{evaluate_effective_access_from_sddls, AclTargetSpec};
use crate::backend::{
    parse_bitlocker_recovery_password, prevalidate_bitlocker_save_path, EffectiveAccessProbe,
    SystemBackend, VolumeFsInfo,
};
use crate::model::{BitLockerConfig, BusType, DriveInfo, FormatMode, LockingProcess};

/// Windows Event Log source name for USB An Toàn v3.3.
pub const EVENT_LOG_SOURCE: &str = "USBAnToan";

/// System-wide Named Mutex preventing concurrent destructive provisioning (`SC-11`).
pub const PROVISIONER_MUTEX_NAME: &str = "Global\\USBAnToan_v3_Provisioner";

const MAX_SYSTEM_BACKEND_READ_BYTES: usize = 16 * 1024 * 1024;
const FILE_PERSISTENT_ACLS: u32 = 0x0000_0008;
const FILE_READ_ONLY_VOLUME: u32 = 0x0008_0000;
const DRIVE_REMOVABLE_TYPE: u32 = 2;
const DRIVE_FIXED_TYPE: u32 = 3;
const DRIVE_REMOTE_TYPE: u32 = 4;
const DRIVE_CDROM_TYPE: u32 = 5;

const FMIFS_REMOVABLE: u32 = 0x0B;
const FMIFS_HARDDISK: u32 = 0x0C;
const FMIFS_CALLBACK_PROGRESS: u32 = 0;
const FMIFS_CALLBACK_VOLUMEINUSE: u32 = 10;
const FMIFS_CALLBACK_DONE: u32 = 11;
const FMIFS_CALLBACK_WRITEPROTECTED: u32 = 14;
const FMIFS_CALLBACK_CANTLOCK: u32 = 15;
const FMIFS_CALLBACK_CANTQUICKFORMAT: u32 = 16;

const FVE_E_LOCKED_VOLUME: u32 = 0x8031_0000;
const WRITE_DAC: u32 = 0x0004_0000;
const WRITE_OWNER: u32 = 0x0008_0000;

/// RAII wrapper ensuring Win32 `HANDLE` is always closed cleanly.
struct OwnedHandle(HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

/// RAII wrapper ensuring Win32 `PSECURITY_DESCRIPTOR` allocated by SDDL APIs is always freed cleanly.
struct OwnedSecurityDescriptor(PSECURITY_DESCRIPTOR);

impl Drop for OwnedSecurityDescriptor {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                LocalFree(self.0 as HLOCAL);
            }
        }
    }
}

/// RAII wrapper ensuring dynamically loaded Win32 `HMODULE` is always freed cleanly.
struct OwnedLibrary(HMODULE);

impl Drop for OwnedLibrary {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                FreeLibrary(self.0);
            }
        }
    }
}

/// RAII guard owning the system-wide Named Mutex (`Global\USBAnToan_v3_Provisioner`, `SC-11`).
///
/// Acquires ownership non-blockingly (`WaitForSingleObject(..., 0)`), recovers abandoned mutexes
/// from previously crashed processes, and releases + closes the handle deterministically on drop.
pub struct ProvisionerMutexGuard {
    handle: OwnedHandle,
}

impl ProvisionerMutexGuard {
    pub fn try_acquire() -> Result<Self, String> {
        let name_w = to_wide_null(PROVISIONER_MUTEX_NAME);
        let raw_handle = unsafe { CreateMutexW(null(), 0, name_w.as_ptr()) };
        if raw_handle.is_null() {
            let err = unsafe { GetLastError() };
            if err == ERROR_ACCESS_DENIED {
                return Err(format!(
                    "Một phiên cấp phát USB An Toàn v3.3 khác đang chạy ({}).",
                    PROVISIONER_MUTEX_NAME
                ));
            }
            return Err(format!(
                "CreateMutexW({}) thất bại (Win32 error {}).",
                PROVISIONER_MUTEX_NAME, err
            ));
        }

        let handle = OwnedHandle(raw_handle);
        let wait_res = unsafe { WaitForSingleObject(handle.0, 0) };
        if wait_res == WAIT_OBJECT_0 || wait_res == WAIT_ABANDONED {
            Ok(Self { handle })
        } else if wait_res == WAIT_TIMEOUT {
            Err(format!(
                "Một phiên cấp phát USB An Toàn v3.3 khác đang thực thi ({}) — vui lòng đợi hoàn tất.",
                PROVISIONER_MUTEX_NAME
            ))
        } else {
            let err = unsafe { GetLastError() };
            Err(format!(
                "WaitForSingleObject({}) thất bại (status {}, Win32 error {}).",
                PROVISIONER_MUTEX_NAME, wait_res, err
            ))
        }
    }
}

impl Drop for ProvisionerMutexGuard {
    fn drop(&mut self) {
        unsafe {
            ReleaseMutex(self.handle.0);
        }
    }
}

/// RAII sleep-prevention guard (`SC-12`) calling `SetThreadExecutionState`.
struct SleepPreventionGuard;

impl SleepPreventionGuard {
    fn acquire() -> Self {
        unsafe {
            SetThreadExecutionState(ES_CONTINUOUS | ES_SYSTEM_REQUIRED);
        }
        Self
    }
}

impl Drop for SleepPreventionGuard {
    fn drop(&mut self) {
        unsafe {
            SetThreadExecutionState(ES_CONTINUOUS);
        }
    }
}

fn to_wide_null(s: &str) -> Vec<u16> {
    to_wide_null_os(std::ffi::OsStr::new(s))
}

fn to_wide_null_os(s: &std::ffi::OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

fn query_path_attributes_no_follow(path: &Path) -> Result<Option<u32>, String> {
    if path.as_os_str().is_empty() {
        return Ok(None);
    }
    let path_w = to_wide_null_os(path.as_os_str());
    let attrs = unsafe { GetFileAttributesW(path_w.as_ptr()) };
    if attrs != INVALID_FILE_ATTRIBUTES {
        return Ok(Some(attrs));
    }

    let err = unsafe { GetLastError() };
    if err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND {
        return Ok(None);
    }

    // Standard users on locked $RECYCLE.BIN / System Volume Information may lack FILE_READ_ATTRIBUTES
    // on the leaf object while retaining FILE_LIST_DIRECTORY on Root: fall back to FindFirstFileW.
    if err == ERROR_ACCESS_DENIED {
        let raw_str = path.to_string_lossy();
        let trimmed = raw_str.trim_end_matches(['\\', '/']);
        if !trimmed.is_empty() && !trimmed.ends_with(':') {
            let trim_w = to_wide_null(trimmed);
            let mut find_data: WIN32_FIND_DATAW = unsafe { zeroed() };
            let fh = unsafe { FindFirstFileW(trim_w.as_ptr(), &mut find_data) };
            if fh != INVALID_HANDLE_VALUE && !fh.is_null() {
                unsafe {
                    FindClose(fh);
                }
                return Ok(Some(find_data.dwFileAttributes));
            }
            let ferr = unsafe { GetLastError() };
            if ferr == ERROR_FILE_NOT_FOUND || ferr == ERROR_PATH_NOT_FOUND {
                return Ok(None);
            }
        }
    }

    Err(format!(
        "GetFileAttributesW('{}') thất bại (Win32 error {}).",
        path.display(),
        err
    ))
}

fn wide_slice_to_string(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

fn extended_path(drive_letter: char, rel_path: &str) -> PathBuf {
    let letter = drive_letter.to_ascii_uppercase();
    let cleaned = rel_path
        .trim()
        .trim_start_matches(['\\', '/'])
        .replace('/', "\\");
    if cleaned.is_empty() {
        PathBuf::from(format!("\\\\?\\{}:\\", letter))
    } else {
        PathBuf::from(format!("\\\\?\\{}:\\{}", letter, cleaned))
    }
}

fn normal_win_path(drive_letter: char, rel_path: &str) -> String {
    let letter = drive_letter.to_ascii_uppercase();
    let cleaned = rel_path
        .trim()
        .trim_start_matches(['\\', '/'])
        .replace('/', "\\");
    if cleaned.is_empty() {
        format!("{}:\\", letter)
    } else {
        format!("{}:\\{}", letter, cleaned)
    }
}

fn extract_cstr_at(buf: &[u8], offset: u32) -> String {
    let off = offset as usize;
    if off == 0 || off >= buf.len() {
        return String::new();
    }
    let slice = &buf[off..];
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    String::from_utf8_lossy(&slice[..end]).trim().to_string()
}

fn enable_privilege(privilege_name: &str) -> bool {
    unsafe {
        let mut token: HANDLE = null_mut();
        if OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut token,
        ) == 0
        {
            return false;
        }
        let _token_guard = OwnedHandle(token);

        let name_w = to_wide_null(privilege_name);
        let mut luid: LUID = zeroed();
        if LookupPrivilegeValueW(null(), name_w.as_ptr(), &mut luid) == 0 {
            return false;
        }

        let tp = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [LUID_AND_ATTRIBUTES {
                Luid: luid,
                Attributes: SE_PRIVILEGE_ENABLED,
            }],
        };

        let ok = AdjustTokenPrivileges(
            token,
            0,
            &tp,
            size_of::<TOKEN_PRIVILEGES>() as u32,
            null_mut(),
            null_mut(),
        );
        ok != 0 && GetLastError() == ERROR_SUCCESS
    }
}

fn get_windows_directory() -> String {
    let mut buf = vec![0u16; MAX_PATH as usize];
    let mut len = unsafe { GetSystemWindowsDirectoryW(buf.as_mut_ptr(), buf.len() as u32) };
    if len as usize > buf.len() {
        buf.resize(len as usize + 1, 0u16);
        len = unsafe { GetSystemWindowsDirectoryW(buf.as_mut_ptr(), buf.len() as u32) };
    }
    if len > 0 {
        let usable = (len as usize).min(buf.len());
        let s = wide_slice_to_string(&buf[..usable]);
        if !s.is_empty() {
            return s;
        }
    }
    "C:\\Windows".to_string()
}

fn get_windows_drive_letter() -> char {
    get_windows_directory()
        .chars()
        .next()
        .map(|c| c.to_ascii_uppercase())
        .unwrap_or('C')
}

fn get_windows_system32_path(exe_name: &str) -> PathBuf {
    PathBuf::from(get_windows_directory())
        .join("System32")
        .join(exe_name)
}

fn query_physical_disk_number(vol_handle: HANDLE) -> Option<u32> {
    let mut extents: VOLUME_DISK_EXTENTS = unsafe { zeroed() };
    let mut bytes_returned = 0u32;
    let ok = unsafe {
        DeviceIoControl(
            vol_handle,
            IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS,
            null(),
            0,
            &mut extents as *mut _ as *mut c_void,
            size_of::<VOLUME_DISK_EXTENTS>() as u32,
            &mut bytes_returned,
            null_mut(),
        )
    };
    if ok != 0 && extents.NumberOfDiskExtents >= 1 {
        Some(extents.Extents[0].DiskNumber)
    } else {
        None
    }
}

fn query_volume_length(vol_handle: HANDLE) -> Option<u64> {
    let mut info: GET_LENGTH_INFORMATION = unsafe { zeroed() };
    let mut bytes_returned = 0u32;
    let ok = unsafe {
        DeviceIoControl(
            vol_handle,
            IOCTL_DISK_GET_LENGTH_INFO,
            null(),
            0,
            &mut info as *mut _ as *mut c_void,
            size_of::<GET_LENGTH_INFORMATION>() as u32,
            &mut bytes_returned,
            null_mut(),
        )
    };
    if ok != 0 && info.Length >= 0 {
        Some(info.Length as u64)
    } else {
        None
    }
}

fn query_storage_properties(
    disk_number: u32,
) -> (BusType, bool, bool, String, String, String, u32) {
    let path_w = to_wide_null(&format!("\\\\.\\PhysicalDrive{}", disk_number));
    let handle = unsafe {
        CreateFileW(
            path_w.as_ptr(),
            0, // metadata-only query works even for Standard User Verify/Inspect!
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            null(),
            OPEN_EXISTING,
            0,
            null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        return (
            BusType::Unknown,
            false,
            false,
            String::new(),
            String::new(),
            String::new(),
            1,
        );
    }
    let _guard = OwnedHandle(handle);

    // 1. StorageDeviceProperty -> BusType, RemovableMedia, Vendor, Product, Serial
    let mut bus_type = BusType::Unknown;
    let mut removable = false;
    let mut vendor = String::new();
    let mut model = String::new();
    let mut serial = String::new();

    let query = STORAGE_PROPERTY_QUERY {
        PropertyId: StorageDeviceProperty,
        QueryType: PropertyStandardQuery,
        AdditionalParameters: [0],
    };
    let mut out_buf = vec![0u64; 4096 / size_of::<u64>()];
    let mut bytes_returned = 0u32;
    let ok = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_STORAGE_QUERY_PROPERTY,
            &query as *const _ as *const c_void,
            size_of::<STORAGE_PROPERTY_QUERY>() as u32,
            out_buf.as_mut_ptr() as *mut c_void,
            (out_buf.len() * size_of::<u64>()) as u32,
            &mut bytes_returned,
            null_mut(),
        )
    };
    let max_out_bytes = out_buf.len() * size_of::<u64>();
    if ok != 0 && (bytes_returned as usize) >= size_of::<STORAGE_DEVICE_DESCRIPTOR>() {
        let valid_len = (bytes_returned as usize).min(max_out_bytes);
        let desc =
            unsafe { std::ptr::read_unaligned(out_buf.as_ptr() as *const STORAGE_DEVICE_DESCRIPTOR) };
        let out_bytes =
            unsafe { std::slice::from_raw_parts(out_buf.as_ptr() as *const u8, valid_len) };
        removable = desc.RemovableMedia != 0;
        bus_type = match desc.BusType {
            x if x == BusTypeUsb => BusType::Usb,
            x if x == BusTypeSata => BusType::Sata,
            x if x == BusTypeNvme => BusType::Nvme,
            x if x == BusTypeScsi || x == BusTypeSas || x == BusTypeiScsi => BusType::Scsi,
            x if x == BusTypeRAID => BusType::Raid,
            x if x == BusTypeVirtual || x == BusTypeFileBackedVirtual => BusType::Virtual,
            _ => BusType::Unknown,
        };
        vendor = extract_cstr_at(out_bytes, desc.VendorIdOffset);
        model = extract_cstr_at(out_bytes, desc.ProductIdOffset);
        serial = extract_cstr_at(out_bytes, desc.SerialNumberOffset);
    }

    // 2. StorageDeviceSeekPenaltyProperty -> Spinning HDD detection
    let mut incurs_seek_penalty = false;
    let seek_query = STORAGE_PROPERTY_QUERY {
        PropertyId: StorageDeviceSeekPenaltyProperty,
        QueryType: PropertyStandardQuery,
        AdditionalParameters: [0],
    };
    let mut seek_desc: DEVICE_SEEK_PENALTY_DESCRIPTOR = unsafe { zeroed() };
    let mut seek_ret = 0u32;
    let seek_ok = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_STORAGE_QUERY_PROPERTY,
            &seek_query as *const _ as *const c_void,
            size_of::<STORAGE_PROPERTY_QUERY>() as u32,
            &mut seek_desc as *mut _ as *mut c_void,
            size_of::<DEVICE_SEEK_PENALTY_DESCRIPTOR>() as u32,
            &mut seek_ret,
            null_mut(),
        )
    };
    if seek_ok != 0 && (seek_ret as usize) >= size_of::<DEVICE_SEEK_PENALTY_DESCRIPTOR>() {
        incurs_seek_penalty = seek_desc.IncursSeekPenalty != 0;
    }

    // 3. Partition count via IOCTL_DISK_GET_DRIVE_LAYOUT_EX (aligned Vec<u64> + read_unaligned)
    let mut partition_count = 1u32;
    let mut layout_buf = vec![0u64; 8192 / size_of::<u64>()];
    let mut layout_ret = 0u32;
    let layout_ok = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_DISK_GET_DRIVE_LAYOUT_EX,
            null(),
            0,
            layout_buf.as_mut_ptr() as *mut c_void,
            (layout_buf.len() * size_of::<u64>()) as u32,
            &mut layout_ret,
            null_mut(),
        )
    };
    let max_layout_bytes = layout_buf.len() * size_of::<u64>();
    if layout_ok != 0 && (layout_ret as usize) >= size_of::<DRIVE_LAYOUT_INFORMATION_EX>() {
        let valid_layout_len = (layout_ret as usize).min(max_layout_bytes);
        let layout = unsafe {
            std::ptr::read_unaligned(layout_buf.as_ptr() as *const DRIVE_LAYOUT_INFORMATION_EX)
        };
        if layout.PartitionCount > 0 {
            let mut active = 0u32;
            let header_size = std::mem::offset_of!(DRIVE_LAYOUT_INFORMATION_EX, PartitionEntry);
            let entry_size = size_of::<PARTITION_INFORMATION_EX>();
            let max_entries = valid_layout_len.saturating_sub(header_size) / entry_size;
            let count = (layout.PartitionCount as usize).min(max_entries);
            let raw_bytes = layout_buf.as_ptr() as *const u8;
            for i in 0..count {
                let entry = unsafe {
                    std::ptr::read_unaligned(
                        raw_bytes.add(header_size + i * entry_size) as *const PARTITION_INFORMATION_EX
                    )
                };
                if entry.PartitionLength > 0 && entry.PartitionNumber > 0 {
                    active += 1;
                }
            }
            if active > 0 {
                partition_count = active;
            }
        }
    }

    (
        bus_type,
        removable,
        incurs_seek_penalty,
        vendor,
        model,
        serial,
        partition_count,
    )
}

/// Query Windows Restart Manager for processes holding open handles on `drive_letter`.
fn query_locking_processes_rm(drive_letter: char) -> Vec<LockingProcess> {
    let mut session_handle = 0u32;
    let mut session_key = [0u16; (CCH_RM_SESSION_KEY + 1) as usize];
    let start_res = unsafe { RmStartSession(&mut session_handle, 0, session_key.as_mut_ptr()) };
    if start_res != ERROR_SUCCESS {
        return Vec::new();
    }

    let mut result = Vec::new();

    // Register root path and any visible root files to detect open handles
    let mut wide_paths: Vec<Vec<u16>> = Vec::new();
    wide_paths.push(to_wide_null(&format!("{}:\\", drive_letter)));
    if let Ok(entries) = fs::read_dir(format!("{}:\\", drive_letter)) {
        for entry in entries.flatten().take(32) {
            let p = entry.path().to_string_lossy().to_string();
            wide_paths.push(to_wide_null(&p));
        }
    }
    let ptrs: Vec<*const u16> = wide_paths.iter().map(|w| w.as_ptr()).collect();

    let reg_res = unsafe {
        RmRegisterResources(
            session_handle,
            ptrs.len() as u32,
            ptrs.as_ptr(),
            0,
            null(),
            0,
            null(),
        )
    };

    if reg_res == ERROR_SUCCESS {
        let mut needed = 0u32;
        let mut count = 0u32;
        let mut reboot_reasons = 0u32;
        let first = unsafe {
            RmGetList(
                session_handle,
                &mut needed,
                &mut count,
                null_mut(),
                &mut reboot_reasons,
            )
        };
        if (first == ERROR_MORE_DATA || first == ERROR_SUCCESS) && needed > 0 {
            let mut infos: Vec<RM_PROCESS_INFO> = vec![unsafe { zeroed() }; needed as usize];
            count = needed;
            let second = unsafe {
                RmGetList(
                    session_handle,
                    &mut needed,
                    &mut count,
                    infos.as_mut_ptr(),
                    &mut reboot_reasons,
                )
            };
            if second == ERROR_SUCCESS {
                for info in infos.iter().take(count as usize) {
                    let app_name = wide_slice_to_string(&info.strAppName);
                    let svc_name = wide_slice_to_string(&info.strServiceShortName);
                    result.push(LockingProcess {
                        pid: info.Process.dwProcessId,
                        name: if app_name.is_empty() {
                            format!("PID_{}", info.Process.dwProcessId)
                        } else {
                            app_name
                        },
                        description: if svc_name.is_empty() {
                            "Đang giữ handle trên phân vùng USB".to_string()
                        } else {
                            format!("Service: {}", svc_name)
                        },
                    });
                }
            }
        }
    }

    unsafe {
        RmEndSession(session_handle);
    }
    result
}

// Thread-local bridge for `fmifs.dll!FormatEx` stateless C callback.
struct FormatCallbackState {
    on_percent: *mut dyn FnMut(u8),
    done_ok: bool,
    error_code: u32,
    error_msg: Option<String>,
}

thread_local! {
    static FORMAT_CB_STATE: RefCell<Option<FormatCallbackState>> = const { RefCell::new(None) };
}

type FormatExCallbackFn =
    unsafe extern "system" fn(command: u32, sub_action: u32, action_info: *const c_void) -> u8;

type FormatExFn = unsafe extern "system" fn(
    drive_root: *const u16,
    media_flag: u32,
    format_fs: *const u16,
    label: *const u16,
    quick_format: i32,
    cluster_size: u32,
    callback: FormatExCallbackFn,
);

unsafe extern "system" fn fmifs_callback(
    command: u32,
    _sub_action: u32,
    action_info: *const c_void,
) -> u8 {
    FORMAT_CB_STATE.with(|cell| {
        if let Ok(mut guard) = cell.try_borrow_mut() {
            if let Some(ref mut st) = *guard {
                match command {
                    FMIFS_CALLBACK_PROGRESS => {
                        if !action_info.is_null() {
                            let pct = *(action_info as *const u32);
                            let cb = &mut *st.on_percent;
                            cb((pct.min(100)) as u8);
                        }
                    }
                    FMIFS_CALLBACK_DONE => {
                        if !action_info.is_null() {
                            st.done_ok = *(action_info as *const u8) != 0;
                        }
                    }
                    FMIFS_CALLBACK_VOLUMEINUSE => {
                        st.error_code = 32; // ERROR_SHARING_VIOLATION
                        st.error_msg =
                            Some("Volume đang được sử dụng bởi tiến trình khác.".to_string());
                    }
                    FMIFS_CALLBACK_WRITEPROTECTED => {
                        st.error_code = ERROR_WRITE_PROTECT;
                        st.error_msg = Some("Media bị khóa chống ghi phần cứng.".to_string());
                    }
                    FMIFS_CALLBACK_CANTLOCK => {
                        st.error_code = 5; // ERROR_ACCESS_DENIED
                        st.error_msg = Some("Không thể khóa độc quyền volume để format.".to_string());
                    }
                    FMIFS_CALLBACK_CANTQUICKFORMAT => {
                        st.error_code = 31; // ERROR_GEN_FAILURE
                        st.error_msg = Some("USB không hỗ trợ Quick Format trên phân vùng này.".to_string());
                    }
                    _ => {}
                }
            }
        }
    });
    1 // TRUE = continue formatting
}

struct FormatStateResetGuard;
impl Drop for FormatStateResetGuard {
    fn drop(&mut self) {
        FORMAT_CB_STATE.with(|cell| {
            *cell.borrow_mut() = None;
        });
    }
}

pub struct Win32Backend;

impl Default for Win32Backend {
    fn default() -> Self {
        Self::new()
    }
}

impl Win32Backend {
    pub fn new() -> Self {
        unsafe {
            let _ = SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
        }
        Self
    }
}

impl SystemBackend for Win32Backend {
    fn is_elevated_admin(&self) -> Result<bool, String> {
        unsafe {
            let mut token: HANDLE = null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return Err(format!(
                    "OpenProcessToken thất bại (Win32 error {})",
                    GetLastError()
                ));
            }
            let _guard = OwnedHandle(token);

            let mut elevation: TOKEN_ELEVATION = zeroed();
            let mut ret_len = 0u32;
            if GetTokenInformation(
                token,
                TokenElevation,
                &mut elevation as *mut _ as *mut c_void,
                size_of::<TOKEN_ELEVATION>() as u32,
                &mut ret_len,
            ) == 0
            {
                return Err(format!(
                    "GetTokenInformation(TokenElevation) thất bại (Win32 error {})",
                    GetLastError()
                ));
            }
            Ok(elevation.TokenIsElevated != 0)
        }
    }

    fn enumerate_drives(&self) -> Result<Vec<DriveInfo>, String> {
        let mask = unsafe { GetLogicalDrives() };
        if mask == 0 {
            return Err(format!(
                "GetLogicalDrives thất bại (Win32 error {})",
                unsafe { GetLastError() }
            ));
        }

        let windows_drive = get_windows_drive_letter();
        let mut drives = Vec::new();

        for bit in 2u32..26u32 {
            // Scan 'C'..='Z'
            if (mask & (1u32 << bit)) == 0 {
                continue;
            }
            let letter = (b'A' + bit as u8) as char;
            let root = format!("{}:\\", letter);
            let root_w = to_wide_null(&root);
            let drive_type = unsafe { GetDriveTypeW(root_w.as_ptr()) };

            if drive_type == DRIVE_REMOTE_TYPE || drive_type == DRIVE_CDROM_TYPE {
                continue;
            }

            // Volume GUID
            let mut guid_buf = [0u16; 128];
            let volume_guid = if unsafe {
                GetVolumeNameForVolumeMountPointW(
                    root_w.as_ptr(),
                    guid_buf.as_mut_ptr(),
                    guid_buf.len() as u32,
                )
            } != 0
            {
                wide_slice_to_string(&guid_buf)
            } else {
                String::new()
            };

            // Volume Label, FS, Flags, BitLocker detection
            let mut label_buf = [0u16; 64];
            let mut fs_buf = [0u16; 64];
            let mut fs_flags = 0u32;
            let mut bitlocker_locked = false;
            let (current_label, current_filesystem) = if unsafe {
                GetVolumeInformationW(
                    root_w.as_ptr(),
                    label_buf.as_mut_ptr(),
                    label_buf.len() as u32,
                    null_mut(),
                    null_mut(),
                    &mut fs_flags,
                    fs_buf.as_mut_ptr(),
                    fs_buf.len() as u32,
                )
            } != 0
            {
                (
                    wide_slice_to_string(&label_buf),
                    wide_slice_to_string(&fs_buf),
                )
            } else {
                let err = unsafe { GetLastError() };
                if err == FVE_E_LOCKED_VOLUME {
                    bitlocker_locked = true;
                }
                (String::new(), "RAW".to_string())
            };

            // Disk space usage
            let mut free_avail = 0u64;
            let mut total_bytes = 0u64;
            let mut total_free = 0u64;
            let existing_used_bytes = if unsafe {
                GetDiskFreeSpaceExW(
                    root_w.as_ptr(),
                    &mut free_avail,
                    &mut total_bytes,
                    &mut total_free,
                )
            } != 0
            {
                Some(total_bytes.saturating_sub(total_free))
            } else {
                None
            };

            // Volume handle for extents, length, and write-protect check
            let vol_path_w = to_wide_null(&format!("\\\\.\\{}:", letter));
            let vol_handle = unsafe {
                CreateFileW(
                    vol_path_w.as_ptr(),
                    0,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    null(),
                    OPEN_EXISTING,
                    0,
                    null_mut(),
                )
            };

            let mut physical_disk_number_opt: Option<u32> = None;
            let mut size_bytes = total_bytes;
            let mut is_writable = (fs_flags & FILE_READ_ONLY_VOLUME) == 0;

            if vol_handle != INVALID_HANDLE_VALUE && !vol_handle.is_null() {
                let _vol_guard = OwnedHandle(vol_handle);
                physical_disk_number_opt = query_physical_disk_number(vol_handle);
                if let Some(len) = query_volume_length(vol_handle) {
                    size_bytes = len;
                }
                let mut ret = 0u32;
                let writable_ok = unsafe {
                    DeviceIoControl(
                        vol_handle,
                        IOCTL_DISK_IS_WRITABLE,
                        null(),
                        0,
                        null_mut(),
                        0,
                        &mut ret,
                        null_mut(),
                    )
                };
                if writable_ok == 0 {
                    let err = unsafe { GetLastError() };
                    if err == ERROR_WRITE_PROTECT {
                        is_writable = false;
                    }
                }
            }

            let (
                bus_type,
                mut removable_media,
                incurs_seek_penalty,
                vendor,
                model,
                serial_number,
                partition_count,
            ) = match physical_disk_number_opt {
                Some(dn) => query_storage_properties(dn),
                None => (
                    BusType::Unknown,
                    false,
                    false,
                    String::new(),
                    String::new(),
                    String::new(),
                    1,
                ),
            };
            let physical_disk_number = physical_disk_number_opt.unwrap_or(u32::MAX);

            if drive_type == DRIVE_REMOVABLE_TYPE {
                removable_media = true;
            } else if drive_type == DRIVE_FIXED_TYPE && bus_type != BusType::Usb {
                removable_media = false;
            }

            let has_path = |sub: &str| -> bool {
                let p = to_wide_null(&format!("{}:\\{}", letter, sub));
                unsafe { GetFileAttributesW(p.as_ptr()) != INVALID_FILE_ATTRIBUTES }
            };

            let is_system_or_boot = letter == windows_drive
                || has_path("Windows\\System32\\ntoskrnl.exe")
                || has_path("EFI\\Microsoft\\Boot\\bootmgfw.efi");
            let has_pagefile_or_hiber = has_path("pagefile.sys") || has_path("hiberfil.sys");

            let existing_file_count = fs::read_dir(&root)
                .ok()
                .map(|rd| rd.flatten().count() as u64);

            let vid_pid = if vendor.is_empty() && model.is_empty() {
                "USB:UNKNOWN".to_string()
            } else {
                format!(
                    "{}:{}",
                    vendor.chars().take(8).collect::<String>(),
                    model.chars().take(8).collect::<String>()
                )
            };

            drives.push(DriveInfo {
                drive_letter: letter,
                volume_guid,
                physical_disk_number,
                bus_type,
                removable_media,
                incurs_seek_penalty,
                size_bytes,
                vendor,
                model,
                vid_pid,
                serial_number,
                current_label,
                current_filesystem,
                partition_count,
                is_system_or_boot,
                has_pagefile_or_hiber,
                is_writable,
                bitlocker_locked,
                existing_file_count,
                existing_used_bytes,
            });
        }

        Ok(drives)
    }

    fn lock_and_dismount_volume(&self, drive_letter: char) -> Result<(), Vec<LockingProcess>> {
        let _mutex_guard = ProvisionerMutexGuard::try_acquire().map_err(|desc| {
            vec![LockingProcess {
                pid: 0,
                name: "USBAnToan_v3".to_string(),
                description: desc,
            }]
        })?;

        let letter = drive_letter.to_ascii_uppercase();
        let vol_path_w = to_wide_null(&format!("\\\\.\\{}:", letter));
        let handle = unsafe {
            CreateFileW(
                vol_path_w.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                null(),
                OPEN_EXISTING,
                0,
                null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            return Err(query_locking_processes_rm(letter));
        }
        let _guard = OwnedHandle(handle);

        let mut locked = false;
        let mut bytes_ret = 0u32;
        for attempt in 0..3 {
            let ok = unsafe {
                DeviceIoControl(
                    handle,
                    FSCTL_LOCK_VOLUME,
                    null(),
                    0,
                    null_mut(),
                    0,
                    &mut bytes_ret,
                    null_mut(),
                )
            };
            if ok != 0 {
                locked = true;
                break;
            }
            if attempt < 2 {
                thread::sleep(Duration::from_millis(250));
            }
        }

        if !locked {
            return Err(query_locking_processes_rm(letter));
        }

        let dismount_ok = unsafe {
            DeviceIoControl(
                handle,
                FSCTL_DISMOUNT_VOLUME,
                null(),
                0,
                null_mut(),
                0,
                &mut bytes_ret,
                null_mut(),
            )
        };
        if dismount_ok == 0 {
            return Err(query_locking_processes_rm(letter));
        }

        Ok(())
    }

    fn format_ntfs(
        &self,
        drive_letter: char,
        label: &str,
        mode: FormatMode,
        on_percent: &mut dyn FnMut(u8),
    ) -> Result<(), (u32, String)> {
        let _mutex_guard = ProvisionerMutexGuard::try_acquire().map_err(|msg| (32u32, msg))?;
        let _sleep_guard = SleepPreventionGuard::acquire();
        let letter = drive_letter.to_ascii_uppercase();
        let root_w = to_wide_null(&format!("{}:\\", letter));
        let fs_w = to_wide_null("NTFS");
        let label_w = to_wide_null(label);

        let drive_type = unsafe { GetDriveTypeW(root_w.as_ptr()) };
        let media_flag = if drive_type == DRIVE_REMOVABLE_TYPE {
            FMIFS_REMOVABLE
        } else {
            FMIFS_HARDDISK
        };

        let dll_w = to_wide_null("fmifs.dll");
        let hmod = unsafe { LoadLibraryExW(dll_w.as_ptr(), null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) };
        if hmod.is_null() {
            let err = unsafe { GetLastError() };
            return Err((err, format!("Không thể nạp fmifs.dll (Win32 error {}).", err)));
        }
        let _lib_guard = OwnedLibrary(hmod);

        let proc_ptr = unsafe { GetProcAddress(hmod, c"FormatEx".as_ptr().cast::<u8>()) };
        let Some(proc_fn) = proc_ptr else {
            let err = unsafe { GetLastError() };
            return Err((
                err,
                format!("Không tìm thấy hàm FormatEx trong fmifs.dll (Win32 error {}).", err),
            ));
        };

        let format_ex: FormatExFn = unsafe { std::mem::transmute(proc_fn) };
        let quick_flag = match mode {
            FormatMode::QuickNtfs => 1,
            FormatMode::SecureZeroFillNtfs => 0,
        };

        // Erase lifetime safely ONLY for the synchronous duration of `format_ex`, cleared by RAII guard.
        let cb_ptr: *mut dyn FnMut(u8) = unsafe { std::mem::transmute(on_percent) };
        let _reset_guard = FormatStateResetGuard;

        for attempt in 0..3 {
            FORMAT_CB_STATE.with(|cell| {
                *cell.borrow_mut() = Some(FormatCallbackState {
                    on_percent: cb_ptr,
                    done_ok: false,
                    error_code: 0,
                    error_msg: None,
                });
            });

            unsafe {
                format_ex(
                    root_w.as_ptr(),
                    media_flag,
                    fs_w.as_ptr(),
                    label_w.as_ptr(),
                    quick_flag,
                    0, // default NTFS cluster size (4096 bytes)
                    fmifs_callback,
                );
            }

            let outcome = FORMAT_CB_STATE.with(|cell| {
                let guard = cell.borrow();
                match *guard {
                    Some(ref st) => (st.done_ok, st.error_code, st.error_msg.clone()),
                    None => (false, 31, Some("Trạng thái callback FormatEx bị mất.".to_string())),
                }
            });

            if outcome.0 {
                return Ok(());
            }

            if (outcome.1 == 32 || outcome.1 == 5) && attempt < 2 {
                thread::sleep(Duration::from_millis(250));
                continue;
            }

            let code = if outcome.1 != 0 { outcome.1 } else { 31 };
            let msg = outcome.2.unwrap_or_else(|| {
                format!(
                    "fmifs.dll!FormatEx báo thất bại (Win32 code {}).",
                    code
                )
            });
            return Err((code, msg));
        }

        Err((31, "fmifs.dll!FormatEx không trả về kết quả.".to_string()))
    }

    fn get_volume_fs_info(&self, drive_letter: char) -> Result<VolumeFsInfo, String> {
        let letter = drive_letter.to_ascii_uppercase();
        let root_w = to_wide_null(&format!("{}:\\", letter));

        for attempt in 0..3 {
            let mut label_buf = [0u16; 64];
            let mut fs_buf = [0u16; 64];
            let mut fs_flags = 0u32;

            let ok = unsafe {
                GetVolumeInformationW(
                    root_w.as_ptr(),
                    label_buf.as_mut_ptr(),
                    label_buf.len() as u32,
                    null_mut(),
                    null_mut(),
                    &mut fs_flags,
                    fs_buf.as_mut_ptr(),
                    fs_buf.len() as u32,
                )
            };
            if ok != 0 {
                return Ok(VolumeFsInfo {
                    filesystem: wide_slice_to_string(&fs_buf),
                    persistent_acls: (fs_flags & FILE_PERSISTENT_ACLS) != 0,
                    volume_label: wide_slice_to_string(&label_buf),
                });
            }
            let err = unsafe { GetLastError() };
            if attempt < 2 {
                thread::sleep(Duration::from_millis(150));
            } else {
                return Err(format!(
                    "GetVolumeInformationW({}:\\) thất bại (Win32 error {}).",
                    letter, err
                ));
            }
        }

        Err(format!(
            "GetVolumeInformationW({}:\\) thất bại.",
            letter
        ))
    }

    fn create_directory(&self, drive_letter: char, rel_path: &str) -> Result<(), String> {
        let win_p = to_wide_null(&normal_win_path(drive_letter, rel_path));
        let attrs = unsafe { GetFileAttributesW(win_p.as_ptr()) };
        if attrs != INVALID_FILE_ATTRIBUTES
            && (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0
            && (attrs & FILE_ATTRIBUTE_REPARSE_POINT) == 0
        {
            return Ok(());
        }
        let path = extended_path(drive_letter, rel_path);
        fs::create_dir_all(&path)
            .map_err(|e| format!("Không thể tạo thư mục '{}': {}", path.display(), e))
    }

    fn write_file(&self, drive_letter: char, rel_path: &str, content: &[u8]) -> Result<(), String> {
        let path = extended_path(drive_letter, rel_path);
        // Clear read-only attribute if replacing an existing file
        let win_p = to_wide_null(&normal_win_path(drive_letter, rel_path));
        unsafe {
            let attrs = GetFileAttributesW(win_p.as_ptr());
            if attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_READONLY) != 0 {
                SetFileAttributesW(win_p.as_ptr(), FILE_ATTRIBUTE_NORMAL);
            }
        }
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&path)
            .map_err(|e| format!("Không thể mở tệp '{}' để ghi: {}", path.display(), e))?;
        f.write_all(content)
            .map_err(|e| format!("Lỗi ghi dữ liệu vào '{}': {}", path.display(), e))?;
        f.sync_all()
            .map_err(|e| format!("Lỗi đồng bộ (FlushFileBuffers) tệp '{}': {}", path.display(), e))
    }

    fn read_file(&self, drive_letter: char, rel_path: &str) -> Result<Vec<u8>, String> {
        let cleaned = rel_path
            .trim()
            .trim_start_matches(['\\', '/'])
            .replace('/', "\\");
        if cleaned.is_empty()
            || cleaned.contains('\0')
            || cleaned
                .split('\\')
                .any(|seg| seg.is_empty() || seg == "." || seg == "..")
        {
            return Err(format!("Đường dẫn tệp đọc '{}' không hợp lệ.", rel_path));
        }

        let letter = drive_letter.to_ascii_uppercase();
        let segments: Vec<&str> = cleaned.split('\\').collect();
        let mut cur_dir = PathBuf::from(format!("{}:\\", letter));
        if !self.is_non_reparse_directory(&cur_dir)? {
            return Err(format!(
                "Từ chối đọc '{}': thư mục gốc '{}:\\' không hợp lệ hoặc là reparse point.",
                cleaned, letter
            ));
        }
        for seg in &segments[..segments.len().saturating_sub(1)] {
            cur_dir.push(seg);
            if !self.is_non_reparse_directory(&cur_dir)? {
                return Err(format!(
                    "Từ chối đọc '{}': thư mục trung gian '{}' là reparse point hoặc không hợp lệ.",
                    cleaned,
                    cur_dir.display()
                ));
            }
        }

        let path = extended_path(letter, &cleaned);
        let path_w = to_wide_null_os(path.as_os_str());
        let raw_handle = unsafe {
            CreateFileW(
                path_w.as_ptr(),
                GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                null(),
                OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT,
                null_mut(),
            )
        };
        if raw_handle == INVALID_HANDLE_VALUE || raw_handle.is_null() {
            let err = unsafe { GetLastError() };
            return Err(format!(
                "Không thể mở tệp '{}' (Win32 error {}).",
                path.display(),
                err
            ));
        }
        let handle = OwnedHandle(raw_handle);

        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { zeroed() };
        let info_ok = unsafe { GetFileInformationByHandle(handle.0, &mut info) };
        if info_ok == 0 {
            let err = unsafe { GetLastError() };
            return Err(format!(
                "GetFileInformationByHandle thất bại cho '{}' (Win32 error {}).",
                path.display(),
                err
            ));
        }
        if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(format!(
                "Từ chối đọc '{}': tệp là liên kết tượng trưng / reparse point không an toàn.",
                path.display()
            ));
        }
        if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 {
            return Err(format!(
                "Từ chối đọc '{}': đường dẫn là thư mục, không phải tệp.",
                path.display()
            ));
        }

        let file_size = ((info.nFileSizeHigh as u64) << 32) | (info.nFileSizeLow as u64);
        if file_size > MAX_SYSTEM_BACKEND_READ_BYTES as u64 {
            return Err(format!(
                "Từ chối đọc '{}': kích thước ({} byte) vượt giới hạn an toàn {} byte.",
                path.display(),
                file_size,
                MAX_SYSTEM_BACKEND_READ_BYTES
            ));
        }

        let mut out = Vec::with_capacity((file_size as usize).min(MAX_SYSTEM_BACKEND_READ_BYTES));
        let mut chunk = [0u8; 64 * 1024];
        loop {
            let mut bytes_read = 0u32;
            let ok = unsafe {
                ReadFile(
                    handle.0,
                    chunk.as_mut_ptr(),
                    chunk.len() as u32,
                    &mut bytes_read,
                    null_mut(),
                )
            };
            if ok == 0 {
                let err = unsafe { GetLastError() };
                return Err(format!(
                    "Lỗi đọc dữ liệu từ '{}' (Win32 error {}).",
                    path.display(),
                    err
                ));
            }
            if bytes_read == 0 {
                break;
            }
            if out.len().saturating_add(bytes_read as usize) > MAX_SYSTEM_BACKEND_READ_BYTES {
                return Err(format!(
                    "Tệp '{}' vượt giới hạn đọc an toàn {} byte trong lúc đọc.",
                    path.display(),
                    MAX_SYSTEM_BACKEND_READ_BYTES
                ));
            }
            out.extend_from_slice(&chunk[..bytes_read as usize]);
        }

        Ok(out)
    }

    fn list_root_entries(&self, drive_letter: char) -> Result<Vec<String>, String> {
        let root = extended_path(drive_letter, "");
        let rd = fs::read_dir(&root)
            .map_err(|e| format!("Không thể liệt kê gốc '{}': {}", root.display(), e))?;
        let mut entries = Vec::new();
        for item in rd {
            let entry = item.map_err(|e| format!("Lỗi đọc mục trong thư mục gốc: {}", e))?;
            entries.push(entry.file_name().to_string_lossy().to_string());
        }
        entries.sort();
        Ok(entries)
    }

    fn apply_acl_spec(&self, drive_letter: char, spec: &AclTargetSpec) -> Result<(), String> {
        // Best-effort enable ownership/restore/backup privileges for idempotent re-hardening (SC-17)
        let _ = enable_privilege("SeTakeOwnershipPrivilege");
        let _ = enable_privilege("SeRestorePrivilege");
        let _ = enable_privilege("SeBackupPrivilege");

        let target_path = normal_win_path(drive_letter, &spec.relative_path);
        let path_w = to_wide_null(&target_path);
        let sddl_w = to_wide_null(&spec.sddl);

        let mut sd_ptr: PSECURITY_DESCRIPTOR = null_mut();
        let converted = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl_w.as_ptr(),
                SDDL_REVISION_1,
                &mut sd_ptr,
                null_mut(),
            )
        };
        if converted == 0 || sd_ptr.is_null() {
            let err = unsafe { GetLastError() };
            return Err(format!(
                "ConvertStringSecurityDescriptorToSecurityDescriptorW thất bại cho '{}' (Win32 error {}).",
                target_path, err
            ));
        }
        let sd_guard = OwnedSecurityDescriptor(sd_ptr);

        let mut owner_sid: *mut c_void = null_mut();
        let mut owner_defaulted = 0i32;
        let got_owner = unsafe {
            GetSecurityDescriptorOwner(sd_ptr, &mut owner_sid, &mut owner_defaulted)
        };

        let mut dacl_present = 0i32;
        let mut dacl_ptr: *mut ACL = null_mut();
        let mut dacl_defaulted = 0i32;
        let got_dacl = unsafe {
            GetSecurityDescriptorDacl(sd_ptr, &mut dacl_present, &mut dacl_ptr, &mut dacl_defaulted)
        };

        if got_owner == 0
            || owner_sid.is_null()
            || got_dacl == 0
            || dacl_present == 0
            || dacl_ptr.is_null()
        {
            let err = unsafe { GetLastError() };
            return Err(format!(
                "Không trích xuất được Owner/DACL từ SDDL cho '{}' (Win32 error {}).",
                target_path, err
            ));
        }

        let mut group_sid: *mut c_void = null_mut();
        let mut group_defaulted = 0i32;
        let has_group = unsafe {
            GetSecurityDescriptorGroup(sd_ptr, &mut group_sid, &mut group_defaulted) != 0
                && !group_sid.is_null()
        };

        let share_mode = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
        let open_flags = FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT;
        let full_sec_access = READ_CONTROL | WRITE_DAC | WRITE_OWNER;
        let mut raw_handle = unsafe {
            CreateFileW(
                path_w.as_ptr(),
                full_sec_access,
                share_mode,
                null(),
                OPEN_EXISTING,
                open_flags,
                null_mut(),
            )
        };

        if raw_handle == INVALID_HANDLE_VALUE || raw_handle.is_null() {
            let err = unsafe { GetLastError() };
            if err != ERROR_ACCESS_DENIED {
                return Err(format!(
                    "CreateFileW(READ_CONTROL | WRITE_DAC | WRITE_OWNER) thất bại trên '{}' (Win32 error {}).",
                    target_path, err
                ));
            }

            // Stage 1 fallback: open WRITE_OWNER to claim Admin ownership on pre-locked dirs (e.g. System Volume Information)
            let own_raw = unsafe {
                CreateFileW(
                    path_w.as_ptr(),
                    WRITE_OWNER,
                    share_mode,
                    null(),
                    OPEN_EXISTING,
                    open_flags,
                    null_mut(),
                )
            };
            if own_raw == INVALID_HANDLE_VALUE || own_raw.is_null() {
                let own_err = unsafe { GetLastError() };
                return Err(format!(
                    "CreateFileW(WRITE_OWNER) thất bại trên '{}' (Win32 error {}).",
                    target_path, own_err
                ));
            }
            let own_handle = OwnedHandle(own_raw);

            let admin_sddl_w = to_wide_null("O:S-1-5-32-544");
            let mut admin_sd: PSECURITY_DESCRIPTOR = null_mut();
            let conv_admin = unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    admin_sddl_w.as_ptr(),
                    SDDL_REVISION_1,
                    &mut admin_sd,
                    null_mut(),
                )
            };
            if conv_admin == 0 || admin_sd.is_null() {
                let conv_err = unsafe { GetLastError() };
                return Err(format!(
                    "ConvertStringSecurityDescriptorToSecurityDescriptorW(O:S-1-5-32-544) thất bại cho '{}' (Win32 error {}).",
                    target_path, conv_err
                ));
            }
            let admin_sd_guard = OwnedSecurityDescriptor(admin_sd);

            let take_ok = unsafe {
                SetKernelObjectSecurity(own_handle.0, OWNER_SECURITY_INFORMATION, admin_sd)
            };
            let take_err = if take_ok == 0 {
                unsafe { GetLastError() }
            } else {
                0
            };
            drop(admin_sd_guard);
            drop(own_handle);

            if take_ok == 0 {
                return Err(format!(
                    "SetKernelObjectSecurity(OWNER_SECURITY_INFORMATION) thất bại trên '{}' (Win32 error {}).",
                    target_path, take_err
                ));
            }

            // Stage 2 fallback: open READ_CONTROL | WRITE_DAC as new Owner to grant Admins full control temporarily
            let dac_raw = unsafe {
                CreateFileW(
                    path_w.as_ptr(),
                    READ_CONTROL | WRITE_DAC,
                    share_mode,
                    null(),
                    OPEN_EXISTING,
                    open_flags,
                    null_mut(),
                )
            };
            if dac_raw != INVALID_HANDLE_VALUE && !dac_raw.is_null() {
                let dac_handle = OwnedHandle(dac_raw);
                let tmp_sddl_w = to_wide_null(
                    "O:S-1-5-32-544D:P(A;;FA;;;S-1-5-18)(A;;FA;;;S-1-5-32-544)",
                );
                let mut tmp_sd: PSECURITY_DESCRIPTOR = null_mut();
                let conv_tmp = unsafe {
                    ConvertStringSecurityDescriptorToSecurityDescriptorW(
                        tmp_sddl_w.as_ptr(),
                        SDDL_REVISION_1,
                        &mut tmp_sd,
                        null_mut(),
                    )
                };
                if conv_tmp == 0 || tmp_sd.is_null() {
                    let conv_err = unsafe { GetLastError() };
                    return Err(format!(
                        "ConvertStringSecurityDescriptorToSecurityDescriptorW(fallback DACL) thất bại cho '{}' (Win32 error {}).",
                        target_path, conv_err
                    ));
                }
                let tmp_sd_guard = OwnedSecurityDescriptor(tmp_sd);

                let dac_ok = unsafe {
                    SetKernelObjectSecurity(
                        dac_handle.0,
                        DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                        tmp_sd,
                    )
                };
                let dac_err = if dac_ok == 0 {
                    unsafe { GetLastError() }
                } else {
                    0
                };
                drop(tmp_sd_guard);
                drop(dac_handle);

                if dac_ok == 0 {
                    return Err(format!(
                        "SetKernelObjectSecurity(fallback DACL) thất bại trên '{}' (Win32 error {}).",
                        target_path, dac_err
                    ));
                }
            }

            // Stage 3 fallback: reopen with full security rights (READ_CONTROL | WRITE_DAC | WRITE_OWNER)
            raw_handle = unsafe {
                CreateFileW(
                    path_w.as_ptr(),
                    full_sec_access,
                    share_mode,
                    null(),
                    OPEN_EXISTING,
                    open_flags,
                    null_mut(),
                )
            };
            if raw_handle == INVALID_HANDLE_VALUE || raw_handle.is_null() {
                let reopen_err = unsafe { GetLastError() };
                return Err(format!(
                    "CreateFileW(READ_CONTROL | WRITE_DAC | WRITE_OWNER) sau khi nhận quyền sở hữu thất bại trên '{}' (Win32 error {}).",
                    target_path, reopen_err
                ));
            }
        }

        let handle = OwnedHandle(raw_handle);

        // Apply NTFS file attributes (Hidden / System / ReadOnly) BEFORE final SetKernelObjectSecurity
        // because hardened $RECYCLE.BIN / System Volume Information deny FILE_WRITE_ATTRIBUTES afterward.
        // Grant Administrators temporary Full Access first so pre-hardened SVI/Recycle objects allow SetFileAttributesW.
        if !spec.relative_path.is_empty() {
            let mut attrs = 0u32;
            if spec.hidden {
                attrs |= FILE_ATTRIBUTE_HIDDEN;
            }
            if spec.system {
                attrs |= FILE_ATTRIBUTE_SYSTEM;
            }
            if spec.readonly {
                attrs |= FILE_ATTRIBUTE_READONLY;
            }
            let need_set = if attrs != 0 {
                true
            } else {
                let cur = unsafe { GetFileAttributesW(path_w.as_ptr()) };
                cur != INVALID_FILE_ATTRIBUTES
                    && (cur & (FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM | FILE_ATTRIBUTE_READONLY))
                        != 0
            };
            if need_set {
                let tmp_sddl_w = to_wide_null(
                    "O:S-1-5-32-544D:P(A;;FA;;;S-1-5-18)(A;;FA;;;S-1-5-32-544)",
                );
                let mut tmp_sd: PSECURITY_DESCRIPTOR = null_mut();
                let conv_tmp = unsafe {
                    ConvertStringSecurityDescriptorToSecurityDescriptorW(
                        tmp_sddl_w.as_ptr(),
                        SDDL_REVISION_1,
                        &mut tmp_sd,
                        null_mut(),
                    )
                };
                if conv_tmp == 0 || tmp_sd.is_null() {
                    let err = unsafe { GetLastError() };
                    return Err(format!(
                        "ConvertStringSecurityDescriptorToSecurityDescriptorW(temp DACL) thất bại cho '{}' (Win32 error {}).",
                        target_path, err
                    ));
                }
                let tmp_sd_guard = OwnedSecurityDescriptor(tmp_sd);

                let tmp_ok = unsafe {
                    SetKernelObjectSecurity(
                        handle.0,
                        DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                        tmp_sd,
                    )
                };
                let tmp_err = if tmp_ok == 0 {
                    unsafe { GetLastError() }
                } else {
                    0
                };
                drop(tmp_sd_guard);
                if tmp_ok == 0 {
                    return Err(format!(
                        "SetKernelObjectSecurity(temp DACL) thất bại trên '{}' (Win32 error {}).",
                        target_path, tmp_err
                    ));
                }

                let target_attrs = if attrs == 0 {
                    FILE_ATTRIBUTE_NORMAL
                } else {
                    attrs
                };
                let attr_ok = unsafe { SetFileAttributesW(path_w.as_ptr(), target_attrs) };
                if attr_ok == 0 {
                    let err = unsafe { GetLastError() };
                    return Err(format!(
                        "SetFileAttributesW thất bại trên '{}' (Win32 error {}).",
                        target_path, err
                    ));
                }
            }
        }

        let mut sec_info = OWNER_SECURITY_INFORMATION
            | DACL_SECURITY_INFORMATION
            | PROTECTED_DACL_SECURITY_INFORMATION;
        if has_group {
            sec_info |= GROUP_SECURITY_INFORMATION;
        }
        let sec_ok = unsafe { SetKernelObjectSecurity(handle.0, sec_info, sd_ptr) };
        let sec_err = if sec_ok == 0 {
            unsafe { GetLastError() }
        } else {
            0
        };

        drop(sd_guard);

        if sec_ok == 0 {
            if sec_err == ERROR_INVALID_OWNER {
                return Err(format!(
                    "SetKernelObjectSecurity thất bại trên '{}' (Win32 error {}: ERROR_INVALID_OWNER — thiếu đặc quyền SeRestorePrivilege để đặt chủ sở hữu '{}').",
                    target_path, sec_err, spec.owner_sid
                ));
            }
            return Err(format!(
                "SetKernelObjectSecurity thất bại trên '{}' (Win32 error {}).",
                target_path, sec_err
            ));
        }

        Ok(())
    }

    fn read_sddl(&self, drive_letter: char, rel_path: &str) -> Result<String, String> {
        let target_path = normal_win_path(drive_letter, rel_path);
        let path_w = to_wide_null(&target_path);

        let mut sd_ptr: PSECURITY_DESCRIPTOR = null_mut();
        let res = unsafe {
            GetNamedSecurityInfoW(
                path_w.as_ptr(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
                &mut sd_ptr,
            )
        };
        if res != ERROR_SUCCESS || sd_ptr.is_null() {
            return Err(format!(
                "GetNamedSecurityInfoW thất bại trên '{}' (Win32 error {}).",
                target_path, res
            ));
        }

        let mut str_ptr: *mut u16 = null_mut();
        let mut str_len = 0u32;
        let conv = unsafe {
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                sd_ptr,
                SDDL_REVISION_1,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut str_ptr,
                &mut str_len,
            )
        };

        if conv == 0 || str_ptr.is_null() {
            let err = unsafe { GetLastError() };
            unsafe {
                LocalFree(sd_ptr as HLOCAL);
            }
            return Err(format!(
                "ConvertSecurityDescriptorToStringSecurityDescriptorW thất bại trên '{}' (Win32 error {}).",
                target_path, err
            ));
        }

        let slice = unsafe { std::slice::from_raw_parts(str_ptr, str_len as usize) };
        let sddl = wide_slice_to_string(slice);

        unsafe {
            LocalFree(str_ptr as HLOCAL);
            LocalFree(sd_ptr as HLOCAL);
        }

        Ok(sddl)
    }

    fn probe_effective_access(
        &self,
        drive_letter: char,
        data_dir: &str,
    ) -> Result<EffectiveAccessProbe, String> {
        let root_sddl = self.read_sddl(drive_letter, "")?;
        let data_sddl = self.read_sddl(drive_letter, data_dir)?;
        let recycle_sddl = self.read_sddl(drive_letter, "$RECYCLE.BIN")?;
        let svi_sddl = self.read_sddl(drive_letter, "System Volume Information")?;

        // Check volume read-only flag without requiring write access (`FILE_READ_ONLY_VOLUME`
        // plus immediate `IOCTL_DISK_IS_WRITABLE` check for `DISK_ATTRIBUTE_READ_ONLY` volumes).
        let letter = drive_letter.to_ascii_uppercase();
        let root_w = to_wide_null(&format!("{}:\\", letter));
        let mut fs_flags = 0u32;
        let mut volume_readonly = unsafe {
            GetVolumeInformationW(
                root_w.as_ptr(),
                null_mut(),
                0,
                null_mut(),
                null_mut(),
                &mut fs_flags,
                null_mut(),
                0,
            ) != 0
                && (fs_flags & FILE_READ_ONLY_VOLUME) != 0
        };
        if !volume_readonly {
            let vol_path_w = to_wide_null(&format!("\\\\.\\{}:", letter));
            let vol_handle = unsafe {
                CreateFileW(
                    vol_path_w.as_ptr(),
                    0,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    null(),
                    OPEN_EXISTING,
                    0,
                    null_mut(),
                )
            };
            if vol_handle != INVALID_HANDLE_VALUE && !vol_handle.is_null() {
                let _vol_guard = OwnedHandle(vol_handle);
                let mut ret = 0u32;
                let writable_ok = unsafe {
                    DeviceIoControl(
                        vol_handle,
                        IOCTL_DISK_IS_WRITABLE,
                        null(),
                        0,
                        null_mut(),
                        0,
                        &mut ret,
                        null_mut(),
                    )
                };
                if writable_ok == 0 && unsafe { GetLastError() } == ERROR_WRITE_PROTECT {
                    volume_readonly = true;
                }
            }
        }

        Ok(evaluate_effective_access_from_sddls(
            &root_sddl,
            &data_sddl,
            &recycle_sddl,
            &svi_sddl,
            volume_readonly,
        ))
    }

    fn is_non_reparse_directory(&self, path: &Path) -> Result<bool, String> {
        let raw = path.to_string_lossy();
        let trimmed = raw.trim().strip_prefix(r"\\?\").unwrap_or(raw.trim());
        if trimmed.is_empty() {
            return Ok(false);
        }

        let bytes = trimmed.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            let letter = (bytes[0] as char).to_ascii_uppercase();
            let mut cur = PathBuf::from(format!("{}:\\", letter));
            match query_path_attributes_no_follow(&cur)? {
                Some(attrs)
                    if (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0
                        && (attrs & FILE_ATTRIBUTE_REPARSE_POINT) == 0 => {}
                _ => return Ok(false),
            }

            let rest = trimmed[2..].trim_matches(['\\', '/']);
            if !rest.is_empty() {
                for seg in rest.split(['\\', '/']).filter(|s| !s.is_empty()) {
                    if seg == "." || seg == ".." {
                        return Ok(false);
                    }
                    cur.push(seg);
                    match query_path_attributes_no_follow(&cur)? {
                        Some(attrs)
                            if (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0
                                && (attrs & FILE_ATTRIBUTE_REPARSE_POINT) == 0 => {}
                        _ => return Ok(false),
                    }
                }
            }
            return Ok(true);
        }

        match query_path_attributes_no_follow(path)? {
            Some(attrs) => {
                Ok((attrs & FILE_ATTRIBUTE_DIRECTORY) != 0
                    && (attrs & FILE_ATTRIBUTE_REPARSE_POINT) == 0)
            }
            None => Ok(false),
        }
    }

    fn enable_bitlocker_to_go(
        &self,
        drive_letter: char,
        cfg: &BitLockerConfig,
    ) -> Result<String, String> {
        let letter = drive_letter.to_ascii_uppercase();
        if cfg.passphrase.is_some() {
            return Err(
                "Bảo vệ BitLocker To Go bằng passphrase tùy chọn qua dòng lệnh chưa được hỗ trợ tự động; vui lòng để trống passphrase để dùng Khóa Khôi phục 48 số."
                    .to_string(),
            );
        }

        let raw_save_path = cfg
            .recovery_key_saved_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "Thiếu đường dẫn lưu BitLocker Recovery Key.".to_string())?;
        let validated_save_path = prevalidate_bitlocker_save_path(raw_save_path, letter, true)?;

        // Invoke System32\manage-bde.exe directly with argument array (no cmd.exe shell)
        let mut args = vec![
            "-on".to_string(),
            format!("{}:", letter),
            "-RecoveryPassword".to_string(),
            "-EncryptionMethod".to_string(),
            "XtsAes256".to_string(),
        ];
        if cfg.used_space_only {
            args.push("-UsedSpaceOnly".to_string());
        }

        let manage_bde = get_windows_system32_path("manage-bde.exe");
        let output = Command::new(&manage_bde)
            .args(&args)
            .output()
            .map_err(|e| format!("Không thể chạy {}: {}", manage_bde.display(), e))?;

        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        let stderr = String::from_utf8_lossy(&output.stderr).to_string();
        if !output.status.success() {
            return Err(format!(
                "manage-bde.exe trả lỗi ({:?}): {} {}",
                output.status.code(),
                stdout.trim(),
                stderr.trim()
            ));
        }

        let recovery_pw = parse_bitlocker_recovery_password(&stdout);

        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&validated_save_path)
            .map_err(|e| {
                format!(
                    "Không thể lưu phiếu BitLocker Recovery Key tới '{}': {}",
                    validated_save_path.display(),
                    e
                )
            })?;
        writeln!(f, "USB An Toan v3.3 — BitLocker To Go Recovery Receipt")
            .and_then(|_| writeln!(f, "Drive: {}:", letter))
            .and_then(|_| {
                if let Some(ref pw) = recovery_pw {
                    writeln!(f, "Recovery Password: {}", pw)
                } else {
                    Ok(())
                }
            })
            .and_then(|_| writeln!(f, "{}", stdout))
            .and_then(|_| f.sync_all())
            .map_err(|e| format!("Lỗi ghi tệp BitLocker Recovery Key: {}", e))?;

        let parsed_pw = recovery_pw.ok_or_else(|| {
            "manage-bde.exe hoàn tất nhưng không xuất ra Recovery Password 48 chữ số hợp lệ trong stdout."
                .to_string()
        })?;
        let real_last4 = &parsed_pw[parsed_pw.len() - 4..];
        Ok(format!("****-{}", real_last4))
    }

    fn set_volume_readonly(&self, drive_letter: char, readonly: bool) -> Result<(), String> {
        let letter = drive_letter.to_ascii_uppercase();
        let vol_path_w = to_wide_null(&format!("\\\\.\\{}:", letter));
        let vol_handle = unsafe {
            CreateFileW(
                vol_path_w.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                null(),
                OPEN_EXISTING,
                0,
                null_mut(),
            )
        };
        if vol_handle == INVALID_HANDLE_VALUE || vol_handle.is_null() {
            return Err(format!(
                "Không thể mở volume {}: để đặt thuộc tính Read-Only (Win32 error {}).",
                letter,
                unsafe { GetLastError() }
            ));
        }
        let disk_num = {
            let _guard = OwnedHandle(vol_handle);
            query_physical_disk_number(vol_handle).ok_or_else(|| {
                format!("Không truy vấn được PhysicalDrive number cho ổ {}:", letter)
            })?
        };

        let disk_path_w = to_wide_null(&format!("\\\\.\\PhysicalDrive{}", disk_num));
        let disk_handle = unsafe {
            CreateFileW(
                disk_path_w.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                null(),
                OPEN_EXISTING,
                0,
                null_mut(),
            )
        };
        if disk_handle == INVALID_HANDLE_VALUE || disk_handle.is_null() {
            return Err(format!(
                "Không thể mở PhysicalDrive{} (Win32 error {}).",
                disk_num,
                unsafe { GetLastError() }
            ));
        }
        let _disk_guard = OwnedHandle(disk_handle);

        let mut attrs: SET_DISK_ATTRIBUTES = unsafe { zeroed() };
        attrs.Version = size_of::<SET_DISK_ATTRIBUTES>() as u32;
        attrs.Persist = 1;
        attrs.Attributes = if readonly {
            DISK_ATTRIBUTE_READ_ONLY
        } else {
            0
        };
        attrs.AttributesMask = DISK_ATTRIBUTE_READ_ONLY;

        let mut ret = 0u32;
        let ok = unsafe {
            DeviceIoControl(
                disk_handle,
                IOCTL_DISK_SET_DISK_ATTRIBUTES,
                &attrs as *const _ as *const c_void,
                size_of::<SET_DISK_ATTRIBUTES>() as u32,
                null_mut(),
                0,
                &mut ret,
                null_mut(),
            )
        };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            return Err(format!(
                "IOCTL_DISK_SET_DISK_ATTRIBUTES thất bại trên PhysicalDrive{} (Win32 error {}).",
                disk_num, err
            ));
        }

        Ok(())
    }

    fn write_os_event_log(
        &self,
        event_id: &str,
        severity: &str,
        message: &str,
    ) -> Result<(), String> {
        let source_w = to_wide_null(EVENT_LOG_SOURCE);
        let handle = unsafe { RegisterEventSourceW(null(), source_w.as_ptr()) };
        if handle.is_null() {
            return Err(format!(
                "RegisterEventSourceW thất bại (Win32 error {}).",
                unsafe { GetLastError() }
            ));
        }

        let event_type = match severity.to_ascii_uppercase().as_str() {
            "ERROR" | "CRITICAL" => EVENTLOG_ERROR_TYPE,
            "WARN" | "WARNING" => EVENTLOG_WARNING_TYPE,
            _ => EVENTLOG_INFORMATION_TYPE,
        };

        let formatted = format!("[{}] {}", event_id, message);
        let msg_w = to_wide_null(&formatted);
        let strings: [*const u16; 1] = [msg_w.as_ptr()];

        let ok = unsafe {
            ReportEventW(
                handle,
                event_type,
                0,
                0x3000_0001,
                null_mut(),
                1,
                0,
                strings.as_ptr(),
                null(),
            )
        };
        let err = if ok == 0 {
            unsafe { GetLastError() }
        } else {
            0
        };

        unsafe {
            DeregisterEventSource(handle);
        }

        if ok == 0 {
            Err(format!("ReportEventW thất bại (Win32 error {}).", err))
        } else {
            Ok(())
        }
    }

    fn acquire_provision_lock(&self) -> Result<Box<dyn std::any::Any>, String> {
        Ok(Box::new(ProvisionerMutexGuard::try_acquire()?))
    }
}
