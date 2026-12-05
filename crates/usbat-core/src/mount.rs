//! Cross-OS Zero-Admin Removable USB Auto-Discovery & Mount Diffing
//! for **USB An Toàn v3.3.1**.
//!
//! Discovers currently mounted removable/external USB volumes across Windows, macOS,
//! and Linux without requiring administrator/root privileges. Never returns OS root
//! or internal system/boot disks.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::{VAULT_MANIFEST_FILENAME, VAULT_SIG_FILENAME};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MountedUsbInfo {
    pub mount_path: String,        // e.g. "E:\\", "/Volumes/MYUSB", "/media/user/USB"
    pub label: String,             // Volume label or mount folder basename
    pub filesystem: String,        // e.g. "exFAT", "FAT32", "NTFS", "vfat", "apfs", "unknown"
    pub total_bytes: Option<u64>,  // Optional capacity in bytes
    pub free_bytes: Option<u64>,   // Optional free space in bytes
    pub removable: bool,           // True for confirmed removable/external USB
    pub sealed: bool,              // True if usbat-vault.json + usbat-vault.sig exist at root
    pub platform: String,          // "windows" | "macos" | "linux"
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MountDiff {
    pub added: Vec<MountedUsbInfo>,
    pub removed: Vec<MountedUsbInfo>,
}

/// Parsed non-system block-device mount candidate from Linux `/proc/mounts`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinuxProcMount {
    pub device: String,
    pub mount_point: String,
    pub filesystem: String,
}

const LINUX_PSEUDO_FS: &[&str] = &[
    "proc",
    "sysfs",
    "tmpfs",
    "devtmpfs",
    "overlay",
    "squashfs",
    "devpts",
    "securityfs",
    "debugfs",
    "tracefs",
    "pstore",
    "bpf",
    "autofs",
    "mqueue",
    "hugetlbfs",
    "fusectl",
    "configfs",
    "efivarfs",
    "ramfs",
    "rpc_pipefs",
    "nsfs",
    "binfmt_misc",
    "fuse.portal",
    "fuse.gvfsd-fuse",
    "fuse.lxcfs",
    "virtiofs",
    "9p",
    "nfs",
    "nfs4",
    "cifs",
    "smb3",
    "iso9660",
];

const LINUX_SYSTEM_MOUNT_PREFIXES: &[&str] = &[
    "/boot",
    "/home",
    "/usr",
    "/var",
    "/etc",
    "/snap",
    "/proc",
    "/sys",
    "/dev",
    "/lib",
    "/lib64",
    "/bin",
    "/sbin",
    "/root",
    "/opt",
    "/srv",
];

/// Return `true` if `<mount_path>/usbat-vault.json` and `<mount_path>/usbat-vault.sig` both exist as files.
pub fn is_vault_sealed(mount_path: &Path) -> bool {
    mount_path.join(VAULT_MANIFEST_FILENAME).is_file()
        && mount_path.join(VAULT_SIG_FILENAME).is_file()
}

/// Normalize a mount path for cross-snapshot equality checks in `diff_mounted_usbs`.
pub(crate) fn normalize_mount_key(mount_path: &str) -> String {
    let trimmed = mount_path.trim();
    let bytes = trimmed.as_bytes();
    // Normalize Windows drive roots like "e:", "e:/", "E:\\" -> "E:\\"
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

/// Compute added and removed USB mounts between two snapshots (matched by normalized `mount_path`).
pub fn diff_mounted_usbs(previous: &[MountedUsbInfo], current: &[MountedUsbInfo]) -> MountDiff {
    let prev_keys: HashSet<String> = previous
        .iter()
        .map(|u| normalize_mount_key(&u.mount_path))
        .collect();
    let curr_keys: HashSet<String> = current
        .iter()
        .map(|u| normalize_mount_key(&u.mount_path))
        .collect();

    let added = current
        .iter()
        .filter(|u| !prev_keys.contains(&normalize_mount_key(&u.mount_path)))
        .cloned()
        .collect();

    let removed = previous
        .iter()
        .filter(|u| !curr_keys.contains(&normalize_mount_key(&u.mount_path)))
        .cloned()
        .collect();

    MountDiff { added, removed }
}

/// Resolve a user-provided optional mount path:
/// - If `Some(path)`, return `Ok(path)`.
/// - If `None` and exactly 1 removable USB is mounted, return `Ok(PathBuf::from(&usbs[0].mount_path))`.
/// - Otherwise return a descriptive Vietnamese error explaining how to select a USB path.
pub fn resolve_target_usb_path(explicit: Option<PathBuf>) -> Result<PathBuf, String> {
    if let Some(path) = explicit {
        if path.as_os_str().is_empty() {
            return Err(
                "Đường dẫn USB được truyền vào bị rỗng. Hãy chỉ định đường dẫn USB hợp lệ hoặc chạy `usbat-cli list-usb`."
                    .to_string(),
            );
        }
        return Ok(path);
    }

    let discovered = discover_mounted_usbs();
    resolve_target_usb_path_from(None, &discovered)
}

/// Pure testable helper implementing `resolve_target_usb_path` against a supplied USB list.
pub fn resolve_target_usb_path_from(
    explicit: Option<PathBuf>,
    discovered: &[MountedUsbInfo],
) -> Result<PathBuf, String> {
    if let Some(path) = explicit {
        if path.as_os_str().is_empty() {
            return Err(
                "Đường dẫn USB được truyền vào bị rỗng. Hãy chỉ định đường dẫn USB hợp lệ."
                    .to_string(),
            );
        }
        return Ok(path);
    }

    match discovered.len() {
        0 => Err(
            "Không tự động phát hiện thấy ổ USB rời nào đang gắn. Hãy cắm USB vào máy hoặc truyền trực tiếp đường dẫn USB (ví dụ: `E:\\`, `/Volumes/TEN_USB`, `/media/user/TEN_USB`)."
                .to_string(),
        ),
        1 => Ok(PathBuf::from(&discovered[0].mount_path)),
        n => {
            let list = discovered
                .iter()
                .map(|u| format!("  - {} ({}, {})", u.mount_path, u.label, u.filesystem))
                .collect::<Vec<_>>()
                .join("\n");
            Err(format!(
                "Phát hiện {} ổ USB đang gắn cùng lúc — không thể tự chọn để tránh nhầm dữ liệu:\n{}\nHãy truyền rõ đường dẫn ổ USB mục tiêu vào câu lệnh (hoặc chạy `usbat-cli list-usb`).",
                n, list
            ))
        }
    }
}

/// Unescape octal escape sequences used in Linux `/proc/mounts` (such as `\040` for space,
/// `\011` for tab, `\012` for newline, `\134` for backslash).
pub fn unescape_proc_mount_field(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 3 < bytes.len() {
            let d1 = bytes[i + 1];
            let d2 = bytes[i + 2];
            let d3 = bytes[i + 3];
            if (b'0'..=b'3').contains(&d1)
                && (b'0'..=b'7').contains(&d2)
                && (b'0'..=b'7').contains(&d3)
            {
                let val = ((d1 - b'0') << 6) | ((d2 - b'0') << 3) | (d3 - b'0');
                out.push(val);
                i += 4;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn is_linux_pseudo_fs(fstype: &str) -> bool {
    let lower = fstype.to_ascii_lowercase();
    lower.starts_with("cgroup") || LINUX_PSEUDO_FS.contains(&lower.as_str())
}

fn is_linux_system_mount_path(mount_point: &str) -> bool {
    if mount_point == "/" || mount_point == "/run" {
        return true;
    }
    for prefix in LINUX_SYSTEM_MOUNT_PREFIXES {
        if mount_point == *prefix
            || (mount_point.starts_with(prefix)
                && mount_point.as_bytes().get(prefix.len()) == Some(&b'/'))
        {
            return true;
        }
    }
    // Exclude non-media subpaths under /run (keep /run/media/* where udisks2 mounts removable USBs)
    mount_point.starts_with("/run/") && !mount_point.starts_with("/run/media/")
}

/// Pure testable parser for Linux `/proc/mounts`:
/// unescapes octal sequences (`\040` spaces, etc.), filters out pseudo-filesystems,
/// loop/ram/optical (`/dev/sr*`) devices, and OS system mount paths (`/`, `/boot`, `/home`, `/usr`, `/var`, `/etc`, `/snap`).
pub fn parse_linux_proc_mounts(proc_mounts_text: &str) -> Vec<LinuxProcMount> {
    let mut mounts = Vec::new();
    for line in proc_mounts_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut cols = trimmed.split_whitespace();
        let Some(dev_raw) = cols.next() else {
            continue;
        };
        let Some(mp_raw) = cols.next() else {
            continue;
        };
        let Some(fs_raw) = cols.next() else {
            continue;
        };

        let device = unescape_proc_mount_field(dev_raw);
        let mount_point = unescape_proc_mount_field(mp_raw);
        let filesystem = fs_raw.to_string();

        if !device.starts_with("/dev/")
            || device.starts_with("/dev/loop")
            || device.starts_with("/dev/zram")
            || device.starts_with("/dev/ram")
            || device.starts_with("/dev/sr")
        {
            continue;
        }
        if is_linux_pseudo_fs(&filesystem) || is_linux_system_mount_path(&mount_point) {
            continue;
        }

        mounts.push(LinuxProcMount {
            device,
            mount_point,
            filesystem,
        });
    }
    mounts
}

/// Extract the parent block device name for `/sys/block/<parent>` from a Linux `/dev/...` path.
/// Examples: `/dev/sdb1` -> `Some("sdb")`, `/dev/sdc` -> `Some("sdc")`,
/// `/dev/mmcblk0p1` -> `Some("mmcblk0")`, `/dev/nvme1n1p2` -> `Some("nvme1n1")`.
pub fn linux_parent_block_device(device_path: &str) -> Option<String> {
    let name = device_path.strip_prefix("/dev/")?;
    if name.is_empty() || name.contains('/') || name.contains("..") {
        return None;
    }

    let parent = if (name.starts_with("mmcblk") || name.starts_with("nvme")) && name.contains('p') {
        if let Some((prefix, suffix)) = name.rsplit_once('p') {
            if !prefix.is_empty() && !suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_digit())
            {
                prefix
            } else {
                name
            }
        } else {
            name
        }
    } else if name.starts_with("sd")
        || name.starts_with("hd")
        || name.starts_with("vd")
        || name.starts_with("xvd")
    {
        name.trim_end_matches(|c: char| c.is_ascii_digit())
    } else {
        name
    };

    if parent.is_empty()
        || !parent
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return None;
    }
    Some(parent.to_string())
}

/// Pure testable helper parsing macOS `diskutil info <mount>` output to determine whether
/// a mounted volume is an external/removable physical USB device (and not an internal boot disk
/// or virtual `.dmg` disk image).
pub fn is_macos_external_volume_info(text: &str) -> bool {
    let mut is_virtual = false;
    let mut is_disk_image = false;
    let mut is_internal = false;
    let mut has_usb = false;
    let mut has_external = false;
    let mut has_removable = false;

    for raw_line in text.lines() {
        let line = raw_line.trim();
        let Some((key_raw, val_raw)) = line.split_once(':') else {
            continue;
        };
        let key = key_raw.trim().to_ascii_lowercase();
        let val = val_raw.trim().to_ascii_lowercase();

        match key.as_str() {
            "virtual" => {
                if val == "yes" || val == "true" {
                    is_virtual = true;
                }
            }
            "protocol" => {
                if val.contains("disk image") {
                    is_disk_image = true;
                }
                if val.contains("usb") {
                    has_usb = true;
                }
            }
            "device location" => {
                if val.contains("external") {
                    has_external = true;
                }
                if val.contains("internal") {
                    is_internal = true;
                }
            }
            "removable media" if (val.contains("removable") || val == "yes") => {
                has_removable = true;
            }
            _ => {}
        }
    }

    !is_virtual && !is_disk_image && (has_usb || has_external || (has_removable && !is_internal))
}

#[cfg(target_os = "macos")]
fn parse_diskutil_bytes(val: &str) -> Option<u64> {
    // Format: "31.9 GB (31910789120 Bytes) (...)"
    let open = val.find('(')?;
    let rest = &val[open + 1..];
    let num_str = rest.split_whitespace().next()?;
    num_str.parse::<u64>().ok()
}

#[cfg(target_os = "macos")]
fn parse_macos_diskutil_metadata(text: &str) -> (Option<String>, Option<String>, Option<u64>, Option<u64>) {
    let mut label = None;
    let mut fs_name = None;
    let mut total_bytes = None;
    let mut free_bytes = None;

    for raw_line in text.lines() {
        let Some((key_raw, val_raw)) = raw_line.trim().split_once(':') else {
            continue;
        };
        let key = key_raw.trim().to_ascii_lowercase();
        let val = val_raw.trim();
        match key.as_str() {
            "volume name" if !val.is_empty() && !val.eq_ignore_ascii_case("not applicable (no file system)") => {
                label = Some(val.to_string());
            }
            "file system personality" if !val.is_empty() => {
                fs_name = Some(val.to_string());
            }
            "type (bundle)" if fs_name.is_none() && !val.is_empty() => {
                fs_name = Some(val.to_string());
            }
            "volume total space" | "disk size" if total_bytes.is_none() => {
                total_bytes = parse_diskutil_bytes(val);
            }
            "volume free space" | "volume available space" if free_bytes.is_none() => {
                free_bytes = parse_diskutil_bytes(val);
            }
            _ => {}
        }
    }

    (label, fs_name, total_bytes, free_bytes)
}

/// Discover currently mounted removable/external USB paths across Windows, macOS, and Linux
/// without requiring administrator/root privileges. Never returns OS root or internal boot disks.
pub fn discover_mounted_usbs() -> Vec<MountedUsbInfo> {
    #[cfg(target_os = "linux")]
    {
        discover_linux_usbs()
    }
    #[cfg(target_os = "macos")]
    {
        discover_macos_usbs()
    }
    #[cfg(windows)]
    {
        discover_windows_usbs()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        Vec::new()
    }
}

#[cfg(target_os = "linux")]
fn normalize_linux_fs_label(fstype: &str) -> String {
    match fstype.to_ascii_lowercase().as_str() {
        "exfat" => "exFAT".to_string(),
        "vfat" | "msdos" | "fat32" => "FAT32".to_string(),
        "ntfs" | "ntfs3" | "fuseblk" => "NTFS".to_string(),
        "" => "unknown".to_string(),
        other => other.to_string(),
    }
}

#[cfg(target_os = "linux")]
fn is_linux_block_removable_or_usb(parent_block: &str) -> bool {
    let mut visited = HashSet::new();
    is_linux_block_removable_or_usb_in(Path::new("/sys/block"), parent_block, 0, &mut visited)
}

/// Testable helper walking `/sys/block/<block>` and `/sys/block/<dm>/slaves/` up to depth 4.
pub fn is_linux_block_removable_or_usb_in(
    sys_block_root: &Path,
    parent_block: &str,
    depth: usize,
    visited: &mut HashSet<String>,
) -> bool {
    if depth > 4 || parent_block.is_empty() || !visited.insert(parent_block.to_string()) {
        return false;
    }

    let sys_block = sys_block_root.join(parent_block);

    // 1. Direct sysfs removable flag == "1"
    if let Ok(flag) = std::fs::read_to_string(sys_block.join("removable")) {
        if flag.trim() == "1" {
            return true;
        }
    }

    // 2. `/sys/block/<parent>/device` symlink or canonical path traversing USB bus (`/usb`)
    let dev_link = sys_block.join("device");
    if let Ok(target) = std::fs::read_link(&dev_link) {
        if target.to_string_lossy().to_ascii_lowercase().contains("/usb") {
            return true;
        }
    }
    if let Ok(canon) = std::fs::canonicalize(&dev_link) {
        if canon.to_string_lossy().to_ascii_lowercase().contains("/usb") {
            return true;
        }
    }

    // 3. `/sys/block/<parent>` symlink itself points under `/sys/devices/.../usb...`
    if let Ok(target) = std::fs::read_link(&sys_block) {
        if target.to_string_lossy().to_ascii_lowercase().contains("/usb") {
            return true;
        }
    }
    if let Ok(canon) = std::fs::canonicalize(&sys_block) {
        if canon.to_string_lossy().to_ascii_lowercase().contains("/usb") {
            return true;
        }
    }

    // 4. Follow `/sys/block/<dm>/slaves/` (e.g., LUKS/dm-crypt on a USB partition):
    //    Require ALL backing slaves to resolve to removable/USB block devices.
    let slaves_dir = sys_block.join("slaves");
    if let Ok(entries) = std::fs::read_dir(&slaves_dir) {
        let mut slave_parents = Vec::new();
        for entry_res in entries {
            let Ok(entry) = entry_res else {
                return false;
            };
            let slave_name = entry.file_name().to_string_lossy().into_owned();
            let Some(slave_parent) = linux_parent_block_device(&format!("/dev/{}", slave_name)) else {
                return false;
            };
            slave_parents.push(slave_parent);
        }
        if !slave_parents.is_empty() {
            return slave_parents.iter().all(|sp| {
                is_linux_block_removable_or_usb_in(sys_block_root, sp, depth + 1, visited)
            });
        }
    }

    false
}

#[cfg(target_os = "linux")]
fn discover_linux_usbs() -> Vec<MountedUsbInfo> {
    let Ok(proc_mounts) = std::fs::read_to_string("/proc/mounts") else {
        return Vec::new();
    };
    let candidates = parse_linux_proc_mounts(&proc_mounts);
    let mut seen = HashSet::new();
    let mut out = Vec::new();

    for cand in candidates {
        let resolved_dev = std::fs::canonicalize(&cand.device)
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|_| cand.device.clone());
        let Some(parent_block) = linux_parent_block_device(&resolved_dev) else {
            continue;
        };
        if !is_linux_block_removable_or_usb(&parent_block) {
            continue;
        }

        let mp_path = Path::new(&cand.mount_point);
        if !mp_path.is_dir() {
            continue;
        }

        let key = normalize_mount_key(&cand.mount_point);
        if !seen.insert(key) {
            continue;
        }

        let label = mp_path
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "USB".to_string());
        let sealed = is_vault_sealed(mp_path);

        out.push(MountedUsbInfo {
            mount_path: cand.mount_point,
            label,
            filesystem: normalize_linux_fs_label(&cand.filesystem),
            total_bytes: None,
            free_bytes: None,
            removable: true,
            sealed,
            platform: "linux".to_string(),
        });
    }

    out.sort_by(|a, b| a.mount_path.cmp(&b.mount_path));
    out
}

#[cfg(target_os = "macos")]
fn discover_macos_usbs() -> Vec<MountedUsbInfo> {
    const SKIPPED_MACOS_VOLUMES: &[&str] = &[
        "macintosh hd",
        "macintosh hd - data",
        "recovery",
        "preboot",
        "vm",
        "update",
    ];

    let Ok(entries) = std::fs::read_dir("/Volumes") else {
        return Vec::new();
    };

    let mut out = Vec::new();
    for entry_res in entries {
        let Ok(entry) = entry_res else {
            continue;
        };
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.')
            || SKIPPED_MACOS_VOLUMES
                .iter()
                .any(|&skip| name.eq_ignore_ascii_case(skip))
        {
            continue;
        }

        // Skip root symlink (e.g. /Volumes/Macintosh HD -> /)
        if let Ok(target) = std::fs::read_link(&path) {
            if target == Path::new("/") {
                continue;
            }
        }
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            continue;
        }

        let mount_str = path.to_string_lossy().into_owned();
        let mut label = name.clone();
        let mut filesystem = "unknown".to_string();
        let mut total_bytes = None;
        let mut free_bytes = None;

        match std::process::Command::new("/usr/sbin/diskutil")
            .args(["info", &mount_str])
            .output()
        {
            Ok(output) if output.status.success() => {
                let stdout = String::from_utf8_lossy(&output.stdout);
                if !is_macos_external_volume_info(&stdout) {
                    continue;
                }
                let (d_label, d_fs, d_total, d_free) = parse_macos_diskutil_metadata(&stdout);
                if let Some(l) = d_label {
                    label = l;
                }
                if let Some(f) = d_fs {
                    filesystem = f;
                }
                total_bytes = d_total;
                free_bytes = d_free;
            }
            Ok(_) | Err(_) => {
                // Fail closed if `/usr/sbin/diskutil` returns an error or cannot be executed
                continue;
            }
        }

        out.push(MountedUsbInfo {
            mount_path: mount_str,
            label,
            filesystem,
            total_bytes,
            free_bytes,
            removable: true,
            sealed: is_vault_sealed(&path),
            platform: "macos".to_string(),
        });
    }

    out.sort_by(|a, b| a.mount_path.cmp(&b.mount_path));
    out
}

#[cfg(windows)]
fn is_windows_fixed_drive_usb_bus(letter: char) -> bool {
    use std::ffi::c_void;
    use std::mem::{size_of, zeroed};
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        BusTypeUsb, CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE,
        IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::Ioctl::{
        PropertyStandardQuery, StorageDeviceProperty, IOCTL_STORAGE_QUERY_PROPERTY,
        STORAGE_DEVICE_DESCRIPTOR, STORAGE_PROPERTY_QUERY, VOLUME_DISK_EXTENTS,
    };
    use windows_sys::Win32::System::IO::DeviceIoControl;

    struct Owned(HANDLE);
    impl Drop for Owned {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    let wide = |s: &str| -> Vec<u16> {
        std::ffi::OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    };

    let vol_w = wide(&format!("\\\\.\\{}:", letter.to_ascii_uppercase()));
    let vol_h = unsafe {
        CreateFileW(
            vol_w.as_ptr(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            null(),
            OPEN_EXISTING,
            0,
            null_mut(),
        )
    };
    if vol_h == INVALID_HANDLE_VALUE || vol_h.is_null() {
        return false;
    }
    let _vol_guard = Owned(vol_h);

    let mut extents: VOLUME_DISK_EXTENTS = unsafe { zeroed() };
    let mut bytes_ret = 0u32;
    let ok = unsafe {
        DeviceIoControl(
            vol_h,
            IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS,
            null(),
            0,
            &mut extents as *mut _ as *mut c_void,
            size_of::<VOLUME_DISK_EXTENTS>() as u32,
            &mut bytes_ret,
            null_mut(),
        )
    };
    if ok == 0 || extents.NumberOfDiskExtents == 0 {
        return false;
    }
    let disk_num = extents.Extents[0].DiskNumber;

    let disk_w = wide(&format!("\\\\.\\PhysicalDrive{}", disk_num));
    let disk_h = unsafe {
        CreateFileW(
            disk_w.as_ptr(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            null(),
            OPEN_EXISTING,
            0,
            null_mut(),
        )
    };
    if disk_h == INVALID_HANDLE_VALUE || disk_h.is_null() {
        return false;
    }
    let _disk_guard = Owned(disk_h);

    let query = STORAGE_PROPERTY_QUERY {
        PropertyId: StorageDeviceProperty,
        QueryType: PropertyStandardQuery,
        AdditionalParameters: [0],
    };
    let mut out_buf = vec![0u64; 4096 / size_of::<u64>()];
    let mut ret = 0u32;
    let q_ok = unsafe {
        DeviceIoControl(
            disk_h,
            IOCTL_STORAGE_QUERY_PROPERTY,
            &query as *const _ as *const c_void,
            size_of::<STORAGE_PROPERTY_QUERY>() as u32,
            out_buf.as_mut_ptr() as *mut c_void,
            (out_buf.len() * size_of::<u64>()) as u32,
            &mut ret,
            null_mut(),
        )
    };
    if q_ok == 0 || (ret as usize) < size_of::<STORAGE_DEVICE_DESCRIPTOR>() {
        return false;
    }

    let desc = unsafe { std::ptr::read_unaligned(out_buf.as_ptr() as *const STORAGE_DEVICE_DESCRIPTOR) };
    desc.BusType == BusTypeUsb
}

#[cfg(windows)]
fn discover_windows_usbs() -> Vec<MountedUsbInfo> {
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::null_mut;
    use windows_sys::Win32::Foundation::MAX_PATH;
    use windows_sys::Win32::Storage::FileSystem::{
        GetDiskFreeSpaceExW, GetDriveTypeW, GetFileAttributesW, GetLogicalDriveStringsW,
        GetVolumeInformationW, INVALID_FILE_ATTRIBUTES,
    };
    use windows_sys::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;

    const DRIVE_REMOVABLE: u32 = 2;
    const DRIVE_FIXED: u32 = 3;

    let windows_drive = {
        let mut sys_buf = vec![0u16; MAX_PATH as usize];
        let mut sys_len = unsafe { GetSystemWindowsDirectoryW(sys_buf.as_mut_ptr(), sys_buf.len() as u32) };
        if sys_len as usize > sys_buf.len() {
            sys_buf.resize(sys_len as usize + 1, 0u16);
            sys_len = unsafe { GetSystemWindowsDirectoryW(sys_buf.as_mut_ptr(), sys_buf.len() as u32) };
        }
        let usable = (sys_len as usize).min(sys_buf.len());
        let s = String::from_utf16_lossy(&sys_buf[..usable]);
        s.chars().next().map(|c| c.to_ascii_uppercase()).unwrap_or('C')
    };

    let mut buf = vec![0u16; 512];
    let mut len = unsafe { GetLogicalDriveStringsW(buf.len() as u32, buf.as_mut_ptr()) };
    if len == 0 {
        return Vec::new();
    }
    if len as usize >= buf.len() {
        buf.resize(len as usize + 2, 0u16);
        len = unsafe { GetLogicalDriveStringsW(buf.len() as u32, buf.as_mut_ptr()) };
        if len == 0 {
            return Vec::new();
        }
    }

    let valid_slice = &buf[..(len as usize).min(buf.len())];
    let mut out = Vec::new();

    for wide_entry in valid_slice.split(|&ch| ch == 0) {
        if wide_entry.is_empty() {
            continue;
        }
        let mut wide_z = Vec::with_capacity(wide_entry.len() + 1);
        wide_z.extend_from_slice(wide_entry);
        wide_z.push(0);

        let drive_type = unsafe { GetDriveTypeW(wide_z.as_ptr()) };
        if drive_type != DRIVE_REMOVABLE && drive_type != DRIVE_FIXED {
            continue;
        }

        let mount_path = String::from_utf16_lossy(wide_entry);
        let Some(letter) = mount_path.chars().next().map(|c| c.to_ascii_uppercase()) else {
            continue;
        };
        // Never enumerate legacy floppy A:\ / B:\, OS C:\, or actual Windows system drive
        if matches!(letter, 'A' | 'B' | 'C') || letter == windows_drive {
            continue;
        }

        // Skip any volume containing OS boot/kernel/pagefile markers
        let has_marker = |sub: &str| -> bool {
            let p: Vec<u16> = std::ffi::OsStr::new(&format!("{}:\\{}", letter, sub))
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();
            unsafe { GetFileAttributesW(p.as_ptr()) != INVALID_FILE_ATTRIBUTES }
        };
        if has_marker("Windows\\System32\\ntoskrnl.exe")
            || has_marker("EFI\\Microsoft\\Boot\\bootmgfw.efi")
            || has_marker("pagefile.sys")
            || has_marker("hiberfil.sys")
        {
            continue;
        }

        // For DRIVE_FIXED volumes (external USB SSDs / UASP flash), require confirmed BusTypeUsb
        if drive_type == DRIVE_FIXED && !is_windows_fixed_drive_usb_bus(letter) {
            continue;
        }

        let mut vol_name = [0u16; 261];
        let mut fs_name = [0u16; 65];
        let vol_ok = unsafe {
            GetVolumeInformationW(
                wide_z.as_ptr(),
                vol_name.as_mut_ptr(),
                vol_name.len() as u32,
                null_mut(),
                null_mut(),
                null_mut(),
                fs_name.as_mut_ptr(),
                fs_name.len() as u32,
            )
        };

        let mut free_avail: u64 = 0;
        let mut total: u64 = 0;
        let mut total_free: u64 = 0;
        let space_ok = unsafe {
            GetDiskFreeSpaceExW(
                wide_z.as_ptr(),
                &mut free_avail,
                &mut total,
                &mut total_free,
            )
        };

        // Skip empty removable card-reader slots with no mounted media
        if vol_ok == 0 && space_ok == 0 {
            continue;
        }

        let label = if vol_ok != 0 {
            let end = vol_name
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(vol_name.len());
            let decoded = String::from_utf16_lossy(&vol_name[..end]).trim().to_string();
            if decoded.is_empty() {
                format!("USB ({})", mount_path.trim_end_matches('\\'))
            } else {
                decoded
            }
        } else {
            format!("USB ({})", mount_path.trim_end_matches('\\'))
        };

        let filesystem = if vol_ok != 0 {
            let end = fs_name
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(fs_name.len());
            let decoded = String::from_utf16_lossy(&fs_name[..end]).trim().to_string();
            if decoded.is_empty() {
                "unknown".to_string()
            } else {
                decoded
            }
        } else {
            "unknown".to_string()
        };

        let (total_bytes, free_bytes) = if space_ok != 0 {
            (Some(total), Some(free_avail))
        } else {
            (None, None)
        };

        let sealed = is_vault_sealed(Path::new(&mount_path));

        out.push(MountedUsbInfo {
            mount_path,
            label,
            filesystem,
            total_bytes,
            free_bytes,
            removable: true,
            sealed,
            platform: "windows".to_string(),
        });
    }

    out.sort_by(|a, b| a.mount_path.cmp(&b.mount_path));
    out
}
