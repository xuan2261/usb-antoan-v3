//! Tamper-evident append-only hash-chained JSONL audit logger (`prev_hash` -> `entry_hash = SHA256(...)`).

use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
#[cfg(unix)]
use std::os::unix::io::AsRawFd;
#[cfg(windows)]
use std::os::windows::io::AsRawHandle;

use chrono::{SecondsFormat, Utc};
use serde::{Deserialize, Serialize};

use crate::manifest::sha256_hex;
use crate::TOOL_VERSION;

pub const GENESIS_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

#[cfg(unix)]
pub fn unix_o_nofollow_flag() -> i32 {
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "m68k"
        )
    ))]
    {
        0x8000
    }
    #[cfg(all(
        target_os = "linux",
        not(any(
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "m68k"
        ))
    ))]
    {
        0x20000
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly"
    ))]
    {
        0x0100
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly"
    )))]
    {
        0
    }
}

#[cfg(unix)]
mod os_lock {
    use super::*;

    const LOCK_EX: std::ffi::c_int = 2;
    const LOCK_UN: std::ffi::c_int = 8;

    unsafe extern "C" {
        fn flock(fd: std::ffi::c_int, operation: std::ffi::c_int) -> std::ffi::c_int;
    }

    pub(super) struct AuditFileLock {
        file: File,
    }

    impl AuditFileLock {
        pub(super) fn acquire_exclusive(file: File) -> Result<Self, String> {
            let fd = file.as_raw_fd();
            loop {
                let rc = unsafe { flock(fd, LOCK_EX) };
                if rc == 0 {
                    return Ok(Self { file });
                }
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(4) {
                    // EINTR: retry
                    continue;
                }
                return Err(format!("Không thể khóa độc quyền (flock) nhật ký kiểm toán: {}", err));
            }
        }

        pub(super) fn file_mut(&mut self) -> &mut File {
            &mut self.file
        }
    }

    impl Drop for AuditFileLock {
        fn drop(&mut self) {
            unsafe {
                let _ = flock(self.file.as_raw_fd(), LOCK_UN);
            }
        }
    }
}

#[cfg(windows)]
mod os_lock {
    use super::*;
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::Storage::FileSystem::{
        LockFileEx, UnlockFileEx, LOCKFILE_EXCLUSIVE_LOCK,
    };
    use windows_sys::Win32::System::IO::OVERLAPPED;

    pub(super) struct AuditFileLock {
        file: File,
    }

    impl AuditFileLock {
        pub(super) fn acquire_exclusive(file: File) -> Result<Self, String> {
            let handle = file.as_raw_handle() as HANDLE;
            let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
            let ok = unsafe {
                LockFileEx(
                    handle,
                    LOCKFILE_EXCLUSIVE_LOCK,
                    0,
                    u32::MAX,
                    u32::MAX,
                    &mut overlapped,
                )
            };
            if ok == 0 {
                return Err(format!(
                    "Không thể khóa độc quyền (LockFileEx) nhật ký kiểm toán: {}",
                    std::io::Error::last_os_error()
                ));
            }
            Ok(Self { file })
        }

        pub(super) fn file_mut(&mut self) -> &mut File {
            &mut self.file
        }
    }

    impl Drop for AuditFileLock {
        fn drop(&mut self) {
            let handle = self.file.as_raw_handle() as HANDLE;
            let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
            unsafe {
                let _ = UnlockFileEx(handle, 0, u32::MAX, u32::MAX, &mut overlapped);
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    pub sequence: u64,
    pub timestamp_utc: String,
    pub event_id: String,
    pub tool_version: String,
    pub operator_id: String,
    pub workstation: String,
    pub drive_letter: char,
    pub usb_serial_sha256: String,
    pub outcome: String, // "PASS" | "FAIL" | "TAMPERED" | "DRY_RUN"
    pub error_code: Option<String>,
    pub detail: String,
    pub prev_hash: String,
    pub entry_hash: String,
}

#[derive(Serialize)]
struct AuditHashPayload<'a> {
    sequence: u64,
    timestamp_utc: &'a str,
    event_id: &'a str,
    tool_version: &'a str,
    operator_id: &'a str,
    workstation: &'a str,
    drive_letter: char,
    usb_serial_sha256: &'a str,
    outcome: &'a str,
    error_code: Option<&'a str>,
    detail: &'a str,
    prev_hash: &'a str,
}

fn compute_entry_hash(entry: &AuditEntry) -> Result<String, String> {
    let payload = AuditHashPayload {
        sequence: entry.sequence,
        timestamp_utc: &entry.timestamp_utc,
        event_id: &entry.event_id,
        tool_version: &entry.tool_version,
        operator_id: &entry.operator_id,
        workstation: &entry.workstation,
        drive_letter: entry.drive_letter,
        usb_serial_sha256: &entry.usb_serial_sha256,
        outcome: &entry.outcome,
        error_code: entry.error_code.as_deref(),
        detail: &entry.detail,
        prev_hash: &entry.prev_hash,
    };
    let bytes =
        serde_json::to_vec(&payload).map_err(|e| format!("Lỗi tính băm nhật ký kiểm toán: {}", e))?;
    Ok(sha256_hex(&bytes))
}

fn reject_if_symlink(path: &Path) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "Từ chối mở nhật ký kiểm toán '{}': đường dẫn là liên kết tượng trưng (symlink).",
                path.display()
            ));
        }
    }
    Ok(())
}

fn open_audit_rw_locked(path: &Path) -> Result<File, String> {
    reject_if_symlink(path)?;

    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        opts.mode(0o600).custom_flags(unix_o_nofollow_flag());
    }

    let file = opts.open(path).map_err(|e| {
        format!(
            "Không thể mở tệp nhật ký kiểm toán '{}': {}",
            path.display(),
            e
        )
    })?;

    #[cfg(unix)]
    {
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| {
                format!(
                    "Không thể đặt quyền 0600 cho tệp nhật ký kiểm toán '{}': {}",
                    path.display(),
                    e
                )
            })?;
    }

    Ok(file)
}

pub struct AuditLogger {
    path: PathBuf,
    last_sequence: u64,
    last_hash: String,
}

impl AuditLogger {
    /// Open or create an append-only hash-chained JSONL audit log.
    ///
    /// Fails closed if an existing log fails hash-chain verification or if the target
    /// directory/file cannot be opened for append.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, String> {
        let path_buf = path.as_ref().to_path_buf();
        if let Some(parent) = path_buf.parent() {
            if !parent.as_os_str().is_empty() && !parent.exists() {
                fs::create_dir_all(parent).map_err(|e| {
                    format!(
                        "Không thể tạo thư mục lưu nhật ký kiểm toán '{}': {}",
                        parent.display(),
                        e
                    )
                })?;
            }
        }

        let file = open_audit_rw_locked(&path_buf)?;
        let mut locked = os_lock::AuditFileLock::acquire_exclusive(file)?;
        let (_count, last_sequence, last_hash) = verify_chain_from_file(locked.file_mut())?;

        Ok(Self {
            path: path_buf,
            last_sequence,
            last_hash,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn append(
        &mut self,
        event_id: &str,
        operator_id: &str,
        workstation: &str,
        drive_letter: char,
        usb_serial_sha256: &str,
        outcome: &str,
        error_code: Option<&str>,
        detail: &str,
    ) -> Result<AuditEntry, String> {
        let file = open_audit_rw_locked(&self.path)?;
        let mut locked = os_lock::AuditFileLock::acquire_exclusive(file)?;

        let (tail_seq, tail_hash, needs_leading_newline) =
            read_and_verify_tail(locked.file_mut(), self.last_sequence)?;

        let sequence = tail_seq + 1;
        let timestamp_utc = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
        let prev_hash = tail_hash;

        let mut entry = AuditEntry {
            sequence,
            timestamp_utc,
            event_id: event_id.to_string(),
            tool_version: TOOL_VERSION.to_string(),
            operator_id: operator_id.to_string(),
            workstation: workstation.to_string(),
            drive_letter: drive_letter.to_ascii_uppercase(),
            usb_serial_sha256: usb_serial_sha256.to_string(),
            outcome: outcome.to_string(),
            error_code: error_code.map(|s| s.to_string()),
            detail: detail.to_string(),
            prev_hash,
            entry_hash: String::new(),
        };
        entry.entry_hash = compute_entry_hash(&entry)?;

        let line = serde_json::to_string(&entry)
            .map_err(|e| format!("Lỗi tuần tự hóa bản ghi kiểm toán: {}", e))?;

        let f = locked.file_mut();
        f.seek(SeekFrom::End(0))
            .map_err(|e| format!("Lỗi định vị cuối tệp nhật ký kiểm toán: {}", e))?;
        if needs_leading_newline {
            f.write_all(b"\n")
                .map_err(|e| format!("Lỗi ghi ký tự xuống dòng nhật ký kiểm toán: {}", e))?;
        }
        writeln!(f, "{}", line).map_err(|e| format!("Lỗi ghi dòng nhật ký kiểm toán: {}", e))?;
        f.sync_data()
            .map_err(|e| format!("Lỗi đồng bộ (flush) tệp nhật ký kiểm toán: {}", e))?;

        self.last_sequence = entry.sequence;
        self.last_hash = entry.entry_hash.clone();
        Ok(entry)
    }
}

fn read_and_verify_tail(file: &mut File, min_expected_seq: u64) -> Result<(u64, String, bool), String> {
    let file_len = file
        .metadata()
        .map_err(|e| format!("Lỗi đọc kích thước nhật ký kiểm toán: {}", e))?
        .len();

    if file_len == 0 {
        if min_expected_seq > 0 {
            return Err(
                "Nhật ký kiểm toán đã bị cắt rỗng bất thường — từ chối ghi nối tiếp.".to_string(),
            );
        }
        return Ok((0, GENESIS_HASH.to_string(), false));
    }

    const TAIL_WINDOW: u64 = 64 * 1024;
    let start_pos = file_len.saturating_sub(TAIL_WINDOW);
    file.seek(SeekFrom::Start(start_pos))
        .map_err(|e| format!("Lỗi đọc phần cuối nhật ký kiểm toán: {}", e))?;
    let mut tail_bytes = Vec::new();
    file.read_to_end(&mut tail_bytes)
        .map_err(|e| format!("Lỗi đọc dữ liệu phần cuối nhật ký kiểm toán: {}", e))?;

    let needs_leading_newline = tail_bytes.last().copied() != Some(b'\n');

    // If the window started in the middle of a complete line, skip the partial first line;
    // if no newline exists in the window while `start_pos > 0`, fall back to full chain read.
    let tail_text_slice = if start_pos > 0 {
        if let Some(first_nl) = tail_bytes.iter().position(|&b| b == b'\n') {
            &tail_bytes[first_nl + 1..]
        } else {
            let (_count, seq, hash) = verify_chain_from_file(file)?;
            if seq < min_expected_seq {
                return Err(format!(
                    "Nhật ký kiểm toán bị thu ngắn trái phép (sequence={} < kỳ vọng {}).",
                    seq, min_expected_seq
                ));
            }
            return Ok((seq, hash, needs_leading_newline));
        }
    } else {
        &tail_bytes[..]
    };

    let text = std::str::from_utf8(tail_text_slice).map_err(|e| {
        format!(
            "Phần cuối nhật ký kiểm toán chứa dữ liệu UTF-8 không hợp lệ: {}",
            e
        )
    })?;
    let last_line = text
        .lines()
        .rev()
        .find(|l| !l.trim().is_empty());

    let Some(line) = last_line else {
        let (_count, seq, hash) = verify_chain_from_file(file)?;
        if seq < min_expected_seq {
            return Err(format!(
                "Nhật ký kiểm toán bị thu ngắn trái phép (sequence={} < kỳ vọng {}).",
                seq, min_expected_seq
            ));
        }
        return Ok((seq, hash, needs_leading_newline));
    };

    let entry: AuditEntry = serde_json::from_str(line).map_err(|e| {
        format!(
            "Bản ghi cuối của nhật ký kiểm toán bị hỏng JSON (nghi ngờ can thiệp): {}",
            e
        )
    })?;
    let recomputed = compute_entry_hash(&entry)?;
    if entry.entry_hash != recomputed {
        return Err(format!(
            "PHÁT HIỆN SỬA ĐỔI BẢN GHI CUỐI (entry_hash mismatch) tại sequence={}.",
            entry.sequence
        ));
    }
    if entry.sequence < min_expected_seq {
        return Err(format!(
            "Nhật ký kiểm toán bị thu ngắn hoặc xóa bản ghi (sequence={} < kỳ vọng {}).",
            entry.sequence, min_expected_seq
        ));
    }

    Ok((entry.sequence, entry.entry_hash, needs_leading_newline))
}

fn verify_chain_from_file(file: &mut File) -> Result<(usize, u64, String), String> {
    file.seek(SeekFrom::Start(0))
        .map_err(|e| format!("Lỗi định vị đầu tệp nhật ký kiểm toán: {}", e))?;
    let reader = BufReader::new(file);

    let mut count = 0usize;
    let mut expected_seq = 1u64;
    let mut expected_prev_hash = GENESIS_HASH.to_string();

    for (line_idx, line_res) in reader.lines().enumerate() {
        let line = line_res
            .map_err(|e| format!("Lỗi đọc dòng {} trong nhật ký kiểm toán: {}", line_idx + 1, e))?;
        if line.trim().is_empty() {
            continue;
        }
        let entry: AuditEntry = serde_json::from_str(&line).map_err(|e| {
            format!(
                "Bản ghi kiểm toán tại dòng {} bị hỏng JSON (nghi ngờ can thiệp): {}",
                line_idx + 1,
                e
            )
        })?;

        if entry.sequence != expected_seq {
            return Err(format!(
                "Đứt gãy số thứ tự nhật ký tại dòng {}: kỳ vọng sequence={}, thực tế={} (nghi ngờ xóa/chèn bản ghi).",
                line_idx + 1,
                expected_seq,
                entry.sequence
            ));
        }

        if entry.prev_hash != expected_prev_hash {
            return Err(format!(
                "Đứt gãy chuỗi băm (prev_hash mismatch) tại sequence={}: kỳ vọng {}, thực tế {}.",
                entry.sequence, expected_prev_hash, entry.prev_hash
            ));
        }

        let recomputed = compute_entry_hash(&entry)?;
        if entry.entry_hash != recomputed {
            return Err(format!(
                "PHÁT HIỆN SỬA ĐỔI NHẬT KÝ (entry_hash mismatch) tại sequence={}: giá trị lưu {}, giá trị tính lại {}.",
                entry.sequence, entry.entry_hash, recomputed
            ));
        }

        expected_prev_hash = entry.entry_hash;
        expected_seq += 1;
        count += 1;
    }

    Ok((count, expected_seq - 1, expected_prev_hash))
}

fn verify_chain_internal(path: &Path) -> Result<(usize, u64, String), String> {
    reject_if_symlink(path)?;
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        opts.custom_flags(unix_o_nofollow_flag());
    }
    let mut file = opts.open(path).map_err(|e| {
        format!(
            "Không thể mở tệp nhật ký kiểm toán '{}' để kiểm tra toàn vẹn: {}",
            path.display(),
            e
        )
    })?;
    verify_chain_from_file(&mut file)
}

/// Verify the complete SHA-256 hash chain of a JSONL audit log.
/// Returns `Ok(entry_count)` if intact, or `Err(reason)` if any line was altered, deleted, or reordered.
pub fn verify_audit_chain(path: impl AsRef<Path>) -> Result<usize, String> {
    let (count, _, _) = verify_chain_internal(path.as_ref())?;
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn audit_chain_detects_single_char_tampering() {
        let dir = tempdir().unwrap();
        let log_path = dir.path().join("audit.jsonl");

        let mut logger = AuditLogger::open(&log_path).unwrap();
        logger
            .append("PROV_1", "OP1", "WS1", 'E', "abc", "PASS", None, "ok 1")
            .unwrap();
        logger
            .append("PROV_2", "OP1", "WS1", 'E', "abc", "FAIL", Some("ERR-07"), "locked")
            .unwrap();

        assert_eq!(verify_audit_chain(&log_path).unwrap(), 2);

        // Tamper 1 character in first record
        let content = fs::read_to_string(&log_path).unwrap();
        let tampered = content.replacen("ok 1", "ok 9", 1);
        fs::write(&log_path, tampered).unwrap();

        assert!(verify_audit_chain(&log_path).is_err());
    }
}
