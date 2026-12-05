//! Tamper-evident append-only hash-chained JSONL audit logger (`prev_hash` -> `entry_hash = SHA256(...)`).

use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

use chrono::{SecondsFormat, Utc};
use serde::{Deserialize, Serialize};

use crate::manifest::sha256_hex;
use crate::TOOL_VERSION;

pub const GENESIS_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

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

        let mut last_sequence = 0u64;
        let mut last_hash = GENESIS_HASH.to_string();

        if path_buf.exists() {
            let (_count, seq, hash) = verify_chain_internal(&path_buf)?;
            last_sequence = seq;
            last_hash = hash;
        }

        // Verify appendability immediately (catches read-only directory / file permissions)
        OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path_buf)
            .map_err(|e| {
                format!(
                    "Không thể mở tệp nhật ký kiểm toán '{}' để ghi nối tiếp: {}",
                    path_buf.display(),
                    e
                )
            })?;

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
        let sequence = self.last_sequence + 1;
        let timestamp_utc = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
        let prev_hash = self.last_hash.clone();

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

        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .map_err(|e| {
                format!(
                    "Không thể ghi vào tệp nhật ký kiểm toán '{}': {}",
                    self.path.display(),
                    e
                )
            })?;

        writeln!(file, "{}", line).map_err(|e| format!("Lỗi ghi dòng nhật ký kiểm toán: {}", e))?;
        file.sync_data()
            .map_err(|e| format!("Lỗi đồng bộ (flush) tệp nhật ký kiểm toán: {}", e))?;

        self.last_sequence = entry.sequence;
        self.last_hash = entry.entry_hash.clone();
        Ok(entry)
    }
}

fn verify_chain_internal(path: &Path) -> Result<(usize, u64, String), String> {
    let file = fs::File::open(path).map_err(|e| {
        format!(
            "Không thể mở tệp nhật ký kiểm toán '{}' để kiểm tra toàn vẹn: {}",
            path.display(),
            e
        )
    })?;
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
