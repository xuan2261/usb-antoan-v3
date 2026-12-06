//! Atomic fail-closed 9-stage `ProvisionPipeline` and read-only `VerifyEngine`
//! (runnable without Administrator privileges).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::Instant;

use chrono::{SecondsFormat, Utc};

use crate::acl::{
    build_canonical_acl_matrix, contains_orphan_local_sid, verify_sddl_matches,
};
use crate::audit::AuditLogger;
use crate::backend::SystemBackend;
use crate::manifest::{
    generate_ed25519_keypair, sha256_hex, sign_manifest, verify_manifest_signature, UsbManifest,
};
use crate::model::{
    CoreError, ErrorCode, ProvisionProfile, ProvisionRequest, ProvisionResult, StageId,
    StageProgress, VerifyCheckItem, VerifyReport, VerifyStatus,
};
use crate::safety::{evaluate_drive_safety, DriveSafetyVerdict, SafetyPolicy};
use crate::validation::{
    validate_confirmation_drive, validate_data_dir_name, validate_volume_label,
};
use crate::{MANIFEST_FILENAME, MANIFEST_SIG_FILENAME, TOOL_VERSION};

/// Minimal valid 16x16 ICO payload embedded when `include_autorun_icon == true`
/// (avoids external file dependency on clean air-gapped stations).
const MINIMAL_ICON_BYTES: &[u8] = &[
    0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x20, 0x00, 0x30, 0x00,
    0x00, 0x00, 0x16, 0x00, 0x00, 0x00, 0x28, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x02, 0x00,
    0x00, 0x00, 0x01, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x18, 0x62,
    0xB8, 0xFF, 0x00, 0x00, 0x00, 0x00,
];

pub struct ProvisionPipeline;

impl ProvisionPipeline {
    /// Execute the atomic, fail-closed USB An Toàn v3.3.5 provisioning state machine.
    ///
    /// Guarantees:
    /// - Never executes destructive disk operations before privilege check, input validation,
    ///   2-step drive confirmation, BitLocker Recovery Key guard, GUID/serial binding, and Safety Guard.
    /// - Hard-gates on post-format `NTFS` + `persistent_acls` (`ERR-09`) before creating directories/ACLs.
    /// - Requires mandatory `PostFlightAutoVerify` (`VerifyStatus::Pass`) before returning `Ok` (`ERR-14`).
    /// - Records both `PASS` and `FAIL` attempts to hash-chained JSONL audit log & OS Event Log.
    pub fn execute<F>(
        backend: &dyn SystemBackend,
        req: &ProvisionRequest,
        audit_log_path: Option<&Path>,
        mut on_progress: F,
    ) -> Result<ProvisionResult, CoreError>
    where
        F: FnMut(StageProgress),
    {
        let started = Instant::now();
        let target_letter = req.target_drive_letter.to_ascii_uppercase();
        let fallback_serial_hash = sha256_hex(req.expected_serial.trim().as_bytes());

        // Helper closure to record failure into audit log + OS Event Log before returning Err
        let record_failure = |err: CoreError, serial_hash: &str| -> CoreError {
            if !req.dry_run {
                let _ = backend.write_os_event_log(
                    "USBAT_PROVISION_FAIL",
                    "ERROR",
                    &format!(
                        "[{}] stage={:?} drive={}: msg={}",
                        err.code.as_str(),
                        err.stage,
                        target_letter,
                        err.message_vi
                    ),
                );
                if let Some(path) = audit_log_path {
                    if let Ok(mut logger) = AuditLogger::open(path) {
                        let _ = logger.append(
                            "USBAT_PROVISION_FAIL",
                            &req.operator_id,
                            &req.workstation_name,
                            target_letter,
                            serial_hash,
                            "FAIL",
                            Some(err.code.as_str()),
                            &err.message_vi,
                        );
                    }
                }
            }
            err
        };

        // ---------------------------------------------------------------------
        // Stage 1: PreFlightPrivilege
        // ---------------------------------------------------------------------
        on_progress(StageProgress {
            stage: StageId::PreFlightPrivilege,
            percent: 5,
            message_vi: "Kiểm tra đặc quyền quản trị (Administrator / UAC)...".to_string(),
        });

        match backend.is_elevated_admin() {
            Ok(true) => {}
            Ok(false) => {
                return Err(record_failure(
                    CoreError::new(
                        ErrorCode::Err01InsufficientPrivilege,
                        StageId::PreFlightPrivilege,
                        "Thiếu đặc quyền quản trị viên (Administrator) để định dạng và thiết lập NTFS ACL.",
                        "Nhấp chuột phải vào ứng dụng và chọn 'Run as administrator' (hoặc chạy từ Terminal quản trị). Chế độ Verify không cần quyền Admin.",
                    ),
                    &fallback_serial_hash,
                ));
            }
            Err(e) => {
                return Err(record_failure(
                    CoreError::new(
                        ErrorCode::Err01InsufficientPrivilege,
                        StageId::PreFlightPrivilege,
                        format!("Không thể xác minh đặc quyền hệ thống: {}", e),
                        "Khởi chạy lại ứng dụng với quyền Administrator.",
                    ),
                    &fallback_serial_hash,
                ));
            }
        }

        // ---------------------------------------------------------------------
        // Stage 2: InputValidation (strictly BEFORE any disk operation!)
        // ---------------------------------------------------------------------
        on_progress(StageProgress {
            stage: StageId::InputValidation,
            percent: 15,
            message_vi: "Kiểm tra hợp lệ đầu vào, xác nhận 2 bước và điều kiện BitLocker..."
                .to_string(),
        });

        if let Err(msg) =
            validate_confirmation_drive(req.target_drive_letter, req.confirmed_drive_letter)
        {
            return Err(record_failure(
                CoreError::new(
                    ErrorCode::Err04ConfirmationMismatch,
                    StageId::InputValidation,
                    msg,
                    "Nhập chính xác ký tự ổ đĩa USB đích cần xóa ở bước xác nhận 2 bước.",
                ),
                &fallback_serial_hash,
            ));
        }

        if let Err(msg) = validate_volume_label(&req.volume_label) {
            return Err(record_failure(
                CoreError::new(
                    ErrorCode::Err02InvalidInput,
                    StageId::InputValidation,
                    msg,
                    "Nhập nhãn USB tối đa 32 ký tự, không để trống và không chứa ký tự đặc biệt/shell.",
                ),
                &fallback_serial_hash,
            ));
        }

        if let Err(msg) = validate_data_dir_name(&req.data_dir_name) {
            return Err(record_failure(
                CoreError::new(
                    ErrorCode::Err02InvalidInput,
                    StageId::InputValidation,
                    msg,
                    "Sử dụng nút tạo tự động DATA_XXXXXXXX hoặc nhập tên 3–32 ký tự ASCII [A-Za-z0-9_-], không trùng tên hệ thống.",
                ),
                &fallback_serial_hash,
            ));
        }

        // Pre-validate BitLocker Recovery Key Guard BEFORE touching disk!
        if let Some(ref bl) = req.bitlocker {
            if bl.enabled {
                if bl.passphrase.is_some() {
                    return Err(record_failure(
                        CoreError::new(
                            ErrorCode::Err13BitLockerRecoveryGuard,
                            StageId::InputValidation,
                            "Bảo vệ BitLocker To Go bằng passphrase tùy chọn qua API/CLI chưa được hỗ trợ tự động; hãy để trống passphrase để dùng Recovery Password 48 số.",
                            "Bỏ qua tùy chọn passphrase hoặc đặt mật khẩu bổ sung bằng giao diện BitLocker của Windows sau khi cấp phát.",
                        ),
                        &fallback_serial_hash,
                    ));
                }

                let saved_path_trimmed = bl
                    .recovery_key_saved_path
                    .as_deref()
                    .map(str::trim)
                    .unwrap_or("");
                let valid_last4 = bl
                    .recovery_key_confirmed_last4
                    .as_deref()
                    .map(|s| {
                        let t = s.trim();
                        t.len() == 4 && t.chars().all(|c| c.is_ascii_alphanumeric())
                    })
                    .unwrap_or(false);

                if saved_path_trimmed.is_empty() || !valid_last4 {
                    return Err(record_failure(
                        CoreError::new(
                            ErrorCode::Err13BitLockerRecoveryGuard,
                            StageId::InputValidation,
                            "Bật BitLocker To Go nhưng thiếu đường dẫn lưu hoặc xác nhận 4 ký tự cuối của Recovery Key.",
                            "Bắt buộc lưu phiếu Recovery Key lên ổ máy trạm/hồ sơ quản trị (khác USB đích) và xác nhận 4 ký tự cuối trước khi mã hóa.",
                        ),
                        &fallback_serial_hash,
                    ));
                }

                if let Err(msg) = crate::backend::prevalidate_bitlocker_save_path(
                    saved_path_trimmed,
                    req.target_drive_letter,
                    !req.dry_run,
                ) {
                    return Err(record_failure(
                        CoreError::new(
                            ErrorCode::Err13BitLockerRecoveryGuard,
                            StageId::InputValidation,
                            msg,
                            "Chọn thư mục máy trạm hợp lệ, có quyền ghi và khác ổ USB đích để lưu BitLocker Recovery Key.",
                        ),
                        &fallback_serial_hash,
                    ));
                }
            }
        }

        // Pre-validate signing key format if explicitly supplied
        if let Some(ref key_hex) = req.signing_key_hex {
            let bad_key = hex::decode(key_hex.trim())
                .map(zeroize::Zeroizing::new)
                .map(|b| b.len() != 32)
                .unwrap_or(true);
            if bad_key {
                return Err(record_failure(
                    CoreError::new(
                        ErrorCode::Err12CryptoOrManifestFailed,
                        StageId::InputValidation,
                        "Khóa ký Ed25519 (signing_key_hex) không hợp lệ (yêu cầu đúng 64 ký tự hex / 32 byte).",
                        "Tạo lại cặp khóa bằng lệnh 'usbat-cli keygen' hoặc kiểm tra tệp khóa đơn vị.",
                    ),
                    &fallback_serial_hash,
                ));
            }
        }

        // ---------------------------------------------------------------------
        // Stage 3: DeviceSafetyGuard (GUID/Serial binding + Hardware Safety Policy)
        // Hold system-wide ProvisionerMutexGuard across Stages 3–9 on Windows.
        // ---------------------------------------------------------------------
        on_progress(StageProgress {
            stage: StageId::DeviceSafetyGuard,
            percent: 25,
            message_vi: format!(
                "Kiểm tra an toàn thiết bị [{}:] (BusType, Serial, Write-Protect)...",
                target_letter
            ),
        });

        let _provision_lock = if !req.dry_run {
            Some(backend.acquire_provision_lock().map_err(|desc| {
                let mut err = CoreError::new(
                    ErrorCode::Err07VolumeLockedByProcess,
                    StageId::DeviceSafetyGuard,
                    desc.clone(),
                    "Đóng tiến trình USB An Toàn khác đang thực thi rồi thử lại.",
                );
                err.locking_processes.push(crate::model::LockingProcess {
                    pid: 0,
                    name: "USBAnToan_v3".to_string(),
                    description: desc,
                });
                record_failure(err, &fallback_serial_hash)
            })?)
        } else {
            None
        };

        let drives = backend.enumerate_drives().map_err(|e| {
            record_failure(
                CoreError::new(
                    ErrorCode::Err05DeviceChangedOrMissing,
                    StageId::DeviceSafetyGuard,
                    format!("Không thể liệt kê danh sách ổ đĩa hệ thống: {}", e),
                    "Kiểm tra kết nối cổng USB và thử làm mới danh sách thiết bị.",
                ),
                &fallback_serial_hash,
            )
        })?;

        let Some(target_drive) = drives
            .into_iter()
            .find(|d| d.drive_letter.to_ascii_uppercase() == target_letter)
        else {
            return Err(record_failure(
                CoreError::new(
                    ErrorCode::Err05DeviceChangedOrMissing,
                    StageId::DeviceSafetyGuard,
                    format!(
                        "Không tìm thấy ổ đĩa [{}:] — USB có thể đã bị rút ra hoặc đổi ký tự ổ đĩa.",
                        target_letter
                    ),
                    "Cắm lại USB, bấm Làm mới danh sách và chọn lại thiết bị trước khi thực hiện.",
                ),
                &fallback_serial_hash,
            ));
        };

        let serial_sha256 = sha256_hex(target_drive.serial_number.trim().as_bytes());

        // Strict Device Swap Protection (SC-10): Volume GUID + Serial must match snapshot
        if !req.expected_volume_guid.trim().is_empty()
            && !target_drive
                .volume_guid
                .trim()
                .eq_ignore_ascii_case(req.expected_volume_guid.trim())
        {
            return Err(record_failure(
                CoreError::new(
                    ErrorCode::Err05DeviceChangedOrMissing,
                    StageId::DeviceSafetyGuard,
                    format!(
                        "Phát hiện thay đổi thiết bị tại [{}:]: Volume GUID không khớp (kỳ vọng '{}', thực tế '{}').",
                        target_letter, req.expected_volume_guid, target_drive.volume_guid
                    ),
                    "USB đã bị tráo đổi sau khi chọn. Làm mới danh sách và xác nhận lại thiết bị đích.",
                ),
                &serial_sha256,
            ));
        }

        if !req.expected_serial.trim().is_empty()
            && !target_drive
                .serial_number
                .trim()
                .eq_ignore_ascii_case(req.expected_serial.trim())
        {
            return Err(record_failure(
                CoreError::new(
                    ErrorCode::Err05DeviceChangedOrMissing,
                    StageId::DeviceSafetyGuard,
                    format!(
                        "Phát hiện thay đổi thiết bị tại [{}:]: Số Serial phần cứng không khớp (kỳ vọng '{}', thực tế '{}').",
                        target_letter, req.expected_serial, target_drive.serial_number
                    ),
                    "USB đã bị rút và cắm thiết bị khác vào cùng ký tự ổ đĩa. Làm mới và xác nhận lại.",
                ),
                &serial_sha256,
            ));
        }

        // Dedicated write-protect gate (ERR-06 / SC-15)
        if !target_drive.is_writable {
            return Err(record_failure(
                CoreError::new(
                    ErrorCode::Err06MediaWriteProtected,
                    StageId::DeviceSafetyGuard,
                    format!(
                        "USB [{}:] đang bị khóa chống ghi phần cứng (Write-Protected / lỗi chip nhớ NAND).",
                        target_letter
                    ),
                    "Kiểm tra công tắc gạt chống ghi vật lý (nếu có) hoặc thay thế USB bị hỏng NAND.",
                ),
                &serial_sha256,
            ));
        }

        let policy = SafetyPolicy {
            allow_fixed_usb_override: req.allow_fixed_usb_override,
            allow_lab_vhdx_bus: req.allow_lab_vhdx_bus,
            ..SafetyPolicy::default()
        };

        if let DriveSafetyVerdict::Blocked { reasons } = evaluate_drive_safety(&target_drive, &policy)
        {
            return Err(record_failure(
                CoreError::new(
                    ErrorCode::Err03UnsafeDriveBlocked,
                    StageId::DeviceSafetyGuard,
                    format!(
                        "Bị chặn bởi Pre-Flight Drive Safety Guard: {}",
                        reasons.join(" | ")
                    ),
                    "Chỉ chọn USB Flash cắm ngoài an toàn. Không bao giờ cấp phát lên ổ hệ thống, ổ nội bộ hoặc ổ cứng cơ quay HDD.",
                ),
                &serial_sha256,
            ));
        }

        // Handle Dry-Run cleanly without mutating USB
        if req.dry_run {
            on_progress(StageProgress {
                stage: StageId::CommitAuditLog,
                percent: 100,
                message_vi: format!(
                    "[DRY-RUN] Kiểm tra tiền điều kiện hoàn tất cho [{}:] — không thay đổi dữ liệu USB.",
                    target_letter
                ),
            });

            let mut audit_entry_hash = None;
            if let Some(path) = audit_log_path {
                let mut logger = AuditLogger::open(path).map_err(|e| {
                    CoreError::new(
                        ErrorCode::Err15AuditLogFailed,
                        StageId::CommitAuditLog,
                        e,
                        "Kiểm tra quyền ghi thư mục nhật ký kiểm toán.",
                    )
                })?;
                let entry = logger
                    .append(
                        "USBAT_PROVISION_DRY_RUN",
                        &req.operator_id,
                        &req.workstation_name,
                        target_letter,
                        &serial_sha256,
                        "DRY_RUN",
                        None,
                        &format!(
                            "dry-run ok: label={} data_dir={} profile={:?}",
                            req.volume_label, req.data_dir_name, req.profile
                        ),
                    )
                    .map_err(|e| {
                        CoreError::new(
                            ErrorCode::Err15AuditLogFailed,
                            StageId::CommitAuditLog,
                            e,
                            "Kiểm tra quyền ghi tệp nhật ký kiểm toán.",
                        )
                    })?;
                audit_entry_hash = Some(entry.entry_hash);
            }

            return Ok(ProvisionResult {
                success: true,
                dry_run: true,
                drive_letter: target_letter,
                volume_label: req.volume_label.clone(),
                data_dir_name: req.data_dir_name.clone(),
                profile: req.profile,
                format_mode: req.format_mode,
                elapsed_ms: started.elapsed().as_millis() as u64,
                manifest_sha256: None,
                verifying_key_hex: None,
                recovery_key_hint: None,
                verify_report: None,
                audit_entry_hash,
            });
        }

        // ---------------------------------------------------------------------
        // Stage 4: VolumeLockDismount (exclusive handle lock + Restart Manager)
        // ---------------------------------------------------------------------
        on_progress(StageProgress {
            stage: StageId::VolumeLockDismount,
            percent: 35,
            message_vi: format!("Giành khóa độc quyền và ngắt gắn kết ổ [{}:]...", target_letter),
        });

        if let Err(locking_processes) = backend.lock_and_dismount_volume(target_letter) {
            let proc_list = if locking_processes.is_empty() {
                "tiến trình hệ thống không xác định".to_string()
            } else {
                locking_processes
                    .iter()
                    .map(|p| format!("{} (PID {})", p.name, p.pid))
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            let mut err = CoreError::new(
                ErrorCode::Err07VolumeLockedByProcess,
                StageId::VolumeLockDismount,
                format!(
                    "Không thể khóa độc quyền ổ [{}:] — đang bị giữ bởi: {}.",
                    target_letter, proc_list
                ),
                format!(
                    "Đóng toàn bộ cửa sổ/tiến trình đang sử dụng ổ [{}:] ({}) rồi bấm Thử lại.",
                    target_letter, proc_list
                ),
            );
            err.locking_processes = locking_processes;
            return Err(record_failure(err, &serial_sha256));
        }

        // ---------------------------------------------------------------------
        // Stage 5: NativeNtfsFormat + Post-Format NTFS Hard Gate (SC-24!)
        // ---------------------------------------------------------------------
        on_progress(StageProgress {
            stage: StageId::NativeNtfsFormat,
            percent: 45,
            message_vi: format!(
                "Đang định dạng NTFS gốc cho [{}:] (chế độ {:?})...",
                target_letter, req.format_mode
            ),
        });

        let mut fmt_cb = |pct: u8| {
            let mapped = 45u8.saturating_add((pct.min(100) as u16 * 20 / 100) as u8);
            on_progress(StageProgress {
                stage: StageId::NativeNtfsFormat,
                percent: mapped,
                message_vi: format!("Đang định dạng NTFS [{}:]... {}%", target_letter, pct.min(100)),
            });
        };

        if let Err((win32_code, msg)) = backend.format_ntfs(
            target_letter,
            &req.volume_label,
            req.format_mode,
            &mut fmt_cb,
        ) {
            let mut err = CoreError::new(
                ErrorCode::Err08FormatFailed,
                StageId::NativeNtfsFormat,
                format!("Định dạng NTFS cho ổ [{}:] thất bại: {}", target_letter, msg),
                "Đảm bảo USB không bị rút ra, không bị chống ghi và thử lại. Nếu lỗi lặp lại, kiểm tra bad sector USB.",
            );
            err.win32_code = Some(win32_code);
            return Err(record_failure(err, &serial_sha256));
        }

        // MANDATORY HARD GATE (SC-24): Verify volume actually became NTFS with Persistent ACLs!
        let fs_info = backend.get_volume_fs_info(target_letter).map_err(|e| {
            record_failure(
                CoreError::new(
                    ErrorCode::Err09PostFormatNotNtfs,
                    StageId::NativeNtfsFormat,
                    format!(
                        "Không thể kiểm tra hệ thống tệp sau khi định dạng [{}:]: {}",
                        target_letter, e
                    ),
                    "USB có thể đã bị ngắt kết nối đột ngột. Cắm lại USB và khởi tạo lại từ đầu.",
                ),
                &serial_sha256,
            )
        })?;

        if !fs_info.filesystem.eq_ignore_ascii_case("NTFS") || !fs_info.persistent_acls {
            return Err(record_failure(
                CoreError::new(
                    ErrorCode::Err09PostFormatNotNtfs,
                    StageId::NativeNtfsFormat,
                    format!(
                        "HẬU KIỂM ĐỊNH DẠNG THẤT BẠI (Fail-Closed): Ổ [{}:] vẫn là '{}' (persistent_acls={}), KHÔNG phải NTFS!",
                        target_letter, fs_info.filesystem, fs_info.persistent_acls
                    ),
                    "Đã dừng ngay lập tức để tránh tạo cấu trúc giả trên FAT32/exFAT. Đóng phần mềm diệt virus/Explorer đang giữ ổ và định dạng lại.",
                ),
                &serial_sha256,
            ));
        }

        // ---------------------------------------------------------------------
        // Stage 6: ProvisionStructure (DATA_*, $RECYCLE.BIN, System Volume Information, optional icon)
        // ---------------------------------------------------------------------
        on_progress(StageProgress {
            stage: StageId::ProvisionStructure,
            percent: 72,
            message_vi: format!(
                "Khởi tạo cấu trúc thư mục '{}', '$RECYCLE.BIN' và 'System Volume Information'...",
                req.data_dir_name
            ),
        });

        for dir_name in [
            req.data_dir_name.as_str(),
            "$RECYCLE.BIN",
            "System Volume Information",
        ] {
            if let Err(e) = backend.create_directory(target_letter, dir_name) {
                return Err(record_failure(
                    CoreError::new(
                        ErrorCode::Err10ProvisionIoFailed,
                        StageId::ProvisionStructure,
                        format!(
                            "Lỗi tạo thư mục '{}:\\{}' (USB có thể đã bị rút đột ngột): {}",
                            target_letter, dir_name, e
                        ),
                        "Không rút USB trong lúc cấp phát. Cắm lại và chạy lại quy trình từ đầu.",
                    ),
                    &serial_sha256,
                ));
            }
        }

        let mut root_files_sha256 = BTreeMap::new();
        if req.include_autorun_icon {
            let autorun_content = format!(
                "[AutoRun]\r\nicon=ATTT.ico\r\nlabel={}\r\n",
                req.volume_label
            );
            let files_to_write: &[(&str, &[u8])] = &[
                ("AUTORUN.INF", autorun_content.as_bytes()),
                ("ATTT.ico", MINIMAL_ICON_BYTES),
            ];
            for &(fname, bytes) in files_to_write {
                write_and_verify_file(backend, target_letter, fname, bytes).map_err(|e| {
                    record_failure(
                        CoreError::new(
                            ErrorCode::Err10ProvisionIoFailed,
                            StageId::ProvisionStructure,
                            e,
                            "Kiểm tra kết nối USB hoặc dung lượng trống và khởi tạo lại.",
                        ),
                        &serial_sha256,
                    )
                })?;
                root_files_sha256.insert(fname.to_string(), sha256_hex(bytes));
            }
        }

        // ---------------------------------------------------------------------
        // Stage 7: ApplyCanonicalAcls (child targets first; manifest & Root locked right after signing)
        // ---------------------------------------------------------------------
        on_progress(StageProgress {
            stage: StageId::ApplyCanonicalAcls,
            percent: 80,
            message_vi: format!(
                "Áp dụng ma trận NTFS ACL chuẩn hóa (Well-Known SIDs, hồ sơ {:?})...",
                req.profile
            ),
        });

        let acl_matrix =
            build_canonical_acl_matrix(&req.data_dir_name, req.profile, req.include_autorun_icon);

        let is_deferred_target = |rel: &str| {
            rel.is_empty()
                || rel.eq_ignore_ascii_case(MANIFEST_FILENAME)
                || rel.eq_ignore_ascii_case(MANIFEST_SIG_FILENAME)
        };

        for spec in acl_matrix
            .targets
            .iter()
            .filter(|t| !is_deferred_target(&t.relative_path))
        {
            if let Err(e) = backend.apply_acl_spec(target_letter, spec) {
                return Err(record_failure(
                    CoreError::new(
                        ErrorCode::Err11AclApplicationFailed,
                        StageId::ApplyCanonicalAcls,
                        format!(
                            "KHỞI TẠO THẤT BẠI — USB CHƯA ĐƯỢC BẢO VỆ! Lỗi áp dụng ACL lên '{}:\\{}': {}",
                            target_letter, spec.relative_path, e
                        ),
                        "Không sử dụng USB này trước khi chạy cấp phát lại thành công và đạt trạng thái Verify PASS.",
                    ),
                    &serial_sha256,
                ));
            }
        }

        // ---------------------------------------------------------------------
        // Stage 8: SignManifestAndBitLocker (+ lock manifest files & Root last!)
        // ---------------------------------------------------------------------
        on_progress(StageProgress {
            stage: StageId::SignManifestAndBitLocker,
            percent: 88,
            message_vi: "Ký số Ed25519 manifest toàn vẹn, khóa Root và cấu hình bảo vệ nâng cao..."
                .to_string(),
        });

        let signing_key_hex = zeroize::Zeroizing::new(match req.signing_key_hex {
            Some(ref k) => k.trim().to_string(),
            None => generate_ed25519_keypair().signing_key_hex,
        });

        let mut expected_sddl = BTreeMap::new();
        for spec in &acl_matrix.targets {
            expected_sddl.insert(spec.relative_path.clone(), spec.sddl.clone());
        }

        let bitlocker_enabled = req.bitlocker.as_ref().map(|b| b.enabled).unwrap_or(false);

        let manifest = UsbManifest {
            schema_version: 1,
            tool_version: TOOL_VERSION.to_string(),
            unit_id: req.unit_id.clone(),
            provisioned_at_utc: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
            workstation_name: req.workstation_name.clone(),
            operator_id: req.operator_id.clone(),
            usb_vid_pid: target_drive.vid_pid.clone(),
            usb_serial_sha256: serial_sha256.clone(),
            volume_label: req.volume_label.clone(),
            data_dir_name: req.data_dir_name.clone(),
            profile: req.profile,
            bitlocker_enabled,
            root_files_sha256,
            expected_sddl,
        };

        let (canonical_json_bytes, sig_hex, verifying_key_hex) =
            sign_manifest(&manifest, &signing_key_hex).map_err(|e| {
                record_failure(
                    CoreError::new(
                        ErrorCode::Err12CryptoOrManifestFailed,
                        StageId::SignManifestAndBitLocker,
                        format!("Lỗi ký số Ed25519 manifest: {}", e),
                        "Kiểm tra tệp khóa ký đơn vị và thử lại.",
                    ),
                    &serial_sha256,
                )
            })?;

        write_and_verify_file(
            backend,
            target_letter,
            MANIFEST_FILENAME,
            &canonical_json_bytes,
        )
        .map_err(|e| {
            record_failure(
                CoreError::new(
                    ErrorCode::Err10ProvisionIoFailed,
                    StageId::SignManifestAndBitLocker,
                    e,
                    "Lỗi ghi tệp manifest lên USB. Kiểm tra kết nối USB và khởi tạo lại.",
                ),
                &serial_sha256,
            )
        })?;

        write_and_verify_file(
            backend,
            target_letter,
            MANIFEST_SIG_FILENAME,
            sig_hex.as_bytes(),
        )
        .map_err(|e| {
            record_failure(
                CoreError::new(
                    ErrorCode::Err10ProvisionIoFailed,
                    StageId::SignManifestAndBitLocker,
                    e,
                    "Lỗi ghi tệp chữ ký manifest lên USB. Kiểm tra kết nối USB và khởi tạo lại.",
                ),
                &serial_sha256,
            )
        })?;

        // Lock manifest files first, then lock Root ("") as the final ACL step
        // (ensuring Root stays writable on real Windows NTFS until manifest files are flushed).
        for rel in [MANIFEST_FILENAME, MANIFEST_SIG_FILENAME, ""] {
            if let Some(spec) = acl_matrix
                .targets
                .iter()
                .find(|t| t.relative_path.eq_ignore_ascii_case(rel))
            {
                if let Err(e) = backend.apply_acl_spec(target_letter, spec) {
                    return Err(record_failure(
                        CoreError::new(
                            ErrorCode::Err11AclApplicationFailed,
                            StageId::ApplyCanonicalAcls,
                            format!(
                                "KHỞI TẠO THẤT BẠI — USB CHƯA ĐƯỢC BẢO VỆ! Lỗi khóa ACL '{}:\\{}': {}",
                                target_letter, spec.relative_path, e
                            ),
                            "Chạy cấp phát lại từ đầu để đảm bảo Root và Manifest được khóa cứng hoàn toàn.",
                        ),
                        &serial_sha256,
                    ));
                }
            }
        }

        // Optional BitLocker To Go activation
        let mut recovery_key_hint = None;
        if let Some(ref bl_cfg) = req.bitlocker {
            if bl_cfg.enabled {
                match backend.enable_bitlocker_to_go(target_letter, bl_cfg) {
                    Ok(hint) => recovery_key_hint = Some(hint),
                    Err(e) => {
                        return Err(record_failure(
                            CoreError::new(
                                ErrorCode::Err13BitLockerRecoveryGuard,
                                StageId::SignManifestAndBitLocker,
                                format!("Kích hoạt BitLocker To Go thất bại: {}", e),
                                "Kiểm tra hỗ trợ BitLocker (Windows Pro/Enterprise/LTSC) và đường dẫn lưu Recovery Key.",
                            ),
                            &serial_sha256,
                        ));
                    }
                }
            }
        }

        // Read-Only Distribution profile locks entire volume at disk/volume level
        if req.profile == ProvisionProfile::ReadOnlyDistribution {
            if let Err(e) = backend.set_volume_readonly(target_letter, true) {
                return Err(record_failure(
                    CoreError::new(
                        ErrorCode::Err11AclApplicationFailed,
                        StageId::SignManifestAndBitLocker,
                        format!(
                            "Không thể đặt thuộc tính chỉ đọc (Read-Only) cho ổ [{}:]: {}",
                            target_letter, e
                        ),
                        "Kiểm tra đặc quyền quản trị và thử lại.",
                    ),
                    &serial_sha256,
                ));
            }
        }

        // ---------------------------------------------------------------------
        // Stage 9: PostFlightAutoVerify (Mandatory Fail-Closed Gate!)
        // ---------------------------------------------------------------------
        on_progress(StageProgress {
            stage: StageId::PostFlightAutoVerify,
            percent: 95,
            message_vi: format!(
                "Đang chạy hậu kiểm tự động toàn vẹn ACL, SID & chữ ký cho [{}:]...",
                target_letter
            ),
        });

        let verify_report =
            VerifyEngine::verify(backend, target_letter, Some(&verifying_key_hex));

        if verify_report.status != VerifyStatus::Pass {
            return Err(record_failure(
                CoreError::new(
                    ErrorCode::Err14PostFlightVerifyFailed,
                    StageId::PostFlightAutoVerify,
                    format!(
                        "HẬU KIỂM TỰ ĐỘNG THẤT BẠI ({:?}): {}",
                        verify_report.status, verify_report.summary_vi
                    ),
                    "KHÔNG phát hành USB này! Kiểm tra chi tiết mục lỗi Verify và cấp phát lại từ đầu.",
                ),
                &serial_sha256,
            ));
        }

        // ---------------------------------------------------------------------
        // Stage 10: CommitAuditLog
        // ---------------------------------------------------------------------
        on_progress(StageProgress {
            stage: StageId::CommitAuditLog,
            percent: 100,
            message_vi: "Ghi nhận nhật ký kiểm toán chuỗi băm & Windows Event Log...".to_string(),
        });

        let manifest_sha256 = sha256_hex(&canonical_json_bytes);
        let detail = format!(
            "label={} data_dir={} profile={:?} manifest_sha256={} verify=PASS",
            req.volume_label, req.data_dir_name, req.profile, manifest_sha256
        );

        let _ = backend.write_os_event_log("USBAT_PROVISION_PASS", "INFO", &detail);

        let mut audit_entry_hash = None;
        if let Some(path) = audit_log_path {
            let mut logger = AuditLogger::open(path).map_err(|e| {
                CoreError::new(
                    ErrorCode::Err15AuditLogFailed,
                    StageId::CommitAuditLog,
                    format!("Không thể mở nhật ký kiểm toán '{}': {}", path.display(), e),
                    "Kiểm tra quyền ghi thư mục nhật ký (không đặt Read-Only) và tính toàn vẹn chuỗi băm nhật ký cũ.",
                )
            })?;
            let entry = logger
                .append(
                    "USBAT_PROVISION_PASS",
                    &req.operator_id,
                    &req.workstation_name,
                    target_letter,
                    &serial_sha256,
                    "PASS",
                    None,
                    &detail,
                )
                .map_err(|e| {
                    CoreError::new(
                        ErrorCode::Err15AuditLogFailed,
                        StageId::CommitAuditLog,
                        format!("Không thể ghi bản ghi kiểm toán: {}", e),
                        "Kiểm tra dung lượng đĩa hệ thống và quyền ghi tệp nhật ký.",
                    )
                })?;
            audit_entry_hash = Some(entry.entry_hash);
        }

        Ok(ProvisionResult {
            success: true,
            dry_run: false,
            drive_letter: target_letter,
            volume_label: req.volume_label.clone(),
            data_dir_name: req.data_dir_name.clone(),
            profile: req.profile,
            format_mode: req.format_mode,
            elapsed_ms: started.elapsed().as_millis() as u64,
            manifest_sha256: Some(manifest_sha256),
            verifying_key_hex: Some(verifying_key_hex),
            recovery_key_hint,
            verify_report: Some(verify_report),
            audit_entry_hash,
        })
    }
}

/// Write bytes atomically and verify exact byte length & SHA-256 via read-back (`SC-25`).
fn write_and_verify_file(
    backend: &dyn SystemBackend,
    drive_letter: char,
    rel_path: &str,
    content: &[u8],
) -> Result<(), String> {
    if content.is_empty() {
        return Err(format!("Từ chối ghi tệp rỗng 0-byte '{}'.", rel_path));
    }
    backend.write_file(drive_letter, rel_path, content)?;
    let read_back = backend.read_file(drive_letter, rel_path)?;
    if read_back.len() != content.len() || sha256_hex(&read_back) != sha256_hex(content) {
        return Err(format!(
            "Phát hiện lỗi ghi tệp cắt cụt/sai lệch toàn vẹn (read-back mismatch) trên '{}:\\{}': ghi {} byte, đọc lại {} byte.",
            drive_letter,
            rel_path,
            content.len(),
            read_back.len()
        ));
    }
    Ok(())
}

pub struct VerifyEngine;

impl VerifyEngine {
    /// Read-only verification engine runnable WITHOUT Administrator privileges (`SC-27`).
    ///
    /// Audits:
    /// 1. `CHK-01`: NTFS filesystem with Persistent ACLs
    /// 2. `CHK-02`: Ed25519 Signed Manifest (`usbat-manifest.json` + `.sig`)
    /// 3. `CHK-03`: Root Hygiene (no unexpected/offline-dropped files; required dirs exist)
    /// 4. `CHK-04`: Root Files SHA-256 Integrity (catches Linux/macOS/WinPE offline edits)
    /// 5. `CHK-05`: Canonical SDDL Match on every protected target
    /// 6. `CHK-06`: Zero Orphan Local SIDs (`S-1-5-21-*`) across all targets
    /// 7. `CHK-07`: Effective Access Probe for `Everyone` (`S-1-1-0`) + `volume_readonly` profile enforcement
    /// 8. `CHK-08`: Hardware Serial SHA-256 & Volume Label binding against signed Manifest
    /// 9. `CHK-09`: Non-Reparse Directory Integrity on Root, `DATA_*`, `$RECYCLE.BIN`, `System Volume Information`
    ///
    /// Precedence: `Tampered` > `Fail` > `Pass`.
    pub fn verify(
        backend: &dyn SystemBackend,
        drive_letter: char,
        verifying_key_hex: Option<&str>,
    ) -> VerifyReport {
        let letter = drive_letter.to_ascii_uppercase();
        let checked_at_utc = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
        let mut checks = Vec::new();
        let mut any_tampered = false;
        let mut any_failed = false;

        // 1. CHK-01: NTFS & Persistent ACLs
        let volume_fs_info = match backend.get_volume_fs_info(letter) {
            Ok(fs) => {
                let passed = fs.filesystem.eq_ignore_ascii_case("NTFS") && fs.persistent_acls;
                if !passed {
                    any_failed = true;
                }
                checks.push(VerifyCheckItem {
                    check_id: "CHK-01".to_string(),
                    title_vi: "Hệ thống tệp NTFS & Persistent ACLs".to_string(),
                    passed,
                    detail: format!(
                        "FS='{}', persistent_acls={}, label='{}'",
                        fs.filesystem, fs.persistent_acls, fs.volume_label
                    ),
                });
                Some(fs)
            }
            Err(e) => {
                any_failed = true;
                checks.push(VerifyCheckItem {
                    check_id: "CHK-01".to_string(),
                    title_vi: "Hệ thống tệp NTFS & Persistent ACLs".to_string(),
                    passed: false,
                    detail: format!("Không truy vấn được thông tin volume: {}", e),
                });
                None
            }
        };

        // 2. CHK-02: Signed Manifest
        let mut parsed_manifest: Option<UsbManifest> = None;
        let manifest_verified: Option<bool>;

        let manifest_bytes_res = backend.read_file(letter, MANIFEST_FILENAME);
        let sig_bytes_res = backend.read_file(letter, MANIFEST_SIG_FILENAME);

        match (manifest_bytes_res, sig_bytes_res) {
            (Ok(m_bytes), Ok(s_bytes)) => {
                let sig_str = String::from_utf8_lossy(&s_bytes).trim().to_string();
                if let Some(vk_hex) = verifying_key_hex {
                    match verify_manifest_signature(&m_bytes, &sig_str, vk_hex) {
                        Ok(m) => {
                            manifest_verified = Some(true);
                            checks.push(VerifyCheckItem {
                                check_id: "CHK-02".to_string(),
                                title_vi: "Chữ ký số Ed25519 Manifest toàn vẹn".to_string(),
                                passed: true,
                                detail: format!(
                                    "Chữ ký hợp lệ (unit='{}', profile={:?}, data_dir='{}').",
                                    m.unit_id, m.profile, m.data_dir_name
                                ),
                            });
                            parsed_manifest = Some(m);
                        }
                        Err(e) => {
                            manifest_verified = Some(false);
                            any_tampered = true;
                            checks.push(VerifyCheckItem {
                                check_id: "CHK-02".to_string(),
                                title_vi: "Chữ ký số Ed25519 Manifest toàn vẹn".to_string(),
                                passed: false,
                                detail: format!("TAMPERED: {}", e),
                            });
                        }
                    }
                } else {
                    // No public key provided: verify structural integrity only, NEVER mark CHK-02 passed
                    // and NEVER trust unverified manifest fields (data_dir_name/expected_sddl/profile/hashes)!
                    let sig_struct_ok = hex::decode(&sig_str).map(|b| b.len() == 64).unwrap_or(false);
                    match serde_json::from_slice::<UsbManifest>(&m_bytes) {
                        Ok(m) if sig_struct_ok && m.schema_version >= 1 => {
                            manifest_verified = None;
                            any_failed = true;
                            checks.push(VerifyCheckItem {
                                check_id: "CHK-02".to_string(),
                                title_vi: "Chữ ký số Ed25519 Manifest chưa được xác thực".to_string(),
                                passed: false,
                                detail: format!(
                                    "Chưa cung cấp khóa công khai (--verifying-key) để xác thực chữ ký Ed25519 của Manifest (unit='{}').",
                                    m.unit_id
                                ),
                            });
                        }
                        Ok(_) => {
                            manifest_verified = Some(false);
                            any_tampered = true;
                            checks.push(VerifyCheckItem {
                                check_id: "CHK-02".to_string(),
                                title_vi: "Chữ ký số Ed25519 Manifest toàn vẹn".to_string(),
                                passed: false,
                                detail: "TAMPERED: Tệp usbat-manifest.sig bị hỏng hoặc bị cắt cụt."
                                    .to_string(),
                            });
                        }
                        Err(e) => {
                            manifest_verified = Some(false);
                            any_tampered = true;
                            checks.push(VerifyCheckItem {
                                check_id: "CHK-02".to_string(),
                                title_vi: "Chữ ký số Ed25519 Manifest toàn vẹn".to_string(),
                                passed: false,
                                detail: format!(
                                    "TAMPERED: Tệp usbat-manifest.json bị sửa hỏng JSON: {}",
                                    e
                                ),
                            });
                        }
                    }
                }
            }
            (Ok(_), Err(_)) | (Err(_), Ok(_)) => {
                manifest_verified = Some(false);
                any_tampered = true;
                checks.push(VerifyCheckItem {
                    check_id: "CHK-02".to_string(),
                    title_vi: "Chữ ký số Ed25519 Manifest toàn vẹn".to_string(),
                    passed: false,
                    detail: "TAMPERED: Thiếu một trong hai tệp chứng thực (usbat-manifest.json hoặc usbat-manifest.sig)."
                        .to_string(),
                });
            }
            (Err(_), Err(_)) => {
                manifest_verified = Some(false);
                any_failed = true;
                checks.push(VerifyCheckItem {
                    check_id: "CHK-02".to_string(),
                    title_vi: "Chữ ký số Ed25519 Manifest toàn vẹn".to_string(),
                    passed: false,
                    detail: "Không tìm thấy bộ tệp manifest trên gốc USB (USB chưa hoàn tất cấp phát)."
                        .to_string(),
                });
            }
        }

        // 3. CHK-03: Root Hygiene & Data Directory Detection (detects Linux offline added files!)
        let root_entries = backend.list_root_entries(letter).unwrap_or_default();
        let data_dir_detected = parsed_manifest
            .as_ref()
            .map(|m| m.data_dir_name.clone())
            .or_else(|| {
                root_entries
                    .iter()
                    .find(|e| e.to_ascii_uppercase().starts_with("DATA_"))
                    .cloned()
            });

        let mut allowed_root_lower: BTreeSet<String> = BTreeSet::new();
        allowed_root_lower.insert("$recycle.bin".to_string());
        allowed_root_lower.insert("system volume information".to_string());
        allowed_root_lower.insert(MANIFEST_FILENAME.to_ascii_lowercase());
        allowed_root_lower.insert(MANIFEST_SIG_FILENAME.to_ascii_lowercase());
        if let Some(ref d) = data_dir_detected {
            allowed_root_lower.insert(d.to_ascii_lowercase());
        }
        if let Some(ref m) = parsed_manifest {
            for fname in m.root_files_sha256.keys() {
                allowed_root_lower.insert(fname.to_ascii_lowercase());
            }
        }

        let unexpected_entries: Vec<String> = root_entries
            .iter()
            .filter(|e| !allowed_root_lower.contains(&e.to_ascii_lowercase()))
            .cloned()
            .collect();

        let has_recycle = root_entries
            .iter()
            .any(|e| e.eq_ignore_ascii_case("$RECYCLE.BIN"));
        let has_svi = root_entries
            .iter()
            .any(|e| e.eq_ignore_ascii_case("System Volume Information"));
        let has_data_dir = data_dir_detected
            .as_ref()
            .map(|d| root_entries.iter().any(|e| e.eq_ignore_ascii_case(d)))
            .unwrap_or(false);

        if !unexpected_entries.is_empty() {
            any_tampered = true;
            checks.push(VerifyCheckItem {
                check_id: "CHK-03".to_string(),
                title_vi: "Kiểm tra vệ sinh thư mục gốc (Root Hygiene)".to_string(),
                passed: false,
                detail: format!(
                    "TAMPERED: Phát hiện tệp/thư mục lạ tại gốc USB (nghi ngờ can thiệp ngoại tuyến Linux/macOS/WinPE): {:?}",
                    unexpected_entries
                ),
            });
        } else if !has_data_dir || !has_recycle || !has_svi {
            any_failed = true;
            checks.push(VerifyCheckItem {
                check_id: "CHK-03".to_string(),
                title_vi: "Kiểm tra vệ sinh thư mục gốc (Root Hygiene)".to_string(),
                passed: false,
                detail: format!(
                    "Thiếu cấu trúc thư mục bắt buộc (DATA_*={}, $RECYCLE.BIN={}, System Volume Information={}).",
                    has_data_dir, has_recycle, has_svi
                ),
            });
        } else {
            checks.push(VerifyCheckItem {
                check_id: "CHK-03".to_string(),
                title_vi: "Kiểm tra vệ sinh thư mục gốc (Root Hygiene)".to_string(),
                passed: true,
                detail: format!(
                    "Thư mục gốc sạch (0 tệp lạ), đủ cấu trúc chuẩn ({} mục).",
                    root_entries.len()
                ),
            });
        }

        // 4. CHK-04: Root Files SHA-256 Integrity (catches Linux offline edits!)
        if let Some(ref m) = parsed_manifest {
            let mut hash_mismatches = Vec::new();
            for (fname, expected_hash) in &m.root_files_sha256 {
                match backend.read_file(letter, fname) {
                    Ok(bytes) => {
                        let actual_hash = sha256_hex(&bytes);
                        if actual_hash != *expected_hash {
                            hash_mismatches.push(format!(
                                "{} (SHA-256 sai lệch: kỳ vọng {}, thực tế {})",
                                fname, expected_hash, actual_hash
                            ));
                        }
                    }
                    Err(_) => {
                        hash_mismatches.push(format!("{} (bị xóa mất khỏi gốc USB)", fname));
                    }
                }
            }

            if hash_mismatches.is_empty() {
                checks.push(VerifyCheckItem {
                    check_id: "CHK-04".to_string(),
                    title_vi: "Toàn vẹn SHA-256 các tệp hệ thống gốc".to_string(),
                    passed: true,
                    detail: format!(
                        "Khớp SHA-256 toàn bộ {} tệp gốc đã đăng ký.",
                        m.root_files_sha256.len()
                    ),
                });
            } else {
                any_tampered = true;
                checks.push(VerifyCheckItem {
                    check_id: "CHK-04".to_string(),
                    title_vi: "Toàn vẹn SHA-256 các tệp hệ thống gốc".to_string(),
                    passed: false,
                    detail: format!("TAMPERED: {}", hash_mismatches.join("; ")),
                });
            }
        }

        // 5. CHK-05 & CHK-06: Canonical SDDL Match & Zero Orphan Local SIDs
        let expected_profile = parsed_manifest
            .as_ref()
            .map(|m| m.profile)
            .unwrap_or(ProvisionProfile::DataOnlyNoExec);

        let expected_sddl_map: BTreeMap<String, String> = if let Some(ref m) = parsed_manifest {
            m.expected_sddl.clone()
        } else if let Some(ref d) = data_dir_detected {
            build_canonical_acl_matrix(d, expected_profile, false)
                .targets
                .into_iter()
                .filter(|t| {
                    !t.relative_path.eq_ignore_ascii_case(MANIFEST_FILENAME)
                        && !t.relative_path.eq_ignore_ascii_case(MANIFEST_SIG_FILENAME)
                })
                .map(|t| (t.relative_path, t.sddl))
                .collect()
        } else {
            let mut m = BTreeMap::new();
            let root_only = build_canonical_acl_matrix("DATA_PLACEHOLDER", expected_profile, false);
            m.insert(String::new(), root_only.targets[0].sddl.clone());
            m
        };

        let mut sddl_mismatches = Vec::new();
        let mut orphan_sid_targets = Vec::new();

        for (rel_path, exp_sddl) in &expected_sddl_map {
            let display_path = if rel_path.is_empty() {
                format!("{}:\\", letter)
            } else {
                format!("{}:\\{}", letter, rel_path)
            };

            match backend.read_sddl(letter, rel_path) {
                Ok(actual_sddl) => {
                    if contains_orphan_local_sid(&actual_sddl) {
                        orphan_sid_targets.push(format!("{} ({})", display_path, actual_sddl));
                    }
                    if !verify_sddl_matches(exp_sddl, &actual_sddl) {
                        sddl_mismatches.push(format!(
                            "{} không khớp SDDL chuẩn (thực tế: {})",
                            display_path, actual_sddl
                        ));
                    }
                }
                Err(e) => {
                    sddl_mismatches.push(format!("{} không đọc được SDDL: {}", display_path, e));
                }
            }
        }

        if sddl_mismatches.is_empty() {
            checks.push(VerifyCheckItem {
                check_id: "CHK-05".to_string(),
                title_vi: "Đối chiếu SDDL chuẩn hóa (Protected DACL & Well-Known SIDs)".to_string(),
                passed: true,
                detail: format!(
                    "Khớp 100% SDDL chuẩn trên {} đối tượng được bảo vệ.",
                    expected_sddl_map.len()
                ),
            });
        } else {
            any_failed = true;
            checks.push(VerifyCheckItem {
                check_id: "CHK-05".to_string(),
                title_vi: "Đối chiếu SDDL chuẩn hóa (Protected DACL & Well-Known SIDs)".to_string(),
                passed: false,
                detail: sddl_mismatches.join(" | "),
            });
        }

        if orphan_sid_targets.is_empty() {
            checks.push(VerifyCheckItem {
                check_id: "CHK-06".to_string(),
                title_vi: "Kiểm tra 0 Orphan Local SID (S-1-5-21-*)".to_string(),
                passed: true,
                detail: "0 Orphan Local SID — chỉ sử dụng Well-Known SIDs độc lập máy trạm."
                    .to_string(),
            });
        } else {
            any_failed = true;
            checks.push(VerifyCheckItem {
                check_id: "CHK-06".to_string(),
                title_vi: "Kiểm tra 0 Orphan Local SID (S-1-5-21-*)".to_string(),
                passed: false,
                detail: format!(
                    "Phát hiện SID cục bộ mồ côi (S-1-5-21-*) tại: {}",
                    orphan_sid_targets.join(" | ")
                ),
            });
        }

        // 6. CHK-07: Effective Access Probe + volume_readonly enforcement
        let probe_data_dir = data_dir_detected.as_deref().unwrap_or("");
        match backend.probe_effective_access(letter, probe_data_dir) {
            Ok(probe) => {
                let mut access_errors = Vec::new();
                if !probe.root_everyone_can_list {
                    access_errors.push("Everyone không thể xem danh sách thư mục gốc");
                }
                if probe.root_everyone_can_write {
                    access_errors.push("NGUY HIỂM: Root đang cho phép Everyone ghi/xóa");
                }
                if probe.data_everyone_can_delete_self {
                    access_errors.push("NGUY HIỂM: Thư mục DATA_* có thể bị Everyone tự xóa");
                }
                if !probe.recycle_bin_everyone_blocked {
                    access_errors.push("$RECYCLE.BIN chưa bị khóa đối với Everyone");
                }
                if !probe.svi_everyone_blocked {
                    access_errors.push("System Volume Information chưa bị khóa đối với Everyone");
                }

                match expected_profile {
                    ProvisionProfile::DataOnlyNoExec => {
                        if probe.volume_readonly {
                            access_errors.push(
                                "Vi phạm hồ sơ DataOnlyNoExec: volume đang bị khóa Read-Only",
                            );
                        }
                        if !probe.data_everyone_can_write {
                            access_errors.push("DATA_* không cho phép ghi dữ liệu");
                        }
                        if probe.data_everyone_can_execute {
                            access_errors.push(
                                "Vi phạm hồ sơ DataOnlyNoExec: DATA_* vẫn cho phép FILE_EXECUTE",
                            );
                        }
                    }
                    ProvisionProfile::StandardWritable => {
                        if probe.volume_readonly {
                            access_errors.push(
                                "Vi phạm hồ sơ StandardWritable: volume đang bị khóa Read-Only",
                            );
                        }
                        if !probe.data_everyone_can_write {
                            access_errors.push("DATA_* không cho phép ghi dữ liệu");
                        }
                    }
                    ProvisionProfile::ReadOnlyDistribution => {
                        if !probe.volume_readonly {
                            access_errors.push(
                                "Vi phạm hồ sơ ReadOnlyDistribution: volume chưa bật khóa Read-Only",
                            );
                        }
                        if probe.data_everyone_can_write {
                            access_errors.push(
                                "Vi phạm hồ sơ ReadOnlyDistribution: DATA_* vẫn cho phép ghi",
                            );
                        }
                        if probe.data_everyone_can_execute {
                            access_errors.push(
                                "Vi phạm hồ sơ ReadOnlyDistribution: DATA_* vẫn cho phép thực thi",
                            );
                        }
                    }
                }

                let passed = access_errors.is_empty();
                if !passed {
                    any_failed = true;
                }
                checks.push(VerifyCheckItem {
                    check_id: "CHK-07".to_string(),
                    title_vi: "Kiểm thử quyền hiệu lực (Effective Access Probe)".to_string(),
                    passed,
                    detail: if passed {
                        format!(
                            "Quyền hiệu lực đạt chuẩn hồ sơ {:?} (Root chỉ đọc, $RECYCLE.BIN & SVI khóa cứng, DATA_* chống tự xóa, volume_readonly={}).",
                            expected_profile, probe.volume_readonly
                        )
                    } else {
                        access_errors.join("; ")
                    },
                });
            }
            Err(e) => {
                any_failed = true;
                checks.push(VerifyCheckItem {
                    check_id: "CHK-07".to_string(),
                    title_vi: "Kiểm thử quyền hiệu lực (Effective Access Probe)".to_string(),
                    passed: false,
                    detail: format!("Không thể kiểm thử quyền hiệu lực: {}", e),
                });
            }
        }

        // 7. CHK-08: Hardware Serial SHA-256 & Volume Label binding against signed Manifest
        if let Some(ref m) = parsed_manifest {
            let mut tamper_reasons = Vec::new();
            let mut probe_failures = Vec::new();

            if let Some(ref fs) = volume_fs_info {
                if !m.volume_label.trim().is_empty() && fs.volume_label != m.volume_label {
                    tamper_reasons.push(format!(
                        "Nhãn volume không khớp manifest (kỳ vọng '{}', thực tế '{}')",
                        m.volume_label, fs.volume_label
                    ));
                }
            } else {
                probe_failures.push("Không có thông tin VolumeFsInfo để đối chiếu volume_label".to_string());
            }

            if !m.usb_serial_sha256.trim().is_empty() {
                match backend.enumerate_drives() {
                    Ok(drives) => {
                        if let Some(live_drive) = drives
                            .into_iter()
                            .find(|d| d.drive_letter.to_ascii_uppercase() == letter)
                        {
                            let live_serial_sha256 =
                                sha256_hex(live_drive.serial_number.trim().as_bytes());
                            if !live_serial_sha256
                                .eq_ignore_ascii_case(m.usb_serial_sha256.trim())
                            {
                                tamper_reasons.push(format!(
                                    "Serial SHA-256 phần cứng không khớp manifest (nghi ngờ sao chép manifest sang USB khác: kỳ vọng {}, thực tế {})",
                                    m.usb_serial_sha256, live_serial_sha256
                                ));
                            }
                        } else {
                            probe_failures.push(format!(
                                "Không tìm thấy ổ đĩa [{}:] khi đối chiếu serial phần cứng",
                                letter
                            ));
                        }
                    }
                    Err(e) => {
                        probe_failures.push(format!(
                            "Không liệt kê được thiết bị để kiểm tra serial SHA-256: {}",
                            e
                        ));
                    }
                }
            }

            if !tamper_reasons.is_empty() {
                any_tampered = true;
                checks.push(VerifyCheckItem {
                    check_id: "CHK-08".to_string(),
                    title_vi: "Đối chiếu phần cứng Serial SHA-256 & Nhãn Volume".to_string(),
                    passed: false,
                    detail: format!("TAMPERED: {}", tamper_reasons.join(" | ")),
                });
            } else if !probe_failures.is_empty() {
                any_failed = true;
                checks.push(VerifyCheckItem {
                    check_id: "CHK-08".to_string(),
                    title_vi: "Đối chiếu phần cứng Serial SHA-256 & Nhãn Volume".to_string(),
                    passed: false,
                    detail: probe_failures.join(" | "),
                });
            } else {
                checks.push(VerifyCheckItem {
                    check_id: "CHK-08".to_string(),
                    title_vi: "Đối chiếu phần cứng Serial SHA-256 & Nhãn Volume".to_string(),
                    passed: true,
                    detail: format!(
                        "Khớp phần cứng Serial SHA-256 và nhãn volume '{}'.",
                        m.volume_label
                    ),
                });
            }
        }

        // 8. CHK-09: Non-Reparse Directory Integrity on critical USB directories
        let mut critical_dirs = vec![format!("{}:\\", letter)];
        if has_data_dir {
            if let Some(ref d) = data_dir_detected {
                critical_dirs.push(format!("{}:\\{}", letter, d));
            }
        }
        if has_recycle {
            critical_dirs.push(format!("{}:\\$RECYCLE.BIN", letter));
        }
        if has_svi {
            critical_dirs.push(format!("{}:\\System Volume Information", letter));
        }

        let mut reparse_hits = Vec::new();
        let mut reparse_errors = Vec::new();
        for dir_path in &critical_dirs {
            match backend.is_non_reparse_directory(Path::new(dir_path)) {
                Ok(true) => {}
                Ok(false) => {
                    reparse_hits.push(dir_path.clone());
                }
                Err(e) => {
                    reparse_errors.push(format!("{}: {}", dir_path, e));
                }
            }
        }

        if !reparse_hits.is_empty() {
            any_tampered = true;
            checks.push(VerifyCheckItem {
                check_id: "CHK-09".to_string(),
                title_vi: "Kiểm tra thư mục trọng yếu không phải Reparse Point".to_string(),
                passed: false,
                detail: format!(
                    "TAMPERED: Phát hiện reparse point / junction hoặc thư mục giả mạo tại: {}",
                    reparse_hits.join(", ")
                ),
            });
        } else if !reparse_errors.is_empty() {
            any_failed = true;
            checks.push(VerifyCheckItem {
                check_id: "CHK-09".to_string(),
                title_vi: "Kiểm tra thư mục trọng yếu không phải Reparse Point".to_string(),
                passed: false,
                detail: reparse_errors.join(" | "),
            });
        } else {
            checks.push(VerifyCheckItem {
                check_id: "CHK-09".to_string(),
                title_vi: "Kiểm tra thư mục trọng yếu không phải Reparse Point".to_string(),
                passed: true,
                detail: format!(
                    "Tất cả {} thư mục trọng yếu đều là thư mục NTFS thực (0 reparse point).",
                    critical_dirs.len()
                ),
            });
        }

        let status = if any_tampered {
            VerifyStatus::Tampered
        } else if any_failed {
            VerifyStatus::Fail
        } else {
            VerifyStatus::Pass
        };

        let passed_count = checks.iter().filter(|c| c.passed).count();
        let total_count = checks.len();
        let summary_vi = match status {
            VerifyStatus::Pass => format!(
                "ĐẠT CHUẨN (PASS): USB [{}:] vượt qua toàn bộ {}/{} hạng mục kiểm tra bảo mật v{}.",
                letter, passed_count, total_count, TOOL_VERSION
            ),
            VerifyStatus::Fail => format!(
                "KHÔNG ĐẠT (FAIL): USB [{}:] chỉ đạt {}/{} hạng mục — cấu hình NTFS/ACL chưa an toàn, cần cấp phát lại.",
                letter, passed_count, total_count
            ),
            VerifyStatus::Tampered => format!(
                "CẢNH BÁO CAN THIỆP (TAMPERED): Phát hiện dấu hiệu sửa đổi trái phép hoặc tệp lạ tại gốc USB [{}:] ({}/{} hạng mục đạt) — CÁCH LY VÀ QUÉT MÃ ĐỘC NGAY!",
                letter, passed_count, total_count
            ),
        };

        VerifyReport {
            drive_letter: letter,
            status,
            checked_at_utc,
            tool_version: TOOL_VERSION.to_string(),
            data_dir_detected,
            manifest_verified,
            checks,
            summary_vi,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::mock::MockBackend;
    use crate::model::{FormatMode, ProvisionRequest};

    #[test]
    fn verify_engine_catches_serial_label_readonly_and_reparse_tampering() {
        let drive = MockBackend::sample_removable_usb('E');
        let kp = generate_ed25519_keypair();
        let backend = MockBackend::with_drives(vec![drive.clone()]);

        let mut req = ProvisionRequest {
            target_drive_letter: 'E',
            expected_volume_guid: drive.volume_guid.clone(),
            expected_serial: drive.serial_number.clone(),
            confirmed_drive_letter: 'E',
            volume_label: "USB_VERIFY".to_string(),
            data_dir_name: "DATA_2345ABCD".to_string(),
            profile: ProvisionProfile::ReadOnlyDistribution,
            format_mode: FormatMode::QuickNtfs,
            allow_fixed_usb_override: false,
            allow_lab_vhdx_bus: false,
            include_autorun_icon: false,
            bitlocker: None,
            signing_key_hex: Some(kp.signing_key_hex.clone()),
            operator_id: "op".to_string(),
            workstation_name: "ws".to_string(),
            unit_id: "U1".to_string(),
            dry_run: false,
        };

        let res = ProvisionPipeline::execute(&backend, &req, None, |_| {}).unwrap();
        assert!(res.success);
        assert_eq!(
            VerifyEngine::verify(&backend, 'E', Some(&kp.verifying_key_hex)).status,
            VerifyStatus::Pass
        );

        // 1. Clearing ReadOnly on ReadOnlyDistribution must FAIL CHK-07
        backend.set_volume_readonly('E', false).unwrap();
        let ro_fail = VerifyEngine::verify(&backend, 'E', Some(&kp.verifying_key_hex));
        assert_eq!(ro_fail.status, VerifyStatus::Fail);
        assert!(ro_fail.checks.iter().any(|c| c.check_id == "CHK-07" && !c.passed));
        backend.set_volume_readonly('E', true).unwrap();

        // 2. Injecting reparse point on DATA_* must report TAMPERED via CHK-09
        let backend_rep = MockBackend::with_drives(vec![drive.clone()]);
        req.profile = ProvisionProfile::DataOnlyNoExec;
        ProvisionPipeline::execute(&backend_rep, &req, None, |_| {}).unwrap();
        backend_rep.inject_reparse_dir('E', "DATA_2345ABCD");
        let rep_tampered = VerifyEngine::verify(&backend_rep, 'E', Some(&kp.verifying_key_hex));
        assert_eq!(rep_tampered.status, VerifyStatus::Tampered);
        assert!(rep_tampered.checks.iter().any(|c| c.check_id == "CHK-09" && !c.passed));

        // 3. Volume label change or serial SHA-256 mismatch must report TAMPERED via CHK-08
        let backend_lbl = MockBackend::with_drives(vec![drive.clone()]);
        ProvisionPipeline::execute(&backend_lbl, &req, None, |_| {}).unwrap();
        backend_lbl.inject_volume_label('E', "USB_FAKE");
        let lbl_tampered = VerifyEngine::verify(&backend_lbl, 'E', Some(&kp.verifying_key_hex));
        assert_eq!(lbl_tampered.status, VerifyStatus::Tampered);
        assert!(lbl_tampered.checks.iter().any(|c| c.check_id == "CHK-08" && !c.passed));

        let backend_ser = MockBackend::with_drives(vec![drive]);
        ProvisionPipeline::execute(&backend_ser, &req, None, |_| {}).unwrap();
        backend_ser.inject_serial_number('E', "CLONED_DIFFERENT_SN");
        let ser_tampered = VerifyEngine::verify(&backend_ser, 'E', Some(&kp.verifying_key_hex));
        assert_eq!(ser_tampered.status, VerifyStatus::Tampered);
        assert!(ser_tampered.checks.iter().any(|c| c.check_id == "CHK-08" && !c.passed));
    }
}
