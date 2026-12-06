//! Comprehensive integration & security scenario test suite for `usbat-core`
//! covering scenarios `SC-01` through `SC-34` from the USB An Toàn v3.0 specification.

use std::collections::{BTreeMap, HashSet};
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use tempfile::tempdir;
use usbat_core::acl::{
    build_canonical_acl_matrix, contains_orphan_local_sid, verify_sddl_matches,
    SID_ADMINISTRATORS, SID_EVERYONE, SID_SYSTEM,
};
use usbat_core::audit::{verify_audit_chain, AuditLogger};
use usbat_core::backend::mock::{MockBackend, MockFaultConfig};
use usbat_core::backend::SystemBackend;
use usbat_core::manifest::{generate_ed25519_keypair, verify_manifest_signature};
use usbat_core::model::{
    BitLockerConfig, BusType, DriveInfo, ErrorCode, FormatMode, LockingProcess, ProvisionProfile,
    ProvisionRequest, StageId, VerifyStatus,
};
use usbat_core::pipeline::{ProvisionPipeline, VerifyEngine};
use usbat_core::safety::{evaluate_drive_safety, filter_safe_drives, DriveSafetyVerdict, SafetyPolicy};
use usbat_core::validation::{
    generate_data_dir_name, validate_confirmation_drive, validate_data_dir_name,
    validate_volume_label,
};
use usbat_core::{MANIFEST_FILENAME, MANIFEST_SIG_FILENAME};

fn make_request(drive: &DriveInfo, signing_key_hex: Option<String>) -> ProvisionRequest {
    ProvisionRequest {
        target_drive_letter: drive.drive_letter,
        expected_volume_guid: drive.volume_guid.clone(),
        expected_serial: drive.serial_number.clone(),
        confirmed_drive_letter: drive.drive_letter,
        volume_label: "USB_ANTOAN".to_string(),
        data_dir_name: "DATA_2345ABCD".to_string(),
        profile: ProvisionProfile::DataOnlyNoExec,
        format_mode: FormatMode::QuickNtfs,
        allow_fixed_usb_override: false,
        allow_lab_vhdx_bus: false,
        include_autorun_icon: false,
        bitlocker: None,
        signing_key_hex,
        operator_id: "ADMIN_01".to_string(),
        workstation_name: "WS-CLEAN-01".to_string(),
        unit_id: "ORG-DEFAULT".to_string(),
        dry_run: false,
    }
}

#[test]
fn sc01_admin_privilege_gate_and_sc27_verify_runs_without_admin() {
    let drive = MockBackend::sample_removable_usb('E');
    let kp = generate_ed25519_keypair();
    let backend = MockBackend::with_drives(vec![drive.clone()]);

    // Non-admin cannot execute ProvisionPipeline (SC-01)
    backend.set_faults(MockFaultConfig {
        is_admin: false,
        ..Default::default()
    });
    let req = make_request(&drive, Some(kp.signing_key_hex.clone()));
    let err = ProvisionPipeline::execute(&backend, &req, None, |_| {}).unwrap_err();
    assert_eq!(err.code, ErrorCode::Err01InsufficientPrivilege);
    assert_eq!(err.stage, StageId::PreFlightPrivilege);
    // Disk remains untouched (still FAT32)
    assert_eq!(backend.get_volume_fs_info('E').unwrap().filesystem, "FAT32");

    // Elevate -> provision cleanly
    backend.set_faults(MockFaultConfig {
        is_admin: true,
        ..Default::default()
    });
    let res = ProvisionPipeline::execute(&backend, &req, None, |_| {}).unwrap();
    assert!(res.success);

    // Drop admin -> VerifyEngine STILL succeeds as Standard User (SC-27)
    backend.set_faults(MockFaultConfig {
        is_admin: false,
        ..Default::default()
    });
    let report = VerifyEngine::verify(&backend, 'E', Some(&kp.verifying_key_hex));
    assert_eq!(report.status, VerifyStatus::Pass);
    assert_eq!(report.manifest_verified, Some(true));
}

#[test]
fn sc02_two_step_confirmation_mismatch_blocks_destructive_format() {
    let mut drive = MockBackend::sample_removable_usb('E');
    drive.existing_file_count = Some(42);
    drive.existing_used_bytes = Some(150 * 1024 * 1024);

    // SafetyGuard emits existing-data warning
    match evaluate_drive_safety(&drive, &SafetyPolicy::default()) {
        DriveSafetyVerdict::Allowed { warnings } => {
            assert!(warnings.iter().any(|w| w.contains("CẢNH BÁO DỮ LIỆU")));
        }
        other => panic!("Expected Allowed with warning, got {:?}", other),
    }

    let backend = MockBackend::with_drives(vec![drive.clone()]);
    let mut req = make_request(&drive, None);
    req.confirmed_drive_letter = 'F'; // mismatch!

    let err = ProvisionPipeline::execute(&backend, &req, None, |_| {}).unwrap_err();
    assert_eq!(err.code, ErrorCode::Err04ConfirmationMismatch);
    assert_eq!(err.stage, StageId::InputValidation);
    assert_eq!(backend.get_volume_fs_info('E').unwrap().filesystem, "FAT32");

    assert!(validate_confirmation_drive('E', 'e').is_ok());
    assert!(validate_confirmation_drive('E', ' ').is_err());
    assert!(validate_confirmation_drive('E', 'D').is_err());
}

#[test]
fn sc03_batch_provisioning_auto_verify_and_audit_receipts() {
    let dir = tempdir().unwrap();
    let audit_path = dir.path().join("batch_audit.jsonl");
    let kp = generate_ed25519_keypair();
    let letters = ['E', 'F', 'G', 'H', 'I'];
    let drives: Vec<DriveInfo> = letters
        .iter()
        .map(|&ch| MockBackend::sample_removable_usb(ch))
        .collect();
    let backend = MockBackend::with_drives(drives.clone());

    for drive in &drives {
        let mut req = make_request(drive, Some(kp.signing_key_hex.clone()));
        req.data_dir_name = generate_data_dir_name();
        let res = ProvisionPipeline::execute(&backend, &req, Some(&audit_path), |_| {}).unwrap();
        assert!(res.success);
        assert_eq!(res.verify_report.unwrap().status, VerifyStatus::Pass);
        assert!(res.audit_entry_hash.is_some());
    }

    assert_eq!(verify_audit_chain(&audit_path).unwrap(), 5);
}

#[test]
fn sc04_empty_inputs_rejected_before_disk_touch() {
    let drive = MockBackend::sample_removable_usb('E');
    let backend = MockBackend::with_drives(vec![drive.clone()]);

    for bad_label in ["", "   "] {
        let mut req = make_request(&drive, None);
        req.volume_label = bad_label.to_string();
        let err = ProvisionPipeline::execute(&backend, &req, None, |_| {}).unwrap_err();
        assert_eq!(err.code, ErrorCode::Err02InvalidInput);
    }

    for bad_dir in ["", "   "] {
        let mut req = make_request(&drive, None);
        req.data_dir_name = bad_dir.to_string();
        let err = ProvisionPipeline::execute(&backend, &req, None, |_| {}).unwrap_err();
        assert_eq!(err.code, ErrorCode::Err02InvalidInput);
    }

    assert_eq!(backend.get_volume_fs_info('E').unwrap().filesystem, "FAT32");
}

#[test]
fn sc05_data_dir_injection_traversal_reserved_and_system_dirs_blocked() {
    let bad_names = [
        "..\\SYSTEM",
        "../etc",
        "DATA..123",
        ".hidden",
        "DATA_END.",
        "DATA\\SUB",
        "DATA/SUB",
        "DATA:ADS",
        "DATA*WILD",
        "DATA?Q",
        "DATA\"QUOTE",
        "DATA<LT",
        "DATA>GT",
        "DATA|PIPE",
        "CON",
        "PRN",
        "AUX",
        "NUL",
        "COM1",
        "COM9",
        "LPT1",
        "LPT9",
        "con.txt",
        "RECYCLER",
        "$RECYCLE.BIN",
        "System Volume Information",
        "AUTORUN.INF",
        "usbat-manifest.json",
        "AB",
        "DATA WITH SPACE",
        "DATA&whoami",
        "-FLAG_START",
        "DATA_123456789012345678901234567890", // 35 chars (> 32)
    ];

    for bad in bad_names {
        assert!(
            validate_data_dir_name(bad).is_err(),
            "Expected data_dir '{}' to be REJECTED",
            bad
        );
    }

    let drive = MockBackend::sample_removable_usb('E');
    let backend = MockBackend::with_drives(vec![drive.clone()]);
    let mut req = make_request(&drive, None);
    req.data_dir_name = "..\\SYSTEM".to_string();
    let err = ProvisionPipeline::execute(&backend, &req, None, |_| {}).unwrap_err();
    assert_eq!(err.code, ErrorCode::Err02InvalidInput);
}

#[test]
fn sc06_volume_label_unicode_length_and_shell_injection_blocked() {
    // Valid Vietnamese Unicode <= 32 chars succeeds end-to-end
    assert!(validate_volume_label("USB An Toàn v3.0").is_ok());

    let bad_labels = [
        "A&whoami",
        "USB|calc.exe",
        "USB;rm -rf",
        "USB^1",
        "%PATH%",
        "USB\"QUOTED\"",
        "USB'SINGLE",
        "USB`CMD`",
        "USB$ENV",
        "USB<IN",
        "USB>OUT",
        "USB\\SLASH",
        "USB/SLASH",
        "USB:COLON",
        "USB\nNEWLINE",
        "USB\0NULL",
        "123456789012345678901234567890123", // 33 chars
    ];
    for bad in bad_labels {
        assert!(
            validate_volume_label(bad).is_err(),
            "Expected volume_label '{:?}' to be REJECTED",
            bad
        );
    }

    let drive = MockBackend::sample_removable_usb('E');
    let backend = MockBackend::with_drives(vec![drive.clone()]);
    let mut req = make_request(&drive, None);
    req.volume_label = "USB An Toàn v3.0".to_string();
    let res = ProvisionPipeline::execute(&backend, &req, None, |_| {}).unwrap();
    assert!(res.success);
    assert_eq!(
        backend.get_volume_fs_info('E').unwrap().volume_label,
        "USB An Toàn v3.0"
    );
}

#[test]
fn sc07_crockford_base32_csprng_zero_ambiguous_chars_and_uniformity() {
    const AMBIGUOUS: &[char] = &['0', 'O', '1', 'I', 'L', 'U'];
    let mut seen = HashSet::with_capacity(10_000);
    let mut char_freq: BTreeMap<char, usize> = BTreeMap::new();

    for _ in 0..10_000 {
        let name = generate_data_dir_name();
        assert!(name.starts_with("DATA_"));
        assert_eq!(name.len(), 13);
        let suffix = &name[5..];
        for ch in suffix.chars() {
            assert!(
                !AMBIGUOUS.contains(&ch),
                "Ambiguous char '{}' found in '{}'",
                ch,
                name
            );
            *char_freq.entry(ch).or_insert(0) += 1;
        }
        assert!(seen.insert(name), "Unexpected collision in 10,000 CSPRNG draws");
    }

    // All 30 alphabet symbols should appear with roughly ~2667 occurrences each (80,000 / 30)
    assert_eq!(char_freq.len(), 30);
    for (ch, count) in char_freq {
        assert!(
            (2200..=3200).contains(&count),
            "Char '{}' frequency {} looks non-uniform (expected ~2667)",
            ch,
            count
        );
    }
}

#[test]
fn sc08_locked_volume_restart_manager_diagnostics() {
    let drive = MockBackend::sample_removable_usb('E');
    let backend = MockBackend::with_drives(vec![drive.clone()]);
    backend.set_faults(MockFaultConfig {
        lock_fail_processes: Some(vec![
            LockingProcess {
                pid: 4120,
                name: "explorer.exe".to_string(),
                description: "Windows File Explorer".to_string(),
            },
            LockingProcess {
                pid: 1884,
                name: "AntivirusService.exe".to_string(),
                description: "Antivirus Real-Time Scanner".to_string(),
            },
        ]),
        ..Default::default()
    });

    let req = make_request(&drive, None);
    let err = ProvisionPipeline::execute(&backend, &req, None, |_| {}).unwrap_err();
    assert_eq!(err.code, ErrorCode::Err07VolumeLockedByProcess);
    assert_eq!(err.stage, StageId::VolumeLockDismount);
    assert_eq!(err.locking_processes.len(), 2);
    assert!(err.message_vi.contains("explorer.exe"));
    assert!(err.message_vi.contains("AntivirusService.exe"));
    assert_eq!(backend.get_volume_fs_info('E').unwrap().filesystem, "FAT32");
}

#[test]
fn sc09_unplug_mid_flow_fail_closed_across_all_stages() {
    // 1. Unplug during format
    {
        let drive = MockBackend::sample_removable_usb('E');
        let backend = MockBackend::with_drives(vec![drive.clone()]);
        backend.set_faults(MockFaultConfig {
            format_error: Some((1167, "ERROR_DEVICE_NOT_CONNECTED".to_string())),
            ..Default::default()
        });
        let err = ProvisionPipeline::execute(&backend, &make_request(&drive, None), None, |_| {})
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::Err08FormatFailed);
        assert_eq!(err.stage, StageId::NativeNtfsFormat);
        assert_eq!(err.win32_code, Some(1167));
    }

    // 2. Unplug during create_directory
    {
        let drive = MockBackend::sample_removable_usb('E');
        let backend = MockBackend::with_drives(vec![drive.clone()]);
        backend.set_faults(MockFaultConfig {
            unplug_at_create_dir: true,
            ..Default::default()
        });
        let err = ProvisionPipeline::execute(&backend, &make_request(&drive, None), None, |_| {})
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::Err10ProvisionIoFailed);
        assert_eq!(err.stage, StageId::ProvisionStructure);
    }

    // 3. Unplug during manifest write
    {
        let drive = MockBackend::sample_removable_usb('E');
        let backend = MockBackend::with_drives(vec![drive.clone()]);
        backend.set_faults(MockFaultConfig {
            unplug_on_file_name: Some(MANIFEST_FILENAME.to_string()),
            ..Default::default()
        });
        let err = ProvisionPipeline::execute(&backend, &make_request(&drive, None), None, |_| {})
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::Err10ProvisionIoFailed);
        assert_eq!(err.stage, StageId::SignManifestAndBitLocker);
    }

    // 4. Unplug during ACL application
    {
        let drive = MockBackend::sample_removable_usb('E');
        let backend = MockBackend::with_drives(vec![drive.clone()]);
        backend.set_faults(MockFaultConfig {
            unplug_at_acl: true,
            ..Default::default()
        });
        let err = ProvisionPipeline::execute(&backend, &make_request(&drive, None), None, |_| {})
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::Err11AclApplicationFailed);
        assert_eq!(err.stage, StageId::ApplyCanonicalAcls);
    }
}

#[test]
fn sc10_device_swap_guid_and_serial_mismatch_aborts() {
    let usb_a = MockBackend::sample_removable_usb('E');
    let mut usb_b = MockBackend::sample_removable_usb('E');
    usb_b.volume_guid = "\\\\?\\Volume{99999999-8888-7777-6666-555555555555}\\".to_string();
    usb_b.serial_number = "DIFFERENT_SERIAL_999".to_string();

    let backend = MockBackend::with_drives(vec![usb_a.clone()]);
    let req = make_request(&usb_a, None);

    // Swap USB A -> USB B on same drive letter E: before execution!
    backend.swap_drive(usb_b);

    let err = ProvisionPipeline::execute(&backend, &req, None, |_| {}).unwrap_err();
    assert_eq!(err.code, ErrorCode::Err05DeviceChangedOrMissing);
    assert_eq!(err.stage, StageId::DeviceSafetyGuard);
    assert_eq!(backend.get_volume_fs_info('E').unwrap().filesystem, "FAT32");
}

#[test]
fn sc13_and_sc14_scale_capacity_thresholds_and_multipartition_warnings() {
    // 64 GiB & 256 GiB removable USBs allowed
    let mut usb_256 = MockBackend::sample_removable_usb('E');
    usb_256.size_bytes = 256 * 1024 * 1024 * 1024;
    usb_256.partition_count = 2; // multi-partition (SC-14)
    match evaluate_drive_safety(&usb_256, &SafetyPolicy::default()) {
        DriveSafetyVerdict::Allowed { warnings } => {
            assert!(warnings.iter().any(|w| w.contains("2 phân vùng")));
        }
        other => panic!("Expected Allowed with multi-partition warning, got {:?}", other),
    }

    // Progress reporting emits monotonic updates through 100%
    let backend = MockBackend::with_drives(vec![usb_256.clone()]);
    let mut req = make_request(&usb_256, None);
    req.format_mode = FormatMode::SecureZeroFillNtfs;
    let mut percents = Vec::new();
    let res = ProvisionPipeline::execute(&backend, &req, None, |p| percents.push(p.percent))
        .unwrap();
    assert!(res.success);
    assert!(percents.len() >= 10);
    assert_eq!(*percents.last().unwrap(), 100);
    assert!(percents.windows(2).all(|w| w[0] <= w[1]));

    // 512 GiB USB blocked by default, allowed ONLY with explicit override
    let mut usb_512 = MockBackend::sample_removable_usb('F');
    usb_512.size_bytes = 512 * 1024 * 1024 * 1024;
    assert!(matches!(
        evaluate_drive_safety(&usb_512, &SafetyPolicy::default()),
        DriveSafetyVerdict::Blocked { .. }
    ));
    let override_policy = SafetyPolicy {
        allow_fixed_usb_override: true,
        ..SafetyPolicy::default()
    };
    match evaluate_drive_safety(&usb_512, &override_policy) {
        DriveSafetyVerdict::Allowed { warnings } => {
            assert!(warnings.iter().any(|w| w.contains("CẢNH BÁO ĐỎ")));
        }
        other => panic!("Expected Allowed with override warning, got {:?}", other),
    }
}

#[test]
fn sc15_write_protected_hardware_media_blocked_at_preflight() {
    let mut drive = MockBackend::sample_removable_usb('E');
    drive.is_writable = false;

    assert!(matches!(
        evaluate_drive_safety(&drive, &SafetyPolicy::default()),
        DriveSafetyVerdict::Blocked { .. }
    ));

    let backend = MockBackend::with_drives(vec![drive.clone()]);
    let err = ProvisionPipeline::execute(&backend, &make_request(&drive, None), None, |_| {})
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::Err06MediaWriteProtected);
    assert_eq!(err.stage, StageId::DeviceSafetyGuard);
}

#[test]
fn sc16_acl_failure_quarantines_and_verify_reports_fail() {
    let drive = MockBackend::sample_removable_usb('E');
    let backend = MockBackend::with_drives(vec![drive.clone()]);
    backend.set_faults(MockFaultConfig {
        acl_fail_target: Some("DATA_2345ABCD".to_string()),
        ..Default::default()
    });

    let err = ProvisionPipeline::execute(&backend, &make_request(&drive, None), None, |_| {})
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::Err11AclApplicationFailed);
    assert_eq!(err.stage, StageId::ApplyCanonicalAcls);

    // Post-failure Verify MUST report FAIL (Root still writable, manifest absent)
    let report = VerifyEngine::verify(&backend, 'E', None);
    assert_eq!(report.status, VerifyStatus::Fail);
    assert!(report.checks.iter().any(|c| c.check_id == "CHK-07" && !c.passed));
}

#[test]
fn sc17_re_hardening_idempotent_two_consecutive_runs() {
    let drive = MockBackend::sample_removable_usb('E');
    let kp = generate_ed25519_keypair();
    let backend = MockBackend::with_drives(vec![drive.clone()]);

    // Run 1: fresh FAT32 -> hardened NTFS
    let mut req1 = make_request(&drive, Some(kp.signing_key_hex.clone()));
    req1.data_dir_name = "DATA_FIRST234".to_string();
    let res1 = ProvisionPipeline::execute(&backend, &req1, None, |_| {}).unwrap();
    assert!(res1.success);

    // Run 2: directly re-harden the already locked NTFS USB with a new DATA_* name
    let mut req2 = make_request(&drive, Some(kp.signing_key_hex.clone()));
    req2.data_dir_name = "DATA_SECOND56".to_string();
    let res2 = ProvisionPipeline::execute(&backend, &req2, None, |_| {}).unwrap();
    assert!(res2.success);
    assert_eq!(res2.verify_report.unwrap().status, VerifyStatus::Pass);

    let entries = backend.list_root_entries('E').unwrap();
    assert!(entries.contains(&"DATA_SECOND56".to_string()));
    assert!(!entries.contains(&"DATA_FIRST234".to_string()));
}

#[test]
fn sc18_post_provision_acl_tamper_detected_by_verify() {
    let drive = MockBackend::sample_removable_usb('E');
    let kp = generate_ed25519_keypair();
    let backend = MockBackend::with_drives(vec![drive.clone()]);

    let req = make_request(&drive, Some(kp.signing_key_hex.clone()));
    ProvisionPipeline::execute(&backend, &req, None, |_| {}).unwrap();
    assert_eq!(
        VerifyEngine::verify(&backend, 'E', Some(&kp.verifying_key_hex)).status,
        VerifyStatus::Pass
    );

    // Tamper Root ACL to allow Everyone Full Control
    backend.inject_sddl(
        'E',
        "",
        "O:S-1-5-32-544G:S-1-5-32-544D:P(A;OICI;FA;;;S-1-1-0)(A;OICI;FA;;;S-1-5-18)(A;OICI;FA;;;S-1-5-32-544)",
    );
    let report = VerifyEngine::verify(&backend, 'E', Some(&kp.verifying_key_hex));
    assert_eq!(report.status, VerifyStatus::Fail);
    assert!(report.checks.iter().any(|c| c.check_id == "CHK-05" && !c.passed));
    assert!(report.checks.iter().any(|c| c.check_id == "CHK-07" && !c.passed));
}

#[test]
fn sc20_linux_offline_tamper_detected_as_tampered() {
    let kp = generate_ed25519_keypair();

    // Case A: Linux offline adds an unexpected file at Root
    {
        let drive = MockBackend::sample_removable_usb('E');
        let backend = MockBackend::with_drives(vec![drive.clone()]);
        let mut req = make_request(&drive, Some(kp.signing_key_hex.clone()));
        req.include_autorun_icon = true;
        ProvisionPipeline::execute(&backend, &req, None, |_| {}).unwrap();

        backend.simulate_linux_offline_add_file('E', "evil_payload.exe", b"MZ_FAKE");
        let report = VerifyEngine::verify(&backend, 'E', Some(&kp.verifying_key_hex));
        assert_eq!(report.status, VerifyStatus::Tampered);
        assert!(report.checks.iter().any(|c| c.check_id == "CHK-03" && !c.passed));
    }

    // Case B: Linux offline alters 1 byte in AUTORUN.INF
    {
        let drive = MockBackend::sample_removable_usb('E');
        let backend = MockBackend::with_drives(vec![drive.clone()]);
        let mut req = make_request(&drive, Some(kp.signing_key_hex.clone()));
        req.include_autorun_icon = true;
        ProvisionPipeline::execute(&backend, &req, None, |_| {}).unwrap();

        backend.simulate_linux_offline_modify_file(
            'E',
            "AUTORUN.INF",
            b"[AutoRun]\r\nopen=malware.exe\r\n",
        );
        let report = VerifyEngine::verify(&backend, 'E', Some(&kp.verifying_key_hex));
        assert_eq!(report.status, VerifyStatus::Tampered);
        assert!(report.checks.iter().any(|c| c.check_id == "CHK-04" && !c.passed));
    }

    // Case C: Linux offline flips 1 byte of usbat-manifest.json -> Ed25519 catches it
    {
        let drive = MockBackend::sample_removable_usb('E');
        let backend = MockBackend::with_drives(vec![drive.clone()]);
        let req = make_request(&drive, Some(kp.signing_key_hex.clone()));
        ProvisionPipeline::execute(&backend, &req, None, |_| {}).unwrap();

        let mut raw_manifest = backend.read_file('E', MANIFEST_FILENAME).unwrap();
        let sig = String::from_utf8(backend.read_file('E', MANIFEST_SIG_FILENAME).unwrap()).unwrap();
        assert!(verify_manifest_signature(&raw_manifest, &sig, &kp.verifying_key_hex).is_ok());

        raw_manifest[5] ^= 0x01;
        backend.simulate_linux_offline_modify_file('E', MANIFEST_FILENAME, &raw_manifest);

        let report = VerifyEngine::verify(&backend, 'E', Some(&kp.verifying_key_hex));
        assert_eq!(report.status, VerifyStatus::Tampered);
        assert_eq!(report.manifest_verified, Some(false));
        assert!(report.checks.iter().any(|c| c.check_id == "CHK-02" && !c.passed));
    }
}

#[test]
fn sc22_bitlocker_locked_warning_and_recovery_key_guard() {
    let mut drive = MockBackend::sample_removable_usb('E');
    drive.bitlocker_locked = true;
    assert!(drive.display_summary().contains("[BitLocker Locked]"));
    match evaluate_drive_safety(&drive, &SafetyPolicy::default()) {
        DriveSafetyVerdict::Allowed { warnings } => {
            assert!(warnings.iter().any(|w| w.contains("BitLocker Locked")));
        }
        other => panic!("Expected Allowed with BitLocker warning, got {:?}", other),
    }

    let backend = MockBackend::with_drives(vec![drive.clone()]);

    // Missing recovery key confirmation MUST abort BEFORE formatting (ERR-13)!
    let bl_dir = tempdir().unwrap();
    let bl_rec_path = bl_dir.path().join("recovery_E.txt").to_string_lossy().into_owned();
    let mut req_missing_guard = make_request(&drive, None);
    req_missing_guard.bitlocker = Some(BitLockerConfig {
        enabled: true,
        used_space_only: true,
        passphrase: None,
        recovery_key_saved_path: Some(bl_rec_path.clone()),
        recovery_key_confirmed_last4: None,
    });
    let err = ProvisionPipeline::execute(&backend, &req_missing_guard, None, |_| {}).unwrap_err();
    assert_eq!(err.code, ErrorCode::Err13BitLockerRecoveryGuard);
    assert_eq!(err.stage, StageId::InputValidation);
    assert_eq!(backend.get_volume_fs_info('E').unwrap().filesystem, "FAT32");

    // Valid BitLocker Recovery Key Guard succeeds and emits hint
    let mut req_ok = make_request(&drive, None);
    req_ok.bitlocker = Some(BitLockerConfig {
        enabled: true,
        used_space_only: true,
        passphrase: None,
        recovery_key_saved_path: Some(bl_rec_path),
        recovery_key_confirmed_last4: Some("4829".to_string()),
    });
    let res = ProvisionPipeline::execute(&backend, &req_ok, None, |_| {}).unwrap();
    assert!(res.success);
    assert_eq!(res.recovery_key_hint.as_deref(), Some("****-4829"));
}

#[test]
fn sc23_locale_independent_binary_sids_and_windows_roundtrip() {
    let matrix = build_canonical_acl_matrix("DATA_2345ABCD", ProvisionProfile::DataOnlyNoExec, true);
    for spec in &matrix.targets {
        assert!(!spec.sddl.contains("Everyone"));
        assert!(!spec.sddl.contains("Administrators"));
        assert!(!spec.sddl.contains("SYSTEM"));
        assert!(spec.sddl.contains("D:P("));
        assert!(spec.sddl.contains(SID_SYSTEM));
        assert!(spec.sddl.contains(SID_ADMINISTRATORS));
        assert!(spec.sddl.contains(SID_EVERYONE));
        assert!(!contains_orphan_local_sid(&spec.sddl));
    }

    // Verify Windows alias round-trip (BA/SY/WD/PAI)
    let data_spec = matrix
        .targets
        .iter()
        .find(|t| t.relative_path == "DATA_2345ABCD")
        .unwrap();
    let windows_returned = "O:BAG:BAD:PAI(D;OIIO;0x00000020;;;WD)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;0x001201bf;;;WD)(A;OICIIO;0x001301df;;;WD)";
    assert!(verify_sddl_matches(&data_spec.sddl, windows_returned));
}

#[test]
fn sc24_silent_format_failure_leaving_fat32_hard_gated() {
    let drive = MockBackend::sample_removable_usb('E');
    let backend = MockBackend::with_drives(vec![drive.clone()]);
    backend.set_faults(MockFaultConfig {
        format_silent_leave_fs: Some("FAT32".to_string()),
        ..Default::default()
    });

    let err = ProvisionPipeline::execute(&backend, &make_request(&drive, None), None, |_| {})
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::Err09PostFormatNotNtfs);
    assert_eq!(err.stage, StageId::NativeNtfsFormat);
    // Zero junk folders created on FAT32!
    assert!(backend.list_root_entries('E').unwrap().is_empty());
}

#[test]
fn sc25_truncated_zero_byte_file_write_caught_by_readback() {
    let drive = MockBackend::sample_removable_usb('E');
    let backend = MockBackend::with_drives(vec![drive.clone()]);
    backend.set_faults(MockFaultConfig {
        truncate_write_file_name: Some(MANIFEST_FILENAME.to_string()),
        ..Default::default()
    });

    let err = ProvisionPipeline::execute(&backend, &make_request(&drive, None), None, |_| {})
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::Err10ProvisionIoFailed);
    assert!(err.message_vi.contains("cắt cụt") || err.message_vi.contains("read-back"));
}

#[test]
fn sc26_readonly_audit_log_directory_returns_err15_without_panic() {
    let dir = tempdir().unwrap();

    #[cfg(unix)]
    let (log_path, cleanup_dir) = {
        let ro_dir = dir.path().join("readonly_logs");
        fs::create_dir(&ro_dir).unwrap();
        fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o555)).unwrap();
        (ro_dir.join("audit.jsonl"), Some(ro_dir))
    };

    #[cfg(not(unix))]
    let (log_path, cleanup_dir): (std::path::PathBuf, Option<std::path::PathBuf>) = {
        let blocker_file = dir.path().join("not_a_dir");
        fs::write(&blocker_file, b"x").unwrap();
        (blocker_file.join("audit.jsonl"), None)
    };

    let drive = MockBackend::sample_removable_usb('E');
    let backend = MockBackend::with_drives(vec![drive.clone()]);

    let err =
        ProvisionPipeline::execute(&backend, &make_request(&drive, None), Some(&log_path), |_| {})
            .unwrap_err();
    assert_eq!(err.code, ErrorCode::Err15AuditLogFailed);
    assert_eq!(err.stage, StageId::CommitAuditLog);

    #[cfg(unix)]
    if let Some(ro_dir) = cleanup_dir {
        let _ = fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o755));
    }
    #[cfg(not(unix))]
    let _ = cleanup_dir;
}

#[test]
fn sc28_orphan_local_sid_detected_as_fail() {
    let drive = MockBackend::sample_removable_usb('E');
    let kp = generate_ed25519_keypair();
    let backend = MockBackend::with_drives(vec![drive.clone()]);

    let req = make_request(&drive, Some(kp.signing_key_hex.clone()));
    ProvisionPipeline::execute(&backend, &req, None, |_| {}).unwrap();

    // Inject machine-local SID S-1-5-21-... onto DATA_* simulating cross-machine Orphan SID
    backend.inject_sddl(
        'E',
        "DATA_2345ABCD",
        "O:S-1-5-21-3623811015-3361044348-30300820-1013G:S-1-5-32-544D:P(D;OIIO;0x00000020;;;S-1-1-0)(A;OICI;FA;;;S-1-5-18)(A;OICI;FA;;;S-1-5-32-544)(A;;0x001201bf;;;S-1-1-0)(A;OICIIO;0x001301df;;;S-1-1-0)",
    );

    let report = VerifyEngine::verify(&backend, 'E', Some(&kp.verifying_key_hex));
    assert_eq!(report.status, VerifyStatus::Fail);
    assert!(report.checks.iter().any(|c| c.check_id == "CHK-06" && !c.passed));
}

#[test]
fn sc30_unsafe_drives_blocked_hdd_sata_nvme_system_fixed() {
    let mut c_sys = MockBackend::sample_removable_usb('C');
    c_sys.bus_type = BusType::Nvme;
    c_sys.removable_media = false;
    c_sys.is_system_or_boot = true;
    c_sys.size_bytes = 512 * 1024 * 1024 * 1024;

    let mut d_sata = MockBackend::sample_removable_usb('D');
    d_sata.bus_type = BusType::Sata;
    d_sata.removable_media = false;
    d_sata.has_pagefile_or_hiber = true;

    let mut f_usb_hdd = MockBackend::sample_removable_usb('F');
    f_usb_hdd.bus_type = BusType::Usb;
    f_usb_hdd.removable_media = false;
    f_usb_hdd.incurs_seek_penalty = true; // Spinning 1TB USB HDD!
    f_usb_hdd.size_bytes = 1024 * 1024 * 1024 * 1024;

    let mut g_fixed_usb_ssd = MockBackend::sample_removable_usb('G');
    g_fixed_usb_ssd.bus_type = BusType::Usb;
    g_fixed_usb_ssd.removable_media = false;
    g_fixed_usb_ssd.incurs_seek_penalty = false;
    g_fixed_usb_ssd.size_bytes = 128 * 1024 * 1024 * 1024;

    let e_flash = MockBackend::sample_removable_usb('E');

    let all = vec![c_sys, d_sata, f_usb_hdd.clone(), g_fixed_usb_ssd, e_flash];

    // Default SafetyPolicy: ONLY E: (Removable USB Flash) is allowed!
    let verdicts = filter_safe_drives(&all, &SafetyPolicy::default());
    let allowed_letters: Vec<char> = verdicts
        .iter()
        .filter_map(|(d, v)| matches!(v, DriveSafetyVerdict::Allowed { .. }).then_some(d.drive_letter))
        .collect();
    assert_eq!(allowed_letters, vec!['E']);

    // Even with allow_fixed_usb_override = true: C:, D:, and Spinning USB HDD F: stay HARD-BLOCKED!
    let override_verdicts = filter_safe_drives(
        &all,
        &SafetyPolicy {
            allow_fixed_usb_override: true,
            ..SafetyPolicy::default()
        },
    );
    let override_allowed: Vec<char> = override_verdicts
        .iter()
        .filter_map(|(d, v)| matches!(v, DriveSafetyVerdict::Allowed { .. }).then_some(d.drive_letter))
        .collect();
    assert_eq!(override_allowed, vec!['G', 'E']);

    // Pipeline blocks spinning HDD F: with ERR-03 even if override is requested
    let backend = MockBackend::with_drives(vec![f_usb_hdd.clone()]);
    let mut req = make_request(&f_usb_hdd, None);
    req.allow_fixed_usb_override = true;
    let err = ProvisionPipeline::execute(&backend, &req, None, |_| {}).unwrap_err();
    assert_eq!(err.code, ErrorCode::Err03UnsafeDriveBlocked);
}

#[test]
fn sc31_modern_system_dirs_no_legacy_recycler_and_all_three_profiles() {
    let kp = generate_ed25519_keypair();

    // 1. DataOnlyNoExec (default)
    {
        let drive = MockBackend::sample_removable_usb('E');
        let backend = MockBackend::with_drives(vec![drive.clone()]);
        let req = make_request(&drive, Some(kp.signing_key_hex.clone()));
        let res = ProvisionPipeline::execute(&backend, &req, None, |_| {}).unwrap();
        assert!(res.success);

        let entries = backend.list_root_entries('E').unwrap();
        assert!(entries.contains(&"$RECYCLE.BIN".to_string()));
        assert!(entries.contains(&"System Volume Information".to_string()));
        assert!(!entries.iter().any(|e| e.eq_ignore_ascii_case("RECYCLER")));

        let probe = backend.probe_effective_access('E', &req.data_dir_name).unwrap();
        assert!(probe.root_everyone_can_list);
        assert!(!probe.root_everyone_can_write);
        assert!(probe.data_everyone_can_write);
        assert!(!probe.data_everyone_can_delete_self);
        assert!(!probe.data_everyone_can_execute);
        assert!(probe.recycle_bin_everyone_blocked);
        assert!(probe.svi_everyone_blocked);
        assert!(!probe.volume_readonly);
    }

    // 2. StandardWritable
    {
        let drive = MockBackend::sample_removable_usb('E');
        let backend = MockBackend::with_drives(vec![drive.clone()]);
        let mut req = make_request(&drive, Some(kp.signing_key_hex.clone()));
        req.profile = ProvisionProfile::StandardWritable;
        let res = ProvisionPipeline::execute(&backend, &req, None, |_| {}).unwrap();
        assert!(res.success);

        let probe = backend.probe_effective_access('E', &req.data_dir_name).unwrap();
        assert!(probe.data_everyone_can_write);
        assert!(!probe.data_everyone_can_delete_self);
        assert!(probe.data_everyone_can_execute);
        assert!(!probe.volume_readonly);
    }

    // 3. ReadOnlyDistribution
    {
        let drive = MockBackend::sample_removable_usb('E');
        let backend = MockBackend::with_drives(vec![drive.clone()]);
        let mut req = make_request(&drive, Some(kp.signing_key_hex.clone()));
        req.profile = ProvisionProfile::ReadOnlyDistribution;
        let res = ProvisionPipeline::execute(&backend, &req, None, |_| {}).unwrap();
        assert!(res.success);
        assert!(backend.volume_readonly('E'));

        let probe = backend.probe_effective_access('E', &req.data_dir_name).unwrap();
        assert!(!probe.root_everyone_can_write);
        assert!(!probe.data_everyone_can_write);
        assert!(!probe.data_everyone_can_execute);
        assert!(probe.volume_readonly);
        assert_eq!(
            VerifyEngine::verify(&backend, 'E', Some(&kp.verifying_key_hex)).status,
            VerifyStatus::Pass
        );
    }
}

#[test]
fn sc33_audit_hash_chain_records_dryrun_fail_pass_and_detects_tamper() {
    let dir = tempdir().unwrap();
    let audit_path = dir.path().join("usbat_audit.jsonl");
    let drive = MockBackend::sample_removable_usb('E');
    let backend = MockBackend::with_drives(vec![drive.clone()]);

    // 1. Dry-run record
    let mut dry_req = make_request(&drive, None);
    dry_req.dry_run = true;
    let dry_res = ProvisionPipeline::execute(&backend, &dry_req, Some(&audit_path), |_| {}).unwrap();
    assert!(dry_res.dry_run);
    assert!(dry_res.audit_entry_hash.is_some());
    assert_eq!(backend.get_volume_fs_info('E').unwrap().filesystem, "FAT32");

    // 2. Failed run (locked volume) -> recorded in JSONL + OS Event Log
    backend.set_faults(MockFaultConfig {
        lock_fail_processes: Some(vec![LockingProcess {
            pid: 999,
            name: "cmd.exe".to_string(),
            description: "Command Prompt".to_string(),
        }]),
        ..Default::default()
    });
    assert!(ProvisionPipeline::execute(&backend, &make_request(&drive, None), Some(&audit_path), |_| {}).is_err());

    // 3. Successful run -> recorded in JSONL + OS Event Log
    backend.set_faults(MockFaultConfig::default());
    let pass_res = ProvisionPipeline::execute(&backend, &make_request(&drive, None), Some(&audit_path), |_| {}).unwrap();
    assert!(pass_res.success);

    // Verify 3 intact hash-chained records & OS event logs
    assert_eq!(verify_audit_chain(&audit_path).unwrap(), 3);
    let os_logs = backend.event_logs();
    assert!(os_logs.iter().any(|(id, _, _)| id == "USBAT_PROVISION_FAIL"));
    assert!(os_logs.iter().any(|(id, _, _)| id == "USBAT_PROVISION_PASS"));

    // Tamper 1 byte in JSONL -> both verify_audit_chain and AuditLogger::open fail closed!
    let raw = fs::read_to_string(&audit_path).unwrap();
    let tampered = raw.replacen("DRY_RUN", "DRY_FUN", 1);
    fs::write(&audit_path, tampered).unwrap();

    assert!(verify_audit_chain(&audit_path).is_err());
    assert!(AuditLogger::open(&audit_path).is_err());
}

#[test]
fn err12_invalid_signing_key_and_err14_post_flight_auto_verify_gate() {
    let drive = MockBackend::sample_removable_usb('E');
    let backend = MockBackend::with_drives(vec![drive.clone()]);

    // ERR-12: malformed signing key caught BEFORE disk format
    let bad_key_req = make_request(&drive, Some("not_valid_hex".to_string()));
    let err12 = ProvisionPipeline::execute(&backend, &bad_key_req, None, |_| {}).unwrap_err();
    assert_eq!(err12.code, ErrorCode::Err12CryptoOrManifestFailed);
    assert_eq!(backend.get_volume_fs_info('E').unwrap().filesystem, "FAT32");

    // ERR-14: Root SDDL silently corrupted after lock -> mandatory Post-Flight Auto-Verify fails closed!
    backend.set_faults(MockFaultConfig {
        post_lock_corrupt_root_sddl: Some(
            "O:S-1-5-32-544G:S-1-5-32-544D:(A;OICI;FA;;;S-1-1-0)".to_string(),
        ),
        ..Default::default()
    });
    let err14 = ProvisionPipeline::execute(&backend, &make_request(&drive, None), None, |_| {})
        .unwrap_err();
    assert_eq!(err14.code, ErrorCode::Err14PostFlightVerifyFailed);
    assert_eq!(err14.stage, StageId::PostFlightAutoVerify);
}

#[test]
fn contract_error_codes_and_root_constants_conformance() {
    assert_eq!(usbat_core::TOOL_VERSION, "3.3.5");
    assert_eq!(usbat_core::PUBLISHER, "USBAnToan");
    assert_eq!(usbat_core::MANIFEST_FILENAME, "usbat-manifest.json");
    assert_eq!(usbat_core::MANIFEST_SIG_FILENAME, "usbat-manifest.sig");
    assert_eq!(usbat_core::VAULT_MANIFEST_FILENAME, "usbat-vault.json");
    assert_eq!(usbat_core::VAULT_SIG_FILENAME, "usbat-vault.sig");
    assert_eq!(usbat_core::QUARANTINE_DIR_NAME, ".usbat_quarantine");

    let all_codes = [
        (ErrorCode::Err01InsufficientPrivilege, "ERR-01"),
        (ErrorCode::Err02InvalidInput, "ERR-02"),
        (ErrorCode::Err03UnsafeDriveBlocked, "ERR-03"),
        (ErrorCode::Err04ConfirmationMismatch, "ERR-04"),
        (ErrorCode::Err05DeviceChangedOrMissing, "ERR-05"),
        (ErrorCode::Err06MediaWriteProtected, "ERR-06"),
        (ErrorCode::Err07VolumeLockedByProcess, "ERR-07"),
        (ErrorCode::Err08FormatFailed, "ERR-08"),
        (ErrorCode::Err09PostFormatNotNtfs, "ERR-09"),
        (ErrorCode::Err10ProvisionIoFailed, "ERR-10"),
        (ErrorCode::Err11AclApplicationFailed, "ERR-11"),
        (ErrorCode::Err12CryptoOrManifestFailed, "ERR-12"),
        (ErrorCode::Err13BitLockerRecoveryGuard, "ERR-13"),
        (ErrorCode::Err14PostFlightVerifyFailed, "ERR-14"),
        (ErrorCode::Err15AuditLogFailed, "ERR-15"),
    ];
    for (code, expected) in all_codes {
        assert_eq!(code.as_str(), expected);
    }

    // Verify default_backend() compiles and returns a boxed SystemBackend
    let default_b = usbat_core::backend::default_backend();
    let _ = default_b.enumerate_drives();
}

#[test]
fn sc22_bitlocker_recovery_key_rejected_if_on_target_usb() {
    let drive = MockBackend::sample_removable_usb('E');
    let backend = MockBackend::with_drives(vec![drive.clone()]);
    let mut req = make_request(&drive, None);
    req.bitlocker = Some(BitLockerConfig {
        enabled: true,
        used_space_only: true,
        passphrase: None,
        recovery_key_saved_path: Some("E:\\RecoveryKey.txt".to_string()),
        recovery_key_confirmed_last4: Some("7890".to_string()),
    });

    let err = ProvisionPipeline::execute(&backend, &req, None, |_| {})
        .expect_err("saving recovery key onto the encrypted target USB itself must be blocked");
    assert_eq!(err.code, ErrorCode::Err13BitLockerRecoveryGuard);
    assert_eq!(err.stage, StageId::InputValidation);
}

#[test]
fn brand_sanitization_publisher_manifest_and_audit_have_zero_legacy_strings() {
    assert_eq!(usbat_core::PUBLISHER, "USBAnToan");

    let legacy_tokens: Vec<String> = [
        ("btl", "86"),
        ("btl_", "86"),
        ("bộ tư ", "lệnh 86"),
        ("bo tu ", "lenh 86"),
        ("command ", "86"),
        ("viện ", "10"),
        ("vien ", "10"),
        ("phòng ", "attt"),
        ("phong ", "attt"),
        ("pa", "ttt"),
        (".b", "qp"),
        ("ta-", "21"),
        ("v", "kt"),
        ("ban cơ ", "yếu"),
        ("quân ", "đội"),
        ("toàn ", "quân"),
        ("quốc ", "phòng"),
    ]
    .iter()
    .map(|(a, b)| format!("{}{}", a, b))
    .collect();

    let assert_clean = |artifact_name: &str, text: &str| {
        let lower = text.to_lowercase();
        for token in &legacy_tokens {
            assert!(
                !lower.contains(token),
                "Legacy org string '{}' leaked into {}: {}",
                token,
                artifact_name,
                text
            );
        }
    };

    assert_clean("PUBLISHER", usbat_core::PUBLISHER);

    let dir = tempdir().unwrap();
    let audit_path = dir.path().join("audit.jsonl");
    let kp = generate_ed25519_keypair();
    let drive = MockBackend::sample_removable_usb('E');
    let backend = MockBackend::with_drives(vec![drive.clone()]);

    let mut req = make_request(&drive, Some(kp.signing_key_hex.clone()));
    req.include_autorun_icon = true;
    let res = ProvisionPipeline::execute(&backend, &req, Some(&audit_path), |_| {}).unwrap();
    assert!(res.success);

    let manifest_raw = String::from_utf8(backend.read_file('E', MANIFEST_FILENAME).unwrap()).unwrap();
    assert_clean("usbat-manifest.json", &manifest_raw);

    let autorun_raw = String::from_utf8(backend.read_file('E', "AUTORUN.INF").unwrap()).unwrap();
    assert_clean("AUTORUN.INF", &autorun_raw);

    let audit_raw = fs::read_to_string(&audit_path).unwrap();
    assert_eq!(verify_audit_chain(&audit_path).unwrap(), 1);
    assert_clean("audit.jsonl", &audit_raw);

    let result_json = serde_json::to_string(&res).unwrap();
    assert_clean("ProvisionResult", &result_json);

    let verify_report = VerifyEngine::verify(&backend, 'E', Some(&kp.verifying_key_hex));
    assert_eq!(verify_report.status, VerifyStatus::Pass);
    let report_json = serde_json::to_string(&verify_report).unwrap();
    assert_clean("VerifyReport", &report_json);

    for (event_id, severity, msg) in backend.event_logs() {
        assert_clean("EventLog", &format!("{} {} {}", event_id, severity, msg));
    }
}
