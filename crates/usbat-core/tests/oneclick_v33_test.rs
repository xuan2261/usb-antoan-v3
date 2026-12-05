//! Comprehensive Integration Test Suite for **USB An Toàn v3.3.0** One-Click Simple API
//! (`usbat-core::vault`: `oneclick_protect`, `oneclick_scan_and_clean`, `oneclick_safe_copy`,
//! `friendly_threat_label_vi`, `default_safe_copy_dest_dir`, `open_folder_in_file_manager`).

use std::fs;
use std::io::{Cursor, Write};
use std::path::Path;

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use tempfile::tempdir;
use usbat_core::model::ErrorCode;
use usbat_core::shield::{inspect_file_bytes, ThreatKind};
use usbat_core::vault::{
    default_safe_copy_dest_dir, friendly_threat_label_vi, oneclick_protect, oneclick_safe_copy,
    oneclick_scan_and_clean, open_folder_in_file_manager, OneClickCleanReport,
    OneClickProtectReport, OneClickSafeCopyReport, ScanVerdict,
};
use usbat_core::{QUARANTINE_DIR_NAME, TOOL_VERSION, VAULT_MANIFEST_FILENAME, VAULT_SIG_FILENAME};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

fn build_synthetic_pe_bytes() -> Vec<u8> {
    let mut pe = vec![0u8; 0x80];
    pe[0] = b'M';
    pe[1] = b'Z';
    pe[0x3C..0x40].copy_from_slice(&0x40u32.to_le_bytes());
    pe[0x40..0x44].copy_from_slice(b"PE\0\0");
    pe
}

fn build_synthetic_lnk(payload: &[u8]) -> Vec<u8> {
    let mut lnk = Vec::with_capacity(76 + payload.len());
    lnk.extend_from_slice(&[0x4C, 0x00, 0x00, 0x00]);
    lnk.extend_from_slice(&[
        0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x46,
    ]);
    lnk.resize(76, 0u8);
    lnk.extend_from_slice(payload);
    lnk
}

fn build_weaponized_docm_bytes() -> Vec<u8> {
    let mut cursor = Cursor::new(Vec::new());
    {
        let mut writer = ZipWriter::new(&mut cursor);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);

        let content_types = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Default Extension="bin" ContentType="application/vnd.ms-office.vbaProject"/>
  <Override PartName="/word/document.xml" ContentType="application/vnd.ms-word.document.macroEnabled.main+xml"/>
  <Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/>
  <Override PartName="/word/vbaProject.bin" ContentType="application/vnd.ms-office.vbaProject"/>
  <Override PartName="/word/activeX/activeX1.xml" ContentType="application/vnd.ms-office.activeX+xml"/>
</Types>"#;

        let root_rels = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
</Relationships>"#;

        let doc_rels = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>
  <Relationship Id="rId2" Type="http://schemas.microsoft.com/office/2006/relationships/vbaProject" Target="vbaProject.bin"/>
  <Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/attachedTemplate" Target="https://evil.example/template.dotm" TargetMode="External"/>
  <Relationship Id="rId4" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/oleObject" Target="embeddings/oleObject1.bin"/>
  <Relationship Id="rId5" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/control" Target="activeX/activeX1.xml"/>
</Relationships>"#;

        let doc_xml = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body>
    <w:p><w:r><w:t>Ke hoach cong tac quy 4</w:t></w:r></w:p>
    <w:p><w:r><w:instrText>DDEAUTO c:\\windows\\system32\\cmd.exe "/k calc.exe"</w:instrText></w:r></w:p>
  </w:body>
</w:document>"#;

        let styles_xml = r#"<?xml version="1.0" encoding="UTF-8"?><w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"/>"#;

        let entries: &[(&str, &[u8])] = &[
            ("[Content_Types].xml", content_types.as_bytes()),
            ("_rels/.rels", root_rels.as_bytes()),
            ("word/_rels/document.xml.rels", doc_rels.as_bytes()),
            ("word/document.xml", doc_xml.as_bytes()),
            ("word/styles.xml", styles_xml.as_bytes()),
            ("word/vbaProject.bin", b"\xD0\xCF\x11\xE0FAKE_VBA_MACRO"),
            ("word/activeX/activeX1.xml", b"<ax:ocx/>"),
            ("word/embeddings/oleObject1.bin", b"FAKE_OLE_OBJECT"),
        ];

        for (name, data) in entries {
            writer.start_file(*name, opts).unwrap();
            writer.write_all(data).unwrap();
        }
        writer.finish().unwrap();
    }
    cursor.into_inner()
}

fn assert_no_crypto_or_enum_jargon(text: &str) {
    let forbidden = [
        "Ed25519",
        "SHA-256",
        "OOXML",
        "ExecutableBinary",
        "MaliciousShortcutLnk",
        "DangerousScript",
        "BidiFilenameSpoof",
        "DoubleExtensionSpoof",
        "OfficeMacroOrActive",
        "PdfActiveContent",
        "ZipBombOrEncrypted",
        "HiddenSuspiciousFile",
        "InjectedUnauthorizedFile",
        "ModifiedOrRansomwareFile",
        "DeletedSealedFile",
        "TamperedVaultManifest",
        "verifying_key",
        "usbat-vault.json",
    ];
    for term in forbidden {
        assert!(
            !text.contains(term),
            "Plain-Vietnamese text should not leak technical jargon '{}': {}",
            term,
            text
        );
    }
}

#[test]
fn tool_version_is_bumped_to_331() {
    assert_eq!(TOOL_VERSION, "3.3.1");
}

#[test]
fn oneclick_protect_clean_usb_seals_silently_and_passes_scan() {
    let usb = tempdir().unwrap();
    let key_dir = tempdir().unwrap();

    fs::write(usb.path().join("BaoCao.txt"), b"Noi dung bao cao sach").unwrap();
    fs::create_dir_all(usb.path().join("DuLieu")).unwrap();
    fs::write(usb.path().join("DuLieu/KeHoach.csv"), b"stt,ten\n1,A\n").unwrap();

    let report = oneclick_protect(usb.path(), Some(key_dir.path()), Some("USB_CA_NHAN")).unwrap();

    assert_eq!(report.status, "PROTECTED");
    assert_eq!(report.files_protected, 2);
    assert_eq!(report.threats_cleaned, 0);
    assert_eq!(report.unhidden_count, 0);
    assert_eq!(report.scan_before.verdict, ScanVerdict::Clean);
    assert!(report.clean.is_none());
    let seal = report.seal.as_ref().expect("seal report must be present");
    assert!(seal.sealed);
    assert_eq!(seal.files_sealed, 2);

    assert!(usb.path().join(VAULT_MANIFEST_FILENAME).is_file());
    assert!(usb.path().join(VAULT_SIG_FILENAME).is_file());
    assert!(key_dir.path().join("personal.key").is_file());
    assert!(key_dir.path().join("personal.pub").is_file());

    assert!(!report.headline_vi.is_empty());
    assert!(!report.detail_vi.is_empty());
    assert_no_crypto_or_enum_jargon(&report.headline_vi);
    assert_no_crypto_or_enum_jargon(&report.detail_vi);

    // JSON round-trip contract stability
    let json = serde_json::to_string(&report).unwrap();
    let decoded: OneClickProtectReport = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded, report);

    // Subsequent 1-click scan verifies Ed25519 signature automatically and returns CLEAN
    let scan_report = oneclick_scan_and_clean(usb.path(), Some(key_dir.path())).unwrap();
    assert_eq!(scan_report.status, "CLEAN");
    assert_eq!(scan_report.scan.verdict, ScanVerdict::Clean);
    assert_eq!(scan_report.scan.manifest_signature_valid, Some(true));
    assert!(scan_report.clean.is_none());
}

#[test]
fn oneclick_protect_infected_usb_auto_cleans_and_seals() {
    let usb = tempdir().unwrap();
    let key_dir = tempdir().unwrap();

    fs::write(usb.path().join("TaiLieuSach.txt"), b"Van ban quan trong").unwrap();
    fs::write(usb.path().join("virus.exe"), build_synthetic_pe_bytes()).unwrap();
    fs::write(
        usb.path().join("ThuMuc.lnk"),
        build_synthetic_lnk(b"cmd.exe /c start virus.exe"),
    )
    .unwrap();
    fs::write(usb.path().join("tu_chay.bat"), b"@echo off\ncalc.exe\n").unwrap();

    let report = oneclick_protect(usb.path(), Some(key_dir.path()), None).unwrap();

    assert_eq!(report.status, "CLEANED_AND_PROTECTED");
    assert_eq!(report.threats_cleaned, 3);
    assert_eq!(report.files_protected, 1);
    assert_eq!(report.scan_before.verdict, ScanVerdict::Infected);

    let clean = report.clean.as_ref().expect("clean report must be present");
    assert_eq!(clean.quarantined_count, 3);
    assert_eq!(clean.post_scan_verdict, ScanVerdict::Clean);

    let seal = report.seal.as_ref().expect("seal report must be present");
    assert!(seal.sealed);
    assert_eq!(seal.files_sealed, 1);

    // Malware moved out of USB root into .usbat_quarantine, clean file preserved
    assert!(usb.path().join("TaiLieuSach.txt").is_file());
    assert!(!usb.path().join("virus.exe").exists());
    assert!(!usb.path().join("ThuMuc.lnk").exists());
    assert!(!usb.path().join("tu_chay.bat").exists());
    let q_entries = fs::read_dir(usb.path().join(QUARANTINE_DIR_NAME))
        .unwrap()
        .count();
    assert_eq!(q_entries, 3);

    assert_no_crypto_or_enum_jargon(&report.headline_vi);
    assert_no_crypto_or_enum_jargon(&report.detail_vi);

    // Subsequent scan is completely CLEAN
    let post = oneclick_scan_and_clean(usb.path(), Some(key_dir.path())).unwrap();
    assert_eq!(post.status, "CLEAN");
    assert_eq!(post.scan.manifest_signature_valid, Some(true));
}

#[test]
fn oneclick_protect_residual_non_critical_office_warning_seals_with_force() {
    let usb = tempdir().unwrap();
    let key_dir = tempdir().unwrap();

    fs::write(usb.path().join("GhiChu.txt"), b"Ghi chu binh thuong").unwrap();
    fs::write(usb.path().join("KeHoach.docm"), build_weaponized_docm_bytes()).unwrap();
    fs::write(usb.path().join("payload.exe"), build_synthetic_pe_bytes()).unwrap();

    let report = oneclick_protect(usb.path(), Some(key_dir.path()), None).unwrap();

    assert_eq!(report.status, "CLEANED_AND_PROTECTED");
    assert_eq!(report.threats_cleaned, 1);
    assert_eq!(report.files_protected, 2);
    assert!(report.seal.as_ref().unwrap().sealed);
    assert!(!usb.path().join("payload.exe").exists());
    assert!(usb.path().join("KeHoach.docm").is_file());
    assert!(report.detail_vi.contains("Lấy tài liệu sạch"));
    assert_no_crypto_or_enum_jargon(&report.headline_vi);
    assert_no_crypto_or_enum_jargon(&report.detail_vi);

    // Also verify case with ONLY a macro document (no quarantined malware -> PROTECTED)
    let usb2 = tempdir().unwrap();
    fs::write(usb2.path().join("KeHoach.docm"), build_weaponized_docm_bytes()).unwrap();
    let report2 = oneclick_protect(usb2.path(), Some(key_dir.path()), None).unwrap();
    assert_eq!(report2.status, "PROTECTED");
    assert_eq!(report2.threats_cleaned, 0);
    assert_eq!(report2.files_protected, 1);
    assert!(report2.seal.as_ref().unwrap().sealed);
    assert_no_crypto_or_enum_jargon(&report2.headline_vi);
    assert_no_crypto_or_enum_jargon(&report2.detail_vi);
}

#[test]
fn oneclick_scan_and_clean_clean_usb_writes_zero_bytes() {
    let usb = tempdir().unwrap();
    let key_dir = tempdir().unwrap();
    let doc_path = usb.path().join("TaiLieu.txt");
    fs::write(&doc_path, b"Tai lieu hoan toan sach").unwrap();

    #[cfg(unix)]
    {
        // Make USB mount directory read-only to prove zero writes occur on CLEAN scan
        fs::set_permissions(usb.path(), fs::Permissions::from_mode(0o555)).unwrap();
    }

    let report = oneclick_scan_and_clean(usb.path(), Some(key_dir.path())).unwrap();

    #[cfg(unix)]
    {
        fs::set_permissions(usb.path(), fs::Permissions::from_mode(0o755)).unwrap();
    }

    assert_eq!(report.status, "CLEAN");
    assert_eq!(report.threats_found, 0);
    assert_eq!(report.threats_cleaned, 0);
    assert_eq!(report.unhidden_count, 0);
    assert!(report.friendly_findings.is_empty());
    assert!(report.clean.is_none());
    assert_eq!(report.scan.verdict, ScanVerdict::Clean);
    assert_no_crypto_or_enum_jargon(&report.headline_vi);
    assert_no_crypto_or_enum_jargon(&report.detail_vi);

    // Confirm zero files written to USB or key_dir
    assert!(!usb.path().join(QUARANTINE_DIR_NAME).exists());
    assert!(!usb.path().join(VAULT_MANIFEST_FILENAME).exists());
    assert!(!usb.path().join(VAULT_SIG_FILENAME).exists());
    assert_eq!(fs::read_dir(key_dir.path()).unwrap().count(), 0);

    // JSON round-trip check
    let json = serde_json::to_string(&report).unwrap();
    let decoded: OneClickCleanReport = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded, report);
}

#[test]
fn oneclick_scan_and_clean_infected_and_tampered_usb_auto_cleans_with_friendly_findings() {
    let usb = tempdir().unwrap();
    let key_dir = tempdir().unwrap();

    fs::write(usb.path().join("BaoCao.txt"), b"Du lieu goc duoc bao ve").unwrap();
    let prot = oneclick_protect(usb.path(), Some(key_dir.path()), None).unwrap();
    assert_eq!(prot.status, "PROTECTED");

    // Simulate hostile machine dropping malware, BiDi spoof, and unauthorized injected file
    fs::write(usb.path().join("trojan.exe"), build_synthetic_pe_bytes()).unwrap();
    fs::write(
        usb.path().join("HopDong.pdf.lnk"),
        build_synthetic_lnk(b"powershell -w hidden"),
    )
    .unwrap();
    let bidi_name = "BaoCao\u{202E}fdp.exe";
    fs::write(usb.path().join(bidi_name), build_synthetic_pe_bytes()).unwrap();
    fs::write(usb.path().join("tep_la.txt"), b"file bi chen trai phep").unwrap();

    let report = oneclick_scan_and_clean(usb.path(), Some(key_dir.path())).unwrap();

    assert_eq!(report.status, "CLEANED");
    assert!(report.threats_found >= 4);
    assert_eq!(report.threats_cleaned, 4);
    assert!(report.clean.is_some());
    assert_eq!(
        report.clean.as_ref().unwrap().post_scan_verdict,
        ScanVerdict::Clean
    );
    assert!(!report.friendly_findings.is_empty());

    assert_no_crypto_or_enum_jargon(&report.headline_vi);
    assert_no_crypto_or_enum_jargon(&report.detail_vi);
    for line in &report.friendly_findings {
        assert!(!line.is_empty());
        assert!(
            !line.contains('\u{202E}'),
            "BiDi control character must be stripped from friendly_findings: {:?}",
            line
        );
        assert_no_crypto_or_enum_jargon(line);
    }

    // Only original clean file remains outside metadata/quarantine
    assert!(usb.path().join("BaoCao.txt").is_file());
    assert!(!usb.path().join("trojan.exe").exists());
    assert!(!usb.path().join("HopDong.pdf.lnk").exists());
    assert!(!usb.path().join(bidi_name).exists());
    assert!(!usb.path().join("tep_la.txt").exists());

    // Second run is immediately CLEAN
    let verify = oneclick_scan_and_clean(usb.path(), Some(key_dir.path())).unwrap();
    assert_eq!(verify.status, "CLEAN");
}

#[test]
fn oneclick_scan_and_clean_modified_sealed_file_reports_still_needs_attention() {
    let usb = tempdir().unwrap();
    let key_dir = tempdir().unwrap();

    let doc = usb.path().join("HopDong.txt");
    fs::write(&doc, b"Noi dung ban dau").unwrap();
    oneclick_protect(usb.path(), Some(key_dir.path()), None).unwrap();

    // Tamper with sealed file content (not quarantined automatically to prevent data loss)
    fs::write(&doc, b"Noi dung da bi chinh sua trai phep").unwrap();

    let report = oneclick_scan_and_clean(usb.path(), Some(key_dir.path())).unwrap();
    assert_eq!(report.status, "STILL_NEEDS_ATTENTION");
    assert_eq!(report.threats_found, 1);
    assert_eq!(report.threats_cleaned, 0);
    assert!(doc.is_file());
    assert_eq!(report.friendly_findings.len(), 1);
    assert!(report.friendly_findings[0].contains("HopDong.txt"));
    assert_no_crypto_or_enum_jargon(&report.friendly_findings[0]);
    assert_no_crypto_or_enum_jargon(&report.headline_vi);
    assert_no_crypto_or_enum_jargon(&report.detail_vi);
}

#[test]
fn oneclick_safe_copy_disarms_ooxml_blocks_threats_and_respects_open_folder_false() {
    let usb = tempdir().unwrap();
    let dest = tempdir().unwrap();
    let key_dir = tempdir().unwrap();

    fs::write(usb.path().join("GhiChu.txt"), b"Noi dung sach se").unwrap();
    fs::write(usb.path().join("KeHoach.docm"), build_weaponized_docm_bytes()).unwrap();
    fs::write(
        usb.path().join("HopDong_Active.pdf"),
        b"%PDF-1.7\n1 0 obj << /OpenAction << /S /JavaScript /JS (app.alert(1)) >> >> endobj\n%%EOF\n",
    )
    .unwrap();
    fs::write(usb.path().join("Trojan.exe"), build_synthetic_pe_bytes()).unwrap();
    fs::write(
        usb.path().join("ThuMuc.lnk"),
        build_synthetic_lnk(b"cmd.exe /c evil"),
    )
    .unwrap();

    let report =
        oneclick_safe_copy(usb.path(), Some(dest.path()), Some(key_dir.path()), false).unwrap();

    assert!(!report.folder_opened);
    assert_eq!(report.copied_count, 1);
    assert_eq!(report.disarmed_count, 1);
    assert_eq!(report.blocked_count, 3);
    assert_eq!(report.dest_dir, dest.path().display().to_string());

    // Clean text copied, weaponized .docm disarmed into clean .docx
    assert!(dest.path().join("GhiChu.txt").is_file());
    let disarmed_docx = dest.path().join("KeHoach.docx");
    assert!(disarmed_docx.is_file());
    assert!(!dest.path().join("KeHoach.docm").exists());

    // Verify disarmed .docx has zero findings left
    let disarmed_bytes = fs::read(&disarmed_docx).unwrap();
    assert!(inspect_file_bytes("KeHoach.docx", &disarmed_bytes).is_empty());

    // Active PDF, EXE, and LNK are strictly blocked from entering host folder
    assert!(!dest.path().join("HopDong_Active.pdf").exists());
    assert!(!dest.path().join("Trojan.exe").exists());
    assert!(!dest.path().join("ThuMuc.lnk").exists());

    assert_no_crypto_or_enum_jargon(&report.headline_vi);
    assert_no_crypto_or_enum_jargon(&report.detail_vi);

    // JSON round-trip check
    let json = serde_json::to_string(&report).unwrap();
    let decoded: OneClickSafeCopyReport = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded, report);
}

#[test]
fn friendly_threat_label_vi_covers_all_variants_in_plain_vietnamese() {
    let all_kinds = [
        ThreatKind::ExecutableBinary,
        ThreatKind::MaliciousShortcutLnk,
        ThreatKind::DangerousScript,
        ThreatKind::BidiFilenameSpoof,
        ThreatKind::DoubleExtensionSpoof,
        ThreatKind::OfficeMacroOrActive,
        ThreatKind::PdfActiveContent,
        ThreatKind::ZipBombOrEncrypted,
        ThreatKind::HiddenSuspiciousFile,
        ThreatKind::InjectedUnauthorizedFile,
        ThreatKind::ModifiedOrRansomwareFile,
        ThreatKind::DeletedSealedFile,
        ThreatKind::TamperedVaultManifest,
    ];

    // Exhaustive match guarantees compile failure if a new ThreatKind variant is added without test coverage
    for kind in all_kinds {
        match kind {
            ThreatKind::ExecutableBinary
            | ThreatKind::MaliciousShortcutLnk
            | ThreatKind::DangerousScript
            | ThreatKind::BidiFilenameSpoof
            | ThreatKind::DoubleExtensionSpoof
            | ThreatKind::OfficeMacroOrActive
            | ThreatKind::PdfActiveContent
            | ThreatKind::ZipBombOrEncrypted
            | ThreatKind::HiddenSuspiciousFile
            | ThreatKind::InjectedUnauthorizedFile
            | ThreatKind::ModifiedOrRansomwareFile
            | ThreatKind::DeletedSealedFile
            | ThreatKind::TamperedVaultManifest => {}
        }

        let label = friendly_threat_label_vi(kind);
        assert!(
            !label.trim().is_empty(),
            "Label for {:?} must not be empty",
            kind
        );
        assert_no_crypto_or_enum_jargon(label);
    }
}

#[test]
fn default_safe_copy_dest_dir_is_safe_and_properly_formatted() {
    let dir = default_safe_copy_dest_dir();

    assert!(
        dir.is_absolute(),
        "default_safe_copy_dest_dir must return an absolute path: {}",
        dir.display()
    );
    assert!(
        !dir.exists(),
        "default_safe_copy_dest_dir must be a pure path helper without creating directories"
    );

    let parent_name = dir
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .expect("parent dir name must exist");
    assert_eq!(parent_name, "USBAnToan_TaiLieuSach");

    let ts = dir
        .file_name()
        .and_then(|n| n.to_str())
        .expect("timestamp dir name must exist");
    assert_eq!(ts.len(), 15, "Expected YYYYMMDD_HHMMSS, got '{}'", ts);
    let bytes = ts.as_bytes();
    assert_eq!(bytes[8], b'_');
    assert!(bytes[..8].iter().all(|b| b.is_ascii_digit()));
    assert!(bytes[9..].iter().all(|b| b.is_ascii_digit()));

    let full_str = dir.to_string_lossy();
    assert!(!full_str.contains(".."));
    assert!(!full_str.contains('\0'));
}

#[test]
fn open_folder_in_file_manager_validates_target_and_never_flakes_headless() {
    let tmp = tempdir().unwrap();

    // Missing path -> Err02InvalidInput
    let missing = tmp.path().join("does_not_exist");
    let err_missing = open_folder_in_file_manager(&missing).unwrap_err();
    assert_eq!(err_missing.code, ErrorCode::Err02InvalidInput);

    // File instead of directory -> Err02InvalidInput
    let file_path = tmp.path().join("file.txt");
    fs::write(&file_path, b"not a directory").unwrap();
    let err_file = open_folder_in_file_manager(&file_path).unwrap_err();
    assert_eq!(err_file.code, ErrorCode::Err02InvalidInput);

    // Valid directory -> succeeds cleanly without panic (returns Ok(false) on headless Linux)
    let res = open_folder_in_file_manager(tmp.path()).unwrap();
    #[cfg(target_os = "linux")]
    {
        let has_display = std::env::var_os("DISPLAY")
            .map(|v| !v.is_empty())
            .unwrap_or(false)
            || std::env::var_os("WAYLAND_DISPLAY")
                .map(|v| !v.is_empty())
                .unwrap_or(false);
        if !has_display {
            assert!(!res, "Expected Ok(false) in headless Linux environment");
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = res;
    }
}

#[test]
fn oneclick_apis_reject_missing_mount_path_with_core_error() {
    let tmp = tempdir().unwrap();
    let missing = tmp.path().join("missing_usb_mount");

    let e1 = oneclick_protect(&missing, Some(tmp.path()), None).unwrap_err();
    assert_eq!(e1.code, ErrorCode::Err02InvalidInput);

    let e2 = oneclick_scan_and_clean(&missing, Some(tmp.path())).unwrap_err();
    assert_eq!(e2.code, ErrorCode::Err02InvalidInput);

    let dest = tmp.path().join("out");
    let e3 = oneclick_safe_copy(&missing, Some(Path::new(&dest)), Some(tmp.path()), false)
        .unwrap_err();
    assert_eq!(e3.code, ErrorCode::Err02InvalidInput);
}
