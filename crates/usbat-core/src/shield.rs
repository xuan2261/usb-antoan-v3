//! Cross-OS Pure-Rust Personal Anti-Virus Shield & OOXML Structural Disarmer (`USB An Toàn v3.3.5`).
//!
//! Zero external binaries required. Inspects filenames, executable magic bytes (Windows PE,
//! Linux ELF, macOS Mach-O distinguishing Fat vs Java `.class`, Windows Shell Link `.lnk` with LOLBin escalation, Unix shebangs),
//! `.url`/`.scf`/`desktop.ini`/`.webloc`/`.inetloc`/`.library-ms`/`.searchconnector-ms` UNC/NTLM/WebDAV/protocol-hijack vectors,
//! modern MotW-bypass containers & macOS automation payloads (`.iso`, `.img`, `.vhd`, `.vhdx`,
//! `.chm`, `.scpt`, `.applescript`, `.workflow`, `.action`, `.terminal`), active `.svg` scripts,
//! legacy OLE2 CFBF VBA & RTF active payloads, non-OOXML `.zip` inner-archive & nested-ZIP payloads
//! (up to `MAX_ZIP_ENTRIES`) + Zip Cloaking (LFH/CDFH mismatch & unindexed LFH gaps), OOXML Office archives
//! (UTF-16/entities, XLM 4.0 macrosheets, VBA, ActiveX, OLE/aFChunk/package embeddings, external relationships,
//! plain `DDE `/split `instrText`, zip bombs, encrypted archives),
//! and PDF active content (`/FlateDecode` + `/ObjStm` bounded decompression, non-Flate stream hardening, `/Encrypt`, `/GoToR`, `/GoToE`, `/SubmitForm`, `/ImportData`).

use std::collections::HashSet;
use std::io::{Cursor, Read, Seek, Write};
use std::path::Path;

use flate2::read::ZlibDecoder;
use serde::{Deserialize, Serialize};
use zip::result::ZipError;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

use crate::{
    MANIFEST_FILENAME, MANIFEST_SIG_FILENAME, VAULT_MANIFEST_FILENAME, VAULT_SIG_FILENAME,
};

/// Maximum entries permitted inside a ZIP/OOXML archive before tripping zip-bomb protection.
pub const MAX_ZIP_ENTRIES: usize = 10_000;
/// Maximum total declared/decompressed bytes permitted inside a ZIP/OOXML archive (256 MiB).
pub const MAX_ZIP_TOTAL_UNCOMPRESSED: u64 = 256 * 1024 * 1024;
/// Minimum uncompressed entry size (10 MiB) above which compression ratio > 50:1 triggers zip-bomb detection.
pub const ZIP_BOMB_MIN_UNCOMPRESSED_FOR_RATIO: u64 = 10 * 1024 * 1024;
/// Maximum allowed decompression ratio for entries larger than `ZIP_BOMB_MIN_UNCOMPRESSED_FOR_RATIO`.
pub const ZIP_BOMB_RATIO_THRESHOLD: u64 = 50;
/// Maximum bytes read when inspecting a single XML/RELS entry inside OOXML (16 MiB).
const MAX_XML_ENTRY_READ_BYTES: u64 = 16 * 1024 * 1024;
/// Maximum non-OOXML `.zip` inner entries read for bounded content inspection (DoS cap).
const MAX_ZIP_INNER_INSPECT_ENTRIES: usize = 512;
/// Maximum header bytes read per non-OOXML `.zip` entry (8 KiB catches PE `e_lfanew` stubs).
const MAX_ZIP_INNER_HEADER_READ_BYTES: u64 = 8192;
/// Maximum recursion depth for nested `.zip` archives inside `.zip` (`0` -> `1` -> `2`).
const MAX_NESTED_ZIP_DEPTH: usize = 2;
/// Total uncompressed budget for nested `.zip` / deep inner entry reads (32 MiB).
const MAX_NESTED_ZIP_TOTAL_UNCOMPRESSED: u64 = 32 * 1024 * 1024;
/// Maximum `/FlateDecode` streams decompressed per PDF.
const MAX_PDF_FLATE_STREAMS: usize = 64;
/// Maximum total decompressed bytes across `/FlateDecode` streams per PDF (4 MiB).
const MAX_PDF_FLATE_TOTAL_BYTES: usize = 4 * 1024 * 1024;
/// Maximum total `stream...endstream` objects permitted per PDF (fails closed above ceiling).
const MAX_PDF_TOTAL_STREAMS: usize = 256;
/// Maximum compressed/raw single PDF stream size permitted (16 MiB).
const MAX_PDF_SINGLE_STREAM_BYTES: usize = 16 * 1024 * 1024;
/// Maximum allowed clean root `AUTORUN.INF` size (4 KiB).
const MAX_CLEAN_AUTORUN_BYTES: usize = 4096;

/// OLE2 Compound File Binary Format (CFBF) magic header (`D0 CF 11 E0 A1 B1 1A E1`).
pub(crate) const OLE2_CFBF_MAGIC: [u8; 8] = [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ThreatSeverity {
    Critical, // PE/ELF/Mach-O executable, .lnk calling LOLBin, BiDi spoofing, zip bomb, double-ext executable
    High,     // .lnk shortcut, dangerous script, OOXML VBA macro / external template / OLE / DDE, PDF /JS /Launch /OpenAction
    Medium,   // Hidden non-system file in data dir, unknown macro-enabled extension, password-protected archive
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ThreatKind {
    ExecutableBinary,         // PE, ELF, Mach-O (even when disguised as .pdf/.docx)
    MaliciousShortcutLnk,     // Windows .lnk (especially calling cmd/powershell/msiexec/mshta/wscript/regsvr32)
    DangerousScript,          // .bat/.cmd/.ps1/.vbs/.js/.wsf/.hta/.scr/.sh/.command/.desktop/.app
    BidiFilenameSpoof,        // U+202E / RLO or BiDi override control chars in filename
    DoubleExtensionSpoof,     // e.g. invoice.pdf.exe, folder.docx.lnk
    OfficeMacroOrActive,      // OOXML vbaProject.bin, activeX, oleObject, TargetMode="External", DDEAUTO
    PdfActiveContent,         // /JavaScript, /JS, /OpenAction, /AA, /Launch, /EmbeddedFile, /RichMedia, /XFA
    ZipBombOrEncrypted,       // Compression ratio > 50 or uncompressed > 256 MiB, or encrypted archive
    HiddenSuspiciousFile,     // Hidden file/folder in user data area (shortcut-worm hiding pattern)
    InjectedUnauthorizedFile, // File added outside sealed Ed25519 vault manifest
    ModifiedOrRansomwareFile, // File SHA-256 differs from sealed Ed25519 vault manifest
    DeletedSealedFile,        // File present in sealed manifest is missing
    TamperedVaultManifest,    // Ed25519 signature invalid or manifest corrupted
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThreatFinding {
    pub relative_path: String,
    pub kind: ThreatKind,
    pub severity: ThreatSeverity,
    pub detail_vi: String,
    pub detected_magic: Option<String>,
    pub quarantine_recommended: bool,
    pub disarmable_ooxml: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OoxmlDisarmResult {
    pub clean_bytes: Vec<u8>,
    pub removed_parts: Vec<String>,
    pub stripped_external_rels: usize,
    pub converted_macro_extension: bool, // .docm -> .docx, .xlsm -> .xlsx, .pptm -> .pptx
}

const EXECUTABLE_EXTENSIONS: &[&str] = &[
    "exe", "dll", "sys", "scr", "com", "pif", "cpl", "msi", "msp", "ocx", "so", "dylib",
    "appimage",
];

const DANGEROUS_SCRIPT_EXTENSIONS: &[&str] = &[
    "bat",
    "cmd",
    "ps1",
    "psm1",
    "vbs",
    "vbe",
    "js",
    "jse",
    "wsf",
    "wsh",
    "hta",
    "sh",
    "bash",
    "zsh",
    "command",
    "desktop",
    "app",
    "pkg",
    "dmg",
    "reg",
    "inf",
    "msc",
    "diagcab",
    "settingcontent-ms",
    "application",
    "appref-ms",
    "msix",
    "msixbundle",
    "appx",
    "appxbundle",
];

/// Modern MotW-bypass disk containers, Windows CHM help payloads, and macOS automation bundles.
const MOTW_AND_MACOS_PAYLOAD_EXTENSIONS: &[&str] = &[
    "iso",
    "img",
    "vhd",
    "vhdx",
    "chm",
    "scpt",
    "applescript",
    "workflow",
    "action",
    "terminal",
];

/// Shortcut/internet-location files inspected for UNC/NTLM leaks, WebDAV attacks, and protocol hijacking.
const SHORTCUT_VECTOR_EXTENSIONS: &[&str] = &[
    "url",
    "scf",
    "webloc",
    "inetloc",
    "library-ms",
    "searchconnector-ms",
];

const DECOY_EXTENSIONS: &[&str] = &[
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "rtf", "odt", "ods", "odp", "txt", "csv",
    "jpg", "jpeg", "png", "gif", "bmp", "webp", "svg", "tif", "tiff", "mp3", "mp4", "avi", "mov",
    "mkv", "wav", "zip", "rar", "7z", "tar", "gz", "html", "htm", "xml", "json",
];

const OOXML_EXTENSIONS: &[&str] = &[
    "docx", "xlsx", "pptx", "docm", "xlsm", "pptm", "dotm", "xltm", "potm", "dotx", "xltx", "potx",
];

const MACRO_ENABLED_OOXML_EXTENSIONS: &[&str] = &["docm", "xlsm", "pptm", "dotm", "xltm", "potm"];

/// Windows Shell Link binary CLSID header: `00021401-0000-0000-C000-000000000046`.
const LNK_HEADER_SIZE_LE: [u8; 4] = [0x4C, 0x00, 0x00, 0x00];
const LNK_CLSID: [u8; 16] = [
    0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
];

const LNK_LOLBINS: &[&str] = &[
    "cmd.exe",
    "powershell",
    "pwsh",
    "msiexec",
    "mshta",
    "wscript",
    "cscript",
    "regsvr32",
    "rundll32",
    "certutil",
    "curl",
    "bitsadmin",
];

const PDF_ACTIVE_TOKENS: &[&[u8]] = &[
    b"JavaScript",
    b"JS",
    b"OpenAction",
    b"AA",
    b"Launch",
    b"EmbeddedFile",
    b"RichMedia",
    b"XFA",
    b"GoToR",
    b"GoToE",
    b"SubmitForm",
    b"ImportData",
];

/// Normalize relative path to forward-slash form without leading `./` or `/`.
fn normalize_rel(rel_path: &str) -> String {
    let replaced = rel_path.replace('\\', "/");
    replaced
        .trim_start_matches("./")
        .trim_start_matches('/')
        .to_string()
}

/// Extract basename from a normalized or raw relative path.
fn basename(rel_path: &str) -> &str {
    rel_path.rsplit(['/', '\\']).next().unwrap_or(rel_path)
}

/// Check if a Unicode character is a BiDi override/isolate/mark control character.
pub(crate) fn is_bidi_control_char(ch: char) -> bool {
    matches!(
        ch,
        '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{200E}' | '\u{200F}'
    )
}

fn is_root_usbat_metadata(norm_path: &str) -> bool {
    if norm_path.contains('/') {
        return false;
    }
    norm_path.eq_ignore_ascii_case(VAULT_MANIFEST_FILENAME)
        || norm_path.eq_ignore_ascii_case(VAULT_SIG_FILENAME)
        || norm_path.eq_ignore_ascii_case(MANIFEST_FILENAME)
        || norm_path.eq_ignore_ascii_case(MANIFEST_SIG_FILENAME)
        || norm_path.eq_ignore_ascii_case("attt.ico")
}

fn is_root_autorun_inf(norm_path: &str) -> bool {
    !norm_path.contains('/') && norm_path.eq_ignore_ascii_case("autorun.inf")
}

fn is_dangerous_extension(ext: &str) -> bool {
    ext == "lnk"
        || EXECUTABLE_EXTENSIONS.contains(&ext)
        || DANGEROUS_SCRIPT_EXTENSIONS.contains(&ext)
        || MOTW_AND_MACOS_PAYLOAD_EXTENSIONS.contains(&ext)
        || SHORTCUT_VECTOR_EXTENSIONS.contains(&ext)
}

/// Return true if `path` has an OOXML Office file extension (`.docx`, `.xlsx`, `.pptx`, `.docm`, etc.).
pub fn is_ooxml_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|e| OOXML_EXTENSIONS.contains(&e.trim().to_ascii_lowercase().as_str()))
        .unwrap_or(false)
}

/// Convert macro-enabled OOXML extensions (`.docm` -> `.docx`, `.xlsm` -> `.xlsx`, `.pptm` -> `.pptx`,
/// `.dotm` -> `.dotx`, `.xltm` -> `.xltx`, `.potm` -> `.potx`). Leaves all other filenames unchanged.
pub fn clean_ooxml_filename(filename: &str) -> String {
    if let Some((stem, ext)) = filename.rsplit_once('.') {
        if !stem.is_empty() {
            let replacement = match ext.to_ascii_lowercase().as_str() {
                "docm" => Some("docx"),
                "xlsm" => Some("xlsx"),
                "pptm" => Some("pptx"),
                "dotm" => Some("dotx"),
                "xltm" => Some("xltx"),
                "potm" => Some("potx"),
                _ => None,
            };
            if let Some(new_ext) = replacement {
                return format!("{}.{}", stem, new_ext);
            }
        }
    }
    filename.to_string()
}

/// Inspect a relative path/filename for Unicode BiDi spoofing, double-extension spoofing,
/// and cross-OS dangerous executable/script/shortcut/MotW-container extensions.
pub fn inspect_filename(rel_path: &str) -> Vec<ThreatFinding> {
    let norm = normalize_rel(rel_path);
    let mut findings = Vec::new();

    // 1. Unicode BiDi spoofing (checked across full relative path, never exempted)
    let bidi_codes: Vec<String> = norm
        .chars()
        .filter(|&c| is_bidi_control_char(c))
        .map(|c| format!("U+{:04X}", c as u32))
        .collect();
    if !bidi_codes.is_empty() {
        findings.push(ThreatFinding {
            relative_path: norm.clone(),
            kind: ThreatKind::BidiFilenameSpoof,
            severity: ThreatSeverity::Critical,
            detail_vi: format!(
                "Phát hiện ký tự điều khiển hướng đọc Unicode BiDi giả mạo tên tệp ({}).",
                bidi_codes.join(", ")
            ),
            detected_magic: None,
            quarantine_recommended: true,
            disarmable_ooxml: false,
        });
    }

    // Exempt trusted USB An Toàn root metadata files & root ATTT.ico (unless BiDi was injected)
    if is_root_usbat_metadata(&norm) {
        return findings;
    }

    let fname = basename(&norm);
    let cleaned_name = fname.trim_end_matches([' ', '.']);
    let parts: Vec<&str> = cleaned_name
        .trim_start_matches('.')
        .split('.')
        .filter(|s| !s.is_empty())
        .collect();

    // 2. Double-extension spoofing (e.g. HopDong.pdf.exe, ThuMuc.docx.lnk, Anh.jpg.scr, BaoCao.pdf.iso)
    if parts.len() >= 3 {
        let last_ext = parts[parts.len() - 1].trim().to_ascii_lowercase();
        let prev_ext = parts[parts.len() - 2].trim().to_ascii_lowercase();
        if DECOY_EXTENSIONS.contains(&prev_ext.as_str()) && is_dangerous_extension(&last_ext) {
            findings.push(ThreatFinding {
                relative_path: norm.clone(),
                kind: ThreatKind::DoubleExtensionSpoof,
                severity: ThreatSeverity::Critical,
                detail_vi: format!(
                    "Phát hiện kỹ thuật giả mạo đuôi kép (*.{}.{}) nhằm đánh lừa người dùng mở mã độc.",
                    prev_ext, last_ext
                ),
                detected_magic: None,
                quarantine_recommended: true,
                disarmable_ooxml: false,
            });
        }
    }

    // 3. Cross-OS dangerous extension check
    if parts.len() >= 2 {
        let last_ext = parts[parts.len() - 1].trim().to_ascii_lowercase();
        if last_ext == "lnk" {
            findings.push(ThreatFinding {
                relative_path: norm.clone(),
                kind: ThreatKind::MaliciousShortcutLnk,
                severity: ThreatSeverity::High,
                detail_vi:
                    "Phát hiện tệp lối tắt Windows (.lnk) — vector lây lan phổ biến của virus USB shortcut."
                        .to_string(),
                detected_magic: None,
                quarantine_recommended: true,
                disarmable_ooxml: false,
            });
        } else if last_ext == "scf" {
            findings.push(ThreatFinding {
                relative_path: norm.clone(),
                kind: ThreatKind::MaliciousShortcutLnk,
                severity: ThreatSeverity::High,
                detail_vi:
                    "Phát hiện tệp lệnh vỏ Windows Explorer (.scf) — vector đánh cắp xác thực NTLM/UNC phổ biến trên USB."
                        .to_string(),
                detected_magic: Some("SCF/Shortcut".to_string()),
                quarantine_recommended: true,
                disarmable_ooxml: false,
            });
        } else if last_ext == "library-ms" || last_ext == "searchconnector-ms" {
            let magic_tag = if last_ext == "library-ms" {
                "LibraryMs/Shortcut"
            } else {
                "SearchConnectorMs/Shortcut"
            };
            findings.push(ThreatFinding {
                relative_path: norm.clone(),
                kind: ThreatKind::MaliciousShortcutLnk,
                severity: ThreatSeverity::High,
                detail_vi: format!(
                    "Phát hiện tệp thư viện/trình kết nối tìm kiếm Windows (.{}) — vector tấn công WebDAV/UNC đánh cắp xác thực NTLM phổ biến.",
                    last_ext
                ),
                detected_magic: Some(magic_tag.to_string()),
                quarantine_recommended: true,
                disarmable_ooxml: false,
            });
        } else if EXECUTABLE_EXTENSIONS.contains(&last_ext.as_str()) {
            findings.push(ThreatFinding {
                relative_path: norm.clone(),
                kind: ThreatKind::ExecutableBinary,
                severity: ThreatSeverity::Critical,
                detail_vi: format!(
                    "Phát hiện tệp thực thi nhị phân nguy hiểm (.{}) bị cấm lưu hành trên USB dữ liệu.",
                    last_ext
                ),
                detected_magic: None,
                quarantine_recommended: true,
                disarmable_ooxml: false,
            });
        } else if DANGEROUS_SCRIPT_EXTENSIONS.contains(&last_ext.as_str()) {
            // Exempt clean root AUTORUN.INF at filename stage (verified strictly by inspect_file_bytes)
            if !(last_ext == "inf" && is_root_autorun_inf(&norm)) {
                findings.push(ThreatFinding {
                    relative_path: norm.clone(),
                    kind: ThreatKind::DangerousScript,
                    severity: ThreatSeverity::High,
                    detail_vi: format!(
                        "Phát hiện tệp kịch bản/cấu hình thực thi nguy hiểm (.{}).",
                        last_ext
                    ),
                    detected_magic: None,
                    quarantine_recommended: true,
                    disarmable_ooxml: false,
                });
            }
        } else if MOTW_AND_MACOS_PAYLOAD_EXTENSIONS.contains(&last_ext.as_str()) {
            findings.push(ThreatFinding {
                relative_path: norm.clone(),
                kind: ThreatKind::DangerousScript,
                severity: ThreatSeverity::High,
                detail_vi: format!(
                    "Phát hiện tệp ảnh đĩa vượt MotW / CHM / kịch bản tự động hóa macOS nguy hiểm (.{}).",
                    last_ext
                ),
                detected_magic: Some(format!("Payload/.{}", last_ext)),
                quarantine_recommended: true,
                disarmable_ooxml: false,
            });
        } else if MACRO_ENABLED_OOXML_EXTENSIONS.contains(&last_ext.as_str()) {
            findings.push(ThreatFinding {
                relative_path: norm.clone(),
                kind: ThreatKind::OfficeMacroOrActive,
                severity: ThreatSeverity::Medium,
                detail_vi: format!(
                    "Phát hiện định dạng Office hỗ trợ Macro (.{}) — cần tước Macro khi chép về máy.",
                    last_ext
                ),
                detected_magic: None,
                quarantine_recommended: false,
                disarmable_ooxml: true,
            });
        }
    }

    findings
}

/// Inspect both filename and raw file bytes (magic bytes, LNK LOLBins, `.url`/`.scf`/`desktop.ini`/`.webloc`/`.inetloc`
/// UNC/NTLM/protocol hijacks, active `.svg` scripts, legacy OLE2 VBA & RTF active payloads, non-OOXML `.zip`
/// inner-archive & nested-ZIP checks, OOXML macros/XLM 4.0/OLE/DDE/external rels, ZIP bombs/encryption/corruption,
/// PDF active tokens + `/FlateDecode`/`/ObjStm` + `/Encrypt`, and root `AUTORUN.INF` hygiene).
pub fn inspect_file_bytes(rel_path: &str, bytes: &[u8]) -> Vec<ThreatFinding> {
    let norm = normalize_rel(rel_path);
    let mut findings = inspect_filename(&norm);

    // 1. Validate root AUTORUN.INF bytes strictly (clean v3.x icon-only AUTORUN.INF is allowed)
    if is_root_autorun_inf(&norm) && !is_clean_autorun_inf(bytes) {
        findings.push(ThreatFinding {
            relative_path: norm.clone(),
            kind: ThreatKind::DangerousScript,
            severity: ThreatSeverity::Critical,
            detail_vi:
                "Tệp AUTORUN.INF tại gốc USB chứa chỉ thị thực thi hoặc nội dung bất thường (nguy cơ lây nhiễm)."
                    .to_string(),
            detected_magic: Some("AUTORUN/Suspicious".to_string()),
            quarantine_recommended: true,
            disarmable_ooxml: false,
        });
    }

    // 2. Executable magic-byte sniffing (catches executables disguised as .pdf, .jpg, .docx, etc.)
    if let Some(magic_label) = detect_executable_magic(bytes) {
        if let Some(existing) = findings
            .iter_mut()
            .find(|f| f.kind == ThreatKind::ExecutableBinary)
        {
            existing.detected_magic = Some(magic_label.to_string());
            existing.severity = ThreatSeverity::Critical;
            existing.quarantine_recommended = true;
        } else {
            findings.push(ThreatFinding {
                relative_path: norm.clone(),
                kind: ThreatKind::ExecutableBinary,
                severity: ThreatSeverity::Critical,
                detail_vi: format!(
                    "Phát hiện tệp thực thi {} (magic bytes) dù tên tệp có thể đã bị ngụy trang.",
                    magic_label
                ),
                detected_magic: Some(magic_label.to_string()),
                quarantine_recommended: true,
                disarmable_ooxml: false,
            });
        }
    }

    // 3. Windows Shell Link (.lnk) magic-byte detection + LOLBin escalation
    let has_lnk_magic = is_lnk_magic(bytes);
    let has_lnk_ext = norm.to_ascii_lowercase().ends_with(".lnk");
    if has_lnk_magic || has_lnk_ext {
        let lolbins = detect_lnk_lolbins(bytes);
        if !lolbins.is_empty() {
            let detail = format!(
                "Tệp lối tắt Windows (.lnk) gọi công cụ hệ thống nguy hiểm (LOLBin: {}) — dấu hiệu mã độc USB (Raspberry Robin / Shortcut Worm).",
                lolbins.join(", ")
            );
            if let Some(existing) = findings
                .iter_mut()
                .find(|f| f.kind == ThreatKind::MaliciousShortcutLnk)
            {
                existing.severity = ThreatSeverity::Critical;
                existing.detail_vi = detail;
                existing.detected_magic = Some("LNK/Windows".to_string());
                existing.quarantine_recommended = true;
            } else {
                findings.push(ThreatFinding {
                    relative_path: norm.clone(),
                    kind: ThreatKind::MaliciousShortcutLnk,
                    severity: ThreatSeverity::Critical,
                    detail_vi: detail,
                    detected_magic: Some("LNK/Windows".to_string()),
                    quarantine_recommended: true,
                    disarmable_ooxml: false,
                });
            }
        } else if has_lnk_magic {
            if let Some(existing) = findings
                .iter_mut()
                .find(|f| f.kind == ThreatKind::MaliciousShortcutLnk)
            {
                existing.detected_magic = Some("LNK/Windows".to_string());
            } else {
                findings.push(ThreatFinding {
                    relative_path: norm.clone(),
                    kind: ThreatKind::MaliciousShortcutLnk,
                    severity: ThreatSeverity::High,
                    detail_vi:
                        "Phát hiện tệp lối tắt Windows (.lnk) qua magic bytes dù đuôi tệp bị ngụy trang."
                            .to_string(),
                    detected_magic: Some("LNK/Windows".to_string()),
                    quarantine_recommended: true,
                    disarmable_ooxml: false,
                });
            }
        }
    }

    // 3b. .url / .scf / desktop.ini / .webloc / .inetloc UNC/NTLM/protocol-hijack inspection
    if let Some((sev, magic_tag, detail)) = inspect_shortcut_vector_bytes(&norm, bytes) {
        if let Some(existing) = findings
            .iter_mut()
            .find(|f| f.kind == ThreatKind::MaliciousShortcutLnk)
        {
            if sev == ThreatSeverity::Critical {
                existing.severity = ThreatSeverity::Critical;
            }
            existing.detail_vi = detail;
            existing.detected_magic = Some(magic_tag);
            existing.quarantine_recommended = true;
        } else {
            findings.push(ThreatFinding {
                relative_path: norm.clone(),
                kind: ThreatKind::MaliciousShortcutLnk,
                severity: sev,
                detail_vi: detail,
                detected_magic: Some(magic_tag),
                quarantine_recommended: true,
                disarmable_ooxml: false,
            });
        }
    }

    // 4. Unix Shebang script (`#!`)
    if is_shebang_script(bytes) {
        if let Some(existing) = findings
            .iter_mut()
            .find(|f| f.kind == ThreatKind::DangerousScript)
        {
            if existing.detected_magic.is_none() {
                existing.detected_magic = Some("Shebang/Script".to_string());
            }
        } else {
            findings.push(ThreatFinding {
                relative_path: norm.clone(),
                kind: ThreatKind::DangerousScript,
                severity: ThreatSeverity::High,
                detail_vi: "Phát hiện tệp kịch bản có phần đầu thực thi Shebang (#!).".to_string(),
                detected_magic: Some("Shebang/Script".to_string()),
                quarantine_recommended: true,
                disarmable_ooxml: false,
            });
        }
    }

    // 4b. Active SVG script/event-handler inspection
    if let Some(svg_hits) = detect_svg_active_scripts(&norm, bytes) {
        if !findings.iter().any(|f| f.kind == ThreatKind::DangerousScript) {
            findings.push(ThreatFinding {
                relative_path: norm.clone(),
                kind: ThreatKind::DangerousScript,
                severity: ThreatSeverity::High,
                detail_vi: format!(
                    "Phát hiện mã kịch bản nhúng nguy hiểm bên trong tệp SVG ({}).",
                    svg_hits.join(", ")
                ),
                detected_magic: Some("SVG/Script".to_string()),
                quarantine_recommended: true,
                disarmable_ooxml: false,
            });
        }
    }

    // 4c. Legacy Office OLE2 CFBF (`D0 CF 11 E0 A1 B1 1A E1`) VBA macro & RTF `\objdata`/`\object`/`\template`
    if let Some(vba_hit) = detect_ole2_vba_macros(bytes) {
        if !findings.iter().any(|f| f.kind == ThreatKind::OfficeMacroOrActive) {
            findings.push(ThreatFinding {
                relative_path: norm.clone(),
                kind: ThreatKind::OfficeMacroOrActive,
                severity: ThreatSeverity::High,
                detail_vi: format!(
                    "Phát hiện Macro VBA bên trong tài liệu Office định dạng cũ OLE2 CFBF ({}) — không thể tước tự động, cần chặn hoặc kiểm tra kỹ.",
                    vba_hit
                ),
                detected_magic: Some("OLE2/VBA".to_string()),
                quarantine_recommended: false,
                disarmable_ooxml: false,
            });
        }
    }

    if let Some(rtf_hits) = detect_rtf_active_controls(&norm, bytes) {
        if !findings.iter().any(|f| f.kind == ThreatKind::OfficeMacroOrActive) {
            findings.push(ThreatFinding {
                relative_path: norm.clone(),
                kind: ThreatKind::OfficeMacroOrActive,
                severity: ThreatSeverity::High,
                detail_vi: format!(
                    "Phát hiện thành phần nhúng/template nguy hiểm bên trong tệp RTF ({}) — cần chặn hoặc chuyển đổi qua Dangerzone.",
                    rtf_hits.join(", ")
                ),
                detected_magic: Some("RTF/Active".to_string()),
                quarantine_recommended: false,
                disarmable_ooxml: false,
            });
        }
    }

    // 5. ZIP / OOXML Office Active-Content, Zip-Slip & Inner-Archive Deep Inspector
    //    (NEVER gate on `bytes.starts_with(b"PK\x03\x04")` — attempt ZipArchive whenever
    //    extension is `.zip`/OOXML OR bytes contain `PK\x03\x04`!)
    let path_obj = Path::new(&norm);
    let is_zip_ext = path_obj
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case("zip"))
        .unwrap_or(false);
    let is_ooxml_ext = is_ooxml_extension(path_obj);
    let has_pk_magic = bytes.starts_with(b"PK\x03\x04") || bytes.starts_with(b"PK\x05\x06");
    let contains_pk_sig = has_pk_magic || bytes.windows(4).any(|w| w == b"PK\x03\x04");

    if is_zip_ext || is_ooxml_ext || contains_pk_sig {
        let mut nested_budget = MAX_NESTED_ZIP_TOTAL_UNCOMPRESSED;
        inspect_zip_and_ooxml_slice(
            &norm,
            bytes,
            is_zip_ext || is_ooxml_ext || has_pk_magic,
            0,
            &mut nested_budget,
            &mut findings,
        );
    }

    // 6. Pure-Rust PDF Active-Content Inspector (including bounded /FlateDecode & /ObjStm + /Encrypt)
    let is_pdf_ext = path_obj
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case("pdf"))
        .unwrap_or(false);
    if is_pdf_magic(bytes) || is_pdf_ext {
        inspect_pdf_bytes(&norm, bytes, &mut findings);
    }

    findings
}

/// Inspect a large `.zip` / OOXML file directly via a `Read + Seek` reader (used for `> 64 MiB` files on disk
/// so archives past the in-memory cap are never skipped fail-open).
pub fn inspect_zip_or_ooxml_reader<R: Read + Seek>(
    rel_path: &str,
    reader: R,
) -> Vec<ThreatFinding> {
    let norm = normalize_rel(rel_path);
    let mut findings = Vec::new();
    let mut nested_budget = MAX_NESTED_ZIP_TOTAL_UNCOMPRESSED;
    match ZipArchive::new(reader) {
        Ok(mut archive) => {
            inspect_opened_zip_and_ooxml(
                &norm,
                &mut archive,
                None,
                0,
                &mut nested_budget,
                &mut findings,
            );
        }
        Err(ZipError::UnsupportedArchive(msg)) => {
            findings.push(ThreatFinding {
                relative_path: norm,
                kind: ThreatKind::ZipBombOrEncrypted,
                severity: ThreatSeverity::Medium,
                detail_vi: format!(
                    "Tệp nén bị mã hóa hoặc dùng thuật toán không được hỗ trợ ({}).",
                    msg
                ),
                detected_magic: Some("ZIP/Encrypted".to_string()),
                quarantine_recommended: false,
                disarmable_ooxml: false,
            });
        }
        Err(e) => {
            findings.push(ThreatFinding {
                relative_path: norm,
                kind: ThreatKind::ZipBombOrEncrypted,
                severity: ThreatSeverity::High,
                detail_vi: format!(
                    "Tệp nén ZIP/Office bị hỏng cấu trúc hoặc ngụy trang không hợp lệ ({}) — chặn theo nguyên tắc an toàn.",
                    e
                ),
                detected_magic: Some("ZIP/Corrupt".to_string()),
                quarantine_recommended: true,
                disarmable_ooxml: false,
            });
        }
    }
    findings
}

/// Inspect PDF bytes for active tokens, `/FlateDecode` / `/ObjStm` streams, non-Flate / oversized stream limits, and `/Encrypt`.
pub fn inspect_pdf_bytes(rel_path: &str, bytes: &[u8], findings: &mut Vec<ThreatFinding>) {
    let norm = normalize_rel(rel_path);
    let (active_tokens, is_encrypted, fail_closed_reasons) = scan_pdf_payload(bytes);
    if !active_tokens.is_empty() {
        let mut display = active_tokens.clone();
        if is_encrypted {
            display.push("/Encrypt".to_string());
        }
        findings.push(ThreatFinding {
            relative_path: norm,
            kind: ThreatKind::PdfActiveContent,
            severity: ThreatSeverity::High,
            detail_vi: format!(
                "Phát hiện thành phần thực thi/tự kích hoạt bên trong PDF ({}) — cần chặn hoặc chuyển đổi qua Dangerzone.",
                display.join(", ")
            ),
            detected_magic: Some("PDF".to_string()),
            quarantine_recommended: false,
            disarmable_ooxml: false,
        });
    } else if !fail_closed_reasons.is_empty() {
        let mut details = fail_closed_reasons;
        if is_encrypted {
            details.push("/Encrypt".to_string());
        }
        findings.push(ThreatFinding {
            relative_path: norm,
            kind: ThreatKind::PdfActiveContent,
            severity: ThreatSeverity::High,
            detail_vi: format!(
                "Tệp PDF vượt giới hạn kiểm tra hoặc chứa stream phi-Flate/bất thường không thể xác minh an toàn ({}) — chặn theo nguyên tắc fail-closed.",
                details.join("; ")
            ),
            detected_magic: Some("PDF/StreamLimit".to_string()),
            quarantine_recommended: false,
            disarmable_ooxml: false,
        });
    } else if is_encrypted {
        findings.push(ThreatFinding {
            relative_path: norm,
            kind: ThreatKind::PdfActiveContent,
            severity: ThreatSeverity::Medium,
            detail_vi:
                "Tệp PDF được mã hóa (/Encrypt) — không thể kiểm tra đầy đủ mã thực thi ẩn bên trong; cần chặn hoặc mở kiểm chứng thủ công."
                    .to_string(),
            detected_magic: Some("PDF/Encrypted".to_string()),
            quarantine_recommended: false,
            disarmable_ooxml: false,
        });
    }
}

/// Verify root `AUTORUN.INF` only contains harmless icon/label metadata generated by USB An Toàn.
fn is_clean_autorun_inf(bytes: &[u8]) -> bool {
    if bytes.is_empty() || bytes.len() > MAX_CLEAN_AUTORUN_BYTES {
        return false;
    }
    let text = match std::str::from_utf8(bytes) {
        Ok(s) => s,
        Err(_) => return false,
    };
    let lower = text.to_ascii_lowercase();
    for bad in [
        "open=",
        "shellexecute=",
        "shell\\",
        "command=",
        "action=",
        "useautoplay=",
    ] {
        if lower.contains(bad) {
            return false;
        }
    }
    let mut has_section = false;
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with(';') {
            continue;
        }
        let line_lower = line.to_ascii_lowercase();
        if line_lower == "[autorun]" {
            has_section = true;
            continue;
        }
        if line_lower.starts_with("icon=") || line_lower.starts_with("label=") {
            continue;
        }
        return false;
    }
    has_section
}

/// Sniff Windows PE, Linux ELF, and macOS Mach-O executable magic headers
/// (distinguishing Mach-O Universal Fat `0xCAFEBABE` where BE `nfat_arch` is `1..=20`
/// from Java `.class` bytecode where major version at `bytes[6..8]` is `>= 45`).
fn detect_executable_magic(bytes: &[u8]) -> Option<&'static str> {
    // Windows PE: MZ header + valid e_lfanew pointing to PE\0\0
    if bytes.starts_with(b"MZ") {
        if bytes.len() >= 64 {
            let e_lfanew = u32::from_le_bytes([
                bytes[0x3c],
                bytes[0x3d],
                bytes[0x3e],
                bytes[0x3f],
            ]) as usize;
            if e_lfanew >= 4
                && e_lfanew
                    .checked_add(4)
                    .is_some_and(|end| end <= bytes.len())
                && &bytes[e_lfanew..e_lfanew + 4] == b"PE\0\0"
            {
                return Some("PE/Windows");
            }
        } else if bytes.len() >= 6 && bytes.windows(4).any(|w| w == b"PE\0\0") {
            return Some("PE/Windows");
        }
    }

    // Linux ELF
    if bytes.len() >= 4 && bytes.starts_with(b"\x7fELF") {
        return Some("ELF/Linux");
    }

    // macOS Mach-O (32/64-bit BE/LE and Universal Fat binary)
    if bytes.len() >= 4 {
        let magic = [bytes[0], bytes[1], bytes[2], bytes[3]];
        if matches!(
            magic,
            [0xFE, 0xED, 0xFA, 0xCE]
                | [0xCE, 0xFA, 0xED, 0xFE]
                | [0xFE, 0xED, 0xFA, 0xCF]
                | [0xCF, 0xFA, 0xED, 0xFE]
        ) {
            return Some("Mach-O/macOS");
        }

        if magic == [0xCA, 0xFE, 0xBA, 0xBE] && bytes.len() >= 8 {
            let nfat_arch_be = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
            let java_major = u16::from_be_bytes([bytes[6], bytes[7]]);
            if java_major < 45 && (1..=20).contains(&nfat_arch_be) {
                return Some("Mach-O/macOS");
            }
        }

        if magic == [0xBE, 0xBA, 0xFE, 0xCA] && bytes.len() >= 8 {
            let nfat_arch_le = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
            if (1..=20).contains(&nfat_arch_le) {
                return Some("Mach-O/macOS");
            }
        }
    }

    None
}

fn is_lnk_magic(bytes: &[u8]) -> bool {
    bytes.len() >= 20 && bytes[0..4] == LNK_HEADER_SIZE_LE && bytes[4..20] == LNK_CLSID
}

/// Scan `.lnk` payload across UTF-8/ASCII and both even/odd-aligned UTF-16LE streams for LOLBins.
fn detect_lnk_lolbins(bytes: &[u8]) -> Vec<&'static str> {
    let ascii_lower = String::from_utf8_lossy(bytes).to_ascii_lowercase();
    let utf16_even = decode_utf16le_ascii_lower(bytes);
    let utf16_odd = if bytes.len() > 1 {
        decode_utf16le_ascii_lower(&bytes[1..])
    } else {
        String::new()
    };

    let mut matched = Vec::new();
    for &lolbin in LNK_LOLBINS {
        if ascii_lower.contains(lolbin)
            || utf16_even.contains(lolbin)
            || utf16_odd.contains(lolbin)
        {
            matched.push(lolbin);
        }
    }
    matched
}

fn decode_utf16le_ascii_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let unit = u16::from_le_bytes(*pair);
        if (0x20..=0x7E).contains(&unit) {
            out.push((unit as u8 as char).to_ascii_lowercase());
        } else {
            out.push(' ');
        }
    }
    out
}

fn decode_utf16_ascii_with_nul_preserving_case(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let unit = u16::from_le_bytes(*pair);
        if unit == 0 {
            out.push('\0');
        } else if (0x20..=0x7E).contains(&unit) {
            out.push(unit as u8 as char);
        } else {
            out.push(' ');
        }
    }
    out
}

pub(crate) fn scan_ole2_vba_markers_in_slice(slice: &[u8]) -> Option<&'static str> {
    let ascii = String::from_utf8_lossy(slice);
    let ascii_lower = ascii.to_ascii_lowercase();

    let utf16_even = decode_utf16_ascii_with_nul_preserving_case(slice);
    let utf16_odd = if slice.len() > 1 {
        decode_utf16_ascii_with_nul_preserving_case(&slice[1..])
    } else {
        String::new()
    };
    let utf16_even_lower = utf16_even.to_ascii_lowercase();
    let utf16_odd_lower = utf16_odd.to_ascii_lowercase();

    if ascii_lower.contains("_vba_project")
        || utf16_even_lower.contains("_vba_project")
        || utf16_odd_lower.contains("_vba_project")
    {
        return Some("_VBA_PROJECT");
    }
    if ascii.contains("Macros")
        || ascii_lower.contains("macros\0")
        || utf16_even.contains("Macros")
        || utf16_odd.contains("Macros")
        || utf16_even_lower.contains("macros\0")
        || utf16_odd_lower.contains("macros\0")
    {
        return Some("Macros");
    }
    if ascii.contains("VBA")
        || ascii_lower.contains("vba\0")
        || utf16_even.contains("VBA")
        || utf16_odd.contains("VBA")
        || utf16_even_lower.contains("vba\0")
        || utf16_odd_lower.contains("vba\0")
    {
        return Some("VBA");
    }
    None
}

/// Detect legacy Office OLE2 CFBF (`D0 CF 11 E0 A1 B1 1A E1`) files containing `_VBA_PROJECT`, `Macros`, or `VBA`.
fn detect_ole2_vba_macros(bytes: &[u8]) -> Option<&'static str> {
    if !bytes.starts_with(&OLE2_CFBF_MAGIC) {
        return None;
    }
    let slice = &bytes[..bytes.len().min(MAX_XML_ENTRY_READ_BYTES as usize)];
    scan_ole2_vba_markers_in_slice(slice)
}

pub(crate) fn is_rtf_magic(bytes: &[u8]) -> bool {
    let trimmed = bytes
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .map(|i| &bytes[i..])
        .unwrap_or(&[]);
    trimmed.len() >= 5 && trimmed[..5].eq_ignore_ascii_case(b"{\\rtf")
}

pub(crate) fn scan_rtf_active_controls_in_slice(scan_slice: &[u8]) -> Option<Vec<&'static str>> {
    let lower = String::from_utf8_lossy(scan_slice).to_ascii_lowercase();
    let mut hits = Vec::new();
    for &ctrl in &[r"\objdata", r"\object", r"\template"] {
        let mut offset = 0usize;
        while let Some(rel) = lower[offset..].find(ctrl) {
            let after = offset + rel + ctrl.len();
            let boundary_ok = lower
                .as_bytes()
                .get(after)
                .map(|b| !b.is_ascii_alphabetic())
                .unwrap_or(true);
            if boundary_ok {
                hits.push(ctrl);
                break;
            }
            offset = after;
        }
    }
    if hits.is_empty() {
        None
    } else {
        Some(hits)
    }
}

/// Detect `.rtf` (or `{\rtf` magic) payloads containing `\objdata`, `\object`, or `\template`.
fn detect_rtf_active_controls(norm_path: &str, bytes: &[u8]) -> Option<Vec<&'static str>> {
    let is_rtf_ext = Path::new(norm_path)
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case("rtf"))
        .unwrap_or(false);
    if !is_rtf_ext && !is_rtf_magic(bytes) {
        return None;
    }

    let scan_slice = &bytes[..bytes.len().min(MAX_XML_ENTRY_READ_BYTES as usize)];
    scan_rtf_active_controls_in_slice(scan_slice)
}

fn is_shebang_script(bytes: &[u8]) -> bool {
    if bytes.len() < 3 || !bytes.starts_with(b"#!") {
        return false;
    }
    let third = bytes[2];
    third == b'/' || third == b' ' || third == b'\t'
}

fn is_pdf_magic(bytes: &[u8]) -> bool {
    if bytes.starts_with(b"%PDF-") {
        return true;
    }
    let prefix_len = bytes.len().min(1024);
    bytes[..prefix_len].windows(5).any(|w| w == b"%PDF-")
}

fn is_pdf_delim_or_ws(b: u8) -> bool {
    matches!(
        b,
        0x00 | 0x09
            | 0x0A
            | 0x0C
            | 0x0D
            | 0x20
            | b'('
            | b')'
            | b'<'
            | b'>'
            | b'['
            | b']'
            | b'{'
            | b'}'
            | b'/'
            | b'%'
    )
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Linear-time PDF name token scanner supporting PDF `#XX` name hex-escapes
/// and strict delimiter/whitespace boundary checking.
fn scan_pdf_name_tokens(bytes: &[u8], out_active: &mut Vec<String>, seen: &mut HashSet<&'static [u8]>, seen_encrypt: &mut bool) {
    let len = bytes.len();
    let mut i = 0usize;

    while i < len {
        if bytes[i] != b'/' {
            i += 1;
            continue;
        }
        i += 1;
        let mut decoded = [0u8; 32];
        let mut dlen = 0usize;
        let mut overflow = false;

        while i < len && !is_pdf_delim_or_ws(bytes[i]) {
            let ch = if bytes[i] == b'#' && i + 2 < len {
                if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                    i += 3;
                    (hi << 4) | lo
                } else {
                    let b = bytes[i];
                    i += 1;
                    b
                }
            } else {
                let b = bytes[i];
                i += 1;
                b
            };
            if dlen < decoded.len() {
                decoded[dlen] = ch;
                dlen += 1;
            } else {
                overflow = true;
            }
        }

        if !overflow && dlen > 0 {
            let token = &decoded[..dlen];
            if token == b"Encrypt" {
                *seen_encrypt = true;
            }
            for &target in PDF_ACTIVE_TOKENS {
                if token == target && seen.insert(target) {
                    out_active.push(format!("/{}", String::from_utf8_lossy(target)));
                }
            }
        }
    }
}

#[cfg(test)]
fn detect_pdf_active_tokens(bytes: &[u8]) -> Vec<String> {
    let mut found = Vec::new();
    let mut seen = HashSet::new();
    let mut _encrypted = false;
    scan_pdf_name_tokens(bytes, &mut found, &mut seen, &mut _encrypted);
    found
}

fn is_likely_zlib_header(slice: &[u8]) -> bool {
    if slice.len() < 2 {
        return false;
    }
    let cmf = slice[0];
    let flg = slice[1];
    (cmf & 0x0F) == 8 && (cmf >> 4) <= 7 && (((cmf as u16) << 8) | flg as u16).is_multiple_of(31)
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    let first = *needle.first()?;
    if needle.len() > haystack.len() {
        return None;
    }
    let mut pos = 0usize;
    let limit = haystack.len() - needle.len();
    while pos <= limit {
        let rel = haystack[pos..=limit].iter().position(|&b| b == first)?;
        let idx = pos + rel;
        if haystack[idx..].starts_with(needle) {
            return Some(idx);
        }
        pos = idx + 1;
    }
    None
}

struct PdfStreamDictFlags {
    mentions_flate: bool,
    mentions_objstm: bool,
    risky_non_flate_filter: Option<String>,
}

fn parse_pdf_stream_dict_flags(dict_slice: &[u8]) -> PdfStreamDictFlags {
    let mut flags = PdfStreamDictFlags {
        mentions_flate: false,
        mentions_objstm: false,
        risky_non_flate_filter: None,
    };

    let len = dict_slice.len();
    let mut i = 0usize;
    while i < len {
        if dict_slice[i] != b'/' {
            i += 1;
            continue;
        }
        i += 1;
        let mut decoded = [0u8; 40];
        let mut dlen = 0usize;
        let mut overflow = false;
        while i < len && !is_pdf_delim_or_ws(dict_slice[i]) {
            let ch = if dict_slice[i] == b'#' && i + 2 < len {
                if let (Some(hi), Some(lo)) =
                    (hex_nibble(dict_slice[i + 1]), hex_nibble(dict_slice[i + 2]))
                {
                    i += 3;
                    (hi << 4) | lo
                } else {
                    let b = dict_slice[i];
                    i += 1;
                    b
                }
            } else {
                let b = dict_slice[i];
                i += 1;
                b
            };
            if dlen < decoded.len() {
                decoded[dlen] = ch;
                dlen += 1;
            } else {
                overflow = true;
            }
        }
        if !overflow && dlen > 0 {
            let tok = String::from_utf8_lossy(&decoded[..dlen]).to_ascii_lowercase();
            match tok.as_str() {
                "flatedecode" | "fl" => flags.mentions_flate = true,
                "objstm" => flags.mentions_objstm = true,
                "asciihexdecode" | "ahx" | "ascii85decode" | "a85" | "lzwdecode" | "lzw"
                | "runlengthdecode" | "rl" | "crypt"
                    if flags.risky_non_flate_filter.is_none() =>
                {
                    flags.risky_non_flate_filter =
                        Some(format!("/{}", String::from_utf8_lossy(&decoded[..dlen])));
                }
                _ => {}
            }
        }
    }
    flags
}

/// Scan PDF raw bytes AND bounded `/FlateDecode` / `/ObjStm` streams (max 64 Flate streams, 4 MiB decompressed,
/// 256 total streams, 16 MiB per stream), failing closed on stream limit/bomb breaches or risky non-Flate filters.
fn scan_pdf_payload(bytes: &[u8]) -> (Vec<String>, bool, Vec<String>) {
    let mut found = Vec::new();
    let mut seen: HashSet<&'static [u8]> = HashSet::new();
    let mut is_encrypted = false;
    let mut fail_closed_reasons: Vec<String> = Vec::new();
    scan_pdf_name_tokens(bytes, &mut found, &mut seen, &mut is_encrypted);

    // Inspect up to MAX_PDF_FLATE_STREAMS /FlateDecode or /ObjStm streams (4 MiB total decompressed cap)
    let mut streams_inspected = 0usize;
    let mut total_streams = 0usize;
    let mut total_decompressed = 0usize;
    let mut offset = 0usize;

    while offset < bytes.len() {
        let Some(rel_pos) = find_bytes(&bytes[offset..], b"stream") else {
            break;
        };
        let kw_pos = offset + rel_pos;
        let kw_end = kw_pos + 6;
        offset = kw_end;

        // Verify `stream` keyword is preceded by PDF whitespace/delimiter (not `endstream`!)
        let valid_before = kw_pos == 0 || is_pdf_delim_or_ws(bytes[kw_pos - 1]);
        if !valid_before || kw_end >= bytes.len() {
            continue;
        }

        // PDF spec requires CRLF (`\r\n`) or LF (`\n`) (tolerate `\r` before zlib `0x78`)
        let data_start = if bytes[kw_end..].starts_with(b"\r\n") {
            kw_end + 2
        } else if bytes[kw_end] == b'\n' || bytes[kw_end] == b'\r' {
            kw_end + 1
        } else {
            continue;
        };

        let dict_start = kw_pos.saturating_sub(512);
        let dict_slice = &bytes[dict_start..kw_pos];
        let end_rel = find_bytes(&bytes[data_start..], b"endstream");
        if end_rel.is_none() && !dict_slice.windows(2).any(|w| w == b">>") {
            // Avoid mistaking plain text word "stream\n" without dictionary `>>` or `endstream`
            continue;
        }

        total_streams += 1;
        if total_streams > MAX_PDF_TOTAL_STREAMS {
            fail_closed_reasons.push(format!(
                "Số lượng stream trong PDF vượt ngưỡng kiểm tra ({})",
                MAX_PDF_TOTAL_STREAMS
            ));
            break;
        }

        let end_pos = end_rel.map(|p| data_start + p).unwrap_or(bytes.len());
        let stream_slice = &bytes[data_start..end_pos];
        if stream_slice.len() > MAX_PDF_SINGLE_STREAM_BYTES {
            fail_closed_reasons.push(format!(
                "Kích thước stream PDF ({} MiB) vượt trần an toàn 16 MiB",
                stream_slice.len() / (1024 * 1024)
            ));
            break;
        }

        let dict_flags = parse_pdf_stream_dict_flags(dict_slice);
        if let Some(ref rf) = dict_flags.risky_non_flate_filter {
            let msg = format!("Stream dùng bộ lọc phi-Flate không cho phép ({})", rf);
            if !fail_closed_reasons.contains(&msg) && fail_closed_reasons.len() < 4 {
                fail_closed_reasons.push(msg);
            }
        }

        let is_zlib = is_likely_zlib_header(stream_slice);
        if !is_zlib {
            if dict_flags.mentions_flate || dict_flags.mentions_objstm {
                let msg = "Stream /FlateDecode hoặc /ObjStm không mang phần đầu zlib hợp lệ"
                    .to_string();
                if !fail_closed_reasons.contains(&msg) && fail_closed_reasons.len() < 4 {
                    fail_closed_reasons.push(msg);
                }
            }
            offset = end_rel.map(|_| end_pos + 9).unwrap_or(bytes.len());
            continue;
        }

        if streams_inspected >= MAX_PDF_FLATE_STREAMS {
            fail_closed_reasons.push(format!(
                "Số lượng stream /FlateDecode vượt trần kiểm tra ({})",
                MAX_PDF_FLATE_STREAMS
            ));
            break;
        }

        let remaining = MAX_PDF_FLATE_TOTAL_BYTES.saturating_sub(total_decompressed);
        if remaining == 0 {
            fail_closed_reasons.push(
                "Tổng dung lượng giải nén stream PDF vượt trần an toàn 4 MiB".to_string(),
            );
            break;
        }

        streams_inspected += 1;
        let mut decoder = ZlibDecoder::new(stream_slice);
        let mut decompressed = Vec::new();
        let _ = (&mut decoder)
            .take((remaining + 1) as u64)
            .read_to_end(&mut decompressed);
        if decompressed.len() > remaining {
            fail_closed_reasons.push(
                "Stream /FlateDecode giải nén vượt trần 4 MiB (nghi vấn PDF bomb)".to_string(),
            );
            scan_pdf_name_tokens(
                &decompressed[..remaining],
                &mut found,
                &mut seen,
                &mut is_encrypted,
            );
            break;
        }

        let usable_len = decompressed.len();
        total_decompressed = total_decompressed.saturating_add(usable_len);
        if usable_len > 0 {
            scan_pdf_name_tokens(
                &decompressed[..usable_len],
                &mut found,
                &mut seen,
                &mut is_encrypted,
            );
        }

        offset = end_rel.map(|_| end_pos + 9).unwrap_or(bytes.len());
    }

    (found, is_encrypted, fail_closed_reasons)
}

/// Result of enforcing zip-bomb & encryption ceilings on an opened `ZipArchive`.
enum ZipSafetyCheck {
    Safe,
    Bomb(String),
    Encrypted(String),
}

fn check_zip_safety<R: Read + Seek>(archive: &mut ZipArchive<R>) -> ZipSafetyCheck {
    if archive.len() > MAX_ZIP_ENTRIES {
        return ZipSafetyCheck::Bomb(format!(
            "Tệp nén chứa {} mục con vượt ngưỡng an toàn {} (nghi vấn Zip Bomb).",
            archive.len(),
            MAX_ZIP_ENTRIES
        ));
    }

    let mut total_uncompressed: u64 = 0;
    for idx in 0..archive.len() {
        let raw = match archive.by_index_raw(idx) {
            Ok(f) => f,
            Err(ZipError::UnsupportedArchive(msg)) => {
                return ZipSafetyCheck::Encrypted(format!(
                    "Tệp nén không được hỗ trợ hoặc có mật khẩu bảo vệ ({}).",
                    msg
                ));
            }
            Err(_) => continue,
        };

        if raw.encrypted() {
            return ZipSafetyCheck::Encrypted(format!(
                "Tệp nén có mật khẩu mã hóa tại mục '{}' — không thể kiểm tra nội dung bên trong.",
                raw.name()
            ));
        }

        let uncompressed = raw.size();
        let compressed = raw.compressed_size();
        total_uncompressed = total_uncompressed.saturating_add(uncompressed);

        if total_uncompressed > MAX_ZIP_TOTAL_UNCOMPRESSED {
            return ZipSafetyCheck::Bomb(format!(
                "Tổng dung lượng giải nén ({} MiB) vượt trần an toàn 256 MiB (nghi vấn Zip Bomb).",
                total_uncompressed / (1024 * 1024)
            ));
        }

        if uncompressed > ZIP_BOMB_MIN_UNCOMPRESSED_FOR_RATIO
            && compressed
                .checked_div(1)
                .and_then(|c| uncompressed.checked_div(c))
                .is_none_or(|ratio| ratio > ZIP_BOMB_RATIO_THRESHOLD)
        {
            let ratio = uncompressed.checked_div(compressed).unwrap_or(u64::MAX);
            return ZipSafetyCheck::Bomb(format!(
                "Phát hiện Zip Bomb tại mục '{}' (dung lượng giải nén {} MiB, tỷ lệ nén {}:1 vượt ngưỡng 50:1).",
                raw.name(),
                uncompressed / (1024 * 1024),
                ratio
            ));
        }
    }

    ZipSafetyCheck::Safe
}

/// Detect UNC paths (`\\host\share`, `\\?\UNC\host\share`), `file:////host`, or remote `file://host` NTLM leak vectors.
fn has_unc_or_remote_file_uri(lower: &str) -> bool {
    if lower.contains(r"\\?\unc\") || lower.contains(r"\\.\unc\") || lower.contains("//?/unc/") {
        return true;
    }
    let bytes = lower.as_bytes();
    for i in 0..bytes.len().saturating_sub(2) {
        if bytes[i] == b'\\' && bytes[i + 1] == b'\\' {
            let next = bytes[i + 2];
            if next.is_ascii_alphanumeric() || next == b'[' {
                return true;
            }
        }
    }

    if lower.contains("file:////") {
        return true;
    }

    // Check `file://<host>` where `<host>` is not `/` (e.g. `file://10.0.0.1/share` or `file://evil/x`)
    let mut offset = 0usize;
    while let Some(pos) = lower[offset..].find("file://") {
        let after = offset + pos + "file://".len();
        if let Some(&b) = bytes.get(after) {
            if b != b'/' && !b.is_ascii_whitespace() && b != b'"' && b != b'\'' && b != b'<' {
                return true;
            }
        }
        offset = after;
    }

    false
}

fn has_non_schema_http_url(lower: &str) -> bool {
    for scheme in ["http://", "https://"] {
        let mut offset = 0usize;
        while let Some(rel) = lower[offset..].find(scheme) {
            let pos = offset + rel;
            let after = &lower[pos + scheme.len()..];
            let before = lower[..pos].trim_end();
            let before_attr = before
                .strip_suffix('"')
                .or_else(|| before.strip_suffix('\''))
                .unwrap_or("")
                .trim_end();
            let is_xmlns_attr = before_attr
                .strip_suffix('=')
                .map(|lhs| {
                    let attr = lhs
                        .trim_end()
                        .rsplit(|c: char| c.is_ascii_whitespace())
                        .next()
                        .unwrap_or("");
                    attr == "xmlns" || attr.starts_with("xmlns:")
                })
                .unwrap_or(false);
            let is_known_schema_host =
                after.starts_with("schemas.microsoft.com/") || after.starts_with("www.w3.org/");
            if !(is_xmlns_attr && is_known_schema_host) {
                return true;
            }
            offset = pos + scheme.len();
        }
    }
    false
}

/// Inspect `.url`, `.scf`, `desktop.ini`, `.webloc`, `.inetloc`, `.library-ms`, and `.searchconnector-ms`
/// payloads for UNC/NTLM credential-theft leaks, WebDAV attacks, dangerous protocol handlers (`ms-msdt:`,
/// `search-ms:`, `javascript:`, `vbscript:`, `file:///`), and suspicious shortcut directives (supports
/// UTF-8, UTF-16LE, UTF-16BE, XML entities, spaces around `=`, and `\\?\UNC\` paths).
fn inspect_shortcut_vector_bytes(
    norm_path: &str,
    bytes: &[u8],
) -> Option<(ThreatSeverity, String, String)> {
    let fname_lower = basename(norm_path).to_ascii_lowercase();
    let is_desktop_ini = fname_lower == "desktop.ini";
    let ext = Path::new(&fname_lower)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("");
    let is_url = ext == "url";
    let is_scf = ext == "scf";
    let is_mac_loc = ext == "webloc" || ext == "inetloc";
    let is_win_lib = ext == "library-ms" || ext == "searchconnector-ms";

    if !is_desktop_ini && !is_url && !is_scf && !is_mac_loc && !is_win_lib {
        return None;
    }

    let tag = if is_desktop_ini {
        "DesktopIni"
    } else if is_scf {
        "SCF"
    } else if is_url {
        "URL"
    } else if ext == "webloc" {
        "WEBLOC"
    } else if ext == "inetloc" {
        "INETLOC"
    } else if ext == "library-ms" {
        "LIBRARY-MS"
    } else {
        "SEARCHCONNECTOR-MS"
    };

    let slice = &bytes[..bytes.len().min(64 * 1024)];
    let utf8_lower = String::from_utf8_lossy(slice).to_ascii_lowercase();
    let has_nul = slice.contains(&0);
    let utf16_even = if has_nul {
        decode_utf16le_ascii_lower(slice)
    } else {
        String::new()
    };
    let utf16_odd = if has_nul && slice.len() > 1 {
        decode_utf16le_ascii_lower(&slice[1..])
    } else {
        String::new()
    };
    let xml_decoded_lower = if is_win_lib || is_mac_loc {
        decode_xml_text(slice)
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default()
    } else {
        String::new()
    };

    let streams = [&utf8_lower, &utf16_even, &utf16_odd, &xml_decoded_lower];
    let contains_any = |needle: &str| streams.iter().any(|s| s.contains(needle));

    let mut critical_hits: Vec<&'static str> = Vec::new();
    let mut high_hits: Vec<&'static str> = Vec::new();

    if streams.iter().any(|s| has_unc_or_remote_file_uri(s)) {
        critical_hits.push(r"UNC/NTLM (\\ hoặc \\?\UNC\ hoặc file://host)");
    }
    if contains_any("ms-msdt:") {
        critical_hits.push("ms-msdt:");
    }
    if contains_any("search-ms:") {
        critical_hits.push("search-ms:");
    }
    if contains_any("javascript:") {
        critical_hits.push("javascript:");
    }
    if contains_any("vbscript:") {
        critical_hits.push("vbscript:");
    }
    if is_win_lib {
        if contains_any(r"\\") && !critical_hits.contains(&r"UNC/NTLM (\\ hoặc \\?\UNC\ hoặc file://host)") {
            critical_hits.push(r"UNC (\\)");
        }
        if contains_any("davwwwroot") {
            critical_hits.push("DavWWWRoot");
        }
        if contains_any("webdav") {
            critical_hits.push("WebDAV");
        }
        if streams.iter().any(|s| has_non_schema_http_url(s)) {
            critical_hits.push("http(s):// WebDAV/NTLM");
        }
    }

    if contains_any("file:///") {
        high_hits.push("file:///");
    }
    if contains_any("ms-appinstaller:") {
        high_hits.push("ms-appinstaller:");
    }
    if is_mac_loc && (contains_any("smb://") || contains_any("cifs://") || contains_any("afp://")) {
        high_hits.push("smb/cifs/afp://");
    }

    if is_url {
        for s in streams {
            for raw_line in s.lines() {
                let line = raw_line.trim();
                let Some((k_raw, v_raw)) = line.split_once('=') else {
                    continue;
                };
                let k = k_raw.trim();
                let v = v_raw.trim();
                if k == "url" {
                    if !v.is_empty()
                        && !v.starts_with("http://")
                        && !v.starts_with("https://")
                        && !high_hits.contains(&"URL=non-http")
                    {
                        high_hits.push("URL=non-http");
                    }
                } else if matches!(k, "iconfile" | "iconresource" | "workingdirectory")
                    && !v.is_empty()
                    && (v.contains(".exe")
                        || v.contains(".dll")
                        || v.contains(".bat")
                        || v.contains(".cmd")
                        || v.contains(".ps1")
                        || v.contains("\\\\")
                        || v.starts_with("http://")
                        || v.starts_with("https://"))
                    && !high_hits.contains(&"IconFile/WorkingDirectory")
                {
                    high_hits.push("IconFile/WorkingDirectory");
                }
            }
        }
    }

    if is_desktop_ini {
        for s in streams {
            for raw_line in s.lines() {
                let line = raw_line.trim();
                if let Some((k_raw, v_raw)) = line.split_once('=') {
                    let k = k_raw.trim();
                    let v = v_raw.trim();
                    if matches!(k, "iconresource" | "iconfile")
                        && (v.contains("http://") || v.contains("https://"))
                        && !high_hits.contains(&"Remote IconResource")
                    {
                        high_hits.push("Remote IconResource");
                    }
                }
            }
        }
    }

    if !critical_hits.is_empty() {
        return Some((
            ThreatSeverity::Critical,
            format!("{}/UNC-Hijack", tag),
            format!(
                "Phát hiện tệp lối tắt/cấu hình {} chứa vector rò rỉ NTLM/UNC/WebDAV hoặc chiếm quyền giao thức nguy hiểm ({}).",
                tag,
                critical_hits.join(", ")
            ),
        ));
    }

    if !high_hits.is_empty() {
        return Some((
            ThreatSeverity::High,
            format!("{}/Suspicious", tag),
            format!(
                "Phát hiện tệp lối tắt/cấu hình {} chứa đường dẫn hoặc giao thức đáng ngờ ({}).",
                tag,
                high_hits.join(", ")
            ),
        ));
    }

    None
}

/// Match an HTML/SVG event handler attribute like `onload=` or `onerror=` with word-boundary safety.
fn has_svg_event_attr(lower: &str, attr: &str) -> bool {
    let bytes = lower.as_bytes();
    let mut offset = 0usize;
    while let Some(rel) = lower[offset..].find(attr) {
        let pos = offset + rel;
        let boundary_before = pos == 0
            || matches!(
                bytes[pos - 1],
                b' ' | b'\t' | b'\r' | b'\n' | b'<' | b'/' | b'"' | b'\''
            );
        let mut after = pos + attr.len();
        while after < bytes.len() && bytes[after].is_ascii_whitespace() {
            after += 1;
        }
        if boundary_before && bytes.get(after) == Some(&b'=') {
            return true;
        }
        offset = pos + attr.len();
    }
    false
}

/// Inspect `.svg` files (or raw `<svg` XML payloads) for embedded `<script`, `<foreignObject`,
/// `javascript:`, `onload=`, `onerror=`, `onbegin=`, `onclick=`, and `onfocus=` active content.
pub fn detect_svg_active_scripts(norm_path: &str, bytes: &[u8]) -> Option<Vec<&'static str>> {
    let is_svg_ext = Path::new(norm_path)
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case("svg"))
        .unwrap_or(false);

    if !is_svg_ext {
        if bytes.starts_with(b"PK\x03\x04")
            || bytes.starts_with(b"%PDF-")
            || bytes.starts_with(b"\x89PNG")
            || bytes.starts_with(b"\xFF\xD8\xFF")
            || bytes.starts_with(b"GIF8")
        {
            return None;
        }
        let head = decode_xml_text(&bytes[..bytes.len().min(4096)])
            .unwrap_or_else(|| {
                String::from_utf8_lossy(&bytes[..bytes.len().min(4096)]).into_owned()
            })
            .to_ascii_lowercase();
        if !head.contains("<svg") {
            return None;
        }
    }

    let scan_slice = &bytes[..bytes.len().min(2 * 1024 * 1024)];
    let decoded = decode_xml_text(scan_slice)
        .unwrap_or_else(|| String::from_utf8_lossy(scan_slice).into_owned());
    let lower = decoded.to_ascii_lowercase();
    let mut hits = Vec::new();
    if lower.contains("<script") {
        hits.push("<script");
    }
    if lower.contains("<foreignobject") {
        hits.push("<foreignObject");
    }
    if lower.contains("javascript:") {
        hits.push("javascript:");
    }
    for &(attr_name, label) in &[
        ("onload", "onload="),
        ("onerror", "onerror="),
        ("onbegin", "onbegin="),
        ("onclick", "onclick="),
        ("onfocus", "onfocus="),
    ] {
        if has_svg_event_attr(&lower, attr_name) {
            hits.push(label);
        }
    }

    if hits.is_empty() {
        None
    } else {
        Some(hits)
    }
}

/// Decode XML/RELS bytes supporting UTF-8 (with or without BOM), UTF-16LE (BOM or NUL-byte heuristic),
/// UTF-16BE (BOM or NUL-byte heuristic), and numeric XML entity references (`&#x..;`, `&#..;`).
pub fn decode_xml_text(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() {
        return Some(String::new());
    }

    let raw_str = if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        decode_utf16_le_bytes(rest)
    } else if let Some(rest) = bytes.strip_prefix(&[0xFE, 0xFF]) {
        decode_utf16_be_bytes(rest)
    } else if let Some(rest) = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        String::from_utf8_lossy(rest).into_owned()
    } else if looks_like_utf16_le(bytes) {
        decode_utf16_le_bytes(bytes)
    } else if looks_like_utf16_be(bytes) {
        decode_utf16_be_bytes(bytes)
    } else {
        String::from_utf8_lossy(bytes).into_owned()
    };

    Some(decode_numeric_xml_entities(&raw_str))
}

fn decode_utf16_le_bytes(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| u16::from_le_bytes(*p))
        .collect();
    String::from_utf16_lossy(&units)
}

fn decode_utf16_be_bytes(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| u16::from_be_bytes(*p))
        .collect();
    String::from_utf16_lossy(&units)
}

fn looks_like_utf16_le(bytes: &[u8]) -> bool {
    if bytes.len() < 4 || !bytes.len().is_multiple_of(2) {
        return false;
    }
    let sample = &bytes[..bytes.len().min(512)];
    if sample[0] != 0 && sample[1] == 0 && sample[2] != 0 && sample[3] == 0 {
        return true;
    }
    let even_nul = sample.iter().step_by(2).filter(|&&b| b == 0).count();
    let odd_nul = sample.iter().skip(1).step_by(2).filter(|&&b| b == 0).count();
    odd_nul >= 2 && odd_nul >= even_nul.saturating_mul(2)
}

fn looks_like_utf16_be(bytes: &[u8]) -> bool {
    if bytes.len() < 4 || !bytes.len().is_multiple_of(2) {
        return false;
    }
    let sample = &bytes[..bytes.len().min(512)];
    if sample[0] == 0 && sample[1] != 0 && sample[2] == 0 && sample[3] != 0 {
        return true;
    }
    let even_nul = sample.iter().step_by(2).filter(|&&b| b == 0).count();
    let odd_nul = sample.iter().skip(1).step_by(2).filter(|&&b| b == 0).count();
    even_nul >= 2 && even_nul >= odd_nul.saturating_mul(2)
}

fn decode_numeric_xml_entities(input: &str) -> String {
    if !input.contains("&#") {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    let bytes = input.as_bytes();
    while i < bytes.len() {
        if bytes[i] == b'&' && i + 3 < bytes.len() && bytes[i + 1] == b'#' {
            if let Some(semi_rel) = input[i + 2..].find(';') {
                if semi_rel > 0 && semi_rel <= 10 {
                    let body = &input[i + 2..i + 2 + semi_rel];
                    let parsed_cp = if let Some(hex_part) =
                        body.strip_prefix('x').or_else(|| body.strip_prefix('X'))
                    {
                        u32::from_str_radix(hex_part, 16).ok()
                    } else {
                        body.parse::<u32>().ok()
                    };
                    if let Some(cp) = parsed_cp.filter(|&c| c != 0) {
                        if let Some(ch) = char::from_u32(cp) {
                            out.push(ch);
                            i = i + 2 + semi_rel + 1;
                            continue;
                        }
                    }
                }
            }
        }
        let ch = input[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Check whether a raw ZIP archive entry path attempts Zip-Slip path traversal
/// (`..` segment, leading `/` or `\`, NUL byte, or Windows drive prefix like `C:`).
fn is_zip_slip_path(raw_name: &str) -> bool {
    if raw_name.contains('\0') || raw_name.starts_with('/') || raw_name.starts_with('\\') {
        return true;
    }
    let bytes = raw_name.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return true;
    }
    raw_name.replace('\\', "/").split('/').any(|seg| seg == "..")
}

fn check_zip_cloaking<R: Read + Seek>(
    archive: &mut ZipArchive<R>,
    raw_bytes: &[u8],
) -> Option<String> {
    let cd_start = (archive.central_directory_start() as usize).min(raw_bytes.len());
    let mut spans: Vec<(usize, usize)> = Vec::with_capacity(archive.len());

    for idx in 0..archive.len() {
        let raw = match archive.by_index_raw(idx) {
            Ok(r) => r,
            Err(e) => {
                return Some(format!(
                    "Không thể đọc cấu trúc Local/Central Header cho mục #{}: {} (nghi vấn Zip Cloaking).",
                    idx, e
                ));
            }
        };

        let Ok(hs) = usize::try_from(raw.header_start()) else {
            return Some("Offset Local File Header vượt giới hạn bộ nhớ (Zip Cloaking).".to_string());
        };
        if hs.saturating_add(30) > raw_bytes.len() || &raw_bytes[hs..hs + 4] != b"PK\x03\x04" {
            return Some(format!(
                "Local File Header của mục '{}' không hợp lệ hoặc sai lệch offset (Zip Cloaking).",
                raw.name()
            ));
        }

        let lfh_name_len = u16::from_le_bytes([raw_bytes[hs + 26], raw_bytes[hs + 27]]) as usize;
        let Some(lfh_name) = hs
            .checked_add(30)
            .and_then(|s| s.checked_add(lfh_name_len).and_then(|e| raw_bytes.get(s..e)))
        else {
            return Some(format!(
                "Độ dài tên tệp trong Local File Header của '{}' vượt biên tệp ZIP (Zip Cloaking).",
                raw.name()
            ));
        };

        if lfh_name != raw.name().as_bytes() && lfh_name != raw.name_raw() {
            return Some(format!(
                "Phát hiện kỹ thuật Zip Cloaking: tên tệp ở Local File Header ('{}') không khớp Central Directory ('{}').",
                String::from_utf8_lossy(lfh_name),
                raw.name()
            ));
        }

        let end_u64 = raw.data_start().saturating_add(raw.compressed_size());
        if end_u64 > cd_start as u64 {
            return Some(format!(
                "Dữ liệu mục nén '{}' chồng lấn sang vùng Central Directory (nghi vấn Zip Cloaking).",
                raw.name()
            ));
        }
        spans.push((hs, end_u64 as usize));
    }

    spans.sort_unstable_by_key(|&(s, e)| (s, e));
    let mut cursor = 0usize;
    for (start, end) in spans {
        let s = start.min(cd_start);
        let e = end.min(cd_start);
        if s > cursor && find_bytes(&raw_bytes[cursor..s], b"PK\x03\x04").is_some() {
            return Some(
                "Phát hiện Local File Header ẩn (PK\\x03\\x04) không được lập chỉ mục trong Central Directory (Zip Cloaking)."
                    .to_string(),
            );
        }
        cursor = cursor.max(e);
    }
    if cursor < cd_start && find_bytes(&raw_bytes[cursor..cd_start], b"PK\x03\x04").is_some() {
        return Some(
            "Phát hiện Local File Header ẩn (PK\\x03\\x04) trong khoảng trống trước Central Directory (Zip Cloaking)."
                .to_string(),
        );
    }

    None
}

fn inspect_zip_and_ooxml_slice(
    norm_path: &str,
    bytes: &[u8],
    expect_valid_zip: bool,
    depth: usize,
    nested_budget_remaining: &mut u64,
    findings: &mut Vec<ThreatFinding>,
) {
    let primary = ZipArchive::new(Cursor::new(bytes));
    let (mut archive, active_bytes) = match primary {
        Ok(a) => (a, bytes),
        Err(primary_err) => {
            // Handle prefix-obfuscated ZIPs where central directory offsets are relative to `PK\x03\x04`
            let mut recovered = None;
            if !bytes.starts_with(b"PK\x03\x04") {
                if let Some(pk_pos) = find_bytes(bytes, b"PK\x03\x04") {
                    if let Ok(a) = ZipArchive::new(Cursor::new(&bytes[pk_pos..])) {
                        recovered = Some((a, &bytes[pk_pos..]));
                    }
                }
            }
            match recovered {
                Some(pair) => pair,
                None => {
                    if expect_valid_zip {
                        match primary_err {
                            ZipError::UnsupportedArchive(msg) => {
                                findings.push(ThreatFinding {
                                    relative_path: norm_path.to_string(),
                                    kind: ThreatKind::ZipBombOrEncrypted,
                                    severity: ThreatSeverity::Medium,
                                    detail_vi: format!(
                                        "Tệp nén bị mã hóa hoặc dùng thuật toán không được hỗ trợ ({}).",
                                        msg
                                    ),
                                    detected_magic: Some("ZIP/Encrypted".to_string()),
                                    quarantine_recommended: false,
                                    disarmable_ooxml: false,
                                });
                            }
                            other => {
                                findings.push(ThreatFinding {
                                    relative_path: norm_path.to_string(),
                                    kind: ThreatKind::ZipBombOrEncrypted,
                                    severity: ThreatSeverity::High,
                                    detail_vi: format!(
                                        "Tệp nén ZIP/Office bị hỏng cấu trúc hoặc ngụy trang không hợp lệ ({}) — chặn theo nguyên tắc an toàn.",
                                        other
                                    ),
                                    detected_magic: Some("ZIP/Corrupt".to_string()),
                                    quarantine_recommended: true,
                                    disarmable_ooxml: false,
                                });
                            }
                        }
                    }
                    return;
                }
            }
        }
    };

    inspect_opened_zip_and_ooxml(
        norm_path,
        &mut archive,
        Some(active_bytes),
        depth,
        nested_budget_remaining,
        findings,
    );
}

fn inspect_opened_zip_and_ooxml<R: Read + Seek>(
    norm_path: &str,
    archive: &mut ZipArchive<R>,
    raw_bytes: Option<&[u8]>,
    depth: usize,
    nested_budget_remaining: &mut u64,
    findings: &mut Vec<ThreatFinding>,
) {
    match check_zip_safety(archive) {
        ZipSafetyCheck::Bomb(reason) => {
            findings.push(ThreatFinding {
                relative_path: norm_path.to_string(),
                kind: ThreatKind::ZipBombOrEncrypted,
                severity: ThreatSeverity::Critical,
                detail_vi: reason,
                detected_magic: Some("ZIP/Bomb".to_string()),
                quarantine_recommended: true,
                disarmable_ooxml: false,
            });
            return;
        }
        ZipSafetyCheck::Encrypted(reason) => {
            findings.push(ThreatFinding {
                relative_path: norm_path.to_string(),
                kind: ThreatKind::ZipBombOrEncrypted,
                severity: ThreatSeverity::Medium,
                detail_vi: reason,
                detected_magic: Some("ZIP/Encrypted".to_string()),
                quarantine_recommended: false,
                disarmable_ooxml: false,
            });
            return;
        }
        ZipSafetyCheck::Safe => {}
    }

    if let Some(bytes) = raw_bytes {
        if let Some(cloaking_reason) = check_zip_cloaking(archive, bytes) {
            findings.push(ThreatFinding {
                relative_path: norm_path.to_string(),
                kind: ThreatKind::ZipBombOrEncrypted,
                severity: ThreatSeverity::High,
                detail_vi: cloaking_reason,
                detected_magic: Some("ZIP/Cloaking".to_string()),
                quarantine_recommended: true,
                disarmable_ooxml: false,
            });
        }
    }

    // Scan ALL entry filenames up to MAX_ZIP_ENTRIES (10,000) for Zip-Slip and `[Content_Types].xml`
    let mut zip_slip_entries: Vec<String> = Vec::new();
    let mut has_content_types_xml = false;
    for idx in 0..archive.len() {
        if let Ok(raw) = archive.by_index_raw(idx) {
            let raw_name = raw.name();
            if is_zip_slip_path(raw_name) && zip_slip_entries.len() < 8 {
                zip_slip_entries.push(raw_name.to_string());
            }
            let norm_entry = raw_name
                .replace('\\', "/")
                .trim_start_matches("./")
                .trim_start_matches('/')
                .to_ascii_lowercase();
            if norm_entry == "[content_types].xml" {
                has_content_types_xml = true;
            }
        }
    }
    if !zip_slip_entries.is_empty() {
        findings.push(ThreatFinding {
            relative_path: norm_path.to_string(),
            kind: ThreatKind::ZipBombOrEncrypted,
            severity: ThreatSeverity::Critical,
            detail_vi: format!(
                "Phát hiện tấn công Zip-Slip (vượt thư mục giải nén Path Traversal) trong tệp nén: {}.",
                zip_slip_entries.join(", ")
            ),
            detected_magic: Some("ZIP/ZipSlip".to_string()),
            quarantine_recommended: true,
            disarmable_ooxml: false,
        });
    }

    // Only treat as OOXML when BOTH extension is OOXML AND `[Content_Types].xml` exists!
    // Never let a `.zip` with a `word/x` decoy skip inner malware scanning.
    let looks_like_ooxml = is_ooxml_extension(Path::new(norm_path)) && has_content_types_xml;

    if !looks_like_ooxml {
        inspect_non_ooxml_zip_entries(
            norm_path,
            archive,
            depth,
            nested_budget_remaining,
            findings,
        );
        return;
    }

    // OOXML Deep Inspection (ALSO checks every entry for disguised executables, .lnk, scripts, BiDi, double-ext,
    // plus embedded RTF / OLE2 / nested ZIP in non-XML parts and aFChunk / package / olePackage metadata)
    let mut triggers: Vec<String> = Vec::new();
    let mut cumulative_read: u64 = 0;
    let mut inner_execs: Vec<String> = Vec::new();
    let mut inner_scripts: Vec<String> = Vec::new();
    let mut header_reads_done = 0usize;

    for idx in 0..archive.len() {
        let (raw_name, is_dir_entry, declared_size) = match archive.by_index_raw(idx) {
            Ok(raw) => {
                let name = raw.name().to_string();
                let is_dir = name.ends_with('/') || name.ends_with('\\');
                (name, is_dir, raw.size())
            }
            Err(_) => continue,
        };

        let entry_name = raw_name.replace('\\', "/");
        let inner_norm = entry_name
            .trim_start_matches("./")
            .trim_start_matches('/')
            .to_string();
        let entry_lower = inner_norm.to_ascii_lowercase();

        // Check EVERY entry name inside OOXML for executable/script/lnk/BiDi/double-ext spoofing
        let synthetic_path = format!("__ooxml__/{}", inner_norm);
        for nf in inspect_filename(&synthetic_path) {
            let safe_display: String = raw_name
                .chars()
                .filter(|c| !is_bidi_control_char(*c))
                .collect();
            match nf.kind {
                ThreatKind::ExecutableBinary => {
                    if inner_execs.len() < 8 {
                        inner_execs.push(format!("{} [tệp thực thi]", safe_display));
                    }
                }
                ThreatKind::DoubleExtensionSpoof => {
                    let last_ext = basename(&inner_norm)
                        .rsplit_once('.')
                        .map(|(_, e)| e.trim().to_ascii_lowercase())
                        .unwrap_or_default();
                    if EXECUTABLE_EXTENSIONS.contains(&last_ext.as_str()) {
                        if inner_execs.len() < 8 {
                            inner_execs.push(format!("{} [giả mạo đuôi kép]", safe_display));
                        }
                    } else if inner_scripts.len() < 8 {
                        inner_scripts.push(format!("{} [giả mạo đuôi kép]", safe_display));
                    }
                }
                ThreatKind::BidiFilenameSpoof
                | ThreatKind::MaliciousShortcutLnk
                | ThreatKind::DangerousScript => {
                    if inner_scripts.len() < 8 {
                        inner_scripts.push(format!("{} [{}]", safe_display, nf.detail_vi));
                    }
                }
                ThreatKind::OfficeMacroOrActive => {
                    triggers.push(format!("Nested Macro Doc ({})", entry_name));
                }
                _ => {}
            }
        }

        if is_dir_entry {
            continue;
        }

        let is_afchunk_pkg = is_afchunk_or_package_part(&entry_lower);
        let is_known_strip_part = is_macro_part(&entry_lower)
            || is_activex_part(&entry_lower)
            || is_embedding_part(&entry_lower)
            || is_external_link_part(&entry_lower)
            || is_afchunk_pkg;

        if is_macro_part(&entry_lower) {
            triggers.push(format!("Macro/XLM4 ({})", entry_name));
        }
        if is_activex_part(&entry_lower) {
            triggers.push(format!("ActiveX ({})", entry_name));
        }
        if is_embedding_part(&entry_lower) {
            triggers.push(format!("OLE/Embedding ({})", entry_name));
        }
        if is_external_link_part(&entry_lower) {
            triggers.push(format!("ExternalLink ({})", entry_name));
        }
        if is_afchunk_pkg {
            triggers.push(format!("EmbeddedPackage/AFChunk ({})", entry_name));
        }

        let mut entry = match archive.by_index(idx) {
            Ok(f) => f,
            Err(ZipError::UnsupportedArchive(msg)) => {
                findings.push(ThreatFinding {
                    relative_path: norm_path.to_string(),
                    kind: ThreatKind::ZipBombOrEncrypted,
                    severity: ThreatSeverity::Medium,
                    detail_vi: format!("Mục con trong tệp Office bị mã hóa ({}).", msg),
                    detected_magic: Some("OOXML/Encrypted".to_string()),
                    quarantine_recommended: false,
                    disarmable_ooxml: false,
                });
                return;
            }
            Err(_) => continue,
        };

        if entry_lower == "[content_types].xml"
            || entry_lower.ends_with(".rels")
            || entry_lower.ends_with(".xml")
        {
            let mut buf = Vec::new();
            let limit = MAX_XML_ENTRY_READ_BYTES
                .min(MAX_ZIP_TOTAL_UNCOMPRESSED.saturating_sub(cumulative_read));
            if (&mut entry).take(limit + 1).read_to_end(&mut buf).is_err() {
                continue;
            }
            cumulative_read = cumulative_read.saturating_add(buf.len() as u64);
            if buf.len() as u64 > limit || cumulative_read > MAX_ZIP_TOTAL_UNCOMPRESSED {
                findings.push(ThreatFinding {
                    relative_path: norm_path.to_string(),
                    kind: ThreatKind::ZipBombOrEncrypted,
                    severity: ThreatSeverity::Critical,
                    detail_vi: format!(
                        "Mục '{}' giải nén vượt trần dung lượng an toàn (nghi vấn Zip Bomb giả mạo kích thước).",
                        entry_name
                    ),
                    detected_magic: Some("ZIP/Bomb".to_string()),
                    quarantine_recommended: true,
                    disarmable_ooxml: false,
                });
                return;
            }

            // Even `.xml` / `.rels` could be disguised PE/ELF/Mach-O!
            if let Some(magic) = detect_executable_magic(&buf[..buf.len().min(8192)]) {
                if inner_execs.len() < 8 {
                    inner_execs.push(format!("{} [magic {}]", entry_name, magic));
                }
            }
            if !is_known_strip_part
                && (entry_lower.ends_with(".svg") || buf.len() <= 64 * 1024)
                && detect_svg_active_scripts(&inner_norm, &buf).is_some()
                && inner_scripts.len() < 8
            {
                inner_scripts.push(format!("{} [SVG/Script]", entry_name));
            }

            if let Some(text) = decode_xml_text(&buf) {
                if entry_lower == "[content_types].xml" {
                    for part_hit in scan_content_types_active_overrides(&text) {
                        triggers.push(format!("ContentType ({})", part_hit));
                    }
                } else if entry_lower.ends_with(".rels") {
                    if contains_external_target_mode(&text) {
                        triggers.push(format!("External Relationship ({})", entry_name));
                    }
                    for rel_hit in scan_rels_active_types(&text) {
                        triggers.push(format!("Active Relationship {} ({})", rel_hit, entry_name));
                    }
                } else if contains_dde_payload(&text) {
                    triggers.push(format!("DDE/cmd| ({})", entry_name));
                }
            }
        } else {
            let is_special_non_xml = is_known_strip_part
                || entry_lower.ends_with(".rtf")
                || entry_lower.ends_with(".zip")
                || entry_lower.ends_with(".bin")
                || entry_lower.ends_with(".dat")
                || is_ooxml_extension(Path::new(&inner_norm));

            if header_reads_done < MAX_ZIP_INNER_INSPECT_ENTRIES || is_special_non_xml {
                if !is_special_non_xml {
                    header_reads_done += 1;
                }
                let mut header = Vec::new();
                if (&mut entry)
                    .take(MAX_ZIP_INNER_HEADER_READ_BYTES)
                    .read_to_end(&mut header)
                    .is_ok()
                {
                    if let Some(magic) = detect_executable_magic(&header) {
                        if inner_execs.len() < 8 {
                            inner_execs.push(format!("{} [magic {}]", entry_name, magic));
                        }
                    }
                    if is_lnk_magic(&header) && inner_scripts.len() < 8 {
                        inner_scripts.push(format!("{} [LNK magic]", entry_name));
                    }
                    if is_shebang_script(&header) && inner_scripts.len() < 8 {
                        inner_scripts.push(format!("{} [Shebang #!]", entry_name));
                    }
                    if let Some((_, magic_tag, _)) =
                        inspect_shortcut_vector_bytes(&inner_norm, &header)
                    {
                        if inner_scripts.len() < 8 {
                            inner_scripts.push(format!("{} [{}]", entry_name, magic_tag));
                        }
                    }
                    if detect_svg_active_scripts(&inner_norm, &header).is_some()
                        && inner_scripts.len() < 8
                    {
                        inner_scripts.push(format!("{} [SVG/Script]", entry_name));
                    }
                    if is_rtf_magic(&header) && inner_scripts.len() < 8 {
                        inner_scripts.push(format!("{} [RTF nhúng]", entry_name));
                    }
                    if !is_macro_part(&entry_lower) && header.starts_with(&OLE2_CFBF_MAGIC) {
                        if inner_scripts.len() < 8 {
                            inner_scripts.push(format!("{} [OLE2/Package nhúng]", entry_name));
                        }
                    } else if !is_known_strip_part {
                        if let Some(vba) = detect_ole2_vba_macros(&header) {
                            triggers.push(format!("OLE2 VBA {} ({})", vba, entry_name));
                        }
                    }

                    let has_nested_pk =
                        header.starts_with(b"PK\x03\x04") || header.starts_with(b"PK\x05\x06");
                    let is_nested_zip_name = entry_lower.ends_with(".zip")
                        || is_ooxml_extension(Path::new(&inner_norm));
                    if has_nested_pk || is_nested_zip_name {
                        if inner_scripts.len() < 8 {
                            inner_scripts.push(format!("{} [ZIP/Package lồng bên trong]", entry_name));
                        }
                        if depth < MAX_NESTED_ZIP_DEPTH {
                            let nested_bytes = if header.len() as u64
                                == MAX_ZIP_INNER_HEADER_READ_BYTES
                            {
                                let budget = *nested_budget_remaining;
                                if budget == 0 || declared_size > budget {
                                    findings.push(ThreatFinding {
                                        relative_path: norm_path.to_string(),
                                        kind: ThreatKind::ZipBombOrEncrypted,
                                        severity: ThreatSeverity::High,
                                        detail_vi: format!(
                                            "Gói nén '{}' bên trong tài liệu Office vượt trần kiểm tra 32 MiB.",
                                            raw_name
                                        ),
                                        detected_magic: Some("ZIP/NestedLimit".to_string()),
                                        quarantine_recommended: true,
                                        disarmable_ooxml: false,
                                    });
                                    Vec::new()
                                } else {
                                    let mut full = header.clone();
                                    let rem = budget.saturating_sub(header.len() as u64);
                                    if (&mut entry).take(rem + 1).read_to_end(&mut full).is_ok() {
                                        if full.len() as u64 > budget {
                                            findings.push(ThreatFinding {
                                                relative_path: norm_path.to_string(),
                                                kind: ThreatKind::ZipBombOrEncrypted,
                                                severity: ThreatSeverity::Critical,
                                                detail_vi: format!(
                                                    "Gói nén '{}' bên trong tài liệu Office vượt trần 32 MiB (Zip Bomb).",
                                                    raw_name
                                                ),
                                                detected_magic: Some("ZIP/Bomb".to_string()),
                                                quarantine_recommended: true,
                                                disarmable_ooxml: false,
                                            });
                                            *nested_budget_remaining = 0;
                                            Vec::new()
                                        } else {
                                            *nested_budget_remaining =
                                                nested_budget_remaining.saturating_sub(full.len() as u64);
                                            full
                                        }
                                    } else {
                                        header.clone()
                                    }
                                }
                            } else {
                                *nested_budget_remaining =
                                    nested_budget_remaining.saturating_sub(header.len() as u64);
                                header.clone()
                            };

                            if !nested_bytes.is_empty() {
                                let mut nested_findings = Vec::new();
                                inspect_zip_and_ooxml_slice(
                                    &inner_norm,
                                    &nested_bytes,
                                    true,
                                    depth + 1,
                                    nested_budget_remaining,
                                    &mut nested_findings,
                                );
                                for mut nf in nested_findings {
                                    if nf.kind == ThreatKind::ExecutableBinary {
                                        if inner_execs.len() < 8 {
                                            inner_execs.push(format!("{} [{}]", entry_name, nf.detail_vi));
                                        }
                                    } else if nf.kind == ThreatKind::ZipBombOrEncrypted {
                                        nf.relative_path = norm_path.to_string();
                                        nf.detail_vi = format!("[Lồng trong '{}'] {}", inner_norm, nf.detail_vi);
                                        findings.push(nf);
                                    } else if inner_scripts.len() < 8 {
                                        inner_scripts.push(format!("{} [{}]", entry_name, nf.detail_vi));
                                    }
                                }
                            }
                        } else {
                            findings.push(ThreatFinding {
                                relative_path: norm_path.to_string(),
                                kind: ThreatKind::ZipBombOrEncrypted,
                                severity: ThreatSeverity::High,
                                detail_vi: format!(
                                    "Gói nén lồng ghép '{}' trong Office vượt quá độ sâu kiểm tra tối đa ({} tầng) — chặn theo nguyên tắc fail-closed.",
                                    raw_name, MAX_NESTED_ZIP_DEPTH
                                ),
                                detected_magic: Some("ZIP/DepthLimit".to_string()),
                                quarantine_recommended: true,
                                disarmable_ooxml: false,
                            });
                        }
                    }
                }
            }
        }
    }

    if !inner_execs.is_empty() {
        findings.push(ThreatFinding {
            relative_path: norm_path.to_string(),
            kind: ThreatKind::ExecutableBinary,
            severity: ThreatSeverity::Critical,
            detail_vi: format!(
                "Phát hiện tệp thực thi nguy hiểm ẩn bên trong tài liệu Office: {}.",
                inner_execs.join("; ")
            ),
            detected_magic: Some("OOXML/Executable".to_string()),
            quarantine_recommended: true,
            disarmable_ooxml: false,
        });
    }

    if !inner_scripts.is_empty() {
        findings.push(ThreatFinding {
            relative_path: norm_path.to_string(),
            kind: ThreatKind::DangerousScript,
            severity: ThreatSeverity::High,
            detail_vi: format!(
                "Phát hiện kịch bản/lối tắt/gói nhúng nguy hiểm bên trong tài liệu Office: {}.",
                inner_scripts.join("; ")
            ),
            detected_magic: Some("OOXML/Script".to_string()),
            quarantine_recommended: true,
            disarmable_ooxml: false,
        });
    }

    if !triggers.is_empty() {
        // Upgrade/replace any Medium extension-only OfficeMacroOrActive finding to avoid duplicates
        findings.retain(|f| f.kind != ThreatKind::OfficeMacroOrActive);
        findings.push(ThreatFinding {
            relative_path: norm_path.to_string(),
            kind: ThreatKind::OfficeMacroOrActive,
            severity: ThreatSeverity::High,
            detail_vi: format!(
                "Phát hiện thành phần động nguy hiểm trong tài liệu Office: {}. Có thể tước sạch an toàn bằng chế độ chép sạch (CDR).",
                triggers.join(", ")
            ),
            detected_magic: Some("OOXML/Office".to_string()),
            quarantine_recommended: false,
            disarmable_ooxml: true,
        });
    }
}

/// Bounded pure-Rust deep inspection of non-OOXML `.zip` archives:
/// - Scans ALL entry filenames up to `MAX_ZIP_ENTRIES` (`10_000`) for executables, `.lnk`,
///   dangerous scripts, `.docm`/`.xlsm`/`.pptm`, BiDi, double-ext, and Zip-Slip.
/// - Reads bounded header bytes (`8 KiB`) for up to `512` entries (catching PE `e_lfanew` stubs).
/// - Inspects `.pdf`, `.svg`, OOXML, and nested `.zip` entries (up to `MAX_NESTED_ZIP_DEPTH = 2`
///   and `32 MiB` total uncompressed cap) even across large entry lists, failing closed above depth limit.
fn inspect_non_ooxml_zip_entries<R: Read + Seek>(
    norm_path: &str,
    archive: &mut ZipArchive<R>,
    depth: usize,
    nested_budget_remaining: &mut u64,
    findings: &mut Vec<ThreatFinding>,
) {
    let mut inner_execs: Vec<String> = Vec::new();
    let mut inner_scripts: Vec<String> = Vec::new();
    let mut header_inspected_count = 0usize;

    for idx in 0..archive.len() {
        let (raw_name, is_dir_entry, declared_size) = match archive.by_index_raw(idx) {
            Ok(raw) => {
                let name = raw.name().to_string();
                let is_dir = name.ends_with('/') || name.ends_with('\\');
                (name, is_dir, raw.size())
            }
            Err(_) => continue,
        };

        let inner_norm = raw_name
            .replace('\\', "/")
            .trim_start_matches("./")
            .trim_start_matches('/')
            .to_string();
        let inner_lower = inner_norm.to_ascii_lowercase();
        let synthetic_path = format!("__zip__/{}", inner_norm);
        let name_findings = inspect_filename(&synthetic_path);

        let mut is_exec_entry = false;
        let mut is_script_entry = false;
        let mut reasons: Vec<String> = Vec::new();

        for nf in &name_findings {
            match nf.kind {
                ThreatKind::ExecutableBinary => {
                    is_exec_entry = true;
                    reasons.push("tệp thực thi".to_string());
                }
                ThreatKind::DoubleExtensionSpoof => {
                    let last_ext = basename(&inner_norm)
                        .rsplit_once('.')
                        .map(|(_, e)| e.trim().to_ascii_lowercase())
                        .unwrap_or_default();
                    if EXECUTABLE_EXTENSIONS.contains(&last_ext.as_str()) {
                        is_exec_entry = true;
                    } else {
                        is_script_entry = true;
                    }
                    reasons.push("giả mạo đuôi kép".to_string());
                }
                ThreatKind::BidiFilenameSpoof => {
                    is_script_entry = true;
                    reasons.push("BiDi U+202E".to_string());
                }
                ThreatKind::MaliciousShortcutLnk => {
                    is_script_entry = true;
                    reasons.push("lối tắt nguy hiểm".to_string());
                }
                ThreatKind::DangerousScript => {
                    is_script_entry = true;
                    reasons.push("kịch bản nguy hiểm".to_string());
                }
                ThreatKind::OfficeMacroOrActive => {
                    // Macro-enabled Office file (.docm/.xlsm/.pptm/etc.) inside `.zip`
                    is_script_entry = true;
                    reasons.push("Office Macro (.docm/.xlsm/.pptm)".to_string());
                }
                _ => {}
            }
        }

        let is_pdf_name = inner_lower.ends_with(".pdf");
        let is_svg_name = inner_lower.ends_with(".svg");
        let is_zip_name = inner_lower.ends_with(".zip");
        let is_ooxml_name = is_ooxml_extension(Path::new(&inner_norm));
        let is_rtf_name = inner_lower.ends_with(".rtf");
        let is_special_container =
            is_pdf_name || is_svg_name || is_zip_name || is_ooxml_name || is_rtf_name;

        let should_read_content =
            !is_dir_entry && (header_inspected_count < MAX_ZIP_INNER_INSPECT_ENTRIES || is_special_container);

        if should_read_content {
            if !is_special_container {
                header_inspected_count += 1;
            }
            if let Ok(mut entry) = archive.by_index(idx) {
                let mut header = Vec::new();
                if (&mut entry)
                    .take(MAX_ZIP_INNER_HEADER_READ_BYTES)
                    .read_to_end(&mut header)
                    .is_ok()
                {
                    if let Some(magic) = detect_executable_magic(&header) {
                        is_exec_entry = true;
                        reasons.push(format!("magic {}", magic));
                    }
                    if is_lnk_magic(&header) {
                        is_script_entry = true;
                        let lolbins = detect_lnk_lolbins(&header);
                        if !lolbins.is_empty() {
                            reasons.push(format!("LNK LOLBin ({})", lolbins.join("/")));
                        } else {
                            reasons.push("LNK magic".to_string());
                        }
                    }
                    if is_shebang_script(&header) {
                        is_script_entry = true;
                        reasons.push("Shebang #!".to_string());
                    }
                    if let Some((_, magic_tag, _)) =
                        inspect_shortcut_vector_bytes(&inner_norm, &header)
                    {
                        is_script_entry = true;
                        reasons.push(magic_tag);
                    }
                    if detect_svg_active_scripts(&inner_norm, &header).is_some() {
                        is_script_entry = true;
                        reasons.push("SVG/Script".to_string());
                    }
                    if let Some(vba) = detect_ole2_vba_macros(&header) {
                        is_script_entry = true;
                        reasons.push(format!("OLE2 VBA {}", vba));
                    }
                    if detect_rtf_active_controls(&inner_norm, &header).is_some() {
                        is_script_entry = true;
                        reasons.push("RTF/Active".to_string());
                    }

                    // Deep inspect PDF / OOXML / SVG / nested ZIP entries up to shared 32 MiB budget
                    let has_nested_pk =
                        header.starts_with(b"PK\x03\x04") || header.starts_with(b"PK\x05\x06");
                    let need_full_container = is_zip_name
                        || is_ooxml_name
                        || is_pdf_name
                        || is_pdf_magic(&header)
                        || is_svg_name
                        || has_nested_pk;

                    if need_full_container {
                        let read_more = if header.len() as u64 == MAX_ZIP_INNER_HEADER_READ_BYTES {
                            let budget = *nested_budget_remaining;
                            if budget == 0 || declared_size > budget {
                                findings.push(ThreatFinding {
                                    relative_path: norm_path.to_string(),
                                    kind: ThreatKind::ZipBombOrEncrypted,
                                    severity: ThreatSeverity::High,
                                    detail_vi: format!(
                                        "Mục nén '{}' vượt trần dung lượng kiểm tra sâu 32 MiB — không thể xác minh an toàn.",
                                        raw_name
                                    ),
                                    detected_magic: Some("ZIP/NestedLimit".to_string()),
                                    quarantine_recommended: true,
                                    disarmable_ooxml: false,
                                });
                                Vec::new()
                            } else {
                                let mut full = header.clone();
                                let rem = budget.saturating_sub(header.len() as u64);
                                if (&mut entry).take(rem + 1).read_to_end(&mut full).is_ok() {
                                    if full.len() as u64 > budget {
                                        findings.push(ThreatFinding {
                                            relative_path: norm_path.to_string(),
                                            kind: ThreatKind::ZipBombOrEncrypted,
                                            severity: ThreatSeverity::Critical,
                                            detail_vi: format!(
                                                "Mục nén '{}' giải nén thực tế vượt trần 32 MiB (nghi vấn Zip Bomb lồng ghép).",
                                                raw_name
                                            ),
                                            detected_magic: Some("ZIP/Bomb".to_string()),
                                            quarantine_recommended: true,
                                            disarmable_ooxml: false,
                                        });
                                        *nested_budget_remaining = 0;
                                        Vec::new()
                                    } else {
                                        *nested_budget_remaining =
                                            nested_budget_remaining.saturating_sub(full.len() as u64);
                                        full
                                    }
                                } else {
                                    header.clone()
                                }
                            }
                        } else {
                            *nested_budget_remaining =
                                nested_budget_remaining.saturating_sub(header.len() as u64);
                            header.clone()
                        };

                        if !read_more.is_empty() {
                            if is_pdf_name || is_pdf_magic(&read_more) {
                                let (pdf_toks, pdf_enc, pdf_limits) = scan_pdf_payload(&read_more);
                                if !pdf_toks.is_empty() {
                                    is_script_entry = true;
                                    reasons.push(format!("PDF Active ({})", pdf_toks.join("/")));
                                } else if !pdf_limits.is_empty() {
                                    is_script_entry = true;
                                    reasons.push(format!(
                                        "PDF StreamLimit ({})",
                                        pdf_limits.join("; ")
                                    ));
                                } else if pdf_enc {
                                    is_script_entry = true;
                                    reasons.push("PDF/Encrypted".to_string());
                                }
                            } else if is_svg_name
                                && detect_svg_active_scripts(&inner_norm, &read_more).is_some()
                            {
                                is_script_entry = true;
                                reasons.push("SVG/Script".to_string());
                            } else if (is_zip_name || is_ooxml_name || has_nested_pk)
                                && depth < MAX_NESTED_ZIP_DEPTH
                            {
                                let mut nested_findings = Vec::new();
                                inspect_zip_and_ooxml_slice(
                                    &inner_norm,
                                    &read_more,
                                    is_zip_name || is_ooxml_name || has_nested_pk,
                                    depth + 1,
                                    nested_budget_remaining,
                                    &mut nested_findings,
                                );
                                for mut nf in nested_findings {
                                    if nf.kind == ThreatKind::ExecutableBinary {
                                        is_exec_entry = true;
                                        reasons.push(nf.detail_vi);
                                    } else if nf.kind == ThreatKind::ZipBombOrEncrypted {
                                        nf.relative_path = norm_path.to_string();
                                        nf.detail_vi =
                                            format!("[Lồng trong '{}'] {}", inner_norm, nf.detail_vi);
                                        findings.push(nf);
                                    } else {
                                        is_script_entry = true;
                                        reasons.push(nf.detail_vi);
                                    }
                                }
                            } else if is_zip_name || is_ooxml_name || has_nested_pk {
                                findings.push(ThreatFinding {
                                    relative_path: norm_path.to_string(),
                                    kind: ThreatKind::ZipBombOrEncrypted,
                                    severity: ThreatSeverity::High,
                                    detail_vi: format!(
                                        "Tệp nén lồng ghép '{}' vượt quá độ sâu kiểm tra tối đa ({} tầng) — chặn theo nguyên tắc fail-closed.",
                                        raw_name, MAX_NESTED_ZIP_DEPTH
                                    ),
                                    detected_magic: Some("ZIP/DepthLimit".to_string()),
                                    quarantine_recommended: true,
                                    disarmable_ooxml: false,
                                });
                            }
                        }
                    }
                }
            }
        }

        if is_exec_entry {
            if inner_execs.len() < 8 {
                let safe_display: String = raw_name
                    .chars()
                    .filter(|c| !is_bidi_control_char(*c))
                    .collect();
                inner_execs.push(format!("{} [{}]", safe_display, reasons.join(", ")));
            }
        } else if is_script_entry && inner_scripts.len() < 8 {
            let safe_display: String = raw_name
                .chars()
                .filter(|c| !is_bidi_control_char(*c))
                .collect();
            inner_scripts.push(format!("{} [{}]", safe_display, reasons.join(", ")));
        }
    }

    if !inner_execs.is_empty() {
        findings.push(ThreatFinding {
            relative_path: norm_path.to_string(),
            kind: ThreatKind::ExecutableBinary,
            severity: ThreatSeverity::Critical,
            detail_vi: format!(
                "Phát hiện tệp thực thi nguy hiểm ẩn bên trong tệp nén ZIP: {}.",
                inner_execs.join("; ")
            ),
            detected_magic: Some("ZIP/Executable".to_string()),
            quarantine_recommended: true,
            disarmable_ooxml: false,
        });
    }

    if !inner_scripts.is_empty() {
        findings.push(ThreatFinding {
            relative_path: norm_path.to_string(),
            kind: ThreatKind::DangerousScript,
            severity: ThreatSeverity::High,
            detail_vi: format!(
                "Phát hiện kịch bản/lối tắt/tệp giả mạo nguy hiểm bên trong tệp nén ZIP: {}.",
                inner_scripts.join("; ")
            ),
            detected_magic: Some("ZIP/Script".to_string()),
            quarantine_recommended: true,
            disarmable_ooxml: false,
        });
    }
}

fn is_macro_part(entry_lower: &str) -> bool {
    entry_lower == "vbaproject.bin"
        || entry_lower.ends_with("/vbaproject.bin")
        || entry_lower == "vbadata.xml"
        || entry_lower.ends_with("/vbadata.xml")
        || entry_lower.contains("/vbaproject")
        || entry_lower.starts_with("vbaproject")
        || entry_lower.starts_with("xl/macrosheets/")
        || entry_lower.contains("/macrosheets/")
}

fn is_activex_part(entry_lower: &str) -> bool {
    entry_lower.starts_with("activex/") || entry_lower.contains("/activex/")
}

fn is_embedding_part(entry_lower: &str) -> bool {
    entry_lower.starts_with("embeddings/") || entry_lower.contains("/embeddings/")
}

fn is_external_link_part(entry_lower: &str) -> bool {
    entry_lower.starts_with("externallinks/") || entry_lower.contains("/externallinks/")
}

fn is_afchunk_or_package_part(entry_lower: &str) -> bool {
    let base = entry_lower.rsplit('/').next().unwrap_or(entry_lower);
    base.starts_with("afchunk")
        || base.starts_with("altchunk")
        || base.starts_with("olepackage")
        || base.starts_with("oleobject")
        || entry_lower.contains("/afchunk")
        || entry_lower.contains("/altchunk")
        || entry_lower.contains("/olepackage")
        || entry_lower.starts_with("package/")
        || entry_lower.contains("/package/")
        || entry_lower.ends_with(".rtf")
}

fn should_strip_ooxml_part(entry_lower: &str) -> bool {
    is_macro_part(entry_lower)
        || is_activex_part(entry_lower)
        || is_embedding_part(entry_lower)
        || is_external_link_part(entry_lower)
        || is_afchunk_or_package_part(entry_lower)
        || entry_lower.ends_with(".bin")
        || entry_lower.contains("vbaproject.bin.rels")
}

fn is_dangerous_ooxml_rel_type(rel_type: &str) -> bool {
    let lower = rel_type.trim().to_ascii_lowercase();
    let last_seg = lower.rsplit('/').next().unwrap_or(lower.as_str());
    lower.contains("vbaproject")
        || lower.contains("vbadata")
        || lower.contains("xlmacrosheet")
        || lower.contains("xlintlmacrosheet")
        || lower.contains("macrosheet")
        || lower.contains("oleobject")
        || lower.contains("olepackage")
        || lower.contains("afchunk")
        || last_seg == "package"
        || lower.ends_with("/control")
        || lower.contains("activex")
        || lower.contains("externallink")
        || lower.contains("attachedtemplate")
}

fn is_dangerous_ooxml_content_type(ct: &str) -> bool {
    let lower = ct.trim().to_ascii_lowercase();
    lower.contains("vbaproject")
        || lower.contains("vbadata")
        || lower.contains("macrosheet")
        || lower.contains("activex")
        || lower.contains("oleobject")
        || lower.contains("olepackage")
        || lower.contains("afchunk")
        || lower == "application/rtf"
        || lower == "text/rtf"
        || lower == "application/vnd.openxmlformats-officedocument.custom-package"
        || lower.contains("externallink")
}

fn resolve_ooxml_rel_target(rels_path: &str, target: &str) -> Option<String> {
    let t_norm = target.replace('\\', "/");
    let t_trim = t_norm.trim();
    if t_trim.is_empty()
        || t_trim.starts_with("http://")
        || t_trim.starts_with("https://")
        || t_trim.contains("://")
    {
        return None;
    }

    let mut stack: Vec<String> = Vec::new();
    if !t_trim.starts_with('/') {
        let rels_norm = rels_path.replace('\\', "/");
        let base_dir = if let Some((prefix, _)) = rels_norm.rsplit_once("/_rels/") {
            prefix
        } else {
            ""
        };
        for seg in base_dir.split('/') {
            if !seg.is_empty() && seg != "." {
                stack.push(seg.to_string());
            }
        }
    }

    for seg in t_trim.trim_start_matches('/').split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            stack.pop();
        } else {
            stack.push(seg.to_string());
        }
    }

    if stack.is_empty() {
        None
    } else {
        Some(stack.join("/").to_ascii_lowercase())
    }
}

fn scan_content_types_active_overrides(xml: &str) -> Vec<String> {
    let mut hits = Vec::new();
    let _ = filter_xml_elements(xml, "Override", |elem| {
        if let Some(ct) = extract_xml_attr(elem, "ContentType") {
            if is_dangerous_ooxml_content_type(&ct) {
                let part = extract_xml_attr(elem, "PartName").unwrap_or_else(|| ct.clone());
                hits.push(part);
            }
        }
        true
    });
    hits
}

fn scan_rels_active_types(xml: &str) -> Vec<String> {
    let mut hits = Vec::new();
    let _ = filter_xml_elements(xml, "Relationship", |elem| {
        if let Some(ty) = extract_xml_attr(elem, "Type") {
            if is_dangerous_ooxml_rel_type(&ty) {
                let short = ty.rsplit('/').next().unwrap_or(&ty).to_string();
                hits.push(short);
            }
        }
        true
    });
    hits
}

fn contains_external_target_mode(xml: &str) -> bool {
    let mut found = false;
    let _ = filter_xml_elements(xml, "Relationship", |elem| {
        if let Some(tm) = extract_xml_attr(elem, "TargetMode") {
            if tm.trim().eq_ignore_ascii_case("external") {
                found = true;
            }
        }
        true
    });
    found
}

/// Extract and concatenate inner text of all `<*:instrText ...>...</*:instrText>` runs
/// to defeat DDE split across multiple Word XML runs (`<w:instrText>DD</w:instrText><w:instrText>EAUTO...</w:instrText>`).
fn extract_instr_text_concat(xml: &str) -> String {
    let mut out = String::new();
    let bytes = xml.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] != b'<' {
            i += 1;
            continue;
        }
        if i + 1 >= bytes.len() || matches!(bytes[i + 1], b'/' | b'!' | b'?') {
            i += 1;
            continue;
        }
        let name_start = i + 1;
        let mut j = name_start;
        while j < bytes.len()
            && (bytes[j].is_ascii_alphanumeric()
                || bytes[j] == b':'
                || bytes[j] == b'-'
                || bytes[j] == b'_')
        {
            j += 1;
        }
        let full_name = &xml[name_start..j];
        let local = full_name.rsplit(':').next().unwrap_or(full_name);
        if !local.eq_ignore_ascii_case("instrText") {
            i = j.max(i + 1);
            continue;
        }
        let mut k = j;
        let mut quote: Option<u8> = None;
        while k < bytes.len() {
            let b = bytes[k];
            if let Some(q) = quote {
                if b == q {
                    quote = None;
                }
            } else if b == b'"' || b == b'\'' {
                quote = Some(b);
            } else if b == b'>' {
                break;
            }
            k += 1;
        }
        if k >= bytes.len() {
            break;
        }
        if k > i && bytes[k - 1] == b'/' {
            i = k + 1;
            continue;
        }
        let close_pat = format!("</{}", full_name);
        if let Some(close_rel) = xml[k + 1..].find(&close_pat) {
            let body = &xml[k + 1..k + 1 + close_rel];
            out.push_str(body);
            let close_end = k + 1 + close_rel + close_pat.len();
            i = xml[close_end..]
                .find('>')
                .map(|g| close_end + g + 1)
                .unwrap_or(close_end);
        } else {
            i = k + 1;
        }
    }
    out
}

/// Strip all `<...>` XML tags to concatenate text nodes cleanly for split-run inspection.
fn strip_xml_tags(xml: &str) -> String {
    let mut out = String::with_capacity(xml.len() / 2);
    let mut in_tag = false;
    let mut quote: Option<char> = None;
    for ch in xml.chars() {
        if in_tag {
            if let Some(q) = quote {
                if ch == q {
                    quote = None;
                }
            } else if ch == '"' || ch == '\'' {
                quote = Some(ch);
            } else if ch == '>' {
                in_tag = false;
            }
        } else if ch == '<' {
            in_tag = true;
        } else {
            out.push(ch);
        }
    }
    out
}

fn has_word_bounded_dde(lower: &str) -> bool {
    let bytes = lower.as_bytes();
    let mut offset = 0usize;
    while let Some(rel) = lower[offset..].find("dde") {
        let pos = offset + rel;
        let before_ok = pos == 0 || !bytes[pos - 1].is_ascii_alphanumeric();
        let after = pos + 3;
        if before_ok {
            if lower[after..].starts_with("auto") {
                return true;
            }
            if bytes.get(after).is_some_and(|b| b.is_ascii_whitespace()) {
                return true;
            }
        }
        offset = after;
    }
    false
}

fn contains_dde_payload(xml: &str) -> bool {
    let lower = xml.to_ascii_lowercase();
    if lower.contains("ddeauto")
        || lower.contains("cmd|")
        || lower.contains("<ddelink")
        || lower.contains("ddeservice=")
    {
        return true;
    }
    let instr_concat = extract_instr_text_concat(xml).to_ascii_lowercase();
    if instr_concat.contains("cmd|") || has_word_bounded_dde(&instr_concat) {
        return true;
    }
    let stripped = strip_xml_tags(xml).to_ascii_lowercase();
    if stripped.contains("cmd|") || has_word_bounded_dde(&stripped) {
        return true;
    }
    // Check <w:fldSimple w:instr="DDE ..."/> attributes
    let mut fld_dde = false;
    let _ = filter_xml_elements(xml, "fldSimple", |elem| {
        if let Some(instr) = extract_xml_attr(elem, "instr") {
            let il = instr.to_ascii_lowercase();
            if il.contains("cmd|") || has_word_bounded_dde(&il) {
                fld_dde = true;
            }
        }
        true
    });
    fld_dde
}

/// Pure-Rust structural OOXML disarmer (CDR):
/// Enforces zip-bomb/encryption ceilings first, rejects non-document executables/scripts/shortcuts/BiDi/double-ext,
/// removes VBA macros (`vbaProject.bin`, `vbaData.xml`), XLM 4.0 macrosheets (`xl/macrosheets/`),
/// ActiveX controls (`activeX/`), OLE embeddings (`embeddings/`), external links (`externalLinks/`), `.bin` blobs,
/// and any custom-named part referenced by `[Content_Types].xml` or Relationship `Type`, strips
/// `<Relationship ... TargetMode="External" .../>` and broken relationships pointing to removed parts,
/// neutralizes any `DDEAUTO` / plain `DDE ` / split `<w:instrText>` / `cmd|` payloads in XML, and rewrites
/// macro-enabled Content-Types to clean standard OOXML MIME types.
pub fn disarm_ooxml_bytes(bytes: &[u8], original_ext: &str) -> Result<OoxmlDisarmResult, String> {
    let mut archive = ZipArchive::new(Cursor::new(bytes))
        .map_err(|e| format!("Không thể mở cấu trúc ZIP của tài liệu Office: {}", e))?;

    match check_zip_safety(&mut archive) {
        ZipSafetyCheck::Bomb(reason) | ZipSafetyCheck::Encrypted(reason) => return Err(reason),
        ZipSafetyCheck::Safe => {}
    }

    if let Some(cloaking_err) = check_zip_cloaking(&mut archive, bytes) {
        return Err(cloaking_err);
    }

    let ext_clean = original_ext.trim().trim_start_matches('.').to_ascii_lowercase();
    let mut converted_macro_extension =
        MACRO_ENABLED_OOXML_EXTENSIONS.contains(&ext_clean.as_str());

    let mut has_content_types_xml = false;
    let mut dynamic_strip_parts: HashSet<String> = HashSet::new();

    // Pass 1: validate entry paths/names, detect `[Content_Types].xml`, and discover metadata-referenced active parts
    for idx in 0..archive.len() {
        let mut entry = archive
            .by_index(idx)
            .map_err(|e| format!("Lỗi đọc mục Office thứ {}: {}", idx, e))?;
        let raw_name = entry.name().to_string();
        if is_zip_slip_path(&raw_name) {
            return Err(format!(
                "Phát hiện đường dẫn độc hại (Path Traversal) trong tệp Office: '{}'",
                raw_name
            ));
        }

        let norm_entry = raw_name.replace('\\', "/");
        let entry_lower = norm_entry
            .trim_start_matches("./")
            .trim_start_matches('/')
            .to_ascii_lowercase();

        if entry_lower == "[content_types].xml" {
            has_content_types_xml = true;
        }

        // Reject any executable/script/shortcut/BiDi/double-ext filename embedded in the OOXML archive
        if !entry.is_dir() {
            let synthetic_path = format!("__ooxml__/{}", norm_entry.trim_start_matches('/'));
            for nf in inspect_filename(&synthetic_path) {
                if matches!(
                    nf.kind,
                    ThreatKind::ExecutableBinary
                        | ThreatKind::DoubleExtensionSpoof
                        | ThreatKind::BidiFilenameSpoof
                        | ThreatKind::MaliciousShortcutLnk
                        | ThreatKind::DangerousScript
                ) {
                    return Err(format!(
                        "Tệp Office chứa thành phần thực thi/kịch bản/giả mạo bị cấm '{}': {}",
                        raw_name, nf.detail_vi
                    ));
                }
            }
        }

        if !entry.is_dir() && (entry_lower == "[content_types].xml" || entry_lower.ends_with(".rels"))
        {
            let mut xml_bytes = Vec::new();
            (&mut entry)
                .take(MAX_XML_ENTRY_READ_BYTES + 1)
                .read_to_end(&mut xml_bytes)
                .map_err(|e| format!("Lỗi đọc metadata Office '{}': {}", norm_entry, e))?;
            if xml_bytes.len() as u64 > MAX_XML_ENTRY_READ_BYTES {
                return Err(format!("Tệp metadata '{}' vượt trần an toàn.", norm_entry));
            }
            if let Some(xml) = decode_xml_text(&xml_bytes) {
                if entry_lower == "[content_types].xml" {
                    let _ = filter_xml_elements(&xml, "Override", |elem| {
                        if let (Some(ct), Some(part)) = (
                            extract_xml_attr(elem, "ContentType"),
                            extract_xml_attr(elem, "PartName"),
                        ) {
                            if is_dangerous_ooxml_content_type(&ct) {
                                let p_norm = part
                                    .replace('\\', "/")
                                    .trim_start_matches('/')
                                    .to_ascii_lowercase();
                                if !p_norm.is_empty() {
                                    dynamic_strip_parts.insert(p_norm);
                                }
                            }
                        }
                        true
                    });
                } else {
                    let _ = filter_xml_elements(&xml, "Relationship", |elem| {
                        if let Some(ty) = extract_xml_attr(elem, "Type") {
                            if is_dangerous_ooxml_rel_type(&ty)
                                && !contains_external_target_mode(elem)
                            {
                                if let Some(target) = extract_xml_attr(elem, "Target") {
                                    if let Some(resolved) =
                                        resolve_ooxml_rel_target(&entry_lower, &target)
                                    {
                                        dynamic_strip_parts.insert(resolved);
                                    }
                                }
                            }
                        }
                        true
                    });
                }
            }
        }
    }

    if !has_content_types_xml {
        return Err(
            "Tệp không phải cấu trúc Office OOXML hợp lệ (thiếu [Content_Types].xml).".to_string(),
        );
    }

    // Collect companion `.rels` files for dynamically stripped parts too
    let mut companion_rels: Vec<String> = Vec::new();
    for p in &dynamic_strip_parts {
        if let Some((dir, fname)) = p.rsplit_once('/') {
            companion_rels.push(format!("{}/_rels/{}.rels", dir, fname));
        } else {
            companion_rels.push(format!("_rels/{}.rels", p));
        }
    }
    for cr in companion_rels {
        dynamic_strip_parts.insert(cr);
    }

    // Identify all parts to remove
    let mut removed_parts: Vec<String> = Vec::new();
    let mut removed_lower_set: HashSet<String> = HashSet::new();
    for idx in 0..archive.len() {
        let raw = archive
            .by_index_raw(idx)
            .map_err(|e| format!("Lỗi đọc mục ZIP thứ {}: {}", idx, e))?;
        let norm_entry = raw.name().replace('\\', "/");
        let entry_lower = norm_entry
            .trim_start_matches("./")
            .trim_start_matches('/')
            .to_ascii_lowercase();
        if should_strip_ooxml_part(&entry_lower) || dynamic_strip_parts.contains(&entry_lower) {
            removed_parts.push(norm_entry.clone());
            removed_lower_set.insert(entry_lower.clone());
            removed_lower_set.insert(format!("/{}", entry_lower));
        }
    }

    let mut output_cursor = Cursor::new(Vec::new());
    let mut stripped_external_rels: usize = 0;
    let mut cumulative_decompressed: u64 = 0;

    {
        let mut writer = ZipWriter::new(&mut output_cursor);
        let options =
            SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);

        for idx in 0..archive.len() {
            let mut entry = archive
                .by_index(idx)
                .map_err(|e| format!("Lỗi giải nén mục Office thứ {}: {}", idx, e))?;
            let raw_name = entry.name().to_string();
            let norm_entry = raw_name.replace('\\', "/");
            let entry_lower = norm_entry
                .trim_start_matches("./")
                .trim_start_matches('/')
                .to_ascii_lowercase();

            if entry.is_dir() {
                if !is_activex_part(&entry_lower)
                    && !is_embedding_part(&entry_lower)
                    && !is_external_link_part(&entry_lower)
                    && !is_afchunk_or_package_part(&entry_lower)
                    && !entry_lower.starts_with("xl/macrosheets/")
                    && !entry_lower.contains("/macrosheets/")
                {
                    writer
                        .add_directory(norm_entry, options)
                        .map_err(|e| format!("Lỗi ghi thư mục ZIP: {}", e))?;
                }
                continue;
            }

            if removed_lower_set.contains(&entry_lower) {
                continue;
            }

            let remaining_budget =
                MAX_ZIP_TOTAL_UNCOMPRESSED.saturating_sub(cumulative_decompressed);
            let mut content = Vec::new();
            (&mut entry)
                .take(remaining_budget + 1)
                .read_to_end(&mut content)
                .map_err(|e| format!("Lỗi đọc dữ liệu mục '{}': {}", norm_entry, e))?;
            cumulative_decompressed = cumulative_decompressed.saturating_add(content.len() as u64);
            if cumulative_decompressed > MAX_ZIP_TOTAL_UNCOMPRESSED {
                return Err(
                    "Tổng dung lượng giải nén vượt trần 256 MiB trong quá trình tước mã độc Office."
                        .to_string(),
                );
            }

            // Reject disguised PE/ELF/Mach-O, LNK, shebang, SVG script, RTF, OLE2, or nested ZIP payloads inside surviving OOXML entries
            if let Some(magic) = detect_executable_magic(&content[..content.len().min(8192)]) {
                return Err(format!(
                    "Phát hiện tệp thực thi {} ngụy trang bên trong '{}' — từ chối tệp Office.",
                    magic, norm_entry
                ));
            }
            if is_lnk_magic(&content) || is_shebang_script(&content) {
                return Err(format!(
                    "Phát hiện tệp lối tắt/kịch bản nguy hiểm ẩn bên trong '{}' — từ chối tệp Office.",
                    norm_entry
                ));
            }
            if inspect_shortcut_vector_bytes(&entry_lower, &content).is_some()
                || detect_svg_active_scripts(&entry_lower, &content).is_some()
            {
                return Err(format!(
                    "Phát hiện kịch bản/vector chiếm quyền ẩn bên trong '{}' — từ chối tệp Office.",
                    norm_entry
                ));
            }
            if is_rtf_magic(&content)
                || content.starts_with(&OLE2_CFBF_MAGIC)
                || content.starts_with(b"PK\x03\x04")
                || content.starts_with(b"PK\x05\x06")
            {
                return Err(format!(
                    "Phát hiện gói nhúng RTF/OLE2/ZIP ẩn bên trong '{}' — từ chối tệp Office.",
                    norm_entry
                ));
            }

            let out_bytes = if entry_lower == "[content_types].xml" {
                let xml = decode_xml_text(&content)
                    .unwrap_or_else(|| String::from_utf8_lossy(&content).into_owned());
                let (cleaned_xml, rewrote_macro_ct) =
                    sanitize_content_types_xml(&xml, &removed_lower_set);
                if rewrote_macro_ct {
                    converted_macro_extension = true;
                }
                normalize_xml_encoding_header_utf8(&cleaned_xml).into_bytes()
            } else if entry_lower.ends_with(".rels") {
                let xml = decode_xml_text(&content)
                    .unwrap_or_else(|| String::from_utf8_lossy(&content).into_owned());
                let (cleaned_xml, ext_count) = sanitize_rels_xml(&xml, &removed_lower_set);
                stripped_external_rels += ext_count;
                normalize_xml_encoding_header_utf8(&cleaned_xml).into_bytes()
            } else if entry_lower.ends_with(".xml") {
                let xml = decode_xml_text(&content)
                    .unwrap_or_else(|| String::from_utf8_lossy(&content).into_owned());
                let mut modified_xml = xml.clone();
                let mut modified = false;
                if modified_xml.to_ascii_lowercase().contains("altchunk") {
                    let stripped_alt = filter_xml_elements(&modified_xml, "altChunk", |_| false);
                    if stripped_alt != modified_xml {
                        modified_xml = stripped_alt;
                        modified = true;
                        removed_parts.push(format!("altchunk:{}", norm_entry));
                    }
                }
                if contains_dde_payload(&modified_xml) {
                    removed_parts.push(format!("dde:{}", norm_entry));
                    modified_xml = neutralize_dde_xml(&modified_xml);
                    modified = true;
                }
                if modified {
                    normalize_xml_encoding_header_utf8(&modified_xml).into_bytes()
                } else {
                    content
                }
            } else {
                content
            };

            writer
                .start_file(norm_entry, options)
                .map_err(|e| format!("Lỗi khởi tạo mục ZIP sạch: {}", e))?;
            writer
                .write_all(&out_bytes)
                .map_err(|e| format!("Lỗi ghi dữ liệu ZIP sạch: {}", e))?;
        }

        writer
            .finish()
            .map_err(|e| format!("Lỗi hoàn tất tệp Office sạch: {}", e))?;
    }

    Ok(OoxmlDisarmResult {
        clean_bytes: output_cursor.into_inner(),
        removed_parts,
        stripped_external_rels,
        converted_macro_extension,
    })
}

fn normalize_xml_encoding_header_utf8(xml: &str) -> String {
    let (s1, _) =
        replace_ascii_case_insensitive(xml, "encoding=\"UTF-16LE\"", "encoding=\"UTF-8\"");
    let (s2, _) =
        replace_ascii_case_insensitive(&s1, "encoding=\"UTF-16BE\"", "encoding=\"UTF-8\"");
    let (s3, _) = replace_ascii_case_insensitive(&s2, "encoding=\"UTF-16\"", "encoding=\"UTF-8\"");
    let (s4, _) = replace_ascii_case_insensitive(&s3, "encoding='UTF-16LE'", "encoding='UTF-8'");
    let (s5, _) = replace_ascii_case_insensitive(&s4, "encoding='UTF-16BE'", "encoding='UTF-8'");
    let (s6, _) = replace_ascii_case_insensitive(&s5, "encoding='UTF-16'", "encoding='UTF-8'");
    s6
}

/// Remove `<Relationship .../>` elements that have `TargetMode="External"` or reference removed/dangerous parts.
fn sanitize_rels_xml(xml: &str, removed_parts_lower: &HashSet<String>) -> (String, usize) {
    let mut external_count = 0usize;
    let cleaned = filter_xml_elements(xml, "Relationship", |elem| {
        if contains_external_target_mode(elem) {
            external_count += 1;
            return false;
        }
        if let Some(ty) = extract_xml_attr(elem, "Type") {
            if is_dangerous_ooxml_rel_type(&ty) {
                return false;
            }
        }
        let lower = elem.to_ascii_lowercase();
        if lower.contains("vbaproject")
            || lower.contains("vbadata")
            || lower.contains("activex")
            || lower.contains("embeddings/")
            || lower.contains("macrosheets/")
            || lower.contains("externallinks/")
            || lower.contains("oleobject")
            || lower.contains("olepackage")
            || lower.contains("afchunk")
            || lower.contains(".bin\"")
            || lower.contains(".bin'")
        {
            return false;
        }
        if let Some(target) = extract_xml_attr(elem, "Target") {
            let t_norm = target.replace('\\', "/").to_ascii_lowercase();
            let t_trimmed = t_norm.trim_start_matches('/').trim_start_matches("../");
            if should_strip_ooxml_part(t_trimmed)
                || removed_parts_lower
                    .iter()
                    .any(|r| r.ends_with(t_trimmed) && !t_trimmed.is_empty())
            {
                return false;
            }
        }
        true
    });
    (cleaned, external_count)
}

/// Clean `[Content_Types].xml`: rewrite macro-enabled Content-Types and remove Override/Default
/// declarations pointing to stripped macro/XLM4/ActiveX/OLE/ExternalLink/aFChunk/package/bin parts.
fn sanitize_content_types_xml(
    xml: &str,
    removed_parts_lower: &HashSet<String>,
) -> (String, bool) {
    let mut rewrote_macro = false;

    // Strip <Override .../> pointing to removed parts or macro/activeX/OLE/macrosheet/externalLink/aFChunk/package content types
    let step1 = filter_xml_elements(xml, "Override", |elem| {
        if let Some(ct) = extract_xml_attr(elem, "ContentType") {
            if is_dangerous_ooxml_content_type(&ct) {
                return false;
            }
        }
        if let Some(part_name) = extract_xml_attr(elem, "PartName") {
            let p_norm = part_name.replace('\\', "/").to_ascii_lowercase();
            let p_trimmed = p_norm.trim_start_matches('/');
            if should_strip_ooxml_part(p_trimmed)
                || removed_parts_lower.contains(&p_norm)
                || removed_parts_lower.contains(p_trimmed)
            {
                return false;
            }
        }
        true
    });

    // Strip <Default Extension="bin" .../> / "rtf" / dangerous content types
    let step2 = filter_xml_elements(&step1, "Default", |elem| {
        if let Some(ext) = extract_xml_attr(elem, "Extension") {
            if ext.eq_ignore_ascii_case("bin") || ext.eq_ignore_ascii_case("rtf") {
                return false;
            }
        }
        if let Some(ct) = extract_xml_attr(elem, "ContentType") {
            if is_dangerous_ooxml_content_type(&ct) {
                return false;
            }
        }
        let lower = elem.to_ascii_lowercase();
        !(lower.contains("vbaproject")
            || lower.contains("activex")
            || lower.contains("macrosheet"))
    });

    // Rewrite macro-enabled MIME content types to standard non-macro OOXML types
    let replacements: &[(&str, &str)] = &[
        (
            "application/vnd.ms-word.document.macroEnabled.main+xml",
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml",
        ),
        (
            "application/vnd.ms-word.template.macroEnabledTemplate.main+xml",
            "application/vnd.openxmlformats-officedocument.wordprocessingml.template.main+xml",
        ),
        (
            "application/vnd.ms-excel.sheet.macroEnabled.main+xml",
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml",
        ),
        (
            "application/vnd.ms-excel.template.macroEnabled.main+xml",
            "application/vnd.openxmlformats-officedocument.spreadsheetml.template.main+xml",
        ),
        (
            "application/vnd.ms-powerpoint.presentation.macroEnabled.main+xml",
            "application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml",
        ),
        (
            "application/vnd.ms-powerpoint.template.macroEnabled.main+xml",
            "application/vnd.openxmlformats-officedocument.presentationml.template.main+xml",
        ),
    ];

    let mut result = step2;
    for &(from, to) in replacements {
        let (replaced, changed) = replace_ascii_case_insensitive(&result, from, to);
        if changed {
            rewrote_macro = true;
            result = replaced;
        }
    }

    (result, rewrote_macro)
}

fn neutralize_dde_xml(xml: &str) -> String {
    // 1. Strip `<*:instrText ...>...</*:instrText>` runs if concatenated `instrText` carries DDE/cmd|,
    //    defeating split-run `DD` + `EA` + `UTO` or `DDE ` obfuscation cleanly.
    let instr_concat = extract_instr_text_concat(xml).to_ascii_lowercase();
    let step0 = if instr_concat.contains("cmd|") || has_word_bounded_dde(&instr_concat) {
        filter_xml_elements(xml, "instrText", |_| false)
    } else {
        xml.to_string()
    };

    // 2. Strip `<fldSimple .../>` elements with DDE instructions and Excel `<ddeLink .../>` elements
    let step0b = filter_xml_elements(&step0, "fldSimple", |elem| {
        if let Some(instr) = extract_xml_attr(elem, "instr") {
            let il = instr.to_ascii_lowercase();
            if il.contains("cmd|") || has_word_bounded_dde(&il) {
                return false;
            }
        }
        true
    });
    let step0c = filter_xml_elements(&step0b, "ddeLink", |_| false);

    // 3. Neutralize any remaining literal `DDEAUTO`, `DDE `, or `cmd|` tokens
    let (step1, _) = replace_ascii_case_insensitive(&step0c, "DDEAUTO", "DISARMED_DDE");
    let (step2, _) = replace_ascii_case_insensitive(&step1, "cmd|", "DISARMED_CMD_");
    let step3 = neutralize_plain_dde_tokens(&step2);

    // 4. Final fallback if split-tag text across non-instrText tags still forms DDE
    if contains_dde_payload(&step3) {
        let (s4, _) = replace_ascii_case_insensitive(&step3, "dde", "disarmed_d_e");
        s4
    } else {
        step3
    }
}

fn neutralize_plain_dde_tokens(xml: &str) -> String {
    let lower = xml.to_ascii_lowercase();
    if !has_word_bounded_dde(&lower) {
        return xml.to_string();
    }
    let bytes = lower.as_bytes();
    let mut out = String::with_capacity(xml.len());
    let mut last = 0usize;
    let mut search_from = 0usize;

    while let Some(rel) = lower[search_from..].find("dde") {
        let pos = search_from + rel;
        let before_ok = pos == 0 || !bytes[pos - 1].is_ascii_alphanumeric();
        let after = pos + 3;
        if before_ok && bytes.get(after).is_some_and(|b| b.is_ascii_whitespace()) {
            out.push_str(&xml[last..pos]);
            out.push_str("DISARMED_DDE");
            last = after;
        }
        search_from = after;
    }
    out.push_str(&xml[last..]);
    out
}

fn replace_ascii_case_insensitive(haystack: &str, needle: &str, replacement: &str) -> (String, bool) {
    let hay_lower = haystack.to_ascii_lowercase();
    let needle_lower = needle.to_ascii_lowercase();
    if !hay_lower.contains(&needle_lower) {
        return (haystack.to_string(), false);
    }

    let mut out = String::with_capacity(haystack.len());
    let mut last = 0usize;
    let mut search_from = 0usize;
    let mut changed = false;

    while let Some(rel_pos) = hay_lower[search_from..].find(&needle_lower) {
        let abs_pos = search_from + rel_pos;
        out.push_str(&haystack[last..abs_pos]);
        out.push_str(replacement);
        last = abs_pos + needle.len();
        search_from = last;
        changed = true;
    }
    out.push_str(&haystack[last..]);
    (out, changed)
}

/// Extract an XML attribute value (supports double or single quotes, case-insensitive attr name).
fn extract_xml_attr(elem: &str, attr_name: &str) -> Option<String> {
    let bytes = elem.as_bytes();
    let target = attr_name.to_ascii_lowercase();
    let mut i = 0usize;
    while i < bytes.len() {
        // Advance to identifier start after whitespace
        if bytes[i].is_ascii_whitespace() {
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            let name_start = i;
            while i < bytes.len()
                && (bytes[i].is_ascii_alphanumeric()
                    || bytes[i] == b':'
                    || bytes[i] == b'-'
                    || bytes[i] == b'_')
            {
                i += 1;
            }
            let name = &elem[name_start..i];
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < bytes.len() && bytes[i] == b'=' {
                i += 1;
                while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                if i < bytes.len() && (bytes[i] == b'"' || bytes[i] == b'\'') {
                    let quote = bytes[i];
                    i += 1;
                    let val_start = i;
                    while i < bytes.len() && bytes[i] != quote {
                        i += 1;
                    }
                    if i < bytes.len() {
                        let val = &elem[val_start..i];
                        i += 1;
                        let local_name = name.rsplit(':').next().unwrap_or(name);
                        if local_name.to_ascii_lowercase() == target {
                            return Some(val.to_string());
                        }
                    }
                }
            }
        } else {
            i += 1;
        }
    }
    None
}

/// Filter XML elements by local tag name (handles self-closing `<Tag .../>` and paired `<Tag ...>...</Tag>`,
/// optional namespace prefixes, and quoted attributes containing `>`).
fn filter_xml_elements<F>(xml: &str, local_tag: &str, mut keep: F) -> String
where
    F: FnMut(&str) -> bool,
{
    let bytes = xml.as_bytes();
    let tag_lower = local_tag.to_ascii_lowercase();
    let mut out = String::with_capacity(xml.len());
    let mut cursor = 0usize;
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes[i] != b'<' {
            i += 1;
            continue;
        }

        // Skip comments, processing instructions, closing tags
        if i + 1 >= bytes.len() || matches!(bytes[i + 1], b'/' | b'!' | b'?') {
            i += 1;
            continue;
        }

        // Read opening tag name (with optional namespace prefix like r:Relationship)
        let name_start = i + 1;
        let mut j = name_start;
        while j < bytes.len()
            && (bytes[j].is_ascii_alphanumeric()
                || bytes[j] == b':'
                || bytes[j] == b'-'
                || bytes[j] == b'_')
        {
            j += 1;
        }
        let full_name = &xml[name_start..j];
        let local = full_name.rsplit(':').next().unwrap_or(full_name);

        let valid_delim = j < bytes.len()
            && (bytes[j].is_ascii_whitespace() || bytes[j] == b'/' || bytes[j] == b'>');
        if !valid_delim || local.to_ascii_lowercase() != tag_lower {
            i = j.max(i + 1);
            continue;
        }

        // Scan to end of opening tag respecting attribute quotes
        let mut k = j;
        let mut quote: Option<u8> = None;
        while k < bytes.len() {
            let b = bytes[k];
            if let Some(q) = quote {
                if b == q {
                    quote = None;
                }
            } else if b == b'"' || b == b'\'' {
                quote = Some(b);
            } else if b == b'>' {
                break;
            }
            k += 1;
        }
        if k >= bytes.len() {
            break;
        }

        let is_self_closing = k > i && bytes[k - 1] == b'/';
        let elem_end = if is_self_closing {
            k + 1
        } else {
            let close_pat = format!("</{}", full_name);
            if let Some(close_rel) = xml[k + 1..].find(&close_pat) {
                let close_start = k + 1 + close_rel + close_pat.len();
                if let Some(gt_rel) = xml[close_start..].find('>') {
                    close_start + gt_rel + 1
                } else {
                    k + 1
                }
            } else {
                k + 1
            }
        };

        let elem_slice = &xml[i..elem_end];
        if !keep(elem_slice) {
            out.push_str(&xml[cursor..i]);
            cursor = elem_end;
        }
        i = elem_end;
    }

    out.push_str(&xml[cursor..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_ooxml_filename_maps_macro_extensions() {
        assert_eq!(clean_ooxml_filename("BaoCao.docm"), "BaoCao.docx");
        assert_eq!(clean_ooxml_filename("BangTinh.XLSM"), "BangTinh.xlsx");
        assert_eq!(clean_ooxml_filename("Slide.pptm"), "Slide.pptx");
        assert_eq!(clean_ooxml_filename("Template.dotm"), "Template.dotx");
        assert_eq!(clean_ooxml_filename("Normal.docx"), "Normal.docx");
        assert_eq!(clean_ooxml_filename("notes.txt"), "notes.txt");
    }

    #[test]
    fn pdf_scanner_ignores_benign_prefixes_and_catches_active_tokens() {
        let benign = b"%PDF-1.7\n1 0 obj << /Type /Catalog /JSFont /F1 /AAMode true /Launchpad 1 >> endobj\n";
        assert!(detect_pdf_active_tokens(benign).is_empty());

        let malicious = b"%PDF-1.7\n1 0 obj << /Type /Catalog /OpenAction << /S /JavaScript /JS (app.alert(1)) >> >> endobj\n";
        let tokens = detect_pdf_active_tokens(malicious);
        assert!(tokens.contains(&"/OpenAction".to_string()));
        assert!(tokens.contains(&"/JavaScript".to_string()));
        assert!(tokens.contains(&"/JS".to_string()));
    }
}
