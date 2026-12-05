//! Cross-OS Pure-Rust Personal Anti-Virus Shield & OOXML Structural Disarmer (`USB An Toàn v3.2.0`).
//!
//! Zero external binaries required. Inspects filenames, executable magic bytes (Windows PE,
//! Linux ELF, macOS Mach-O, Windows Shell Link `.lnk` with LOLBin escalation, Unix shebangs),
//! `.url`/`.scf`/`desktop.ini`/`.webloc`/`.inetloc` UNC/NTLM/protocol-hijack vectors,
//! modern MotW-bypass containers & macOS automation payloads (`.iso`, `.img`, `.vhd`, `.vhdx`,
//! `.chm`, `.scpt`, `.applescript`, `.workflow`, `.action`), active `.svg` scripts,
//! non-OOXML `.zip` inner-archive payloads & Zip-Slip traversal (bounded inspection),
//! OOXML Office archives (VBA macros, ActiveX, OLE embeddings, external relationships, DDEAUTO,
//! zip bombs, encrypted archives), and PDF active content (`/JavaScript`, `/JS`, `/OpenAction`,
//! `/AA`, `/Launch`, `/EmbeddedFile`, `/RichMedia`, `/XFA`).

use std::collections::HashSet;
use std::io::{Cursor, Read, Write};
use std::path::Path;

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
/// Maximum non-OOXML `.zip` inner entries inspected for hidden malware/scripts (DoS cap).
const MAX_ZIP_INNER_INSPECT_ENTRIES: usize = 256;
/// Maximum header bytes read per non-OOXML `.zip` entry (4 KiB DoS cap).
const MAX_ZIP_INNER_HEADER_READ_BYTES: u64 = 4096;
/// Maximum allowed clean root `AUTORUN.INF` size (4 KiB).
const MAX_CLEAN_AUTORUN_BYTES: usize = 4096;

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
];

const DANGEROUS_SCRIPT_EXTENSIONS: &[&str] = &[
    "bat", "cmd", "ps1", "psm1", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta", "sh", "bash",
    "zsh", "command", "desktop", "app", "pkg", "dmg", "reg", "inf",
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
];

/// Shortcut/internet-location files inspected for UNC/NTLM leaks and protocol hijacking.
const SHORTCUT_VECTOR_EXTENSIONS: &[&str] = &["url", "scf", "webloc", "inetloc"];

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
/// UNC/NTLM/protocol hijacks, active `.svg` scripts, non-OOXML `.zip` inner-archive & Zip-Slip checks,
/// OOXML macros/OLE/DDE/external rels, ZIP bombs/encryption, PDF active tokens, and root `AUTORUN.INF` hygiene).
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

    // 4b. Active SVG script/event-handler inspection (<script, javascript:, onload=, onerror=)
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

    // 5. ZIP / OOXML Office Active-Content, Zip-Slip & Inner-Archive Deep Inspector
    let path_obj = Path::new(&norm);
    let is_zip_ext = path_obj
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case("zip"))
        .unwrap_or(false);
    if bytes.starts_with(b"PK\x03\x04") || is_ooxml_extension(path_obj) || is_zip_ext {
        if bytes.starts_with(b"PK\x03\x04") {
            inspect_zip_and_ooxml(&norm, bytes, &mut findings);
        }
    }

    // 6. Pure-Rust PDF Active-Content Inspector
    let is_pdf_ext = path_obj
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case("pdf"))
        .unwrap_or(false);
    if is_pdf_magic(bytes) || is_pdf_ext {
        let pdf_tokens = detect_pdf_active_tokens(bytes);
        if !pdf_tokens.is_empty() {
            findings.push(ThreatFinding {
                relative_path: norm,
                kind: ThreatKind::PdfActiveContent,
                severity: ThreatSeverity::High,
                detail_vi: format!(
                    "Phát hiện thành phần thực thi/tự kích hoạt bên trong PDF ({}) — cần chặn hoặc chuyển đổi qua Dangerzone.",
                    pdf_tokens.join(", ")
                ),
                detected_magic: Some("PDF".to_string()),
                quarantine_recommended: false,
                disarmable_ooxml: false,
            });
        }
    }

    findings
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

/// Sniff Windows PE, Linux ELF, and macOS Mach-O executable magic headers.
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
                | [0xCA, 0xFE, 0xBA, 0xBE]
                | [0xBE, 0xBA, 0xFE, 0xCA]
        ) {
            return Some("Mach-O/macOS");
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
    for pair in bytes.chunks_exact(2) {
        let unit = u16::from_le_bytes([pair[0], pair[1]]);
        if (0x20..=0x7E).contains(&unit) {
            out.push((unit as u8 as char).to_ascii_lowercase());
        } else {
            out.push(' ');
        }
    }
    out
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

/// Linear-time PDF active name token scanner supporting PDF `#XX` name hex-escapes
/// and strict delimiter/whitespace boundary checking.
fn detect_pdf_active_tokens(bytes: &[u8]) -> Vec<String> {
    let mut found = Vec::new();
    let mut seen: HashSet<&'static [u8]> = HashSet::new();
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
            for &target in PDF_ACTIVE_TOKENS {
                if token == target && seen.insert(target) {
                    found.push(format!("/{}", String::from_utf8_lossy(target)));
                }
            }
        }
    }

    found
}

/// Result of enforcing zip-bomb & encryption ceilings on an opened `ZipArchive`.
enum ZipSafetyCheck {
    Safe,
    Bomb(String),
    Encrypted(String),
}

fn check_zip_safety(archive: &mut ZipArchive<Cursor<&[u8]>>) -> ZipSafetyCheck {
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
            && (compressed == 0 || (uncompressed / compressed) > ZIP_BOMB_RATIO_THRESHOLD)
        {
            let ratio = if compressed == 0 {
                u64::MAX
            } else {
                uncompressed / compressed
            };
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

/// Detect UNC paths (`\\host\share`), `file:////host`, or remote `file://host` NTLM leak vectors.
fn has_unc_or_remote_file_uri(lower: &str) -> bool {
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

/// Inspect `.url`, `.scf`, `desktop.ini`, `.webloc`, and `.inetloc` payloads for UNC/NTLM
/// credential-theft leaks, dangerous protocol handlers (`ms-msdt:`, `search-ms:`, `javascript:`,
/// `vbscript:`, `file:///`), and suspicious shortcut directives (supports both UTF-8 and UTF-16LE).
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

    if !is_desktop_ini && !is_url && !is_scf && !is_mac_loc {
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
    } else {
        "INETLOC"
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

    let streams = [&utf8_lower, &utf16_even, &utf16_odd];
    let contains_any = |needle: &str| streams.iter().any(|s| s.contains(needle));

    let mut critical_hits: Vec<&'static str> = Vec::new();
    let mut high_hits: Vec<&'static str> = Vec::new();

    if streams.iter().any(|s| has_unc_or_remote_file_uri(s)) {
        critical_hits.push("UNC/NTLM (\\\\ hoặc file://host)");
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
                if let Some(val) = line.strip_prefix("url=") {
                    let v = val.trim();
                    if !v.is_empty() && !v.starts_with("http://") && !v.starts_with("https://") {
                        if !high_hits.contains(&"URL=non-http") {
                            high_hits.push("URL=non-http");
                        }
                    }
                } else if line.starts_with("iconfile=")
                    || line.starts_with("iconresource=")
                    || line.starts_with("workingdirectory=")
                {
                    if let Some((_, val)) = line.split_once('=') {
                        let v = val.trim();
                        if !v.is_empty()
                            && (v.contains(".exe")
                                || v.contains(".dll")
                                || v.contains(".bat")
                                || v.contains(".cmd")
                                || v.contains(".ps1")
                                || v.contains("\\\\")
                                || v.starts_with("http://")
                                || v.starts_with("https://"))
                        {
                            if !high_hits.contains(&"IconFile/WorkingDirectory") {
                                high_hits.push("IconFile/WorkingDirectory");
                            }
                        }
                    }
                }
            }
        }
    }

    if is_desktop_ini {
        for s in streams {
            for raw_line in s.lines() {
                let line = raw_line.trim();
                if (line.starts_with("iconresource=") || line.starts_with("iconfile="))
                    && (line.contains("http://") || line.contains("https://"))
                {
                    if !high_hits.contains(&"Remote IconResource") {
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
                "Phát hiện tệp lối tắt/cấu hình {} chứa vector rò rỉ NTLM/UNC hoặc chiếm quyền giao thức nguy hiểm ({}).",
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

/// Inspect `.svg` files (or raw `<svg` XML payloads) for embedded `<script`, `javascript:`,
/// `onload=`, and `onerror=` active content.
fn detect_svg_active_scripts(norm_path: &str, bytes: &[u8]) -> Option<Vec<&'static str>> {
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
        let head = String::from_utf8_lossy(&bytes[..bytes.len().min(4096)]).to_ascii_lowercase();
        if !head.contains("<svg") {
            return None;
        }
    }

    let scan_slice = &bytes[..bytes.len().min(2 * 1024 * 1024)];
    let lower = String::from_utf8_lossy(scan_slice).to_ascii_lowercase();
    let mut hits = Vec::new();
    if lower.contains("<script") {
        hits.push("<script");
    }
    if lower.contains("javascript:") {
        hits.push("javascript:");
    }
    if has_svg_event_attr(&lower, "onload") {
        hits.push("onload=");
    }
    if has_svg_event_attr(&lower, "onerror") {
        hits.push("onerror=");
    }

    if hits.is_empty() {
        None
    } else {
        Some(hits)
    }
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

/// Bounded pure-Rust deep inspection of non-OOXML `.zip` archives:
/// checks up to `MAX_ZIP_INNER_INSPECT_ENTRIES` (256) entries and reads up to
/// `MAX_ZIP_INNER_HEADER_READ_BYTES` (4 KiB) per entry to catch disguised executables
/// (PE/ELF/Mach-O magic or extension), `.lnk` shortcuts, dangerous scripts, Unicode BiDi
/// (`U+202E`), double-extension spoofs, `.url`/`.scf`/`desktop.ini` hijacks, and `.svg` scripts.
fn inspect_non_ooxml_zip_entries(
    norm_path: &str,
    archive: &mut ZipArchive<Cursor<&[u8]>>,
    findings: &mut Vec<ThreatFinding>,
) {
    let mut inner_execs: Vec<String> = Vec::new();
    let mut inner_scripts: Vec<String> = Vec::new();
    let inspect_limit = archive.len().min(MAX_ZIP_INNER_INSPECT_ENTRIES);

    for idx in 0..inspect_limit {
        let (raw_name, is_dir_entry) = match archive.by_index_raw(idx) {
            Ok(raw) => {
                let name = raw.name().to_string();
                let is_dir = name.ends_with('/') || name.ends_with('\\');
                (name, is_dir)
            }
            Err(_) => continue,
        };

        let inner_norm = raw_name
            .replace('\\', "/")
            .trim_start_matches("./")
            .trim_start_matches('/')
            .to_string();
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
                _ => {}
            }
        }

        if !is_dir_entry {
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
                "Phát hiện kịch bản/lối tắt/tên tệp giả mạo nguy hiểm bên trong tệp nén ZIP: {}.",
                inner_scripts.join("; ")
            ),
            detected_magic: Some("ZIP/Script".to_string()),
            quarantine_recommended: true,
            disarmable_ooxml: false,
        });
    }
}

fn inspect_zip_and_ooxml(norm_path: &str, bytes: &[u8], findings: &mut Vec<ThreatFinding>) {
    let mut archive = match ZipArchive::new(Cursor::new(bytes)) {
        Ok(a) => a,
        Err(ZipError::UnsupportedArchive(msg)) => {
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
            return;
        }
        Err(_) => return,
    };

    match check_zip_safety(&mut archive) {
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

    // Detect Zip-Slip path traversal across archive entries (metadata-only, bounded by MAX_ZIP_ENTRIES)
    let mut zip_slip_entries: Vec<String> = Vec::new();
    for idx in 0..archive.len() {
        if let Ok(raw) = archive.by_index_raw(idx) {
            let raw_name = raw.name();
            if is_zip_slip_path(raw_name) && zip_slip_entries.len() < 8 {
                zip_slip_entries.push(raw_name.to_string());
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

    let mut looks_like_ooxml = is_ooxml_extension(Path::new(norm_path));
    if !looks_like_ooxml {
        for idx in 0..archive.len() {
            if let Ok(entry) = archive.by_index_raw(idx) {
                let name = entry.name().replace('\\', "/").to_ascii_lowercase();
                if name == "[content_types].xml"
                    || name.starts_with("word/")
                    || name.starts_with("xl/")
                    || name.starts_with("ppt/")
                {
                    looks_like_ooxml = true;
                    break;
                }
            }
        }
    }

    if !looks_like_ooxml {
        inspect_non_ooxml_zip_entries(norm_path, &mut archive, findings);
        return;
    }

    let mut triggers: Vec<String> = Vec::new();
    let mut cumulative_read: u64 = 0;

    for idx in 0..archive.len() {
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

        let entry_name = entry.name().replace('\\', "/");
        let entry_lower = entry_name.to_ascii_lowercase();

        if is_macro_part(&entry_lower) {
            triggers.push(format!("VBA Macro ({})", entry_name));
            continue;
        }
        if is_activex_part(&entry_lower) {
            triggers.push(format!("ActiveX ({})", entry_name));
            continue;
        }
        if is_embedding_part(&entry_lower) {
            triggers.push(format!("OLE/Embedding ({})", entry_name));
            continue;
        }

        if entry_lower.ends_with(".rels") || entry_lower.ends_with(".xml") {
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

            let text = String::from_utf8_lossy(&buf);
            if entry_lower.ends_with(".rels") && contains_external_target_mode(&text) {
                triggers.push(format!("External Relationship ({})", entry_name));
            }
            if entry_lower.ends_with(".xml") && contains_dde_payload(&text) {
                triggers.push(format!("DDEAUTO/cmd| ({})", entry_name));
            }
        }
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

fn is_macro_part(entry_lower: &str) -> bool {
    entry_lower == "vbaproject.bin"
        || entry_lower.ends_with("/vbaproject.bin")
        || entry_lower == "vbadata.xml"
        || entry_lower.ends_with("/vbadata.xml")
        || entry_lower.contains("/vbaproject")
        || entry_lower.starts_with("vbaproject")
}

fn is_activex_part(entry_lower: &str) -> bool {
    entry_lower.starts_with("activex/") || entry_lower.contains("/activex/")
}

fn is_embedding_part(entry_lower: &str) -> bool {
    entry_lower.starts_with("embeddings/") || entry_lower.contains("/embeddings/")
}

fn should_strip_ooxml_part(entry_lower: &str) -> bool {
    is_macro_part(entry_lower)
        || is_activex_part(entry_lower)
        || is_embedding_part(entry_lower)
        || entry_lower.ends_with(".bin")
        || entry_lower.contains("vbaproject.bin.rels")
}

fn contains_external_target_mode(xml: &str) -> bool {
    let lower = xml.to_ascii_lowercase();
    lower.contains("targetmode=\"external\"") || lower.contains("targetmode='external'")
}

fn contains_dde_payload(xml: &str) -> bool {
    let lower = xml.to_ascii_lowercase();
    lower.contains("ddeauto") || lower.contains("cmd|")
}

/// Pure-Rust structural OOXML disarmer (CDR):
/// Enforces zip-bomb/encryption ceilings first, removes VBA macros (`vbaProject.bin`, `vbaData.xml`),
/// ActiveX controls (`activeX/`), OLE embeddings (`embeddings/`), `.bin` macro/OLE blobs, strips
/// `<Relationship ... TargetMode="External" .../>` and broken relationships pointing to removed parts,
/// neutralizes any `DDEAUTO` / `cmd|` payloads in XML, and rewrites macro-enabled Content-Types to
/// clean standard OOXML MIME types.
pub fn disarm_ooxml_bytes(bytes: &[u8], original_ext: &str) -> Result<OoxmlDisarmResult, String> {
    let mut archive = ZipArchive::new(Cursor::new(bytes))
        .map_err(|e| format!("Không thể mở cấu trúc ZIP của tài liệu Office: {}", e))?;

    match check_zip_safety(&mut archive) {
        ZipSafetyCheck::Bomb(reason) | ZipSafetyCheck::Encrypted(reason) => return Err(reason),
        ZipSafetyCheck::Safe => {}
    }

    let ext_clean = original_ext.trim().trim_start_matches('.').to_ascii_lowercase();
    let mut converted_macro_extension =
        MACRO_ENABLED_OOXML_EXTENSIONS.contains(&ext_clean.as_str());

    // First pass: identify all parts to remove
    let mut removed_parts: Vec<String> = Vec::new();
    let mut removed_lower_set: HashSet<String> = HashSet::new();
    for idx in 0..archive.len() {
        let raw = archive
            .by_index_raw(idx)
            .map_err(|e| format!("Lỗi đọc mục ZIP thứ {}: {}", idx, e))?;
        let norm_entry = raw.name().replace('\\', "/");
        let entry_lower = norm_entry.to_ascii_lowercase();
        if should_strip_ooxml_part(&entry_lower) {
            removed_parts.push(norm_entry.clone());
            removed_lower_set.insert(entry_lower.clone());
            removed_lower_set.insert(format!("/{}", entry_lower.trim_start_matches('/')));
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
            let entry_lower = norm_entry.to_ascii_lowercase();

            // Block archive entry path traversal
            if norm_entry.starts_with('/')
                || norm_entry.split('/').any(|seg| seg == "..")
                || norm_entry.contains('\0')
            {
                return Err(format!(
                    "Phát hiện đường dẫn độc hại (Path Traversal) trong tệp Office: '{}'",
                    raw_name
                ));
            }

            if entry.is_dir() {
                if !is_activex_part(&entry_lower) && !is_embedding_part(&entry_lower) {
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

            let out_bytes = if entry_lower == "[content_types].xml" {
                let xml = String::from_utf8_lossy(&content);
                let (cleaned_xml, rewrote_macro_ct) =
                    sanitize_content_types_xml(&xml, &removed_lower_set);
                if rewrote_macro_ct {
                    converted_macro_extension = true;
                }
                cleaned_xml.into_bytes()
            } else if entry_lower.ends_with(".rels") {
                let xml = String::from_utf8_lossy(&content);
                let (cleaned_xml, ext_count) = sanitize_rels_xml(&xml, &removed_lower_set);
                stripped_external_rels += ext_count;
                cleaned_xml.into_bytes()
            } else if entry_lower.ends_with(".xml") {
                let xml = String::from_utf8_lossy(&content);
                if contains_dde_payload(&xml) {
                    removed_parts.push(format!("dde:{}", norm_entry));
                    neutralize_dde_xml(&xml).into_bytes()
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

/// Remove `<Relationship .../>` elements that have `TargetMode="External"` or reference removed parts.
fn sanitize_rels_xml(xml: &str, removed_parts_lower: &HashSet<String>) -> (String, usize) {
    let mut external_count = 0usize;
    let cleaned = filter_xml_elements(xml, "Relationship", |elem| {
        if contains_external_target_mode(elem) {
            external_count += 1;
            return false;
        }
        let lower = elem.to_ascii_lowercase();
        if lower.contains("vbaproject")
            || lower.contains("vbadata")
            || lower.contains("activex")
            || lower.contains("embeddings/")
            || lower.contains("oleobject")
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
/// declarations pointing to stripped macro/ActiveX/OLE/bin parts.
fn sanitize_content_types_xml(
    xml: &str,
    removed_parts_lower: &HashSet<String>,
) -> (String, bool) {
    let mut rewrote_macro = false;

    // Strip <Override .../> pointing to removed parts or macro/activeX/OLE content types
    let step1 = filter_xml_elements(xml, "Override", |elem| {
        let lower = elem.to_ascii_lowercase();
        if lower.contains("vbaproject")
            || lower.contains("vbadata")
            || lower.contains("activex")
            || lower.contains("oleobject")
        {
            return false;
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

    // Strip <Default Extension="bin" .../>
    let step2 = filter_xml_elements(&step1, "Default", |elem| {
        if let Some(ext) = extract_xml_attr(elem, "Extension") {
            if ext.eq_ignore_ascii_case("bin") {
                return false;
            }
        }
        let lower = elem.to_ascii_lowercase();
        !(lower.contains("vbaproject") || lower.contains("activex"))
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
    let (step1, _) = replace_ascii_case_insensitive(xml, "DDEAUTO", "DISARMED_DDE");
    let (step2, _) = replace_ascii_case_insensitive(&step1, "cmd|", "DISARMED_CMD_");
    step2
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
