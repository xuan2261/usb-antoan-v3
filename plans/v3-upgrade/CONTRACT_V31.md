# Frozen v3.1.0 Personal Cross-OS Shield & Vault API Contract (`usbat-core`)

All v3.0.0 exports in `usbat-core` remain 100% backwards-compatible (`TOOL_VERSION = "3.1.0"`).
New exports added to `crates/usbat-core/src/lib.rs`:
```rust
pub const TOOL_VERSION: &str = "3.1.0";
pub const VAULT_MANIFEST_FILENAME: &str = "usbat-vault.json";
pub const VAULT_SIG_FILENAME: &str = "usbat-vault.sig";
pub const QUARANTINE_DIR_NAME: &str = ".usbat_quarantine";

pub mod shield;
pub mod vault;
```

## 1. `usbat_core::shield`
```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ThreatSeverity {
    Critical, // PE/ELF/Mach-O executable, .lnk calling LOLBin, BiDi spoofing, zip bomb, double-ext executable
    High,     // .lnk shortcut, dangerous script, OOXML VBA macro / external template / OLE / DDE, PDF /JS /Launch /OpenAction
    Medium,   // Hidden non-system file in data dir, unknown macro-enabled extension, password-protected archive
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ThreatKind {
    ExecutableBinary,       // PE, ELF, Mach-O (even when disguised as .pdf/.docx)
    MaliciousShortcutLnk,   // Windows .lnk (especially calling cmd/powershell/msiexec/mshta/wscript/regsvr32)
    DangerousScript,        // .bat/.cmd/.ps1/.vbs/.js/.wsf/.hta/.scr/.sh/.command/.desktop/.app
    BidiFilenameSpoof,      // U+202E / RLO or BiDi override control chars in filename
    DoubleExtensionSpoof,   // e.g. invoice.pdf.exe, folder.docx.lnk
    OfficeMacroOrActive,    // OOXML vbaProject.bin, activeX, oleObject, TargetMode="External", DDEAUTO
    PdfActiveContent,       // /JavaScript, /JS, /OpenAction, /AA, /Launch, /EmbeddedFile, /RichMedia, /XFA
    ZipBombOrEncrypted,     // Compression ratio > 50 or uncompressed > 256 MiB, or encrypted archive
    HiddenSuspiciousFile,   // Hidden file/folder in user data area (shortcut-worm hiding pattern)
    InjectedUnauthorizedFile, // File added outside sealed Ed25519 vault manifest
    ModifiedOrRansomwareFile, // File SHA-256 differs from sealed Ed25519 vault manifest
    DeletedSealedFile,      // File present in sealed manifest is missing
    TamperedVaultManifest,  // Ed25519 signature invalid or manifest corrupted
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

pub fn inspect_filename(rel_path: &str) -> Vec<ThreatFinding>;
pub fn inspect_file_bytes(rel_path: &str, bytes: &[u8]) -> Vec<ThreatFinding>;
pub fn is_ooxml_extension(path: &std::path::Path) -> bool;
pub fn disarm_ooxml_bytes(bytes: &[u8], original_ext: &str) -> Result<OoxmlDisarmResult, String>;
pub fn clean_ooxml_filename(filename: &str) -> String; // .docm -> .docx, .xlsm -> .xlsx, .pptm -> .pptx
```

## 2. `usbat_core::vault`
```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScanVerdict {
    Clean,
    Suspicious,
    Infected,
    Tampered,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultManifest {
    pub schema_version: u32, // 2
    pub tool_version: String,
    pub sealed_at_utc: String,
    pub label: String,
    pub fs_hint: String, // "exfat" | "ntfs" | "fat32" | "unknown"
    pub total_files: usize,
    pub total_bytes: u64,
    pub files_sha256: std::collections::BTreeMap<String, String>, // normalized forward-slash rel paths
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersonalKeyPaths {
    pub private_key_path: std::path::PathBuf,
    pub public_key_path: std::path::PathBuf,
    pub signing_key_hex: String,
    pub verifying_key_hex: String,
    pub newly_created: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealReport {
    pub mount_path: String,
    pub files_sealed: usize,
    pub total_bytes: u64,
    pub verifying_key_hex: String,
    pub manifest_sha256: String,
    pub threats_found: Vec<ThreatFinding>,
    pub sealed: bool,
    pub summary_vi: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanReport {
    pub mount_path: String,
    pub verdict: ScanVerdict,
    pub scanned_at_utc: String,
    pub tool_version: String,
    pub total_files_scanned: usize,
    pub manifest_present: bool,
    pub manifest_signature_valid: Option<bool>,
    pub findings: Vec<ThreatFinding>,
    pub summary_vi: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanAction {
    pub original_path: String,
    pub action: String, // "QUARANTINED" | "UNHIDDEN" | "SKIPPED"
    pub destination: Option<String>,
    pub detail_vi: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanReport {
    pub mount_path: String,
    pub quarantined_count: usize,
    pub unhidden_count: usize,
    pub actions: Vec<CleanAction>,
    pub post_scan_verdict: ScanVerdict,
    pub summary_vi: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CdrMode {
    None,
    OfficeStructuralDisarm, // Default: pure-Rust OOXML disarm + block executables/scripts/shortcuts/PDF-active
    DangerzoneSubprocess,   // Optional: invoke local `dangerzone-cli` subprocess on PDF/Office/images
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafeCopyOptions {
    pub cdr_mode: CdrMode,
    pub block_pdf_active: bool,          // default true (block PDF with /JS /Launch /OpenAction unless Dangerzone converts it)
    pub verifying_key_hex: Option<String>,
}
impl Default for SafeCopyOptions { ... }

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafeCopyItem {
    pub source_rel: String,
    pub dest_rel: Option<String>,
    pub status: String, // "COPIED_CLEAN" | "DISARMED_OFFICE" | "DISARMED_DANGERZONE" | "BLOCKED"
    pub detail_vi: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafeCopyReport {
    pub source_mount: String,
    pub dest_dir: String,
    pub copied_count: usize,
    pub disarmed_count: usize,
    pub blocked_count: usize,
    pub items: Vec<SafeCopyItem>,
    pub summary_vi: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardwareRoTestReport {
    pub mount_path: String,
    pub is_hardware_readonly: bool,
    pub detail_vi: String,
}

pub fn default_personal_key_dir() -> std::path::PathBuf;
pub fn ensure_personal_keypair(dir: Option<&std::path::Path>) -> Result<PersonalKeyPaths, String>;
pub fn seal_usb(mount_path: &std::path::Path, signing_key_hex: &str, label: &str, force_with_warnings: bool) -> Result<SealReport, String>;
pub fn scan_usb(mount_path: &std::path::Path, verifying_key_hex: Option<&str>) -> Result<ScanReport, String>;
pub fn clean_usb(mount_path: &std::path::Path, verifying_key_hex: Option<&str>) -> Result<CleanReport, String>;
pub fn safe_copy_from_usb(mount_path: &std::path::Path, dest_dir: &std::path::Path, options: &SafeCopyOptions) -> Result<SafeCopyReport, String>;
pub fn selftest_hardware_ro(mount_path: &std::path::Path) -> HardwareRoTestReport;
```
