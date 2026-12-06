//! Cross-OS Personal USB Vault: Ed25519 Full-Tree Seal, Malware + Tamper Scan,
//! Non-Executable Quarantine & Safe Restore, Unhide Clean, Safe-Copy CDR,
//! and Hardware-RO Self-Test for **USB An Toàn v3.3.5**.
//!
//! Works across Windows, Linux, and macOS on any filesystem (`exFAT`, `NTFS`, `FAT32`, `APFS`, `ext4`)
//! with zero admin privileges required.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use chrono::{DateTime, Local, SecondsFormat, Utc};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

#[cfg(unix)]
use crate::audit::unix_o_nofollow_flag;
use crate::manifest::{generate_ed25519_keypair, sha256_hex};
use crate::model::{CoreError, ErrorCode, StageId};
use crate::shield::{
    clean_ooxml_filename, detect_svg_active_scripts, disarm_ooxml_bytes, inspect_file_bytes,
    inspect_filename, inspect_pdf_bytes, inspect_zip_or_ooxml_reader, is_bidi_control_char,
    is_ooxml_extension, is_rtf_magic, scan_ole2_vba_markers_in_slice,
    scan_rtf_active_controls_in_slice, ThreatFinding, ThreatKind, ThreatSeverity, OLE2_CFBF_MAGIC,
};
use crate::{
    MANIFEST_FILENAME, MANIFEST_SIG_FILENAME, QUARANTINE_DIR_NAME, TOOL_VERSION,
    VAULT_MANIFEST_FILENAME, VAULT_SIG_FILENAME,
};

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
#[cfg(windows)]
use std::os::windows::fs::{MetadataExt as WinMetadataExt, OpenOptionsExt as WinOpenOptionsExt};
#[cfg(windows)]
use std::os::windows::io::AsRawHandle;

/// Maximum file size read completely into memory for deep shield inspection (64 MiB).
/// Larger `.zip`/OOXML/PDF/SVG files are still inspected via streaming/tail/ZipArchive reader.
const MAX_FULL_INSPECT_BYTES: u64 = 64 * 1024 * 1024;
const HEADER_SNIFF_BYTES: usize = 64 * 1024;
const LARGE_STREAM_CHUNK_BYTES: usize = 1024 * 1024;
const LARGE_STREAM_OVERLAP_BYTES: usize = 4096;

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
    pub files_sha256: BTreeMap<String, String>, // normalized forward-slash rel paths
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersonalKeyPaths {
    pub private_key_path: PathBuf,
    pub public_key_path: PathBuf,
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
    pub block_pdf_active: bool,
    pub verifying_key_hex: Option<String>,
}

impl Default for SafeCopyOptions {
    fn default() -> Self {
        Self {
            cdr_mode: CdrMode::OfficeStructuralDisarm,
            block_pdf_active: true,
            verifying_key_hex: None,
        }
    }
}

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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantinedItem {
    pub quarantine_name: String,        // Single filename inside .usbat_quarantine
    pub suggested_restore_name: String, // Original filename without ".quarantined" suffix
    pub size_bytes: u64,
    pub sha256: String,
    pub modified_utc: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreReport {
    pub mount_path: String,
    pub quarantine_name: String,
    pub restored_to: String, // Relative path restored on USB
    pub detail_vi: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OneClickProtectReport {
    pub mount_path: String,
    pub status: String, // "PROTECTED" | "CLEANED_AND_PROTECTED" | "NEEDS_ATTENTION"
    pub files_protected: usize,
    pub threats_cleaned: usize,
    pub unhidden_count: usize,
    pub headline_vi: String, // Short everyday Vietnamese headline (no crypto jargon)
    pub detail_vi: String,   // Clear plain-Vietnamese explanation
    pub scan_before: ScanReport,
    pub clean: Option<CleanReport>,
    pub seal: Option<SealReport>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OneClickCleanReport {
    pub mount_path: String,
    pub status: String, // "CLEAN" | "CLEANED" | "STILL_NEEDS_ATTENTION"
    pub threats_found: usize,
    pub threats_cleaned: usize,
    pub unhidden_count: usize,
    pub headline_vi: String,
    pub detail_vi: String,
    pub friendly_findings: Vec<String>, // Everyday Vietnamese bullet lines
    pub scan: ScanReport,
    pub clean: Option<CleanReport>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OneClickSafeCopyReport {
    pub source_mount: String,
    pub dest_dir: String,
    pub copied_count: usize,
    pub disarmed_count: usize,
    pub blocked_count: usize,
    pub folder_opened: bool,
    pub headline_vi: String,
    pub detail_vi: String,
    pub copy: SafeCopyReport,
}

/// Maximum directory recursion depth when scanning root worm-trap folders (`$RECYCLE.BIN`, `RECYCLER`, `System Volume Information`, `.Trashes`).
const RECYCLE_TRAP_MAX_DEPTH: usize = 6;
/// Maximum total entries inspected inside root worm-trap folders.
const RECYCLE_TRAP_MAX_ENTRIES: usize = 1000;

const SKIPPED_ROOT_DIRS: &[&str] = &[
    QUARANTINE_DIR_NAME,
    "$recycle.bin",
    "recycler",
    "system volume information",
    ".spotlight-v100",
    ".trashes",
    ".fseventsd",
    ".temporaryitems",
];

const SKIPPED_ROOT_FILES: &[&str] = &[
    VAULT_MANIFEST_FILENAME,
    VAULT_SIG_FILENAME,
    MANIFEST_FILENAME,
    MANIFEST_SIG_FILENAME,
];

fn resolve_personal_key_home() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        std::env::var_os("USERPROFILE")
            .filter(|v| !v.is_empty())
            .or_else(|| std::env::var_os("HOME").filter(|v| !v.is_empty()))
            .map(PathBuf::from)
    }

    #[cfg(not(windows))]
    {
        std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .or_else(|| std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()))
            .map(PathBuf::from)
    }
}

/// Return the default personal key directory: `$HOME/.usbat` on Unix or `%USERPROFILE%\.usbat` on Windows
/// (falls back to `<temp>/usbat-fallback-keys` only for read-only key lookup when neither env var is set).
pub fn default_personal_key_dir() -> PathBuf {
    resolve_personal_key_home()
        .map(|h| h.join(".usbat"))
        .unwrap_or_else(|| std::env::temp_dir().join("usbat-fallback-keys"))
}

fn is_windows_reparse_point(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        let _ = meta;
        false
    }
}

fn reject_symlink_path(path: &Path, label: &str) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || is_windows_reparse_point(&meta) {
            return Err(format!(
                "Từ chối truy cập {} '{}': đường dẫn là liên kết tượng trưng (symlink/reparse point) không an toàn.",
                label,
                path.display()
            ));
        }
    }
    Ok(())
}

fn read_private_key_secure(path: &Path) -> Result<Zeroizing<String>, String> {
    reject_symlink_path(path, "tệp khóa bí mật")?;

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        opts.custom_flags(unix_o_nofollow_flag());
    }
    #[cfg(windows)]
    {
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }

    let mut file = opts
        .open(path)
        .map_err(|e| format!("Không thể đọc khóa bí mật '{}': {}", path.display(), e))?;
    let meta = file.metadata().map_err(|e| {
        format!(
            "Không thể đọc thông tin tệp khóa bí mật '{}': {}",
            path.display(),
            e
        )
    })?;
    if meta.file_type().is_symlink() || is_windows_reparse_point(&meta) || !meta.is_file() {
        return Err(format!(
            "Đường dẫn khóa bí mật '{}' không phải tệp thường hợp lệ.",
            path.display()
        ));
    }

    #[cfg(unix)]
    {
        let mode = meta.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
            file.set_permissions(fs::Permissions::from_mode(0o600)).map_err(|e| {
                format!(
                    "Tệp khóa bí mật '{}' có quyền quá mở ({:03o}) và không thể siết về 0600: {}",
                    path.display(),
                    mode,
                    e
                )
            })?;
        }
    }

    #[cfg(windows)]
    {
        let _ = apply_windows_owner_only_dacl(path, false);
    }

    let mut raw = Zeroizing::new(String::new());
    file.read_to_string(&mut raw)
        .map_err(|e| format!("Không thể đọc khóa bí mật '{}': {}", path.display(), e))?;
    Ok(Zeroizing::new(raw.trim().to_string()))
}

/// Load existing personal Ed25519 keypair (`personal.key` / `personal.pub`) or generate a fresh one.
/// Fails closed if `dir` is `None` and neither `HOME` nor `USERPROFILE` is set.
/// Enforces `0600` + `O_NOFOLLOW` on Unix and Owner-only Protected DACL on Windows.
pub fn ensure_personal_keypair(dir: Option<&Path>) -> Result<PersonalKeyPaths, String> {
    let key_dir = match dir {
        Some(custom) => custom.to_path_buf(),
        None => {
            let home = resolve_personal_key_home().ok_or_else(|| {
                "Không xác định được thư mục người dùng (HOME / USERPROFILE chưa được thiết lập) để lưu khóa bảo vệ cá nhân an toàn."
                    .to_string()
            })?;
            home.join(".usbat")
        }
    };

    reject_symlink_path(&key_dir, "thư mục khóa cá nhân")?;
    fs::create_dir_all(&key_dir)
        .map_err(|e| format!("Không thể tạo thư mục khóa cá nhân '{}': {}", key_dir.display(), e))?;
    reject_symlink_path(&key_dir, "thư mục khóa cá nhân")?;

    #[cfg(unix)]
    {
        fs::set_permissions(&key_dir, fs::Permissions::from_mode(0o700)).map_err(|e| {
            format!(
                "Không thể đặt quyền 0700 cho thư mục khóa '{}': {}",
                key_dir.display(),
                e
            )
        })?;
    }

    #[cfg(windows)]
    {
        apply_windows_owner_only_dacl(&key_dir, true)?;
    }

    let private_key_path = key_dir.join("personal.key");
    let public_key_path = key_dir.join("personal.pub");

    reject_symlink_path(&private_key_path, "tệp khóa bí mật")?;
    reject_symlink_path(&public_key_path, "tệp khóa công khai")?;

    if private_key_path.exists() {
        let signing_key_hex = read_private_key_secure(&private_key_path)?;
        let signing_key = parse_signing_key(&signing_key_hex)?;
        let derived_vk_hex = hex::encode(signing_key.verifying_key().to_bytes());

        if public_key_path.exists() {
            let stored_vk_hex = fs::read_to_string(&public_key_path)
                .map_err(|e| {
                    format!(
                        "Không thể đọc khóa công khai '{}': {}",
                        public_key_path.display(),
                        e
                    )
                })?
                .trim()
                .to_string();
            if !stored_vk_hex.eq_ignore_ascii_case(&derived_vk_hex) {
                return Err(
                    "Khóa công khai personal.pub không khớp với khóa bí mật personal.key!"
                        .to_string(),
                );
            }
        } else {
            fs::write(&public_key_path, format!("{}\n", derived_vk_hex)).map_err(|e| {
                format!(
                    "Không thể ghi tệp khóa công khai '{}': {}",
                    public_key_path.display(),
                    e
                )
            })?;
        }

        return Ok(PersonalKeyPaths {
            private_key_path,
            public_key_path,
            signing_key_hex: (*signing_key_hex).clone(),
            verifying_key_hex: derived_vk_hex,
            newly_created: false,
        });
    }

    let kp = generate_ed25519_keypair();
    let sk_zero = Zeroizing::new(kp.signing_key_hex);
    write_private_key_file(&private_key_path, &sk_zero)?;
    fs::write(&public_key_path, format!("{}\n", kp.verifying_key_hex)).map_err(|e| {
        format!(
            "Không thể ghi khóa công khai '{}': {}",
            public_key_path.display(),
            e
        )
    })?;

    Ok(PersonalKeyPaths {
        private_key_path,
        public_key_path,
        signing_key_hex: (*sk_zero).clone(),
        verifying_key_hex: kp.verifying_key_hex,
        newly_created: true,
    })
}

fn write_private_key_file(path: &Path, signing_key_hex: &str) -> Result<(), String> {
    reject_symlink_path(path, "tệp khóa bí mật")?;
    let payload = Zeroizing::new(format!("{}\n", signing_key_hex));

    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        opts.mode(0o600).custom_flags(unix_o_nofollow_flag());
    }
    #[cfg(windows)]
    {
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }

    let mut file = opts
        .open(path)
        .map_err(|e| format!("Không thể tạo tệp khóa bí mật '{}': {}", path.display(), e))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("Không thể đọc thông tin khóa bí mật '{}': {}", path.display(), e))?;
    if meta.file_type().is_symlink() || is_windows_reparse_point(&meta) || !meta.is_file() {
        return Err(format!(
            "Từ chối ghi khóa bí mật '{}': đối tượng là liên kết tượng trưng hoặc không phải tệp thường.",
            path.display()
        ));
    }

    #[cfg(unix)]
    {
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| {
                format!(
                    "Không thể đặt quyền 0600 cho khóa bí mật '{}': {}",
                    path.display(),
                    e
                )
            })?;
    }

    file.write_all(payload.as_bytes())
        .and_then(|_| file.sync_all())
        .map_err(|e| format!("Không thể ghi khóa bí mật '{}': {}", path.display(), e))?;
    drop(file);

    #[cfg(windows)]
    {
        apply_windows_owner_only_dacl(path, false)?;
    }

    Ok(())
}

fn parse_signing_key(signing_key_hex: &str) -> Result<SigningKey, String> {
    let seed_bytes = Zeroizing::new(
        hex::decode(signing_key_hex.trim())
            .map_err(|e| format!("Khóa bí mật Ed25519 không đúng định dạng hex: {}", e))?,
    );
    let seed_arr: [u8; 32] = seed_bytes.as_slice().try_into().map_err(|_| {
        "Khóa bí mật Ed25519 phải có độ dài chính xác 32 byte (64 ký tự hex).".to_string()
    })?;
    let seed = Zeroizing::new(seed_arr);
    Ok(SigningKey::from_bytes(&seed))
}

fn verify_vault_signature(
    canonical_json: &[u8],
    signature_hex: &str,
    verifying_key_hex: &str,
) -> Result<VaultManifest, String> {
    let vk_bytes = hex::decode(verifying_key_hex.trim())
        .map_err(|e| format!("Khóa công khai Ed25519 không đúng định dạng hex: {}", e))?;
    let vk_arr: [u8; 32] = vk_bytes.try_into().map_err(|_| {
        "Khóa công khai Ed25519 phải có độ dài chính xác 32 byte (64 ký tự hex).".to_string()
    })?;
    let verifying_key = VerifyingKey::from_bytes(&vk_arr)
        .map_err(|e| format!("Khóa công khai Ed25519 không hợp lệ: {}", e))?;

    let sig_bytes = hex::decode(signature_hex.trim())
        .map_err(|e| format!("Chữ ký vault không đúng định dạng hex: {}", e))?;
    let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|_| {
        "Chữ ký Ed25519 phải có độ dài chính xác 64 byte (128 ký tự hex).".to_string()
    })?;
    let signature = Signature::from_bytes(&sig_arr);

    verifying_key
        .verify_strict(canonical_json, &signature)
        .map_err(|_| {
            "Chữ ký số Ed25519 của usbat-vault.json KHÔNG HỢP LỆ — USB có dấu hiệu bị giả mạo hoặc ký bằng khóa khác!"
                .to_string()
        })?;

    let manifest: VaultManifest = serde_json::from_slice(canonical_json)
        .map_err(|e| format!("Cấu trúc JSON của usbat-vault.json bị hỏng: {}", e))?;
    if manifest.schema_version < 2 {
        return Err(format!(
            "schema_version của usbat-vault.json không hợp lệ ({}).",
            manifest.schema_version
        ));
    }
    Ok(manifest)
}

/// Seal all user files under `mount_path` into Ed25519-signed `usbat-vault.json` + `usbat-vault.sig`.
/// Refuses to seal if any `Critical` or `High` threat is found (including macOS bundle dirs and
/// worm-trap folders) unless `force_with_warnings == true`.
pub fn seal_usb(
    mount_path: &Path,
    signing_key_hex: &str,
    label: &str,
    force_with_warnings: bool,
) -> Result<SealReport, String> {
    ensure_mount_dir(mount_path)?;
    let signing_key = parse_signing_key(signing_key_hex)?;
    let verifying_key_hex = hex::encode(signing_key.verifying_key().to_bytes());

    let (files, dirs) = walk_usb_entries(mount_path)?;
    let mut threats_found: Vec<ThreatFinding> = Vec::new();
    let mut files_sha256: BTreeMap<String, String> = BTreeMap::new();
    let mut total_bytes: u64 = 0;

    for (rel_dir, _) in &dirs {
        threats_found.extend(inspect_filename(rel_dir));
    }

    for (rel_path, abs_path) in &files {
        let (digest, size, findings) = inspect_and_hash_file(rel_path, abs_path)?;
        total_bytes = total_bytes.saturating_add(size);
        files_sha256.insert(rel_path.clone(), digest);
        threats_found.extend(findings);
    }

    scan_recycle_worm_trap(mount_path, &mut threats_found);

    let has_blocking_threat = threats_found
        .iter()
        .any(|f| matches!(f.severity, ThreatSeverity::Critical | ThreatSeverity::High));

    if has_blocking_threat && !force_with_warnings {
        let count = threats_found.len();
        return Ok(SealReport {
            mount_path: mount_path.display().to_string(),
            files_sealed: 0,
            total_bytes,
            verifying_key_hex,
            manifest_sha256: String::new(),
            threats_found,
            sealed: false,
            summary_vi: format!(
                "TỪ CHỐI NIÊM PHONG: phát hiện {} mối đe dọa mức Cao/Nghiêm trọng trên USB. Hãy chạy dọn sạch (clean) trước khi niêm phong!",
                count
            ),
        });
    }

    let clean_label = if label.trim().is_empty() {
        "USB_ANTOAN".to_string()
    } else {
        label.trim().to_string()
    };

    let manifest = VaultManifest {
        schema_version: 2,
        tool_version: TOOL_VERSION.to_string(),
        sealed_at_utc: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
        label: clean_label,
        fs_hint: detect_fs_hint(mount_path),
        total_files: files_sha256.len(),
        total_bytes,
        files_sha256,
    };

    let canonical_json = serde_json::to_vec(&manifest)
        .map_err(|e| format!("Lỗi tuần tự hóa usbat-vault.json: {}", e))?;
    let signature = signing_key.sign(&canonical_json);
    let sig_hex = hex::encode(signature.to_bytes());
    let manifest_sha256 = sha256_hex(&canonical_json);

    let manifest_path = mount_path.join(VAULT_MANIFEST_FILENAME);
    let sig_path = mount_path.join(VAULT_SIG_FILENAME);

    write_file_verified(&manifest_path, &canonical_json)?;
    write_file_verified(&sig_path, sig_hex.as_bytes())?;

    let files_sealed = manifest.total_files;
    let summary_vi = if threats_found.is_empty() {
        format!(
            "Đã niêm phong thành công {} tệp ({} byte) bằng chữ ký Ed25519.",
            files_sealed, total_bytes
        )
    } else {
        format!(
            "Đã niêm phong {} tệp ({} byte) với {} cảnh báo (chế độ bỏ qua cảnh báo).",
            files_sealed,
            total_bytes,
            threats_found.len()
        )
    };

    Ok(SealReport {
        mount_path: mount_path.display().to_string(),
        files_sealed,
        total_bytes,
        verifying_key_hex,
        manifest_sha256,
        threats_found,
        sealed: true,
        summary_vi,
    })
}

/// Scan all user files & bundle directories under `mount_path` for malware/active content AND verify the
/// Ed25519 full-tree vault manifest (`usbat-vault.json` + `usbat-vault.sig`) if present.
pub fn scan_usb(mount_path: &Path, verifying_key_hex: Option<&str>) -> Result<ScanReport, String> {
    ensure_mount_dir(mount_path)?;
    let scanned_at_utc = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);

    let manifest_path = mount_path.join(VAULT_MANIFEST_FILENAME);
    let sig_path = mount_path.join(VAULT_SIG_FILENAME);
    let has_manifest_entry = fs::symlink_metadata(&manifest_path).is_ok();
    let has_sig_entry = fs::symlink_metadata(&sig_path).is_ok();
    let manifest_present = has_manifest_entry || has_sig_entry;

    let mut manifest_signature_valid: Option<bool> = None;
    let mut loaded_manifest: Option<VaultManifest> = None;
    let mut findings: Vec<ThreatFinding> = Vec::new();

    if manifest_present {
        if !has_manifest_entry || !has_sig_entry {
            manifest_signature_valid = Some(false);
            findings.push(ThreatFinding {
                relative_path: VAULT_MANIFEST_FILENAME.to_string(),
                kind: ThreatKind::TamperedVaultManifest,
                severity: ThreatSeverity::Critical,
                detail_vi:
                    "Thiếu tệp usbat-vault.json hoặc chữ ký usbat-vault.sig — niêm phong USB không toàn vẹn."
                        .to_string(),
                detected_magic: None,
                quarantine_recommended: false,
                disarmable_ooxml: false,
            });
        } else {
            let manifest_bytes = read_bounded_no_follow(&manifest_path, MAX_FULL_INSPECT_BYTES)?;
            let sig_bytes = read_bounded_no_follow(&sig_path, 4096)?;
            let sig_str = String::from_utf8_lossy(&sig_bytes).into_owned();

            if let Some(vk_hex) = verifying_key_hex {
                match verify_vault_signature(&manifest_bytes, &sig_str, vk_hex) {
                    Ok(m) => {
                        manifest_signature_valid = Some(true);
                        loaded_manifest = Some(m);
                    }
                    Err(err_msg) => {
                        manifest_signature_valid = Some(false);
                        findings.push(ThreatFinding {
                            relative_path: VAULT_MANIFEST_FILENAME.to_string(),
                            kind: ThreatKind::TamperedVaultManifest,
                            severity: ThreatSeverity::Critical,
                            detail_vi: err_msg,
                            detected_magic: None,
                            quarantine_recommended: false,
                            disarmable_ooxml: false,
                        });
                    }
                }
            } else {
                let sig_struct_ok = hex::decode(sig_str.trim())
                    .map(|b| b.len() == 64)
                    .unwrap_or(false);
                match serde_json::from_slice::<VaultManifest>(&manifest_bytes) {
                    Ok(m) if sig_struct_ok && m.schema_version >= 2 => {
                        // Do NOT trust unverified manifest or return Clean without verifying_key_hex!
                        manifest_signature_valid = None;
                        findings.push(ThreatFinding {
                            relative_path: VAULT_MANIFEST_FILENAME.to_string(),
                            kind: ThreatKind::TamperedVaultManifest,
                            severity: ThreatSeverity::Medium,
                            detail_vi:
                                "USB có dấu niêm phong (usbat-vault.json) nhưng chưa có khóa công khai của chủ sở hữu để xác thực toàn vẹn dữ liệu."
                                    .to_string(),
                            detected_magic: None,
                            quarantine_recommended: false,
                            disarmable_ooxml: false,
                        });
                    }
                    Ok(_) | Err(_) => {
                        manifest_signature_valid = Some(false);
                        findings.push(ThreatFinding {
                            relative_path: VAULT_MANIFEST_FILENAME.to_string(),
                            kind: ThreatKind::TamperedVaultManifest,
                            severity: ThreatSeverity::Critical,
                            detail_vi: "Tệp usbat-vault.json hoặc chữ ký usbat-vault.sig bị hỏng cấu trúc."
                                .to_string(),
                            detected_magic: None,
                            quarantine_recommended: false,
                            disarmable_ooxml: false,
                        });
                    }
                }
            }
        }
    }

    let (files, dirs) = walk_usb_entries(mount_path)?;
    let mut actual_hashes: BTreeMap<String, String> = BTreeMap::new();

    for (rel_dir, abs_dir) in &dirs {
        findings.extend(inspect_filename(rel_dir));

        #[cfg(windows)]
        if is_windows_hidden_user_entry(rel_dir, abs_dir) {
            findings.push(ThreatFinding {
                relative_path: rel_dir.clone(),
                kind: ThreatKind::HiddenSuspiciousFile,
                severity: ThreatSeverity::Medium,
                detail_vi:
                    "Thư mục người dùng bị đặt thuộc tính Ẩn (HIDDEN) — dấu hiệu virus shortcut USB ẩn thư mục thật."
                        .to_string(),
                detected_magic: None,
                quarantine_recommended: false,
                disarmable_ooxml: false,
            });
        }
        #[cfg(not(windows))]
        let _ = abs_dir;
    }

    for (rel_path, abs_path) in &files {
        let (digest, _size, file_findings) = inspect_and_hash_file(rel_path, abs_path)?;
        actual_hashes.insert(rel_path.clone(), digest);
        findings.extend(file_findings);

        #[cfg(windows)]
        if is_windows_hidden_user_entry(rel_path, abs_path) {
            findings.push(ThreatFinding {
                relative_path: rel_path.clone(),
                kind: ThreatKind::HiddenSuspiciousFile,
                severity: ThreatSeverity::Medium,
                detail_vi:
                    "Tệp người dùng bị đặt thuộc tính Ẩn (HIDDEN) — dấu hiệu đặc trưng của virus shortcut USB."
                        .to_string(),
                detected_magic: None,
                quarantine_recommended: false,
                disarmable_ooxml: false,
            });
        }
    }

    // Compare actual files against cryptographically verified vault manifest if available
    if let Some(manifest) = &loaded_manifest {
        for (rel_path, actual_hash) in &actual_hashes {
            match manifest.files_sha256.get(rel_path) {
                None => {
                    findings.push(ThreatFinding {
                        relative_path: rel_path.clone(),
                        kind: ThreatKind::InjectedUnauthorizedFile,
                        severity: ThreatSeverity::Critical,
                        detail_vi:
                            "Tệp lạ được thêm vào USB sau khi niêm phong (không có trong usbat-vault.json)."
                                .to_string(),
                        detected_magic: None,
                        quarantine_recommended: true,
                        disarmable_ooxml: false,
                    });
                }
                Some(expected_hash) if expected_hash != actual_hash => {
                    findings.push(ThreatFinding {
                        relative_path: rel_path.clone(),
                        kind: ThreatKind::ModifiedOrRansomwareFile,
                        severity: ThreatSeverity::Critical,
                        detail_vi:
                            "Nội dung tệp đã bị thay đổi (SHA-256 sai khác so với bản niêm phong — nguy cơ chỉnh sửa trái phép hoặc Ransomware)."
                                .to_string(),
                        detected_magic: None,
                        quarantine_recommended: false,
                        disarmable_ooxml: false,
                    });
                }
                Some(_) => {}
            }
        }

        for expected_rel in manifest.files_sha256.keys() {
            if !actual_hashes.contains_key(expected_rel) {
                findings.push(ThreatFinding {
                    relative_path: expected_rel.clone(),
                    kind: ThreatKind::DeletedSealedFile,
                    severity: ThreatSeverity::High,
                    detail_vi:
                        "Tệp đã niêm phong bị xóa hoặc đổi tên trái phép trên USB.".to_string(),
                    detected_magic: None,
                    quarantine_recommended: false,
                    disarmable_ooxml: false,
                });
            }
        }
    }

    // Bounded worm-trap inspection inside root `$RECYCLE.BIN`, `RECYCLER`, `System Volume Information`, `.Trashes`
    scan_recycle_worm_trap(mount_path, &mut findings);

    let verdict = compute_scan_verdict(&findings);
    let summary_vi = match verdict {
        ScanVerdict::Clean => format!(
            "SẠCH: đã quét {} tệp, không phát hiện mã độc hay dấu hiệu sửa đổi.",
            files.len()
        ),
        ScanVerdict::Suspicious => format!(
            "NGHI NGỜ: phát hiện {} cảnh báo trên {} tệp — hãy dùng chế độ Chép An Toàn (safe-copy).",
            findings.len(),
            files.len()
        ),
        ScanVerdict::Infected => format!(
            "NHIỄM MÃ ĐỘC: phát hiện {} mối đe dọa trên {} tệp — cần Cách ly (clean) ngay!",
            findings.len(),
            files.len()
        ),
        ScanVerdict::Tampered => format!(
            "BỊ CAN THIỆP / GIẢ MẠO: phát hiện {} vi phạm toàn vẹn & mối đe dọa trên {} tệp so với niêm phong Ed25519!",
            findings.len(),
            files.len()
        ),
    };

    Ok(ScanReport {
        mount_path: mount_path.display().to_string(),
        verdict,
        scanned_at_utc,
        tool_version: TOOL_VERSION.to_string(),
        total_files_scanned: files.len(),
        manifest_present,
        manifest_signature_valid,
        findings,
        summary_vi,
    })
}

fn scan_recycle_worm_trap(mount_path: &Path, findings: &mut Vec<ThreatFinding>) {
    let Ok(root_entries) = fs::read_dir(mount_path) else {
        return;
    };

    let mut visited = 0usize;
    for entry_res in root_entries {
        if visited >= RECYCLE_TRAP_MAX_ENTRIES {
            break;
        }
        let Ok(entry) = entry_res else {
            continue;
        };
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() || !ft.is_dir() {
            continue;
        }

        let dir_name = entry.file_name().to_string_lossy().into_owned();
        if !dir_name.eq_ignore_ascii_case("$recycle.bin")
            && !dir_name.eq_ignore_ascii_case("recycler")
            && !dir_name.eq_ignore_ascii_case("system volume information")
            && !dir_name.eq_ignore_ascii_case(".trashes")
        {
            continue;
        }

        scan_recycle_dir_recursive(
            mount_path,
            &entry.path(),
            1,
            &mut visited,
            findings,
        );
    }
}

fn scan_recycle_dir_recursive(
    mount_root: &Path,
    current: &Path,
    depth: usize,
    visited: &mut usize,
    findings: &mut Vec<ThreatFinding>,
) {
    if depth > RECYCLE_TRAP_MAX_DEPTH || *visited >= RECYCLE_TRAP_MAX_ENTRIES {
        return;
    }

    // ACL-hardened `$RECYCLE.BIN` / `System Volume Information` on Windows intentionally denies read access — tolerate silently.
    let Ok(entries) = fs::read_dir(current) else {
        return;
    };

    for entry_res in entries {
        if *visited >= RECYCLE_TRAP_MAX_ENTRIES {
            break;
        }
        let Ok(entry) = entry_res else {
            continue;
        };
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }

        *visited += 1;
        let path = entry.path();
        if ft.is_dir() {
            if let Ok(rel_path) = path.strip_prefix(mount_root) {
                let rel_norm = path_to_forward_slash(rel_path);
                for mut f in inspect_filename(&rel_norm) {
                    if matches!(
                        f.kind,
                        ThreatKind::ExecutableBinary
                            | ThreatKind::MaliciousShortcutLnk
                            | ThreatKind::DangerousScript
                            | ThreatKind::BidiFilenameSpoof
                            | ThreatKind::DoubleExtensionSpoof
                    ) {
                        f.quarantine_recommended = true;
                        f.detail_vi = format!("[Bẫy mã độc thư mục hệ thống USB] {}", f.detail_vi);
                        findings.push(f);
                    }
                }
            }
            if depth < RECYCLE_TRAP_MAX_DEPTH {
                scan_recycle_dir_recursive(mount_root, &path, depth + 1, visited, findings);
            }
            continue;
        }
        if !ft.is_file() {
            continue;
        }

        let Ok(rel_path) = path.strip_prefix(mount_root) else {
            continue;
        };
        let rel_norm = path_to_forward_slash(rel_path);
        let Ok(header) = read_header_bytes(&path, HEADER_SNIFF_BYTES) else {
            continue;
        };

        for mut f in inspect_file_bytes(&rel_norm, &header) {
            if matches!(
                f.kind,
                ThreatKind::ExecutableBinary
                    | ThreatKind::MaliciousShortcutLnk
                    | ThreatKind::DangerousScript
                    | ThreatKind::BidiFilenameSpoof
                    | ThreatKind::DoubleExtensionSpoof
            ) {
                f.quarantine_recommended = true;
                f.detail_vi = format!("[Bẫy mã độc thùng rác USB] {}", f.detail_vi);
                findings.push(f);
            }
        }
    }
}

fn compute_scan_verdict(findings: &[ThreatFinding]) -> ScanVerdict {
    if findings.is_empty() {
        return ScanVerdict::Clean;
    }

    let is_tampered = findings.iter().any(|f| {
        (f.kind == ThreatKind::TamperedVaultManifest && f.severity != ThreatSeverity::Medium)
            || matches!(
                f.kind,
                ThreatKind::InjectedUnauthorizedFile
                    | ThreatKind::ModifiedOrRansomwareFile
                    | ThreatKind::DeletedSealedFile
            )
    });
    if is_tampered {
        return ScanVerdict::Tampered;
    }

    let is_infected = findings.iter().any(|f| {
        f.severity == ThreatSeverity::Critical
            || (f.severity == ThreatSeverity::High
                && matches!(
                    f.kind,
                    ThreatKind::ExecutableBinary
                        | ThreatKind::MaliciousShortcutLnk
                        | ThreatKind::DangerousScript
                        | ThreatKind::OfficeMacroOrActive
                        | ThreatKind::PdfActiveContent
                        | ThreatKind::BidiFilenameSpoof
                        | ThreatKind::DoubleExtensionSpoof
                        | ThreatKind::ZipBombOrEncrypted
                ))
    });
    if is_infected {
        return ScanVerdict::Infected;
    }

    ScanVerdict::Suspicious
}

/// Quarantine all threats (`quarantine_recommended == true`) into `<mount>/.usbat_quarantine/`
/// with original extension stripped and execute bits removed (including macOS `.app`/`.workflow`/`.action`
/// bundle directories), unhide worm-hidden user folders/files, and re-scan the USB.
pub fn clean_usb(mount_path: &Path, verifying_key_hex: Option<&str>) -> Result<CleanReport, String> {
    clean_usb_filtered(mount_path, verifying_key_hex, |_| true)
}

fn verify_usb_rel_path_non_symlink_ancestors(
    mount_path: &Path,
    canon_mount: &Path,
    rel_path: &str,
) -> Result<PathBuf, String> {
    let src_path = safe_join_under(mount_path, rel_path)?;
    let segments: Vec<&str> = rel_path.split(['/', '\\']).filter(|s| !s.is_empty()).collect();
    if segments.is_empty() {
        return Err("Đường dẫn tương đối rỗng không hợp lệ.".to_string());
    }

    let mut cur = mount_path.to_path_buf();
    for seg in &segments[..segments.len().saturating_sub(1)] {
        cur.push(seg);
        let meta = fs::symlink_metadata(&cur).map_err(|e| {
            format!(
                "Không thể kiểm tra thư mục cha '{}': {}",
                cur.display(),
                e
            )
        })?;
        if meta.file_type().is_symlink() || is_windows_reparse_point(&meta) || !meta.is_dir() {
            return Err(format!(
                "Từ chối cách ly '{}': thư mục cha '{}' là symlink/reparse point hoặc không phải thư mục thực.",
                rel_path,
                cur.display()
            ));
        }
    }

    let parent = src_path
        .parent()
        .ok_or_else(|| format!("Không xác định được thư mục cha của '{}'.", rel_path))?;
    let canon_parent = fs::canonicalize(parent).map_err(|e| {
        format!(
            "Không thể chuẩn hóa thư mục cha '{}': {}",
            parent.display(),
            e
        )
    })?;
    if canon_parent != *canon_mount && !canon_parent.starts_with(canon_mount) {
        return Err(format!(
            "Từ chối cách ly '{}': đường dẫn cha sau chuẩn hóa thoát ra ngoài USB.",
            rel_path
        ));
    }

    Ok(src_path)
}

/// Selective quarantine cleanup allowing callers (e.g., Auto-Guard) to filter which `quarantine_recommended`
/// findings should be quarantined while rechecking that all intermediate parent directories inside the USB
/// are real non-symlink/non-reparse directories before moving or removing entries.
pub fn clean_usb_filtered<F>(
    mount_path: &Path,
    verifying_key_hex: Option<&str>,
    mut should_quarantine: F,
) -> Result<CleanReport, String>
where
    F: FnMut(&ThreatFinding) -> bool,
{
    ensure_mount_dir(mount_path)?;
    let canon_mount = fs::canonicalize(mount_path).map_err(|e| {
        format!(
            "Không thể chuẩn hóa đường dẫn USB '{}': {}",
            mount_path.display(),
            e
        )
    })?;
    let pre_scan = scan_usb(mount_path, verifying_key_hex)?;

    let mut to_quarantine: BTreeSet<String> = BTreeSet::new();
    for finding in &pre_scan.findings {
        if finding.quarantine_recommended && should_quarantine(finding) {
            to_quarantine.insert(finding.relative_path.clone());
        }
    }

    // Sort parent directories BEFORE nested children so moving e.g. `Payload.app` skips inner entries cleanly
    let mut quarantine_list: Vec<String> = to_quarantine.into_iter().collect();
    quarantine_list.sort_by(|a, b| {
        a.matches('/')
            .count()
            .cmp(&b.matches('/').count())
            .then_with(|| a.cmp(b))
    });

    let mut actions: Vec<CleanAction> = Vec::new();
    let mut quarantined_count = 0usize;
    let mut quarantined_dir_prefixes: Vec<String> = Vec::new();
    #[cfg(windows)]
    let mut unhidden_count = 0usize;
    #[cfg(not(windows))]
    let unhidden_count = 0usize;

    if !quarantine_list.is_empty() {
        let ts = Utc::now().format("%Y%m%d_%H%M%S").to_string();
        let quarantine_dir = mount_path.join(QUARANTINE_DIR_NAME);
        if let Ok(meta) = fs::symlink_metadata(&quarantine_dir) {
            if meta.file_type().is_symlink() || is_windows_reparse_point(&meta) {
                return Err(format!(
                    "Thư mục cách ly '{}' là liên kết tượng trưng (symlink/reparse point) không hợp lệ — từ chối ghi.",
                    quarantine_dir.display()
                ));
            }
        }
        fs::create_dir_all(&quarantine_dir).map_err(|e| {
            let ro_tag = if is_readonly_io_error(&e) {
                " [read-only]"
            } else {
                ""
            };
            format!(
                "Không thể tạo thư mục cách ly '{}'{}: {}",
                quarantine_dir.display(),
                ro_tag,
                e
            )
        })?;

        for rel_path in quarantine_list {
            if quarantined_dir_prefixes
                .iter()
                .any(|prefix| rel_path.starts_with(prefix))
            {
                continue;
            }

            let src_path =
                match verify_usb_rel_path_non_symlink_ancestors(mount_path, &canon_mount, &rel_path) {
                    Ok(p) => p,
                    Err(e) => {
                        actions.push(CleanAction {
                            original_path: rel_path,
                            action: "SKIPPED".to_string(),
                            destination: None,
                            detail_vi: e,
                        });
                        continue;
                    }
                };

            let src_meta = match fs::symlink_metadata(&src_path) {
                Ok(m)
                    if !m.file_type().is_symlink()
                        && !is_windows_reparse_point(&m)
                        && (m.file_type().is_file() || m.file_type().is_dir()) =>
                {
                    m
                }
                _ => continue,
            };
            let is_dir_bundle = src_meta.file_type().is_dir();

            let hash_prefix = if is_dir_bundle {
                "bundle".to_string()
            } else {
                match hash_file_streaming(&src_path) {
                    Ok((h, _)) => h.chars().take(12).collect::<String>(),
                    Err(_) => "000000000000".to_string(),
                }
            };
            let base_sanitized = sanitize_quarantine_stem(&rel_path);
            let mut candidate_name =
                format!("{}_{}_{}.quarantined", ts, hash_prefix, base_sanitized);
            let mut dest_path = quarantine_dir.join(&candidate_name);
            let mut suffix = 1usize;
            while fs::symlink_metadata(&dest_path).is_ok() {
                candidate_name = format!(
                    "{}_{}_{}_{}.quarantined",
                    ts, hash_prefix, base_sanitized, suffix
                );
                dest_path = quarantine_dir.join(&candidate_name);
                suffix += 1;
            }

            #[cfg(windows)]
            {
                let _ = clear_windows_hidden_system_readonly(&src_path);
            }

            let move_res = if is_dir_bundle {
                move_dir_safely(&src_path, &dest_path)
            } else {
                move_file_safely(&src_path, &dest_path)
            };

            if let Err(e) = move_res {
                actions.push(CleanAction {
                    original_path: rel_path,
                    action: "SKIPPED".to_string(),
                    destination: None,
                    detail_vi: format!(
                        "Không thể cách ly '{}' sang '{}': {}",
                        src_path.display(),
                        dest_path.display(),
                        e
                    ),
                });
                continue;
            }

            if is_dir_bundle {
                quarantined_dir_prefixes.push(format!("{}/", rel_path));
                disarm_quarantined_dir_permissions(&dest_path);
            } else {
                #[cfg(unix)]
                {
                    let _ = fs::set_permissions(&dest_path, fs::Permissions::from_mode(0o400));
                }
                #[cfg(windows)]
                {
                    let _ = set_windows_readonly_attribute(&dest_path);
                }
            }

            quarantined_count += 1;
            actions.push(CleanAction {
                original_path: rel_path,
                action: "QUARANTINED".to_string(),
                destination: Some(format!("{}/{}", QUARANTINE_DIR_NAME, candidate_name)),
                detail_vi: "Đã cách ly mục nguy hiểm, tước đuôi gốc và thu hồi quyền thực thi."
                    .to_string(),
            });
        }
    }

    // Unhide worm-hidden user directories and files on Windows
    #[cfg(windows)]
    {
        let (post_files, post_dirs) = walk_usb_entries(mount_path)?;
        for (rel_dir, abs_dir) in post_dirs {
            if is_windows_hidden_user_entry(&rel_dir, &abs_dir)
                && clear_windows_hidden_system_readonly(&abs_dir).is_ok()
            {
                unhidden_count += 1;
                actions.push(CleanAction {
                    original_path: rel_dir,
                    action: "UNHIDDEN".to_string(),
                    destination: None,
                    detail_vi: "Đã gỡ bỏ thuộc tính Ẩn/Hệ thống do virus shortcut đặt lên thư mục."
                        .to_string(),
                });
            }
        }
        for (rel_file, abs_file) in post_files {
            if is_windows_hidden_user_entry(&rel_file, &abs_file)
                && clear_windows_hidden_system_readonly(&abs_file).is_ok()
            {
                unhidden_count += 1;
                actions.push(CleanAction {
                    original_path: rel_file,
                    action: "UNHIDDEN".to_string(),
                    destination: None,
                    detail_vi: "Đã gỡ bỏ thuộc tính Ẩn/Hệ thống do virus đặt lên tệp tài liệu."
                        .to_string(),
                });
            }
        }
    }

    let post_scan = scan_usb(mount_path, verifying_key_hex)?;
    let summary_vi = format!(
        "Đã cách ly {} mục nguy hiểm, khôi phục hiện {} mục bị ẩn. Kết quả quét lại: {:?}.",
        quarantined_count, unhidden_count, post_scan.verdict
    );

    Ok(CleanReport {
        mount_path: mount_path.display().to_string(),
        quarantined_count,
        unhidden_count,
        actions,
        post_scan_verdict: post_scan.verdict,
        summary_vi,
    })
}

/// List all files inside `<mount_path>/.usbat_quarantine` (non-recursive, skipping symlinks).
pub fn list_quarantine(mount_path: &Path) -> Result<Vec<QuarantinedItem>, CoreError> {
    ensure_mount_dir(mount_path).map_err(|msg| {
        CoreError::new(
            ErrorCode::Err02InvalidInput,
            StageId::InputValidation,
            msg,
            "Kiểm tra lại đường dẫn gắn kết ổ USB trước khi xem kho cách ly.",
        )
    })?;

    let q_dir = mount_path.join(QUARANTINE_DIR_NAME);
    let q_meta = match fs::symlink_metadata(&q_dir) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => {
            return Err(CoreError::new(
                ErrorCode::Err10ProvisionIoFailed,
                StageId::ProvisionStructure,
                format!("Không thể truy cập thư mục cách ly '{}': {}", q_dir.display(), e),
                "Kiểm tra quyền đọc và tình trạng kết nối của ổ USB.",
            ))
        }
    };

    if q_meta.file_type().is_symlink() {
        return Err(CoreError::new(
            ErrorCode::Err02InvalidInput,
            StageId::InputValidation,
            "Thư mục .usbat_quarantine là liên kết tượng trưng (symlink) không hợp lệ — từ chối duyệt.",
            "Xóa liên kết tượng trưng giả mạo .usbat_quarantine trên USB.",
        ));
    }
    if !q_meta.is_dir() {
        return Err(CoreError::new(
            ErrorCode::Err02InvalidInput,
            StageId::InputValidation,
            "Đường dẫn .usbat_quarantine không phải là thư mục hợp lệ.",
            "Kiểm tra lại cấu trúc thư mục gốc của USB.",
        ));
    }

    let entries = fs::read_dir(&q_dir).map_err(|e| {
        CoreError::new(
            ErrorCode::Err10ProvisionIoFailed,
            StageId::ProvisionStructure,
            format!("Không thể liệt kê kho cách ly '{}': {}", q_dir.display(), e),
            "Kiểm tra quyền đọc thư mục .usbat_quarantine trên USB.",
        )
    })?;

    let mut items = Vec::new();
    for entry_res in entries {
        let entry = entry_res.map_err(|e| {
            CoreError::new(
                ErrorCode::Err10ProvisionIoFailed,
                StageId::ProvisionStructure,
                format!("Lỗi đọc mục trong kho cách ly: {}", e),
                "Thử quét lại ổ USB.",
            )
        })?;

        let ft = entry.file_type().map_err(|e| {
            CoreError::new(
                ErrorCode::Err10ProvisionIoFailed,
                StageId::ProvisionStructure,
                format!("Lỗi đọc loại tệp trong kho cách ly: {}", e),
                "Thử quét lại ổ USB.",
            )
        })?;

        // Strictly non-recursive at top-level and never follow symlinks
        if ft.is_symlink() || (!ft.is_file() && !ft.is_dir()) {
            continue;
        }

        let quarantine_name = entry.file_name().to_string_lossy().into_owned();
        if quarantine_name.is_empty() || quarantine_name.contains('\0') {
            continue;
        }

        let abs_path = entry.path();
        let (sha256, size_bytes) = if ft.is_dir() {
            hash_dir_bundle_streaming(&abs_path)
        } else {
            hash_file_streaming(&abs_path)
        }
        .map_err(|msg| {
            CoreError::new(
                ErrorCode::Err10ProvisionIoFailed,
                StageId::ProvisionStructure,
                msg,
                "Kiểm tra ổ USB có bị rút đột ngột hay lỗi đọc tệp không.",
            )
        })?;

        let modified_utc = fs::symlink_metadata(&abs_path)
            .ok()
            .and_then(|m| m.modified().ok())
            .map(|st| DateTime::<Utc>::from(st).to_rfc3339_opts(SecondsFormat::Secs, true))
            .unwrap_or_else(|| "1970-01-01T00:00:00Z".to_string());

        items.push(QuarantinedItem {
            suggested_restore_name: derive_suggested_restore_name(&quarantine_name),
            quarantine_name,
            size_bytes,
            sha256,
            modified_utc,
        });
    }

    items.sort_by(|a, b| {
        b.modified_utc
            .cmp(&a.modified_utc)
            .then_with(|| a.quarantine_name.cmp(&b.quarantine_name))
    });

    Ok(items)
}

fn validate_intra_bundle_symlink(
    bundle_root: &Path,
    canon_bundle: &Path,
    entry_path: &Path,
) -> Result<PathBuf, CoreError> {
    let link_target = fs::read_link(entry_path).map_err(|e| {
        CoreError::new(
            ErrorCode::Err02InvalidInput,
            StageId::InputValidation,
            format!(
                "Không thể đọc đích của liên kết tượng trưng '{}' trong gói cách ly: {}",
                entry_path.display(),
                e
            ),
            "Không khôi phục symlink bị hỏng hoặc không hợp lệ.",
        )
    })?;

    if link_target.as_os_str().is_empty() || link_target.is_absolute() {
        return Err(CoreError::new(
            ErrorCode::Err02InvalidInput,
            StageId::InputValidation,
            format!(
                "Từ chối khôi phục: symlink '{}' trỏ tới đường dẫn tuyệt đối hoặc rỗng ('{}')!",
                entry_path.display(),
                link_target.display()
            ),
            "Chỉ cho phép symlink tương đối nằm hoàn toàn bên trong gói .app.",
        ));
    }

    let target_lossy = link_target.to_string_lossy();
    if target_lossy.contains('\0') || target_lossy.chars().any(is_bidi_control_char) {
        return Err(CoreError::new(
            ErrorCode::Err02InvalidInput,
            StageId::InputValidation,
            format!(
                "Từ chối khôi phục: symlink '{}' chứa ký tự NUL hoặc Unicode BiDi không an toàn.",
                entry_path.display()
            ),
            "Không khôi phục symlink chứa ký tự giả mạo.",
        ));
    }

    let entry_parent = entry_path.parent().ok_or_else(|| {
        CoreError::new(
            ErrorCode::Err02InvalidInput,
            StageId::InputValidation,
            "Không xác định được thư mục cha của symlink trong gói.".to_string(),
            "Hủy khôi phục gói không hợp lệ.",
        )
    })?;
    let rel_parent = entry_parent.strip_prefix(bundle_root).map_err(|_| {
        CoreError::new(
            ErrorCode::Err02InvalidInput,
            StageId::InputValidation,
            "Symlink nằm ngoài thư mục gốc của gói cách ly.".to_string(),
            "Hủy khôi phục gói không hợp lệ.",
        )
    })?;

    let mut stack: Vec<std::ffi::OsString> = Vec::new();
    for comp in rel_parent.components() {
        if let Component::Normal(seg) = comp {
            stack.push(seg.to_os_string());
        }
    }

    for comp in link_target.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(seg) => stack.push(seg.to_os_string()),
            Component::ParentDir => {
                if stack.pop().is_none() {
                    return Err(CoreError::new(
                        ErrorCode::Err02InvalidInput,
                        StageId::InputValidation,
                        format!(
                            "Từ chối khôi phục: symlink '{}' ('{}') vượt ra ngoài ranh giới gói!",
                            entry_path.display(),
                            link_target.display()
                        ),
                        "Chỉ cho phép symlink tương đối nằm gọn trong gói .app.",
                    ));
                }
            }
            Component::Prefix(_) | Component::RootDir => {
                return Err(CoreError::new(
                    ErrorCode::Err02InvalidInput,
                    StageId::InputValidation,
                    format!(
                        "Từ chối khôi phục: symlink '{}' có thành phần đường dẫn gốc ('{}')!",
                        entry_path.display(),
                        link_target.display()
                    ),
                    "Không khôi phục symlink trỏ ra ngoài gói.",
                ));
            }
        }
    }

    let raw_resolved = entry_parent.join(&link_target);
    match fs::canonicalize(&raw_resolved) {
        Ok(canon_target) => {
            if canon_target != *canon_bundle && !canon_target.starts_with(canon_bundle) {
                return Err(CoreError::new(
                    ErrorCode::Err02InvalidInput,
                    StageId::InputValidation,
                    format!(
                        "Từ chối khôi phục: symlink '{}' sau phân giải ('{}') thoát ra ngoài gói!",
                        entry_path.display(),
                        canon_target.display()
                    ),
                    "Không khôi phục symlink thoát ranh giới gói.",
                ));
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let mut walk_cur = bundle_root.to_path_buf();
            for seg in &stack {
                walk_cur.push(seg);
                match fs::symlink_metadata(&walk_cur) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() || is_windows_reparse_point(&meta) {
                            return Err(CoreError::new(
                                ErrorCode::Err02InvalidInput,
                                StageId::InputValidation,
                                format!(
                                    "Từ chối khôi phục: symlink treo '{}' đi qua thư mục symlink trung gian '{}'.",
                                    entry_path.display(),
                                    walk_cur.display()
                                ),
                                "Không khôi phục symlink có nguy cơ vượt ranh giới.",
                            ));
                        }
                    }
                    Err(err) if err.kind() == io::ErrorKind::NotFound => break,
                    Err(err) => {
                        return Err(CoreError::new(
                            ErrorCode::Err02InvalidInput,
                            StageId::InputValidation,
                            format!("Lỗi kiểm tra đích symlink '{}': {}", walk_cur.display(), err),
                            "Hủy khôi phục gói chứa symlink không xác minh được.",
                        ));
                    }
                }
            }
        }
        Err(e) => {
            return Err(CoreError::new(
                ErrorCode::Err02InvalidInput,
                StageId::InputValidation,
                format!(
                    "Từ chối khôi phục: không thể phân giải đích symlink '{}' ({}).",
                    entry_path.display(),
                    e
                ),
                "Không khôi phục gói chứa symlink vòng lặp hoặc lỗi.",
            ));
        }
    }

    Ok(link_target)
}

fn query_file_hardlink_identity(
    path: &Path,
    meta: &fs::Metadata,
) -> Result<((u64, u64), u64), CoreError> {
    #[cfg(unix)]
    {
        let _ = path;
        Ok(((meta.dev(), meta.ino()), meta.nlink()))
    }
    #[cfg(windows)]
    {
        let _ = meta;
        use std::mem::zeroed;
        use windows_sys::Win32::Foundation::HANDLE;
        use windows_sys::Win32::Storage::FileSystem::{
            GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
        };
        let file = open_file_no_follow(path).map_err(|msg| {
            CoreError::new(
                ErrorCode::Err02InvalidInput,
                StageId::InputValidation,
                msg,
                "Không thể mở tệp trong gói cách ly để kiểm tra hardlink.",
            )
        })?;
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { zeroed() };
        let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle() as HANDLE, &mut info) };
        if ok == 0 {
            return Err(CoreError::new(
                ErrorCode::Err10ProvisionIoFailed,
                StageId::ProvisionStructure,
                format!("GetFileInformationByHandle thất bại cho '{}'.", path.display()),
                "Kiểm tra quyền đọc và tình trạng ổ USB.",
            ));
        }
        let file_index = ((info.nFileIndexHigh as u64) << 32) | (info.nFileIndexLow as u64);
        Ok((
            (info.dwVolumeSerialNumber as u64, file_index),
            info.nNumberOfLinks as u64,
        ))
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (path, meta);
        Ok(((0, 0), 1))
    }
}

fn validate_bundle_recursive(
    bundle_root: &Path,
    canon_bundle: &Path,
    dir: &Path,
    inodes: &mut std::collections::HashMap<(u64, u64), (u64, u64)>,
) -> Result<(), CoreError> {
    let entries = fs::read_dir(dir).map_err(|e| {
        CoreError::new(
            ErrorCode::Err10ProvisionIoFailed,
            StageId::ProvisionStructure,
            format!("Không thể duyệt thư mục gói cách ly '{}': {}", dir.display(), e),
            "Kiểm tra quyền đọc và tình trạng kết nối ổ USB.",
        )
    })?;
    for entry_res in entries {
        let entry = entry_res.map_err(|e| {
            CoreError::new(
                ErrorCode::Err10ProvisionIoFailed,
                StageId::ProvisionStructure,
                format!("Lỗi đọc mục trong gói cách ly '{}': {}", dir.display(), e),
                "Kiểm tra lại dữ liệu trong kho cách ly.",
            )
        })?;
        let entry_path = entry.path();
        let meta = fs::symlink_metadata(&entry_path).map_err(|e| {
            CoreError::new(
                ErrorCode::Err10ProvisionIoFailed,
                StageId::ProvisionStructure,
                format!("Lỗi đọc siêu dữ liệu '{}': {}", entry_path.display(), e),
                "Kiểm tra lại dữ liệu trong kho cách ly.",
            )
        })?;
        let ft = meta.file_type();
        if ft.is_symlink() {
            let _ = validate_intra_bundle_symlink(bundle_root, canon_bundle, &entry_path)?;
            continue;
        }
        if is_windows_reparse_point(&meta) {
            return Err(CoreError::new(
                ErrorCode::Err02InvalidInput,
                StageId::InputValidation,
                format!(
                    "Từ chối khôi phục: phát hiện reparse point/junction '{}' bên trong gói cách ly!",
                    entry_path.display()
                ),
                "Không khôi phục gói chứa reparse point.",
            ));
        }
        if ft.is_dir() {
            validate_bundle_recursive(bundle_root, canon_bundle, &entry_path, inodes)?;
        } else if ft.is_file() {
            let (id, nlink) = query_file_hardlink_identity(&entry_path, &meta)?;
            let entry_rec = inodes.entry(id).or_insert((0, nlink));
            entry_rec.0 = entry_rec.0.saturating_add(1);
            entry_rec.1 = entry_rec.1.max(nlink);
        } else {
            return Err(CoreError::new(
                ErrorCode::Err02InvalidInput,
                StageId::InputValidation,
                format!(
                    "Từ chối khôi phục: '{}' không phải tệp, thư mục hoặc symlink hợp lệ.",
                    entry_path.display()
                ),
                "Chỉ cho phép khôi phục tệp thường, thư mục con và symlink nội bộ hợp lệ.",
            ));
        }
    }
    Ok(())
}

fn validate_bundle_for_restore(bundle_root: &Path) -> Result<PathBuf, CoreError> {
    let canon_bundle = fs::canonicalize(bundle_root).map_err(|e| {
        CoreError::new(
            ErrorCode::Err02InvalidInput,
            StageId::InputValidation,
            format!("Không thể chuẩn hóa gói cách ly '{}': {}", bundle_root.display(), e),
            "Kiểm tra lại dữ liệu trong kho cách ly.",
        )
    })?;
    let mut inodes = std::collections::HashMap::new();
    validate_bundle_recursive(bundle_root, &canon_bundle, bundle_root, &mut inodes)?;

    for (count_inside, total_nlink) in inodes.values() {
        if *total_nlink > *count_inside {
            return Err(CoreError::new(
                ErrorCode::Err02InvalidInput,
                StageId::InputValidation,
                format!(
                    "Từ chối khôi phục: phát hiện hardlink trỏ ra ngoài gói cách ly (nlink={} > nội bộ={})!",
                    total_nlink, count_inside
                ),
                "Không khôi phục gói chứa hardlink vượt ranh giới.",
            ));
        }
    }
    Ok(canon_bundle)
}

fn copy_bundle_dir_recursive(
    bundle_root: &Path,
    canon_bundle: &Path,
    src_dir: &Path,
    dst_dir: &Path,
) -> Result<(), CoreError> {
    let src_meta = fs::symlink_metadata(src_dir).map_err(|e| {
        CoreError::new(
            ErrorCode::Err10ProvisionIoFailed,
            StageId::ProvisionStructure,
            format!("Không thể kiểm tra thư mục nguồn '{}': {}", src_dir.display(), e),
            "Kiểm tra kết nối ổ USB và quyền đọc.",
        )
    })?;
    if src_meta.file_type().is_symlink() || is_windows_reparse_point(&src_meta) || !src_meta.is_dir()
    {
        return Err(CoreError::new(
            ErrorCode::Err02InvalidInput,
            StageId::InputValidation,
            format!(
                "Thư mục nguồn '{}' là symlink/reparse point hoặc không phải thư mục hợp lệ.",
                src_dir.display()
            ),
            "Hủy khôi phục gói không hợp lệ.",
        ));
    }

    let entries = fs::read_dir(src_dir).map_err(|e| {
        CoreError::new(
            ErrorCode::Err10ProvisionIoFailed,
            StageId::ProvisionStructure,
            format!("Không thể đọc thư mục gói '{}': {}", src_dir.display(), e),
            "Kiểm tra quyền đọc và tình trạng ổ USB.",
        )
    })?;

    for entry_res in entries {
        let entry = entry_res.map_err(|e| {
            CoreError::new(
                ErrorCode::Err10ProvisionIoFailed,
                StageId::ProvisionStructure,
                format!("Lỗi đọc mục con trong '{}': {}", src_dir.display(), e),
                "Kiểm tra kết nối ổ USB.",
            )
        })?;
        let sub_src = entry.path();
        let entry_meta = fs::symlink_metadata(&sub_src).map_err(|e| {
            CoreError::new(
                ErrorCode::Err10ProvisionIoFailed,
                StageId::ProvisionStructure,
                format!("Lỗi đọc siêu dữ liệu '{}': {}", sub_src.display(), e),
                "Kiểm tra kết nối ổ USB.",
            )
        })?;
        let ft = entry_meta.file_type();

        let file_name_os = entry.file_name();
        let file_name = file_name_os.to_str().ok_or_else(|| {
            CoreError::new(
                ErrorCode::Err02InvalidInput,
                StageId::InputValidation,
                "Tên tệp trong gói cách ly chứa UTF-8 không hợp lệ.".to_string(),
                "Không thể khôi phục mục có tên không hợp lệ.",
            )
        })?;
        validate_safe_rel_path(file_name).map_err(|msg| {
            CoreError::new(
                ErrorCode::Err02InvalidInput,
                StageId::InputValidation,
                msg,
                "Tên mục con trong gói cách ly không an toàn.",
            )
        })?;

        let sub_dst = dst_dir.join(file_name);

        if ft.is_symlink() {
            let link_target =
                validate_intra_bundle_symlink(bundle_root, canon_bundle, &sub_src)?;
            if fs::symlink_metadata(&sub_dst).is_ok() {
                return Err(CoreError::new(
                    ErrorCode::Err10ProvisionIoFailed,
                    StageId::ProvisionStructure,
                    format!("Đường dẫn đích '{}' đã tồn tại (không cho phép ghi đè).", sub_dst.display()),
                    "Kiểm tra thư mục đích khôi phục.",
                ));
            }
            #[cfg(unix)]
            {
                std::os::unix::fs::symlink(&link_target, &sub_dst).map_err(|e| {
                    CoreError::new(
                        ErrorCode::Err10ProvisionIoFailed,
                        StageId::ProvisionStructure,
                        format!(
                            "Không thể khôi phục symlink nội bộ '{}' -> '{}': {}",
                            sub_dst.display(),
                            link_target.display(),
                            e
                        ),
                        "Kiểm tra quyền ghi trên ổ USB.",
                    )
                })?;
            }
            #[cfg(windows)]
            {
                let target_is_dir = sub_src
                    .parent()
                    .and_then(|p| fs::canonicalize(p.join(&link_target)).ok())
                    .map(|c| c.is_dir())
                    .unwrap_or(false);
                let res = if target_is_dir {
                    std::os::windows::fs::symlink_dir(&link_target, &sub_dst)
                } else {
                    std::os::windows::fs::symlink_file(&link_target, &sub_dst)
                };
                res.map_err(|e| {
                    CoreError::new(
                        ErrorCode::Err10ProvisionIoFailed,
                        StageId::ProvisionStructure,
                        format!(
                            "Không thể khôi phục symlink nội bộ '{}' -> '{}': {}",
                            sub_dst.display(),
                            link_target.display(),
                            e
                        ),
                        "Kiểm tra quyền tạo symlink trên Windows hoặc ổ USB.",
                    )
                })?;
            }
            continue;
        }

        if is_windows_reparse_point(&entry_meta) {
            return Err(CoreError::new(
                ErrorCode::Err02InvalidInput,
                StageId::InputValidation,
                format!(
                    "Từ chối khôi phục: phát hiện reparse point '{}' trong quá trình sao chép gói!",
                    sub_src.display()
                ),
                "Không khôi phục gói chứa reparse point.",
            ));
        }

        if ft.is_dir() {
            fs::create_dir(&sub_dst).map_err(|e| {
                CoreError::new(
                    ErrorCode::Err10ProvisionIoFailed,
                    StageId::ProvisionStructure,
                    format!("Không thể tạo thư mục đích '{}': {}", sub_dst.display(), e),
                    "Kiểm tra dung lượng trống và tình trạng chống ghi của USB.",
                )
            })?;
            #[cfg(unix)]
            {
                fs::set_permissions(&sub_dst, fs::Permissions::from_mode(0o755)).map_err(|e| {
                    CoreError::new(
                        ErrorCode::Err10ProvisionIoFailed,
                        StageId::ProvisionStructure,
                        format!(
                            "Không thể đặt quyền 0755 cho thư mục '{}': {}",
                            sub_dst.display(),
                            e
                        ),
                        "Kiểm tra quyền ghi trên ổ USB.",
                    )
                })?;
            }
            copy_bundle_dir_recursive(bundle_root, canon_bundle, &sub_src, &sub_dst)?;
        } else if ft.is_file() {
            let mut reader = open_file_no_follow(&sub_src).map_err(|msg| {
                CoreError::new(
                    ErrorCode::Err10ProvisionIoFailed,
                    StageId::ProvisionStructure,
                    msg,
                    "Kiểm tra quyền đọc tệp trong gói cách ly.",
                )
            })?;
            let mut writer = open_clean_output_file_new_raw(&sub_dst).map_err(|e| {
                CoreError::new(
                    ErrorCode::Err10ProvisionIoFailed,
                    StageId::ProvisionStructure,
                    format!(
                        "Không thể tạo tệp khôi phục '{}' (không cho phép ghi đè): {}",
                        sub_dst.display(),
                        e
                    ),
                    "Kiểm tra ổ USB có bật chống ghi hay trùng tên không.",
                )
            })?;
            io::copy(&mut reader, &mut writer)
                .and_then(|_| writer.sync_all())
                .map_err(|e| {
                    CoreError::new(
                        ErrorCode::Err10ProvisionIoFailed,
                        StageId::ProvisionStructure,
                        format!("Lỗi ghi dữ liệu khôi phục sang '{}': {}", sub_dst.display(), e),
                        "Kiểm tra dung lượng trống và kết nối USB rồi thử lại.",
                    )
                })?;
            #[cfg(unix)]
            {
                writer
                    .set_permissions(fs::Permissions::from_mode(0o644))
                    .map_err(|e| {
                        CoreError::new(
                            ErrorCode::Err10ProvisionIoFailed,
                            StageId::ProvisionStructure,
                            format!(
                                "Không thể đặt quyền 0644 cho tệp '{}': {}",
                                sub_dst.display(),
                                e
                            ),
                            "Kiểm tra quyền ghi trên ổ USB.",
                        )
                    })?;
            }
            drop(writer);
            drop(reader);
        } else {
            return Err(CoreError::new(
                ErrorCode::Err02InvalidInput,
                StageId::InputValidation,
                format!(
                    "Mục '{}' trong gói cách ly không phải tệp thường hoặc thư mục.",
                    sub_src.display()
                ),
                "Chỉ hỗ trợ khôi phục tệp thường và thư mục.",
            ));
        }
    }

    Ok(())
}

fn prepare_dir_for_removal(dir: &Path) {
    #[cfg(unix)]
    {
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    #[cfg(windows)]
    {
        let _ = clear_windows_hidden_system_readonly(dir);
    }

    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry_res in entries {
        let Ok(entry) = entry_res else {
            continue;
        };
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let path = entry.path();
        if ft.is_dir() {
            prepare_dir_for_removal(&path);
        } else if ft.is_file() {
            #[cfg(unix)]
            {
                let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
            }
            #[cfg(windows)]
            {
                let _ = clear_windows_hidden_system_readonly(&path);
            }
        }
    }
}

/// Safely restore a quarantined file or directory bundle back to `<mount_path>/<dest_rel>`
/// (defaulting to `suggested_restore_name` at USB root or under `dest_rel`). Strictly rejects path traversal,
/// absolute paths, escaping symlinks/hardlinks/reparse points (allowing only safe intra-bundle relative symlinks
/// confined strictly inside the bundle root), and attempts to restore into `.usbat_quarantine`.
/// Never overwrites an existing file/directory (appends `_restored_<n>` if collision occurs).
pub fn restore_from_quarantine(
    mount_path: &Path,
    quarantine_name: &str,
    dest_rel: Option<&str>,
) -> Result<RestoreReport, CoreError> {
    ensure_mount_dir(mount_path).map_err(|msg| {
        CoreError::new(
            ErrorCode::Err02InvalidInput,
            StageId::InputValidation,
            msg,
            "Kiểm tra lại đường dẫn gắn kết ổ USB trước khi khôi phục.",
        )
    })?;

    validate_single_quarantine_name(quarantine_name)?;

    let q_dir = mount_path.join(QUARANTINE_DIR_NAME);
    let q_meta = fs::symlink_metadata(&q_dir).map_err(|_| {
        CoreError::new(
            ErrorCode::Err02InvalidInput,
            StageId::InputValidation,
            "Kho cách ly .usbat_quarantine không tồn tại trên USB này.",
            "Chạy `list-quarantine` để kiểm tra danh sách tệp đang bị cách ly.",
        )
    })?;
    if q_meta.file_type().is_symlink() || is_windows_reparse_point(&q_meta) || !q_meta.is_dir() {
        return Err(CoreError::new(
            ErrorCode::Err02InvalidInput,
            StageId::InputValidation,
            "Thư mục .usbat_quarantine là liên kết tượng trưng (symlink/reparse point) hoặc không hợp lệ — từ chối khôi phục.",
            "Kiểm tra lại ổ USB để phòng tránh tấn công symlink.",
        ));
    }

    let src_path = q_dir.join(quarantine_name);
    let src_meta = fs::symlink_metadata(&src_path).map_err(|_| {
        CoreError::new(
            ErrorCode::Err02InvalidInput,
            StageId::InputValidation,
            format!(
                "Không tìm thấy mục '{}' trong kho cách ly .usbat_quarantine.",
                quarantine_name
            ),
            "Dùng lệnh `quarantine` để xem chính xác tên mục trong kho cách ly.",
        )
    })?;
    if src_meta.file_type().is_symlink() || is_windows_reparse_point(&src_meta) {
        return Err(CoreError::new(
            ErrorCode::Err02InvalidInput,
            StageId::InputValidation,
            format!(
                "Từ chối khôi phục '{}': mục trong kho cách ly là liên kết tượng trưng (symlink/reparse point)!",
                quarantine_name
            ),
            "Không khôi phục symlink để tránh thoát khỏi thư mục USB.",
        ));
    }
    let is_dir_bundle = src_meta.is_dir();
    if !src_meta.is_file() && !is_dir_bundle {
        return Err(CoreError::new(
            ErrorCode::Err02InvalidInput,
            StageId::InputValidation,
            format!(
                "Mục '{}' trong kho cách ly không phải tệp hoặc thư mục gói hợp lệ.",
                quarantine_name
            ),
            "Chỉ hỗ trợ khôi phục tệp thường hoặc thư mục gói trong .usbat_quarantine.",
        ));
    }

    let raw_target = match dest_rel {
        Some(rel) => rel.to_string(),
        None => derive_suggested_restore_name(quarantine_name),
    };
    let clean_dest_rel = validate_restore_dest_rel(&raw_target)?;

    // Verify no symlink exists along any existing ancestor directory under mount_path
    let dest_segments: Vec<&str> = clean_dest_rel.split('/').collect();
    let mut cur_dir = mount_path.to_path_buf();
    for seg in &dest_segments[..dest_segments.len().saturating_sub(1)] {
        cur_dir.push(seg);
        if let Ok(meta) = fs::symlink_metadata(&cur_dir) {
            if meta.file_type().is_symlink() || is_windows_reparse_point(&meta) {
                return Err(CoreError::new(
                    ErrorCode::Err02InvalidInput,
                    StageId::InputValidation,
                    format!(
                        "Từ chối khôi phục: thư mục đích trung gian '{}' là symlink/reparse point!",
                        cur_dir.display()
                    ),
                    "Chọn đường dẫn khôi phục khác không đi qua symlink.",
                ));
            }
            if !meta.is_dir() {
                return Err(CoreError::new(
                    ErrorCode::Err02InvalidInput,
                    StageId::InputValidation,
                    format!(
                        "Không thể tạo thư mục đích '{}': đã tồn tại tệp trùng tên.",
                        cur_dir.display()
                    ),
                    "Chọn đường dẫn đích khác trên USB.",
                ));
            }
        }
    }

    // Check exact requested target for symlink before collision resolution
    let initial_dest_abs = safe_join_under(mount_path, &clean_dest_rel).map_err(|msg| {
        CoreError::new(
            ErrorCode::Err02InvalidInput,
            StageId::InputValidation,
            msg,
            "Chọn đường dẫn khôi phục tương đối hợp lệ bên trong ổ USB.",
        )
    })?;
    if let Ok(existing_meta) = fs::symlink_metadata(&initial_dest_abs) {
        if existing_meta.file_type().is_symlink() || is_windows_reparse_point(&existing_meta) {
            return Err(CoreError::new(
                ErrorCode::Err02InvalidInput,
                StageId::InputValidation,
                format!(
                    "Từ chối khôi phục: vị trí đích '{}' là liên kết tượng trưng (symlink)!",
                    clean_dest_rel
                ),
                "Xóa symlink tại đích hoặc chọn tên khôi phục khác.",
            ));
        }
    }

    // Resolve collisions without ever overwriting an existing file/directory (appending `_restored_<n>`)
    let mut final_dest_rel = clean_dest_rel.clone();
    let mut final_dest_abs = initial_dest_abs;
    let mut counter = 1usize;
    while let Ok(meta) = fs::symlink_metadata(&final_dest_abs) {
        if meta.file_type().is_symlink() || is_windows_reparse_point(&meta) {
            return Err(CoreError::new(
                ErrorCode::Err02InvalidInput,
                StageId::InputValidation,
                format!(
                    "Phát hiện liên kết tượng trưng (symlink) tại đường dẫn đích '{}'.",
                    final_dest_rel
                ),
                "Chọn tên tệp khôi phục khác an toàn hơn.",
            ));
        }
        final_dest_rel = append_restored_suffix(&clean_dest_rel, counter);
        final_dest_abs = safe_join_under(mount_path, &final_dest_rel).map_err(|msg| {
            CoreError::new(
                ErrorCode::Err02InvalidInput,
                StageId::InputValidation,
                msg,
                "Chọn tên tệp khôi phục khác.",
            )
        })?;
        counter += 1;
        if counter > 10_000 {
            return Err(CoreError::new(
                ErrorCode::Err10ProvisionIoFailed,
                StageId::ProvisionStructure,
                "Quá nhiều tệp trùng tên tại đích khi khôi phục từ kho cách ly.",
                "Dọn bớt tệp trùng tên hoặc chỉ định --dest khác.",
            ));
        }
    }

    if let Some(parent) = final_dest_abs.parent() {
        fs::create_dir_all(parent).map_err(|e| {
            CoreError::new(
                ErrorCode::Err10ProvisionIoFailed,
                StageId::ProvisionStructure,
                format!(
                    "Không thể tạo thư mục đích '{}': {}",
                    parent.display(),
                    e
                ),
                "Kiểm tra ổ USB có đang ở chế độ chỉ đọc (Read-Only) hay đầy dung lượng không.",
            )
        })?;
    }

    // Fail-closed canonicalization check: parent MUST reside inside canonical mount_path
    let canon_mount = fs::canonicalize(mount_path).map_err(|e| {
        CoreError::new(
            ErrorCode::Err02InvalidInput,
            StageId::InputValidation,
            format!("Không thể chuẩn hóa đường dẫn USB '{}': {}", mount_path.display(), e),
            "Kiểm tra lại kết nối ổ USB.",
        )
    })?;
    let parent = final_dest_abs.parent().ok_or_else(|| {
        CoreError::new(
            ErrorCode::Err02InvalidInput,
            StageId::InputValidation,
            "Không xác định được thư mục đích hợp lệ trên USB.",
            "Chỉ định đường dẫn khôi phục hợp lệ.",
        )
    })?;
    let canon_parent = fs::canonicalize(parent).map_err(|e| {
        CoreError::new(
            ErrorCode::Err02InvalidInput,
            StageId::InputValidation,
            format!("Không thể chuẩn hóa thư mục đích '{}': {}", parent.display(), e),
            "Kiểm tra lại thư mục đích trên USB.",
        )
    })?;
    if canon_parent != canon_mount && !canon_parent.starts_with(&canon_mount) {
        return Err(CoreError::new(
            ErrorCode::Err02InvalidInput,
            StageId::InputValidation,
            "Đường dẫn khôi phục sau chuẩn hóa thoát ra ngoài thư mục USB — đã chặn!",
            "Chỉ được phép khôi phục tệp về bên trong ổ USB hiện tại.",
        ));
    }

    if is_dir_bundle {
        let canon_bundle = validate_bundle_for_restore(&src_path)?;

        fs::create_dir(&final_dest_abs).map_err(|e| {
            CoreError::new(
                ErrorCode::Err10ProvisionIoFailed,
                StageId::ProvisionStructure,
                format!(
                    "Không thể tạo thư mục gói khôi phục '{}' (không cho phép ghi đè): {}",
                    final_dest_abs.display(),
                    e
                ),
                "Kiểm tra ổ USB có bật chống ghi hoặc trùng tên đồng thời không.",
            )
        })?;
        #[cfg(unix)]
        {
            if let Err(e) = fs::set_permissions(&final_dest_abs, fs::Permissions::from_mode(0o755)) {
                let _ = fs::remove_dir_all(&final_dest_abs);
                return Err(CoreError::new(
                    ErrorCode::Err10ProvisionIoFailed,
                    StageId::ProvisionStructure,
                    format!(
                        "Không thể đặt quyền thư mục khôi phục '{}': {}",
                        final_dest_abs.display(),
                        e
                    ),
                    "Kiểm tra quyền ghi trên ổ USB.",
                ));
            }
        }

        if let Err(err) =
            copy_bundle_dir_recursive(&src_path, &canon_bundle, &src_path, &final_dest_abs)
        {
            let _ = fs::remove_dir_all(&final_dest_abs);
            return Err(err);
        }

        prepare_dir_for_removal(&src_path);

        fs::remove_dir_all(&src_path).map_err(|e| {
            CoreError::new(
                ErrorCode::Err10ProvisionIoFailed,
                StageId::ProvisionStructure,
                format!(
                    "Đã sao chép sang '{}' nhưng không thể xóa thư mục gốc trong kho cách ly: {}",
                    final_dest_rel, e
                ),
                "Kiểm tra quyền xóa thư mục trong .usbat_quarantine.",
            )
        })?;
    } else {
        // Open source with no-follow (`O_NOFOLLOW` / `FILE_FLAG_OPEN_REPARSE_POINT`) + atomic `create_new(true)`
        let mut reader = open_file_no_follow(&src_path).map_err(|msg| {
            CoreError::new(
                ErrorCode::Err10ProvisionIoFailed,
                StageId::ProvisionStructure,
                msg,
                "Kiểm tra quyền đọc tệp trong .usbat_quarantine.",
            )
        })?;

        let mut writer = open_clean_output_file_new_raw(&final_dest_abs).map_err(|e| {
            CoreError::new(
                ErrorCode::Err10ProvisionIoFailed,
                StageId::ProvisionStructure,
                format!(
                    "Không thể tạo tệp khôi phục '{}' (không cho phép ghi đè): {}",
                    final_dest_abs.display(),
                    e
                ),
                "Kiểm tra ổ USB có bật chống ghi hoặc trùng tên đồng thời không.",
            )
        })?;

        if let Err(e) = io::copy(&mut reader, &mut writer).and_then(|_| writer.sync_all()) {
            drop(writer);
            let _ = fs::remove_file(&final_dest_abs);
            return Err(CoreError::new(
                ErrorCode::Err10ProvisionIoFailed,
                StageId::ProvisionStructure,
                format!("Lỗi ghi dữ liệu khôi phục sang '{}': {}", final_dest_rel, e),
                "Kiểm tra dung lượng trống và kết nối USB rồi thử lại.",
            ));
        }
        #[cfg(unix)]
        {
            let _ = writer.set_permissions(fs::Permissions::from_mode(0o644));
        }
        drop(writer);
        drop(reader);

        #[cfg(windows)]
        {
            let _ = clear_windows_hidden_system_readonly(&src_path);
        }

        fs::remove_file(&src_path).map_err(|e| {
            CoreError::new(
                ErrorCode::Err10ProvisionIoFailed,
                StageId::ProvisionStructure,
                format!(
                    "Đã sao chép sang '{}' nhưng không thể xóa bản gốc trong kho cách ly: {}",
                    final_dest_rel, e
                ),
                "Kiểm tra quyền xóa tệp trong thư mục .usbat_quarantine.",
            )
        })?;
    }

    let detail_vi = format!(
        "Đã khôi phục an toàn '{}' từ kho cách ly về '{}' (không ghi đè, không cấp quyền thực thi).",
        quarantine_name, final_dest_rel
    );

    Ok(RestoreReport {
        mount_path: mount_path.display().to_string(),
        quarantine_name: quarantine_name.to_string(),
        restored_to: final_dest_rel,
        detail_vi,
    })
}

fn derive_suggested_restore_name(quarantine_name: &str) -> String {
    let suffix_len = ".quarantined".len();
    let stripped = if quarantine_name.len() > suffix_len
        && quarantine_name.as_bytes()[quarantine_name.len() - suffix_len..]
            .eq_ignore_ascii_case(b".quarantined")
    {
        &quarantine_name[..quarantine_name.len() - suffix_len]
    } else {
        quarantine_name
    };

    let sanitized: String = stripped
        .chars()
        .filter(|&c| !is_bidi_control_char(c) && !matches!(c, '/' | '\\' | '\0' | ':'))
        .collect();
    let trimmed = sanitized.trim();
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed == ".."
        || trimmed.eq_ignore_ascii_case(QUARANTINE_DIR_NAME)
    {
        "restored_file".to_string()
    } else {
        trimmed.to_string()
    }
}

fn validate_single_quarantine_name(name: &str) -> Result<(), CoreError> {
    if name.trim().is_empty()
        || name != name.trim()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
        || name.contains(':')
        || name.chars().any(is_bidi_control_char)
    {
        return Err(CoreError::new(
            ErrorCode::Err02InvalidInput,
            StageId::InputValidation,
            format!(
                "Tên tệp cách ly '{}' không hợp lệ (chỉ chấp nhận tên tệp đơn trực tiếp trong .usbat_quarantine, cấm dấu '/', '\\', '..', ':').",
                name
            ),
            "Truyền chính xác trường `quarantine_name` lấy từ lệnh `quarantine`.",
        ));
    }

    let mut comps = Path::new(name).components();
    match (comps.next(), comps.next()) {
        (Some(Component::Normal(_)), None) => Ok(()),
        _ => Err(CoreError::new(
            ErrorCode::Err02InvalidInput,
            StageId::InputValidation,
            format!("Tên tệp cách ly '{}' không phải tên tệp đơn hợp lệ.", name),
            "Truyền chính xác tên tệp đơn trong .usbat_quarantine.",
        )),
    }
}

fn validate_restore_dest_rel(raw: &str) -> Result<String, CoreError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains('\0')
        || trimmed.contains(':')
        || trimmed.starts_with('/')
        || trimmed.starts_with('\\')
        || trimmed.chars().any(is_bidi_control_char)
    {
        return Err(CoreError::new(
            ErrorCode::Err02InvalidInput,
            StageId::InputValidation,
            format!(
                "Đường dẫn đích khôi phục '{}' không hợp lệ (cấm đường dẫn tuyệt đối, ổ đĩa, ký tự NUL hoặc BiDi).",
                raw
            ),
            "Chỉ truyền đường dẫn tương đối an toàn bên trong USB (ví dụ: `KhoiPhuc/tailieu.txt`).",
        ));
    }

    let normalized = trimmed.replace('\\', "/");
    let mut clean_segments: Vec<&str> = Vec::new();
    for seg in normalized.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(CoreError::new(
                ErrorCode::Err02InvalidInput,
                StageId::InputValidation,
                format!(
                    "Đường dẫn đích khôi phục '{}' chứa thành phần vượt thư mục (Path Traversal) hoặc rỗng.",
                    raw
                ),
                "Không sử dụng `..`, `.` hoặc dấu `/` thừa trong đường dẫn khôi phục.",
            ));
        }
        clean_segments.push(seg);
    }

    if clean_segments.is_empty() {
        return Err(CoreError::new(
            ErrorCode::Err02InvalidInput,
            StageId::InputValidation,
            "Đường dẫn đích khôi phục bị rỗng.",
            "Chọn tên tệp đích hợp lệ trên USB.",
        ));
    }

    // Strictly forbid restoring back into .usbat_quarantine
    if clean_segments[0].eq_ignore_ascii_case(QUARANTINE_DIR_NAME) {
        return Err(CoreError::new(
            ErrorCode::Err02InvalidInput,
            StageId::InputValidation,
            "Không được phép khôi phục tệp vào bên trong thư mục .usbat_quarantine.",
            "Chọn thư mục dữ liệu thông thường trên USB để khôi phục.",
        ));
    }

    // Forbid overwriting USB An Toàn root vault/manifest signature files
    if clean_segments.len() == 1
        && SKIPPED_ROOT_FILES
            .iter()
            .any(|&meta_file| clean_segments[0].eq_ignore_ascii_case(meta_file))
    {
        return Err(CoreError::new(
            ErrorCode::Err02InvalidInput,
            StageId::InputValidation,
            format!(
                "Không được phép khôi phục đè lên tệp niêm phong hệ thống '{}'.",
                clean_segments[0]
            ),
            "Chọn tên tệp đích khác trên USB.",
        ));
    }

    let joined = clean_segments.join("/");
    validate_safe_rel_path(&joined).map_err(|msg| {
        CoreError::new(
            ErrorCode::Err02InvalidInput,
            StageId::InputValidation,
            msg,
            "Chọn đường dẫn tương đối an toàn trên USB.",
        )
    })?;

    Ok(joined)
}

fn append_restored_suffix(rel_path: &str, counter: usize) -> String {
    let (dir_prefix, file_name) = match rel_path.rsplit_once('/') {
        Some((dir, fname)) => (Some(dir), fname),
        None => (None, rel_path),
    };

    let new_fname = match file_name.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() && !ext.is_empty() => {
            format!("{}_restored_{}.{}", stem, counter, ext)
        }
        _ => format!("{}_restored_{}", file_name, counter),
    };

    match dir_prefix {
        Some(dir) => format!("{}/{}", dir, new_fname),
        None => new_fname,
    }
}

/// Safely copy clean & disarmed documents from `mount_path` into `dest_dir`.
/// Always blocks executables, `.lnk` shortcuts, dangerous scripts, macOS bundle directories,
/// BiDi/double-extension spoofs, and zip bombs/encrypted archives; disarms OOXML Office macros/ActiveX/OLE/external links
/// when `CdrMode::OfficeStructuralDisarm` is active; blocks PDFs with active content when `block_pdf_active == true`
/// (or converts via `dangerzone-cli` under `CdrMode::DangerzoneSubprocess`).
/// Writes inspected `<= 64 MiB` bytes directly without TOCTOU re-read, enforces zero symlinks in `dest_dir`,
/// and opens outputs with `create_new(true)`.
pub fn safe_copy_from_usb(
    mount_path: &Path,
    dest_dir: &Path,
    options: &SafeCopyOptions,
) -> Result<SafeCopyReport, String> {
    ensure_mount_dir(mount_path)?;
    reject_symlink_path(dest_dir, "thư mục đích")?;
    fs::create_dir_all(dest_dir).map_err(|e| {
        format!(
            "Không thể tạo thư mục đích '{}': {}",
            dest_dir.display(),
            e
        )
    })?;
    let dest_meta = fs::symlink_metadata(dest_dir).map_err(|e| {
        format!(
            "Không thể kiểm tra thư mục đích '{}': {}",
            dest_dir.display(),
            e
        )
    })?;
    if dest_meta.file_type().is_symlink() || !dest_meta.is_dir() {
        return Err(format!(
            "Thư mục đích '{}' là liên kết tượng trưng (symlink) hoặc không phải thư mục hợp lệ.",
            dest_dir.display()
        ));
    }

    // Prevent infinite recursion when dest_dir is inside mount_path (fail closed if canonicalize fails)
    let canon_src = fs::canonicalize(mount_path).map_err(|e| {
        format!(
            "Không thể chuẩn hóa đường dẫn USB nguồn '{}': {}",
            mount_path.display(),
            e
        )
    })?;
    let canon_dst = fs::canonicalize(dest_dir).map_err(|e| {
        format!(
            "Không thể chuẩn hóa thư mục đích '{}': {}",
            dest_dir.display(),
            e
        )
    })?;
    if canon_dst == canon_src || canon_dst.starts_with(&canon_src) {
        return Err(
            "Thư mục đích không được nằm trùng hoặc nằm bên trong ổ USB nguồn.".to_string(),
        );
    }

    // Optional vault integrity note when verifying_key_hex is supplied
    let mut vault_warning: Option<String> = None;
    if let Some(vk_hex) = options.verifying_key_hex.as_deref() {
        let m_path = mount_path.join(VAULT_MANIFEST_FILENAME);
        let s_path = mount_path.join(VAULT_SIG_FILENAME);
        if fs::symlink_metadata(&m_path).is_ok() && fs::symlink_metadata(&s_path).is_ok() {
            match (
                read_bounded_no_follow(&m_path, MAX_FULL_INSPECT_BYTES),
                read_bounded_no_follow(&s_path, 4096),
            ) {
                (Ok(mb), Ok(sb)) => {
                    let ss = String::from_utf8_lossy(&sb);
                    if let Err(err) = verify_vault_signature(&mb, &ss, vk_hex) {
                        vault_warning = Some(err);
                    }
                }
                (Err(err), _) | (_, Err(err)) => {
                    vault_warning = Some(err);
                }
            }
        }
    }

    let (files, _dirs) = walk_usb_entries(mount_path)?;
    let mut items: Vec<SafeCopyItem> = Vec::new();
    let mut copied_count = 0usize;
    let mut disarmed_count = 0usize;
    let mut blocked_count = 0usize;

    for (rel_path, abs_path) in files {
        // Skip USB An Toàn root icon/autorun helper files when copying user documents
        if !rel_path.contains('/')
            && (rel_path.eq_ignore_ascii_case("autorun.inf")
                || rel_path.eq_ignore_ascii_case("attt.ico"))
        {
            continue;
        }

        // Strict path-traversal validation before touching dest_dir
        if let Err(err) = validate_safe_rel_path(&rel_path) {
            blocked_count += 1;
            items.push(SafeCopyItem {
                source_rel: rel_path,
                dest_rel: None,
                status: "BLOCKED".to_string(),
                detail_vi: err,
            });
            continue;
        }

        // Block any file residing inside a dangerous ancestor directory (e.g., `.app`, `.workflow`, `.action`, BiDi dir)
        if let Some(dir_block_msg) = find_ancestor_dir_threat(&rel_path) {
            blocked_count += 1;
            items.push(SafeCopyItem {
                source_rel: rel_path,
                dest_rel: None,
                status: "BLOCKED".to_string(),
                detail_vi: format!("ĐÃ CHẶN: {}", dir_block_msg),
            });
            continue;
        }

        let meta = match fs::symlink_metadata(&abs_path) {
            Ok(m) => m,
            Err(e) => {
                return Err(format!(
                    "Không thể đọc thông tin tệp '{}': {}",
                    abs_path.display(),
                    e
                ));
            }
        };
        if meta.file_type().is_symlink()
            || is_windows_reparse_point(&meta)
            || !meta.file_type().is_file()
        {
            blocked_count += 1;
            items.push(SafeCopyItem {
                source_rel: rel_path,
                dest_rel: None,
                status: "BLOCKED".to_string(),
                detail_vi:
                    "ĐÃ CHẶN: Tệp nguồn là liên kết tượng trưng (symlink/reparse point) hoặc không phải tệp thường."
                        .to_string(),
            });
            continue;
        }

        let (opt_bytes, header_bytes, findings, mut opt_handle) =
            inspect_file_for_copy(&rel_path, &abs_path)?;

        // 1. Hard-block all executables, shortcuts, scripts, BiDi/double-ext spoofs, zip bombs/encrypted/corrupt archives
        if let Some(blocking) = findings.iter().find(|f| {
            matches!(
                f.kind,
                ThreatKind::ExecutableBinary
                    | ThreatKind::MaliciousShortcutLnk
                    | ThreatKind::DangerousScript
                    | ThreatKind::BidiFilenameSpoof
                    | ThreatKind::DoubleExtensionSpoof
                    | ThreatKind::ZipBombOrEncrypted
            )
        }) {
            blocked_count += 1;
            items.push(SafeCopyItem {
                source_rel: rel_path,
                dest_rel: None,
                status: "BLOCKED".to_string(),
                detail_vi: format!("ĐÃ CHẶN: {}", blocking.detail_vi),
            });
            continue;
        }

        let has_office_threat = findings
            .iter()
            .any(|f| f.kind == ThreatKind::OfficeMacroOrActive);
        let has_pdf_threat = findings
            .iter()
            .any(|f| f.kind == ThreatKind::PdfActiveContent);
        let is_ooxml = is_ooxml_extension(Path::new(&rel_path));
        let is_pdf = rel_path.to_ascii_lowercase().ends_with(".pdf")
            || header_bytes.starts_with(b"%PDF-");

        // 2. OOXML Office CDR path (or legacy OLE2/RTF Office threats)
        if is_ooxml || has_office_threat {
            match options.cdr_mode {
                CdrMode::OfficeStructuralDisarm => {
                    if !is_ooxml {
                        // Legacy OLE2 (.doc/.xls) or RTF with active macro/object cannot be structurally disarmed
                        let detail = findings
                            .iter()
                            .find(|f| f.kind == ThreatKind::OfficeMacroOrActive)
                            .map(|f| f.detail_vi.as_str())
                            .unwrap_or("Tài liệu Office định dạng cũ/RTF chứa thành phần động nguy hiểm.");
                        blocked_count += 1;
                        items.push(SafeCopyItem {
                            source_rel: rel_path,
                            dest_rel: None,
                            status: "BLOCKED".to_string(),
                            detail_vi: format!("ĐÃ CHẶN: {}", detail),
                        });
                        continue;
                    }
                    let Some(ref inspect_bytes) = opt_bytes else {
                        blocked_count += 1;
                        items.push(SafeCopyItem {
                            source_rel: rel_path,
                            dest_rel: None,
                            status: "BLOCKED".to_string(),
                            detail_vi:
                                "Tài liệu Office vượt giới hạn kích thước xử lý CDR (64 MiB) — bị chặn để an toàn."
                                    .to_string(),
                        });
                        continue;
                    };
                    let orig_ext = Path::new(&rel_path)
                        .extension()
                        .and_then(|e| e.to_str())
                        .unwrap_or("");
                    match disarm_ooxml_bytes(inspect_bytes, orig_ext) {
                        Ok(disarmed) => {
                            let dest_rel = remap_rel_filename(&rel_path, clean_ooxml_filename);
                            let post_findings =
                                inspect_file_bytes(&dest_rel, &disarmed.clean_bytes);
                            if !post_findings.is_empty() {
                                blocked_count += 1;
                                items.push(SafeCopyItem {
                                    source_rel: rel_path,
                                    dest_rel: None,
                                    status: "BLOCKED".to_string(),
                                    detail_vi:
                                        "Kiểm tra lại sau khi tước mã độc Office vẫn còn thành phần rủi ro — đã chặn."
                                            .to_string(),
                                });
                                continue;
                            }

                            let final_dest_rel =
                                write_clean_output_bytes(dest_dir, &dest_rel, &disarmed.clean_bytes)?;

                            let modified = !disarmed.removed_parts.is_empty()
                                || disarmed.stripped_external_rels > 0
                                || disarmed.converted_macro_extension;
                            if modified {
                                disarmed_count += 1;
                                items.push(SafeCopyItem {
                                    source_rel: rel_path,
                                    dest_rel: Some(final_dest_rel),
                                    status: "DISARMED_OFFICE".to_string(),
                                    detail_vi: format!(
                                        "Đã tước sạch {} thành phần động & {} liên kết ngoài khỏi tài liệu Office.",
                                        disarmed.removed_parts.len(),
                                        disarmed.stripped_external_rels
                                    ),
                                });
                            } else {
                                copied_count += 1;
                                items.push(SafeCopyItem {
                                    source_rel: rel_path,
                                    dest_rel: Some(final_dest_rel),
                                    status: "COPIED_CLEAN".to_string(),
                                    detail_vi: "Tài liệu Office sạch — đã chép an toàn.".to_string(),
                                });
                            }
                        }
                        Err(err_msg) => {
                            blocked_count += 1;
                            items.push(SafeCopyItem {
                                source_rel: rel_path,
                                dest_rel: None,
                                status: "BLOCKED".to_string(),
                                detail_vi: format!(
                                    "Không thể tước mã độc tài liệu Office ({}) — đã chặn.",
                                    err_msg
                                ),
                            });
                        }
                    }
                    continue;
                }
                CdrMode::DangerzoneSubprocess => {
                    let base_dest_rel = format!("{}.safe.pdf", rel_path);
                    let (final_dest_rel, dest_abs) =
                        prepare_collision_safe_clean_dest(dest_dir, &base_dest_rel)?;
                    match run_dangerzone_subprocess(&abs_path, &dest_abs) {
                        Ok(()) => {
                            disarmed_count += 1;
                            items.push(SafeCopyItem {
                                source_rel: rel_path,
                                dest_rel: Some(final_dest_rel),
                                status: "DISARMED_DANGERZONE".to_string(),
                                detail_vi:
                                    "Đã tái tạo tài liệu thành PDF an toàn qua Dangerzone Pixel-CDR."
                                        .to_string(),
                            });
                        }
                        Err(err) => {
                            blocked_count += 1;
                            items.push(SafeCopyItem {
                                source_rel: rel_path,
                                dest_rel: None,
                                status: "BLOCKED".to_string(),
                                detail_vi: format!(
                                    "Dangerzone Pixel-CDR thất bại ({}) — chặn tệp để đảm bảo an toàn.",
                                    err
                                ),
                            });
                        }
                    }
                    continue;
                }
                CdrMode::None => {
                    if has_office_threat {
                        blocked_count += 1;
                        items.push(SafeCopyItem {
                            source_rel: rel_path,
                            dest_rel: None,
                            status: "BLOCKED".to_string(),
                            detail_vi:
                                "Tài liệu Office chứa Macro/thành phần động và chế độ CDR đang tắt — đã chặn."
                                    .to_string(),
                        });
                        continue;
                    }
                }
            }
        }

        // 3. PDF Active-Content / Dangerzone path
        if is_pdf || has_pdf_threat {
            if is_pdf && options.cdr_mode == CdrMode::DangerzoneSubprocess {
                let (final_dest_rel, dest_abs) =
                    prepare_collision_safe_clean_dest(dest_dir, &rel_path)?;
                match run_dangerzone_subprocess(&abs_path, &dest_abs) {
                    Ok(()) => {
                        disarmed_count += 1;
                        items.push(SafeCopyItem {
                            source_rel: rel_path,
                            dest_rel: Some(final_dest_rel),
                            status: "DISARMED_DANGERZONE".to_string(),
                            detail_vi: "Đã tái tạo PDF an toàn qua Dangerzone Pixel-CDR."
                                .to_string(),
                        });
                    }
                    Err(err) => {
                        blocked_count += 1;
                        items.push(SafeCopyItem {
                            source_rel: rel_path,
                            dest_rel: None,
                            status: "BLOCKED".to_string(),
                            detail_vi: format!(
                                "Dangerzone Pixel-CDR cho PDF thất bại ({}) — đã chặn.",
                                err
                            ),
                        });
                    }
                }
                continue;
            } else if has_pdf_threat && options.block_pdf_active {
                let pdf_detail = findings
                    .iter()
                    .find(|f| f.kind == ThreatKind::PdfActiveContent)
                    .map(|f| f.detail_vi.as_str())
                    .unwrap_or("PDF chứa nội dung thực thi.");
                blocked_count += 1;
                items.push(SafeCopyItem {
                    source_rel: rel_path,
                    dest_rel: None,
                    status: "BLOCKED".to_string(),
                    detail_vi: format!("ĐÃ CHẶN PDF NGUY HIỂM: {}", pdf_detail),
                });
                continue;
            }
        }

        // 4. Clean regular document / media copy (write already-inspected bytes directly for <=64 MiB,
        //    or copy from the already-opened non-reparse File handle for >64 MiB to eliminate TOCTOU!)
        let final_dest_rel = if let Some(ref clean_bytes) = opt_bytes {
            write_clean_output_bytes(dest_dir, &rel_path, clean_bytes)?
        } else if let Some(ref mut src_handle) = opt_handle {
            copy_clean_file_streaming_from_handle(dest_dir, &rel_path, src_handle)?
        } else {
            copy_clean_file_streaming(dest_dir, &rel_path, &abs_path)?
        };
        copied_count += 1;
        items.push(SafeCopyItem {
            source_rel: rel_path,
            dest_rel: Some(final_dest_rel),
            status: "COPIED_CLEAN".to_string(),
            detail_vi: "Tệp sạch — đã chép an toàn về máy.".to_string(),
        });
    }

    let mut summary_vi = format!(
        "Hoàn tất chép an toàn: {} tệp sạch, {} tệp đã tước mã độc (CDR), {} tệp nguy hiểm bị chặn.",
        copied_count, disarmed_count, blocked_count
    );
    if let Some(warn) = vault_warning {
        summary_vi.push_str(&format!(" CẢNH BÁO NIÊM PHONG: {}", warn));
    }

    Ok(SafeCopyReport {
        source_mount: mount_path.display().to_string(),
        dest_dir: dest_dir.display().to_string(),
        copied_count,
        disarmed_count,
        blocked_count,
        items,
        summary_vi,
    })
}

/// Probe whether `mount_path` enforces hardware or OS-level read-only write protection.
pub fn selftest_hardware_ro(mount_path: &Path) -> HardwareRoTestReport {
    let mount_str = mount_path.display().to_string();
    if !mount_path.exists() || !mount_path.is_dir() {
        return HardwareRoTestReport {
            mount_path: mount_str,
            is_hardware_readonly: false,
            detail_vi: "Đường dẫn kiểm tra không tồn tại hoặc không phải thư mục gắn kết USB."
                .to_string(),
        };
    }

    let probe_path = mount_path.join(".usbat_ro_probe.tmp");
    let attempt = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe_path);

    match attempt {
        Ok(mut file) => {
            let write_res = file.write_all(b"USBAT_RO_PROBE").and_then(|_| file.sync_all());
            drop(file);
            let _ = fs::remove_file(&probe_path);
            match write_res {
                Ok(()) => HardwareRoTestReport {
                    mount_path: mount_str,
                    is_hardware_readonly: false,
                    detail_vi: "Thiết bị CHO PHÉP GHI (không bật chống ghi phần cứng/OS). Máy lạ nhiễm virus vẫn có thể ghi mã độc lên USB; hãy luôn chạy quét (scan) và chép an toàn (safe-copy) khi mang về máy."
                        .to_string(),
                },
                Err(err) if is_readonly_io_error(&err) => HardwareRoTestReport {
                    mount_path: mount_str,
                    is_hardware_readonly: true,
                    detail_vi: format!(
                        "Thiết bị đang CHỐNG GHI (Read-Only ở tầng phần cứng/hệ điều hành: {}). Máy lạ không thể ghi mã độc lên USB.",
                        err
                    ),
                },
                Err(err) => HardwareRoTestReport {
                    mount_path: mount_str,
                    is_hardware_readonly: false,
                    detail_vi: format!("Lỗi I/O khi kiểm tra ghi thử lên thiết bị: {}", err),
                },
            }
        }
        Err(err) if is_readonly_io_error(&err) => HardwareRoTestReport {
            mount_path: mount_str,
            is_hardware_readonly: true,
            detail_vi: format!(
                "Thiết bị đang CHỐNG GHI (Read-Only ở tầng phần cứng/hệ điều hành: {}). Máy lạ không thể ghi mã độc lên USB.",
                err
            ),
        },
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
            // Existing stale probe file: attempt removal to determine writability
            match fs::remove_file(&probe_path) {
                Ok(()) => HardwareRoTestReport {
                    mount_path: mount_str,
                    is_hardware_readonly: false,
                    detail_vi: "Thiết bị CHO PHÉP GHI (đã xóa được tệp thăm dò cũ).".to_string(),
                },
                Err(rm_err) if is_readonly_io_error(&rm_err) => HardwareRoTestReport {
                    mount_path: mount_str,
                    is_hardware_readonly: true,
                    detail_vi: format!(
                        "Thiết bị đang CHỐNG GHI (Read-Only: không thể xóa tệp thăm dò, {}).",
                        rm_err
                    ),
                },
                Err(rm_err) => HardwareRoTestReport {
                    mount_path: mount_str,
                    is_hardware_readonly: false,
                    detail_vi: format!("Không thể kiểm tra trạng thái ghi: {}", rm_err),
                },
            }
        }
        Err(err) => HardwareRoTestReport {
            mount_path: mount_str,
            is_hardware_readonly: false,
            detail_vi: format!("Lỗi I/O khi tạo tệp thăm dò chống ghi: {}", err),
        },
    }
}

/// Everyday Vietnamese label for a threat kind (no technical enum names or crypto jargon).
pub fn friendly_threat_label_vi(kind: ThreatKind) -> &'static str {
    match kind {
        ThreatKind::ExecutableBinary => "Tệp chương trình đáng ngờ (nguy cơ virus)",
        ThreatKind::MaliciousShortcutLnk => "Lối tắt giả mạo thư mục (virus ẩn thư mục USB)",
        ThreatKind::DangerousScript => "Tệp lệnh tự chạy nguy hiểm",
        ThreatKind::BidiFilenameSpoof => "Tệp giả mạo tên bằng ký tự ẩn",
        ThreatKind::DoubleExtensionSpoof => "Tệp giả dạng tài liệu bằng hai đuôi tệp",
        ThreatKind::OfficeMacroOrActive => "Tài liệu Word/Excel có chứa lệnh tự chạy ẩn",
        ThreatKind::PdfActiveContent => "Tệp PDF có chứa lệnh tự chạy nguy hiểm",
        ThreatKind::ZipBombOrEncrypted => "Tệp nén bất thường hoặc có mật khẩu ẩn",
        ThreatKind::HiddenSuspiciousFile => "Tệp hoặc thư mục bị virus làm ẩn đi",
        ThreatKind::InjectedUnauthorizedFile => "Tệp lạ mới xuất hiện trên USB sau lần bảo vệ trước",
        ThreatKind::ModifiedOrRansomwareFile => "Tệp đã bị thay đổi nội dung bất thường",
        ThreatKind::DeletedSealedFile => "Tệp cũ trên USB đã bị xóa hoặc đổi tên",
        ThreatKind::TamperedVaultManifest => "Dấu bảo vệ của USB đã bị thay đổi hoặc hỏng",
    }
}

/// Default clean destination directory on user's Desktop (or Home/Temp fallback):
/// `<Desktop>/USBAnToan_TaiLieuSach/<YYYYMMDD_HHMMSS>`.
pub fn default_safe_copy_dest_dir() -> PathBuf {
    let base = resolve_default_desktop_or_home_dir();
    let timestamp = Local::now().format("%Y%m%d_%H%M%S").to_string();
    base.join("USBAnToan_TaiLieuSach").join(timestamp)
}

/// Safely open a local folder in OS file manager without invoking any shell:
/// Windows: `explorer.exe <path>`, macOS: `/usr/bin/open <path>`, Linux: `xdg-open <path>`.
/// Returns `Ok(true)` if spawned cleanly, `Ok(false)` if unavailable/headless.
pub fn open_folder_in_file_manager(dir: &Path) -> Result<bool, CoreError> {
    if !dir.exists() || !dir.is_dir() {
        return Err(CoreError::new(
            ErrorCode::Err02InvalidInput,
            StageId::InputValidation,
            format!(
                "Thư mục cần mở '{}' không tồn tại hoặc không phải là thư mục hợp lệ.",
                dir.display()
            ),
            "Kiểm tra lại đường dẫn thư mục đích trước khi mở.",
        ));
    }

    let canon = fs::canonicalize(dir).map_err(|e| {
        CoreError::new(
            ErrorCode::Err02InvalidInput,
            StageId::InputValidation,
            format!(
                "Không thể chuẩn hóa đường dẫn thư mục '{}': {}",
                dir.display(),
                e
            ),
            "Kiểm tra quyền truy cập thư mục đích rồi thử lại.",
        )
    })?;

    #[cfg(windows)]
    {
        use std::process::Stdio;
        let target = strip_windows_verbatim_prefix(&canon);
        let explorer = std::env::var_os("SystemRoot")
            .map(|sr| PathBuf::from(sr).join("explorer.exe"))
            .filter(|p| p.is_file())
            .unwrap_or_else(|| PathBuf::from("explorer.exe"));
        match Command::new(explorer)
            .arg(&target)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            Ok(_) => Ok(true),
            Err(_) => Ok(false),
        }
    }

    #[cfg(target_os = "macos")]
    {
        use std::process::Stdio;
        match Command::new("/usr/bin/open")
            .arg(&canon)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            Ok(_) => Ok(true),
            Err(_) => Ok(false),
        }
    }

    #[cfg(target_os = "linux")]
    {
        use std::process::Stdio;
        let has_display = std::env::var_os("DISPLAY")
            .map(|v| !v.is_empty())
            .unwrap_or(false)
            || std::env::var_os("WAYLAND_DISPLAY")
                .map(|v| !v.is_empty())
                .unwrap_or(false);
        if !has_display {
            return Ok(false);
        }
        match Command::new("xdg-open")
            .arg(&canon)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            Ok(_) => Ok(true),
            Err(_) => Ok(false),
        }
    }

    #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
    {
        let _ = canon;
        Ok(false)
    }
}

/// 1-Click "Bảo vệ USB này":
/// 1. Ensures personal keypair silently (zero user prompts).
/// 2. Scans USB; refuses auto-seal (`NEEDS_ATTENTION`) if `scan_before.verdict == ScanVerdict::Tampered`.
/// 3. Automatically quarantines & unhides threats (`clean_usb`), then seals clean files.
///
/// Allows `force = true` ONLY when remaining warnings are purely `disarmable_ooxml` or benign `Medium` hints.
/// Returns calm everyday Vietnamese summary.
pub fn oneclick_protect(
    mount_path: &Path,
    key_dir: Option<&Path>,
    label: Option<&str>,
) -> Result<OneClickProtectReport, CoreError> {
    ensure_mount_dir(mount_path)
        .map_err(|msg| map_vault_err(msg, StageId::InputValidation))?;

    let kp = ensure_personal_keypair(key_dir).map_err(|msg| {
        CoreError::new(
            ErrorCode::Err12CryptoOrManifestFailed,
            StageId::SignManifestAndBitLocker,
            msg,
            "Kiểm tra quyền ghi vào thư mục lưu khóa cá nhân rồi thử lại.",
        )
    })?;

    let scan_before = scan_usb(mount_path, Some(&kp.verifying_key_hex))
        .map_err(|msg| map_vault_err(msg, StageId::ProvisionStructure))?;

    let mount_str = mount_path.display().to_string();

    // Never silently overwrite an already-sealed USB that shows signs of tampering/modification!
    if scan_before.verdict == ScanVerdict::Tampered {
        return Ok(OneClickProtectReport {
            mount_path: mount_str,
            status: "NEEDS_ATTENTION".to_string(),
            files_protected: 0,
            threats_cleaned: 0,
            unhidden_count: 0,
            headline_vi: "Phát hiện USB đã bị thay đổi so với lần bảo vệ trước".to_string(),
            detail_vi: "USB này đã từng được bảo vệ nhưng có tệp bị sửa đổi, bị xóa hoặc thêm tệp lạ vào sau đó. Hệ thống từ chối ghi đè dấu bảo vệ mới để tránh xác nhận nhầm dữ liệu đã bị thay đổi; hãy bấm \"Quét & Làm sạch\" hoặc \"Lấy tài liệu sạch\" để kiểm tra trước."
                .to_string(),
            scan_before,
            clean: None,
            seal: None,
        });
    }

    let clean = if scan_before.verdict != ScanVerdict::Clean {
        let report = clean_usb(mount_path, Some(&kp.verifying_key_hex))
            .map_err(|msg| map_vault_err(msg, StageId::ProvisionStructure))?;
        Some(report)
    } else {
        None
    };

    let threats_cleaned = clean.as_ref().map(|c| c.quarantined_count).unwrap_or(0);
    let unhidden_count = clean.as_ref().map(|c| c.unhidden_count).unwrap_or(0);

    let effective_label = label
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("USB_ANTOAN");

    let first_seal = seal_usb(mount_path, &kp.signing_key_hex, effective_label, false)
        .map_err(|msg| map_vault_err(msg, StageId::SignManifestAndBitLocker))?;

    let final_seal = if first_seal.sealed {
        first_seal
    } else {
        // Refuse force-seal if ANY Critical OR non-disarmable High finding remains
        // (e.g. PdfActiveContent, DangerousScript, MaliciousShortcutLnk, ExecutableBinary, OLE2/RTF)!
        let has_unacceptable_remaining = first_seal.threats_found.iter().any(|f| {
            f.severity == ThreatSeverity::Critical
                || (f.severity == ThreatSeverity::High && !f.disarmable_ooxml)
        });
        if !has_unacceptable_remaining {
            seal_usb(mount_path, &kp.signing_key_hex, effective_label, true)
                .map_err(|msg| map_vault_err(msg, StageId::SignManifestAndBitLocker))?
        } else {
            first_seal
        }
    };

    if !final_seal.sealed {
        let remaining_count = final_seal.threats_found.len();
        let headline_vi = "USB cần được kiểm tra thêm trước khi bảo vệ".to_string();
        let detail_vi = format!(
            "Vẫn còn {} tệp nguy hiểm mức cao hoặc chưa thể tự dọn sạch. Hãy kiểm tra lại ổ USB hoặc dùng \"Lấy tài liệu sạch\" để sao chép tài liệu an toàn về máy.",
            remaining_count
        );
        return Ok(OneClickProtectReport {
            mount_path: mount_str,
            status: "NEEDS_ATTENTION".to_string(),
            files_protected: 0,
            threats_cleaned,
            unhidden_count,
            headline_vi,
            detail_vi,
            scan_before,
            clean,
            seal: Some(final_seal),
        });
    }

    let files_protected = final_seal.files_sealed;
    let residual_warnings = final_seal.threats_found.len();
    let did_clean = threats_cleaned > 0 || unhidden_count > 0;

    let (status, headline_vi, detail_vi) = if did_clean {
        let mut parts: Vec<String> = Vec::new();
        if threats_cleaned > 0 {
            parts.push(format!("cách ly an toàn {} tệp nguy hiểm", threats_cleaned));
        }
        if unhidden_count > 0 {
            parts.push(format!("hiện lại {} mục bị virus ẩn", unhidden_count));
        }
        let mut detail = format!(
            "Đã {} và bảo vệ xong {} tệp trên USB.",
            parts.join(", "),
            files_protected
        );
        if residual_warnings > 0 {
            detail.push_str(&format!(
                " Lưu ý: có {} tài liệu chứa lệnh tự chạy ẩn — khi mở trên máy tính, hãy dùng \"Lấy tài liệu sạch\" để tự động gỡ bỏ.",
                residual_warnings
            ));
        } else {
            detail.push_str(
                " Lần sau cắm vào máy khác, USB An Toàn sẽ tự phát hiện ngay nếu có tệp lạ hoặc virus xâm nhập.",
            );
        }
        (
            "CLEANED_AND_PROTECTED".to_string(),
            "Đã dọn sạch mối nguy và bảo vệ USB an toàn!".to_string(),
            detail,
        )
    } else if residual_warnings > 0 {
        (
            "PROTECTED".to_string(),
            "USB đã được bảo vệ (có tài liệu cần lưu ý)".to_string(),
            format!(
                "Đã bảo vệ {} tệp trên USB. Có {} tài liệu chứa lệnh tự chạy ẩn — khi chép sang máy tính, hãy bấm \"Lấy tài liệu sạch\" để tự động gỡ bỏ trước khi mở.",
                files_protected, residual_warnings
            ),
        )
    } else {
        (
            "PROTECTED".to_string(),
            "USB đã được bảo vệ an toàn!".to_string(),
            format!(
                "Đã bảo vệ {} tệp trên USB. Lần sau cắm vào máy khác, USB An Toàn sẽ tự phát hiện ngay nếu có virus hoặc tệp lạ xâm nhập.",
                files_protected
            ),
        )
    };

    Ok(OneClickProtectReport {
        mount_path: mount_str,
        status,
        files_protected,
        threats_cleaned,
        unhidden_count,
        headline_vi,
        detail_vi,
        scan_before,
        clean,
        seal: Some(final_seal),
    })
}

/// 1-Click "Quét & Làm sạch USB":
/// 1. Scans USB (auto-loading personal verifying key if present).
/// 2. If Clean -> returns immediately without writing a single byte.
/// 3. If Suspicious/Infected/Tampered -> automatically calls `clean_usb` to quarantine threats
///    and unhide hidden folders/files (or gracefully returns `STILL_NEEDS_ATTENTION` if USB is Read-Only).
pub fn oneclick_scan_and_clean(
    mount_path: &Path,
    key_dir: Option<&Path>,
) -> Result<OneClickCleanReport, CoreError> {
    ensure_mount_dir(mount_path)
        .map_err(|msg| map_vault_err(msg, StageId::InputValidation))?;

    let vk_hex = load_existing_personal_verifying_key(key_dir);
    let scan = scan_usb(mount_path, vk_hex.as_deref())
        .map_err(|msg| map_vault_err(msg, StageId::ProvisionStructure))?;

    let mount_str = mount_path.display().to_string();

    if scan.verdict == ScanVerdict::Clean {
        let total_scanned = scan.total_files_scanned;
        return Ok(OneClickCleanReport {
            mount_path: mount_str,
            status: "CLEAN".to_string(),
            threats_found: 0,
            threats_cleaned: 0,
            unhidden_count: 0,
            headline_vi: "USB hoàn toàn sạch và an toàn!".to_string(),
            detail_vi: format!(
                "Đã kiểm tra {} tệp trên USB, không phát hiện virus hay dấu hiệu bất thường nào.",
                total_scanned
            ),
            friendly_findings: Vec::new(),
            scan,
            clean: None,
        });
    }

    let threats_found = scan.findings.len();
    let mut friendly_findings: Vec<String> = Vec::with_capacity(threats_found);
    for finding in &scan.findings {
        let line = format_friendly_finding_vi(finding);
        if !friendly_findings.contains(&line) {
            friendly_findings.push(line);
        }
    }

    let clean_report = match clean_usb(mount_path, vk_hex.as_deref()) {
        Ok(report) => report,
        Err(msg) => {
            let lower = msg.to_ascii_lowercase();
            let is_ro = lower.contains("read-only")
                || lower.contains("read only")
                || lower.contains("permission denied")
                || lower.contains("access is denied")
                || lower.contains("write protected")
                || lower.contains("chỉ đọc")
                || lower.contains("erofs")
                || lower.contains("eacces");
            if is_ro {
                return Ok(OneClickCleanReport {
                    mount_path: mount_str,
                    status: "STILL_NEEDS_ATTENTION".to_string(),
                    threats_found,
                    threats_cleaned: 0,
                    unhidden_count: 0,
                    headline_vi:
                        "USB đang bật chế độ chỉ đọc — không thể tự dọn tệp trên USB".to_string(),
                    detail_vi: "Phát hiện mối nguy trên USB nhưng ổ đang khóa chống ghi nên không thể di chuyển tệp xấu vào kho cách ly. Hãy bấm \"Lấy tài liệu sạch\" để chép các tài liệu an toàn về máy tính."
                        .to_string(),
                    friendly_findings,
                    scan,
                    clean: None,
                });
            }
            return Err(map_vault_err(msg, StageId::ProvisionStructure));
        }
    };

    let threats_cleaned = clean_report.quarantined_count;
    let unhidden_count = clean_report.unhidden_count;

    let (status, headline_vi, detail_vi) = if clean_report.post_scan_verdict == ScanVerdict::Clean {
        let detail = match (threats_cleaned > 0, unhidden_count > 0) {
            (true, true) => format!(
                "Đã cách ly an toàn {} tệp nguy hiểm vào vùng an toàn và hiện lại {} tệp/thư mục bị virus ẩn. USB hiện đã sạch.",
                threats_cleaned, unhidden_count
            ),
            (true, false) => format!(
                "Đã cách ly an toàn {} tệp nguy hiểm vào vùng an toàn (không xóa vĩnh viễn để bạn có thể khôi phục khi cần). USB hiện đã sạch.",
                threats_cleaned
            ),
            (false, true) => format!(
                "Đã hiện lại {} tệp/thư mục bị virus làm ẩn. USB hiện đã sạch.",
                unhidden_count
            ),
            (false, false) => "Đã xử lý và kiểm tra lại — USB hiện đã sạch.".to_string(),
        };
        (
            "CLEANED".to_string(),
            "Đã dọn sạch mối nguy trên USB!".to_string(),
            detail,
        )
    } else if threats_cleaned > 0 || unhidden_count > 0 {
        let mut cleaned_parts: Vec<String> = Vec::new();
        if threats_cleaned > 0 {
            cleaned_parts.push(format!("cách ly {} tệp nguy hiểm", threats_cleaned));
        }
        if unhidden_count > 0 {
            cleaned_parts.push(format!("hiện lại {} mục bị ẩn", unhidden_count));
        }
        (
            "STILL_NEEDS_ATTENTION".to_string(),
            "Đã dọn mối nguy chính, vẫn còn mục cần lưu ý".to_string(),
            format!(
                "Đã {}, tuy nhiên trên USB vẫn còn tài liệu chứa lệnh tự chạy hoặc thay đổi so với lần bảo vệ trước. Hãy bấm \"Lấy tài liệu sạch\" để chép tài liệu an toàn về máy, hoặc bấm \"Bảo vệ USB này\" nếu các thay đổi là do bạn tự sửa.",
                cleaned_parts.join(" và ")
            ),
        )
    } else {
        (
            "STILL_NEEDS_ATTENTION".to_string(),
            "Phát hiện mục cần lưu ý trên USB".to_string(),
            "Phát hiện tài liệu có lệnh tự chạy ẩn hoặc tệp bị thay đổi so với lần bảo vệ trước (chưa tự xóa để tránh mất dữ liệu của bạn). Hãy bấm \"Lấy tài liệu sạch\" để chép bản sạch về máy, hoặc \"Bảo vệ USB này\" nếu thay đổi là do bạn thực hiện.".to_string(),
        )
    };

    Ok(OneClickCleanReport {
        mount_path: mount_str,
        status,
        threats_found,
        threats_cleaned,
        unhidden_count,
        headline_vi,
        detail_vi,
        friendly_findings,
        scan,
        clean: Some(clean_report),
    })
}

/// 1-Click "Lấy tài liệu sạch về máy":
/// 1. Picks `dest_dir` or `default_safe_copy_dest_dir()`.
/// 2. Runs `safe_copy_from_usb` with `CdrMode::OfficeStructuralDisarm` + `block_pdf_active = true`.
/// 3. Optionally spawns OS file manager (`open_folder = true`) so user immediately sees clean files.
pub fn oneclick_safe_copy(
    source_mount: &Path,
    dest_dir: Option<&Path>,
    key_dir: Option<&Path>,
    open_folder: bool,
) -> Result<OneClickSafeCopyReport, CoreError> {
    ensure_mount_dir(source_mount)
        .map_err(|msg| map_vault_err(msg, StageId::InputValidation))?;

    let target_dir = dest_dir
        .map(Path::to_path_buf)
        .unwrap_or_else(default_safe_copy_dest_dir);

    let options = SafeCopyOptions {
        cdr_mode: CdrMode::OfficeStructuralDisarm,
        block_pdf_active: true,
        verifying_key_hex: load_existing_personal_verifying_key(key_dir),
    };

    let copy = safe_copy_from_usb(source_mount, &target_dir, &options)
        .map_err(|msg| map_vault_err(msg, StageId::ProvisionStructure))?;

    let folder_opened = if open_folder {
        open_folder_in_file_manager(&target_dir).unwrap_or(false)
    } else {
        false
    };

    let copied_count = copy.copied_count;
    let disarmed_count = copy.disarmed_count;
    let blocked_count = copy.blocked_count;
    let total_safe = copied_count + disarmed_count;

    let (headline_vi, detail_vi) = if total_safe == 0 && blocked_count == 0 {
        (
            "Không có tài liệu nào trên USB để sao chép.".to_string(),
            format!("Thư mục đích đã chuẩn bị tại: {}.", copy.dest_dir),
        )
    } else if total_safe == 0 {
        (
            "Đã chặn toàn bộ tệp nguy hiểm trên USB.".to_string(),
            format!(
                "Đã chặn {} tệp nguy hiểm để bảo vệ máy tính của bạn; không có tài liệu an toàn nào được sao chép.",
                blocked_count
            ),
        )
    } else if disarmed_count == 0 && blocked_count == 0 {
        (
            format!("Đã lấy xong {} tài liệu sạch về máy!", copied_count),
            format!(
                "Tất cả {} tài liệu đều an toàn và đã được lưu tại: {}.",
                copied_count, copy.dest_dir
            ),
        )
    } else {
        let mut summary_parts: Vec<String> = Vec::new();
        if copied_count > 0 {
            summary_parts.push(format!("sao chép {} tệp sạch", copied_count));
        }
        if disarmed_count > 0 {
            summary_parts.push(format!(
                "gỡ bỏ lệnh tự chạy ẩn trong {} tài liệu Office",
                disarmed_count
            ));
        }
        if blocked_count > 0 {
            summary_parts.push(format!(
                "chặn {} tệp nguy hiểm không cho vào máy",
                blocked_count
            ));
        }
        (
            format!("Đã lấy xong {} tài liệu an toàn về máy!", total_safe),
            format!(
                "Đã {}. Tài liệu sạch được lưu tại: {}.",
                summary_parts.join(", "),
                copy.dest_dir
            ),
        )
    };

    Ok(OneClickSafeCopyReport {
        source_mount: copy.source_mount.clone(),
        dest_dir: copy.dest_dir.clone(),
        copied_count,
        disarmed_count,
        blocked_count,
        folder_opened,
        headline_vi,
        detail_vi,
        copy,
    })
}

fn resolve_default_desktop_or_home_dir() -> PathBuf {
    #[cfg(windows)]
    {
        use std::ffi::c_void;
        use std::ptr::null_mut;
        use windows_sys::Win32::System::Com::CoTaskMemFree;
        use windows_sys::Win32::UI::Shell::{FOLDERID_Desktop, SHGetKnownFolderPath};

        let mut raw_pwstr: windows_sys::core::PWSTR = null_mut();
        let hr = unsafe { SHGetKnownFolderPath(&FOLDERID_Desktop, 0, null_mut(), &mut raw_pwstr) };
        let kfm_desktop = if hr >= 0 && !raw_pwstr.is_null() {
            let mut len = 0usize;
            while unsafe { *raw_pwstr.add(len) } != 0 {
                len += 1;
            }
            let slice = unsafe { std::slice::from_raw_parts(raw_pwstr, len) };
            Some(PathBuf::from(String::from_utf16_lossy(slice)))
        } else {
            None
        };
        if !raw_pwstr.is_null() {
            unsafe {
                CoTaskMemFree(raw_pwstr as *const c_void);
            }
        }
        if let Some(desktop) = kfm_desktop {
            if desktop.is_dir() {
                return desktop;
            }
        }

        let home = std::env::var_os("USERPROFILE")
            .filter(|v| !v.is_empty())
            .or_else(|| std::env::var_os("HOME").filter(|v| !v.is_empty()))
            .map(PathBuf::from);
        if let Some(ref h) = home {
            let desktop = h.join("Desktop");
            if desktop.is_dir() {
                return desktop;
            }
        }
        if let Some(onedrive) = std::env::var_os("OneDrive").filter(|v| !v.is_empty()) {
            let od_desktop = PathBuf::from(onedrive).join("Desktop");
            if od_desktop.is_dir() {
                return od_desktop;
            }
        }
        if let Some(h) = home {
            if h.is_dir() {
                return h;
            }
        }
        std::env::temp_dir()
    }

    #[cfg(not(windows))]
    {
        #[cfg(target_os = "linux")]
        if let Some(xdg) = std::env::var_os("XDG_DESKTOP_DIR").filter(|v| !v.is_empty()) {
            let p = PathBuf::from(xdg);
            if p.is_dir() {
                return p;
            }
        }

        let home = std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .or_else(|| std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()))
            .map(PathBuf::from);
        if let Some(ref h) = home {
            let desktop = h.join("Desktop");
            if desktop.is_dir() {
                return desktop;
            }
        }
        if let Some(h) = home {
            if h.is_dir() {
                return h;
            }
        }
        std::env::temp_dir()
    }
}

#[cfg(windows)]
fn strip_windows_verbatim_prefix(p: &Path) -> PathBuf {
    let s = p.to_string_lossy();
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        PathBuf::from(format!(r"\\{}", rest))
    } else if let Some(rest) = s.strip_prefix(r"\\?\") {
        PathBuf::from(rest)
    } else {
        p.to_path_buf()
    }
}

fn load_existing_personal_verifying_key(key_dir: Option<&Path>) -> Option<String> {
    let dir = match key_dir {
        Some(d) => d.to_path_buf(),
        None => resolve_personal_key_home()?.join(".usbat"),
    };
    let pub_path = dir.join("personal.pub");
    if reject_symlink_path(&pub_path, "tệp khóa công khai").is_ok() {
        if let Ok(raw) = fs::read_to_string(&pub_path) {
            let trimmed = raw.trim();
            if trimmed.len() == 64 && hex::decode(trimmed).is_ok() {
                return Some(trimmed.to_string());
            }
        }
    }
    let priv_path = dir.join("personal.key");
    if let Ok(raw) = read_private_key_secure(&priv_path) {
        if let Ok(sk) = parse_signing_key(&raw) {
            return Some(hex::encode(sk.verifying_key().to_bytes()));
        }
    }
    None
}

fn sanitize_display_rel_path(rel_path: &str) -> String {
    rel_path
        .chars()
        .filter(|&c| !is_bidi_control_char(c) && !c.is_control())
        .collect()
}

fn format_friendly_finding_vi(finding: &ThreatFinding) -> String {
    let label = friendly_threat_label_vi(finding.kind);
    if finding.kind == ThreatKind::TamperedVaultManifest {
        label.to_string()
    } else {
        let safe_path = sanitize_display_rel_path(&finding.relative_path);
        if safe_path.is_empty() {
            label.to_string()
        } else {
            format!("{}: {}", safe_path, label)
        }
    }
}

fn map_vault_err(msg: String, default_stage: StageId) -> CoreError {
    let lower = msg.to_ascii_lowercase();
    if lower.contains("read-only")
        || lower.contains("permission denied")
        || lower.contains("access is denied")
        || lower.contains("write protected")
        || lower.contains("chỉ đọc")
    {
        CoreError::new(
            ErrorCode::Err06MediaWriteProtected,
            default_stage,
            msg,
            "USB đang ở chế độ chỉ đọc hoặc không có quyền ghi. Hãy tắt khóa chống ghi hoặc dùng chức năng \"Lấy tài liệu sạch\".",
        )
    } else if lower.contains("không tồn tại")
        || lower.contains("không phải là thư mục")
        || lower.contains("nằm trùng hoặc nằm bên trong")
    {
        CoreError::new(
            ErrorCode::Err02InvalidInput,
            StageId::InputValidation,
            msg,
            "Kiểm tra lại ổ USB đã cắm đúng và đường dẫn thư mục hợp lệ.",
        )
    } else {
        CoreError::new(
            ErrorCode::Err10ProvisionIoFailed,
            default_stage,
            msg,
            "Kiểm tra kết nối ổ USB và dung lượng trống rồi thử lại.",
        )
    }
}

fn is_readonly_io_error(err: &io::Error) -> bool {
    if matches!(
        err.kind(),
        io::ErrorKind::PermissionDenied | io::ErrorKind::ReadOnlyFilesystem
    ) {
        return true;
    }
    #[cfg(unix)]
    if let Some(code) = err.raw_os_error() {
        // EROFS (30 on Linux/macOS), EACCES (13), EPERM (1)
        if matches!(code, 1 | 13 | 30) {
            return true;
        }
    }
    #[cfg(windows)]
    if let Some(code) = err.raw_os_error() {
        // ERROR_ACCESS_DENIED (5), ERROR_WRITE_PROTECT (19)
        if matches!(code, 5 | 19) {
            return true;
        }
    }
    false
}

fn ensure_mount_dir(mount_path: &Path) -> Result<(), String> {
    if !mount_path.exists() {
        return Err(format!(
            "Đường dẫn USB '{}' không tồn tại.",
            mount_path.display()
        ));
    }
    if !mount_path.is_dir() {
        return Err(format!(
            "Đường dẫn '{}' không phải là thư mục/ổ đĩa hợp lệ.",
            mount_path.display()
        ));
    }
    Ok(())
}

/// Recursively walk regular files AND subdirectories under `mount_path` without following symlinks,
/// skipping quarantine/system folders and USB An Toàn vault/manifest metadata files.
#[allow(clippy::type_complexity)]
fn walk_usb_entries(
    mount_path: &Path,
) -> Result<(Vec<(String, PathBuf)>, Vec<(String, PathBuf)>), String> {
    let mut files = Vec::new();
    let mut dirs = Vec::new();
    walk_recursive(mount_path, mount_path, &mut files, Some(&mut dirs))?;
    files.sort_by(|a, b| a.0.cmp(&b.0));
    dirs.sort_by(|a, b| a.0.cmp(&b.0));
    Ok((files, dirs))
}

fn walk_recursive(
    root: &Path,
    current: &Path,
    files: &mut Vec<(String, PathBuf)>,
    mut dirs: Option<&mut Vec<(String, PathBuf)>>,
) -> Result<(), String> {
    let entries = fs::read_dir(current)
        .map_err(|e| format!("Không thể duyệt thư mục '{}': {}", current.display(), e))?;

    for entry_res in entries {
        let entry = entry_res
            .map_err(|e| format!("Lỗi đọc mục trong '{}': {}", current.display(), e))?;
        let file_type = entry
            .file_type()
            .map_err(|e| format!("Lỗi đọc loại tệp '{}': {}", entry.path().display(), e))?;

        // Never traverse symlinks or Windows reparse points (prevents symlink escape onto host filesystem)
        if file_type.is_symlink() {
            continue;
        }
        let path = entry.path();
        #[cfg(windows)]
        if let Ok(meta) = fs::symlink_metadata(&path) {
            if is_windows_reparse_point(&meta) {
                continue;
            }
        }
        let rel_path = path
            .strip_prefix(root)
            .map_err(|e| format!("Lỗi chuẩn hóa đường dẫn tương đối: {}", e))?;
        let rel_norm = path_to_forward_slash(rel_path);
        let is_top_level = current == root;

        if file_type.is_dir() {
            if is_top_level
                && SKIPPED_ROOT_DIRS
                    .iter()
                    .any(|&d| rel_norm.eq_ignore_ascii_case(d))
            {
                continue;
            }
            if let Some(ref mut dir_vec) = dirs {
                dir_vec.push((rel_norm, path.clone()));
            }
            walk_recursive(root, &path, files, dirs.as_deref_mut())?;
        } else if file_type.is_file() {
            if is_top_level
                && SKIPPED_ROOT_FILES
                    .iter()
                    .any(|&f| rel_norm.eq_ignore_ascii_case(f))
            {
                continue;
            }
            files.push((rel_norm, path));
        }
    }

    Ok(())
}

fn path_to_forward_slash(path: &Path) -> String {
    path.components()
        .filter_map(|c| match c {
            Component::Normal(os) => Some(os.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/")
}

fn find_ancestor_dir_threat(rel_path: &str) -> Option<String> {
    let mut parts = rel_path.split('/').collect::<Vec<_>>();
    if parts.len() <= 1 {
        return None;
    }
    parts.pop();
    let mut acc = String::new();
    for seg in parts {
        if !acc.is_empty() {
            acc.push('/');
        }
        acc.push_str(seg);
        let dir_findings = inspect_filename(&acc);
        if let Some(blocking) = dir_findings.iter().find(|f| {
            matches!(
                f.kind,
                ThreatKind::DangerousScript
                    | ThreatKind::ExecutableBinary
                    | ThreatKind::MaliciousShortcutLnk
                    | ThreatKind::BidiFilenameSpoof
                    | ThreatKind::DoubleExtensionSpoof
            )
        }) {
            return Some(format!(
                "Tệp nằm trong thư mục/gói thực thi bị cấm '{}': {}",
                acc, blocking.detail_vi
            ));
        }
    }
    None
}

fn open_file_no_follow(abs_path: &Path) -> Result<File, String> {
    reject_symlink_path(abs_path, "tệp")?;
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        opts.custom_flags(unix_o_nofollow_flag());
    }
    #[cfg(windows)]
    {
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = opts
        .open(abs_path)
        .map_err(|e| format!("Không thể mở tệp '{}': {}", abs_path.display(), e))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("Không thể đọc thông tin tệp '{}': {}", abs_path.display(), e))?;
    if meta.file_type().is_symlink() || is_windows_reparse_point(&meta) || !meta.is_file() {
        return Err(format!(
            "Từ chối mở '{}': đối tượng là liên kết tượng trưng (symlink/reparse point) hoặc không phải tệp thường.",
            abs_path.display()
        ));
    }
    Ok(file)
}

fn read_all_from_file(file: &mut File, abs_path: &Path, max_bytes: u64) -> Result<Vec<u8>, String> {
    file.seek(SeekFrom::Start(0))
        .map_err(|e| format!("Không thể đặt lại vị trí đọc '{}': {}", abs_path.display(), e))?;
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("Không thể đọc tệp '{}': {}", abs_path.display(), e))?;
    if (buf.len() as u64) > max_bytes {
        return Err(format!(
            "Tệp '{}' vượt quá giới hạn kích thước đọc toàn phần ({} byte).",
            abs_path.display(),
            max_bytes
        ));
    }
    Ok(buf)
}

fn read_bounded_no_follow(abs_path: &Path, max_bytes: u64) -> Result<Vec<u8>, String> {
    let mut f = open_file_no_follow(abs_path)?;
    read_all_from_file(&mut f, abs_path, max_bytes)
}

fn read_tail_bytes_from_file(
    file: &mut File,
    abs_path: &Path,
    size: u64,
    max_len: usize,
) -> Result<Vec<u8>, String> {
    let start = size.saturating_sub(max_len as u64);
    file.seek(SeekFrom::Start(start))
        .map_err(|e| format!("Không thể đọc cuối tệp '{}': {}", abs_path.display(), e))?;
    let mut buf = Vec::new();
    file.take(max_len as u64)
        .read_to_end(&mut buf)
        .map_err(|e| format!("Không thể đọc phần cuối tệp '{}': {}", abs_path.display(), e))?;
    Ok(buf)
}

fn inspect_large_file_on_disk(
    rel_path: &str,
    abs_path: &Path,
    file: &mut File,
    size: u64,
    header: &[u8],
) -> Result<Vec<ThreatFinding>, String> {
    let path_obj = Path::new(rel_path);
    let ext_lower = path_obj
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .unwrap_or_default();
    let is_zip_ext = ext_lower == "zip";
    let is_ooxml_ext = is_ooxml_extension(path_obj);
    let has_pk = header.starts_with(b"PK\x03\x04") || header.starts_with(b"PK\x05\x06");

    if is_zip_ext || is_ooxml_ext || has_pk {
        let mut findings = Vec::new();
        for f in inspect_file_bytes(rel_path, header) {
            if f.kind != ThreatKind::ZipBombOrEncrypted {
                findings.push(f);
            }
        }
        file.seek(SeekFrom::Start(0))
            .map_err(|e| format!("Không thể đặt lại vị trí đọc '{}': {}", abs_path.display(), e))?;
        let zip_findings = inspect_zip_or_ooxml_reader(rel_path, BufReader::new(&mut *file));
        for zf in zip_findings {
            if !findings
                .iter()
                .any(|existing| existing.kind == zf.kind && existing.severity == zf.severity)
            {
                findings.push(zf);
            }
        }
        return Ok(findings);
    }

    let mut findings = inspect_file_bytes(rel_path, header);

    let is_pdf = ext_lower == "pdf" || header.windows(5).any(|w| w == b"%PDF-");
    let is_svg_ext = ext_lower == "svg";
    let is_ole2_ext = matches!(ext_lower.as_str(), "doc" | "xls" | "ppt" | "dot" | "xlt" | "pot");
    let is_rtf_ext = ext_lower == "rtf";

    let mut saw_ole2_magic = is_ole2_ext || header.starts_with(&OLE2_CFBF_MAGIC);
    let mut saw_rtf_magic = is_rtf_ext || is_rtf_magic(header);

    let mut pdf_findings = Vec::new();
    let mut need_pdf_stream = is_pdf
        && !findings
            .iter()
            .any(|f| f.kind == ThreatKind::PdfActiveContent && f.severity == ThreatSeverity::High);
    if need_pdf_stream {
        let tail = read_tail_bytes_from_file(file, abs_path, size, HEADER_SNIFF_BYTES)?;
        inspect_pdf_bytes(rel_path, &tail, &mut pdf_findings);
        if pdf_findings
            .iter()
            .any(|pf| pf.severity == ThreatSeverity::High)
        {
            need_pdf_stream = false;
        }
    }

    let mut need_svg_stream =
        is_svg_ext && !findings.iter().any(|f| f.kind == ThreatKind::DangerousScript);
    if need_svg_stream {
        let tail = read_tail_bytes_from_file(file, abs_path, size, HEADER_SNIFF_BYTES)?;
        if let Some(hits) = detect_svg_active_scripts(rel_path, &tail) {
            findings.push(ThreatFinding {
                relative_path: rel_path.to_string(),
                kind: ThreatKind::DangerousScript,
                severity: ThreatSeverity::High,
                detail_vi: format!(
                    "Phát hiện mã kịch bản nhúng nguy hiểm ở phần cuối tệp SVG ({}).",
                    hits.join(", ")
                ),
                detected_magic: Some("SVG/Script".to_string()),
                quarantine_recommended: true,
                disarmable_ooxml: false,
            });
            need_svg_stream = false;
        }
    }

    let mut need_office_stream = !findings
        .iter()
        .any(|f| f.kind == ThreatKind::OfficeMacroOrActive);

    if need_pdf_stream || need_svg_stream || need_office_stream {
        file.seek(SeekFrom::Start(0))
            .map_err(|e| format!("Không thể đặt lại vị trí đọc '{}': {}", abs_path.display(), e))?;
        let mut window = Vec::with_capacity(LARGE_STREAM_CHUNK_BYTES + LARGE_STREAM_OVERLAP_BYTES);
        let mut chunk = vec![0u8; LARGE_STREAM_CHUNK_BYTES];
        loop {
            let n = file
                .read(&mut chunk)
                .map_err(|e| format!("Lỗi đọc tệp lớn '{}': {}", abs_path.display(), e))?;
            if n == 0 {
                break;
            }
            window.extend_from_slice(&chunk[..n]);

            if need_pdf_stream {
                inspect_pdf_bytes(rel_path, &window, &mut pdf_findings);
                if pdf_findings
                    .iter()
                    .any(|pf| pf.severity == ThreatSeverity::High)
                {
                    need_pdf_stream = false;
                }
            }

            if need_svg_stream {
                if let Some(hits) = detect_svg_active_scripts(rel_path, &window) {
                    findings.push(ThreatFinding {
                        relative_path: rel_path.to_string(),
                        kind: ThreatKind::DangerousScript,
                        severity: ThreatSeverity::High,
                        detail_vi: format!(
                            "Phát hiện mã kịch bản nhúng nguy hiểm bên trong tệp SVG ({}).",
                            hits.join(", ")
                        ),
                        detected_magic: Some("SVG/Script".to_string()),
                        quarantine_recommended: true,
                        disarmable_ooxml: false,
                    });
                    need_svg_stream = false;
                }
            }

            if need_office_stream {
                if !saw_ole2_magic
                    && window.windows(8).any(|w| w == OLE2_CFBF_MAGIC)
                {
                    saw_ole2_magic = true;
                }
                if !saw_rtf_magic
                    && window
                        .windows(5)
                        .any(|w| w.eq_ignore_ascii_case(b"{\\rtf"))
                {
                    saw_rtf_magic = true;
                }

                if saw_ole2_magic {
                    if let Some(vba_hit) = scan_ole2_vba_markers_in_slice(&window) {
                        findings.push(ThreatFinding {
                            relative_path: rel_path.to_string(),
                            kind: ThreatKind::OfficeMacroOrActive,
                            severity: ThreatSeverity::High,
                            detail_vi: format!(
                                "Phát hiện Macro VBA bên trong tài liệu/khối nhúng OLE2 CFBF ({}) — không thể tước tự động, cần chặn hoặc kiểm tra kỹ.",
                                vba_hit
                            ),
                            detected_magic: Some("OLE2/VBA".to_string()),
                            quarantine_recommended: false,
                            disarmable_ooxml: false,
                        });
                        need_office_stream = false;
                    }
                }
                if need_office_stream && saw_rtf_magic {
                    if let Some(rtf_hits) = scan_rtf_active_controls_in_slice(&window) {
                        findings.push(ThreatFinding {
                            relative_path: rel_path.to_string(),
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
                        need_office_stream = false;
                    }
                }
            }

            if !need_pdf_stream && !need_svg_stream && !need_office_stream {
                break;
            }
            if window.len() > LARGE_STREAM_OVERLAP_BYTES {
                let keep_from = window.len() - LARGE_STREAM_OVERLAP_BYTES;
                window.drain(..keep_from);
            }
        }
    }

    for pf in pdf_findings {
        if pf.severity == ThreatSeverity::High {
            findings.retain(|f| f.kind != ThreatKind::PdfActiveContent);
            findings.push(pf);
            break;
        } else if !findings.iter().any(|f| f.kind == ThreatKind::PdfActiveContent) {
            findings.push(pf);
        }
    }

    Ok(findings)
}

type InspectForCopyResult = (Option<Vec<u8>>, Vec<u8>, Vec<ThreatFinding>, Option<File>);

fn inspect_file_for_copy(rel_path: &str, abs_path: &Path) -> Result<InspectForCopyResult, String> {
    let mut file = open_file_no_follow(abs_path)?;
    let meta = file
        .metadata()
        .map_err(|e| format!("Không thể đọc siêu dữ liệu '{}': {}", abs_path.display(), e))?;
    let size = meta.len();

    if size <= MAX_FULL_INSPECT_BYTES {
        let bytes = read_all_from_file(&mut file, abs_path, MAX_FULL_INSPECT_BYTES)?;
        let header = bytes[..bytes.len().min(HEADER_SNIFF_BYTES)].to_vec();
        let findings = inspect_file_bytes(rel_path, &bytes);
        Ok((Some(bytes), header, findings, None))
    } else {
        let header = read_header_bytes_from_file(&mut file, abs_path, HEADER_SNIFF_BYTES)?;
        let findings = inspect_large_file_on_disk(rel_path, abs_path, &mut file, size, &header)?;
        file.seek(SeekFrom::Start(0))
            .map_err(|e| format!("Không thể đặt lại vị trí đọc '{}': {}", abs_path.display(), e))?;
        Ok((None, header, findings, Some(file)))
    }
}

fn inspect_and_hash_file(
    rel_path: &str,
    abs_path: &Path,
) -> Result<(String, u64, Vec<ThreatFinding>), String> {
    let mut file = open_file_no_follow(abs_path)?;
    let meta = file
        .metadata()
        .map_err(|e| format!("Không thể đọc siêu dữ liệu '{}': {}", abs_path.display(), e))?;
    let size = meta.len();

    if size <= MAX_FULL_INSPECT_BYTES {
        let bytes = read_all_from_file(&mut file, abs_path, MAX_FULL_INSPECT_BYTES)?;
        let digest = sha256_hex(&bytes);
        let findings = inspect_file_bytes(rel_path, &bytes);
        Ok((digest, bytes.len() as u64, findings))
    } else {
        let (digest, actual_size) = hash_file_streaming_from_handle(&mut file, abs_path)?;
        let header = read_header_bytes_from_file(&mut file, abs_path, HEADER_SNIFF_BYTES)?;
        let findings =
            inspect_large_file_on_disk(rel_path, abs_path, &mut file, actual_size, &header)?;
        Ok((digest, actual_size, findings))
    }
}

fn read_header_bytes_from_file(
    file: &mut File,
    abs_path: &Path,
    max_len: usize,
) -> Result<Vec<u8>, String> {
    file.seek(SeekFrom::Start(0))
        .map_err(|e| format!("Không thể đặt lại vị trí đọc '{}': {}", abs_path.display(), e))?;
    let mut buf = Vec::with_capacity(max_len);
    file.take(max_len as u64)
        .read_to_end(&mut buf)
        .map_err(|e| format!("Không thể đọc phần đầu tệp '{}': {}", abs_path.display(), e))?;
    Ok(buf)
}

fn read_header_bytes(abs_path: &Path, max_len: usize) -> Result<Vec<u8>, String> {
    let mut f = open_file_no_follow(abs_path)?;
    read_header_bytes_from_file(&mut f, abs_path, max_len)
}

fn hash_file_streaming_from_handle(file: &mut File, abs_path: &Path) -> Result<(String, u64), String> {
    file.seek(SeekFrom::Start(0))
        .map_err(|e| format!("Không thể đặt lại vị trí đọc '{}': {}", abs_path.display(), e))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("Lỗi đọc tệp '{}': {}", abs_path.display(), e))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total = total.saturating_add(n as u64);
    }
    Ok((hex::encode(hasher.finalize()), total))
}

fn hash_file_streaming(abs_path: &Path) -> Result<(String, u64), String> {
    let mut file = open_file_no_follow(abs_path)?;
    hash_file_streaming_from_handle(&mut file, abs_path)
}

fn collect_bundle_entries_sorted(
    root: &Path,
    current: &Path,
    entries: &mut Vec<(String, bool, PathBuf)>,
) -> Result<(), String> {
    let rd = fs::read_dir(current)
        .map_err(|e| format!("Không thể duyệt thư mục gói '{}': {}", current.display(), e))?;
    for entry_res in rd {
        let entry = entry_res
            .map_err(|e| format!("Lỗi đọc mục trong '{}': {}", current.display(), e))?;
        let ft = entry
            .file_type()
            .map_err(|e| format!("Lỗi đọc loại tệp '{}': {}", entry.path().display(), e))?;
        if ft.is_symlink() {
            continue;
        }
        let path = entry.path();
        let rel = path
            .strip_prefix(root)
            .map_err(|e| format!("Lỗi chuẩn hóa đường dẫn tương đối: {}", e))?;
        let rel_norm = path_to_forward_slash(rel);
        if ft.is_dir() {
            entries.push((rel_norm, true, path.clone()));
            collect_bundle_entries_sorted(root, &path, entries)?;
        } else if ft.is_file() {
            entries.push((rel_norm, false, path));
        }
    }
    Ok(())
}

fn hash_dir_bundle_streaming(dir: &Path) -> Result<(String, u64), String> {
    let meta = fs::symlink_metadata(dir)
        .map_err(|e| format!("Không thể đọc siêu dữ liệu '{}': {}", dir.display(), e))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(format!(
            "Đường dẫn '{}' là symlink hoặc không phải thư mục hợp lệ.",
            dir.display()
        ));
    }

    let mut entries = Vec::new();
    collect_bundle_entries_sorted(dir, dir, &mut entries)?;
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    let mut hasher = Sha256::new();
    let mut total_bytes: u64 = 0;
    for (rel, is_dir, abs_path) in entries {
        if is_dir {
            hasher.update(format!("D:{}\n", rel).as_bytes());
        } else {
            let (digest, size) = hash_file_streaming(&abs_path)?;
            hasher.update(format!("F:{}:{}:{}\n", rel, size, digest).as_bytes());
            total_bytes = total_bytes.saturating_add(size);
        }
    }
    Ok((hex::encode(hasher.finalize()), total_bytes))
}

fn write_file_verified(path: &Path, bytes: &[u8]) -> Result<(), String> {
    reject_symlink_path(path, "tệp chứng thực")?;
    let mut file = File::create(path)
        .map_err(|e| format!("Không thể tạo tệp '{}': {}", path.display(), e))?;
    file.write_all(bytes)
        .and_then(|_| file.sync_all())
        .map_err(|e| format!("Không thể ghi tệp '{}': {}", path.display(), e))?;
    drop(file);

    let readback = fs::read(path)
        .map_err(|e| format!("Lỗi đọc kiểm chứng lại '{}': {}", path.display(), e))?;
    if readback != bytes {
        return Err(format!(
            "Dữ liệu ghi vào '{}' không khớp khi kiểm chứng read-back.",
            path.display()
        ));
    }
    Ok(())
}

fn validate_safe_rel_path(rel_path: &str) -> Result<(), String> {
    const WINDOWS_RESERVED_DEVICE_STEMS: &[&str] = &[
        "CON",
        "PRN",
        "AUX",
        "NUL",
        "CLOCK$",
        "COM1",
        "COM2",
        "COM3",
        "COM4",
        "COM5",
        "COM6",
        "COM7",
        "COM8",
        "COM9",
        "COM\u{00B9}",
        "COM\u{00B2}",
        "COM\u{00B3}",
        "LPT1",
        "LPT2",
        "LPT3",
        "LPT4",
        "LPT5",
        "LPT6",
        "LPT7",
        "LPT8",
        "LPT9",
        "LPT\u{00B9}",
        "LPT\u{00B2}",
        "LPT\u{00B3}",
    ];

    if rel_path.is_empty() || rel_path.contains('\0') {
        return Err("Đường dẫn tương đối rỗng hoặc chứa ký tự NUL.".to_string());
    }
    if rel_path.chars().any(is_bidi_control_char) {
        return Err("Đường dẫn chứa ký tự Unicode BiDi giả mạo.".to_string());
    }
    if rel_path
        .split('/')
        .any(|s| s.is_empty() || s == "." || s == "..")
    {
        return Err(format!(
            "Đường dẫn '{}' chứa thành phần rỗng hoặc vượt thư mục (Path Traversal).",
            rel_path
        ));
    }

    let mut has_component = false;
    for comp in Path::new(rel_path).components() {
        match comp {
            Component::Normal(os) => {
                has_component = true;
                let seg = os.to_str().ok_or_else(|| {
                    format!("Đường dẫn '{}' chứa chuỗi UTF-8 không hợp lệ.", rel_path)
                })?;
                if seg.is_empty() {
                    return Err("Đường dẫn chứa thành phần rỗng.".to_string());
                }
                if let Some(bad) = seg.chars().find(|&c| {
                    c.is_control()
                        || matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*' | '\\' | '/')
                }) {
                    return Err(format!(
                        "Đường dẫn '{}' chứa ký tự cấm của hệ thống tệp ('{:?}').",
                        rel_path, bad
                    ));
                }
                if seg.ends_with('.') || seg.ends_with(' ') {
                    return Err(format!(
                        "Đường dẫn '{}' kết thúc bằng dấu chấm hoặc khoảng trắng không hợp lệ trên Windows.",
                        rel_path
                    ));
                }
                let raw_stem = seg.split('.').next().unwrap_or(seg);
                let upper_stem = raw_stem
                    .trim_matches(|c: char| c == ' ' || c == '.')
                    .to_ascii_uppercase();
                if WINDOWS_RESERVED_DEVICE_STEMS.contains(&upper_stem.as_str()) {
                    return Err(format!(
                        "Đường dẫn '{}' trùng tên thiết bị bảo lưu của Windows ('{}') — đã chặn.",
                        rel_path, seg
                    ));
                }
            }
            _ => {
                return Err(format!(
                    "Đường dẫn '{}' chứa thành phần vượt thư mục (Path Traversal).",
                    rel_path
                ));
            }
        }
    }
    if !has_component {
        return Err("Đường dẫn tương đối không hợp lệ.".to_string());
    }
    Ok(())
}

fn safe_join_under(base: &Path, rel_path: &str) -> Result<PathBuf, String> {
    let mut out = base.to_path_buf();
    let mut has_component = false;
    for comp in Path::new(rel_path).components() {
        match comp {
            Component::Normal(seg) => {
                out.push(seg);
                has_component = true;
            }
            _ => {
                return Err(format!(
                    "Đường dẫn '{}' không an toàn (Path Traversal).",
                    rel_path
                ));
            }
        }
    }
    if !has_component {
        return Err("Đường dẫn tương đối không hợp lệ.".to_string());
    }
    Ok(out)
}

fn sanitize_quarantine_stem(rel_path: &str) -> String {
    let base = rel_path.rsplit(['/', '\\']).next().unwrap_or(rel_path);
    // Strip the final extension completely so quarantined files can NEVER be launched by double-click
    let without_last_ext = match base.rsplit_once('.') {
        Some((stem, _)) if !stem.is_empty() => stem,
        _ => base,
    };
    let mut cleaned = String::with_capacity(without_last_ext.len());
    for ch in without_last_ext.chars() {
        if is_bidi_control_char(ch) {
            continue;
        }
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            cleaned.push(ch);
        } else {
            cleaned.push('_');
        }
    }
    let trimmed = cleaned.trim_matches('_');
    if trimmed.is_empty() {
        "threat".to_string()
    } else {
        trimmed.chars().take(64).collect()
    }
}

fn move_file_safely(src: &Path, dst: &Path) -> io::Result<()> {
    match fs::rename(src, dst) {
        Ok(()) => Ok(()),
        Err(_) => {
            let mut reader = open_file_no_follow(src)
                .map_err(|msg| io::Error::new(io::ErrorKind::InvalidInput, msg))?;
            let mut writer = open_clean_output_file_new_raw(dst)?;
            if let Err(err) = io::copy(&mut reader, &mut writer).and_then(|_| writer.sync_all()) {
                drop(writer);
                let _ = fs::remove_file(dst);
                return Err(err);
            }
            drop(writer);
            drop(reader);
            fs::remove_file(src)?;
            Ok(())
        }
    }
}

fn move_dir_safely(src: &Path, dst: &Path) -> io::Result<()> {
    match fs::rename(src, dst) {
        Ok(()) => Ok(()),
        Err(_) => {
            copy_dir_no_symlinks(src, dst)?;
            fs::remove_dir_all(src)?;
            Ok(())
        }
    }
}

fn copy_dir_no_symlinks(src: &Path, dst: &Path) -> io::Result<()> {
    fs::create_dir_all(dst)?;
    for entry_res in fs::read_dir(src)? {
        let entry = entry_res?;
        let s_path = entry.path();
        let meta = fs::symlink_metadata(&s_path)?;
        let ft = meta.file_type();
        if ft.is_symlink() || is_windows_reparse_point(&meta) {
            continue;
        }
        let d_path = dst.join(entry.file_name());
        if ft.is_dir() {
            copy_dir_no_symlinks(&s_path, &d_path)?;
        } else if ft.is_file() {
            let mut reader = open_file_no_follow(&s_path)
                .map_err(|msg| io::Error::new(io::ErrorKind::InvalidInput, msg))?;
            let mut writer = open_clean_output_file_new_raw(&d_path)?;
            if let Err(err) = io::copy(&mut reader, &mut writer).and_then(|_| writer.sync_all()) {
                drop(writer);
                let _ = fs::remove_file(&d_path);
                return Err(err);
            }
        }
    }
    Ok(())
}

fn disarm_quarantined_dir_permissions(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry_res in entries {
        let Ok(entry) = entry_res else {
            continue;
        };
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let path = entry.path();
        if ft.is_dir() {
            disarm_quarantined_dir_permissions(&path);
        } else if ft.is_file() {
            #[cfg(unix)]
            {
                let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o400));
            }
            #[cfg(windows)]
            {
                let _ = set_windows_readonly_attribute(&path);
            }
        }
    }
    #[cfg(unix)]
    {
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
}

fn remap_rel_filename<F>(rel_path: &str, mapper: F) -> String
where
    F: FnOnce(&str) -> String,
{
    match rel_path.rsplit_once('/') {
        Some((dir, fname)) => format!("{}/{}", dir, mapper(fname)),
        None => mapper(rel_path),
    }
}

/// Ensure every directory segment along `dest_rel` under `dest_dir` is a real non-symlink directory,
/// verify `canon_parent` stays inside `canon_dest_dir`, and verify final destination path is not a symlink.
fn prepare_clean_dest_parent(dest_dir: &Path, dest_rel: &str) -> Result<PathBuf, String> {
    let dest_abs = safe_join_under(dest_dir, dest_rel)?;
    let segments: Vec<&str> = dest_rel.split('/').collect();
    let mut cur = dest_dir.to_path_buf();
    for seg in &segments[..segments.len().saturating_sub(1)] {
        cur.push(seg);
        if let Ok(meta) = fs::symlink_metadata(&cur) {
            if meta.file_type().is_symlink() || is_windows_reparse_point(&meta) || !meta.is_dir() {
                return Err(format!(
                    "Thư mục đích trung gian '{}' là liên kết tượng trưng (symlink/reparse point) hoặc không hợp lệ — đã chặn.",
                    cur.display()
                ));
            }
        } else {
            fs::create_dir(&cur)
                .map_err(|e| format!("Không thể tạo thư mục '{}': {}", cur.display(), e))?;
        }
    }

    reject_symlink_path(&dest_abs, "tệp đích")?;

    let canon_root = fs::canonicalize(dest_dir).map_err(|e| {
        format!(
            "Không thể chuẩn hóa thư mục đích '{}': {}",
            dest_dir.display(),
            e
        )
    })?;
    let parent = dest_abs
        .parent()
        .ok_or_else(|| "Không xác định được thư mục cha của tệp đích.".to_string())?;
    let canon_parent = fs::canonicalize(parent).map_err(|e| {
        format!(
            "Không thể chuẩn hóa thư mục cha '{}': {}",
            parent.display(),
            e
        )
    })?;
    if canon_parent != canon_root && !canon_parent.starts_with(&canon_root) {
        return Err(format!(
            "Đường dẫn đích '{}' sau chuẩn hóa thoát ra ngoài thư mục đích.",
            dest_rel
        ));
    }

    Ok(dest_abs)
}

fn append_copy_collision_suffix(rel_path: &str, counter: usize) -> String {
    let (dir_prefix, file_name) = match rel_path.rsplit_once('/') {
        Some((dir, fname)) => (Some(dir), fname),
        None => (None, rel_path),
    };

    let new_fname = match file_name.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() && !ext.is_empty() => {
            format!("{}_{}.{}", stem, counter, ext)
        }
        _ => format!("{}_{}", file_name, counter),
    };

    match dir_prefix {
        Some(dir) => format!("{}/{}", dir, new_fname),
        None => new_fname,
    }
}

fn open_clean_output_file_new_raw(dest_abs: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        opts.mode(0o644).custom_flags(unix_o_nofollow_flag());
    }
    opts.open(dest_abs)
}

fn write_clean_output_bytes(
    dest_dir: &Path,
    dest_rel: &str,
    bytes: &[u8],
) -> Result<String, String> {
    for counter in 1..=10_000usize {
        let candidate_rel = if counter == 1 {
            dest_rel.to_string()
        } else {
            append_copy_collision_suffix(dest_rel, counter)
        };
        let dest_abs = prepare_clean_dest_parent(dest_dir, &candidate_rel)?;
        if let Ok(meta) = fs::symlink_metadata(&dest_abs) {
            if meta.file_type().is_symlink() || is_windows_reparse_point(&meta) {
                return Err(format!(
                    "Từ chối ghi '{}': đích là liên kết tượng trưng (symlink) không an toàn.",
                    dest_abs.display()
                ));
            }
            continue;
        }
        match open_clean_output_file_new_raw(&dest_abs) {
            Ok(mut f) => {
                f.write_all(bytes)
                    .and_then(|_| f.sync_all())
                    .map_err(|e| format!("Không thể ghi tệp sạch '{}': {}", dest_abs.display(), e))?;
                #[cfg(unix)]
                {
                    let _ = f.set_permissions(fs::Permissions::from_mode(0o644));
                }
                return Ok(candidate_rel);
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                reject_symlink_path(&dest_abs, "tệp đích")?;
                continue;
            }
            Err(e) => {
                return Err(format!(
                    "Không thể tạo tệp sạch '{}': {}",
                    dest_abs.display(),
                    e
                ));
            }
        }
    }
    Err(format!(
        "Quá nhiều tệp trùng tên tại đích cho '{}' (> 10.000 bản).",
        dest_rel
    ))
}

fn copy_clean_file_streaming_from_handle(
    dest_dir: &Path,
    dest_rel: &str,
    reader: &mut File,
) -> Result<String, String> {
    let meta = reader
        .metadata()
        .map_err(|e| format!("Không thể đọc thông tin tệp nguồn '{}': {}", dest_rel, e))?;
    if meta.file_type().is_symlink() || is_windows_reparse_point(&meta) || !meta.is_file() {
        return Err(format!(
            "Từ chối sao chép '{}': nguồn là symlink/reparse point hoặc không phải tệp thường.",
            dest_rel
        ));
    }

    for counter in 1..=10_000usize {
        let candidate_rel = if counter == 1 {
            dest_rel.to_string()
        } else {
            append_copy_collision_suffix(dest_rel, counter)
        };
        let dest_abs = prepare_clean_dest_parent(dest_dir, &candidate_rel)?;
        if let Ok(meta) = fs::symlink_metadata(&dest_abs) {
            if meta.file_type().is_symlink() || is_windows_reparse_point(&meta) {
                return Err(format!(
                    "Từ chối ghi '{}': đích là liên kết tượng trưng (symlink) không an toàn.",
                    dest_abs.display()
                ));
            }
            continue;
        }
        match open_clean_output_file_new_raw(&dest_abs) {
            Ok(mut writer) => {
                let copy_res = (|| -> Result<(), String> {
                    reader
                        .seek(SeekFrom::Start(0))
                        .map_err(|e| format!("Không thể đặt lại vị trí đọc '{}': {}", dest_rel, e))?;
                    io::copy(reader, &mut writer)
                        .map_err(|e| format!("Lỗi sao chép tệp sang '{}': {}", dest_abs.display(), e))?;
                    writer
                        .sync_all()
                        .map_err(|e| format!("Lỗi đồng bộ tệp '{}': {}", dest_abs.display(), e))?;
                    Ok(())
                })();
                if let Err(err) = copy_res {
                    drop(writer);
                    let _ = fs::remove_file(&dest_abs);
                    return Err(err);
                }
                #[cfg(unix)]
                {
                    let _ = writer.set_permissions(fs::Permissions::from_mode(0o644));
                }
                return Ok(candidate_rel);
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                reject_symlink_path(&dest_abs, "tệp đích")?;
                continue;
            }
            Err(e) => {
                return Err(format!(
                    "Không thể tạo tệp sạch '{}': {}",
                    dest_abs.display(),
                    e
                ));
            }
        }
    }
    Err(format!(
        "Quá nhiều tệp trùng tên tại đích cho '{}' (> 10.000 bản).",
        dest_rel
    ))
}

fn copy_clean_file_streaming(
    dest_dir: &Path,
    dest_rel: &str,
    src: &Path,
) -> Result<String, String> {
    let mut reader = open_file_no_follow(src)?;
    copy_clean_file_streaming_from_handle(dest_dir, dest_rel, &mut reader)
}

fn prepare_collision_safe_clean_dest(
    dest_dir: &Path,
    dest_rel: &str,
) -> Result<(String, PathBuf), String> {
    for counter in 1..=10_000usize {
        let candidate_rel = if counter == 1 {
            dest_rel.to_string()
        } else {
            append_copy_collision_suffix(dest_rel, counter)
        };
        let dest_abs = prepare_clean_dest_parent(dest_dir, &candidate_rel)?;
        match fs::symlink_metadata(&dest_abs) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(format!(
                        "Từ chối ghi '{}': đích là liên kết tượng trưng (symlink) không an toàn.",
                        dest_abs.display()
                    ));
                }
                continue;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Ok((candidate_rel, dest_abs));
            }
            Err(e) => {
                return Err(format!(
                    "Không thể kiểm tra đường dẫn đích '{}': {}",
                    dest_abs.display(),
                    e
                ));
            }
        }
    }
    Err(format!(
        "Quá nhiều tệp trùng tên tại đích cho '{}' (> 10.000 bản).",
        dest_rel
    ))
}

/// Invoke local `dangerzone-cli` directly as a subprocess (ZERO shell invocation)
/// with canonicalized paths to prevent option/argument injection.
fn run_dangerzone_subprocess(src: &Path, dst_pdf: &Path) -> Result<(), String> {
    if let Some(parent) = dst_pdf.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Không thể tạo thư mục đích Dangerzone: {}", e))?;
    }
    let canon_src = fs::canonicalize(src)
        .map_err(|e| format!("Không thể chuẩn hóa đường dẫn nguồn '{}': {}", src.display(), e))?;

    let output = Command::new("dangerzone-cli")
        .arg("--output-filename")
        .arg(dst_pdf)
        .arg(&canon_src)
        .output()
        .map_err(|e| {
            format!(
                "Không tìm thấy hoặc không chạy được 'dangerzone-cli' (hãy cài Dangerzone hoặc dùng --cdr office): {}",
                e
            )
        })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "dangerzone-cli trả về mã lỗi {:?}: {}",
            output.status.code(),
            stderr.trim()
        ));
    }
    if !dst_pdf.exists() {
        return Err("dangerzone-cli hoàn tất nhưng không tạo tệp PDF đầu ra.".to_string());
    }
    Ok(())
}

fn detect_fs_hint(mount_path: &Path) -> String {
    #[cfg(windows)]
    {
        detect_windows_fs_hint(mount_path)
    }
    #[cfg(target_os = "linux")]
    {
        detect_linux_fs_hint(mount_path)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = mount_path;
        "unknown".to_string()
    }
}

#[cfg(target_os = "linux")]
fn detect_linux_fs_hint(mount_path: &Path) -> String {
    let Ok(canon) = fs::canonicalize(mount_path) else {
        return "unknown".to_string();
    };
    let Ok(mounts) = fs::read_to_string("/proc/mounts") else {
        return "unknown".to_string();
    };
    let canon_str = canon.to_string_lossy();
    let mut best_len = 0usize;
    let mut best_fs = "unknown";

    for line in mounts.lines() {
        let mut cols = line.split_whitespace();
        let _dev = cols.next();
        let Some(mp) = cols.next() else { continue };
        let Some(fstype) = cols.next() else { continue };
        let mp_unescaped = crate::mount::unescape_proc_mount_field(mp);
        if canon_str.starts_with(&mp_unescaped) && mp_unescaped.len() >= best_len {
            best_len = mp_unescaped.len();
            best_fs = match fstype {
                "exfat" => "exfat",
                "ntfs" | "ntfs3" | "fuseblk" => "ntfs",
                "vfat" | "msdos" | "fat32" => "fat32",
                _ => "unknown",
            };
        }
    }
    best_fs.to_string()
}

#[cfg(windows)]
fn to_wide_null(s: &std::ffi::OsStr) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    s.encode_wide().chain(std::iter::once(0)).collect()
}

#[cfg(windows)]
pub fn apply_windows_owner_only_dacl(path: &Path, is_dir: bool) -> Result<(), String> {
    reject_symlink_path(path, "đối tượng bảo vệ DACL")?;
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, LocalFree, ERROR_SUCCESS, HANDLE, HLOCAL,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        SetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{
        GetSecurityDescriptorDacl, GetTokenInformation, TokenUser, ACL, DACL_SECURITY_INFORMATION,
        PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, TOKEN_QUERY, TOKEN_USER,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    struct HandleGuard(HANDLE);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    let mut token: HANDLE = null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(format!(
            "OpenProcessToken thất bại khi bảo vệ khóa cá nhân (Win32 error {}).",
            unsafe { GetLastError() }
        ));
    }
    let _token_guard = HandleGuard(token);

    let mut ret_len = 0u32;
    let mut buf = vec![0u64; 256 / std::mem::size_of::<u64>()];
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            buf.as_mut_ptr() as *mut c_void,
            (buf.len() * std::mem::size_of::<u64>()) as u32,
            &mut ret_len,
        )
    };
    if ok == 0 {
        return Err(format!(
            "GetTokenInformation(TokenUser) thất bại (Win32 error {}).",
            unsafe { GetLastError() }
        ));
    }
    let token_user = unsafe { std::ptr::read_unaligned(buf.as_ptr() as *const TOKEN_USER) };
    let mut sid_w: windows_sys::core::PWSTR = null_mut();
    if unsafe { ConvertSidToStringSidW(token_user.User.Sid, &mut sid_w) } == 0 || sid_w.is_null() {
        return Err(format!(
            "ConvertSidToStringSidW thất bại (Win32 error {}).",
            unsafe { GetLastError() }
        ));
    }
    let mut sid_len = 0usize;
    while unsafe { *sid_w.add(sid_len) } != 0 {
        sid_len += 1;
    }
    let user_sid = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(sid_w, sid_len) });
    unsafe {
        LocalFree(sid_w as HLOCAL);
    }

    let sddl = if is_dir {
        format!("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{})", user_sid)
    } else {
        format!("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{})", user_sid)
    };
    let sddl_w: Vec<u16> = std::ffi::OsStr::new(&sddl)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut sd_ptr: PSECURITY_DESCRIPTOR = null_mut();
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_w.as_ptr(),
            SDDL_REVISION_1,
            &mut sd_ptr,
            null_mut(),
        )
    } == 0
        || sd_ptr.is_null()
    {
        return Err(format!(
            "ConvertStringSecurityDescriptorToSecurityDescriptorW thất bại (Win32 error {}).",
            unsafe { GetLastError() }
        ));
    }

    let mut dacl_present = 0i32;
    let mut dacl_ptr: *mut ACL = null_mut();
    let mut dacl_defaulted = 0i32;
    let got = unsafe {
        GetSecurityDescriptorDacl(sd_ptr, &mut dacl_present, &mut dacl_ptr, &mut dacl_defaulted)
    };
    if got == 0 || dacl_present == 0 {
        unsafe {
            LocalFree(sd_ptr as HLOCAL);
        }
        return Err("Không trích xuất được DACL bảo vệ khóa cá nhân.".to_string());
    }

    let mut path_w = to_wide_null(path.as_os_str());
    let sec_res = unsafe {
        SetNamedSecurityInfoW(
            path_w.as_mut_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            dacl_ptr,
            null_mut(),
        )
    };
    unsafe {
        LocalFree(sd_ptr as HLOCAL);
    }
    let _ = null::<u16>();

    if sec_res != ERROR_SUCCESS {
        return Err(format!(
            "SetNamedSecurityInfoW thất bại khi thiết lập ACL cho '{}' (Win32 error {}).",
            path.display(),
            sec_res
        ));
    }
    Ok(())
}

#[cfg(windows)]
fn set_windows_readonly_attribute(abs_path: &Path) -> Result<(), String> {
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileAttributesW, SetFileAttributesW, FILE_ATTRIBUTE_READONLY, INVALID_FILE_ATTRIBUTES,
    };

    let wide = to_wide_null(abs_path.as_os_str());
    let attrs = unsafe { GetFileAttributesW(wide.as_ptr()) };
    if attrs == INVALID_FILE_ATTRIBUTES {
        return Err("Không thể đọc thuộc tính tệp Windows.".to_string());
    }
    let ok = unsafe { SetFileAttributesW(wide.as_ptr(), attrs | FILE_ATTRIBUTE_READONLY) };
    if ok == 0 {
        return Err("SetFileAttributesW thất bại khi đặt FILE_ATTRIBUTE_READONLY.".to_string());
    }
    Ok(())
}

#[cfg(windows)]
fn detect_windows_fs_hint(mount_path: &Path) -> String {
    use std::ptr::null_mut;
    use windows_sys::Win32::Storage::FileSystem::GetVolumeInformationW;

    let root = match mount_path.components().next() {
        Some(Component::Prefix(prefix)) => {
            let mut p = PathBuf::from(prefix.as_os_str());
            p.push("\\");
            p
        }
        _ => return "unknown".to_string(),
    };
    let wide_root = to_wide_null(root.as_os_str());
    let mut fs_name = [0u16; 64];
    let ok = unsafe {
        GetVolumeInformationW(
            wide_root.as_ptr(),
            null_mut(),
            0,
            null_mut(),
            null_mut(),
            null_mut(),
            fs_name.as_mut_ptr(),
            fs_name.len() as u32,
        )
    };
    if ok == 0 {
        return "unknown".to_string();
    }
    let end = fs_name
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(fs_name.len());
    let name = String::from_utf16_lossy(&fs_name[..end]).to_ascii_lowercase();
    match name.as_str() {
        "exfat" => "exfat".to_string(),
        "ntfs" => "ntfs".to_string(),
        "fat32" | "fat" => "fat32".to_string(),
        _ => "unknown".to_string(),
    }
}

#[cfg(windows)]
fn is_windows_hidden_user_entry(rel_path: &str, abs_path: &Path) -> bool {
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileAttributesW, FILE_ATTRIBUTE_HIDDEN, INVALID_FILE_ATTRIBUTES,
    };

    // Root AUTORUN.INF and ATTT.ico are intentionally hidden by USB An Toàn
    if !rel_path.contains('/')
        && (rel_path.eq_ignore_ascii_case("autorun.inf")
            || rel_path.eq_ignore_ascii_case("attt.ico"))
    {
        return false;
    }

    let wide = to_wide_null(abs_path.as_os_str());
    let attrs = unsafe { GetFileAttributesW(wide.as_ptr()) };
    attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_HIDDEN) != 0
}

#[cfg(windows)]
fn clear_windows_hidden_system_readonly(abs_path: &Path) -> Result<(), String> {
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileAttributesW, SetFileAttributesW, FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_NORMAL,
        FILE_ATTRIBUTE_READONLY, FILE_ATTRIBUTE_SYSTEM, INVALID_FILE_ATTRIBUTES,
    };

    let wide = to_wide_null(abs_path.as_os_str());
    let attrs = unsafe { GetFileAttributesW(wide.as_ptr()) };
    if attrs == INVALID_FILE_ATTRIBUTES {
        return Err("Không thể đọc thuộc tính tệp Windows.".to_string());
    }
    let mask = FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM | FILE_ATTRIBUTE_READONLY;
    let cleaned = attrs & !mask;
    let final_attrs = if cleaned == 0 {
        FILE_ATTRIBUTE_NORMAL
    } else {
        cleaned
    };
    let ok = unsafe { SetFileAttributesW(wide.as_ptr(), final_attrs) };
    if ok == 0 {
        return Err("SetFileAttributesW thất bại khi gỡ thuộc tính ẩn/chỉ đọc.".to_string());
    }
    Ok(())
}
