# USB An Toàn v3.2.0 — Frozen Interface, UI & Security Contract

> **Scope:** Personal Cross-OS 1-Click Local UI (`usbat-cli ui`), Real-Time USB Auto-Guard (`usbat-cli watch` + Windows `WM_DEVICECHANGE`), Cross-OS Removable USB Auto-Discovery (`mount.rs`), Deep Cross-OS Shield v3.2 (`.zip` inner payload/Zip-Slip, `.url`/`.scf`/`desktop.ini` UNC/NTLM leak, `.svg` script, `.iso`/`.chm`/`.webloc`, `$RECYCLE.BIN` worm trap), and Safe Quarantine Restore (`quarantine` / `restore`).
> **Zero-Bloat Mandate:** ZERO new external crates. Pure Rust std + existing workspace dependencies only (`serde`, `serde_json`, `sha2`, `ed25519-dalek`, `rand`, `hex`, `chrono`, `thiserror`, `clap`, `zip`, `windows-sys`).
> **OPSEC/Brand Rule:** 100% neutral `USB An Toàn` / `USBAnToan` branding. ZERO legacy org/unit strings anywhere.

---

## 1. Version Synchronization (`3.2.0` / `3.2.0.0`)

- `Cargo.toml`: `version = "3.2.0"`
- `crates/usbat-core/src/lib.rs`: `pub const TOOL_VERSION: &str = "3.2.0";` + `pub mod mount;`
- `crates/usbat-cli/assets/cli.rc` & `cli.manifest`: `3.2.0.0`, `"USB An Toan v3.2"`
- `crates/usbat-gui/assets/app.rc` & `app.manifest`: `3.2.0.0`, `"USB An Toan v3.2"`
- `deploy/wix/USBAnToan_v3.wxs`: `Version="3.2.0.0"`, `Name="USB An Toan v3.2"`
- `scripts/verify_pe_hardening.py`, `scripts/docs_release_gate.py`, `scripts/sign_release.ps1`, `scripts/Run-WindowsVHDX-Pilot.ps1`, `.github/workflows/ci-release.yml`: `3.2.0` / `3.2.0.0`

---

## 2. Frozen `usbat-core` Public API Additions (Owned by `deep-shield-mount`)

### 2.1 `usbat_core::mount` (NEW module)

```rust
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MountedUsbInfo {
    pub mount_path: String,        // e.g. "E:\\", "/Volumes/MYUSB", "/media/user/USB"
    pub label: String,             // Volume label or mount folder basename
    pub filesystem: String,        // e.g. "exFAT", "FAT32", "NTFS", "vfat", "apfs", "unknown"
    pub total_bytes: Option<u64>,  // Optional capacity in bytes
    pub free_bytes: Option<u64>,   // Optional free space in bytes
    pub removable: bool,           // True for confirmed removable/external USB
    pub sealed: bool,              // True if usbat-vault.json + usbat-vault.sig exist at root
    pub platform: String,          // "windows" | "macos" | "linux"
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MountDiff {
    pub added: Vec<MountedUsbInfo>,
    pub removed: Vec<MountedUsbInfo>,
}

/// Discover currently mounted removable/external USB paths across Windows, macOS, and Linux
/// without requiring administrator/root privileges. Never returns OS root or internal boot disks.
pub fn discover_mounted_usbs() -> Vec<MountedUsbInfo>;

/// Compute added and removed USB mounts between two snapshots (matched by normalized `mount_path`).
pub fn diff_mounted_usbs(previous: &[MountedUsbInfo], current: &[MountedUsbInfo]) -> MountDiff;

/// Resolve a user-provided optional mount path:
/// - If `Some(path)`, return `Ok(path)`.
/// - If `None` and exactly 1 removable USB is mounted, return `Ok(PathBuf::from(&usbs[0].mount_path))`.
/// - Otherwise return descriptive Vietnamese error explaining how to select a USB path.
pub fn resolve_target_usb_path(explicit: Option<PathBuf>) -> Result<PathBuf, String>;
```

- **Cross-OS implementation rules:**
  - **Linux:** Parse `/proc/mounts` (unescape `\040` spaces etc.), exclude pseudo-FS (`proc`, `sysfs`, `tmpfs`, `devtmpfs`, `overlay`, `squashfs`, `cgroup*`) and OS system paths (`/`, `/boot`, `/home`, `/usr`, `/var`, `/etc`, `/snap`). Check `/sys/block/<parent_block>/removable == "1"` OR `/sys/block/<parent_block>/device` symlink containing `/usb` (using pure Rust `fs::read_to_string` / `fs::read_link`). Include testable pure helper `parse_linux_proc_mounts(...)`.
  - **macOS:** Enumerate `/Volumes/*` skipping symlink pointing to `/` and skipping `"Macintosh HD"` / `"Macintosh HD - Data"` / `"Recovery"` / `"Preboot"` / `"VM"`. Best-effort check via `diskutil info` (checking `External` or `Removable Media` or `Protocol: USB`, falling back safely if `diskutil` unavailable). Include testable pure helper `is_macos_external_volume_info(text: &str) -> bool`.
  - **Windows:** Zero-Admin enumeration using `windows_sys::Win32::Storage::FileSystem::{GetLogicalDriveStringsW, GetDriveTypeW, GetVolumeInformationW, GetDiskFreeSpaceExW}` filtering `DRIVE_REMOVABLE` (`2`). Never requires `SeManageVolumePrivilege` or Admin elevation.

### 2.2 `usbat_core::shield` (Deep Shield v3.2 Additions — Backward Compatible)

Keep all existing `ThreatKind` variants and signatures intact. Add detections into `inspect_file_bytes` (and helper functions):
1. **`.url` / `.scf` / `desktop.ini` / `.webloc` / `.inetloc` NTLM/UNC/Protocol Hijack Inspection:**
   - Detect `\\` UNC paths (`IconFile=\\`, `IconResource=\\`, `URL=file://`, `URL=\\`), `ms-msdt:`, `search-ms:`, `javascript:`, `file:///` inside `.url`, `.scf`, `desktop.ini`, `.webloc`, `.inetloc` → `ThreatKind::MaliciousShortcutLnk` (`Critical` for UNC/ms-msdt/search-ms/javascript, `High` for `.scf` / suspicious `.url`).
2. **Modern MotW-bypass containers & macOS payloads:**
   - Extensions `.iso`, `.img`, `.vhd`, `.vhdx`, `.chm`, `.scpt`, `.applescript`, `.workflow`, `.action` → `ThreatKind::DangerousScript` (`High`).
   - `.svg` files containing `<script`, `javascript:`, `onload=`, `onerror=` (case-insensitive ASCII check) → `ThreatKind::DangerousScript` (`High`).
3. **Pure-Rust `.zip` Inner-Archive Deep Inspection:**
   - For `.zip` files (non-OOXML), inspect entries via `zip::ZipArchive`:
     - Detect Zip-Slip path traversal (`..` segment or leading `/` or drive prefix `C:`) → `ThreatKind::ZipBombOrEncrypted` (`Critical`).
     - Detect hidden executables (extension or first 512 bytes PE/ELF/Mach-O magic), `.lnk`, dangerous scripts, Unicode BiDi (`U+202E`), or double-extension spoofing inside `.zip` entries (bounded to max 256 entries inspected, max 4 KiB header read per entry so zero DoS risk!) → `ThreatKind::ExecutableBinary` (`Critical`) or `ThreatKind::DangerousScript` (`High`).
4. **Worm-Hiding Folder Trap (`$RECYCLE.BIN` / `RECYCLER`):**
   - In `vault.rs`: Do NOT include normal recycle metadata in `seal_usb` manifest, BUT in `scan_usb` inspect files inside root `$RECYCLE.BIN` / `RECYCLER` (up to depth 3, max 200 entries) strictly for executable binaries (PE/ELF/Mach-O), `.lnk`, or dangerous scripts → report as `ThreatKind::ExecutableBinary` / `ThreatKind::DangerousScript` (`Critical`/`High`) so classic USB recycle-bin worms cannot hide there!

### 2.3 `usbat_core::vault` (Safe Quarantine Management Additions)

```rust
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantinedItem {
    pub quarantine_name: String,   // Single filename inside .usbat_quarantine
    pub suggested_restore_name: String, // Original filename without ".quarantined" suffix
    pub size_bytes: u64,
    pub sha256: String,
    pub modified_utc: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreReport {
    pub mount_path: String,
    pub quarantine_name: String,
    pub restored_to: String,       // Relative path restored on USB
    pub detail_vi: String,
}

/// List all files inside `<mount_path>/.usbat_quarantine` (non-recursive, skipping symlinks).
pub fn list_quarantine(mount_path: &Path) -> Result<Vec<QuarantinedItem>, CoreError>;

/// Safely restore a single quarantined file back to `<mount_path>/<dest_rel>` (defaulting to
/// `suggested_restore_name` at USB root or under `dest_rel`). Strictly rejects path traversal,
/// absolute paths, symlinks, and attempts to restore into `.usbat_quarantine`. Never overwrites
/// an existing file (appends `_restored_<n>` if collision occurs).
pub fn restore_from_quarantine(
    mount_path: &Path,
    quarantine_name: &str,
    dest_rel: Option<&str>,
) -> Result<RestoreReport, CoreError>;
```

---

## 3. Frozen `usbat-cli` Commands & Local Web UI Contract (Owned by `cross-os-webui`)

### 3.1 CLI Subcommands (all personal commands run zero-admin)
- Existing commands preserved 100%: `seal [PATH]`, `scan [PATH]`, `clean [PATH]`, `safe-copy <SOURCE> <DEST>`, `selftest-ro [PATH]`, `inspect`, `provision`, `verify`, `keygen`, `audit-verify`.
  - `[PATH]` becomes optional on `seal`, `scan`, `clean`, `selftest-ro`: auto-resolves via `resolve_target_usb_path(path)`.
- New commands:
  - `usbat-cli list-usb [--json]`: Lists auto-detected removable USB mounts across Windows/macOS/Linux.
  - `usbat-cli watch [--interval-ms 1500] [--once] [--auto-clean] [--json]`: Real-time USB Auto-Guard daemon. Automatically scans newly plugged-in USBs read-only and alerts immediately (plus best-effort native desktop notification on macOS/Linux).
  - `usbat-cli quarantine [PATH] [--json]`: Lists quarantined files inside `.usbat_quarantine`.
  - `usbat-cli restore <QUARANTINE_NAME> [PATH] [--dest <REL_PATH>] [--json]`: Restores a specific quarantined file safely.
  - `usbat-cli ui [--port 0] [--no-open] [--smoke-test]`: Starts the hardened loopback-only 1-Click Cross-OS Vietnamese Web Dashboard and opens the user's browser to `http://127.0.0.1:<port>/?token=<64-hex>`.
    - `--smoke-test`: Starts server on `127.0.0.1:0`, runs built-in loopback security & API self-verification (asserts wrong `Host` -> `403`, missing token -> `403`, cross-origin `Origin` -> `403`, valid `GET /api/health` -> `200`, valid `POST /api/seal` + `POST /api/scan` + `POST /api/clean` + `POST /api/quarantine` + `POST /api/restore` + `POST /api/safe-copy` on a temporary sandbox dir), prints JSON PASS summary, and exits `0` cleanly!

### 3.2 Hardened Local Web UI Security Boundary (`ak-security`)
- Bind **strictly** to `127.0.0.1:<port>` (NEVER `0.0.0.0`).
- Generate 32 random bytes (`OsRng`) → 64-char hex session token per run; compare using constant-time byte loop.
- Enforce `Host` header allowlist (`127.0.0.1:<port>` or `localhost:<port>`) on EVERY request → prevents DNS rebinding (`403 Forbidden`).
- Enforce `Origin` check when present (must match `http://127.0.0.1:<port>` or `http://localhost:<port>`) and `X-USBAT-Token` header on ALL `/api/*` endpoints (`403 Forbidden` otherwise).
- Cap HTTP request headers (`16 KiB`) and body (`64 KiB`); apply socket read/write timeouts (`5s`) to prevent slowloris hangs.
- Response security headers on every response:
  - `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'`
  - `X-Content-Type-Options: nosniff`
  - `X-Frame-Options: DENY`
  - `Referrer-Policy: no-referrer`
  - `Cache-Control: no-store`
- **Zero DOM-XSS:** Embedded JS MUST NOT use `innerHTML` with any API/filename/path data; build all rows via `document.createElement` + `.textContent`.

### 3.3 UI Design Brief (`ak-frontend-design`, Product Register)
```text
Register:  Product
Scene:     Personal user plugging an ordinary USB into Windows/macOS/Linux desktop/laptop at home or work, wanting instant calm clarity before opening any file
Direction: Calm Precision Security Console — crisp diagnostic clarity, zero visual noise, immediate red/amber/emerald status hierarchy
Color:     Restrained; light/dark adaptive neutral slate canvas (oklch(0.985 0.004 250) / oklch(0.16 0.01 255)), high-contrast ink, semantic emerald safe / amber warn / crimson threat / indigo action accent <= 10%
Type:      Single system grotesque stack (-apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif) + monospace for hashes/paths; 1.2 scale
Signature: Live Auto-Guard Status Pill + 3-Step Numbered Action Rail (1. Niêm phong -> 2. Quét & Cách ly -> 3. Chép An Toàn) with instant file-level threat cards
Dials:     variance 3, motion 2, density 6
```

---

## 4. Disjoint File Ownership Matrix (Zero Conflicts)

| Worker | Exclusive Files Owned |
| --- | --- |
| `deep-shield-mount` | `crates/usbat-core/src/lib.rs`, `crates/usbat-core/src/mount.rs`, `crates/usbat-core/src/shield.rs`, `crates/usbat-core/src/vault.rs`, `crates/usbat-core/tests/shield_v32_test.rs` |
| `cross-os-webui` | `crates/usbat-cli/Cargo.toml`, `crates/usbat-cli/assets/cli.rc`, `crates/usbat-cli/assets/cli.manifest`, `crates/usbat-cli/src/main.rs`, `crates/usbat-cli/src/webui.rs`, `crates/usbat-cli/src/webui_html.rs`, `crates/usbat-cli/src/watch.rs` |
| `win32-gui-v32` | `crates/usbat-gui/Cargo.toml`, `crates/usbat-gui/assets/app.rc`, `crates/usbat-gui/assets/app.manifest`, `crates/usbat-gui/src/win32_ui.rs`, `crates/usbat-gui/src/formatters.rs` |
| `ci-docs-v32` | `.github/workflows/ci-release.yml`, `deploy/wix/USBAnToan_v3.wxs`, `scripts/verify_pe_hardening.py`, `scripts/docs_release_gate.py`, `scripts/sign_release.ps1`, `scripts/Run-WindowsVHDX-Pilot.ps1`, `docs/HDSD_USB_AnToan_v3.1.md` -> `docs/HDSD_USB_AnToan_v3.2.md`, `docs/SECURITY_BOUNDARY_CONTRACT.md`, `README.md`, `CHANGELOG.md`, `plans/v3-upgrade/QA_CHECKLIST.md` |
