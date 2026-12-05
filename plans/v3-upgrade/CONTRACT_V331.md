# USB An Toàn v3.3.1 — Hardening, Security & Real-World Reliability Contract

> **Scope:** Security, soundness, and cross-OS real-world reliability release (`v3.3.1`). Zero new product bloat; strictly closing every Critical/High audit finding across `usbat-core`, `usbat-cli`, `usbat-gui`, CI/packaging, and policies.
> **Zero-Bloat Rule:** No unverified crates. Only `flate2` and `zeroize` (already resolved in `Cargo.lock`) plus `Win32_System_Console`, `Win32_UI_Shell`, `Win32_System_Com` features in `windows-sys`.
> **Brand/OPSEC Rule:** 100% neutral `USB An Toàn` / `USBAnToan` branding. ZERO legacy org/unit strings anywhere.

---

## 1. Version & PE Metadata Single Source of Truth (`3.3.1` / `3.3.1.0`)

- `Cargo.toml`: `version = "3.3.1"`
- `crates/usbat-core/src/lib.rs`: `pub const TOOL_VERSION: &str = "3.3.1";`
- Windows PE Metadata (`usbat-cli.exe` and `USBAnToan_v3.exe`):
  - `FileVersion`: `3.3.1.0`
  - `ProductVersion`: `3.3.1.0`
  - `ProductName`: `"USB An Toan v3.3"`
  - `CompanyName`: `"USBAnToan"`
  - `requestedExecutionLevel`: **`asInvoker`** on BOTH `usbat-cli.exe` AND `USBAnToan_v3.exe`
- Canonical user guide path: `docs/HDSD_USB_AnToan_v3.3.md` (do NOT rename).

---

## 2. Frozen Cross-Crate Interfaces

### 2.1 `usbat_core::vault` (Backward-Compatible)
Preserve ALL existing `v3.1..v3.3` public structs, enums, and function signatures intact:
- `OneClickProtectReport`, `OneClickCleanReport`, `OneClickSafeCopyReport`
- `oneclick_protect(mount_path: &Path, key_dir: Option<&Path>, label: Option<&str>) -> Result<OneClickProtectReport, CoreError>`
- `oneclick_scan_and_clean(mount_path: &Path, key_dir: Option<&Path>) -> Result<OneClickCleanReport, CoreError>`
- `oneclick_safe_copy(source_mount: &Path, dest_dir: Option<&Path>, key_dir: Option<&Path>, open_folder: bool) -> Result<OneClickSafeCopyReport, CoreError>`
- `list_quarantine(mount_path: &Path) -> Result<Vec<QuarantinedItem>, CoreError>`
- `restore_from_quarantine(mount_path: &Path, quarantine_name: &str, dest_rel: Option<&str>) -> Result<RestoreReport, CoreError>`
- `default_safe_copy_dest_dir() -> PathBuf`
- `open_folder_in_file_manager(dir: &Path) -> Result<bool, CoreError>`
- `friendly_threat_label_vi(kind: ThreatKind) -> &'static str`
- `ensure_personal_keypair`, `seal_usb`, `scan_usb`, `clean_usb`, `safe_copy_from_usb`, `selftest_hardware_ro`

### 2.2 `usbat_core::mount` (Backward-Compatible)
Preserve ALL public structs and functions intact:
- `MountedUsbInfo`, `MountDiff`
- `discover_mounted_usbs() -> Vec<MountedUsbInfo>`
- `diff_mounted_usbs(previous: &[MountedUsbInfo], current: &[MountedUsbInfo]) -> MountDiff`
- `resolve_target_usb_path(explicit: Option<PathBuf>) -> Result<PathBuf, String>`

### 2.3 `usbat_gui` (`USBAnToan_v3.exe`) CLI Flags & Elevation
- `app.manifest`: `requestedExecutionLevel level="asInvoker"`.
- Supports `--watch-bg`: runs headless zero-window Auto-Guard polling `discover_mounted_usbs()` + `scan_usb` + Win32 `Shell_NotifyIconW` balloon alerts with single-instance mutex `Local\USBAnToan_v3_WatchBg`.
- Supports `--elevated-format <DRIVE_LETTER>`: pre-selects `<DRIVE_LETTER>` when launched on demand via `ShellExecuteW("runas", ...)` for NTFS provisioning.

### 2.4 `usbat-cli` Local Web UI Auth & Routes
- Single-use bootstrap nonce (`GET /?boot=<nonce>` -> `303 See Other` `/` setting `Set-Cookie: usbat_session=...; HttpOnly; SameSite=Strict; Path=/`) + `<meta name="usbat-token" content="<csrf>">` (`X-USBAT-Token` + `usbat_session` cookie required on `/api/*`).
- Preserved active routes: `GET /api/health`, `GET /api/usbs`, `POST /api/heartbeat`, `POST /api/shutdown`, `GET /api/autostart`, `POST /api/autostart`, `POST /api/oneclick-protect`, `POST /api/oneclick-clean`, `POST /api/oneclick-copy`, `POST /api/scan`, `POST /api/quarantine`, `POST /api/restore`, `POST /api/selftest-ro`.
- Legacy unused routes removed: `/api/seal`, `/api/clean`, `/api/safe-copy`, `GET /api/quarantine`.

---

## 3. Disjoint Worker File Ownership (`v3.3.1`)

| Worker | Exclusive Files Owned |
| --- | --- |
| `fix-core-v331` | `crates/usbat-core/**` |
| `fix-webui-v331` | `crates/usbat-cli/**` |
| `fix-win32-v331` | `crates/usbat-gui/**` |
| `fix-ci-pack-v331` | `.github/**`, `deploy/**`, `scripts/**`, `docs/**`, `README.md`, `CHANGELOG.md`, `plans/v3-upgrade/QA_CHECKLIST.md` |
