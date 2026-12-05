# USB An Toàn v3.3.0 — Siêu Đơn Giản (1-Click Simple Edition) Contract

> **Product Goal:** Match or beat the dead-simple 1-screen usability of legacy v2.6 ("mở lên → chọn USB → bấm 1 nút → xong") while keeping 100% of v3.2.0 Cross-OS Deep Shield, Ed25519 anti-tamper, NTFS Hardening, and Auto-Guard power cleanly tucked behind an optional collapsed **Nâng cao** panel.
> **Zero-Bloat Mandate:** ZERO new external crates. Pure Rust std + existing workspace dependencies only.
> **OPSEC/Brand Rule:** 100% neutral `USB An Toàn` / `USBAnToan` branding. ZERO legacy org/unit strings anywhere.

---

## 1. Version Synchronization (`3.3.0` / `3.3.0.0`)

- `Cargo.toml`: `version = "3.3.0"`
- `crates/usbat-core/src/lib.rs`: `pub const TOOL_VERSION: &str = "3.3.0";`
- `crates/usbat-cli/assets/cli.rc` & `cli.manifest`: `3.3.0.0`, `"USB An Toan v3.3"`
- `crates/usbat-gui/assets/app.rc` & `app.manifest`: `3.3.0.0`, `"USB An Toan v3.3"`
- `deploy/wix/USBAnToan_v3.wxs`: `Version="3.3.0.0"`, `Name="USB An Toan v3.3"`
- `scripts/verify_pe_hardening.py`, `scripts/docs_release_gate.py`, `scripts/sign_release.ps1`, `scripts/Run-WindowsVHDX-Pilot.ps1`, `.github/workflows/ci-release.yml`: `3.3.0` / `3.3.0.0`

---

## 2. Frozen `usbat-core::vault` One-Click Composite API (Owned by `simple-core-v33`)

Preserve 100% of existing `v3.1.0`/`v3.2.0` APIs unchanged. Add these high-level 1-click workflows & plain-Vietnamese helpers to `crates/usbat-core/src/vault.rs`:

```rust
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OneClickProtectReport {
    pub mount_path: String,
    pub status: String,              // "PROTECTED" | "CLEANED_AND_PROTECTED" | "NEEDS_ATTENTION"
    pub files_protected: usize,
    pub threats_cleaned: usize,
    pub unhidden_count: usize,
    pub headline_vi: String,         // Short everyday Vietnamese headline (no crypto jargon)
    pub detail_vi: String,           // Clear plain-Vietnamese explanation
    pub scan_before: ScanReport,
    pub clean: Option<CleanReport>,
    pub seal: Option<SealReport>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OneClickCleanReport {
    pub mount_path: String,
    pub status: String,              // "CLEAN" | "CLEANED" | "STILL_NEEDS_ATTENTION"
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

/// Everyday Vietnamese label for a threat kind (no technical enum names).
pub fn friendly_threat_label_vi(kind: ThreatKind) -> &'static str;

/// Default clean destination directory on user's Desktop (or Home fallback):
/// `<Desktop>/USBAnToan_TaiLieuSach/<YYYYMMDD_HHMMSS>`.
pub fn default_safe_copy_dest_dir() -> PathBuf;

/// Safely open a local folder in OS file manager without invoking any shell:
/// Windows: `explorer.exe <path>`, macOS: `open <path>`, Linux: `xdg-open <path>`.
/// Returns `Ok(true)` if spawned cleanly, `Ok(false)` if unavailable/headless.
pub fn open_folder_in_file_manager(dir: &Path) -> Result<bool, CoreError>;

/// 1-Click "Bảo vệ USB này":
/// 1. Ensures personal keypair silently (zero user prompts).
/// 2. Scans USB; if threats exist, automatically quarantines & unhides (`clean_usb`).
/// 3. Seals clean files (`seal_usb` with force=true if residual non-critical warning after clean).
/// Returns calm everyday Vietnamese summary.
pub fn oneclick_protect(
    mount_path: &Path,
    key_dir: Option<&Path>,
    label: Option<&str>,
) -> Result<OneClickProtectReport, CoreError>;

/// 1-Click "Quét & Làm sạch USB":
/// 1. Scans USB (auto-loading personal verifying key if present).
/// 2. If Clean -> returns immediately without writing a single byte.
/// 3. If Suspicious/Infected/Tampered -> automatically calls `clean_usb` to quarantine threats
///    and unhide hidden folders/files, returning everyday Vietnamese summary.
pub fn oneclick_scan_and_clean(
    mount_path: &Path,
    key_dir: Option<&Path>,
) -> Result<OneClickCleanReport, CoreError>;

/// 1-Click "Lấy tài liệu sạch về máy":
/// 1. Picks `dest_dir` or `default_safe_copy_dest_dir()`.
/// 2. Runs `safe_copy_from_usb` with `CdrMode::OfficeStructuralDisarm` + `block_pdf_active = true`.
/// 3. Optionally spawns OS file manager (`open_folder = true`) so user immediately sees clean files.
pub fn oneclick_safe_copy(
    source_mount: &Path,
    dest_dir: Option<&Path>,
    key_dir: Option<&Path>,
    open_folder: bool,
) -> Result<OneClickSafeCopyReport, CoreError>;
```

---

## 3. Frozen `usbat-cli` Simple UX, Zero-Arg Double-Click & Autostart (Owned by `simple-webui-v33`)

1. **Zero-Arg Double-Click Launches 1-Click UI Automatically:**
   - In `crates/usbat-cli/src/main.rs`: Make `Cli.command: Option<Commands>`. When `command` is `None` (user double-clicked `usbat-cli.exe` / `USB An Toan.app` / binary), invoke `run_ui(UiArgs::default())` automatically!
   - All existing subcommands remain 100% intact and backward-compatible.
2. **New `autostart` Subcommand & Module (`crates/usbat-cli/src/autostart.rs` — zero extra crates, zero Admin/root):**
   - `usbat-cli autostart status | enable | disable [--json]`
   - Cross-OS user-level startup entries (strictly user-writable paths, pure `std::fs`, testable via injectable base dir):
     - **Windows:** `%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup\USBAnToan_AutoGuard.cmd` (runs `start "" /b "<exe>" watch`)
     - **macOS:** `~/Library/LaunchAgents/vn.usbantoan.guard.plist` (standard LaunchAgent XML running `<exe> watch`)
     - **Linux:** `~/.config/autostart/usb-antoan-guard.desktop` (standard XDG autostart running `<exe> watch`)
3. **Hardened Loopback Web UI (`webui.rs` + `webui_html.rs`):**
   - Preserve ALL v3.2.0 security guarantees (strict `127.0.0.1` bind, 256-bit `OsRng` token, `Host`/`Origin`/`Sec-Fetch-Site` checks, `403`/`413`/`431`, 5 security headers, zero `innerHTML` DOM-XSS, zero external URLs).
   - Add 4 new authenticated API endpoints:
     - `POST /api/oneclick-protect` → calls `oneclick_protect`
     - `POST /api/oneclick-clean` → calls `oneclick_scan_and_clean`
     - `POST /api/oneclick-copy` → calls `oneclick_safe_copy` (accepts optional `open_folder: bool`, defaults `true` in browser UI, `false` in `--smoke-test`!)
     - `GET /api/autostart` & `POST /api/autostart` (`{"enabled": true|false}`) → calls `autostart`
   - Keep existing `/api/seal`, `/api/scan`, `/api/clean`, `/api/safe-copy`, `/api/quarantine`, `/api/restore`, `/api/selftest-ro` intact for Advanced drawer & tests.
   - **Ultra-Clean v2.6-Inspired UI (`webui_html.rs`):**
     - Single centered column (`max-width: 680px`), calm crisp design, readable in 3 seconds:
       1. Compact header (`USB An Toàn v3.3` + Live Auto-Guard status pill + 1 toggle **Tự bật khi khởi động máy**).
       2. **USB Card** (auto-detected removable USBs as big clickable pills showing drive name, size, and plain status badge: **✅ An toàn** / **🔴 Có virus** / **🟡 Chưa bảo vệ**).
       3. **Exactly 3 Primary 1-Click Action Buttons** (large, touch-friendly, plain everyday Vietnamese):
          - **`🛡 Bảo vệ USB này`**
          - **`🧹 Quét & Làm sạch`**
          - **`📂 Lấy tài liệu sạch`**
       4. **1 Plain-Vietnamese Result Box** (big friendly headline + simple bullet list, hiding SHA-256 / Ed25519 / enum jargon).
       5. **Collapsed `<details>` Drawer: `⚙️ Tùy chọn nâng cao`** (closed by default!) holding manual path input, Quarantine list & Restore, Hardware RO Self-Test, custom Safe-Copy folder, and raw technical details.
   - Extend `ui --smoke-test` to ALSO verify `/api/oneclick-protect`, `/api/oneclick-clean`, `/api/oneclick-copy` (`open_folder: false`), and `GET /api/autostart`!

---

## 4. Frozen Windows Native GUI `USBAnToan_v3.exe` Simple-First Layout (Owned by `simple-win32-v33`)

- **Default Compact Simple Mode (`660×470` DIPs — clean like v2.6!):**
  - Header bar (`USB An Toàn v3.3 — Đơn giản, An toàn, 1 Chạm`).
  - **Khu 1 — Chọn USB:** Dropdown ổ USB + nút `Làm mới` + tick `[✓] Tự quét khi cắm USB` + Dòng trạng thái màu dễ hiểu.
  - **Khu 2 — Thao tác 1 chạm (đúng 4 nút rõ nghĩa, không ô nhập liệu phức tạp):**
    1. **`Quét & Làm sạch USB`** (calls `oneclick_scan_and_clean`)
    2. **`Bảo vệ USB này`** (calls `oneclick_protect`)
    3. **`Lấy tài liệu sạch`** (calls `oneclick_safe_copy(..., open_folder=true)` — automatically opens Explorer on the clean folder!)
    4. **`Tạo mới USB An Toàn (Format)`** (1-click v2.6-style NTFS hardening! Auto-uses `USB_ANTOAN` label, auto-generates data dir name, auto-uses personal Ed25519 keypair from `~/.usbat/`, selects `DataOnlyNoExec` + `QuickNtfs`, opens the single safe drive-letter confirmation dialog, and provisions with full Pre-Flight Safety Guard!).
  - **Khu 3 — Tiến trình & Kết quả đơn giản:** Progress bar + plain Vietnamese status box + toggle button **`Tùy chọn nâng cao ▸`** / **`Thu gọn ▾`**.
- **Expanded Advanced Mode (`860×740` DIPs — hidden by default, shown only when user clicks `Tùy chọn nâng cao ▸`):**
  - Reveals Kho Cách Ly / Khôi phục, Profile selector, Zero-Fill option, BitLocker, Organization Ed25519 key pickers, Dry-Run, Verify, Allow-Fixed-USB checkbox, and full diagnostic log.

---

## 5. Frozen Packaging, CI & Docs Scope (Owned by `pack-docs-v33`)

- `.github/workflows/ci-release.yml`:
  - Bump all version gates to `3.3.0` / `3.3.0.0` / `USB An Toan v3.3`.
  - **macOS job:** Package **`USBAnToan_v3.3.0_macOS_arm64.zip`** containing a real double-click **`USB An Toan.app`** bundle (`Contents/Info.plist`, `Contents/MacOS/USBAnToan` executable wrapper running `usbat-cli ui`) alongside raw `usbat-cli-macos-arm64`!
  - **Linux job:** Package **`USBAnToan_v3.3.0_Linux_x64.tar.gz`** containing `usbat-cli`, `Mo_USB_An_Toan.sh` (executable double-click launcher), and `USBAnToan.desktop` alongside raw `usbat-cli-linux-x86_64`!
  - **Windows job:** Keep `USBAnToan_v3.exe`, `usbat-cli.exe`, `USBAnToan_v3.msi`, `USBAnToan_v3.3.0_Windows_x64_PilotBundle.zip`, and run `autostart status --json` + `ui --smoke-test` + live Pilot `G5-08b`/`G5-08d`!
  - **Release job:** Publish all cross-OS binaries & double-click bundles + combined `SHA256SUMS.txt`.
- Docs: Rename `docs/HDSD_USB_AnToan_v3.2.md` → `docs/HDSD_USB_AnToan_v3.3.md` (lead with **30 giây dùng ngay — bấm đúp mở app, chọn USB, bấm 1 nút**!), update `README.md`, `CHANGELOG.md` (`[3.3.0]`), `docs/SECURITY_BOUNDARY_CONTRACT.md`, `plans/v3-upgrade/QA_CHECKLIST.md` (`SC-49`..`SC-54`), `deploy/wix/USBAnToan_v3.wxs`, and `scripts/*`.

---

## 6. Disjoint File Ownership Matrix (Zero Conflicts)

| Worker | Exclusive Files Owned |
| --- | --- |
| `simple-core-v33` | `crates/usbat-core/src/lib.rs`, `crates/usbat-core/src/vault.rs`, `crates/usbat-core/tests/oneclick_v33_test.rs`, `crates/usbat-core/tests/scenarios_test.rs` (only if version assertion) |
| `simple-webui-v33` | `crates/usbat-cli/Cargo.toml`, `crates/usbat-cli/assets/cli.rc`, `crates/usbat-cli/assets/cli.manifest`, `crates/usbat-cli/src/autostart.rs`, `crates/usbat-cli/src/webui_html.rs`, `crates/usbat-cli/src/webui.rs`, `crates/usbat-cli/src/main.rs` |
| `simple-win32-v33` | `crates/usbat-gui/Cargo.toml`, `crates/usbat-gui/assets/app.rc`, `crates/usbat-gui/assets/app.manifest`, `crates/usbat-gui/src/formatters.rs`, `crates/usbat-gui/src/win32_ui.rs` |
| `pack-docs-v33` | `.github/workflows/ci-release.yml`, `deploy/wix/USBAnToan_v3.wxs`, `scripts/verify_pe_hardening.py`, `scripts/docs_release_gate.py`, `scripts/sign_release.ps1`, `scripts/Run-WindowsVHDX-Pilot.ps1`, `docs/HDSD_USB_AnToan_v3.2.md` -> `docs/HDSD_USB_AnToan_v3.3.md`, `docs/SECURITY_BOUNDARY_CONTRACT.md`, `README.md`, `CHANGELOG.md`, `plans/v3-upgrade/QA_CHECKLIST.md` |
