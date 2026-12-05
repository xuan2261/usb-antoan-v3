# Changelog

All notable changes to **USB An Toàn** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/).

## [3.3.1] - 2026-12-05

**Hardening, Security & Real-World Reliability Release** — closes all Critical and High findings across `usbat-core`, `usbat-cli` Local Web UI/Autostart/Auto-Guard, `usbat-gui` Win32 UI, CI/CD double-click packaging, endpoint policies, WiX MSI, and release gates (`v3.3.1` / `3.3.1.0`).

### Security

- **Local Web UI Cookie Auth, Filesystem Scope Boundary & Zero `argv` Token Leak (`crates/usbat-cli/src/webui.rs`, `webui_html.rs`):**
  - Replaced query-string token persistence with single-use 32-byte `OsRng` `boot_nonce` (`30s` TTL): `GET /?boot=<nonce>` consumes the nonce once (replay → `403`), redirects `303` to `/` with `Set-Cookie: usbat_session=...; HttpOnly; SameSite=Strict; Path=/`, and embeds `csrf_token` + per-response random `csp_nonce` (`script-src 'nonce-...'`, `form-action 'none'`). All `/api/*` calls enforce BOTH valid `usbat_session` cookie and matching `X-USBAT-Token`. Browser launch uses a `0600` temporary HTML redirect file cleaned up on exit so secrets never appear in OS `argv`/`ps`.
  - Restricted mutating/scanning USB endpoints (`/api/oneclick-protect`, `/api/oneclick-clean`, `/api/scan`, `/api/quarantine`, `/api/restore`, `/api/selftest-ro`) to active removable USB paths from `discover_mounted_usbs()` unless `allow_non_usb: true` is passed AND passes a strict OS-root + sensitive-user-directory prefix blocklist; tightened `/api/oneclick-copy` source/dest validation, removed HTTP `key_dir`/`verifying_key_hex` overrides, and removed unused legacy routes (`/api/seal`, `/api/clean`, `/api/safe-copy`, `GET /api/quarantine`).
  - Added `POST /api/heartbeat` + idle auto-shutdown (`45s` after `60s` startup grace), total `10s` request read deadline (`408 Request Timeout`), and `pollInFlight`/`scanEpoch` UI guards preventing stale silent-scan overwrites.
- **NTFS Protected DACL Fix (`crates/usbat-core/src/acl.rs`, `backend/win32.rs`):**
  - Eliminated self-locking `Deny S-1-1-0` ACEs that previously shadowed `Administrators`/`SYSTEM` under Protected DACLs (`D:P`): Root, `$RECYCLE.BIN`, `System Volume Information`, and locked root files now enforce least-privilege Protected DACL allow-lists (keeping `READ_CONTROL` for non-admin Verify on system dirs and `OIIO` `Deny FILE_EXECUTE` on `DATA_*` files), call `SetFileAttributesW` prior to `SetNamedSecurityInfoW`, and propagate `read_sddl` errors cleanly.
- **Deep Shield Bypass Closures (`crates/usbat-core/src/shield.rs`, `vault.rs`):**
  - Closed `.zip` OOXML-decoy bypass (requires both OOXML extension and `[Content_Types].xml`, plus scans all entries for PE/ELF/Mach-O/scripts/BiDi), prepended-byte prefix bypass (tail EOCD parsing + fail-closed corrupt `.zip`/OOXML), `>256` entry truncation (scans filenames up to `10,000` entries and recurses nested `.zip` depth `<= 2`), and `>64 MiB` fail-open (`ZipArchive::new(File)` + PDF 64 KiB tail scan).
  - Hardened OOXML disarming with UTF-16LE/BE XML decoding, XML numeric entity decoding, whitespace-tolerant attribute parsing, `xl/macrosheets/` (XLM 4.0) removal, relationship `Type`/`ContentType` stripping, split `<w:instrText>` DDE detection, and OLE2 CFBF / `.rtf` macro detection.
  - Added bounded `/FlateDecode` (`/ObjStm`) decompression via pure-Rust `flate2` + `/Encrypt`, `/GoToR`, `/GoToE`, `/SubmitForm`, `/ImportData` in PDF inspection; expanded `.url` (`\\?\UNC\`) and `.svg` triggers; distinguished Fat Mach-O (`nfat_arch <= 20`) from Java `.class`; flagged macOS bundle directories (`.app`/`.workflow`/`.action`) in `walk_recursive`; extended depth-6 worm-trap scanning across `$RECYCLE.BIN`, `RECYCLER`, `System Volume Information`, and `.Trashes` (including in `seal_usb`).
- **Key Hygiene, BitLocker 2-Phase Guard, Symlink/TOCTOU & Audit Lock (`vault.rs`, `manifest.rs`, `pipeline.rs`, `audit.rs`):**
  - Removed `.` CWD fallback in `default_personal_key_dir()`, enforced `0600` + `O_NOFOLLOW` on Unix and Owner-only Protected DACL on Windows for `personal.key`, and wrapped key material in `zeroize::Zeroizing`.
  - Refused auto-seal (`NEEDS_ATTENTION`) on `Tampered` or non-disarmable `High`/`Critical` findings in `oneclick_protect`, converted `clean_usb` per-file move failures into `SKIPPED`, added unverified-manifest warning in `scan_usb` / fail-closed `CHK-02` in `VerifyEngine::verify`, hardened `safe_copy_from_usb` & `restore_from_quarantine` against symlink/TOCTOU races, implemented 2-phase BitLocker recovery verification extracting the real 48-digit key (`ERR-13`), held `ProvisionerMutexGuard` across Stages 3–9, and added OS file locking on `AuditLogger` (`0600`).
- **Release Gate Hardening (`scripts/verify_pe_hardening.py`, `scripts/docs_release_gate.py`, `.github/workflows/ci-release.yml`):**
  - Added `--expected-uac` enforcement in `PE-07` and `--require-cfg` (`DLLCHAR_GUARD_CF` `0x4000`) as `PE-12` in `verify_pe_hardening.py` (default `3.3.1.0`).
  - Closed the line-360 blind spot in `docs_release_gate.py` (default `3.3.1`) to catch stale active product-name and structured version drift across `deploy/`, `scripts/`, `.github/`, and code/config files, while exempting `contract_v33.md` & `contract_v331.md`.
  - Pinned every GitHub Action `uses:` in `.github/workflows/ci-release.yml` to immutable 40-char commit SHAs and added `cargo clippy -- -D warnings` (Linux, GNU, macOS, MSVC) and `node --check` over embedded `webui_html.rs` JS.

### Changed & Fixed

- **Zero-UAC Personal Launch & Win32 Reliability (`crates/usbat-gui` → `USBAnToan_v3.exe`):**
  - Switched `app.manifest` from `requireAdministrator` to **`asInvoker`** so personal workflows open immediately with zero UAC prompt; added `BCM_SETSHIELD` and on-demand `ShellExecuteW("runas", ... --elevated-format <X>)` only for NTFS formatting/provisioning, plus headless `--watch-bg` tray Auto-Guard mode.
  - Eliminated `&'static mut AppState` aliasing & modal UAF via `RefCell<AppState>`, `modal_depth` re-entrancy guards, and a single `Arc<Mutex<VecDeque<UiEvent>>>` + `WM_APP_DRAIN`; fixed GDI brush/font leaks, `WM_DEVICECHANGE` 500ms debounce + multi-drive queue, `AdjustWindowRectExForDpi` multi-monitor positioning, and Simple Mode forced safe Format defaults.
- **Cross-OS Launchers & Packaging (`crates/usbat-cli`, `.github/workflows/ci-release.yml`):**
  - Filtered macOS `-psn_*` args and added Windows `FreeConsole()` on zero-arg double-click in `main.rs`; fixed XDG `.desktop` escaping, `launchctl bootstrap/bootout`, and Windows `@echo off` / `--watch-bg` preference in `autostart.rs`; added Windows `Shell_NotifyIconW` balloon alerts, lockfile, and safer `--auto-clean` in `watch.rs`.
  - **macOS Universal (`USBAnToan_v3.3.1_macOS_Universal.zip`):** Combines `aarch64-apple-darwin` + `x86_64-apple-darwin` via `lipo` (`usbat-cli-macos-universal`), places the Mach-O binary directly at `USB An Toan.app/Contents/MacOS/USBAnToan`, adds `AppIcon.icns`, sets `LSUIElement=true`, and ad-hoc signs via `codesign`.
  - **Linux (`USBAnToan_v3.3.1_Linux_x64.tar.gz`):** Fixed `USBAnToan.desktop` (`StartupNotify=false`, `Categories=System;Security;Utility;`, valid XDG quoting verified with `desktop-file-validate`) and added `./install.sh` installing `usbat-cli` + absolute-path `.desktop` into `~/.local/share/applications/`.
- **Endpoint Policies, WiX MSI & Docs (`deploy/`, `scripts/`, `docs/`, `README.md`, `plans/v3-upgrade/QA_CHECKLIST.md`):**
  - Updated `deploy/gpo-wdac/AppLocker_BlockRemovableExec.xml` (`ProductName="USB An Toan v3.3"`, `LowSection="3.3.0.0"`), synced `Apply-USBAnToan-Baseline.ps1`, `WDAC_BlockRemovableExec_Supplemental.xml` (template placeholder TBS warning), and `SIEM_EventForwarding_Query.xml` to `3.3.1`.
  - Bumped `deploy/wix/USBAnToan_v3.wxs` to `Version="3.3.1.0"`, parameterized Registry `Version="3.3.1"`, and preserved `INSTALLDESKTOPSHORTCUT` across `MajorUpgrade` via `<RegistrySearch>`.
  - Updated `scripts/sign_release.ps1` (removed stale `sign-file` probe, includes `PilotBundle.zip` in `SHA256SUMS.txt`), `scripts/Run-WindowsVHDX-Pilot.ps1`, `docs/HDSD_USB_AnToan_v3.3.md` (honest Windows SmartScreen, macOS 15 Sequoia, and Linux `./install.sh` guidance), `docs/SECURITY_BOUNDARY_CONTRACT.md`, `README.md`, and expanded `plans/v3-upgrade/QA_CHECKLIST.md` to 64 scenarios (`SC-01`–`SC-64`).

## [3.3.0] - 2026-12-05

**Siêu Đơn Giản (1-Click Simple Edition)** — **Bấm đúp là chạy · 3 nút đơn giản như v2.6** across Windows, macOS, and Linux! Combines effortless double-click Cross-OS packaging (`USBAnToan_v3.exe` compact 660×470 Simple Mode, macOS `USB An Toan.app`, Linux `USBAnToan.desktop` / `Mo_USB_An_Toan.sh`, zero-arg `usbat-cli`), 1-click composite core workflows, plain-Vietnamese everyday language, and 1-click user-scope Autostart while preserving 100% of v3.2.0 Deep Shield, Ed25519 anti-tamper, Loopback UI hardening, and Tier-2 Windows NTFS Hardening tucked cleanly under **Tùy chọn nâng cao** with **zero new external crates**.

### Added

- **1-Click Composite Core Workflows & Plain-Vietnamese Helpers (`crates/usbat-core/src/vault.rs`, `tests/oneclick_v33_test.rs`):**
  - Added `oneclick_protect` (silently ensures personal Ed25519 keypair, scans, auto-cleans if threats exist, seals clean files), `oneclick_scan_and_clean` (zero writes on clean USB; auto-quarantines & unhides on infected/tampered USB with everyday Vietnamese `friendly_findings`), and `oneclick_safe_copy` (OOXML disarm + active-PDF block to `<Desktop>/USBAnToan_TaiLieuSach/<YYYYMMDD_HHMMSS>` with optional `open_folder`).
  - Added `friendly_threat_label_vi`, `default_safe_copy_dest_dir`, and shell-free `open_folder_in_file_manager` (`explorer.exe` / `open` / `xdg-open` via direct `argv` with safe `Ok(false)` headless fallback).
- **Zero-Arg Double-Click Launch, 3-Button v2.6-Inspired Local Web UI & Cross-OS Autostart (`crates/usbat-cli`):**
  - Running `usbat-cli` with **zero arguments** (double-clicking the binary) now automatically launches the 1-Click Local Web UI (`run_ui`).
  - Added `crates/usbat-cli/src/autostart.rs` and `usbat-cli autostart status|enable|disable [--json]` managing strictly user-scope startup entries with zero Admin/root (`%APPDATA%\...\Startup\USBAnToan_AutoGuard.cmd`, `~/Library/LaunchAgents/vn.usbantoan.guard.plist`, `~/.config/autostart/usb-antoan-guard.desktop`).
  - Redesigned `webui_html.rs` into a calm `max-width: 680px` single-column v2.6-inspired layout: top `Tự chạy khi bật máy` toggle, auto-detected USB cards with plain badges (**✅ An toàn** / **🔴 Có virus** / **🟡 Chưa bảo vệ**), **3 primary 1-click buttons** (`🛡 Bảo vệ USB này`, `🧹 Quét & Làm sạch`, `📂 Lấy tài liệu sạch`), plain-Vietnamese result card, and a collapsed-by-default `<details>` drawer (`⚙️ Tùy chọn nâng cao`).
  - Added authenticated loopback endpoints `POST /api/oneclick-protect`, `POST /api/oneclick-clean`, `POST /api/oneclick-copy`, and `GET`/`POST /api/autostart`, and extended `ui --smoke-test` to verify all of them end-to-end (`open_folder: false`).
- **Compact v2.6-Style Simple Mode + Collapsible Advanced Mode on Windows GUI (`crates/usbat-gui` → `USBAnToan_v3.exe`):**
  - Opens in a compact `660×470` DIPs Simple Mode matching legacy v2.6 ease of use: USB picker + `Làm mới` + `[✓] Tự quét khi cắm USB` + **4 clear 1-click buttons** (`Quét & Làm sạch USB`, `Bảo vệ USB này`, `Lấy tài liệu sạch`, `Tạo mới USB An Toàn (Format)` with automatic safe defaults and single drive-letter confirmation) + plain-Vietnamese result box.
  - Clicking **`Tùy chọn nâng cao ▸`** smoothly expands to `860×740` DIPs revealing Quarantine Restore, Profiles, Zero-Fill, BitLocker, Organization Ed25519 keys, Dry-Run, Verify, and full diagnostic log.
- **Double-Click Cross-OS Packaging, CI/CD, Pilot & Docs (`3.3.0` / `3.3.0.0`):**
  - Added macOS double-click **`USB An Toan.app`** bundle (`USBAnToan_v3.3.0_macOS_arm64.zip` with `CFBundleIdentifier=vn.usbantoan.app`, `plutil -lint`, `ditto`) and Linux double-click bundle **`USBAnToan_v3.3.0_Linux_x64.tar.gz`** (`usbat-cli`, `Mo_USB_An_Toan.sh`, `USBAnToan.desktop`) alongside Windows `USBAnToan_v3.3.0_Windows_x64_PilotBundle.zip` and WiX v4 MSI (`3.3.0.0`) in `.github/workflows/ci-release.yml` with combined `SHA256SUMS.txt`.
  - Added read-only `autostart status --json` verification across all 3 OS CI jobs and `scripts/Run-WindowsVHDX-Pilot.ps1` Step `G5-08d` (zero runner Startup mutation).
  - Replaced manual with ultra-short 30-second quick-start [`docs/HDSD_USB_AnToan_v3.3.md`](docs/HDSD_USB_AnToan_v3.3.md), documented User-Scope Autostart & Zero-Shell File-Manager Open boundaries in [`docs/SECURITY_BOUNDARY_CONTRACT.md`](docs/SECURITY_BOUNDARY_CONTRACT.md), froze [`plans/v3-upgrade/CONTRACT_V33.md`](plans/v3-upgrade/CONTRACT_V33.md), and expanded [`plans/v3-upgrade/QA_CHECKLIST.md`](plans/v3-upgrade/QA_CHECKLIST.md) to 54 scenarios (`SC-01`–`SC-54`).

### Security

- **User-Scope Zero-Admin Autostart Boundary:** `autostart` touches only the signed-in user's own startup file (`Startup`, `~/Library/LaunchAgents`, `~/.config/autostart`) with properly quoted/XML-escaped local executable paths running read-only `watch` — zero `HKLM`, zero root/Admin, zero system services.
- **Zero-Shell File-Manager Launch (`open_folder_in_file_manager`):** Spawns `explorer.exe` / `open` / `xdg-open` directly via `std::process::Command` `argv` on a verified destination directory (`dir.is_dir()`) with zero shell invocation and safe headless fallback (`Ok(false)`), preserving all v3.2.0 loopback `127.0.0.1`, 256-bit constant-time token, `Host`/`Origin`/`Sec-Fetch-Site` `403`, strict CSP, and zero-`innerHTML` guarantees.

## [3.2.0] - 2026-12-05

Personal Cross-OS 1-Click Local UI, Real-Time Auto-Guard & Deep Shield Edition (**Windows / macOS / Linux**) — introduces a hardened zero-dependency loopback Web UI (`usbat-cli ui`), real-time USB Auto-Guard (`usbat-cli watch` + Windows `WM_DEVICECHANGE`), Cross-OS removable USB auto-discovery (`mount.rs` & `list-usb`), Deep Shield v3.2 (`.zip` inner payload/Zip-Slip, `.url`/`.scf`/`desktop.ini` UNC/NTLM leak, `.svg` script, `.iso`/`.chm`/macOS payloads, `$RECYCLE.BIN` worm trap), and safe Quarantine Restore (`quarantine` / `restore`) with **zero new external crates**.

### Added

- **1-Click Cross-OS Local Web UI (`crates/usbat-cli/src/webui.rs`, `webui_html.rs`):**
  - `usbat-cli ui [--port 0] [--no-open] [--smoke-test]` launches a pure-Rust loopback Vietnamese dashboard (`127.0.0.1:<port>/?token=<64-hex>`) featuring a Live Auto-Guard Status Pill, 3-Step Numbered Action Rail (`1. Niêm phong` → `2. Quét & Cách ly` → `3. Chép An Toàn`), instant file-level threat cards, and Quarantine Restore across Windows, macOS, and Linux.
  - Built-in `--smoke-test` self-verification gate runs on `127.0.0.1:0` and asserts wrong `Host` → `403`, missing token → `403`, cross-origin `Origin` → `403`, `GET /api/health` → `200`, and end-to-end `POST /api/seal`, `/api/scan`, `/api/clean`, `/api/quarantine`, `/api/restore`, and `/api/safe-copy` on an isolated temporary sandbox directory.
- **Cross-OS Removable USB Auto-Discovery (`crates/usbat-core/src/mount.rs`, `usbat-cli list-usb`):**
  - Zero-admin detection of mounted removable USB drives on Windows (`GetLogicalDriveStringsW` + `DRIVE_REMOVABLE`), macOS (`/Volumes/*` + `diskutil info`, skipping internal boot volumes), and Linux (`/proc/mounts` + `/sys/block/*/removable` & USB sysfs symlink, skipping OS/pseudo-FS paths).
  - `[PATH]` is now optional on `seal`, `scan`, `clean`, `selftest-ro`, `quarantine`, and `restore` — auto-resolves via `resolve_target_usb_path` when exactly 1 removable USB is connected.
- **Real-Time USB Auto-Guard (`crates/usbat-cli/src/watch.rs`, `crates/usbat-gui/src/win32_ui.rs`):**
  - Cross-OS `usbat-cli watch [--interval-ms 1500] [--once] [--auto-clean] [--json]` detects newly mounted USBs via `diff_mounted_usbs`, scans read-only immediately, and emits alerts (plus best-effort native desktop notifications on macOS/Linux).
  - Native Windows `USBAnToan_v3.exe` adds an enabled-by-default **"Tự động quét khi cắm USB (Auto-Guard)"** checkbox hooked to `WM_DEVICECHANGE` (`DBT_DEVICEARRIVAL`) triggering non-destructive read-only background scans on newly arrived USB drives.
- **Deep Cross-OS Shield v3.2 (`crates/usbat-core/src/shield.rs`, `vault.rs`, `tests/shield_v32_test.rs`):**
  - **`.url` / `.scf` / `desktop.ini` / `.webloc` / `.inetloc` UNC/NTLM & Protocol Hijack Inspection:** Flags `\\` UNC paths (`IconFile=\\`, `IconResource=\\`, `URL=file://`, `URL=\\`), `ms-msdt:`, `search-ms:`, `javascript:`, and `file:///` traps.
  - **Pure-Rust `.zip` Inner-Archive & Zip-Slip Inspection:** Detects Zip-Slip path traversal (`..`, leading `/`, `C:`) and inner disguised executables (PE/ELF/Mach-O magic in first 512 bytes), `.lnk`, dangerous scripts, BiDi `U+202E`, and double-extension spoofs (bounded to max 256 entries / 4 KiB header read per entry).
  - **Modern MotW Containers, macOS Payloads & Active `.svg`:** Flags `.iso`, `.img`, `.vhd`, `.vhdx`, `.chm`, `.scpt`, `.applescript`, `.workflow`, `.action`, and `.svg` files containing `<script`, `javascript:`, `onload=`, or `onerror=`.
  - **`$RECYCLE.BIN` Worm-Hiding Folder Trap:** `scan_usb` inspects root `$RECYCLE.BIN` (bounded depth 3 / max 200 entries) strictly for executables, `.lnk`, and dangerous scripts without polluting `seal_usb` manifests.
- **Safe Quarantine Listing & Restore (`crates/usbat-core/src/vault.rs`, `usbat-cli quarantine`/`restore`, `USBAnToan_v3.exe`):**
  - Added `list_quarantine` and `restore_from_quarantine` rejecting path traversal, absolute paths, symlinks, and `.usbat_quarantine` targets while never overwriting existing files (auto-appends `_restored_<n>`).
  - Exposed via `usbat-cli quarantine [PATH] [--json]`, `usbat-cli restore <NAME> [PATH] [--dest <REL>] [--json]`, Local Web UI, and the **"Kho Cách Ly / Khôi phục"** button in `USBAnToan_v3.exe`.
- **Cross-OS CI/CD, WiX MSI, Pilot & Documentation (`3.2.0` / `3.2.0.0`):**
  - Added live `usbat-cli list-usb --json` and `usbat-cli ui --smoke-test` verification steps across all 3 OS CI jobs (`linux-gates`, `macos-build-test`, `windows-msvc-build-pilot`) and updated release bundle to `USBAnToan_v3.2.0_Windows_x64_PilotBundle.zip`.
  - Extended `scripts/Run-WindowsVHDX-Pilot.ps1` Step `G5-08b` to test `.url` UNC leak, `.zip` inner disguised `MZ`, and `quarantine`/`restore` round-trip, and added Step `G5-08d` for `list-usb --json` + `ui --smoke-test` on Windows.
  - Replaced manual with `docs/HDSD_USB_AnToan_v3.2.md` (superseded by [`docs/HDSD_USB_AnToan_v3.3.md`](docs/HDSD_USB_AnToan_v3.3.md)), added the **Local Web UI Security Boundary** section to [`docs/SECURITY_BOUNDARY_CONTRACT.md`](docs/SECURITY_BOUNDARY_CONTRACT.md), froze [`plans/v3-upgrade/CONTRACT_V32.md`](plans/v3-upgrade/CONTRACT_V32.md), and expanded [`plans/v3-upgrade/QA_CHECKLIST.md`](plans/v3-upgrade/QA_CHECKLIST.md) to 48 scenarios (`SC-01`–`SC-48`).

### Security

- **Hardened Local Web UI Boundary (`usbat-cli ui`):** Binds strictly to `127.0.0.1`, generates a fresh 256-bit `OsRng` session token compared in constant time (`X-USBAT-Token`), enforces `Host` and `Origin` allowlists against DNS rebinding and CSRF (`403 Forbidden`), bounds request headers (`16 KiB`), body (`64 KiB`), and socket timeouts (`5s`), sends strict `Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and `Cache-Control: no-store`, and renders all filenames/paths solely via `document.createElement` + `.textContent` (zero DOM-XSS).

## [3.1.0] - 2026-12-05

Personal Cross-OS Edition (**Windows / Linux / macOS**) — adds a zero-admin, pure-Rust Personal Anti-Virus Shield, full-tree Ed25519 vault sealing, safe quarantine, OOXML structural disarming, 1-click Win32 GUI workflows, and native multi-OS CI releases while remaining 100% backwards-compatible with all Tier-2 Windows Enterprise features.

### Added

- **Pure-Rust Cross-OS Anti-Virus Shield (`crates/usbat-core/src/shield.rs`):**
  - Real **Magic-Byte sniffing** catching disguised executables regardless of filename extension: Windows PE (`MZ` + `PE\0\0`), Linux ELF (`\x7fELF`), and macOS Mach-O (`FEEDFACE`/`CEFAEDFE`/`FEEDFACF`/`CFFAEDFE`/`CAFEBABE`/`BEBAFECA`).
  - Windows `.lnk` Shell Link inspector parsing UTF-8 and UTF-16LE bodies for LOLBins (`cmd.exe`, `powershell`, `pwsh`, `msiexec`, `mshta`, `wscript`, `cscript`, `regsvr32`, `rundll32`, `certutil`, `curl`, `bitsadmin`) and escalating to `Critical`.
  - Cross-OS dangerous script detection (`.bat`/`.cmd`/`.ps1`/`.vbs`/`.js`/`.wsf`/`.hta`/`.sh`/`.command`/`.desktop`/`.app`/`.pkg`/`.dmg`/`.reg`/`.inf` and `#!` shebangs), Unicode BiDi override spoofing (`U+202E` RLO / `U+202A..=U+202E`, `U+2066..=U+2069`), double-extension spoofing (`*.pdf.exe`, `*.docx.lnk`), and Zip Bomb / encrypted-archive guards (`> 50:1` ratio or `> 256 MiB` uncompressed or `> 10,000` entries).
  - **Pure-Rust Office OOXML Structural Disarmer (`disarm_ooxml_bytes`):** Detects and strips `vbaProject.bin`, `vbaData.xml`, `activeX/`, `embeddings/oleObject*`, `<Relationship ... TargetMode="External"/>`, and `DDEAUTO` from `.docx`/`.xlsx`/`.pptx`/`.docm`/`.xlsm`/`.pptm`, normalizes `[Content_Types].xml`, and converts macro extensions (`.docm`→`.docx`, `.xlsm`→`.xlsx`, `.pptm`→`.pptx`).
  - **Pure-Rust PDF Active-Content Inspector:** Flags `/JavaScript`, `/JS`, `/OpenAction`, `/AA`, `/Launch`, `/EmbeddedFile`, `/RichMedia`, and `/XFA` tokens and blocks them by default during `safe-copy`.
- **Personal Cross-OS Vault & Sanitization Engine (`crates/usbat-core/src/vault.rs`):**
  - Zero-setup personal Ed25519 key management (`~/.usbat/personal.key` with `0600` permissions on Unix and `personal.pub`; `%USERPROFILE%\.usbat\` on Windows).
  - Full-tree SHA-256 + Ed25519 sealing (`seal_usb` → `usbat-vault.json` + `usbat-vault.sig`), comprehensive threat & tamper scanning (`scan_usb` → `Clean`/`Suspicious`/`Infected`/`Tampered`), safe non-executable quarantine into `.usbat_quarantine/` + Windows hidden-file recovery (`clean_usb`), sanitized copy with pure-Rust OOXML disarming or optional local `dangerzone-cli` Pixel-CDR subprocess (`safe_copy_from_usb`), and real write-probe hardware write-protect check (`selftest_hardware_ro`).
- **5 Personal Cross-OS CLI Commands (`crates/usbat-cli`):**
  - Added `seal`, `scan`, `clean`, `safe-copy` (`--cdr office|dangerzone|none`, `--allow-pdf-active`), and `selftest-ro` running natively on Windows, Linux, and macOS with zero Administrator requirement and standardized exit codes (`0` Clean, `2` Suspicious/Infected, `3` Tampered).
- **1-Click Personal Win32 GUI (`crates/usbat-gui` → `USBAnToan_v3.exe`):**
  - Added 3 one-click Personal buttons working on both `exFAT` and `NTFS` USB drives: **"Niêm phong (Seal)"**, **"Quét & Diệt Virus"** (with instant 1-click **"Cách ly mã độc (Clean)"**), and **"Chép An Toàn về máy"** (auto-disarms OOXML into Desktop clean folder), alongside all existing Provision & Verify controls.
- **Native Multi-OS CI/CD & Releases (`.github/workflows/ci-release.yml`, `scripts/Run-WindowsVHDX-Pilot.ps1`):**
  - Added native Linux `x64` (`usbat-cli-linux-x86_64`) and real macOS Apple Silicon (`usbat-cli-macos-arm64`) build/test jobs alongside Windows `x64` MSVC (`USBAnToan_v3.exe`, `usbat-cli.exe`, `USBAnToan_v3.msi`, `USBAnToan_v3.1.0_Windows_x64_PilotBundle.zip`) with combined `SHA256SUMS.txt`.
  - Added live Windows Pilot **Step 8b (Personal Shield E2E)** testing `seal`, malicious `.lnk` + disguised PE `.pdf` detection, `clean` quarantine, and `safe-copy` on real Windows.
- **Documentation, Contract & Adversarial QA Suite:**
  - Replaced manual with personal-first `docs/HDSD_USB_AnToan_v3.1.md` (superseded by [`docs/HDSD_USB_AnToan_v3.3.md`](docs/HDSD_USB_AnToan_v3.3.md)), updated honest Personal vs Hardware-RO vs Dangerzone boundaries in [`docs/SECURITY_BOUNDARY_CONTRACT.md`](docs/SECURITY_BOUNDARY_CONTRACT.md), froze [`plans/v3-upgrade/CONTRACT_V31.md`](plans/v3-upgrade/CONTRACT_V31.md), and expanded [`plans/v3-upgrade/QA_CHECKLIST.md`](plans/v3-upgrade/QA_CHECKLIST.md) with adversarial scenarios `SC-35`–`SC-40` backed by `crates/usbat-core/tests/shield_adversarial_test.rs`.

## [3.0.0] - 2026-12-05

Initial **3.0.0** release of **USB An Toàn** — a native 64-bit Rust Tier-2 commodity USB provisioning, cryptographic verification, and air-gapped endpoint hardening suite for Windows 10 LTSC (1809+) / Windows 11 `x64`.

### Added

- **Native 64-bit Rust Core, CLI & Win32 GUI** (`crates/usbat-core`, `crates/usbat-cli`, `crates/usbat-gui`):
  - Single-source-of-truth version `3.0.0` and `USBAnToan` publisher identity across workspace manifests, PE `VS_VERSIONINFO` (`3.0.0.0`), `RT_MANIFEST`, CLI, GUI, MSI, and documentation.
  - Zero-external-runtime `PE32+` x64 executables: `usbat-cli.exe` (`asInvoker` manifest, `--json` & `--dry-run` modes, standardized exit codes `0`–`5`) and `USBAnToan_v3.exe` (native Win32 Unicode GUI, `requireAdministrator`, `PerMonitorV2` HiDPI, live `WM_DEVICECHANGE` refresh).
- **Pre-Flight Drive Safety Guard** (`crates/usbat-core/src/safety.rs`, `validation.rs`):
  - Enforces `BusTypeUsb` + `RemovableMedia` by default, hard-blocking System/Boot/Pagefile drives, non-USB buses, and spinning HDDs (`incurs_seek_penalty`), and guarding against Fixed USB / `> 256 GiB` targets (`ERR-03`).
  - Checks hardware write-protection (`IOCTL_DISK_IS_WRITABLE`, `ERR-06`) and BitLocker-locked status, requires 2-step drive-letter confirmation (`ERR-04`), and pins target drives by `(drive_letter, volume_guid, serial)` against TOCTOU swaps (`ERR-05`).
  - Zero shell-out input handling with Crockford Base32 CSPRNG `DATA_XXXXXXXX` generator excluding ambiguous characters (`0/O/1/I/L`).
- **Atomic 9-Stage Fail-Closed Pipeline** (`crates/usbat-core/src/pipeline.rs`):
  - Deterministic state machine covering privilege enforcement, input validation, safety guard, exclusive volume lock/dismount (`FSCTL_LOCK_VOLUME` / `FSCTL_DISMOUNT_VOLUME`) with Restart Manager PID diagnostics (`ERR-07`), native NTFS format (`QuickNtfs` / `SecureZeroFillNtfs`) with mandatory post-format NTFS + `FILE_PERSISTENT_ACLS` gate (`ERR-09`), structure provisioning, canonical ACL hardening, Ed25519 manifest signing & optional BitLocker, mandatory post-flight `Auto-Verify` (`ERR-14`), and audit commit.
  - Prevents host sleep/hibernate during provisioning via `SetThreadExecutionState`.
- **Locale-Independent Well-Known Binary SIDs NTFS ACLs** (`crates/usbat-core/src/acl.rs`):
  - Canonical Protected DACLs compiled strictly with Well-Known Binary SIDs (`S-1-5-18`, `S-1-5-32-544`, `S-1-1-0`; zero Orphan `S-1-5-21-*` SIDs, portable across all Windows display languages).
  - Locks volume root against writes/deletes, denies `Everyone` (`S-1-1-0`) full access on `$RECYCLE.BIN` and `System Volume Information`, and protects `DATA_*` against self-deletion across `DataOnlyNoExec` (default `Deny FILE_EXECUTE` inside `DATA_*`), `StandardWritable`, and `ReadOnlyDistribution` profiles.
- **Ed25519 Signed Manifest & Non-Admin Auto-Verify Mode** (`crates/usbat-core/src/manifest.rs`, `pipeline.rs`):
  - Generates `usbat-manifest.json` + Ed25519 signature (`usbat-manifest.sig`) binding canonical expected SDDLs and root file SHA-256 digests (`usbat-cli keygen` for keypair generation).
  - Independent read-only `usbat-cli verify` and GUI Verify tab run under Standard User accounts without Admin elevation, flagging offline cross-OS tampering or unexpected root entries as `TAMPERED` (exit code `3`).
- **Hash-Chained JSONL & Windows Event Log Audit Trail** (`crates/usbat-core/src/audit.rs`):
  - Records both `PASS` and `FAIL` operations to append-only SHA-256 hash-chained `%ProgramData%\USBAnToan\Logs\audit.jsonl` (verifiable via `usbat-cli audit-verify`) and Windows Event Log source `USBAnToan`.
- **Optional BitLocker To Go with Recovery Key Target-Drive Guard** (`crates/usbat-core/src/pipeline.rs`, `backend/win32.rs`):
  - Supports `XTS-AES-256` BitLocker To Go encryption gated by `ERR-13`: requires an off-target Recovery Key save path (rejecting paths on the target USB drive) and 4-character `last4` confirmation prior to touching disk.
- **Air-Gapped GPO / WDAC / AppLocker / ASR Endpoint Baseline** (`deploy/gpo-wdac/`):
  - Includes `Apply-USBAnToan-Baseline.ps1` (`Audit`, `Enforce`, `Rollback`), `AppLocker_BlockRemovableExec.xml`, `WDAC_BlockRemovableExec_Supplemental.xml`, Windows Defender ASR USB/Macro hardening, and `SIEM_EventForwarding_Query.xml`.
- **WiX v4 x64 MSI & Offline Release Signing** (`deploy/wix/USBAnToan_v3.wxs`, `scripts/sign_release.ps1`):
  - WiX Toolset v4 x64 MSI installer targeting `%ProgramFiles%\USBAnToan\` with `MajorUpgrade` support and zero legacy file-association registry keys.
  - Offline Internal PKI Authenticode signing script emitting `SHA256SUMS.txt`, optional Ed25519 checksum signature, and CycloneDX SBOM.
- **Turnkey Gate G5 Windows VHDX Pilot Script** (`scripts/Run-WindowsVHDX-Pilot.ps1`):
  - Automates Windows 10/11 `x64` validation using either an ephemeral 128 MB VHDX (default) or `-PhysicalDriveLetter` hardware mode, outputting structured `pilot-report.json`.
- **Documentation & 34-Scenario QA Traceability** (`docs/`, `plans/v3-upgrade/`):
  - Tier-2 vs Tier-3 [`docs/SECURITY_BOUNDARY_CONTRACT.md`](docs/SECURITY_BOUNDARY_CONTRACT.md), 4-section Vietnamese manual (`docs/HDSD_USB_AnToan_v3.0.md`, superseded by [`docs/HDSD_USB_AnToan_v3.3.md`](docs/HDSD_USB_AnToan_v3.3.md)), frozen Rust API contract (`plans/v3-upgrade/CONTRACT.md`), and 34-scenario QA matrix (`SC-01`–`SC-34`, `plans/v3-upgrade/QA_CHECKLIST.md`).

### Security

- **Automated PE Hardening Gate (`PE-01`–`PE-11`)** (`scripts/verify_pe_hardening.py`): Enforces `PE32+` x64, `DYNAMIC_BASE`, `HIGH_ENTROPY_VA`, `NX_COMPAT`, `TERMINAL_SERVER_AWARE`, zero RWX sections, `RT_MANIFEST`, `VS_VERSIONINFO`, Windows-only import hygiene, Authenticode validation, and `PE-11` zero legacy brand strings; MSVC builds additionally enable static CRT (`+crt-static`), Control Flow Guard (`/GUARD:CF`), and Intel CET Shadow Stack (`/CETCOMPAT`).
- **Automated OPSEC / Brand / Version-Drift Release Gate** (`scripts/docs_release_gate.py`): Enforces zero PII/phone patterns, zero hardcoded credentials, zero legacy org/brand leaks, and strict `3.0.0` version consistency across documentation and code.
- **CI/CD & Reproducible Release Pipeline** (`.github/workflows/ci-release.yml`): Runs verified Linux gates, native Windows `x64` MSVC builds, WiX v4 MSI packaging, live VHDX Pilot execution, and tagged GitHub Releases with least-privilege workflow permissions.

[3.3.1]: https://github.com/xuan2261/usb-antoan-v3/releases/tag/v3.3.1
[3.3.0]: https://github.com/xuan2261/usb-antoan-v3/releases/tag/v3.3.0
[3.2.0]: https://github.com/xuan2261/usb-antoan-v3/releases/tag/v3.2.0
[3.1.0]: https://github.com/xuan2261/usb-antoan-v3/releases/tag/v3.1.0
[3.0.0]: https://github.com/xuan2261/usb-antoan-v3/releases/tag/v3.0.0
