# Changelog

All notable changes to **USB An Toàn** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/).

## [3.3.5] - 2026-12-06

**Deep Shield Bypass Closures, Windows Keygen/Signing Isolation, Live MSI OS/Install Verification, Win32 Auto-Guard/Scroll Fixes & Web UI Hardening** — closes Zip Cloaking, OOXML `aFChunk`/non-XML, nested ZIP/PDF stream limit, and `> 64 MiB` large-file scan/copy gaps; adds hardware-identity, `volume_readonly`, and non-reparse directory checks to `VerifyEngine`; hardens `watch` (`flock` + `clean_usb_filtered`), `keygen` (identical-path check + Windows Owner-only DACL), and `usbat-cli ui` (port-scoped cookie, graceful job drain, `badgeOnly` restore sync, busy guards, and 13-check Playwright QA); fixes Win32 Auto-Guard queue/redraw/scrollbar-width bugs; fixes WiX MSI Windows 10/11/Server 2025 OS LaunchCondition + adds opt-in `ENABLEAUTOSTART=1` + live CI `msiexec /i`/`/x` verification; strips placeholder WDAC signer on `-CertPath`; enforces out-of-`DistDir` signing keys + signed `PilotBundle.zip` repacking in `sign_release.ps1`; and locks CI Cargo builds (`--locked`), release tag parity, and 2-layer XDG `install.sh` escaping (`v3.3.5` / `3.3.5.0`).

### Security & Core (`usbat-core`)

- **Deep Shield Bypass Closures (`crates/usbat-core/src/shield.rs`, `vault.rs`):**
  - **Zip Cloaking (`CORE-H1`):** Inspects raw Local File Headers (`PK\x03\x04`) and Central Directory File Headers (`PK\x01\x02`), flagging name/size/offset mismatches and unindexed `PK\x03\x04` entries hidden outside the central directory.
  - **OOXML `aFChunk` / `package` & Non-XML Parts (`CORE-H2`):** Strips and blocks `aFChunk` (`altChunk`), `package`, and `olepackage` relationships/entries during inspection & disarming, and scans non-XML entries inside OOXML packages for disguised executables or dangerous scripts.
  - **Fail-Closed Depth & PDF Stream Ceilings (`CORE-M3`):** Nested `.zip` inspection exceeding max depth `2` and PDF `/FlateDecode` streams exceeding decode/stream limits or malformed bounds now fail closed with explicit `Suspicious`/`High` findings instead of silently passing.
  - **`> 64 MiB` Large-File Boundary & Single-Handle Copy (`CORE-H3`):** Streams `> 64 MiB` OLE2/RTF files through a `4 KiB`-overlapped sliding window to catch macro/object vectors past the 64 MiB mark, and copies clean `> 64 MiB` files in `safe_copy_from_usb` using a single verified file handle rather than separate inspect/copy opens.
- **Selective Auto-Clean, Bundle Isolation & Windows DACL Helper (`crates/usbat-core/src/vault.rs`, `lib.rs`):**
  - Added `clean_usb_filtered` (per-finding quarantine predicate plus parent non-symlink re-checks before unlinking/quarantining) and `apply_windows_owner_only_dacl` (`#[cfg(windows)]` Protected Owner-only NTFS DACL helper); re-exported `pub use zeroize::Zeroizing;` from `usbat-core`.
  - Confined recursive `.app`/`.workflow`/`.action` bundle restoration inside `restore_from_quarantine` so canonicalized child entries cannot escape the bundle root via symlinks.
- **`VerifyEngine` Hardware Identity, Read-Only & Reparse Hardening (`crates/usbat-core/src/pipeline.rs`, `acl.rs`, `backend/mod.rs`, `backend/mock.rs`, `backend/win32.rs`):**
  - `VerifyEngine` verifies signed `usb_serial_sha256` and `volume_label`, checks `EffectiveAccessProbe.volume_readonly` for `ReadOnlyDistribution` profiles, asserts `is_non_reparse_directory` on root/data/system folders, and enforces a bounded `16 MiB` `read_file` cap when reading manifests.
  - Added regression scenarios across `crates/usbat-core/tests/hardening_v331_test.rs`.

### CLI, Web UI & Win32 GUI (`usbat-cli`, `usbat-gui`)

- **Selective Watch Filter, `flock` Lockfile & Keygen Hardening (`crates/usbat-cli/src/watch.rs`, `main.rs`):**
  - `watch --auto-clean` now quarantines exclusively per-finding matches via `clean_usb_filtered`; Unix `watch.lock` uses non-blocking `flock(LOCK_EX | LOCK_NB)` preventing stale PID-reuse lockouts after `SIGINT` or reboot.
  - `usbat-cli keygen` rejects identical `--out-private` and `--out-public` paths, wraps Unix key bytes in `Zeroizing`, and enforces `apply_windows_owner_only_dacl` on Windows.
- **Port-Scoped Cookie, Graceful Job Drain & Web UI Polish (`crates/usbat-cli/src/webui.rs`, `webui_html.rs`):**
  - Scoped session cookies per port (`usbat_session_<port>`) so parallel instances on `127.0.0.1` never collide; `POST /api/shutdown` and idle timeout wait for `active_jobs` to drain gracefully (bounded `5s`).
  - Restoring a quarantined item calls `silentScanUsb(target, false, false, { badgeOnly: true })` so USB status badges refresh immediately without clobbering `#resultHeadline` (`"Đã khôi phục tệp từ Kho Cách Ly"`); `#applyManualBtn`, `#clearManualBtn`, and `#shutdownBtn` guard `state.busy`; inline confirmations manage focus & `Escape` cleanly with ARIA labels.
- **Win32 Auto-Guard Queue & HiDPI Redraw Fixes (`crates/usbat-gui/src/win32_ui.rs`, `formatters.rs`):**
  - Preserved pending Auto-Guard queue entries on error/busy paths and re-verified `UsbDriveIdentity` immediately before auto-clean; used `BeginDeferWindowPos`/`EndDeferWindowPos` + `RedrawWindow` to eliminate HiDPI scroll ghosting, compensated `WS_VSCROLL` width via `compute_clamped_outer_window_size`, used `MonitorFromRect` on `WM_DPICHANGED`, added Tab auto-scroll + `DM_GETDEFID` handling, passed `null_mut()` owner on duplicate-instance dialog, and fixed `OPAQUE` confirm dialog label brush.

### Deployment, Signing, CI & Pilot (`deploy/`, `scripts/`, `.github/`, `docs/`, `plans/`)

- **WiX v4 MSI LaunchCondition Fix & `ENABLEAUTOSTART=1` (`deploy/wix/USBAnToan_v3.wxs`):**
  - Replaced `VersionNT64 >= 603 AND WindowsBuild >= 17763` (which failed on Win10/11/Server 2025 due to msiexec's `WindowsBuild=9600` compatibility shim) with 64-bit `RegistrySearch` properties (`WIN_MAJOR_VER`, `WIN_BUILD_NUM` from `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`) and `Installed OR (VersionNT64 AND ((WIN_MAJOR_VER = "#10" AND WIN_BUILD_NUM >= 17763) OR WIN_MAJOR_VER >= "#11"))`.
  - Added opt-in `ENABLEAUTOSTART` (`0` default, preserved via `PREV_ENABLE_AUTOSTART`) creating `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\USBAnToanAutoGuard` (`"...\USBAnToan_v3.exe" --watch-bg`) for AppLocker/WDAC `-Mode Enforce` endpoints.
- **WDAC `-CertPath` Placeholder Strip & Enterprise Autostart Docs (`deploy/gpo-wdac/`):**
  - `Apply-USBAnToan-Baseline.ps1` strips the all-zero `ID_SIGNER_USBANTOAN_INTERNAL_PKI` signer/AllowedSigner nodes prior to `Add-SignerRule` whenever `-CertPath` is provided; updated baseline policies and docs (`3.3.5` / `3.3.5.0`, preserving `ProductName="USB An Toan v3.3"` and AppLocker `LowSection="3.3.0.0"`).
- **Offline Signing Key Isolation & Signed Bundle Re-Pack (`scripts/sign_release.ps1`):**
  - Rejected missing or in-`$DistDir` `-Ed25519PrivateKeyPath` (even with `-GenerateEd25519KeyIfMissing`) and re-packed `*PilotBundle*.zip` with Authenticode-signed `.exe`/`.msi` binaries BEFORE computing `sbom.cdx.json` and `SHA256SUMS.txt`.
- **Fail-Closed VHDX Pilot (`scripts/Run-WindowsVHDX-Pilot.ps1`):**
  - Fixed `G5-06` to fail closed if `Get-Acl`/`icacls` fails on any of the 4 targets (removing the old `AccessDenied` bypass), added `try/catch` + 5-attempt `Remove-Item` retry to `G5-07`, and passed `--allow-fixed-usb` conditionally only when a VHDX is classified fixed (`removable_media == false`).
- **CI Supply-Chain, Linux 2-Layer XDG, Live MSI Smoke & 13-Check Playwright Gate (`.github/workflows/ci-release.yml`, `scripts/verify_webui_playwright.py`):**
  - Added `--locked` to all 12 `cargo` invocations, enforced release tag parity against `Cargo.toml`, fixed Linux `install.sh` 2-layer XDG `Exec=` escaping verified under special-character `$HOME` (` `, `%`, `"`, `$`, `` ` ``, `\`) with GLib `GKeyFile` + `desktop-file-validate`, added live Windows CI silent `msiexec /i` + `ENABLEAUTOSTART=1` + `msiexec /x` smoke tests, tightened Playwright desktop touch targets to `>= 36.0px` + Check 12 `console_issues == 0`/`failed_requests == 0` + Check 13 manual-path & quarantine restore E2E (`13/13`), corrected docs from `SetSecurityInfo` to `SetKernelObjectSecurity` and `G1–G5` to `G1–G6`, and expanded `QA_CHECKLIST.md` to 84 scenarios (`SC-01`–`SC-84`).

## [3.3.4] - 2026-12-06

**Full Live VHDX NTFS Pilot, Win32 `SetKernelObjectSecurity` ACLs, HiDPI Vertical Scroll, Keygen/Signing Hardening & CI Parity** — unlocks real end-to-end 11/11-step NTFS provisioning, ACL verification, offline tamper recovery, and dual-entry audit verification on ephemeral Windows VHDX CI runners (`overall_status == PASS`), hardens cryptographic key/audit/signing temp file handling, adds Win32 HiDPI vertical scrolling and UX safeguards, and strengthens macOS/MSI CI verification (`v3.3.4` / `3.3.4.0`).

### Security & Core (`usbat-core`, `usbat-cli`, `scripts/`)

- **Hidden 2 GiB CI Lab VHDX Gate (`crates/usbat-core/src/safety.rs`, `model.rs`, `pipeline.rs`, `crates/usbat-cli/src/main.rs`):**
  - Added `MAX_LAB_VHDX_SIZE_BYTES` (`2 GiB`) and hidden `--allow-lab-vhdx-bus` (`ProvisionArgs::allow_lab_vhdx_bus`, `#[arg(long, hide = true)]`) wired into `ProvisionRequest` / `SafetyPolicy`.
  - Default `provision` continues 100% hard-blocking `BusType::Virtual` (`Err03UnsafeDriveBlocked`, exit `4`); passing `--allow-lab-vhdx-bus` unlocks only non-system/non-boot/non-pagefile `BusType::Virtual` targets not on `C:` with `0 < size_bytes <= 2 GiB` (emitting an explicit lab warning), while `> 2 GiB` Virtual disks and all SATA/NVMe/SCSI/RAID/Unknown buses remain unconditionally hard-blocked (`v334_lab_vhdx_guard_blocks_by_default_and_caps_2gib`).
- **Win32 Handle-Based `SetSecurityInfo` + `FILE_FLAG_BACKUP_SEMANTICS` ACL Flow & `FormatEx` Retries (`crates/usbat-core/src/backend/win32.rs`):**
  - Updated `apply_acl_spec` to open files/directories via `CreateFileW` with `FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT` and `FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE`; when `FormatEx`-created `System Volume Information` (owned by `NT AUTHORITY\SYSTEM`) returns `ERROR_ACCESS_DENIED`, acquires temporary `O:S-1-5-32-544` ownership via `WRITE_OWNER` + `SetSecurityInfo`, sets a transient `BA`/`SY` DACL prior to `SetFileAttributesW`, and atomically applies canonical owner + Protected DACL (`D:P`) via `SetSecurityInfo` (with explicit `ERROR_INVALID_OWNER` 1307 `SeRestorePrivilege` diagnostics).
  - Updated `create_directory` to pre-check `GetFileAttributesW` (cleanly succeeding on pre-existing non-reparse directories such as `System Volume Information`), and added bounded transient retries on `format_ntfs` (3 attempts, 250ms backoff on errors `32`/`5`) and `get_volume_fs_info` (3 attempts, 150ms backoff).
- **`O_NOFOLLOW` Keygen Symlink Hardening, Descriptor-Bound Audit Permissions & Private Signing Temp Dir (`crates/usbat-core/src/audit.rs`, `crates/usbat-cli/src/main.rs`, `scripts/sign_release.ps1`):**
  - Exported `pub fn unix_o_nofollow_flag()` in `audit.rs` and updated `open_audit_rw_locked` to apply `0o600` directly on the open `File` descriptor.
  - Added `reject_key_symlink_or_parent` in `crates/usbat-cli/src/main.rs` checking `fs::symlink_metadata` on both key destination paths and ancestor directories (failing closed even when `--force` is passed), opened both private/public key files with `O_NOFOLLOW`, applied `0o600` on the open `File` handle (`keygen_refuses_symlink_target_even_with_force`), and verified `provision --help` hides `--allow-lab-vhdx-bus`.
  - Replaced shared `$env:TEMP\usbat_ed25519_*_$PID.*` paths in [`scripts/sign_release.ps1`](scripts/sign_release.ps1) with an isolated per-run GUID directory (`usbat_sign_<guid>`) locked to a Protected CurrentUser-only NTFS DACL (`SetAccessRuleProtection($true, $false)` + CurrentUser `FullControl`) prior to writing DER key material, clearing `$seedBytes`/`$pkcs8Der` arrays, overwriting `priv.der` with zeros, and deleting the directory in `finally`.

### Fixed & Changed (`usbat-gui`, `usbat-cli`, CI, Pilot & Docs)

- **Win32 HiDPI / Small-Screen Vertical Scrolling, Bounded Auto-Guard Dialog & Same-Letter USB Swap Identity (`crates/usbat-gui/src/formatters.rs`, `win32_ui.rs`):**
  - Added `compute_vertical_scroll_metrics`, `sync_scroll_state`, monitor work-area outer window clamping (`run`, `resize_main_window_for_mode`, `WM_DPICHANGED`), dynamic `WS_VSCROLL` toggling, `-scroll_y` child & `paint_banners` coordinate offsetting, and `WM_SIZE` / `WM_VSCROLL` / `WM_MOUSEWHEEL` handling (`edit_log` wheel preserved; resets `scroll_y = 0` when collapsing to Simple Mode).
  - Capped `format_auto_guard_notification` `MessageBoxW` findings at `MAX_AUTOGUARD_DIALOG_FINDINGS = 10` while always logging full `format_scan_report_text` to `edit_log`.
  - Added `UsbDriveIdentity`, `usb_drive_identity`, and `detect_newly_arrived_usb_identities` (`(drive_letter, volume_guid, serial_number, size_bytes)`) so swapping different USB drives on the same drive letter (`E:`) triggers Auto-Guard reliably.
  - Added focus-aware `dialog_defid_for_focus` (`DM_GETDEFID` respects Cancel button focus on `Enter`) in both Confirm and Quarantine modals, expanded `OPENFILENAMEW` `file_buf` from `520` to `4096` `u16`s for `longPathAware`, and set `allow_lab_vhdx_bus: false` in GUI `ProvisionRequest`.
- **Web UI Busy Guard & Post-Restore Badge Sync (`crates/usbat-cli/src/webui_html.rs`):**
  - Added `if (state.busy || state.shutdownDone) return;` + `setBusy(true)` / `try ... finally { setBusy(false); }` around `applyManualBtn` click handling to eliminate concurrent manual path scan races.
  - Added `await silentScanUsb(target, false, false);` after `await loadQuarantine();` inside `executeRestoreQuarantinedItem` so `state.statusByPath[target]` and UI status badges refresh immediately after restoring a quarantined item.
- **Full 11/11-Step Live VHDX Pilot & Strengthened CI Gates (`scripts/Run-WindowsVHDX-Pilot.ps1`, `.github/workflows/ci-release.yml`):**
  - Updated [`scripts/Run-WindowsVHDX-Pilot.ps1`](scripts/Run-WindowsVHDX-Pilot.ps1) Step `G5-04` to run Phase 4a (without `--allow-lab-vhdx-bus` -> asserts exit `4` / `Err03UnsafeDriveBlocked`) and Phase 4b (with `--allow-lab-vhdx-bus` -> real NTFS provision exit `0`), enabling real execution of `G5-05` (Verify Pass), `G5-06` (Protected DACL + 0 Orphan SIDs on Root/`DATA_*`/`$RECYCLE.BIN`/`SVI`), `G5-07` (direct elevated `$tamperFile` write without `icacls`/`Set-Acl` Root overrides -> `Tampered` exit `3` -> `finally` removal -> post-cleanup `Pass` exit `0`), and `G5-08a` (`entry_count >= 2` in VHDX mode), requiring `11/11` `PASS` steps for `overall_status == 'PASS'`.
  - Updated [`.github/workflows/ci-release.yml`](.github/workflows/ci-release.yml): `macos-build-test` now runs `cargo clippy --workspace --all-targets -- -D warnings` and `cargo test --workspace`; `windows-msvc-build-pilot` pins `pefile==2024.8.26`, verifies `dist\USBAnToan_v3.msi` Property table (`ProductName == 'USB An Toan v3.3'`, `ProductVersion == '3.3.4.0'`, `Manufacturer == 'USBAnToan'`, `UpgradeCode` present) via `WindowsInstaller.Installer` COM with `FinalReleaseComObject` + GC cleanup so the MSI is never locked, and asserts `dist\pilot-report.json` `overall_status -eq 'PASS'`.
  - Synced `3.3.4` / `3.3.4.0` across workspace crates, CI, `deploy/` (`USBAnToan_v3.wxs`, `AppLocker_BlockRemovableExec.xml`, `Apply-USBAnToan-Baseline.ps1`, `SIEM_EventForwarding_Query.xml`, `WDAC_BlockRemovableExec_Supplemental.xml`), `scripts/` (`docs_release_gate.py`, `verify_pe_hardening.py`, `verify_webui_playwright.py`, `sign_release.ps1`, `Run-WindowsVHDX-Pilot.ps1`), `docs/`, `README.md`, and `plans/v3-upgrade/QA_CHECKLIST.md` (`SC-75`–`SC-78`, 78 total scenarios).

## [3.3.3] - 2026-12-05

**Reliability, Quarantine Bundle Recovery, Collision-Safe Copy, Win32 Soundness/Modal/Startup Fixes, WebUI/Watch Scope Hardening & Modern Deep Shield Vectors** — resolves all audit findings (`BUG-01` through `BUG-09`) across `usbat-core`, `usbat-cli`, `usbat-gui`, CI/CD, deployment policies, pilot validation, and documentation (`v3.3.3` / `3.3.3.0`).

### Fixed & Changed

- **Quarantined macOS Bundle Directory Listing & Safe Restore (`BUG-01` — `crates/usbat-core/src/vault.rs`):**
  - Added deterministic `hash_dir_bundle_streaming` (sorted relative walk skipping symlinks and hashing directory structure + regular file digests/byte totals) so `list_quarantine` surfaces quarantined `.app` / `.workflow` / `.action` bundle directories alongside single files.
  - Extended `restore_from_quarantine` to restore quarantined directory bundles recursively without symlinks using collision-safe target naming, atomic `fs::create_dir`, `open_file_no_follow` (`O_NOFOLLOW` + `create_new(true)`), rollback `fs::remove_dir_all` on copy failure, and recursive attribute/permission reset before `fs::remove_dir_all` cleanup in `.usbat_quarantine`.
- **Collision-Safe `safe-copy` & Strict Windows Path/Device-Name Guard (`BUG-02` — `crates/usbat-core/src/vault.rs`):**
  - Hardened `validate_safe_rel_path` to reject invalid UTF-8, control characters, Windows forbidden characters (`< > : " | ? * \ /`), trailing dots or spaces, and Windows DOS reserved device stems (`CON`, `PRN`, `AUX`, `NUL`, `CLOCK$`, `COM1`–`COM9`, `LPT1`–`LPT9`, and superscript `¹`/`²`/`³` variants) while emitting graceful `SafeCopyItem { status: "BLOCKED" }` entries instead of aborting batches.
  - Added `append_copy_collision_suffix` (`_2`, `_3`, ...) across `write_clean_output_bytes`, `copy_clean_file_streaming`, and `CdrMode::DangerzoneSubprocess` with `reject_symlink_path` + `create_new(true)` checks so same-stem files (e.g., `BaoCao.docx` alongside macro-disarmed `BaoCao.docm`) coexist cleanly as `BaoCao.docx` and `BaoCao_2.docx`.
- **Win32 Modal Z-Order, `WM_QUIT` Preservation, Quarantine Horizontal Scroll & `WatchBgState` Soundness (`BUG-03`, `BUG-07` — `crates/usbat-gui/src/win32_ui.rs`):**
  - Added `parent: HWND` to `ConfirmDialogState` and `QuarantineDialogState` and called `EnableWindow((*ptr).parent, TRUE)` **before** `DestroyWindow(hwnd)` across OK, Cancel, double-click, and `WM_CLOSE` paths so closing dialogs keeps `USBAnToan_v3.exe` in the foreground instead of dropping behind background windows.
  - Fixed modal message loops in `show_destructive_confirm_dialog` and `show_quarantine_picker_dialog` to preserve `WM_QUIT` (`PostQuitMessage`) instead of swallowing quit messages.
  - Added `WS_HSCROLL` and DPI-scaled `LB_SETHORIZONTALEXTENT` to `QUARANTINE_DLG_CLASS`'s `LISTBOX` so long quarantine filenames scroll horizontally without truncation.
  - Wrapped `--watch-bg` tray state in `RefCell<WatchBgState>`, eliminated mutable borrows across `Shell_NotifyIconW` / `ShellExecuteW`, and re-checked `GWLP_USERDATA` after shell RPCs to prevent re-entrancy aliasing or use-after-free.
- **Uninstall-Safe & `!`-Safe Windows Startup `.cmd` (`BUG-04a` / `BUG-04b` — `crates/usbat-cli/src/autostart.rs`, `crates/usbat-gui/src/formatters.rs`):**
  - Updated `render_entry_content` (`AutostartPlatform::Windows`) and `render_windows_autostart_cmd` to emit `setlocal DisableDelayedExpansion` (preventing `!` in install paths from corrupting batch variables) and an `if exist "<escaped>"` check before `start "" ...` (preventing `"Windows cannot find ..."` logon popups after uninstall or binary relocation).
- **Web UI Multi-User/System Scope Hardening & User-Private Auto-Guard Lockfile (`BUG-08` / `BUG-09` — `crates/usbat-cli/src/webui.rs`, `crates/usbat-cli/src/watch.rs`):**
  - Extended `is_dangerous_system_root` (`webui.rs`) to block exact multi-user/temp container roots (`/home`, `/Users`, `C:\Users`, `/tmp`, `/var`, `/private/var`) and `/proc`, `/sys`, `/dev`, `C:\ProgramData` (`%ProgramData%`) prefixes while keeping user subdirectories and temp sandboxes functional.
  - Moved `default_watch_lock_path` (`watch.rs`) from shared world-writable `/tmp` to user-private directories (`%LOCALAPPDATA%\USBAnToan\watch.lock` on Windows; `$XDG_RUNTIME_DIR/usbat_watch.lock` or `~/.usbat/watch.lock` `0700` on Unix) with parent-symlink rejection in `acquire_watch_lock_at`, eliminating `/tmp` PID-1 pre-creation DoS.
- **Modern Deep Shield Threat Vectors & Hidden Unsupported CLI Flag (`BUG-05a` / `BUG-05b` — `crates/usbat-core/src/shield.rs`, `crates/usbat-cli/src/main.rs`):**
  - Expanded Deep Shield (`shield.rs`) to detect `.appimage` (`EXECUTABLE_EXTENSIONS`), `.msc`, `.diagcab`, `.settingcontent-ms`, `.application`, `.appref-ms`, `.msix`, `.msixbundle`, `.appx`, `.appxbundle` (`DANGEROUS_SCRIPT_EXTENSIONS`), macOS `.terminal` (`MOTW_AND_MACOS_PAYLOAD_EXTENSIONS`), and Windows `.library-ms` / `.searchconnector-ms` (`SHORTCUT_VECTOR_EXTENSIONS`, escalating to `Critical` on `\\`, `\\?\UNC\`, `file://host`, `http://`, `https://`, `davwwwroot`, or `webdav` WebDAV/NTLM vectors) both on disk and inside `.zip` archives.
  - Hid unsupported `--bitlocker-passphrase` from `usbat-cli provision --help` (`#[arg(long, hide = true)]`) while preserving deterministic `ERR-13` rejection if explicitly passed.
- **Cross-Repo Version Sync, Pilot `.library-ms` Probe & Documentation (`BUG-06`):**
  - Synced version `3.3.3` / `3.3.3.0` across workspace `Cargo.toml`, `usbat-core` (`lib.rs`, module docstrings & tests), `usbat-cli` (`cli.rc`, `cli.manifest`, `webui_html.rs`, `main.rs`), `usbat-gui` (`app.rc`, `app.manifest`, `formatters.rs`), `.github/workflows/ci-release.yml` (preserving all 17 SHA-pinned Actions & live Chrome Playwright gate), `deploy/wix/USBAnToan_v3.wxs`, `deploy/gpo-wdac/*`, `scripts/*`, `docs/*`, `README.md`, and `plans/v3-upgrade/QA_CHECKLIST.md` (`SC-71`–`SC-74`).
  - Added a live `.library-ms` UNC/WebDAV NTLM probe (`DocsShare.library-ms`) to Step `G5-08b` in [`scripts/Run-WindowsVHDX-Pilot.ps1`](scripts/Run-WindowsVHDX-Pilot.ps1).

## [3.3.2] - 2026-12-06

**Full UI/UX Polish, WCAG AA Visual Accessibility & Real-Browser QA Release** — overhauls the Local Web UI for strict WCAG AA contrast, zero-emoji uniform 2px SVGs, mobile/reduced-motion ergonomics, multi-USB toast safety, and inline 2-step confirmations; adds native Windows Startup autostart, calm empty-USB button locking, and a selectable Win32 Quarantine Picker modal in `USBAnToan_v3.exe`; and enforces a live Headless Chrome Playwright QA gate in CI (`v3.3.2` / `3.3.2.0`).

### Changed & Fixed

- **Local Web UI Visual Accessibility, SVG Iconography & Live UX (`crates/usbat-cli/src/webui_html.rs`, `webui.rs`, `cli.rc`, `cli.manifest`):**
  - **WCAG AA Contrast (`>= 4.5:1`) in Light & Dark Modes:** Adjusted Dark-mode `--accent` from `#3b82f6` to `#2563eb` (hover `#1d4ed8`, `>= 5.17:1` with white text) and verified high-contrast `.action-btn-protect .action-sub`, `.action-btn:disabled`, `.input::placeholder`, `.pill`, `.usb-meta`, and `.switch-hint` tokens across both themes.
  - **Zero UI Emojis — Uniform 2px-Stroke Inline SVGs:** Removed all UI emojis from HTML and JS (`0` Unicode emojis in rendered DOM) and replaced them with crisp static inline `<svg>` icons plus a safe `createSvgIcon(name, size)` helper built solely via `document.createElementNS('http://www.w3.org/2000/svg', ...)` (zero `innerHTML`, zero external URLs).
  - **Touch Targets, Reduced Motion & Clean Hierarchy:** Enforced `>= 36px` desktop (`>= 44px` on `<= 600px` mobile) button/summary/control heights, added `@media (prefers-reduced-motion: reduce)` disabling animations/transitions, added `<h2 class="section-label">2. Chọn thao tác</h2>`, wrapped `.usb-meta` items in `white-space: nowrap` `.meta-chip` spans preventing orphan `"GB"` wraps, added a calm 32px SVG empty state + 3-step micro-guide (`Cắm USB → Quét & Dọn → Chép sạch`) with dynamic idle Result Card copy, upgraded `#themeBtn` with sun/moon SVG + `aria-pressed`, and cleaned `#customDestInput` static placeholder.
  - **Multi-USB Alert Preservation, Scan Error Recovery & Inline 2-Step Confirmations:** Added `state.activeThreatAlert` guard so late `Clean` auto-scans on a second USB never overwrite an active `tone-crimson` threat alert, transitioned `silentScanUsb` `catch` failures into an amber warning toast (`autoHideMs: 5000`) instead of hanging on `"đang tự kiểm tra an toàn..."`, and replaced native `window.confirm(...)` dialogs in `restoreQuarantinedItem` and `shutdownBtn` with non-blocking inline 2-step Confirm + `Hủy` buttons (6s auto-revert).
  - Bumped `crates/usbat-cli/assets/cli.rc` and `cli.manifest` to `3.3.2.0` (`ProductName = "USB An Toan v3.3"`, `asInvoker`) and added unit assertions for `prefers-reduced-motion`, zero UI emojis, and zero `window.confirm(`.
- **Win32 Native Autostart Toggle, Empty-USB Action Guard & Selectable Quarantine Picker (`crates/usbat-gui/src/formatters.rs`, `win32_ui.rs`, `app.rc`, `app.manifest`):**
  - Bumped `app.rc` and `app.manifest` to `3.3.2.0` (`ProductName = "USB An Toan v3.3"`, preserving `asInvoker`) and updated UI titles/banners to `v3.3.2`.
  - Added user-scope Windows Startup toggle (`ID_CHK_AUTOSTART`: **`Tự chạy nền khi bật Windows`**) backed by `windows_startup_cmd_path`, `render_windows_autostart_cmd` (`@echo off`, `chcp 65001 >nul`, `--watch-bg`, `%`→`%%`, control-char rejection), `windows_autostart_status_in`, and symlink-refusing `set_windows_autostart_in` with zero-overlap DIP coordinates across `96–192` DPI and zero Admin prompts.
  - Added calm empty-state action guard (`has_drive == false` disables `btn_simple_clean`, `btn_simple_protect`, `btn_simple_safecopy`, and `btn_simple_format` and displays calm empty-state text until a USB arrives).
  - Replaced single-newest Quarantine `MessageBoxW` with a DPI-aware selectable Win32 Quarantine Picker modal (`QUARANTINE_DLG_CLASS` with `LISTBOX`, `format_quarantine_picker_row`, `LBN_DBLCLK`/Enter/Esc, `modal_depth` safety, shared `wnd_brush_bg`, and final safety confirmation before `restore_from_quarantine`).

### Added & CI/QA

- **Live Headless Chrome Playwright Web UI, WCAG & E2E Gate (`scripts/verify_webui_playwright.py`, `.github/workflows/ci-release.yml`):**
  - Added [`scripts/verify_webui_playwright.py`](scripts/verify_webui_playwright.py) running 12 automated real-browser checks against a live `usbat-cli ui --no-open --no-idle-exit` server (`boot_redirect_scrub`, `zero_emojis_svg_icons`, `reduced_motion_css`, `responsive_no_overflow` across `1440×900`/`768×1024`/`375×812`, `touch_targets`, `wcag_contrast_light`, `wcag_contrast_dark`, `theme_toggle_interactive`, `advanced_drawer_interactive`, `multi_usb_alert_preservation`, `scan_failure_no_hang`, `inline_confirm_no_native_dialog`) with optional screenshots and `--json` reporting.
  - Integrated `Run Live Playwright Real-Browser UI, WCAG & E2E Gate (Chrome)` into `.github/workflows/ci-release.yml` (`linux-gates`, keeping all 17 GitHub Actions SHA-pinned) and synced release artifacts/WiX/GPO-WDAC/pilot/signing/docs (`3.3.2` / `3.3.2.0`), expanding [`plans/v3-upgrade/QA_CHECKLIST.md`](plans/v3-upgrade/QA_CHECKLIST.md) to 70 scenarios (`SC-01`–`SC-70`).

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

[3.3.4]: https://github.com/xuan2261/usb-antoan-v3/releases/tag/v3.3.4
[3.3.3]: https://github.com/xuan2261/usb-antoan-v3/releases/tag/v3.3.3
[3.3.2]: https://github.com/xuan2261/usb-antoan-v3/releases/tag/v3.3.2
[3.3.1]: https://github.com/xuan2261/usb-antoan-v3/releases/tag/v3.3.1
[3.3.0]: https://github.com/xuan2261/usb-antoan-v3/releases/tag/v3.3.0
[3.2.0]: https://github.com/xuan2261/usb-antoan-v3/releases/tag/v3.2.0
[3.1.0]: https://github.com/xuan2261/usb-antoan-v3/releases/tag/v3.1.0
[3.0.0]: https://github.com/xuan2261/usb-antoan-v3/releases/tag/v3.0.0
