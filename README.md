# USB An Toàn v3.3.4 — Live VHDX NTFS Pilot, Win32 HiDPI Scroll, Keygen/Signing Hardening & Cross-OS Polish

- **Version:** `3.3.4` — **Double-Click Cross-OS Simple Edition (Windows / macOS Universal / Linux)** + Tier-2 Windows Enterprise Hardening (Single Source of Truth across Workspace `Cargo.toml`, PE `VS_VERSIONINFO` `3.3.4.0`, `RT_MANIFEST` `asInvoker`, CLI `--version`, GUI title, WiX MSI `3.3.4.0`, macOS `Info.plist`, and Docs)
- **Publisher / Identity:** `USBAnToan` (`%ProgramFiles%\USBAnToan\`, `%ProgramData%\USBAnToan\Logs\`, Windows Event Log `USBAnToan`, personal key store `~/.usbat/`, macOS bundle `vn.usbantoan.app`)
- **Double-Click Ready Platforms:**
  - **Windows `x64`** (10 LTSC 1809+ / 11): **`USBAnToan_v3.exe`** (`asInvoker` — zero-UAC launch into compact `660×470` v2.6-style Simple Mode featuring native **`Tự chạy nền khi bật Windows`** checkbox with uninstall-safe `if exist` + `setlocal DisableDelayedExpansion`, dynamic **HiDPI/small-screen vertical scrolling**, same-letter `UsbDriveIdentity` swap detection, bounded Auto-Guard dialog `<= 10` items with full log output, focus-aware `DM_GETDEFID`, `4096`-`u16` long-path pickers, calm empty-USB button guard, selectable horizontal-scrolling **Kho Cách Ly** picker modal with Z-order & `WM_QUIT` preservation, and on-demand UAC elevation only when formatting/provisioning NTFS), **`usbat-cli.exe`** (double-click opens 3-button Local Web UI and detaches the console window automatically), **`USBAnToan_v3.msi`** (COM-verified Property table), **`USBAnToan_v3.3.4_Windows_x64_PilotBundle.zip`** *(SmartScreen: verify `SHA256SUMS.txt` → **More info → Run anyway**)*
  - **macOS Universal (`arm64` + `x86_64`):** **`USBAnToan_v3.3.4_macOS_Universal.zip`** (double-click **`USB An Toan.app`** — direct Universal Mach-O binary, `AppIcon.icns`, `LSUIElement=true`, ad-hoc `codesign`; on macOS 15 Sequoia use **System Settings → Privacy & Security → Open Anyway**) + raw `usbat-cli-macos-universal`
  - **Linux `x64`:** **`USBAnToan_v3.3.4_Linux_x64.tar.gz`** (extract and run **`./install.sh`** once to install `usbat-cli` + `~/.local/share/applications/USBAnToan.desktop` without `sudo`, or run **`Mo_USB_An_Toan.sh`**) + raw `usbat-cli-linux-x86_64`
- **USB Compatibility:** Works out-of-the-box on **any ordinary USB** (`exFAT` for Windows/macOS/Linux/printers, or `NTFS`) with automatic Cross-OS removable USB discovery (`list-usb`, including `DRIVE_FIXED` `BusTypeUsb` drives on Windows); Windows Enterprise `provision` hardens NTFS 3.1 with Well-Known Binary SIDs (`S-1-5-18`, `S-1-5-32-544`, `S-1-1-0`) via atomic handle-based `SetSecurityInfo` (`FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT`) Protected DACLs (`D:P`, zero self-locking `Deny S-1-1-0`, read/write down to Windows 7 SP1+)
- **Honest Security Boundary:** Read [`docs/SECURITY_BOUNDARY_CONTRACT.md`](docs/SECURITY_BOUNDARY_CONTRACT.md) — 1 ordinary USB + `v3.3.4` gives strong Tamper Detection + Hardened Deep Shield Blocking + Pure-Rust OOXML/XLM Disarming + Collision-Safe `safe-copy` + Bundle Quarantine/Restore + Single-Use `/?boot=` / `HttpOnly` Cookie / USB-Scoped Loopback Local UI + `O_NOFOLLOW` Keygen/Audit + Private CurrentUser-DACL Signing Temp Dir + Uninstall-Safe User-Scope Autostart + Zero-Shell Folder Open (\$0 extra hardware); only a hardware write-protect switch (\$25–\$70) physically stops a foreign host from writing, and Dangerzone Pixel-CDR is recommended for high-risk stranger docs.
- **Multi-OS Releases (`v3.3.4`) & Live Playwright + Full VHDX CI:** [`github.com/xuan2261/usb-antoan-v3/releases`](https://github.com/xuan2261/usb-antoan-v3/releases) — [`ci-release.yml`](.github/workflows/ci-release.yml) (all 17 GitHub Actions pinned to 40-char SHAs, pinned `pefile==2024.8.26`) runs `cargo test --workspace` & `cargo clippy --workspace --all-targets -- -D warnings` across Linux, **macOS**, and Windows MSVC, `node --check`, `desktop-file-validate`, the **Live Headless Chrome Playwright UI/WCAG/Responsive/E2E Gate (`scripts/verify_webui_playwright.py`, 12 real-browser checks)**, COM-verifies `USBAnToan_v3.msi` Property table (`FinalReleaseComObject` + GC cleanup), runs the full **11/11-step Live VHDX NTFS Pilot (`overall_status == PASS`)**, enforces `verify_pe_hardening.py --expected-uac asInvoker --require-cfg` (`PE-01`–`PE-12`), and publishes combined `SHA256SUMS.txt` ([Changelog](CHANGELOG.md))
- **Support Channel:** Đội ngũ phát triển USBAnToan (Cổng hỗ trợ kỹ thuật nội bộ / Hộp thư quản trị hệ thống).

---

## 30-Second Quick Start — Bấm Đúp Là Chạy (Windows / macOS / Linux)

**Mở lên → Chọn USB → Bấm 1 nút → Xong!** Protect **1 ordinary USB (`exFAT` or `NTFS`)** with **zero commands, zero Admin privileges, zero remote server**:

1. **Double-click to launch:**
   - **Windows:** Double-click **`USBAnToan_v3.exe`** (opens immediately with **zero UAC prompt** in compact `660×470` v2.6-style Simple Mode; on-demand UAC runs only for *Tạo mới USB An Toàn (Format)*) or double-click **`usbat-cli.exe`** (auto-launches the 3-button Local Web UI and hides the console).
   - **macOS (`arm64` + `x86_64` Universal):** Extract `USBAnToan_v3.3.4_macOS_Universal.zip` and double-click **`USB An Toan.app`** *(first launch on macOS 15 Sequoia: **System Settings → Privacy & Security → Open Anyway**)*.
   - **Linux (`x64`):** Extract `USBAnToan_v3.3.4_Linux_x64.tar.gz` and run **`./install.sh`** once (installs `usbat-cli` into `~/.local/bin` and `USBAnToan.desktop` into your application menu with zero `sudo`, avoiding GNOME opening `.desktop` in a text editor) or run **`Mo_USB_An_Toan.sh`**.
2. **Pick your auto-detected USB** (honest status badges: **Đã niêm phong (chưa quét)** → **An toàn** / **Có virus** / **Chưa bảo vệ**; action buttons lock calmly when 0 USBs are attached) and click **1 of 3 simple buttons**:
   - **`Bảo vệ USB này`** — Silently creates your local personal key (`~/.usbat/`, `0600` + `O_NOFOLLOW` / Owner-only DACL), auto-cleans threats, and seals clean files before you visit a print shop or foreign PC (refuses to auto-seal if `Tampered` or non-disarmable `High`/`Critical` threats remain).
   - **`Quét & Làm sạch`** — Runs Deep Shield + tamper verification (zero writes if clean; resiliently quarantines threats including `.app`/`.workflow`/`.action` bundle dirs and unhides worm-hidden folders if infected; multi-USB scans preserve active threat alerts without overwriting).
   - **`Lấy tài liệu sạch`** — Disarms Office VBA Macros/XLM 4.0/ActiveX/OLE/DDE/External Links with **collision-safe suffixing (`_2`, `_3`)** when e.g. `BaoCao.docx` + disarmed `BaoCao.docm` collide, **rejects Windows reserved device names (`CON`, `NUL`, `PRN`, `AUX`, `COM1-9`, `LPT1-9`), trailing dots/spaces, and forbidden chars (`< > : " | ? *`)**, blocks OLE2/RTF macros & active PDFs (including `/ObjStm` compressed & `/Encrypt`), copies clean files to `Desktop/USBAnToan_TaiLieuSach/`, and **automatically opens the clean folder** via direct OS file manager (`argv`, zero shell).
   - *(Windows `USBAnToan_v3.exe` also includes a 4th v2.6-style button with a UAC shield: **`Tạo mới USB An Toàn (Format)`** for on-demand elevated 1-click NTFS hardening with safe defaults and single drive-letter confirmation).*
3. **Flip 1 toggle for background Auto-Guard:** Turn on **`Tự chạy khi bật máy`** in the Web UI (`usbat-cli autostart enable`) or check **`Tự chạy nền khi bật Windows`** directly inside `USBAnToan_v3.exe` (strictly current-user scope, zero Admin/root; uses `setlocal DisableDelayedExpansion` + `if exist` in `USBAnToan_AutoGuard.cmd` so `!` in paths and uninstalls never error, launching `--watch-bg` tray balloon watcher on Windows / `launchctl` LaunchAgent on macOS / XDG autostart on Linux), and keep **`[✓] Tự quét khi cắm USB`** checked in `USBAnToan_v3.exe` (detects same-letter USB swaps via `UsbDriveIdentity`, caps dialog summary at `<= 10` items while logging full details). All power-user controls (selectable horizontal-scroll Quarantine Restore picker for files and `.app`/`.workflow`/`.action` bundles, manual paths, `selftest-ro`, BitLocker, Org Ed25519 keys) stay neatly collapsed inside **`Tùy chọn nâng cao`**.

- **Web UI Polish & Win32 Reliability (`v3.3.4`, verified by Live Headless Chrome Playwright QA `scripts/verify_webui_playwright.py`):**
  - **WCAG AA Contrast (`>= 4.5:1`)** across all headings, labels, buttons, sublabels, disabled states, and placeholders in both Light and Dark modes (`--accent: #2563eb`), `@media (prefers-reduced-motion: reduce)`, `>= 36px` desktop / `>= 44px` mobile touch targets, zero UI emojis (uniform 2px inline SVGs via `createElementNS`, zero `innerHTML`), non-blocking inline 2-step confirmations, `applyManualBtn` `setBusy` guard + post-restore `silentScanUsb` badge sync, and Win32 dynamic vertical scrolling (`>= 144` DPI / `768p`), focus-aware `DM_GETDEFID`, modal parent-enable Z-order/focus restoration + `WM_QUIT` preservation + horizontal `LISTBOX` scrolling.
- **Deep Shield `v3.3.4` protection included out-of-the-box (Pure Rust, zero extra crates):**
  - Disguised Windows PE / Linux ELF / `.appimage` / macOS Mach-O binaries (magic-byte sniffing distinguishing Fat Mach-O from Java `.class`), `.lnk` shortcut worms calling LOLBins (`cmd`/`powershell`/`msiexec` ASCII & UTF-16LE), 3-OS dangerous scripts, Unicode BiDi `U+202E`, double-extension spoofs, zip bombs.
  - Hardened `.zip` & OOXML inspection (requires `[Content_Types].xml` to prevent OOXML decoy bypass, probes EOCD regardless of prepended bytes, inspects `> 64 MiB` archives/PDFs fail-closed, checks up to `10,000` entry names + nested `.zip` depth `<= 2`, blocks Zip-Slip), **`.library-ms`/`.searchconnector-ms`/`.url`/`.scf`/`desktop.ini`/`.webloc`/`.inetloc` WebDAV/UNC/NTLM/protocol hijacks** (incl. `\\?\UNC\`, `http://`/`https://`/`davwwwroot`/`webdav`), MotW & Windows admin/installer payloads (**`.settingcontent-ms`**, **`.msc`**, **`.diagcab`**, **`.msix`/`.msixbundle`/`.appx`/`.appxbundle`/`.application`/`.appref-ms`**), **macOS bundle directories** (`.app`/`.workflow`/`.action`/`.terminal`/`.iso`/`.img`/`.vhd`/`.vhdx`/`.chm`/`.scpt`, with full directory listing/restore in `quarantine`/`restore`), active `.svg` (`<script`/`<foreignObject>`/`javascript:`/`onload=`/`onerror=`/`onbegin=`/`onclick=`/`onfocus=`), and bounded depth-6 worm-trap scanning across `$RECYCLE.BIN`, `RECYCLER`, `System Volume Information`, and `.Trashes`.
  - Full-tree Ed25519 SHA-256 tamper/ransomware detection (warns when vault manifest lacks a verifying key), active PDF inspection (`/FlateDecode` `/ObjStm` bounded decompression + `/GoToR`/`/GoToE`/`/SubmitForm`/`/ImportData`/`/Encrypt`), Pure-Rust OOXML disarming (UTF-16LE/BE + XML entity decoding, strips `vbaProject.bin`, `xl/macrosheets/` XLM 4.0, ActiveX, OLE, `DDE`/`DDEAUTO`, `TargetMode="External"` links; `.docm`/`.xlsm`/`.pptm` → `.docx`/`.xlsx`/`.pptx` with collision-safe `_2`, `_3` naming), and OLE2/RTF macro detection.
- Full Vietnamese 30-second guide & admin manual: [`docs/HDSD_USB_AnToan_v3.3.md`](docs/HDSD_USB_AnToan_v3.3.md).

---

## Architecture & Workspace Layout

`usb-antoan-v3` separates cross-OS security logic (`usbat-core`) from thin CLI / Local Web UI (`usbat-cli`) and native Windows GUI (`usbat-gui`) frontends so all 1-click composite workflows, Deep Shield inspectors, Cross-OS mount auto-discovery, OOXML disarming, Ed25519 vault sealing, directory & file quarantine restore, collision-safe `safe-copy`, user-scope autostart, loopback UI security, safety guards, canonical SDDL ACLs (`SetSecurityInfo` + `FILE_FLAG_BACKUP_SEMANTICS`), and fail-closed pipeline invariants are deterministically unit- and scenario-tested.

```text
usb-antoan-v3/
├── .cargo/config.toml                         # Linux -> Windows x64 mingw-w64 & MSVC CFG/CET hardening flags
├── Cargo.toml                                 # Workspace root (version = "3.3.4", flate2 + zeroize)
├── crates/
│   ├── usbat-core/                            # Core library: 1-Click Vault & File/Bundle Quarantine Restore (vault.rs), Deep Shield (shield.rs),
│   │   ├── src/                               # Cross-OS USB Discovery (mount.rs), safety (<=2 GiB lab VHDX gate), Protected DACLs (acl.rs), SetSecurityInfo (win32.rs), audit
│   │   ├── tests/scenarios_test.rs            # Enterprise scenario suite (SC-01..SC-34)
│   │   ├── tests/shield_adversarial_test.rs   # Personal Cross-OS Shield adversarial suite (SC-35..SC-40)
│   │   ├── tests/shield_v32_test.rs           # Deep Shield, Cross-OS Mount & Quarantine Restore suite (SC-41..SC-48)
│   │   ├── tests/oneclick_v33_test.rs         # 1-Click Simple Edition composite workflow & safe folder open suite (SC-49..SC-54)
│   │   └── tests/hardening_v331_test.rs       # Hardening, bundle restore, safe-copy, modern vector & lab VHDX guard suite (SC-55..SC-64, SC-71..SC-75)
│   ├── usbat-cli/                             # Zero-arg UI (console-free on Win) + WCAG AA SVG Web UI + O_NOFOLLOW Keygen + Autostart + Auto-Guard
│   └── usbat-gui/                             # Native Win32 Unicode GUI -> USBAnToan_v3.exe (asInvoker, HiDPI V-Scroll, UsbDriveIdentity, Startup toggle, H-scroll Quarantine picker, --watch-bg tray)
├── deploy/
│   ├── gpo-wdac/                              # Air-gapped Windows endpoint baseline (AppLocker v3.3, WDAC template 3.3.4.0, ASR, SIEM WEF)
│   │   └── Apply-USBAnToan-Baseline.ps1       # Audit / Enforce / Rollback endpoint hardening script (3.3.4)
│   └── wix/USBAnToan_v3.wxs                   # WiX Toolset v4 x64 MSI manifest (3.3.4.0, Registry 3.3.4, MajorUpgrade preserving INSTALLDESKTOPSHORTCUT)
├── scripts/
│   ├── verify_webui_playwright.py             # Live Headless Chrome Playwright QA gate (12 WCAG AA, SVG/0-emoji, responsive, multi-USB & inline-confirm checks)
│   ├── Run-WindowsVHDX-Pilot.ps1              # Turnkey Gate G5 11/11-step Windows x64 VHDX pilot (Phase 4a ERR-03 + Phase 4b --allow-lab-vhdx-bus NTFS/ACL/Tamper/Audit + Step 8b Deep Shield + Step 8d UI Smoke)
│   ├── sign_release.ps1                       # Internal PKI Authenticode signing, PowerShell SHA256SUMS.txt, OpenSSL Ed25519 sig (private CurrentUser-DACL temp dir), CycloneDX SBOM
│   ├── verify_pe_hardening.py                 # Automated PE32+ / ASLR / DEP / RT_MANIFEST (--expected-uac) / VS_VERSIONINFO / PE-11 / PE-12 (--require-cfg) gate
│   └── docs_release_gate.py                   # Automated OPSEC / PII / password / brand / code+deploy version-drift gate
├── docs/
│   ├── HDSD_USB_AnToan_v3.3.md                # Vietnamese Manual (30-Second Double-Click Quick Start + Deep Shield + Enterprise Admin)
│   └── SECURITY_BOUNDARY_CONTRACT.md          # Honest Personal Shield, Cookie/Scope-Hardened Web UI, Autostart, Protected DACL (D:P), Lab VHDX & Tier-2/3
└── plans/v3-upgrade/
    ├── plan.md                                # Architecture & 5-gate release plan (G1–G5)
    ├── CONTRACT.md                            # Frozen v3.0 core Rust API contract
    ├── CONTRACT_V31.md                        # Frozen v3.1 Personal Shield & Vault API contract
    ├── CONTRACT_V32.md                        # Frozen v3.2 Local Web UI, Auto-Guard, Mount & Deep Shield contract
    ├── CONTRACT_V33.md                        # Frozen v3.3 Simple 1-Click Edition, Autostart & Double-Click Packaging contract
    ├── CONTRACT_V331.md                       # Frozen v3.3.1 Hardening, Security & Real-World Reliability contract
    └── QA_CHECKLIST.md                        # 78-scenario (SC-01..SC-78) QA traceability matrix
```

---

## Build & Cross-Compilation

### 1. Native Tests, Clippy & Personal CLI Build (Linux, macOS, or Windows)

```bash
# Run full workspace unit & scenario suites (SC-01..SC-78) + strict Clippy
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings

# Build native Personal CLI + 1-Click Local Web UI binary on Linux x64 or macOS Universal
cargo build --release -p usbat-cli

# Smoke-test read-only Autostart status, Cross-OS mount discovery & hardened loopback Local Web UI security gate
./target/release/usbat-cli autostart status --json
./target/release/usbat-cli list-usb --json
./target/release/usbat-cli ui --smoke-test

# Run Live Headless Chrome Playwright UI, WCAG AA, SVG/0-Emoji, Responsive & E2E Gate (12 checks)
python3 scripts/verify_webui_playwright.py --binary ./target/release/usbat-cli
```

### 2. Cross-Compile Windows `x64` Release Binaries from Linux

Requires the Rust `x86_64-pc-windows-gnu` target and `mingw-w64` (`x86_64-w64-mingw32-gcc`, `x86_64-w64-mingw32-windres`). Linker hardening flags (`--dynamicbase`, `--high-entropy-va`, `--nxcompat`, `--tsaware`, static `libgcc`/`winpthread`) are configured in [`.cargo/config.toml`](.cargo/config.toml):

```bash
cargo clippy --workspace --all-targets --target x86_64-pc-windows-gnu -- -D warnings
cargo build --release --target x86_64-pc-windows-gnu
```

Outputs:
- `target/x86_64-pc-windows-gnu/release/usbat-cli.exe`
- `target/x86_64-pc-windows-gnu/release/USBAnToan_v3.exe`

### 3. Native Windows MSVC Build (Static CRT + CFG + CET)

```powershell
cargo clippy --workspace --all-targets --target x86_64-pc-windows-msvc -- -D warnings
cargo build --release --target x86_64-pc-windows-msvc
```

---

## CLI Quick Reference (`usbat-cli`)

Both `usbat-cli.exe` and `USBAnToan_v3.exe` run with `asInvoker` — launching `usbat-cli` with **zero arguments** opens the 3-button Local Web UI automatically (and detaches any auto-spawned console on Windows), and all Personal Cross-OS commands (`ui`, `autostart`, `list-usb`, `watch`, `seal`, `scan`, `clean`, `quarantine`, `restore`, `safe-copy`, `selftest-ro`) plus `inspect`, `verify`, `keygen`, and `audit-verify` run without Admin elevation; only Windows NTFS `provision` requires Local Administrator (`ERR-01`).

### Personal Cross-OS Commands (Windows / macOS / Linux)

```bash
# Double-click / zero-arg launch -> automatically opens 3-button Local Web UI
usbat-cli

# Launch 1-Click Cross-OS Local Web Dashboard (127.0.0.1, /?boot= nonce -> HttpOnly cookie, X-USBAT-Token, CSP nonce)
usbat-cli ui [--port 0] [--no-open] [--no-idle-exit] [--smoke-test]

# Manage user-scope Auto-Guard startup entry across Windows/macOS/Linux (zero Admin/root)
usbat-cli autostart status|enable|disable [--json]

# Auto-discover mounted removable USB drives across Windows, macOS, and Linux (zero-admin)
usbat-cli list-usb [--json]

# Real-Time Auto-Guard daemon: auto-scans newly plugged-in USBs read-only and alerts immediately
usbat-cli watch [--interval-ms 1500] [--once] [--auto-clean] [--json]

# Seal all clean files on an exFAT/NTFS USB with personal Ed25519 key (~/.usbat/); [PATH] optional if 1 USB mounted
usbat-cli seal [PATH] [--label USB_ANTOAN] [--key-dir <DIR>] [--force] [--json]

# Deep Shield scan (.lnk, PE/ELF/Mach-O/.appimage, .url/.library-ms/.searchconnector-ms UNC/WebDAV, .settingcontent-ms/.msc/.diagcab/.msix, .zip inner/nested/decoy/Zip-Slip, .svg, .app/.workflow/.action/.terminal/.iso/.chm, $RECYCLE.BIN/SVI/.Trashes, BiDi, OOXML/OLE2/RTF, PDF /ObjStm)
usbat-cli scan [PATH] [--key-dir <DIR>] [--verifying-key-hex <HEX>] [--json]

# Quarantine detected threats into .usbat_quarantine/ (non-exec) & unhide worm-hidden user files
usbat-cli clean [PATH] [--key-dir <DIR>] [--verifying-key-hex <HEX>] [--json]

# List quarantined files AND macOS bundle directories (.app/.workflow/.action) with SHA-256 hashes & restore suggestions
usbat-cli quarantine [PATH] [--json]

# Safely restore a quarantined file or bundle directory (blocks traversal/symlinks/.usbat_quarantine; never overwrites existing items)
usbat-cli restore <QUARANTINE_NAME> [PATH] [--dest <REL_PATH>] [--json]

# Copy clean & OOXML-disarmed documents to PC (collision-safe _2/_3, blocks reserved Windows names/forbidden chars/active PDFs; optional --cdr dangerzone)
usbat-cli safe-copy <USB_PATH> <DEST_DIR> [--cdr office|dangerzone|none] [--allow-pdf-active] [--key-dir <DIR>] [--json]

# Verify genuine Hardware Write-Protect switch on Read-Only USB drives
usbat-cli selftest-ro [PATH] [--json]
```

### Windows Organization Provisioning & Audit Commands

```powershell
# Inspect attached drives with Pre-Flight Drive Safety Guard verdicts
usbat-cli inspect [--json] [--allow-fixed-usb]

# Generate organization Ed25519 signing keypair (rejects symlink target/ancestors even with --force; O_NOFOLLOW + 0600 on Unix)
usbat-cli keygen --out-private <private.key> --out-public <public.pub>

# Provision a hardened Tier-2 NTFS USB (requires Administrator; supports --dry-run; hidden --allow-lab-vhdx-bus for <=2 GiB lab VHDX only)
usbat-cli provision --drive E --confirm-drive E --label USB_ANTOAN `
    [--unit-id ORG-DEFAULT] [--data-dir DATA_XXXXXXXX] `
    [--profile data-only-noexec|standard|read-only] [--format quick|zero-fill] `
    [--bitlocker --recovery-key-path <path> --confirm-recovery-last4 <4chars>] `
    [--signing-key-file <private.key>] `
    [--audit-log "%ProgramData%\USBAnToan\Logs\audit.jsonl"] [--dry-run] [--json]

# Verify Windows NTFS ACLs (Protected DACL D:P), Well-Known SIDs & Ed25519 manifest (no Admin required)
usbat-cli verify --drive E [--verifying-key-hex <hex> | --verifying-key-file <public.pub>] [--json]

# Verify tamper-evident hash chain of JSONL audit logs
usbat-cli audit-verify --log "%ProgramData%\USBAnToan\Logs\audit.jsonl" [--json]
```

**Standardized CLI Exit Codes:** `0` Success / `Clean` / `PASS` · `1` System/IO/input error · `2` `Suspicious` / `Infected` / Verification `FAIL` / `ERR-14` · `3` `Tampered` · `4` Safety Guard / privilege / confirmation / BitLocker guard (`ERR-01`..`ERR-06`, `ERR-13`) · `5` Volume locked by process (`ERR-07`).

---

## Quick-Start Windows Pilot & Enterprise Release

Run end-to-end 11/11-step Gate G5 validation (`overall_status == PASS` — Phase 4a default Virtual-bus `ERR-03` guard + Phase 4b hidden `--allow-lab-vhdx-bus` live VHDX NTFS provision/verify/ACL/`G5-07` tamper + post-cleanup verify/`G5-08a` `>= 2` audit entries + Step `8b` Deep Shield `.lnk`/PE/`.url`/`.zip`/`.library-ms` + Quarantine/Restore + Step `8d` read-only `autostart status` + `list-usb` + `ui --smoke-test`) and offline release packaging on a clean Windows 10 LTSC (1809+) / Windows 11 `x64` workstation (Administrator PowerShell):

```powershell
# 1. Gate G5 Turnkey Pilot — full 11-step 128 MB VHDX NTFS + Deep Shield/Restore + Autostart/UI smoke (emits pilot-report.json PASS)
.\scripts\Run-WindowsVHDX-Pilot.ps1

# 2. Preview & deploy paired endpoint execution-block baseline (Audit -> Enforce; provide Internal PKI -CertPath for WDAC)
.\deploy\gpo-wdac\Apply-USBAnToan-Baseline.ps1 -Mode Audit -WhatIf
.\deploy\gpo-wdac\Apply-USBAnToan-Baseline.ps1 -Mode Enforce -PolicyEngine Both -CertPath C:\PKI\USBAnToan-CodeSigning.cer

# 3. Build x64 MSI installer via WiX Toolset v4 (3.3.4.0 -> %ProgramFiles%\USBAnToan\)
wix build deploy\wix\USBAnToan_v3.wxs -arch x64 -o dist\USBAnToan_v3.msi

# 4. Sign EXEs + MSI offline with Internal PKI Authenticode & emit SHA256SUMS.txt + Ed25519 sig (private CurrentUser-DACL temp dir) + SBOM
.\scripts\sign_release.ps1 -DistDir .\dist -CertThumbprint "<40-HEX-THUMBPRINT>" -OfflineMode `
    -GenerateEd25519KeyIfMissing -Ed25519PrivateKeyPath C:\Keys\release.key -Ed25519PublicKeyPath C:\Keys\release.pub
```

---

## Verification & Release Gates (`G1`–`G5`)

All 5 release gates defined in [`plans/v3-upgrade/QA_CHECKLIST.md`](plans/v3-upgrade/QA_CHECKLIST.md) must pass with exit code `0` prior to distribution:

```bash
# G1: Workspace unit & scenario suites (SC-01..SC-78) + Clippy + node --check + Autostart/List-USB/UI smoke + Live Chrome Playwright QA
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
./target/release/usbat-cli autostart status --json
./target/release/usbat-cli list-usb --json
./target/release/usbat-cli ui --smoke-test
python3 scripts/verify_webui_playwright.py --binary ./target/release/usbat-cli

# G2: Cross-compile Windows x64 release binaries & verify PE32+ hardening + asInvoker + CFG (PE-12) + PE-11 brand sanitization
cargo clippy --workspace --all-targets --target x86_64-pc-windows-gnu -- -D warnings
cargo build --release --target x86_64-pc-windows-gnu
/usr/bin/python3 scripts/verify_pe_hardening.py --expected-version 3.3.4.0 --expected-product "USB An Toan v3.3" --expected-uac asInvoker target/x86_64-pc-windows-gnu/release/*.exe

# G3: Verify docs, deploy & scripts OPSEC hygiene + zero version/product-name drift
/usr/bin/python3 scripts/docs_release_gate.py --strict --include-code --expected-version 3.3.4 Cargo.toml crates/ deploy/ docs/ plans/ scripts/ README.md CHANGELOG.md .github/
```

- **G4:** Validate XML/WXS (`deploy/gpo-wdac/*.xml`, `deploy/wix/USBAnToan_v3.wxs`), double-click macOS Universal `.app` (`USBAnToan_v3.3.4_macOS_Universal.zip`, `AppIcon.icns`, `LSUIElement=true`, `plutil -lint`, `codesign` + `cargo test/clippy --workspace`), Linux launcher bundle (`USBAnToan_v3.3.4_Linux_x64.tar.gz` with `./install.sh` + `desktop-file-validate`), Windows MSVC EXEs (`--expected-uac asInvoker --require-cfg`) & COM-verified MSI + `USBAnToan_v3.3.4_Windows_x64_PilotBundle.zip` + combined `SHA256SUMS.txt`, and offline signing via [`scripts/sign_release.ps1`](scripts/sign_release.ps1).
- **G5:** Execute full 11/11-step clean Windows 10/11 `x64` VHDX NTFS provision/verify/ACL/tamper + Step 8b Deep Shield (incl. `.library-ms` UNC)/Restore + Step 8d `autostart status` / `list-usb` / `ui --smoke-test` pilot (`overall_status == PASS`) via [`scripts/Run-WindowsVHDX-Pilot.ps1`](scripts/Run-WindowsVHDX-Pilot.ps1) and paired baseline [`deploy/gpo-wdac/Apply-USBAnToan-Baseline.ps1`](deploy/gpo-wdac/Apply-USBAnToan-Baseline.ps1).

---

## Documentation & Deployment Links

- **Multi-OS Prebuilt Releases (`v3.3.4`):** [`github.com/xuan2261/usb-antoan-v3/releases`](https://github.com/xuan2261/usb-antoan-v3/releases)
- **User & Admin Manual (Vietnamese — 30-Second Double-Click Quick Start + Admin):** [`docs/HDSD_USB_AnToan_v3.3.md`](docs/HDSD_USB_AnToan_v3.3.md)
- **Honest Security Boundary Contract (`v3.3.4` — Web UI Cookie/Scope, Autostart, Protected DACL, Lab VHDX & Tier-2/3):** [`docs/SECURITY_BOUNDARY_CONTRACT.md`](docs/SECURITY_BOUNDARY_CONTRACT.md)
- **Release Notes (Changelog):** [`CHANGELOG.md`](CHANGELOG.md)
- **GitHub Actions Multi-OS CI/Release Workflow:** [`.github/workflows/ci-release.yml`](.github/workflows/ci-release.yml)
- **Live Headless Chrome Playwright Web UI QA Gate:** [`scripts/verify_webui_playwright.py`](scripts/verify_webui_playwright.py)
- **Endpoint Execution-Block Policy Baseline (GPO/WDAC/AppLocker/ASR/SIEM):** [`deploy/gpo-wdac/Apply-USBAnToan-Baseline.ps1`](deploy/gpo-wdac/Apply-USBAnToan-Baseline.ps1)
- **Turnkey Gate G5 Windows Pilot Script:** [`scripts/Run-WindowsVHDX-Pilot.ps1`](scripts/Run-WindowsVHDX-Pilot.ps1)
- **WiX v4 MSI Installer Manifest:** [`deploy/wix/USBAnToan_v3.wxs`](deploy/wix/USBAnToan_v3.wxs)
- **Offline Release Signing & SBOM Script:** [`scripts/sign_release.ps1`](scripts/sign_release.ps1)
- **QA Traceability Matrix (`SC-01`–`SC-78`):** [`plans/v3-upgrade/QA_CHECKLIST.md`](plans/v3-upgrade/QA_CHECKLIST.md)
- **Frozen Rust API Contracts:** [`plans/v3-upgrade/CONTRACT.md`](plans/v3-upgrade/CONTRACT.md) | [`plans/v3-upgrade/CONTRACT_V31.md`](plans/v3-upgrade/CONTRACT_V31.md) | [`plans/v3-upgrade/CONTRACT_V32.md`](plans/v3-upgrade/CONTRACT_V32.md) | [`plans/v3-upgrade/CONTRACT_V33.md`](plans/v3-upgrade/CONTRACT_V33.md) | [`plans/v3-upgrade/CONTRACT_V331.md`](plans/v3-upgrade/CONTRACT_V331.md)
