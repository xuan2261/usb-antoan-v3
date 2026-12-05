# USB An Toàn v3.3.0 — Siêu Đơn Giản (1-Click Simple Edition)

- **Version:** `3.3.0` — **Double-Click Cross-OS Simple Edition (Windows / macOS / Linux)** + Tier-2 Windows Enterprise Hardening (Single Source of Truth across Workspace `Cargo.toml`, PE `VS_VERSIONINFO` `3.3.0.0`, `RT_MANIFEST`, CLI `--version`, GUI title, WiX MSI, macOS `Info.plist`, and Docs)
- **Publisher / Identity:** `USBAnToan` (`%ProgramFiles%\USBAnToan\`, `%ProgramData%\USBAnToan\Logs\`, Windows Event Log `USBAnToan`, personal key store `~/.usbat/`, macOS bundle `vn.usbantoan.app`)
- **Double-Click Ready Platforms:**
  - **Windows `x64`** (10 LTSC 1809+ / 11): **`USBAnToan_v3.exe`** (compact `660×470` v2.6-style Simple Mode + collapsible Advanced Mode), **`usbat-cli.exe`** (double-click opens 3-button Local Web UI with zero Admin), **`USBAnToan_v3.msi`**, **`USBAnToan_v3.3.0_Windows_x64_PilotBundle.zip`**
  - **macOS Apple Silicon (`arm64`):** **`USBAnToan_v3.3.0_macOS_arm64.zip`** (double-click **`USB An Toan.app`**) + raw `usbat-cli-macos-arm64`
  - **Linux `x64`:** **`USBAnToan_v3.3.0_Linux_x64.tar.gz`** (double-click **`USBAnToan.desktop`** or **`Mo_USB_An_Toan.sh`**) + raw `usbat-cli-linux-x86_64`
- **USB Compatibility:** Works out-of-the-box on **any ordinary USB** (`exFAT` for Windows/macOS/Linux/printers, or `NTFS`) with automatic Cross-OS removable USB discovery (`list-usb`); Windows Enterprise `provision` hardens NTFS 3.1 with Well-Known Binary SIDs (`S-1-5-18`, `S-1-5-32-544`, `S-1-1-0`, read/write down to Windows 7 SP1+)
- **Honest Security Boundary:** Read [`docs/SECURITY_BOUNDARY_CONTRACT.md`](docs/SECURITY_BOUNDARY_CONTRACT.md) — 1 ordinary USB + `v3.3.0` gives strong Tamper Detection + Deep Shield Blocking + Pure-Rust OOXML Disarming + Hardened Loopback Local UI + User-Scope Autostart + Zero-Shell Folder Open (\$0 extra hardware); only a hardware write-protect switch (\$25–\$70) physically stops a foreign host from writing, and Dangerzone Pixel-CDR is recommended for high-risk stranger docs.
- **Multi-OS Releases (`v3.3.0`) & CI:** [`github.com/xuan2261/usb-antoan-v3/releases`](https://github.com/xuan2261/usb-antoan-v3/releases) — [`ci-release.yml`](.github/workflows/ci-release.yml) builds, tests, packages double-click bundles, and runs live `autostart status --json` + `list-usb --json` + `ui --smoke-test` across **Windows `x64` MSVC**, **macOS `arm64`**, and **Linux `x64`** with combined `SHA256SUMS.txt` ([Changelog](CHANGELOG.md))
- **Support Channel:** Đội ngũ phát triển USBAnToan (Cổng hỗ trợ kỹ thuật nội bộ / Hộp thư quản trị hệ thống).

---

## 30-Second Quick Start — Bấm Đúp Là Chạy (Windows / macOS / Linux)

**Mở lên → Chọn USB → Bấm 1 nút → Xong!** Protect **1 ordinary USB (`exFAT` or `NTFS`)** with **zero commands, zero Admin privileges, zero remote server**:

1. **Double-click to launch:**
   - **Windows:** Double-click **`USBAnToan_v3.exe`** (compact `660×470` v2.6-style window) or double-click **`usbat-cli.exe`** (auto-launches the 3-button Local Web UI without Admin).
   - **macOS (`arm64`):** Extract `USBAnToan_v3.3.0_macOS_arm64.zip` and double-click **`USB An Toan.app`**.
   - **Linux (`x64`):** Extract `USBAnToan_v3.3.0_Linux_x64.tar.gz` and double-click **`USBAnToan.desktop`** or **`Mo_USB_An_Toan.sh`**.
2. **Pick your auto-detected USB** (plain status badges: **✅ An toàn** / **🔴 Có virus** / **🟡 Chưa bảo vệ**) and click **1 of 3 simple buttons**:
   - **`🛡 Bảo vệ USB này`** — Silently creates your local personal key (`~/.usbat/`), auto-cleans any threats, and seals clean files before you visit a print shop or foreign PC.
   - **`🧹 Quét & Làm sạch`** — Runs Deep Shield + tamper verification (zero writes if clean; auto-quarantines threats and unhides worm-hidden folders if infected).
   - **`📂 Lấy tài liệu sạch`** — Disarms Office VBA Macros/ActiveX/OLE/External Links, blocks active PDFs, copies clean files to `Desktop/USBAnToan_TaiLieuSach/`, and **automatically opens the clean folder** via direct OS file manager (`argv`, zero shell).
   - *(Windows `USBAnToan_v3.exe` also includes a 4th v2.6-style button: **`Tạo mới USB An Toàn (Format)`** for 1-click NTFS hardening with safe defaults and single drive-letter confirmation).*
3. **Flip 1 toggle for background Auto-Guard:** Turn on **`Tự chạy khi bật máy`** (`usbat-cli autostart enable` — strictly current-user scope, zero Admin/root) or keep **`[✓] Tự quét khi cắm USB`** checked in `USBAnToan_v3.exe`. All power-user controls (Quarantine Restore, manual paths, `selftest-ro`, BitLocker, Org Ed25519 keys) stay neatly collapsed inside **`⚙️ Tùy chọn nâng cao`**.

- **Deep Shield protection included out-of-the-box (Pure Rust, zero extra crates):**
  - Disguised Windows PE / Linux ELF / macOS Mach-O binaries (magic-byte sniffing), `.lnk` shortcut worms calling LOLBins (`cmd`/`powershell`/`msiexec` ASCII & UTF-16LE), 3-OS dangerous scripts, Unicode BiDi `U+202E`, double-extension spoofs, zip bombs.
  - `.zip` inner-archive malware & Zip-Slip path traversal (`../`, leading `/`, `C:`, bounded 256 entries / 4 KiB header read), `.url`/`.scf`/`desktop.ini`/`.webloc`/`.inetloc` UNC/NTLM/protocol hijacks (`\\`, `file://`, `ms-msdt:`, `search-ms:`, `javascript:`), MotW containers & macOS payloads (`.iso`/`.img`/`.vhd`/`.vhdx`/`.chm`/`.scpt`/`.applescript`/`.workflow`/`.action`), active `.svg` (`<script`/`javascript:`/`onload=`/`onerror=`), and `$RECYCLE.BIN` worm-hiding traps.
  - Full-tree Ed25519 SHA-256 tamper/ransomware detection, default PDF active-content blocking (`/JavaScript`, `/JS`, `/OpenAction`, `/Launch`, ...), and Pure-Rust OOXML disarming (strips `vbaProject.bin`, ActiveX, OLE, `TargetMode="External"` links; `.docm`/`.xlsm`/`.pptm` → `.docx`/`.xlsx`/`.pptx`).
- Full Vietnamese 30-second guide & admin manual: [`docs/HDSD_USB_AnToan_v3.3.md`](docs/HDSD_USB_AnToan_v3.3.md).

---

## Architecture & Workspace Layout

`usb-antoan-v3` separates cross-OS security logic (`usbat-core`) from thin CLI / Local Web UI (`usbat-cli`) and native Windows GUI (`usbat-gui`) frontends so all 1-click composite workflows, Deep Shield inspectors, Cross-OS mount auto-discovery, OOXML disarming, Ed25519 vault sealing, quarantine restore, user-scope autostart, loopback UI security, safety guards, canonical SDDL ACLs, and fail-closed pipeline invariants are deterministically unit- and scenario-tested.

```text
usb-antoan-v3/
├── .cargo/config.toml                         # Linux -> Windows x64 mingw-w64 PE hardening link flags
├── Cargo.toml                                 # Workspace root (version = "3.3.0", zero new crates)
├── crates/
│   ├── usbat-core/                            # Core library: 1-Click Vault & Quarantine Restore (vault.rs), Deep Shield (shield.rs),
│   │   ├── src/                               # Cross-OS USB Discovery (mount.rs), safety, ACLs, manifest, audit, pipeline
│   │   ├── tests/scenarios_test.rs            # Enterprise scenario suite (SC-01..SC-34)
│   │   ├── tests/shield_adversarial_test.rs   # Personal Cross-OS Shield adversarial suite (SC-35..SC-40)
│   │   ├── tests/shield_v32_test.rs           # Deep Shield, Cross-OS Mount & Quarantine Restore suite (SC-41..SC-48)
│   │   └── tests/oneclick_v33_test.rs         # 1-Click Simple Edition composite workflow & safe folder open suite (SC-49..SC-54)
│   ├── usbat-cli/                             # Zero-arg double-click UI + CLI + Hardened Loopback Web UI (webui.rs, webui_html.rs) + Autostart (autostart.rs) + Auto-Guard (watch.rs)
│   └── usbat-gui/                             # Native Win32 Unicode GUI -> USBAnToan_v3.exe (Compact 660x470 Simple Mode + Collapsible 860x740 Advanced Mode)
├── deploy/
│   ├── gpo-wdac/                              # Air-gapped Windows endpoint baseline (AppLocker, WDAC, ASR, SIEM WEF)
│   │   └── Apply-USBAnToan-Baseline.ps1       # Audit / Enforce / Rollback endpoint hardening script
│   └── wix/USBAnToan_v3.wxs                   # WiX Toolset v4 x64 MSI manifest (3.3.0.0, %ProgramFiles%\USBAnToan\, MajorUpgrade)
├── scripts/
│   ├── Run-WindowsVHDX-Pilot.ps1              # Turnkey Gate G5 Windows x64 VHDX + Step 8b Deep Shield/Restore + Step 8d Autostart/List-USB/UI Smoke pilot
│   ├── sign_release.ps1                       # Internal PKI Authenticode signing, SHA256SUMS.txt, CycloneDX SBOM
│   ├── verify_pe_hardening.py                 # Automated PE32+ / ASLR / DEP / RT_MANIFEST / VS_VERSIONINFO / PE-11 gate
│   └── docs_release_gate.py                   # Automated OPSEC / PII / password / brand / version-drift docs gate
├── docs/
│   ├── HDSD_USB_AnToan_v3.3.md                # Vietnamese Manual (30-Second Double-Click Quick Start + Deep Shield + Enterprise Admin)
│   └── SECURITY_BOUNDARY_CONTRACT.md          # Honest Personal Shield, Local Web UI, User-Scope Autostart, Zero-Shell Folder Open & Tier-2/3
└── plans/v3-upgrade/
    ├── plan.md                                # Architecture & 5-gate release plan (G1–G5)
    ├── CONTRACT.md                            # Frozen v3.0 core Rust API contract
    ├── CONTRACT_V31.md                        # Frozen v3.1 Personal Shield & Vault API contract
    ├── CONTRACT_V32.md                        # Frozen v3.2 Local Web UI, Auto-Guard, Mount & Deep Shield contract
    ├── CONTRACT_V33.md                        # Frozen v3.3 Simple 1-Click Edition, Autostart & Double-Click Packaging contract
    └── QA_CHECKLIST.md                        # 54-scenario (SC-01..SC-54) QA traceability matrix
```

---

## Build & Cross-Compilation

### 1. Native Tests & Personal CLI Build (Linux, macOS, or Windows)

```bash
# Run full workspace unit & scenario suites (SC-01..SC-54)
cargo test --workspace

# Build native Personal CLI + 1-Click Local Web UI binary on Linux x64 or macOS ARM64
cargo build --release -p usbat-cli

# Smoke-test read-only Autostart status, Cross-OS mount discovery & hardened loopback Local Web UI security gate
./target/release/usbat-cli autostart status --json
./target/release/usbat-cli list-usb --json
./target/release/usbat-cli ui --smoke-test
```

### 2. Cross-Compile Windows `x64` Release Binaries from Linux

Requires the Rust `x86_64-pc-windows-gnu` target and `mingw-w64` (`x86_64-w64-mingw32-gcc`, `x86_64-w64-mingw32-windres`). Linker hardening flags (`--dynamicbase`, `--high-entropy-va`, `--nxcompat`, `--tsaware`, static `libgcc`/`winpthread`) are configured in [`.cargo/config.toml`](.cargo/config.toml):

```bash
cargo build --release --target x86_64-pc-windows-gnu
```

Outputs:
- `target/x86_64-pc-windows-gnu/release/usbat-cli.exe`
- `target/x86_64-pc-windows-gnu/release/USBAnToan_v3.exe`

### 3. Native Windows MSVC Build (Static CRT + CFG + CET)

```powershell
cargo build --release --target x86_64-pc-windows-msvc
```

---

## CLI Quick Reference (`usbat-cli`)

`usbat-cli` runs with `asInvoker` — launching with **zero arguments** opens the 3-button Local Web UI automatically, and all Personal Cross-OS commands (`ui`, `autostart`, `list-usb`, `watch`, `seal`, `scan`, `clean`, `quarantine`, `restore`, `safe-copy`, `selftest-ro`) plus `inspect`, `verify`, `keygen`, and `audit-verify` run without Admin elevation; only Windows NTFS `provision` requires Local Administrator (`ERR-01`).

### Personal Cross-OS Commands (Windows / macOS / Linux)

```bash
# Double-click / zero-arg launch -> automatically opens 3-button Local Web UI
usbat-cli

# Launch 1-Click Cross-OS Local Web Dashboard (loopback 127.0.0.1 only, 256-bit token, Host/Origin/CSP)
usbat-cli ui [--port 0] [--no-open] [--smoke-test]

# Manage user-scope Auto-Guard startup entry across Windows/macOS/Linux (zero Admin/root)
usbat-cli autostart status|enable|disable [--json]

# Auto-discover mounted removable USB drives across Windows, macOS, and Linux (zero-admin)
usbat-cli list-usb [--json]

# Real-Time Auto-Guard daemon: auto-scans newly plugged-in USBs read-only and alerts immediately
usbat-cli watch [--interval-ms 1500] [--once] [--auto-clean] [--json]

# Seal all clean files on an exFAT/NTFS USB with personal Ed25519 key (~/.usbat/); [PATH] optional if 1 USB mounted
usbat-cli seal [PATH] [--label USB_ANTOAN] [--key-dir <DIR>] [--force] [--json]

# Deep Shield scan (.lnk, PE/ELF/Mach-O, .url UNC, .zip inner/Zip-Slip, .svg, .iso/.chm, $RECYCLE.BIN, BiDi, OOXML, PDF)
usbat-cli scan [PATH] [--key-dir <DIR>] [--verifying-key-hex <HEX>] [--json]

# Quarantine detected threats into .usbat_quarantine/ (non-exec) & unhide worm-hidden user files
usbat-cli clean [PATH] [--key-dir <DIR>] [--verifying-key-hex <HEX>] [--json]

# List quarantined items inside .usbat_quarantine/ with SHA-256 hashes & suggested restore names
usbat-cli quarantine [PATH] [--json]

# Safely restore a quarantined item (blocks traversal/symlinks/.usbat_quarantine; never overwrites existing files)
usbat-cli restore <QUARANTINE_NAME> [PATH] [--dest <REL_PATH>] [--json]

# Copy clean & OOXML-disarmed documents to PC (blocks executables/shortcuts/scripts/active PDFs; optional --cdr dangerzone)
usbat-cli safe-copy <USB_PATH> <DEST_DIR> [--cdr office|dangerzone|none] [--allow-pdf-active] [--key-dir <DIR>] [--json]

# Verify genuine Hardware Write-Protect switch on Read-Only USB drives
usbat-cli selftest-ro [PATH] [--json]
```

### Windows Organization Provisioning & Audit Commands

```powershell
# Inspect attached drives with Pre-Flight Drive Safety Guard verdicts
usbat-cli inspect [--json] [--allow-fixed-usb]

# Generate organization Ed25519 signing keypair
usbat-cli keygen --out-private <private.key> --out-public <public.pub>

# Provision a hardened Tier-2 NTFS USB (requires Administrator; supports --dry-run)
usbat-cli provision --drive E --confirm-drive E --label USB_ANTOAN `
    [--unit-id ORG-DEFAULT] [--data-dir DATA_XXXXXXXX] `
    [--profile data-only-noexec|standard|read-only] [--format quick|zero-fill] `
    [--bitlocker --recovery-key-path <path> --confirm-recovery-last4 <4chars>] `
    [--signing-key-file <private.key>] `
    [--audit-log "%ProgramData%\USBAnToan\Logs\audit.jsonl"] [--dry-run] [--json]

# Verify Windows NTFS ACLs, Well-Known SIDs & Ed25519 manifest (no Admin required)
usbat-cli verify --drive E [--verifying-key-hex <hex> | --verifying-key-file <public.pub>] [--json]

# Verify tamper-evident hash chain of JSONL audit logs
usbat-cli audit-verify --log "%ProgramData%\USBAnToan\Logs\audit.jsonl" [--json]
```

**Standardized CLI Exit Codes:** `0` Success / `Clean` / `PASS` · `1` System/IO/input error · `2` `Suspicious` / `Infected` / Verification `FAIL` / `ERR-14` · `3` `Tampered` · `4` Safety Guard / privilege / confirmation / BitLocker guard (`ERR-01`..`ERR-06`, `ERR-13`) · `5` Volume locked by process (`ERR-07`).

---

## Quick-Start Windows Pilot & Enterprise Release

Run end-to-end Gate G5 validation (including Step 8b live Deep Shield `.lnk`/PE/`.url`/`.zip` + Quarantine/Restore E2E and Step 8d read-only `autostart status` + `list-usb` + `ui --smoke-test`) and offline release packaging on a clean Windows 10 LTSC (1809+) / Windows 11 `x64` workstation (Administrator PowerShell):

```powershell
# 1. Gate G5 Turnkey Pilot — temporary 128 MB VHDX + Deep Shield/Restore + Autostart/UI smoke (emits pilot-report.json)
.\scripts\Run-WindowsVHDX-Pilot.ps1

# 2. Preview & deploy paired endpoint execution-block baseline (Audit -> Enforce)
.\deploy\gpo-wdac\Apply-USBAnToan-Baseline.ps1 -Mode Audit -WhatIf
.\deploy\gpo-wdac\Apply-USBAnToan-Baseline.ps1 -Mode Enforce -PolicyEngine Both -CertPath C:\PKI\USBAnToan-CodeSigning.cer

# 3. Build x64 MSI installer via WiX Toolset v4 (3.3.0.0 -> %ProgramFiles%\USBAnToan\)
wix build deploy\wix\USBAnToan_v3.wxs -arch x64 -o dist\USBAnToan_v3.msi

# 4. Sign EXEs + MSI offline with Internal PKI Authenticode & emit SHA256SUMS.txt + Ed25519 sig + SBOM
.\scripts\sign_release.ps1 -DistDir .\dist -CertThumbprint "<40-HEX-THUMBPRINT>" -OfflineMode `
    -GenerateEd25519KeyIfMissing -Ed25519PrivateKeyPath C:\Keys\release.key -Ed25519PublicKeyPath C:\Keys\release.pub
```

---

## Verification & Release Gates (`G1`–`G5`)

All 5 release gates defined in [`plans/v3-upgrade/QA_CHECKLIST.md`](plans/v3-upgrade/QA_CHECKLIST.md) must pass with exit code `0` prior to distribution:

```bash
# G1: Workspace unit & scenario suites (SC-01..SC-54) + Autostart/List-USB/UI smoke
cargo test --workspace
cargo build --release -p usbat-cli
./target/release/usbat-cli autostart status --json
./target/release/usbat-cli list-usb --json
./target/release/usbat-cli ui --smoke-test

# G2: Cross-compile Windows x64 release binaries & verify PE32+ hardening + PE-11 brand sanitization
cargo build --release --target x86_64-pc-windows-gnu
/usr/bin/python3 scripts/verify_pe_hardening.py --expected-version 3.3.0.0 --expected-product "USB An Toan v3.3" target/x86_64-pc-windows-gnu/release/*.exe

# G3: Verify docs OPSEC hygiene (0 PII/phone patterns, 0 legacy passwords, 0 brand leaks, 0 version drift)
/usr/bin/python3 scripts/docs_release_gate.py --strict --expected-version 3.3.0 docs/ README.md CHANGELOG.md plans/v3-upgrade/QA_CHECKLIST.md
```

- **G4:** Validate XML/WXS (`deploy/gpo-wdac/*.xml`, `deploy/wix/USBAnToan_v3.wxs`), double-click macOS `.app` (`USBAnToan_v3.3.0_macOS_arm64.zip`), Linux launcher bundle (`USBAnToan_v3.3.0_Linux_x64.tar.gz`), Windows MSI/PilotBundle + live `autostart status` / `list-usb` / `ui --smoke-test`, combined `SHA256SUMS.txt`, and offline signing via [`scripts/sign_release.ps1`](scripts/sign_release.ps1).
- **G5:** Execute clean Windows 10/11 `x64` VHDX + Step 8b Deep Shield/Restore + Step 8d `autostart status` / `list-usb` / `ui --smoke-test` pilot via [`scripts/Run-WindowsVHDX-Pilot.ps1`](scripts/Run-WindowsVHDX-Pilot.ps1) and paired baseline [`deploy/gpo-wdac/Apply-USBAnToan-Baseline.ps1`](deploy/gpo-wdac/Apply-USBAnToan-Baseline.ps1).

---

## Documentation & Deployment Links

- **Multi-OS Prebuilt Releases (`v3.3.0`):** [`github.com/xuan2261/usb-antoan-v3/releases`](https://github.com/xuan2261/usb-antoan-v3/releases)
- **User & Admin Manual (Vietnamese — 30-Second Double-Click Quick Start + Admin):** [`docs/HDSD_USB_AnToan_v3.3.md`](docs/HDSD_USB_AnToan_v3.3.md)
- **Honest Security Boundary Contract (`v3.3.0` — Local Web UI, Autostart & Zero-Shell Folder Open):** [`docs/SECURITY_BOUNDARY_CONTRACT.md`](docs/SECURITY_BOUNDARY_CONTRACT.md)
- **Release Notes (Changelog):** [`CHANGELOG.md`](CHANGELOG.md)
- **GitHub Actions Multi-OS CI/Release Workflow:** [`.github/workflows/ci-release.yml`](.github/workflows/ci-release.yml)
- **Endpoint Execution-Block Policy Baseline (GPO/WDAC/AppLocker/ASR/SIEM):** [`deploy/gpo-wdac/Apply-USBAnToan-Baseline.ps1`](deploy/gpo-wdac/Apply-USBAnToan-Baseline.ps1)
- **Turnkey Gate G5 Windows Pilot Script:** [`scripts/Run-WindowsVHDX-Pilot.ps1`](scripts/Run-WindowsVHDX-Pilot.ps1)
- **WiX v4 MSI Installer Manifest:** [`deploy/wix/USBAnToan_v3.wxs`](deploy/wix/USBAnToan_v3.wxs)
- **Offline Release Signing & SBOM Script:** [`scripts/sign_release.ps1`](scripts/sign_release.ps1)
- **QA Traceability Matrix (`SC-01`–`SC-54`):** [`plans/v3-upgrade/QA_CHECKLIST.md`](plans/v3-upgrade/QA_CHECKLIST.md)
- **Frozen Rust API Contracts:** [`plans/v3-upgrade/CONTRACT.md`](plans/v3-upgrade/CONTRACT.md) | [`plans/v3-upgrade/CONTRACT_V31.md`](plans/v3-upgrade/CONTRACT_V31.md) | [`plans/v3-upgrade/CONTRACT_V32.md`](plans/v3-upgrade/CONTRACT_V32.md) | [`plans/v3-upgrade/CONTRACT_V33.md`](plans/v3-upgrade/CONTRACT_V33.md)
