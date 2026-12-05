# USB An Toàn v3.2.0

- **Version:** `3.2.0` — **Personal Cross-OS 1-Click Local UI, Auto-Guard & Deep Shield Edition (Windows / macOS / Linux)** + Tier-2 Windows Enterprise Hardening (Single Source of Truth across Workspace `Cargo.toml`, PE `VS_VERSIONINFO` `3.2.0.0`, `RT_MANIFEST`, CLI `--version`, GUI title, WiX MSI, and Docs)
- **Publisher / Identity:** `USBAnToan` (`%ProgramFiles%\USBAnToan\`, `%ProgramData%\USBAnToan\Logs\`, Windows Event Log `USBAnToan`, personal key store `~/.usbat/`)
- **Supported Platforms:** **Windows `x64`** (10 LTSC 1809+ / 11 — Native Win32 GUI + CLI + Local Web UI + MSI), **macOS Apple Silicon `arm64`** (`usbat-cli-macos-arm64`), **Linux `x64`** (`usbat-cli-linux-x86_64`) — zero external runtime dependencies, zero new crates
- **USB Compatibility:** Personal Deep Shield works on **any ordinary USB** (`exFAT` for Windows/macOS/Linux/printers, or `NTFS`) with automatic Cross-OS removable USB discovery (`list-usb`); Windows Enterprise `provision` hardens NTFS 3.1 with Well-Known Binary SIDs (`S-1-5-18`, `S-1-5-32-544`, `S-1-1-0`, read/write down to Windows 7 SP1+)
- **Honest Security Boundary:** Read [`docs/SECURITY_BOUNDARY_CONTRACT.md`](docs/SECURITY_BOUNDARY_CONTRACT.md) — 1 ordinary USB + `v3.2.0` gives strong Tamper Detection + Deep Shield Blocking + Pure-Rust OOXML Disarming + Hardened Loopback Local UI (\$0 extra hardware); only a hardware write-protect switch (\$25–\$70) physically stops a foreign host from writing, and Dangerzone Pixel-CDR is recommended for high-risk stranger docs.
- **Multi-OS Releases (`v3.2.0`) & CI:** [`github.com/xuan2261/usb-antoan-v3/releases`](https://github.com/xuan2261/usb-antoan-v3/releases) — [`ci-release.yml`](.github/workflows/ci-release.yml) builds, tests, and runs live `list-usb --json` + `ui --smoke-test` across **Windows `x64` MSVC** (EXEs + WiX v4 MSI + live VHDX/Deep Shield/UI Pilot), **Linux `x64`** (`usbat-cli-linux-x86_64`), and **macOS `arm64`** (`usbat-cli-macos-arm64`) with combined `SHA256SUMS.txt` ([Changelog](CHANGELOG.md))
- **Support Channel:** Đội ngũ phát triển USBAnToan (Cổng hỗ trợ kỹ thuật nội bộ / Hộp thư quản trị hệ thống).

---

## Personal Quick Start — 1-Click Local UI & Auto-Guard (Windows / macOS / Linux)

Protect **1 ordinary USB (`exFAT` or `NTFS`)** in 60 seconds — **zero Admin privileges, zero remote server, zero manual keygen**:

```bash
# 1-Click Cross-OS Vietnamese Web Dashboard (strictly 127.0.0.1 + 256-bit token, zero LAN exposure)
usbat-cli ui

# Real-Time Auto-Guard daemon: automatically scans newly plugged-in USBs read-only & alerts
usbat-cli watch [--auto-clean]

# Or run CLI directly (PATH is optional when exactly 1 removable USB is mounted!)
usbat-cli list-usb                  # Auto-discover mounted removable USBs on Win/macOS/Linux
usbat-cli seal                      # Seal clean files with personal Ed25519 key (~/.usbat/)
usbat-cli scan                      # Deep Shield v3.2 scan + Ed25519 tamper check (exit: 0/2/3)
usbat-cli clean                     # Move threats to .usbat_quarantine/ (non-exec) & unhide user docs
usbat-cli quarantine                # Inspect quarantined files with SHA-256 hashes
usbat-cli restore <NAME> [USB_PATH] # Safely restore a false-positive item (blocks traversal/overwrite)
usbat-cli safe-copy <USB_PATH> <CLEAN_DEST_DIR>
```

- **Windows Native 1-Click GUI (`USBAnToan_v3.exe`):** Includes **"Tự động quét khi cắm USB (Auto-Guard)"** (enabled by default via `WM_DEVICECHANGE` read-only background scan), **"Niêm phong (Seal)"**, **"Quét & Diệt Virus"**, **"Cách ly mã độc (Clean)"**, **"Chép An Toàn về máy"**, and **"Kho Cách Ly / Khôi phục"** alongside Tier-2 NTFS Provision & Verify.
- **What `v3.2.0` Deep Shield blocks/disarms in Pure Rust:**
  - Disguised Windows PE / Linux ELF / macOS Mach-O binaries (magic-byte sniffing), `.lnk` shortcut worms calling LOLBins (`cmd`/`powershell`/`msiexec` ASCII & UTF-16LE), 3-OS dangerous scripts, Unicode BiDi `U+202E`, double-extension spoofs, zip bombs.
  - **NEW in `v3.2.0`:** `.zip` inner-archive malware & Zip-Slip path traversal (`../`, leading `/`, `C:`, bounded 256 entries / 4 KiB header read), `.url`/`.scf`/`desktop.ini`/`.webloc`/`.inetloc` UNC/NTLM/protocol hijacks (`\\`, `file://`, `ms-msdt:`, `search-ms:`, `javascript:`), modern MotW containers & macOS payloads (`.iso`/`.img`/`.vhd`/`.vhdx`/`.chm`/`.scpt`/`.applescript`/`.workflow`/`.action`), active `.svg` (`<script`/`javascript:`/`onload=`/`onerror=`), and `$RECYCLE.BIN` worm-hiding traps.
  - Full-tree Ed25519 SHA-256 tamper/ransomware detection, default PDF active-content blocking (`/JavaScript`, `/JS`, `/OpenAction`, `/Launch`, ...), and Pure-Rust OOXML disarming (strips `vbaProject.bin`, ActiveX, OLE, `TargetMode="External"` links; `.docm`/`.xlsm`/`.pptm` → `.docx`/`.xlsx`/`.pptx`).
- **Optional Advanced Hooks:**
  ```bash
  # High-risk stranger PDFs/Office (Pixel-CDR via local dangerzone-cli subprocess)
  usbat-cli safe-copy <USB_PATH> <CLEAN_DEST_DIR> --cdr dangerzone

  # Verify genuine Hardware Write-Protect switch ($25–$70 RO USBs)
  usbat-cli selftest-ro [USB_PATH]

  # Self-verify Local Web UI loopback, DNS-rebinding/CSRF 403 & API workflow health
  usbat-cli ui --smoke-test
  ```
- Full step-by-step Vietnamese guide: [`docs/HDSD_USB_AnToan_v3.2.md`](docs/HDSD_USB_AnToan_v3.2.md).

---

## Architecture & Workspace Layout

`usb-antoan-v3` separates cross-OS security logic (`usbat-core`) from thin CLI / Local Web UI (`usbat-cli`) and native Windows GUI (`usbat-gui`) frontends so all Deep Shield inspectors, Cross-OS mount auto-discovery, OOXML disarming, Ed25519 vault sealing, quarantine restore, loopback UI security, safety guards, canonical SDDL ACLs, and fail-closed pipeline invariants are deterministically unit- and scenario-tested.

```text
usb-antoan-v3/
├── .cargo/config.toml                         # Linux -> Windows x64 mingw-w64 PE hardening link flags
├── Cargo.toml                                 # Workspace root (version = "3.2.0", zero new crates)
├── crates/
│   ├── usbat-core/                            # Core library: Deep Shield v3.2 (shield.rs), Cross-OS Vault & Quarantine Restore
│   │   ├── src/                               # (vault.rs), Cross-OS USB Discovery (mount.rs), safety, ACLs, manifest, audit, pipeline
│   │   ├── tests/scenarios_test.rs            # Enterprise scenario suite (SC-01..SC-34)
│   │   ├── tests/shield_adversarial_test.rs   # Personal Cross-OS Shield adversarial suite (SC-35..SC-40)
│   │   └── tests/shield_v32_test.rs           # Deep Shield v3.2, Cross-OS Mount & Quarantine Restore suite (SC-41..SC-48)
│   ├── usbat-cli/                             # Cross-OS CLI + Hardened Loopback Web UI (webui.rs, webui_html.rs) + Auto-Guard (watch.rs)
│   └── usbat-gui/                             # Native Win32 Unicode GUI -> USBAnToan_v3.exe (Auto-Guard, 1-Click Shield, Quarantine Restore, Provision)
├── deploy/
│   ├── gpo-wdac/                              # Air-gapped Windows endpoint baseline (AppLocker, WDAC, ASR, SIEM WEF)
│   │   └── Apply-USBAnToan-Baseline.ps1       # Audit / Enforce / Rollback endpoint hardening script
│   └── wix/USBAnToan_v3.wxs                   # WiX Toolset v4 x64 MSI manifest (3.2.0.0, %ProgramFiles%\USBAnToan\, MajorUpgrade)
├── scripts/
│   ├── Run-WindowsVHDX-Pilot.ps1              # Turnkey Gate G5 Windows x64 VHDX + Step 8b Deep Shield/Restore + Step 8d UI Smoke pilot
│   ├── sign_release.ps1                       # Internal PKI Authenticode signing, SHA256SUMS.txt, CycloneDX SBOM
│   ├── verify_pe_hardening.py                 # Automated PE32+ / ASLR / DEP / RT_MANIFEST / VS_VERSIONINFO / PE-11 gate
│   └── docs_release_gate.py                   # Automated OPSEC / PII / password / brand / version-drift docs gate
├── docs/
│   ├── HDSD_USB_AnToan_v3.2.md                # Vietnamese Manual (1-Click Local UI, Auto-Guard, Quarantine Restore + Enterprise Admin)
│   └── SECURITY_BOUNDARY_CONTRACT.md          # Honest Personal Shield, Local Web UI Security Boundary, HW-RO, Dangerzone & Tier-2/3
└── plans/v3-upgrade/
    ├── plan.md                                # Architecture & 5-gate release plan (G1–G5)
    ├── CONTRACT.md                            # Frozen v3.0 core Rust API contract
    ├── CONTRACT_V31.md                        # Frozen v3.1 Personal Shield & Vault API contract
    ├── CONTRACT_V32.md                        # Frozen v3.2 Local Web UI, Auto-Guard, Mount & Deep Shield contract
    └── QA_CHECKLIST.md                        # 48-scenario (SC-01..SC-48) QA traceability matrix
```

---

## Build & Cross-Compilation

### 1. Native Tests & Personal CLI Build (Linux, macOS, or Windows)

```bash
# Run full workspace unit, enterprise (SC-01..SC-34), adversarial (SC-35..SC-40) & v3.2 (SC-41..SC-48) tests
cargo test --workspace

# Build native Personal CLI + Local Web UI binary on Linux x64 or macOS ARM64
cargo build --release -p usbat-cli

# Smoke-test Cross-OS mount discovery & hardened loopback Local Web UI security gate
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

`usbat-cli` runs with `asInvoker` — all Personal Cross-OS commands (`ui`, `list-usb`, `watch`, `seal`, `scan`, `clean`, `quarantine`, `restore`, `safe-copy`, `selftest-ro`) plus `inspect`, `verify`, `keygen`, and `audit-verify` run without Admin elevation; only Windows NTFS `provision` requires Local Administrator (`ERR-01`).

### Personal Cross-OS Commands (Windows / macOS / Linux)

```bash
# Launch 1-Click Cross-OS Local Web Dashboard (loopback 127.0.0.1 only, 256-bit token, Host/Origin/CSP)
usbat-cli ui [--port 0] [--no-open] [--smoke-test]

# Auto-discover mounted removable USB drives across Windows, macOS, and Linux (zero-admin)
usbat-cli list-usb [--json]

# Real-Time Auto-Guard daemon: auto-scans newly plugged-in USBs read-only and alerts immediately
usbat-cli watch [--interval-ms 1500] [--once] [--auto-clean] [--json]

# Seal all clean files on an exFAT/NTFS USB with personal Ed25519 key (~/.usbat/); [PATH] optional if 1 USB mounted
usbat-cli seal [PATH] [--label USB_ANTOAN] [--key-dir <DIR>] [--force] [--json]

# Deep Shield v3.2 scan (.lnk, PE/ELF/Mach-O, .url UNC, .zip inner/Zip-Slip, .svg, .iso/.chm, $RECYCLE.BIN, BiDi, OOXML, PDF)
usbat-cli scan [PATH] [--key-dir <DIR>] [--verifying-key-hex <HEX>] [--json]

# Quarantine detected threats into .usbat_quarantine/ (non-exec) & unhide worm-hidden user files
usbat-cli clean [PATH] [--key-dir <DIR>] [--verifying-key-hex <HEX>] [--json]

# List quarantined items inside .usbat_quarantine/ with SHA-256 hashes & suggested restore names
usbat-cli quarantine [PATH] [--json]

# Safely restore a quarantined item (blocks traversal/symlinks/.usbat_quarantine; never overwrites existing files)
usbat-cli restore <QUARANTINE_NAME> [PATH] [--dest <REL_PATH>] [--json]

# Copy clean & OOXML-disarmed documents to PC (blocks executables/shortcuts/scripts/active PDFs)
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

Run end-to-end Gate G5 validation (including Step 8b live Deep Shield `.lnk`/PE/`.url`/`.zip` + Quarantine/Restore E2E and Step 8d `list-usb` + `ui --smoke-test`) and offline release packaging on a clean Windows 10 LTSC (1809+) / Windows 11 `x64` workstation (Administrator PowerShell):

```powershell
# 1. Gate G5 Turnkey Pilot — temporary 128 MB VHDX + Deep Shield/Restore + UI smoke (emits pilot-report.json)
.\scripts\Run-WindowsVHDX-Pilot.ps1

# 2. Preview & deploy paired endpoint execution-block baseline (Audit -> Enforce)
.\deploy\gpo-wdac\Apply-USBAnToan-Baseline.ps1 -Mode Audit -WhatIf
.\deploy\gpo-wdac\Apply-USBAnToan-Baseline.ps1 -Mode Enforce -PolicyEngine Both -CertPath C:\PKI\USBAnToan-CodeSigning.cer

# 3. Build x64 MSI installer via WiX Toolset v4 (3.2.0.0 -> %ProgramFiles%\USBAnToan\)
wix build deploy\wix\USBAnToan_v3.wxs -arch x64 -o dist\USBAnToan_v3.msi

# 4. Sign EXEs + MSI offline with Internal PKI Authenticode & emit SHA256SUMS.txt + Ed25519 sig + SBOM
.\scripts\sign_release.ps1 -DistDir .\dist -CertThumbprint "<40-HEX-THUMBPRINT>" -OfflineMode `
    -GenerateEd25519KeyIfMissing -Ed25519PrivateKeyPath C:\Keys\release.key -Ed25519PublicKeyPath C:\Keys\release.pub
```

---

## Verification & Release Gates (`G1`–`G5`)

All 5 release gates defined in [`plans/v3-upgrade/QA_CHECKLIST.md`](plans/v3-upgrade/QA_CHECKLIST.md) must pass with exit code `0` prior to distribution:

```bash
# G1: Workspace unit, enterprise (SC-01..SC-34), adversarial (SC-35..SC-40) & v3.2 (SC-41..SC-48) suites + UI smoke
cargo test --workspace
cargo build --release -p usbat-cli
./target/release/usbat-cli list-usb --json
./target/release/usbat-cli ui --smoke-test

# G2: Cross-compile Windows x64 release binaries & verify PE32+ hardening + PE-11 brand sanitization
cargo build --release --target x86_64-pc-windows-gnu
/usr/bin/python3 scripts/verify_pe_hardening.py --expected-version 3.2.0.0 --expected-product "USB An Toan v3.2" target/x86_64-pc-windows-gnu/release/*.exe

# G3: Verify docs OPSEC hygiene (0 PII/phone patterns, 0 legacy passwords, 0 brand leaks, 0 version drift)
/usr/bin/python3 scripts/docs_release_gate.py --strict --expected-version 3.2.0 docs/ README.md CHANGELOG.md plans/v3-upgrade/QA_CHECKLIST.md
```

- **G4:** Validate XML/WXS (`deploy/gpo-wdac/*.xml`, `deploy/wix/USBAnToan_v3.wxs`), native Linux/macOS CLI release builds + live `ui --smoke-test`, and offline signing via [`scripts/sign_release.ps1`](scripts/sign_release.ps1).
- **G5:** Execute clean Windows 10/11 `x64` VHDX + Step 8b Deep Shield/Restore + Step 8d `ui --smoke-test` pilot via [`scripts/Run-WindowsVHDX-Pilot.ps1`](scripts/Run-WindowsVHDX-Pilot.ps1) and paired baseline [`deploy/gpo-wdac/Apply-USBAnToan-Baseline.ps1`](deploy/gpo-wdac/Apply-USBAnToan-Baseline.ps1).

---

## Documentation & Deployment Links

- **Multi-OS Prebuilt Releases (`v3.2.0`):** [`github.com/xuan2261/usb-antoan-v3/releases`](https://github.com/xuan2261/usb-antoan-v3/releases)
- **User & Admin Manual (Vietnamese — 1-Click Local UI, Auto-Guard & Quarantine Restore):** [`docs/HDSD_USB_AnToan_v3.2.md`](docs/HDSD_USB_AnToan_v3.2.md)
- **Honest Security Boundary Contract (`v3.2.0` — incl. Local Web UI Security Boundary):** [`docs/SECURITY_BOUNDARY_CONTRACT.md`](docs/SECURITY_BOUNDARY_CONTRACT.md)
- **Release Notes (Changelog):** [`CHANGELOG.md`](CHANGELOG.md)
- **GitHub Actions Multi-OS CI/Release Workflow:** [`.github/workflows/ci-release.yml`](.github/workflows/ci-release.yml)
- **Endpoint Execution-Block Policy Baseline (GPO/WDAC/AppLocker/ASR/SIEM):** [`deploy/gpo-wdac/Apply-USBAnToan-Baseline.ps1`](deploy/gpo-wdac/Apply-USBAnToan-Baseline.ps1)
- **Turnkey Gate G5 Windows Pilot Script:** [`scripts/Run-WindowsVHDX-Pilot.ps1`](scripts/Run-WindowsVHDX-Pilot.ps1)
- **WiX v4 MSI Installer Manifest:** [`deploy/wix/USBAnToan_v3.wxs`](deploy/wix/USBAnToan_v3.wxs)
- **Offline Release Signing & SBOM Script:** [`scripts/sign_release.ps1`](scripts/sign_release.ps1)
- **QA Traceability Matrix (`SC-01`–`SC-48`):** [`plans/v3-upgrade/QA_CHECKLIST.md`](plans/v3-upgrade/QA_CHECKLIST.md)
- **Frozen Rust API Contracts:** [`plans/v3-upgrade/CONTRACT.md`](plans/v3-upgrade/CONTRACT.md) | [`plans/v3-upgrade/CONTRACT_V31.md`](plans/v3-upgrade/CONTRACT_V31.md) | [`plans/v3-upgrade/CONTRACT_V32.md`](plans/v3-upgrade/CONTRACT_V32.md)
