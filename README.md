# USB An Toàn v3.1.0

- **Version:** `3.1.0` — **Personal Cross-OS Edition (Windows / Linux / macOS)** + Tier-2 Windows Enterprise Hardening (Single Source of Truth across Workspace `Cargo.toml`, PE `VS_VERSIONINFO` `3.1.0.0`, `RT_MANIFEST`, CLI `--version`, GUI title, WiX MSI, and Docs)
- **Publisher / Identity:** `USBAnToan` (`%ProgramFiles%\USBAnToan\`, `%ProgramData%\USBAnToan\Logs\`, Windows Event Log `USBAnToan`, personal key store `~/.usbat/`)
- **Supported Platforms:** **Windows `x64`** (10 LTSC 1809+ / 11 — GUI + CLI + MSI), **Linux `x64`** (`usbat-cli-linux-x86_64`), **macOS Apple Silicon `arm64`** (`usbat-cli-macos-arm64`) — zero external runtime dependencies
- **USB Compatibility:** Personal Shield works on **any ordinary USB** (`exFAT` for Windows/Linux/macOS/printers, or `NTFS`); Windows Enterprise `provision` hardens NTFS 3.1 with Well-Known Binary SIDs (`S-1-5-18`, `S-1-5-32-544`, `S-1-1-0`, read/write down to Windows 7 SP1+)
- **Honest Security Boundary:** Read [`docs/SECURITY_BOUNDARY_CONTRACT.md`](docs/SECURITY_BOUNDARY_CONTRACT.md) — 1 ordinary USB + `v3.1.0` gives strong Tamper Detection + Malware Blocking + Pure-Rust OOXML Disarming (\$0 extra hardware); only a hardware write-protect switch (\$25–\$70) physically stops a foreign host from writing, and Dangerzone Pixel-CDR is recommended for high-risk stranger docs.
- **Multi-OS Releases (`v3.1.0`) & CI:** [`github.com/xuan2261/usb-antoan-v3/releases`](https://github.com/xuan2261/usb-antoan-v3/releases) — [`ci-release.yml`](.github/workflows/ci-release.yml) builds and verifies **Windows `x64` MSVC** (EXEs + WiX v4 MSI + live VHDX/Personal Shield Pilot), **Linux `x64`** (`usbat-cli-linux-x86_64`), and **macOS `arm64`** (`usbat-cli-macos-arm64`) with combined `SHA256SUMS.txt` ([Changelog](CHANGELOG.md))
- **Support Channel:** Đội ngũ phát triển USBAnToan (Cổng hỗ trợ kỹ thuật nội bộ / Hộp thư quản trị hệ thống).

---

## Personal 3-Command Quick Start (Windows / Linux / macOS)

Protect **1 ordinary USB (`exFAT` or `NTFS`)** in 60 seconds — **zero Admin privileges, zero server, zero manual keygen**:

```bash
# 1. Seal clean files on your USB (auto-creates personal Ed25519 key once at ~/.usbat/)
#    Paths: Windows "E:\", Linux "/media/$USER/MY_USB", macOS "/Volumes/MY_USB"
usbat-cli seal <USB_PATH>

# 2. After using the USB on foreign PCs / print shops / other OSes — scan & quarantine BEFORE opening
usbat-cli scan <USB_PATH>        # Exit codes: 0=Clean, 2=Suspicious/Infected, 3=Tampered
usbat-cli clean <USB_PATH>       # Moves threats to .usbat_quarantine/ (non-exec) & unhides worm-hidden docs

# 3. Copy clean & automatically OOXML-disarmed documents safely to your PC
usbat-cli safe-copy <USB_PATH> <CLEAN_DEST_DIR>
```

- **Windows 1-Click GUI (`USBAnToan_v3.exe`):** Select any `exFAT` or `NTFS` USB and use **"Niêm phong (Seal)"**, **"Quét & Diệt Virus"** (with 1-click **"Cách ly mã độc (Clean)"**), and **"Chép An Toàn về máy"**.
- **What `v3.1.0` Personal Shield blocks/disarms in Pure Rust:** disguised Windows PE / Linux ELF / macOS Mach-O binaries (magic-byte sniffing), `.lnk` shortcut worms calling LOLBins (`cmd`/`powershell`/`msiexec` ASCII & UTF-16LE), 3-OS dangerous scripts, Unicode BiDi `U+202E` & double-extension spoofs, zip bombs, PDF active content (`/JavaScript`, `/JS`, `/OpenAction`, `/Launch`, ...), ransomware/worm file tampering (full-tree Ed25519 SHA-256), and automatic OOXML Office disarming (strips VBA `vbaProject.bin`, ActiveX, OLE, `TargetMode="External"` links, converting `.docm`/`.xlsm`/`.pptm` → `.docx`/`.xlsx`/`.pptx`).
- **Optional Advanced Hooks:**
  ```bash
  # High-risk stranger PDFs/Office (Pixel-CDR via local dangerzone-cli subprocess)
  usbat-cli safe-copy <USB_PATH> <CLEAN_DEST_DIR> --cdr dangerzone

  # Verify genuine Hardware Write-Protect switch ($25–$70 RO USBs)
  usbat-cli selftest-ro <USB_PATH>
  ```
- Full step-by-step Vietnamese guide: [`docs/HDSD_USB_AnToan_v3.1.md`](docs/HDSD_USB_AnToan_v3.1.md).

---

## Architecture & Workspace Layout

`usb-antoan-v3` separates cross-OS security logic (`usbat-core`) from thin CLI and Windows GUI frontends (`usbat-cli`, `usbat-gui`) so all shield inspectors, OOXML disarming, Ed25519 vault sealing, safety guards, canonical SDDL ACLs, and fail-closed pipeline invariants are deterministically unit- and scenario-tested.

```text
usb-antoan-v3/
├── .cargo/config.toml                         # Linux -> Windows x64 mingw-w64 PE hardening link flags
├── Cargo.toml                                 # Workspace root (version = "3.1.0")
├── crates/
│   ├── usbat-core/                            # Core library: Personal Shield (shield.rs), Cross-OS Vault (vault.rs),
│   │   ├── src/                               # validation, safety guard, canonical SDDL ACLs, Ed25519 manifest, audit, pipeline
│   │   ├── tests/scenarios_test.rs            # Enterprise scenario suite (SC-01..SC-34)
│   │   └── tests/shield_adversarial_test.rs   # Personal Cross-OS Shield adversarial suite (SC-35..SC-40)
│   ├── usbat-cli/                             # Cross-OS CLI (Windows/Linux/macOS; asInvoker, JSON + Vietnamese output)
│   └── usbat-gui/                             # Native Win32 Unicode GUI -> USBAnToan_v3.exe (1-click Personal + Admin Provision)
├── deploy/
│   ├── gpo-wdac/                              # Air-gapped Windows endpoint baseline (AppLocker, WDAC, ASR, SIEM WEF)
│   │   └── Apply-USBAnToan-Baseline.ps1       # Audit / Enforce / Rollback endpoint hardening script
│   └── wix/USBAnToan_v3.wxs                   # WiX Toolset v4 x64 MSI manifest (%ProgramFiles%\USBAnToan\, MajorUpgrade)
├── scripts/
│   ├── Run-WindowsVHDX-Pilot.ps1              # Turnkey Gate G5 Windows x64 VHDX + Step 8b Personal Shield E2E pilot
│   ├── sign_release.ps1                       # Internal PKI Authenticode signing, SHA256SUMS.txt, CycloneDX SBOM
│   ├── verify_pe_hardening.py                 # Automated PE32+ / ASLR / DEP / RT_MANIFEST / VS_VERSIONINFO / PE-11 gate
│   └── docs_release_gate.py                   # Automated OPSEC / PII / password / brand / version-drift docs gate
├── docs/
│   ├── HDSD_USB_AnToan_v3.1.md                # Vietnamese Manual (60s Personal 3-Step Quick Start + Enterprise Admin)
│   └── SECURITY_BOUNDARY_CONTRACT.md          # Honest Personal Shield vs HW-RO vs Dangerzone vs Tier-2/Tier-3 boundaries
└── plans/v3-upgrade/
    ├── plan.md                                # Architecture & 5-gate release plan (G1–G5)
    ├── CONTRACT.md                            # Frozen v3.0 core Rust API contract
    ├── CONTRACT_V31.md                        # Frozen v3.1 Personal Shield & Vault API contract
    └── QA_CHECKLIST.md                        # 40-scenario (SC-01..SC-40) QA traceability matrix
```

---

## Build & Cross-Compilation

### 1. Native Tests & Personal CLI Build (Linux, macOS, or Windows)

```bash
# Run full workspace unit, scenario (SC-01..SC-34) & adversarial shield (SC-35..SC-40) tests
cargo test --workspace

# Build native Personal CLI binary on Linux x64 or macOS ARM64
cargo build --release -p usbat-cli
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

`usbat-cli` runs with `asInvoker` — all 5 Personal Cross-OS commands plus `inspect`, `verify`, `keygen`, and `audit-verify` run without Admin elevation; only Windows NTFS `provision` requires Local Administrator (`ERR-01`).

### Personal Cross-OS Commands (Windows / Linux / macOS)

```bash
# Seal all clean files on an exFAT/NTFS USB with personal Ed25519 key (~/.usbat/)
usbat-cli seal <PATH> [--label USB_ANTOAN] [--key-dir <DIR>] [--force] [--json]

# Scan USB for malware (magic-byte, .lnk, scripts, BiDi, zip bomb, OOXML, PDF) & Ed25519 tamper check
usbat-cli scan <PATH> [--key-dir <DIR>] [--verifying-key-hex <HEX>] [--json]

# Quarantine detected threats into .usbat_quarantine/ (non-exec) & unhide worm-hidden user files
usbat-cli clean <PATH> [--key-dir <DIR>] [--verifying-key-hex <HEX>] [--json]

# Copy clean & OOXML-disarmed documents to PC (blocks executables/shortcuts/scripts/active PDFs)
usbat-cli safe-copy <USB_PATH> <DEST_DIR> [--cdr office|dangerzone|none] [--allow-pdf-active] [--key-dir <DIR>] [--json]

# Verify genuine Hardware Write-Protect switch on Read-Only USB drives
usbat-cli selftest-ro <PATH> [--json]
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

Run end-to-end Gate G5 validation (including Step 8b live Personal Shield E2E) and offline release packaging on a clean Windows 10 LTSC (1809+) / Windows 11 `x64` workstation (Administrator PowerShell):

```powershell
# 1. Gate G5 Turnkey Pilot — temporary 128 MB VHDX + live Personal Shield E2E (emits pilot-report.json)
.\scripts\Run-WindowsVHDX-Pilot.ps1

# 2. Preview & deploy paired endpoint execution-block baseline (Audit -> Enforce)
.\deploy\gpo-wdac\Apply-USBAnToan-Baseline.ps1 -Mode Audit -WhatIf
.\deploy\gpo-wdac\Apply-USBAnToan-Baseline.ps1 -Mode Enforce -PolicyEngine Both -CertPath C:\PKI\USBAnToan-CodeSigning.cer

# 3. Build x64 MSI installer via WiX Toolset v4 (installs to %ProgramFiles%\USBAnToan\)
wix build deploy\wix\USBAnToan_v3.wxs -arch x64 -o dist\USBAnToan_v3.msi

# 4. Sign EXEs + MSI offline with Internal PKI Authenticode & emit SHA256SUMS.txt + Ed25519 sig + SBOM
.\scripts\sign_release.ps1 -DistDir .\dist -CertThumbprint "<40-HEX-THUMBPRINT>" -OfflineMode `
    -GenerateEd25519KeyIfMissing -Ed25519PrivateKeyPath C:\Keys\release.key -Ed25519PublicKeyPath C:\Keys\release.pub
```

---

## Verification & Release Gates (`G1`–`G5`)

All 5 release gates defined in [`plans/v3-upgrade/QA_CHECKLIST.md`](plans/v3-upgrade/QA_CHECKLIST.md) must pass with exit code `0` prior to distribution:

```bash
# G1: Workspace unit, 34-scenario enterprise & 6-scenario adversarial shield test suite (SC-01..SC-40)
cargo test --workspace

# G2: Cross-compile Windows x64 release binaries & verify PE32+ hardening + PE-11 brand sanitization
cargo build --release --target x86_64-pc-windows-gnu
/usr/bin/python3 scripts/verify_pe_hardening.py --expected-version 3.1.0.0 --expected-product "USB An Toan v3.1" target/x86_64-pc-windows-gnu/release/*.exe

# G3: Verify docs OPSEC hygiene (0 PII/phone patterns, 0 legacy passwords, 0 brand leaks, 0 version drift)
/usr/bin/python3 scripts/docs_release_gate.py --strict --expected-version 3.1.0 docs/ README.md CHANGELOG.md plans/v3-upgrade/QA_CHECKLIST.md
```

- **G4:** Validate XML/WXS (`deploy/gpo-wdac/*.xml`, `deploy/wix/USBAnToan_v3.wxs`), native Linux/macOS CLI release builds, and offline signing via [`scripts/sign_release.ps1`](scripts/sign_release.ps1).
- **G5:** Execute clean Windows 10/11 `x64` VHDX + Step 8b Personal Shield pilot via [`scripts/Run-WindowsVHDX-Pilot.ps1`](scripts/Run-WindowsVHDX-Pilot.ps1) and paired baseline [`deploy/gpo-wdac/Apply-USBAnToan-Baseline.ps1`](deploy/gpo-wdac/Apply-USBAnToan-Baseline.ps1).

---

## Documentation & Deployment Links

- **Multi-OS Prebuilt Releases (`v3.1.0`):** [`github.com/xuan2261/usb-antoan-v3/releases`](https://github.com/xuan2261/usb-antoan-v3/releases)
- **User & Admin Manual (Vietnamese — Personal 3-Step Quick Start):** [`docs/HDSD_USB_AnToan_v3.1.md`](docs/HDSD_USB_AnToan_v3.1.md)
- **Honest Security Boundary Contract (`v3.1.0`):** [`docs/SECURITY_BOUNDARY_CONTRACT.md`](docs/SECURITY_BOUNDARY_CONTRACT.md)
- **Release Notes (Changelog):** [`CHANGELOG.md`](CHANGELOG.md)
- **GitHub Actions Multi-OS CI/Release Workflow:** [`.github/workflows/ci-release.yml`](.github/workflows/ci-release.yml)
- **Endpoint Execution-Block Policy Baseline (GPO/WDAC/AppLocker/ASR/SIEM):** [`deploy/gpo-wdac/Apply-USBAnToan-Baseline.ps1`](deploy/gpo-wdac/Apply-USBAnToan-Baseline.ps1)
- **Turnkey Gate G5 Windows Pilot Script:** [`scripts/Run-WindowsVHDX-Pilot.ps1`](scripts/Run-WindowsVHDX-Pilot.ps1)
- **WiX v4 MSI Installer Manifest:** [`deploy/wix/USBAnToan_v3.wxs`](deploy/wix/USBAnToan_v3.wxs)
- **Offline Release Signing & SBOM Script:** [`scripts/sign_release.ps1`](scripts/sign_release.ps1)
- **QA Traceability Matrix (`SC-01`–`SC-40`):** [`plans/v3-upgrade/QA_CHECKLIST.md`](plans/v3-upgrade/QA_CHECKLIST.md)
- **Frozen Rust API Contracts:** [`plans/v3-upgrade/CONTRACT.md`](plans/v3-upgrade/CONTRACT.md) | [`plans/v3-upgrade/CONTRACT_V31.md`](plans/v3-upgrade/CONTRACT_V31.md)
