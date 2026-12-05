# USB An Toàn v3.0.0

- **Version:** `3.0.0` (Single Source of Truth across Workspace `Cargo.toml`, PE `VS_VERSIONINFO`, `RT_MANIFEST`, CLI `--version`, GUI title, WiX MSI, and Docs)
- **Publisher / Identity:** `USBAnToan` (`%ProgramFiles%\USBAnToan\`, `%ProgramData%\USBAnToan\Logs\`, Windows Event Log `USBAnToan`)
- **Target Provisioner OS:** Windows 10 LTSC (1809+) / Windows 11 `x64` (native PE32+, zero external runtime dependencies)
- **Output USB Compatibility:** NTFS 3.1 + Well-Known Binary SIDs (`S-1-5-18`, `S-1-5-32-544`, `S-1-1-0`), read/write compatible down to Windows 7 SP1+
- **Security Posture:** Tier-2 Hardened Commodity USB — read [`docs/SECURITY_BOUNDARY_CONTRACT.md`](docs/SECURITY_BOUNDARY_CONTRACT.md) before deployment.
- **Repository & CI/Release:** [`github.com/xuan2261/usb-antoan-v3`](https://github.com/xuan2261/usb-antoan-v3) — Actions workflow [`ci-release.yml`](.github/workflows/ci-release.yml) runs verified Linux gates + native Windows `x64` MSVC EXEs + WiX v4 MSI + live VHDX Pilot ([Releases](https://github.com/xuan2261/usb-antoan-v3/releases) | [Changelog](CHANGELOG.md))
- **Support Channel:** Đội ngũ phát triển USBAnToan (Cổng hỗ trợ kỹ thuật nội bộ / Hộp thư quản trị hệ thống).

---

## Architecture & Workspace Layout

`usb-antoan-v3` separates core security logic (`usbat-core`) from thin Windows/CLI frontends (`usbat-cli`, `usbat-gui`) so all safety guards, ACL policy generation, cryptographic signing, and 9-stage fail-closed pipeline invariants are deterministically unit- and scenario-tested.

```text
usb-antoan-v3/
├── .cargo/config.toml                         # Linux -> Windows x64 mingw-w64 PE hardening link flags
├── Cargo.toml                                 # Workspace root (version = "3.0.0")
├── crates/
│   ├── usbat-core/                            # Core library: validation, safety guard, canonical SDDL ACLs,
│   │   ├── src/                               # Ed25519 manifest, hash-chained audit log, mock/win32 backends, pipeline
│   │   └── tests/scenarios_test.rs            # Automated scenario test suite (SC-01..SC-34)
│   ├── usbat-cli/                             # Scriptable CLI (asInvoker RT_MANIFEST, JSON + Vietnamese output)
│   └── usbat-gui/                             # Native Win32 Unicode GUI -> USBAnToan_v3.exe (requireAdministrator, PerMonitorV2)
├── deploy/
│   ├── gpo-wdac/                              # Mandatory air-gapped endpoint baseline (AppLocker, WDAC, ASR, SIEM WEF)
│   │   └── Apply-USBAnToan-Baseline.ps1       # Audit / Enforce / Rollback endpoint hardening script
│   └── wix/USBAnToan_v3.wxs                   # WiX Toolset v4 x64 MSI manifest (%ProgramFiles%\USBAnToan\, MajorUpgrade)
├── scripts/
│   ├── Run-WindowsVHDX-Pilot.ps1              # Turnkey Gate G5 Windows 10/11 x64 VHDX & physical USB pilot automation
│   ├── sign_release.ps1                       # Internal PKI Authenticode signing, SHA256SUMS.txt, CycloneDX SBOM
│   ├── verify_pe_hardening.py                 # Automated PE32+ / ASLR / DEP / RT_MANIFEST / VS_VERSIONINFO / PE-11 gate
│   └── docs_release_gate.py                   # Automated OPSEC / PII / password / brand / version-drift docs gate
├── docs/
│   ├── SECURITY_BOUNDARY_CONTRACT.md          # Tier-2 vs Tier-3 boundary, guarantees vs non-guarantees, STOP triggers
│   └── HDSD_USB_AnToan_v3.0.md                # 4-section Vietnamese User & Admin Manual (v3.0.0)
└── plans/v3-upgrade/
    ├── plan.md                                # Architecture & 5-gate release plan (G1–G5)
    ├── CONTRACT.md                            # Frozen cross-crate Rust API contract
    └── QA_CHECKLIST.md                        # 34-scenario (SC-01..SC-34) QA traceability matrix
```

---

## Quick-Start Windows Pilot & Release

Run end-to-end Gate G5 validation and offline release packaging on a clean Windows 10 LTSC (1809+) / Windows 11 `x64` workstation (Administrator PowerShell):

```powershell
# 1. Gate G5 Turnkey Pilot — temporary 128 MB VHDX (no physical USB required; emits pilot-report.json)
#    For real hardware validation, pass -PhysicalDriveLetter E instead of default VHDX mode.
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

See script headers in [`scripts/Run-WindowsVHDX-Pilot.ps1`](scripts/Run-WindowsVHDX-Pilot.ps1), [`deploy/wix/USBAnToan_v3.wxs`](deploy/wix/USBAnToan_v3.wxs), and [`scripts/sign_release.ps1`](scripts/sign_release.ps1) for full flags (HSM/CSP, internal RFC 3161 TSA, `-SkipMsi`).

---

## Build & Cross-Compilation

### 1. Host Tests (Linux or Windows)

```bash
cargo test --workspace
```

### 2. Cross-Compile Windows `x64` Release Binaries from Linux

Requires the Rust `x86_64-pc-windows-gnu` target and `mingw-w64` (`x86_64-w64-mingw32-gcc`, `x86_64-w64-mingw32-windres`). Linker hardening flags (`--dynamicbase`, `--high-entropy-va`, `--nxcompat`, `--tsaware`, static `libgcc`/`winpthread`) are configured in [`.cargo/config.toml`](.cargo/config.toml):

```bash
cargo build --release --target x86_64-pc-windows-gnu
```

Outputs:
- `target/x86_64-pc-windows-gnu/release/usbat-cli.exe`
- `target/x86_64-pc-windows-gnu/release/USBAnToan_v3.exe`

### 3. Native Windows MSVC Build (Air-Gapped Build Host)

```powershell
cargo build --release --target x86_64-pc-windows-msvc
```

---

## CLI Quick Reference (`usbat-cli`)

`usbat-cli` runs with `asInvoker` so `inspect`, `verify`, `keygen`, and `audit-verify` work under Standard User accounts; `provision` enforces Local Administrator elevation (`ERR-01`).

```powershell
# Inspect attached drives with Pre-Flight Drive Safety Guard verdicts (never bare drive letters)
usbat-cli inspect [--json] [--allow-fixed-usb]

# Generate organization Ed25519 signing keypair (keep private key protected on clean provisioner host)
usbat-cli keygen --out-private <private.key> --out-public <public.pub>

# Provision a hardened Tier-2 USB (requires Administrator; supports --dry-run)
usbat-cli provision --drive E --confirm-drive E --label USB_ANTOAN `
    [--unit-id ORG-DEFAULT] `
    [--data-dir DATA_XXXXXXXX] `
    [--profile data-only-noexec|standard|read-only] `
    [--format quick|zero-fill] `
    [--bitlocker --recovery-key-path <path> --confirm-recovery-last4 <4chars>] `
    [--signing-key-file <private.key>] `
    [--audit-log "%ProgramData%\USBAnToan\Logs\audit.jsonl"] [--dry-run] [--json]

# Verify USB integrity, canonical Well-Known SID ACLs, and Ed25519 manifest (no Admin required)
usbat-cli verify --drive E [--verifying-key-hex <hex> | --verifying-key-file <public.pub>] [--json]

# Verify tamper-evident hash chain of JSONL provisioning/verification audit logs
usbat-cli audit-verify --log "%ProgramData%\USBAnToan\Logs\audit.jsonl" [--json]
```

**Standardized CLI Exit Codes:** `0` Success / `PASS` · `1` System/IO/input error · `2` Verification `FAIL` / `ERR-14` · `3` `TAMPERED` · `4` Safety Guard / privilege / confirmation / BitLocker guard (`ERR-01`..`ERR-06`, `ERR-13`) · `5` Volume locked by process (`ERR-07`).

---

## Verification & Release Gates (`G1`–`G5`)

All 5 release gates defined in [`plans/v3-upgrade/QA_CHECKLIST.md`](plans/v3-upgrade/QA_CHECKLIST.md) must pass with exit code `0` prior to production distribution:

```bash
# G1: Workspace unit, integration & 34-scenario test suite
cargo test --workspace

# G2: Cross-compile Windows x64 release binaries & verify PE32+ hardening + PE-11 brand sanitization
cargo build --release --target x86_64-pc-windows-gnu
/usr/bin/python3 scripts/verify_pe_hardening.py target/x86_64-pc-windows-gnu/release/*.exe

# G3: Verify docs OPSEC hygiene (0 PII/phone patterns, 0 legacy passwords, 0 brand leaks, 0 version drift)
/usr/bin/python3 scripts/docs_release_gate.py docs/ README.md
```

- **G4:** Validate XML/WXS (`deploy/gpo-wdac/*.xml`, `deploy/wix/USBAnToan_v3.wxs`) and execute offline signing via [`scripts/sign_release.ps1`](scripts/sign_release.ps1).
- **G5:** Execute clean Windows 10/11 `x64` VHDX / physical USB pilot via [`scripts/Run-WindowsVHDX-Pilot.ps1`](scripts/Run-WindowsVHDX-Pilot.ps1) and paired baseline [`deploy/gpo-wdac/Apply-USBAnToan-Baseline.ps1`](deploy/gpo-wdac/Apply-USBAnToan-Baseline.ps1).

---

## Documentation & Deployment Links

- **Release Notes (Changelog):** [`CHANGELOG.md`](CHANGELOG.md)
- **GitHub Actions CI/Release Workflow:** [`.github/workflows/ci-release.yml`](.github/workflows/ci-release.yml)
- **Security Boundary Contract:** [`docs/SECURITY_BOUNDARY_CONTRACT.md`](docs/SECURITY_BOUNDARY_CONTRACT.md)
- **User & Admin Manual (Vietnamese):** [`docs/HDSD_USB_AnToan_v3.0.md`](docs/HDSD_USB_AnToan_v3.0.md)
- **Endpoint Execution-Block Policy Baseline (GPO/WDAC/AppLocker/ASR/SIEM):** [`deploy/gpo-wdac/Apply-USBAnToan-Baseline.ps1`](deploy/gpo-wdac/Apply-USBAnToan-Baseline.ps1)
- **Turnkey Gate G5 Windows Pilot Script:** [`scripts/Run-WindowsVHDX-Pilot.ps1`](scripts/Run-WindowsVHDX-Pilot.ps1)
- **WiX v4 MSI Installer Manifest:** [`deploy/wix/USBAnToan_v3.wxs`](deploy/wix/USBAnToan_v3.wxs)
- **Offline Release Signing & SBOM Script:** [`scripts/sign_release.ps1`](scripts/sign_release.ps1)
- **QA Traceability Matrix (`SC-01`–`SC-34`):** [`plans/v3-upgrade/QA_CHECKLIST.md`](plans/v3-upgrade/QA_CHECKLIST.md)
- **Frozen Rust API Contract:** [`plans/v3-upgrade/CONTRACT.md`](plans/v3-upgrade/CONTRACT.md)
