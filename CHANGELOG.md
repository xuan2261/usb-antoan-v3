# Changelog

All notable changes to **USB An Toàn** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/).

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
  - Tier-2 vs Tier-3 [`docs/SECURITY_BOUNDARY_CONTRACT.md`](docs/SECURITY_BOUNDARY_CONTRACT.md), 4-section Vietnamese [`docs/HDSD_USB_AnToan_v3.0.md`](docs/HDSD_USB_AnToan_v3.0.md), frozen Rust API contract (`plans/v3-upgrade/CONTRACT.md`), and 34-scenario QA matrix (`SC-01`–`SC-34`, `plans/v3-upgrade/QA_CHECKLIST.md`).

### Security

- **Automated PE Hardening Gate (`PE-01`–`PE-11`)** (`scripts/verify_pe_hardening.py`): Enforces `PE32+` x64, `DYNAMIC_BASE`, `HIGH_ENTROPY_VA`, `NX_COMPAT`, `TERMINAL_SERVER_AWARE`, zero RWX sections, `RT_MANIFEST`, `VS_VERSIONINFO`, Windows-only import hygiene, Authenticode validation, and `PE-11` zero legacy brand strings; MSVC builds additionally enable static CRT (`+crt-static`), Control Flow Guard (`/GUARD:CF`), and Intel CET Shadow Stack (`/CETCOMPAT`).
- **Automated OPSEC / Brand / Version-Drift Release Gate** (`scripts/docs_release_gate.py`): Enforces zero PII/phone patterns, zero hardcoded credentials, zero legacy org/brand leaks, and strict `3.0.0` version consistency across documentation and code.
- **CI/CD & Reproducible Release Pipeline** (`.github/workflows/ci-release.yml`): Runs verified Linux gates, native Windows `x64` MSVC builds, WiX v4 MSI packaging, live VHDX Pilot execution, and tagged GitHub Releases with least-privilege workflow permissions.

[3.0.0]: https://github.com/xuan2261/usb-antoan-v3/releases/tag/v3.0.0
