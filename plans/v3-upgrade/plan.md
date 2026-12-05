# USB An Toàn v3.0.0 — Implementation Plan & Module Interface Contract

- **Version:** `3.0.0` (Single Source of Truth across Workspace `Cargo.toml`, PE `VS_VERSIONINFO`, `RT_MANIFEST`, CLI `--version`, GUI title, WiX MSI, and Docs)
- **Target OS:** Provisioner runs on **Windows 10 LTSC (1809+) / Windows 11 x64** (`x86_64-pc-windows-gnu` / `x86_64-pc-windows-msvc`); provisioned USB output (NTFS 3.1 + Well-Known SIDs) remains read/write compatible down to Windows 7 SP1+.
- **Security Posture:** Tier-2 Hardened Commodity USB (Pre-Flight Safety Guard + Native NTFS + Well-Known SIDs ACL + `DATA_*` No-Exec + `$RECYCLE.BIN` & `System Volume Information` Lock + Ed25519 Signed Manifest + Auto-Verify Mode + ETW/Hash-Chained Audit Log + Optional BitLocker To Go XTS-AES-256 + GPO/WDAC Endpoint Execution-Block Baseline).

## Parallel Ownership & Non-Overlapping File Boundaries

| Worker | Owned Files / Directories | Responsibilities |
| :--- | :--- | :--- |
| **`core-engine`** | `crates/usbat-core/**` | Core types, input validator, Crockford Base32 CSPRNG, Pre-Flight Drive Safety Guard, canonical Well-Known SIDs ACL/SDDL policy compiler, Ed25519 Signed Manifest (`usbat-manifest.json` + `.sig`), Hash-Chained JSONL Audit Logger, Atomic 9-Stage Fail-Closed State Machine (`ProvisionPipeline`), `VerifyEngine`, `MockBackend` + real Windows `win32` backend (`#[cfg(windows)]`), and full unit+scenario test suite covering `SC-01`..`SC-34`. |
| **`cli-gui-win`** | `crates/usbat-cli/**`, `crates/usbat-gui/**` | Production `usbat-cli` (`provision`, `verify`, `inspect`, `keygen`, `--json`, `--dry-run`, exit codes) + Native Win32 Unicode GUI (`USBAnToan_v3.exe`, PerMonitorV2, zero external runtime, device table with Model/Size/Serial/FS, 2-step destructive confirmation requiring typing drive letter, stage progress + Restart Manager lock error view, independent Verify tab runnable without Admin) + Windows PE `build.rs` embedding `RT_MANIFEST` (`requireAdministrator`/`asInvoker`, `PerMonitorV2`, `supportedOS`, `longPathAware`) & `VS_VERSIONINFO` (`3.0.0.0`). |
| **`sec-deploy`** | `deploy/**`, `scripts/**` | Air-gapped Endpoint Policy Baseline (`deploy/gpo-wdac/Apply-USBAnToan-Baseline.ps1`, WDAC/AppLocker Removable Media No-Exec XML, ASR USB/Macro rules, Event Log SIEM forwarding XML); WiX v4 MSI manifest (`deploy/wix/USBAnToan_v3.wxs`); Internal PKI Authenticode signing script (`scripts/sign_release.ps1`); Turnkey Gate G5 Windows VHDX/USB Pilot script (`scripts/Run-WindowsVHDX-Pilot.ps1`); PE Hardening & Brand Sanitization Gate (`scripts/verify_pe_hardening.py` using `pefile`); OPSEC/PII/Brand Docs Release Gate (`scripts/docs_release_gate.py`). |
| **`docs-qa`** | `docs/**`, `README.md`, `plans/v3-upgrade/QA_CHECKLIST.md` | Clean OPSEC-verified v3.0.0 User & Admin Manual (`docs/HDSD_USB_AnToan_v3.0.md` — 4 sections, zero PII/personal phones/plaintext passwords/dirty screenshots), `docs/SECURITY_BOUNDARY_CONTRACT.md` (explicit Tier-2 vs Hardware FIPS 140-3 boundary), `README.md`, and `plans/v3-upgrade/QA_CHECKLIST.md` mapping all 34 scenarios (`SC-01`..`SC-34`) to automated tests and acceptance gates. |

## Frozen Public API Contract (`usbat-core`)

All callers (`usbat-cli`, `usbat-gui`) depend ONLY on these public types & functions exported by `usbat_core`:

- `pub const TOOL_VERSION: &str = "3.0.0";`
- `pub const PUBLISHER: &str = "USBAnToan";`
- `pub mod model`: `BusType`, `DriveInfo`, `ProvisionProfile` (`DataOnlyNoExec`, `StandardWritable`, `ReadOnlyDistribution`), `FormatMode` (`QuickNtfs`, `SecureZeroFillNtfs`), `BitLockerConfig`, `ProvisionRequest`, `StageId`, `StageProgress`, `ProvisionResult`, `VerifyStatus` (`Pass`, `Fail`, `Tampered`), `VerifyCheckItem`, `VerifyReport`, `LockingProcess`, `CoreError` (`ErrorCode` `ERR-01`..`ERR-15`).
- `pub mod validation`: `validate_volume_label`, `validate_data_dir_name`, `generate_data_dir_name` (Crockford Base32 CSPRNG `DATA_XXXXXXXX`), `validate_confirmation_drive`.
- `pub mod safety`: `SafetyPolicy`, `DriveSafetyVerdict`, `evaluate_drive_safety(&DriveInfo, &SafetyPolicy) -> DriveSafetyVerdict`, `filter_safe_drives`.
- `pub mod acl`: `AclPolicyMatrix`, `AclTargetSpec`, `build_canonical_acl_matrix(data_dir: &str, profile: ProvisionProfile) -> AclPolicyMatrix`, `verify_sddl_matches`.
- `pub mod manifest`: `UsbManifest`, `SignedManifestBundle`, `KeyPair`, `generate_ed25519_keypair`, `sign_manifest`, `verify_manifest_signature`, `sha256_hex`.
- `pub mod audit`: `AuditEntry`, `AuditLogger`, `verify_audit_chain`.
- `pub mod backend`: `trait SystemBackend` (enumerate drives, verify admin/privileges, lock & dismount volume with Restart Manager locking processes, native NTFS format, filesystem info query, directory/file creation, apply canonical ACLs, read-back ACL/SDDL & effective access check, list root entries, read file, configure BitLocker To Go with Recovery Key guard, set read-only volume, write Windows Event Log), plus `pub mod mock::MockBackend` and `#[cfg(windows)] pub mod win32::Win32Backend`.
- `pub mod pipeline`: `ProvisionPipeline::execute(&backend, &req, &mut on_progress) -> Result<ProvisionResult, CoreError>` (atomic 9-stage fail-closed) and `VerifyEngine::verify(&backend, drive_letter, verifying_key_opt) -> VerifyReport`.

## Verification & Release Gates

1. **G1:** `cargo test --workspace` — 100% pass across core, CLI, and 34-scenario tests (zero weakened assertions).
2. **G2:** `cargo build --release --target x86_64-pc-windows-gnu` + `/usr/bin/python3 scripts/verify_pe_hardening.py target/x86_64-pc-windows-gnu/release/*.exe` — verifies `PE32+`, `DYNAMIC_BASE`, `HIGH_ENTROPY_VA`, `NX_COMPAT`, `RT_MANIFEST`, `VS_VERSIONINFO=3.0.0.0`, `Company=USBAnToan`, `0` RWX sections, `0` legacy brand leaks (`PE-11`).
3. **G3:** `/usr/bin/python3 scripts/docs_release_gate.py docs/ README.md` — verifies `0` PII/phone patterns, `0` hardcoded passwords, `0` legacy brand leaks, `0` version drift.
4. **G4:** Deployment & Policy XML/WXS validation (`deploy/gpo-wdac/*.xml`, `deploy/wix/USBAnToan_v3.wxs`) + offline Authenticode signing (`scripts/sign_release.ps1`).
5. **G5:** Clean Windows 10/11 x64 VHDX & Physical USB Pilot (`scripts/Run-WindowsVHDX-Pilot.ps1` + `deploy/gpo-wdac/Apply-USBAnToan-Baseline.ps1`).
