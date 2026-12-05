# Immutable Evidence Packet & Evaluation Rubric — Cross-OS Anti-Virus & Zero-Propagation Safe USB (`--ultra` Research & Brainstorm)

**Date:** 2026-12-05
**Context:** Existing codebase `usb-antoan-v3` (`v3.0.0`, Rust x64 MSVC/GNU, published at `https://github.com/xuan2261/usb-antoan-v3`) implements Windows NTFS Well-Known SIDs ACL hardening (`Root` locked, `$RECYCLE.BIN` & `System Volume Information` locked, `DATA_*` writable `No-Exec`), Ed25519 Signed Manifest, Auto-Verify Mode, BitLocker To Go optional encryption, and Windows GPO/WDAC/ASR baseline.

## 1. User's True Core Objective (Problem Statement)
> **"Mục đích USB an toàn là không được để bị dính virus và bị lây lan virus khi cắm từ máy này sang máy khác, giữa các hệ điều hành (Windows, Linux, macOS, máy in/thiết bị nhúng...)."**

This requires solving **TWO distinct security directions simultaneously across heterogeneous OSes**:
- **Direction A (USB Immunity — "Không bị dính virus"):** When the USB is plugged into an already-infected host (Windows, Linux, or macOS — standard user OR local admin/root), the host MUST NOT be able to infect, modify, hide, encrypt (ransomware), or inject malware/shortcuts onto the USB.
- **Direction B (Zero Propagation — "Không bị lây lan virus"):** When the USB is moved from Machine A (possibly untrusted/infected, any OS) to Machine B (clean, any OS: Windows/Linux/macOS), files carried on the USB MUST NOT infect Machine B (blocking executables, `.lnk` shortcuts, DLL side-loading, scripts, Office macros, PDF/image parser 0-days, macOS `.app`/`.command`, Linux `.desktop`/ELF, and BadUSB/HID).

## 2. Non-Negotiable First-Principles Laws (Physics & OS Internals)
Any candidate that ignores or violates these laws MUST be penalized heavily by the Verifier:
1. **Block-Layer Sovereignty Law:** On any passive USB Mass Storage Class (MSC) flash drive, whenever write mode is active, the host OS controls SCSI `WRITE(10)` directly. An infected Windows/Linux/macOS host can ALWAYS write, replace, hide, or encrypt files inside any writable partition.
2. **NTFS ACL Cross-OS Collapse:** Windows NTFS DACLs are enforced ONLY by the Windows NTFS driver. Linux (`ntfs3`/`ntfs-3g`), macOS (third-party NTFS drivers), WinPE, and Android OTG ignore Windows NTFS DACLs entirely and can overwrite Root files, MBR/GPT, or ACLs freely.
3. **Writable Folder Malware Channel:** Even on Windows, any writable folder (like `DATA_*`) allows user-mode worms (e.g., Raspberry Robin, PlugX, 2026 crypto-stealing shortcut worms) to hide real documents, drop malicious `.lnk` shortcuts calling LOLBins (`cmd.exe`, `powershell.exe`, `msiexec.exe`), drop macro-infected `.docm`/`.xlsm`, or encrypt user files with ransomware.
4. **Encryption ≠ Anti-Virus:** Hardware or software encryption (BitLocker, VeraCrypt, AES-256 XTS) protects **confidentiality when lost**, NOT virus immunity: the instant an infected machine unlocks the volume for read/write, host malware has full read/write access to the decrypted filesystem.
5. **Read-Write Paradox:** A passive dumb flash stick CANNOT be both freely writable on an untrusted OS AND guaranteed uncontaminated on the next OS without an **active boundary** (physical write-protect / hardware RO controller, on-device processor/protocol gate, intermediate sanitization/CDR station, or zero-trust host-side CDR/isolation).

## 3. Verified 2024–2026 Research Evidence (Sources)
- **Active USB Malware Threats (2024–2026):**
  - *Raspberry Robin / Storm-0856* (MITRE S1130; Picus Security Aug 2025; Check Point): monitors newly attached USB drives, seeds disguised `.lnk` shortcuts + hidden payloads triggering `cmd.exe`/`msiexec.exe`/`.wsf` + DLL side-loading + CLFS privilege escalation (CVE-2024-38196).
  - *PlugX / Sogu / Korplug USB Worm* (Huntress Dec 2025; Sekoia 2024–2025): self-spreading USB worm crossing air-gapped networks via hidden directories + legitimate signed binary DLL side-loading; survives indefinitely on USB sticks between cleanups.
  - *Crypto-Stealing USB Shortcut Worm* (BleepingComputer, June 2026): hides original user documents on USB drives and replaces them with identically named `.lnk` shortcuts; persists via scheduled tasks watching for newly attached removable drives.
  - *Cross-OS Risks:* Linux `usb-storage`/`uas` mounting & rogue HID/network composite devices (WafaiCloud Jul 2025; Red Hat USBGuard); macOS Gatekeeper quarantine & TCC bypass vectors (Palo Alto Unit 42 Oct 2024; Microsoft SIP CVE-2024-44243 Jan 2025); OS thumbnailer/preview parser attacks (Dangerzone docs).
- **Hardware Write-Protect & Read-Only Enforcement (Cross-OS):**
  - *Kanguru SS3 / FlashBlu30* (`kanguru.com`, ~$65–$90): physical hardware write-protect switch enforced at controller level across Windows/Linux/macOS; prevents infected hosts from writing/modifying files when flipped to RO.
  - *Apricorn Aegis Secure Key 3NX / Kingston IronKey Keypad 200 & D500S & Locker+ 50 G2* (Forbes Mar 2026; CUPASS Dec 2026): OS-agnostic PIN-pad hardware AES-256-XTS + **Admin Global Read-Only & User Session Read-Only modes** enforced in hardware firmware across Windows, Linux, macOS, embedded systems — zero host software required for Keypad 200 / Aegis 3NX.
- **Content Disarm & Reconstruction (CDR) & Dedicated USB Sanitizers:**
  - *CIRCL CIRCLean* (`circl.lu/projects/CIRCLean`): open-source Raspberry Pi headless USB sanitizer with read-only OS; takes untrusted source USB → disarms/converts PDF/Office/archives/strips executables & `autorun.inf` → writes clean files to trusted target USB without ever plugging untrusted USB into operational PC.
  - *Freedom of the Press Dangerzone v0.10.0* (Dec 2025 & Apr 2026, AGPLv3, Include Security audited): cross-platform (Win/Mac/Linux) gVisor-sandboxed CDR converting Office/PDF/images → raw RGB pixels → reconstructed OCR searchable safe PDFs; v0.10.0 removed Docker Desktop requirement on Windows/macOS and added signed, reproducible container updates.
  - *OPSWAT MetaDefender Core / Kiosk & TYREX USB Kiosk* (OPSWAT Oct 2025; ReversingLabs Sep 2026): 30+ AV multi-scanning + Deep CDR stripping macros/scripts/embedded exploits before files enter protected networks.
- **Active Smart USB Hardware (Embedded Linux USB Gadget):**
  - *Raspberry Pi `rpi-usb-gadget`* (Jan 2026, Raspberry Pi OS Trixie) & *USB Armory MK II*: USB-sized Linux computer exposing USB Ethernet (`CDC-ECM` on Linux/macOS, `RNDIS` on Windows) instead of raw writable MSC — enabling on-device web/SFTP transfer, on-device AV/YARA/CDR inspection, and strict WORM/read-only isolation.
- **Cross-OS Endpoint Controls:**
  - Windows: GPO Removable Storage Access + WDAC/AppLocker + Defender ASR USB/Macro rules (already shipped in `usb-antoan-v3/deploy/gpo-wdac/`).
  - Linux: `USBGuard` (VID/PID/Serial/Interface allow-listing blocking rogue HID/network BadUSB) + `noexec,nosuid,nodev` mount policies / `usb-storage` & `uas` blacklisting (Nov 2026).
  - macOS: Defender for Endpoint Device Control / Jamf Protect / Santa / BlockBlock (native MDM lacks fine-grained USB storage blocking since Big Sur).

## 4. Constraints & Evaluation Rubric (100 Points Total)
Every candidate MUST explicitly address:
- **Outcome, Constraints, Non-goals, Acceptance Criteria** (`ak-brainstorm` contract)
- **Concrete Architecture** (data flow for BOTH 1-way Read-Only transfer AND 2-way bidirectional cross-OS transfer!)
- **Load-Bearing Assumption & Worst-Plausible-Case Failure Mode** (honest attack/bypass analysis)
- **Cost, Usability & Upgrade Path** relative to our existing `usb-antoan-v3` Rust codebase.

| Criterion | Weight | What Earns High Marks |
| :--- | :---: | :--- |
| **1. Direction A — Cross-OS USB Immunity** | 25 | Physically or architecturally prevents Windows/Linux/macOS/Admin malware from infecting the USB. |
| **2. Direction B — Cross-OS Zero-Propagation** | 25 | Neutralizes `.exe`, `.lnk`, DLL sideload, scripts, Office macros, PDF/image 0-days, macOS/Linux payloads across OSes. |
| **3. First-Principles Honesty & Threat Realism** | 20 | Zero security theater; names exact load-bearing assumption, worst-case failure path, and residual risk. |
| **4. Usability, Cost & Air-Gapped Deployability** | 15 | Realistic cost/UX for real users exchanging files between Windows, Linux, macOS (not ivory-tower fantasy). |
| **5. Actionability & Synergy with `usb-antoan-v3`** | 15 | Clear concrete build/procurement blueprint & how `usb-antoan-v3` evolves cleanly without wasted work. |
