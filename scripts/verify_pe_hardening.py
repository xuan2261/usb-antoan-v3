#!/usr/bin/python3
"""
USB An Toan v3.3 — Automated PE Hardening & Brand Sanitization Release Gate

Inspects Windows PE (.exe) binaries using `pefile` and enforces release hardening invariants:
  1. PE32+ x64 architecture (Machine == 0x8664, OptionalHeader Magic == 0x20B)
  2. DYNAMIC_BASE (ASLR, 0x0040)
  3. HIGH_ENTROPY_VA (64-bit High-Entropy ASLR, 0x0020)
  4. NX_COMPAT (DEP, 0x0100)
  5. TERMINAL_SERVER_AWARE (0x8000)
  6. Zero RWX sections (IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE)
  7. Embedded RT_MANIFEST with requestedExecutionLevel (optionally matching --expected-uac),
     PerMonitorV2, and Win10/11 supportedOS
  8. Embedded VS_VERSIONINFO matching --expected-version (default 3.3.4.0),
     --expected-company (default USBAnToan), and --expected-product (default "USB An Toan v3.3")
  9. Import table hygiene: 0 non-Windows runtime DLLs (fails on MSVBVM60, libgcc_s_*,
     libwinpthread-*, libstdc++-*, or any non-inbox DLL)
 10. Authenticode digital signature (WARN in dev CI builds; FAIL if --require-authenticode)
 11. Brand Sanitization (PE-11): 0 banned legacy org/brand strings across UTF-8, UTF-16LE,
     VS_VERSIONINFO, and RT_MANIFEST resources (denylist decoded from base64 at runtime)
 12. Control Flow Guard (PE-12): DLLCHAR_GUARD_CF (0x4000) (WARN unless --require-cfg)

Exit codes:
  0 = PASS (all binaries satisfy every required check)
  1 = FAIL (one or more required checks failed, or unreadable/invalid PE)
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import sys
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass
from typing import Any, Dict, List, Optional, Tuple

try:
    import pefile
except ImportError as exc:
    sys.stderr.write(
        "ERROR: `pefile` module not found. Run with `/usr/bin/python3` "
        f"(current interpreter: {sys.executable}): {exc}\n"
    )
    sys.exit(1)

# PE constants
IMAGE_FILE_MACHINE_AMD64 = 0x8664
PE32_PLUS_MAGIC = 0x20B

DLLCHAR_HIGH_ENTROPY_VA = 0x0020
DLLCHAR_DYNAMIC_BASE = 0x0040
DLLCHAR_NX_COMPAT = 0x0100
DLLCHAR_GUARD_CF = 0x4000
DLLCHAR_TERMINAL_SERVER_AWARE = 0x8000

IMAGE_SCN_MEM_EXECUTE = 0x20000000
IMAGE_SCN_MEM_WRITE = 0x80000000

RT_MANIFEST_ID = 24
WIN10_11_SUPPORTED_OS_GUID = "{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}"

# Base64-encoded legacy org/brand/internal-tool denylist: (tag, b64_regex, min_match_len).
# Stored in base64 and decoded at runtime so the gate script contains zero literal banned tokens.
_BANNED_BRAND_B64: List[Tuple[str, str, int]] = [
    ("org-01", "YnRsW1xzX1wtXSo4Ng==", 5),
    ("org-02", "YuG7mVxzK3TGsFxzK2zhu4duaA==", 10),
    ("org-03", "Ym9ccyt0dVxzK2xlbmg=", 10),
    ("org-04", "Y29tbWFuZFtcc19cLV0qODY=", 9),
    ("org-05", "dmnhu4duW1xzX1wtXSoxMA==", 6),
    ("org-06", "dmllbltcc19cLV0qMTA=", 6),
    ("org-07", "cGjDsm5nXHMrYXR0dA==", 10),
    ("org-08", "cGhvbmdccythdHR0", 10),
    ("org-09", "KD88IVthLXowLTldKXBhdHR0KD8hW2EtejAtOV0p", 5),
    ("org-10", "XC5icXAoPyFbYS16MC05XSk=", 4),
    ("org-11", "KD88IVthLXowLTldKXRhW1xzX1wtXT8yMSg/IVthLXowLTldKQ==", 4),
    ("org-12", "KD88IVthLXowLTldKXZrdCg/IVthLXowLTldKQ==", 3),
    ("org-13", "YmFuXHMrY8ahXHMreeG6v3U=", 10),
    ("org-14", "YmFuXHMrY29ccyt5ZXU=", 10),
    ("org-15", "cXXDom5ccyvEkeG7mWk=", 8),
    ("org-16", "cXVhblxzK2RvaQ==", 8),
    ("org-17", "dG/DoG5ccytxdcOibg==", 9),
    ("org-18", "dG9hblxzK3F1YW4=", 9),
    ("org-19", "cXXhu5FjXHMrcGjDsm5n", 10),
    ("org-20", "cXVvY1xzK3Bob25n", 10),
    ("org-21", "bnNfdXBkYXRlX18yXC44XC4x", 10),
]


def _compile_brand_patterns() -> List[Tuple[str, re.Pattern[str], int]]:
    compiled: List[Tuple[str, re.Pattern[str], int]] = []
    for tag, b64_pat, min_len in _BANNED_BRAND_B64:
        pattern_str = base64.b64decode(b64_pat).decode("utf-8")
        compiled.append((tag, re.compile(pattern_str, re.IGNORECASE), min_len))
    return compiled


BANNED_BRAND_PATTERNS: List[Tuple[str, re.Pattern[str], int]] = _compile_brand_patterns()
RE_PRINTABLE_RUN = re.compile(r"[^\x00-\x1f\x7f]{5,}")

# Explicitly banned third-party / legacy / MinGW runtime DLL patterns (lowercase)
FORBIDDEN_DLL_PATTERNS = [
    re.compile(r"^msvbvm\d+\.dll$"),
    re.compile(r"^vbrun\d+\.dll$"),
    re.compile(r"^libgcc_s_.*\.dll$"),
    re.compile(r"^libwinpthread.*\.dll$"),
    re.compile(r"^libstdc\+\+.*\.dll$"),
    re.compile(r"^cygwin\d*\.dll$"),
    re.compile(r"^msys-.*\.dll$"),
    re.compile(r"^vcruntime\d+.*\.dll$"),
    re.compile(r"^msvcp\d+.*\.dll$"),
    re.compile(r"^mfc\d+.*\.dll$"),
]

# Standard Windows OS inbox DLLs permitted in import tables (lowercase)
WINDOWS_INBOX_DLLS = {
    "advapi32.dll",
    "authz.dll",
    "bcrypt.dll",
    "bcryptprimitives.dll",
    "cabinet.dll",
    "cfgmgr32.dll",
    "combase.dll",
    "comctl32.dll",
    "comdlg32.dll",
    "crypt32.dll",
    "cryptbase.dll",
    "dbghelp.dll",
    "dnsapi.dll",
    "dwmapi.dll",
    "fmifs.dll",
    "gdi32.dll",
    "gdiplus.dll",
    "imagehlp.dll",
    "imm32.dll",
    "iphlpapi.dll",
    "kernel32.dll",
    "kernelbase.dll",
    "mpr.dll",
    "msi.dll",
    "msimg32.dll",
    "msvcrt.dll",
    "ncrypt.dll",
    "netapi32.dll",
    "netutils.dll",
    "ntdll.dll",
    "ole32.dll",
    "oleaut32.dll",
    "powrprof.dll",
    "propsys.dll",
    "psapi.dll",
    "rpcrt4.dll",
    "rstrtmgr.dll",
    "samcli.dll",
    "sechost.dll",
    "secur32.dll",
    "setupapi.dll",
    "shcore.dll",
    "shell32.dll",
    "shlwapi.dll",
    "ucrtbase.dll",
    "user32.dll",
    "userenv.dll",
    "uxtheme.dll",
    "version.dll",
    "virtdisk.dll",
    "wbemuuid.dll",
    "wevtapi.dll",
    "winhttp.dll",
    "wininet.dll",
    "winmm.dll",
    "winspool.drv",
    "wintrust.dll",
    "wkscli.dll",
    "ws2_32.dll",
    "wtsapi32.dll",
}

WINDOWS_APISET_PATTERN = re.compile(r"^(?:api-ms-win-|ext-ms-win-).+\.dll$")


@dataclass
class CheckResult:
    check_id: str
    name: str
    status: str  # "PASS", "FAIL", "WARN"
    detail: str


@dataclass
class BinaryReport:
    path: str
    passed: bool
    checks: List[CheckResult]


def _decode_bytes(val: Any) -> str:
    if isinstance(val, bytes):
        return val.decode("utf-8", errors="replace")
    return str(val)


def _extract_manifest_xml(pe: pefile.PE) -> Optional[str]:
    if not hasattr(pe, "DIRECTORY_ENTRY_RESOURCE"):
        return None
    for res_type in pe.DIRECTORY_ENTRY_RESOURCE.entries:
        if res_type.id != RT_MANIFEST_ID:
            continue
        if not hasattr(res_type, "directory"):
            continue
        for res_id in res_type.directory.entries:
            if not hasattr(res_id, "directory"):
                continue
            for res_lang in res_id.directory.entries:
                data_rva = res_lang.data.struct.OffsetToData
                size = res_lang.data.struct.Size
                raw = pe.get_data(data_rva, size)
                if not raw:
                    continue
                if raw.startswith(b"\xff\xfe") or raw.startswith(b"\xfe\xff"):
                    text = raw.decode("utf-16", errors="replace")
                elif b"\x00" in raw[:64]:
                    text = raw.decode("utf-16-le", errors="replace")
                else:
                    text = raw.decode("utf-8-sig", errors="replace")
                return text.strip("\x00").strip()
    return None


def _extract_version_strings(pe: pefile.PE) -> Dict[str, str]:
    strings: Dict[str, str] = {}
    for fi_group in getattr(pe, "FileInfo", []):
        entries = fi_group if isinstance(fi_group, list) else [fi_group]
        for entry in entries:
            if hasattr(entry, "StringTable"):
                for st in entry.StringTable:
                    for k, v in st.entries.items():
                        strings[_decode_bytes(k)] = _decode_bytes(v).strip()
    return strings


def _local_tag(tag: str) -> str:
    if "}" in tag:
        return tag.rsplit("}", 1)[1]
    return tag


def _check_manifest(
    pe: pefile.PE,
    expected_uac: Optional[str] = None,
) -> CheckResult:
    xml_text = _extract_manifest_xml(pe)
    if not xml_text:
        return CheckResult(
            "PE-07",
            "RT_MANIFEST",
            "FAIL",
            "Missing embedded RT_MANIFEST (resource ID 24)",
        )

    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        return CheckResult(
            "PE-07",
            "RT_MANIFEST",
            "FAIL",
            f"Embedded RT_MANIFEST XML is malformed: {exc}",
        )

    exec_level: Optional[str] = None
    ui_access: Optional[str] = None
    dpi_awareness_vals: List[str] = []
    supported_os_guids: List[str] = []
    long_path_aware: Optional[str] = None

    for elem in root.iter():
        tag = _local_tag(elem.tag)
        if tag == "requestedExecutionLevel":
            exec_level = elem.attrib.get("level")
            ui_access = elem.attrib.get("uiAccess")
        elif tag == "dpiAwareness" and elem.text:
            dpi_awareness_vals.append(elem.text.strip())
        elif tag == "supportedOS":
            os_id = elem.attrib.get("Id") or elem.attrib.get("id")
            if os_id:
                supported_os_guids.append(os_id.strip().lower())
        elif tag == "longPathAware" and elem.text:
            long_path_aware = elem.text.strip().lower()

    issues: List[str] = []
    valid_levels = {"requireAdministrator", "asInvoker", "highestAvailable"}
    if not exec_level or exec_level not in valid_levels:
        issues.append(f"invalid/missing requestedExecutionLevel ({exec_level!r})")
    elif expected_uac and exec_level != expected_uac:
        issues.append(
            f"requestedExecutionLevel={exec_level!r} != expected {expected_uac!r}"
        )
    if ui_access and ui_access.lower() != "false":
        issues.append(f"unsafe uiAccess={ui_access!r} (must be false)")

    has_per_monitor_v2 = any(
        "permonitorv2" in val.lower() for val in dpi_awareness_vals
    )
    if not has_per_monitor_v2:
        issues.append("missing PerMonitorV2 dpiAwareness")

    if WIN10_11_SUPPORTED_OS_GUID not in supported_os_guids:
        issues.append(
            f"missing Win10/11 supportedOS {WIN10_11_SUPPORTED_OS_GUID}"
        )

    if issues:
        return CheckResult("PE-07", "RT_MANIFEST", "FAIL", "; ".join(issues))

    lpa = f", longPathAware={long_path_aware}" if long_path_aware else ""
    return CheckResult(
        "PE-07",
        "RT_MANIFEST",
        "PASS",
        f"level={exec_level}, dpi=PerMonitorV2, supportedOS=Win10/11{lpa}",
    )


def _normalize_version_tuple(ver_str: str) -> Optional[Tuple[int, int, int, int]]:
    parts = [p.strip() for p in re.split(r"[.,]", ver_str.strip()) if p.strip()]
    if not parts or len(parts) > 4:
        return None
    try:
        nums = [int(p) for p in parts]
    except ValueError:
        return None
    while len(nums) < 4:
        nums.append(0)
    return (nums[0], nums[1], nums[2], nums[3])


def _check_version_info(
    pe: pefile.PE,
    expected_version: str,
    expected_company: str,
    expected_product: str,
) -> CheckResult:
    expected_tuple = _normalize_version_tuple(expected_version)
    if expected_tuple is None:
        return CheckResult(
            "PE-08",
            "VS_VERSIONINFO",
            "FAIL",
            f"Invalid --expected-version argument: {expected_version!r}",
        )

    fixed_list = getattr(pe, "VS_FIXEDFILEINFO", None)
    if not fixed_list:
        return CheckResult(
            "PE-08",
            "VS_VERSIONINFO",
            "FAIL",
            "Missing embedded VS_VERSIONINFO / VS_FIXEDFILEINFO resource",
        )

    ffi = fixed_list[0]
    file_ver_tuple = (
        (ffi.FileVersionMS >> 16) & 0xFFFF,
        ffi.FileVersionMS & 0xFFFF,
        (ffi.FileVersionLS >> 16) & 0xFFFF,
        ffi.FileVersionLS & 0xFFFF,
    )
    prod_ver_tuple = (
        (ffi.ProductVersionMS >> 16) & 0xFFFF,
        ffi.ProductVersionMS & 0xFFFF,
        (ffi.ProductVersionLS >> 16) & 0xFFFF,
        ffi.ProductVersionLS & 0xFFFF,
    )
    fv_str = ".".join(str(x) for x in file_ver_tuple)
    pv_str = ".".join(str(x) for x in prod_ver_tuple)

    strings = _extract_version_strings(pe)

    issues: List[str] = []
    if file_ver_tuple != expected_tuple:
        issues.append(f"Fixed FileVersion={fv_str} != {expected_version}")
    if prod_ver_tuple != expected_tuple:
        issues.append(f"Fixed ProductVersion={pv_str} != {expected_version}")

    for field in ("FileVersion", "ProductVersion"):
        if field in strings and strings[field]:
            parsed = _normalize_version_tuple(strings[field])
            if parsed != expected_tuple:
                issues.append(
                    f"String {field}={strings[field]!r} != {expected_version}"
                )

    company = strings.get("CompanyName", "<missing>")
    product = strings.get("ProductName", "<missing>")

    if expected_company and company != expected_company:
        issues.append(f"CompanyName={company!r} != {expected_company!r}")
    if expected_product and product != expected_product:
        issues.append(f"ProductName={product!r} != {expected_product!r}")

    if issues:
        return CheckResult(
            "PE-08",
            "VS_VERSIONINFO",
            "FAIL",
            f"{'; '.join(issues)} (Company={company!r}, Product={product!r})",
        )

    return CheckResult(
        "PE-08",
        "VS_VERSIONINFO",
        "PASS",
        f"FileVer={fv_str}, ProdVer={pv_str}, Company={company!r}, Product={product!r}",
    )


def _check_imports(pe: pefile.PE) -> CheckResult:
    imported_dlls: List[str] = []

    for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
        if entry.dll:
            imported_dlls.append(_decode_bytes(entry.dll).strip())

    for entry in getattr(pe, "DIRECTORY_ENTRY_DELAY_IMPORT", []):
        if entry.dll:
            imported_dlls.append(_decode_bytes(entry.dll).strip())

    # Deduplicate preserving order
    seen = set()
    unique_dlls: List[str] = []
    for dll in imported_dlls:
        low = dll.lower()
        if low not in seen:
            seen.add(low)
            unique_dlls.append(dll)

    forbidden_found: List[str] = []
    non_inbox_found: List[str] = []

    for dll in unique_dlls:
        low = dll.lower()
        if any(pat.match(low) for pat in FORBIDDEN_DLL_PATTERNS):
            forbidden_found.append(dll)
        elif low not in WINDOWS_INBOX_DLLS and not WINDOWS_APISET_PATTERN.match(low):
            non_inbox_found.append(dll)

    if forbidden_found or non_inbox_found:
        parts: List[str] = []
        if forbidden_found:
            parts.append(f"Forbidden runtime DLLs: {', '.join(forbidden_found)}")
        if non_inbox_found:
            parts.append(f"Non-Windows DLLs: {', '.join(non_inbox_found)}")
        return CheckResult("PE-09", "Import Hygiene", "FAIL", "; ".join(parts))

    return CheckResult(
        "PE-09",
        "Import Hygiene",
        "PASS",
        f"0 non-Windows runtime DLLs ({len(unique_dlls)} inbox OS DLLs)",
    )


def _scan_text_for_brand_leaks(
    text: str,
    min_pattern_len: int = 1,
) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for tag, rx, pat_min_len in BANNED_BRAND_PATTERNS:
        if pat_min_len < min_pattern_len:
            continue
        hits = len(rx.findall(text))
        if hits:
            counts[tag] = counts.get(tag, 0) + hits
    return counts


def _scan_bytes_utf8_utf16(
    raw: bytes,
    printable_runs_only: bool,
    min_pattern_len: int,
) -> Dict[Tuple[str, str], int]:
    """Scan raw binary slice across UTF-8 and both UTF-16LE alignments."""
    findings: Dict[Tuple[str, str], int] = {}
    if not raw:
        return findings

    utf8_text = raw.decode("utf-8", errors="ignore")
    even_len = len(raw) - (len(raw) % 2)
    u16_even = raw[:even_len].decode("utf-16-le", errors="ignore") if even_len >= 2 else ""
    odd_slice = raw[1:]
    odd_len = len(odd_slice) - (len(odd_slice) % 2)
    u16_odd = odd_slice[:odd_len].decode("utf-16-le", errors="ignore") if odd_len >= 2 else ""

    for enc_name, text in (("utf-8", utf8_text), ("utf-16le", u16_even), ("utf-16le-odd", u16_odd)):
        if not text:
            continue
        if printable_runs_only:
            scan_target = "\n".join(RE_PRINTABLE_RUN.findall(text))
        else:
            scan_target = text
        if not scan_target:
            continue
        tag_counts = _scan_text_for_brand_leaks(scan_target, min_pattern_len=min_pattern_len)
        for tag, cnt in tag_counts.items():
            key = (enc_name, tag)
            findings[key] = findings.get(key, 0) + cnt
    return findings


def _check_brand_sanitization(pe: pefile.PE) -> CheckResult:
    """PE-11: Verify zero banned legacy org/brand strings across resources & binary bytes."""
    leak_summaries: List[str] = []
    total_hits = 0

    # 1. Explicit VS_VERSIONINFO string table check
    ver_strings = _extract_version_strings(pe)
    for field, val in ver_strings.items():
        hits = _scan_text_for_brand_leaks(val, min_pattern_len=1)
        for tag, cnt in hits.items():
            total_hits += cnt
            leak_summaries.append(f"VS_VERSIONINFO.{field}[{tag}]x{cnt}")

    # 2. Explicit RT_MANIFEST XML check
    manifest_xml = _extract_manifest_xml(pe)
    if manifest_xml:
        hits = _scan_text_for_brand_leaks(manifest_xml, min_pattern_len=1)
        for tag, cnt in hits.items():
            total_hits += cnt
            leak_summaries.append(f"RT_MANIFEST[{tag}]x{cnt}")

    # 3. Section-by-section UTF-8 & UTF-16LE scan
    for section in pe.sections:
        sec_name = _decode_bytes(section.Name).rstrip("\x00") or "<unnamed>"
        is_exec = bool(section.Characteristics & IMAGE_SCN_MEM_EXECUTE)
        raw = section.get_data()
        # Non-executable sections (.rdata/.data/.rsrc/.idata) scanned exhaustively;
        # executable sections (.text) scanned over printable runs (>=5 chars) to prevent
        # random x86_64 3-byte opcode collisions.
        sec_hits = _scan_bytes_utf8_utf16(
            raw,
            printable_runs_only=is_exec,
            min_pattern_len=4 if is_exec else 1,
        )
        for (enc_name, tag), cnt in sorted(sec_hits.items()):
            total_hits += cnt
            leak_summaries.append(f"{sec_name}/{enc_name}[{tag}]x{cnt}")

    # 4. PE overlay check (appended trailing data outside sections, if any)
    overlay_offset = pe.get_overlay_data_start_offset()
    if overlay_offset is not None and overlay_offset < len(pe.__data__):
        overlay_bytes = bytes(pe.__data__[overlay_offset:])
        ov_hits = _scan_bytes_utf8_utf16(
            overlay_bytes,
            printable_runs_only=False,
            min_pattern_len=1,
        )
        for (enc_name, tag), cnt in sorted(ov_hits.items()):
            total_hits += cnt
            leak_summaries.append(f"overlay/{enc_name}[{tag}]x{cnt}")

    if total_hits > 0:
        sample = ", ".join(leak_summaries[:8])
        extra = f" (+{len(leak_summaries) - 8} more)" if len(leak_summaries) > 8 else ""
        return CheckResult(
            "PE-11",
            "Brand Sanitization",
            "FAIL",
            f"Found {total_hits} banned legacy org/brand leak(s): {sample}{extra}",
        )

    return CheckResult(
        "PE-11",
        "Brand Sanitization",
        "PASS",
        "0 legacy org/brand leaks (UTF-8, UTF-16LE, VS_VERSIONINFO, RT_MANIFEST)",
    )


def inspect_binary(
    path: str,
    expected_version: str,
    expected_company: str,
    expected_product: str,
    require_authenticode: bool,
    expected_uac: Optional[str] = None,
    require_cfg: bool = False,
) -> BinaryReport:
    checks: List[CheckResult] = []
    if not os.path.isfile(path):
        checks.append(
            CheckResult("PE-00", "File Exists", "FAIL", f"File not found: {path}")
        )
        return BinaryReport(path=path, passed=False, checks=checks)

    try:
        pe = pefile.PE(path, fast_load=False)
    except Exception as exc:
        checks.append(
            CheckResult("PE-00", "Valid PE", "FAIL", f"pefile parse error: {exc}")
        )
        return BinaryReport(path=path, passed=False, checks=checks)

    try:
        machine = pe.FILE_HEADER.Machine
        magic = pe.OPTIONAL_HEADER.Magic
        dll_char = pe.OPTIONAL_HEADER.DllCharacteristics

        # 1. PE32+ x64
        is_x64 = machine == IMAGE_FILE_MACHINE_AMD64 and magic == PE32_PLUS_MAGIC
        checks.append(
            CheckResult(
                "PE-01",
                "PE32+ x64",
                "PASS" if is_x64 else "FAIL",
                f"Machine=0x{machine:04X}, Magic=0x{magic:04X} "
                f"({'PE32+ AMD64' if is_x64 else 'NOT PE32+ x64'})",
            )
        )

        # 2. DYNAMIC_BASE (ASLR)
        has_aslr = bool(dll_char & DLLCHAR_DYNAMIC_BASE)
        checks.append(
            CheckResult(
                "PE-02",
                "DYNAMIC_BASE (ASLR)",
                "PASS" if has_aslr else "FAIL",
                f"DllCharacteristics=0x{dll_char:04X} (bit 0x0040={'SET' if has_aslr else 'UNSET'})",
            )
        )

        # 3. HIGH_ENTROPY_VA
        has_heva = bool(dll_char & DLLCHAR_HIGH_ENTROPY_VA)
        checks.append(
            CheckResult(
                "PE-03",
                "HIGH_ENTROPY_VA",
                "PASS" if has_heva else "FAIL",
                f"64-bit High-Entropy ASLR (bit 0x0020={'SET' if has_heva else 'UNSET'})",
            )
        )

        # 4. NX_COMPAT (DEP)
        has_nx = bool(dll_char & DLLCHAR_NX_COMPAT)
        checks.append(
            CheckResult(
                "PE-04",
                "NX_COMPAT (DEP)",
                "PASS" if has_nx else "FAIL",
                f"DEP/NX Protection (bit 0x0100={'SET' if has_nx else 'UNSET'})",
            )
        )

        # 5. TERMINAL_SERVER_AWARE
        has_tsa = bool(dll_char & DLLCHAR_TERMINAL_SERVER_AWARE)
        checks.append(
            CheckResult(
                "PE-05",
                "TERMINAL_SERVER_AWARE",
                "PASS" if has_tsa else "FAIL",
                f"Terminal Server Aware (bit 0x8000={'SET' if has_tsa else 'UNSET'})",
            )
        )

        # 6. Zero RWX sections
        rwx_sections: List[str] = []
        for section in pe.sections:
            chars = section.Characteristics
            if (chars & IMAGE_SCN_MEM_WRITE) and (chars & IMAGE_SCN_MEM_EXECUTE):
                sec_name = _decode_bytes(section.Name).rstrip("\x00")
                rwx_sections.append(f"{sec_name}(0x{chars:08X})")
        checks.append(
            CheckResult(
                "PE-06",
                "Zero RWX Sections",
                "PASS" if not rwx_sections else "FAIL",
                "0 RWX sections"
                if not rwx_sections
                else f"Found {len(rwx_sections)} RWX section(s): {', '.join(rwx_sections)}",
            )
        )

        # 7. Embedded RT_MANIFEST
        checks.append(_check_manifest(pe, expected_uac=expected_uac))

        # 8. Embedded VS_VERSIONINFO (version + CompanyName + ProductName)
        checks.append(
            _check_version_info(
                pe,
                expected_version=expected_version,
                expected_company=expected_company,
                expected_product=expected_product,
            )
        )

        # 9. Import Table Hygiene
        checks.append(_check_imports(pe))

        # 10. Authenticode Signature (IMAGE_DIRECTORY_ENTRY_SECURITY)
        sec_idx = pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]
        sec_va = 0
        sec_size = 0
        if len(pe.OPTIONAL_HEADER.DATA_DIRECTORY) > sec_idx:
            sec_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[sec_idx]
            sec_va = sec_dir.VirtualAddress
            sec_size = sec_dir.Size

        has_sig = sec_va != 0 and sec_size > 0
        if has_sig:
            checks.append(
                CheckResult(
                    "PE-10",
                    "Authenticode",
                    "PASS",
                    f"Embedded PKCS#7 signature present (offset=0x{sec_va:X}, size={sec_size} bytes)",
                )
            )
        elif require_authenticode:
            checks.append(
                CheckResult(
                    "PE-10",
                    "Authenticode",
                    "FAIL",
                    "Missing Authenticode signature (--require-authenticode enforced)",
                )
            )
        else:
            checks.append(
                CheckResult(
                    "PE-10",
                    "Authenticode",
                    "WARN",
                    "Unsigned dev/CI build — sign offline with scripts/sign_release.ps1 before release",
                )
            )

        # 11. Brand Sanitization (PE-11)
        checks.append(_check_brand_sanitization(pe))

        # 12. Control Flow Guard (PE-12: DLLCHAR_GUARD_CF = 0x4000)
        has_cfg = bool(dll_char & DLLCHAR_GUARD_CF)
        if has_cfg:
            checks.append(
                CheckResult(
                    "PE-12",
                    "GUARD_CF (CFG)",
                    "PASS",
                    f"Control Flow Guard (bit 0x4000=SET, DllCharacteristics=0x{dll_char:04X})",
                )
            )
        elif require_cfg:
            checks.append(
                CheckResult(
                    "PE-12",
                    "GUARD_CF (CFG)",
                    "FAIL",
                    f"Control Flow Guard missing (bit 0x4000=UNSET, DllCharacteristics=0x{dll_char:04X}; --require-cfg enforced)",
                )
            )
        else:
            checks.append(
                CheckResult(
                    "PE-12",
                    "GUARD_CF (CFG)",
                    "WARN",
                    f"Control Flow Guard unset (bit 0x4000=UNSET, expected on MSVC builds; pass --require-cfg to enforce)",
                )
            )
    finally:
        pe.close()

    passed = all(c.status != "FAIL" for c in checks)
    return BinaryReport(path=path, passed=passed, checks=checks)


def print_table_report(reports: List[BinaryReport]) -> None:
    sep = "=" * 96
    dash = "-" * 96
    for rep in reports:
        verdict = "PASS" if rep.passed else "FAIL"
        print(sep)
        print(f"BINARY : {rep.path}")
        print(f"RESULT : [{verdict}]")
        print(dash)
        print(f"{'ID':<6} | {'CHECK':<24} | {'STATUS':<6} | DETAIL")
        print(dash)
        for chk in rep.checks:
            print(f"{chk.check_id:<6} | {chk.name:<24} | {chk.status:<6} | {chk.detail}")
    print(sep)
    total = len(reports)
    passed_cnt = sum(1 for r in reports if r.passed)
    failed_cnt = total - passed_cnt
    overall = "PASS" if failed_cnt == 0 else "FAIL"
    print(
        f"PE HARDENING GATE SUMMARY: {overall} "
        f"({passed_cnt}/{total} passed, {failed_cnt} failed)"
    )


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="USB An Toan v3.3 — Automated PE Hardening & Brand Sanitization Release Gate"
    )
    parser.add_argument(
        "binaries",
        nargs="+",
        help="Path(s) to Windows PE (.exe) binary files to inspect",
    )
    parser.add_argument(
        "--expected-version",
        default="3.3.4.0",
        help="Expected VS_VERSIONINFO 4-part version (default: 3.3.4.0)",
    )
    parser.add_argument(
        "--expected-company",
        default="USBAnToan",
        help="Expected VS_VERSIONINFO CompanyName (default: USBAnToan; pass '' to skip)",
    )
    parser.add_argument(
        "--expected-product",
        default="USB An Toan v3.3",
        help="Expected VS_VERSIONINFO ProductName (default: 'USB An Toan v3.3'; pass '' to skip)",
    )
    parser.add_argument(
        "--expected-uac",
        choices=("asInvoker", "requireAdministrator", "highestAvailable"),
        default=None,
        help="Enforce exact RT_MANIFEST requestedExecutionLevel (default: accept any valid level)",
    )
    parser.add_argument(
        "--require-cfg",
        action="store_true",
        help="Fail if binary lacks DLLCHAR_GUARD_CF (0x4000) Control Flow Guard (default: WARN only)",
    )
    parser.add_argument(
        "--require-authenticode",
        action="store_true",
        help="Fail if binary lacks an Authenticode digital signature (default: WARN only)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON report",
    )

    args = parser.parse_args(argv)

    reports = [
        inspect_binary(
            path=b,
            expected_version=args.expected_version,
            expected_company=args.expected_company,
            expected_product=args.expected_product,
            require_authenticode=args.require_authenticode,
            expected_uac=args.expected_uac,
            require_cfg=args.require_cfg,
        )
        for b in args.binaries
    ]

    all_passed = all(r.passed for r in reports)

    if args.json:
        payload = {
            "status": "PASS" if all_passed else "FAIL",
            "expected_version": args.expected_version,
            "expected_company": args.expected_company,
            "expected_product": args.expected_product,
            "expected_uac": args.expected_uac,
            "require_cfg": args.require_cfg,
            "require_authenticode": args.require_authenticode,
            "binaries": [asdict(r) for r in reports],
        }
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        print_table_report(reports)

    return 0 if all_passed else 1


if __name__ == "__main__":
    sys.exit(main())
