#!/usr/bin/python3
"""
USB An Toan v3.3 — Automated OPSEC, PII, Brand Sanitization & Version-Drift Release Gate

Scans Markdown (.md), plain text (.txt), Word (.docx — body + XML metadata), and optional
source/config files (`--include-code` or explicit file paths) and fails closed if any OPSEC
leak, PII, legacy org/brand token, legacy credential, banned legacy claim, or version drift
is detected.

Rules enforced:
  - OPSEC-BRAND-LEAK   : Banned legacy org/brand/domain/tool tokens (runtime-decoded denylist)
  - OPSEC-PHONE-MOBILE : Vietnamese mobile numbers (0[35789]xxxxxxxx & dotted/spaced/hyphenated variants)
  - OPSEC-PHONE-INT    : Internal landline patterns (069.xxx.xxx / 069-xxx / 069 xxx)
  - OPSEC-LEGACY-PASS  : Hardcoded legacy installer password / hash token
  - OPSEC-AUTHOR-PII   : Legacy v2.6 raw author/workstation identifiers (runtime-decoded denylist)
  - OPSEC-SCREENSHOT   : Legacy dirty-desktop cracked-software artifacts
  - OPSEC-DOCX-META    : DOCX metadata leaks (dc:creator / cp:lastModifiedBy / Office 2010 EOL AppVersion 14.x)
  - LEGACY-WIN7-32BIT  : Banned provisioner claim requiring Windows 7 32-bit
  - LEGACY-RECYCLER    : Banned recommendation of WinXP RECYCLER folder instead of $RECYCLE.BIN
  - VERSION-DRIFT      : Mismatched product version strings vs Single Source of Truth (default: 3.3.5)

Exit codes:
  0 = PASS (0 violations)
  1 = FAIL (1 or more violations, or invalid path)
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import sys
import xml.etree.ElementTree as ET
import zipfile
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import List, Optional, Set, Tuple

DOC_EXTENSIONS = {".md", ".txt", ".docx"}
CODE_EXTENSIONS = {
    ".rs",
    ".toml",
    ".ps1",
    ".py",
    ".xml",
    ".wxs",
    ".rc",
    ".manifest",
    ".json",
    ".yml",
    ".yaml",
}
IGNORED_DIRS = {".git", "target", "node_modules", "__pycache__", ".venv", "dist"}

# Base64-encoded legacy org/brand/internal-tool denylist (decoded at runtime so
# the repository itself remains 100% free of literal legacy organization tokens).
_BANNED_BRAND_B64: List[Tuple[str, str]] = [
    ("org-01", "YnRsW1xzX1wtXSo4Ng=="),
    ("org-02", "YuG7mVxzK3TGsFxzK2zhu4duaA=="),
    ("org-03", "Ym9ccyt0dVxzK2xlbmg="),
    ("org-04", "Y29tbWFuZFtcc19cLV0qODY="),
    ("org-05", "dmnhu4duW1xzX1wtXSoxMA=="),
    ("org-06", "dmllbltcc19cLV0qMTA="),
    ("org-07", "cGjDsm5nXHMrYXR0dA=="),
    ("org-08", "cGhvbmdccythdHR0"),
    ("org-09", "KD88IVthLXowLTldKXBhdHR0KD8hW2EtejAtOV0p"),
    ("org-10", "XC5icXAoPyFbYS16MC05XSk="),
    ("org-11", "KD88IVthLXowLTldKXRhW1xzX1wtXT8yMSg/IVthLXowLTldKQ=="),
    ("org-12", "KD88IVthLXowLTldKXZrdCg/IVthLXowLTldKQ=="),
    ("org-13", "YmFuXHMrY8ahXHMreeG6v3U="),
    ("org-14", "YmFuXHMrY29ccyt5ZXU="),
    ("org-15", "cXXDom5ccyvEkeG7mWk="),
    ("org-16", "cXVhblxzK2RvaQ=="),
    ("org-17", "dG/DoG5ccytxdcOibg=="),
    ("org-18", "dG9hblxzK3F1YW4="),
    ("org-19", "cXXhu5FjXHMrcGjDsm5n"),
    ("org-20", "cXVvY1xzK3Bob25n"),
    ("org-21", "bnNfdXBkYXRlX18yXC44XC4x"),
]


def _compile_brand_patterns() -> List[Tuple[str, re.Pattern[str]]]:
    compiled: List[Tuple[str, re.Pattern[str]]] = []
    for tag, b64_pat in _BANNED_BRAND_B64:
        pattern_str = base64.b64decode(b64_pat).decode("utf-8")
        compiled.append((tag, re.compile(pattern_str, re.IGNORECASE)))
    return compiled


BANNED_BRAND_PATTERNS: List[Tuple[str, re.Pattern[str]]] = _compile_brand_patterns()

# Regexes (hex-boundary aware so 64-char SHA-256 hashes never trigger phone false positives)
RE_VN_MOBILE = re.compile(
    r"(?<![0-9A-Fa-f])"
    r"(?:(?:\+?84[\.\-\s]?)|0)"
    r"(?:3[2-9]|5[25689]|7[06-9]|8[1-9]|9[0-9])"
    r"(?:[\.\-\s]?\d){7}"
    r"(?![0-9A-Fa-f])"
)

# Also catch any generic 0[35789] 10-digit or dotted/spaced Vietnamese mobile format
RE_VN_MOBILE_GENERIC = re.compile(
    r"(?<![0-9A-Fa-f])0[35789](?:[\.\-\s]?\d){8}(?![0-9A-Fa-f])"
)

# Internal landline prefix (069.xxx or 069.xxx.xxx / 069-xxx-xxx / 069 xxx xxx)
RE_INT_LANDLINE = re.compile(
    r"(?<![0-9A-Fa-f])069[\.\-\s]?\d{3}(?:[\.\-\s]?\d{3})?(?![0-9A-Fa-f])"
)

def _b64_regex(b64_pat: str) -> re.Pattern[str]:
    return re.compile(base64.b64decode(b64_pat).decode("utf-8"), re.IGNORECASE)


RE_LEGACY_PASS = _b64_regex("UGEzVEAyMDIyfFBhc3N3b3JkQ2hlY2tIYXNo")
RE_AUTHOR_LEAK = _b64_regex("XGIoPzpuZ3V5ZW50aWVuKD86XHMrZHVuZyk/fFNlY0V4cClcYg==")
RE_CRCK_LEAK = _b64_regex("XGJjcmNrXHcqfGNyYWNrXHMraWxsdXM=")

RE_WIN7_32BIT = re.compile(
    r"\b(?:windows|win)\s*7\s*32[\s\-]?bit\b", re.IGNORECASE
)
RE_RECYCLER = re.compile(r"(?<!\$)\bRECYCLER\b")
RE_RECYCLER_WORM_CTX = re.compile(
    r"(?:\$RECYCLE\.BIN.*(?:worm|trap|scan|inspect|malware|s[aâ]u|m[aã]\s+[dđ][oộ]c|b[aẫ]y|qu[eé]t|c[aá]ch\s+ly)"
    r"|(?:worm|trap|scan|inspect|malware|s[aâ]u|m[aã]\s+[dđ][oộ]c|b[aẫ]y|qu[eé]t|c[aá]ch\s+ly).*\$RECYCLE\.BIN)",
    re.IGNORECASE,
)

# Version drift patterns (non-greedy + negative lookbehind for digit/dot)
RE_V24_BUILD = re.compile(r"\b2\.04\.0039\b")
RE_LEGACY_VER_TOKEN = re.compile(
    r"(?:USB_AT_|USB[_\s]+An[_\s]+To[aà]n[^,\n]{0,20}?\bv?|phi[eê]n\s+b[aả]n\s+v?|version\s+v?|\bv)(?<![0-9.])(2\.[0-9]+(?:\.[0-9]+)?)\b",
    re.IGNORECASE,
)
RE_V3_SEMVER = re.compile(
    r"(?:USB[_\s]+An[_\s]+To[aà]n[^,\n]{0,25}?\bv?|phi[eê]n\s+b[aả]n\s+v?|version\s+v?)(?<![0-9.])(3\.\d+\.\d+)\b",
    re.IGNORECASE,
)

# Code/config active product-name drift (catches stale ASCII product names anywhere in code/config)
RE_CODE_ASCII_PRODUCT_DRIFT = re.compile(
    r"\bUSB[\s_]+An[\s_]+Toan[\s_]+v?(?<![0-9.])(3\.[012](?:\.\d+)?)\b",
    re.IGNORECASE,
)
# Deploy/scripts/CI product-name, bundle-name, and structured version drift
RE_OPS_PRODUCT_DRIFT = re.compile(
    r"\bUSB[\s_]+An[\s_]+To[aà]n[^,\n]{0,20}?\bv?(?<![0-9.])(3\.[012](?:\.\d+)?)\b",
    re.IGNORECASE,
)
RE_OPS_BUNDLE_VER = re.compile(r"\bUSBAnToan_v(3\.\d+\.\d+)\b")
RE_OPS_STRUCTURED_VER = re.compile(
    r"(?:<VersionEx>|(?:ProductVersion|BaselineVersion|DisplayVersion)\s*=\s*['\"]|"
    r"(?:Version|version|\"FileVersion\"|\"ProductVersion\")\s*[=:,]\s*['\"]?|"
    r"(?:FILEVERSION|PRODUCTVERSION)\s+|"
    r"--expected-version\s+)"
    r"(3[.,]\d+[.,]\d+(?:[.,]\d+)?)"
)
RE_OPS_APPLOCKER_LOW = re.compile(r'LowSection\s*=\s*["\'](3\.[012]\.\d+\.\d+)["\']')

# Negation / migration context clues (allowed ONLY in non-strict mode where appropriate)
RE_DEPRECATION_CTX = re.compile(
    r"(?:kh[oô]ng\s+(?:c[oò]n|d[uù]ng|t[aạ]o|h[oỗ]\s+tr[oợ]|y[eê]u\s+c[aầ]u)|ch[aấ]m\s+d[uứ]t|"
    r"lo[aạ]i\s+b[oỏ]|ng[uừ]ng\s+h[oỗ]\s+tr[oợ]|thay\s+(?:th[eế]|cho)|b[oỏ]\s+h[aẳ]n|"
    r"c[uũ]\s+th[oờ]i\s+XP|deprecated|removed|dropped|replaced|no\s+longer|"
    r"instead\s+of|not\s+used|do\s+not\s+use)",
    re.IGNORECASE,
)

RE_MIGRATION_CTX = re.compile(
    r"(?:n[aâ]ng\s+c[aấ]p\s+t[uừ]|g[oỡ]\s+(?:b[oỏ]|c[aà]i\s+[dđ][aặ]t)|d[oọ]n\s+(?:b[aả]n|s[aạ]ch|r[aá]c)|"
    r"phi[eê]n\s+b[aả]n\s+c[uũ]|b[aả]n\s+c[uũ]|t[uừ]\s+v?2\.6|t[uừ]\s+b[aả]n\s+2\.6|di\s+tr[uú]|"
    r"chuy[eể]n\s+[dđ][oổ]i\s+t[uừ]|thay\s+th[eế]\s+b[aả]n|"
    r"legacy|migration|uninstall|cleanup|upgrade\s+from|audit\s+v?2\.6|so\s+v[oớ]i\s+v?2\.6)",
    re.IGNORECASE,
)

# Explicit UX-benchmark/style comparisons referencing bare `v2.6` (never product-version claims)
RE_V26_BENCHMARK_CTX = re.compile(
    r"(?:legacy\s+v2\.6|v2\.6[\s\-]+(?:style|inspired)|"
    r"(?:like|nh[uư]|gi[oố]ng|so\s+v[oớ]i)\s+v2\.6)",
    re.IGNORECASE,
)

RE_HISTORICAL_V3_CTX = re.compile(
    r"(?:n[aâ]ng\s+c[aấ]p\s+t[uừ]|t[uừ]\s+(?:phi[eê]n\s+b[aả]n\s+)?v?3\.|"
    r"so\s+v[oớ]i\s+(?:phi[eê]n\s+b[aả]n\s+)?v?3\.|t[uươ]ng\s+th[ií]ch\s+ng[uươ]c|"
    r"k[eế]\s+th[uừ]a|ti[eề]n\s+nhi[eệ]m|l[iị]ch\s+s[uử]|"
    r"backwards?[\s\-]+compat|upgrad(?:e|ing)\s+from|previous(?:ly)?|"
    r"prior\s+(?:release|version)|since\s+v?3\.|changelog|historical)",
    re.IGNORECASE,
)


def _semver_tuple(ver: str) -> Optional[Tuple[int, ...]]:
    parts = ver.strip().split(".")
    if not parts or not all(p.isdigit() for p in parts):
        return None
    return tuple(int(p) for p in parts)


def _is_historical_doc(fpath: Path) -> bool:
    """Return True for changelogs and archived plan/contract/research docs that legitimately cite earlier v3.x releases."""
    name_low = fpath.name.lower()
    if name_low == "changelog.md" or name_low.startswith("changelog"):
        return True
    parts_low = [p.lower() for p in fpath.parts]
    if "plans" in parts_low:
        if "v4-research" in parts_low:
            return True
        if name_low in {
            "plan.md",
            "contract.md",
            "contract_v31.md",
            "contract_v32.md",
            "contract_v33.md",
            "contract_v331.md",
            "contract_v332.md",
            "contract_v333.md",
            "contract_v334.md",
        }:
            return True
    return False


def _is_deploy_or_ops_file(fpath: Path) -> bool:
    """Return True for deployment policies, WiX manifests, scripts, CI workflows, and Windows resource/manifest files."""
    parts_low = {p.lower() for p in fpath.parts}
    if parts_low & {"deploy", "scripts", ".github"}:
        return True
    return fpath.suffix.lower() in {
        ".xml",
        ".wxs",
        ".ps1",
        ".rc",
        ".manifest",
        ".yml",
        ".yaml",
    }


def _matches_canonical_version(text: str, expected_version: str) -> bool:
    """Return True if text contains exact expected_version (e.g. 3.3.5) or canonical product major.minor (e.g. v3.3)."""
    if expected_version in text:
        return True
    parts = expected_version.split(".")
    if len(parts) >= 2:
        major_minor = f"{parts[0]}.{parts[1]}"
        if re.search(
            rf"(?:USB[_\s]+An[_\s]+To[aà]n[^,\n]{{0,20}}?\bv?|phi[eê]n\s+b[aả]n\s+v?|version\s+v?|\bv){re.escape(major_minor)}(?![0-9.])",
            text,
            re.IGNORECASE,
        ):
            return True
    return False


@dataclass
class Violation:
    file: str
    line: str  # "42" for text/md/code, "word/document.xml:P12" or "docProps/core.xml" for docx
    rule_id: str
    severity: str  # "ERROR"
    match: str
    message: str


def _discover_files(paths: List[str], include_code: bool) -> Tuple[List[Path], List[str]]:
    allowed_exts: Set[str] = set(DOC_EXTENSIONS)
    if include_code:
        allowed_exts |= CODE_EXTENSIONS

    found: List[Path] = []
    missing: List[str] = []
    for raw in paths:
        p = Path(raw)
        if not p.exists():
            missing.append(raw)
            continue
        if p.is_file():
            found.append(p)
        elif p.is_dir():
            for root, dirs, files in os.walk(p):
                dirs[:] = sorted(d for d in dirs if d not in IGNORED_DIRS)
                for fname in sorted(files):
                    fpath = Path(root) / fname
                    if fpath.suffix.lower() in allowed_exts:
                        found.append(fpath)

    # Deduplicate preserving deterministic order
    seen = set()
    unique: List[Path] = []
    for f in found:
        res = f.resolve()
        if res not in seen:
            seen.add(res)
            unique.append(f)
    return unique, missing


def _scan_brand_leaks(
    file_label: str,
    line_ref: str,
    text: str,
    violations: List[Violation],
) -> None:
    for tag, rx in BANNED_BRAND_PATTERNS:
        for m in rx.finditer(text):
            violations.append(
                Violation(
                    file=file_label,
                    line=line_ref,
                    rule_id="OPSEC-BRAND-LEAK",
                    severity="ERROR",
                    match=m.group(0),
                    message=f"Banned legacy organization/brand or internal tool token detected (pattern {tag})",
                )
            )


def _scan_line(
    file_label: str,
    line_ref: str,
    line: str,
    expected_version: str,
    strict: bool,
    is_doc_file: bool,
    violations: List[Violation],
    is_historical_doc: bool = False,
    is_deploy_or_ops: bool = False,
) -> None:
    # 0. Banned legacy organization/brand/internal-domain/tool leaks (always enforced, never exempted)
    _scan_brand_leaks(file_label, line_ref, line, violations)

    # 1. Vietnamese mobile phone numbers
    mobile_matches = set()
    for regex in (RE_VN_MOBILE, RE_VN_MOBILE_GENERIC):
        for m in regex.finditer(line):
            token = m.group(0)
            if token not in mobile_matches:
                mobile_matches.add(token)
                violations.append(
                    Violation(
                        file=file_label,
                        line=line_ref,
                        rule_id="OPSEC-PHONE-MOBILE",
                        severity="ERROR",
                        match=token,
                        message="Vietnamese mobile phone number detected (use role-based support contact instead)",
                    )
                )

    # 2. Internal landline numbers (069...)
    for m in RE_INT_LANDLINE.finditer(line):
        violations.append(
            Violation(
                file=file_label,
                line=line_ref,
                rule_id="OPSEC-PHONE-INT",
                severity="ERROR",
                match=m.group(0),
                message="Internal landline number pattern (069...) detected",
            )
        )

    # 3. Legacy hardcoded password
    for m in RE_LEGACY_PASS.finditer(line):
        violations.append(
            Violation(
                file=file_label,
                line=line_ref,
                rule_id="OPSEC-LEGACY-PASS",
                severity="ERROR",
                match=m.group(0),
                message="Hardcoded legacy installer password / hash token detected",
            )
        )

    # 4. Raw v2.6 author / workstation names
    for m in RE_AUTHOR_LEAK.finditer(line):
        violations.append(
            Violation(
                file=file_label,
                line=line_ref,
                rule_id="OPSEC-AUTHOR-PII",
                severity="ERROR",
                match=m.group(0),
                message="Legacy personal author / workstation identifier leaked",
            )
        )

    # 5. Dirty desktop cracked-software artifacts
    for m in RE_CRCK_LEAK.finditer(line):
        violations.append(
            Violation(
                file=file_label,
                line=line_ref,
                rule_id="OPSEC-SCREENSHOT",
                severity="ERROR",
                match=m.group(0),
                message="Banned cracked-software desktop artifact token detected",
            )
        )

    expected_tuple = _semver_tuple(expected_version)
    expected_4part = (
        f"{expected_version}.0" if len(expected_version.split(".")) == 3 else expected_version
    )

    # Code / deploy / script / config product-name & version-drift rules
    if not is_doc_file:
        for m in RE_V24_BUILD.finditer(line):
            violations.append(
                Violation(
                    file=file_label,
                    line=line_ref,
                    rule_id="VERSION-DRIFT",
                    severity="ERROR",
                    match=m.group(0),
                    message=f"Legacy v2.4 PE version string detected (expected {expected_version})",
                )
            )
        for m in RE_CODE_ASCII_PRODUCT_DRIFT.finditer(line):
            violations.append(
                Violation(
                    file=file_label,
                    line=line_ref,
                    rule_id="VERSION-DRIFT",
                    severity="ERROR",
                    match=m.group(0).strip(),
                    message=f"Stale active product-name version '{m.group(1)}' detected (expected {expected_version})",
                )
            )
        if is_deploy_or_ops:
            for m in RE_OPS_PRODUCT_DRIFT.finditer(line):
                # Avoid duplicate report if RE_CODE_ASCII_PRODUCT_DRIFT already matched exact span
                if not RE_CODE_ASCII_PRODUCT_DRIFT.fullmatch(m.group(0).strip()):
                    violations.append(
                        Violation(
                            file=file_label,
                            line=line_ref,
                            rule_id="VERSION-DRIFT",
                            severity="ERROR",
                            match=m.group(0).strip(),
                            message=f"Stale active product-name version '{m.group(1)}' detected in deploy/ops file (expected {expected_version})",
                        )
                    )
            for m in RE_V3_SEMVER.finditer(line):
                ver = m.group(1)
                if ver != expected_version and not RE_HISTORICAL_V3_CTX.search(line):
                    violations.append(
                        Violation(
                            file=file_label,
                            line=line_ref,
                            rule_id="VERSION-DRIFT",
                            severity="ERROR",
                            match=m.group(0).strip(),
                            message=f"Mismatched v3 version '{ver}' detected in deploy/ops file (expected {expected_version})",
                        )
                    )
            for m in RE_OPS_BUNDLE_VER.finditer(line):
                ver = m.group(1)
                if ver != expected_version:
                    violations.append(
                        Violation(
                            file=file_label,
                            line=line_ref,
                            rule_id="VERSION-DRIFT",
                            severity="ERROR",
                            match=m.group(0).strip(),
                            message=f"Stale bundle version '{ver}' detected (expected {expected_version})",
                        )
                    )
            for m in RE_OPS_STRUCTURED_VER.finditer(line):
                raw_ver = m.group(1).replace(",", ".")
                if raw_ver not in {expected_version, expected_4part}:
                    violations.append(
                        Violation(
                            file=file_label,
                            line=line_ref,
                            rule_id="VERSION-DRIFT",
                            severity="ERROR",
                            match=m.group(0).strip(),
                            message=f"Mismatched structured version '{raw_ver}' detected (expected {expected_version} / {expected_4part})",
                        )
                    )
            for m in RE_OPS_APPLOCKER_LOW.finditer(line):
                violations.append(
                    Violation(
                        file=file_label,
                        line=line_ref,
                        rule_id="VERSION-DRIFT",
                        severity="ERROR",
                        match=m.group(0).strip(),
                        message=f"Stale AppLocker LowSection '{m.group(1)}' detected (expected >= 3.3.0.0)",
                    )
                )
        return

    # 6. Banned legacy claim: Windows 7 32-bit as provisioner requirement
    for m in RE_WIN7_32BIT.finditer(line):
        if strict or not RE_DEPRECATION_CTX.search(line):
            violations.append(
                Violation(
                    file=file_label,
                    line=line_ref,
                    rule_id="LEGACY-WIN7-32BIT",
                    severity="ERROR",
                    match=m.group(0),
                    message="Banned legacy claim (`Windows 7 32 bit`) — v3.3 provisioner requires Windows 10 (1809+) / Windows 11 x64",
                )
            )

    # 7. Banned legacy claim: RECYCLER as recommended folder (worm-trap scanning alongside $RECYCLE.BIN is permitted)
    for m in RE_RECYCLER.finditer(line):
        if RE_RECYCLER_WORM_CTX.search(line):
            continue
        if strict or not RE_DEPRECATION_CTX.search(line):
            violations.append(
                Violation(
                    file=file_label,
                    line=line_ref,
                    rule_id="LEGACY-RECYCLER",
                    severity="ERROR",
                    match=m.group(0),
                    message="Banned legacy WinXP `RECYCLER` folder reference — v3.3 hardens `$RECYCLE.BIN` and `System Volume Information`",
                )
            )

    # 8. Version drift against Single Source of Truth (default 3.3.5)
    for m in RE_V24_BUILD.finditer(line):
        violations.append(
            Violation(
                file=file_label,
                line=line_ref,
                rule_id="VERSION-DRIFT",
                severity="ERROR",
                match=m.group(0),
                message=f"Legacy v2.4 PE version string detected (expected single source of truth {expected_version})",
            )
        )

    for m in RE_LEGACY_VER_TOKEN.finditer(line):
        ver = m.group(1)
        token = m.group(0).strip()
        is_bare_v26 = ver == "2.6" and token.lower() == "v2.6"
        if is_bare_v26 and RE_V26_BENCHMARK_CTX.search(line):
            continue
        is_v26_migration = ver == "2.6" and bool(RE_MIGRATION_CTX.search(line))
        if strict or not is_v26_migration:
            violations.append(
                Violation(
                    file=file_label,
                    line=line_ref,
                    rule_id="VERSION-DRIFT",
                    severity="ERROR",
                    match=token,
                    message=f"Mismatched legacy version '{ver}' detected (expected {expected_version})",
                )
            )

    for m in RE_V3_SEMVER.finditer(line):
        ver = m.group(1)
        if ver == expected_version:
            continue
        ver_tuple = _semver_tuple(ver)
        is_prior_v3 = (
            expected_tuple is not None
            and ver_tuple is not None
            and ver_tuple < expected_tuple
        )
        if is_prior_v3 and (is_historical_doc or RE_HISTORICAL_V3_CTX.search(line)):
            continue
        violations.append(
            Violation(
                file=file_label,
                line=line_ref,
                rule_id="VERSION-DRIFT",
                severity="ERROR",
                match=m.group(0).strip(),
                message=f"Mismatched v3 version '{ver}' detected (expected {expected_version})",
            )
        )


def _scan_text_file(
    fpath: Path,
    expected_version: str,
    strict: bool,
    violations: List[Violation],
) -> bool:
    """Returns True if expected_version (or canonical major.minor) was mentioned at least once in this file."""
    file_label = str(fpath)
    is_doc_file = fpath.suffix.lower() in {".md", ".txt"}
    is_historical_doc = _is_historical_doc(fpath)
    is_deploy_or_ops = _is_deploy_or_ops_file(fpath)
    has_expected_ver = False
    try:
        content = fpath.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        violations.append(
            Violation(
                file=file_label,
                line="0",
                rule_id="IO-ERROR",
                severity="ERROR",
                match="",
                message=f"Failed to read file: {exc}",
            )
        )
        return False

    if _matches_canonical_version(content, expected_version):
        has_expected_ver = True

    for idx, line in enumerate(content.splitlines(), start=1):
        _scan_line(
            file_label,
            str(idx),
            line,
            expected_version,
            strict,
            is_doc_file,
            violations,
            is_historical_doc=is_historical_doc,
            is_deploy_or_ops=is_deploy_or_ops,
        )

    return has_expected_ver


def _scan_docx_file(
    fpath: Path,
    expected_version: str,
    strict: bool,
    violations: List[Violation],
) -> bool:
    file_label = str(fpath)
    is_historical_doc = _is_historical_doc(fpath)
    has_expected_ver = False
    try:
        with zipfile.ZipFile(fpath, "r") as zf:
            names = zf.namelist()

            # 1. Inspect core.xml metadata (author/lastModifiedBy & brand leaks)
            if "docProps/core.xml" in names:
                core_xml = zf.read("docProps/core.xml").decode("utf-8", errors="replace")
                try:
                    root = ET.fromstring(core_xml)
                    for elem in root.iter():
                        local = elem.tag.rsplit("}", 1)[-1]
                        val = (elem.text or "").strip()
                        if not val:
                            continue
                        _scan_brand_leaks(file_label, f"docProps/core.xml:{local}", val, violations)
                        if local in ("creator", "lastModifiedBy"):
                            if RE_AUTHOR_LEAK.search(val):
                                violations.append(
                                    Violation(
                                        file=file_label,
                                        line="docProps/core.xml",
                                        rule_id="OPSEC-DOCX-META",
                                        severity="ERROR",
                                        match=f"{local}={val}",
                                        message="Personal author metadata leaked in DOCX core.xml",
                                    )
                                )
                            elif strict and val.upper() != "USBANTOAN":
                                violations.append(
                                    Violation(
                                        file=file_label,
                                        line="docProps/core.xml",
                                        rule_id="OPSEC-DOCX-META",
                                        severity="ERROR",
                                        match=f"{local}={val}",
                                        message="Strict mode requires sanitized DOCX metadata (empty or 'USBAnToan' only)",
                                    )
                                )
                except ET.ParseError as exc:
                    violations.append(
                        Violation(
                            file=file_label,
                            line="docProps/core.xml",
                            rule_id="OPSEC-DOCX-META",
                            severity="ERROR",
                            match="",
                            message=f"Malformed core.xml: {exc}",
                        )
                    )

            # 2. Inspect app.xml for EOL Office 2010 (AppVersion 14.x) and brand leaks
            if "docProps/app.xml" in names:
                app_xml = zf.read("docProps/app.xml").decode("utf-8", errors="replace")
                try:
                    root = ET.fromstring(app_xml)
                    for elem in root.iter():
                        local = elem.tag.rsplit("}", 1)[-1]
                        val = (elem.text or "").strip()
                        if not val:
                            continue
                        _scan_brand_leaks(file_label, f"docProps/app.xml:{local}", val, violations)
                        if local == "AppVersion":
                            major = val.split(".", 1)[0]
                            if major.isdigit() and int(major) <= 14:
                                violations.append(
                                    Violation(
                                        file=file_label,
                                        line="docProps/app.xml",
                                        rule_id="OPSEC-DOCX-META",
                                        severity="ERROR",
                                        match=f"AppVersion={val}",
                                        message="DOCX authored in EOL Microsoft Office 2010 or older (AppVersion <= 14)",
                                    )
                                )
                except ET.ParseError:
                    pass

            # 3. Extract and scan all XML text paragraphs in document/headers/footers/comments
            xml_parts = [
                n
                for n in sorted(names)
                if n == "word/document.xml"
                or re.match(r"^word/(?:header|footer|comments)\d*\.xml$", n)
            ]
            for part in xml_parts:
                part_raw = zf.read(part).decode("utf-8", errors="replace")
                try:
                    root = ET.fromstring(part_raw)
                except ET.ParseError:
                    continue
                p_idx = 0
                for elem in root.iter():
                    if elem.tag.rsplit("}", 1)[-1] == "p":
                        p_idx += 1
                        text = "".join(
                            t.text or ""
                            for t in elem.iter()
                            if t.tag.rsplit("}", 1)[-1] == "t"
                        )
                        if not text.strip():
                            continue
                        if _matches_canonical_version(text, expected_version):
                            has_expected_ver = True
                        ref = f"{part}:P{p_idx}"
                        _scan_line(
                            file_label,
                            ref,
                            text,
                            expected_version,
                            strict,
                            True,
                            violations,
                            is_historical_doc=is_historical_doc,
                        )
    except (zipfile.BadZipFile, OSError) as exc:
        violations.append(
            Violation(
                file=file_label,
                line="0",
                rule_id="IO-ERROR",
                severity="ERROR",
                match="",
                message=f"Failed to inspect DOCX archive: {exc}",
            )
        )
    return has_expected_ver


def run_gate(
    paths: List[str],
    expected_version: str = "3.3.5",
    strict: bool = False,
    include_code: bool = False,
) -> Tuple[List[Path], List[Violation]]:
    files, missing = _discover_files(paths, include_code=include_code)
    violations: List[Violation] = []

    for m in missing:
        violations.append(
            Violation(
                file=m,
                line="0",
                rule_id="PATH-NOT-FOUND",
                severity="ERROR",
                match=m,
                message="Target path does not exist",
            )
        )

    if not files and not missing:
        violations.append(
            Violation(
                file=",".join(paths),
                line="0",
                rule_id="NO-FILES-SCANNED",
                severity="ERROR",
                match="",
                message="No scannable files found under specified path(s)",
            )
        )
        return files, violations

    any_expected_version = False
    for fpath in files:
        if fpath.suffix.lower() == ".docx":
            found_ver = _scan_docx_file(fpath, expected_version, strict, violations)
        else:
            found_ver = _scan_text_file(fpath, expected_version, strict, violations)
        any_expected_version = any_expected_version or found_ver

    # When scanning a docs/ directory in strict mode, enforce that the canonical
    # HDSD_USB_AnToan_v<major>.<minor>.md manual (e.g. docs/HDSD_USB_AnToan_v3.3.md)
    # exists, was scanned, and no stale older HDSD_USB_AnToan_v*.md manual lingers.
    if strict and expected_version:
        ver_parts = expected_version.split(".")
        if len(ver_parts) >= 2:
            expected_manual = f"HDSD_USB_AnToan_v{ver_parts[0]}.{ver_parts[1]}.md"
            scanned_resolved = {f.resolve() for f in files}
            for raw in paths:
                p = Path(raw)
                if p.is_dir() and p.name == "docs":
                    manual_path = p / expected_manual
                    if not manual_path.is_file() or manual_path.resolve() not in scanned_resolved:
                        violations.append(
                            Violation(
                                file=str(manual_path),
                                line="0",
                                rule_id="VERSION-DRIFT",
                                severity="ERROR",
                                match=expected_manual,
                                message=f"Strict mode: expected canonical manual '{expected_manual}' missing or not scanned under {p}/",
                            )
                        )
                    for candidate in sorted(p.glob("HDSD_USB_AnToan_v*.md")):
                        if candidate.name != expected_manual:
                            violations.append(
                                Violation(
                                    file=str(candidate),
                                    line="0",
                                    rule_id="VERSION-DRIFT",
                                    severity="ERROR",
                                    match=candidate.name,
                                    message=f"Strict mode: stale manual '{candidate.name}' present alongside/instead of '{expected_manual}'",
                                )
                            )

    if strict and files and not any_expected_version:
        violations.append(
            Violation(
                file=str(files[0]),
                line="1",
                rule_id="VERSION-DRIFT",
                severity="ERROR",
                match="",
                message=f"Strict mode: canonical version '{expected_version}' never appears across scanned documentation",
            )
        )

    return files, violations


def print_text_report(
    files: List[Path],
    violations: List[Violation],
    expected_version: str,
    strict: bool,
) -> None:
    status = "PASS" if not violations else "FAIL"
    print("=" * 92)
    print(
        f"DOCS OPSEC/BRAND/VERSION RELEASE GATE : [{status}] "
        f"(version={expected_version}, strict={strict})"
    )
    print(f"Files scanned : {len(files)} | Violations : {len(violations)}")
    print("-" * 92)
    if violations:
        for v in violations:
            snippet = f" [match={v.match!r}]" if v.match else ""
            print(f"{v.file}:{v.line}: [{v.rule_id}] {v.message}{snippet}")
    else:
        for f in files:
            print(f"  [OK] {f}")
    print("=" * 92)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="USB An Toan v3.3 — OPSEC / Brand Sanitization / PII / Version-Drift Release Gate"
    )
    parser.add_argument(
        "paths",
        nargs="+",
        help="File or directory path(s) to scan (.md, .txt, .docx, or any explicit file)",
    )
    parser.add_argument(
        "--expected-version",
        default="3.3.5",
        help="Single Source of Truth version string (default: 3.3.5)",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Enable strict OPSEC/version mode (no deprecation/migration exemptions, requires version anchor)",
    )
    parser.add_argument(
        "--include-code",
        action="store_true",
        help="Also traverse source/script/config files (.rs, .toml, .ps1, .py, .xml, .wxs, .rc, .manifest, .json, .yml, .yaml) in directories",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Output format: text (default) or json",
    )

    args = parser.parse_args(argv)
    files, violations = run_gate(
        paths=args.paths,
        expected_version=args.expected_version,
        strict=args.strict,
        include_code=args.include_code,
    )

    if args.format == "json":
        payload = {
            "status": "PASS" if not violations else "FAIL",
            "expected_version": args.expected_version,
            "strict": args.strict,
            "include_code": args.include_code,
            "files_scanned": [str(f) for f in files],
            "violation_count": len(violations),
            "violations": [asdict(v) for v in violations],
        }
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        print_text_report(files, violations, args.expected_version, args.strict)

    return 0 if not violations else 1


if __name__ == "__main__":
    sys.exit(main())
