#!/usr/bin/env python3
"""
USB An Toàn v3.3.5 — Live Headless Chrome Playwright UI, WCAG & E2E Verification Gate

Spawns a real `usbat-cli ui --no-open --no-idle-exit` loopback server, drives a
real headless Chromium/Chrome browser via `playwright.sync_api`, and fails closed
if ANY of the 13 browser, accessibility, responsive, security, or behavioral
checks fail.

CLI interface:
  --binary <path>           Required path to `usbat-cli` binary
  --chrome <path>           Optional Chrome/Chromium executable (auto-detected if omitted)
  --screenshots-dir <path>  Optional directory to save verification screenshots
  --json                    Print machine-readable JSON summary to stdout
"""

from __future__ import annotations

import argparse
import json
import os
import queue
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Optional

try:
    from playwright.sync_api import (
        ConsoleMessage,
        Dialog,
        Error as PlaywrightError,
        Page,
        Request,
        Route,
        sync_playwright,
    )
except ImportError as exc:  # pragma: no cover
    sys.stderr.write(
        f"ERROR: playwright.sync_api is required to run verify_webui_playwright.py: {exc}\n"
    )
    sys.exit(1)

TOOL_VERSION = "3.3.5"
DEFAULT_CHROME_CANDIDATES = (
    "/usr/bin/google-chrome",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
)
BOOT_URL_RE = re.compile(r"(http://127\.0\.0\.1:\d+/\?boot=[0-9a-fA-F]+)")


@dataclass
class CheckResult:
    id: str
    passed: bool
    detail: str
    metrics: dict[str, Any] = field(default_factory=dict)


JS_EMOJI_AND_SVG = r"""
() => {
  const text = document.body ? (document.body.innerText || '') : '';
  const emojiRe = /[\p{Extended_Pictographic}\u{1F1E6}-\u{1F1FF}\u{2600}-\u{27BF}\uFE0F\u20E3]/gu;
  const matches = text.match(emojiRe) || [];
  const svgs = Array.from(document.querySelectorAll('svg'));
  const visibleSvgs = svgs.filter((s) => {
    const r = s.getBoundingClientRect();
    const cs = getComputedStyle(s);
    return r.width > 0 && r.height > 0 && cs.display !== 'none' && cs.visibility !== 'hidden';
  });
  return {
    emojiCount: matches.length,
    emojiSamples: Array.from(new Set(matches)).slice(0, 12),
    svgCount: svgs.length,
    visibleSvgCount: visibleSvgs.length,
  };
}
"""

JS_REDUCED_MOTION_RULE = r"""
() => {
  function scanRules(ruleList) {
    const hits = [];
    if (!ruleList) return hits;
    for (const rule of Array.from(ruleList)) {
      if (typeof CSSMediaRule !== 'undefined' && rule instanceof CSSMediaRule) {
        const mediaText = (rule.conditionText || (rule.media && rule.media.mediaText) || '').toLowerCase();
        if (mediaText.includes('prefers-reduced-motion') && mediaText.includes('reduce')) {
          hits.push({
            mediaText,
            innerRuleCount: rule.cssRules ? rule.cssRules.length : 0,
          });
        }
        if (rule.cssRules) {
          hits.push(...scanRules(rule.cssRules));
        }
      }
    }
    return hits;
  }

  const hits = [];
  for (const sheet of Array.from(document.styleSheets || [])) {
    try {
      hits.push(...scanRules(sheet.cssRules));
    } catch (_) {}
  }
  const styleText = Array.from(document.querySelectorAll('style'))
    .map((s) => s.textContent || '')
    .join('\n');
  const dot = document.getElementById('guardDot');
  const dotAnim = dot ? getComputedStyle(dot).animationName : null;
  return {
    ruleHits: hits,
    hasValidMediaRule: hits.some((h) => h.innerRuleCount > 0),
    styleContainsToken: /@media\s*\(\s*prefers-reduced-motion\s*:\s*reduce\s*\)/i.test(styleText),
    guardDotAnimationName: dotAnim,
  };
}
"""

JS_RESPONSIVE_OVERFLOW = r"""
() => {
  const vw = document.documentElement.clientWidth;
  const docScrollWidth = document.documentElement.scrollWidth;
  const bodyScrollWidth = document.body ? document.body.scrollWidth : 0;
  const clippedBoxes = [];

  function isElementVisible(el) {
    let cur = el;
    while (cur && cur.nodeType === 1) {
      const cs = getComputedStyle(cur);
      if (cs.display === 'none' || cs.visibility === 'hidden') return false;
      if (cur.tagName === 'DETAILS' && !cur.open) {
        // Summary remains visible; non-summary children do not.
        if (el !== cur && !el.closest('summary')) return false;
      }
      cur = cur.parentElement;
    }
    const r = el.getBoundingClientRect();
    return r.width > 0.5 && r.height > 0.5;
  }

  for (const el of Array.from(document.body ? document.body.querySelectorAll('*') : [])) {
    if (el instanceof SVGElement) continue;
    if (!isElementVisible(el)) continue;
    const cs = getComputedStyle(el);
    const rect = el.getBoundingClientRect();
    if (rect.left < -1.5 || rect.right > vw + 1.5) {
      clippedBoxes.push({
        tag: el.tagName.toLowerCase(),
        id: el.id || '',
        className: typeof el.className === 'string' ? el.className : '',
        reason: 'outside_viewport',
        left: Math.round(rect.left * 10) / 10,
        right: Math.round(rect.right * 10) / 10,
        vw,
      });
      continue;
    }
    const ox = cs.overflowX;
    const allowsScroll = ox === 'auto' || ox === 'scroll';
    const allowsEllipsis = cs.textOverflow === 'ellipsis' && ox === 'hidden';
    if (!allowsScroll && !allowsEllipsis && el.clientWidth > 0 && el.scrollWidth > el.clientWidth + 2) {
      clippedBoxes.push({
        tag: el.tagName.toLowerCase(),
        id: el.id || '',
        className: typeof el.className === 'string' ? el.className : '',
        reason: 'scrollWidth_gt_clientWidth',
        scrollWidth: el.scrollWidth,
        clientWidth: el.clientWidth,
        text: (el.innerText || '').trim().slice(0, 40),
      });
    }
  }

  return {
    vw,
    docScrollWidth,
    bodyScrollWidth,
    docOverflow: docScrollWidth > vw || bodyScrollWidth > vw,
    clippedCount: clippedBoxes.length,
    clippedBoxes: clippedBoxes.slice(0, 12),
  };
}
"""

JS_TOUCH_TARGETS = r"""
(minHeight) => {
  function isVisible(el) {
    let cur = el;
    while (cur && cur.nodeType === 1) {
      const cs = getComputedStyle(cur);
      if (cs.display === 'none' || cs.visibility === 'hidden') return false;
      if (cur.tagName === 'DETAILS' && !cur.open) {
        if (el !== cur && !el.closest('summary')) return false;
      }
      cur = cur.parentElement;
    }
    const r = el.getBoundingClientRect();
    return r.width > 0.5 && r.height > 0.5;
  }

  const targets = [];
  const failures = [];
  for (const el of Array.from(document.querySelectorAll('button, summary'))) {
    if (!isVisible(el)) continue;
    const rect = el.getBoundingClientRect();
    const item = {
      tag: el.tagName.toLowerCase(),
      id: el.id || '',
      className: typeof el.className === 'string' ? el.className : '',
      text: (el.innerText || '').replace(/\s+/g, ' ').trim().slice(0, 50),
      width: Math.round(rect.width * 100) / 100,
      height: Math.round(rect.height * 100) / 100,
    };
    targets.push(item);
    if (rect.height + 0.05 < minHeight) {
      failures.push(item);
    }
  }
  const minFound = targets.length > 0 ? Math.min(...targets.map((t) => t.height)) : 0;
  return {
    checkedCount: targets.length,
    minFound,
    minRequired: minHeight,
    failures,
  };
}
"""

JS_WCAG_CONTRAST = r"""
(opts) => {
  const minRatio = (opts && opts.minRatio) || 4.5;
  const fallbackCanvas = (opts && opts.darkFallback)
    ? { r: 15, g: 20, b: 29, a: 1 }
    : { r: 255, g: 255, b: 255, a: 1 };

  function parseColor(str) {
    if (!str || str === 'transparent') return { r: 0, g: 0, b: 0, a: 0 };
    let m = str.match(/^rgba?\(\s*([\d.]+)[,\s]+([\d.]+)[,\s]+([\d.]+)(?:\s*[,/]\s*([\d.]+%?))?\s*\)$/i);
    if (m) {
      let a = 1;
      if (m[4] !== undefined) {
        a = m[4].endsWith('%') ? parseFloat(m[4]) / 100 : parseFloat(m[4]);
      }
      return { r: parseFloat(m[1]), g: parseFloat(m[2]), b: parseFloat(m[3]), a };
    }
    m = str.match(/^color\(\s*srgb\s+([\d.]+)\s+([\d.]+)\s+([\d.]+)(?:\s*\/\s*([\d.]+%?))?\s*\)$/i);
    if (m) {
      let a = 1;
      if (m[4] !== undefined) {
        a = m[4].endsWith('%') ? parseFloat(m[4]) / 100 : parseFloat(m[4]);
      }
      return {
        r: parseFloat(m[1]) * 255,
        g: parseFloat(m[2]) * 255,
        b: parseFloat(m[3]) * 255,
        a,
      };
    }
    return { r: 0, g: 0, b: 0, a: 0 };
  }

  function over(top, bottom) {
    const aOut = top.a + bottom.a * (1 - top.a);
    if (aOut <= 0.0001) return { r: 0, g: 0, b: 0, a: 0 };
    return {
      r: (top.r * top.a + bottom.r * bottom.a * (1 - top.a)) / aOut,
      g: (top.g * top.a + bottom.g * bottom.a * (1 - top.a)) / aOut,
      b: (top.b * top.a + bottom.b * bottom.a * (1 - top.a)) / aOut,
      a: aOut,
    };
  }

  function scaleAlpha(c, factor) {
    return { r: c.r, g: c.g, b: c.b, a: Math.max(0, Math.min(1, c.a * factor)) };
  }

  function srgbToLinear(c8) {
    const c = c8 / 255;
    return c <= 0.04045 ? c / 12.92 : Math.pow((c + 0.055) / 1.055, 2.4);
  }

  function relLum(c) {
    return 0.2126 * srgbToLinear(c.r) + 0.7152 * srgbToLinear(c.g) + 0.0722 * srgbToLinear(c.b);
  }

  function contrastRatio(c1, c2) {
    const l1 = relLum(c1);
    const l2 = relLum(c2);
    const hi = Math.max(l1, l2);
    const lo = Math.min(l1, l2);
    return (hi + 0.05) / (lo + 0.05);
  }

  function compositeTextAndBg(el, fgColor) {
    const chain = [];
    let cur = el;
    while (cur && cur.nodeType === 1) {
      chain.unshift(cur);
      cur = cur.parentElement;
    }
    let layerWithFg = fgColor;
    let layerBgOnly = { r: 0, g: 0, b: 0, a: 0 };
    for (let i = chain.length - 1; i >= 0; i -= 1) {
      const cs = getComputedStyle(chain[i]);
      const bg = parseColor(cs.backgroundColor);
      const op = Number.isFinite(parseFloat(cs.opacity)) ? parseFloat(cs.opacity) : 1;
      layerWithFg = scaleAlpha(over(layerWithFg, bg), op);
      layerBgOnly = scaleAlpha(over(layerBgOnly, bg), op);
    }
    return {
      fg: over(layerWithFg, fallbackCanvas),
      bg: over(layerBgOnly, fallbackCanvas),
    };
  }

  function isVisible(el) {
    let cur = el;
    while (cur && cur.nodeType === 1) {
      const cs = getComputedStyle(cur);
      if (cs.display === 'none' || cs.visibility === 'hidden') return false;
      if (cur.getAttribute('aria-hidden') === 'true') return false;
      if (cur.tagName === 'DETAILS' && !cur.open) {
        if (el !== cur && !el.closest('summary')) return false;
      }
      cur = cur.parentElement;
    }
    const r = el.getBoundingClientRect();
    return r.width > 0.5 && r.height > 0.5;
  }

  function hasDirectText(el) {
    return Array.from(el.childNodes).some(
      (n) => n.nodeType === Node.TEXT_NODE && n.textContent && n.textContent.trim().length > 0
    );
  }

  function describeEl(el, suffix) {
    const tag = el.tagName.toLowerCase();
    const id = el.id ? '#' + el.id : '';
    const cls = typeof el.className === 'string' && el.className.trim()
      ? '.' + el.className.trim().split(/\s+/).join('.')
      : '';
    return tag + id + cls + (suffix || '');
  }

  function rgbStr(c) {
    return `rgb(${Math.round(c.r)}, ${Math.round(c.g)}, ${Math.round(c.b)})`;
  }

  const results = [];
  const failures = [];
  const seen = new Set();

  const selectors = [
    'h1', 'h2', 'h3', 'p', 'li', 'label', 'summary', 'button', 'span', 'a', 'div',
    '.btn', '.action-btn', '.action-title', '.action-sub', '.action-btn-protect .action-sub',
    '.pill', '.usb-name', '.usb-meta', '.meta-chip', '.switch-hint', '.brand-sub',
    '.section-label', '.footer-note', '.result-headline', '.result-detail', '.empty-usb-title',
    '.empty-usb-sub'
  ];

  for (const el of Array.from(document.querySelectorAll(selectors.join(', ')))) {
    if (seen.has(el)) continue;
    seen.add(el);
    if (!isVisible(el)) continue;
    if (!hasDirectText(el)) continue;

    const cs = getComputedStyle(el);
    const fgRaw = parseColor(cs.color);
    const comp = compositeTextAndBg(el, fgRaw);
    const ratio = contrastRatio(comp.fg, comp.bg);
    const rounded = Math.round(ratio * 100) / 100;

    const entry = {
      target: describeEl(el, ''),
      text: (el.textContent || '').replace(/\s+/g, ' ').trim().slice(0, 48),
      ratio: rounded,
      fg: rgbStr(comp.fg),
      bg: rgbStr(comp.bg),
      disabled: Boolean(el.disabled || el.closest(':disabled')),
    };
    results.push(entry);
    if (ratio < minRatio) {
      failures.push(entry);
    }
  }

  // Also verify visible input placeholders.
  for (const inp of Array.from(document.querySelectorAll('input.input, input[placeholder]'))) {
    if (!isVisible(inp)) continue;
    if (!inp.getAttribute('placeholder')) continue;
    const phCs = getComputedStyle(inp, '::placeholder');
    const phColor = parseColor(phCs.color);
    if (phColor.a <= 0.01) continue;
    const comp = compositeTextAndBg(inp, phColor);
    const ratio = contrastRatio(comp.fg, comp.bg);
    const rounded = Math.round(ratio * 100) / 100;
    const entry = {
      target: describeEl(inp, '::placeholder'),
      text: (inp.getAttribute('placeholder') || '').slice(0, 48),
      ratio: rounded,
      fg: rgbStr(comp.fg),
      bg: rgbStr(comp.bg),
      disabled: Boolean(inp.disabled),
    };
    results.push(entry);
    if (ratio < minRatio) {
      failures.push(entry);
    }
  }

  const protectSub = document.querySelector('.action-btn-protect .action-sub');
  const protectSubMatched = Boolean(protectSub && isVisible(protectSub));
  const minFound = results.length > 0 ? Math.min(...results.map((r) => r.ratio)) : 0;

  return {
    dataTheme: document.documentElement.getAttribute('data-theme') || 'light',
    checkedCount: results.length,
    protectSubMatched,
    minRatioFound: minFound,
    minRequired: minRatio,
    failureCount: failures.length,
    failures,
    lowest5: results.slice().sort((a, b) => a.ratio - b.ratio).slice(0, 5),
  };
}
"""

JS_ORPHAN_UNIT_CHECK = r"""
() => {
  const wraps = [];
  const items = Array.from(document.querySelectorAll('.usb-item'));
  for (const item of items) {
    const meta = item.querySelector('.usb-meta') || item;
    const walker = document.createTreeWalker(meta, NodeFilter.SHOW_TEXT);
    let node;
    while ((node = walker.nextNode())) {
      const txt = node.textContent || '';
      const re = /(\d+(?:\.\d+)?)\s+([KMGT]?B)\b/g;
      let m;
      while ((m = re.exec(txt)) !== null) {
        const numStart = m.index;
        const unitStart = m.index + m[0].lastIndexOf(m[2]);
        const unitEnd = m.index + m[0].length;

        const rNum = document.createRange();
        rNum.setStart(node, numStart);
        rNum.setEnd(node, numStart + m[1].length);
        const rUnit = document.createRange();
        rUnit.setStart(node, unitStart);
        rUnit.setEnd(node, unitEnd);

        const numRects = Array.from(rNum.getClientRects());
        const unitRects = Array.from(rUnit.getClientRects());
        if (numRects.length > 0 && unitRects.length > 0) {
          const topDiff = Math.abs(numRects[numRects.length - 1].top - unitRects[0].top);
          if (topDiff > 2.0 || unitRects.length > 1) {
            wraps.push({
              token: m[0],
              topDiff: Math.round(topDiff * 10) / 10,
              numTop: numRects[numRects.length - 1].top,
              unitTop: unitRects[0].top,
            });
          }
        }
      }
    }
  }
  return {
    usbItemCount: items.length,
    orphanUnitWraps: wraps,
  };
}
"""


def detect_chrome_binary(explicit_chrome: Optional[str]) -> Optional[str]:
    if explicit_chrome:
        p = Path(explicit_chrome)
        if not p.is_file() or not os.access(p, os.X_OK):
            raise FileNotFoundError(
                f"Specified --chrome executable does not exist or is not executable: {explicit_chrome}"
            )
        return str(p)
    for candidate in DEFAULT_CHROME_CANDIDATES:
        p = Path(candidate)
        if p.is_file() and os.access(p, os.X_OK):
            return str(p)
        resolved = shutil.which(Path(candidate).name)
        if resolved:
            return resolved
    return None


def start_webui_server(
    binary_path: str, timeout_secs: float = 15.0
) -> tuple[subprocess.Popen[str], str, list[str]]:
    proc = subprocess.Popen(
        [binary_path, "ui", "--no-open", "--no-idle-exit"],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
        bufsize=1,
    )
    line_q: queue.Queue[Optional[str]] = queue.Queue()

    def _reader() -> None:
        assert proc.stdout is not None
        try:
            for line in proc.stdout:
                line_q.put(line.rstrip("\r\n"))
        finally:
            line_q.put(None)

    t = threading.Thread(target=_reader, daemon=True)
    t.start()

    captured: list[str] = []
    deadline = time.monotonic() + timeout_secs
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            terminate_server(proc)
            raise TimeoutError(
                f"Timed out after {timeout_secs:.1f}s waiting for /?boot=<hex> URL. Output: {captured}"
            )
        try:
            item = line_q.get(timeout=min(remaining, 0.25))
        except queue.Empty:
            if proc.poll() is not None:
                terminate_server(proc)
                raise RuntimeError(
                    f"Server exited prematurely with code {proc.returncode}. Output: {captured}"
                )
            continue
        if item is None:
            terminate_server(proc)
            raise RuntimeError(
                f"Server stdout closed before printing /?boot= URL (rc={proc.poll()}). Output: {captured}"
            )
        captured.append(item)
        match = BOOT_URL_RE.search(item)
        if match:
            return proc, match.group(1), captured


def terminate_server(proc: subprocess.Popen[str]) -> None:
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5.0)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3.0)
    if proc.stdout is not None:
        try:
            proc.stdout.close()
        except OSError:
            pass


def is_loopback_url(url: str) -> bool:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme in ("data", "blob", "about"):
        return True
    if parsed.scheme in ("http", "https", "ws", "wss"):
        return parsed.hostname in ("127.0.0.1", "localhost", "::1")
    return False


def wait_until_eval(page: Page, js_expr: str, timeout_ms: int = 5000, desc: str = "condition") -> None:
    """Poll `page.evaluate(js_expr)` safely under strict `script-src 'nonce-...'` CSP without `eval()`."""
    deadline = time.monotonic() + (timeout_ms / 1000.0)
    last_err: Optional[Exception] = None
    while time.monotonic() < deadline:
        try:
            if page.evaluate(js_expr):
                return
            last_err = None
        except PlaywrightError as exc:
            last_err = exc
        page.wait_for_timeout(40)
    if last_err is not None:
        raise RuntimeError(f"Timed out waiting for {desc} (last error: {last_err})")
    raise RuntimeError(f"Timed out waiting for {desc} after {timeout_ms}ms")


def wait_for_initial_boot(page: Page) -> None:
    page.wait_for_load_state("domcontentloaded")
    wait_until_eval(
        page,
        """() => {
          const hint = document.getElementById('autostartHint');
          return Boolean(hint && !hint.textContent.includes('Đang kiểm tra trạng thái'));
        }""",
        timeout_ms=10000,
        desc="initial autostart hint hydration",
    )
    page.wait_for_load_state("networkidle", timeout=10000)


def dismiss_toast_if_visible(page: Page) -> None:
    banner = page.locator("#toastBanner")
    if banner.is_visible():
        close_btn = page.locator("#toastCloseBtn")
        if close_btn.is_visible():
            close_btn.click()
            wait_until_eval(
                page,
                "() => !document.getElementById('toastBanner').classList.contains('visible')",
                timeout_ms=3000,
                desc="toast banner dismissal",
            )


def run_browser_checks(
    binary_path: str,
    chrome_path: Optional[str],
    screenshots_dir: Optional[Path],
) -> tuple[list[CheckResult], list[str]]:
    checks: list[CheckResult] = []
    saved_screenshots: list[str] = []

    if screenshots_dir is not None:
        screenshots_dir.mkdir(parents=True, exist_ok=True)

    proc, boot_url, _ = start_webui_server(binary_path, timeout_secs=15.0)
    try:
        with sync_playwright() as p:
            launch_kwargs: dict[str, Any] = {
                "headless": True,
                "args": ["--disable-dev-shm-usage"],
            }
            if chrome_path:
                launch_kwargs["executable_path"] = chrome_path

            browser = p.chromium.launch(**launch_kwargs)
            try:
                context = browser.new_context(
                    viewport={"width": 1440, "height": 900},
                    color_scheme="light",
                )
                page = context.new_page()

                console_issues: list[str] = []
                page_errors: list[str] = []
                failed_requests: list[str] = []
                non_loopback_requests: list[str] = []
                native_dialogs: list[str] = []
                allow_500_console = False

                def on_console(msg: ConsoleMessage) -> None:
                    if msg.type in ("error", "warning"):
                        text = msg.text or ""
                        if allow_500_console and "500" in text and "Failed to load resource" in text:
                            return
                        console_issues.append(f"[{msg.type}] {text}")

                def on_pageerror(err: Any) -> None:
                    page_errors.append(str(err))

                def on_requestfailed(req: Request) -> None:
                    failure = req.failure
                    failed_requests.append(f"{req.method} {req.url} -> {failure}")

                def on_request(req: Request) -> None:
                    if not is_loopback_url(req.url):
                        non_loopback_requests.append(req.url)

                def on_dialog(dialog: Dialog) -> None:
                    native_dialogs.append(f"{dialog.type}: {dialog.message}")
                    try:
                        dialog.dismiss()
                    except PlaywrightError:
                        pass

                page.on("console", on_console)
                page.on("pageerror", on_pageerror)
                page.on("requestfailed", on_requestfailed)
                page.on("request", on_request)
                page.on("dialog", on_dialog)

                # ------------------------------------------------------------
                # 1. boot_redirect_scrub
                # ------------------------------------------------------------
                try:
                    resp = page.goto(boot_url, wait_until="domcontentloaded", timeout=15000)
                    wait_for_initial_boot(page)
                    final_url = page.url
                    parsed_final = urllib.parse.urlparse(final_url)
                    status_code = resp.status if resp is not None else 0
                    boot_scrubbed = ("?boot=" not in final_url) and ("boot=" not in parsed_final.query)
                    ok = (
                        status_code == 200
                        and boot_scrubbed
                        and parsed_final.path == "/"
                        and len(console_issues) == 0
                        and len(page_errors) == 0
                        and len(failed_requests) == 0
                        and len(non_loopback_requests) == 0
                    )
                    detail = (
                        f"status={status_code}, final_url={final_url}, "
                        f"console_issues={len(console_issues)}, page_errors={len(page_errors)}, "
                        f"failed_requests={len(failed_requests)}, non_loopback={len(non_loopback_requests)}"
                    )
                    if not ok:
                        detail += (
                            f" | issues={console_issues[:3]} page_errs={page_errors[:3]} "
                            f"failed={failed_requests[:3]} ext={non_loopback_requests[:3]}"
                        )
                    checks.append(
                        CheckResult(
                            id="boot_redirect_scrub",
                            passed=ok,
                            detail=detail,
                            metrics={"status": status_code, "final_url": final_url},
                        )
                    )
                except Exception as exc:
                    checks.append(
                        CheckResult(
                            id="boot_redirect_scrub",
                            passed=False,
                            detail=f"Exception during boot navigation: {exc}",
                        )
                    )

                if screenshots_dir is not None:
                    light_shot = screenshots_dir / "desktop_1440_light.png"
                    page.screenshot(path=str(light_shot), full_page=True)
                    saved_screenshots.append(str(light_shot))

                # ------------------------------------------------------------
                # 2. zero_emojis_svg_icons
                # ------------------------------------------------------------
                emoji_res = page.evaluate(JS_EMOJI_AND_SVG)
                ok_emoji = emoji_res["emojiCount"] == 0 and emoji_res["svgCount"] >= 5
                checks.append(
                    CheckResult(
                        id="zero_emojis_svg_icons",
                        passed=ok_emoji,
                        detail=(
                            f"emoji_count={emoji_res['emojiCount']} "
                            f"(samples={emoji_res['emojiSamples']}), "
                            f"svg_count={emoji_res['svgCount']}"
                        ),
                        metrics=emoji_res,
                    )
                )

                # ------------------------------------------------------------
                # 3. reduced_motion_css
                # ------------------------------------------------------------
                page.emulate_media(reduced_motion="reduce")
                rm_res = page.evaluate(JS_REDUCED_MOTION_RULE)
                page.emulate_media(reduced_motion="no-preference")
                ok_rm = bool(rm_res["hasValidMediaRule"]) and rm_res.get("guardDotAnimationName") == "none"
                checks.append(
                    CheckResult(
                        id="reduced_motion_css",
                        passed=ok_rm,
                        detail=(
                            f"has_media_rule={rm_res['hasValidMediaRule']}, "
                            f"guard_dot_anim_under_reduce={rm_res['guardDotAnimationName']}"
                        ),
                        metrics=rm_res,
                    )
                )

                # ------------------------------------------------------------
                # 4. responsive_no_overflow (1440x900, 768x1024, 375x812)
                # ------------------------------------------------------------
                vp_results: dict[str, Any] = {}
                resp_ok = True
                for vw, vh in ((1440, 900), (768, 1024), (375, 812)):
                    page.set_viewport_size({"width": vw, "height": vh})
                    page.wait_for_timeout(60)
                    r = page.evaluate(JS_RESPONSIVE_OVERFLOW)
                    vp_results[f"{vw}x{vh}"] = r
                    if r["docOverflow"] or r["clippedCount"] > 0:
                        resp_ok = False
                page.set_viewport_size({"width": 1440, "height": 900})
                checks.append(
                    CheckResult(
                        id="responsive_no_overflow",
                        passed=resp_ok,
                        detail=", ".join(
                            f"{k}: scroll={v['docScrollWidth']}<={v['vw']} clipped={v['clippedCount']}"
                            for k, v in vp_results.items()
                        ),
                        metrics=vp_results,
                    )
                )

                # ------------------------------------------------------------
                # 5. touch_targets (1440x900 >= 36px, 375x812 >= 44px)
                # ------------------------------------------------------------
                page.set_viewport_size({"width": 1440, "height": 900})
                page.wait_for_timeout(40)
                tt_desktop = page.evaluate(JS_TOUCH_TARGETS, 36.0)

                page.set_viewport_size({"width": 375, "height": 812})
                page.wait_for_timeout(40)
                tt_mobile = page.evaluate(JS_TOUCH_TARGETS, 44.0)

                page.set_viewport_size({"width": 1440, "height": 900})
                tt_ok = len(tt_desktop["failures"]) == 0 and len(tt_mobile["failures"]) == 0
                checks.append(
                    CheckResult(
                        id="touch_targets",
                        passed=tt_ok,
                        detail=(
                            f"desktop_min={tt_desktop['minFound']}px (fails={len(tt_desktop['failures'])}), "
                            f"mobile_min={tt_mobile['minFound']}px (fails={len(tt_mobile['failures'])})"
                        ),
                        metrics={"desktop": tt_desktop, "mobile": tt_mobile},
                    )
                )

                # ------------------------------------------------------------
                # 6. wcag_contrast_light
                # ------------------------------------------------------------
                page.emulate_media(color_scheme="light")
                page.wait_for_timeout(40)
                wcag_light = page.evaluate(JS_WCAG_CONTRAST, {"minRatio": 4.5, "darkFallback": False})
                ok_light = (
                    wcag_light["failureCount"] == 0
                    and wcag_light["checkedCount"] > 0
                    and wcag_light["protectSubMatched"]
                )
                checks.append(
                    CheckResult(
                        id="wcag_contrast_light",
                        passed=ok_light,
                        detail=(
                            f"theme={wcag_light['dataTheme']}, checked={wcag_light['checkedCount']}, "
                            f"min_ratio={wcag_light['minRatioFound']}:1, "
                            f"protect_sub={wcag_light['protectSubMatched']}, "
                            f"failures={wcag_light['failures']}"
                        ),
                        metrics=wcag_light,
                    )
                )

                # ------------------------------------------------------------
                # 7. wcag_contrast_dark
                # ------------------------------------------------------------
                page.emulate_media(color_scheme="dark")
                wait_until_eval(
                    page,
                    "() => document.documentElement.getAttribute('data-theme') === 'dark'",
                    timeout_ms=3000,
                    desc="dark color scheme transition",
                )
                page.wait_for_timeout(50)
                wcag_dark = page.evaluate(JS_WCAG_CONTRAST, {"minRatio": 4.5, "darkFallback": True})
                ok_dark = (
                    wcag_dark["failureCount"] == 0
                    and wcag_dark["checkedCount"] > 0
                    and wcag_dark["protectSubMatched"]
                )
                if screenshots_dir is not None:
                    dark_shot = screenshots_dir / "desktop_1440_dark.png"
                    page.screenshot(path=str(dark_shot), full_page=True)
                    saved_screenshots.append(str(dark_shot))

                page.emulate_media(color_scheme="light")
                wait_until_eval(
                    page,
                    "() => document.documentElement.getAttribute('data-theme') === 'light'",
                    timeout_ms=3000,
                    desc="light color scheme transition",
                )
                checks.append(
                    CheckResult(
                        id="wcag_contrast_dark",
                        passed=ok_dark,
                        detail=(
                            f"theme={wcag_dark['dataTheme']}, checked={wcag_dark['checkedCount']}, "
                            f"min_ratio={wcag_dark['minRatioFound']}:1, "
                            f"protect_sub={wcag_dark['protectSubMatched']}, "
                            f"failures={wcag_dark['failures']}"
                        ),
                        metrics=wcag_dark,
                    )
                )

                # ------------------------------------------------------------
                # 8. theme_toggle_interactive
                # ------------------------------------------------------------
                before_theme = page.evaluate(
                    "() => document.documentElement.getAttribute('data-theme') || 'light'"
                )
                page.locator("#themeBtn").click()
                after_first = page.evaluate(
                    "() => document.documentElement.getAttribute('data-theme') || ''"
                )
                page.locator("#themeBtn").click()
                after_second = page.evaluate(
                    "() => document.documentElement.getAttribute('data-theme') || ''"
                )
                expected_mid = "dark" if before_theme == "light" else "light"
                theme_ok = (after_first == expected_mid) and (after_second == before_theme)
                checks.append(
                    CheckResult(
                        id="theme_toggle_interactive",
                        passed=theme_ok,
                        detail=f"initial={before_theme} -> click1={after_first} -> click2={after_second}",
                    )
                )

                # ------------------------------------------------------------
                # 9. advanced_drawer_interactive
                # ------------------------------------------------------------
                drawer = page.locator("#advancedDrawer")
                summary = page.locator("#advancedDrawer > summary")
                initially_closed = drawer.get_attribute("open") is None

                summary.click()
                opened_ok = drawer.get_attribute("open") is not None
                controls_visible = (
                    page.locator("#manualPathInput").is_visible()
                    and page.locator("#loadQuarantineBtn").is_visible()
                    and page.locator("#selftestRoBtn").is_visible()
                    and page.locator("#showTechToggle").is_visible()
                )
                drawer_contrast_light = page.evaluate(
                    JS_WCAG_CONTRAST, {"minRatio": 4.5, "darkFallback": False}
                )
                drawer_touch = page.evaluate(JS_TOUCH_TARGETS, 36.0)

                summary.click()
                closed_ok = drawer.get_attribute("open") is None

                adv_ok = (
                    initially_closed
                    and opened_ok
                    and controls_visible
                    and closed_ok
                    and drawer_contrast_light["failureCount"] == 0
                    and len(drawer_touch["failures"]) == 0
                )
                checks.append(
                    CheckResult(
                        id="advanced_drawer_interactive",
                        passed=adv_ok,
                        detail=(
                            f"init_closed={initially_closed}, opened={opened_ok}, "
                            f"controls_visible={controls_visible}, closed_again={closed_ok}, "
                            f"open_contrast_fails={drawer_contrast_light['failureCount']}, "
                            f"open_touch_fails={len(drawer_touch['failures'])}"
                        ),
                    )
                )

                # ------------------------------------------------------------
                # 10. multi_usb_alert_preservation
                # ------------------------------------------------------------
                mock_sau_path = "/tmp/usbat_pw_usb_sau"
                mock_sach_path = "/tmp/usbat_pw_usb_sach"
                mock_usbs_payload = {
                    "ok": True,
                    "platform": "linux",
                    "timestamp_utc": "2026-12-06T00:00:00Z",
                    "count": 2,
                    "usbs": [
                        {
                            "mount_path": mock_sau_path,
                            "label": "USB_SAU",
                            "filesystem": "FAT32",
                            "total_bytes": 32000000000,
                            "free_bytes": 18360000000,
                            "removable": True,
                            "sealed": False,
                            "platform": "linux",
                        },
                        {
                            "mount_path": mock_sach_path,
                            "label": "USB_SACH",
                            "filesystem": "exFAT",
                            "total_bytes": 64000000000,
                            "free_bytes": 50000000000,
                            "removable": True,
                            "sealed": True,
                            "platform": "linux",
                        },
                    ],
                }

                scan_seen_paths: list[str] = []

                def handle_usbs_c10(route: Route) -> None:
                    route.fulfill(
                        status=200,
                        content_type="application/json",
                        body=json.dumps(mock_usbs_payload),
                    )

                def handle_scan_c10(route: Route) -> None:
                    body = route.request.post_data_json or {}
                    target = body.get("path", "")
                    scan_seen_paths.append(target)
                    if target == mock_sau_path:
                        route.fulfill(
                            status=200,
                            content_type="application/json",
                            body=json.dumps(
                                {
                                    "ok": True,
                                    "report": {
                                        "mount_path": mock_sau_path,
                                        "verdict": "Infected",
                                        "scanned_at_utc": "2026-12-06T00:00:00Z",
                                        "tool_version": TOOL_VERSION,
                                        "total_files_scanned": 9,
                                        "manifest_present": False,
                                        "manifest_signature_valid": None,
                                        "findings": [
                                            {
                                                "path": "HopDong.pdf.exe",
                                                "kind": "ExecutableBinary",
                                                "severity": "Critical",
                                                "detail_vi": "Tệp giả mạo phần mềm thực thi (PE/Windows)",
                                                "quarantine_recommended": True,
                                            }
                                        ],
                                        "summary_vi": "Phát hiện 1 tệp nguy hiểm trên USB_SAU",
                                    },
                                }
                            ),
                        )
                    else:
                        # Clean USB returns 200ms after Infected USB.
                        time.sleep(0.22)
                        route.fulfill(
                            status=200,
                            content_type="application/json",
                            body=json.dumps(
                                {
                                    "ok": True,
                                    "report": {
                                        "mount_path": mock_sach_path,
                                        "verdict": "Clean",
                                        "scanned_at_utc": "2026-12-06T00:00:00Z",
                                        "tool_version": TOOL_VERSION,
                                        "total_files_scanned": 5,
                                        "manifest_present": True,
                                        "manifest_signature_valid": True,
                                        "findings": [],
                                        "summary_vi": "USB sạch an toàn",
                                    },
                                }
                            ),
                        )

                page.route("**/api/usbs", handle_usbs_c10)
                page.route("**/api/scan", handle_scan_c10)
                try:
                    page.locator("#refreshUsbBtn").click()
                    wait_until_eval(
                        page,
                        """() => {
                          const items = document.querySelectorAll('.usb-item');
                          if (items.length < 2) return false;
                          const sach = Array.from(items).find((it) => it.textContent.includes('USB_SACH'));
                          const sau = Array.from(items).find((it) => it.textContent.includes('USB_SAU'));
                          return Boolean(sach && sach.querySelector('.pill-emerald') && sau && sau.querySelector('.pill-crimson'));
                        }""",
                        timeout_ms=6000,
                        desc="multi-USB badges update",
                    )
                    page.wait_for_timeout(150)

                    toast_cls = page.locator("#toastBanner").get_attribute("class") or ""
                    toast_txt = page.locator("#toastText").inner_text()
                    sau_badge_ok = page.evaluate(
                        """() => {
                          const sau = Array.from(document.querySelectorAll('.usb-item'))
                            .find((it) => it.textContent.includes('USB_SAU'));
                          if (!sau) return false;
                          return Boolean(sau.querySelector('.pill-crimson'));
                        }"""
                    )
                    emoji_after_usbs = page.evaluate(JS_EMOJI_AND_SVG)
                    wrap_desktop = page.evaluate(JS_ORPHAN_UNIT_CHECK)
                    contrast_infected_light = page.evaluate(
                        JS_WCAG_CONTRAST, {"minRatio": 4.5, "darkFallback": False}
                    )
                    if screenshots_dir is not None:
                        inf_desk_shot = screenshots_dir / "desktop_1440_infected.png"
                        page.screenshot(path=str(inf_desk_shot), full_page=True)
                        saved_screenshots.append(str(inf_desk_shot))

                    # Verify Dark mode WCAG contrast on enabled action buttons & infected badges/cards.
                    page.locator("#themeBtn").click()
                    wait_until_eval(
                        page,
                        "() => document.documentElement.getAttribute('data-theme') === 'dark'",
                        timeout_ms=3000,
                        desc="theme toggle to dark",
                    )
                    contrast_infected_dark = page.evaluate(
                        JS_WCAG_CONTRAST, {"minRatio": 4.5, "darkFallback": True}
                    )
                    page.locator("#themeBtn").click()
                    wait_until_eval(
                        page,
                        "() => document.documentElement.getAttribute('data-theme') === 'light'",
                        timeout_ms=3000,
                        desc="theme toggle back to light",
                    )

                    page.set_viewport_size({"width": 375, "height": 812})
                    page.wait_for_timeout(60)
                    wrap_mobile = page.evaluate(JS_ORPHAN_UNIT_CHECK)
                    overflow_mobile_infected = page.evaluate(JS_RESPONSIVE_OVERFLOW)
                    touch_mobile_infected = page.evaluate(JS_TOUCH_TARGETS, 44.0)
                    if screenshots_dir is not None:
                        inf_mob_shot = screenshots_dir / "mobile_375_infected.png"
                        page.screenshot(path=str(inf_mob_shot), full_page=True)
                        saved_screenshots.append(str(inf_mob_shot))
                    page.set_viewport_size({"width": 1440, "height": 900})

                    c10_ok = (
                        "visible" in toast_cls
                        and "tone-crimson" in toast_cls
                        and "tone-emerald" not in toast_cls
                        and ("nguy hiểm" in toast_txt.lower() or mock_sau_path in toast_txt)
                        and sau_badge_ok
                        and emoji_after_usbs["emojiCount"] == 0
                        and len(wrap_desktop["orphanUnitWraps"]) == 0
                        and len(wrap_mobile["orphanUnitWraps"]) == 0
                        and not overflow_mobile_infected["docOverflow"]
                        and overflow_mobile_infected["clippedCount"] == 0
                        and len(touch_mobile_infected["failures"]) == 0
                        and contrast_infected_light["failureCount"] == 0
                        and contrast_infected_dark["failureCount"] == 0
                    )
                    checks.append(
                        CheckResult(
                            id="multi_usb_alert_preservation",
                            passed=c10_ok,
                            detail=(
                                f"toast_class={toast_cls!r}, sau_crimson_badge={sau_badge_ok}, "
                                f"emoji_count={emoji_after_usbs['emojiCount']}, "
                                f"desktop_wraps={wrap_desktop['orphanUnitWraps']}, "
                                f"mobile_wraps={wrap_mobile['orphanUnitWraps']}, "
                                f"mobile_clipped={overflow_mobile_infected['clippedCount']}, "
                                f"mobile_touch_fails={len(touch_mobile_infected['failures'])}, "
                                f"infected_contrast_fails=({contrast_infected_light['failureCount']}, {contrast_infected_dark['failureCount']})"
                            ),
                        )
                    )
                finally:
                    page.unroute("**/api/usbs", handle_usbs_c10)
                    page.unroute("**/api/scan", handle_scan_c10)

                # Dismiss active threat alert before Check 11.
                dismiss_toast_if_visible(page)

                # ------------------------------------------------------------
                # 11. scan_failure_no_hang
                # ------------------------------------------------------------
                mock_loi_path = "/tmp/usbat_pw_usb_loi"
                mock_loi_payload = {
                    "ok": True,
                    "platform": "linux",
                    "timestamp_utc": "2026-12-06T00:00:00Z",
                    "count": 1,
                    "usbs": [
                        {
                            "mount_path": mock_loi_path,
                            "label": "USB_LOI_500",
                            "filesystem": "FAT32",
                            "total_bytes": 16000000000,
                            "free_bytes": 8000000000,
                            "removable": True,
                            "sealed": False,
                            "platform": "linux",
                        }
                    ],
                }

                def handle_usbs_c11(route: Route) -> None:
                    route.fulfill(
                        status=200,
                        content_type="application/json",
                        body=json.dumps(mock_loi_payload),
                    )

                def handle_scan_c11(route: Route) -> None:
                    route.fulfill(
                        status=500,
                        content_type="application/json",
                        body=json.dumps({"ok": False, "error": "Simulated scan 500 failure"}),
                    )

                allow_500_console = True
                page.route("**/api/usbs", handle_usbs_c11)
                page.route("**/api/scan", handle_scan_c11)
                try:
                    with page.expect_response(
                        lambda r: r.url.endswith("/api/scan") and r.status == 500,
                        timeout=6000,
                    ):
                        page.locator("#refreshUsbBtn").click()
                    page.wait_for_timeout(350)
                    toast_cls_11 = page.locator("#toastBanner").get_attribute("class") or ""
                    toast_txt_11 = page.locator("#toastText").inner_text()
                    not_stuck = "đang tự kiểm tra" not in toast_txt_11.lower()
                    has_warn_or_err_tone = (
                        "tone-amber" in toast_cls_11 or "tone-crimson" in toast_cls_11
                    )
                    c11_ok = "visible" in toast_cls_11 and not_stuck and has_warn_or_err_tone
                    checks.append(
                        CheckResult(
                            id="scan_failure_no_hang",
                            passed=c11_ok,
                            detail=f"toast_class={toast_cls_11!r}, toast_text={toast_txt_11!r}",
                        )
                    )
                finally:
                    allow_500_console = False
                    page.unroute("**/api/usbs", handle_usbs_c11)
                    page.unroute("**/api/scan", handle_scan_c11)

                dismiss_toast_if_visible(page)
                # Sync back to real backend USB list before Check 12.
                page.locator("#refreshUsbBtn").click()
                page.wait_for_load_state("networkidle", timeout=5000)

                # ------------------------------------------------------------
                # 12. inline_confirm_no_native_dialog
                # ------------------------------------------------------------
                shutdown_btn = page.locator("#shutdownBtn")
                shutdown_btn.click()
                page.wait_for_timeout(100)

                cancel_btn = page.locator("button:visible", has_text=re.compile(r"^Hủy", re.I)).first
                confirm_btn = page.locator(
                    "button:visible", has_text=re.compile(r"(Xác nhận|Tắt ngay|Đóng ngay|Đồng ý)", re.I)
                ).first
                cancel_visible = cancel_btn.count() > 0 and cancel_btn.is_visible()
                confirm_visible = confirm_btn.count() > 0 and confirm_btn.is_visible()
                inline_appeared = cancel_visible and confirm_visible

                if cancel_visible:
                    cancel_btn.click()
                    page.wait_for_timeout(100)

                cancel_gone = cancel_btn.count() == 0 or not cancel_btn.is_visible()
                server_alive = proc.poll() is None
                guard_text = page.locator("#guardText").inner_text()
                result_headline = page.locator("#resultHeadline").inner_text()
                ui_active = (
                    guard_text != "Đã tắt"
                    and result_headline != "Đã đóng ứng dụng an toàn"
                    and page.locator("#refreshUsbBtn").is_enabled()
                )

                with page.expect_response(
                    lambda r: r.url.endswith("/api/usbs") and r.status == 200,
                    timeout=5000,
                ):
                    page.locator("#refreshUsbBtn").click()

                c12_ok = (
                    len(native_dialogs) == 0
                    and inline_appeared
                    and cancel_gone
                    and server_alive
                    and ui_active
                    and len(console_issues) == 0
                    and len(failed_requests) == 0
                    and len(page_errors) == 0
                    and len(non_loopback_requests) == 0
                )
                c12_detail = (
                    f"native_dialogs={len(native_dialogs)}, inline_appeared={inline_appeared}, "
                    f"cancel_gone={cancel_gone}, server_alive={server_alive}, ui_active={ui_active}, "
                    f"console_issues={len(console_issues)}, failed_requests={len(failed_requests)}, "
                    f"page_errors={len(page_errors)}, non_loopback={len(non_loopback_requests)}"
                )
                if not c12_ok and (console_issues or failed_requests or page_errors):
                    c12_detail += (
                        f" | console={console_issues[:3]} failed={failed_requests[:3]} "
                        f"page_errs={page_errors[:3]}"
                    )
                checks.append(
                    CheckResult(
                        id="inline_confirm_no_native_dialog",
                        passed=c12_ok,
                        detail=c12_detail,
                    )
                )

                # ------------------------------------------------------------
                # 13. manual_path_quarantine_restore_e2e
                # ------------------------------------------------------------
                try:
                    with tempfile.TemporaryDirectory(prefix="usbat_pw_e2e_") as tmp_dir:
                        sandbox_dir = Path(tmp_dir).resolve()
                        sandbox_str = str(sandbox_dir)
                        clean_doc = sandbox_dir / "clean_note.txt"
                        clean_doc.write_text(
                            f"USB An Toan v{TOOL_VERSION} Playwright E2E clean document\n",
                            encoding="utf-8",
                        )
                        fake_pe = bytearray(128)
                        fake_pe[0:2] = b"MZ"
                        fake_pe[0x3C] = 0x40
                        fake_pe[0x40:0x46] = b"PE\x00\x00\x64\x86"
                        disguised_pdf = sandbox_dir / "FakePayload.pdf"
                        disguised_pdf.write_bytes(bytes(fake_pe))

                        adv_drawer = page.locator("#advancedDrawer")
                        adv_summary = page.locator("#advancedDrawer > summary")
                        if adv_drawer.get_attribute("open") is None:
                            adv_summary.click()
                            wait_until_eval(
                                page,
                                "() => document.getElementById('advancedDrawer').hasAttribute('open')",
                                timeout_ms=3000,
                                desc="open advancedDrawer for Check 13",
                            )

                        page.locator("#manualPathInput").fill(sandbox_str)
                        with page.expect_response(
                            lambda r: r.url.endswith("/api/scan") and r.status == 200,
                            timeout=10000,
                        ):
                            page.locator("#applyManualBtn").click()

                        wait_until_eval(
                            page,
                            f"""() => {{
                              const btn = document.getElementById('applyManualBtn');
                              const items = Array.from(document.querySelectorAll('#usbListContainer .usb-item'));
                              const target = items.find((it) => it.textContent.includes({json.dumps(sandbox_str)}));
                              return Boolean(btn && !btn.disabled && target && target.querySelector('.pill-crimson'));
                            }}""",
                            timeout_ms=8000,
                            desc="applyManualBtn scan detects threat badge",
                        )
                        dismiss_toast_if_visible(page)

                        with page.expect_response(
                            lambda r: r.url.endswith("/api/oneclick-clean") and r.status == 200,
                            timeout=10000,
                        ):
                            page.locator("#btnClean").click()

                        wait_until_eval(
                            page,
                            f"""() => {{
                              const qBtn = document.getElementById('loadQuarantineBtn');
                              const items = Array.from(document.querySelectorAll('#usbListContainer .usb-item'));
                              const target = items.find((it) => it.textContent.includes({json.dumps(sandbox_str)}));
                              return Boolean(qBtn && !qBtn.disabled && target && !target.querySelector('.pill-crimson'));
                            }}""",
                            timeout_ms=8000,
                            desc="oneclick-clean moves threat to quarantine",
                        )
                        cleaned_on_disk = (
                            not disguised_pdf.exists()
                            and (sandbox_dir / ".usbat_quarantine").is_dir()
                            and clean_doc.is_file()
                        )

                        with page.expect_response(
                            lambda r: r.url.endswith("/api/quarantine") and r.status == 200,
                            timeout=10000,
                        ):
                            page.locator("#loadQuarantineBtn").click()

                        wait_until_eval(
                            page,
                            "() => document.querySelectorAll('#quarantineList .q-item').length >= 1 && !document.getElementById('loadQuarantineBtn').disabled",
                            timeout_ms=6000,
                            desc="quarantineList renders quarantined item",
                        )

                        q_item = page.locator("#quarantineList .q-item").first
                        q_item.locator("button", has_text=re.compile(r"^Khôi phục$")).click()
                        confirm_restore_btn = q_item.locator(
                            "button", has_text=re.compile(r"^Xác nhận khôi phục$")
                        )
                        confirm_restore_btn.wait_for(state="visible", timeout=3000)

                        with page.expect_response(
                            lambda r: r.url.endswith("/api/restore") and r.status == 200,
                            timeout=10000,
                        ) as restore_resp_info:
                            confirm_restore_btn.click()

                        restore_payload = restore_resp_info.value.json()
                        restored_rel = (restore_payload.get("report") or {}).get("restored_to") or ""

                        wait_until_eval(
                            page,
                            f"""() => {{
                              const btn = document.getElementById('btnClean');
                              const qItems = document.querySelectorAll('#quarantineList .q-item');
                              const items = Array.from(document.querySelectorAll('#usbListContainer .usb-item'));
                              const target = items.find((it) => it.textContent.includes({json.dumps(sandbox_str)}));
                              return Boolean(btn && !btn.disabled && qItems.length === 0 && target && target.querySelector('.pill-crimson'));
                            }}""",
                            timeout_ms=10000,
                            desc="post-restore quarantine empty and USB badge updated to crimson",
                        )
                        page.wait_for_timeout(120)

                        restore_headline = page.locator("#resultHeadline").inner_text().strip()
                        restored_badge_text = page.evaluate(
                            f"""() => {{
                              const items = Array.from(document.querySelectorAll('#usbListContainer .usb-item'));
                              const target = items.find((it) => it.textContent.includes({json.dumps(sandbox_str)}));
                              const pill = target ? target.querySelector('.pill-crimson') : null;
                              return pill ? pill.innerText.trim() : '';
                            }}"""
                        )
                        restored_path = (sandbox_dir / restored_rel).resolve() if restored_rel else None
                        restored_exists = bool(
                            restored_rel
                            and restored_path is not None
                            and sandbox_dir in restored_path.parents
                            and ".usbat_quarantine" not in restored_path.parts
                            and restored_path.is_file()
                        )

                        dismiss_toast_if_visible(page)
                        page.locator("#clearManualBtn").click()
                        wait_until_eval(
                            page,
                            "() => (document.getElementById('manualPathInput').value || '') === ''",
                            timeout_ms=3000,
                            desc="clearManualBtn resets input",
                        )
                        if adv_drawer.get_attribute("open") is not None:
                            adv_summary.click()

                        c13_ok = (
                            cleaned_on_disk
                            and restored_exists
                            and restore_headline == "Đã khôi phục tệp từ Kho Cách Ly"
                            and "virus" in restored_badge_text.lower()
                            and len(native_dialogs) == 0
                            and len(console_issues) == 0
                            and len(page_errors) == 0
                            and len(failed_requests) == 0
                            and len(non_loopback_requests) == 0
                        )
                        c13_detail = (
                            f"cleaned={cleaned_on_disk}, restored_exists={restored_exists}, "
                            f"headline={restore_headline!r}, badge={restored_badge_text!r}, "
                            f"console_issues={len(console_issues)}, failed_requests={len(failed_requests)}, "
                            f"page_errors={len(page_errors)}, native_dialogs={len(native_dialogs)}"
                        )
                        if not c13_ok and (console_issues or failed_requests or page_errors):
                            c13_detail += (
                                f" | console={console_issues[:3]} failed={failed_requests[:3]} "
                                f"page_errs={page_errors[:3]}"
                            )
                        checks.append(
                            CheckResult(
                                id="manual_path_quarantine_restore_e2e",
                                passed=c13_ok,
                                detail=c13_detail,
                            )
                        )
                except Exception as exc:
                    checks.append(
                        CheckResult(
                            id="manual_path_quarantine_restore_e2e",
                            passed=False,
                            detail=f"Exception during manual path / quarantine restore E2E: {exc}",
                        )
                    )

                context.close()
            finally:
                browser.close()
    finally:
        terminate_server(proc)

    return checks, saved_screenshots


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description=f"USB An Toàn v{TOOL_VERSION} — Live Headless Chrome Playwright Verification Gate"
    )
    parser.add_argument(
        "--binary",
        required=True,
        help="Path to compiled `usbat-cli` binary",
    )
    parser.add_argument(
        "--chrome",
        default=None,
        help="Optional path to Chrome/Chromium executable (auto-detected if omitted)",
    )
    parser.add_argument(
        "--screenshots-dir",
        default=None,
        help="Optional directory to save desktop/mobile verification screenshots",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output machine-readable JSON summary",
    )
    args = parser.parse_args(argv)

    bin_path = Path(args.binary)
    if not bin_path.is_file() or not os.access(bin_path, os.X_OK):
        err_msg = f"Binary does not exist or is not executable: {args.binary}"
        if args.json:
            print(
                json.dumps(
                    {
                        "status": "FAIL",
                        "version": TOOL_VERSION,
                        "error": err_msg,
                        "checks_passed": 0,
                        "checks_total": 13,
                        "checks": [],
                    },
                    indent=2,
                    ensure_ascii=False,
                )
            )
        else:
            sys.stderr.write(f"ERROR: {err_msg}\n")
        return 1

    try:
        chrome_path = detect_chrome_binary(args.chrome)
        screenshots_dir = Path(args.screenshots_dir) if args.screenshots_dir else None
        checks, screenshots = run_browser_checks(
            binary_path=str(bin_path),
            chrome_path=chrome_path,
            screenshots_dir=screenshots_dir,
        )
    except Exception as exc:
        if args.json:
            print(
                json.dumps(
                    {
                        "status": "FAIL",
                        "version": TOOL_VERSION,
                        "binary": str(bin_path),
                        "error": str(exc),
                        "checks_passed": 0,
                        "checks_total": 13,
                        "checks": [],
                    },
                    indent=2,
                    ensure_ascii=False,
                )
            )
        else:
            sys.stderr.write(f"ERROR: {exc}\n")
        return 1

    passed_count = sum(1 for c in checks if c.passed)
    total_count = len(checks)
    all_ok = passed_count == total_count and total_count == 13

    if args.json:
        print(
            json.dumps(
                {
                    "status": "PASS" if all_ok else "FAIL",
                    "version": TOOL_VERSION,
                    "binary": str(bin_path),
                    "chrome": chrome_path or "playwright-chromium",
                    "checks_passed": passed_count,
                    "checks_total": total_count,
                    "checks": [asdict(c) for c in checks],
                    "screenshots": screenshots,
                },
                indent=2,
                ensure_ascii=False,
            )
        )
    else:
        print("=" * 88)
        print(
            f"PLAYWRIGHT WEB UI QA GATE v{TOOL_VERSION} : [{'PASS' if all_ok else 'FAIL'}] "
            f"({passed_count}/{total_count} checks)"
        )
        print(f"Binary : {bin_path} | Chrome : {chrome_path or 'playwright-chromium'}")
        print("-" * 88)
        for c in checks:
            tag = "[PASS]" if c.passed else "[FAIL]"
            print(f"  {tag} {c.id}: {c.detail}")
        if screenshots:
            print("-" * 88)
            for s in screenshots:
                print(f"  [SHOT] {s}")
        print("=" * 88)

    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
