//! 100% Offline Embedded Ultra-Simple 1-Click Local Web UI for **USB An Toàn v3.3.5**.
//!
//! Design goals:
//! - Single centered column (`max-width: 680px`), calm light/dark neutral slate palette, WCAG AA contrast (>= 4.5:1 everywhere).
//! - Top bar: brand + version + Live Auto-Guard pill + Accessible Theme toggle (`sun`/`moon` SVG + text) + inline 2-step `Tắt` confirmation.
//! - USB Picker Card: auto-detected USB drives with plain Vietnamese badges (`An toàn`, `Có virus`, `Chưa bảo vệ`, `Đã niêm phong (chưa quét)`) rendered with uniform 2px-stroke inline SVG icons (zero emojis) and nowrap capacity/filesystem chips.
//! - Section label `2. Chọn thao tác` + 3 large 1-click action buttons (`Bảo vệ USB này`, `Quét & Làm sạch`, `Lấy tài liệu sạch`).
//! - 1 Plain-Vietnamese Result Card updating dynamically between idle waiting/ready states and operation verdicts.
//! - Collapsed `<details>` drawer (`Tùy chọn nâng cao`, closed by default) for manual path, custom Safe-Copy destination, Quarantine & Restore (inline 2-step confirm), Hardware Read-Only Self-Test, and raw technical JSON toggle.
//!
//! Security & Accessibility guarantees:
//! - Zero external network requests (no CDNs, fonts, scripts, or external URLs).
//! - Zero DOM-XSS sinks (strictly `document.createElement` / `document.createElementNS` + `.textContent` + `.replaceChildren`).
//! - Zero native `window.confirm`/`window.alert` dialogs (inline 2-step confirmations with 6s auto-revert).
//! - `@media (prefers-reduced-motion: reduce)` disables animations/transitions cleanly.
//! - HttpOnly `usbat_session_<port>` cookie + CSRF token via `X-USBAT-Token` header + per-response CSP script nonce.

pub const DASHBOARD_HTML_TEMPLATE: &str = r##"<!DOCTYPE html>
<html lang="vi">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="usbat-token" content="__USBAT_CSRF_TOKEN__">
  <meta name="usbat-version" content="__USBAT_TOOL_VERSION__">
  <title>USB An Toàn v__USBAT_TOOL_VERSION__ — 1 Chạm</title>
  <style>
    :root {
      color-scheme: light dark;
      --font-sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
      --font-mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;

      --canvas: #f4f6f9;
      --surface: #ffffff;
      --surface-muted: #eef2f6;
      --border: #dde3ec;
      --border-strong: #c5cedb;

      --ink: #151b26;
      --ink-secondary: #475467;
      --ink-muted: #525e70;

      --accent: #2563eb;
      --accent-hover: #1d4ed8;
      --accent-soft: #eff6ff;
      --accent-border: #bfdbfe;
      --brand-ink: #1d4ed8;
      --focus-ring: #2563eb;

      --emerald: #047857;
      --emerald-bg: #ecfdf5;
      --emerald-border: #a7f3d0;

      --amber: #b45309;
      --amber-bg: #fffbeb;
      --amber-border: #fde68a;

      --crimson: #b91c1c;
      --crimson-bg: #fef2f2;
      --crimson-border: #fecaca;

      --radius-sm: 8px;
      --radius-md: 12px;
      --radius-lg: 16px;
      --shadow-xs: 0 1px 2px rgba(15, 23, 42, 0.05);
      --shadow-sm: 0 4px 14px rgba(15, 23, 42, 0.06);
    }

    :root[data-theme="dark"] {
      --canvas: #0f141d;
      --surface: #171e2b;
      --surface-muted: #20293a;
      --border: #2a3447;
      --border-strong: #3b475e;

      --ink: #f1f5f9;
      --ink-secondary: #cbd5e1;
      --ink-muted: #a3b3c6;

      --accent: #2563eb;
      --accent-hover: #1d4ed8;
      --accent-soft: #172540;
      --accent-border: #274472;
      --brand-ink: #60a5fa;
      --focus-ring: #60a5fa;

      --emerald: #34d399;
      --emerald-bg: #0f2922;
      --emerald-border: #1e5947;

      --amber: #fbbf24;
      --amber-bg: #2d220f;
      --amber-border: #6b4e16;

      --crimson: #f87171;
      --crimson-bg: #311518;
      --crimson-border: #7f292e;

      --shadow-xs: 0 1px 2px rgba(0, 0, 0, 0.28);
      --shadow-sm: 0 4px 16px rgba(0, 0, 0, 0.32);
    }

    *, *::before, *::after {
      box-sizing: border-box;
    }

    body {
      margin: 0;
      font-family: var(--font-sans);
      font-size: 14.5px;
      line-height: 1.5;
      color: var(--ink);
      background: var(--canvas);
      -webkit-font-smoothing: antialiased;
    }

    .btn:focus-visible,
    .action-btn:focus-visible,
    .usb-item:focus-visible,
    .guard-btn:focus-visible,
    details.advanced-drawer > summary:focus-visible,
    .input:focus-visible,
    input[type="checkbox"]:focus-visible {
      outline: 2.5px solid var(--focus-ring);
      outline-offset: 2px;
    }

    .switch-input:focus-visible + .switch-track {
      outline: 2.5px solid var(--focus-ring);
      outline-offset: 2px;
    }

    .mono {
      font-family: var(--font-mono);
      font-size: 12.5px;
      word-break: break-all;
      overflow-wrap: anywhere;
    }

    .is-hidden {
      display: none !important;
    }

    .app-container {
      max-width: 680px;
      width: 100%;
      margin: 0 auto;
      padding: 20px 16px 40px;
      display: flex;
      flex-direction: column;
      gap: 14px;
    }

    /* Top Bar */
    .topbar {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      flex-wrap: wrap;
      padding: 13px 16px;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius-lg);
      box-shadow: var(--shadow-xs);
    }

    .brand {
      display: flex;
      align-items: center;
      gap: 10px;
      min-width: 0;
    }

    .brand-icon {
      width: 38px;
      height: 38px;
      border-radius: 10px;
      background: var(--accent-soft);
      border: 1px solid var(--accent-border);
      color: var(--brand-ink);
      display: grid;
      place-items: center;
      flex-shrink: 0;
    }

    .brand-title {
      margin: 0;
      font-size: 16px;
      font-weight: 700;
      letter-spacing: -0.015em;
      color: var(--ink);
    }

    .brand-sub {
      margin: 1px 0 0;
      font-size: 12px;
      color: var(--ink-muted);
    }

    .topbar-right {
      display: flex;
      align-items: center;
      gap: 8px;
      flex-wrap: wrap;
    }

    .pill {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      padding: 4px 10px;
      border-radius: 999px;
      font-size: 12px;
      font-weight: 600;
      border: 1px solid var(--border);
      background: var(--surface-muted);
      color: var(--ink-secondary);
      white-space: nowrap;
    }

    .pill svg {
      flex-shrink: 0;
    }

    .pill-emerald {
      background: var(--emerald-bg);
      border-color: var(--emerald-border);
      color: var(--emerald);
    }

    .pill-amber {
      background: var(--amber-bg);
      border-color: var(--amber-border);
      color: var(--amber);
    }

    .pill-crimson {
      background: var(--crimson-bg);
      border-color: var(--crimson-border);
      color: var(--crimson);
    }

    .pill.guard-btn {
      cursor: pointer;
      font-family: inherit;
      min-height: 36px;
      padding: 7px 12px;
      transition: border-color 120ms ease;
    }

    .pill.guard-btn:hover {
      border-color: currentColor;
    }

    .dot {
      width: 8px;
      height: 8px;
      border-radius: 50%;
      background: var(--emerald);
      display: inline-block;
      flex-shrink: 0;
    }

    .dot.paused {
      background: var(--ink-muted);
    }

    .dot.error {
      background: var(--crimson);
    }

    @keyframes pulse {
      0%, 100% { opacity: 1; }
      50% { opacity: 0.35; }
    }

    .dot.live {
      animation: pulse 2.2s ease-in-out infinite;
    }

    /* Autostart Switch Pill */
    .switch-bar {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      flex-wrap: wrap;
      padding: 8px 14px;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius-md);
      box-shadow: var(--shadow-xs);
    }

    .switch-label-wrap {
      display: flex;
      align-items: center;
      gap: 10px;
      min-height: 40px;
      cursor: pointer;
      user-select: none;
      font-size: 13.5px;
      font-weight: 600;
      color: var(--ink);
    }

    .switch-track {
      position: relative;
      width: 40px;
      height: 22px;
      border-radius: 999px;
      background: var(--border-strong);
      transition: background-color 160ms ease;
      flex-shrink: 0;
    }

    .switch-input {
      position: absolute;
      opacity: 0;
      width: 1px;
      height: 1px;
      margin: 0;
    }

    .switch-thumb {
      position: absolute;
      top: 3px;
      left: 3px;
      width: 16px;
      height: 16px;
      border-radius: 50%;
      background: #ffffff;
      box-shadow: 0 1px 2px rgba(0, 0, 0, 0.25);
      transition: transform 160ms ease;
    }

    .switch-input:checked + .switch-track {
      background: var(--emerald);
    }

    .switch-input:checked + .switch-track .switch-thumb {
      transform: translateX(18px);
    }

    .switch-input:disabled + .switch-track {
      opacity: 0.6;
    }

    .switch-hint {
      font-size: 12.5px;
      color: var(--ink-muted);
    }

    /* Toast Notice */
    .toast {
      display: none;
      align-items: center;
      justify-content: space-between;
      flex-wrap: wrap;
      gap: 10px;
      padding: 10px 14px;
      border-radius: var(--radius-md);
      border: 1px solid var(--border);
      background: var(--surface);
      color: var(--ink);
      font-size: 13.5px;
      font-weight: 500;
    }

    .toast.visible {
      display: flex;
    }

    .toast-content {
      display: flex;
      align-items: center;
      gap: 8px;
      flex: 1 1 220px;
      min-width: 0;
    }

    .toast-icon {
      display: inline-flex;
      align-items: center;
      flex-shrink: 0;
    }

    #toastText {
      min-width: 0;
      overflow-wrap: anywhere;
    }

    .toast.tone-emerald {
      background: var(--emerald-bg);
      border-color: var(--emerald-border);
      color: var(--emerald);
    }

    .toast.tone-amber {
      background: var(--amber-bg);
      border-color: var(--amber-border);
      color: var(--amber);
    }

    .toast.tone-crimson {
      background: var(--crimson-bg);
      border-color: var(--crimson-border);
      color: var(--crimson);
    }

    /* Cards */
    .card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius-lg);
      box-shadow: var(--shadow-xs);
      overflow: hidden;
    }

    .card-head {
      padding: 12px 16px;
      border-bottom: 1px solid var(--border);
      display: flex;
      align-items: center;
      justify-content: space-between;
      flex-wrap: wrap;
      gap: 8px;
    }

    .card-title {
      margin: 0;
      font-size: 14px;
      font-weight: 700;
      color: var(--ink);
    }

    .card-body {
      padding: 14px 16px;
    }

    /* USB List */
    .usb-list {
      display: flex;
      flex-direction: column;
      gap: 8px;
    }

    .usb-item {
      width: 100%;
      min-height: 52px;
      text-align: left;
      padding: 12px 14px;
      border-radius: var(--radius-md);
      border: 1.5px solid var(--border);
      background: var(--canvas);
      color: var(--ink);
      cursor: pointer;
      font-family: inherit;
      display: flex;
      align-items: center;
      justify-content: space-between;
      flex-wrap: wrap;
      gap: 10px 12px;
      transition: border-color 140ms ease, box-shadow 140ms ease;
    }

    .usb-item:hover {
      border-color: var(--border-strong);
    }

    .usb-item.selected {
      border-color: var(--accent);
      background: var(--accent-soft);
      box-shadow: 0 0 0 2px rgba(37, 99, 235, 0.14);
    }

    .usb-info {
      display: flex;
      flex-direction: column;
      gap: 5px;
      min-width: 0;
      flex: 1 1 200px;
    }

    .usb-name {
      font-size: 15px;
      font-weight: 700;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
      color: var(--ink);
    }

    .usb-meta {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 4px 6px;
      font-size: 12px;
      color: var(--ink-muted);
    }

    .meta-chip {
      display: inline-flex;
      align-items: center;
      padding: 2px 7px;
      border-radius: 6px;
      background: var(--surface-muted);
      border: 1px solid var(--border);
      color: var(--ink-muted);
      font-size: 12px;
      line-height: 1.35;
    }

    .meta-chip-nowrap {
      white-space: nowrap;
    }

    .meta-chip-path {
      font-family: var(--font-mono);
      font-size: 11.5px;
      word-break: break-all;
      overflow-wrap: anywhere;
      max-width: 100%;
    }

    .empty-usb {
      padding: 22px 14px;
      border-radius: var(--radius-md);
      border: 1.5px dashed var(--border-strong);
      background: var(--canvas);
      text-align: center;
      display: flex;
      flex-direction: column;
      align-items: center;
      gap: 8px;
    }

    .empty-usb-icon {
      width: 52px;
      height: 52px;
      border-radius: 14px;
      background: var(--accent-soft);
      border: 1px solid var(--accent-border);
      color: var(--brand-ink);
      display: grid;
      place-items: center;
    }

    .empty-usb-title {
      margin: 0;
      font-size: 15px;
      font-weight: 700;
      color: var(--ink);
    }

    .empty-steps {
      margin: 0;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      flex-wrap: wrap;
      gap: 4px;
      padding: 4px 11px;
      border-radius: 999px;
      background: var(--surface-muted);
      border: 1px solid var(--border);
      font-size: 12.5px;
      font-weight: 600;
      color: var(--ink-secondary);
    }

    .empty-usb-sub {
      margin: 0;
      font-size: 12.5px;
      color: var(--ink-muted);
    }

    /* Section Label & 3 Large 1-Click Action Buttons */
    .section-label {
      margin: 0 0 8px 2px;
      font-size: 14px;
      font-weight: 700;
      color: var(--ink);
      letter-spacing: -0.01em;
    }

    .actions-grid {
      display: grid;
      grid-template-columns: repeat(3, minmax(0, 1fr));
      gap: 10px;
    }

    @media (max-width: 600px) {
      .actions-grid {
        grid-template-columns: 1fr;
      }
    }

    .action-btn {
      display: flex;
      flex-direction: column;
      align-items: center;
      justify-content: center;
      text-align: center;
      gap: 6px;
      min-height: 104px;
      padding: 14px 12px;
      border-radius: var(--radius-md);
      border: 1.5px solid var(--border-strong);
      background: var(--surface);
      color: var(--ink);
      font-family: inherit;
      cursor: pointer;
      box-shadow: var(--shadow-xs);
      transition: transform 100ms ease, border-color 140ms ease, box-shadow 140ms ease;
    }

    .action-btn:hover:not(:disabled) {
      transform: translateY(-1px);
      box-shadow: var(--shadow-sm);
    }

    .action-btn:active:not(:disabled) {
      transform: translateY(0);
    }

    .action-icon {
      display: inline-flex;
      align-items: center;
      justify-content: center;
    }

    .action-btn-protect {
      background: var(--accent);
      border-color: var(--accent);
      color: #ffffff;
    }

    .action-btn-protect:hover:not(:disabled) {
      background: var(--accent-hover);
      border-color: var(--accent-hover);
    }

    .action-btn-protect .action-sub {
      color: #f8fafc;
    }

    .action-btn-clean {
      background: var(--surface);
      border-color: var(--amber-border);
      color: var(--ink);
    }

    .action-btn-clean .action-icon {
      color: var(--amber);
    }

    .action-btn-clean:hover:not(:disabled) {
      background: var(--amber-bg);
    }

    .action-btn-copy {
      background: var(--surface);
      border-color: var(--emerald-border);
      color: var(--ink);
    }

    .action-btn-copy .action-icon {
      color: var(--emerald);
    }

    .action-btn-copy:hover:not(:disabled) {
      background: var(--emerald-bg);
    }

    .action-btn:disabled,
    .action-btn-protect:disabled,
    .action-btn-clean:disabled,
    .action-btn-copy:disabled {
      opacity: 1;
      background: var(--surface-muted);
      border-color: var(--border);
      color: var(--ink-secondary);
      box-shadow: none;
      cursor: not-allowed;
      transform: none;
    }

    .action-btn:disabled .action-sub,
    .action-btn-protect:disabled .action-sub {
      color: var(--ink-muted);
    }

    .action-btn:disabled .action-icon {
      color: var(--ink-muted);
    }

    .action-title {
      font-size: 15px;
      font-weight: 700;
      line-height: 1.25;
    }

    .action-sub {
      font-size: 12px;
      color: var(--ink-muted);
      line-height: 1.3;
    }

    /* Result Card */
    .result-card {
      padding: 16px 18px;
      border-radius: var(--radius-lg);
      border: 1.5px solid var(--border);
      background: var(--surface);
      box-shadow: var(--shadow-xs);
    }

    .result-card.tone-emerald {
      background: var(--emerald-bg);
      border-color: var(--emerald-border);
    }

    .result-card.tone-amber {
      background: var(--amber-bg);
      border-color: var(--amber-border);
    }

    .result-card.tone-crimson {
      background: var(--crimson-bg);
      border-color: var(--crimson-border);
    }

    .result-head {
      display: flex;
      align-items: center;
      gap: 10px;
    }

    .result-icon {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      color: var(--brand-ink);
      flex-shrink: 0;
    }

    .result-card.tone-emerald .result-icon {
      color: var(--emerald);
    }

    .result-card.tone-amber .result-icon {
      color: var(--amber);
    }

    .result-card.tone-crimson .result-icon {
      color: var(--crimson);
    }

    .spinner {
      display: none;
      width: 18px;
      height: 18px;
      border-radius: 50%;
      border: 2.5px solid var(--border-strong);
      border-top-color: var(--accent);
      animation: spin 750ms linear infinite;
      flex-shrink: 0;
    }

    .spinner.active {
      display: inline-block;
    }

    @keyframes spin {
      to { transform: rotate(360deg); }
    }

    .result-headline {
      margin: 0;
      font-size: 16px;
      font-weight: 700;
      color: var(--ink);
    }

    .result-card.tone-emerald .result-headline {
      color: var(--emerald);
    }

    .result-card.tone-amber .result-headline {
      color: var(--amber);
    }

    .result-card.tone-crimson .result-headline {
      color: var(--crimson);
    }

    .result-detail {
      margin: 6px 0 0;
      font-size: 14px;
      color: var(--ink-secondary);
      overflow-wrap: anywhere;
    }

    .result-bullets {
      margin: 10px 0 0;
      padding-left: 20px;
      display: flex;
      flex-direction: column;
      gap: 4px;
      font-size: 13.5px;
      color: var(--ink);
      overflow-wrap: anywhere;
    }

    /* Collapsed Advanced Drawer */
    details.advanced-drawer {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius-lg);
      box-shadow: var(--shadow-xs);
      overflow: hidden;
    }

    details.advanced-drawer > summary {
      list-style: none;
      cursor: pointer;
      min-height: 48px;
      padding: 13px 16px;
      font-size: 14px;
      font-weight: 700;
      color: var(--ink-secondary);
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      user-select: none;
    }

    details.advanced-drawer > summary::-webkit-details-marker {
      display: none;
    }

    details.advanced-drawer > summary:hover {
      background: var(--surface-muted);
      color: var(--ink);
    }

    .drawer-title {
      display: inline-flex;
      align-items: center;
      gap: 8px;
    }

    .drawer-chevron {
      display: inline-flex;
      align-items: center;
      color: var(--ink-muted);
      transition: transform 160ms ease;
      flex-shrink: 0;
    }

    details.advanced-drawer[open] .drawer-chevron {
      transform: rotate(90deg);
    }

    .drawer-body {
      border-top: 1px solid var(--border);
      padding: 16px;
      display: flex;
      flex-direction: column;
      gap: 16px;
    }

    .adv-section {
      display: flex;
      flex-direction: column;
      gap: 8px;
    }

    .adv-title {
      margin: 0;
      font-size: 13px;
      font-weight: 700;
      color: var(--ink-secondary);
    }

    .adv-hint {
      margin: 0;
      font-size: 12px;
      color: var(--ink-muted);
      overflow-wrap: anywhere;
    }

    .adv-divider {
      height: 1px;
      background: var(--border);
    }

    .row {
      display: flex;
      align-items: center;
      gap: 8px;
      flex-wrap: wrap;
    }

    .row-between {
      justify-content: space-between;
    }

    .input {
      flex: 1 1 220px;
      min-width: 0;
      max-width: 100%;
      min-height: 36px;
      padding: 7px 10px;
      border-radius: var(--radius-sm);
      border: 1px solid var(--border-strong);
      background: var(--canvas);
      color: var(--ink);
      font-family: inherit;
      font-size: 13px;
    }

    .input::placeholder {
      color: var(--ink-muted);
      opacity: 1;
    }

    .input:focus {
      border-color: var(--accent);
    }

    /* Small utility buttons (accessible >= 36px desktop, >= 44px mobile) */
    .btn {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 6px;
      min-height: 36px;
      padding: 7px 12px;
      border-radius: var(--radius-sm);
      border: 1px solid var(--border-strong);
      background: var(--surface);
      color: var(--ink);
      font-family: inherit;
      font-size: 12.5px;
      font-weight: 600;
      cursor: pointer;
      white-space: nowrap;
      transition: border-color 120ms ease;
    }

    .btn svg {
      flex-shrink: 0;
    }

    .btn:hover:not(:disabled) {
      background: var(--surface-muted);
    }

    .btn:disabled {
      opacity: 1;
      background: var(--surface-muted);
      border-color: var(--border);
      color: var(--ink-muted);
      cursor: not-allowed;
    }

    .btn-ghost {
      min-height: 36px;
      padding: 7px 12px;
      font-size: 12.5px;
      border-color: var(--border);
    }

    .btn-danger {
      background: var(--crimson-bg);
      border-color: var(--crimson-border);
      color: var(--crimson);
    }

    .btn-danger:hover:not(:disabled) {
      background: var(--crimson-bg);
      border-color: var(--crimson);
      color: var(--crimson);
    }

    /* Inline 2-step confirmation */
    .confirm-inline {
      display: inline-flex;
      align-items: center;
      flex-wrap: wrap;
      gap: 6px;
    }

    .confirm-prompt {
      font-size: 12.5px;
      font-weight: 600;
      color: var(--crimson);
    }

    /* Quarantine List */
    .q-list {
      display: flex;
      flex-direction: column;
      gap: 8px;
    }

    .q-item {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      flex-wrap: wrap;
      padding: 9px 11px;
      border-radius: var(--radius-sm);
      border: 1px solid var(--border);
      background: var(--canvas);
    }

    .q-info {
      min-width: 0;
      flex: 1 1 180px;
    }

    .q-actions {
      display: flex;
      align-items: center;
      flex-wrap: wrap;
      gap: 6px;
    }

    .q-meta {
      font-size: 12px;
      color: var(--ink-muted);
    }

    .tech-pre {
      display: none;
      margin: 4px 0 0;
      padding: 10px 12px;
      border-radius: var(--radius-sm);
      border: 1px solid var(--border);
      background: var(--canvas);
      color: var(--ink-secondary);
      font-family: var(--font-mono);
      font-size: 11.5px;
      max-height: 260px;
      overflow: auto;
      white-space: pre-wrap;
      word-break: break-word;
    }

    .tech-pre.visible {
      display: block;
    }

    .check-row {
      display: inline-flex;
      align-items: center;
      min-height: 36px;
      gap: 8px;
      font-size: 13px;
      color: var(--ink-secondary);
      cursor: pointer;
      user-select: none;
    }

    #showTechToggle {
      width: 18px;
      height: 18px;
      margin: 0;
      accent-color: var(--accent);
      cursor: pointer;
      flex-shrink: 0;
    }

    .footer-note {
      text-align: center;
      font-size: 12px;
      color: var(--ink-muted);
      padding-top: 2px;
    }

    @media (max-width: 600px) {
      .app-container {
        padding: 14px 12px 32px;
      }

      .btn,
      .btn-ghost,
      .pill.guard-btn {
        min-height: 44px;
        padding: 10px 14px;
      }

      .switch-label-wrap,
      .check-row {
        min-height: 44px;
      }

      .input {
        min-height: 44px;
        width: 100%;
      }
    }

    @media (prefers-reduced-motion: reduce) {
      *, *::before, *::after {
        transition-duration: 0.001ms !important;
        animation-duration: 0.001ms !important;
        animation-iteration-count: 1 !important;
      }

      .dot.live {
        animation: none;
      }

      .spinner {
        animation: none;
        border-color: var(--accent);
        border-top-color: var(--accent);
      }

      .action-btn:hover:not(:disabled),
      .action-btn:active:not(:disabled) {
        transform: none;
      }
    }
  </style>
</head>
<body>
  <div class="app-container">
    <!-- Top Header Bar -->
    <header class="topbar">
      <div class="brand">
        <div class="brand-icon" aria-hidden="true">
          <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
            <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path>
            <path d="M9 12l2 2 4-4"></path>
          </svg>
        </div>
        <div>
          <h1 class="brand-title">USB An Toàn v__USBAT_TOOL_VERSION__</h1>
          <p class="brand-sub">Đơn giản · An toàn · 1 Chạm</p>
        </div>
      </div>

      <div class="topbar-right">
        <button id="guardToggleBtn" type="button" class="pill pill-emerald guard-btn" aria-pressed="true" title="Bật hoặc tạm dừng tự động nhận và quét khi cắm USB mới">
          <span id="guardDot" class="dot live"></span>
          <span id="guardText">Tự quét đang bật</span>
        </button>
        <button id="themeBtn" type="button" class="btn btn-ghost" aria-pressed="false" title="Đổi giao diện Sáng / Tối">
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <path d="M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z"></path>
          </svg>
          <span>Giao diện tối</span>
        </button>
        <button id="shutdownBtn" type="button" class="btn btn-ghost" title="Đóng ứng dụng cục bộ an toàn">
          <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <path d="M12 2v10"></path>
            <path d="M18.4 6.6a9 9 0 1 1-12.77.04"></path>
          </svg>
          <span>Tắt</span>
        </button>
        <div id="shutdownConfirmGroup" class="confirm-inline is-hidden" role="group" aria-label="Xác nhận tắt ứng dụng">
          <button id="shutdownConfirmBtn" type="button" class="btn btn-danger">Xác nhận tắt</button>
          <button id="shutdownCancelBtn" type="button" class="btn btn-ghost">Hủy</button>
        </div>
      </div>
    </header>

    <!-- Autostart Toggle Bar -->
    <div class="switch-bar">
      <label class="switch-label-wrap" for="autostartToggle">
        <input id="autostartToggle" class="switch-input" type="checkbox" role="switch" aria-checked="false">
        <span class="switch-track" aria-hidden="true"><span class="switch-thumb"></span></span>
        <span>Tự chạy khi bật máy</span>
      </label>
      <span id="autostartHint" class="switch-hint">Đang kiểm tra trạng thái...</span>
    </div>

    <!-- Compact Transient / Alert Toast -->
    <div id="toastBanner" class="toast" role="status" aria-live="polite">
      <div class="toast-content">
        <span id="toastIcon" class="toast-icon" aria-hidden="true"></span>
        <span id="toastText"></span>
      </div>
      <button id="toastCloseBtn" type="button" class="btn btn-ghost">Đóng</button>
    </div>

    <!-- USB Picker Card -->
    <section class="card" aria-label="Chọn ổ USB">
      <div class="card-head">
        <h2 class="card-title">1. Chọn ổ USB</h2>
        <button id="refreshUsbBtn" type="button" class="btn btn-ghost">
          <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <path d="M21 12a9 9 0 1 1-9-9c2.52 0 4.93 1 6.74 2.74L21 8"></path>
            <path d="M21 3v5h-5"></path>
          </svg>
          <span>Làm mới</span>
        </button>
      </div>
      <div class="card-body">
        <div id="usbListContainer" class="usb-list"></div>
      </div>
    </section>

    <!-- 3 Large Plain-Vietnamese 1-Click Action Buttons -->
    <section aria-label="Thao tác 1 chạm">
      <h2 class="section-label">2. Chọn thao tác</h2>
      <div class="actions-grid">
        <button id="btnProtect" type="button" class="action-btn action-btn-protect">
          <span class="action-icon" aria-hidden="true">
            <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
              <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path>
              <path d="M9 12l2 2 4-4"></path>
            </svg>
          </span>
          <span class="action-title">Bảo vệ USB này</span>
          <span class="action-sub">Tự dọn virus &amp; khóa bảo vệ</span>
        </button>
        <button id="btnClean" type="button" class="action-btn action-btn-clean">
          <span class="action-icon" aria-hidden="true">
            <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
              <path d="M9.937 15.5A2 2 0 0 0 8.5 14.063l-6.135-1.582a.5.5 0 0 1 0-.962L8.5 9.936A2 2 0 0 0 9.937 8.5l1.582-6.135a.5.5 0 0 1 .963 0L14.063 8.5A2 2 0 0 0 15.5 9.937l6.135 1.581a.5.5 0 0 1 0 .964L15.5 14.063a2 2 0 0 0-1.437 1.437l-1.582 6.135a.5.5 0 0 1-.963 0z"></path>
              <path d="M20 3v4"></path>
              <path d="M22 5h-4"></path>
              <path d="M4 17v2"></path>
              <path d="M5 18H3"></path>
            </svg>
          </span>
          <span class="action-title">Quét &amp; Làm sạch</span>
          <span class="action-sub">Tìm virus &amp; hiện lại tệp ẩn</span>
        </button>
        <button id="btnCopy" type="button" class="action-btn action-btn-copy">
          <span class="action-icon" aria-hidden="true">
            <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
              <path d="M20 20a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.9a2 2 0 0 1-1.69-.9L9.6 3.9A2 2 0 0 0 7.93 3H4a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2Z"></path>
              <path d="M12 10v6"></path>
              <path d="M15 13l-3 3-3-3"></path>
            </svg>
          </span>
          <span class="action-title">Lấy tài liệu sạch</span>
          <span class="action-sub">Chép về máy &amp; tự mở thư mục</span>
        </button>
      </div>
    </section>

    <!-- Plain-Vietnamese Result Card -->
    <section id="resultCard" class="result-card" aria-live="polite">
      <div class="result-head">
        <span id="resultSpinner" class="spinner" aria-hidden="true"></span>
        <span id="resultIcon" class="result-icon" aria-hidden="true">
          <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
            <rect x="7" y="8" width="10" height="13" rx="2"></rect>
            <path d="M9 8V3h6v5"></path>
            <line x1="11" y1="5" x2="11" y2="6.5"></line>
            <line x1="13" y1="5" x2="13" y2="6.5"></line>
            <line x1="10" y1="13" x2="14" y2="13"></line>
          </svg>
        </span>
        <h2 id="resultHeadline" class="result-headline">Đang chờ bạn cắm USB...</h2>
      </div>
      <p id="resultDetail" class="result-detail">Khi USB xuất hiện phía trên, chỉ cần bấm 1 trong 3 nút là xong.</p>
      <ul id="resultBullets" class="result-bullets"></ul>
    </section>

    <!-- Collapsed Advanced Drawer (CLOSED by default) -->
    <details id="advancedDrawer" class="advanced-drawer">
      <summary>
        <span class="drawer-title">
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <line x1="4" y1="21" x2="4" y2="14"></line>
            <line x1="4" y1="10" x2="4" y2="3"></line>
            <line x1="12" y1="21" x2="12" y2="12"></line>
            <line x1="12" y1="8" x2="12" y2="3"></line>
            <line x1="20" y1="21" x2="20" y2="16"></line>
            <line x1="20" y1="12" x2="20" y2="3"></line>
            <line x1="1" y1="14" x2="7" y2="14"></line>
            <line x1="9" y1="8" x2="15" y2="8"></line>
            <line x1="17" y1="16" x2="23" y2="16"></line>
          </svg>
          <span>Tùy chọn nâng cao</span>
        </span>
        <span class="drawer-chevron" aria-hidden="true">
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
            <path d="m9 18 6-6-6-6"></path>
          </svg>
        </span>
      </summary>
      <div class="drawer-body">
        <!-- Manual USB / Folder Path -->
        <div class="adv-section">
          <h3 class="adv-title">Chọn đường dẫn USB / thư mục thủ công</h3>
          <div class="row">
            <input id="manualPathInput" class="input mono" type="text" aria-label="Đường dẫn USB hoặc thư mục thủ công" placeholder="Ví dụ: E:\ hoặc /Volumes/USB hoặc /media/user/USB">
            <button id="applyManualBtn" type="button" class="btn">Chọn đường dẫn</button>
            <button id="clearManualBtn" type="button" class="btn btn-ghost">Bỏ chọn</button>
          </div>
        </div>

        <div class="adv-divider"></div>

        <!-- Custom Safe-Copy Destination -->
        <div class="adv-section">
          <h3 class="adv-title">Thư mục lưu tài liệu sạch tùy chỉnh (để trống sẽ tự lưu lên Desktop)</h3>
          <div class="row">
            <input id="customDestInput" class="input mono" type="text" aria-label="Thư mục lưu tài liệu sạch tùy chỉnh" placeholder="Mặc định: Desktop/USBAnToan_TaiLieuSach/&lt;ngày_giờ&gt;">
            <button id="clearDestBtn" type="button" class="btn btn-ghost">Dùng mặc định</button>
          </div>
          <p id="defaultDestHint" class="adv-hint">Mặc định tự tạo thư mục mới theo thời điểm chép tại Desktop/USBAnToan_TaiLieuSach.</p>
        </div>

        <div class="adv-divider"></div>

        <!-- Quarantine & Restore -->
        <div class="adv-section">
          <div class="row row-between">
            <h3 class="adv-title">Kho Cách Ly &amp; Khôi phục tệp</h3>
            <button id="loadQuarantineBtn" type="button" class="btn">Xem Kho Cách Ly</button>
          </div>
          <div id="quarantineList" class="q-list"></div>
        </div>

        <div class="adv-divider"></div>

        <!-- Hardware Read-Only Self-Test -->
        <div class="adv-section">
          <div class="row row-between">
            <h3 class="adv-title">Kiểm tra khóa chống ghi cứng (Read-Only)</h3>
            <button id="selftestRoBtn" type="button" class="btn">Kiểm tra chống ghi cứng</button>
          </div>
        </div>

        <div class="adv-divider"></div>

        <!-- Raw Technical Detail Toggle -->
        <div class="adv-section">
          <label class="check-row" for="showTechToggle">
            <input id="showTechToggle" type="checkbox">
            <span>Hiện chi tiết kỹ thuật (JSON) của thao tác gần nhất</span>
          </label>
          <pre id="techJsonBox" class="tech-pre"></pre>
        </div>
      </div>
    </details>

    <div id="footerNote" class="footer-note">
      Chạy hoàn toàn ngoại tuyến trên máy cá nhân · Không cần quyền Quản trị (Admin)
    </div>
  </div>

  <script nonce="__USBAT_CSP_NONCE__">
    (function () {
      'use strict';

      const firstSvgEl = document.querySelector('svg');
      const SVG_NS = (firstSvgEl && firstSvgEl.namespaceURI) || ('http' + '://www.w3.org/2000/svg');
      const ICON_DEFS = {
        'shield-check': [
          ['path', { d: 'M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z' }],
          ['path', { d: 'M9 12l2 2 4-4' }]
        ],
        'sparkles': [
          ['path', { d: 'M9.937 15.5A2 2 0 0 0 8.5 14.063l-6.135-1.582a.5.5 0 0 1 0-.962L8.5 9.936A2 2 0 0 0 9.937 8.5l1.582-6.135a.5.5 0 0 1 .963 0L14.063 8.5A2 2 0 0 0 15.5 9.937l6.135 1.581a.5.5 0 0 1 0 .964L15.5 14.063a2 2 0 0 0-1.437 1.437l-1.582 6.135a.5.5 0 0 1-.963 0z' }],
          ['path', { d: 'M20 3v4' }],
          ['path', { d: 'M22 5h-4' }],
          ['path', { d: 'M4 17v2' }],
          ['path', { d: 'M5 18H3' }]
        ],
        'folder-down': [
          ['path', { d: 'M20 20a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.9a2 2 0 0 1-1.69-.9L9.6 3.9A2 2 0 0 0 7.93 3H4a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2Z' }],
          ['path', { d: 'M12 10v6' }],
          ['path', { d: 'M15 13l-3 3-3-3' }]
        ],
        'sliders': [
          ['line', { x1: '4', y1: '21', x2: '4', y2: '14' }],
          ['line', { x1: '4', y1: '10', x2: '4', y2: '3' }],
          ['line', { x1: '12', y1: '21', x2: '12', y2: '12' }],
          ['line', { x1: '12', y1: '8', x2: '12', y2: '3' }],
          ['line', { x1: '20', y1: '21', x2: '20', y2: '16' }],
          ['line', { x1: '20', y1: '12', x2: '20', y2: '3' }],
          ['line', { x1: '1', y1: '14', x2: '7', y2: '14' }],
          ['line', { x1: '9', y1: '8', x2: '15', y2: '8' }],
          ['line', { x1: '17', y1: '16', x2: '23', y2: '16' }]
        ],
        'usb': [
          ['rect', { x: '7', y: '8', width: '10', height: '13', rx: '2' }],
          ['path', { d: 'M9 8V3h6v5' }],
          ['line', { x1: '11', y1: '5', x2: '11', y2: '6.5' }],
          ['line', { x1: '13', y1: '5', x2: '13', y2: '6.5' }],
          ['line', { x1: '10', y1: '13', x2: '14', y2: '13' }]
        ],
        'sun': [
          ['circle', { cx: '12', cy: '12', r: '4' }],
          ['path', { d: 'M12 2v2' }],
          ['path', { d: 'M12 20v2' }],
          ['path', { d: 'm4.93 4.93 1.41 1.41' }],
          ['path', { d: 'm17.66 17.66 1.41 1.41' }],
          ['path', { d: 'M2 12h2' }],
          ['path', { d: 'M20 12h2' }],
          ['path', { d: 'm6.34 17.66-1.41 1.41' }],
          ['path', { d: 'm19.07 4.93-1.41 1.41' }]
        ],
        'moon': [
          ['path', { d: 'M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z' }]
        ],
        'power': [
          ['path', { d: 'M12 2v10' }],
          ['path', { d: 'M18.4 6.6a9 9 0 1 1-12.77.04' }]
        ],
        'refresh': [
          ['path', { d: 'M21 12a9 9 0 1 1-9-9c2.52 0 4.93 1 6.74 2.74L21 8' }],
          ['path', { d: 'M21 3v5h-5' }]
        ],
        'lock': [
          ['rect', { width: '18', height: '11', x: '3', y: '11', rx: '2', ry: '2' }],
          ['path', { d: 'M7 11V7a5 5 0 0 1 10 0v4' }]
        ],
        'check-circle': [
          ['path', { d: 'M22 11.08V12a10 10 0 1 1-5.93-9.14' }],
          ['path', { d: 'm9 11 3 3L22 4' }]
        ],
        'alert-triangle': [
          ['path', { d: 'm21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z' }],
          ['path', { d: 'M12 9v4' }],
          ['path', { d: 'M12 17h.01' }]
        ],
        'alert-octagon': [
          ['polygon', { points: '7.86 2 16.14 2 22 7.86 22 16.14 16.14 22 7.86 22 2 16.14 2 7.86 7.86 2' }],
          ['line', { x1: '12', y1: '8', x2: '12', y2: '12' }],
          ['line', { x1: '12', y1: '16', x2: '12.01', y2: '16' }]
        ],
        'chevron-right': [
          ['path', { d: 'm9 18 6-6-6-6' }]
        ]
      };

      function createSvgIcon(name, size) {
        const px = String(size || 16);
        const svg = document.createElementNS(SVG_NS, 'svg');
        svg.setAttribute('width', px);
        svg.setAttribute('height', px);
        svg.setAttribute('viewBox', '0 0 24 24');
        svg.setAttribute('fill', 'none');
        svg.setAttribute('stroke', 'currentColor');
        svg.setAttribute('stroke-width', '2');
        svg.setAttribute('stroke-linecap', 'round');
        svg.setAttribute('stroke-linejoin', 'round');
        svg.setAttribute('aria-hidden', 'true');
        const shapes = ICON_DEFS[name] || [];
        for (let i = 0; i < shapes.length; i += 1) {
          const tag = shapes[i][0];
          const attrs = shapes[i][1];
          const child = document.createElementNS(SVG_NS, tag);
          const keys = Object.keys(attrs);
          for (let k = 0; k < keys.length; k += 1) {
            child.setAttribute(keys[k], attrs[keys[k]]);
          }
          svg.appendChild(child);
        }
        return svg;
      }

      const metaToken = document.querySelector('meta[name="usbat-token"]');
      const CSRF_TOKEN = metaToken ? metaToken.getAttribute('content') || '' : '';

      // Scrub any residual query string from address bar cleanly on load.
      try {
        if (window.location.search) {
          window.history.replaceState(null, '', window.location.pathname);
        }
      } catch (_) {}

      const state = {
        usbs: [],
        activePath: '',
        manualPath: '',
        busy: false,
        guardLive: true,
        knownMounts: new Set(),
        firstPollDone: false,
        statusByPath: Object.create(null), // 'safe' | 'virus' | 'unprotected'
        scanEpochByPath: Object.create(null),
        lastRawResponse: null,
        defaultCopyHint: '',
        autostartSupported: true,
        pollInFlight: false,
        pollTimerId: null,
        heartbeatTimerId: null,
        shutdownDone: false,
        shutdownConfirmTimerId: null,
        consecutivePollErrors: 0,
        disconnectedBanner: false,
        disconnectToastActive: false,
        activeThreatAlert: false,
        hasActionResult: false,
        toastTimerId: null
      };

      const el = {
        guardToggleBtn: document.getElementById('guardToggleBtn'),
        guardDot: document.getElementById('guardDot'),
        guardText: document.getElementById('guardText'),
        themeBtn: document.getElementById('themeBtn'),
        shutdownBtn: document.getElementById('shutdownBtn'),
        shutdownConfirmGroup: document.getElementById('shutdownConfirmGroup'),
        shutdownConfirmBtn: document.getElementById('shutdownConfirmBtn'),
        shutdownCancelBtn: document.getElementById('shutdownCancelBtn'),
        autostartToggle: document.getElementById('autostartToggle'),
        autostartHint: document.getElementById('autostartHint'),
        toastBanner: document.getElementById('toastBanner'),
        toastIcon: document.getElementById('toastIcon'),
        toastText: document.getElementById('toastText'),
        toastCloseBtn: document.getElementById('toastCloseBtn'),
        refreshUsbBtn: document.getElementById('refreshUsbBtn'),
        usbListContainer: document.getElementById('usbListContainer'),
        btnProtect: document.getElementById('btnProtect'),
        btnClean: document.getElementById('btnClean'),
        btnCopy: document.getElementById('btnCopy'),
        resultCard: document.getElementById('resultCard'),
        resultSpinner: document.getElementById('resultSpinner'),
        resultIcon: document.getElementById('resultIcon'),
        resultHeadline: document.getElementById('resultHeadline'),
        resultDetail: document.getElementById('resultDetail'),
        resultBullets: document.getElementById('resultBullets'),
        manualPathInput: document.getElementById('manualPathInput'),
        applyManualBtn: document.getElementById('applyManualBtn'),
        clearManualBtn: document.getElementById('clearManualBtn'),
        customDestInput: document.getElementById('customDestInput'),
        clearDestBtn: document.getElementById('clearDestBtn'),
        defaultDestHint: document.getElementById('defaultDestHint'),
        loadQuarantineBtn: document.getElementById('loadQuarantineBtn'),
        quarantineList: document.getElementById('quarantineList'),
        selftestRoBtn: document.getElementById('selftestRoBtn'),
        showTechToggle: document.getElementById('showTechToggle'),
        techJsonBox: document.getElementById('techJsonBox')
      };

      function createEl(tag, className, text) {
        const node = document.createElement(tag);
        if (className) node.className = className;
        if (text !== undefined && text !== null) node.textContent = String(text);
        return node;
      }

      // Theme sync (single CSS dark-token block via data-theme="dark")
      const darkMedia = window.matchMedia ? window.matchMedia('(prefers-color-scheme: dark)') : null;
      let userThemeOverride = false;
      function updateThemeButton() {
        const isDark = document.documentElement.getAttribute('data-theme') === 'dark';
        el.themeBtn.setAttribute('aria-pressed', isDark ? 'true' : 'false');
        el.themeBtn.replaceChildren(
          createSvgIcon(isDark ? 'sun' : 'moon', 16),
          createEl('span', '', isDark ? 'Giao diện sáng' : 'Giao diện tối')
        );
      }
      if (!document.documentElement.getAttribute('data-theme')) {
        document.documentElement.setAttribute(
          'data-theme',
          darkMedia && darkMedia.matches ? 'dark' : 'light'
        );
      }
      updateThemeButton();
      if (darkMedia && typeof darkMedia.addEventListener === 'function') {
        darkMedia.addEventListener('change', function (ev) {
          if (!userThemeOverride) {
            document.documentElement.setAttribute('data-theme', ev.matches ? 'dark' : 'light');
            updateThemeButton();
          }
        });
      }

      function formatBytes(bytes) {
        if (typeof bytes !== 'number' || !Number.isFinite(bytes) || bytes < 0) return '';
        const units = ['B', 'KB', 'MB', 'GB', 'TB'];
        let val = bytes;
        let idx = 0;
        while (val >= 1024 && idx < units.length - 1) {
          val /= 1024;
          idx += 1;
        }
        return (idx === 0 ? String(Math.round(val)) : val.toFixed(1)) + ' ' + units[idx];
      }

      function toastIconForTone(tone) {
        if (tone === 'tone-crimson') return 'alert-octagon';
        if (tone === 'tone-amber') return 'alert-triangle';
        return 'check-circle';
      }

      function showToast(message, tone, autoHideMs) {
        if (state.activeThreatAlert && tone !== 'tone-crimson') {
          return;
        }
        if (state.toastTimerId !== null) {
          clearTimeout(state.toastTimerId);
          state.toastTimerId = null;
        }
        const isAlert = tone === 'tone-crimson';
        el.toastBanner.setAttribute('role', isAlert ? 'alert' : 'status');
        el.toastBanner.setAttribute('aria-live', isAlert ? 'assertive' : 'polite');
        el.toastIcon.replaceChildren(createSvgIcon(toastIconForTone(tone), 16));
        el.toastText.textContent = String(message || '');
        el.toastBanner.className = 'toast visible ' + (tone || '');
        if (typeof autoHideMs === 'number' && autoHideMs > 0) {
          state.toastTimerId = setTimeout(function () {
            state.toastTimerId = null;
            hideToast();
          }, autoHideMs);
        }
      }

      function hideToast() {
        if (state.toastTimerId !== null) {
          clearTimeout(state.toastTimerId);
          state.toastTimerId = null;
        }
        state.disconnectToastActive = false;
        el.toastBanner.className = 'toast';
      }

      function setActivePath(nextPath) {
        if (state.activePath !== nextPath) {
          state.activePath = nextPath;
          el.quarantineList.replaceChildren();
        }
      }

      function isManualTarget(path) {
        if (!path || !state.manualPath || path !== state.manualPath) {
          return false;
        }
        return !state.usbs.some(function (u) { return u.mount_path === path; });
      }

      function bumpPathEpoch(path) {
        const next = (state.scanEpochByPath[path] || 0) + 1;
        state.scanEpochByPath[path] = next;
        return next;
      }

      function updateTechBox() {
        const show = el.showTechToggle.checked && state.lastRawResponse !== null;
        if (show) {
          el.techJsonBox.textContent = JSON.stringify(state.lastRawResponse, null, 2);
          el.techJsonBox.className = 'tech-pre visible';
        } else {
          el.techJsonBox.textContent = '';
          el.techJsonBox.className = 'tech-pre';
        }
      }

      function resultIconForTone(tone, targetCount) {
        if (tone === 'tone-emerald') return 'check-circle';
        if (tone === 'tone-amber') return 'alert-triangle';
        if (tone === 'tone-crimson') return 'alert-octagon';
        return targetCount > 0 ? 'shield-check' : 'usb';
      }

      function renderResultCardInternal(tone, headline, detail, bullets, rawPayload, isIdle, targetCount) {
        if (!isIdle) {
          state.hasActionResult = true;
        }
        if (rawPayload !== undefined) {
          state.lastRawResponse = rawPayload;
          updateTechBox();
        }
        el.resultSpinner.className = 'spinner';
        el.resultIcon.style.display = 'inline-flex';
        el.resultIcon.replaceChildren(createSvgIcon(resultIconForTone(tone, targetCount), 20));
        el.resultCard.className = 'result-card' + (tone ? ' ' + tone : '');
        el.resultHeadline.textContent = String(headline || '');
        el.resultDetail.textContent = String(detail || '');
        el.resultDetail.style.display = detail ? 'block' : 'none';

        const list = Array.isArray(bullets) ? bullets.filter(function (x) { return x && String(x).trim().length > 0; }) : [];
        const nodes = list.map(function (line) {
          return createEl('li', '', line);
        });
        el.resultBullets.replaceChildren.apply(el.resultBullets, nodes);
        el.resultBullets.style.display = nodes.length > 0 ? 'flex' : 'none';
      }

      function renderResult(tone, headline, detail, bullets, rawPayload) {
        renderResultCardInternal(tone, headline, detail, bullets, rawPayload, false, 1);
      }

      function syncIdleResultCard(targetCount) {
        if (state.busy || state.shutdownDone || state.hasActionResult) {
          return;
        }
        if (targetCount > 0) {
          renderResultCardInternal(
            '',
            'Sẵn sàng bảo vệ USB của bạn',
            'Chọn ổ USB ở trên rồi bấm 1 trong 3 nút để bắt đầu.',
            [],
            undefined,
            true,
            targetCount
          );
        } else {
          renderResultCardInternal(
            '',
            'Đang chờ bạn cắm USB...',
            'Khi USB xuất hiện phía trên, chỉ cần bấm 1 trong 3 nút là xong.',
            [],
            undefined,
            true,
            0
          );
        }
      }

      function renderWorking(headline, detail) {
        state.hasActionResult = true;
        el.resultCard.className = 'result-card';
        el.resultIcon.style.display = 'none';
        el.resultSpinner.className = 'spinner active';
        el.resultHeadline.textContent = String(headline || 'Đang xử lý...');
        el.resultDetail.textContent = String(detail || 'Vui lòng không rút USB trong lúc phần mềm đang làm việc.');
        el.resultDetail.style.display = 'block';
        el.resultBullets.replaceChildren();
        el.resultBullets.style.display = 'none';
      }

      function setBusy(busy) {
        state.busy = Boolean(busy);
        const noTarget = !state.activePath || state.shutdownDone;
        el.btnProtect.disabled = state.busy || noTarget;
        el.btnClean.disabled = state.busy || noTarget;
        el.btnCopy.disabled = state.busy || noTarget;
        el.refreshUsbBtn.disabled = state.busy || state.shutdownDone;
        el.loadQuarantineBtn.disabled = state.busy || noTarget;
        el.selftestRoBtn.disabled = state.busy || noTarget;
        el.applyManualBtn.disabled = state.busy || state.shutdownDone;
        el.clearManualBtn.disabled = state.busy || state.shutdownDone;
        el.shutdownBtn.disabled = state.busy || state.shutdownDone;
        el.shutdownConfirmBtn.disabled = state.busy || state.shutdownDone;
        if (state.shutdownDone) {
          el.autostartToggle.disabled = true;
        }
      }

      function updateGuardVisual() {
        if (state.shutdownDone) {
          el.guardToggleBtn.className = 'pill guard-btn';
          el.guardToggleBtn.setAttribute('aria-pressed', 'false');
          el.guardDot.className = 'dot paused';
          el.guardText.textContent = 'Đã tắt';
          return;
        }
        if (state.disconnectedBanner) {
          el.guardToggleBtn.className = 'pill pill-crimson guard-btn';
          el.guardToggleBtn.setAttribute('aria-pressed', String(state.guardLive));
          el.guardDot.className = 'dot error';
          el.guardText.textContent = 'Mất kết nối';
          return;
        }
        if (state.guardLive) {
          el.guardToggleBtn.className = 'pill pill-emerald guard-btn';
          el.guardToggleBtn.setAttribute('aria-pressed', 'true');
          el.guardDot.className = 'dot live';
          el.guardText.textContent = 'Tự quét đang bật';
        } else {
          el.guardToggleBtn.className = 'pill guard-btn';
          el.guardToggleBtn.setAttribute('aria-pressed', 'false');
          el.guardDot.className = 'dot paused';
          el.guardText.textContent = 'Tự quét tạm dừng';
        }
      }

      async function apiFetch(method, path, bodyObj) {
        const headers = {
          'X-USBAT-Token': CSRF_TOKEN
        };
        const init = {
          method: method,
          headers: headers,
          credentials: 'same-origin'
        };
        if (bodyObj !== undefined) {
          headers['Content-Type'] = 'application/json';
          init.body = JSON.stringify(bodyObj);
        }
        const resp = await fetch(path, init);
        const data = await resp.json().catch(function () {
          return { ok: false, error: 'Phản hồi từ máy chủ cục bộ không hợp lệ.' };
        });
        if (!resp.ok || data.ok === false) {
          throw new Error(data.error || ('Lỗi kết nối cục bộ (mã ' + resp.status + ').'));
        }
        return data;
      }

      function badgeForUsb(usb) {
        const st = state.statusByPath[usb.mount_path];
        if (st === 'virus') {
          return { icon: 'alert-octagon', text: 'Có virus', cls: 'pill pill-crimson' };
        }
        if (st === 'safe') {
          return { icon: 'check-circle', text: 'An toàn', cls: 'pill pill-emerald' };
        }
        if (st === 'unprotected') {
          return { icon: 'alert-triangle', text: 'Chưa bảo vệ', cls: 'pill pill-amber' };
        }
        if (usb.sealed) {
          return { icon: 'lock', text: 'Đã niêm phong (chưa quét)', cls: 'pill pill-amber' };
        }
        return { icon: 'alert-triangle', text: 'Chưa bảo vệ', cls: 'pill pill-amber' };
      }

      function renderUsbList() {
        const items = state.usbs.slice();
        if (state.manualPath) {
          const exists = items.some(function (u) { return u.mount_path === state.manualPath; });
          if (!exists) {
            items.push({
              mount_path: state.manualPath,
              label: 'Thư mục đã chọn thủ công',
              filesystem: 'Thủ công',
              total_bytes: null,
              free_bytes: null,
              sealed: false
            });
          }
        }

        if (items.length === 0) {
          const empty = createEl('div', 'empty-usb');
          const iconWrap = createEl('div', 'empty-usb-icon');
          iconWrap.setAttribute('aria-hidden', 'true');
          iconWrap.appendChild(createSvgIcon('usb', 32));
          empty.appendChild(iconWrap);
          empty.appendChild(createEl('p', 'empty-usb-title', 'Cắm USB vào máy — phần mềm sẽ tự nhận ngay'));
          empty.appendChild(createEl('p', 'empty-steps', 'Cắm USB → Quét & Dọn → Chép sạch'));
          empty.appendChild(
            createEl('p', 'empty-usb-sub', 'Hoặc mở mục "Tùy chọn nâng cao" bên dưới để chọn thư mục bất kỳ.')
          );
          el.usbListContainer.replaceChildren(empty);
          syncIdleResultCard(0);
          setBusy(state.busy);
          return;
        }

        const nodes = items.map(function (usb) {
          const isSelected = usb.mount_path === state.activePath;
          const btn = createEl('button', 'usb-item' + (isSelected ? ' selected' : ''));
          btn.type = 'button';
          btn.setAttribute('aria-pressed', isSelected ? 'true' : 'false');

          const info = createEl('div', 'usb-info');
          const title = usb.label && usb.label.trim() ? usb.label.trim() : usb.mount_path;
          info.appendChild(createEl('span', 'usb-name', title));

          const metaRow = createEl('span', 'usb-meta');
          metaRow.appendChild(createEl('span', 'meta-chip meta-chip-path', usb.mount_path));
          if (usb.filesystem) {
            metaRow.appendChild(createEl('span', 'meta-chip meta-chip-nowrap', usb.filesystem));
          }
          if (typeof usb.free_bytes === 'number' && typeof usb.total_bytes === 'number') {
            metaRow.appendChild(
              createEl(
                'span',
                'meta-chip meta-chip-nowrap',
                'Còn trống ' + formatBytes(usb.free_bytes) + ' / ' + formatBytes(usb.total_bytes)
              )
            );
          } else if (typeof usb.total_bytes === 'number') {
            metaRow.appendChild(createEl('span', 'meta-chip meta-chip-nowrap', formatBytes(usb.total_bytes)));
          }
          info.appendChild(metaRow);

          const badgeInfo = badgeForUsb(usb);
          const badge = createEl('span', badgeInfo.cls);
          badge.appendChild(createSvgIcon(badgeInfo.icon, 14));
          badge.appendChild(createEl('span', '', badgeInfo.text));

          btn.appendChild(info);
          btn.appendChild(badge);

          btn.addEventListener('click', function () {
            if (state.busy || state.shutdownDone) return;
            setActivePath(usb.mount_path);
            renderUsbList();
            setBusy(state.busy);
          });

          return btn;
        });

        el.usbListContainer.replaceChildren.apply(el.usbListContainer, nodes);
        syncIdleResultCard(items.length);
        setBusy(state.busy);
      }

      async function silentScanUsb(mountPath, notifyIfBad, fromManualApply, opts) {
        const badgeOnly = Boolean(opts && opts.badgeOnly);
        const myEpoch = bumpPathEpoch(mountPath);
        const allowNonUsb = Boolean(fromManualApply || isManualTarget(mountPath));
        try {
          const payload = { path: mountPath };
          if (allowNonUsb) {
            payload.allow_non_usb = true;
          }
          const data = await apiFetch('POST', '/api/scan', payload);
          if (state.shutdownDone || state.scanEpochByPath[mountPath] !== myEpoch) {
            return true;
          }
          const report = data.report || {};
          const verdict = report.verdict || '';
          if (verdict === 'Clean') {
            state.statusByPath[mountPath] = report.manifest_present ? 'safe' : 'unprotected';
            if (!badgeOnly) {
              if (notifyIfBad) {
                if (!state.activeThreatAlert) {
                  showToast('Đã kiểm tra USB ' + mountPath + ': không phát hiện mã độc.', 'tone-emerald', 3500);
                }
              } else if (fromManualApply) {
                if (!state.activeThreatAlert) {
                  showToast('Đã chọn mục tiêu: ' + mountPath, 'tone-emerald', 3500);
                }
              }
            }
          } else if (verdict === 'Infected' || verdict === 'Suspicious' || verdict === 'Tampered') {
            state.statusByPath[mountPath] = 'virus';
            if (!badgeOnly) {
              state.activeThreatAlert = true;
              const count = Array.isArray(report.findings) ? report.findings.length : 0;
              showToast(
                'Phát hiện dấu hiệu nguy hiểm trên ' + mountPath + ' (' + count + ' mục). Bấm "Quét & Làm sạch" để xử lý ngay.',
                'tone-crimson',
                0
              );
              renderResult(
                'tone-crimson',
                'Phát hiện tệp nguy hiểm trên USB',
                'Hãy bấm nút "Quét & Làm sạch" để dọn virus và mở lại các thư mục bị ẩn.',
                ['Tìm thấy ' + count + ' dấu hiệu bất thường trên ' + mountPath + '.'],
                data
              );
            }
          }
          renderUsbList();
          return true;
        } catch (err) {
          if (!badgeOnly && state.scanEpochByPath[mountPath] === myEpoch) {
            if (fromManualApply) {
              showToast('Đường dẫn không hợp lệ hoặc bị chặn: ' + err.message, 'tone-crimson', 0);
            } else if (notifyIfBad && !state.activeThreatAlert) {
              showToast(
                'Không thể tự kiểm tra USB ' + mountPath + ': ' + (err && err.message ? err.message : 'Lỗi máy chủ cục bộ.'),
                'tone-amber',
                5000
              );
            }
          }
          return false;
        }
      }

      async function pollUsbs(isAuto) {
        if (state.shutdownDone) return;
        if (isAuto && !state.guardLive) return;
        if (state.pollInFlight) return;
        state.pollInFlight = true;
        try {
          const data = await apiFetch('GET', '/api/usbs');
          if (state.shutdownDone) return;

          if (state.consecutivePollErrors >= 3 || state.disconnectedBanner) {
            state.disconnectedBanner = false;
            updateGuardVisual();
            if (state.disconnectToastActive) {
              hideToast();
            }
          }
          state.consecutivePollErrors = 0;

          const usbs = Array.isArray(data.usbs) ? data.usbs : [];
          const nextSet = new Set(usbs.map(function (u) { return u.mount_path; }));
          const newlyAdded = usbs.filter(function (u) { return !state.knownMounts.has(u.mount_path); });

          state.usbs = usbs;
          state.knownMounts = nextSet;

          // Keep active selection valid; auto-select first detected USB when none selected.
          const stillPresent = usbs.some(function (u) { return u.mount_path === state.activePath; })
            || (state.manualPath && state.activePath === state.manualPath);
          if (!stillPresent) {
            setActivePath(usbs.length > 0 ? usbs[0].mount_path : state.manualPath);
          } else if (!state.activePath && usbs.length > 0) {
            setActivePath(usbs[0].mount_path);
          }

          renderUsbList();

          if (!state.firstPollDone) {
            state.firstPollDone = true;
            for (let i = 0; i < usbs.length; i += 1) {
              silentScanUsb(usbs[i].mount_path, false, false);
            }
          } else if (newlyAdded.length > 0) {
            const firstNew = newlyAdded[0];
            setActivePath(firstNew.mount_path);
            renderUsbList();
            if (!state.activeThreatAlert) {
              showToast('Đã nhận USB mới: ' + (firstNew.label || firstNew.mount_path) + ' — đang tự kiểm tra an toàn...', 'tone-emerald', 0);
            }
            for (let i = 0; i < newlyAdded.length; i += 1) {
              silentScanUsb(newlyAdded[i].mount_path, true, false);
            }
          }
        } catch (err) {
          if (state.shutdownDone) return;
          state.consecutivePollErrors += 1;
          if (state.consecutivePollErrors >= 3) {
            state.disconnectedBanner = true;
            updateGuardVisual();
            if (!state.activeThreatAlert) {
              state.disconnectToastActive = true;
              showToast(
                'Mất kết nối tới máy chủ cục bộ USB An Toàn. Ứng dụng có thể đã bị đóng — hãy mở lại để tiếp tục.',
                'tone-crimson',
                0
              );
            }
          } else if (!isAuto && !state.activeThreatAlert) {
            showToast('Không thể làm mới danh sách USB: ' + err.message, 'tone-amber', 4000);
          }
        } finally {
          state.pollInFlight = false;
        }
      }

      function scheduleNextPoll() {
        if (state.shutdownDone) return;
        if (state.pollTimerId !== null) {
          clearTimeout(state.pollTimerId);
        }
        state.pollTimerId = setTimeout(async function () {
          state.pollTimerId = null;
          await pollUsbs(true);
          scheduleNextPoll();
        }, 2500);
      }

      function scheduleNextHeartbeat() {
        if (state.shutdownDone) return;
        if (state.heartbeatTimerId !== null) {
          clearTimeout(state.heartbeatTimerId);
        }
        state.heartbeatTimerId = setTimeout(async function () {
          state.heartbeatTimerId = null;
          if (state.shutdownDone) return;
          try {
            await apiFetch('POST', '/api/heartbeat', {});
          } catch (_) {
            // Poll error counter handles persistent disconnect alerts.
          }
          scheduleNextHeartbeat();
        }, 10000);
      }

      async function loadAutostart() {
        try {
          const data = await apiFetch('GET', '/api/autostart');
          const st = data.status || {};
          state.autostartSupported = st.supported !== false;
          const isEnabled = Boolean(st.enabled);
          el.autostartToggle.checked = isEnabled;
          el.autostartToggle.setAttribute('aria-checked', String(isEnabled));
          el.autostartToggle.disabled = !state.autostartSupported;
          el.autostartHint.textContent = isEnabled
            ? 'Đang bật (tự quét khi cắm USB)'
            : (state.autostartSupported ? 'Đang tắt' : 'Không hỗ trợ trên môi trường này');
        } catch (_) {
          el.autostartToggle.disabled = true;
          el.autostartHint.textContent = 'Không kiểm tra được';
        }
      }

      async function toggleAutostart() {
        const want = Boolean(el.autostartToggle.checked);
        el.autostartToggle.disabled = true;
        el.autostartHint.textContent = 'Đang cập nhật...';
        try {
          const data = await apiFetch('POST', '/api/autostart', { enabled: want });
          const st = data.status || {};
          const isEnabled = Boolean(st.enabled);
          el.autostartToggle.checked = isEnabled;
          el.autostartToggle.setAttribute('aria-checked', String(isEnabled));
          el.autostartHint.textContent = isEnabled ? 'Đang bật (tự quét khi cắm USB)' : 'Đang tắt';
          showToast(
            st.detail_vi || (isEnabled ? 'Đã bật tự chạy khi khởi động máy.' : 'Đã tắt tự chạy khi khởi động máy.'),
            'tone-emerald',
            4000
          );
        } catch (err) {
          el.autostartToggle.checked = !want;
          el.autostartToggle.setAttribute('aria-checked', String(!want));
          el.autostartHint.textContent = !want ? 'Đang bật (tự quét khi cắm USB)' : 'Đang tắt';
          showToast('Không thể đổi cài đặt tự chạy: ' + err.message, 'tone-crimson', 0);
        } finally {
          el.autostartToggle.disabled = !state.autostartSupported;
        }
      }

      function requireTargetPath() {
        if (!state.activePath) {
          showToast('Chưa có ổ USB nào được chọn. Hãy cắm USB hoặc chọn thư mục trong Tùy chọn nâng cao.', 'tone-amber', 4000);
          return '';
        }
        return state.activePath;
      }

      function buildTargetPayload(target, extra) {
        const obj = Object.assign({ path: target }, extra || {});
        if (isManualTarget(target)) {
          obj.allow_non_usb = true;
        }
        return obj;
      }

      // Action 1: Bảo vệ USB này
      async function runOneClickProtect() {
        const target = requireTargetPath();
        if (!target) return;
        state.activeThreatAlert = false;
        hideToast();
        bumpPathEpoch(target);
        setBusy(true);
        renderWorking('Đang kiểm tra và bảo vệ USB...', 'Phần mềm đang tự động dọn mối nguy hiểm (nếu có) và bật lớp bảo vệ cho tài liệu của bạn.');
        try {
          const data = await apiFetch('POST', '/api/oneclick-protect', buildTargetPayload(target));
          const r = data.report || {};
          const bullets = [];
          if (typeof r.files_protected === 'number') {
            bullets.push('Số tài liệu đang được bảo vệ: ' + r.files_protected + ' tệp.');
          }
          if (r.threats_cleaned > 0) {
            bullets.push('Đã tự động dọn sạch ' + r.threats_cleaned + ' mối nguy hiểm vào Kho Cách Ly.');
          }
          if (r.unhidden_count > 0) {
            bullets.push('Đã hiện lại ' + r.unhidden_count + ' thư mục/tệp từng bị virus ẩn.');
          }
          const isOk = r.status === 'PROTECTED' || r.status === 'CLEANED_AND_PROTECTED';
          state.statusByPath[target] = isOk ? 'safe' : 'virus';
          bumpPathEpoch(target);
          renderResult(
            isOk ? 'tone-emerald' : 'tone-amber',
            r.headline_vi || (isOk ? 'USB của bạn đã được bảo vệ an toàn' : 'USB cần kiểm tra thêm'),
            r.detail_vi || '',
            bullets,
            data
          );
          await pollUsbs(false);
        } catch (err) {
          if (state.shutdownDone) return;
          renderResult('tone-crimson', 'Không thể bảo vệ USB', err.message, [], { error: err.message });
        } finally {
          setBusy(false);
        }
      }

      // Action 2: Quét & Làm sạch
      async function runOneClickClean() {
        const target = requireTargetPath();
        if (!target) return;
        state.activeThreatAlert = false;
        hideToast();
        bumpPathEpoch(target);
        setBusy(true);
        renderWorking('Đang quét virus và làm sạch USB...', 'Phần mềm đang kiểm tra toàn bộ tệp và khôi phục các thư mục bị ẩn.');
        try {
          const data = await apiFetch('POST', '/api/oneclick-clean', buildTargetPayload(target));
          if (state.shutdownDone) return;
          const r = data.report || {};
          const bullets = [];
          if (Array.isArray(r.friendly_findings)) {
            for (let i = 0; i < r.friendly_findings.length; i += 1) {
              bullets.push(r.friendly_findings[i]);
            }
          }
          if (r.threats_cleaned > 0) {
            bullets.push('Đã cách ly an toàn ' + r.threats_cleaned + ' tệp nguy hiểm (có thể xem lại trong Tùy chọn nâng cao).');
          }
          if (r.unhidden_count > 0) {
            bullets.push('Đã mở hiện lại ' + r.unhidden_count + ' tệp/thư mục bị ẩn.');
          }
          let tone = 'tone-emerald';
          if (r.status === 'STILL_NEEDS_ATTENTION') {
            tone = 'tone-amber';
            state.statusByPath[target] = 'virus';
          } else {
            const scanObj = r.scan || {};
            const hasVerifiedSeal = Boolean(scanObj.manifest_present) && scanObj.manifest_signature_valid === true;
            state.statusByPath[target] = hasVerifiedSeal ? 'safe' : 'unprotected';
          }
          bumpPathEpoch(target);
          renderResult(
            tone,
            r.headline_vi || 'Đã hoàn tất quét & làm sạch USB',
            r.detail_vi || '',
            bullets,
            data
          );
          renderUsbList();
        } catch (err) {
          if (state.shutdownDone) return;
          renderResult('tone-crimson', 'Quét & làm sạch thất bại', err.message, [], { error: err.message });
        } finally {
          setBusy(false);
        }
      }

      // Action 3: Lấy tài liệu sạch
      async function runOneClickCopy() {
        const target = requireTargetPath();
        if (!target) return;
        state.activeThreatAlert = false;
        hideToast();
        setBusy(true);
        renderWorking('Đang chép tài liệu sạch về máy...', 'Tệp nguy hiểm sẽ bị chặn và tài liệu văn phòng có mã ẩn sẽ được làm sạch tự động.');
        try {
          const customDest = (el.customDestInput.value || '').trim();
          const extra = { open_folder: true };
          if (customDest) {
            extra.dest_dir = customDest;
          }
          const data = await apiFetch('POST', '/api/oneclick-copy', buildTargetPayload(target, extra));
          if (state.shutdownDone) return;
          const r = data.report || {};
          const copiedCount = Number(r.copied_count || 0);
          const disarmedCount = Number(r.disarmed_count || 0);
          const totalSafe = copiedCount + disarmedCount;
          const bullets = [];
          bullets.push('Đã chép an toàn: ' + totalSafe + ' tài liệu.');
          if (disarmedCount > 0) {
            bullets.push('Đã tự làm sạch mã ẩn trong ' + disarmedCount + ' tệp Office.');
          }
          if (r.blocked_count > 0) {
            bullets.push('Đã chặn ' + r.blocked_count + ' tệp nguy hiểm không cho vào máy.');
          }
          if (r.dest_dir) {
            bullets.push('Nơi lưu tài liệu: ' + r.dest_dir);
          }
          if (r.folder_opened) {
            bullets.push('Thư mục chứa tài liệu sạch đã được mở sẵn trên màn hình.');
          }
          const tone = r.blocked_count > 0 && totalSafe === 0 ? 'tone-amber' : 'tone-emerald';
          renderResult(
            tone,
            r.headline_vi || 'Đã lấy tài liệu sạch về máy',
            r.detail_vi || '',
            bullets,
            data
          );
        } catch (err) {
          if (state.shutdownDone) return;
          renderResult('tone-crimson', 'Không thể lấy tài liệu sạch', err.message, [], { error: err.message });
        } finally {
          setBusy(false);
        }
      }

      // Advanced: Load Quarantine & Restore (Inline 2-step confirmation)
      async function loadQuarantine(explicitTarget, opts) {
        const target = (typeof explicitTarget === 'string' && explicitTarget) ? explicitTarget : requireTargetPath();
        if (!target) return;
        const preserveTechJson = Boolean(opts && opts.preserveTechJson);
        const keepBusy = Boolean(opts && opts.keepBusy);
        if (!keepBusy) {
          setBusy(true);
        }
        try {
          const data = await apiFetch('POST', '/api/quarantine', buildTargetPayload(target));
          if (state.shutdownDone) return;
          const items = Array.isArray(data.items) ? data.items : [];
          if (items.length === 0) {
            el.quarantineList.replaceChildren(
              createEl('div', 'q-meta', 'Kho Cách Ly hiện đang trống — chưa có tệp nào bị cách ly trên USB này.')
            );
          } else {
            const nodes = items.map(function (item) {
              const row = createEl('div', 'q-item');
              const left = createEl('div', 'q-info');
              const itemName = item.suggested_restore_name || item.quarantine_name;
              left.appendChild(createEl('div', 'mono', itemName));
              left.appendChild(
                createEl('div', 'q-meta', formatBytes(item.size_bytes) + ' · ' + (item.modified_utc || ''))
              );

              const actions = createEl('div', 'q-actions');
              const restoreBtn = createEl('button', 'btn btn-danger', 'Khôi phục');
              restoreBtn.type = 'button';

              const confirmBox = createEl('div', 'confirm-inline is-hidden');
              confirmBox.setAttribute('role', 'group');
              confirmBox.setAttribute('aria-label', 'Xác nhận khôi phục ' + itemName);
              const confirmBtn = createEl('button', 'btn btn-danger', 'Xác nhận khôi phục');
              confirmBtn.type = 'button';
              const cancelBtn = createEl('button', 'btn btn-ghost', 'Hủy');
              cancelBtn.type = 'button';
              confirmBox.appendChild(confirmBtn);
              confirmBox.appendChild(cancelBtn);

              let revertTimer = null;
              function resetRestoreConfirm(restoreFocus) {
                if (revertTimer !== null) {
                  clearTimeout(revertTimer);
                  revertTimer = null;
                }
                const hadFocus = confirmBox.contains(document.activeElement);
                confirmBox.classList.add('is-hidden');
                restoreBtn.classList.remove('is-hidden');
                if ((restoreFocus === true || (restoreFocus === 'if-focused' && hadFocus)) && !restoreBtn.disabled) {
                  restoreBtn.focus();
                }
              }

              restoreBtn.addEventListener('click', function () {
                if (state.busy || state.shutdownDone) return;
                restoreBtn.classList.add('is-hidden');
                confirmBox.classList.remove('is-hidden');
                cancelBtn.focus();
                if (revertTimer !== null) clearTimeout(revertTimer);
                revertTimer = setTimeout(function () { resetRestoreConfirm('if-focused'); }, 6000);
              });

              confirmBox.addEventListener('keydown', function (ev) {
                if (ev.key === 'Escape') {
                  ev.preventDefault();
                  ev.stopPropagation();
                  resetRestoreConfirm(true);
                }
              });

              cancelBtn.addEventListener('click', function () { resetRestoreConfirm(true); });
              confirmBtn.addEventListener('click', function () {
                resetRestoreConfirm(false);
                executeRestoreQuarantinedItem(target, item.quarantine_name);
              });

              actions.appendChild(restoreBtn);
              actions.appendChild(confirmBox);
              row.appendChild(left);
              row.appendChild(actions);
              return row;
            });
            el.quarantineList.replaceChildren.apply(el.quarantineList, nodes);
          }
          if (!preserveTechJson) {
            state.lastRawResponse = data;
            updateTechBox();
          }
        } catch (err) {
          if (state.shutdownDone) return;
          showToast('Không đọc được Kho Cách Ly: ' + (err && err.message ? err.message : 'Lỗi máy chủ cục bộ.'), 'tone-amber', 4500);
        } finally {
          if (!keepBusy) {
            setBusy(false);
          }
        }
      }

      async function executeRestoreQuarantinedItem(target, qName) {
        if (state.busy || state.shutdownDone) return;
        bumpPathEpoch(target);
        setBusy(true);
        try {
          const data = await apiFetch(
            'POST',
            '/api/restore',
            buildTargetPayload(target, { quarantine_name: qName })
          );
          if (state.shutdownDone) return;
          const r = data.report || {};
          renderResult(
            'tone-emerald',
            'Đã khôi phục tệp từ Kho Cách Ly',
            r.detail_vi || ('Tệp đã được đưa lại về: ' + (r.restored_to || '')),
            [],
            data
          );
          await loadQuarantine(target, { preserveTechJson: true, keepBusy: true });
          await silentScanUsb(target, false, false, { badgeOnly: true });
        } catch (err) {
          if (state.shutdownDone) return;
          showToast('Khôi phục thất bại: ' + (err && err.message ? err.message : 'Lỗi máy chủ cục bộ.'), 'tone-crimson', 0);
        } finally {
          setBusy(false);
          if (!state.shutdownDone && (!document.activeElement || document.activeElement === document.body) && !el.loadQuarantineBtn.disabled) {
            el.loadQuarantineBtn.focus();
          }
        }
      }

      // Advanced: Hardware Read-Only Self-Test
      async function runSelftestRo() {
        const target = requireTargetPath();
        if (!target) return;
        setBusy(true);
        renderWorking('Đang kiểm tra khóa chống ghi cứng...', 'Kiểm tra xem USB có công tắc hoặc chế độ chỉ đọc phần cứng hay không.');
        try {
          const data = await apiFetch('POST', '/api/selftest-ro', buildTargetPayload(target));
          if (state.shutdownDone) return;
          const r = data.report || {};
          const isRo = Boolean(r.is_hardware_readonly);
          renderResult(
            isRo ? 'tone-emerald' : 'tone-amber',
            isRo ? 'USB đang ở chế độ chống ghi cứng (Read-Only)' : 'USB hiện cho phép ghi bình thường',
            r.detail_vi || '',
            [],
            data
          );
        } catch (err) {
          if (state.shutdownDone) return;
          renderResult('tone-crimson', 'Không kiểm tra được chế độ chống ghi', err.message, [], { error: err.message });
        } finally {
          setBusy(false);
        }
      }

      async function initHealth() {
        try {
          const data = await apiFetch('GET', '/api/health');
          if (data.default_safe_copy_dir) {
            state.defaultCopyHint = data.default_safe_copy_dir;
            const baseFolder = String(data.default_safe_copy_dir).replace(/[/\\][^/\\]+$/, '');
            if (baseFolder) {
              el.defaultDestHint.textContent =
                'Thư mục gốc mặc định: ' + baseFolder + ' (tự tạo thư mục con theo ngày giờ khi chép).';
            }
          }
        } catch (_) {}
      }

      function hideShutdownConfirm(restoreFocus) {
        if (state.shutdownConfirmTimerId !== null) {
          clearTimeout(state.shutdownConfirmTimerId);
          state.shutdownConfirmTimerId = null;
        }
        const hadFocus = el.shutdownConfirmGroup.contains(document.activeElement);
        el.shutdownConfirmGroup.classList.add('is-hidden');
        el.shutdownBtn.classList.remove('is-hidden');
        if ((restoreFocus === true || (restoreFocus === 'if-focused' && hadFocus)) && !el.shutdownBtn.disabled && !state.shutdownDone) {
          el.shutdownBtn.focus();
        }
      }

      function showShutdownConfirm() {
        if (state.busy || state.shutdownDone) return;
        el.shutdownBtn.classList.add('is-hidden');
        el.shutdownConfirmGroup.classList.remove('is-hidden');
        el.shutdownCancelBtn.focus();
        if (state.shutdownConfirmTimerId !== null) {
          clearTimeout(state.shutdownConfirmTimerId);
        }
        state.shutdownConfirmTimerId = setTimeout(function () { hideShutdownConfirm('if-focused'); }, 6000);
      }

      async function executeShutdown() {
        if (state.busy || state.shutdownDone) return;
        hideShutdownConfirm(false);
        setBusy(true);
        try {
          await apiFetch('POST', '/api/shutdown', {});
          state.shutdownDone = true;
          if (state.pollTimerId !== null) {
            clearTimeout(state.pollTimerId);
            state.pollTimerId = null;
          }
          if (state.heartbeatTimerId !== null) {
            clearTimeout(state.heartbeatTimerId);
            state.heartbeatTimerId = null;
          }
          updateGuardVisual();
          setBusy(false);
          renderResult('tone-emerald', 'Đã đóng ứng dụng an toàn', 'Bạn có thể đóng tab trình duyệt này.', []);
        } catch (err) {
          const msg = err && err.message ? err.message : 'Lỗi kết nối cục bộ.';
          showToast('Không thể tắt ứng dụng: ' + msg, 'tone-amber', 4000);
          setBusy(false);
        }
      }

      // Event wiring
      el.guardToggleBtn.addEventListener('click', function () {
        if (state.shutdownDone) return;
        state.guardLive = !state.guardLive;
        updateGuardVisual();
        if (state.guardLive) {
          pollUsbs(false);
        }
      });

      el.themeBtn.addEventListener('click', function () {
        userThemeOverride = true;
        const root = document.documentElement;
        const cur = root.getAttribute('data-theme');
        root.setAttribute('data-theme', cur === 'dark' ? 'light' : 'dark');
        updateThemeButton();
      });

      el.shutdownBtn.addEventListener('click', showShutdownConfirm);
      el.shutdownCancelBtn.addEventListener('click', function () { hideShutdownConfirm(true); });
      el.shutdownConfirmBtn.addEventListener('click', executeShutdown);
      el.shutdownConfirmGroup.addEventListener('keydown', function (ev) {
        if (ev.key === 'Escape') {
          ev.preventDefault();
          ev.stopPropagation();
          hideShutdownConfirm(true);
        }
      });
      document.addEventListener('keydown', function (ev) {
        if (ev.key === 'Escape' && !el.shutdownConfirmGroup.classList.contains('is-hidden')) {
          ev.preventDefault();
          hideShutdownConfirm(true);
        }
      });

      el.autostartToggle.addEventListener('change', toggleAutostart);
      el.toastCloseBtn.addEventListener('click', function () {
        state.activeThreatAlert = false;
        hideToast();
      });
      el.refreshUsbBtn.addEventListener('click', function () { pollUsbs(false); });

      el.btnProtect.addEventListener('click', runOneClickProtect);
      el.btnClean.addEventListener('click', runOneClickClean);
      el.btnCopy.addEventListener('click', runOneClickCopy);

      el.applyManualBtn.addEventListener('click', async function () {
        if (state.busy || state.shutdownDone) return;
        const val = (el.manualPathInput.value || '').trim();
        if (!val) {
          showToast('Vui lòng nhập đường dẫn thư mục hoặc ổ USB.', 'tone-amber', 4000);
          return;
        }
        state.activeThreatAlert = false;
        const prevManual = state.manualPath;
        const prevActive = state.activePath;
        state.manualPath = val;
        setActivePath(val);
        renderUsbList();
        setBusy(true);
        let ok = false;
        try {
          ok = await silentScanUsb(val, false, true);
        } finally {
          if (!ok) {
            state.manualPath = prevManual;
            const prevStillValid = prevActive && (
              state.usbs.some(function (u) { return u.mount_path === prevActive; })
              || (prevManual && prevActive === prevManual)
            );
            setActivePath(prevStillValid ? prevActive : (state.usbs.length > 0 ? state.usbs[0].mount_path : (prevManual || '')));
          }
          setBusy(false);
          if (!ok) {
            renderUsbList();
          }
        }
      });

      el.clearManualBtn.addEventListener('click', function () {
        if (state.busy || state.shutdownDone) return;
        const prevManual = state.manualPath;
        el.manualPathInput.value = '';
        state.manualPath = '';
        if (prevManual) {
          bumpPathEpoch(prevManual);
        }
        const fallback = state.usbs.length > 0 ? state.usbs[0].mount_path : '';
        setActivePath(fallback);
        renderUsbList();
        showToast('Đã bỏ chọn đường dẫn thủ công.', 'tone-emerald', 3000);
      });

      el.manualPathInput.addEventListener('keydown', function (ev) {
        if (ev.key === 'Enter') {
          ev.preventDefault();
          el.applyManualBtn.click();
        }
      });

      el.clearDestBtn.addEventListener('click', function () {
        el.customDestInput.value = '';
        showToast('Đã khôi phục thư mục lưu mặc định trên Desktop.', 'tone-emerald', 3000);
      });

      el.loadQuarantineBtn.addEventListener('click', function () { loadQuarantine(); });
      el.selftestRoBtn.addEventListener('click', runSelftestRo);
      el.showTechToggle.addEventListener('change', updateTechBox);

      // Boot
      updateGuardVisual();
      Promise.all([initHealth(), loadAutostart()]).then(function () {
        pollUsbs(false).then(function () {
          scheduleNextPoll();
        });
        scheduleNextHeartbeat();
      });
    })();
  </script>
</body>
</html>
"##;

/// Render the self-contained dashboard HTML injecting the ephemeral CSRF token,
/// per-response CSP script nonce, and tool version string.
pub fn render_dashboard_html(csrf_token: &str, csp_nonce: &str, tool_version: &str) -> String {
    DASHBOARD_HTML_TEMPLATE
        .replace("__USBAT_CSRF_TOKEN__", csrf_token)
        .replace("__USBAT_CSP_NONCE__", csp_nonce)
        .replace("__USBAT_TOOL_VERSION__", tool_version)
}
