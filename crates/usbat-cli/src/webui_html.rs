//! 100% Offline Embedded Vietnamese 1-Click Local Security Dashboard for **USB An Toàn v3.2**.
//!
//! Security guarantees:
//! - Zero external network requests (no CDNs, fonts, scripts, or images outside localhost).
//! - Zero DOM-XSS sinks (strictly `document.createElement` + `.textContent` + `.replaceChildren`).
//! - Token passed exclusively via `X-USBAT-Token` header on `/api/*`; URL query token scrubbed via
//!   `history.replaceState` immediately on load.

pub const DASHBOARD_HTML_TEMPLATE: &str = r##"<!DOCTYPE html>
<html lang="vi">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="usbat-token" content="__USBAT_SESSION_TOKEN__">
  <meta name="usbat-version" content="__USBAT_TOOL_VERSION__">
  <title>USB An Toàn v__USBAT_TOOL_VERSION__ — Bảng Điều Khiển 1 Chạm</title>
  <style>
    :root {
      color-scheme: light dark;
      --font-sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
      --font-mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;

      --canvas: #f8f9fb;
      --canvas: oklch(0.985 0.004 250);
      --surface: #ffffff;
      --surface: oklch(1 0 0);
      --surface-muted: #f1f4f8;
      --surface-muted: oklch(0.962 0.006 250);
      --border: #dfe4ec;
      --border: oklch(0.90 0.008 250);
      --border-strong: #c8d1de;
      --border-strong: oklch(0.83 0.012 250);

      --ink: #171c26;
      --ink: oklch(0.20 0.015 255);
      --ink-secondary: #495466;
      --ink-secondary: oklch(0.43 0.018 255);
      --ink-muted: #697589;
      --ink-muted: oklch(0.55 0.016 255);

      --accent: #4338ca;
      --accent: oklch(0.49 0.19 266);
      --accent-hover: #3730a3;
      --accent-hover: oklch(0.43 0.19 266);
      --accent-soft: #eef2ff;
      --accent-soft: oklch(0.95 0.03 266);

      --emerald: #047857;
      --emerald: oklch(0.51 0.13 162);
      --emerald-bg: #ecfdf5;
      --emerald-bg: oklch(0.96 0.035 162);
      --emerald-border: #a7f3d0;
      --emerald-border: oklch(0.86 0.08 162);

      --amber: #b45309;
      --amber: oklch(0.56 0.14 64);
      --amber-bg: #fffbeb;
      --amber-bg: oklch(0.97 0.04 75);
      --amber-border: #fcd34d;
      --amber-border: oklch(0.86 0.10 75);

      --crimson: #b91c1c;
      --crimson: oklch(0.52 0.20 25);
      --crimson-bg: #fef2f2;
      --crimson-bg: oklch(0.96 0.035 25);
      --crimson-border: #fca5a5;
      --crimson-border: oklch(0.84 0.09 25);

      --radius-sm: 6px;
      --radius-md: 10px;
      --radius-lg: 12px;
      --shadow-xs: 0 1px 2px rgba(15, 23, 42, 0.04);
      --shadow-sm: 0 2px 8px rgba(15, 23, 42, 0.05);
    }

    @media (prefers-color-scheme: dark) {
      :root:not([data-theme="light"]) {
        --canvas: #131720;
        --canvas: oklch(0.16 0.01 255);
        --surface: #1b212d;
        --surface: oklch(0.205 0.012 255);
        --surface-muted: #222938;
        --surface-muted: oklch(0.245 0.014 255);
        --border: #2e3748;
        --border: oklch(0.31 0.016 255);
        --border-strong: #3f4b61;
        --border-strong: oklch(0.39 0.018 255);

        --ink: #eef2f7;
        --ink: oklch(0.94 0.006 250);
        --ink-secondary: #b5c0d0;
        --ink-secondary: oklch(0.77 0.012 250);
        --ink-muted: #8b98ad;
        --ink-muted: oklch(0.64 0.014 250);

        --accent: #6366f1;
        --accent: oklch(0.62 0.18 266);
        --accent-hover: #818cf8;
        --accent-hover: oklch(0.69 0.16 266);
        --accent-soft: #1e2242;
        --accent-soft: oklch(0.26 0.05 266);

        --emerald: #34d399;
        --emerald: oklch(0.74 0.14 162);
        --emerald-bg: #0f2922;
        --emerald-bg: oklch(0.23 0.045 162);
        --emerald-border: #1e5947;
        --emerald-border: oklch(0.38 0.09 162);

        --amber: #fbbf24;
        --amber: oklch(0.79 0.15 74);
        --amber-bg: #2e2310;
        --amber-bg: oklch(0.25 0.045 70);
        --amber-border: #6b4e16;
        --amber-border: oklch(0.43 0.10 70);

        --crimson: #f87171;
        --crimson: oklch(0.70 0.18 25);
        --crimson-bg: #321518;
        --crimson-bg: oklch(0.24 0.055 25);
        --crimson-border: #7f292e;
        --crimson-border: oklch(0.42 0.12 25);

        --shadow-xs: 0 1px 2px rgba(0, 0, 0, 0.25);
        --shadow-sm: 0 2px 10px rgba(0, 0, 0, 0.30);
      }
    }

    :root[data-theme="dark"] {
      --canvas: #131720;
      --canvas: oklch(0.16 0.01 255);
      --surface: #1b212d;
      --surface: oklch(0.205 0.012 255);
      --surface-muted: #222938;
      --surface-muted: oklch(0.245 0.014 255);
      --border: #2e3748;
      --border: oklch(0.31 0.016 255);
      --border-strong: #3f4b61;
      --border-strong: oklch(0.39 0.018 255);

      --ink: #eef2f7;
      --ink: oklch(0.94 0.006 250);
      --ink-secondary: #b5c0d0;
      --ink-secondary: oklch(0.77 0.012 250);
      --ink-muted: #8b98ad;
      --ink-muted: oklch(0.64 0.014 250);

      --accent: #6366f1;
      --accent: oklch(0.62 0.18 266);
      --accent-hover: #818cf8;
      --accent-hover: oklch(0.69 0.16 266);
      --accent-soft: #1e2242;
      --accent-soft: oklch(0.26 0.05 266);

      --emerald: #34d399;
      --emerald: oklch(0.74 0.14 162);
      --emerald-bg: #0f2922;
      --emerald-bg: oklch(0.23 0.045 162);
      --emerald-border: #1e5947;
      --emerald-border: oklch(0.38 0.09 162);

      --amber: #fbbf24;
      --amber: oklch(0.79 0.15 74);
      --amber-bg: #2e2310;
      --amber-bg: oklch(0.25 0.045 70);
      --amber-border: #6b4e16;
      --amber-border: oklch(0.43 0.10 70);

      --crimson: #f87171;
      --crimson: oklch(0.70 0.18 25);
      --crimson-bg: #321518;
      --crimson-bg: oklch(0.24 0.055 25);
      --crimson-border: #7f292e;
      --crimson-border: oklch(0.42 0.12 25);

      --shadow-xs: 0 1px 2px rgba(0, 0, 0, 0.25);
      --shadow-sm: 0 2px 10px rgba(0, 0, 0, 0.30);
    }

    *, *::before, *::after {
      box-sizing: border-box;
    }

    body {
      margin: 0;
      font-family: var(--font-sans);
      font-size: 14px;
      line-height: 1.5;
      color: var(--ink);
      background: var(--canvas);
      -webkit-font-smoothing: antialiased;
    }

    .mono {
      font-family: var(--font-mono);
      font-size: 12.5px;
      word-break: break-all;
    }

    .app-shell {
      max-width: 1240px;
      margin: 0 auto;
      padding: 16px 20px 36px;
      display: flex;
      flex-direction: column;
      gap: 16px;
    }

    /* Top Header Bar */
    .topbar {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      flex-wrap: wrap;
      padding: 12px 16px;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius-lg);
      box-shadow: var(--shadow-xs);
    }

    .brand-group {
      display: flex;
      align-items: center;
      gap: 12px;
    }

    .brand-mark {
      width: 34px;
      height: 34px;
      border-radius: 9px;
      background: var(--accent-soft);
      border: 1px solid var(--border);
      display: grid;
      place-items: center;
      color: var(--accent);
      flex-shrink: 0;
    }

    .brand-title-row {
      display: flex;
      align-items: center;
      gap: 8px;
      flex-wrap: wrap;
    }

    .brand-title {
      font-size: 16.5px;
      font-weight: 700;
      letter-spacing: -0.015em;
      margin: 0;
    }

    .brand-sub {
      font-size: 12px;
      color: var(--ink-muted);
      margin: 1px 0 0;
    }

    .topbar-controls {
      display: flex;
      align-items: center;
      gap: 8px;
      flex-wrap: wrap;
    }

    /* Pills & Badges */
    .pill {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      padding: 3px 9px;
      border-radius: 999px;
      font-size: 12px;
      font-weight: 600;
      border: 1px solid var(--border);
      background: var(--surface-muted);
      color: var(--ink-secondary);
      white-space: nowrap;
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

    .pill-accent {
      background: var(--accent-soft);
      border-color: var(--border);
      color: var(--accent);
    }

    .guard-toggle {
      cursor: pointer;
      padding: 6px 12px;
      font-family: inherit;
      transition: border-color 140ms ease, background-color 140ms ease;
    }

    .guard-dot {
      width: 8px;
      height: 8px;
      border-radius: 50%;
      background: var(--emerald);
      display: inline-block;
    }

    .guard-dot.paused {
      background: var(--ink-muted);
    }

    @keyframes soft-pulse {
      0%, 100% { opacity: 1; }
      50% { opacity: 0.4; }
    }

    .guard-dot.live {
      animation: soft-pulse 2.2s ease-in-out infinite;
    }

    /* Alert Toast Banner */
    .alert-banner {
      display: none;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      padding: 11px 14px;
      border-radius: var(--radius-md);
      border: 1px solid var(--border);
      background: var(--surface);
      font-size: 13.5px;
    }

    .alert-banner.visible {
      display: flex;
    }

    .alert-banner.tone-emerald {
      background: var(--emerald-bg);
      border-color: var(--emerald-border);
      color: var(--emerald);
    }

    .alert-banner.tone-amber {
      background: var(--amber-bg);
      border-color: var(--amber-border);
      color: var(--amber);
    }

    .alert-banner.tone-crimson {
      background: var(--crimson-bg);
      border-color: var(--crimson-border);
      color: var(--crimson);
    }

    /* Main 2-Column Layout */
    .workbench {
      display: grid;
      grid-template-columns: 315px minmax(0, 1fr);
      gap: 16px;
      align-items: start;
    }

    @media (max-width: 920px) {
      .workbench {
        grid-template-columns: 1fr;
      }
    }

    .panel {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius-lg);
      box-shadow: var(--shadow-xs);
      overflow: hidden;
    }

    .panel-head {
      padding: 12px 15px;
      border-bottom: 1px solid var(--border);
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
    }

    .panel-title {
      font-size: 13.5px;
      font-weight: 700;
      margin: 0;
      letter-spacing: -0.01em;
    }

    .panel-body {
      padding: 14px 15px;
    }

    /* Buttons & Inputs */
    .btn {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 6px;
      padding: 7px 12px;
      border-radius: var(--radius-sm);
      border: 1px solid var(--border-strong);
      background: var(--surface);
      color: var(--ink);
      font-family: inherit;
      font-size: 13px;
      font-weight: 600;
      cursor: pointer;
      transition: background-color 120ms ease, border-color 120ms ease, opacity 120ms ease;
      white-space: nowrap;
    }

    .btn:hover:not(:disabled) {
      background: var(--surface-muted);
    }

    .btn:disabled {
      opacity: 0.55;
      cursor: not-allowed;
    }

    .btn-sm {
      padding: 5px 10px;
      font-size: 12px;
    }

    .btn-primary {
      background: var(--accent);
      border-color: var(--accent);
      color: #ffffff;
    }

    .btn-primary:hover:not(:disabled) {
      background: var(--accent-hover);
      border-color: var(--accent-hover);
    }

    .btn-danger {
      background: var(--crimson-bg);
      border-color: var(--crimson-border);
      color: var(--crimson);
    }

    .btn-danger:hover:not(:disabled) {
      filter: brightness(0.96);
    }

    .btn-emerald {
      background: var(--emerald-bg);
      border-color: var(--emerald-border);
      color: var(--emerald);
    }

    .btn-amber {
      background: var(--amber-bg);
      border-color: var(--amber-border);
      color: var(--amber);
    }

    .input, .select {
      width: 100%;
      padding: 7px 10px;
      border-radius: var(--radius-sm);
      border: 1px solid var(--border-strong);
      background: var(--canvas);
      color: var(--ink);
      font-family: inherit;
      font-size: 13px;
      outline: none;
      transition: border-color 120ms ease;
    }

    .input:focus, .select:focus {
      border-color: var(--accent);
    }

    .field-label {
      display: block;
      font-size: 12px;
      font-weight: 600;
      color: var(--ink-secondary);
      margin-bottom: 4px;
    }

    /* USB Device List */
    .usb-list {
      display: flex;
      flex-direction: column;
      gap: 8px;
    }

    .usb-card {
      width: 100%;
      text-align: left;
      padding: 10px 12px;
      border-radius: var(--radius-md);
      border: 1px solid var(--border);
      background: var(--canvas);
      color: var(--ink);
      cursor: pointer;
      font-family: inherit;
      display: flex;
      flex-direction: column;
      gap: 5px;
      transition: border-color 120ms ease, background-color 120ms ease;
    }

    .usb-card:hover {
      border-color: var(--border-strong);
    }

    .usb-card.selected {
      border-color: var(--accent);
      background: var(--accent-soft);
    }

    .usb-card-top {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 6px;
    }

    .usb-card-name {
      font-weight: 700;
      font-size: 13.5px;
    }

    .usb-card-meta {
      font-size: 12px;
      color: var(--ink-muted);
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      flex-wrap: wrap;
    }

    .empty-state {
      padding: 16px 12px;
      border-radius: var(--radius-md);
      border: 1px dashed var(--border-strong);
      background: var(--canvas);
      color: var(--ink-secondary);
      font-size: 12.5px;
      text-align: center;
    }

    .divider {
      height: 1px;
      background: var(--border);
      margin: 14px 0;
    }

    .manual-row {
      display: flex;
      gap: 6px;
      margin-top: 6px;
    }

    /* Right Workspace */
    .main-stack {
      display: flex;
      flex-direction: column;
      gap: 14px;
    }

    .target-bar {
      padding: 13px 16px;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius-lg);
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      flex-wrap: wrap;
    }

    .target-info {
      display: flex;
      flex-direction: column;
      gap: 3px;
    }

    .target-kicker {
      font-size: 11.5px;
      font-weight: 600;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      color: var(--ink-muted);
    }

    .target-path-text {
      font-size: 15px;
      font-weight: 700;
    }

    /* 3-Step Numbered Action Rail */
    .step-rail {
      display: grid;
      grid-template-columns: repeat(3, minmax(0, 1fr));
      gap: 12px;
    }

    @media (max-width: 820px) {
      .step-rail {
        grid-template-columns: 1fr;
      }
    }

    .step-card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius-lg);
      padding: 14px;
      display: flex;
      flex-direction: column;
      gap: 10px;
      box-shadow: var(--shadow-xs);
    }

    .step-head {
      display: flex;
      align-items: center;
      gap: 9px;
    }

    .step-num {
      width: 24px;
      height: 24px;
      border-radius: 7px;
      background: var(--surface-muted);
      border: 1px solid var(--border-strong);
      font-size: 12px;
      font-weight: 700;
      display: grid;
      place-items: center;
      color: var(--ink);
      flex-shrink: 0;
    }

    .step-title {
      font-size: 14px;
      font-weight: 700;
      margin: 0;
    }

    .step-desc {
      font-size: 12.5px;
      color: var(--ink-secondary);
      margin: 0;
    }

    .step-actions {
      display: flex;
      flex-direction: column;
      gap: 7px;
      margin-top: auto;
    }

    .step-inline {
      display: flex;
      gap: 6px;
      align-items: center;
    }

    .utility-bar {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      flex-wrap: wrap;
      padding: 10px 14px;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius-md);
    }

    .utility-group {
      display: flex;
      align-items: center;
      gap: 8px;
      flex-wrap: wrap;
    }

    /* Tabs */
    .tabs {
      display: flex;
      gap: 6px;
    }

    .tab-btn {
      padding: 5px 11px;
      border-radius: var(--radius-sm);
      border: 1px solid transparent;
      background: transparent;
      color: var(--ink-secondary);
      font-family: inherit;
      font-size: 12.5px;
      font-weight: 600;
      cursor: pointer;
    }

    .tab-btn.active {
      background: var(--surface-muted);
      border-color: var(--border);
      color: var(--ink);
    }

    /* Diagnostic Output & Threat Cards */
    .kpi-strip {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(145px, 1fr));
      gap: 10px;
      margin-bottom: 12px;
    }

    .kpi-box {
      padding: 10px 12px;
      border-radius: var(--radius-md);
      background: var(--canvas);
      border: 1px solid var(--border);
    }

    .kpi-label {
      font-size: 11.5px;
      color: var(--ink-muted);
      font-weight: 600;
    }

    .kpi-val {
      font-size: 16px;
      font-weight: 700;
      margin-top: 2px;
    }

    .summary-box {
      padding: 11px 13px;
      border-radius: var(--radius-md);
      border: 1px solid var(--border);
      background: var(--canvas);
      margin-bottom: 12px;
      font-size: 13.5px;
    }

    .summary-box.tone-emerald {
      background: var(--emerald-bg);
      border-color: var(--emerald-border);
    }

    .summary-box.tone-amber {
      background: var(--amber-bg);
      border-color: var(--amber-border);
    }

    .summary-box.tone-crimson {
      background: var(--crimson-bg);
      border-color: var(--crimson-border);
    }

    .cards-list {
      display: flex;
      flex-direction: column;
      gap: 8px;
    }

    .threat-card {
      padding: 11px 13px;
      border-radius: var(--radius-md);
      border: 1px solid var(--border);
      background: var(--canvas);
      display: flex;
      flex-direction: column;
      gap: 5px;
    }

    .threat-card.sev-critical {
      border-left: 3px solid var(--crimson);
    }

    .threat-card.sev-high {
      border-left: 3px solid var(--amber);
    }

    .threat-card.sev-medium {
      border-left: 3px solid var(--ink-muted);
    }

    .threat-card.tone-ok {
      border-left: 3px solid var(--emerald);
    }

    .threat-head {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      flex-wrap: wrap;
    }

    .threat-detail {
      font-size: 12.5px;
      color: var(--ink-secondary);
    }

    .quarantine-row {
      padding: 10px 12px;
      border-radius: var(--radius-md);
      border: 1px solid var(--border);
      background: var(--canvas);
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      flex-wrap: wrap;
    }

    .quarantine-info {
      display: flex;
      flex-direction: column;
      gap: 3px;
      min-width: 0;
      flex: 1;
    }

    .checkbox-row {
      display: flex;
      align-items: center;
      gap: 6px;
      font-size: 12px;
      color: var(--ink-secondary);
      cursor: pointer;
    }

    .hidden {
      display: none !important;
    }

    .footer-note {
      font-size: 12px;
      color: var(--ink-muted);
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      flex-wrap: wrap;
      padding: 4px 2px;
    }
  </style>
</head>
<body>
  <div class="app-shell">
    <!-- Top Header -->
    <header class="topbar">
      <div class="brand-group">
        <div class="brand-mark" aria-hidden="true">
          <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round">
            <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
            <path d="m9 12 2 2 4-4"/>
          </svg>
        </div>
        <div>
          <div class="brand-title-row">
            <h1 class="brand-title">USB An Toàn</h1>
            <span class="pill pill-accent" id="versionPill">v__USBAT_TOOL_VERSION__</span>
            <span class="pill" id="platformPill">Đang kết nối cục bộ...</span>
          </div>
          <p class="brand-sub">Lá chắn USB Cá nhân Đa hệ điều hành • Chạy 100% cục bộ (127.0.0.1) • Không cần quyền Admin</p>
        </div>
      </div>

      <div class="topbar-controls">
        <button type="button" class="pill pill-emerald guard-toggle" id="autoGuardToggle" title="Tự động quét chỉ đọc khi phát hiện USB mới cắm">
          <span class="guard-dot live" id="autoGuardDot"></span>
          <span id="autoGuardText">Auto-Guard: Đang giám sát</span>
        </button>
        <button type="button" class="btn btn-sm" id="themeToggle">Giao diện Tối/Sáng</button>
        <button type="button" class="btn btn-sm" id="shutdownBtn" title="Tắt máy chủ cục bộ an toàn">Tắt máy chủ</button>
      </div>
    </header>

    <!-- Live Alert / Status Banner -->
    <div class="alert-banner" id="alertBanner" role="status" aria-live="polite">
      <span id="alertBannerText"></span>
      <button type="button" class="btn btn-sm" id="alertDismissBtn">Đóng</button>
    </div>

    <!-- Main 2-Column Workbench -->
    <div class="workbench">
      <!-- Left Sidebar: USB Discovery & Manual Fallback -->
      <aside class="panel">
        <div class="panel-head">
          <h2 class="panel-title">Ổ USB đã phát hiện</h2>
          <div class="step-inline">
            <span class="pill" id="usbCountPill">0 ổ</span>
            <button type="button" class="btn btn-sm" id="refreshUsbsBtn">Làm mới</button>
          </div>
        </div>
        <div class="panel-body">
          <div class="usb-list" id="usbListContainer"></div>

          <div class="divider"></div>

          <div>
            <label class="field-label" for="manualPathInput">Đường dẫn thủ công (nếu dùng thư mục/VM)</label>
            <div class="manual-row">
              <input type="text" class="input mono" id="manualPathInput" placeholder="E:\ hoặc /Volumes/USB hoặc /media/...">
              <button type="button" class="btn btn-sm" id="applyManualPathBtn">Chọn</button>
            </div>
          </div>
        </div>
      </aside>

      <!-- Right Main Panel -->
      <main class="main-stack">
        <!-- Active Target Status Bar -->
        <section class="target-bar">
          <div class="target-info">
            <span class="target-kicker">Mục tiêu đang chọn</span>
            <span class="target-path-text mono" id="activeTargetPath">Chưa chọn ổ USB</span>
            <span class="brand-sub" id="activeTargetMeta">Cắm USB vào máy (tự phát hiện mỗi 2.5 giây) hoặc nhập đường dẫn bên trái.</span>
          </div>
          <div class="utility-group">
            <span class="pill" id="activeSealPill">Chưa kiểm tra niêm phong</span>
            <span class="pill" id="activeVerdictPill">Sẵn sàng</span>
          </div>
        </section>

        <!-- 3-Step Numbered Action Rail -->
        <section class="step-rail" aria-label="Quy trình bảo vệ USB 3 bước">
          <!-- Step 1: Seal -->
          <div class="step-card">
            <div class="step-head">
              <span class="step-num">1</span>
              <h3 class="step-title">Niêm phong (Seal)</h3>
            </div>
            <p class="step-desc">Ký số Ed25519 toàn bộ tệp gốc trên USB để phát hiện tệp chèn lén hoặc bị sửa đổi.</p>
            <div>
              <label class="field-label" for="sealLabelInput">Nhãn nhận diện USB</label>
              <input type="text" class="input" id="sealLabelInput" value="USB_ANTOAN" maxlength="32">
            </div>
            <div class="step-actions">
              <button type="button" class="btn btn-emerald" id="btnSeal">1. Niêm phong USB</button>
            </div>
          </div>

          <!-- Step 2: Scan & Clean -->
          <div class="step-card">
            <div class="step-head">
              <span class="step-num">2</span>
              <h3 class="step-title">Quét &amp; Cách ly</h3>
            </div>
            <p class="step-desc">Quét sâu mã độc (PE/ELF/Mach-O, .lnk/.url, .zip ẩn, Macro Office, PDF JS, $RECYCLE.BIN) chỉ đọc hoặc cách ly &amp; mở ẩn.</p>
            <div class="step-actions">
              <button type="button" class="btn btn-primary" id="btnScan">2. Quét Virus &amp; Toàn vẹn</button>
              <button type="button" class="btn btn-danger" id="btnClean">3. Cách ly &amp; Mở ẩn</button>
            </div>
          </div>

          <!-- Step 3: Safe-Copy -->
          <div class="step-card">
            <div class="step-head">
              <span class="step-num">3</span>
              <h3 class="step-title">Chép An Toàn (CDR)</h3>
            </div>
            <p class="step-desc">Chép tài liệu về máy sạch, chặn thực thi/shortcut và tự động tước VBA Macro/OLE Office.</p>
            <div>
              <label class="field-label" for="safeCopyDestInput">Thư mục sạch trên máy</label>
              <input type="text" class="input mono" id="safeCopyDestInput" placeholder="~/USBAnToan_SafeCopy">
            </div>
            <div>
              <label class="field-label" for="cdrModeSelect">Chế độ CDR</label>
              <select class="select" id="cdrModeSelect">
                <option value="office" selected>Tước Macro/OLE Office (Khuyến nghị)</option>
                <option value="dangerzone">Dangerzone CLI (nếu đã cài)</option>
                <option value="none">Chỉ chặn mã độc (Không CDR)</option>
              </select>
            </div>
            <label class="checkbox-row">
              <input type="checkbox" id="allowPdfActiveChk">
              <span>Cho phép PDF có script/OpenAction (không khuyến nghị)</span>
            </label>
            <div class="step-actions">
              <button type="button" class="btn btn-primary" id="btnSafeCopy">4. Chép An Toàn về máy</button>
            </div>
          </div>
        </section>

        <!-- Secondary Utility Rail -->
        <section class="utility-bar">
          <div class="utility-group">
            <button type="button" class="btn btn-sm" id="btnSelftestRo">Kiểm tra Chống Ghi Cứng (RO Self-Test)</button>
            <button type="button" class="btn btn-sm" id="btnLoadQuarantine">Mở Kho Cách Ly (.usbat_quarantine)</button>
          </div>
          <span class="brand-sub" id="busyStatusText">Sẵn sàng thực thi</span>
        </section>

        <!-- Results & Quarantine Panel -->
        <section class="panel">
          <div class="panel-head">
            <div class="tabs" role="tablist">
              <button type="button" class="tab-btn active" id="tabDiagnostic" role="tab" aria-selected="true">Kết quả chẩn đoán</button>
              <button type="button" class="tab-btn" id="tabQuarantine" role="tab" aria-selected="false">Kho Cách Ly (0)</button>
            </div>
            <span class="mono brand-sub" id="lastRunTime"></span>
          </div>
          <div class="panel-body">
            <div id="diagnosticPane">
              <div class="empty-state" id="diagnosticEmpty">
                Chọn một ổ USB ở danh sách bên trái rồi nhấn <strong>Quét Virus &amp; Toàn vẹn</strong> để kiểm tra an toàn trước khi mở bất kỳ tệp nào.
              </div>
              <div id="diagnosticContent" class="hidden">
                <div class="kpi-strip" id="kpiStrip"></div>
                <div class="summary-box" id="summaryBox"></div>
                <div class="cards-list" id="findingsContainer"></div>
              </div>
            </div>

            <div id="quarantinePane" class="hidden">
              <div class="summary-box" id="quarantineHintBox">
                Các tệp đáng ngờ sau khi Cách ly được đổi đuôi <span class="mono">.quarantined</span> và gỡ quyền thực thi trong thư mục <span class="mono">.usbat_quarantine</span>. Bạn có thể kiểm tra mã băm SHA-256 và khôi phục tệp nhầm nếu cần.
              </div>
              <div class="cards-list" id="quarantineContainer"></div>
            </div>
          </div>
        </section>
      </main>
    </div>

    <footer class="footer-note">
      <span>Ranh giới bảo mật: Chỉ lắng nghe 127.0.0.1 • Mã phiên 256-bit • Chống DNS Rebinding &amp; CSRF • Không gửi dữ liệu ra ngoài</span>
      <span class="mono" id="footerBind">127.0.0.1</span>
    </footer>
  </div>

  <script>
    (function () {
      'use strict';

      const metaToken = document.querySelector('meta[name="usbat-token"]');
      const urlParams = new URLSearchParams(window.location.search);
      const SESSION_TOKEN = (metaToken && metaToken.content) || urlParams.get('token') || '';

      // Scrub ?token= from the address bar immediately so it never lingers in URL bar/history.
      if (window.location.search && window.history && window.history.replaceState) {
        try {
          window.history.replaceState({}, document.title, window.location.pathname || '/');
        } catch (_) {}
      }

      const state = {
        usbs: [],
        knownPaths: new Set(),
        firstPollDone: false,
        verdictsByPath: new Map(),
        activePath: '',
        autoGuardEnabled: true,
        busy: false,
        activeTab: 'diagnostic',
        quarantineItems: [],
        pendingRestoreName: null,
        pendingRestoreTimer: null,
        serverStopped: false
      };

      const el = {
        platformPill: document.getElementById('platformPill'),
        autoGuardToggle: document.getElementById('autoGuardToggle'),
        autoGuardDot: document.getElementById('autoGuardDot'),
        autoGuardText: document.getElementById('autoGuardText'),
        themeToggle: document.getElementById('themeToggle'),
        shutdownBtn: document.getElementById('shutdownBtn'),
        alertBanner: document.getElementById('alertBanner'),
        alertBannerText: document.getElementById('alertBannerText'),
        alertDismissBtn: document.getElementById('alertDismissBtn'),
        usbCountPill: document.getElementById('usbCountPill'),
        refreshUsbsBtn: document.getElementById('refreshUsbsBtn'),
        usbListContainer: document.getElementById('usbListContainer'),
        manualPathInput: document.getElementById('manualPathInput'),
        applyManualPathBtn: document.getElementById('applyManualPathBtn'),
        activeTargetPath: document.getElementById('activeTargetPath'),
        activeTargetMeta: document.getElementById('activeTargetMeta'),
        activeSealPill: document.getElementById('activeSealPill'),
        activeVerdictPill: document.getElementById('activeVerdictPill'),
        sealLabelInput: document.getElementById('sealLabelInput'),
        btnSeal: document.getElementById('btnSeal'),
        btnScan: document.getElementById('btnScan'),
        btnClean: document.getElementById('btnClean'),
        safeCopyDestInput: document.getElementById('safeCopyDestInput'),
        cdrModeSelect: document.getElementById('cdrModeSelect'),
        allowPdfActiveChk: document.getElementById('allowPdfActiveChk'),
        btnSafeCopy: document.getElementById('btnSafeCopy'),
        btnSelftestRo: document.getElementById('btnSelftestRo'),
        btnLoadQuarantine: document.getElementById('btnLoadQuarantine'),
        busyStatusText: document.getElementById('busyStatusText'),
        tabDiagnostic: document.getElementById('tabDiagnostic'),
        tabQuarantine: document.getElementById('tabQuarantine'),
        lastRunTime: document.getElementById('lastRunTime'),
        diagnosticPane: document.getElementById('diagnosticPane'),
        diagnosticEmpty: document.getElementById('diagnosticEmpty'),
        diagnosticContent: document.getElementById('diagnosticContent'),
        kpiStrip: document.getElementById('kpiStrip'),
        summaryBox: document.getElementById('summaryBox'),
        findingsContainer: document.getElementById('findingsContainer'),
        quarantinePane: document.getElementById('quarantinePane'),
        quarantineContainer: document.getElementById('quarantineContainer'),
        footerBind: document.getElementById('footerBind')
      };

      const KIND_LABELS = {
        ExecutableBinary: 'Tệp thực thi (PE/ELF/Mach-O)',
        MaliciousShortcutLnk: 'Shortcut / Liên kết độc hại (.lnk/.url/.scf)',
        DangerousScript: 'Kịch bản / Container nguy hiểm',
        BidiFilenameSpoof: 'Giả mạo tên tệp Unicode BiDi (RLO)',
        DoubleExtensionSpoof: 'Giả mạo phần mở rộng kép',
        OfficeMacroOrActive: 'Office chứa Macro/VBA/OLE/External Link',
        PdfActiveContent: 'PDF chứa nội dung chủ động (/JS /Launch)',
        ZipBombOrEncrypted: 'Zip Bomb / Zip-Slip hoặc nén đặt mật khẩu',
        HiddenSuspiciousFile: 'Tệp/thư mục bị ẩn đáng ngờ',
        InjectedUnauthorizedFile: 'Tệp lạ chèn ngoài hồ sơ niêm phong',
        ModifiedOrRansomwareFile: 'Tệp bị sửa đổi sai lệch SHA-256',
        DeletedSealedFile: 'Tệp đã niêm phong bị xóa mất',
        TamperedVaultManifest: 'Hồ sơ / chữ ký niêm phong bị giả mạo'
      };

      function createEl(tag, className, text) {
        const node = document.createElement(tag);
        if (className) node.className = className;
        if (text !== undefined && text !== null) node.textContent = String(text);
        return node;
      }

      function formatBytes(bytes) {
        if (typeof bytes !== 'number' || !Number.isFinite(bytes)) return 'N/A';
        const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
        let val = bytes;
        let idx = 0;
        while (val >= 1024 && idx < units.length - 1) {
          val /= 1024;
          idx++;
        }
        return (idx === 0 ? val : val.toFixed(idx >= 3 ? 2 : 1)) + ' ' + units[idx];
      }

      function verdictMeta(verdict) {
        switch (verdict) {
          case 'Clean':
            return { label: 'SẠCH (CLEAN)', pillClass: 'pill pill-emerald', tone: 'tone-emerald' };
          case 'Suspicious':
            return { label: 'NGHI NGỜ (SUSPICIOUS)', pillClass: 'pill pill-amber', tone: 'tone-amber' };
          case 'Infected':
            return { label: 'NHIỄM MÃ ĐỘC (INFECTED)', pillClass: 'pill pill-crimson', tone: 'tone-crimson' };
          case 'Tampered':
            return { label: 'GIẢ MẠO (TAMPERED)', pillClass: 'pill pill-crimson', tone: 'tone-crimson' };
          default:
            return { label: 'Sẵn sàng', pillClass: 'pill', tone: '' };
        }
      }

      function showBanner(text, tone) {
        el.alertBannerText.textContent = text;
        el.alertBanner.className = 'alert-banner visible ' + (tone || '');
      }

      function hideBanner() {
        el.alertBanner.className = 'alert-banner';
      }

      function setBusy(isBusy, label) {
        state.busy = isBusy;
        const buttons = [
          el.btnSeal,
          el.btnScan,
          el.btnClean,
          el.btnSafeCopy,
          el.btnSelftestRo,
          el.btnLoadQuarantine
        ];
        for (const b of buttons) {
          b.disabled = isBusy || state.serverStopped;
        }
        el.busyStatusText.textContent = label || (isBusy ? 'Đang xử lý...' : 'Sẵn sàng thực thi');
      }

      function switchTab(tab) {
        state.activeTab = tab;
        const isDiag = tab === 'diagnostic';
        el.tabDiagnostic.classList.toggle('active', isDiag);
        el.tabDiagnostic.setAttribute('aria-selected', String(isDiag));
        el.tabQuarantine.classList.toggle('active', !isDiag);
        el.tabQuarantine.setAttribute('aria-selected', String(!isDiag));
        el.diagnosticPane.classList.toggle('hidden', !isDiag);
        el.quarantinePane.classList.toggle('hidden', isDiag);
      }

      async function apiRequest(method, path, bodyObj) {
        const headers = {
          'X-USBAT-Token': SESSION_TOKEN
        };
        const opts = { method: method, headers: headers, credentials: 'same-origin' };
        if (bodyObj !== undefined) {
          headers['Content-Type'] = 'application/json';
          opts.body = JSON.stringify(bodyObj);
        }
        const resp = await fetch(path, opts);
        let data = null;
        try {
          data = await resp.json();
        } catch (_) {
          data = { ok: false, error: 'Phản hồi không hợp lệ (HTTP ' + resp.status + ')' };
        }
        if (!resp.ok || (data && data.ok === false)) {
          throw new Error((data && data.error) || ('HTTP ' + resp.status));
        }
        return data;
      }

      function updateActiveHeader() {
        if (!state.activePath) {
          el.activeTargetPath.textContent = 'Chưa chọn ổ USB';
          el.activeTargetMeta.textContent = 'Cắm USB vào máy (tự phát hiện mỗi 2.5 giây) hoặc nhập đường dẫn bên trái.';
          el.activeSealPill.className = 'pill';
          el.activeSealPill.textContent = 'Chưa kiểm tra niêm phong';
          el.activeVerdictPill.className = 'pill';
          el.activeVerdictPill.textContent = 'Sẵn sàng';
          return;
        }

        el.activeTargetPath.textContent = state.activePath;
        const found = state.usbs.find(function (u) { return u.mount_path === state.activePath; });
        if (found) {
          const cap = found.total_bytes != null
            ? (formatBytes(found.free_bytes) + ' trống / ' + formatBytes(found.total_bytes))
            : 'Không rõ dung lượng';
          el.activeTargetMeta.textContent = 'Nhãn: ' + (found.label || 'USB') + ' • Hệ tệp: ' + found.filesystem + ' • ' + cap;
          if (found.sealed) {
            el.activeSealPill.className = 'pill pill-emerald';
            el.activeSealPill.textContent = 'Đã niêm phong Ed25519';
          } else {
            el.activeSealPill.className = 'pill';
            el.activeSealPill.textContent = 'Chưa niêm phong';
          }
        } else {
          el.activeTargetMeta.textContent = 'Đường dẫn tùy chọn / thủ công';
          el.activeSealPill.className = 'pill';
          el.activeSealPill.textContent = 'Đường dẫn thủ công';
        }

        const v = state.verdictsByPath.get(state.activePath);
        const vm = verdictMeta(v);
        el.activeVerdictPill.className = vm.pillClass;
        el.activeVerdictPill.textContent = vm.label;
      }

      function selectTargetPath(path, loadQ) {
        const trimmed = (path || '').trim();
        if (!trimmed) return;
        state.activePath = trimmed;
        el.manualPathInput.value = trimmed;
        renderUsbList();
        updateActiveHeader();
        if (loadQ !== false) {
          refreshQuarantineSilent(trimmed);
        }
      }

      function renderUsbList() {
        el.usbListContainer.replaceChildren();
        el.usbCountPill.textContent = state.usbs.length + ' ổ';

        if (state.usbs.length === 0) {
          const empty = createEl(
            'div',
            'empty-state',
            'Chưa phát hiện ổ USB rời nào. Cắm USB vào máy — Auto-Guard tự nhận diện sau 2.5 giây, hoặc nhập đường dẫn thủ công bên dưới.'
          );
          el.usbListContainer.appendChild(empty);
          return;
        }

        for (const usb of state.usbs) {
          const card = createEl('button', 'usb-card' + (usb.mount_path === state.activePath ? ' selected' : ''));
          card.type = 'button';

          const top = createEl('div', 'usb-card-top');
          top.appendChild(createEl('span', 'usb-card-name', usb.label || 'USB Removable'));
          const v = state.verdictsByPath.get(usb.mount_path);
          if (v) {
            const vm = verdictMeta(v);
            top.appendChild(createEl('span', vm.pillClass, v === 'Clean' ? 'Sạch' : v));
          } else {
            top.appendChild(createEl('span', usb.sealed ? 'pill pill-emerald' : 'pill', usb.sealed ? 'Đã niêm phong' : 'Chưa niêm phong'));
          }
          card.appendChild(top);

          card.appendChild(createEl('div', 'mono', usb.mount_path));

          const meta = createEl('div', 'usb-card-meta');
          meta.appendChild(createEl('span', '', usb.filesystem || 'unknown'));
          if (usb.total_bytes != null) {
            meta.appendChild(createEl('span', '', formatBytes(usb.total_bytes)));
          }
          card.appendChild(meta);

          card.addEventListener('click', function () {
            selectTargetPath(usb.mount_path, true);
          });

          el.usbListContainer.appendChild(card);
        }
      }

      function setDiagnosticKpis(items) {
        el.kpiStrip.replaceChildren();
        for (const item of items) {
          const box = createEl('div', 'kpi-box');
          box.appendChild(createEl('div', 'kpi-label', item.label));
          const val = createEl('div', 'kpi-val' + (item.mono ? ' mono' : ''), item.value);
          box.appendChild(val);
          el.kpiStrip.appendChild(box);
        }
      }

      function renderFindings(findings) {
        el.findingsContainer.replaceChildren();
        if (!findings || findings.length === 0) {
          const okCard = createEl('div', 'threat-card tone-ok');
          okCard.appendChild(createEl('div', 'threat-head', 'Không phát hiện mối đe dọa nào.'));
          okCard.appendChild(createEl('div', 'threat-detail', 'Toàn bộ tệp được kiểm tra không chứa tệp thực thi ẩn, shortcut độc hại, macro Office hay mã hóa giả mạo.'));
          el.findingsContainer.appendChild(okCard);
          return;
        }

        for (const f of findings) {
          const sevLower = (f.severity || 'Medium').toLowerCase();
          const card = createEl('div', 'threat-card sev-' + sevLower);

          const head = createEl('div', 'threat-head');
          const left = createEl('div', 'step-inline');
          const sevClass = f.severity === 'Critical' ? 'pill pill-crimson'
            : f.severity === 'High' ? 'pill pill-amber' : 'pill';
          left.appendChild(createEl('span', sevClass, (f.severity || 'INFO').toUpperCase()));
          left.appendChild(createEl('strong', '', KIND_LABELS[f.kind] || f.kind || 'Phát hiện'));
          head.appendChild(left);

          const right = createEl('div', 'step-inline');
          if (f.detected_magic) {
            right.appendChild(createEl('span', 'pill mono', f.detected_magic));
          }
          if (f.quarantine_recommended) {
            right.appendChild(createEl('span', 'pill pill-crimson', 'Đề xuất cách ly'));
          }
          if (f.disarmable_ooxml) {
            right.appendChild(createEl('span', 'pill pill-amber', 'Tước Macro khi Safe-Copy'));
          }
          head.appendChild(right);

          card.appendChild(head);
          card.appendChild(createEl('div', 'mono', f.relative_path || ''));
          card.appendChild(createEl('div', 'threat-detail', f.detail_vi || ''));
          el.findingsContainer.appendChild(card);
        }
      }

      function renderScanReport(report, isAutoGuard) {
        el.diagnosticEmpty.classList.add('hidden');
        el.diagnosticContent.classList.remove('hidden');
        el.lastRunTime.textContent = report.scanned_at_utc || new Date().toISOString();

        state.verdictsByPath.set(report.mount_path, report.verdict);
        renderUsbList();
        updateActiveHeader();

        const vm = verdictMeta(report.verdict);
        const sigText = report.manifest_signature_valid === true ? 'Hợp lệ (Ed25519)'
          : report.manifest_signature_valid === false ? 'GIẢ MẠO / SAI CHỮ KÝ'
          : (report.manifest_present ? 'Có hồ sơ (chưa đối chiếu khóa)' : 'Chưa niêm phong');

        setDiagnosticKpis([
          { label: 'Kết luận', value: vm.label },
          { label: 'Tệp đã quét', value: String(report.total_files_scanned) },
          { label: 'Mối đe dọa', value: String((report.findings || []).length) },
          { label: 'Niêm phong', value: sigText }
        ]);

        el.summaryBox.className = 'summary-box ' + vm.tone;
        el.summaryBox.textContent = (isAutoGuard ? '[Auto-Guard] ' : '') + (report.summary_vi || '');
        renderFindings(report.findings || []);
        switchTab('diagnostic');
      }

      function renderSealReport(data) {
        const report = data.report;
        el.diagnosticEmpty.classList.add('hidden');
        el.diagnosticContent.classList.remove('hidden');
        el.lastRunTime.textContent = new Date().toISOString();

        const tone = report.sealed ? 'tone-emerald' : 'tone-crimson';
        setDiagnosticKpis([
          { label: 'Trạng thái', value: report.sealed ? 'ĐÃ NIÊM PHONG' : 'TỪ CHỐI NIÊM PHONG' },
          { label: 'Số tệp ký số', value: String(report.files_sealed) },
          { label: 'Tổng dung lượng', value: formatBytes(report.total_bytes) },
          { label: 'Cảnh báo', value: String((report.threats_found || []).length) }
        ]);

        el.summaryBox.className = 'summary-box ' + tone;
        const extraKey = data.newly_created_key ? ' (Đã tự động khởi tạo khóa cá nhân Ed25519 mới).' : '';
        el.summaryBox.textContent = (report.summary_vi || '') + extraKey;

        if (report.threats_found && report.threats_found.length > 0) {
          renderFindings(report.threats_found);
        } else {
          el.findingsContainer.replaceChildren();
          const card = createEl('div', 'threat-card tone-ok');
          card.appendChild(createEl('div', 'threat-head', 'Chữ ký niêm phong Ed25519 đã lưu trên USB'));
          card.appendChild(createEl('div', 'mono', 'Manifest SHA-256: ' + (report.manifest_sha256 || 'N/A')));
          card.appendChild(createEl('div', 'mono', 'Verifying Key: ' + (report.verifying_key_hex || 'N/A')));
          el.findingsContainer.appendChild(card);
        }
        switchTab('diagnostic');
      }

      function renderCleanReport(report) {
        el.diagnosticEmpty.classList.add('hidden');
        el.diagnosticContent.classList.remove('hidden');
        el.lastRunTime.textContent = new Date().toISOString();

        state.verdictsByPath.set(report.mount_path, report.post_scan_verdict);
        renderUsbList();
        updateActiveHeader();

        const vm = verdictMeta(report.post_scan_verdict);
        setDiagnosticKpis([
          { label: 'Đã cách ly', value: String(report.quarantined_count) },
          { label: 'Đã mở ẩn', value: String(report.unhidden_count) },
          { label: 'Hậu kiểm', value: vm.label }
        ]);

        el.summaryBox.className = 'summary-box ' + vm.tone;
        el.summaryBox.textContent = report.summary_vi || '';

        el.findingsContainer.replaceChildren();
        const actions = report.actions || [];
        if (actions.length === 0) {
          const c = createEl('div', 'threat-card tone-ok');
          c.appendChild(createEl('div', 'threat-head', 'Không có tệp nào cần cách ly hoặc mở ẩn.'));
          el.findingsContainer.appendChild(c);
        } else {
          for (const act of actions) {
            const card = createEl('div', 'threat-card ' + (act.action === 'QUARANTINED' ? 'sev-high' : 'tone-ok'));
            const head = createEl('div', 'threat-head');
            head.appendChild(createEl('span', act.action === 'QUARANTINED' ? 'pill pill-amber' : 'pill pill-emerald', act.action));
            head.appendChild(createEl('span', 'mono', act.original_path + (act.destination ? (' -> ' + act.destination) : '')));
            card.appendChild(head);
            card.appendChild(createEl('div', 'threat-detail', act.detail_vi || ''));
            el.findingsContainer.appendChild(card);
          }
        }
        switchTab('diagnostic');
      }

      function renderSafeCopyReport(report) {
        el.diagnosticEmpty.classList.add('hidden');
        el.diagnosticContent.classList.remove('hidden');
        el.lastRunTime.textContent = new Date().toISOString();

        setDiagnosticKpis([
          { label: 'Chép sạch', value: String(report.copied_count) },
          { label: 'Tước Macro/CDR', value: String(report.disarmed_count) },
          { label: 'Đã chặn', value: String(report.blocked_count) }
        ]);

        el.summaryBox.className = 'summary-box ' + (report.blocked_count > 0 ? 'tone-amber' : 'tone-emerald');
        el.summaryBox.textContent = (report.summary_vi || '') + ' Thư mục đích: ' + report.dest_dir;

        el.findingsContainer.replaceChildren();
        const items = report.items || [];
        if (items.length === 0) {
          const c = createEl('div', 'threat-card');
          c.appendChild(createEl('div', 'threat-head', 'Không tìm thấy tệp dữ liệu nào trên USB nguồn.'));
          el.findingsContainer.appendChild(c);
        } else {
          for (const item of items) {
            const isBlocked = item.status === 'BLOCKED';
            const isDisarmed = item.status && item.status.indexOf('DISARMED') === 0;
            const card = createEl('div', 'threat-card ' + (isBlocked ? 'sev-critical' : isDisarmed ? 'sev-high' : 'tone-ok'));
            const head = createEl('div', 'threat-head');
            const pClass = isBlocked ? 'pill pill-crimson' : isDisarmed ? 'pill pill-amber' : 'pill pill-emerald';
            head.appendChild(createEl('span', pClass, item.status));
            head.appendChild(createEl('span', 'mono', item.source_rel + (item.dest_rel ? (' -> ' + item.dest_rel) : '')));
            card.appendChild(head);
            card.appendChild(createEl('div', 'threat-detail', item.detail_vi || ''));
            el.findingsContainer.appendChild(card);
          }
        }
        switchTab('diagnostic');
      }

      function renderRoReport(report) {
        el.diagnosticEmpty.classList.add('hidden');
        el.diagnosticContent.classList.remove('hidden');
        el.lastRunTime.textContent = new Date().toISOString();

        setDiagnosticKpis([
          { label: 'Chống ghi cứng (RO)', value: report.is_hardware_readonly ? 'ĐANG KHÓA RO' : 'CHO PHÉP GHI' },
          { label: 'Đường dẫn', value: report.mount_path, mono: true }
        ]);

        el.summaryBox.className = 'summary-box ' + (report.is_hardware_readonly ? 'tone-emerald' : 'tone-amber');
        el.summaryBox.textContent = report.detail_vi || '';
        el.findingsContainer.replaceChildren();
        switchTab('diagnostic');
      }

      function renderQuarantineList(items) {
        state.quarantineItems = items || [];
        el.tabQuarantine.textContent = 'Kho Cách Ly (' + state.quarantineItems.length + ')';
        el.quarantineContainer.replaceChildren();

        if (state.quarantineItems.length === 0) {
          el.quarantineContainer.appendChild(
            createEl('div', 'empty-state', 'Kho Cách Ly (.usbat_quarantine) hiện đang trống trên ổ đĩa này.')
          );
          return;
        }

        for (const item of state.quarantineItems) {
          const row = createEl('div', 'quarantine-row');
          const info = createEl('div', 'quarantine-info');
          info.appendChild(createEl('div', 'mono', item.quarantine_name));
          info.appendChild(createEl(
            'div',
            'threat-detail',
            'Tên khôi phục dự kiến: ' + item.suggested_restore_name + ' • ' + formatBytes(item.size_bytes) + ' • ' + (item.modified_utc || '')
          ));
          info.appendChild(createEl('div', 'mono threat-detail', 'SHA-256: ' + (item.sha256 || '')));
          row.appendChild(info);

          const isConfirming = state.pendingRestoreName === item.quarantine_name;
          const btn = createEl(
            'button',
            'btn btn-sm ' + (isConfirming ? 'btn-amber' : ''),
            isConfirming ? 'Nhấn lại để xác nhận khôi phục' : 'Khôi phục'
          );
          btn.type = 'button';
          btn.addEventListener('click', function () {
            if (state.pendingRestoreName !== item.quarantine_name) {
              state.pendingRestoreName = item.quarantine_name;
              if (state.pendingRestoreTimer) clearTimeout(state.pendingRestoreTimer);
              state.pendingRestoreTimer = setTimeout(function () {
                state.pendingRestoreName = null;
                renderQuarantineList(state.quarantineItems);
              }, 5000);
              renderQuarantineList(state.quarantineItems);
              return;
            }
            state.pendingRestoreName = null;
            if (state.pendingRestoreTimer) clearTimeout(state.pendingRestoreTimer);
            executeRestore(item.quarantine_name);
          });
          row.appendChild(btn);
          el.quarantineContainer.appendChild(row);
        }
      }

      async function refreshQuarantineSilent(mountPath) {
        if (!mountPath || state.serverStopped) return;
        try {
          const data = await apiRequest('POST', '/api/quarantine', { path: mountPath });
          renderQuarantineList(data.items || []);
        } catch (_) {
          renderQuarantineList([]);
        }
      }

      function requireActivePath() {
        const p = (state.activePath || el.manualPathInput.value || '').trim();
        if (!p) {
          showBanner('Vui lòng chọn một ổ USB ở danh sách bên trái hoặc nhập đường dẫn thủ công trước.', 'tone-amber');
          return null;
        }
        if (p !== state.activePath) {
          selectTargetPath(p, false);
        }
        return p;
      }

      async function executeScan(targetPath, isAutoGuard) {
        if (!targetPath) return;
        setBusy(true, isAutoGuard ? ('Auto-Guard đang quét chỉ đọc ' + targetPath + '...') : 'Đang quét virus & kiểm tra niêm phong...');
        try {
          const data = await apiRequest('POST', '/api/scan', { path: targetPath });
          renderScanReport(data.report, isAutoGuard);
          if (data.report.verdict === 'Clean') {
            showBanner(
              (isAutoGuard ? 'Auto-Guard: USB mới cắm (' + targetPath + ') SẠCH — ' : 'Quét hoàn tất: ') + data.report.summary_vi,
              'tone-emerald'
            );
          } else {
            showBanner(
              (isAutoGuard ? 'CẢNH BÁO AUTO-GUARD (' + targetPath + '): ' : 'Phát hiện rủi ro: ') + data.report.summary_vi,
              data.report.verdict === 'Suspicious' ? 'tone-amber' : 'tone-crimson'
            );
          }
          await refreshQuarantineSilent(targetPath);
        } catch (err) {
          showBanner('Quét USB thất bại: ' + err.message, 'tone-crimson');
        } finally {
          setBusy(false);
        }
      }

      async function executeSeal() {
        const p = requireActivePath();
        if (!p) return;
        const label = (el.sealLabelInput.value || 'USB_ANTOAN').trim() || 'USB_ANTOAN';
        setBusy(true, 'Đang niêm phong Ed25519 cho ' + p + '...');
        try {
          const data = await apiRequest('POST', '/api/seal', { path: p, label: label, force: false });
          renderSealReport(data);
          showBanner(data.report.summary_vi, data.report.sealed ? 'tone-emerald' : 'tone-crimson');
          await pollUsbs(false);
        } catch (err) {
          showBanner('Niêm phong thất bại: ' + err.message, 'tone-crimson');
        } finally {
          setBusy(false);
        }
      }

      async function executeClean() {
        const p = requireActivePath();
        if (!p) return;
        setBusy(true, 'Đang cách ly mã độc & mở ẩn tệp trên ' + p + '...');
        try {
          const data = await apiRequest('POST', '/api/clean', { path: p });
          renderCleanReport(data.report);
          showBanner(data.report.summary_vi, data.report.post_scan_verdict === 'Clean' ? 'tone-emerald' : 'tone-amber');
          await refreshQuarantineSilent(p);
        } catch (err) {
          showBanner('Cách ly thất bại: ' + err.message, 'tone-crimson');
        } finally {
          setBusy(false);
        }
      }

      async function executeSafeCopy() {
        const p = requireActivePath();
        if (!p) return;
        const dest = (el.safeCopyDestInput.value || '').trim();
        if (!dest) {
          showBanner('Vui lòng nhập đường dẫn thư mục đích sạch trên máy tính.', 'tone-amber');
          return;
        }
        setBusy(true, 'Đang Chép An Toàn & giải giáp CDR...');
        try {
          const data = await apiRequest('POST', '/api/safe-copy', {
            source: p,
            dest: dest,
            cdr: el.cdrModeSelect.value,
            allow_pdf_active: Boolean(el.allowPdfActiveChk.checked)
          });
          renderSafeCopyReport(data.report);
          showBanner(data.report.summary_vi, data.report.blocked_count > 0 ? 'tone-amber' : 'tone-emerald');
        } catch (err) {
          showBanner('Chép An Toàn thất bại: ' + err.message, 'tone-crimson');
        } finally {
          setBusy(false);
        }
      }

      async function executeSelftestRo() {
        const p = requireActivePath();
        if (!p) return;
        setBusy(true, 'Đang kiểm thử chống ghi phần cứng/HĐH...');
        try {
          const data = await apiRequest('POST', '/api/selftest-ro', { path: p });
          renderRoReport(data.report);
          showBanner(data.report.detail_vi, data.report.is_hardware_readonly ? 'tone-emerald' : 'tone-amber');
        } catch (err) {
          showBanner('Kiểm thử RO thất bại: ' + err.message, 'tone-crimson');
        } finally {
          setBusy(false);
        }
      }

      async function executeLoadQuarantine() {
        const p = requireActivePath();
        if (!p) return;
        setBusy(true, 'Đang tải Kho Cách Ly...');
        try {
          const data = await apiRequest('POST', '/api/quarantine', { path: p });
          renderQuarantineList(data.items || []);
          switchTab('quarantine');
          showBanner('Đã tải ' + (data.items ? data.items.length : 0) + ' tệp trong Kho Cách Ly của ' + p, 'tone-emerald');
        } catch (err) {
          showBanner('Không thể mở Kho Cách Ly: ' + err.message, 'tone-crimson');
        } finally {
          setBusy(false);
        }
      }

      async function executeRestore(quarantineName) {
        const p = requireActivePath();
        if (!p) return;
        setBusy(true, 'Đang khôi phục ' + quarantineName + '...');
        try {
          const data = await apiRequest('POST', '/api/restore', { path: p, quarantine_name: quarantineName });
          showBanner(data.report.detail_vi || ('Đã khôi phục về ' + data.report.restored_to), 'tone-emerald');
          await refreshQuarantineSilent(p);
        } catch (err) {
          showBanner('Khôi phục thất bại: ' + err.message, 'tone-crimson');
        } finally {
          setBusy(false);
        }
      }

      async function pollUsbs(triggerAutoScan) {
        if (state.serverStopped) return;
        try {
          const data = await apiRequest('GET', '/api/usbs');
          const list = Array.isArray(data.usbs) ? data.usbs : [];
          const newPaths = [];

          for (const usb of list) {
            if (!state.knownPaths.has(usb.mount_path)) {
              newPaths.push(usb.mount_path);
            }
          }

          state.usbs = list;
          state.knownPaths = new Set(list.map(function (u) { return u.mount_path; }));

          if (!state.activePath && list.length > 0) {
            state.activePath = list[0].mount_path;
            el.manualPathInput.value = state.activePath;
            refreshQuarantineSilent(state.activePath);
          }

          renderUsbList();
          updateActiveHeader();

          if (triggerAutoScan && state.autoGuardEnabled && !state.busy && newPaths.length > 0) {
            // Auto-scan newly plugged-in USB read-only (after initial boot OR on first detected USB).
            const target = newPaths[0];
            if (state.firstPollDone || list.length === 1) {
              selectTargetPath(target, false);
              await executeScan(target, true);
            }
          }
          state.firstPollDone = true;
        } catch (_) {
          // Silent retry on next 2.5s tick if transient.
        }
      }

      async function initHealth() {
        try {
          const data = await apiRequest('GET', '/api/health');
          const platMap = { windows: 'Windows', macos: 'macOS', linux: 'Linux' };
          el.platformPill.textContent = (platMap[data.platform] || data.platform || 'Local') + ' • Cục bộ';
          if (data.bind) {
            el.footerBind.textContent = data.bind;
          }
          if (data.default_safe_copy_dir && !el.safeCopyDestInput.value) {
            el.safeCopyDestInput.value = data.default_safe_copy_dir;
          }
        } catch (err) {
          showBanner('Không thể xác thực phiên cục bộ: ' + err.message, 'tone-crimson');
        }
      }

      // Wire events
      el.autoGuardToggle.addEventListener('click', function () {
        state.autoGuardEnabled = !state.autoGuardEnabled;
        el.autoGuardToggle.className = 'pill guard-toggle ' + (state.autoGuardEnabled ? 'pill-emerald' : '');
        el.autoGuardDot.className = 'guard-dot ' + (state.autoGuardEnabled ? 'live' : 'paused');
        el.autoGuardText.textContent = state.autoGuardEnabled ? 'Auto-Guard: Đang giám sát' : 'Auto-Guard: Tạm dừng';
      });

      el.themeToggle.addEventListener('click', function () {
        const root = document.documentElement;
        const cur = root.getAttribute('data-theme');
        if (cur === 'dark') {
          root.setAttribute('data-theme', 'light');
        } else if (cur === 'light') {
          root.setAttribute('data-theme', 'dark');
        } else {
          const prefersDark = window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches;
          root.setAttribute('data-theme', prefersDark ? 'light' : 'dark');
        }
      });

      el.shutdownBtn.addEventListener('click', async function () {
        if (state.serverStopped) return;
        setBusy(true, 'Đang tắt máy chủ cục bộ...');
        try {
          await apiRequest('POST', '/api/shutdown', {});
          state.serverStopped = true;
          showBanner('Máy chủ cục bộ USB An Toàn đã tắt an toàn. Bạn có thể đóng tab trình duyệt này.', 'tone-emerald');
          el.busyStatusText.textContent = 'Đã tắt máy chủ';
        } catch (err) {
          showBanner('Không thể tắt máy chủ: ' + err.message, 'tone-amber');
          setBusy(false);
        }
      });

      el.alertDismissBtn.addEventListener('click', hideBanner);
      el.refreshUsbsBtn.addEventListener('click', function () { pollUsbs(false); });
      el.applyManualPathBtn.addEventListener('click', function () {
        const val = (el.manualPathInput.value || '').trim();
        if (val) {
          selectTargetPath(val, true);
          showBanner('Đã chọn đường dẫn mục tiêu: ' + val, 'tone-emerald');
        }
      });
      el.manualPathInput.addEventListener('keydown', function (ev) {
        if (ev.key === 'Enter') {
          ev.preventDefault();
          el.applyManualPathBtn.click();
        }
      });

      el.btnSeal.addEventListener('click', executeSeal);
      el.btnScan.addEventListener('click', function () {
        const p = requireActivePath();
        if (p) executeScan(p, false);
      });
      el.btnClean.addEventListener('click', executeClean);
      el.btnSafeCopy.addEventListener('click', executeSafeCopy);
      el.btnSelftestRo.addEventListener('click', executeSelftestRo);
      el.btnLoadQuarantine.addEventListener('click', executeLoadQuarantine);

      el.tabDiagnostic.addEventListener('click', function () { switchTab('diagnostic'); });
      el.tabQuarantine.addEventListener('click', function () {
        switchTab('quarantine');
        if (state.activePath) refreshQuarantineSilent(state.activePath);
      });

      // Boot sequence
      initHealth().then(function () {
        pollUsbs(true);
        setInterval(function () {
          pollUsbs(true);
        }, 2500);
      });
    })();
  </script>
</body>
</html>
"##;

/// Render the self-contained dashboard HTML injecting the ephemeral 256-bit hex session token
/// and tool version string. Both inputs are strictly validated/safe ASCII strings.
pub fn render_dashboard_html(session_token: &str, tool_version: &str) -> String {
    DASHBOARD_HTML_TEMPLATE
        .replace("__USBAT_SESSION_TOKEN__", session_token)
        .replace("__USBAT_TOOL_VERSION__", tool_version)
}
