//! 100% Offline Embedded Ultra-Simple 1-Click Local Web UI for **USB An Toàn v3.3**.
//!
//! Design goals (`CONTRACT_V331.md`):
//! - Single centered column (`max-width: 680px`), calm light/dark neutral slate palette, readable in 3 seconds.
//! - Top bar: brand + version + Live Auto-Guard pill + 1 Autostart toggle (`Tự chạy khi bật máy`).
//! - USB Picker Card: auto-detected USB drives with plain Vietnamese badges (`✅ An toàn`, `🔴 Có virus`, `🟡 Chưa bảo vệ`, `🔒 Đã niêm phong (chưa quét)`).
//! - Exactly 3 large, everyday-Vietnamese 1-click action buttons (`Bảo vệ USB này`, `Quét & Làm sạch`, `Lấy tài liệu sạch`).
//! - 1 Plain-Vietnamese Result Card (no SHA-256 hex, no Ed25519 jargon, no raw ThreatKind enum names).
//! - Collapsed `<details>` drawer (`⚙️ Tùy chọn nâng cao`, closed by default) for manual path, Quarantine & Restore,
//!   Hardware Read-Only Self-Test, custom Safe-Copy destination, and raw technical detail toggle.
//!
//! Security guarantees:
//! - Zero external network requests (no CDNs, fonts, scripts, or external URLs).
//! - Zero DOM-XSS sinks (strictly `document.createElement` + `.textContent` + `.replaceChildren`).
//! - HttpOnly `usbat_session` cookie + CSRF token via `X-USBAT-Token` header + per-response CSP script nonce.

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
      --ink-muted: #667085;

      --accent: #2563eb;
      --accent-hover: #1d4ed8;
      --accent-soft: #eff6ff;
      --accent-border: #bfdbfe;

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
      --ink-muted: #94a3b8;

      --accent: #3b82f6;
      --accent-hover: #60a5fa;
      --accent-soft: #172540;
      --accent-border: #274472;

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
      outline: 2.5px solid var(--accent);
      outline-offset: 2px;
    }

    .switch-input:focus-visible + .switch-track {
      outline: 2.5px solid var(--accent);
      outline-offset: 2px;
    }

    .mono {
      font-family: var(--font-mono);
      font-size: 12.5px;
      word-break: break-all;
    }

    .app-container {
      max-width: 680px;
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
    }

    .brand-icon {
      width: 36px;
      height: 36px;
      border-radius: 10px;
      background: var(--accent-soft);
      border: 1px solid var(--accent-border);
      color: var(--accent);
      display: grid;
      place-items: center;
      flex-shrink: 0;
    }

    .brand-title {
      margin: 0;
      font-size: 16px;
      font-weight: 700;
      letter-spacing: -0.015em;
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

    .guard-btn {
      cursor: pointer;
      font-family: inherit;
      padding: 5px 10px;
      transition: opacity 120ms ease;
    }

    .guard-btn:hover {
      opacity: 0.88;
    }

    .dot {
      width: 8px;
      height: 8px;
      border-radius: 50%;
      background: var(--emerald);
      display: inline-block;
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
      padding: 10px 14px;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius-md);
      box-shadow: var(--shadow-xs);
    }

    .switch-label-wrap {
      display: flex;
      align-items: center;
      gap: 10px;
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
      opacity: 0.5;
    }

    .switch-hint {
      font-size: 12px;
      color: var(--ink-muted);
    }

    /* Toast Notice */
    .toast {
      display: none;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      padding: 10px 14px;
      border-radius: var(--radius-md);
      border: 1px solid var(--border);
      background: var(--surface);
      font-size: 13.5px;
      font-weight: 500;
    }

    .toast.visible {
      display: flex;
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
      transition: border-color 140ms ease, background-color 140ms ease, box-shadow 140ms ease;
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
      gap: 2px;
      min-width: 0;
      flex: 1 1 200px;
    }

    .usb-name {
      font-size: 15px;
      font-weight: 700;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }

    .usb-meta {
      font-size: 12.5px;
      color: var(--ink-muted);
      word-break: break-word;
    }

    .empty-usb {
      padding: 22px 14px;
      border-radius: var(--radius-md);
      border: 1.5px dashed var(--border-strong);
      background: var(--canvas);
      text-align: center;
    }

    .empty-usb-title {
      margin: 0;
      font-size: 15px;
      font-weight: 600;
      color: var(--ink);
    }

    .empty-usb-sub {
      margin: 5px 0 0;
      font-size: 12.5px;
      color: var(--ink-muted);
    }

    /* 3 Large 1-Click Action Buttons */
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
      min-height: 98px;
      padding: 14px 12px;
      border-radius: var(--radius-md);
      border: 1.5px solid var(--border-strong);
      background: var(--surface);
      color: var(--ink);
      font-family: inherit;
      cursor: pointer;
      box-shadow: var(--shadow-xs);
      transition: transform 100ms ease, background-color 140ms ease, border-color 140ms ease, box-shadow 140ms ease;
    }

    .action-btn:hover:not(:disabled) {
      transform: translateY(-1px);
      box-shadow: var(--shadow-sm);
    }

    .action-btn:active:not(:disabled) {
      transform: translateY(0);
    }

    .action-btn:disabled {
      opacity: 0.52;
      cursor: not-allowed;
      transform: none;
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
      color: rgba(255, 255, 255, 0.86);
    }

    .action-btn-clean {
      background: var(--surface);
      border-color: var(--amber-border);
      color: var(--ink);
    }

    .action-btn-clean:hover:not(:disabled) {
      background: var(--amber-bg);
    }

    .action-btn-copy {
      background: var(--surface);
      border-color: var(--emerald-border);
      color: var(--ink);
    }

    .action-btn-copy:hover:not(:disabled) {
      background: var(--emerald-bg);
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
    }

    .result-bullets {
      margin: 10px 0 0;
      padding-left: 20px;
      display: flex;
      flex-direction: column;
      gap: 4px;
      font-size: 13.5px;
      color: var(--ink);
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
      padding: 13px 16px;
      font-size: 14px;
      font-weight: 700;
      color: var(--ink-secondary);
      display: flex;
      align-items: center;
      justify-content: space-between;
      user-select: none;
    }

    details.advanced-drawer > summary::-webkit-details-marker {
      display: none;
    }

    details.advanced-drawer > summary:hover {
      background: var(--surface-muted);
      color: var(--ink);
    }

    .drawer-chevron {
      font-size: 12px;
      color: var(--ink-muted);
      transition: transform 160ms ease;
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
      padding: 8px 10px;
      border-radius: var(--radius-sm);
      border: 1px solid var(--border-strong);
      background: var(--canvas);
      color: var(--ink);
      font-family: inherit;
      font-size: 13px;
    }

    .input:focus {
      border-color: var(--accent);
    }

    /* Small utility buttons */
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
      font-size: 12.5px;
      font-weight: 600;
      cursor: pointer;
      white-space: nowrap;
      transition: background-color 120ms ease;
    }

    .btn:hover:not(:disabled) {
      background: var(--surface-muted);
    }

    .btn:disabled {
      opacity: 0.55;
      cursor: not-allowed;
    }

    .btn-ghost {
      padding: 5px 9px;
      font-size: 12px;
      border-color: var(--border);
    }

    .btn-danger {
      background: var(--crimson-bg);
      border-color: var(--crimson-border);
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
      gap: 8px;
      font-size: 13px;
      color: var(--ink-secondary);
      cursor: pointer;
      user-select: none;
    }

    .footer-note {
      text-align: center;
      font-size: 12px;
      color: var(--ink-muted);
      padding-top: 2px;
    }
  </style>
</head>
<body>
  <div class="app-container">
    <!-- Top Header Bar -->
    <header class="topbar">
      <div class="brand">
        <div class="brand-icon" aria-hidden="true">
          <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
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
        <button id="themeBtn" type="button" class="btn btn-ghost" title="Đổi giao diện Sáng / Tối">Sáng/Tối</button>
        <button id="shutdownBtn" type="button" class="btn btn-ghost" title="Đóng ứng dụng cục bộ an toàn">Tắt</button>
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
      <span id="toastText"></span>
      <button id="toastCloseBtn" type="button" class="btn btn-ghost">Đóng</button>
    </div>

    <!-- USB Picker Card -->
    <section class="card" aria-label="Chọn ổ USB">
      <div class="card-head">
        <h2 class="card-title">1. Chọn ổ USB</h2>
        <button id="refreshUsbBtn" type="button" class="btn btn-ghost">Làm mới</button>
      </div>
      <div class="card-body">
        <div id="usbListContainer" class="usb-list"></div>
      </div>
    </section>

    <!-- 3 Large Plain-Vietnamese 1-Click Action Buttons -->
    <section aria-label="Thao tác 1 chạm">
      <div class="actions-grid">
        <button id="btnProtect" type="button" class="action-btn action-btn-protect">
          <span class="action-title">🛡 Bảo vệ USB này</span>
          <span class="action-sub">Tự dọn virus &amp; khóa bảo vệ</span>
        </button>
        <button id="btnClean" type="button" class="action-btn action-btn-clean">
          <span class="action-title">🧹 Quét &amp; Làm sạch</span>
          <span class="action-sub">Tìm virus &amp; hiện lại tệp ẩn</span>
        </button>
        <button id="btnCopy" type="button" class="action-btn action-btn-copy">
          <span class="action-title">📂 Lấy tài liệu sạch</span>
          <span class="action-sub">Chép về máy &amp; tự mở thư mục</span>
        </button>
      </div>
    </section>

    <!-- Plain-Vietnamese Result Card -->
    <section id="resultCard" class="result-card" aria-live="polite">
      <div class="result-head">
        <span id="resultSpinner" class="spinner" aria-hidden="true"></span>
        <h2 id="resultHeadline" class="result-headline">Sẵn sàng bảo vệ USB của bạn</h2>
      </div>
      <p id="resultDetail" class="result-detail">Chọn ổ USB ở trên rồi bấm 1 trong 3 nút để bắt đầu.</p>
      <ul id="resultBullets" class="result-bullets"></ul>
    </section>

    <!-- Collapsed Advanced Drawer (CLOSED by default) -->
    <details id="advancedDrawer" class="advanced-drawer">
      <summary>
        <span>⚙️ Tùy chọn nâng cao</span>
        <span class="drawer-chevron" aria-hidden="true">▸</span>
      </summary>
      <div class="drawer-body">
        <!-- Manual USB / Folder Path -->
        <div class="adv-section">
          <h3 class="adv-title">Chọn đường dẫn USB / thư mục thủ công</h3>
          <div class="row">
            <input id="manualPathInput" class="input mono" type="text" placeholder="Ví dụ: E:\ hoặc /Volumes/USB hoặc /media/user/USB">
            <button id="applyManualBtn" type="button" class="btn">Chọn đường dẫn</button>
            <button id="clearManualBtn" type="button" class="btn btn-ghost">Bỏ chọn</button>
          </div>
        </div>

        <div class="adv-divider"></div>

        <!-- Custom Safe-Copy Destination -->
        <div class="adv-section">
          <h3 class="adv-title">Thư mục lưu tài liệu sạch tùy chỉnh (để trống sẽ tự lưu lên Desktop)</h3>
          <div class="row">
            <input id="customDestInput" class="input mono" type="text" placeholder="Mặc định: Desktop/USBAnToan_TaiLieuSach/...">
            <button id="clearDestBtn" type="button" class="btn btn-ghost">Dùng mặc định</button>
          </div>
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

      // Theme sync (single CSS dark-token block via data-theme="dark")
      const darkMedia = window.matchMedia ? window.matchMedia('(prefers-color-scheme: dark)') : null;
      let userThemeOverride = false;
      if (!document.documentElement.getAttribute('data-theme') && darkMedia && darkMedia.matches) {
        document.documentElement.setAttribute('data-theme', 'dark');
      }
      if (darkMedia && typeof darkMedia.addEventListener === 'function') {
        darkMedia.addEventListener('change', function (ev) {
          if (!userThemeOverride) {
            document.documentElement.setAttribute('data-theme', ev.matches ? 'dark' : 'light');
          }
        });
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
        consecutivePollErrors: 0,
        disconnectedBanner: false,
        toastTimerId: null
      };

      const el = {
        guardToggleBtn: document.getElementById('guardToggleBtn'),
        guardDot: document.getElementById('guardDot'),
        guardText: document.getElementById('guardText'),
        themeBtn: document.getElementById('themeBtn'),
        shutdownBtn: document.getElementById('shutdownBtn'),
        autostartToggle: document.getElementById('autostartToggle'),
        autostartHint: document.getElementById('autostartHint'),
        toastBanner: document.getElementById('toastBanner'),
        toastText: document.getElementById('toastText'),
        toastCloseBtn: document.getElementById('toastCloseBtn'),
        refreshUsbBtn: document.getElementById('refreshUsbBtn'),
        usbListContainer: document.getElementById('usbListContainer'),
        btnProtect: document.getElementById('btnProtect'),
        btnClean: document.getElementById('btnClean'),
        btnCopy: document.getElementById('btnCopy'),
        resultCard: document.getElementById('resultCard'),
        resultSpinner: document.getElementById('resultSpinner'),
        resultHeadline: document.getElementById('resultHeadline'),
        resultDetail: document.getElementById('resultDetail'),
        resultBullets: document.getElementById('resultBullets'),
        manualPathInput: document.getElementById('manualPathInput'),
        applyManualBtn: document.getElementById('applyManualBtn'),
        clearManualBtn: document.getElementById('clearManualBtn'),
        customDestInput: document.getElementById('customDestInput'),
        clearDestBtn: document.getElementById('clearDestBtn'),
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

      function showToast(message, tone, autoHideMs) {
        if (state.toastTimerId !== null) {
          clearTimeout(state.toastTimerId);
          state.toastTimerId = null;
        }
        const isAlert = tone === 'tone-crimson';
        el.toastBanner.setAttribute('role', isAlert ? 'alert' : 'status');
        el.toastBanner.setAttribute('aria-live', isAlert ? 'assertive' : 'polite');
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

      function renderResult(tone, headline, detail, bullets, rawPayload) {
        if (rawPayload !== undefined) {
          state.lastRawResponse = rawPayload;
          updateTechBox();
        }
        el.resultSpinner.className = 'spinner';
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

      function renderWorking(headline, detail) {
        el.resultCard.className = 'result-card';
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
          return { text: '🔴 Có virus', cls: 'pill pill-crimson' };
        }
        if (st === 'safe') {
          return { text: '✅ An toàn', cls: 'pill pill-emerald' };
        }
        if (st === 'unprotected') {
          return { text: '🟡 Chưa bảo vệ', cls: 'pill pill-amber' };
        }
        if (usb.sealed) {
          return { text: '🔒 Đã niêm phong (chưa quét)', cls: 'pill pill-amber' };
        }
        return { text: '🟡 Chưa bảo vệ', cls: 'pill pill-amber' };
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
          empty.appendChild(createEl('p', 'empty-usb-title', 'Cắm USB vào máy — phần mềm sẽ tự nhận ngay'));
          empty.appendChild(
            createEl('p', 'empty-usb-sub', 'Hoặc mở mục "Tùy chọn nâng cao" bên dưới để chọn thư mục bất kỳ.')
          );
          el.usbListContainer.replaceChildren(empty);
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

          const metaParts = [usb.mount_path];
          if (usb.filesystem) metaParts.push(usb.filesystem);
          if (typeof usb.free_bytes === 'number' && typeof usb.total_bytes === 'number') {
            metaParts.push('Còn trống ' + formatBytes(usb.free_bytes) + ' / ' + formatBytes(usb.total_bytes));
          } else if (typeof usb.total_bytes === 'number') {
            metaParts.push(formatBytes(usb.total_bytes));
          }
          info.appendChild(createEl('span', 'usb-meta', metaParts.join(' · ')));

          const badgeInfo = badgeForUsb(usb);
          const badge = createEl('span', badgeInfo.cls, badgeInfo.text);

          btn.appendChild(info);
          btn.appendChild(badge);

          btn.addEventListener('click', function () {
            setActivePath(usb.mount_path);
            renderUsbList();
            setBusy(state.busy);
          });

          return btn;
        });

        el.usbListContainer.replaceChildren.apply(el.usbListContainer, nodes);
        setBusy(state.busy);
      }

      async function silentScanUsb(mountPath, notifyIfBad, fromManualApply) {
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
            if (notifyIfBad) {
              showToast('Đã kiểm tra USB ' + mountPath + ': không phát hiện mã độc.', 'tone-emerald', 3500);
            } else if (fromManualApply) {
              showToast('Đã chọn mục tiêu: ' + mountPath, 'tone-emerald', 3500);
            }
          } else if (verdict === 'Infected' || verdict === 'Suspicious' || verdict === 'Tampered') {
            state.statusByPath[mountPath] = 'virus';
            if (notifyIfBad || fromManualApply) {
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
          if (fromManualApply && state.scanEpochByPath[mountPath] === myEpoch) {
            showToast('Đường dẫn không hợp lệ hoặc bị chặn: ' + err.message, 'tone-crimson', 0);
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
            hideToast();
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
            showToast('Đã nhận USB mới: ' + (firstNew.label || firstNew.mount_path) + ' — đang tự kiểm tra an toàn...', 'tone-emerald', 0);
            for (let i = 0; i < newlyAdded.length; i += 1) {
              silentScanUsb(newlyAdded[i].mount_path, true, false);
            }
          }
        } catch (err) {
          state.consecutivePollErrors += 1;
          if (state.consecutivePollErrors >= 3) {
            state.disconnectedBanner = true;
            updateGuardVisual();
            showToast(
              'Mất kết nối tới máy chủ cục bộ USB An Toàn. Ứng dụng có thể đã bị đóng — hãy mở lại để tiếp tục.',
              'tone-crimson',
              0
            );
          } else if (!isAuto) {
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
          renderResult('tone-crimson', 'Không thể bảo vệ USB', err.message, [], { error: err.message });
        } finally {
          setBusy(false);
        }
      }

      // Action 2: Quét & Làm sạch
      async function runOneClickClean() {
        const target = requireTargetPath();
        if (!target) return;
        hideToast();
        bumpPathEpoch(target);
        setBusy(true);
        renderWorking('Đang quét virus và làm sạch USB...', 'Phần mềm đang kiểm tra toàn bộ tệp và khôi phục các thư mục bị ẩn.');
        try {
          const data = await apiFetch('POST', '/api/oneclick-clean', buildTargetPayload(target));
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
          renderResult('tone-crimson', 'Quét & làm sạch thất bại', err.message, [], { error: err.message });
        } finally {
          setBusy(false);
        }
      }

      // Action 3: Lấy tài liệu sạch
      async function runOneClickCopy() {
        const target = requireTargetPath();
        if (!target) return;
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
          renderResult('tone-crimson', 'Không thể lấy tài liệu sạch', err.message, [], { error: err.message });
        } finally {
          setBusy(false);
        }
      }

      // Advanced: Load Quarantine & Restore
      async function loadQuarantine() {
        const target = requireTargetPath();
        if (!target) return;
        setBusy(true);
        try {
          const data = await apiFetch('POST', '/api/quarantine', buildTargetPayload(target));
          const items = Array.isArray(data.items) ? data.items : [];
          if (items.length === 0) {
            el.quarantineList.replaceChildren(
              createEl('div', 'q-meta', 'Kho Cách Ly hiện đang trống — chưa có tệp nào bị cách ly trên USB này.')
            );
          } else {
            const nodes = items.map(function (item) {
              const row = createEl('div', 'q-item');
              const left = createEl('div');
              left.appendChild(createEl('div', 'mono', item.suggested_restore_name || item.quarantine_name));
              left.appendChild(
                createEl('div', 'q-meta', formatBytes(item.size_bytes) + ' · ' + (item.modified_utc || ''))
              );
              const restoreBtn = createEl('button', 'btn btn-danger', 'Khôi phục');
              restoreBtn.type = 'button';
              restoreBtn.addEventListener('click', function () {
                restoreQuarantinedItem(target, item.quarantine_name, item.suggested_restore_name);
              });
              row.appendChild(left);
              row.appendChild(restoreBtn);
              return row;
            });
            el.quarantineList.replaceChildren.apply(el.quarantineList, nodes);
          }
          state.lastRawResponse = data;
          updateTechBox();
        } catch (err) {
          showToast('Không đọc được Kho Cách Ly: ' + err.message, 'tone-amber', 4500);
        } finally {
          setBusy(false);
        }
      }

      async function restoreQuarantinedItem(target, qName, displayName) {
        const ok = window.confirm(
          'Bạn có chắc muốn khôi phục tệp "' + (displayName || qName) + '" ra lại USB không? Chỉ khôi phục nếu bạn chắc chắn tệp này an toàn.'
        );
        if (!ok) return;
        bumpPathEpoch(target);
        setBusy(true);
        try {
          const data = await apiFetch(
            'POST',
            '/api/restore',
            buildTargetPayload(target, { quarantine_name: qName })
          );
          const r = data.report || {};
          renderResult(
            'tone-emerald',
            'Đã khôi phục tệp từ Kho Cách Ly',
            r.detail_vi || ('Tệp đã được đưa lại về: ' + (r.restored_to || '')),
            [],
            data
          );
          await loadQuarantine();
        } catch (err) {
          showToast('Khôi phục thất bại: ' + err.message, 'tone-crimson', 0);
        } finally {
          setBusy(false);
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
            el.customDestInput.placeholder = 'Mặc định: ' + data.default_safe_copy_dir;
          }
        } catch (_) {}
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
        if (cur === 'dark') {
          root.setAttribute('data-theme', 'light');
        } else {
          root.setAttribute('data-theme', 'dark');
        }
      });

      el.shutdownBtn.addEventListener('click', async function () {
        if (state.shutdownDone) return;
        if (!window.confirm('Đóng ứng dụng USB An Toàn đang chạy trên máy này?')) return;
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
          showToast('Không thể tắt ứng dụng: ' + err.message, 'tone-amber', 4000);
          setBusy(false);
        }
      });

      el.autostartToggle.addEventListener('change', toggleAutostart);
      el.toastCloseBtn.addEventListener('click', hideToast);
      el.refreshUsbBtn.addEventListener('click', function () { pollUsbs(false); });

      el.btnProtect.addEventListener('click', runOneClickProtect);
      el.btnClean.addEventListener('click', runOneClickClean);
      el.btnCopy.addEventListener('click', runOneClickCopy);

      el.applyManualBtn.addEventListener('click', async function () {
        const val = (el.manualPathInput.value || '').trim();
        if (!val) {
          showToast('Vui lòng nhập đường dẫn thư mục hoặc ổ USB.', 'tone-amber', 4000);
          return;
        }
        const prevManual = state.manualPath;
        const prevActive = state.activePath;
        state.manualPath = val;
        setActivePath(val);
        renderUsbList();
        const ok = await silentScanUsb(val, false, true);
        if (!ok) {
          state.manualPath = prevManual;
          setActivePath(prevActive || (state.usbs.length > 0 ? state.usbs[0].mount_path : ''));
          renderUsbList();
        }
      });

      el.clearManualBtn.addEventListener('click', function () {
        el.manualPathInput.value = '';
        state.manualPath = '';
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

      el.loadQuarantineBtn.addEventListener('click', loadQuarantine);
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
