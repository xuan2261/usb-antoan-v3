//! Hardened Loopback-Only Cross-OS 1-Click Local Web UI Server (`usbat-cli ui`) for **USB An Toàn v3.3**.
//!
//! Pure Rust `std::net::TcpListener` HTTP/1.1 server — zero external web framework crates.
//!
//! Security boundary (`ak-security` / `CONTRACT_V331.md`):
//! - Strictly bound to `127.0.0.1:<port>` (never `0.0.0.0`).
//! - Single-use 256-bit `OsRng` bootstrap nonce (`/?boot=<nonce>`, 30s TTL) -> `303 See Other` `/`
//!   setting `HttpOnly; SameSite=Strict; Path=/` session cookie (`usbat_session_<port>`), paired with a
//!   distinct 256-bit `OsRng` CSRF token (`X-USBAT-Token`) and per-response 128-bit `OsRng` CSP nonce.
//! - Browser launched via `0600` temp HTML redirect (`file://...`) so secrets never leak in OS `argv` / `ps`.
//! - Strict `Host` allowlist (`127.0.0.1:<port>` / `localhost:<port>`) on EVERY request (blocks DNS rebinding).
//! - Strict `Origin`, `Sec-Fetch-Site`, `usbat_session_<port>` cookie, and `X-USBAT-Token` checks on all `/api/*`.
//! - Canonical filesystem scope enforcement: mutating USB endpoints require mounted removable USBs
//!   (or `allow_non_usb: true` passing strict OS-root + sensitive-user-dir blocklist).
//! - Total 10s request deadline across header + body reads (`408 Request Timeout`), `16 KiB` header cap (`431`),
//!   `64 KiB` body cap (`413`), bounded concurrency (`16`), and idle auto-shutdown via `/api/heartbeat`.

use std::env;
use std::fs::{self, OpenOptions};
use std::hint::black_box;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use chrono::{SecondsFormat, Utc};
use clap::Args;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use usbat_core::mount::discover_mounted_usbs;
use usbat_core::vault::{
    default_safe_copy_dest_dir, list_quarantine, oneclick_protect, oneclick_safe_copy,
    oneclick_scan_and_clean, restore_from_quarantine, scan_usb, selftest_hardware_ro,
};
use usbat_core::TOOL_VERSION;

use crate::autostart;
use crate::webui_html;
use crate::{resolve_personal_verifying_key, EXIT_ERROR, EXIT_OK};

const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_BODY_BYTES: usize = 64 * 1024;
const SOCKET_TIMEOUT: Duration = Duration::from_secs(5);
const TOTAL_REQUEST_DEADLINE: Duration = Duration::from_secs(10);
const BOOT_NONCE_TTL: Duration = Duration::from_secs(30);
const DEFAULT_IDLE_SHUTDOWN_SECS: u64 = 45;
const DEFAULT_STARTUP_GRACE_SECS: u64 = 60;
const SHUTDOWN_JOB_DRAIN_TIMEOUT: Duration = Duration::from_secs(15);
const SHUTDOWN_CONN_DRAIN_TIMEOUT: Duration = Duration::from_millis(500);
const MAX_CONCURRENT_CONNECTIONS: usize = 16;

const DEFAULT_API_CSP_HEADER: &str =
    "default-src 'none'; script-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";

fn html_csp_header(csp_nonce: &str) -> String {
    format!(
        "default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-{csp_nonce}'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
    )
}

#[derive(Args, Debug, Clone, Default)]
pub struct UiArgs {
    /// Cổng TCP cục bộ trên 127.0.0.1 (0 = tự chọn cổng trống an toàn)
    #[arg(long, default_value_t = 0)]
    pub port: u16,

    /// Không tự động mở trình duyệt web khi khởi chạy
    #[arg(long)]
    pub no_open: bool,

    /// Không tự thoát khi tab trình duyệt đóng (chạy nền vô thời hạn)
    #[arg(long)]
    pub no_idle_exit: bool,

    /// Chạy kiểm thử tự động ranh giới bảo mật (403 Host/Cookie/Token/Origin) & toàn bộ API cục bộ trên sandbox tạm rồi thoát
    #[arg(long)]
    pub smoke_test: bool,
}

#[derive(Debug, Clone, Default)]
pub struct ServerConfig {
    pub extra_allowed_roots: Vec<PathBuf>,
    pub test_key_dir: Option<PathBuf>,
    pub idle_shutdown_secs: u64,
    pub startup_grace_secs: u64,
}

struct BootstrapNonce {
    value: String,
    expires_at: Instant,
}

struct ServerContext {
    port: u16,
    boot_nonce: Mutex<Option<BootstrapNonce>>,
    redirect_file: Mutex<Option<PathBuf>>,
    session_cookie: String,
    csrf_token: String,
    config: ServerConfig,
    started_at: Instant,
    last_activity_secs: AtomicU64,
    active_jobs: AtomicUsize,
    shutdown: Arc<AtomicBool>,
    active_conns: Arc<AtomicUsize>,
}

impl ServerContext {
    fn new(port: u16, boot_nonce: String, redirect_file: Option<PathBuf>, config: ServerConfig) -> Self {
        Self {
            port,
            boot_nonce: Mutex::new(Some(BootstrapNonce {
                value: boot_nonce,
                expires_at: Instant::now() + BOOT_NONCE_TTL,
            })),
            redirect_file: Mutex::new(redirect_file),
            session_cookie: generate_session_token(),
            csrf_token: generate_session_token(),
            config,
            started_at: Instant::now(),
            last_activity_secs: AtomicU64::new(0),
            active_jobs: AtomicUsize::new(0),
            shutdown: Arc::new(AtomicBool::new(false)),
            active_conns: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn touch_activity(&self) {
        let elapsed = self.started_at.elapsed().as_secs();
        self.last_activity_secs.store(elapsed, Ordering::SeqCst);
    }

    fn cleanup_redirect_file(&self) {
        if let Ok(mut guard) = self.redirect_file.lock() {
            if let Some(path) = guard.take() {
                let _ = fs::remove_file(path);
            }
        }
    }
}

struct ConnGuard {
    counter: Arc<AtomicUsize>,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::SeqCst);
    }
}

struct ActiveJobGuard<'a> {
    ctx: &'a ServerContext,
}

impl<'a> ActiveJobGuard<'a> {
    fn enter(ctx: &'a ServerContext) -> Self {
        ctx.active_jobs.fetch_add(1, Ordering::SeqCst);
        ctx.touch_activity();
        Self { ctx }
    }
}

impl Drop for ActiveJobGuard<'_> {
    fn drop(&mut self) {
        self.ctx.touch_activity();
        self.ctx.active_jobs.fetch_sub(1, Ordering::SeqCst);
    }
}

struct RedirectFileCleanup<'a> {
    ctx: &'a ServerContext,
}

impl Drop for RedirectFileCleanup<'_> {
    fn drop(&mut self) {
        self.ctx.cleanup_redirect_file();
    }
}

struct HttpRequest {
    method: String,
    path: String,
    query: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl HttpRequest {
    fn header_values<'a>(&'a self, name: &str) -> Vec<&'a str> {
        self.headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
            .collect()
    }

    fn first_header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

struct HttpResponse {
    status_code: u16,
    reason: &'static str,
    content_type: &'static str,
    csp_header: String,
    extra_headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl HttpResponse {
    fn json(status_code: u16, reason: &'static str, value: &Value) -> Self {
        let body = serde_json::to_vec(value).unwrap_or_else(|_| b"{\"ok\":false}".to_vec());
        Self {
            status_code,
            reason,
            content_type: "application/json; charset=utf-8",
            csp_header: DEFAULT_API_CSP_HEADER.to_string(),
            extra_headers: Vec::new(),
            body,
        }
    }

    fn error(status_code: u16, reason: &'static str, message: &str) -> Self {
        Self::json(
            status_code,
            reason,
            &json!({
                "ok": false,
                "error": message,
            }),
        )
    }

    fn html(status_code: u16, reason: &'static str, html: String, csp_nonce: &str) -> Self {
        Self {
            status_code,
            reason,
            content_type: "text/html; charset=utf-8",
            csp_header: html_csp_header(csp_nonce),
            extra_headers: Vec::new(),
            body: html.into_bytes(),
        }
    }

    fn see_other(location: &str) -> Self {
        Self {
            status_code: 303,
            reason: "See Other",
            content_type: "text/plain; charset=utf-8",
            csp_header: DEFAULT_API_CSP_HEADER.to_string(),
            extra_headers: vec![("Location".to_string(), location.to_string())],
            body: Vec::new(),
        }
    }

    fn no_content() -> Self {
        Self {
            status_code: 204,
            reason: "No Content",
            content_type: "text/plain; charset=utf-8",
            csp_header: DEFAULT_API_CSP_HEADER.to_string(),
            extra_headers: Vec::new(),
            body: Vec::new(),
        }
    }

    fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.extra_headers.push((name.into(), value.into()));
        self
    }

    fn write_to(&self, stream: &mut TcpStream) {
        let mut head = format!(
            "HTTP/1.1 {} {}\r\n\
             Content-Type: {}\r\n\
             Content-Length: {}\r\n\
             Content-Security-Policy: {}\r\n\
             X-Content-Type-Options: nosniff\r\n\
             X-Frame-Options: DENY\r\n\
             Referrer-Policy: no-referrer\r\n\
             Cache-Control: no-store\r\n\
             Connection: close\r\n",
            self.status_code,
            self.reason,
            self.content_type,
            self.body.len(),
            self.csp_header
        );
        for (k, v) in &self.extra_headers {
            head.push_str(k);
            head.push_str(": ");
            head.push_str(v);
            head.push_str("\r\n");
        }
        head.push_str("\r\n");

        let _ = stream.write_all(head.as_bytes());
        if !self.body.is_empty() {
            let _ = stream.write_all(&self.body);
        }
        let _ = stream.flush();
    }
}

pub fn run_ui(args: UiArgs) -> u8 {
    run_ui_with_console_detach(args, false)
}

pub fn run_ui_with_console_detach(args: UiArgs, detach_if_standalone_console: bool) -> u8 {
    if args.smoke_test {
        let report = run_smoke_test_report();
        println!(
            "{}",
            serde_json::to_string_pretty(&report).expect("serialize smoke test report JSON")
        );
        return if report.status == "PASS" {
            EXIT_OK
        } else {
            EXIT_ERROR
        };
    }

    let listener = match TcpListener::bind(("127.0.0.1", args.port)) {
        Ok(l) => l,
        Err(err) => {
            eprintln!(
                "[LỖI] Không thể mở máy chủ cục bộ trên 127.0.0.1:{}: {err}",
                args.port
            );
            return EXIT_ERROR;
        }
    };

    let bound_port = match listener.local_addr() {
        Ok(addr) => addr.port(),
        Err(err) => {
            eprintln!("[LỖI] Không thể xác định cổng cục bộ đã gắn: {err}");
            return EXIT_ERROR;
        }
    };

    let boot_nonce = generate_session_token();
    let boot_url = format!("http://127.0.0.1:{bound_port}/?boot={boot_nonce}");

    let redirect_file = if !args.no_open {
        match create_temp_redirect_html(&boot_url) {
            Ok(p) => Some(p),
            Err(err) => {
                eprintln!("[LỖI] Không thể tạo tệp chuyển hướng cục bộ an toàn: {err}");
                return EXIT_ERROR;
            }
        }
    } else {
        None
    };

    let idle_shutdown_secs = if args.no_idle_exit {
        0
    } else {
        DEFAULT_IDLE_SHUTDOWN_SECS
    };

    let ctx = Arc::new(ServerContext::new(
        bound_port,
        boot_nonce,
        redirect_file.clone(),
        ServerConfig {
            extra_allowed_roots: Vec::new(),
            test_key_dir: None,
            idle_shutdown_secs,
            startup_grace_secs: DEFAULT_STARTUP_GRACE_SECS,
        },
    ));
    let _redirect_cleanup = RedirectFileCleanup { ctx: &ctx };

    println!("=== USB An Toàn v{TOOL_VERSION} — Giao diện 1 Chạm Cục bộ (Cross-OS Web UI) ===");
    println!("  Địa chỉ cục bộ : 127.0.0.1:{bound_port} (chỉ loopback, không lắng nghe mạng ngoài)");
    if args.no_open {
        println!("  Liên kết phiên : {boot_url}");
    }
    println!("  Bảo mật        : Bootstrap Nonce 1 lần + HttpOnly Cookie + CSRF + CSP Nonce");
    println!("  Dừng máy chủ   : Nhấn nút 'Tắt' trên giao diện hoặc đóng tab trình duyệt.");
    let _ = io::stdout().flush();

    if let Some(ref html_path) = redirect_file {
        let file_uri = path_to_file_uri(html_path);
        open_browser_uri(&file_uri);
    }

    let console_detached = if detach_if_standalone_console && !args.no_open {
        detach_owned_console_if_standalone()
    } else {
        false
    };

    serve_loop(listener, Arc::clone(&ctx));
    ctx.cleanup_redirect_file();

    if !console_detached {
        let _ = writeln!(io::stdout(), "Đã tắt máy chủ cục bộ USB An Toàn an toàn.");
    }
    EXIT_OK
}

#[cfg(windows)]
fn detach_owned_console_if_standalone() -> bool {
    use windows_sys::Win32::System::Console::{FreeConsole, GetConsoleProcessList};
    let mut pids = [0u32; 4];
    let count = unsafe { GetConsoleProcessList(pids.as_mut_ptr(), pids.len() as u32) };
    if count <= 1 {
        unsafe { FreeConsole() != 0 }
    } else {
        false
    }
}

#[cfg(not(windows))]
fn detach_owned_console_if_standalone() -> bool {
    false
}

fn create_temp_redirect_html(boot_url: &str) -> Result<PathBuf, String> {
    let mut suffix = [0u8; 8];
    OsRng.fill_bytes(&mut suffix);
    let path = env::temp_dir().join(format!(
        "usbat_ui_launch_{}_{}.html",
        std::process::id(),
        hex::encode(suffix)
    ));
    let safe_url = html_attr_escape(boot_url);
    let content = format!(
        "<!DOCTYPE html>\n\
         <html lang=\"vi\">\n\
         <head>\n\
         <meta charset=\"utf-8\">\n\
         <meta http-equiv=\"refresh\" content=\"0; url={safe_url}\">\n\
         <title>Đang mở USB An Toàn...</title>\n\
         </head>\n\
         <body>\n\
         <p>Đang mở giao diện cục bộ USB An Toàn... <a href=\"{safe_url}\">Nhấn vào đây nếu trình duyệt chưa chuyển hướng</a>.</p>\n\
         </body>\n\
         </html>\n"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .map_err(|e| format!("open redirect html '{}': {e}", path.display()))?;
        f.write_all(content.as_bytes())
            .map_err(|e| format!("write redirect html '{}': {e}", path.display()))?;
        f.sync_all()
            .map_err(|e| format!("sync redirect html '{}': {e}", path.display()))?;
    }

    #[cfg(not(unix))]
    {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(|e| format!("open redirect html '{}': {e}", path.display()))?;
        f.write_all(content.as_bytes())
            .map_err(|e| format!("write redirect html '{}': {e}", path.display()))?;
        f.sync_all()
            .map_err(|e| format!("sync redirect html '{}': {e}", path.display()))?;
    }

    Ok(path)
}

fn html_attr_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            other => out.push(other),
        }
    }
    out
}

fn path_to_file_uri(path: &Path) -> String {
    let abs = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let cleaned = strip_windows_verbatim_prefix(&abs);
    let raw = cleaned.to_string_lossy().replace('\\', "/");
    let mut encoded = String::with_capacity(raw.len() + 16);
    if raw.starts_with('/') {
        encoded.push_str("file://");
    } else {
        encoded.push_str("file:///");
    }
    for byte in raw.as_bytes() {
        let b = *byte;
        if b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.' | b'~' | b':') {
            encoded.push(b as char);
        } else {
            encoded.push('%');
            encoded.push(hex_upper((b >> 4) & 0x0f));
            encoded.push(hex_upper(b & 0x0f));
        }
    }
    encoded
}

fn hex_upper(nibble: u8) -> char {
    match nibble {
        0..=9 => (b'0' + nibble) as char,
        10..=15 => (b'A' + (nibble - 10)) as char,
        _ => '0',
    }
}

fn open_browser_uri(target_uri: &str) {
    #[cfg(target_os = "windows")]
    {
        let sys_root = env::var_os("SystemRoot")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
        let rundll32 = sys_root.join("System32").join("rundll32.exe");
        let rundll32_cmd = if rundll32.is_file() {
            rundll32
        } else {
            PathBuf::from("rundll32")
        };
        let launched = Command::new(rundll32_cmd)
            .args(["url.dll,FileProtocolHandler", target_uri])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
        if launched.is_err() {
            let explorer = sys_root.join("explorer.exe");
            let explorer_cmd = if explorer.is_file() {
                explorer
            } else {
                PathBuf::from("explorer.exe")
            };
            let _ = Command::new(explorer_cmd)
                .arg(target_uri)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn();
        }
    }
    #[cfg(target_os = "macos")]
    {
        let _ = Command::new("/usr/bin/open")
            .arg(target_uri)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
    }
    #[cfg(target_os = "linux")]
    {
        let _ = Command::new("xdg-open")
            .arg(target_uri)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
    }
}

fn drain_active_work(ctx: &ServerContext, max_job_wait: Duration, max_conn_wait: Duration) {
    let job_deadline = Instant::now() + max_job_wait;
    while ctx.active_jobs.load(Ordering::SeqCst) > 0 && Instant::now() < job_deadline {
        thread::sleep(Duration::from_millis(20));
    }
    let conn_deadline = Instant::now() + max_conn_wait;
    while ctx.active_conns.load(Ordering::SeqCst) > 0 && Instant::now() < conn_deadline {
        thread::sleep(Duration::from_millis(10));
    }
}

fn serve_loop(listener: TcpListener, ctx: Arc<ServerContext>) {
    let _ = listener.set_nonblocking(true);

    loop {
        if ctx.shutdown.load(Ordering::SeqCst) {
            break;
        }

        match listener.accept() {
            Ok((mut stream, _)) => {
                if ctx.shutdown.load(Ordering::SeqCst) {
                    let _ = stream.set_write_timeout(Some(SOCKET_TIMEOUT));
                    HttpResponse::error(503, "Service Unavailable", "Máy chủ đang tắt.")
                        .write_to(&mut stream);
                    break;
                }
                // Accepted sockets on BSD/macOS inherit O_NONBLOCK from nonblocking listener.
                let _ = stream.set_nonblocking(false);

                let prev = ctx.active_conns.fetch_add(1, Ordering::SeqCst);
                if prev >= MAX_CONCURRENT_CONNECTIONS {
                    ctx.active_conns.fetch_sub(1, Ordering::SeqCst);
                    let _ = stream.set_write_timeout(Some(SOCKET_TIMEOUT));
                    HttpResponse::error(
                        503,
                        "Service Unavailable",
                        "Máy chủ đang bận, vui lòng thử lại.",
                    )
                    .write_to(&mut stream);
                    continue;
                }

                let worker_ctx = Arc::clone(&ctx);
                let guard = ConnGuard {
                    counter: Arc::clone(&ctx.active_conns),
                };
                let spawned = thread::Builder::new()
                    .name("usbat-http".to_string())
                    .spawn(move || {
                        let _guard = guard;
                        handle_connection(stream, &worker_ctx);
                    });
                if spawned.is_err() {
                    continue;
                }
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                if ctx.config.idle_shutdown_secs > 0 {
                    let elapsed = ctx.started_at.elapsed().as_secs();
                    let last = ctx.last_activity_secs.load(Ordering::SeqCst);
                    let idle = elapsed.saturating_sub(last);
                    if elapsed >= ctx.config.startup_grace_secs
                        && idle >= ctx.config.idle_shutdown_secs
                        && ctx.active_conns.load(Ordering::SeqCst) == 0
                        && ctx.active_jobs.load(Ordering::SeqCst) == 0
                    {
                        ctx.shutdown.store(true, Ordering::SeqCst);
                        break;
                    }
                }
                thread::sleep(Duration::from_millis(100));
            }
            Err(_) => {
                thread::sleep(Duration::from_millis(50));
            }
        }
    }

    drain_active_work(&ctx, SHUTDOWN_JOB_DRAIN_TIMEOUT, SHUTDOWN_CONN_DRAIN_TIMEOUT);
}

fn handle_connection(mut stream: TcpStream, ctx: &ServerContext) {
    let _ = stream.set_write_timeout(Some(SOCKET_TIMEOUT));

    let req = match read_http_request(&mut stream, TOTAL_REQUEST_DEADLINE) {
        Ok(r) => r,
        Err(resp) => {
            resp.write_to(&mut stream);
            return;
        }
    };

    let resp = dispatch_request(&req, ctx);
    resp.write_to(&mut stream);
}

fn remaining_deadline(deadline: Instant) -> Result<Duration, HttpResponse> {
    let now = Instant::now();
    if now >= deadline {
        return Err(HttpResponse::error(
            408,
            "Request Timeout",
            "Hết thời gian chờ (quá 10 giây) đọc yêu cầu HTTP.",
        ));
    }
    Ok(deadline.saturating_duration_since(now))
}

fn read_http_request(stream: &mut TcpStream, total_deadline: Duration) -> Result<HttpRequest, HttpResponse> {
    let deadline = Instant::now() + total_deadline;
    let mut raw = Vec::with_capacity(2048);
    let mut chunk = [0u8; 2048];
    let header_end: usize;

    loop {
        let rem = remaining_deadline(deadline)?;
        let _ = stream.set_read_timeout(Some(rem.min(SOCKET_TIMEOUT)));
        let n = stream.read(&mut chunk).map_err(|_| {
            HttpResponse::error(408, "Request Timeout", "Hết thời gian chờ đọc yêu cầu HTTP.")
        })?;
        if n == 0 {
            return Err(HttpResponse::error(
                400,
                "Bad Request",
                "Kết nối đóng trước khi hoàn tất phần tiêu đề HTTP.",
            ));
        }
        raw.extend_from_slice(&chunk[..n]);
        if let Some(pos) = find_header_end(&raw) {
            header_end = pos;
            break;
        }
        if raw.len() > MAX_HEADER_BYTES {
            return Err(HttpResponse::error(
                431,
                "Request Header Fields Too Large",
                "Phần tiêu đề HTTP vượt quá giới hạn 16 KiB.",
            ));
        }
    }

    if header_end > MAX_HEADER_BYTES {
        return Err(HttpResponse::error(
            431,
            "Request Header Fields Too Large",
            "Phần tiêu đề HTTP vượt quá giới hạn 16 KiB.",
        ));
    }

    let header_str = std::str::from_utf8(&raw[..header_end]).map_err(|_| {
        HttpResponse::error(400, "Bad Request", "Tiêu đề HTTP không hợp lệ (UTF-8).")
    })?;

    let mut lines = header_str.split("\r\n");
    let request_line = lines
        .next()
        .ok_or_else(|| HttpResponse::error(400, "Bad Request", "Thiếu dòng yêu cầu HTTP."))?;

    let mut req_parts = request_line.split_whitespace();
    let method = req_parts
        .next()
        .ok_or_else(|| HttpResponse::error(400, "Bad Request", "Thiếu phương thức HTTP."))?
        .to_string();
    let target = req_parts
        .next()
        .ok_or_else(|| HttpResponse::error(400, "Bad Request", "Thiếu đường dẫn yêu cầu HTTP."))?;
    let version = req_parts
        .next()
        .ok_or_else(|| HttpResponse::error(400, "Bad Request", "Thiếu phiên bản HTTP."))?;
    if req_parts.next().is_some() || (version != "HTTP/1.1" && version != "HTTP/1.0") {
        return Err(HttpResponse::error(
            400,
            "Bad Request",
            "Dòng yêu cầu HTTP không đúng chuẩn.",
        ));
    }

    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (target.to_string(), String::new()),
    };

    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (k, v) = line.split_once(':').ok_or_else(|| {
            HttpResponse::error(400, "Bad Request", "Định dạng tiêu đề HTTP không hợp lệ.")
        })?;
        headers.push((k.trim().to_string(), v.trim().to_string()));
    }

    // Reject Transfer-Encoding to prevent smuggling / body cap bypass.
    if headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("transfer-encoding"))
    {
        return Err(HttpResponse::error(
            400,
            "Bad Request",
            "Không hỗ trợ Transfer-Encoding (yêu cầu Content-Length rõ ràng).",
        ));
    }

    // Reject duplicate Content-Length headers.
    let cl_headers: Vec<&str> = headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .map(|(_, v)| v.as_str())
        .collect();
    if cl_headers.len() > 1 {
        return Err(HttpResponse::error(
            400,
            "Bad Request",
            "Trùng lặp tiêu đề Content-Length.",
        ));
    }

    let content_length: usize = if let Some(cl_raw) = cl_headers.first() {
        cl_raw.parse::<usize>().map_err(|_| {
            HttpResponse::error(400, "Bad Request", "Giá trị Content-Length không hợp lệ.")
        })?
    } else {
        0
    };

    if content_length > MAX_BODY_BYTES {
        return Err(HttpResponse::error(
            413,
            "Payload Too Large",
            "Nội dung yêu cầu vượt quá giới hạn 64 KiB.",
        ));
    }

    let body_start = header_end + 4;
    let mut body = Vec::with_capacity(content_length);
    if body_start < raw.len() {
        let already = &raw[body_start..];
        let take = already.len().min(content_length);
        body.extend_from_slice(&already[..take]);
    }

    while body.len() < content_length {
        let rem = remaining_deadline(deadline)?;
        let _ = stream.set_read_timeout(Some(rem.min(SOCKET_TIMEOUT)));
        let remaining = content_length - body.len();
        let read_len = remaining.min(chunk.len());
        let n = stream.read(&mut chunk[..read_len]).map_err(|_| {
            HttpResponse::error(408, "Request Timeout", "Hết thời gian chờ đọc nội dung HTTP.")
        })?;
        if n == 0 {
            return Err(HttpResponse::error(
                400,
                "Bad Request",
                "Kết nối đóng trước khi nhận đủ Content-Length.",
            ));
        }
        body.extend_from_slice(&chunk[..n]);
    }

    Ok(HttpRequest {
        method,
        path,
        query,
        headers,
        body,
    })
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn session_cookie_name(port: u16) -> String {
    format!("usbat_session_{port}")
}

fn dispatch_request(req: &HttpRequest, ctx: &ServerContext) -> HttpResponse {
    // 1. Strict Host header allowlist on EVERY request (blocks DNS rebinding).
    let host_vals = req.header_values("host");
    if host_vals.len() != 1 || !is_valid_host(host_vals[0], ctx.port) {
        return HttpResponse::error(
            403,
            "Forbidden",
            "Từ chối yêu cầu: Host header không nằm trong danh sách cho phép cục bộ (chống DNS Rebinding).",
        );
    }

    // 2. Favicon (safe empty response after Host validation).
    if req.method == "GET" && req.path == "/favicon.ico" {
        return HttpResponse::no_content();
    }

    let cookie_name = session_cookie_name(ctx.port);

    // 3. Dashboard root (`GET /` or `GET /index.html`):
    //    - `/?boot=<nonce>`: consumes single-use bootstrap nonce -> 303 `/` setting HttpOnly cookie
    //    - `/`: verifies `usbat_session_<port>` cookie -> serves HTML with CSRF token + per-response CSP nonce
    if req.method == "GET" && (req.path == "/" || req.path == "/index.html") {
        if let Some(boot_param) = extract_query_param(&req.query, "boot") {
            let consumed = consume_bootstrap_nonce(ctx, &boot_param);
            if !consumed {
                return HttpResponse::error(
                    403,
                    "Forbidden",
                    "Mã khởi tạo phiên (?boot=...) đã được sử dụng, hết hạn hoặc không hợp lệ.",
                );
            }
            ctx.cleanup_redirect_file();
            ctx.touch_activity();
            let cookie = format!(
                "{cookie_name}={}; HttpOnly; SameSite=Strict; Path=/",
                ctx.session_cookie
            );
            return HttpResponse::see_other("/").with_header("Set-Cookie", cookie);
        }

        let cookie_ok = extract_cookie(&req.headers, &cookie_name)
            .as_deref()
            .is_some_and(|c| constant_time_eq(c.as_bytes(), ctx.session_cookie.as_bytes()));

        if !cookie_ok {
            return HttpResponse::error(
                403,
                "Forbidden",
                "Phiên truy cập chưa được xác thực hoặc đã hết hạn. Vui lòng mở lại từ USB An Toàn.",
            );
        }

        ctx.touch_activity();
        let csp_nonce = generate_csp_nonce();
        let html = webui_html::render_dashboard_html(&ctx.csrf_token, &csp_nonce, TOOL_VERSION);
        return HttpResponse::html(200, "OK", html, &csp_nonce);
    }

    // 4. All `/api/*` endpoints enforce Origin + Sec-Fetch-Site + HttpOnly Session Cookie + X-USBAT-Token.
    if req.path.starts_with("/api/") {
        if let Some(origin) = req.first_header("origin") {
            if !is_valid_origin(origin, ctx.port) {
                return HttpResponse::error(
                    403,
                    "Forbidden",
                    "Từ chối yêu cầu: Origin khác nguồn cục bộ (chống CSRF).",
                );
            }
        }

        if let Some(sec_fetch_site) = req.first_header("sec-fetch-site") {
            let s = sec_fetch_site.trim().to_ascii_lowercase();
            if s != "same-origin" && s != "none" {
                return HttpResponse::error(
                    403,
                    "Forbidden",
                    "Từ chối yêu cầu cross-site (Sec-Fetch-Site).",
                );
            }
        }

        let cookie_ok = extract_cookie(&req.headers, &cookie_name)
            .as_deref()
            .is_some_and(|c| constant_time_eq(c.as_bytes(), ctx.session_cookie.as_bytes()));
        if !cookie_ok {
            return HttpResponse::error(
                403,
                "Forbidden",
                &format!("Thiếu hoặc sai cookie phiên {cookie_name}."),
            );
        }

        let token_hdr = req.first_header("x-usbat-token").unwrap_or("");
        if !constant_time_eq(token_hdr.as_bytes(), ctx.csrf_token.as_bytes()) {
            return HttpResponse::error(
                403,
                "Forbidden",
                "Thiếu hoặc sai tiêu đề xác thực X-USBAT-Token.",
            );
        }

        if req.method == "POST" && !req.body.is_empty() {
            let ct = req
                .first_header("content-type")
                .unwrap_or("")
                .to_ascii_lowercase();
            if !ct.starts_with("application/json") {
                return HttpResponse::error(
                    415,
                    "Unsupported Media Type",
                    "Yêu cầu POST phải sử dụng Content-Type: application/json.",
                );
            }
        }

        ctx.touch_activity();
        return dispatch_api(req, ctx);
    }

    HttpResponse::error(404, "Not Found", "Không tìm thấy đường dẫn yêu cầu.")
}

fn consume_bootstrap_nonce(ctx: &ServerContext, candidate: &str) -> bool {
    let Ok(mut guard) = ctx.boot_nonce.lock() else {
        return false;
    };
    let Some(ref bn) = *guard else {
        return false;
    };
    if Instant::now() > bn.expires_at {
        *guard = None;
        return false;
    }
    if constant_time_eq(candidate.as_bytes(), bn.value.as_bytes()) {
        *guard = None;
        true
    } else {
        false
    }
}

#[derive(Deserialize)]
struct TargetPathApiReq {
    path: String,
    allow_non_usb: Option<bool>,
}

#[derive(Deserialize)]
struct RestoreApiReq {
    path: String,
    quarantine_name: String,
    dest_rel: Option<String>,
    allow_non_usb: Option<bool>,
}

#[derive(Deserialize)]
struct OneClickProtectApiReq {
    path: String,
    label: Option<String>,
    allow_non_usb: Option<bool>,
}

#[derive(Deserialize)]
struct OneClickCopyApiReq {
    #[serde(alias = "source", alias = "usb_path")]
    path: String,
    #[serde(alias = "dest")]
    dest_dir: Option<String>,
    open_folder: Option<bool>,
    allow_non_usb: Option<bool>,
}

#[derive(Deserialize)]
struct AutostartApiReq {
    enabled: bool,
}

fn dispatch_api(req: &HttpRequest, ctx: &ServerContext) -> HttpResponse {
    let test_key_dir = ctx.config.test_key_dir.as_deref();

    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/api/health") => HttpResponse::json(
            200,
            "OK",
            &json!({
                "ok": true,
                "product": "USB An Toàn",
                "version": TOOL_VERSION,
                "platform": current_platform_name(),
                "bind": format!("127.0.0.1:{}", ctx.port),
                "default_safe_copy_dir": default_safe_copy_dest_dir().to_string_lossy(),
                "timestamp_utc": now_utc_iso(),
            }),
        ),
        ("POST", "/api/heartbeat") => {
            ctx.touch_activity();
            HttpResponse::json(
                200,
                "OK",
                &json!({
                    "ok": true,
                    "idle_shutdown_secs": ctx.config.idle_shutdown_secs,
                    "timestamp_utc": now_utc_iso(),
                }),
            )
        }
        ("GET", "/api/usbs") => {
            let usbs = discover_mounted_usbs();
            HttpResponse::json(
                200,
                "OK",
                &json!({
                    "ok": true,
                    "platform": current_platform_name(),
                    "timestamp_utc": now_utc_iso(),
                    "count": usbs.len(),
                    "usbs": usbs,
                }),
            )
        }
        ("GET", "/api/autostart") => {
            let status = autostart::autostart_status();
            HttpResponse::json(
                200,
                "OK",
                &json!({
                    "ok": true,
                    "status": status,
                }),
            )
        }
        ("POST", "/api/autostart") => {
            let payload: AutostartApiReq = match parse_json_body(&req.body) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            match autostart::set_autostart(payload.enabled) {
                Ok(status) => HttpResponse::json(
                    200,
                    "OK",
                    &json!({
                        "ok": true,
                        "status": status,
                    }),
                ),
                Err(err) => HttpResponse::error(
                    400,
                    "Bad Request",
                    &format!("Không thể thay đổi cài đặt tự chạy khi bật máy: {err}"),
                ),
            }
        }
        ("POST", "/api/oneclick-protect") => {
            let _job = ActiveJobGuard::enter(ctx);
            let payload: OneClickProtectApiReq = match parse_json_body(&req.body) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            let target = match validate_usb_target_path(
                &payload.path,
                payload.allow_non_usb.unwrap_or(false),
                ctx,
            ) {
                Ok(p) => p,
                Err(resp) => return resp,
            };
            let label = payload
                .label
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            match oneclick_protect(&target, test_key_dir, label) {
                Ok(report) => HttpResponse::json(
                    200,
                    "OK",
                    &json!({
                        "ok": true,
                        "report": report,
                    }),
                ),
                Err(err) => HttpResponse::error(
                    400,
                    "Bad Request",
                    &format!("Bảo vệ USB thất bại: {err}"),
                ),
            }
        }
        ("POST", "/api/oneclick-clean") => {
            let _job = ActiveJobGuard::enter(ctx);
            let payload: TargetPathApiReq = match parse_json_body(&req.body) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            let target = match validate_usb_target_path(
                &payload.path,
                payload.allow_non_usb.unwrap_or(false),
                ctx,
            ) {
                Ok(p) => p,
                Err(resp) => return resp,
            };
            match oneclick_scan_and_clean(&target, test_key_dir) {
                Ok(report) => HttpResponse::json(
                    200,
                    "OK",
                    &json!({
                        "ok": true,
                        "report": report,
                    }),
                ),
                Err(err) => HttpResponse::error(
                    400,
                    "Bad Request",
                    &format!("Quét & làm sạch USB thất bại: {err}"),
                ),
            }
        }
        ("POST", "/api/oneclick-copy") => {
            let _job = ActiveJobGuard::enter(ctx);
            let payload: OneClickCopyApiReq = match parse_json_body(&req.body) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            let source = match validate_usb_target_path(
                &payload.path,
                payload.allow_non_usb.unwrap_or(false),
                ctx,
            ) {
                Ok(p) => p,
                Err(resp) => return resp,
            };
            let dest = match payload
                .dest_dir
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(raw_dest) => {
                    let parsed = match validate_safe_copy_dest_path(raw_dest, ctx) {
                        Ok(p) => p,
                        Err(resp) => return resp,
                    };
                    if is_dest_inside_source(&source, &parsed) {
                        return HttpResponse::error(
                            400,
                            "Bad Request",
                            "Thư mục lưu tài liệu sạch không được nằm bên trong chính ổ USB nguồn.",
                        );
                    }
                    Some(parsed)
                }
                None => None,
            };
            let open_folder = payload.open_folder.unwrap_or(true);
            match oneclick_safe_copy(&source, dest.as_deref(), test_key_dir, open_folder) {
                Ok(report) => HttpResponse::json(
                    200,
                    "OK",
                    &json!({
                        "ok": true,
                        "report": report,
                    }),
                ),
                Err(err) => HttpResponse::error(
                    400,
                    "Bad Request",
                    &format!("Lấy tài liệu sạch thất bại: {err}"),
                ),
            }
        }
        ("POST", "/api/scan") => {
            let _job = ActiveJobGuard::enter(ctx);
            let payload: TargetPathApiReq = match parse_json_body(&req.body) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            let target = match validate_usb_target_path(
                &payload.path,
                payload.allow_non_usb.unwrap_or(false),
                ctx,
            ) {
                Ok(p) => p,
                Err(resp) => return resp,
            };
            let vk = match resolve_personal_verifying_key(None, test_key_dir) {
                Ok(k) => k,
                Err(err) => return HttpResponse::error(400, "Bad Request", &err),
            };
            match scan_usb(&target, vk.as_deref()) {
                Ok(report) => HttpResponse::json(
                    200,
                    "OK",
                    &json!({
                        "ok": true,
                        "report": report,
                    }),
                ),
                Err(err) => HttpResponse::error(
                    400,
                    "Bad Request",
                    &format!("Quét USB thất bại: {err}"),
                ),
            }
        }
        ("POST", "/api/selftest-ro") => {
            let _job = ActiveJobGuard::enter(ctx);
            let payload: TargetPathApiReq = match parse_json_body(&req.body) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            let target = match validate_usb_target_path(
                &payload.path,
                payload.allow_non_usb.unwrap_or(false),
                ctx,
            ) {
                Ok(p) => p,
                Err(resp) => return resp,
            };
            let report = selftest_hardware_ro(&target);
            HttpResponse::json(
                200,
                "OK",
                &json!({
                    "ok": true,
                    "report": report,
                }),
            )
        }
        ("POST", "/api/quarantine") => {
            let _job = ActiveJobGuard::enter(ctx);
            let payload: TargetPathApiReq = match parse_json_body(&req.body) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            let target = match validate_usb_target_path(
                &payload.path,
                payload.allow_non_usb.unwrap_or(false),
                ctx,
            ) {
                Ok(p) => p,
                Err(resp) => return resp,
            };
            match list_quarantine(&target) {
                Ok(items) => HttpResponse::json(
                    200,
                    "OK",
                    &json!({
                        "ok": true,
                        "mount_path": target.to_string_lossy(),
                        "count": items.len(),
                        "items": items,
                    }),
                ),
                Err(err) => HttpResponse::error(
                    400,
                    "Bad Request",
                    &format!("Không thể đọc Kho Cách Ly: {err}"),
                ),
            }
        }
        ("POST", "/api/restore") => {
            let _job = ActiveJobGuard::enter(ctx);
            let payload: RestoreApiReq = match parse_json_body(&req.body) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            let target = match validate_usb_target_path(
                &payload.path,
                payload.allow_non_usb.unwrap_or(false),
                ctx,
            ) {
                Ok(p) => p,
                Err(resp) => return resp,
            };
            let q_name = payload.quarantine_name.trim();
            if q_name.is_empty() {
                return HttpResponse::error(
                    400,
                    "Bad Request",
                    "Tên tệp trong Kho Cách Ly không được để trống.",
                );
            }
            let dest_rel = payload
                .dest_rel
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            match restore_from_quarantine(&target, q_name, dest_rel) {
                Ok(report) => HttpResponse::json(
                    200,
                    "OK",
                    &json!({
                        "ok": true,
                        "report": report,
                    }),
                ),
                Err(err) => HttpResponse::error(
                    400,
                    "Bad Request",
                    &format!("Khôi phục từ Kho Cách Ly thất bại: {err}"),
                ),
            }
        }
        ("POST", "/api/shutdown") => {
            ctx.shutdown.store(true, Ordering::SeqCst);
            HttpResponse::json(
                200,
                "OK",
                &json!({
                    "ok": true,
                    "message_vi": "Đang tắt máy chủ cục bộ USB An Toàn...",
                }),
            )
        }
        _ => HttpResponse::error(404, "Not Found", "API không tồn tại hoặc sai phương thức HTTP."),
    }
}

fn parse_json_body<T: for<'de> Deserialize<'de>>(body: &[u8]) -> Result<T, HttpResponse> {
    if body.is_empty() {
        return Err(HttpResponse::error(
            400,
            "Bad Request",
            "Thiếu dữ liệu JSON trong yêu cầu.",
        ));
    }
    serde_json::from_slice(body).map_err(|e| {
        HttpResponse::error(
            400,
            "Bad Request",
            &format!("Dữ liệu JSON không hợp lệ: {e}"),
        )
    })
}

/// Generate a cryptographically random 256-bit (64 lowercase hex chars) token using `OsRng`.
pub fn generate_session_token() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

/// Generate a cryptographically random 128-bit (32 lowercase hex chars) CSP nonce using `OsRng`.
pub fn generate_csp_nonce() -> String {
    let mut bytes = [0u8; 16];
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

/// Constant-time byte-slice comparison to prevent timing side-channels on token/cookie checks.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    black_box(diff) == 0
}

/// Strict `Host` allowlist (`127.0.0.1:<port>` or `localhost:<port>`) to block DNS rebinding.
pub fn is_valid_host(host: &str, port: u16) -> bool {
    let trimmed = host.trim();
    let expected_ip = format!("127.0.0.1:{port}");
    let expected_local = format!("localhost:{port}");
    trimmed == expected_ip || trimmed.eq_ignore_ascii_case(&expected_local)
}

/// Strict `Origin` allowlist (`http://127.0.0.1:<port>` or `http://localhost:<port>`).
pub fn is_valid_origin(origin: &str, port: u16) -> bool {
    let trimmed = origin.trim();
    let expected_ip = format!("http://127.0.0.1:{port}");
    let expected_local = format!("http://localhost:{port}");
    trimmed.eq_ignore_ascii_case(&expected_ip) || trimmed.eq_ignore_ascii_case(&expected_local)
}

fn extract_query_param(query: &str, key: &str) -> Option<String> {
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        if let Some((k, v)) = pair.split_once('=') {
            if k == key {
                return Some(percent_decode(v));
            }
        }
    }
    None
}

fn extract_cookie(headers: &[(String, String)], name: &str) -> Option<String> {
    for (k, v) in headers {
        if !k.eq_ignore_ascii_case("cookie") {
            continue;
        }
        for part in v.split(';') {
            if let Some((ck, cv)) = part.trim().split_once('=') {
                if ck.trim() == name {
                    return Some(cv.trim().to_string());
                }
            }
        }
    }
    None
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

// ============================================================================
// Filesystem Scope Hardening (CRIT-01)
// ============================================================================

#[derive(Clone, Copy, PartialEq, Eq)]
enum PathScopeKind {
    UsbOrManualTarget,
    SafeCopyDest,
}

fn strip_windows_verbatim_prefix(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    if let Some(rest) = raw.strip_prefix(r"\\?\UNC\") {
        return PathBuf::from(format!(r"\\{rest}"));
    }
    if let Some(rest) = raw.strip_prefix(r"\\?\") {
        return PathBuf::from(rest);
    }
    path.to_path_buf()
}

fn normalize_slash_path(raw: &str) -> String {
    let mut s = raw.trim().replace('\\', "/");
    if let Some(rest) = s.strip_prefix("//?/UNC/") {
        s = format!("//{rest}");
    } else if let Some(rest) = s.strip_prefix("//?/") {
        s = rest.to_string();
    }
    while s.contains("//") && !s.starts_with("//") {
        s = s.replace("//", "/");
    }
    // Preserve "/" or Windows "C:/" drive root; trim trailing slashes otherwise.
    let bytes = s.as_bytes();
    if bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return format!("{}:/", bytes[0] as char);
    }
    if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && bytes[2] == b'/'
        && s[3..].chars().all(|c| c == '/')
    {
        return format!("{}:/", bytes[0] as char);
    }
    if s == "/" {
        return "/".to_string();
    }
    let trimmed = s.trim_end_matches('/');
    if trimmed.is_empty() {
        "/".to_string()
    } else {
        trimmed.to_string()
    }
}

fn norm_path_str(path: &Path) -> String {
    let stripped = strip_windows_verbatim_prefix(path);
    normalize_slash_path(&stripped.to_string_lossy())
}

fn path_matches_exact_or_prefix(candidate_norm: &str, prefix_norm: &str, case_insensitive: bool) -> bool {
    let (cand, pref) = if case_insensitive {
        (candidate_norm.to_ascii_lowercase(), prefix_norm.to_ascii_lowercase())
    } else {
        (candidate_norm.to_string(), prefix_norm.to_string())
    };
    if pref == "/" {
        return cand == "/";
    }
    if pref.ends_with('/') {
        return cand == pref || cand.starts_with(&pref);
    }
    cand == pref || cand.starts_with(&format!("{pref}/"))
}

fn path_is_same_or_under(candidate: &Path, root: &Path) -> bool {
    let cand_norm = norm_path_str(candidate);
    let root_norm = norm_path_str(root);
    let case_insensitive = cfg!(any(windows, target_os = "macos"));
    path_matches_exact_or_prefix(&cand_norm, &root_norm, case_insensitive)
}

fn is_dangerous_system_root(raw: &str) -> bool {
    let norm = normalize_slash_path(raw);
    let lower = norm.to_ascii_lowercase();

    if matches!(
        lower.as_str(),
        "/"
            | "c:/"
            | "/home"
            | "/users"
            | "c:/users"
            | "/tmp"
            | "/var/tmp"
            | "/private/tmp"
            | "/var"
            | "/private"
            | "/private/var"
    ) {
        return true;
    }

    const OS_PREFIXES: &[&str] = &[
        "/etc",
        "/private/etc",
        "/usr",
        "/bin",
        "/sbin",
        "/lib",
        "/lib64",
        "/boot",
        "/proc",
        "/sys",
        "/dev",
        "/system",
        "/library",
        "/applications",
        "c:/windows",
        "c:/program files",
        "c:/program files (x86)",
        "c:/programdata",
    ];

    if OS_PREFIXES
        .iter()
        .any(|pref| path_matches_exact_or_prefix(&lower, pref, false))
    {
        return true;
    }

    // Also block active Windows OS system directories if OS is installed on a non-C: drive.
    for env_key in [
        "SystemRoot",
        "WINDIR",
        "ProgramFiles",
        "ProgramFiles(x86)",
        "ProgramData",
    ] {
        if let Some(val) = env::var_os(env_key).filter(|v| !v.is_empty()) {
            let env_norm = normalize_slash_path(&val.to_string_lossy()).to_ascii_lowercase();
            if path_matches_exact_or_prefix(&lower, &env_norm, false) {
                return true;
            }
        }
    }
    if let Some(sys_drive) = env::var_os("SystemDrive").filter(|v| !v.is_empty()) {
        let drive_root = normalize_slash_path(&sys_drive.to_string_lossy()).to_ascii_lowercase();
        if lower == drive_root {
            return true;
        }
    }

    false
}

fn resolve_with_longest_existing_ancestor(input: &Path) -> Result<PathBuf, String> {
    let abs = if input.is_relative() {
        env::current_dir()
            .map_err(|e| format!("Không thể xác định thư mục làm việc hiện tại: {e}"))?
            .join(input)
    } else {
        input.to_path_buf()
    };

    let mut cur = PathBuf::new();
    let mut missing_started = false;

    for comp in abs.components() {
        match comp {
            Component::Prefix(p) => {
                cur.push(p.as_os_str());
            }
            Component::RootDir => {
                cur.push(comp.as_os_str());
            }
            Component::CurDir => {}
            Component::ParentDir => {
                if !missing_started {
                    let next = cur.join("..");
                    if next.exists() {
                        cur = fs::canonicalize(&next).map_err(|e| {
                            format!("Không thể chuẩn hóa đường dẫn '{}': {e}", input.display())
                        })?;
                    } else {
                        cur.pop();
                    }
                } else {
                    cur.pop();
                    if cur.exists() {
                        cur = fs::canonicalize(&cur).map_err(|e| {
                            format!("Không thể chuẩn hóa đường dẫn '{}': {e}", input.display())
                        })?;
                        missing_started = false;
                    }
                }
            }
            Component::Normal(seg) => {
                let next = cur.join(seg);
                if !missing_started {
                    match fs::symlink_metadata(&next) {
                        Ok(meta) => {
                            if meta.file_type().is_symlink() && !next.exists() {
                                return Err(format!(
                                    "Từ chối đường dẫn chứa liên kết tượng trưng (symlink) không hợp lệ: '{}'.",
                                    next.display()
                                ));
                            }
                            if next.exists() {
                                cur = fs::canonicalize(&next).map_err(|e| {
                                    format!(
                                        "Không thể chuẩn hóa đường dẫn '{}': {e}",
                                        next.display()
                                    )
                                })?;
                            } else {
                                missing_started = true;
                                cur = next;
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::NotFound => {
                            missing_started = true;
                            cur = next;
                        }
                        Err(e) => {
                            return Err(format!(
                                "Không thể kiểm tra đường dẫn '{}': {e}",
                                next.display()
                            ));
                        }
                    }
                } else {
                    cur = next;
                }
            }
        }
    }

    if !missing_started && cur.exists() {
        cur = fs::canonicalize(&cur)
            .map_err(|e| format!("Không thể chuẩn hóa đường dẫn '{}': {e}", input.display()))?;
    }

    Ok(strip_windows_verbatim_prefix(&cur))
}

fn resolve_canonical_user_path(raw: &str, allow_missing: bool) -> Result<PathBuf, HttpResponse> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(HttpResponse::error(
            400,
            "Bad Request",
            "Đường dẫn không được để trống.",
        ));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(HttpResponse::error(
            400,
            "Bad Request",
            "Đường dẫn chứa ký tự điều khiển không hợp lệ.",
        ));
    }

    // Immediate lexical check catches OS root strings (including cross-OS patterns in unit tests).
    if is_dangerous_system_root(trimmed) {
        return Err(HttpResponse::error(
            403,
            "Forbidden",
            &format!("Từ chối thao tác trên thư mục hệ thống nguy hiểm: '{trimmed}'."),
        ));
    }

    let path = PathBuf::from(trimmed);
    if !allow_missing {
        let meta = fs::symlink_metadata(&path).map_err(|_| {
            HttpResponse::error(
                400,
                "Bad Request",
                &format!("Đường dẫn '{}' không tồn tại.", path.display()),
            )
        })?;
        if meta.file_type().is_symlink() && !path.exists() {
            return Err(HttpResponse::error(
                400,
                "Bad Request",
                &format!("Liên kết tượng trưng '{}' không tồn tại đích hợp lệ.", path.display()),
            ));
        }
        let canon = fs::canonicalize(&path)
            .map_err(|e| {
                HttpResponse::error(
                    400,
                    "Bad Request",
                    &format!("Không thể chuẩn hóa đường dẫn '{}': {e}", path.display()),
                )
            })
            .map(|p| strip_windows_verbatim_prefix(&p))?;
        if is_dangerous_system_root(&canon.to_string_lossy()) {
            return Err(HttpResponse::error(
                403,
                "Forbidden",
                &format!("Từ chối thao tác trên thư mục hệ thống nguy hiểm: '{}'.", canon.display()),
            ));
        }
        Ok(canon)
    } else {
        let resolved = resolve_with_longest_existing_ancestor(&path)
            .map_err(|msg| HttpResponse::error(400, "Bad Request", &msg))?;
        if is_dangerous_system_root(&resolved.to_string_lossy()) {
            return Err(HttpResponse::error(
                403,
                "Forbidden",
                &format!("Từ chối thao tác trên thư mục hệ thống nguy hiểm: '{}'.", resolved.display()),
            ));
        }
        Ok(resolved)
    }
}

fn collect_home_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    for key in ["HOME", "USERPROFILE"] {
        if let Some(val) = env::var_os(key).filter(|v| !v.is_empty()) {
            let raw = PathBuf::from(val);
            if raw.exists() {
                if let Ok(c) = fs::canonicalize(&raw) {
                    roots.push(strip_windows_verbatim_prefix(&c));
                }
            }
            roots.push(strip_windows_verbatim_prefix(&raw));
        }
    }
    roots
}

fn is_sensitive_user_dir(resolved: &Path, scope: PathScopeKind) -> bool {
    let cand_norm = norm_path_str(resolved);
    let case_insensitive = cfg!(any(windows, target_os = "macos"));

    let mut exact_only: Vec<PathBuf> = Vec::new();
    let mut blocked_prefixes: Vec<PathBuf> = Vec::new();

    for home in collect_home_roots() {
        exact_only.push(home.clone());

        // Strictly blocked for BOTH USB/manual targets AND Safe-Copy destinations:
        for rel in [
            ".ssh",
            ".gnupg",
            ".aws",
            ".usbat",
            "AppData",
            "Library/LaunchAgents",
            ".config/autostart",
        ] {
            blocked_prefixes.push(home.join(rel));
        }
        blocked_prefixes.push(
            home.join("AppData")
                .join("Roaming")
                .join("Microsoft")
                .join("Windows")
                .join("Start Menu")
                .join("Programs")
                .join("Startup"),
        );

        // Blocked for USB/manual targets (allowed as Safe-Copy clean-output targets):
        if scope == PathScopeKind::UsbOrManualTarget {
            for rel in ["Desktop", "Documents", "Downloads"] {
                blocked_prefixes.push(home.join(rel));
            }
        }
    }

    for key in ["APPDATA", "LOCALAPPDATA"] {
        if let Some(val) = env::var_os(key).filter(|v| !v.is_empty()) {
            let p = PathBuf::from(val);
            blocked_prefixes.push(p.clone());
            if let Ok(c) = fs::canonicalize(&p) {
                blocked_prefixes.push(strip_windows_verbatim_prefix(&c));
            }
        }
    }
    if let Some(xdg) = env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
        let autostart_dir = PathBuf::from(xdg).join("autostart");
        blocked_prefixes.push(autostart_dir.clone());
        if let Ok(c) = fs::canonicalize(&autostart_dir) {
            blocked_prefixes.push(strip_windows_verbatim_prefix(&c));
        }
    }

    for home in &exact_only {
        let h_norm = norm_path_str(home);
        if if case_insensitive {
            cand_norm.eq_ignore_ascii_case(&h_norm)
        } else {
            cand_norm == h_norm
        } {
            return true;
        }
    }

    for pref in &blocked_prefixes {
        let p_norm = norm_path_str(pref);
        if path_matches_exact_or_prefix(&cand_norm, &p_norm, case_insensitive) {
            return true;
        }
        if let Ok(c) = fs::canonicalize(pref) {
            let c_norm = norm_path_str(&c);
            if path_matches_exact_or_prefix(&cand_norm, &c_norm, case_insensitive) {
                return true;
            }
        }
    }

    let cand_lower = cand_norm.to_ascii_lowercase();
    cand_lower.ends_with("/start menu/programs/startup")
        || cand_lower.contains("/start menu/programs/startup/")
        || cand_lower.ends_with("/library/launchagents")
        || cand_lower.contains("/library/launchagents/")
        || cand_lower.ends_with("/.config/autostart")
        || cand_lower.contains("/.config/autostart/")
}

fn is_path_in_allowed_roots(resolved: &Path, roots: &[PathBuf]) -> bool {
    for root in roots {
        let canon_root = fs::canonicalize(root)
            .map(|p| strip_windows_verbatim_prefix(&p))
            .unwrap_or_else(|_| strip_windows_verbatim_prefix(root));
        if path_is_same_or_under(resolved, &canon_root) {
            return true;
        }
    }
    false
}

fn is_path_in_mounted_usbs(resolved: &Path) -> bool {
    let usbs = discover_mounted_usbs();
    for usb in usbs {
        let mp = Path::new(&usb.mount_path);
        let canon_usb = fs::canonicalize(mp)
            .map(|p| strip_windows_verbatim_prefix(&p))
            .unwrap_or_else(|_| strip_windows_verbatim_prefix(mp));
        if path_is_same_or_under(resolved, &canon_usb) {
            return true;
        }
    }
    false
}

fn validate_usb_target_path(
    raw: &str,
    allow_non_usb: bool,
    ctx: &ServerContext,
) -> Result<PathBuf, HttpResponse> {
    let resolved = resolve_canonical_user_path(raw, false)?;

    if is_path_in_allowed_roots(&resolved, &ctx.config.extra_allowed_roots) {
        return Ok(resolved);
    }

    if is_path_in_mounted_usbs(&resolved) {
        return Ok(resolved);
    }

    if !allow_non_usb {
        return Err(HttpResponse::error(
            403,
            "Forbidden",
            "Đường dẫn mục tiêu không nằm trên ổ USB rời đang gắn. Hãy chọn ổ USB hoặc xác nhận chế độ thư mục thủ công.",
        ));
    }

    if is_sensitive_user_dir(&resolved, PathScopeKind::UsbOrManualTarget) {
        return Err(HttpResponse::error(
            403,
            "Forbidden",
            &format!(
                "Từ chối thao tác bảo vệ/cách ly trực tiếp trên thư mục cá nhân nhạy cảm: '{}'.",
                resolved.display()
            ),
        ));
    }

    Ok(resolved)
}

fn validate_safe_copy_dest_path(raw: &str, ctx: &ServerContext) -> Result<PathBuf, HttpResponse> {
    let resolved = resolve_canonical_user_path(raw, true)?;

    if is_path_in_allowed_roots(&resolved, &ctx.config.extra_allowed_roots) {
        return Ok(resolved);
    }

    if is_sensitive_user_dir(&resolved, PathScopeKind::SafeCopyDest) {
        return Err(HttpResponse::error(
            403,
            "Forbidden",
            &format!(
                "Không được phép lưu tài liệu vào thư mục hệ thống/tự khởi động/khóa bí mật: '{}'.",
                resolved.display()
            ),
        ));
    }

    Ok(resolved)
}

fn is_dest_inside_source(source: &Path, dest: &Path) -> bool {
    let src_canon = resolve_with_longest_existing_ancestor(source).unwrap_or_else(|_| source.to_path_buf());
    let dst_canon = resolve_with_longest_existing_ancestor(dest).unwrap_or_else(|_| dest.to_path_buf());
    path_is_same_or_under(&dst_canon, &src_canon)
}

fn current_platform_name() -> &'static str {
    if cfg!(target_os = "windows") {
        "windows"
    } else if cfg!(target_os = "macos") {
        "macos"
    } else {
        "linux"
    }
}

fn now_utc_iso() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true)
}

// ============================================================================
// Built-in `--smoke-test` Loopback Security & Full API Self-Verification
// ============================================================================

#[derive(Debug, Serialize)]
pub struct SmokeCheckResult {
    pub id: String,
    pub passed: bool,
    pub detail: String,
}

#[derive(Debug, Serialize)]
pub struct SmokeTestReport {
    pub status: &'static str,
    pub tool_version: String,
    pub platform: &'static str,
    pub bind_addr: String,
    pub checks_passed: usize,
    pub checks_total: usize,
    pub checks: Vec<SmokeCheckResult>,
}

struct TempSandbox {
    root: PathBuf,
}

impl TempSandbox {
    fn create() -> Result<Self, String> {
        let mut suffix_bytes = [0u8; 8];
        OsRng.fill_bytes(&mut suffix_bytes);
        let root = env::temp_dir().join(format!(
            "usbat_ui_smoke_{}_{}",
            std::process::id(),
            hex::encode(suffix_bytes)
        ));
        fs::create_dir_all(&root).map_err(|e| format!("create sandbox failed: {e}"))?;
        Ok(Self { root })
    }
}

impl Drop for TempSandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

struct RawClientResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

impl RawClientResponse {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

fn send_raw_http(port: u16, raw_request: &[u8]) -> Result<RawClientResponse, String> {
    let addr: SocketAddr = ([127, 0, 0, 1], port).into();
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(3))
        .map_err(|e| format!("connect 127.0.0.1:{port} failed: {e}"))?;
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| format!("set_read_timeout failed: {e}"))?;
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| format!("set_write_timeout failed: {e}"))?;
    stream
        .write_all(raw_request)
        .map_err(|e| format!("write failed: {e}"))?;
    let _ = stream.flush();

    let mut resp_bytes = Vec::new();
    stream
        .read_to_end(&mut resp_bytes)
        .map_err(|e| format!("read failed: {e}"))?;

    let end = find_header_end(&resp_bytes)
        .ok_or_else(|| "response missing CRLFCRLF header terminator".to_string())?;
    let head_str = std::str::from_utf8(&resp_bytes[..end])
        .map_err(|e| format!("response headers invalid UTF-8: {e}"))?;
    let body = String::from_utf8_lossy(&resp_bytes[end + 4..]).into_owned();

    let mut lines = head_str.split("\r\n");
    let status_line = lines.next().ok_or_else(|| "missing status line".to_string())?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| format!("malformed status line: {status_line}"))?
        .parse()
        .map_err(|e| format!("invalid status code: {e}"))?;

    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }

    Ok(RawClientResponse {
        status,
        headers,
        body,
    })
}

fn build_http_req(
    method: &str,
    target: &str,
    host: &str,
    extra_headers: &[(&str, &str)],
    body: Option<&str>,
) -> Vec<u8> {
    let body_bytes = body.unwrap_or("").as_bytes();
    let mut s = format!("{method} {target} HTTP/1.1\r\nHost: {host}\r\n");
    for (k, v) in extra_headers {
        s.push_str(k);
        s.push_str(": ");
        s.push_str(v);
        s.push_str("\r\n");
    }
    if body.is_some() {
        s.push_str("Content-Type: application/json\r\n");
        s.push_str(&format!("Content-Length: {}\r\n", body_bytes.len()));
    }
    s.push_str("Connection: close\r\n\r\n");
    let mut bytes = s.into_bytes();
    bytes.extend_from_slice(body_bytes);
    bytes
}

fn has_all_security_headers(resp: &RawClientResponse) -> bool {
    let csp = resp.header("content-security-policy").unwrap_or("");
    let csp_ok = csp.contains("default-src 'none'")
        && csp.contains("frame-ancestors 'none'")
        && csp.contains("base-uri 'none'")
        && csp.contains("form-action 'none'");
    csp_ok
        && resp.header("x-content-type-options") == Some("nosniff")
        && resp.header("x-frame-options") == Some("DENY")
        && resp.header("referrer-policy") == Some("no-referrer")
        && resp.header("cache-control") == Some("no-store")
}

fn extract_meta_token_from_html(html: &str) -> Option<String> {
    let marker = "<meta name=\"usbat-token\" content=\"";
    let start = html.find(marker)? + marker.len();
    let end = html[start..].find('"')?;
    Some(html[start..start + end].to_string())
}

/// Run the full loopback security & API smoke-test suite on an ephemeral port and temp sandbox.
pub fn run_smoke_test_report() -> SmokeTestReport {
    let mut checks: Vec<SmokeCheckResult> = Vec::new();

    let sandbox = match TempSandbox::create() {
        Ok(sb) => sb,
        Err(err) => {
            checks.push(SmokeCheckResult {
                id: "sandbox_init".to_string(),
                passed: false,
                detail: err,
            });
            return SmokeTestReport {
                status: "FAIL",
                tool_version: TOOL_VERSION.to_string(),
                platform: current_platform_name(),
                bind_addr: "127.0.0.1:0".to_string(),
                checks_passed: 0,
                checks_total: checks.len(),
                checks,
            };
        }
    };

    let outside_sandbox = TempSandbox::create().ok();

    let oneclick_usb = sandbox.root.join("oneclick_usb");
    let key_dir = sandbox.root.join("keys");
    let oneclick_dest = sandbox.root.join("oneclick_dest");
    let _ = fs::create_dir_all(&oneclick_usb);
    let _ = fs::create_dir_all(&key_dir);
    let _ = fs::write(
        oneclick_usb.join("HoSo.txt"),
        b"Noi dung tai lieu 1-cham an toan v3.3",
    );

    let listener = match TcpListener::bind(("127.0.0.1", 0)) {
        Ok(l) => l,
        Err(err) => {
            checks.push(SmokeCheckResult {
                id: "bind_loopback".to_string(),
                passed: false,
                detail: format!("Failed to bind 127.0.0.1:0: {err}"),
            });
            return SmokeTestReport {
                status: "FAIL",
                tool_version: TOOL_VERSION.to_string(),
                platform: current_platform_name(),
                bind_addr: "127.0.0.1:0".to_string(),
                checks_passed: 0,
                checks_total: checks.len(),
                checks,
            };
        }
    };
    let port = listener.local_addr().map(|a| a.port()).unwrap_or(0);
    let boot_nonce = generate_session_token();
    let ctx = Arc::new(ServerContext::new(
        port,
        boot_nonce.clone(),
        None,
        ServerConfig {
            extra_allowed_roots: vec![sandbox.root.clone()],
            test_key_dir: Some(key_dir.clone()),
            idle_shutdown_secs: 0,
            startup_grace_secs: 0,
        },
    ));
    let shutdown = Arc::clone(&ctx.shutdown);

    let server_ctx = Arc::clone(&ctx);
    let server_handle = thread::spawn(move || {
        serve_loop(listener, server_ctx);
    });

    let host = format!("127.0.0.1:{port}");
    let origin = format!("http://127.0.0.1:{port}");

    let mut record = |id: &str, passed: bool, detail: String| {
        checks.push(SmokeCheckResult {
            id: id.to_string(),
            passed,
            detail,
        });
    };

    // 1. Wrong Host rejected (DNS rebinding guard) + all security headers present
    {
        let raw = build_http_req("GET", "/api/health", "evil.attacker.example:1234", &[], None);
        match send_raw_http(port, &raw) {
            Ok(r) => record(
                "sec_wrong_host_403",
                r.status == 403 && has_all_security_headers(&r),
                format!("HTTP {}, sec_headers={}", r.status, has_all_security_headers(&r)),
            ),
            Err(e) => record("sec_wrong_host_403", false, e),
        }
    }

    // 2. Unauthenticated root GET / rejected with 403
    {
        let raw = build_http_req("GET", "/", &host, &[], None);
        match send_raw_http(port, &raw) {
            Ok(r) => record("sec_root_no_auth_403", r.status == 403, format!("HTTP {}", r.status)),
            Err(e) => record("sec_root_no_auth_403", false, e),
        }
    }

    // 3. Bootstrap flow: GET /?boot=<nonce> -> 303 See Other `/` setting HttpOnly cookie
    let mut cookie_pair = String::new();
    {
        let target = format!("/?boot={boot_nonce}");
        let raw = build_http_req("GET", &target, &host, &[], None);
        match send_raw_http(port, &raw) {
            Ok(r) => {
                let location_ok = r.header("location") == Some("/");
                let set_cookie = r.header("set-cookie").unwrap_or("");
                let expected_cookie_prefix = format!("{}=", session_cookie_name(port));
                let attrs_ok = set_cookie.contains(&expected_cookie_prefix)
                    && set_cookie.contains("HttpOnly")
                    && set_cookie.contains("SameSite=Strict")
                    && set_cookie.contains("Path=/");
                if let Some(first_part) = set_cookie.split(';').next() {
                    cookie_pair = first_part.trim().to_string();
                }
                let ok = r.status == 303 && location_ok && attrs_ok && !cookie_pair.is_empty();
                record(
                    "auth_boot_nonce_303_cookie",
                    ok,
                    format!("HTTP {}, location={:?}, cookie_attrs={attrs_ok}", r.status, r.header("location")),
                );
            }
            Err(e) => record("auth_boot_nonce_303_cookie", false, e),
        }
    }

    // 4. Replay of consumed boot_nonce MUST return 403
    {
        let target = format!("/?boot={boot_nonce}");
        let raw = build_http_req("GET", &target, &host, &[], None);
        match send_raw_http(port, &raw) {
            Ok(r) => record(
                "sec_boot_nonce_replay_403",
                r.status == 403,
                format!("HTTP {}", r.status),
            ),
            Err(e) => record("sec_boot_nonce_replay_403", false, e),
        }
    }

    // 5. GET / with HttpOnly cookie returns 200 HTML with per-response CSP nonce & CSRF token (not session cookie)
    let mut csrf_token = String::new();
    {
        let raw = build_http_req("GET", "/", &host, &[("Cookie", &cookie_pair)], None);
        match send_raw_http(port, &raw) {
            Ok(r) => {
                csrf_token = extract_meta_token_from_html(&r.body).unwrap_or_default();
                let csp = r.header("content-security-policy").unwrap_or("");
                let nonce_csp_ok = csp.contains("script-src 'nonce-")
                    && !csp.contains("script-src 'unsafe-inline'")
                    && csp.contains("form-action 'none'");
                let no_cookie_leak_in_html = !cookie_pair.contains(&csrf_token)
                    && !r.body.contains(&boot_nonce)
                    && !r.body.contains(&ctx.session_cookie);
                let ok = r.status == 200
                    && has_all_security_headers(&r)
                    && nonce_csp_ok
                    && !csrf_token.is_empty()
                    && no_cookie_leak_in_html
                    && r.body.contains("USB An Toàn")
                    && r.body.contains("Bảo vệ USB này")
                    && r.body.contains("Quét &amp; Làm sạch")
                    && r.body.contains("Lấy tài liệu sạch")
                    && r.body.contains("<details id=\"advancedDrawer\" class=\"advanced-drawer\">")
                    && !r.body.contains("innerHTML");
                record(
                    "ui_dashboard_200",
                    ok,
                    format!("HTTP {}, nonce_csp={nonce_csp_ok}, csrf_len={}", r.status, csrf_token.len()),
                );
            }
            Err(e) => record("ui_dashboard_200", false, e),
        }
    }

    // 6. Security: Missing CSRF or missing Cookie or wrong CSRF rejected with 403
    {
        let raw_no_csrf = build_http_req("GET", "/api/health", &host, &[("Cookie", &cookie_pair)], None);
        let r1 = send_raw_http(port, &raw_no_csrf).map(|r| r.status).unwrap_or(0);

        let raw_no_cookie = build_http_req("GET", "/api/health", &host, &[("X-USBAT-Token", &csrf_token)], None);
        let r2 = send_raw_http(port, &raw_no_cookie).map(|r| r.status).unwrap_or(0);

        let wrong_tok = "00".repeat(32);
        let raw_bad_csrf = build_http_req(
            "GET",
            "/api/health",
            &host,
            &[("Cookie", &cookie_pair), ("X-USBAT-Token", &wrong_tok)],
            None,
        );
        let r3 = send_raw_http(port, &raw_bad_csrf).map(|r| r.status).unwrap_or(0);

        record(
            "sec_cookie_and_csrf_enforced_403",
            r1 == 403 && r2 == 403 && r3 == 403,
            format!("no_csrf={r1}, no_cookie={r2}, bad_csrf={r3}"),
        );
    }

    // 7. Security: Cross-origin Origin & Sec-Fetch-Site rejected with 403
    {
        let body = r#"{"path":"/etc/."}"#;
        let raw_origin = build_http_req(
            "POST",
            "/api/scan",
            &host,
            &[
                ("Cookie", &cookie_pair),
                ("X-USBAT-Token", &csrf_token),
                ("Origin", "https://evil.example"),
            ],
            Some(body),
        );
        let r1 = send_raw_http(port, &raw_origin).map(|r| r.status).unwrap_or(0);

        let raw_sfs = build_http_req(
            "POST",
            "/api/scan",
            &host,
            &[
                ("Cookie", &cookie_pair),
                ("X-USBAT-Token", &csrf_token),
                ("Sec-Fetch-Site", "cross-site"),
            ],
            Some(body),
        );
        let r2 = send_raw_http(port, &raw_sfs).map(|r| r.status).unwrap_or(0);

        record(
            "sec_bad_origin_and_sfs_403",
            r1 == 403 && r2 == 403,
            format!("origin={r1}, sec_fetch_site={r2}"),
        );
    }

    // 8. Security: Oversized body > 64 KiB -> 413 & Oversized headers > 16 KiB -> 431
    {
        let raw_413 = format!(
            "POST /api/scan HTTP/1.1\r\nHost: {host}\r\nCookie: {cookie_pair}\r\nX-USBAT-Token: {csrf_token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            MAX_BODY_BYTES + 128
        );
        let s413 = send_raw_http(port, raw_413.as_bytes()).map(|r| r.status).unwrap_or(0);
        record("sec_body_cap_413", s413 == 413, format!("HTTP {s413}"));

        let pad = "x".repeat(MAX_HEADER_BYTES + 512);
        let raw_431 = format!("GET /api/health HTTP/1.1\r\nHost: {host}\r\nX-Pad: {pad}\r\n\r\n");
        let addr: SocketAddr = ([127, 0, 0, 1], port).into();
        let s431 = TcpStream::connect_timeout(&addr, Duration::from_secs(3))
            .ok()
            .and_then(|mut s| {
                let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                let _ = s.set_write_timeout(Some(Duration::from_secs(5)));
                let _ = s.write_all(raw_431.as_bytes());
                let mut buf = Vec::new();
                let _ = s.read_to_end(&mut buf);
                String::from_utf8_lossy(&buf)
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .and_then(|c| c.parse::<u16>().ok())
            })
            .unwrap_or(0);
        record("sec_header_cap_431", s431 == 431, format!("HTTP {s431}"));
    }

    // 9. Security: Arbitrary host-folder rejection (`/etc/.` -> 400/403) + non-USB outside extra_allowed_roots -> 403
    {
        let body_etc = json!({ "path": "/etc/.", "allow_non_usb": true }).to_string();
        let raw_etc = build_http_req(
            "POST",
            "/api/scan",
            &host,
            &[
                ("Cookie", &cookie_pair),
                ("X-USBAT-Token", &csrf_token),
                ("Origin", &origin),
            ],
            Some(&body_etc),
        );
        let s_etc = send_raw_http(port, &raw_etc).map(|r| r.status).unwrap_or(0);

        let non_usb_status = if let Some(ref outside) = outside_sandbox {
            let body_noflag = json!({ "path": outside.root.to_string_lossy() }).to_string();
            let raw_noflag = build_http_req(
                "POST",
                "/api/oneclick-clean",
                &host,
                &[
                    ("Cookie", &cookie_pair),
                    ("X-USBAT-Token", &csrf_token),
                    ("Origin", &origin),
                ],
                Some(&body_noflag),
            );
            send_raw_http(port, &raw_noflag).map(|r| r.status).unwrap_or(0)
        } else {
            403
        };

        record(
            "sec_fs_scope_guard_403",
            (s_etc == 400 || s_etc == 403) && non_usb_status == 403,
            format!("etc_dot={s_etc}, non_usb_without_flag={non_usb_status}"),
        );
    }

    // 10. Dead legacy routes removed (404) & 415 Unsupported Media Type enforced on POST
    {
        let r_seal = send_raw_http(
            port,
            &build_http_req(
                "POST",
                "/api/seal",
                &host,
                &[("Cookie", &cookie_pair), ("X-USBAT-Token", &csrf_token)],
                Some("{}"),
            ),
        )
        .map(|r| r.status)
        .unwrap_or(0);
        let r_clean = send_raw_http(
            port,
            &build_http_req(
                "POST",
                "/api/clean",
                &host,
                &[("Cookie", &cookie_pair), ("X-USBAT-Token", &csrf_token)],
                Some("{}"),
            ),
        )
        .map(|r| r.status)
        .unwrap_or(0);
        let r_safecopy = send_raw_http(
            port,
            &build_http_req(
                "POST",
                "/api/safe-copy",
                &host,
                &[("Cookie", &cookie_pair), ("X-USBAT-Token", &csrf_token)],
                Some("{}"),
            ),
        )
        .map(|r| r.status)
        .unwrap_or(0);
        let r_qget = send_raw_http(
            port,
            &build_http_req(
                "GET",
                "/api/quarantine?path=/tmp",
                &host,
                &[("Cookie", &cookie_pair), ("X-USBAT-Token", &csrf_token)],
                None,
            ),
        )
        .map(|r| r.status)
        .unwrap_or(0);
        record(
            "sec_dead_routes_removed_404",
            r_seal == 404 && r_clean == 404 && r_safecopy == 404 && r_qget == 404,
            format!("seal={r_seal}, clean={r_clean}, safe_copy={r_safecopy}, get_quarantine={r_qget}"),
        );

        let raw_415 = format!(
            "POST /api/heartbeat HTTP/1.1\r\nHost: {host}\r\nCookie: {cookie_pair}\r\nX-USBAT-Token: {csrf_token}\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi"
        );
        let r_415 = send_raw_http(port, raw_415.as_bytes())
            .map(|r| r.status)
            .unwrap_or(0);
        record("sec_unsupported_media_415", r_415 == 415, format!("HTTP {r_415}"));
    }

    // 11. Core Read/Status APIs: GET /api/health, POST /api/heartbeat, GET /api/usbs, GET /api/autostart
    {
        let raw_health = build_http_req(
            "GET",
            "/api/health",
            &host,
            &[("Cookie", &cookie_pair), ("X-USBAT-Token", &csrf_token), ("Origin", &origin)],
            None,
        );
        match send_raw_http(port, &raw_health) {
            Ok(r) => {
                let v: Value = serde_json::from_str(&r.body).unwrap_or(Value::Null);
                let ok = r.status == 200 && v["ok"] == true && v["version"].as_str() == Some(TOOL_VERSION);
                record("api_health_200", ok, format!("HTTP {}, version={}", r.status, v["version"]));
            }
            Err(e) => record("api_health_200", false, e),
        }

        let raw_hb = build_http_req(
            "POST",
            "/api/heartbeat",
            &host,
            &[("Cookie", &cookie_pair), ("X-USBAT-Token", &csrf_token), ("Origin", &origin)],
            Some("{}"),
        );
        match send_raw_http(port, &raw_hb) {
            Ok(r) => {
                let v: Value = serde_json::from_str(&r.body).unwrap_or(Value::Null);
                record("api_heartbeat_200", r.status == 200 && v["ok"] == true, format!("HTTP {}", r.status));
            }
            Err(e) => record("api_heartbeat_200", false, e),
        }

        let raw_usbs = build_http_req(
            "GET",
            "/api/usbs",
            &host,
            &[("Cookie", &cookie_pair), ("X-USBAT-Token", &csrf_token)],
            None,
        );
        match send_raw_http(port, &raw_usbs) {
            Ok(r) => {
                let v: Value = serde_json::from_str(&r.body).unwrap_or(Value::Null);
                record(
                    "api_usbs_200",
                    r.status == 200 && v["ok"] == true && v["usbs"].is_array(),
                    format!("HTTP {}, count={}", r.status, v["count"]),
                );
            }
            Err(e) => record("api_usbs_200", false, e),
        }

        let raw_auto = build_http_req(
            "GET",
            "/api/autostart",
            &host,
            &[("Cookie", &cookie_pair), ("X-USBAT-Token", &csrf_token), ("Origin", &origin)],
            None,
        );
        match send_raw_http(port, &raw_auto) {
            Ok(r) => {
                let v: Value = serde_json::from_str(&r.body).unwrap_or(Value::Null);
                let ok = r.status == 200
                    && v["ok"] == true
                    && v["status"]["platform"].is_string()
                    && v["status"]["enabled"].is_boolean()
                    && v["status"]["supported"].is_boolean();
                record("api_autostart_get_200", ok, format!("HTTP {}, platform={}", r.status, v["status"]["platform"]));
            }
            Err(e) => record("api_autostart_get_200", false, e),
        }
    }

    // 12..19. Full 1-Click API Round-Trip (oneclick-protect, scan, oneclick-clean, oneclick-copy, quarantine, restore, selftest-ro)
    {
        let mut fake_lnk = vec![
            0x4C, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
        ];
        fake_lnk.extend_from_slice(b"cmd.exe /c powershell -enc AAAA");
        let _ = fs::write(oneclick_usb.join("Trap1Click.lnk"), &fake_lnk);

        let oc_usb_str = oneclick_usb.to_string_lossy().into_owned();
        let oc_dest_str = oneclick_dest.to_string_lossy().into_owned();

        // 12. POST /api/oneclick-protect
        {
            let body = json!({ "path": oc_usb_str, "label": "ONECLICK_USB" }).to_string();
            let raw = build_http_req(
                "POST",
                "/api/oneclick-protect",
                &host,
                &[("Cookie", &cookie_pair), ("X-USBAT-Token", &csrf_token), ("Origin", &origin)],
                Some(&body),
            );
            match send_raw_http(port, &raw) {
                Ok(r) => {
                    let v: Value = serde_json::from_str(&r.body).unwrap_or(Value::Null);
                    let st = v["report"]["status"].as_str().unwrap_or("");
                    let ok = r.status == 200
                        && v["ok"] == true
                        && (st == "CLEANED_AND_PROTECTED" || st == "PROTECTED")
                        && v["report"]["files_protected"].as_u64().unwrap_or(0) >= 1
                        && v["report"]["threats_cleaned"].as_u64().unwrap_or(0) >= 1;
                    record("api_oneclick_protect_200", ok, format!("HTTP {}, status={st}", r.status));
                }
                Err(e) => record("api_oneclick_protect_200", false, e),
            }
        }

        // 13. POST /api/scan (clean)
        {
            let body = json!({ "path": oc_usb_str }).to_string();
            let raw = build_http_req(
                "POST",
                "/api/scan",
                &host,
                &[("Cookie", &cookie_pair), ("X-USBAT-Token", &csrf_token), ("Origin", &origin)],
                Some(&body),
            );
            match send_raw_http(port, &raw) {
                Ok(r) => {
                    let v: Value = serde_json::from_str(&r.body).unwrap_or(Value::Null);
                    let ok = r.status == 200
                        && v["ok"] == true
                        && v["report"]["verdict"].as_str() == Some("Clean");
                    record("api_scan_clean_200", ok, format!("HTTP {}, verdict={}", r.status, v["report"]["verdict"]));
                }
                Err(e) => record("api_scan_clean_200", false, e),
            }
        }

        // 14. Drop disguised ELF + check POST /api/scan (infected/tampered)
        let _ = fs::write(oneclick_usb.join("NewWorm.pdf"), b"\x7fELFmalicious");
        {
            let body = json!({ "path": oc_usb_str }).to_string();
            let raw = build_http_req(
                "POST",
                "/api/scan",
                &host,
                &[("Cookie", &cookie_pair), ("X-USBAT-Token", &csrf_token), ("Origin", &origin)],
                Some(&body),
            );
            match send_raw_http(port, &raw) {
                Ok(r) => {
                    let v: Value = serde_json::from_str(&r.body).unwrap_or(Value::Null);
                    let findings_len = v["report"]["findings"].as_array().map(|a| a.len()).unwrap_or(0);
                    let ok = r.status == 200
                        && v["ok"] == true
                        && v["report"]["verdict"].as_str() != Some("Clean")
                        && findings_len >= 1;
                    record("api_scan_infected_200", ok, format!("HTTP {}, verdict={}, findings={findings_len}", r.status, v["report"]["verdict"]));
                }
                Err(e) => record("api_scan_infected_200", false, e),
            }
        }

        // 15. POST /api/oneclick-copy (blocks NewWorm.pdf, copies HoSo.txt)
        {
            let body = json!({
                "path": oc_usb_str,
                "dest_dir": oc_dest_str,
                "open_folder": false
            })
            .to_string();
            let raw = build_http_req(
                "POST",
                "/api/oneclick-copy",
                &host,
                &[("Cookie", &cookie_pair), ("X-USBAT-Token", &csrf_token), ("Origin", &origin)],
                Some(&body),
            );
            match send_raw_http(port, &raw) {
                Ok(r) => {
                    let v: Value = serde_json::from_str(&r.body).unwrap_or(Value::Null);
                    let copied = v["report"]["copied_count"].as_u64().unwrap_or(0);
                    let blocked = v["report"]["blocked_count"].as_u64().unwrap_or(0);
                    let ok = r.status == 200
                        && v["ok"] == true
                        && copied >= 1
                        && blocked >= 1
                        && oneclick_dest.join("HoSo.txt").is_file()
                        && !oneclick_dest.join("NewWorm.pdf").exists();
                    record("api_oneclick_copy_200", ok, format!("HTTP {}, copied={copied}, blocked={blocked}", r.status));
                }
                Err(e) => record("api_oneclick_copy_200", false, e),
            }
        }

        // 16. POST /api/oneclick-clean
        {
            let body = json!({ "path": oc_usb_str }).to_string();
            let raw = build_http_req(
                "POST",
                "/api/oneclick-clean",
                &host,
                &[("Cookie", &cookie_pair), ("X-USBAT-Token", &csrf_token), ("Origin", &origin)],
                Some(&body),
            );
            match send_raw_http(port, &raw) {
                Ok(r) => {
                    let v: Value = serde_json::from_str(&r.body).unwrap_or(Value::Null);
                    let cleaned = v["report"]["threats_cleaned"].as_u64().unwrap_or(0);
                    let ok = r.status == 200
                        && v["ok"] == true
                        && cleaned >= 1
                        && !oneclick_usb.join("NewWorm.pdf").exists();
                    record("api_oneclick_clean_200", ok, format!("HTTP {}, cleaned={cleaned}", r.status));
                }
                Err(e) => record("api_oneclick_clean_200", false, e),
            }
        }

        // 17. POST /api/quarantine
        let mut first_q_name: Option<String> = None;
        {
            let body = json!({ "path": oc_usb_str }).to_string();
            let raw = build_http_req(
                "POST",
                "/api/quarantine",
                &host,
                &[("Cookie", &cookie_pair), ("X-USBAT-Token", &csrf_token), ("Origin", &origin)],
                Some(&body),
            );
            match send_raw_http(port, &raw) {
                Ok(r) => {
                    let v: Value = serde_json::from_str(&r.body).unwrap_or(Value::Null);
                    let items = v["items"].as_array();
                    let count = items.map(|a| a.len()).unwrap_or(0);
                    if let Some(arr) = items {
                        first_q_name = arr
                            .first()
                            .and_then(|item| item["quarantine_name"].as_str())
                            .map(|s| s.to_string());
                    }
                    let ok = r.status == 200 && v["ok"] == true && count >= 2;
                    record("api_quarantine_200", ok, format!("HTTP {}, items={count}", r.status));
                }
                Err(e) => record("api_quarantine_200", false, e),
            }
        }

        // 18. POST /api/restore
        {
            if let Some(q_name) = first_q_name {
                let body = json!({
                    "path": oc_usb_str,
                    "quarantine_name": q_name
                })
                .to_string();
                let raw = build_http_req(
                    "POST",
                    "/api/restore",
                    &host,
                    &[("Cookie", &cookie_pair), ("X-USBAT-Token", &csrf_token), ("Origin", &origin)],
                    Some(&body),
                );
                match send_raw_http(port, &raw) {
                    Ok(r) => {
                        let v: Value = serde_json::from_str(&r.body).unwrap_or(Value::Null);
                        let restored_rel = v["report"]["restored_to"].as_str().unwrap_or("");
                        let ok = r.status == 200
                            && v["ok"] == true
                            && !restored_rel.is_empty()
                            && oneclick_usb.join(restored_rel).is_file();
                        record("api_restore_200", ok, format!("HTTP {}, restored_to={restored_rel}", r.status));
                    }
                    Err(e) => record("api_restore_200", false, e),
                }
            } else {
                record("api_restore_200", false, "No quarantined item found to restore".to_string());
            }
        }

        // 19. POST /api/selftest-ro
        {
            let body = json!({ "path": oc_usb_str }).to_string();
            let raw = build_http_req(
                "POST",
                "/api/selftest-ro",
                &host,
                &[("Cookie", &cookie_pair), ("X-USBAT-Token", &csrf_token), ("Origin", &origin)],
                Some(&body),
            );
            match send_raw_http(port, &raw) {
                Ok(r) => {
                    let v: Value = serde_json::from_str(&r.body).unwrap_or(Value::Null);
                    let ok = r.status == 200 && v["ok"] == true && v["report"]["is_hardware_readonly"] == false;
                    record("api_selftest_ro_200", ok, format!("HTTP {}", r.status));
                }
                Err(e) => record("api_selftest_ro_200", false, e),
            }
        }
    }

    // 20. Clean shutdown via POST /api/shutdown
    {
        let raw = build_http_req(
            "POST",
            "/api/shutdown",
            &host,
            &[("Cookie", &cookie_pair), ("X-USBAT-Token", &csrf_token), ("Origin", &origin)],
            Some("{}"),
        );
        match send_raw_http(port, &raw) {
            Ok(r) => record("api_shutdown_200", r.status == 200, format!("HTTP {}", r.status)),
            Err(e) => record("api_shutdown_200", false, e),
        }
    }

    shutdown.store(true, Ordering::SeqCst);
    let _ = server_handle.join();

    let checks_total = checks.len();
    let checks_passed = checks.iter().filter(|c| c.passed).count();
    let status = if checks_passed == checks_total && checks_total > 0 {
        "PASS"
    } else {
        "FAIL"
    };

    SmokeTestReport {
        status,
        tool_version: TOOL_VERSION.to_string(),
        platform: current_platform_name(),
        bind_addr: format!("127.0.0.1:{port}"),
        checks_passed,
        checks_total,
        checks,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn session_token_is_64_hex_and_unique() {
        let t1 = generate_session_token();
        let t2 = generate_session_token();
        assert_eq!(t1.len(), 64);
        assert_eq!(t2.len(), 64);
        assert!(t1.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(t1, t2);
        let n1 = generate_csp_nonce();
        assert_eq!(n1.len(), 32);
    }

    #[test]
    fn constant_time_eq_works_correctly() {
        assert!(constant_time_eq(b"abcdef0123", b"abcdef0123"));
        assert!(!constant_time_eq(b"abcdef0123", b"abcdef0124"));
        assert!(!constant_time_eq(b"short", b"longer"));
        assert!(constant_time_eq(b"", b""));
    }

    #[test]
    fn host_and_origin_allowlists_block_dns_rebinding_and_csrf() {
        assert!(is_valid_host("127.0.0.1:45123", 45123));
        assert!(is_valid_host("localhost:45123", 45123));
        assert!(is_valid_host("LOCALHOST:45123", 45123));
        assert!(!is_valid_host("127.0.0.1:9999", 45123));
        assert!(!is_valid_host("127.0.0.1", 45123));
        assert!(!is_valid_host("evil.com:45123", 45123));
        assert!(!is_valid_host("127.0.0.1.evil.com:45123", 45123));
        assert!(!is_valid_host("0.0.0.0:45123", 45123));

        assert!(is_valid_origin("http://127.0.0.1:45123", 45123));
        assert!(is_valid_origin("http://localhost:45123", 45123));
        assert!(!is_valid_origin("https://127.0.0.1:45123", 45123));
        assert!(!is_valid_origin("http://127.0.0.1:45124", 45123));
        assert!(!is_valid_origin("http://evil.example", 45123));
        assert!(!is_valid_origin("null", 45123));
    }

    #[test]
    fn embedded_dashboard_has_zero_dom_xss_sinks_and_zero_external_urls() {
        let html = webui_html::DASHBOARD_HTML_TEMPLATE;
        assert!(!html.contains("innerHTML"), "Must NEVER use innerHTML");
        assert!(!html.contains("outerHTML"), "Must NEVER use outerHTML");
        assert!(
            !html.contains("insertAdjacentHTML"),
            "Must NEVER use insertAdjacentHTML"
        );
        assert!(!html.contains("document.write"), "Must NEVER use document.write");
        assert!(!html.contains("eval("), "Must NEVER use eval");
        assert!(!html.contains("new Function"), "Must NEVER use new Function");
        assert!(!html.contains("http://"), "Must have ZERO external http:// links");
        assert!(!html.contains("https://"), "Must have ZERO external https:// links");
        assert!(html.contains("document.createElement"));
        assert!(html.contains(".textContent"));
        assert!(html.contains("X-USBAT-Token"));
        assert!(html.contains("/api/heartbeat"));
        assert!(html.contains("/api/oneclick-protect"));
        assert!(html.contains("/api/oneclick-clean"));
        assert!(html.contains("/api/oneclick-copy"));
        assert!(html.contains("/api/autostart"));
        assert!(html.contains("<script nonce=\"__USBAT_CSP_NONCE__\">"));
        assert!(html.contains("<details id=\"advancedDrawer\" class=\"advanced-drawer\">"));
        assert!(html.contains("@media (prefers-reduced-motion: reduce)"));
        assert!(!html.contains("window.confirm("), "Must NEVER use window.confirm");
        assert!(!html.contains("window.alert("), "Must NEVER use window.alert");
        assert!(!html.contains("window.prompt("), "Must NEVER use window.prompt");
        assert!(html.contains("createSvgIcon"));
        assert!(html.contains("activeThreatAlert"));
        assert!(html.contains("2. Chọn thao tác"));
        assert!(html.contains("Cắm USB → Quét & Dọn → Chép sạch"));
        assert!(html.contains("--accent: #2563eb;"));
        assert!(!html.contains("--accent: #3b82f6;"), "Must NOT use low-contrast #3b82f6 dark accent");
        for ch in html.chars() {
            let cp = ch as u32;
            let is_emoji = matches!(
                cp,
                0x2600..=0x27BF | 0x1F300..=0x1FAFF | 0xFE0F
            );
            assert!(
                !is_emoji,
                "Dashboard template must contain zero UI emojis (found U+{cp:04X})"
            );
        }
    }

    #[test]
    fn dangerous_system_root_guard_blocks_os_roots_and_prefixes_but_allows_mounts() {
        assert!(is_dangerous_system_root("/"));
        assert!(is_dangerous_system_root("/etc"));
        assert!(is_dangerous_system_root("/etc/."));
        assert!(is_dangerous_system_root("/usr/local"));
        assert!(is_dangerous_system_root("/proc"));
        assert!(is_dangerous_system_root("/sys/kernel"));
        assert!(is_dangerous_system_root("/dev/shm"));
        assert!(is_dangerous_system_root("/home"));
        assert!(is_dangerous_system_root("/Users"));
        assert!(is_dangerous_system_root("/tmp"));
        assert!(is_dangerous_system_root("/var"));
        assert!(is_dangerous_system_root("/private/var"));
        assert!(is_dangerous_system_root("/System/Library"));
        assert!(is_dangerous_system_root("/Applications"));
        assert!(is_dangerous_system_root("C:\\"));
        assert!(is_dangerous_system_root("C:\\Users"));
        assert!(is_dangerous_system_root("C:\\ProgramData\\App"));
        assert!(is_dangerous_system_root("C:\\Windows\\System32"));
        assert!(is_dangerous_system_root("\\\\?\\C:\\Windows"));
        assert!(is_dangerous_system_root("C:\\Program Files (x86)\\App"));
        assert!(!is_dangerous_system_root("E:\\"));
        assert!(!is_dangerous_system_root("/Volumes/MYUSB"));
        assert!(!is_dangerous_system_root("/media/user/USB"));
        assert!(!is_dangerous_system_root("/tmp/usbat_test"));
        assert!(!is_dangerous_system_root("/home/alice/usbat_sandbox"));
        assert!(!is_dangerous_system_root("/private/var/folders/ab/cd/T/usbat_sandbox"));
    }

    #[test]
    fn canonical_fs_scope_blocks_home_sensitive_dirs_and_missing_ancestor_inside_source() {
        let dir = tempdir().expect("tempdir");
        let src = dir.path().join("usb_src");
        let non_exist_inside = src.join("sub").join("missing_dest");
        fs::create_dir_all(&src).expect("mkdir src");

        assert!(is_dest_inside_source(&src, &non_exist_inside));
        assert!(!is_dest_inside_source(&src, &dir.path().join("clean_out")));

        // Verify sensitive user dirs are flagged on both USB target and SafeCopyDest where expected
        if let Some(home) = collect_home_roots().into_iter().next() {
            let ssh = home.join(".ssh");
            let desktop = home.join("Desktop");
            let launch_agents = home.join("Library").join("LaunchAgents");
            let xdg_auto = home.join(".config").join("autostart");

            assert!(is_sensitive_user_dir(&home, PathScopeKind::UsbOrManualTarget));
            assert!(is_sensitive_user_dir(&home, PathScopeKind::SafeCopyDest));
            assert!(is_sensitive_user_dir(&ssh, PathScopeKind::UsbOrManualTarget));
            assert!(is_sensitive_user_dir(&ssh, PathScopeKind::SafeCopyDest));
            assert!(is_sensitive_user_dir(&launch_agents, PathScopeKind::SafeCopyDest));
            assert!(is_sensitive_user_dir(&xdg_auto, PathScopeKind::SafeCopyDest));
            assert!(is_sensitive_user_dir(&desktop, PathScopeKind::UsbOrManualTarget));
            assert!(!is_sensitive_user_dir(&desktop.join("USBAnToan_TaiLieuSach"), PathScopeKind::SafeCopyDest));
        }
    }

    #[test]
    fn temp_redirect_html_has_strict_perms_and_no_secrets_leak_on_cleanup() {
        let p = create_temp_redirect_html("http://127.0.0.1:45555/?boot=deadbeef").expect("redirect");
        assert!(p.is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let content = fs::read_to_string(&p).expect("read redirect");
        assert!(content.contains("http://127.0.0.1:45555/?boot=deadbeef"));
        let _ = fs::remove_file(&p);
    }

    #[test]
    fn slowloris_deadline_returns_408_request_timeout() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
        let port = listener.local_addr().unwrap().port();
        let client_handle = thread::spawn(move || {
            let mut client = TcpStream::connect(("127.0.0.1", port)).expect("connect");
            let _ = client.write_all(b"GET / HTTP/1.1\r\nHost: 127.0.0.1:");
            thread::sleep(Duration::from_millis(400));
        });
        let (mut server_stream, _) = listener.accept().expect("accept");
        let res = read_http_request(&mut server_stream, Duration::from_millis(120));
        let err_resp = res.err().expect("expected 408 timeout");
        assert_eq!(err_resp.status_code, 408);
        let _ = client_handle.join();
    }

    #[test]
    fn idle_auto_shutdown_exits_when_no_heartbeat() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
        let port = listener.local_addr().unwrap().port();
        let ctx = Arc::new(ServerContext::new(
            port,
            generate_session_token(),
            None,
            ServerConfig {
                extra_allowed_roots: Vec::new(),
                test_key_dir: None,
                idle_shutdown_secs: 1,
                startup_grace_secs: 0,
            },
        ));
        let server_ctx = Arc::clone(&ctx);
        let handle = thread::spawn(move || {
            serve_loop(listener, server_ctx);
        });
        // Should automatically shut down cleanly after ~1s idle without calling /api/shutdown.
        handle.join().expect("serve_loop exited cleanly on idle");
        assert!(ctx.shutdown.load(Ordering::SeqCst));
    }

    #[test]
    fn session_cookie_is_scoped_by_port_and_isolates_concurrent_servers() {
        assert_eq!(session_cookie_name(45101), "usbat_session_45101");
        assert_eq!(session_cookie_name(45102), "usbat_session_45102");
        assert_ne!(session_cookie_name(45101), session_cookie_name(45102));

        let boot1 = generate_session_token();
        let boot2 = generate_session_token();
        let ctx1 = ServerContext::new(45101, boot1.clone(), None, ServerConfig::default());
        let ctx2 = ServerContext::new(45102, boot2.clone(), None, ServerConfig::default());

        let r1 = dispatch_request(
            &HttpRequest {
                method: "GET".to_string(),
                path: "/".to_string(),
                query: format!("boot={boot1}"),
                headers: vec![("Host".to_string(), "127.0.0.1:45101".to_string())],
                body: Vec::new(),
            },
            &ctx1,
        );
        assert_eq!(r1.status_code, 303);
        let sc1 = r1
            .extra_headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
            .map(|(_, v)| v.as_str())
            .unwrap_or("");
        assert!(sc1.starts_with("usbat_session_45101="));

        let r2 = dispatch_request(
            &HttpRequest {
                method: "GET".to_string(),
                path: "/".to_string(),
                query: format!("boot={boot2}"),
                headers: vec![("Host".to_string(), "127.0.0.1:45102".to_string())],
                body: Vec::new(),
            },
            &ctx2,
        );
        assert_eq!(r2.status_code, 303);
        let sc2 = r2
            .extra_headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
            .map(|(_, v)| v.as_str())
            .unwrap_or("");
        assert!(sc2.starts_with("usbat_session_45102="));

        // Combined browser Cookie header keeps both concurrent sessions isolated and valid.
        let combined_cookie = format!(
            "usbat_session_45101={}; usbat_session_45102={}",
            ctx1.session_cookie, ctx2.session_cookie
        );
        let ok1 = dispatch_request(
            &HttpRequest {
                method: "GET".to_string(),
                path: "/api/health".to_string(),
                query: String::new(),
                headers: vec![
                    ("Host".to_string(), "127.0.0.1:45101".to_string()),
                    ("Cookie".to_string(), combined_cookie.clone()),
                    ("X-USBAT-Token".to_string(), ctx1.csrf_token.clone()),
                ],
                body: Vec::new(),
            },
            &ctx1,
        );
        assert_eq!(ok1.status_code, 200);

        let ok2 = dispatch_request(
            &HttpRequest {
                method: "GET".to_string(),
                path: "/api/health".to_string(),
                query: String::new(),
                headers: vec![
                    ("Host".to_string(), "127.0.0.1:45102".to_string()),
                    ("Cookie".to_string(), combined_cookie),
                    ("X-USBAT-Token".to_string(), ctx2.csrf_token.clone()),
                ],
                body: Vec::new(),
            },
            &ctx2,
        );
        assert_eq!(ok2.status_code, 200);

        // Legacy static cookie name or mismatched port cookie must be rejected with 403.
        let legacy_bad = dispatch_request(
            &HttpRequest {
                method: "GET".to_string(),
                path: "/api/health".to_string(),
                query: String::new(),
                headers: vec![
                    ("Host".to_string(), "127.0.0.1:45101".to_string()),
                    ("Cookie".to_string(), format!("usbat_session={}", ctx1.session_cookie)),
                    ("X-USBAT-Token".to_string(), ctx1.csrf_token.clone()),
                ],
                body: Vec::new(),
            },
            &ctx1,
        );
        assert_eq!(legacy_bad.status_code, 403);
    }

    #[test]
    fn graceful_shutdown_drains_active_jobs_before_exit() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
        let port = listener.local_addr().unwrap().port();
        let ctx = Arc::new(ServerContext::new(
            port,
            generate_session_token(),
            None,
            ServerConfig::default(),
        ));

        let job_finished = Arc::new(AtomicBool::new(false));
        let entered_barrier = Arc::new(std::sync::Barrier::new(2));
        let job_ctx = Arc::clone(&ctx);
        let job_done = Arc::clone(&job_finished);
        let worker_barrier = Arc::clone(&entered_barrier);

        let server_ctx = Arc::clone(&ctx);
        let server_handle = thread::spawn(move || {
            serve_loop(listener, server_ctx);
        });

        let worker_handle = thread::spawn(move || {
            let _held = ActiveJobGuard::enter(&job_ctx);
            worker_barrier.wait();
            thread::sleep(Duration::from_millis(160));
            job_done.store(true, Ordering::SeqCst);
            drop(_held);
        });

        // Wait until worker holds ActiveJobGuard, then trigger shutdown.
        entered_barrier.wait();
        ctx.shutdown.store(true, Ordering::SeqCst);
        server_handle.join().expect("serve_loop exits cleanly after draining job");
        assert!(
            job_finished.load(Ordering::SeqCst),
            "serve_loop must wait for active_jobs to complete before returning"
        );
        worker_handle.join().expect("worker joined");

        // Verify drain_active_work remains bounded if a job never completes.
        let stuck_ctx = ServerContext::new(
            0,
            generate_session_token(),
            None,
            ServerConfig::default(),
        );
        stuck_ctx.active_jobs.store(1, Ordering::SeqCst);
        let started = Instant::now();
        drain_active_work(&stuck_ctx, Duration::from_millis(60), Duration::from_millis(20));
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn loopback_smoke_test_passes_all_security_and_api_checks() {
        let report = run_smoke_test_report();
        assert_eq!(
            report.status,
            "PASS",
            "Smoke test failed: {}",
            serde_json::to_string_pretty(&report).unwrap_or_default()
        );
        assert_eq!(report.checks_passed, report.checks_total);
        assert!(report.checks_total >= 20);
    }
}
