//! Hardened Loopback-Only Cross-OS 1-Click Local Web UI Server (`usbat-cli ui`) for **USB An Toàn v3.3**.
//!
//! Pure Rust `std::net::TcpListener` HTTP/1.1 server — zero external web framework crates.
//!
//! Security boundary (`ak-security` / `CONTRACT_V33.md` §3):
//! - Strictly bound to `127.0.0.1:<port>` (never `0.0.0.0`).
//! - Ephemeral 256-bit `OsRng` hex session token verified with constant-time comparison.
//! - Strict `Host` allowlist (`127.0.0.1:<port>` / `localhost:<port>`) on EVERY request (blocks DNS rebinding).
//! - Strict `Origin`, `Sec-Fetch-Site`, and `X-USBAT-Token` CSRF checks on all `/api/*` endpoints.
//! - Strict `16 KiB` header cap, `64 KiB` body cap, `5s` read/write socket timeouts, bounded concurrency.
//! - Strict security response headers (`CSP`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Cache-Control`).

use std::env;
use std::fs;
use std::hint::black_box;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use chrono::{SecondsFormat, Utc};
use clap::Args;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use usbat_core::mount::discover_mounted_usbs;
use usbat_core::vault::{
    clean_usb, default_safe_copy_dest_dir, ensure_personal_keypair, list_quarantine,
    oneclick_protect, oneclick_safe_copy, oneclick_scan_and_clean, restore_from_quarantine,
    safe_copy_from_usb, scan_usb, seal_usb, selftest_hardware_ro, CdrMode, SafeCopyOptions,
};
use usbat_core::TOOL_VERSION;

use crate::autostart;
use crate::webui_html;
use crate::{resolve_personal_verifying_key, EXIT_ERROR, EXIT_OK};

const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_BODY_BYTES: usize = 64 * 1024;
const SOCKET_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_CONCURRENT_CONNECTIONS: usize = 16;

const CSP_HEADER_VALUE: &str = "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'";

#[derive(Args, Debug, Clone, Default)]
pub struct UiArgs {
    /// Cổng TCP cục bộ trên 127.0.0.1 (0 = tự chọn cổng trống an toàn)
    #[arg(long, default_value_t = 0)]
    pub port: u16,

    /// Không tự động mở trình duyệt web khi khởi chạy
    #[arg(long)]
    pub no_open: bool,

    /// Chạy kiểm thử tự động ranh giới bảo mật (403 Host/Token/Origin) & toàn bộ API cục bộ trên sandbox tạm rồi thoát
    #[arg(long)]
    pub smoke_test: bool,
}

#[derive(Debug)]
struct ServerContext {
    port: u16,
    token: String,
    shutdown: Arc<AtomicBool>,
    active_conns: Arc<AtomicUsize>,
}

struct ConnGuard {
    counter: Arc<AtomicUsize>,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::SeqCst);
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

    fn html(status_code: u16, reason: &'static str, html: String) -> Self {
        Self {
            status_code,
            reason,
            content_type: "text/html; charset=utf-8",
            extra_headers: Vec::new(),
            body: html.into_bytes(),
        }
    }

    fn no_content() -> Self {
        Self {
            status_code: 204,
            reason: "No Content",
            content_type: "text/plain; charset=utf-8",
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
            CSP_HEADER_VALUE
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

    let token = generate_session_token();
    let url = format!("http://127.0.0.1:{bound_port}/?token={token}");

    println!("=== USB An Toàn v{TOOL_VERSION} — Giao diện 1 Chạm Cục bộ (Cross-OS Web UI) ===");
    println!("  Địa chỉ cục bộ : 127.0.0.1:{bound_port} (chỉ loopback, không lắng nghe mạng ngoài)");
    println!("  Liên kết phiên : {url}");
    println!("  Bảo mật        : Token 256-bit OsRng + Chống DNS Rebinding + Chống CSRF + CSP nghiêm ngặt");
    println!("  Dừng máy chủ   : Nhấn nút 'Tắt máy chủ' trên giao diện hoặc Ctrl+C trong cửa sổ này.");

    if !args.no_open {
        open_browser_nonblocking(&url);
    }

    let ctx = Arc::new(ServerContext {
        port: bound_port,
        token,
        shutdown: Arc::new(AtomicBool::new(false)),
        active_conns: Arc::new(AtomicUsize::new(0)),
    });

    serve_loop(listener, ctx);
    println!("Đã tắt máy chủ cục bộ USB An Toàn an toàn.");
    EXIT_OK
}

fn serve_loop(listener: TcpListener, ctx: Arc<ServerContext>) {
    for incoming in listener.incoming() {
        if ctx.shutdown.load(Ordering::SeqCst) {
            break;
        }
        let mut stream = match incoming {
            Ok(s) => s,
            Err(_) => continue,
        };
        if ctx.shutdown.load(Ordering::SeqCst) {
            break;
        }

        let prev = ctx.active_conns.fetch_add(1, Ordering::SeqCst);
        if prev >= MAX_CONCURRENT_CONNECTIONS {
            ctx.active_conns.fetch_sub(1, Ordering::SeqCst);
            let _ = stream.set_write_timeout(Some(SOCKET_TIMEOUT));
            HttpResponse::error(503, "Service Unavailable", "Máy chủ đang bận, vui lòng thử lại.")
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
            // Thread spawn failed; guard was moved into closure or dropped safely.
            continue;
        }
    }
}

fn handle_connection(mut stream: TcpStream, ctx: &ServerContext) {
    let _ = stream.set_read_timeout(Some(SOCKET_TIMEOUT));
    let _ = stream.set_write_timeout(Some(SOCKET_TIMEOUT));

    let req = match read_http_request(&mut stream) {
        Ok(r) => r,
        Err(resp) => {
            resp.write_to(&mut stream);
            return;
        }
    };

    let resp = dispatch_request(&req, ctx);
    resp.write_to(&mut stream);

    // If shutdown was requested, nudge the blocking accept() loop on loopback immediately.
    if ctx.shutdown.load(Ordering::SeqCst) {
        let addr: SocketAddr = ([127, 0, 0, 1], ctx.port).into();
        let _ = TcpStream::connect_timeout(&addr, Duration::from_millis(200));
    }
}

fn read_http_request(stream: &mut TcpStream) -> Result<HttpRequest, HttpResponse> {
    let mut raw = Vec::with_capacity(2048);
    let mut chunk = [0u8; 2048];
    let header_end: usize;

    loop {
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

    // 3. Dashboard root HTML (`GET /` or `GET /index.html`).
    if req.method == "GET" && (req.path == "/" || req.path == "/index.html") {
        let query_token = extract_query_param(&req.query, "token");
        let cookie_token = extract_cookie(&req.headers, "usbat_session");

        let authorized = query_token
            .as_deref()
            .map(|t| constant_time_eq(t.as_bytes(), ctx.token.as_bytes()))
            .unwrap_or(false)
            || cookie_token
                .as_deref()
                .map(|t| constant_time_eq(t.as_bytes(), ctx.token.as_bytes()))
                .unwrap_or(false);

        if !authorized {
            return HttpResponse::error(
                403,
                "Forbidden",
                "Thiếu hoặc sai mã phiên truy cập (?token=...). Vui lòng mở lại bằng liên kết từ usbat-cli ui.",
            );
        }

        let html = webui_html::render_dashboard_html(&ctx.token, TOOL_VERSION);
        let cookie = format!(
            "usbat_session={}; Path=/; HttpOnly; SameSite=Strict",
            ctx.token
        );
        return HttpResponse::html(200, "OK", html).with_header("Set-Cookie", cookie);
    }

    // 4. All `/api/*` endpoints enforce Origin + Sec-Fetch-Site + X-USBAT-Token.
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

        let token_hdr = req.first_header("x-usbat-token").unwrap_or("");
        if !constant_time_eq(token_hdr.as_bytes(), ctx.token.as_bytes()) {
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

        return dispatch_api(req, ctx);
    }

    HttpResponse::error(404, "Not Found", "Không tìm thấy đường dẫn yêu cầu.")
}

#[derive(Deserialize)]
struct SealApiReq {
    path: String,
    label: Option<String>,
    force: Option<bool>,
    key_dir: Option<String>,
}

#[derive(Deserialize)]
struct PathKeyApiReq {
    path: String,
    key_dir: Option<String>,
    verifying_key_hex: Option<String>,
}

#[derive(Deserialize)]
struct PathOnlyApiReq {
    path: String,
}

#[derive(Deserialize)]
struct SafeCopyApiReq {
    #[serde(alias = "usb_path")]
    source: String,
    #[serde(alias = "dest_dir")]
    dest: String,
    cdr: Option<String>,
    allow_pdf_active: Option<bool>,
    key_dir: Option<String>,
}

#[derive(Deserialize)]
struct RestoreApiReq {
    path: String,
    quarantine_name: String,
    dest_rel: Option<String>,
}

#[derive(Deserialize)]
struct OneClickProtectApiReq {
    path: String,
    label: Option<String>,
    key_dir: Option<String>,
}

#[derive(Deserialize)]
struct OneClickCleanApiReq {
    path: String,
    key_dir: Option<String>,
}

#[derive(Deserialize)]
struct OneClickCopyApiReq {
    #[serde(alias = "source", alias = "usb_path")]
    path: String,
    #[serde(alias = "dest")]
    dest_dir: Option<String>,
    key_dir: Option<String>,
    open_folder: Option<bool>,
}

#[derive(Deserialize)]
struct AutostartApiReq {
    enabled: bool,
}

fn dispatch_api(req: &HttpRequest, ctx: &ServerContext) -> HttpResponse {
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
            let payload: OneClickProtectApiReq = match parse_json_body(&req.body) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            let target = match validate_user_path(&payload.path, false, true) {
                Ok(p) => p,
                Err(msg) => return HttpResponse::error(400, "Bad Request", &msg),
            };
            let key_dir = payload.key_dir.as_deref().map(PathBuf::from);
            let label = payload
                .label
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            match oneclick_protect(&target, key_dir.as_deref(), label) {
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
            let payload: OneClickCleanApiReq = match parse_json_body(&req.body) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            let target = match validate_user_path(&payload.path, false, true) {
                Ok(p) => p,
                Err(msg) => return HttpResponse::error(400, "Bad Request", &msg),
            };
            let key_dir = payload.key_dir.as_deref().map(PathBuf::from);
            match oneclick_scan_and_clean(&target, key_dir.as_deref()) {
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
            let payload: OneClickCopyApiReq = match parse_json_body(&req.body) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            let source = match validate_user_path(&payload.path, false, false) {
                Ok(p) => p,
                Err(msg) => return HttpResponse::error(400, "Bad Request", &msg),
            };
            let dest = match payload
                .dest_dir
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(raw_dest) => {
                    let parsed = match validate_user_path(raw_dest, true, true) {
                        Ok(p) => p,
                        Err(msg) => return HttpResponse::error(400, "Bad Request", &msg),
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
            let key_dir = payload.key_dir.as_deref().map(PathBuf::from);
            let open_folder = payload.open_folder.unwrap_or(true);
            match oneclick_safe_copy(&source, dest.as_deref(), key_dir.as_deref(), open_folder) {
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
        ("POST", "/api/seal") => {
            let payload: SealApiReq = match parse_json_body(&req.body) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            let target = match validate_user_path(&payload.path, false, true) {
                Ok(p) => p,
                Err(msg) => return HttpResponse::error(400, "Bad Request", &msg),
            };
            let key_dir = payload.key_dir.as_deref().map(PathBuf::from);
            let keypaths = match ensure_personal_keypair(key_dir.as_deref()) {
                Ok(k) => k,
                Err(err) => {
                    return HttpResponse::error(
                        500,
                        "Internal Server Error",
                        &format!("Không thể nạp hoặc tạo khóa cá nhân Ed25519: {err}"),
                    )
                }
            };
            let label = payload
                .label
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("USB_ANTOAN");
            let force = payload.force.unwrap_or(false);
            match seal_usb(&target, &keypaths.signing_key_hex, label, force) {
                Ok(report) => HttpResponse::json(
                    200,
                    "OK",
                    &json!({
                        "ok": true,
                        "newly_created_key": keypaths.newly_created,
                        "public_key_path": keypaths.public_key_path.to_string_lossy(),
                        "report": report,
                    }),
                ),
                Err(err) => HttpResponse::error(
                    400,
                    "Bad Request",
                    &format!("Niêm phong USB thất bại: {err}"),
                ),
            }
        }
        ("POST", "/api/scan") => {
            let payload: PathKeyApiReq = match parse_json_body(&req.body) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            let target = match validate_user_path(&payload.path, false, false) {
                Ok(p) => p,
                Err(msg) => return HttpResponse::error(400, "Bad Request", &msg),
            };
            let key_dir = payload.key_dir.as_deref().map(PathBuf::from);
            let vk = match resolve_personal_verifying_key(
                payload.verifying_key_hex.as_deref(),
                key_dir.as_deref(),
            ) {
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
        ("POST", "/api/clean") => {
            let payload: PathKeyApiReq = match parse_json_body(&req.body) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            let target = match validate_user_path(&payload.path, false, true) {
                Ok(p) => p,
                Err(msg) => return HttpResponse::error(400, "Bad Request", &msg),
            };
            let key_dir = payload.key_dir.as_deref().map(PathBuf::from);
            let vk = match resolve_personal_verifying_key(
                payload.verifying_key_hex.as_deref(),
                key_dir.as_deref(),
            ) {
                Ok(k) => k,
                Err(err) => return HttpResponse::error(400, "Bad Request", &err),
            };
            match clean_usb(&target, vk.as_deref()) {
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
                    &format!("Cách ly mã độc thất bại: {err}"),
                ),
            }
        }
        ("POST", "/api/safe-copy") => {
            let payload: SafeCopyApiReq = match parse_json_body(&req.body) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            let source = match validate_user_path(&payload.source, false, false) {
                Ok(p) => p,
                Err(msg) => return HttpResponse::error(400, "Bad Request", &msg),
            };
            let dest = match validate_user_path(&payload.dest, true, true) {
                Ok(p) => p,
                Err(msg) => return HttpResponse::error(400, "Bad Request", &msg),
            };
            if is_dest_inside_source(&source, &dest) {
                return HttpResponse::error(
                    400,
                    "Bad Request",
                    "Thư mục đích Safe-Copy không được nằm bên trong chính ổ USB nguồn.",
                );
            }
            let cdr_mode = match payload
                .cdr
                .as_deref()
                .unwrap_or("office")
                .trim()
                .to_ascii_lowercase()
                .as_str()
            {
                "office" => CdrMode::OfficeStructuralDisarm,
                "dangerzone" => CdrMode::DangerzoneSubprocess,
                "none" => CdrMode::None,
                other => {
                    return HttpResponse::error(
                        400,
                        "Bad Request",
                        &format!("Chế độ CDR không hợp lệ '{other}' (hỗ trợ: office, dangerzone, none)."),
                    )
                }
            };
            let key_dir = payload.key_dir.as_deref().map(PathBuf::from);
            let vk = match resolve_personal_verifying_key(None, key_dir.as_deref()) {
                Ok(k) => k,
                Err(err) => return HttpResponse::error(400, "Bad Request", &err),
            };
            let options = SafeCopyOptions {
                cdr_mode,
                block_pdf_active: !payload.allow_pdf_active.unwrap_or(false),
                verifying_key_hex: vk,
            };
            match safe_copy_from_usb(&source, &dest, &options) {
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
                    &format!("Chép An Toàn thất bại: {err}"),
                ),
            }
        }
        ("POST", "/api/selftest-ro") => {
            let payload: PathOnlyApiReq = match parse_json_body(&req.body) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            let target = match validate_user_path(&payload.path, false, true) {
                Ok(p) => p,
                Err(msg) => return HttpResponse::error(400, "Bad Request", &msg),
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
            let payload: PathOnlyApiReq = match parse_json_body(&req.body) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            handle_quarantine_list(&payload.path)
        }
        ("GET", "/api/quarantine") => {
            let raw_path = match extract_query_param(&req.query, "path") {
                Some(p) => p,
                None => {
                    return HttpResponse::error(
                        400,
                        "Bad Request",
                        "Thiếu tham số đường dẫn 'path'.",
                    )
                }
            };
            handle_quarantine_list(&raw_path)
        }
        ("POST", "/api/restore") => {
            let payload: RestoreApiReq = match parse_json_body(&req.body) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            let target = match validate_user_path(&payload.path, false, true) {
                Ok(p) => p,
                Err(msg) => return HttpResponse::error(400, "Bad Request", &msg),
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

fn handle_quarantine_list(raw_path: &str) -> HttpResponse {
    let target = match validate_user_path(raw_path, false, false) {
        Ok(p) => p,
        Err(msg) => return HttpResponse::error(400, "Bad Request", &msg),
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

/// Generate a cryptographically random 256-bit (64 lowercase hex chars) session token using `OsRng`.
pub fn generate_session_token() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

/// Constant-time byte-slice comparison to prevent timing side-channels on session token checks.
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

fn validate_user_path(raw: &str, allow_missing: bool, reject_os_root: bool) -> Result<PathBuf, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Đường dẫn không được để trống.".to_string());
    }
    if trimmed.contains('\0') {
        return Err("Đường dẫn chứa ký tự NUL không hợp lệ.".to_string());
    }

    if reject_os_root && is_dangerous_system_root(trimmed) {
        return Err(format!(
            "Từ chối thao tác ghi lên thư mục hệ thống nguy hiểm: '{trimmed}'."
        ));
    }

    let path = PathBuf::from(trimmed);
    if !allow_missing && !path.exists() {
        return Err(format!("Đường dẫn '{}' không tồn tại.", path.display()));
    }
    Ok(path)
}

fn is_dangerous_system_root(raw: &str) -> bool {
    let norm = raw.trim().replace('\\', "/");
    let lower = norm.trim_end_matches('/').to_ascii_lowercase();
    if lower.is_empty() {
        // "/" or "\\"
        return true;
    }
    matches!(
        lower.as_str(),
        "/etc"
            | "/usr"
            | "/bin"
            | "/sbin"
            | "/lib"
            | "/lib64"
            | "/boot"
            | "/system"
            | "/library"
            | "c:"
            | "c:/windows"
            | "c:/program files"
            | "c:/program files (x86)"
    )
}

fn is_dest_inside_source(source: &Path, dest: &Path) -> bool {
    let src_canon = fs::canonicalize(source).unwrap_or_else(|_| source.to_path_buf());
    let dst_canon = fs::canonicalize(dest).unwrap_or_else(|_| dest.to_path_buf());
    dst_canon == src_canon || dst_canon.starts_with(&src_canon)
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

fn open_browser_nonblocking(url: &str) {
    let target = url.to_string();
    let _ = thread::Builder::new()
        .name("usbat-open-browser".to_string())
        .spawn(move || {
            #[cfg(target_os = "windows")]
            {
                let launched = Command::new("rundll32")
                    .args(["url.dll,FileProtocolHandler", &target])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn();
                if launched.is_err() {
                    let _ = Command::new("explorer.exe")
                        .arg(&target)
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .spawn();
                }
            }
            #[cfg(target_os = "macos")]
            {
                let _ = Command::new("open")
                    .arg(&target)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn();
            }
            #[cfg(target_os = "linux")]
            {
                let _ = Command::new("xdg-open")
                    .arg(&target)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn();
            }
        });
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
    resp.header("content-security-policy") == Some(CSP_HEADER_VALUE)
        && resp.header("x-content-type-options") == Some("nosniff")
        && resp.header("x-frame-options") == Some("DENY")
        && resp.header("referrer-policy") == Some("no-referrer")
        && resp.header("cache-control") == Some("no-store")
}

/// Run the full loopback security & API smoke-test suite on an ephemeral port and temp sandbox.
pub fn run_smoke_test_report() -> SmokeTestReport {
    let mut checks: Vec<SmokeCheckResult> = Vec::new();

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
    let token = generate_session_token();
    let shutdown = Arc::new(AtomicBool::new(false));
    let ctx = Arc::new(ServerContext {
        port,
        token: token.clone(),
        shutdown: Arc::clone(&shutdown),
        active_conns: Arc::new(AtomicUsize::new(0)),
    });

    let server_ctx = Arc::clone(&ctx);
    let server_handle = thread::spawn(move || {
        serve_loop(listener, server_ctx);
    });

    let host = format!("127.0.0.1:{port}");
    let origin = format!("http://127.0.0.1:{port}");

    // Helper closure to record a check
    let mut record = |id: &str, passed: bool, detail: String| {
        checks.push(SmokeCheckResult {
            id: id.to_string(),
            passed,
            detail,
        });
    };

    // 1. Security: Wrong Host rejected (DNS rebinding guard) + all security headers present
    {
        let raw = build_http_req(
            "GET",
            "/api/health",
            "evil.attacker.example:1234",
            &[("X-USBAT-Token", &token)],
            None,
        );
        match send_raw_http(port, &raw) {
            Ok(r) => record(
                "sec_wrong_host_403",
                r.status == 403 && has_all_security_headers(&r),
                format!(
                    "HTTP {}, sec_headers={}",
                    r.status,
                    has_all_security_headers(&r)
                ),
            ),
            Err(e) => record("sec_wrong_host_403", false, e),
        }
    }

    // 2. Security: Missing token rejected with 403
    {
        let raw = build_http_req("GET", "/api/health", &host, &[], None);
        match send_raw_http(port, &raw) {
            Ok(r) => record("sec_missing_token_403", r.status == 403, format!("HTTP {}", r.status)),
            Err(e) => record("sec_missing_token_403", false, e),
        }
    }

    // 3. Security: Wrong token rejected with 403
    {
        let raw = build_http_req(
            "GET",
            "/api/health",
            &host,
            &[("X-USBAT-Token", &"00".repeat(32))],
            None,
        );
        match send_raw_http(port, &raw) {
            Ok(r) => record("sec_wrong_token_403", r.status == 403, format!("HTTP {}", r.status)),
            Err(e) => record("sec_wrong_token_403", false, e),
        }
    }

    // 4. Security: Cross-origin Origin rejected with 403
    {
        let body = r#"{"path":"/tmp"}"#;
        let raw = build_http_req(
            "POST",
            "/api/scan",
            &host,
            &[
                ("X-USBAT-Token", &token),
                ("Origin", "https://evil.example"),
            ],
            Some(body),
        );
        match send_raw_http(port, &raw) {
            Ok(r) => record("sec_bad_origin_403", r.status == 403, format!("HTTP {}", r.status)),
            Err(e) => record("sec_bad_origin_403", false, e),
        }
    }

    // 5. Security: Unauthenticated root GET / rejected with 403
    {
        let raw = build_http_req("GET", "/", &host, &[], None);
        match send_raw_http(port, &raw) {
            Ok(r) => record("sec_root_no_token_403", r.status == 403, format!("HTTP {}", r.status)),
            Err(e) => record("sec_root_no_token_403", false, e),
        }
    }

    // 6. Security: Oversized body Content-Length > 64 KiB rejected with 413
    {
        let raw = format!(
            "POST /api/scan HTTP/1.1\r\nHost: {host}\r\nX-USBAT-Token: {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            MAX_BODY_BYTES + 128
        );
        match send_raw_http(port, raw.as_bytes()) {
            Ok(r) => record("sec_body_cap_413", r.status == 413, format!("HTTP {}", r.status)),
            Err(e) => record("sec_body_cap_413", false, e),
        }
    }

    // 6b. Security: Oversized headers > 16 KiB rejected with 431
    {
        let pad = "x".repeat(MAX_HEADER_BYTES + 512);
        let raw = format!(
            "GET /api/health HTTP/1.1\r\nHost: {host}\r\nX-Pad: {pad}\r\n\r\n"
        );
        let addr: SocketAddr = ([127, 0, 0, 1], port).into();
        let res = TcpStream::connect_timeout(&addr, Duration::from_secs(3))
            .map_err(|e| format!("connect failed: {e}"))
            .and_then(|mut s| {
                let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                let _ = s.set_write_timeout(Some(Duration::from_secs(5)));
                // Server may respond 431 and close before full oversized write completes; ignore BrokenPipe.
                let _ = s.write_all(raw.as_bytes());
                let mut buf = Vec::new();
                s.read_to_end(&mut buf)
                    .map_err(|e| format!("read failed: {e}"))?;
                let head = String::from_utf8_lossy(&buf);
                let status = head
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .and_then(|c| c.parse::<u16>().ok())
                    .unwrap_or(0);
                Ok(status)
            });
        match res {
            Ok(code) => record("sec_header_cap_431", code == 431, format!("HTTP {code}")),
            Err(e) => record("sec_header_cap_431", false, e),
        }
    }

    // 7. UI Root GET /?token=<token> returns 200 HTML with CSP, 3 Simple-First buttons, collapsed Advanced drawer & zero DOM-XSS sinks
    {
        let target = format!("/?token={token}");
        let raw = build_http_req("GET", &target, &host, &[], None);
        match send_raw_http(port, &raw) {
            Ok(r) => {
                let ok = r.status == 200
                    && has_all_security_headers(&r)
                    && r.body.contains("USB An Toàn")
                    && r.body.contains("Bảo vệ USB này")
                    && r.body.contains("Quét &amp; Làm sạch")
                    && r.body.contains("Lấy tài liệu sạch")
                    && r.body.contains("<details id=\"advancedDrawer\" class=\"advanced-drawer\">")
                    && !r.body.contains("innerHTML");
                record(
                    "ui_dashboard_200",
                    ok,
                    format!("HTTP {}, len={} bytes", r.status, r.body.len()),
                );
            }
            Err(e) => record("ui_dashboard_200", false, e),
        }
    }

    // 8. API GET /api/health
    {
        let raw = build_http_req(
            "GET",
            "/api/health",
            &host,
            &[("X-USBAT-Token", &token), ("Origin", &origin)],
            None,
        );
        match send_raw_http(port, &raw) {
            Ok(r) => {
                let v: Value = serde_json::from_str(&r.body).unwrap_or(Value::Null);
                let ok = r.status == 200
                    && v["ok"] == true
                    && v["version"].as_str() == Some(TOOL_VERSION);
                record("api_health_200", ok, format!("HTTP {}, version={}", r.status, v["version"]));
            }
            Err(e) => record("api_health_200", false, e),
        }
    }

    // 9. API GET /api/usbs
    {
        let raw = build_http_req(
            "GET",
            "/api/usbs",
            &host,
            &[("X-USBAT-Token", &token)],
            None,
        );
        match send_raw_http(port, &raw) {
            Ok(r) => {
                let v: Value = serde_json::from_str(&r.body).unwrap_or(Value::Null);
                let ok = r.status == 200 && v["ok"] == true && v["usbs"].is_array();
                record("api_usbs_200", ok, format!("HTTP {}, count={}", r.status, v["count"]));
            }
            Err(e) => record("api_usbs_200", false, e),
        }
    }

    // 9b. API GET /api/autostart (read-only status check; never mutates real Startup folder)
    {
        let raw = build_http_req(
            "GET",
            "/api/autostart",
            &host,
            &[("X-USBAT-Token", &token), ("Origin", &origin)],
            None,
        );
        match send_raw_http(port, &raw) {
            Ok(r) => {
                let v: Value = serde_json::from_str(&r.body).unwrap_or(Value::Null);
                let ok = r.status == 200
                    && v["ok"] == true
                    && v["status"]["platform"].is_string()
                    && v["status"]["enabled"].is_boolean()
                    && v["status"]["supported"].is_boolean();
                record(
                    "api_autostart_get_200",
                    ok,
                    format!(
                        "HTTP {}, platform={}, enabled={}",
                        r.status, v["status"]["platform"], v["status"]["enabled"]
                    ),
                );
            }
            Err(e) => record("api_autostart_get_200", false, e),
        }
    }

    // 10..20. Full API Round-Trip on Temp Sandbox Dir (existing + v3.3 One-Click routes)
    match TempSandbox::create() {
        Ok(sandbox) => {
            let usb_dir = sandbox.root.join("usb");
            let key_dir = sandbox.root.join("keys");
            let dest_dir = sandbox.root.join("safe_dest");
            let _ = fs::create_dir_all(&usb_dir);
            let _ = fs::create_dir_all(&key_dir);
            let _ = fs::write(usb_dir.join("TaiLieu.txt"), b"Noi dung sach kiem thu v3.3");

            let usb_str = usb_dir.to_string_lossy().into_owned();
            let key_str = key_dir.to_string_lossy().into_owned();
            let dest_str = dest_dir.to_string_lossy().into_owned();

            // 10. POST /api/seal
            {
                let body = json!({
                    "path": usb_str,
                    "label": "SMOKE_USB",
                    "key_dir": key_str,
                    "force": false
                })
                .to_string();
                let raw = build_http_req(
                    "POST",
                    "/api/seal",
                    &host,
                    &[("X-USBAT-Token", &token), ("Origin", &origin)],
                    Some(&body),
                );
                match send_raw_http(port, &raw) {
                    Ok(r) => {
                        let v: Value = serde_json::from_str(&r.body).unwrap_or(Value::Null);
                        let ok = r.status == 200
                            && v["ok"] == true
                            && v["report"]["sealed"] == true
                            && v["report"]["files_sealed"].as_u64().unwrap_or(0) >= 1;
                        record(
                            "api_seal_200",
                            ok,
                            format!("HTTP {}, sealed={}", r.status, v["report"]["sealed"]),
                        );
                    }
                    Err(e) => record("api_seal_200", false, e),
                }
            }

            // 11. POST /api/scan (clean)
            {
                let body = json!({ "path": usb_str, "key_dir": key_str }).to_string();
                let raw = build_http_req(
                    "POST",
                    "/api/scan",
                    &host,
                    &[("X-USBAT-Token", &token), ("Origin", &origin)],
                    Some(&body),
                );
                match send_raw_http(port, &raw) {
                    Ok(r) => {
                        let v: Value = serde_json::from_str(&r.body).unwrap_or(Value::Null);
                        let ok = r.status == 200
                            && v["ok"] == true
                            && v["report"]["verdict"].as_str() == Some("Clean");
                        record(
                            "api_scan_clean_200",
                            ok,
                            format!("HTTP {}, verdict={}", r.status, v["report"]["verdict"]),
                        );
                    }
                    Err(e) => record("api_scan_clean_200", false, e),
                }
            }

            // Drop synthetic threats (.lnk LOLBin + fake ELF disguised as .pdf)
            let mut fake_lnk = vec![
                0x4C, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
            ];
            fake_lnk.extend_from_slice(b"cmd.exe /c powershell -enc AAAA");
            let _ = fs::write(usb_dir.join("Trap.lnk"), &fake_lnk);
            let _ = fs::write(usb_dir.join("Disguised.pdf"), b"\x7fELFmalicious");

            // 12. POST /api/scan (infected/tampered)
            {
                let body = json!({ "path": usb_str, "key_dir": key_str }).to_string();
                let raw = build_http_req(
                    "POST",
                    "/api/scan",
                    &host,
                    &[("X-USBAT-Token", &token), ("Origin", &origin)],
                    Some(&body),
                );
                match send_raw_http(port, &raw) {
                    Ok(r) => {
                        let v: Value = serde_json::from_str(&r.body).unwrap_or(Value::Null);
                        let findings_len = v["report"]["findings"]
                            .as_array()
                            .map(|a| a.len())
                            .unwrap_or(0);
                        let ok = r.status == 200
                            && v["ok"] == true
                            && v["report"]["verdict"].as_str() != Some("Clean")
                            && findings_len >= 2;
                        record(
                            "api_scan_infected_200",
                            ok,
                            format!(
                                "HTTP {}, verdict={}, findings={}",
                                r.status, v["report"]["verdict"], findings_len
                            ),
                        );
                    }
                    Err(e) => record("api_scan_infected_200", false, e),
                }
            }

            // 13. POST /api/safe-copy
            {
                let body = json!({
                    "source": usb_str,
                    "dest": dest_str,
                    "cdr": "office",
                    "key_dir": key_str
                })
                .to_string();
                let raw = build_http_req(
                    "POST",
                    "/api/safe-copy",
                    &host,
                    &[("X-USBAT-Token", &token), ("Origin", &origin)],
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
                            && blocked >= 2
                            && dest_dir.join("TaiLieu.txt").is_file()
                            && !dest_dir.join("Trap.lnk").exists()
                            && !dest_dir.join("Disguised.pdf").exists();
                        record(
                            "api_safe_copy_200",
                            ok,
                            format!("HTTP {}, copied={copied}, blocked={blocked}", r.status),
                        );
                    }
                    Err(e) => record("api_safe_copy_200", false, e),
                }
            }

            // 14. POST /api/clean
            {
                let body = json!({ "path": usb_str, "key_dir": key_str }).to_string();
                let raw = build_http_req(
                    "POST",
                    "/api/clean",
                    &host,
                    &[("X-USBAT-Token", &token), ("Origin", &origin)],
                    Some(&body),
                );
                match send_raw_http(port, &raw) {
                    Ok(r) => {
                        let v: Value = serde_json::from_str(&r.body).unwrap_or(Value::Null);
                        let q = v["report"]["quarantined_count"].as_u64().unwrap_or(0);
                        let ok = r.status == 200 && v["ok"] == true && q >= 2;
                        record(
                            "api_clean_200",
                            ok,
                            format!("HTTP {}, quarantined={q}", r.status),
                        );
                    }
                    Err(e) => record("api_clean_200", false, e),
                }
            }

            // 15. POST /api/quarantine
            let mut first_q_name: Option<String> = None;
            {
                let body = json!({ "path": usb_str }).to_string();
                let raw = build_http_req(
                    "POST",
                    "/api/quarantine",
                    &host,
                    &[("X-USBAT-Token", &token), ("Origin", &origin)],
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
                        record(
                            "api_quarantine_200",
                            ok,
                            format!("HTTP {}, items={count}", r.status),
                        );
                    }
                    Err(e) => record("api_quarantine_200", false, e),
                }
            }

            // 16. POST /api/restore
            {
                if let Some(q_name) = first_q_name {
                    let body = json!({
                        "path": usb_str,
                        "quarantine_name": q_name
                    })
                    .to_string();
                    let raw = build_http_req(
                        "POST",
                        "/api/restore",
                        &host,
                        &[("X-USBAT-Token", &token), ("Origin", &origin)],
                        Some(&body),
                    );
                    match send_raw_http(port, &raw) {
                        Ok(r) => {
                            let v: Value = serde_json::from_str(&r.body).unwrap_or(Value::Null);
                            let restored_rel =
                                v["report"]["restored_to"].as_str().unwrap_or("");
                            let ok = r.status == 200
                                && v["ok"] == true
                                && !restored_rel.is_empty()
                                && usb_dir.join(restored_rel).is_file();
                            record(
                                "api_restore_200",
                                ok,
                                format!("HTTP {}, restored_to={restored_rel}", r.status),
                            );
                        }
                        Err(e) => record("api_restore_200", false, e),
                    }
                } else {
                    record(
                        "api_restore_200",
                        false,
                        "No quarantined item found to test restore".to_string(),
                    );
                }
            }

            // 17. POST /api/selftest-ro
            {
                let body = json!({ "path": usb_str }).to_string();
                let raw = build_http_req(
                    "POST",
                    "/api/selftest-ro",
                    &host,
                    &[("X-USBAT-Token", &token), ("Origin", &origin)],
                    Some(&body),
                );
                match send_raw_http(port, &raw) {
                    Ok(r) => {
                        let v: Value = serde_json::from_str(&r.body).unwrap_or(Value::Null);
                        let ok = r.status == 200
                            && v["ok"] == true
                            && v["report"]["is_hardware_readonly"] == false;
                        record("api_selftest_ro_200", ok, format!("HTTP {}", r.status));
                    }
                    Err(e) => record("api_selftest_ro_200", false, e),
                }
            }

            // 18..20. v3.3 One-Click Composite Endpoints on clean sandbox subdir
            let oneclick_usb = sandbox.root.join("oneclick_usb");
            let oneclick_dest = sandbox.root.join("oneclick_dest");
            let _ = fs::create_dir_all(&oneclick_usb);
            let _ = fs::write(
                oneclick_usb.join("HoSo.txt"),
                b"Noi dung tai lieu 1-cham an toan v3.3",
            );
            let _ = fs::write(oneclick_usb.join("Trap1Click.lnk"), &fake_lnk);

            let oc_usb_str = oneclick_usb.to_string_lossy().into_owned();
            let oc_dest_str = oneclick_dest.to_string_lossy().into_owned();

            // 18. POST /api/oneclick-protect (auto-cleans threat and seals)
            {
                let body = json!({
                    "path": oc_usb_str,
                    "label": "ONECLICK_USB",
                    "key_dir": key_str
                })
                .to_string();
                let raw = build_http_req(
                    "POST",
                    "/api/oneclick-protect",
                    &host,
                    &[("X-USBAT-Token", &token), ("Origin", &origin)],
                    Some(&body),
                );
                match send_raw_http(port, &raw) {
                    Ok(r) => {
                        let v: Value = serde_json::from_str(&r.body).unwrap_or(Value::Null);
                        let st = v["report"]["status"].as_str().unwrap_or("");
                        let files_protected = v["report"]["files_protected"].as_u64().unwrap_or(0);
                        let threats_cleaned = v["report"]["threats_cleaned"].as_u64().unwrap_or(0);
                        let headline = v["report"]["headline_vi"].as_str().unwrap_or("");
                        let ok = r.status == 200
                            && v["ok"] == true
                            && (st == "CLEANED_AND_PROTECTED" || st == "PROTECTED")
                            && files_protected >= 1
                            && threats_cleaned >= 1
                            && !headline.is_empty();
                        record(
                            "api_oneclick_protect_200",
                            ok,
                            format!(
                                "HTTP {}, status={st}, files={files_protected}, cleaned={threats_cleaned}",
                                r.status
                            ),
                        );
                    }
                    Err(e) => record("api_oneclick_protect_200", false, e),
                }
            }

            // 19. POST /api/oneclick-clean (drop a new threat and auto-clean it)
            {
                let _ = fs::write(oneclick_usb.join("NewWorm.pdf"), b"\x7fELFmalicious");
                let body = json!({
                    "path": oc_usb_str,
                    "key_dir": key_str
                })
                .to_string();
                let raw = build_http_req(
                    "POST",
                    "/api/oneclick-clean",
                    &host,
                    &[("X-USBAT-Token", &token), ("Origin", &origin)],
                    Some(&body),
                );
                match send_raw_http(port, &raw) {
                    Ok(r) => {
                        let v: Value = serde_json::from_str(&r.body).unwrap_or(Value::Null);
                        let found = v["report"]["threats_found"].as_u64().unwrap_or(0);
                        let cleaned = v["report"]["threats_cleaned"].as_u64().unwrap_or(0);
                        let headline = v["report"]["headline_vi"].as_str().unwrap_or("");
                        let ok = r.status == 200
                            && v["ok"] == true
                            && found >= 1
                            && cleaned >= 1
                            && !headline.is_empty()
                            && !oneclick_usb.join("NewWorm.pdf").exists();
                        record(
                            "api_oneclick_clean_200",
                            ok,
                            format!(
                                "HTTP {}, status={}, found={found}, cleaned={cleaned}",
                                r.status, v["report"]["status"]
                            ),
                        );
                    }
                    Err(e) => record("api_oneclick_clean_200", false, e),
                }
            }

            // 20. POST /api/oneclick-copy (open_folder: false so smoke-test never opens GUI windows)
            {
                let body = json!({
                    "path": oc_usb_str,
                    "dest_dir": oc_dest_str,
                    "key_dir": key_str,
                    "open_folder": false
                })
                .to_string();
                let raw = build_http_req(
                    "POST",
                    "/api/oneclick-copy",
                    &host,
                    &[("X-USBAT-Token", &token), ("Origin", &origin)],
                    Some(&body),
                );
                match send_raw_http(port, &raw) {
                    Ok(r) => {
                        let v: Value = serde_json::from_str(&r.body).unwrap_or(Value::Null);
                        let copied = v["report"]["copied_count"].as_u64().unwrap_or(0);
                        let folder_opened = v["report"]["folder_opened"].as_bool().unwrap_or(true);
                        let headline = v["report"]["headline_vi"].as_str().unwrap_or("");
                        let ok = r.status == 200
                            && v["ok"] == true
                            && copied >= 1
                            && !folder_opened
                            && !headline.is_empty()
                            && oneclick_dest.join("HoSo.txt").is_file();
                        record(
                            "api_oneclick_copy_200",
                            ok,
                            format!(
                                "HTTP {}, copied={copied}, folder_opened={folder_opened}",
                                r.status
                            ),
                        );
                    }
                    Err(e) => record("api_oneclick_copy_200", false, e),
                }
            }
        }
        Err(e) => record("sandbox_init", false, e),
    }

    // 21. Clean shutdown via POST /api/shutdown
    {
        let raw = build_http_req(
            "POST",
            "/api/shutdown",
            &host,
            &[("X-USBAT-Token", &token), ("Origin", &origin)],
            Some("{}"),
        );
        match send_raw_http(port, &raw) {
            Ok(r) => record("api_shutdown_200", r.status == 200, format!("HTTP {}", r.status)),
            Err(e) => record("api_shutdown_200", false, e),
        }
    }

    // Ensure server thread always stops even if shutdown request failed.
    shutdown.store(true, Ordering::SeqCst);
    let addr: SocketAddr = ([127, 0, 0, 1], port).into();
    let _ = TcpStream::connect_timeout(&addr, Duration::from_millis(200));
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

    #[test]
    fn session_token_is_64_hex_and_unique() {
        let t1 = generate_session_token();
        let t2 = generate_session_token();
        assert_eq!(t1.len(), 64);
        assert_eq!(t2.len(), 64);
        assert!(t1.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(t1, t2);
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
        assert!(html.contains("/api/oneclick-protect"));
        assert!(html.contains("/api/oneclick-clean"));
        assert!(html.contains("/api/oneclick-copy"));
        assert!(html.contains("/api/autostart"));
        assert!(html.contains("<details id=\"advancedDrawer\" class=\"advanced-drawer\">"));
    }

    #[test]
    fn dangerous_system_root_guard_blocks_os_roots_but_allows_mounts_and_temp() {
        assert!(is_dangerous_system_root("/"));
        assert!(is_dangerous_system_root("/etc"));
        assert!(is_dangerous_system_root("/System"));
        assert!(is_dangerous_system_root("C:\\"));
        assert!(is_dangerous_system_root("C:\\Windows"));
        assert!(!is_dangerous_system_root("E:\\"));
        assert!(!is_dangerous_system_root("/Volumes/MYUSB"));
        assert!(!is_dangerous_system_root("/media/user/USB"));
        assert!(!is_dangerous_system_root("/tmp/usbat_test"));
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
        assert!(report.checks_total >= 21);
    }
}
