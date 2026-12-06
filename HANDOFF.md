# HANDOFF — USB An Toàn (`usb-antoan-v3`) · Phiên bản `v3.3.5`

Tài liệu bàn giao trạng thái dự án để bất kỳ phiên làm việc hoặc kỹ sư nào mới đều có thể tiếp tục ngay đúng trọng tâm, bảo toàn đầy đủ ngữ cảnh kỹ thuật, ràng buộc bảo mật và định hướng sản phẩm đã thống nhất.

---

## 1. Snapshot Hiện Tại (Verified Baseline `3.3.5`)

- **Repository:** `https://github.com/xuan2261/usb-antoan-v3` (nhánh chính `main`)
- **Bản phát hành mới nhất:** Tag `v3.3.5` tại commit `8a9d987` — [GitHub Release `v3.3.5`](https://github.com/xuan2261/usb-antoan-v3/releases/tag/v3.3.5)
- **GitHub Actions CI/Release Run `47631317204` (`v3.3.5`):** **4/4 jobs PASS**
  - `linux-gates` (`2m38s`): Tag-to-`Cargo.toml` parity, `cargo test --locked`, Linux & `x86_64-pc-windows-gnu` Clippy (`-D warnings`), `node --check`, Linux tarball + test `install.sh` thoát XDG 2 lớp dưới `$HOME` chứa ký tự đặc biệt (`desktop-file-validate` + GLib), Live Chrome Playwright (`13/13`), OPSEC/Brand/Version Gate (`67/67`), XML/WXS (`4/4`), Cross-build Windows GNU + `verify_pe_hardening.py` (`2/2 PASS`).
  - `windows-build-and-pilot` (`4m44s`): Native Windows x64 MSVC tests & Clippy (`0` warnings), Static CRT + `/GUARD:CF` + `/CETCOMPAT` build, PE Hardening incl. `PE-12` CFG, CLI smoke, WiX v4 MSI + Property table, **Live silent `msiexec /i` + `ENABLEAUTOSTART=1` + `msiexec /x` (`CI-MSI-01`)** trên Windows Server 2025, và **Live Gate G5 Windows Server 2025 VHDX Pilot**.
  - `macos-universal-build` (`1m21s`): macOS `--workspace` Clippy (`0` warnings) & native tests, Universal Mach-O (`arm64` + `x86_64`) + signed `USB An Toan.app` bundle (`AppIcon.icns`, `LSUIElement=true`), CLI smoke test.
  - `github-release` (`11s`): **10 assets** tải lên thành công, `sha256sum -c SHA256SUMS.txt` **9/9 OK**.
- **Kết quả kiểm chứng cục bộ & phát hành `3.3.5`:**
  - `cargo test --workspace --locked -q`: **156 passed; 0 failed** (`40` `usbat-cli`, `10` `usbat-core` unit, `17` `hardening_v331_test`, `12` `oneclick_v33_test`, `29` `scenarios_test`, `8` `shield_adversarial_test`, `6` `shield_v32_test`, `34` `usbat-gui`).
  - `cargo clippy --workspace --all-targets --locked -- -D warnings`: **0 warnings** (Linux host, `x86_64-pc-windows-gnu`, Windows MSVC, macOS).
  - `scripts/verify_pe_hardening.py`: **2/2 PASS** (`FileVer=3.3.5.0`, `ProdVer=3.3.5.0`, `Company='USBAnToan'`, `Product='USB An Toan v3.3'`, `asInvoker`, `0` chuỗi cũ).
  - `usbat-cli ui --smoke-test`: **25/25 PASS** (kèm `autostart status --json`, `list-usb --json`).
  - `scripts/verify_webui_playwright.py` (Headless Chrome): **13/13 PASS** (`desktop_min=36px`, `mobile_min=44px`, `0` console/network/page errors, qua E2E Check 13 chọn đường dẫn thủ công + quét + khôi phục Kho Cách Ly + đồng bộ huy hiệu `badgeOnly`).
  - `pilot-report.json` (`Run-WindowsVHDX-Pilot.ps1`): **`overall_status: PASS`** (**11/11 bước PASS**, `0` skipped, `0` failed — `G5-01`..`G5-08d`).
  - `scripts/docs_release_gate.py --strict --include-code --expected-version 3.3.5`: **0 violations**.

---

## 2. Định hướng Sản phẩm & Phản hồi Người dùng Đã Chốt

- **Tiêu chuẩn UX cốt lõi (kiểu `v2.6-style`):** Người dùng yêu cầu rõ ràng trải nghiệm phải **đơn giản, dễ thao tác giống `v2.6`** — bấm đúp mở ngay không rườm rà, tập trung đúng **3 thao tác chính**:
  1. **`Bảo vệ USB này`** (khởi tạo khóa cá nhân tại `~/.usbat/`, tự dọn mã độc nếu có và niêm phong Ed25519).
  2. **`Quét & Làm sạch`** (Deep Shield đa HĐH + khôi phục thư mục ẩn do sâu, tách riêng cảnh báo nếu phát hiện tamper).
  3. **`Lấy tài liệu sạch`** (giải độc Office OOXML/XLM/DDE/`aFChunk`, chặn PDF động & macro OLE2/RTF, đổi tên chống đè `_2`/`_3`, copy an toàn ra `Desktop/USBAnToan_TaiLieuSach/` và mở thẳng thư mục không qua shell).
  - Trên Windows `USBAnToan_v3.exe`, mọi tính năng nâng cao (đường dẫn thủ công, Kho Cách Ly, `selftest-ro`, cấp phát NTFS/BitLocker Enterprise, khóa Ed25519 tổ chức) phải giữ gọn trong **`Tùy chọn nâng cao ▸`**, khởi chạy mặc định bằng `asInvoker` (chỉ nâng quyền UAC theo nhu cầu khi định dạng/cấp phát NTFS).
- **Phong cách làm việc mong muốn:** Đi thẳng vào trọng tâm, ưu tiên chạy kiểm chứng thực nghiệm (Real Chrome, Real Windows VHDX, Real MSI CI) và song song hóa khi sửa nhiều phân hệ độc lập; tránh đẻ thêm thủ tục hay refactor kiến trúc nặng khi người dùng chưa yêu cầu.

---

## 3. Lịch sử Phát triển Toàn dự án (Historical Release Timeline)

*Ghi chú lịch sử nâng cấp từ các bản tiền nhiệm `v3.x` đến phiên bản hiện hành `3.3.5` (chi tiết đầy đủ lưu tại [`CHANGELOG.md`](CHANGELOG.md)):*

| Tag / Mốc | Commit chính | Tóm tắt nâng cấp lịch sử (`historical`) |
| :--- | :--- | :--- |
| Lịch sử `v3.0.0` | `067719a`..`ded2be9` | Khởi tạo kiến trúc 3 crate (`usbat-core`, `usbat-cli`, `usbat-gui`), cấp phát NTFS ACL Well-Known SIDs, WiX v4 MSI, chính sách GPO/WDAC và VHDX CI Pilot nền tảng (historical release). |
| Lịch sử `v3.1.0` | `291b4b7`..`13e80d4` | Bổ sung Cross-OS Personal Shield (magic-byte, OOXML disarm, PDF/LNK, vault `seal`/`clean`/`safe-copy`), điều khiển 1 chạm trên Win32 GUI và nghiên cứu kiến trúc `v4` (`plans/v4-research/`, prior release). |
| Lịch sử `v3.2.0` | `0bbd976`..`ed12067` | Tự phát hiện USB đa HĐH (`list-usb`), Deep Shield mở rộng, Kho Cách Ly & khôi phục, Local Web UI 127.0.0.1 (`ui`), Auto-Guard (`watch`) và kiểm thử đa HĐH (prior release). |
| Lịch sử `v3.3.0` | `96cd0f5`..`cfc886a` | Tái thiết kế chế độ Siêu Đơn Giản 3 nút giống `v2.6` (`v2.6-style` UI/Win32), bấm đúp mở thẳng, gói macOS `.app` Universal + bộ cài Linux, tự khởi động theo người dùng (`autostart`), 23 kiểm tra UI smoke (prior release). |
| Lịch sử `v3.3.1` | `e7ca373`..`a55fd17` | Chuyển `USBAnToan_v3.exe` sang `asInvoker` + UAC theo nhu cầu, khóa Web UI trong phạm vi USB + bootstrap nonce/`HttpOnly`/CSP, cứng hóa Protected DACL NTFS & GH Actions SHA pinning (prior release). |
| Lịch sử `v3.3.2` | `56e850d`..`4340dbe` | Chuẩn hóa WCAG AA Sáng/Tối, 100% biểu tượng SVG thay emoji, touch target, `Autostart` native + Quarantine Picker chọn từng mục trên Win32, và 12 bước Chrome Playwright QA (prior release). |
| Lịch sử `v3.3.3` | `8e481e6` | Vá kiểm toán toàn diện: khôi phục bundle `.app`/`.workflow`, copy chống đè `_2`/`_3` & chặn tên thiết bị DOS, phục hồi Z-order modal Win32, Startup `.cmd` dùng `setlocal DisableDelayedExpansion` + `if exist`, quét `.library-ms`/`.msix*`/`.appimage` (prior release). |
| Lịch sử `v3.3.4` | `fdb7a19`..`5e3f641` | Mở khóa Live VHDX NTFS Pilot 11/11 đạt `PASS` nhờ cổng lab `--allow-lab-vhdx-bus` (`<= 2 GiB`) & `SetKernelObjectSecurity` trên `FILE_FLAG_BACKUP_SEMANTICS`, thêm cuộn dọc HiDPI 768p, bắt tráo USB cùng ký tự ổ, cứng hóa `keygen`/`sign_release.ps1` `O_NOFOLLOW` (changelog). |
| **Hiện tại `3.3.5`** | `b084f38`..`8a9d987` | **Bịt lỗ hổng Deep Shield & phát hành:** Zip Cloaking (LFH/CDFH & `PK\x03\x04` ẩn), OOXML `aFChunk`/`package`/non-XML, fail-closed độ sâu ZIP & trần stream PDF, quét biên `> 64 MiB` cửa sổ trượt `4 KiB` + single-handle copy, `VerifyEngine` (`usb_serial_sha256`/`volume_label`/`volume_readonly`/`is_non_reparse_directory` + `16 MiB` cap), cô lập symlink trong bundle `.app`, `watch` dùng `flock` + `clean_usb_filtered`, `keygen` dùng `apply_windows_owner_only_dacl` + chống trùng đường dẫn, Web UI cookie `usbat_session_<port>` + `drain_active_work` + đồng bộ huy hiệu `badgeOnly`, Win32 bảo toàn hàng đợi Auto-Guard + `BeginDeferWindowPos`/`RedrawWindow`/`MonitorFromRect`/bù thanh cuộn `WS_VSCROLL`, sửa lỗi LaunchCondition MSI qua 64-bit `RegistrySearch` + thêm `ENABLEAUTOSTART=1` + kiểm thử `msiexec /i`/`/x` thật trên CI, WDAC `-CertPath` gỡ signer giữ chỗ, `sign_release.ps1` chống rò khóa trong `$DistDir` & đóng gói lại `*PilotBundle*.zip`, CI `--locked` + kiểm tag + `install.sh` 2 lớp XDG, Pilot fail-closed `G5-06`/`G5-07`, và Playwright `13/13`. |

---

## 4. Kiến trúc & Bản đồ Mã nguồn (`usb-antoan-v3`)

| Thành phần | Đường dẫn | Vai trò trọng yếu |
| :--- | :--- | :--- |
| **Workspace** | [`Cargo.toml`](Cargo.toml), [`Cargo.lock`](Cargo.lock) | SSoT phiên bản `3.3.5`, profile release tối ưu kích thước (`opt-level = "s"`, `lto = true`, `strip = "symbols"`). |
| **Lõi bảo mật** | [`crates/usbat-core/src/`](crates/usbat-core/src/) | [`shield.rs`](crates/usbat-core/src/shield.rs) (Deep Shield, Zip Cloaking, OOXML/PDF disarm), [`vault.rs`](crates/usbat-core/src/vault.rs) (`scan_usb`, `clean_usb_filtered`, `restore_from_quarantine`, `safe_copy_from_usb`, `apply_windows_owner_only_dacl`), [`pipeline.rs`](crates/usbat-core/src/pipeline.rs) (`ProvisionPipeline` + `VerifyEngine` `CHK-01`..`CHK-09`), [`acl.rs`](crates/usbat-core/src/acl.rs), [`safety.rs`](crates/usbat-core/src/safety.rs), [`mount.rs`](crates/usbat-core/src/mount.rs), [`backend/`](crates/usbat-core/src/backend/). |
| **Kiểm thử lõi** | [`crates/usbat-core/tests/`](crates/usbat-core/tests/) | [`hardening_v331_test.rs`](crates/usbat-core/tests/hardening_v331_test.rs), [`oneclick_v33_test.rs`](crates/usbat-core/tests/oneclick_v33_test.rs), [`scenarios_test.rs`](crates/usbat-core/tests/scenarios_test.rs), [`shield_adversarial_test.rs`](crates/usbat-core/tests/shield_adversarial_test.rs), [`shield_v32_test.rs`](crates/usbat-core/tests/shield_v32_test.rs). |
| **CLI & Web UI** | [`crates/usbat-cli/src/`](crates/usbat-cli/src/) | [`main.rs`](crates/usbat-cli/src/main.rs) (CLI subcommands + `keygen` + `ui` default), [`watch.rs`](crates/usbat-cli/src/watch.rs) (`flock` + `--auto-clean` chọn lọc), [`autostart.rs`](crates/usbat-cli/src/autostart.rs), [`webui.rs`](crates/usbat-cli/src/webui.rs) (loopback server, `usbat_session_<port>`, job drain, 25 smoke checks), [`webui_html.rs`](crates/usbat-cli/src/webui_html.rs) (giao diện 3 nút WCAG AA, Zero-emoji SVG). |
| **Win32 GUI** | [`crates/usbat-gui/`](crates/usbat-gui/) | [`win32_ui.rs`](crates/usbat-gui/src/win32_ui.rs) (Simple/Advanced UI `asInvoker`, Auto-Guard queue + `UsbDriveIdentity`, HiDPI scroll/DPICHANGED/DeferWindowPos, `--watch-bg`), [`formatters.rs`](crates/usbat-gui/src/formatters.rs), [`assets/app.rc`](crates/usbat-gui/assets/app.rc), [`assets/app.manifest`](crates/usbat-gui/assets/app.manifest). |
| **Triển khai Windows** | [`deploy/`](deploy/) | [`deploy/wix/USBAnToan_v3.wxs`](deploy/wix/USBAnToan_v3.wxs) (WiX v4 MSI, `WIN_MAJOR_VER`/`WIN_BUILD_NUM >= 17763`, `ENABLEAUTOSTART=1`) và [`deploy/gpo-wdac/`](deploy/gpo-wdac/) (AppLocker, WDAC Supplemental, SIEM query, `Apply-USBAnToan-Baseline.ps1`). |
| **Kịch bản & Cổng QA** | [`scripts/`](scripts/) | [`Run-WindowsVHDX-Pilot.ps1`](scripts/Run-WindowsVHDX-Pilot.ps1) (11 bước `G5-01`..`G5-08d`), [`sign_release.ps1`](scripts/sign_release.ps1), [`verify_webui_playwright.py`](scripts/verify_webui_playwright.py) (13/13 Chrome E2E), [`verify_pe_hardening.py`](scripts/verify_pe_hardening.py), [`docs_release_gate.py`](scripts/docs_release_gate.py). |
| **CI/CD & Tài liệu** | [`.github/workflows/ci-release.yml`](.github/workflows/ci-release.yml), [`docs/`](docs/), [`plans/`](plans/) | Pipeline 4 job đa HĐH; [`docs/HDSD_USB_AnToan_v3.3.md`](docs/HDSD_USB_AnToan_v3.3.md); [`docs/SECURITY_BOUNDARY_CONTRACT.md`](docs/SECURITY_BOUNDARY_CONTRACT.md); [`plans/v3-upgrade/QA_CHECKLIST.md`](plans/v3-upgrade/QA_CHECKLIST.md) (`SC-01`–`SC-84`); tài liệu nghiên cứu v4 tại [`plans/v4-research/`](plans/v4-research/). |

---

## 5. Quy tắc Bất biến & Kinh nghiệm Kỹ thuật Cần Nhớ

1. **Không thêm crate Rust ngoài khi chưa phê duyệt & luôn chạy `--locked`:** Tất cả 12 lệnh Cargo trong `.github/workflows/ci-release.yml` đều dùng `--locked`. Khi tăng phiên bản workspace trong `Cargo.toml`, chỉ được phép đổi đúng 3 dòng version nội bộ (`usbat-core`, `usbat-cli`, `usbat-gui`) trong `Cargo.lock`.
2. **Tuân thủ tuyệt đối OPSEC, Brand Sanitization & Version SSoT:**
   - Định danh hợp lệ duy nhất: **`USB An Toàn`** / **`USBAnToan`**. Không để lộ bất kỳ tên/từ khóa tổ chức cũ, số điện thoại, mật khẩu bộ cài tĩnh hoặc thông tin cá nhân nào — luôn kiểm bằng `docs_release_gate.py --strict --include-code --expected-version 3.3.5`.
   - Phiên bản thống nhất là `3.3.5` (`3.3.5.0` cho PE/MSI), đồng thời giữ nguyên 4 giá trị tương thích có chủ đích: `ProductName = "USB An Toan v3.3"`, WiX `Name="USB An Toan v3.3"`, AppLocker `LowSection="3.3.0.0"`, và tên tệp hướng dẫn [`docs/HDSD_USB_AnToan_v3.3.md`](docs/HDSD_USB_AnToan_v3.3.md).
3. **Đặc thù WiX v4 / MSI (`USBAnToan_v3.wxs` & `ci-release.yml`):**
   - `msiexec.exe` không có manifest OS nên trả `WindowsBuild = 9600` trên Windows 10/11/Server 2025; phải dùng 64-bit `RegistrySearch` (`WIN_MAJOR_VER`, `WIN_BUILD_NUM`).
   - Thuộc tính public bảo mật không đặt `Value="..."` (như `<Property Id="ENABLEAUTOSTART" Secure="yes" />`) sẽ nằm trong `SecureCustomProperties` và rỗng mặc định ở bảng `Property` (không phải `'0'`). Khối `SetProperty` kiểm `NOT ENABLEAUTOSTART` giúp giữ giá trị nâng cấp từ `PREV_ENABLE_AUTOSTART` mà vẫn tôn trọng cờ ghi đè `ENABLEAUTOSTART=0`.
4. **Kỷ luật QA & Python trên VM Linux:**
   - Trong [`plans/v3-upgrade/QA_CHECKLIST.md`](plans/v3-upgrade/QA_CHECKLIST.md), giữ nguyên các ô cổng ở dạng `- [ ]` trước khi CI/phát hành hoàn tất.
   - Chạy Python Gate với `/usr/bin/python3 -B` (tránh sinh `scripts/__pycache__`) và chạy Playwright với `python3 -B` (trên môi trường có package `playwright` + `/usr/bin/google-chrome`).
   - Nếu chạy song song nhiều agent `/swarm` trên cùng kho (`workspace: "inherit"`), không cho các worker chạy `cargo build`/`cargo test` đồng thời trên thư mục `target/` dùng chung; coordinator chạy ma trận Cargo tập trung sau khi các worker bàn giao mã nguồn sạch.

---

## 6. Bộ Lệnh Kiểm Chứng Nhanh

```bash
# 1. Toàn bộ Cargo tests + Clippy (Linux & Windows cross-target) + Release builds
RUSTFLAGS="-D warnings" cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo clippy --workspace --all-targets --locked --target x86_64-pc-windows-gnu -- -D warnings
cargo build --release --locked -p usbat-cli
cargo build --release --locked --workspace --target x86_64-pc-windows-gnu

# 2. PE Hardening, CLI smoke, Playwright Chrome (13/13) & Strict Release Gate
/usr/bin/python3 -B scripts/verify_pe_hardening.py --expected-version 3.3.5.0 --expected-company USBAnToan --expected-product "USB An Toan v3.3" --expected-uac asInvoker target/x86_64-pc-windows-gnu/release/usbat-cli.exe target/x86_64-pc-windows-gnu/release/USBAnToan_v3.exe
./target/release/usbat-cli autostart status --json && ./target/release/usbat-cli list-usb --json && ./target/release/usbat-cli ui --smoke-test
python3 -B scripts/verify_webui_playwright.py --binary ./target/release/usbat-cli --chrome /usr/bin/google-chrome
/usr/bin/python3 -B scripts/docs_release_gate.py --strict --include-code --expected-version 3.3.5 HANDOFF.md Cargo.toml crates/ deploy/ docs/ plans/ scripts/ README.md CHANGELOG.md .github/
```

---

## 7. Bước Tiếp theo Ưu tiên Sau `3.3.5`

1. **Thử nghiệm thực địa `USBAnToan_v3.msi` (`ENABLEAUTOSTART=1`) trên máy trạm bật AppLocker/WDAC `-Mode Enforce`:**
   - *Mục tiêu:* Xác nhận luồng cài đặt im lặng và tự chạy nền `USBAnToan_v3.exe --watch-bg` hoạt động trơn tru dưới tài khoản Standard User, cùng kiểm tra `Apply-USBAnToan-Baseline.ps1 -CertPath` không còn signer placeholder.
   - *Tín hiệu thành công:* Cài đặt thoát `0`, `USBAnToan_v3.exe --watch-bg` chạy không bị chính sách chặn, sự kiện ghi sạch.
2. **Đóng ký số Authenticode + Ed25519 ngoại tuyến cho bản triển khai đơn vị qua [`scripts/sign_release.ps1`](scripts/sign_release.ps1):**
   - *Mục tiêu:* Thay chữ ký dev bằng chứng thư nội bộ/HSM + khóa Ed25519 đặt ngoài `$DistDir` để loại cảnh báo SmartScreen và đóng gói lại `*PilotBundle*.zip` đã ký trước khi phát hành nội bộ.
   - *Tín hiệu thành công:* `signtool verify /pa /v` và kiểm chữ ký `SHA256SUMS.txt.sig` đạt chuẩn.
3. **Thu thập phản hồi thực tế 1 vòng (Web UI 3 nút + Win32 simple mode + quét USB `> 64 MiB`) trước khi quyết định đầu tư `v4`:**
   - *Mục tiêu:* Đo thời gian thao tác thực tế của người dùng phổ thông (*Bảo vệ → Quét → Lấy tài liệu sạch*) và phát hiện điểm nghẽn UX/tốc độ thực sự thay vì suy đoán từ lý thuyết (hồ sơ tham khảo cho tương lai nằm sẵn tại [`plans/v4-research/`](plans/v4-research/)).

---

### Lời nhắc mẫu khi mở phiên mới

> *"Đọc `HANDOFF.md` trước để nắm toàn bộ trạng thái bản `3.3.5`, quy tắc bất biến và bộ lệnh kiểm chứng; tiếp theo tôi muốn thực hiện [mô tả yêu cầu mới]."*
