# Hợp đồng Ranh giới Bảo vệ — USB An Toàn v3.3.0

- **Phiên bản áp dụng:** `3.3.0` (Single Source of Truth)
- **Phạm vi tài liệu:** Xác lập chính thức ranh giới bảo vệ trung thực cho **Chế độ Cá nhân Đa hệ điều hành (Windows / Linux / macOS)** — gồm **Trải nghiệm Siêu Đơn Giản 1 Chạm** (bấm đúp `USBAnToan_v3.exe`, `USB An Toan.app`, `USBAnToan.desktop` / `usbat-cli`), **Giao diện Web Cục bộ 3 nút**, **Tự khởi động phạm vi người dùng (`Autostart`)**, **Mở thư mục tài liệu sạch an toàn**, **Auto-Guard**, **Deep Shield** & **Kho Cách Ly** — cùng **Chế độ Tổ chức Cấp độ II (Windows NTFS)** và điều kiện dừng (`STOP Trigger`), nhằm loại trừ hoàn toàn ảo tưởng an toàn (*False Sense of Security*).
- **Đầu mối hỗ trợ:** Đội ngũ phát triển USBAnToan (Cổng hỗ trợ kỹ thuật nội bộ / Hộp thư quản trị hệ thống).
- **Tài liệu liên quan:** [Hướng dẫn Sử dụng & Quản trị v3.3.0](./HDSD_USB_AnToan_v3.3.md) | [Gói chính sách điểm cuối GPO/WDAC](../deploy/gpo-wdac/) | [Đặc tả kỹ thuật lõi v3.0](../plans/v3-upgrade/CONTRACT.md) | [Đặc tả Personal Shield v3.1](../plans/v3-upgrade/CONTRACT_V31.md) | [Đặc tả UI, Auto-Guard & Deep Shield v3.2](../plans/v3-upgrade/CONTRACT_V32.md) | [Đặc tả Siêu Đơn Giản 1 Chạm v3.3.0](../plans/v3-upgrade/CONTRACT_V33.md).

---

## 1. Ranh giới Trung thực cho Người dùng Cá nhân (1 USB Thường vs Phần cứng Chuyên dụng)

Một chiếc USB thụ động bình thường không thể tự ngăn hệ điều hành của một máy tính lạ đã nhiễm virus ghi tệp lên nó. Thay vì hứa hẹn ảo, **USB An Toàn v3.3.0** tách bạch rõ 3 nấc bảo vệ thực tế theo chi phí và mức độ rủi ro:

1. **1 USB thường (`exFAT`/`NTFS`) + Deep Shield `v3.3.0` + Giao diện 1 Chạm 3 nút & Auto-Guard (Chi phí phần cứng thêm: \$0 — Phủ 90%+ rủi ro thực tế hằng ngày):**
   - Hoạt động đồng nhất trên **Windows, macOS và Linux**, bấm đúp là chạy, không cần quyền Admin/root, không cần máy chủ từ xa hay cài gì lên máy lạ.
   - Đạt mạnh 5 lớp bảo vệ ngay khi cắm USB về máy cá nhân:
     - **Tự động nhận diện, Auto-Guard & Tự khởi động theo người dùng:** Tự phát hiện USB gắn ngoài đa HĐH (`usbat-cli list-usb`, bỏ qua tuyệt đối ổ OS/nội bộ), tự động quét chỉ đọc khi cắm USB mới (`usbat-cli watch` & Win32 `WM_DEVICECHANGE`) trước khi người dùng mở tệp, kèm 1 công tắc `Autostart` nghiêm ngặt trong phạm vi tài khoản người dùng (chi tiết Mục 5).
     - **Phát hiện xâm phạm toàn vẹn toàn cây (Tamper Detection):** Băm SHA-256 toàn bộ tệp sạch + chữ ký **Ed25519** (`usbat-vault.json` + `.sig`, khóa bí mật giữ riêng tại `~/.usbat/`).
     - **Deep Shield đa hệ điều hành (Malware Blocking & Quarantine):** Chặn tệp thực thi giả dạng qua Magic Bytes thật (Windows PE, Linux ELF, macOS Mach-O), shortcut `.lnk` gọi LOLBin, tệp rò rỉ NTLM/UNC (`.url`/`.scf`/`desktop.ini`/`.webloc`/`.inetloc`), mã độc & Zip-Slip giấu trong `.zip`, `.svg` chứa script, container vượt MotW & payload macOS (`.iso`/`.img`/`.vhd`/`.vhdx`/`.chm`/`.scpt`/`.workflow`), sâu ẩn trong `$RECYCLE.BIN`, kịch bản 3 HĐH, BiDi `U+202E`, đuôi kép, zip bomb, PDF chứa `/JavaScript`/`/Launch`/`/OpenAction`; cách ly không thể chạy vào `.usbat_quarantine/`, khôi phục tệp bị sâu ẩn và hỗ trợ **khôi phục an toàn có kiểm soát** (`quarantine`/`restore`, chặn traversal/symlink/ghi đè).
     - **Giải độc tài liệu Office OOXML thuần Rust & Mở thư mục sạch 1 chạm (`oneclick_safe_copy`):** Tự động tước VBA Macro (`vbaProject.bin`), ActiveX, OLE nhúng, liên kết ngoài `TargetMode="External"`, DDE và hạ đuôi `.docm`/`.xlsm`/`.pptm` sang `.docx`/`.xlsx`/`.pptx`, sau đó mở đúng thư mục đích sạch bằng `argv` trực tiếp không qua shell (chi tiết Mục 5).
     - **Giao diện Web Cục bộ 1 Chạm cứng hóa (`usbat-cli ui`):** Chạy hoàn toàn cục bộ trên `127.0.0.1` với phòng vệ chặt chống DNS rebinding, CSRF và DOM-XSS (chi tiết tại Mục 4).
   - **Giới hạn vật lý trung thực:** Không ngăn được máy lạ đang nhiễm mã độc *ghi đè hoặc xóa* dữ liệu ngay lúc USB đang cắm trên máy đó — bảo vệ phát huy bằng cách **tự động cảnh báo `Tampered`/`Infected`, chặn chạy, cách ly và giải độc trước khi mở tệp trên máy cá nhân**.
2. **Nâng cấp chống ghi vật lý (USB có công tắc Hardware Write-Protect, \$25–\$70):**
   - **Chỉ công tắc chống ghi phần cứng vật lý** (kiểm chứng bằng `usbat-cli selftest-ro`) mới ngăn chặn *vật lý ở tầng chip/controller* việc một máy lạ nhiễm virus ghi bất kỳ byte nào lên thanh USB khi chỉ cần cắm để đọc hoặc in tài liệu.
3. **Nâng cấp chống 0-day tài liệu & dữ liệu Mật (`Dangerzone Pixel-CDR` / Hardware FIPS 140-3 / Kiosk):**
   - Khi cần mở **PDF hoặc tài liệu Office nhận từ người lạ có rủi ro cao**, khuyến nghị dùng **`--cdr dangerzone`** (Pixel-CDR: kết xuất tài liệu sang điểm ảnh trong sandbox cách ly rồi dựng lại PDF sạch) để triệt tiêu lỗ hổng **0-day** trong trình đọc PDF/Office.
   - Với dữ liệu **Mật / Tối mật / Tuyệt mật**, bắt buộc dùng **USB phần cứng đạt chuẩn FIPS 140-3** + **Trạm làm sạch dữ liệu cách ly (Sanitization Kiosk)**.

---

## 2. Bảng Phân tầng Bảo vệ (`v3.3.0`)

| Tiêu chí | Cá nhân Đa HĐH (`v3.3.0` Siêu Đơn Giản 1 Chạm — \$0 HW thêm) | Tổ chức Cấp độ II (`v3.3.0` Windows NTFS Hardening) | Cấp độ III — Mật / Rủi ro cao *(Ngoài phạm vi phần mềm đơn lẻ)* |
| :--- | :--- | :--- | :--- |
| **Đối tượng & Dữ liệu** | Người dùng cá nhân mang USB qua nhiều máy (Windows, macOS, Linux, tiệm in); tài liệu công việc/học tập thông thường. | Máy trạm nội bộ Windows 10/11; tài liệu công tác không thuộc danh mục Mật *(bật **BitLocker To Go** với dữ liệu nội bộ nhạy cảm)*. | Tài liệu **Mật / Tối mật / Tuyệt mật**, dữ liệu mạng cách ly đặc biệt, hoặc nhận tệp từ nguồn đối kháng cao. |
| **Phần cứng & Định dạng** | 1 USB thường bất kỳ (**`exFAT`** đa HĐH hoặc **`NTFS`**); tùy chọn nâng cấp USB có công tắc **Hardware Write-Protect (\$25–\$70)**. | USB Flash phổ thông (`BusTypeUsb` + `RemovableMedia`), chuẩn hóa 1 phân vùng **NTFS 3.1** Well-Known Binary SIDs. | **USB phần cứng FIPS 140-3** (mã hóa AES-256 trong chip, bàn phím PIN vật lý) hoặc **Hardware WORM / RO** + **Sanitization Kiosk**. |
| **Cơ chế bảo vệ chính** | Bấm đúp mở ngay (`USBAnToan_v3.exe`, `USB An Toan.app`, `USBAnToan.desktop`, `usbat-cli`) → 3 nút 1 chạm (`Bảo vệ USB này`, `Quét & Làm sạch`, `Lấy tài liệu sạch`) + `Autostart` người dùng + `Auto-Guard` + Deep Shield (Magic-Byte PE/ELF/Mach-O, `.lnk`, `.url`/UNC, `.zip` nội tại/Zip-Slip, `.svg`, `.iso`/`.chm`, `$RECYCLE.BIN` trap, BiDi, zip bomb, OOXML/PDF active) + `quarantine`/`restore` + `selftest-ro`. | Safety Guard + NTFS Protected DACL (khóa gốc/`$RECYCLE.BIN`/`SVI`, `DataOnlyNoExec`) + `usbat-manifest` Ed25519 + `Auto-Verify` + Audit Hash-Chain + BitLocker To Go + ghép cặp [`deploy/gpo-wdac/`](../deploy/gpo-wdac/). | Cưỡng chế bảo mật ở tầng vi mạch/firmware độc lập HĐH kết hợp quét đa động cơ AV & làm sạch điểm ảnh **Dangerzone Pixel-CDR** (`--cdr dangerzone` hoặc Kiosk cách ly). |

---

## 3. Ma trận Ranh giới Bảo đảm (Guarantees vs Non-Guarantees)

| Mối đe dọa / Yêu cầu bảo vệ | `v3.3.0` Đảm bảo? | Cơ chế thực thi & Giới hạn kỹ thuật trung thực |
| :--- | :---: | :--- |
| **Phát hiện sâu/ransomware trên máy lạ (Windows/macOS/Linux) lén chèn, sửa, mã hóa hoặc xóa tệp trên USB** | **CÓ** *(Khi chạy `Bảo vệ`/`Quét` / `watch` / Auto-Guard)* | Đối chiếu SHA-256 toàn bộ cây tệp với chữ ký **Ed25519** (`usbat-vault.json` + `.sig`, khóa bí mật lưu riêng ở `~/.usbat/`) → báo ngay `Tampered` (exit code `3`). |
| **Chặn & cách ly mã độc PE/ELF/Mach-O đổi đuôi, `.lnk` LOLBin, `.url`/`.scf`/`desktop.ini` UNC leak, `.zip` chứa mã độc/Zip-Slip, `.svg` script, `.iso`/`.chm`, sâu ẩn trong `$RECYCLE.BIN`, BiDi `U+202E`, đuôi kép, zip bomb** | **CÓ** *(Khi chạy `scan`/`clean`/`safe-copy` hoặc nút 1 chạm)* | Lõi `usbat-core::shield` + `vault` thuần Rust kiểm tra Magic Bytes thật, phần thân `.lnk`/`.url`/`.svg`, mục nén bên trong `.zip` (giới hạn 256 mục / 4 KiB chống DoS), bẫy sâu trong `$RECYCLE.BIN` và cô lập không thể thực thi vào `.usbat_quarantine/`. |
| **Khôi phục tệp bị cách ly nhầm mà không bị lỗi path traversal, symlink hoặc ghi đè tệp hiện hữu** | **CÓ** *(Qua `quarantine` & `restore`)* | `restore_from_quarantine` từ chối mọi `..`, đường dẫn tuyệt đối, symlink và đích trong `.usbat_quarantine`; tự động thêm `_restored_<n>` khi trùng tên. |
| **Tước VBA Macro, ActiveX, OLE nhúng và External Template Link khỏi Office OOXML (`.docx`/`.xlsx`/`.pptx`/`.docm`)** | **CÓ** *(Khi chạy `Lấy tài liệu sạch` / `safe-copy`)* | `disarm_ooxml_bytes` dựng lại kho nén OOXML sạch, xóa `vbaProject.bin`/`activeX/`/`embeddings/`, gỡ `TargetMode="External"` và hạ đuôi macro sang `.docx`/`.xlsx`/`.pptx`. |
| **Chặn PDF chứa `/JavaScript`, `/JS`, `/OpenAction`, `/AA`, `/Launch`, `/EmbeddedFile`, `/RichMedia`, `/XFA`** | **CÓ** *(Khi chạy `Lấy tài liệu sạch` / `safe-copy`)* | Bị chặn mặc định (`block_pdf_active = true`); chuyển sang làm sạch điểm ảnh nếu bật `--cdr dangerzone` (cần cài sẵn `dangerzone-cli`). |
| **Chống trang web lạ tấn công DNS rebinding, CSRF hoặc DOM-XSS vào Giao diện Web Cục bộ (`usbat-cli ui`)** | **CÓ** *(Tầng mạng & trình duyệt)* | Bind độc quyền `127.0.0.1`, token 256-bit so sánh hằng thời gian, allowlist `Host`/`Origin` (`403`), header `X-USBAT-Token`, strict CSP và dựng DOM hoàn toàn bằng `.textContent` (chi tiết Mục 4). |
| **Bật/tắt Tự chạy khi khởi động máy (`Autostart`) không cần Admin và không sửa cấu hình toàn hệ thống** | **CÓ** *(Phạm vi user hiện tại)* | Chỉ tạo/xóa đúng 1 tệp khởi động trong thư mục người dùng hiện tại (`Startup`, `~/Library/LaunchAgents`, `~/.config/autostart`) để chạy `watch` chỉ đọc; 0 ghi `HKLM`/service/root (chi tiết Mục 5.1). |
| **Tự động mở thư mục tài liệu sạch sau `Lấy tài liệu sạch` mà không bị chèn lệnh shell (command injection)** | **CÓ** *(Direct `argv`, 0 shell)* | `open_folder_in_file_manager` kiểm tra `dir.is_dir()` và gọi trực tiếp tiến trình HĐH (`explorer.exe` / `open` / `xdg-open`) bằng `argv` thuần — **tuyệt đối không gọi `cmd /c`, `sh -c` hay PowerShell** (chi tiết Mục 5.2). |
| **Chặn máy lạ đã nhiễm virus ghi/xóa tệp ngay khi USB thường đang cắm trên máy lạ đó** | **KHÔNG** *(Cần công tắc HW-RO)* | Không có phần mềm nào trên USB thụ động ngăn được kernel của máy lạ ghi vào khối nhớ mở ghi. **Chỉ công tắc Hardware Write-Protect (\$25–\$70, kiểm chứng qua `selftest-ro`)** chặn được vật lý; USB thường chỉ phát hiện `Tampered` khi về máy cá nhân. |
| **Chống lỗ hổng 0-day trong trình đọc PDF/Office đối với tệp sạch cấu trúc từ người lạ rủi ro cao** | **CHỈ KHI DÙNG `--cdr dangerzone`** | Giải độc cấu trúc OOXML và lọc thẻ PDF không phá hủy được payload khai thác bộ phân tích (parser 0-day). Bật `--cdr dangerzone` (Pixel-CDR) khi nhận tài liệu từ nguồn không tin cậy cao. |
| **Chặn Standard User Windows ghi gốc USB / `$RECYCLE.BIN` / `System Volume Information` & chạy `.exe` trong `DATA_*`** | **CÓ** *(Chế độ `provision` NTFS)* | NTFS Protected DACL dùng Well-Known Binary SIDs (`DataOnlyNoExec`), ngăn xóa nhầm ổ hệ thống bằng Safety Guard (`ERR-03`..`ERR-07`). Không áp dụng trên `exFAT` hoặc Linux/macOS/Admin. |
| **Bảo vệ bí mật dữ liệu khi mất USB vật lý** | **CHỈ KHI BẬT MÃ HÓA** | USB `exFAT`/NTFS không mã hóa lưu dữ liệu dạng bản rõ. Trên Windows bật **BitLocker To Go XTS-AES-256** (cổng Recovery Key `ERR-13`) hoặc dùng USB mã hóa phần cứng. |
| **Chống tấn công phần cứng BadUSB / giả lập bàn phím HID** | **KHÔNG** | Phần mềm tầng hệ điều hành không kiểm soát được firmware bộ điều khiển USB. Giảm nhẹ bằng kiểm soát nguồn gốc USB và chính sách Device Installation Restrictions. |

---

## 4. Ranh giới Bảo mật Giao diện Web Cục bộ (`usbat-cli ui` — Local Web UI Security Boundary)

Để người dùng **macOS, Linux và Windows** có giao diện đồ họa 1 chạm mà **không cần cài framework cồng kềnh hay máy chủ từ xa**, `usbat-cli ui` (cũng là mặc định khi bấm đúp `usbat-cli`, `USB An Toan.app`, hoặc `USBAnToan.desktop`) chạy một máy chủ HTTP thuần Rust chuẩn hóa chặt theo nguyên tắc *Defense-in-Depth* (được tự động kiểm chứng trên cả 3 HĐH bằng `usbat-cli ui --smoke-test`):

1. **Cô lập giao diện mạng tuyệt đối (Loopback Only):**
   - Lắng nghe **duy nhất** trên `127.0.0.1:<port>` (mặc định cổng ngẫu nhiên từ HĐH `--port 0`; **tuyệt đối không bind `0.0.0.0`**). Mọi máy khác trong mạng LAN/Wi-Fi hoàn toàn không thể kết nối tới cổng này.
2. **Xác thực phiên 256-bit ngẫu nhiên hằng thời gian (Ephemeral 256-bit Token):**
   - Mỗi lần khởi chạy sinh mới `32 byte` ngẫu nhiên mật mã từ `OsRng` → chuỗi hex 64 ký tự (`?token=<64-hex>`).
   - Mọi điểm cuối `/api/*` (bao gồm cả `/api/oneclick-protect`, `/api/oneclick-clean`, `/api/oneclick-copy` và `GET`/`POST /api/autostart`) bắt buộc gửi kèm header `X-USBAT-Token`; kiểm tra bằng vòng lặp **hằng thời gian (constant-time)** nhằm tránh rò rỉ timing side-channel. Thiếu hoặc sai token trả ngay **`403 Forbidden`**.
3. **Chống DNS Rebinding & CSRF (`Host`, `Origin` & `Sec-Fetch-Site` Enforcement):**
   - **Mọi yêu cầu HTTP** bắt buộc có header `Host` khớp đúng allowlist `127.0.0.1:<port>` hoặc `localhost:<port>`; bất kỳ tên miền lạ nào (ví dụ `attacker.example:port`) bị chặn cứng **`403 Forbidden`** nhằm triệt tiêu tấn công DNS rebinding.
   - Mọi yêu cầu trên `/api/*` bắt buộc vượt qua kiểm tra `Origin` (`http://127.0.0.1:<port>` hoặc `http://localhost:<port>`) và `Sec-Fetch-Site`; mọi yêu cầu cross-origin từ trang web khác bị chặn cứng **`403 Forbidden`** (chống CSRF).
4. **Chống treo kết nối & tràn bộ nhớ cục bộ (Resource & Timeout Bounds):**
   - Giới hạn cứng kích thước HTTP header tối đa **`16 KiB`** (`431`), thân yêu cầu (body) tối đa **`64 KiB`** (`413`), và thời gian chờ đọc/ghi socket **`5 giây`** để ngăn tấn công slowloris hoặc request quá khổ.
5. **Tiêu đề bảo mật trình duyệt nghiêm ngặt & Không DOM-XSS (Strict CSP & Zero DOM-XSS):**
   - Mọi phản hồi HTTP đều đính kèm đầy đủ:
     - `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'`
     - `X-Content-Type-Options: nosniff`
     - `X-Frame-Options: DENY`
     - `Referrer-Policy: no-referrer`
     - `Cache-Control: no-store`
   - **Zero DOM-XSS:** Mã JavaScript nhúng tuyệt đối không đưa tên tệp trên USB, đường dẫn hay dữ liệu API vào `innerHTML`/`outerHTML`/`document.write`; toàn bộ bảng tệp và cảnh báo được dựng an toàn qua `document.createElement`, `.textContent` và `.replaceChildren` — kể cả khi USB chứa tệp đặt tên kiểu `<img src=x onerror=alert(1)>.txt`.
6. **Giới hạn trung thực của Local Web UI:**
   - Ranh giới trên bảo vệ triệt để trước **trang web độc hại đang mở cùng trình duyệt**, **tấn công mạng LAN**, **DNS rebinding**, **CSRF** và **tên tệp mang mã XSS trên USB**.
   - Local Web UI **không thể bảo vệ nếu chính máy tính cá nhân của bạn đã bị chiếm quyền cục bộ bởi mã độc chạy cùng tài khoản người dùng** (có quyền đọc bộ nhớ/quy trình hoặc URL trên thanh địa chỉ trình duyệt). Luôn vận hành trên máy tính cá nhân sạch.

---

## 5. Ranh giới Tự khởi động Người dùng (`Autostart`) & Mở Thư mục Tài liệu Sạch An toàn

### 5.1. Ranh giới Tự khởi động Phạm vi Người dùng (`usbat-cli autostart` / `/api/autostart`)

1. **Tuyệt đối chỉ trong phạm vi người dùng hiện tại (Zero Admin / Zero Root / Zero System Mutation):**
   - Tính năng bật/tắt tự khởi động (`Tự chạy khi bật máy`) chỉ đọc, tạo hoặc xóa **duy nhất 1 tệp cấu hình khởi động thuộc quyền ghi của tài khoản người dùng hiện tại** bằng `std::fs` thuần Rust — **không bao giờ ghi `HKLM`, không cài Windows Service, không tạo macOS LaunchDaemon (`/Library/LaunchDaemons`), không chạm `/etc` hay `systemd` toàn hệ thống**:
     - **Windows:** `%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup\USBAnToan_AutoGuard.cmd`
     - **macOS:** `~/Library/LaunchAgents/vn.usbantoan.guard.plist` *(XML thoát ký tự chuẩn, `RunAtLoad=true`, `KeepAlive=false`)*
     - **Linux:** `~/.config/autostart/usb-antoan-guard.desktop` *(chuẩn XDG Autostart)*
2. **Hành vi tối giản, chỉ đọc và đảo ngược 1 chạm:**
   - Mục khởi động chỉ khởi chạy lại chính tệp thực thi cục bộ ở chế độ **`watch`** (Auto-Guard quét chỉ đọc khi cắm USB mới) — không tự động định dạng ổ, không bật kết nối mạng và không tự tải cập nhật ngoài.
   - Tắt công tắc hoặc chạy `usbat-cli autostart disable` sẽ gỡ sạch đúng tệp mục khởi động do phần mềm tạo ra.
   - Lệnh `usbat-cli autostart status --json` (dùng trong CI và Pilot) là **hoàn toàn chỉ đọc**, không làm thay đổi trạng thái hệ thống.
3. **Giới hạn trung thực:**
   - Chỉ hoạt động sau khi người dùng đăng nhập vào phiên làm việc cá nhân; không thay thế được chính sách điểm cuối cấp hệ thống (`deploy/gpo-wdac/` AppLocker/WDAC/ASR) trong môi trường tổ chức và không chống được mã độc đã chạy với quyền của chính tài khoản người dùng.

### 5.2. Ranh giới Mở Thư mục Tài liệu Sạch 1 Chạm (`open_folder_in_file_manager`)

1. **Gọi trực tiếp tiến trình qua `argv` — Tuyệt đối KHÔNG qua Shell (Zero Shell Injection):**
   - Sau khi `oneclick_safe_copy` giải độc OOXML/lọc mã độc xong và ghi vào thư mục đích cục bộ (mặc định `<Desktop>/USBAnToan_TaiLieuSach/<YYYYMMDD_HHMMSS>`), hàm `open_folder_in_file_manager(dir)` chỉ thực thi nếu `open_folder == true` và xác nhận `dir.is_dir() == true`.
   - Phần mềm dùng trực tiếp `std::process::Command` truyền đường dẫn dưới dạng 1 đối số `argv` tách biệt — **tuyệt đối không nối chuỗi vào `cmd.exe /c`, `sh -c`, `/bin/bash -c` hay PowerShell**:
     - **Windows:** `explorer.exe <dir>`
     - **macOS:** `open <dir>`
     - **Linux:** `xdg-open <dir>`
2. **Chỉ mở thư mục sạch, không bao giờ tự chạy tệp:**
   - Chỉ mở **thư mục chứa tài liệu sạch** để người dùng tự xem bằng trình quản lý tệp mặc định; **không bao giờ** gọi mở/thực thi trực tiếp bất kỳ tệp đơn lẻ nào trên USB gốc hay trong thư mục đích.
   - Trên môi trường không có màn hình (CI, SSH, headless Linux) hoặc khi `--smoke-test` đặt `open_folder: false`, thao tác suy thoái êm ái (`Ok(false)`) và không làm lỗi bước sao chép tài liệu sạch.

---

## 6. Chính sách Kích hoạt Dừng (`STOP Trigger`) & Điều kiện Vận hành (`GO`)

### Điều kiện kích hoạt DỪNG ngay (`STOP Trigger`)

Người dùng và quản trị viên **BẮT BUỘC DỪNG** việc dùng 1 USB phổ thông phần mềm đơn lẻ và nâng cấp ngay sang **Hardware Write-Protect / Dangerzone Pixel-CDR / Cấp độ III (FIPS 140-3 + Sanitization Kiosk)** nếu tồn tại bất kỳ điều kiện nào sau đây:

1. Dữ liệu thuộc danh mục **Mật / Tối mật / Tuyệt mật**.
2. Yêu cầu **chặn ghi vật lý tuyệt đối** khi cắm USB vào máy lạ/Linux/macOS/Admin mà không chấp nhận mô hình phát hiện hậu kiểm (`Tampered`) → bắt buộc mua USB có **công tắc chống ghi phần cứng (\$25–\$70)**.
3. Thường xuyên mở tài liệu PDF/Office từ **người lạ rủi ro cao** (nguy cơ 0-day trình đọc) mà không bật `--cdr dangerzone` hoặc Sanitization Kiosk.
4. Bộ cài / tệp thực thi không khớp `SHA256SUMS.txt` phát hành chính thức (hoặc sai chữ ký Authenticode trên bản Windows tổ chức).

### Điều kiện Vận hành Đúng chuẩn (`GO Conditions` — `v3.3.0`)

- **Đối với Cá nhân (Windows / macOS / Linux):**
  1. Giữ khóa bí mật `~/.usbat/personal.key` chỉ trên máy cá nhân sạch, không chép lên USB.
  2. Luôn bấm **`🛡 Bảo vệ USB này`** trước khi mang USB ra ngoài; bật **`Tự chạy khi bật máy`** / **Auto-Guard** và **luôn bấm `🧹 Quét & Làm sạch` → `📂 Lấy tài liệu sạch`** trước khi mở bất kỳ tệp nào mang từ máy lạ về.
  3. Dùng `--cdr dangerzone` đối với PDF/Office từ người lạ rủi ro cao; dùng USB có công tắc Hardware-RO (kiểm chứng bằng `selftest-ro`) nếu cần đọc/in một chiều an toàn tuyệt đối.
- **Đối với Tổ chức (Cấp độ II Windows):**
  1. Chỉ vận hành bộ công cụ `3.3.0` đã xác thực `SHA256SUMS.txt` + Authenticode nội bộ trên máy cấp phát Windows 10 LTSC (1809+) / Windows 11 `x64` sạch.
  2. Ghép cặp [`deploy/gpo-wdac/Apply-USBAnToan-Baseline.ps1`](../deploy/gpo-wdac/Apply-USBAnToan-Baseline.ps1) (`Audit → Enforce`) và chuyển tiếp sự kiện `USBAnToan` về SIEM theo [`SIEM_EventForwarding_Query.xml`](../deploy/gpo-wdac/SIEM_EventForwarding_Query.xml).
  3. Bảo quản khóa ký Ed25519 của tổ chức trên máy cấp phát và lưu phiếu BitLocker Recovery Key vào sổ quản lý an toàn thông tin trước khi bàn giao USB.
