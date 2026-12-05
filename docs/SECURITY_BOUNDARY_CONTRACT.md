# Hợp đồng Ranh giới Bảo vệ — USB An Toàn v3.2.0

- **Phiên bản áp dụng:** `3.2.0` (Single Source of Truth)
- **Phạm vi tài liệu:** Xác lập chính thức ranh giới bảo vệ trung thực cho **Chế độ Cá nhân Đa hệ điều hành (Windows / Linux / macOS)** — gồm **Giao diện Web Cục bộ 1 chạm (`usbat-cli ui`)**, **Tự động quét Auto-Guard**, **Deep Shield v3.2** & **Kho Cách Ly** — cùng **Chế độ Tổ chức Cấp độ II (Windows NTFS)** và điều kiện dừng (`STOP Trigger`), nhằm loại trừ hoàn toàn ảo tưởng an toàn (*False Sense of Security*).
- **Đầu mối hỗ trợ:** Đội ngũ phát triển USBAnToan (Cổng hỗ trợ kỹ thuật nội bộ / Hộp thư quản trị hệ thống).
- **Tài liệu liên quan:** [Hướng dẫn Sử dụng & Quản trị v3.2.0](./HDSD_USB_AnToan_v3.2.md) | [Gói chính sách điểm cuối GPO/WDAC](../deploy/gpo-wdac/) | [Đặc tả kỹ thuật lõi v3.0](../plans/v3-upgrade/CONTRACT.md) | [Đặc tả Personal Shield v3.1](../plans/v3-upgrade/CONTRACT_V31.md) | [Đặc tả v3.2.0 UI, Auto-Guard & Deep Shield](../plans/v3-upgrade/CONTRACT_V32.md).

---

## 1. Ranh giới Trung thực cho Người dùng Cá nhân (1 USB Thường vs Phần cứng Chuyên dụng)

Một chiếc USB thụ động bình thường không thể tự ngăn hệ điều hành của một máy tính lạ đã nhiễm virus ghi tệp lên nó. Thay vì hứa hẹn ảo, **USB An Toàn v3.2.0** tách bạch rõ 3 nấc bảo vệ thực tế theo chi phí và mức độ rủi ro:

1. **1 USB thường (`exFAT`/`NTFS`) + Deep Shield `v3.2.0` + Giao diện 1 Chạm & Auto-Guard (Chi phí phần cứng thêm: \$0 — Phủ 90%+ rủi ro thực tế hằng ngày):**
   - Hoạt động đồng nhất trên **Windows, macOS và Linux**, không cần quyền Admin/root, không cần máy chủ từ xa hay cài gì lên máy lạ.
   - Đạt mạnh 5 lớp bảo vệ ngay khi cắm USB về máy cá nhân:
     - **Tự động nhận diện & Quét ngay khi cắm USB (Auto-Guard):** Tự phát hiện USB gắn ngoài đa HĐH (`usbat-cli list-usb`, bỏ qua tuyệt đối ổ OS/nội bộ), tự động quét chỉ đọc khi cắm USB mới (`usbat-cli watch` & Win32 `WM_DEVICECHANGE`) trước khi người dùng mở tệp.
     - **Phát hiện xâm phạm toàn vẹn toàn cây (Tamper Detection):** Băm SHA-256 toàn bộ tệp sạch + chữ ký **Ed25519** (`usbat-vault.json` + `.sig`, khóa bí mật giữ riêng tại `~/.usbat/`).
     - **Deep Shield đa hệ điều hành (Malware Blocking & Quarantine):** Chặn tệp thực thi giả dạng qua Magic Bytes thật (Windows PE, Linux ELF, macOS Mach-O), shortcut `.lnk` gọi LOLBin, tệp rò rỉ NTLM/UNC (`.url`/`.scf`/`desktop.ini`/`.webloc`/`.inetloc`), mã độc & Zip-Slip giấu trong `.zip`, `.svg` chứa script, container vượt MotW & payload macOS (`.iso`/`.img`/`.vhd`/`.vhdx`/`.chm`/`.scpt`/`.workflow`), sâu ẩn trong `$RECYCLE.BIN`, kịch bản 3 HĐH, BiDi `U+202E`, đuôi kép, zip bomb, PDF chứa `/JavaScript`/`/Launch`/`/OpenAction`; cách ly không thể chạy vào `.usbat_quarantine/`, khôi phục tệp bị sâu ẩn và hỗ trợ **khôi phục an toàn có kiểm soát** (`quarantine`/`restore`, chặn traversal/symlink/ghi đè).
     - **Giải độc tài liệu Office OOXML thuần Rust (`safe-copy --cdr office`):** Tự động tước VBA Macro (`vbaProject.bin`), ActiveX, OLE nhúng, liên kết ngoài `TargetMode="External"`, DDE và hạ đuôi `.docm`/`.xlsm`/`.pptm` sang `.docx`/`.xlsx`/`.pptx`.
     - **Giao diện Web Cục bộ 1 Chạm cứng hóa (`usbat-cli ui`):** Chạy hoàn toàn cục bộ trên `127.0.0.1` với phòng vệ chặt chống DNS rebinding, CSRF và DOM-XSS (chi tiết tại Mục 4).
   - **Giới hạn vật lý trung thực:** Không ngăn được máy lạ đang nhiễm mã độc *ghi đè hoặc xóa* dữ liệu ngay lúc USB đang cắm trên máy đó — bảo vệ phát huy bằng cách **tự động cảnh báo `Tampered`/`Infected`, chặn chạy, cách ly và giải độc trước khi mở tệp trên máy cá nhân**.
2. **Nâng cấp chống ghi vật lý (USB có công tắc Hardware Write-Protect, \$25–\$70):**
   - **Chỉ công tắc chống ghi phần cứng vật lý** (kiểm chứng bằng `usbat-cli selftest-ro`) mới ngăn chặn *vật lý ở tầng chip/controller* việc một máy lạ nhiễm virus ghi bất kỳ byte nào lên thanh USB khi chỉ cần cắm để đọc hoặc in tài liệu.
3. **Nâng cấp chống 0-day tài liệu & dữ liệu Mật (`Dangerzone Pixel-CDR` / Hardware FIPS 140-3 / Kiosk):**
   - Khi cần mở **PDF hoặc tài liệu Office nhận từ người lạ có rủi ro cao**, khuyến nghị dùng **`--cdr dangerzone`** (Pixel-CDR: kết xuất tài liệu sang điểm ảnh trong sandbox cách ly rồi dựng lại PDF sạch) để triệt tiêu lỗ hổng **0-day** trong trình đọc PDF/Office.
   - Với dữ liệu **Mật / Tối mật / Tuyệt mật**, bắt buộc dùng **USB phần cứng đạt chuẩn FIPS 140-3** + **Trạm làm sạch dữ liệu cách ly (Sanitization Kiosk)**.

---

## 2. Bảng Phân tầng Bảo vệ (`v3.2.0`)

| Tiêu chí | Cá nhân Đa HĐH (`v3.2.0` Deep Shield + Local UI — \$0 HW thêm) | Tổ chức Cấp độ II (`v3.2.0` Windows NTFS Hardening) | Cấp độ III — Mật / Rủi ro cao *(Ngoài phạm vi phần mềm đơn lẻ)* |
| :--- | :--- | :--- | :--- |
| **Đối tượng & Dữ liệu** | Người dùng cá nhân mang USB qua nhiều máy (Windows, macOS, Linux, tiệm in); tài liệu công việc/học tập thông thường. | Máy trạm nội bộ Windows 10/11; tài liệu công tác không thuộc danh mục Mật *(bật **BitLocker To Go** với dữ liệu nội bộ nhạy cảm)*. | Tài liệu **Mật / Tối mật / Tuyệt mật**, dữ liệu mạng cách ly đặc biệt, hoặc nhận tệp từ nguồn đối kháng cao. |
| **Phần cứng & Định dạng** | 1 USB thường bất kỳ (**`exFAT`** đa HĐH hoặc **`NTFS`**); tùy chọn nâng cấp USB có công tắc **Hardware Write-Protect (\$25–\$70)**. | USB Flash phổ thông (`BusTypeUsb` + `RemovableMedia`), chuẩn hóa 1 phân vùng **NTFS 3.1** Well-Known Binary SIDs. | **USB phần cứng FIPS 140-3** (mã hóa AES-256 trong chip, bàn phím PIN vật lý) hoặc **Hardware WORM / RO** + **Sanitization Kiosk**. |
| **Cơ chế bảo vệ chính** | `ui` (1-click loopback Web UI) + `watch` / Win32 Auto-Guard + `list-usb` + `seal` (Ed25519 full-tree SHA-256) → `scan` (Deep Shield v3.2: Magic-Byte PE/ELF/Mach-O, `.lnk`, `.url`/UNC, `.zip` nội tại/Zip-Slip, `.svg`, `.iso`/`.chm`, `$RECYCLE.BIN` trap, BiDi, zip bomb, OOXML/PDF active) → `clean` + `quarantine`/`restore` → `safe-copy` (Pure-Rust OOXML Disarm) + `selftest-ro`. | Safety Guard + NTFS Protected DACL (khóa gốc/`$RECYCLE.BIN`/`SVI`, `DataOnlyNoExec`) + `usbat-manifest` Ed25519 + `Auto-Verify` + Audit Hash-Chain + BitLocker To Go + ghép cặp [`deploy/gpo-wdac/`](../deploy/gpo-wdac/). | Cưỡng chế bảo mật ở tầng vi mạch/firmware độc lập HĐH kết hợp quét đa động cơ AV & làm sạch điểm ảnh **Dangerzone Pixel-CDR** (`--cdr dangerzone` hoặc Kiosk cách ly). |

---

## 3. Ma trận Ranh giới Bảo đảm (Guarantees vs Non-Guarantees)

| Mối đe dọa / Yêu cầu bảo vệ | `v3.2.0` Đảm bảo? | Cơ chế thực thi & Giới hạn kỹ thuật trung thực |
| :--- | :---: | :--- |
| **Phát hiện sâu/ransomware trên máy lạ (Windows/macOS/Linux) lén chèn, sửa, mã hóa hoặc xóa tệp trên USB** | **CÓ** *(Khi chạy `scan` / `watch` / Auto-Guard)* | Đối chiếu SHA-256 toàn bộ cây tệp với chữ ký **Ed25519** (`usbat-vault.json` + `.sig`, khóa bí mật lưu riêng ở `~/.usbat/`) → báo ngay `Tampered` (exit code `3`). |
| **Chặn & cách ly mã độc PE/ELF/Mach-O đổi đuôi, `.lnk` LOLBin, `.url`/`.scf`/`desktop.ini` UNC leak, `.zip` chứa mã độc/Zip-Slip, `.svg` script, `.iso`/`.chm`, sâu ẩn trong `$RECYCLE.BIN`, BiDi `U+202E`, đuôi kép, zip bomb** | **CÓ** *(Khi chạy `scan`/`clean`/`safe-copy`)* | Lõi `usbat-core::shield` + `vault` thuần Rust kiểm tra Magic Bytes thật, phần thân `.lnk`/`.url`/`.svg`, mục nén bên trong `.zip` (giới hạn 256 mục / 4 KiB chống DoS), bẫy sâu trong `$RECYCLE.BIN` và cô lập không thể thực thi vào `.usbat_quarantine/`. |
| **Khôi phục tệp bị cách ly nhầm mà không bị lỗi path traversal, symlink hoặc ghi đè tệp hiện hữu** | **CÓ** *(Qua `quarantine` & `restore`)* | `restore_from_quarantine` từ chối mọi `..`, đường dẫn tuyệt đối, symlink và đích trong `.usbat_quarantine`; tự động thêm `_restored_<n>` khi trùng tên. |
| **Tước VBA Macro, ActiveX, OLE nhúng và External Template Link khỏi Office OOXML (`.docx`/`.xlsx`/`.pptx`/`.docm`)** | **CÓ** *(Khi chạy `safe-copy`)* | `disarm_ooxml_bytes` dựng lại kho nén OOXML sạch, xóa `vbaProject.bin`/`activeX/`/`embeddings/`, gỡ `TargetMode="External"` và hạ đuôi macro sang `.docx`/`.xlsx`/`.pptx`. |
| **Chặn PDF chứa `/JavaScript`, `/JS`, `/OpenAction`, `/AA`, `/Launch`, `/EmbeddedFile`, `/RichMedia`, `/XFA`** | **CÓ** *(Khi chạy `safe-copy`)* | Bị chặn mặc định (`block_pdf_active = true`); chuyển sang làm sạch điểm ảnh nếu bật `--cdr dangerzone` (cần cài sẵn `dangerzone-cli`). |
| **Chống trang web lạ tấn công DNS rebinding, CSRF hoặc DOM-XSS vào Giao diện Web Cục bộ (`usbat-cli ui`)** | **CÓ** *(Tầng mạng & trình duyệt)* | Bind độc quyền `127.0.0.1`, token 256-bit so sánh hằng thời gian, allowlist `Host`/`Origin` (`403`), header `X-USBAT-Token`, strict CSP và dựng DOM hoàn toàn bằng `.textContent` (chi tiết Mục 4). |
| **Chặn máy lạ đã nhiễm virus ghi/xóa tệp ngay khi USB thường đang cắm trên máy lạ đó** | **KHÔNG** *(Cần công tắc HW-RO)* | Không có phần mềm nào trên USB thụ động ngăn được kernel của máy lạ ghi vào khối nhớ mở ghi. **Chỉ công tắc Hardware Write-Protect (\$25–\$70, kiểm chứng qua `selftest-ro`)** chặn được vật lý; USB thường chỉ phát hiện `Tampered` khi về máy cá nhân. |
| **Chống lỗ hổng 0-day trong trình đọc PDF/Office đối với tệp sạch cấu trúc từ người lạ rủi ro cao** | **CHỈ KHI DÙNG `--cdr dangerzone`** | Giải độc cấu trúc OOXML và lọc thẻ PDF không phá hủy được payload khai thác bộ phân tích (parser 0-day). Bật `--cdr dangerzone` (Pixel-CDR) khi nhận tài liệu từ nguồn không tin cậy cao. |
| **Chặn Standard User Windows ghi gốc USB / `$RECYCLE.BIN` / `System Volume Information` & chạy `.exe` trong `DATA_*`** | **CÓ** *(Chế độ `provision` NTFS)* | NTFS Protected DACL dùng Well-Known Binary SIDs (`DataOnlyNoExec`), ngăn xóa nhầm ổ hệ thống bằng Safety Guard (`ERR-03`..`ERR-07`). Không áp dụng trên `exFAT` hoặc Linux/macOS/Admin. |
| **Bảo vệ bí mật dữ liệu khi mất USB vật lý** | **CHỈ KHI BẬT MÃ HÓA** | USB `exFAT`/NTFS không mã hóa lưu dữ liệu dạng bản rõ. Trên Windows bật **BitLocker To Go XTS-AES-256** (cổng Recovery Key `ERR-13`) hoặc dùng USB mã hóa phần cứng. |
| **Chống tấn công phần cứng BadUSB / giả lập bàn phím HID** | **KHÔNG** | Phần mềm tầng hệ điều hành không kiểm soát được firmware bộ điều khiển USB. Giảm nhẹ bằng kiểm soát nguồn gốc USB và chính sách Device Installation Restrictions. |

---

## 4. Ranh giới Bảo mật Giao diện Web Cục bộ (`usbat-cli ui` — Local Web UI Security Boundary)

Để người dùng **macOS, Linux và Windows** có giao diện đồ họa 1 chạm mà **không cần cài framework cồng kềnh hay máy chủ từ xa**, `usbat-cli ui` chạy một máy chủ HTTP thuần Rust chuẩn hóa chặt theo nguyên tắc *Defense-in-Depth* (được tự động kiểm chứng trên cả 3 HĐH bằng `usbat-cli ui --smoke-test`):

1. **Cô lập giao diện mạng tuyệt đối (Loopback Only):**
   - Lắng nghe **duy nhất** trên `127.0.0.1:<port>` (mặc định cổng ngẫu nhiên từ HĐH `--port 0`; **tuyệt đối không bind `0.0.0.0`**). Mọi máy khác trong mạng LAN/Wi-Fi hoàn toàn không thể kết nối tới cổng này.
2. **Xác thực phiên 256-bit ngẫu nhiên hằng thời gian (Ephemeral 256-bit Token):**
   - Mỗi lần khởi chạy sinh mới `32 byte` ngẫu nhiên mật mã từ `OsRng` → chuỗi hex 64 ký tự (`?token=<64-hex>`).
   - Mọi điểm cuối `/api/*` bắt buộc gửi kèm header `X-USBAT-Token`; kiểm tra bằng vòng lặp **hằng thời gian (constant-time)** nhằm tránh rò rỉ timing side-channel. Thiếu hoặc sai token trả ngay **`403 Forbidden`**.
3. **Chống DNS Rebinding & CSRF (`Host` & `Origin` Enforcement):**
   - **Mọi yêu cầu HTTP** bắt buộc có header `Host` khớp đúng allowlist `127.0.0.1:<port>` hoặc `localhost:<port>`; bất kỳ tên miền lạ nào (ví dụ `attacker.example:port`) bị chặn cứng **`403 Forbidden`** nhằm triệt tiêu tấn công DNS rebinding.
   - Mọi yêu cầu có header `Origin` trên `/api/*` bắt buộc khớp đúng `http://127.0.0.1:<port>` hoặc `http://localhost:<port>`; mọi yêu cầu cross-origin từ trang web khác bị chặn cứng **`403 Forbidden`** (chống CSRF).
4. **Chống treo kết nối & tràn bộ nhớ cục bộ (Resource & Timeout Bounds):**
   - Giới hạn cứng kích thước HTTP header tối đa **`16 KiB`**, thân yêu cầu (body) tối đa **`64 KiB`**, và thời gian chờ đọc/ghi socket **`5 giây`** để ngăn tấn công slowloris hoặc request quá khổ.
5. **Tiêu đề bảo mật trình duyệt nghiêm ngặt & Không DOM-XSS (Strict CSP & Zero DOM-XSS):**
   - Mọi phản hồi HTTP đều đính kèm đầy đủ:
     - `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'`
     - `X-Content-Type-Options: nosniff`
     - `X-Frame-Options: DENY`
     - `Referrer-Policy: no-referrer`
     - `Cache-Control: no-store`
   - **Zero DOM-XSS:** Mã JavaScript nhúng tuyệt đối không đưa tên tệp trên USB, đường dẫn hay dữ liệu API vào `innerHTML`; toàn bộ bảng tệp và cảnh báo được dựng an toàn qua `document.createElement` và `.textContent` — kể cả khi USB chứa tệp đặt tên kiểu `<img src=x onerror=alert(1)>.txt`.
6. **Giới hạn trung thực của Local Web UI:**
   - Ranh giới trên bảo vệ triệt để trước **trang web độc hại đang mở cùng trình duyệt**, **tấn công mạng LAN**, **DNS rebinding**, **CSRF** và **tên tệp mang mã XSS trên USB**.
   - Local Web UI **không thể bảo vệ nếu chính máy tính cá nhân của bạn đã bị chiếm quyền cục bộ bởi mã độc chạy cùng tài khoản người dùng** (có quyền đọc bộ nhớ/quy trình hoặc URL trên thanh địa chỉ trình duyệt). Luôn vận hành `usbat-cli ui` trên máy tính cá nhân sạch.

---

## 5. Chính sách Kích hoạt Dừng (`STOP Trigger`) & Điều kiện Vận hành (`GO`)

### Điều kiện kích hoạt DỪNG ngay (`STOP Trigger`)

Người dùng và quản trị viên **BẮT BUỘC DỪNG** việc dùng 1 USB phổ thông phần mềm đơn lẻ và nâng cấp ngay sang **Hardware Write-Protect / Dangerzone Pixel-CDR / Cấp độ III (FIPS 140-3 + Sanitization Kiosk)** nếu tồn tại bất kỳ điều kiện nào sau đây:

1. Dữ liệu thuộc danh mục **Mật / Tối mật / Tuyệt mật**.
2. Yêu cầu **chặn ghi vật lý tuyệt đối** khi cắm USB vào máy lạ/Linux/macOS/Admin mà không chấp nhận mô hình phát hiện hậu kiểm (`Tampered`) → bắt buộc mua USB có **công tắc chống ghi phần cứng (\$25–\$70)**.
3. Thường xuyên mở tài liệu PDF/Office từ **người lạ rủi ro cao** (nguy cơ 0-day trình đọc) mà không bật `--cdr dangerzone` hoặc Sanitization Kiosk.
4. Bộ cài / tệp thực thi không khớp `SHA256SUMS.txt` phát hành chính thức (hoặc sai chữ ký Authenticode trên bản Windows tổ chức).

### Điều kiện Vận hành Đúng chuẩn (`GO Conditions` — `v3.2.0`)

- **Đối với Cá nhân (Windows / macOS / Linux):**
  1. Giữ khóa bí mật `~/.usbat/personal.key` chỉ trên máy cá nhân sạch, không chép lên USB.
  2. Luôn chạy `seal` trước khi mang USB ra ngoài; bật **Auto-Guard** (`usbat-cli watch` hoặc hộp chọn trên `USBAnToan_v3.exe`) và **luôn chạy `scan` → `clean` → `safe-copy`** (qua `usbat-cli ui`, `USBAnToan_v3.exe` hoặc CLI) trước khi mở bất kỳ tệp nào mang từ máy lạ về.
  3. Dùng `--cdr dangerzone` đối với PDF/Office từ người lạ rủi ro cao; dùng USB có công tắc Hardware-RO (kiểm chứng bằng `selftest-ro`) nếu cần đọc/in một chiều an toàn tuyệt đối.
- **Đối với Tổ chức (Cấp độ II Windows):**
  1. Chỉ vận hành bộ công cụ `3.2.0` đã xác thực `SHA256SUMS.txt` + Authenticode nội bộ trên máy cấp phát Windows 10 LTSC (1809+) / Windows 11 `x64` sạch.
  2. Ghép cặp [`deploy/gpo-wdac/Apply-USBAnToan-Baseline.ps1`](../deploy/gpo-wdac/Apply-USBAnToan-Baseline.ps1) (`Audit → Enforce`) và chuyển tiếp sự kiện `USBAnToan` về SIEM theo [`SIEM_EventForwarding_Query.xml`](../deploy/gpo-wdac/SIEM_EventForwarding_Query.xml).
  3. Bảo quản khóa ký Ed25519 của tổ chức trên máy cấp phát và lưu phiếu BitLocker Recovery Key vào sổ quản lý an toàn thông tin trước khi bàn giao USB.
