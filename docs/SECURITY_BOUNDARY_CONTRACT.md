# Hợp đồng Ranh giới Bảo vệ — USB An Toàn v3.1.0

- **Phiên bản áp dụng:** `3.1.0` (Single Source of Truth)
- **Phạm vi tài liệu:** Xác lập chính thức ranh giới bảo vệ trung thực cho cả **Chế độ Cá nhân Đa hệ điều hành (Windows / Linux / macOS)** lẫn **Chế độ Tổ chức Cấp độ II (Windows NTFS)** và điều kiện dừng (`STOP Trigger`), nhằm loại trừ hoàn toàn ảo tưởng an toàn (*False Sense of Security*).
- **Đầu mối hỗ trợ:** Đội ngũ phát triển USBAnToan (Cổng hỗ trợ kỹ thuật nội bộ / Hộp thư quản trị hệ thống).
- **Tài liệu liên quan:** [Hướng dẫn Sử dụng & Quản trị v3.1.0](./HDSD_USB_AnToan_v3.1.md) | [Gói chính sách điểm cuối GPO/WDAC](../deploy/gpo-wdac/) | [Đặc tả kỹ thuật lõi v3.0](../plans/v3-upgrade/CONTRACT.md) | [Đặc tả Personal Shield v3.1](../plans/v3-upgrade/CONTRACT_V31.md).

---

## 1. Ranh giới Trung thực cho Người dùng Cá nhân (1 USB Thường vs Phần cứng Chuyên dụng)

Một chiếc USB thụ động bình thường không thể tự ngăn hệ điều hành của một máy tính lạ đã nhiễm virus ghi tệp lên nó. Thay vì hứa hẹn ảo, **USB An Toàn v3.1.0** tách bạch rõ 3 nấc bảo vệ thực tế theo chi phí và mức độ rủi ro:

1. **1 USB thường (`exFAT`/`NTFS`) + Khiên Cá nhân `v3.1.0` (Chi phí phần cứng thêm: \$0 — Phủ 90%+ rủi ro thực tế hằng ngày):**
   - Hoạt động đồng nhất trên **Windows, Linux và macOS**, không cần quyền Admin, không cần máy chủ hay cài gì lên máy lạ.
   - Đạt mạnh 4 lớp bảo vệ ngay khi mang USB về máy cá nhân:
     - **Phát hiện xâm phạm toàn vẹn toàn cây (Tamper Detection):** băm SHA-256 toàn bộ tệp sạch + chữ ký **Ed25519** (`usbat-vault.json` + `.sig`, khóa bí mật giữ riêng tại `~/.usbat/`).
     - **Chặn & cách ly mã độc đa hệ điều hành (Malware Blocking & Quarantine):** phát hiện bằng Magic Bytes thật (Windows PE, Linux ELF, macOS Mach-O), shortcut `.lnk` gọi LOLBin, kịch bản 3 HĐH, BiDi `U+202E`, đuôi kép, zip bomb, PDF chứa `/JavaScript`/`/Launch`/`/OpenAction`; cách ly không thể chạy vào `.usbat_quarantine/` và khôi phục tệp bị sâu ẩn.
     - **Giải độc tài liệu Office OOXML thuần Rust (`safe-copy --cdr office`):** tự động tước VBA Macro (`vbaProject.bin`), ActiveX, OLE nhúng, liên kết ngoài `TargetMode="External"`, DDE và hạ đuôi `.docm`/`.xlsm`/`.pptm` sang `.docx`/`.xlsx`/`.pptx`.
   - **Giới hạn vật lý trung thực:** Không ngăn được máy lạ đang nhiễm mã độc *ghi đè hoặc xóa* dữ liệu ngay lúc USB đang cắm trên máy đó — bảo vệ phát huy bằng cách **phát hiện `Tampered`, chặn chạy, cách ly và giải độc trước khi mở tệp trên máy cá nhân**.
2. **Nâng cấp chống ghi vật lý (USB có công tắc Hardware Write-Protect, \$25–\$70):**
   - **Chỉ công tắc chống ghi phần cứng vật lý** (kiểm chứng bằng `usbat-cli selftest-ro`) mới ngăn chặn *vật lý ở tầng chip/controller* việc một máy lạ nhiễm virus ghi bất kỳ byte nào lên thanh USB khi chỉ cần cắm để đọc hoặc in tài liệu.
3. **Nâng cấp chống 0-day tài liệu & dữ liệu Mật (`Dangerzone Pixel-CDR` / Hardware FIPS 140-3 / Kiosk):**
   - Khi cần mở **PDF hoặc tài liệu Office nhận từ người lạ có rủi ro cao**, khuyến nghị dùng **`--cdr dangerzone`** (Pixel-CDR: kết xuất tài liệu sang điểm ảnh trong sandbox cách ly rồi dựng lại PDF sạch) để triệt tiêu lỗ hổng **0-day** trong trình đọc PDF/Office.
   - Với dữ liệu **Mật / Tối mật / Tuyệt mật**, bắt buộc dùng **USB phần cứng đạt chuẩn FIPS 140-3** + **Trạm làm sạch dữ liệu cách ly (Sanitization Kiosk)**.

---

## 2. Bảng Phân tầng Bảo vệ (`v3.1.0`)

| Tiêu chí | Cá nhân Đa HĐH (`v3.1.0` Personal Shield — \$0 HW thêm) | Tổ chức Cấp độ II (`v3.1.0` Windows NTFS Hardening) | Cấp độ III — Mật / Rủi ro cao *(Ngoài phạm vi phần mềm đơn lẻ)* |
| :--- | :--- | :--- | :--- |
| **Đối tượng & Dữ liệu** | Người dùng cá nhân mang USB qua nhiều máy (Windows, Linux, macOS, tiệm in); tài liệu công việc/học tập thông thường. | Máy trạm nội bộ Windows 10/11; tài liệu công tác không thuộc danh mục Mật *(bật **BitLocker To Go** với dữ liệu nội bộ nhạy cảm)*. | Tài liệu **Mật / Tối mật / Tuyệt mật**, dữ liệu mạng cách ly đặc biệt, hoặc nhận tệp từ nguồn đối kháng cao. |
| **Phần cứng & Định dạng** | 1 USB thường bất kỳ (**`exFAT`** đa HĐH hoặc **`NTFS`**); tùy chọn nâng cấp USB có công tắc **Hardware Write-Protect (\$25–\$70)**. | USB Flash phổ thông (`BusTypeUsb` + `RemovableMedia`), chuẩn hóa 1 phân vùng **NTFS 3.1** Well-Known Binary SIDs. | **USB phần cứng FIPS 140-3** (mã hóa AES-256 trong chip, bàn phím PIN vật lý) hoặc **Hardware WORM / RO** + **Sanitization Kiosk**. |
| **Cơ chế bảo vệ chính** | `seal` (Ed25519 full-tree SHA-256) → `scan` (Magic-Byte PE/ELF/Mach-O, `.lnk` LOLBin, BiDi, zip bomb, OOXML/PDF active) → `clean` (`.usbat_quarantine/` + unhide) → `safe-copy` (Pure-Rust OOXML Disarm + chặn PDF active) + `selftest-ro`. | Safety Guard + NTFS Protected DACL (khóa gốc/`$RECYCLE.BIN`/`SVI`, `DataOnlyNoExec`) + `usbat-manifest` Ed25519 + `Auto-Verify` + Audit Hash-Chain + BitLocker To Go + ghép cặp [`deploy/gpo-wdac/`](../deploy/gpo-wdac/). | Cưỡng chế bảo mật ở tầng vi mạch/firmware độc lập HĐH kết hợp quét đa động cơ AV & làm sạch điểm ảnh **Dangerzone Pixel-CDR** (`--cdr dangerzone` hoặc Kiosk cách ly). |

---

## 3. Ma trận Ranh giới Bảo đảm (Guarantees vs Non-Guarantees)

| Mối đe dọa / Yêu cầu bảo vệ | `v3.1.0` Đảm bảo? | Cơ chế thực thi & Giới hạn kỹ thuật trung thực |
| :--- | :---: | :--- |
| **Phát hiện sâu/ransomware trên máy lạ (Windows/Linux/macOS) lén chèn, sửa, mã hóa hoặc xóa tệp trên USB** | **CÓ** *(Khi chạy `scan`)* | Đối chiếu SHA-256 toàn bộ cây tệp với chữ ký **Ed25519** (`usbat-vault.json` + `.sig`, khóa bí mật lưu riêng ở `~/.usbat/`) → báo ngay `Tampered` (exit code `3`). |
| **Chặn & cách ly `.lnk` LOLBin, mã độc PE/ELF/Mach-O đổi đuôi giả `.pdf`/`.jpg`, kịch bản 3 HĐH, BiDi `U+202E`, đuôi kép, zip bomb** | **CÓ** *(Khi chạy `scan`/`clean`/`safe-copy`)* | Lõi `usbat-core::shield` thuần Rust kiểm tra Magic Bytes thực tế, phần thân `.lnk` ASCII/UTF-16LE, giới hạn nén ZIP và cô lập không thể thực thi vào `.usbat_quarantine/`. |
| **Tước VBA Macro, ActiveX, OLE nhúng và External Template Link khỏi Office OOXML (`.docx`/`.xlsx`/`.pptx`/`.docm`)** | **CÓ** *(Khi chạy `safe-copy`)* | `disarm_ooxml_bytes` dựng lại kho nén OOXML sạch, xóa `vbaProject.bin`/`activeX/`/`embeddings/`, gỡ `TargetMode="External"` và hạ đuôi macro sang `.docx`/`.xlsx`/`.pptx`. |
| **Chặn PDF chứa `/JavaScript`, `/JS`, `/OpenAction`, `/AA`, `/Launch`, `/EmbeddedFile`, `/RichMedia`, `/XFA`** | **CÓ** *(Khi chạy `safe-copy`)* | Bị chặn mặc định (`block_pdf_active = true`); chuyển sang làm sạch điểm ảnh nếu bật `--cdr dangerzone` (cần cài sẵn `dangerzone-cli`). |
| **Chặn máy lạ đã nhiễm virus ghi/xóa tệp ngay khi USB thường đang cắm trên máy lạ đó** | **KHÔNG** *(Cần công tắc HW-RO)* | Không có phần mềm nào trên USB thụ động ngăn được kernel của máy lạ ghi vào khối nhớ mở ghi. **Chỉ công tắc Hardware Write-Protect (\$25–\$70, kiểm chứng qua `selftest-ro`)** chặn được vật lý; USB thường chỉ phát hiện `Tampered` khi về máy cá nhân. |
| **Chống lỗ hổng 0-day trong trình đọc PDF/Office đối với tệp sạch cấu trúc từ người lạ rủi ro cao** | **CHỈ KHI DÙNG `--cdr dangerzone`** | Giải độc cấu trúc OOXML và lọc thẻ PDF không phá hủy được payload khai thác bộ phân tích (parser 0-day). Bật `--cdr dangerzone` (Pixel-CDR) khi nhận tài liệu từ nguồn không tin cậy cao. |
| **Chặn Standard User Windows ghi gốc USB / `$RECYCLE.BIN` / `System Volume Information` & chạy `.exe` trong `DATA_*`** | **CÓ** *(Chế độ `provision` NTFS)* | NTFS Protected DACL dùng Well-Known Binary SIDs (`DataOnlyNoExec`), ngăn xóa nhầm ổ hệ thống bằng Safety Guard (`ERR-03`..`ERR-07`). Không áp dụng trên `exFAT` hoặc Linux/macOS/Admin. |
| **Bảo vệ bí mật dữ liệu khi mất USB vật lý** | **CHỈ KHI BẬT MÃ HÓA** | USB `exFAT`/NTFS không mã hóa lưu dữ liệu dạng bản rõ. Trên Windows bật **BitLocker To Go XTS-AES-256** (cổng Recovery Key `ERR-13`) hoặc dùng USB mã hóa phần cứng. |
| **Chống tấn công phần cứng BadUSB / giả lập bàn phím HID** | **KHÔNG** | Phần mềm tầng hệ điều hành không kiểm soát được firmware bộ điều khiển USB. Giảm nhẹ bằng kiểm soát nguồn gốc USB và chính sách Device Installation Restrictions. |

---

## 4. Chính sách Kích hoạt Dừng (`STOP Trigger`) & Điều kiện Vận hành (`GO`)

### Điều kiện kích hoạt DỪNG ngay (`STOP Trigger`)

Người dùng và quản trị viên **BẮT BUỘC DỪNG** việc dùng 1 USB phổ thông phần mềm đơn lẻ và nâng cấp ngay sang **Hardware Write-Protect / Dangerzone Pixel-CDR / Cấp độ III (FIPS 140-3 + Sanitization Kiosk)** nếu tồn tại bất kỳ điều kiện nào sau đây:

1. Dữ liệu thuộc danh mục **Mật / Tối mật / Tuyệt mật**.
2. Yêu cầu **chặn ghi vật lý tuyệt đối** khi cắm USB vào máy lạ/Linux/macOS/Admin mà không chấp nhận mô hình phát hiện hậu kiểm (`Tampered`) → bắt buộc mua USB có **công tắc chống ghi phần cứng (\$25–\$70)**.
3. Thường xuyên mở tài liệu PDF/Office từ **người lạ rủi ro cao** (nguy cơ 0-day trình đọc) mà không bật `--cdr dangerzone` hoặc Sanitization Kiosk.
4. Bộ cài / tệp thực thi không khớp `SHA256SUMS.txt` phát hành chính thức (hoặc sai chữ ký Authenticode trên bản Windows tổ chức).

### Điều kiện Vận hành Đúng chuẩn (`GO Conditions` — `v3.1.0`)

- **Đối với Cá nhân (Windows / Linux / macOS):**
  1. Giữ khóa bí mật `~/.usbat/personal.key` chỉ trên máy cá nhân sạch, không chép lên USB.
  2. Luôn chạy `usbat-cli seal` trước khi mang USB ra ngoài và **luôn chạy `scan` → `clean` → `safe-copy`** (hoặc 3 nút trên `USBAnToan_v3.exe`) trước khi mở bất kỳ tệp nào mang từ máy lạ về.
  3. Dùng `--cdr dangerzone` đối với PDF/Office từ người lạ rủi ro cao; dùng USB có công tắc Hardware-RO (kiểm chứng bằng `selftest-ro`) nếu cần đọc/in một chiều an toàn tuyệt đối.
- **Đối với Tổ chức (Cấp độ II Windows):**
  1. Chỉ vận hành bộ công cụ `3.1.0` đã xác thực `SHA256SUMS.txt` + Authenticode nội bộ trên máy cấp phát Windows 10 LTSC (1809+) / Windows 11 `x64` sạch.
  2. Ghép cặp [`deploy/gpo-wdac/Apply-USBAnToan-Baseline.ps1`](../deploy/gpo-wdac/Apply-USBAnToan-Baseline.ps1) (`Audit → Enforce`) và chuyển tiếp sự kiện `USBAnToan` về SIEM theo [`SIEM_EventForwarding_Query.xml`](../deploy/gpo-wdac/SIEM_EventForwarding_Query.xml).
  3. Bảo quản khóa ký Ed25519 của tổ chức trên máy cấp phát và lưu phiếu BitLocker Recovery Key vào sổ quản lý an toàn thông tin trước khi bàn giao USB.
