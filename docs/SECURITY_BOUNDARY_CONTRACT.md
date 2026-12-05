# Hợp đồng Ranh giới Bảo vệ — USB An Toàn v3.0.0

- **Phiên bản áp dụng:** `3.0.0` (Single Source of Truth)
- **Phạm vi tài liệu:** Xác lập chính thức phân tầng bảo vệ, cam kết bảo đảm và điều kiện dừng (`STOP Trigger`) cho giải pháp **USB An Toàn v3.0.0** nhằm loại trừ rủi ro ảo tưởng an toàn (*False Sense of Security*).
- **Đầu mối hỗ trợ:** Đội ngũ phát triển USBAnToan (Cổng hỗ trợ kỹ thuật nội bộ / Hộp thư quản trị hệ thống).
- **Tài liệu liên quan:** [Hướng dẫn Sử dụng & Quản trị v3.0.0](./HDSD_USB_AnToan_v3.0.md) | [Gói chính sách điểm cuối GPO/WDAC](../deploy/gpo-wdac/) | [Đặc tả kỹ thuật lõi](../plans/v3-upgrade/CONTRACT.md).

---

## 1. Phân tầng Bảo vệ: Cấp độ II (USB Phổ thông v3.0.0) vs Cấp độ III (Dữ liệu Mật)

Giải pháp **USB An Toàn v3.0.0** được thiết kế và giới hạn chặt chẽ cho **Cấp độ II**. Không sử dụng USB phổ thông cấp phát bằng phần mềm thay thế cho thiết bị phần cứng mật mã ở **Cấp độ III**.

| Tiêu chí | Cấp độ II — USB Phổ thông Cứng hóa (`USB An Toàn v3.0.0`) | Cấp độ III — Dữ liệu Mật / Tối mật / Mạng cách ly đặc biệt *(Ngoài phạm vi v3.0.0)* |
| :--- | :--- | :--- |
| **Phân loại dữ liệu được phép** | Tài liệu công tác thông thường; tài liệu nội bộ không thuộc danh mục Mật *(bắt buộc bật **BitLocker To Go XTS-AES-256** đối với dữ liệu nội bộ nhạy cảm)*. | Tài liệu **Mật, Tối mật, Tuyệt mật** hoặc dữ liệu đưa vào vùng mạng cách ly đặc biệt có độ nhạy cảm cao. |
| **Nền tảng phần cứng** | USB Flash phổ thông (`BusTypeUsb` + `RemovableMedia`), được chuẩn hóa 1 phân vùng NTFS 3.1. | **USB phần cứng chuyên dụng đạt chuẩn FIPS 140-3** (mã hóa AES-256 trong chip độc lập HĐH, bàn phím PIN vật lý, tự hủy khóa sau N lần sai PIN) hoặc **Hardware WORM / CDFS** cho phân phối một chiều. |
| **Cơ chế bảo vệ cốt lõi** | 1) Pre-Flight Drive Safety Guard & xác nhận 2 bước.<br>2) NTFS Protected DACL dùng Well-Known Binary SIDs (`S-1-5-18`, `S-1-5-32-544`, `S-1-1-0`): khóa thư mục gốc, khóa `$RECYCLE.BIN` & `System Volume Information`, cấm xóa `DATA_*`, mặc định `Deny FILE_EXECUTE` trong `DATA_*` (`DataOnlyNoExec`).<br>3) `usbat-manifest.json` + chữ ký số **Ed25519** (`usbat-manifest.sig`).<br>4) **Auto-Verify Mode** (chạy được không cần Admin) + Nhật ký kiểm toán chuỗi băm & Windows Event Log.<br>5) Tùy chọn **BitLocker To Go** (kèm cổng lưu Recovery Key) & **ReadOnlyDistribution**. | Cưỡng chế bảo mật ở tầng vi mạch/firmware (độc lập hệ điều hành Windows/Linux/macOS và không thể vượt qua bởi Local Admin) kết hợp **Trạm trung chuyển làm sạch dữ liệu (Sanitization Kiosk)** quét đa động cơ AV & làm sạch cấu trúc tệp **CDR** (*Content Disarm and Reconstruction*). |
| **Điều kiện ghép cặp bắt buộc** | **Bắt buộc** triển khai kèm gói [`deploy/gpo-wdac/`](../deploy/gpo-wdac/) (AppLocker/WDAC chặn thực thi từ Removable Media + Windows Defender ASR chặn tiến trình từ USB & Office Macro) trên các máy trạm Windows trong tổ chức. | Quy trình quản lý vật lý thiết bị mật mã, kiểm soát chuỗi cung ứng phần cứng, và chính sách kiểm duyệt dữ liệu hai chiều tại Kiosk. |

---

## 2. Ma trận Ranh giới Bảo đảm (Guarantees vs Non-Guarantees)

| Mối đe dọa / Yêu cầu bảo vệ | v3.0.0 Đơn lẻ Đảm bảo? | Cơ chế thực thi & Giới hạn kỹ thuật trung thực |
| :--- | :---: | :--- |
| **Chặn tài khoản Standard User / mã độc quyền User ghi vào gốc USB hoặc ẩn payload vào `$RECYCLE.BIN` / `System Volume Information`** | **CÓ** | NTFS Protected DACL dùng Well-Known Binary SIDs (độc lập ngôn ngữ Windows, 0 Orphan SID); từ chối ghi/xóa tại gốc và chặn toàn quyền `Everyone` trên `$RECYCLE.BIN` & `System Volume Information`. |
| **Ngăn xóa nhầm ổ hệ thống / ổ cứng gắn ngoài (Fixed HDD) và lỗi cấp phát nửa chừng** | **CÓ** | Safety Guard chặn cứng ổ System/Boot/Pagefile, non-USB, HDD quay (`incurs_seek_penalty`), mặc định chặn Fixed USB / `> 256 GiB`; máy trạng thái nguyên tử fail-closed + hậu kiểm `Auto-Verify` bắt buộc. |
| **Chặn chạy trực tiếp tệp thực thi `.exe`/`.bat` nằm trong `DATA_*` bằng `CreateProcess` dưới quyền User trên Windows** | **CÓ** *(Hồ sơ mặc định `DataOnlyNoExec`)* | Áp đặt `Deny FILE_EXECUTE` (`OI\|CI\|IO`) cho `S-1-1-0` trên tệp trong `DATA_*`, đồng thời giữ nguyên quyền đọc/ghi/sửa tài liệu văn phòng. |
| **Phát hiện dấu vết chỉnh sửa ngoại tuyến (Tamper-Evidence) khi USB quay về Windows** | **CÓ** *(Khi chạy `Verify Mode`)* | Kiểm chứng chữ ký **Ed25519**, đối chiếu SHA-256 tệp gốc, kiểm tra tệp lạ tại gốc và khớp chuỗi `expected_sddl` → trả ngay trạng thái `TAMPERED` (exit code `3`). |
| **Bảo vệ bí mật dữ liệu khi USB bị mất hoặc đánh cắp vật lý** | **CHỈ KHI BẬT BITLOCKER** | Không bật BitLocker To Go đồng nghĩa dữ liệu trong `DATA_*` ở dạng bản rõ. Bật tùy chọn **BitLocker To Go (XTS-AES-256)** để mã hóa toàn phân vùng kèm bắt buộc lưu phiếu Recovery Key. |
| **Chặn ghi/xóa khi cắm USB vào Linux, macOS, WinPE, Android OTG** | **KHÔNG** | Các hệ điều hành ngoài Windows có thể mount NTFS đọc/ghi và bỏ qua hoàn toàn NTFS ACL. v3.0.0 chỉ có khả năng **phát hiện `TAMPERED`** khi USB được cắm lại Windows và kiểm tra qua `Verify Mode`. |
| **Chống tác nhân hoặc mã độc đã chiếm quyền Local Administrator trên máy trạm** | **KHÔNG** | Tài khoản Local Admin có thể dùng `takeown` chiếm quyền sở hữu, sửa ACL hoặc định dạng lại USB. v3.0.0 chỉ phát hiện sai lệch khi đối chiếu chữ ký khóa công khai của tổ chức ở bước `Verify Mode`. |
| **Chặn mã độc kịch bản (`.ps1`/`.vbs`/`.lnk` gọi `powershell.exe`), Office Macro, Ransomware từ máy đích mã hóa tệp trong `DATA_*`, hoặc copy `.exe` ra ổ `C:\` rồi chạy** | **KHÔNG** *(Đơn lẻ)* | NTFS ACL không lọc nội dung bên trong vùng được phép ghi `DATA_*` và không chặn trình thông dịch đọc script dưới dạng dữ liệu. **Bắt buộc ghép cặp** [`deploy/gpo-wdac/`](../deploy/gpo-wdac/) (AppLocker/WDAC + ASR) và giải pháp AV/EDR của tổ chức. |
| **Chống tấn công phần cứng BadUSB / giả lập thiết bị HID bàn phím** | **KHÔNG** | Phần mềm tầng hệ điều hành không kiểm soát được firmware bộ điều khiển USB. Giảm nhẹ bằng kiểm soát nguồn gốc USB cấp phát và chính sách GPO Device Installation Restrictions. |

---

## 3. Chính sách Kích hoạt Dừng (`STOP Trigger`) & Điều kiện Vận hành (`GO`)

### Điều kiện kích hoạt DỪNG ngay (`STOP Trigger`)

Ban quản trị hệ thống và bộ phận kỹ thuật **BẮT BUỘC DỪNG** việc sử dụng USB phổ thông v3.0.0 và chuyển ngay sang phương án **Cấp độ III (Hardware FIPS 140-3 / Hardware WORM + Sanitization Kiosk AV/CDR + WDAC)** nếu tồn tại bất kỳ điều kiện nào sau đây:

1. Dữ liệu cần lưu trữ hoặc vận chuyển thuộc danh mục **Mật / Tối mật / Tuyệt mật**.
2. Tổ chức yêu cầu giải pháp USB phải **tự chặn hoàn toàn** mã độc kịch bản, tài liệu chứa Macro hoặc Ransomware trong `DATA_*` mà **không triển khai** chính sách GPO/WDAC/AppLocker & ASR trên máy trạm.
3. Mô hình vận hành cho phép cắm USB luân chuyển qua máy tính **Linux / macOS / WinPE** hoặc máy không tin cậy có quyền Local Admin và yêu cầu **ngăn chặn cưỡng bức** thay vì chỉ phát hiện hậu kiểm (`Verify Mode`).
4. Tệp thực thi hoặc gói MSI của công cụ cấp phát **không có chữ ký số Authenticode PKI nội bộ hợp lệ** hoặc không khớp mã băm `SHA256SUMS.txt` phát hành chính thức.

### Điều kiện Bắt buộc khi Triển khai Cấp độ II (`GO Conditions`)

1. **Chuỗi cung ứng sạch:** Chỉ vận hành `USBAnToan_v3.exe` / `usbat-cli.exe` / `USBAnToan_v3.msi` phiên bản `3.0.0` đã ký Authenticode nội bộ trên máy cấp phát Windows 10 LTSC (1809+) / Windows 11 x64 sạch.
2. **Ghép cặp điểm cuối bắt buộc:** Triển khai [`deploy/gpo-wdac/Apply-USBAnToan-Baseline.ps1`](../deploy/gpo-wdac/Apply-USBAnToan-Baseline.ps1) theo lộ trình `Audit → Enforce` và thu gom nhật ký `USBAnToan` về SIEM theo [`SIEM_EventForwarding_Query.xml`](../deploy/gpo-wdac/SIEM_EventForwarding_Query.xml).
3. **Kỷ luật hậu kiểm:** Mọi USB mang từ ngoài tổ chức về hoặc nghi ngờ đã cắm vào hệ điều hành khác phải chạy `usbat-cli verify` (hoặc nút **Kiểm tra USB**) đạt `PASS` trước khi mở tệp; gặp `TAMPERED` phải cô lập thiết bị ngay lập tức.
4. **Quản trị khóa & Recovery Key:** Khóa ký Ed25519 bí mật chỉ lưu trên máy cấp phát được bảo vệ; mọi phiếu BitLocker Recovery Key phải được lưu vào sổ quản lý an toàn thông tin của tổ chức trước khi bàn giao USB.
