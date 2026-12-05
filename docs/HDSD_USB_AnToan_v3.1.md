# Hướng dẫn Sử dụng & Quản trị — USB An Toàn v3.1.0

- **Phiên bản phần mềm & tài liệu:** `3.1.0` *(đồng nhất trên `USBAnToan_v3.exe`, `usbat-cli` Windows/Linux/macOS, `USBAnToan_v3.msi` và `VS_VERSIONINFO`)*
- **Phạm vi bảo vệ:** **Chế độ Cá nhân Đa hệ điều hành (Windows / Linux / macOS)** với 1 USB thường + **Chế độ Tổ chức Cấp độ II (Windows NTFS Hardening)**. Đọc bắt buộc [Hợp đồng Ranh giới Bảo vệ](./SECURITY_BOUNDARY_CONTRACT.md) để nắm rõ những gì phần mềm đảm bảo và giới hạn vật lý trung thực.
- **Đầu mối hỗ trợ:** Đội ngũ phát triển USBAnToan (Cổng hỗ trợ kỹ thuật nội bộ / Hộp thư quản trị hệ thống).

---

## 1. Sử dụng Cá nhân — 3 Bước Đơn giản với 1 USB Thường (Windows / Linux / macOS)

> **Dành cho mọi người dùng cá nhân — hoàn tất trong 60 giây:** Không cần máy chủ, không cần cấu hình GPO, không cần tự tạo khóa thủ công, **không cần quyền Administrator**, dùng ngay **1 chiếc USB bình thường** sẵn có.

### Chuẩn bị nhanh (1 lần duy nhất)

Tải đúng bản `v3.1.0` cho máy tính cá nhân của bạn từ mục **Releases** và đối chiếu mã băm trong `SHA256SUMS.txt`:

- **Windows `x64`:** `USBAnToan_v3.exe` (giao diện 1 cú bấm) và `usbat-cli.exe` (dòng lệnh).
- **Linux `x64`:** `usbat-cli-linux-x86_64` (cấp quyền chạy: `chmod +x usbat-cli-linux-x86_64`).
- **macOS Apple Silicon (`arm64`):** `usbat-cli-macos-arm64` (cấp quyền chạy: `chmod +x usbat-cli-macos-arm64`).

### Bước 1 — Tạo & Niêm phong USB sạch (`Seal`)

1. Cắm chiếc USB thường của bạn vào máy cá nhân sạch:
   - Chọn định dạng **`exFAT`** nếu muốn cắm dùng linh hoạt giữa **Windows, Linux, macOS, máy in, TV**.
   - Chọn định dạng **`NTFS`** nếu chỉ dùng trên **Windows** (hoặc muốn kết hợp khóa ACL ở Mục 3).
2. Chép các tài liệu sạch ban đầu của bạn vào USB.
3. Thực hiện **Niêm phong (Seal)**:
   - **Windows (1 cú bấm):** Mở `USBAnToan_v3.exe` → chọn ổ USB → bấm **"Niêm phong (Seal)"**.
   - **Windows / Linux / macOS (dòng lệnh, không cần Admin):**
     ```bash
     # Ví dụ đường dẫn USB:
     #   Windows: E:\
     #   Linux:   /media/$USER/MY_USB
     #   macOS:   /Volumes/MY_USB
     usbat-cli seal <DUONG_DAN_USB>
     ```
4. **Điều gì diễn ra tự động:**
   - Khóa ký cá nhân **Ed25519** được tự động tạo **một lần duy nhất** trên máy cá nhân tại `~/.usbat/` (`%USERPROFILE%\.usbat\` trên Windows; tệp `personal.key` tự đặt quyền `0600` trên Linux/macOS) — khóa bí mật **không bao giờ** bị chép lên USB.
   - Công cụ quét sạch trước khi niêm phong (từ chối niêm phong nếu USB đang dính mã độc, trừ khi chủ động thêm `--force`), băm **SHA-256** toàn bộ tệp và ghi dấu niêm phong mật mã `usbat-vault.json` + `usbat-vault.sig` lên USB.

### Bước 2 — Dùng tự do trên máy khác / tiệm in / Linux / macOS

- Cắm USB vào máy tính khác, máy tiệm in, Windows, Linux hoặc macOS để đọc, in ấn hoặc chép thêm tài liệu bình thường.
- **Không cần cài đặt bất cứ phần mềm nào** trên máy tính bên kia.

### Bước 3 — Mang về máy cá nhân (BẮT BUỘC làm trước khi mở bất kỳ tệp nào)

> **Nguyên tắc vàng:** Khi mang USB từ máy lạ/tiệm in về, **KHÔNG bấm mở thẳng tệp trên USB**. Hãy chạy 2 thao tác dưới đây trước:

1. **Quét & Diệt Virus (`Scan` & `Clean`):**
   - **Windows (1 cú bấm):** Chọn ổ USB trong `USBAnToan_v3.exe` → bấm **"Quét & Diệt Virus"**. Nếu có cảnh báo mã độc hoặc giả mạo, bấm tiếp **"Cách ly mã độc (Clean)"**.
   - **Windows / Linux / macOS (dòng lệnh):**
     ```bash
     usbat-cli scan <DUONG_DAN_USB>
     usbat-cli clean <DUONG_DAN_USB>
     ```
2. **Chép An Toàn về máy (`Safe-Copy`):**
   - **Windows (1 cú bấm):** Bấm **"Chép An Toàn về máy"** (tự xuất tài liệu sạch ra `%USERPROFILE%\Desktop\USBAnToan_Clean_<YYYYMMDD_HHMMSS>`).
   - **Windows / Linux / macOS (dòng lệnh):**
     ```bash
     usbat-cli safe-copy <DUONG_DAN_USB> <THU_MUC_DICH_SACH>
     ```

### Khiên Cá nhân `v3.1.0` (Pure-Rust, không cần cài thêm phần mềm) tự động chặn & xử lý gì?

| Mối đe dọa phổ biến từ USB lạ / tiệm in | Cách `v3.1.0` xử lý tự động |
| :--- | :--- |
| **Virus ẩn thư mục tạo shortcut `.lnk`** (gọi `cmd.exe`, `powershell`, `msiexec`, `mshta`, `wscript`, `regsvr32`, `rundll32`, `certutil`...) | Phát hiện tiêu đề `.lnk` thật + chuỗi lệnh LOLBin (cả ASCII lẫn UTF-16LE), cô lập vào `.usbat_quarantine/` và **bỏ thuộc tính ẩn** để khôi phục lại thư mục tài liệu gốc của bạn trên Windows. |
| **Mã độc đổi đuôi giả tài liệu** (`.exe`/ELF/Mach-O đổi tên thành `BaoCao.pdf` hoặc `Anh.jpg`) | Đọc **Magic Bytes** thực tế bên trong tệp: chặn cứng Windows **PE** (`MZ` + `PE\0\0`), Linux **ELF** (`\x7fELF`) và macOS **Mach-O** (`FEEDFACE`/`FEEDFACF`/`CAFEBABE`). |
| **Kịch bản nguy hiểm, BiDi `U+202E`, đuôi kép & Zip Bomb** | Chặn `.bat`/`.cmd`/`.ps1`/`.vbs`/`.js`/`.wsf`/`.hta`/`.sh`/`.command`/`.desktop`/`.app` + `#!` shebang, ký tự đảo chiều `U+202E`, tên đuôi kép (`HopDong.pdf.exe`, `ThuMuc.docx.lnk`), và kho nén **Zip Bomb** (tỷ lệ nén `> 50:1` hoặc giải nén `> 256 MiB`). |
| **PDF chứa mã độc kích hoạt tự động** | Phát hiện và chặn mặc định PDF chứa `/JavaScript`, `/JS`, `/OpenAction`, `/AA`, `/Launch`, `/EmbeddedFile`, `/RichMedia`, `/XFA` khi chạy `safe-copy`. |
| **Office chứa VBA Macro, OLE nhúng, ActiveX, External Link (Follina/DDE)** | **Tự động giải độc (Disarm) bằng lõi Pure-Rust** trên `.docx`/`.xlsx`/`.pptx`/`.docm`/`.xlsm`/`.pptm`: tước `vbaProject.bin`, `activeX/`, `embeddings/oleObject*`, `<Relationship ... TargetMode="External"/>`, chuẩn hóa `[Content_Types].xml` và đổi đuôi an toàn (`.docm`→`.docx`, `.xlsm`→`.xlsx`, `.pptm`→`.pptx`). |
| **Ransomware / sâu lén sửa, mã hóa hoặc chèn tệp vào USB** | Đối chiếu toàn cây **SHA-256** với dấu niêm phong Ed25519 (`usbat-vault.sig`): phát hiện ngay tệp bị mã hóa/sửa/xóa/chèn trái phép (`Tampered`, exit code `3`) và cách ly an toàn tệp chèn lạ (gỡ đuôi gốc & bỏ quyền thực thi `0400` trên Unix). |

---

## 2. Tùy chọn Nâng cao cho Cá nhân

### 2.1. Giải độc Điểm ảnh Dangerzone (`--cdr dangerzone`) — Khi nhận tệp từ người lạ rủi ro cao

Lõi giải độc cấu trúc mặc định (`--cdr office`) xử lý nhanh, giữ nguyên khả năng chỉnh sửa Office và chặn PDF có nội dung động. Nếu bạn phải mở **PDF hoặc tài liệu Office từ nguồn không tin cậy cao** (lo ngại lỗ hổng **0-day** trong trình đọc PDF/Office), hãy cài sẵn [`dangerzone-cli`](https://dangerzone.rocks/) trên máy cá nhân và chạy:

```bash
usbat-cli safe-copy <DUONG_DAN_USB> <THU_MUC_DICH_SACH> --cdr dangerzone
```

- `usbat-cli` gọi `dangerzone-cli` qua subprocess trực tiếp (không gọi shell), chuyển tài liệu sang điểm ảnh trong sandbox cách ly rồi dựng lại PDF sạch.
- Tham số `--cdr` hỗ trợ 3 giá trị: `office` *(mặc định — giải độc OOXML thuần Rust)*, `dangerzone` *(Pixel-CDR)*, hoặc `none` *(chỉ lọc mã độc/shortcut/script, không biến đổi OOXML)*. Tùy chọn `--allow-pdf-active` chỉ dùng khi bạn tự chấp nhận rủi ro với PDF có nội dung động.

### 2.2. Kiểm tra Công tắc Chống ghi Vật lý (`selftest-ro`)

Nếu bạn sử dụng USB có **công tắc gạt chống ghi phần cứng** (Hardware Write-Protect Switch, \$25–\$70) để chặn vật lý máy lạ ghi ngược lên USB, hãy gạt khóa sang Read-Only rồi kiểm chứng thực tế bằng lệnh:

```bash
usbat-cli selftest-ro <DUONG_DAN_USB>
```

Công cụ ghi thử tệp dò `.usbat_ro_probe.tmp` và xác nhận hệ điều hành/phần cứng thực sự từ chối ghi (`EROFS` / `ERROR_WRITE_PROTECT`) thay vì tin vào trạng thái công tắc bằng mắt thường. Nếu ổ vẫn cho ghi, công cụ lập tức dọn tệp dò và báo `is_hardware_readonly: false`.

### 2.3. Tóm tắt Tham số Cá nhân & Mã thoát CLI (`Exit Codes`)

```bash
usbat-cli seal <PATH> [--label USB_ANTOAN] [--key-dir <DIR>] [--force] [--json]
usbat-cli scan <PATH> [--key-dir <DIR>] [--verifying-key-hex <HEX>] [--json]
usbat-cli clean <PATH> [--key-dir <DIR>] [--verifying-key-hex <HEX>] [--json]
usbat-cli safe-copy <USB_PATH> <DEST_DIR> [--cdr office|dangerzone|none] [--allow-pdf-active] [--key-dir <DIR>] [--json]
usbat-cli selftest-ro <PATH> [--json]
```

| Mã thoát | Trạng thái | Ý nghĩa | Hành động khuyến nghị |
| :---: | :--- | :--- | :--- |
| **`0`** | `Clean` / `PASS` | An toàn, toàn vẹn niêm phong khớp, thao tác thành công. | Có thể mở tài liệu sạch đã sao chép. |
| **`1`** | Lỗi hệ thống | Tham số không hợp lệ, đường dẫn không tồn tại hoặc lỗi I/O. | Kiểm tra đường dẫn USB và thử lại. |
| **`2`** | `Suspicious` / `Infected` / `FAIL` | Phát hiện tệp độc hại/nghi vấn hoặc `verify` không đạt chuẩn (`ERR-14`). | Không mở trực tiếp; chạy `usbat-cli clean` rồi `safe-copy`. |
| **`3`** | `Tampered` | Sai chữ ký Ed25519 hoặc phát hiện tệp bị chèn/sửa/mã hóa/xóa trái phép. | **Cô lập ngay USB**, chạy `clean` & đối chiếu dữ liệu trước khi dùng. |
| **`4`** | Bị chặn tiền kiểm | Safety Guard, thiếu quyền Admin (`provision`), sai xác nhận hoặc lỗi khóa (`ERR-01`..`ERR-06`, `ERR-13`). | Xem chi tiết mã lỗi `ERR-xx` tại Mục 4.2. |
| **`5`** | Ổ bị khóa (`ERR-07`) | Tiến trình khác đang giữ handle trên USB khi định dạng. | Đóng tiến trình được liệt kê và chạy lại. |

---

## 3. Quản trị & Cấp phát Cấp độ II cho Tổ chức (Windows `x64`)

Mục này dành cho quản trị viên hệ thống triển khai **USB NTFS cứng hóa ACL (Well-Known Binary SIDs)**, **BitLocker To Go**, **Auto-Verify** và **chính sách điểm cuối GPO/WDAC** trên máy trạm **Windows 10 LTSC (1809+) / Windows 11 `x64`**.

### 3.1. Xác thực Bộ cài & Triển khai (Không dùng mật khẩu bộ cài tĩnh)

Phiên bản `3.1.0` biên dịch bản địa `PE32+` x64 với **0 phụ thuộc runtime ngoài hệ điều hành** (hỗ trợ `PerMonitorV2` HiDPI 100%–200%) và **loại bỏ hoàn toàn mật khẩu bộ cài tĩnh**. Bắt buộc đối chiếu `SHA256SUMS.txt` và chữ ký Authenticode trước khi chạy:

```powershell
Get-FileHash .\USBAnToan_v3.exe, .\usbat-cli.exe, .\USBAnToan_v3.msi -Algorithm SHA256
Get-AuthenticodeSignature .\USBAnToan_v3.exe, .\usbat-cli.exe, .\USBAnToan_v3.msi |
    Format-Table Path, Status, SignerCertificate
```

- **Bản Portable (khuyến nghị cho máy sạch air-gapped):** Chép `USBAnToan_v3.exe` (`requireAdministrator`) và `usbat-cli.exe` (`asInvoker`, không cần Admin cho `inspect`/`verify`/`seal`/`scan`/`clean`/`safe-copy`) vào thư mục chỉ Admin được ghi (ví dụ `C:\Tools\USBAnToan\`). Không giải nén vào `%TEMP%`.
- **Bản WiX MSI (`USBAnToan_v3.msi`):** Cài đặt x64 vào `%ProgramFiles%\USBAnToan\` từ [`deploy/wix/USBAnToan_v3.wxs`](../deploy/wix/USBAnToan_v3.wxs) với `MajorUpgrade`, 1 bộ shortcut thống nhất và 0 khóa Registry dư thừa:
  ```powershell
  msiexec /i USBAnToan_v3.msi /qn /l*v "%ProgramData%\USBAnToan\Logs\msi_install.log"
  ```
- **Gỡ bỏ:** Gỡ qua **Settings → Apps** hoặc `msiexec /x USBAnToan_v3.msi /qn`. Nhật ký kiểm toán tại `%ProgramData%\USBAnToan\Logs\` được giữ nguyên để phục vụ đối chiếu sau kiểm toán.

### 3.2. Cấp phát USB Cứng hóa NTFS, Verify Mode & Nhật ký Kiểm toán

1. **Tạo khóa Ed25519 của tổ chức (1 lần):**
   ```powershell
   .\usbat-cli.exe keygen --out-private C:\Keys\usbat_org.key --out-public C:\Keys\usbat_org.pub
   ```
   *(Giữ kín `usbat_org.key` trên máy cấp phát; phân phối `usbat_org.pub` để mọi Standard User kiểm định).*
2. **Kiểm tra an toàn & Cấp phát (`Provision` — yêu cầu Local Administrator):**
   - Bộ lọc **Pre-Flight Drive Safety Guard** tự động chặn cứng ổ OS/Boot/Pagefile, non-USB (SATA/NVMe), HDD quay (`incurs_seek_penalty`), thiết bị khóa ghi (`ERR-06`), và mặc định chặn Fixed USB / `> 256 GiB` (`ERR-03`); yêu cầu xác nhận phá hủy 2 bước bằng ký tự ổ (`ERR-04`) và chống tráo ổ TOCTOU theo Volume GUID/Serial (`ERR-05`).
   - Hỗ trợ 3 hồ sơ ACL Well-Known SIDs (`S-1-5-18`, `S-1-5-32-544`, `S-1-1-0`, 0 Orphan SID, đọc/ghi tương thích từ Windows 7 SP1+): `data-only-noexec` *(mặc định — khóa gốc, khóa `$RECYCLE.BIN` & `System Volume Information`, cấm tự xóa `DATA_*`, đặt `Deny FILE_EXECUTE` trong `DATA_*`)*, `standard`, và `read-only`.
   - Hỗ trợ định dạng `quick` (~15s) hoặc `zero-fill` (1-Pass Zero-Fill chống sleep/hibernate), tùy chọn **BitLocker To Go XTS-AES-256** (cần Windows Pro/Enterprise/LTSC, bắt buộc lưu phiếu Recovery Key ngoài USB đích & nhập 4 ký tự cuối `ERR-13`), và **Auto-Verify** bắt buộc sau cấp phát (`ERR-14`).
   ```powershell
   .\usbat-cli.exe inspect
   .\usbat-cli.exe provision --drive E --confirm-drive E --label USB_ANTOAN `
       --unit-id ORG-DEFAULT --profile data-only-noexec --format quick `
       --signing-key-file C:\Keys\usbat_org.key `
       --audit-log "%ProgramData%\USBAnToan\Logs\audit.jsonl"
   ```
3. **Giám định không cần Admin (`Verify Mode` & `audit-verify`):**
   ```powershell
   .\usbat-cli.exe verify --drive E --verifying-key-file C:\Keys\usbat_org.pub
   .\usbat-cli.exe audit-verify --log "%ProgramData%\USBAnToan\Logs\audit.jsonl"
   ```
4. **Kiểm thử tiền triển khai (Pilot) & Chính sách điểm cuối (`deploy/gpo-wdac/`):**
   - Chạy kiểm thử tự động trên máy ảo Windows sạch (tạo VHDX 128 MB + kiểm thử E2E Khiên Cá nhân Bước 8b) bằng [`scripts/Run-WindowsVHDX-Pilot.ps1`](../scripts/Run-WindowsVHDX-Pilot.ps1).
   - Triển khai ghép cặp chính sách chặn thực thi Removable Media & Defender ASR (`Audit` → `Enforce` / `Rollback`) bằng [`deploy/gpo-wdac/Apply-USBAnToan-Baseline.ps1`](../deploy/gpo-wdac/Apply-USBAnToan-Baseline.ps1) và nhập truy vấn SIEM [`deploy/gpo-wdac/SIEM_EventForwarding_Query.xml`](../deploy/gpo-wdac/SIEM_EventForwarding_Query.xml):
     ```powershell
     .\deploy\gpo-wdac\Apply-USBAnToan-Baseline.ps1 -Mode Audit -WhatIf
     .\deploy\gpo-wdac\Apply-USBAnToan-Baseline.ps1 -Mode Enforce -PolicyEngine Both -CertPath C:\PKI\USBAnToan-CodeSigning.cer
     ```

---

## 4. Ranh giới Bảo vệ & Bảng Mã lỗi Chuẩn hóa (`ERR-01` – `ERR-15`)

### 4.1. Nguyên tắc Ranh giới Bảo vệ

- **1 USB thường + `v3.1.0` Personal Shield (\$0 phần cứng thêm):** Đảm bảo phát hiện giả mạo/ransomware toàn cây Ed25519, chặn & cách ly mã độc đa HĐH, khôi phục tệp ẩn và giải độc Office OOXML thuần Rust khi mang về máy cá nhân.
- **Giới hạn vật lý trung thực:** Chỉ **công tắc chống ghi phần cứng (\$25–\$70)** mới ngăn vật lý máy lạ ghi lên USB; dùng thêm **Dangerzone (`--cdr dangerzone`)** khi mở PDF/Office từ nguồn rủi ro cao; không dùng USB phổ thông thay thế thiết bị phần cứng **FIPS 140-3** cho tài liệu Mật. Chi tiết đầy đủ xem [Hợp đồng Ranh giới Bảo vệ](./SECURITY_BOUNDARY_CONTRACT.md).

### 4.2. Bảng xử lý mã lỗi chuẩn hóa (`ERR-01` – `ERR-15`)

Mọi mã lỗi dưới đây khớp chính xác với kiểu `ErrorCode` trong lõi `usbat-core` (`v3.1.0`) hiển thị trên GUI, CLI và nhật ký `audit.jsonl`:

| Mã lỗi | Biểu danh (`ErrorCode`) | Nguyên nhân chính | Cách xử lý cụ thể |
| :--- | :--- | :--- | :--- |
| **`ERR-01`** | `Err01InsufficientPrivilege` | Chạy tác vụ Cấp phát NTFS (`provision`) không có quyền Local Administrator. | Mở lại `USBAnToan_v3.exe` chọn **Yes** tại UAC, hoặc chạy PowerShell quyền Administrator. *(Các lệnh `seal`/`scan`/`clean`/`safe-copy`/`verify` không cần Admin).* |
| **`ERR-02`** | `Err02InvalidInput` | Thông số đầu vào sai chuẩn: chưa chọn ổ, nhãn USB `> 32` ký tự hoặc chứa ký tự điều khiển/shell (`& \| ; ^ % "`), hoặc tên `DATA_*` vi phạm whitelist/tên bảo lưu Windows (`CON`, `NUL`, `..`). | Chọn lại ổ hợp lệ; đặt nhãn ngắn gọn `<= 32` ký tự chữ/số/gạch dưới; dùng tên `DATA_XXXXXXXX` tự sinh (Crockford Base32). |
| **`ERR-03`** | `Err03UnsafeDriveBlocked` | **Pre-Flight Drive Safety Guard** chặn ổ không an toàn: ổ OS/Boot/Pagefile, non-USB (SATA/NVMe), HDD quay, hoặc Fixed USB / `> 256 GiB` chưa bật cờ ghi đè. | Kiểm tra đúng USB Flash mục tiêu. Không bao giờ định dạng nhầm ổ hệ thống hoặc ổ cứng sao lưu. |
| **`ERR-04`** | `Err04ConfirmationMismatch` | Ký tự ổ nhập ở bước xác nhận phá hủy 2 bước không khớp với ổ đĩa mục tiêu. | Đối chiếu lại ký tự ổ, model, dung lượng rồi nhập chính xác ký tự ổ mục tiêu (ví dụ `E`). |
| **`ERR-05`** | `Err05DeviceChangedOrMissing` | USB bị rút đột ngột giữa quy trình, hụt nguồn cổng USB, hoặc bị tráo sang thiết bị khác (lệch Volume GUID / Serial). | Nhấn **Làm mới**, cắm chắc USB vào cổng trực tiếp trên máy và thực hiện lại từ đầu. |
| **`ERR-06`** | `Err06MediaWriteProtected` | USB bật công tắc chống ghi vật lý, bị GPO khóa ghi, hoặc chip NAND hỏng chuyển sang chỉ đọc (`IOCTL_DISK_IS_WRITABLE` = false). | Gạt tắt khóa chống ghi (nếu đang định cấp phát/dọn USB) hoặc kiểm tra GPO; nếu chip nhớ hỏng Read-Only vĩnh viễn, thay USB mới. |
| **`ERR-07`** | `Err07VolumeLockedByProcess` | Không khóa độc quyền được volume (`FSCTL_LOCK_VOLUME`) do tiến trình khác đang mở tệp/thư mục trên USB. | Đọc danh sách **PID và tên tiến trình** từ Restart Manager (Explorer, Office, terminal, AV), đóng các tiến trình đó rồi nhấn **Thử lại**. |
| **`ERR-08`** | `Err08FormatFailed` | Định dạng NTFS bản địa hoặc `Zero-Fill` thất bại do bad sector hoặc lỗi phần cứng flash. | Thử cổng USB khác 1 lần; nếu tái diễn kèm mã lỗi I/O/CRC, loại bỏ chiếc USB lỗi phần cứng này. |
| **`ERR-09`** | `Err09PostFormatNotNtfs` | Cổng hậu điều kiện phát hiện phân vùng sau định dạng không phải **NTFS** hoặc thiếu cờ **Persistent ACLs**. | Làm sạch bảng phân vùng về 1 phân vùng đơn và chạy lại; không tiếp tục gán quyền trên phân vùng lỗi. |
| **`ERR-10`** | `Err10ProvisionIoFailed` | Lỗi đọc/ghi khi tạo cấu trúc thư mục (`DATA_*`, `$RECYCLE.BIN`, `System Volume Information`) hoặc ghi tệp manifest. | Kiểm tra kết nối USB, dung lượng trống và kiểm tra xem AV/EDR trên máy cấp phát đã tin cậy chữ ký Authenticode của `USBAnToan` chưa. |
| **`ERR-11`** | `Err11AclApplicationFailed` | Áp đặt NTFS Protected DACL thất bại; công cụ dừng fail-closed (USB **chưa được bảo vệ**). | Không bàn giao USB; kiểm tra mã Win32 đi kèm (quyền Admin, không bị AV/EDR chặn `SetNamedSecurityInfoW`) và cấp phát lại từ đầu. |
| **`ERR-12`** | `Err12CryptoOrManifestFailed` | Khóa bí mật Ed25519 bị thiếu, sai định dạng hex 64 ký tự, lỗi quyền đọc hoặc lỗi ký manifest. | Kiểm tra lại đường dẫn khóa (`--signing-key-file` / `~/.usbat/personal.key`) hoặc tạo cặp khóa mới bằng `usbat-cli keygen`. |
| **`ERR-13`** | `Err13BitLockerRecoveryGuard` | Cổng bảo vệ BitLocker chặn do thiếu đường dẫn lưu phiếu Recovery Key ngoài USB đích, nhập sai 4 ký tự cuối, hoặc HĐH không hỗ trợ (Windows Home / BDESVC tắt). | Chọn nơi lưu phiếu Recovery Key trên ổ khác USB đích, nhập đúng 4 ký tự cuối và kiểm tra dịch vụ BitLocker trên Windows Pro/Enterprise/LTSC. |
| **`ERR-14`** | `Err14PostFlightVerifyFailed` | Pha hậu kiểm `Auto-Verify` ngay sau cấp phát trả về `FAIL` hoặc `TAMPERED`. | **Không bàn giao USB.** Xem mục kiểm tra thất bại (kiểm tra tiến trình thứ ba can thiệp khi mount) và cấp phát lại đến khi đạt `PASS`. |
| **`ERR-15`** | `Err15AuditLogFailed` | Không ghi được `audit.jsonl` hoặc Windows Event Log (`USBAnToan`) do ổ đầy, thư mục Read-Only hoặc tệp log đứt chuỗi băm. | Kiểm tra dung lượng và quyền ghi tại `%ProgramData%\USBAnToan\Logs\`; chạy `usbat-cli audit-verify --log <tệp>` và xoay vòng tệp log mới nếu tệp cũ bị hỏng. |

> **Liên hệ hỗ trợ kỹ thuật:** Gửi kèm **mã lỗi `ERR-xx`** (hoặc kết quả `usbat-cli scan --json` / `verify --json`) và bản ghi tương ứng trong `audit.jsonl` tới **Đội ngũ phát triển USBAnToan**.
