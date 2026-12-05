# Hướng dẫn Sử dụng & Quản trị — USB An Toàn v3.0.0

- **Phiên bản phần mềm & tài liệu:** `3.0.0` *(đồng nhất trên `USBAnToan_v3.exe`, `usbat-cli.exe`, `USBAnToan_v3.msi` và `VS_VERSIONINFO`)*
- **Phạm vi bảo vệ:** Cấp độ II — USB phổ thông cứng hóa (đọc bắt buộc [Hợp đồng Ranh giới Bảo vệ](./SECURITY_BOUNDARY_CONTRACT.md) trước khi triển khai).
- **Đầu mối hỗ trợ:** Đội ngũ phát triển USBAnToan (Cổng hỗ trợ kỹ thuật nội bộ / Hộp thư quản trị hệ thống).

---

## 1. Yêu cầu hệ thống & Xác thực bộ cài

### 1.1. Yêu cầu máy trạm cấp phát (Provisioner Workstation)

- **Hệ điều hành:** **Windows 10 LTSC (1809 trở lên)** hoặc **Windows 11 phiên bản 64-bit (`x64`)**. Không triển khai công cụ cấp phát trên các hệ điều hành đã hết vòng đời hỗ trợ bảo mật.
- **Tài nguyên & Phụ thuộc:** Ứng dụng biên dịch bản địa x64, **0 tệp thư viện phụ thuộc ngoài hệ điều hành** (không yêu cầu cài thêm WebView2, .NET Runtime hay runtime đời cũ). Hỗ trợ hiển thị sắc nét Per-Monitor DPI v2 (100%–200%).
- **Quyền hạn vận hành:**
  - **Cấp phát USB (`Provision`):** Yêu cầu quyền **Local Administrator** (`USBAnToan_v3.exe` nhúng sẵn `RT_MANIFEST` với `requireAdministrator`, tự bật hộp thoại UAC).
  - **Giám định USB (`Verify Mode`), tra cứu (`inspect`), kiểm tra nhật ký (`audit-verify`):** Chạy hoàn toàn dưới quyền **Standard User** (`asInvoker`, không cần UAC).
- **Yêu cầu khi dùng tùy chọn BitLocker To Go:** Máy cấp phát cần bản **Windows 10/11 Pro, Enterprise hoặc LTSC** để khởi tạo mã hóa phân vùng.

### 1.2. Tương thích thiết bị USB đầu ra

- USB sau khi cấp phát sử dụng hệ thống tệp **NTFS 3.1** với định danh quyền chuẩn **Well-Known Binary SIDs** (`S-1-5-18`, `S-1-5-32-544`, `S-1-1-0`), độc lập ngôn ngữ cài đặt của Windows và không tạo Orphan SID khi di chuyển giữa các máy.
- **Đọc/ghi dữ liệu trong `DATA_*`:** Tương thích trên toàn bộ máy trạm Windows từ **Windows 7 SP1 trở lên** (bao gồm Windows 10/11 Home/Pro/Enterprise/LTSC).
- **Lưu ý tương thích khi bật BitLocker To Go (XTS-AES-256):** Máy Windows 10/11 (kể cả bản Home) mở khóa và đọc/ghi bình thường bằng mật khẩu; các thiết bị nhúng không hỗ trợ NTFS/BitLocker (máy in trực tiếp, TV thông minh) sẽ không đọc được.

### 1.3. Xác thực nguồn gốc & tính toàn vẹn bộ cài (Không dùng mật khẩu bộ cài)

Phiên bản `3.0.0` **loại bỏ hoàn toàn mật khẩu bộ cài tĩnh**. Trước khi sử dụng trên máy sạch air-gapped, quản trị viên bắt buộc đối chiếu **mã băm SHA-256** (`SHA256SUMS.txt` đi kèm chữ ký Ed25519 của tổ chức phát hành) và kiểm tra **chữ ký số Authenticode**:

```powershell
# 1. Tính mã băm SHA-256 và đối chiếu từng ký tự với tệp SHA256SUMS.txt chính thức
Get-FileHash .\USBAnToan_v3.exe, .\usbat-cli.exe, .\USBAnToan_v3.msi -Algorithm SHA256

# 2. Xác thực chữ ký số Authenticode (tất cả phải trả về Status = Valid)
Get-AuthenticodeSignature .\USBAnToan_v3.exe, .\usbat-cli.exe, .\USBAnToan_v3.msi |
    Format-Table Path, Status, SignerCertificate
```

> **Nguyên tắc an toàn:** Nếu `Status` khác `Valid` hoặc mã băm SHA-256 sai lệch dù chỉ 1 ký tự, **tuyệt đối không chạy tệp**, cô lập gói cài đặt và thông báo cho đội ngũ quản trị hệ thống.

---

## 2. Triển khai, Nâng cấp & Gỡ bỏ

### 2.1. Phương án 1 — Bản Portable Signed Single-EXE (Khuyến nghị cho máy sạch air-gapped)

Phù hợp cho máy trạm cấp phát độc lập trong mạng cách ly vì không cần giải nén vào `%TEMP%` (tránh bị chính sách WDAC/AppLocker chặn) và không thay đổi Registry:

1. Tạo thư mục chỉ quản trị viên được ghi (ví dụ `C:\Tools\USBAnToan\`).
2. Sao chép `USBAnToan_v3.exe` (giao diện đồ họa) và `usbat-cli.exe` (dòng lệnh / tự động hóa / kiểm tra không cần Admin) vào thư mục trên.
3. Chạy trực tiếp `USBAnToan_v3.exe`; xác nhận **Yes** trên hộp thoại UAC của Windows.

### 2.2. Phương án 2 — Triển khai tập trung qua WiX MSI (`USBAnToan_v3.msi`) & GPO

Phù hợp triển khai đồng loạt qua Active Directory GPO / hệ thống quản trị tập trung:

- Gói [`deploy/wix/USBAnToan_v3.wxs`](../deploy/wix/USBAnToan_v3.wxs) cài đặt chuẩn x64 vào `%ProgramFiles%\USBAnToan\` (ngăn Standard User thay thế tệp thực thi), tạo đúng một bộ shortcut thống nhất `USB An Toàn v3.0.0`, và không ghi khóa Registry phần mở rộng tệp dư thừa.
- Cài đặt im lặng bằng dòng lệnh quản trị:

```powershell
msiexec /i USBAnToan_v3.msi /qn /l*v "%ProgramData%\USBAnToan\Logs\msi_install.log"
```

### 2.3. Nâng cấp, Dọn dẹp phiên bản tiền nhiệm & Gỡ bỏ

- **Nâng cấp từ phiên bản tiền nhiệm:**
  1. Đóng toàn bộ cửa sổ chương trình phiên bản cũ đang chạy.
  2. Gỡ sạch phiên bản tiền nhiệm tại **Settings → Apps → Installed apps** và xóa các shortcut Desktop cũ để tránh tồn tại song song hai phiên bản.
  3. Từ phiên bản `3.0.0` trở đi, gói WiX MSI tích hợp sẵn `MajorUpgrade` tự động thay thế sạch khi nâng cấp.
- **Gỡ bỏ phiên bản `3.0.0`:**
  - **Bản MSI:** Gỡ tại **Settings → Apps → Installed apps** hoặc chạy `msiexec /x USBAnToan_v3.msi /qn`.
  - **Bản Portable:** Xóa thư mục chứa `USBAnToan_v3.exe` và `usbat-cli.exe`. Thư mục nhật ký kiểm toán tại `%ProgramData%\USBAnToan\Logs\` được giữ nguyên để phục vụ lưu trữ và đối chiếu sau kiểm toán.

---

## 3. Hướng dẫn Cấp phát & Kiểm tra USB An Toàn (Verify Mode)

### 3.1. Tạo cặp khóa ký Ed25519 của tổ chức (Thực hiện một lần bởi Quản trị viên)

Mỗi tổ chức tạo một cặp khóa Ed25519 để ký chứng thực `usbat-manifest.json` trên mọi USB được cấp phát:

```powershell
.\usbat-cli.exe keygen --out-private C:\Keys\usbat_org.key --out-public C:\Keys\usbat_org.pub
```

- **Khóa bí mật (`usbat_org.key`):** Lưu bảo vệ riêng trên máy cấp phát (chỉ Administrator có quyền đọc), không chép lên USB đầu ra.
- **Khóa công khai (`usbat_org.pub`):** Phân phối tới các máy trạm để mọi người dùng xác thực chữ ký USB bằng `Verify Mode`.

### 3.2. Quy trình Cấp phát USB An Toàn (3 bước)

#### Bước 1 — Cắm USB & Kiểm tra bộ lọc Pre-Flight Drive Safety Guard

1. Mở `USBAnToan_v3.exe` (xác nhận UAC **Yes**). Danh sách thiết bị tự động làm mới khi cắm/rút USB (`WM_DEVICECHANGE`) hoặc khi nhấn **Làm mới**.
2. Kiểm tra đầy đủ thông tin thiết bị trước khi chọn: `[E:] Model | Dung lượng | VID:PID | Serial | Hệ thống tệp | Cảnh báo`. Công cụ **không bao giờ** hiển thị ký tự ổ trần.
3. **Cơ chế chặn an toàn tự động (Safety Guard):**
   - Chặn cứng mọi ổ chứa Hệ điều hành/Boot/EFI/Pagefile, thiết bị không thuộc bus USB (SATA/NVMe/SCSI/RAID), ổ cứng quay HDD (`incurs_seek_penalty`), và thiết bị khóa chống ghi phần cứng.
   - Mặc định chặn thiết bị USB dạng đĩa cố định (*Fixed USB*) hoặc dung lượng `> 256 GiB` để chống xóa nhầm ổ cứng sao lưu (chỉ mở khi quản trị viên chủ động bật cờ ghi đè kèm cảnh báo đỏ).
   - Cảnh báo rõ nếu USB chứa nhiều phân vùng (`partition_count > 1`) hoặc đang khóa BitLocker.

#### Bước 2 — Cấu hình thông số & Xác nhận phá hủy 2 bước

1. **Nhãn USB (`Volume Label`):** Mặc định `USB_ANTOAN` (tối đa 32 ký tự Unicode hợp lệ, không chứa ký tự điều khiển hoặc ký tự metacharacter của shell). Mã tổ chức mặc định (`--unit-id`): `ORG-DEFAULT`.
2. **Thư mục dữ liệu (`DATA_XXXXXXXX`):** Tự động sinh bằng bộ sinh số ngẫu nhiên mật mã (CSPRNG) theo bảng ký tự **Crockford Base32** (loại bỏ hoàn toàn cặp ký tự dễ đọc nhầm `0/O` và `1/I/L`). Có thể nhấn tạo lại mã mới.
3. **Hồ sơ bảo vệ (`ProvisionProfile`):**
   - `DataOnlyNoExec` *(Mặc định — Khuyến nghị)*: Khóa thư mục gốc, khóa `$RECYCLE.BIN` và `System Volume Information`, cấm tự xóa thư mục `DATA_*`, cho phép đọc/ghi tài liệu và đặt `Deny FILE_EXECUTE` đối với tệp bên trong `DATA_*`.
   - `StandardWritable`: Giữ nguyên khóa gốc và thư mục hệ thống nhưng không đặt `Deny FILE_EXECUTE` trong `DATA_*` (chỉ dùng khi nghiệp vụ đặc thù được phê duyệt).
   - `ReadOnlyDistribution`: Phân phối một chiều — khóa toàn bộ phân vùng sang trạng thái chỉ đọc sau khi hoàn tất cấp phát.
4. **Chế độ định dạng (`FormatMode`):**
   - **Định dạng nhanh (`QuickNtfs` — Mặc định, ~15 giây):** Áp dụng cho USB mới hoặc tái cấp phát cùng phân loại dữ liệu.
   - **Xóa trắng an toàn (`SecureZeroFillNtfs` — 1-Pass Zero-Fill):** Ghi đè toàn bộ vùng dữ liệu bằng byte `0` trước khi định dạng NTFS; dùng khi thu hồi hoặc chuyển mục đích sử dụng USB cũ. Thời gian thực thi tỷ lệ với dung lượng và tốc độ ghi USB; công cụ tự ngăn máy rơi vào chế độ Sleep/Hibernate và hiển thị phần trăm tiến độ thực.
5. **Tùy chọn BitLocker To Go (XTS-AES-256):**
   - Khuyến nghị bật cho USB chứa tài liệu nội bộ nhạy cảm (chọn *Used Space Only* để hoàn tất nhanh).
   - **Cổng bắt buộc lưu Recovery Key:** Phải chỉ định nơi lưu/in phiếu Recovery Key và **nhập xác nhận đúng 4 ký tự cuối** của khóa khôi phục trước khi hệ thống cho phép mã hóa. Lưu trữ phiếu Recovery Key vào sổ quản lý an toàn thông tin của tổ chức để khôi phục dữ liệu khi quên mật khẩu.
6. **Xác nhận phá hủy 2 bước:** Đọc cảnh báo đỏ xóa toàn bộ dữ liệu cũ và **gõ chính xác ký tự ổ đĩa mục tiêu** (ví dụ `E`) khớp với thiết bị đang chọn để bắt đầu. Nếu thiết bị bị rút hoặc tráo đổi ngay trước khi thực thi (lệch Volume GUID / Serial), công cụ tự hủy để tránh format nhầm (`ERR-05`).

#### Bước 3 — Theo dõi tiến trình nguyên tử, Nhận kết quả Auto-Verify & Rút USB an toàn

1. Công cụ thực thi tuần tự chuỗi trạng thái fail-closed (kiểm tra quyền → Safety Guard → xác thực đầu vào → khóa & ngắt kết nối volume qua Restart Manager → định dạng NTFS bản địa → khởi tạo cấu trúc → áp đặt NTFS ACL Well-Known SIDs → ký số Ed25519 Manifest & BitLocker → **hậu kiểm tự động `Auto-Verify`** → ghi nhật ký kiểm toán chuỗi băm & Windows Event Log).
2. Chỉ khi pha **Auto-Verify trả về `PASS`**, màn hình mới báo **THÀNH CÔNG** — thay thế hoàn toàn yêu cầu mở tay tab *Properties → Security* để kiểm tra ACL thủ công.
3. Sau khi hoàn tất, thực hiện **Safely Remove Hardware and Eject Media** trên thanh tác vụ Windows trước khi rút USB vật lý.

#### Thao tác tương đương bằng dòng lệnh (`usbat-cli.exe` — phục vụ cấp phát hàng loạt)

```powershell
# 1. Liệt kê thiết bị kèm đánh giá Safety Guard
.\usbat-cli.exe inspect

# 2. Kiểm thử không ghi đĩa (--dry-run)
.\usbat-cli.exe provision --drive E --confirm-drive E --label USB_ANTOAN `
    --unit-id ORG-DEFAULT --profile data-only-noexec --format quick `
    --signing-key-file C:\Keys\usbat_org.key --dry-run

# 3. Cấp phát thực tế (chạy trong PowerShell quyền Administrator)
.\usbat-cli.exe provision --drive E --confirm-drive E --label USB_ANTOAN `
    --unit-id ORG-DEFAULT --profile data-only-noexec --format quick `
    --signing-key-file C:\Keys\usbat_org.key `
    --audit-log "%ProgramData%\USBAnToan\Logs\audit.jsonl"

# 4. Cấp phát kèm BitLocker To Go và xác nhận 4 ký tự cuối Recovery Key
.\usbat-cli.exe provision --drive E --confirm-drive E --label USB_ANTOAN_ENC `
    --unit-id ORG-DEFAULT --profile data-only-noexec --format zero-fill `
    --bitlocker --recovery-key-path C:\Recovery\USB_ANTOAN_ENC.txt --confirm-recovery-last4 7429 `
    --signing-key-file C:\Keys\usbat_org.key `
    --audit-log "%ProgramData%\USBAnToan\Logs\audit.jsonl"
```

### 3.3. Chế độ Kiểm tra USB (`Verify Mode`) & Giám định Nhật ký — Không cần quyền Admin

Mọi người dùng tài khoản Standard User đều chạy được `Verify Mode` trước khi mở tài liệu từ USB:

- **Trên GUI:** Chọn ổ USB, chọn khóa công khai của tổ chức (nếu có) và nhấn **Kiểm tra USB (Verify)**.
- **Qua CLI (không cần UAC):**

```powershell
# Giám định cấu trúc NTFS, ACL, 0 Orphan SID, Effective Access và chữ ký Ed25519
.\usbat-cli.exe verify --drive E --verifying-key-file C:\Keys\usbat_org.pub

# Xác minh chuỗi băm nhật ký kiểm toán chưa bị sửa đổi
.\usbat-cli.exe audit-verify --log "%ProgramData%\USBAnToan\Logs\audit.jsonl"
```

| Trạng thái | Exit Code CLI | Ý nghĩa | Hành động bắt buộc |
| :--- | :---: | :--- | :--- |
| **`PASS`** | `0` | Đạt đủ tiêu chuẩn NTFS, khóa gốc/`$RECYCLE.BIN`/`System Volume Information`, 0 Orphan SID, không có tệp lạ ở gốc và chữ ký Ed25519 khớp. | Cho phép sử dụng đọc/ghi tài liệu trong `DATA_*`. |
| **`FAIL`** | `2` | USB chưa được cấp phát đúng chuẩn, không phải NTFS, sai cấu hình ACL hoặc chứa Orphan SID (`S-1-5-21-...`). | Không sử dụng làm USB An Toàn; gửi quản trị viên cấp phát lại từ đầu. |
| **`TAMPERED`** | `3` | Phát hiện can thiệp trái phép (có tệp lạ tại gốc, sai SHA-256 tệp gốc, sai chữ ký Ed25519 hoặc ACL bị thay đổi từ HĐH khác/Admin). | **Cô lập ngay USB**, không mở tệp bên trong và báo bộ phận quản trị an toàn thông tin của tổ chức. |

---

## 4. Ranh giới bảo vệ & Bảng xử lý mã lỗi chuẩn hóa

### 4.1. Ranh giới bảo vệ, Kiểm thử Pilot & Triển khai gói `deploy/gpo-wdac/`

- **Ranh giới cốt lõi:** NTFS ACL chỉ có hiệu lực trên Windows dưới quyền Standard User; không ngăn được sửa đổi trên Linux/macOS/WinPE hoặc dưới quyền Local Admin, không tự lọc mã độc/script/macro trong `DATA_*`, và không thay thế USB phần cứng FIPS 140-3 đối với tài liệu Mật. Chi tiết xem [Hợp đồng Ranh giới Bảo vệ](./SECURITY_BOUNDARY_CONTRACT.md).
- **Kiểm thử tiền triển khai (Gate G5 Pilot):** Trước khi triển khai rộng, chạy kịch bản tự động [`scripts/Run-WindowsVHDX-Pilot.ps1`](../scripts/Run-WindowsVHDX-Pilot.ps1) trên máy ảo Windows 10/11 x64 sạch (tạo ổ VHDX tạm thời 128 MB hoặc chỉ định USB vật lý bằng `-PhysicalDriveLetter <X>`) để kiểm chứng trọn quy trình cấp phát, ACL, phát hiện `TAMPERED`, `audit-verify` và xem trước chính sách điểm cuối (`-WhatIf`).
- **Quy trình phối hợp triển khai chính sách điểm cuối (`deploy/gpo-wdac/`)** để bịt lỗ hổng thực thi mã độc trong `DATA_*`:
  1. **Giai đoạn Audit (Thí điểm, hỗ trợ `-WhatIf` xem trước an toàn):** Chạy trên nhóm máy trạm mẫu để ghi nhận nhật ký AppLocker/WDAC và ASR mà chưa chặn đột ngột nghiệp vụ:
     ```powershell
     .\deploy\gpo-wdac\Apply-USBAnToan-Baseline.ps1 -Mode Audit -WhatIf
     .\deploy\gpo-wdac\Apply-USBAnToan-Baseline.ps1 -Mode Audit
     ```
  2. **Rà soát nhật ký & Đưa vào danh sách tin cậy:** Kiểm tra Event Viewer đảm bảo các phần mềm nghiệp vụ hợp lệ (bao gồm `USBAnToan_v3.exe` đã ký PKI nội bộ) hoạt động thông suốt cùng giải pháp phòng thủ điểm cuối (AV/EDR) của tổ chức.
  3. **Giai đoạn Enforce (Cưỡng chế toàn hệ thống):** Chặn thực thi `.exe`, `.dll`, `.ps1`, `.bat`, `.cmd`, `.vbs`, `.js`, `.msi`, `.scr` từ mọi thiết bị Removable Media và bật 3 quy tắc Microsoft Defender ASR chặn tiến trình từ USB & Office Macro (có thể truyền `-CertPath <file.cer>` để nạp chứng thư PKI nội bộ vào chính sách WDAC):
     ```powershell
     .\deploy\gpo-wdac\Apply-USBAnToan-Baseline.ps1 -Mode Enforce -PolicyEngine Both -CertPath C:\PKI\USBAnToan-CodeSigning.cer
     ```
  4. **Kết nối SIEM:** Nhập tệp [`deploy/gpo-wdac/SIEM_EventForwarding_Query.xml`](../deploy/gpo-wdac/SIEM_EventForwarding_Query.xml) vào hệ thống Windows Event Forwarding để giám sát tập trung sự kiện từ nguồn `USBAnToan` và các sự kiện chặn USB.
  5. **Khôi phục (nếu cần):** Chạy `.\deploy\gpo-wdac\Apply-USBAnToan-Baseline.ps1 -Mode Rollback`.

### 4.2. Bảng xử lý mã lỗi chuẩn hóa (`ERR-01` – `ERR-15`)

Mọi mã lỗi dưới đây khớp chính xác với kiểu `ErrorCode` trong lõi `usbat-core` (`v3.0.0`) hiển thị trên GUI, CLI và nhật ký `audit.jsonl`:

| Mã lỗi | Biểu danh (`ErrorCode`) | Nguyên nhân chính | Cách xử lý cụ thể |
| :--- | :--- | :--- | :--- |
| **`ERR-01`** | `Err01InsufficientPrivilege` | Khởi chạy tác vụ Cấp phát (`provision`) không có quyền Local Administrator. | Mở lại `USBAnToan_v3.exe` và chọn **Yes** tại hộp thoại UAC, hoặc mở PowerShell bằng **Run as administrator**. *(Lưu ý: chỉ kiểm tra USB thì dùng `usbat-cli verify` không cần Admin).* |
| **`ERR-02`** | `Err02InvalidInput` | Thông số đầu vào sai chuẩn: chưa chọn ổ, nhãn USB `> 32` ký tự hoặc chứa ký tự điều khiển/shell (`& \| ; ^ % "`), hoặc tên `DATA_*` vi phạm whitelist/tên bảo lưu Windows (`CON`, `NUL`, `..`, thư mục hệ thống). | Chọn lại ổ hợp lệ; đặt nhãn ngắn gọn `<= 32` ký tự chữ/số/gạch dưới; dùng nút sinh tự động `DATA_XXXXXXXX` (Crockford Base32). |
| **`ERR-03`** | `Err03UnsafeDriveBlocked` | Bộ lọc **Pre-Flight Drive Safety Guard** chặn ổ đĩa không an toàn: ổ hệ thống/Boot/Pagefile, thiết bị non-USB (SATA/NVMe), ổ cứng quay HDD, hoặc Fixed USB / dung lượng `> 256 GiB` chưa bật cờ ghi đè. | Kiểm tra lại đúng thiết bị USB Flash cần cấp phát. Không bao giờ ghi đè lên ổ hệ thống hoặc ổ cứng sao lưu. Nếu là USB SSD chính chủ đã sao lưu dữ liệu, chỉ quản trị viên có thẩm quyền mới bật cờ ghi đè Fixed USB. |
| **`ERR-04`** | `Err04ConfirmationMismatch` | Ký tự ổ đĩa nhập ở bước xác nhận phá hủy thứ 2 không khớp với ổ đĩa mục tiêu đã chọn. | Đối chiếu lại ký tự ổ, model và dung lượng USB rồi gõ chính xác ký tự ổ đĩa mục tiêu (ví dụ `E`). |
| **`ERR-05`** | `Err05DeviceChangedOrMissing` | USB bị rút đột ngột giữa quy trình, mất kết nối nguồn cổng USB, hoặc đã bị đổi sang chiếc USB khác (lệch Volume GUID / Hardware Serial) sau khi mở ứng dụng. | Nhấn **Làm mới** danh sách thiết bị, cắm chắc USB vào cổng trực tiếp trên thùng máy (hạn chế dùng hub nguồn yếu), xác nhận lại đúng thiết bị và thực hiện cấp phát lại từ đầu. |
| **`ERR-06`** | `Err06MediaWriteProtected` | USB bật công tắc khóa ghi vật lý, bị khóa chính sách chống ghi, hoặc chip nhớ NAND hết tuổi thọ tự chuyển sang chế độ chỉ đọc (`IOCTL_DISK_IS_WRITABLE` = false). | Kiểm tra cần gạt chống ghi vật lý (nếu có) và chính sách GPO chặn ghi USB trên máy cấp phát. Nếu chip nhớ đã hỏng sang Read-Only vĩnh viễn, thay USB mới. |
| **`ERR-07`** | `Err07VolumeLockedByProcess` | Không giành được khóa độc quyền volume (`FSCTL_LOCK_VOLUME`) do tiến trình khác đang mở tệp/thư mục hoặc quét ổ USB. | Đọc danh sách **PID và tên tiến trình** công cụ hiển thị từ Restart Manager (thường là File Explorer, ứng dụng Office, cửa sổ Command Prompt đang trỏ vào ổ USB hoặc tác vụ quét AV tạm thời), đóng các cửa sổ/tiến trình đó rồi nhấn **Thử lại**. |
| **`ERR-08`** | `Err08FormatFailed` | Định dạng NTFS bản địa hoặc ghi đè `Zero-Fill` thất bại do bad sector, lỗi phần cứng flash hoặc lỗi thiết bị I/O. | Thử cắm sang cổng USB khác và chạy lại 1 lần. Nếu tiếp tục lỗi `ERR-08` (kèm mã Win32 I/O/CRC), loại bỏ USB vì phần cứng không bảo đảm độ tin cậy. |
| **`ERR-09`** | `Err09PostFormatNotNtfs` | Cổng hậu điều kiện phát hiện phân vùng sau định dạng không phải **NTFS** hoặc thiếu cờ hỗ trợ **Persistent ACLs** (ngăn lỗi trượt ngầm). | Không tiếp tục gán quyền; kiểm tra xem USB có phân vùng ẩn/lỗi bảng phân vùng hay phần mềm bên thứ ba can thiệp không, làm sạch về 1 phân vùng đơn rồi chạy lại quy trình. |
| **`ERR-10`** | `Err10ProvisionIoFailed` | Lỗi đọc/ghi khi tạo cấu trúc thư mục (`DATA_*`, `$RECYCLE.BIN`, `System Volume Information`) hoặc ghi tệp cấu hình/manifest trên USB. | Kiểm tra dung lượng trống tối thiểu và tình trạng kết nối USB; kiểm tra xem phần mềm phòng thủ điểm cuối (AV/EDR) trên máy cấp phát đã đưa chữ ký Authenticode PKI nội bộ của `USBAnToan` vào danh sách tin cậy chưa, sau đó cấp phát lại từ đầu. |
| **`ERR-11`** | `Err11AclApplicationFailed` | Áp đặt NTFS Protected DACL bằng Well-Known SIDs thất bại; công cụ chuyển trạng thái fail-closed (USB **chưa được bảo vệ**). | Tuyệt đối không bàn giao USB. Kiểm tra mã Win32 đi kèm (đảm bảo đã chạy đủ quyền Admin và không bị AV/EDR chặn `SetNamedSecurityInfoW`), sau đó chạy lại toàn bộ quy trình cấp phát. |
| **`ERR-12`** | `Err12CryptoOrManifestFailed` | Khóa bí mật Ed25519 bị thiếu, sai định dạng hex 64 ký tự, không đọc được quyền tệp, hoặc lỗi đóng gói `usbat-manifest.json` / `.sig`. | Kiểm tra lại đường dẫn và định dạng tệp khóa bí mật của tổ chức (`--signing-key-file`), hoặc tạo mới cặp khóa chuẩn bằng `usbat-cli keygen`. |
| **`ERR-13`** | `Err13BitLockerRecoveryGuard` | Cổng bảo vệ BitLocker To Go chặn thao tác do chưa chọn nơi lưu phiếu Recovery Key, nhập sai 4 ký tự cuối xác nhận, hoặc máy cấp phát không hỗ trợ khởi tạo BitLocker (ví dụ Windows bản Home / dịch vụ BDESVC tắt). | Lưu phiếu Recovery Key ra vị trí an toàn và nhập đúng 4 ký tự cuối xác nhận. Kiểm tra máy cấp phát đang chạy Windows 10/11 Pro/Enterprise/LTSC và dịch vụ *BitLocker Drive Encryption Service* đang sẵn sàng. |
| **`ERR-14`** | `Err14PostFlightVerifyFailed` | Pha hậu kiểm tự động `Auto-Verify` ngay sau cấp phát trả về `FAIL` hoặc `TAMPERED` (cấu trúc, ACL, Effective Access hoặc chữ ký không đạt chuẩn). | **Không bàn giao USB.** Xem mục kiểm tra thất bại trong báo cáo Verify (kiểm tra tác nhân thứ ba sửa tệp ngay khi mount), khắc phục nguyên nhân rồi chạy cấp phát lại từ đầu đến khi đạt `PASS`. |
| **`ERR-15`** | `Err15AuditLogFailed` | Không ghi được nhật ký kiểm toán chuỗi băm (`audit.jsonl`) hoặc Windows Event Log (`USBAnToan`) do ổ `C:` đầy, thư mục log bị đặt Read-Only, hoặc tệp log cũ bị đứt gãy chuỗi băm. | Kiểm tra dung lượng trống ổ hệ thống và quyền ghi tại `%ProgramData%\USBAnToan\Logs\`. Chạy `usbat-cli audit-verify --log <tệp>` để kiểm tra tính toàn vẹn; nếu tệp cũ bị hỏng, lưu trữ tệp cũ để điều tra và xoay vòng sang tệp log mới. |

> **Liên hệ hỗ trợ kỹ thuật:** Khi cần hỗ trợ khắc phục sự cố, gửi kèm **mã lỗi `ERR-xx`**, **mã Win32** (nếu hiển thị), kết quả lệnh `usbat-cli verify --json` và đoạn bản ghi tương ứng trong `audit.jsonl` tới **Đội ngũ phát triển USBAnToan (Cổng hỗ trợ kỹ thuật nội bộ / Hộp thư quản trị hệ thống)**.
