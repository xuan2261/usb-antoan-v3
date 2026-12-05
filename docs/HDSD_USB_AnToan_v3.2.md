# Hướng dẫn Sử dụng & Quản trị — USB An Toàn v3.2.0

- **Phiên bản phần mềm & tài liệu:** `3.2.0` *(đồng nhất trên `USBAnToan_v3.exe`, `usbat-cli` Windows/Linux/macOS, `USBAnToan_v3.msi` và `VS_VERSIONINFO` `3.2.0.0`)*
- **Phạm vi bảo vệ:** **Chế độ Cá nhân Đa hệ điều hành (Windows / macOS / Linux)** với **Giao diện 1 chạm (`usbat-cli ui`)**, **Tự động quét khi cắm USB (Auto-Guard)**, **Deep Shield v3.2** & **Khôi phục Kho Cách Ly** trên 1 USB thường + **Chế độ Tổ chức Cấp độ II (Windows NTFS Hardening)**. Đọc bắt buộc [Hợp đồng Ranh giới Bảo vệ](./SECURITY_BOUNDARY_CONTRACT.md) để nắm rõ những gì phần mềm đảm bảo và giới hạn vật lý trung thực.
- **Đầu mối hỗ trợ:** Đội ngũ phát triển USBAnToan (Cổng hỗ trợ kỹ thuật nội bộ / Hộp thư quản trị hệ thống).

---

## 1. Sử dụng Cá nhân — Giao diện 1 Chạm, Auto-Guard & Kho Cách Ly (Windows / macOS / Linux)

> **Dành cho mọi người dùng cá nhân — hoàn tất trong 60 giây:** Không cần máy chủ, không cần cài thêm phần mềm nền, **không cần quyền Administrator/root**, tự động nhận diện USB đa hệ điều hành và dùng ngay trên **1 chiếc USB bình thường** (`exFAT` hoặc `NTFS`).

### Chuẩn bị nhanh (1 lần duy nhất)

Tải đúng bản `v3.2.0` cho máy tính cá nhân của bạn từ mục **Releases** và đối chiếu mã băm trong `SHA256SUMS.txt`:

- **Windows `x64`:** `USBAnToan_v3.exe` (giao diện native Win32 1 chạm + Auto-Guard) và `usbat-cli.exe` (CLI + Giao diện Web cục bộ).
- **macOS Apple Silicon (`arm64`):** `usbat-cli-macos-arm64` (cấp quyền chạy: `chmod +x usbat-cli-macos-arm64`).
- **Linux `x64`:** `usbat-cli-linux-x86_64` (cấp quyền chạy: `chmod +x usbat-cli-linux-x86_64`).

### 1.1. Cách dễ nhất trên cả Windows / macOS / Linux — Giao diện 1 Chạm (`usbat-cli ui`)

Chỉ cần chạy **1 lệnh duy nhất** (không cần quyền Admin, chạy hoàn toàn cục bộ tại `127.0.0.1` với mã phiên ngẫu nhiên 256-bit, không mở ra mạng LAN):

```bash
usbat-cli ui
```

Trình duyệt của bạn sẽ tự động mở **Bảng điều khiển USB An Toàn v3.2.0** với danh sách USB gắn ngoài tự động phát hiện và **quy trình 3 bước có đánh số**:

1. **Bước 1 — Niêm phong (`Seal`):** Cắm USB sạch (`exFAT` để dùng linh hoạt giữa Windows/macOS/Linux/máy in, hoặc `NTFS` cho Windows) → chọn USB → bấm **"1. Niêm phong"**.
   - Khóa ký cá nhân **Ed25519** tự tạo 1 lần duy nhất trên máy cá nhân tại `~/.usbat/` (`%USERPROFILE%\.usbat\` trên Windows; quyền `0600` trên macOS/Linux) — khóa bí mật **không bao giờ** chép lên USB.
   - Băm **SHA-256** toàn bộ tệp sạch và ghi dấu niêm phong `usbat-vault.json` + `usbat-vault.sig` lên USB.
2. **Bước 2 — Quét & Cách ly (`Scan` & `Clean`):** Sau khi mang USB từ máy lạ/tiệm in về, **KHÔNG bấm mở thẳng tệp trên USB** → bấm **"2. Quét & Cách ly"** để phát hiện mã độc/giả mạo và cô lập an toàn vào `.usbat_quarantine/` (gỡ đuôi gốc, bỏ quyền thực thi và tự bỏ thuộc tính ẩn để khôi phục thư mục gốc bị sâu giấu).
3. **Bước 3 — Chép An Toàn (`Safe-Copy`):** Bấm **"3. Chép An Toàn"** để xuất riêng các tài liệu sạch & đã tự động tước bỏ Office Macro/OLE/ActiveX/External Link sang thư mục an toàn trên máy tính.

- **Người dùng Windows** cũng có thể mở trực tiếp **`USBAnToan_v3.exe`** để dùng đầy đủ các nút 1 chạm (**Niêm phong**, **Quét & Diệt Virus**, **Cách ly mã độc**, **Chép An Toàn về máy**, **Kho Cách Ly / Khôi phục**) ngay trên giao diện Windows bản địa.
- **Tự động nhận diện USB qua CLI (`list-usb`):** Khi máy chỉ cắm đúng 1 chiếc USB rời, tham số `[PATH]` là **tùy chọn** trên `seal`, `scan`, `clean`, `selftest-ro`, `quarantine` và `restore`:
  ```bash
  usbat-cli list-usb                  # Liệt kê USB gắn ngoài tự động nhận diện (Win/macOS/Linux)
  usbat-cli seal                      # Tự chọn USB nếu chỉ cắm 1 chiếc
  usbat-cli scan                      # Quét mã độc Deep Shield v3.2 + kiểm tra niêm phong Ed25519
  usbat-cli clean                     # Cách ly mối đe dọa vào .usbat_quarantine/ & hiện lại tệp bị ẩn
  usbat-cli safe-copy <USB_PATH> <THU_MUC_SACH>
  ```

### 1.2. Tự động Quét ngay khi Cắm USB (Real-Time Auto-Guard)

- **Windows (`USBAnToan_v3.exe`):** Hộp chọn **"Tự động quét khi cắm USB (Auto-Guard)"** được bật sẵn mặc định. Ngay khi bạn cắm một chiếc USB mới (sự kiện `WM_DEVICECHANGE`), ứng dụng tự động quét chỉ đọc (`scan_usb`) trên luồng nền và cảnh báo tức thì nếu phát hiện mã độc hoặc dấu hiệu giả mạo — không làm hỏng hay sửa dữ liệu khi quét.
- **macOS / Linux / Windows CLI (`usbat-cli watch`):** Chạy trình giám sát siêu nhẹ không cần Admin:
  ```bash
  usbat-cli watch                     # Tự động quét chỉ đọc mỗi khi cắm USB mới + hiện thông báo màn hình
  usbat-cli watch --auto-clean        # Tự động cách ly mối đe dọa ngay khi phát hiện
  usbat-cli watch --once --json       # Quét một vòng cho tác vụ tự động / script
  ```

### 1.3. Xem & Khôi phục An toàn từ Kho Cách Ly (`Quarantine Restore`)

Nếu một tệp vô tình bị cách ly vào `.usbat_quarantine/`, bạn có thể kiểm tra mã băm **SHA-256** và khôi phục an toàn bất cứ lúc nào (chặn tuyệt đối path traversal `..`, đường dẫn tuyệt đối, symlink và **không bao giờ ghi đè** tệp đang tồn tại — tự thêm hậu tố `_restored_<n>` nếu trùng tên):

- **Trên Giao diện Web (`usbat-cli ui`) hoặc `USBAnToan_v3.exe`:** Mở mục **"Kho Cách Ly / Khôi phục"** → xem danh sách tệp đã cô lập → xác nhận khôi phục tệp cần lấy lại.
- **Trên dòng lệnh (Windows / macOS / Linux):**
  ```bash
  usbat-cli quarantine [DUONG_DAN_USB] [--json]
  usbat-cli restore <TEN_TEP_TRONG_KHO> [DUONG_DAN_USB] [--dest <DUONG_DAN_TUONG_DOI>] [--json]
  ```

### 1.4. Deep Shield `v3.2.0` (Pure-Rust, không cần cài thêm phần mềm) tự động chặn gì?

| Mối đe dọa phổ biến từ USB lạ / tiệm in / đa HĐH | Cách Deep Shield `v3.2.0` xử lý tự động |
| :--- | :--- |
| **Virus ẩn thư mục tạo shortcut `.lnk`** (gọi `cmd.exe`, `powershell`, `msiexec`, `mshta`, `wscript`, `regsvr32`, `rundll32`, `certutil`...) | Phát hiện tiêu đề `.lnk` thật + chuỗi lệnh LOLBin (ASCII & UTF-16LE), cô lập vào `.usbat_quarantine/` và **bỏ thuộc tính ẩn** để khôi phục thư mục gốc trên Windows. |
| **Tệp rò rỉ NTLM/UNC & cướp giao thức** (`.url`, `.scf`, `desktop.ini`, `.webloc`, `.inetloc` chứa `\\`, `IconFile=\\`, `URL=file://`, `ms-msdt:`, `search-ms:`, `javascript:`) | Bắt trực tiếp hành vi rò rỉ thông tin đăng nhập UNC/NTLM và giao thức nguy hiểm (`Critical`/`High`), chặn & cách ly trước khi Explorer/Finder tải biểu tượng. |
| **Mã độc giấu trong kho nén `.zip` & Zip-Slip (`../`)** | Mở kiểm tra bên trong `.zip` bằng lõi thuần Rust (giới hạn an toàn 256 mục / 4 KiB đầu mỗi mục để chống DoS): chặn **Zip-Slip** (`../`, `/`, `C:`) và bắt tệp thực thi PE/ELF/Mach-O, `.lnk`, script, BiDi `U+202E`, đuôi kép giấu trong `.zip`, cùng bẫy **Zip Bomb** (`> 50:1` hoặc `> 256 MiB`). |
| **Mã độc đổi đuôi giả tài liệu** (`.exe`/ELF/Mach-O đổi tên thành `.pdf`/`.jpg`) | Đọc **Magic Bytes** thực tế: chặn cứng Windows **PE** (`MZ` + `PE\0\0`), Linux **ELF** (`\x7fELF`) và macOS **Mach-O** (`FEEDFACE`/`FEEDFACF`/`CAFEBABE`). |
| **Container vượt MotW, kịch bản 3 HĐH, payload macOS & `.svg` chứa script** | Chặn `.iso`, `.img`, `.vhd`, `.vhdx`, `.chm`, `.scpt`, `.applescript`, `.workflow`, `.action`; chặn `.svg` chứa `<script`, `javascript:`, `onload=`, `onerror=`; chặn `.bat`/`.cmd`/`.ps1`/`.vbs`/`.js`/`.wsf`/`.hta`/`.sh`/`.command`/`.desktop`/`.app`, `#!` shebang, BiDi `U+202E` và tên đuôi kép. |
| **Sâu USB lẩn trốn trong `$RECYCLE.BIN`** | `seal` không đưa metadata thùng rác vào danh sách tệp sạch, nhưng `scan` tự động quét sâu bên trong `$RECYCLE.BIN` (tối đa độ sâu 3 / 200 mục) để tóm gọn tệp thực thi/shortcut/script giấu tại đó. |
| **PDF chứa mã độc kích hoạt & Office chứa VBA Macro / OLE / ActiveX / Follina** | Chặn mặc định PDF chứa `/JavaScript`, `/JS`, `/OpenAction`, `/AA`, `/Launch`, `/EmbeddedFile`, `/RichMedia`, `/XFA`; tự động **Giải độc OOXML thuần Rust** trên `.docx`/`.xlsx`/`.pptx`/`.docm`/`.xlsm`/`.pptm` (tước `vbaProject.bin`, `activeX/`, `embeddings/`, `TargetMode="External"`, hạ đuôi `.docm`→`.docx`). |
| **Ransomware / sâu lén sửa, mã hóa hoặc chèn tệp vào USB** | Đối chiếu toàn cây **SHA-256** với dấu niêm phong Ed25519 (`usbat-vault.sig`): phát hiện ngay tệp bị mã hóa/sửa/xóa/chèn trái phép (`Tampered`, exit code `3`). |

---

## 2. Tùy chọn Nâng cao cho Cá nhân

### 2.1. Giải độc Điểm ảnh Dangerzone (`--cdr dangerzone`) — Khi nhận tệp từ nguồn rủi ro cao

Lõi giải độc cấu trúc mặc định (`--cdr office`) xử lý nhanh, giữ nguyên khả năng chỉnh sửa Office và chặn PDF có nội dung động. Khi phải mở **PDF hoặc Office từ người lạ rủi ro cao** (lo ngại lỗ hổng **0-day** trình đọc), cài sẵn [`dangerzone-cli`](https://dangerzone.rocks/) và chạy:

```bash
usbat-cli safe-copy <DUONG_DAN_USB> <THU_MUC_DICH_SACH> --cdr dangerzone
```

- Tham số `--cdr`: `office` *(mặc định — giải độc OOXML thuần Rust)*, `dangerzone` *(Pixel-CDR qua subprocess trực tiếp, không gọi shell)*, hoặc `none` *(chỉ lọc mã độc/shortcut/script)*. Tùy chọn `--allow-pdf-active` chỉ dùng khi bạn tự chấp nhận rủi ro với PDF có nội dung động.

### 2.2. Kiểm tra Công tắc Chống ghi Vật lý (`selftest-ro`) & Tự kiểm tra Web UI (`ui --smoke-test`)

```bash
# Kiểm chứng công tắc chống ghi phần cứng ($25–$70 Hardware Write-Protect) thực sự chặn ghi (EROFS / ERROR_WRITE_PROTECT)
usbat-cli selftest-ro [DUONG_DAN_USB] [--json]

# Chạy tự kiểm tra bảo mật loopback (Host/Origin/Token 403 + toàn bộ API 200 trên thư mục tạm)
usbat-cli ui --smoke-test
```

### 2.3. Tóm tắt Lệnh Cá nhân & Mã thoát CLI (`Exit Codes`)

```bash
usbat-cli ui [--port 0] [--no-open] [--smoke-test]
usbat-cli list-usb [--json]
usbat-cli watch [--interval-ms 1500] [--once] [--auto-clean] [--json]
usbat-cli seal [PATH] [--label USB_ANTOAN] [--key-dir <DIR>] [--force] [--json]
usbat-cli scan [PATH] [--key-dir <DIR>] [--verifying-key-hex <HEX>] [--json]
usbat-cli clean [PATH] [--key-dir <DIR>] [--verifying-key-hex <HEX>] [--json]
usbat-cli quarantine [PATH] [--json]
usbat-cli restore <QUARANTINE_NAME> [PATH] [--dest <REL_PATH>] [--json]
usbat-cli safe-copy <USB_PATH> <DEST_DIR> [--cdr office|dangerzone|none] [--allow-pdf-active] [--key-dir <DIR>] [--json]
usbat-cli selftest-ro [PATH] [--json]
```

| Mã thoát | Trạng thái | Ý nghĩa | Hành động khuyến nghị |
| :---: | :--- | :--- | :--- |
| **`0`** | `Clean` / `PASS` | An toàn, toàn vẹn niêm phong khớp, thao tác thành công. | Có thể mở tài liệu sạch đã sao chép. |
| **`1`** | Lỗi hệ thống | Tham số không hợp lệ, đường dẫn không tồn tại hoặc lỗi I/O. | Kiểm tra đường dẫn USB (`usbat-cli list-usb`) và thử lại. |
| **`2`** | `Suspicious` / `Infected` / `FAIL` | Phát hiện tệp độc hại/nghi vấn hoặc `verify` không đạt chuẩn (`ERR-14`). | Không mở trực tiếp; chạy `usbat-cli clean` rồi `safe-copy`. |
| **`3`** | `Tampered` | Sai chữ ký Ed25519 hoặc phát hiện tệp bị chèn/sửa/mã hóa/xóa trái phép. | **Cô lập ngay USB**, chạy `clean` & đối chiếu dữ liệu trước khi dùng. |
| **`4`** | Bị chặn tiền kiểm | Safety Guard, thiếu quyền Admin (`provision`), sai xác nhận hoặc lỗi khóa (`ERR-01`..`ERR-06`, `ERR-13`). | Xem chi tiết mã lỗi `ERR-xx` tại Mục 4.2. |
| **`5`** | Ổ bị khóa (`ERR-07`) | Tiến trình khác đang giữ handle trên USB khi định dạng. | Đóng tiến trình được liệt kê và chạy lại. |

---

## 3. Quản trị & Cấp phát Cấp độ II cho Tổ chức (Windows `x64`)

Mục này dành cho quản trị viên hệ thống triển khai **USB NTFS cứng hóa ACL (Well-Known Binary SIDs)**, **BitLocker To Go**, **Auto-Verify** và **chính sách điểm cuối GPO/WDAC** trên máy trạm **Windows 10 LTSC (1809+) / Windows 11 `x64`**.

### 3.1. Xác thực Bộ cài & Triển khai (Không dùng mật khẩu bộ cài tĩnh)

Phiên bản `3.2.0` biên dịch bản địa `PE32+` x64 với **0 phụ thuộc runtime ngoài hệ điều hành** (Static CRT + CFG + CET trên MSVC, `PerMonitorV2` HiDPI 100%–200%) và **loại bỏ hoàn toàn mật khẩu bộ cài tĩnh**. Bắt buộc đối chiếu `SHA256SUMS.txt` và chữ ký Authenticode trước khi chạy:

```powershell
Get-FileHash .\USBAnToan_v3.exe, .\usbat-cli.exe, .\USBAnToan_v3.msi -Algorithm SHA256
Get-AuthenticodeSignature .\USBAnToan_v3.exe, .\usbat-cli.exe, .\USBAnToan_v3.msi |
    Format-Table Path, Status, SignerCertificate
```

- **Bản Portable (khuyến nghị cho máy sạch air-gapped):** Chép `USBAnToan_v3.exe` (`requireAdministrator`) và `usbat-cli.exe` (`asInvoker`, không cần Admin cho `ui`/`watch`/`list-usb`/`seal`/`scan`/`clean`/`quarantine`/`restore`/`safe-copy`/`inspect`/`verify`) vào thư mục chỉ Admin được ghi (ví dụ `C:\Tools\USBAnToan\`). Không giải nén vào `%TEMP%`.
- **Bản WiX MSI (`USBAnToan_v3.msi`):** Cài đặt x64 vào `%ProgramFiles%\USBAnToan\` từ [`deploy/wix/USBAnToan_v3.wxs`](../deploy/wix/USBAnToan_v3.wxs) (`Version="3.2.0.0"`) với `MajorUpgrade`, 1 bộ shortcut thống nhất và 0 khóa Registry dư thừa:
  ```powershell
  msiexec /i USBAnToan_v3.msi /qn /l*v "%ProgramData%\USBAnToan\Logs\msi_install.log"
  ```
- **Gỡ bỏ:** Gỡ qua **Settings → Apps** hoặc `msiexec /x USBAnToan_v3.msi /qn`. Nhật ký kiểm toán tại `%ProgramData%\USBAnToan\Logs\` được giữ nguyên phục vụ đối chiếu.

### 3.2. Cấp phát USB Cứng hóa NTFS, Verify Mode & Nhật ký Kiểm toán

1. **Tạo khóa Ed25519 của tổ chức (1 lần):**
   ```powershell
   .\usbat-cli.exe keygen --out-private C:\Keys\usbat_org.key --out-public C:\Keys\usbat_org.pub
   ```
   *(Giữ kín `usbat_org.key` trên máy cấp phát; phân phối `usbat_org.pub` để mọi Standard User kiểm định).*
2. **Kiểm tra an toàn & Cấp phát (`Provision` — yêu cầu Local Administrator):**
   - Bộ lọc **Pre-Flight Drive Safety Guard** tự động chặn cứng ổ OS/Boot/Pagefile, non-USB (SATA/NVMe), HDD quay (`incurs_seek_penalty`), thiết bị khóa ghi (`ERR-06`), và mặc định chặn Fixed USB / `> 256 GiB` (`ERR-03`); yêu cầu xác nhận 2 bước bằng ký tự ổ (`ERR-04`) và chống tráo ổ TOCTOU theo Volume GUID/Serial (`ERR-05`).
   - Hỗ trợ 3 hồ sơ ACL Well-Known SIDs (`S-1-5-18`, `S-1-5-32-544`, `S-1-1-0`, 0 Orphan SID): `data-only-noexec` *(mặc định — khóa gốc, khóa `$RECYCLE.BIN` & `System Volume Information`, cấm tự xóa `DATA_*`, đặt `Deny FILE_EXECUTE` trong `DATA_*`)*, `standard`, và `read-only`.
   - Hỗ trợ `quick` (~15s) hoặc `zero-fill`, tùy chọn **BitLocker To Go XTS-AES-256** (cổng Recovery Key `ERR-13`), và **Auto-Verify** bắt buộc sau cấp phát (`ERR-14`).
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
   - Chạy kiểm thử tự động trên Windows sạch (VHDX 128 MB + Bước 8b Deep Shield `.lnk`/PE/`.url`/`.zip` + Quarantine/Restore + Bước 8d `list-usb` & `ui --smoke-test`) bằng [`scripts/Run-WindowsVHDX-Pilot.ps1`](../scripts/Run-WindowsVHDX-Pilot.ps1).
   - Triển khai chính sách chặn thực thi Removable Media & Defender ASR (`Audit` → `Enforce` / `Rollback`) bằng [`deploy/gpo-wdac/Apply-USBAnToan-Baseline.ps1`](../deploy/gpo-wdac/Apply-USBAnToan-Baseline.ps1) và nhập truy vấn SIEM [`deploy/gpo-wdac/SIEM_EventForwarding_Query.xml`](../deploy/gpo-wdac/SIEM_EventForwarding_Query.xml):
     ```powershell
     .\deploy\gpo-wdac\Apply-USBAnToan-Baseline.ps1 -Mode Audit -WhatIf
     .\deploy\gpo-wdac\Apply-USBAnToan-Baseline.ps1 -Mode Enforce -PolicyEngine Both -CertPath C:\PKI\USBAnToan-CodeSigning.cer
     ```

---

## 4. Ranh giới Bảo vệ & Bảng Mã lỗi Chuẩn hóa (`ERR-01` – `ERR-15`)

### 4.1. Nguyên tắc Ranh giới Bảo vệ

- **1 USB thường + `v3.2.0` Personal Shield & Local Web UI (\$0 phần cứng thêm):** Đảm bảo phát hiện giả mạo/ransomware toàn cây Ed25519, tự động quét ngay khi cắm USB (`watch` / Auto-Guard), chặn & cách ly mã độc đa HĐH (gồm cả `.zip` nội tại, `.url` UNC, `.svg` script, `$RECYCLE.BIN` trap), khôi phục an toàn từ kho cách ly và giải độc Office OOXML thuần Rust trên giao diện 1 chạm chỉ lắng nghe `127.0.0.1` với token 256-bit.
- **Giới hạn vật lý trung thực:** Chỉ **công tắc chống ghi phần cứng (\$25–\$70)** mới ngăn vật lý máy lạ ghi lên USB; dùng thêm **Dangerzone (`--cdr dangerzone`)** khi mở PDF/Office từ nguồn rủi ro cao; không dùng USB phổ thông thay thế thiết bị phần cứng **FIPS 140-3** cho tài liệu Mật. Chi tiết đầy đủ xem [Hợp đồng Ranh giới Bảo vệ](./SECURITY_BOUNDARY_CONTRACT.md).

### 4.2. Bảng xử lý mã lỗi chuẩn hóa (`ERR-01` – `ERR-15`)

Mọi mã lỗi dưới đây khớp chính xác với kiểu `ErrorCode` trong lõi `usbat-core` (`v3.2.0`) hiển thị trên GUI, CLI và nhật ký `audit.jsonl`:

| Mã lỗi | Biểu danh (`ErrorCode`) | Nguyên nhân chính | Cách xử lý cụ thể |
| :--- | :--- | :--- | :--- |
| **`ERR-01`** | `Err01InsufficientPrivilege` | Chạy tác vụ Cấp phát NTFS (`provision`) không có quyền Local Administrator. | Mở lại `USBAnToan_v3.exe` chọn **Yes** tại UAC, hoặc chạy PowerShell quyền Administrator. *(Các lệnh cá nhân `ui`/`watch`/`list-usb`/`seal`/`scan`/`clean`/`quarantine`/`restore`/`safe-copy`/`verify` không cần Admin).* |
| **`ERR-02`** | `Err02InvalidInput` | Thông số đầu vào sai chuẩn: chưa chọn ổ, nhãn USB `> 32` ký tự hoặc chứa ký tự điều khiển/shell (`& \| ; ^ % "`), tên `DATA_*` vi phạm whitelist/tên bảo lưu Windows, hoặc đường dẫn khôi phục vi phạm chống traversal (`..`). | Chọn lại ổ/tệp hợp lệ; đặt nhãn ngắn gọn `<= 32` ký tự chữ/số/gạch dưới; chỉ dùng đường dẫn tương đối sạch bên trong USB. |
| **`ERR-03`** | `Err03UnsafeDriveBlocked` | **Pre-Flight Drive Safety Guard** chặn ổ không an toàn: ổ OS/Boot/Pagefile, non-USB (SATA/NVMe), HDD quay, hoặc Fixed USB / `> 256 GiB` chưa bật cờ ghi đè. | Kiểm tra đúng USB Flash mục tiêu. Không bao giờ định dạng nhầm ổ hệ thống hoặc ổ cứng sao lưu. |
| **`ERR-04`** | `Err04ConfirmationMismatch` | Ký tự ổ nhập ở bước xác nhận phá hủy 2 bước không khớp với ổ đĩa mục tiêu. | Đối chiếu lại ký tự ổ, model, dung lượng rồi nhập chính xác ký tự ổ mục tiêu (ví dụ `E`). |
| **`ERR-05`** | `Err05DeviceChangedOrMissing` | USB bị rút đột ngột giữa quy trình, hụt nguồn cổng USB, hoặc bị tráo sang thiết bị khác (lệch Volume GUID / Serial). | Nhấn **Làm mới**, cắm chắc USB vào cổng trực tiếp trên máy và thực hiện lại từ đầu. |
| **`ERR-06`** | `Err06MediaWriteProtected` | USB bật công tắc chống ghi vật lý, bị GPO khóa ghi, hoặc chip NAND hỏng chuyển sang chỉ đọc (`IOCTL_DISK_IS_WRITABLE` = false). | Gạt tắt khóa chống ghi (nếu đang định cấp phát/dọn USB) hoặc kiểm tra GPO; nếu chip nhớ hỏng Read-Only vĩnh viễn, thay USB mới. |
| **`ERR-07`** | `Err07VolumeLockedByProcess` | Không khóa độc quyền được volume (`FSCTL_LOCK_VOLUME`) do tiến trình khác đang mở tệp/thư mục trên USB. | Đọc danh sách **PID và tên tiến trình** từ Restart Manager (Explorer, Office, terminal, AV), đóng các tiến trình đó rồi nhấn **Thử lại**. |
| **`ERR-08`** | `Err08FormatFailed` | Định dạng NTFS bản địa hoặc `Zero-Fill` thất bại do bad sector hoặc lỗi phần cứng flash. | Thử cổng USB khác 1 lần; nếu tái diễn kèm mã lỗi I/O/CRC, loại bỏ chiếc USB lỗi phần cứng này. |
| **`ERR-09`** | `Err09PostFormatNotNtfs` | Cổng hậu điều kiện phát hiện phân vùng sau định dạng không phải **NTFS** hoặc thiếu cờ **Persistent ACLs**. | Làm sạch bảng phân vùng về 1 phân vùng đơn và chạy lại; không tiếp tục gán quyền trên phân vùng lỗi. |
| **`ERR-10`** | `Err10ProvisionIoFailed` | Lỗi đọc/ghi khi tạo cấu trúc thư mục (`DATA_*`, `$RECYCLE.BIN`, `System Volume Information`), ghi tệp manifest hoặc thao tác khôi phục kho cách ly. | Kiểm tra kết nối USB, dung lượng trống và kiểm tra xem AV/EDR trên máy đã tin cậy chữ ký Authenticode của `USBAnToan` chưa. |
| **`ERR-11`** | `Err11AclApplicationFailed` | Áp đặt NTFS Protected DACL thất bại; công cụ dừng fail-closed (USB **chưa được bảo vệ**). | Không bàn giao USB; kiểm tra mã Win32 đi kèm (quyền Admin, không bị AV/EDR chặn `SetNamedSecurityInfoW`) và cấp phát lại từ đầu. |
| **`ERR-12`** | `Err12CryptoOrManifestFailed` | Khóa bí mật Ed25519 bị thiếu, sai định dạng hex 64 ký tự, lỗi quyền đọc hoặc lỗi ký manifest. | Kiểm tra lại đường dẫn khóa (`--signing-key-file` / `~/.usbat/personal.key`) hoặc tạo cặp khóa mới bằng `usbat-cli keygen`. |
| **`ERR-13`** | `Err13BitLockerRecoveryGuard` | Cổng bảo vệ BitLocker chặn do thiếu đường dẫn lưu phiếu Recovery Key ngoài USB đích, nhập sai 4 ký tự cuối, hoặc HĐH không hỗ trợ (Windows Home / BDESVC tắt). | Chọn nơi lưu phiếu Recovery Key trên ổ khác USB đích, nhập đúng 4 ký tự cuối và kiểm tra dịch vụ BitLocker trên Windows Pro/Enterprise/LTSC. |
| **`ERR-14`** | `Err14PostFlightVerifyFailed` | Pha hậu kiểm `Auto-Verify` ngay sau cấp phát trả về `FAIL` hoặc `TAMPERED`. | **Không bàn giao USB.** Xem mục kiểm tra thất bại (kiểm tra tiến trình thứ ba can thiệp khi mount) và cấp phát lại đến khi đạt `PASS`. |
| **`ERR-15`** | `Err15AuditLogFailed` | Không ghi được `audit.jsonl` hoặc Windows Event Log (`USBAnToan`) do ổ đầy, thư mục Read-Only hoặc tệp log đứt chuỗi băm. | Kiểm tra dung lượng và quyền ghi tại `%ProgramData%\USBAnToan\Logs\`; chạy `usbat-cli audit-verify --log <tệp>` và xoay vòng tệp log mới nếu tệp cũ bị hỏng. |

> **Liên hệ hỗ trợ kỹ thuật:** Gửi kèm **mã lỗi `ERR-xx`** (hoặc kết quả `usbat-cli scan --json` / `verify --json` / `ui --smoke-test`) và bản ghi tương ứng trong `audit.jsonl` tới **Đội ngũ phát triển USBAnToan**.
