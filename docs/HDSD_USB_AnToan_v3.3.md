# Hướng dẫn Sử dụng & Quản trị — USB An Toàn v3.3.5

- **Phiên bản phần mềm & tài liệu:** `3.3.5` *(đồng nhất trên `USBAnToan_v3.exe`, `usbat-cli` Windows/Linux/macOS Universal, `USB An Toan.app`, `USBAnToan_v3.msi` và `VS_VERSIONINFO` `3.3.5.0`)*
- **Triết lý `v3.3.5` — Siêu Đơn Giản, Rõ Ràng & Bịt kín Lỗ hổng:** **Bấm đúp là mở (0 hộp thoại UAC thừa) → Chọn USB → Bấm 1 nút → Xong!** Giao diện Web đạt chuẩn tương phản **WCAG AA (`>= 4.5:1` Sáng & Tối)**, nút desktop tối thiểu `>= 36px` / di động `>= 44px`, biểu tượng SVG nét 2px không emoji, `prefers-reduced-motion`, xác nhận 2 bước có quản lý focus/`Escape`, cookie phiên theo cổng `usbat_session_<port>`, dọn tác vụ êm khi tắt, khóa bận `#applyManualBtn`/`#clearManualBtn` & đồng bộ huy hiệu sau khôi phục Kho Cách Ly (kiểm chứng `13/13` bởi Playwright); đồng thời tối ưu `USBAnToan_v3.exe` (bảo toàn hàng đợi Auto-Guard + xác thực `UsbDriveIdentity`, cuộn dọc HiDPI không lem chữ, `Tự chạy nền khi bật Windows`), đóng các lỗ hổng Zip Cloaking / OOXML `aFChunk` / tệp `> 64 MiB`, bảo vệ `personal.key` Windows bằng `apply_windows_owner_only_dacl`, và dùng `SetKernelObjectSecurity` NTFS Protected DACL (`D:P`) cùng gói MSI `ENABLEAUTOSTART=1` trong **Tùy chọn nâng cao / Quản trị**.
- **Đầu mối hỗ trợ:** Đội ngũ phát triển USBAnToan (Cổng hỗ trợ kỹ thuật nội bộ / Hộp thư quản trị hệ thống). Đọc bắt buộc [Hợp đồng Ranh giới Bảo vệ](./SECURITY_BOUNDARY_CONTRACT.md).

---

## 1. 30 Giây Dùng Ngay — Bấm Đúp Là Mở, Không Cần Gõ Lệnh

> **Không cần máy chủ · Không cần gõ lệnh · Không cần quyền Admin/root** cho toàn bộ tính năng bảo vệ USB cá nhân — dùng ngay trên **1 chiếc USB bình thường** (`exFAT` hoặc `NTFS`).

### Bước 1 — Tải đúng bản cho máy của bạn & Bấm đúp để mở

Tải bản `v3.3.5` từ mục **Releases** (đối chiếu nhanh mã băm trong `SHA256SUMS.txt` trước khi mở):

| Hệ điều hành | Tải tệp nào? | Cách mở thực tế & Lưu ý bảo mật HĐH |
| :--- | :--- | :--- |
| **Windows `x64`** *(Win 10/11)* | **`USBAnToan_v3.exe`** *(giao diện gọn `660×470` như v2.6, quyền `asInvoker`)*<br>hoặc **`usbat-cli.exe`** *(không cần Admin)* | **Bấm đúp trực tiếp** `USBAnToan_v3.exe` để mở ngay với **0 hộp thoại UAC** (chỉ tự xin quyền Admin UAC theo nhu cầu khi bạn bấm *Tạo mới USB An Toàn (Format)*). Bấm đúp `usbat-cli.exe` sẽ mở Giao diện Web 3 nút và tự ẩn cửa sổ đen console.<br>*(Nếu Windows SmartScreen hiện cảnh báo trên bản chưa ký EV công cộng: sau khi kiểm tra `SHA256SUMS.txt`, bấm **More info** → **Run anyway**).* |
| **macOS Universal** *(`arm64` + `x86_64`)* | **`USBAnToan_v3.3.5_macOS_Universal.zip`** | Giải nén rồi **bấm đúp `USB An Toan.app`** (chạy bản địa trên cả chip Apple Silicon và Intel, chạy nền gọn không kẹt biểu tượng Dock).<br>*(Lưu ý **macOS 15 Sequoia**: Apple đã bỏ tùy chọn chuột phải → Open cho ứng dụng chưa công chứng. Nếu macOS chặn lần đầu: bấm **Done**, mở **System Settings → Privacy & Security**, kéo xuống bấm **Open Anyway** cho `USB An Toan.app`).* |
| **Linux `x64`** | **`USBAnToan_v3.3.5_Linux_x64.tar.gz`** | Giải nén rồi mở Terminal tại thư mục vừa giải nén và chạy **`./install.sh`** *(không cần `sudo` — tự cài `usbat-cli` vào `~/.local/bin/` và lối tắt `USBAnToan.desktop` vào `~/.local/share/applications/` với thoát ký tự XDG 2 lớp chuẩn xác, khắc phục việc GNOME Files mặc định mở tệp `.desktop` bằng trình soạn thảo)*, sau đó mở **`USB An Toan v3.3`** từ menu ứng dụng! Hoặc chuột phải **`Mo_USB_An_Toan.sh`** → *Run as a Program*. |

### Bước 2 — Cắm USB & Bấm đúng 1 trong 3 nút đơn giản

Cắm USB vào máy — phần mềm **tự động nhận diện ngay** (khi chưa cắm USB, các nút thao tác trên `USBAnToan_v3.exe` tự khóa an toàn để tránh bấm nhầm) và gắn nhãn trạng thái trung thực (**Đã niêm phong (chưa quét)** / **An toàn** / **Có virus** / **Chưa bảo vệ**):

1. **`Bảo vệ USB này`** — Dùng **trước khi mang USB đi in hoặc cắm máy lạ**.
   - Tự tạo khóa bảo vệ cá nhân 1 lần duy nhất trên máy bạn (tại `~/.usbat/`, quyền riêng tư `0600` + `O_NOFOLLOW` + `Zeroizing` trên Unix / Owner-only Protected DACL trên Windows), tự dọn rác độc nếu có và niêm phong mọi tệp sạch. *(Từ chối tự đóng dấu nếu USB đang bị `Tampered` hoặc còn mối nguy `High`/`Critical` chưa thể xử lý).*
2. **`Quét & Làm sạch`** — Dùng **khi cắm USB lạ hoặc mang USB từ tiệm in về**.
   - **KHÔNG mở thẳng tệp trên USB!** Bấm nút này để tự quét sâu, cách ly ngay mã độc vào `.usbat_quarantine/` và tự hiện lại thư mục bị virus ẩn. Khi cắm nhiều USB cùng lúc, cảnh báo đỏ của ổ nhiễm mã độc **luôn được giữ nguyên**, không bị ổ sạch khác ghi đè.
3. **`Lấy tài liệu sạch`** — Dùng **để chép tài liệu về máy tính an toàn**.
   - Tự loại bỏ tệp thực thi/shortcut/PDF chứa mã độc, tự tước Macro/XLM/ActiveX/OLE/DDE/`aFChunk` độc hại trong Word/Excel/PowerPoint, **đổi tên chống đè thông minh (`_2`, `_3`)** khi hai tệp trùng tên đích sau hạ đuôi (ví dụ `BaoCao.docx` + `BaoCao.docm`), **chặn tên thiết bị Windows (`CON`, `NUL`, `PRN`, `AUX`, `COM1-9`, `LPT1-9`) / dấu chấm cuối / ký tự cấm (`< > : " | ? *`)**, lưu tài liệu sạch vào **`Desktop/USBAnToan_TaiLieuSach/<ngày_giờ>/`** và **tự động mở ngay thư mục** để bạn dùng luôn!

- **Riêng trên cửa sổ gọn `USBAnToan_v3.exe` (Windows `660×470` như v2.6):** Có thêm nút thứ 4 **`Tạo mới USB An Toàn (Format)`** (biểu tượng khiên UAC) — xin quyền UAC theo nhu cầu để tạo USB cứng hóa NTFS (`USB_ANTOAN`, khóa gốc `D:P`, chống chạy `.exe` trong `DATA_*`) chỉ với 1 bước xác nhận ký tự ổ.

### Bước 3 — Bật Tự chạy khi khởi động máy (1 công tắc, không cần Admin)

- **Trên Giao diện Web (`USB An Toan.app` / Linux / `usbat-cli.exe`):** Gạt bật công tắc **`Tự chạy khi bật máy`** ngay thanh trên cùng để **Auto-Guard** chạy ngầm nhẹ nhàng (`watch.lock` dùng `flock` chống PID tái sử dụng trên Unix) và tự quét chỉ đọc mỗi khi cắm USB (không cần Admin/root).
- **Trên `USBAnToan_v3.exe` (Windows):** Tích sẵn **`[✓] Tự quét khi cắm USB`** (quét tức thì qua `WM_DEVICECHANGE` chống dội nhịp 500ms, bảo toàn hàng đợi đa USB, nhận diện chính xác cả khi **tráo USB khác trên cùng ký tự ổ** theo `UsbDriveIdentity`, hiển thị tối đa 10 mục tóm tắt gọn trên hộp thoại đồng thời lưu đủ toàn bộ chi tiết vào Nhật ký) và hộp chọn **`Tự chạy nền khi bật Windows`** ngay bên cạnh để tự tạo mục khởi động không cửa sổ đen (`%APPDATA%\...\Startup\USBAnToan_AutoGuard.cmd` kèm `setlocal DisableDelayedExpansion` chống lỗi dấu `!` và kiểm tra `if exist` an toàn khi gỡ bỏ → `USBAnToan_v3.exe --watch-bg`, zero Admin). *(Lưu ý cho máy trạm doanh nghiệp: khi bật AppLocker/WDAC `-Mode Enforce`, script trong `%APPDATA%` bị chặn theo chính sách; hãy cài đặt MSI với `ENABLEAUTOSTART=1`)*.
- **Tùy chọn chuyên sâu được thu gọn sạch sẽ:** Bấm **`Tùy chọn nâng cao`** (hoặc **`Tùy chọn nâng cao ▸`** trên Windows `860×740`, tự bật thanh **cuộn dọc** bù chiều rộng thanh cuộn và vẽ lại sạch sẽ `BeginDeferWindowPos`/`RedrawWindow` ở HiDPI 150%+ / màn hình 768p, tự cuộn theo `Tab` và hỗ trợ bộ đệm đường dẫn dài `4096` ký tự) để mở hộp chọn **Kho Cách Ly / Khôi phục**, kiểm tra chống ghi cứng, chọn đường dẫn thủ công, BitLocker hoặc khóa tổ chức.

---

## 2. Kho Cách Ly, Khả năng Chặn Mã độc (Deep Shield) & Tùy chọn Nâng cao

### 2.1. Deep Shield `v3.3.5` (Thuần Rust, không cần cài thêm phần mềm) tự động chặn gì?

| Mối đe dọa phổ biến từ USB lạ / tiệm in / đa HĐH | Cách Deep Shield `v3.3.5` xử lý tự động |
| :--- | :--- |
| **Virus ẩn thư mục tạo shortcut `.lnk`** (gọi `cmd.exe`, `powershell`, `msiexec`, `mshta`, `wscript`, `regsvr32`, `rundll32`, `certutil`...) | Phát hiện tiêu đề `.lnk` thật + chuỗi lệnh LOLBin (ASCII & UTF-16LE), cô lập vào `.usbat_quarantine/` và **bỏ thuộc tính ẩn** để khôi phục thư mục gốc trên Windows. |
| **Tệp rò rỉ NTLM/UNC/WebDAV & cướp giao thức** (`.url`, `.scf`, `desktop.ini`, `.webloc`, `.inetloc`, **`.library-ms`**, **`.searchconnector-ms`** chứa `\\`, `\\?\UNC\`, `IconFile=\\`, `URL = file://`, `http://`/`https://`/`davwwwroot`/`webdav`, `ms-msdt:`, `search-ms:`, `javascript:`) | Bắt trực tiếp hành vi rò rỉ thông tin đăng nhập UNC/NTLM/WebDAV và giao thức nguy hiểm (`Critical`/`High`), chặn & cách ly trước khi Explorer/Finder tải biểu tượng hoặc kết nối chia sẻ từ xa. |
| **Mã độc giấu trong `.zip`, Zip Cloaking (LFH/CDFH lệch & `PK\x03\x04` không chỉ mục), mạo danh OOXML, lồng sâu & Zip-Slip (`../`)** | Chỉ coi là OOXML khi vừa đúng đuôi tài liệu vừa có `[Content_Types].xml`; phát hiện **Zip Cloaking** (lệch kích thước/tên giữa Local File Header và Central Directory, hoặc bản ghi `PK\x03\x04` ẩn ngoài bảng chỉ mục), **fail-closed** nếu `.zip` lồng quá độ sâu `2`, rà tên tới `10.000` mục, kiểm tra tệp `> 64 MiB` bằng handle đơn luồng, chặn **Zip-Slip** (`../`, `/`, `C:`) và **Zip Bomb** (`> 50:1` hoặc `> 256 MiB`). |
| **Mã độc đổi đuôi giả tài liệu** (`.exe`/ELF/Mach-O đổi tên thành `.pdf`/`.jpg`) & **`.appimage`** | Đọc **Magic Bytes** thực tế: chặn cứng Windows **PE** (`MZ` + `PE\0\0`), Linux **ELF** (`\x7fELF`) / **`.appimage`**, và macOS **Mach-O** (`FEEDFACE`/`FEEDFACF`/`CAFEBABE`, phân biệt chuẩn với Java `.class`). |
| **Container vượt MotW, trình cài/quản trị Windows, thư mục bundle macOS & `.svg` chứa script** | Chặn tệp và **cả thư mục bundle macOS** (`.app`, `.workflow`, `.action`), **`.terminal`**, `.iso`, `.img`, `.vhd`, `.vhdx`, `.chm`, `.scpt`, `.applescript`, cùng các vector Windows **`.settingcontent-ms`**, **`.msc`**, **`.diagcab`**, **`.msix`/`.msixbundle`/`.appx`/`.appxbundle`/`.application`/`.appref-ms`**; chặn `.svg` chứa `<script`, `<foreignObject>`, `javascript:`, `onload=`, `onerror=`, `onbegin=`, `onclick=`, `onfocus=` (gồm thực thể XML & UTF-16); chặn kịch bản 3 HĐH, `#!` shebang, BiDi `U+202E` và tên đuôi kép. |
| **Sâu USB lẩn trốn trong `$RECYCLE.BIN`, `RECYCLER`, `SVI`, `.Trashes`** | Không niêm phong metadata thùng rác, nhưng khi cả `scan` lẫn `seal` chạy sẽ tự động rà sâu bên trong `$RECYCLE.BIN`, `RECYCLER`, `System Volume Information` và `.Trashes` (tối đa độ sâu `6`) để tóm gọn bẫy sâu/mã độc giấu tại đó. |
| **PDF chứa mã độc nén `/ObjStm`, vượt giới hạn stream, `/Encrypt` & Office cũ/mới (OOXML `aFChunk`/`package`/non-XML, OLE2 / RTF `> 64 MiB`)** | Giải nén giới hạn luồng `/FlateDecode` (`/ObjStm`, tối đa `4 MiB` / `64` luồng, fail-closed khi không đọc được hoặc vượt trần) để bắt `/JavaScript`, `/JS`, `/OpenAction`, `/AA`, `/Launch`, `/EmbeddedFile`, `/RichMedia`, `/XFA`, `/GoToR`, `/GoToE`, `/SubmitForm`, `/ImportData` và `/Encrypt` (kiểm tra `64 KiB` cuối tệp `> 64 MiB`); tự động **Giải độc OOXML thuần Rust** trên `.docx`/`.xlsx`/`.pptx`/`.docm`/`.xlsm`/`.pptm` (quét cả phần tử không phải XML cho PE/ELF/Mach-O/script, tước `vbaProject.bin`, `xl/macrosheets/` XLM 4.0, `activeX/`, `embeddings/`, **`aFChunk`/`package`/`olepackage`**, `TargetMode="External"`, `DDE`/`DDEAUTO`, hạ đuôi `.docm`→`.docx` kèm chống đè `_2`, `_3`) và bắt macro OLE2 (`D0 CF 11 E0`) / `.rtf` (`\objdata`/`\object`/`\template`) kể cả với tệp `> 64 MiB` qua cửa sổ trượt gối đầu `4 KiB`. |
| **Ransomware / sâu lén sửa, mã hóa hoặc chèn tệp vào USB** | Đối chiếu toàn cây **SHA-256** với dấu niêm phong Ed25519 (`usbat-vault.sig`); kiểm tra symlink thư mục cha trước khi dọn tự động; cảnh báo rõ nếu USB có `usbat-vault.json` nhưng không có khóa công khai đối chứng. |

### 2.2. Xem & Khôi phục An toàn từ Kho Cách Ly (Selectable Quarantine Picker)

Mọi tệp hoặc **thư mục bundle macOS (`.app`/`.workflow`/`.action`)** nghi vấn bị cô lập đều nằm trong `.usbat_quarantine/` (đã gỡ đuôi gốc, đặt `ReadOnly` trên Windows và bỏ quyền thực thi `0400` trên Unix). Khi cần lấy lại một mục bị nhận nhầm:

- **Trên `USBAnToan_v3.exe` (Windows):** Mở **`Tùy chọn nâng cao ▸` → `Kho Cách Ly / Khôi phục`** sẽ bật **hộp thoại chọn Kho Cách Ly trực quan** (danh sách chọn được từng mục kèm kích thước & dấu thời gian, hỗ trợ **thanh cuộn ngang** cho tên tệp dài, nhấp đúp hoặc phím Enter/`Esc` theo đúng nút đang focus, và giữ nguyên cửa sổ chính ở tiền cảnh Z-order khi đóng), bấm **`Khôi phục mục đã chọn`** và xác nhận lại 1 lần để khôi phục đúng mục mong muốn.
- **Trên Giao diện Web (`usbat-cli ui`) & CLI (`quarantine` / `restore`):** Mở **`Tùy chọn nâng cao` → Kho Cách Ly / Khôi phục**, bấm **`Khôi phục`** ngay trên mục muốn lấy lại và bấm xác nhận 2 bước ngay tại dòng (không dùng popup `confirm()` của trình duyệt; tự hoàn lại sau 6 giây nếu đổi ý hoặc nhấn `Esc`; tự động quét lại ngầm `badgeOnly` để đồng bộ huy hiệu trạng thái USB mà vẫn giữ nguyên thông báo kết quả khôi phục). Hỗ trợ đầy đủ cả **tệp đơn** lẫn **thư mục bundle `.app`/`.workflow`/`.action`** (băm toàn cây xác thực không theo symlink, khôi phục nguyên cấu trúc thư mục có hoàn tác nếu lỗi và chặn triệt để symlink thoát ra ngoài phạm vi bundle).
- Hệ thống chặn tuyệt đối path traversal (`..`), đường dẫn tuyệt đối, symlink (`O_NOFOLLOW` / kiểm tra canonicalize fail-closed), tên thiết bị bảo lưu Windows (`CON`, `NUL`, ...), ký tự cấm (`< > : " | ? *`), dấu chấm/khoảng trắng cuối tên, và **không bao giờ ghi đè** tệp hoặc thư mục hiện có (tự thêm `_restored_<n>` nếu trùng tên).

### 2.3. Giải độc Điểm ảnh Dangerzone (`--cdr dangerzone`) & Công tắc Chống ghi Vật lý (`selftest-ro`)

- **Khi nhận PDF/Office từ người lạ rủi ro cao** (lo ngại lỗ hổng **0-day** trình đọc): cài sẵn [`dangerzone-cli`](https://dangerzone.rocks/) rồi chạy:
  ```bash
  usbat-cli safe-copy <DUONG_DAN_USB> <THU_MUC_DICH_SACH> --cdr dangerzone
  ```
  Tham số `--cdr`: `office` *(mặc định — giải độc OOXML thuần Rust)*, `dangerzone` *(Pixel-CDR qua subprocess trực tiếp, không gọi shell)*, hoặc `none`. Tùy chọn `--allow-pdf-active` chỉ dùng khi bạn tự chấp nhận rủi ro với PDF động.
- **Kiểm tra công tắc chống ghi cứng (\$25–\$70 Hardware Write-Protect):**
  ```bash
  usbat-cli selftest-ro [DUONG_DAN_USB] [--json]
  ```

### 2.4. Tham chiếu Dòng lệnh Cá nhân (`usbat-cli`) & Mã thoát (`Exit Codes`)

Chạy `usbat-cli` **không truyền tham số** (hoặc bấm đúp tệp thực thi) sẽ tự động mở Giao diện Web cục bộ 3 nút (`127.0.0.1`, xác thực bootstrap nonce 1 lần `/?boot=` → cookie theo cổng `usbat_session_<port>` `HttpOnly` + `X-USBAT-Token` + CSP nonce, khóa phạm vi USB và đợi tác vụ đang chạy hoàn tất khi tắt; đạt chuẩn tương phản WCAG AA `>= 4.5:1` Sáng/Tối, nút desktop `>= 36px` / di động `>= 44px`, biểu tượng SVG nét 2px không emoji, `prefers-reduced-motion`, xác nhận 2 bước ngay trên trang và được kiểm chứng tự động `13/13` bởi Playwright Headless Chrome). Khi máy chỉ cắm đúng 1 USB rời, tham số `[PATH]` là tùy chọn trên các lệnh bên dưới:

```bash
usbat-cli                                    # Chạy không tham số = tự mở Giao diện Web 3 nút 1 chạm
usbat-cli ui [--port 0] [--no-open] [--smoke-test]
usbat-cli autostart status|enable|disable [--json]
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
| **`2`** | `Suspicious` / `Infected` / `FAIL` | Phát hiện tệp độc hại/nghi vấn hoặc `verify` không đạt chuẩn (`ERR-14`). | Không mở trực tiếp; chạy **Quét & Làm sạch** rồi **Lấy tài liệu sạch**. |
| **`3`** | `Tampered` | Sai chữ ký Ed25519 hoặc phát hiện tệp bị chèn/sửa/mã hóa/xóa trái phép. | **Cô lập ngay USB**, chạy `clean` & đối chiếu dữ liệu trước khi dùng. |
| **`4`** | Bị chặn tiền kiểm | Safety Guard, thiếu quyền Admin (`provision`), sai xác nhận hoặc lỗi khóa (`ERR-01`..`ERR-06`, `ERR-13`). | Xem chi tiết mã lỗi `ERR-xx` tại Mục 4.2. |
| **`5`** | Ổ bị khóa (`ERR-07`) | Tiến trình khác đang giữ handle trên USB khi định dạng. | Đóng tiến trình được liệt kê và chạy lại. |

---

## 3. Quản trị & Cấp phát Cấp độ II cho Tổ chức (Windows `x64`)

Mục này dành cho quản trị viên hệ thống triển khai **USB NTFS cứng hóa ACL (Well-Known Binary SIDs)**, **BitLocker To Go**, **Auto-Verify** và **chính sách điểm cuối GPO/WDAC** trên máy trạm **Windows 10 LTSC (1809+) / Windows 11 / Windows Server 2019–2025 `x64`**.

### 3.1. Xác thực Bộ cài & Triển khai (Không dùng mật khẩu bộ cài tĩnh)

Phiên bản `3.3.5` biên dịch bản địa `PE32+` x64 với **0 phụ thuộc runtime ngoài hệ điều hành** (Static CRT + `/GUARD:CF` + `/CETCOMPAT` trên MSVC, `PerMonitorV2` HiDPI 100%–200%, `asInvoker` cho cả 2 tệp thực thi) và **loại bỏ hoàn toàn mật khẩu bộ cài tĩnh**. Bắt buộc đối chiếu `SHA256SUMS.txt` và chữ ký Authenticode trước khi chạy (trạm ký offline [`scripts/sign_release.ps1`](../scripts/sign_release.ps1) yêu cầu `-Ed25519PrivateKeyPath` nằm ngoài `-DistDir`, tự đóng gói lại `*PilotBundle*.zip` bằng tệp `.exe`/`.msi` đã ký trước khi tính SBOM/`SHA256SUMS.txt`, và khóa DER ký tạm trong thư mục GUID riêng tư Protected DACL cho CurrentUser rồi xóa bằng 0):

```powershell
Get-FileHash .\USBAnToan_v3.exe, .\usbat-cli.exe, .\USBAnToan_v3.msi -Algorithm SHA256
Get-AuthenticodeSignature .\USBAnToan_v3.exe, .\usbat-cli.exe, .\USBAnToan_v3.msi |
    Format-Table Path, Status, SignerCertificate
```

- **Bản Portable (khuyến nghị cho máy sạch air-gapped):** Chép `USBAnToan_v3.exe` (`asInvoker` — tự gọi UAC theo nhu cầu qua `--elevated-format` chỉ khi Format/Provision NTFS) và `usbat-cli.exe` (`asInvoker`, không cần Admin cho `ui`/`autostart`/`watch`/`list-usb`/`seal`/`scan`/`clean`/`quarantine`/`restore`/`safe-copy`/`inspect`/`verify`) vào thư mục chỉ Admin được ghi (ví dụ `C:\Tools\USBAnToan\`). Không giải nén vào `%TEMP%`.
- **Bản WiX MSI (`USBAnToan_v3.msi`):** Cài đặt x64 vào `%ProgramFiles%\USBAnToan\` từ [`deploy/wix/USBAnToan_v3.wxs`](../deploy/wix/USBAnToan_v3.wxs) (`Version="3.3.5.0"`, Registry `Version="3.3.5"`, điều kiện OS dùng 64-bit `RegistrySearch` `WIN_MAJOR_VER` / `WIN_BUILD_NUM >= 17763` khắc phục giới hạn `WindowsBuild=9600` trên Windows 10/11/Server 2025, xác thực COM Property table + kiểm thử `msiexec /i` & `/x` trực tiếp trên CI) với `MajorUpgrade` giữ nguyên `INSTALLDESKTOPSHORTCUT` và tùy chọn **`ENABLEAUTOSTART=1`** (tạo mục `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\USBAnToanAutoGuard` chạy `"%ProgramFiles%\USBAnToan\USBAnToan_v3.exe" --watch-bg` tương thích hoàn toàn với AppLocker/WDAC `-Mode Enforce`):
  ```powershell
  # Cài chuẩn qua GPO/SCCM (mặc định ENABLEAUTOSTART=0):
  msiexec /i USBAnToan_v3.msi /qn /l*v "%ProgramData%\USBAnToan\Logs\msi_install.log"
  # Hoặc bật Auto-Guard toàn máy tương thích AppLocker/WDAC Enforce:
  msiexec /i USBAnToan_v3.msi ENABLEAUTOSTART=1 /qn /l*v "%ProgramData%\USBAnToan\Logs\msi_install.log"
  ```
- **Gỡ bỏ:** Gỡ qua **Settings → Apps** hoặc `msiexec /x USBAnToan_v3.msi /qn`. Nhật ký kiểm toán tại `%ProgramData%\USBAnToan\Logs\` được giữ nguyên phục vụ đối chiếu (mục `HKLM\...\Run\USBAnToanAutoGuard` của MSI được gỡ sạch tự động, còn mục khởi động người dùng `USBAnToan_AutoGuard.cmd` dùng `if exist` nên không gây lỗi sau khi gỡ).

### 3.2. Cấp phát USB Cứng hóa NTFS, Verify Mode & Nhật ký Kiểm toán

1. **Tạo khóa Ed25519 của tổ chức (1 lần):**
   ```powershell
   .\usbat-cli.exe keygen --out-private C:\Keys\usbat_org.key --out-public C:\Keys\usbat_org.pub
   ```
   *(Khóa được mở chống trùng đường dẫn private/public, chống symlink đích lẫn symlink thư mục cha kể cả khi có `--force`, `O_NOFOLLOW` + `0600` + `Zeroizing` trên Unix và `apply_windows_owner_only_dacl` trên Windows; giữ kín `usbat_org.key` trên máy cấp phát và phân phối `usbat_org.pub` để mọi Standard User kiểm định).*
2. **Kiểm tra an toàn & Cấp phát (`Provision` — yêu cầu Local Administrator):**
   - Bộ lọc **Pre-Flight Drive Safety Guard** tự động chặn cứng ổ OS/Boot/Pagefile, non-USB (SATA/NVMe), HDD quay (`incurs_seek_penalty`), thiết bị khóa ghi (`ERR-06`), ổ ảo `BusType=Virtual` (chỉ có cờ ẩn `--allow-lab-vhdx-bus` dành riêng cho kiểm thử lab VHDX `<= 2 GiB` không phải ổ hệ thống/C:/pagefile), và mặc định chặn Fixed USB / `> 256 GiB` (`ERR-03`); yêu cầu xác nhận 2 bước bằng ký tự ổ (`ERR-04`), giữ khóa `ProvisionerMutexGuard` toàn chu trình và chống tráo ổ TOCTOU theo Volume GUID/Serial (`ERR-05`).
   - Hỗ trợ 3 hồ sơ ACL Well-Known SIDs (`S-1-5-18`, `S-1-5-32-544`, `S-1-1-0`, 0 Orphan SID) dùng **Protected DACL (`D:P`)** qua `SetKernelObjectSecurity` với `FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT` (tự xử lý cả `System Volume Information` sở hữu bởi `SYSTEM` sau `FormatEx`, cập nhật thuộc tính trước khi khóa chủ sở hữu/DACL chuẩn và thử lại khi gặp khóa chia sẻ tạm thời từ AV/Indexer): `data-only-noexec` *(mặc định — chỉ cấp quyền đọc/duyệt gốc cho `Everyone`, bảo vệ `$RECYCLE.BIN` & `System Volume Information` chỉ đọc `READ_CONTROL` cho `Verify`, cấm tự xóa `DATA_*`, đặt `Deny FILE_EXECUTE` `OIIO` trên tệp trong `DATA_*`)*, `standard`, và `read-only`.
   - Hỗ trợ `quick` (~15s) hoặc `zero-fill`, tùy chọn **BitLocker To Go XTS-AES-256** (xác thực 2 pha trích xuất đúng mã khôi phục 48 chữ số và lưu phiếu trước khi mã hóa `ERR-13`), và **Auto-Verify** bắt buộc sau cấp phát (`ERR-14`).
   ```powershell
   .\usbat-cli.exe inspect
   .\usbat-cli.exe provision --drive E --confirm-drive E --label USB_ANTOAN `
       --unit-id ORG-DEFAULT --profile data-only-noexec --format quick `
       --signing-key-file C:\Keys\usbat_org.key `
       --audit-log "%ProgramData%\USBAnToan\Logs\audit.jsonl"
   ```
3. **Giám định không cần Admin (`Verify Mode` & `audit-verify`):**
   `VerifyEngine` kiểm định đầy đủ SDDL + Effective Access, chữ ký Ed25519 manifest, danh tính phần cứng đã ký (`usb_serial_sha256`, `volume_label`), cờ `volume_readonly` cho hồ sơ `read-only`, thư mục không phải reparse point (`is_non_reparse_directory`), và đọc manifest giới hạn kích thước an toàn (`16 MiB`):
   ```powershell
   .\usbat-cli.exe verify --drive E --verifying-key-file C:\Keys\usbat_org.pub
   .\usbat-cli.exe audit-verify --log "%ProgramData%\USBAnToan\Logs\audit.jsonl"
   ```
4. **Kiểm thử tiền triển khai (Pilot) & Chính sách điểm cuối (`deploy/gpo-wdac/`):**
   - Chạy kiểm thử tự động 11/11 bước đạt `overall_status == PASS` trên Windows sạch (VHDX 128 MB: Pha 4a xác nhận Safety Guard chặn mặc định `ERR-03` + Pha 4b cấp phát NTFS thực tế bằng `--allow-lab-vhdx-bus` cùng `--allow-fixed-usb` có điều kiện → `verify` Pass → `G5-06` `icacls`/`Get-Acl` fail-closed 0 Orphan SID → `G5-07` thả tệp tamper có `try/catch` & retry dọn dẹp kiểm tra `Tampered` & hồi phục `Pass` → `audit-verify >= 2` bản ghi → Bước 8b Deep Shield `.lnk`/PE/`.url`/`.zip`/`.library-ms` + Quarantine/Restore → Bước 8d `autostart status --json`, `list-usb --json` & `ui --smoke-test`) bằng [`scripts/Run-WindowsVHDX-Pilot.ps1`](../scripts/Run-WindowsVHDX-Pilot.ps1), kết hợp toàn bộ 6 cổng phát hành (`G1`–`G6`) trong [`plans/v3-upgrade/QA_CHECKLIST.md`](../plans/v3-upgrade/QA_CHECKLIST.md).
   - Triển khai chính sách chặn thực thi Removable Media & Defender ASR (`Audit` → `Enforce` / `Rollback`) bằng [`deploy/gpo-wdac/Apply-USBAnToan-Baseline.ps1`](../deploy/gpo-wdac/Apply-USBAnToan-Baseline.ps1) (khi truyền `-CertPath` kịch bản tự động gỡ rule placeholder `ID_SIGNER_USBANTOAN_INTERNAL_PKI` `0000...0000` trước khi gọi `Add-SignerRule`) và nhập truy vấn SIEM [`deploy/gpo-wdac/SIEM_EventForwarding_Query.xml`](../deploy/gpo-wdac/SIEM_EventForwarding_Query.xml):
     ```powershell
     .\deploy\gpo-wdac\Apply-USBAnToan-Baseline.ps1 -Mode Audit -WhatIf
     .\deploy\gpo-wdac\Apply-USBAnToan-Baseline.ps1 -Mode Enforce -PolicyEngine Both -CertPath C:\PKI\USBAnToan-CodeSigning.cer
     ```

---

## 4. Ranh giới Bảo vệ & Bảng Mã lỗi Chuẩn hóa (`ERR-01` – `ERR-15`)

### 4.1. Nguyên tắc Ranh giới Bảo vệ

- **1 USB thường + `v3.3.5` Siêu Đơn Giản (\$0 phần cứng thêm):** Đảm bảo thao tác 1 chạm không cần gõ lệnh hay hộp thoại UAC thừa trên Windows/macOS/Linux, phát hiện giả mạo/ransomware toàn cây Ed25519, tự động quét ngay khi cắm USB (`Auto-Guard` bảo toàn hàng đợi & xác thực `UsbDriveIdentity` trước khi dọn + công tắc `Autostart` người dùng hoặc MSI `ENABLEAUTOSTART=1`), chặn & cách ly mã độc đa HĐH (gồm Zip Cloaking, `.zip` nội tại/lồng nhau/Zip-Slip/decoy, `.url`/`.library-ms`/`.searchconnector-ms` UNC/WebDAV, `.settingcontent-ms`/`.msc`/`.diagcab`/`.msix`/`.appx`/`.application`, `.terminal`/`.appimage`, PDF `/ObjStm` & stream limit, OOXML `aFChunk`/non-XML/UTF-16/XLM 4.0, OLE2/RTF `> 64 MiB`, `.svg` script, thư mục bundle macOS `.app`/`.workflow`/`.action` có khôi phục cô lập nội bộ bundle, `$RECYCLE.BIN`/`SVI`/`.Trashes` trap), giải độc Office OOXML thuần Rust (kèm chống đè `_2`, `_3` và lọc tên bảo lưu Windows) và mở thư mục tài liệu sạch trực tiếp qua trình quản lý tệp HĐH không qua shell.
- **Giới hạn vật lý trung thực:** Chỉ **công tắc chống ghi phần cứng (\$25–\$70)** mới ngăn vật lý máy lạ ghi lên USB; dùng thêm **Dangerzone (`--cdr dangerzone`)** khi mở PDF/Office từ nguồn rủi ro cao; không dùng USB phổ thông thay thế thiết bị phần cứng **FIPS 140-3** cho tài liệu Mật. Chi tiết đầy đủ xem [Hợp đồng Ranh giới Bảo vệ](./SECURITY_BOUNDARY_CONTRACT.md).

### 4.2. Bảng xử lý mã lỗi chuẩn hóa (`ERR-01` – `ERR-15`)

Mọi mã lỗi dưới đây khớp chính xác với kiểu `ErrorCode` trong lõi `usbat-core` (`v3.3.5`) hiển thị trên GUI, CLI và nhật ký `audit.jsonl`:

| Mã lỗi | Biểu danh (`ErrorCode`) | Nguyên nhân chính | Cách xử lý cụ thể |
| :--- | :--- | :--- | :--- |
| **`ERR-01`** | `Err01InsufficientPrivilege` | Chạy tác vụ Cấp phát NTFS (`provision`) không có quyền Local Administrator. | Trên `USBAnToan_v3.exe`, bấm **`Tạo mới USB An Toàn (Format)`** và chọn **Yes** tại hộp thoại UAC nâng quyền theo nhu cầu; hoặc chạy PowerShell quyền Administrator cho CLI `provision`. *(Các tác vụ cá nhân `ui`/`autostart`/`watch`/`list-usb`/`seal`/`scan`/`clean`/`quarantine`/`restore`/`safe-copy`/`verify` không cần Admin).* |
| **`ERR-02`** | `Err02InvalidInput` | Thông số đầu vào sai chuẩn: chưa chọn ổ, nhãn USB `> 32` ký tự hoặc chứa ký tự điều khiển/shell (`& \| ; ^ % "`), tên `DATA_*` vi phạm whitelist/tên bảo lưu Windows (`CON`, `NUL`...), đường dẫn `safe-copy`/`restore` chứa ký tự cấm (`< > : " \| ? *`), dấu chấm cuối hay path traversal (`..`). | Chọn lại ổ/tệp hợp lệ; đặt nhãn ngắn gọn `<= 32` ký tự chữ/số/gạch dưới; chỉ dùng đường dẫn tương đối sạch bên trong USB. |
| **`ERR-03`** | `Err03UnsafeDriveBlocked` | **Pre-Flight Drive Safety Guard** chặn ổ không an toàn: ổ OS/Boot/Pagefile, non-USB (SATA/NVMe), `BusType=Virtual` (trừ cờ ẩn lab `<= 2 GiB`), HDD quay, hoặc Fixed USB / `> 256 GiB` chưa bật cờ ghi đè. | Kiểm tra đúng USB Flash mục tiêu. Không bao giờ định dạng nhầm ổ hệ thống hoặc ổ cứng sao lưu. |
| **`ERR-04`** | `Err04ConfirmationMismatch` | Ký tự ổ nhập ở bước xác nhận phá hủy 2 bước không khớp với ổ đĩa mục tiêu. | Đối chiếu lại ký tự ổ, model, dung lượng rồi nhập chính xác ký tự ổ mục tiêu (ví dụ `E`). |
| **`ERR-05`** | `Err05DeviceChangedOrMissing` | USB bị rút đột ngột giữa quy trình, hụt nguồn cổng USB, hoặc bị tráo sang thiết bị khác (lệch Volume GUID / Serial). | Nhấn **Làm mới**, cắm chắc USB vào cổng trực tiếp trên máy và thực hiện lại từ đầu. |
| **`ERR-06`** | `Err06MediaWriteProtected` | USB bật công tắc chống ghi vật lý, bị GPO khóa ghi, hoặc chip NAND hỏng chuyển sang chỉ đọc (`IOCTL_DISK_IS_WRITABLE` = false). | Gạt tắt khóa chống ghi (nếu đang định cấp phát/dọn USB) hoặc kiểm tra GPO; nếu chip nhớ hỏng Read-Only vĩnh viễn, thay USB mới. |
| **`ERR-07`** | `Err07VolumeLockedByProcess` | Không khóa độc quyền được volume (`FSCTL_LOCK_VOLUME`) do tiến trình khác đang mở tệp/thư mục trên USB. | Đọc danh sách **PID và tên tiến trình** từ Restart Manager (Explorer, Office, terminal, AV), đóng các tiến trình đó rồi nhấn **Thử lại**. |
| **`ERR-08`** | `Err08FormatFailed` | Định dạng NTFS bản địa hoặc `Zero-Fill` thất bại do bad sector hoặc lỗi phần cứng flash. | Thử cổng USB khác 1 lần; nếu tái diễn kèm mã lỗi I/O/CRC, loại bỏ chiếc USB lỗi phần cứng này. |
| **`ERR-09`** | `Err09PostFormatNotNtfs` | Cổng hậu điều kiện phát hiện phân vùng sau định dạng không phải **NTFS** hoặc thiếu cờ **Persistent ACLs**. | Làm sạch bảng phân vùng về 1 phân vùng đơn và chạy lại; không tiếp tục gán quyền trên phân vùng lỗi. |
| **`ERR-10`** | `Err10ProvisionIoFailed` | Lỗi đọc/ghi khi tạo cấu trúc thư mục (`DATA_*`, `$RECYCLE.BIN`, `System Volume Information`), ghi tệp manifest hoặc thao tác khôi phục kho cách ly. | Kiểm tra kết nối USB, dung lượng trống và kiểm tra xem AV/EDR trên máy đã tin cậy chữ ký Authenticode của `USBAnToan` chưa. |
| **`ERR-11`** | `Err11AclApplicationFailed` | Áp đặt NTFS Protected DACL thất bại; công cụ dừng fail-closed (USB **chưa được bảo vệ**). | Không bàn giao USB; kiểm tra mã Win32 đi kèm (quyền Admin, `SeRestorePrivilege`, không bị AV/EDR chặn `SetKernelObjectSecurity`) và cấp phát lại từ đầu. |
| **`ERR-12`** | `Err12CryptoOrManifestFailed` | Khóa bí mật Ed25519 bị thiếu, trỏ qua symlink, sai định dạng hex 64 ký tự, lỗi quyền đọc hoặc lỗi ký manifest. | Kiểm tra lại đường dẫn khóa (`--signing-key-file` / `~/.usbat/personal.key`, không dùng symlink) hoặc tạo cặp khóa mới bằng `usbat-cli keygen`. |
| **`ERR-13`** | `Err13BitLockerRecoveryGuard` | Cổng bảo vệ BitLocker chặn do đường dẫn lưu phiếu Recovery Key không hợp lệ/nằm trên USB đích, sai định dạng `last4`, thiếu hỗ trợ Windows Pro/Enterprise/LTSC (BDESVC tắt), hoặc lỗi ghi phiếu trước khi mã hóa. | Chọn đường dẫn lưu phiếu Recovery Key trên ổ khác USB đích (không qua symlink/junction), xác nhận đúng 4 chữ số cuối khớp mã khôi phục thực tế và kiểm tra dịch vụ BitLocker. |
| **`ERR-14`** | `Err14PostFlightVerifyFailed` | Pha hậu kiểm `Auto-Verify` ngay sau cấp phát trả về `FAIL` hoặc `TAMPERED`. | **Không bàn giao USB.** Xem mục kiểm tra thất bại (kiểm tra tiến trình thứ ba can thiệp khi mount) và cấp phát lại đến khi đạt `PASS`. |
| **`ERR-15`** | `Err15AuditLogFailed` | Không ghi được `audit.jsonl` hoặc Windows Event Log (`USBAnToan`) do ổ đầy, thư mục Read-Only hoặc tệp log đứt chuỗi băm. | Kiểm tra dung lượng và quyền ghi tại `%ProgramData%\USBAnToan\Logs\`; chạy `usbat-cli audit-verify --log <tệp>` và xoay vòng tệp log mới nếu tệp cũ bị hỏng. |

> **Liên hệ hỗ trợ kỹ thuật:** Gửi kèm **mã lỗi `ERR-xx`** (hoặc kết quả `usbat-cli scan --json` / `verify --json` / `ui --smoke-test`) và bản ghi tương ứng trong `audit.jsonl` tới **Đội ngũ phát triển USBAnToan**.
