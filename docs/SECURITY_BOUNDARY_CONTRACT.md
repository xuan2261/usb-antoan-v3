# Hợp đồng Ranh giới Bảo vệ — USB An Toàn v3.3.2

- **Phiên bản áp dụng:** `3.3.2` (Single Source of Truth)
- **Phạm vi tài liệu:** Xác lập chính thức ranh giới bảo vệ trung thực cho **Chế độ Cá nhân Đa hệ điều hành (Windows / Linux / macOS)** — gồm **Trải nghiệm Siêu Đơn Giản 1 Chạm** (bấm đúp `USBAnToan_v3.exe` `asInvoker`, `USB An Toan.app` Universal, `USBAnToan.desktop` / `./install.sh` / `usbat-cli`), **Giao diện Web Cục bộ 3 nút** (xác thực `/?boot=` dùng 1 lần + `HttpOnly` cookie + khóa phạm vi USB + tự tắt khi đóng tab + chuẩn tương phản WCAG AA & biểu tượng SVG không emoji), **Tự khởi động phạm vi người dùng (`Autostart` trên Web UI & nút tích `Tự chạy nền khi bật Windows`)**, **Mở thư mục tài liệu sạch an toàn**, **Auto-Guard**, **Deep Shield** & **Kho Cách Ly** — cùng **Chế độ Tổ chức Cấp độ II (Windows NTFS Protected DACL `D:P`)** và điều kiện dừng (`STOP Trigger`), nhằm loại trừ hoàn toàn ảo tưởng an toàn (*False Sense of Security*).
- **Đầu mối hỗ trợ:** Đội ngũ phát triển USBAnToan (Cổng hỗ trợ kỹ thuật nội bộ / Hộp thư quản trị hệ thống).
- **Tài liệu liên quan:** [Hướng dẫn Sử dụng & Quản trị v3.3.2](./HDSD_USB_AnToan_v3.3.md) | [Gói chính sách điểm cuối GPO/WDAC](../deploy/gpo-wdac/) | [Đặc tả kỹ thuật lõi v3.0](../plans/v3-upgrade/CONTRACT.md) | [Đặc tả Personal Shield v3.1](../plans/v3-upgrade/CONTRACT_V31.md) | [Đặc tả UI, Auto-Guard & Deep Shield v3.2](../plans/v3-upgrade/CONTRACT_V32.md) | [Đặc tả Siêu Đơn Giản 1 Chạm v3.3.0](../plans/v3-upgrade/CONTRACT_V33.md) | [Đặc tả Hardening & Bảo mật v3.3.1](../plans/v3-upgrade/CONTRACT_V331.md).

---

## 1. Ranh giới Trung thực cho Người dùng Cá nhân (1 USB Thường vs Phần cứng Chuyên dụng)

Một chiếc USB thụ động bình thường không thể tự ngăn hệ điều hành của một máy tính lạ đã nhiễm virus ghi tệp lên nó. Thay vì hứa hẹn ảo, **USB An Toàn v3.3.2** tách bạch rõ 3 nấc bảo vệ thực tế theo chi phí và mức độ rủi ro:

1. **1 USB thường (`exFAT`/`NTFS`) + Deep Shield `v3.3.2` + Giao diện 1 Chạm 3 nút & Auto-Guard (Chi phí phần cứng thêm: \$0 — Phủ 90%+ rủi ro thực tế hằng ngày):**
   - Hoạt động đồng nhất trên **Windows, macOS Universal (`arm64` + `x86_64`) và Linux**, bấm đúp là chạy, không cần quyền Admin/root (`USBAnToan_v3.exe` chạy `asInvoker` và chỉ xin UAC theo nhu cầu khi Format NTFS), không cần máy chủ từ xa hay cài gì lên máy lạ.
   - Đạt mạnh 5 lớp bảo vệ ngay khi cắm USB về máy cá nhân:
     - **Tự động nhận diện, Auto-Guard & Tự khởi động theo người dùng:** Tự phát hiện USB gắn ngoài đa HĐH (`usbat-cli list-usb`, gồm `DRIVE_FIXED` `BusTypeUsb` trên Windows, `/usr/sbin/diskutil` fail-closed trên macOS, bỏ qua `/dev/sr*` và theo dõi `dm` trên Linux — tuyệt đối loại trừ ổ OS/nội bộ), tự động quét chỉ đọc khi cắm USB mới (`usbat-cli watch`, Win32 `WM_DEVICECHANGE` chống dội nhịp 500ms & `--watch-bg`) trước khi người dùng mở tệp, kèm 1 công tắc `Autostart` nghiêm ngặt trong phạm vi tài khoản người dùng (gồm cả hộp chọn **`Tự chạy nền khi bật Windows`** trên `USBAnToan_v3.exe`, chi tiết Mục 5).
     - **Phát hiện xâm phạm toàn vẹn toàn cây (Tamper Detection) & Bảo vệ Khóa Cá nhân:** Băm SHA-256 toàn bộ tệp sạch + chữ ký **Ed25519** (`usbat-vault.json` + `.sig`). Khóa bí mật `~/.usbat/personal.key` được bảo vệ quyền riêng tư (`0600` + `O_NOFOLLOW` trên Unix, Protected DACL chỉ Owner/Admin/SYSTEM trên Windows, không bao giờ fallback về thư mục hiện tại `.`, xóa khỏi bộ nhớ bằng `zeroize::Zeroizing`). Phát hiện và từ chối tự đóng dấu (`NEEDS_ATTENTION`) nếu USB đang bị `Tampered` hoặc còn mối nguy `High`/`Critical` chưa thể xử lý.
     - **Deep Shield đa hệ điều hành (Malware Blocking & Quarantine):** Chặn tệp thực thi giả dạng qua Magic Bytes thật (Windows PE, Linux ELF, macOS Mach-O phân biệt chuẩn với Java `.class`), shortcut `.lnk` gọi LOLBin, tệp rò rỉ NTLM/UNC (`.url`/`.scf`/`desktop.ini`/`.webloc`/`.inetloc` gồm `\\?\UNC\`), kho `.zip` (yêu cầu `[Content_Types].xml` chống giả mạo OOXML, không phụ thuộc 4 byte đầu, kiểm tra tệp `> 64 MiB` fail-closed, rà tới `10.000` mục và `.zip` lồng nhau `<= 2` cấp, chặn Zip-Slip & Zip Bomb), `.svg` chứa script/`<foreignObject>`, container vượt MotW & cả **thư mục bundle macOS** (`.app`/`.workflow`/`.action`/`.iso`/`.img`/`.vhd`/`.vhdx`/`.chm`/`.scpt`), sâu ẩn trong `$RECYCLE.BIN`/`RECYCLER`/`System Volume Information`/`.Trashes` (độ sâu `6`), kịch bản 3 HĐH, BiDi `U+202E`, đuôi kép, PDF chứa `/JavaScript`/`/Launch`/`/OpenAction`/`/GoToR`/`/SubmitForm` kể cả nén trong `/FlateDecode`/`/ObjStm` hoặc mã hóa `/Encrypt`; cách ly không thể chạy vào `.usbat_quarantine/` (`0400` trên Unix / `ReadOnly` trên Windows), khôi phục tệp bị sâu ẩn và hỗ trợ **khôi phục an toàn có kiểm soát** (`quarantine`/`restore`, chặn traversal/`O_NOFOLLOW`/canonicalize fail-closed/không ghi đè, có hộp chọn trực quan trên Win32).
     - **Giải độc tài liệu Office thuần Rust & Mở thư mục sạch 1 chạm (`oneclick_safe_copy`):** Hỗ trợ XML UTF-16LE/BE & thực thể số, tự động tước VBA Macro (`vbaProject.bin`), XLM 4.0 (`xl/macrosheets/`), ActiveX, OLE nhúng, liên kết ngoài `TargetMode="External"`, `DDE`/`DDEAUTO`, hạ đuôi `.docm`/`.xlsm`/`.pptm` sang `.docx`/`.xlsx`/`.pptx`, bắt macro OLE2 CFBF & `.rtf` (`\objdata`/`\object`/`\template`), sau đó mở đúng thư mục đích sạch bằng `argv` trực tiếp không qua shell (chi tiết Mục 5).
     - **Giao diện Web Cục bộ 1 Chạm cứng hóa (`usbat-cli ui`):** Chạy hoàn toàn cục bộ trên `127.0.0.1` với bootstrap nonce dùng 1 lần `/?boot=`, cookie phiên `HttpOnly`, header `X-USBAT-Token`, khóa phạm vi tệp hệ thống, phòng vệ chặt chống DNS rebinding, CSRF, DOM-XSS, giữ nguyên cảnh báo đỏ khi quét đa USB, xác nhận 2 bước ngay trên trang và tự thoát khi đóng tab (chi tiết tại Mục 4).
   - **Giới hạn vật lý trung thực:** Không ngăn được máy lạ đang nhiễm mã độc *ghi đè hoặc xóa* dữ liệu ngay lúc USB đang cắm trên máy đó — bảo vệ phát huy bằng cách **tự động cảnh báo `Tampered`/`Infected`, chặn chạy, cách ly và giải độc trước khi mở tệp trên máy cá nhân**.
2. **Nâng cấp chống ghi vật lý (USB có công tắc Hardware Write-Protect, \$25–\$70):**
   - **Chỉ công tắc chống ghi phần cứng vật lý** (kiểm chứng bằng `usbat-cli selftest-ro`) mới ngăn chặn *vật lý ở tầng chip/controller* việc một máy lạ nhiễm virus ghi bất kỳ byte nào lên thanh USB khi chỉ cần cắm để đọc hoặc in tài liệu.
3. **Nâng cấp chống 0-day tài liệu & dữ liệu Mật (`Dangerzone Pixel-CDR` / Hardware FIPS 140-3 / Kiosk):**
   - Khi cần mở **PDF hoặc tài liệu Office nhận từ người lạ có rủi ro cao**, khuyến nghị dùng **`--cdr dangerzone`** (Pixel-CDR: kết xuất tài liệu sang điểm ảnh trong sandbox cách ly rồi dựng lại PDF sạch) để triệt tiêu lỗ hổng **0-day** trong trình đọc PDF/Office.
   - Với dữ liệu **Mật / Tối mật / Tuyệt mật**, bắt buộc dùng **USB phần cứng đạt chuẩn FIPS 140-3** + **Trạm làm sạch dữ liệu cách ly (Sanitization Kiosk)**.

---

## 2. Bảng Phân tầng Bảo vệ (`v3.3.2`)

| Tiêu chí | Cá nhân Đa HĐH (`v3.3.2` Siêu Đơn Giản 1 Chạm — \$0 HW thêm) | Tổ chức Cấp độ II (`v3.3.2` Windows NTFS Hardening) | Cấp độ III — Mật / Rủi ro cao *(Ngoài phạm vi phần mềm đơn lẻ)* |
| :--- | :--- | :--- | :--- |
| **Đối tượng & Dữ liệu** | Người dùng cá nhân mang USB qua nhiều máy (Windows, macOS, Linux, tiệm in); tài liệu công việc/học tập thông thường. | Máy trạm nội bộ Windows 10/11; tài liệu công tác không thuộc danh mục Mật *(bật **BitLocker To Go** với dữ liệu nội bộ nhạy cảm)*. | Tài liệu **Mật / Tối mật / Tuyệt mật**, dữ liệu mạng cách ly đặc biệt, hoặc nhận tệp từ nguồn đối kháng cao. |
| **Phần cứng & Định dạng** | 1 USB thường bất kỳ (**`exFAT`** đa HĐH hoặc **`NTFS`**); tùy chọn nâng cấp USB có công tắc **Hardware Write-Protect (\$25–\$70)**. | USB Flash phổ thông (`BusTypeUsb` + `RemovableMedia`), chuẩn hóa 1 phân vùng **NTFS 3.1** Well-Known Binary SIDs. | **USB phần cứng FIPS 140-3** (mã hóa AES-256 trong chip, bàn phím PIN vật lý) hoặc **Hardware WORM / RO** + **Sanitization Kiosk**. |
| **Cơ chế bảo vệ chính** | Bấm đúp mở ngay (`USBAnToan_v3.exe` `asInvoker`, `USB An Toan.app` Universal, `./install.sh` + `USBAnToan.desktop`, `usbat-cli`) → 3 nút 1 chạm (`Bảo vệ USB này`, `Quét & Làm sạch`, `Lấy tài liệu sạch`) + `Autostart` người dùng (Web & Windows checkbox) + `Auto-Guard` + Deep Shield `v3.3.2` + `quarantine`/`restore` + `selftest-ro`. | Safety Guard + NTFS **Protected DACL (`D:P`)** không tự khóa Admin (`OIIO` `Deny FILE_EXECUTE` trong `DATA_*`, `$RECYCLE.BIN`/`SVI` chỉ đọc `READ_CONTROL` cho non-admin Verify) + `usbat-manifest` Ed25519 + `Auto-Verify` + Audit Hash-Chain có lockfile + BitLocker 2-pha + ghép cặp [`deploy/gpo-wdac/`](../deploy/gpo-wdac/). | Cưỡng chế bảo mật ở tầng vi mạch/firmware độc lập HĐH kết hợp quét đa động cơ AV & làm sạch điểm ảnh **Dangerzone Pixel-CDR** (`--cdr dangerzone` hoặc Kiosk cách ly). |

---

## 3. Ma trận Ranh giới Bảo đảm (Guarantees vs Non-Guarantees)

| Mối đe dọa / Yêu cầu bảo vệ | `v3.3.2` Đảm bảo? | Cơ chế thực thi & Giới hạn kỹ thuật trung thực |
| :--- | :---: | :--- |
| **Phát hiện sâu/ransomware trên máy lạ (Windows/macOS/Linux) lén chèn, sửa, mã hóa hoặc xóa tệp trên USB** | **CÓ** *(Khi chạy `Bảo vệ`/`Quét` / `watch` / Auto-Guard)* | Đối chiếu SHA-256 toàn bộ cây tệp với chữ ký **Ed25519** (`usbat-vault.json` + `.sig`, khóa bí mật lưu riêng ở `~/.usbat/` với quyền `0600` / Owner-only DACL); cảnh báo rõ nếu thiếu khóa công khai đối chứng. |
| **Chặn & cách ly mã độc PE/ELF/Mach-O đổi đuôi, `.lnk` LOLBin, `.url`/`.scf`/`desktop.ini` UNC leak, `.zip` (decoy/prefix/lồng nhau/`>64 MiB`/Zip-Slip), `.svg` script, thư mục `.app`/`.workflow`, sâu ẩn trong `$RECYCLE.BIN`/`SVI`/`.Trashes`, BiDi `U+202E`, đuôi kép, zip bomb** | **CÓ** *(Khi chạy `scan`/`clean`/`safe-copy` hoặc nút 1 chạm)* | Lõi `usbat-core::shield` + `vault` thuần Rust kiểm tra Magic Bytes thật, phần thân `.lnk`/`.url`/`.svg`, mục nén bên trong `.zip` (tới `10.000` tên mục & giải nén lồng nhau `<= 2` cấp), tên thư mục bundle macOS, bẫy sâu đa HĐH tới độ sâu `6` và cô lập không thể thực thi vào `.usbat_quarantine/`. |
| **Khôi phục tệp bị cách ly nhầm mà không bị lỗi path traversal, symlink hoặc ghi đè tệp hiện hữu** | **CÓ** *(Qua `quarantine` & `restore`)* | `restore_from_quarantine` từ chối mọi `..`, đường dẫn tuyệt đối, symlink (`O_NOFOLLOW`, fail-closed khi `canonicalize` lỗi) và đích trong `.usbat_quarantine`; tự động thêm `_restored_<n>` khi trùng tên. |
| **Tước VBA Macro, XLM 4.0, ActiveX, OLE, DDE và External Template Link khỏi Office (OOXML / OLE2 / RTF)** | **CÓ** *(Khi chạy `Lấy tài liệu sạch` / `safe-copy`)* | `disarm_ooxml_bytes` giải mã XML UTF-8/UTF-16/entity, dựng lại kho nén OOXML sạch, xóa `vbaProject.bin`/`xl/macrosheets/`/`activeX/`/`embeddings/`, gỡ `TargetMode="External"` & `DDE`/`DDEAUTO`, hạ đuôi macro sang `.docx`/`.xlsx`/`.pptx`; chặn macro OLE2 (`D0 CF 11 E0`) & `.rtf` (`\objdata`/`\object`/`\template`). |
| **Chặn PDF chứa `/JavaScript`, `/JS`, `/OpenAction`, `/AA`, `/Launch`, `/EmbeddedFile`, `/RichMedia`, `/XFA`, `/GoToR`, `/GoToE`, `/SubmitForm`, `/ImportData` (kể cả trong `/ObjStm` nén hoặc `/Encrypt`)** | **CÓ** *(Khi chạy `Lấy tài liệu sạch` / `safe-copy`)* | Giải nén giới hạn luồng `/FlateDecode` (`/ObjStm`) qua `flate2` thuần Rust và kiểm tra `64 KiB` cuối tệp `> 64 MiB`; chặn mặc định (`block_pdf_active = true`) hoặc chuyển sang `--cdr dangerzone`. |
| **Chống trang web lạ hoặc tiến trình cục bộ đọc/sửa tệp hệ thống qua Giao diện Web Cục bộ (`usbat-cli ui`)** | **CÓ** *(Tầng mạng, trình duyệt & phạm vi USB)* | Bind `127.0.0.1`, bootstrap nonce dùng 1 lần `/?boot=` (`303` set `HttpOnly` cookie), CSRF `X-USBAT-Token`, mở trình duyệt qua tệp chuyển hướng `0600` (0 token trong `argv`/`ps`), allowlist `Host`/`Origin`, CSP `script-src 'nonce-...'`, khóa phạm vi USB trên `/api/*` + blocklist thư mục OS/nhạy cảm, giới hạn 10s (`408`), và tự tắt khi đóng tab (chi tiết Mục 4). |
| **Bật/tắt Tự chạy khi khởi động máy (`Autostart`) không cần Admin và không sửa cấu hình toàn hệ thống** | **CÓ** *(Phạm vi user hiện tại)* | Chỉ tạo/xóa đúng 1 tệp khởi động trong thư mục người dùng hiện tại (`Startup` chạy `USBAnToan_v3.exe --watch-bg` hoặc `usbat-cli watch` không cửa sổ đen, có từ chối symlink; `~/Library/LaunchAgents` + `launchctl bootstrap/bootout`; `~/.config/autostart`) với thoát ký tự XDG/XML/CMD chuẩn; 0 ghi `HKLM`/service/root (chi tiết Mục 5.1). |
| **Tự động mở thư mục tài liệu sạch sau `Lấy tài liệu sạch` mà không bị chèn lệnh shell (command injection)** | **CÓ** *(Direct `argv`, 0 shell)* | `open_folder_in_file_manager` kiểm tra `dir.is_dir()` và gọi trực tiếp tiến trình HĐH (`explorer.exe` / `/usr/bin/open` / `xdg-open`) bằng `argv` thuần — **tuyệt đối không gọi `cmd /c`, `sh -c` hay PowerShell** (chi tiết Mục 5.2). |
| **Chặn máy lạ đã nhiễm virus ghi/xóa tệp ngay khi USB thường đang cắm trên máy lạ đó** | **KHÔNG** *(Cần công tắc HW-RO)* | Không có phần mềm nào trên USB thụ động ngăn được kernel của máy lạ ghi vào khối nhớ mở ghi. **Chỉ công tắc Hardware Write-Protect (\$25–\$70, kiểm chứng qua `selftest-ro`)** chặn được vật lý; USB thường chỉ phát hiện `Tampered` khi về máy cá nhân. |
| **Chống lỗ hổng 0-day trong trình đọc PDF/Office đối với tệp sạch cấu trúc từ người lạ rủi ro cao** | **CHỈ KHI DÙNG `--cdr dangerzone`** | Giải độc cấu trúc OOXML và lọc thẻ PDF không phá hủy được payload khai thác bộ phân tích (parser 0-day). Bật `--cdr dangerzone` (Pixel-CDR) khi nhận tài liệu từ nguồn không tin cậy cao. |
| **Chặn Standard User Windows ghi gốc USB / `$RECYCLE.BIN` / `System Volume Information` & hạn chế thực thi trong `DATA_*`** | **CÓ** *(Chế độ `provision` NTFS `D:P` + AppLocker/WDAC)* | NTFS **Protected DACL (`D:P`)** dùng Well-Known Binary SIDs (`S-1-5-18`, `S-1-5-32-544`, `S-1-1-0`) không tự khóa `Administrators`/`SYSTEM`: bỏ quyền ghi `Everyone` trên Root & system dirs (`$RECYCLE.BIN`/`SVI` giữ `READ_CONTROL` cho non-admin Verify), đặt `D;OIIO;0x00000020;;;S-1-1-0` (`Deny FILE_EXECUTE` trên tệp `DATA_*`). *Lưu ý trung thực:* theo cơ chế NTFS, người tạo tệp mới trong `DATA_*` là Owner (có quyền ngầm `WRITE_DAC`), nên **phải ghép cặp [`deploy/gpo-wdac/`](../deploy/gpo-wdac/) (AppLocker/WDAC/ASR)** trên máy trạm tổ chức để chặn triệt để mọi thực thi từ USB. Không áp dụng trên `exFAT` hoặc Linux/macOS/Admin. |
| **Bảo vệ bí mật dữ liệu khi mất USB vật lý** | **CHỈ KHI BẬT MÃ HÓA** | USB `exFAT`/NTFS không mã hóa lưu dữ liệu dạng bản rõ. Trên Windows bật **BitLocker To Go XTS-AES-256** (cổng Recovery Key `ERR-13` xác thực 2 pha mã 48 chữ số thực tế) hoặc dùng USB mã hóa phần cứng. |
| **Chống tấn công phần cứng BadUSB / giả lập bàn phím HID** | **KHÔNG** | Phần mềm tầng hệ điều hành không kiểm soát được firmware bộ điều khiển USB. Giảm nhẹ bằng kiểm soát nguồn gốc USB và chính sách Device Installation Restrictions. |

---

## 4. Ranh giới Bảo mật Giao diện Web Cục bộ (`usbat-cli ui` — Local Web UI Security Boundary)

Để người dùng **macOS, Linux và Windows** có giao diện đồ họa 1 chạm mà **không cần cài framework cồng kềnh hay máy chủ từ xa**, `usbat-cli ui` (cũng là mặc định khi bấm đúp `usbat-cli`, `USB An Toan.app`, hoặc `USBAnToan.desktop`) chạy một máy chủ HTTP thuần Rust chuẩn hóa chặt theo nguyên tắc *Defense-in-Depth* (được tự động kiểm chứng trên cả 3 HĐH bằng `usbat-cli ui --smoke-test` và kiểm thử trình duyệt Chrome thật qua [`scripts/verify_webui_playwright.py`](../scripts/verify_webui_playwright.py)):

1. **Cô lập giao diện mạng tuyệt đối (Loopback Only):**
   - Lắng nghe **duy nhất** trên `127.0.0.1:<port>` (mặc định cổng ngẫu nhiên từ HĐH `--port 0`; **tuyệt đối không bind `0.0.0.0`**). Mọi máy khác trong mạng LAN/Wi-Fi hoàn toàn không thể kết nối tới cổng này.
2. **Bootstrap Nonce dùng 1 lần + Cookie `HttpOnly` + Token CSRF 256-bit & Không rò bí mật trên `argv`:**
   - Khi khởi chạy, máy chủ tạo riêng 3 giá trị mật mã ngẫu nhiên từ `OsRng`: `boot_nonce` (32 byte, dùng **1 lần duy nhất**, hết hạn sau `30 giây`), `session_cookie` (`usbat_session`), và `csrf_token`.
   - Trình duyệt được mở thông qua một tệp chuyển hướng HTML tạm thời quyền `0600` (`file://...`, tự động xóa khi đóng) trỏ tới `http://127.0.0.1:<port>/?boot=<nonce>` — **tuyệt đối không đưa token/nonce lên đối số dòng lệnh (`argv`/`ps`) của trình duyệt** (chỉ in URL ra stdout khi truyền `--no-open`).
   - `GET /?boot=<nonce>` tiêu hủy ngay `boot_nonce` (mọi nỗ lực dùng lại trả về **`403 Forbidden`**), chuyển hướng `303 See Other` về `/` kèm `Set-Cookie: usbat_session=<session_cookie>; HttpOnly; SameSite=Strict; Path=/`.
   - `GET /` xác thực `usbat_session` cookie (so sánh hằng thời gian) rồi nhúng `csrf_token` (`<meta name="usbat-token">`) và `csp_nonce` ngẫu nhiên 16 byte mỗi phản hồi (`<script nonce="...">`).
   - Toàn bộ các điểm cuối `/api/*` (chỉ giữ các route đang dùng: `GET /api/health`, `GET /api/usbs`, `POST /api/heartbeat`, `POST /api/shutdown`, `GET`/`POST /api/autostart`, `POST /api/oneclick-protect`, `POST /api/oneclick-clean`, `POST /api/oneclick-copy`, `POST /api/scan`, `POST /api/quarantine`, `POST /api/restore`, `POST /api/selftest-ro`; các route thừa cũ `/api/seal`, `/api/clean`, `/api/safe-copy`, `GET /api/quarantine` đã bị loại bỏ) **bắt buộc có ĐỒNG THỜI** `usbat_session` cookie hợp lệ **VÀ** header `X-USBAT-Token` khớp (constant-time). Thiếu hoặc sai trả ngay **`403 Forbidden`**.
3. **Khóa Phạm vi Hệ thống Tệp cho `/api/*` (`CRIT-01` Filesystem Scope Boundary):**
   - Mọi điểm cuối thao tác hoặc quét USB (`/api/oneclick-protect`, `/api/oneclick-clean`, `/api/scan`, `/api/quarantine`, `/api/restore`, `/api/selftest-ro`) **bắt buộc** đường dẫn mục tiêu (sau `canonicalize` / ancestor dài nhất) phải nằm bên trong một ổ USB rời đang gắn thực tế từ `discover_mounted_usbs()` — **từ chối (`400`/`403`)** mọi đường dẫn tùy ý trên ổ cứng hệ thống trừ khi client gửi tường minh `allow_non_usb: true` (chỉ khi người dùng tự chọn trong Tùy chọn nâng cao) **VÀ** vượt qua danh sách chặn cứng (blocklist) bao gồm toàn bộ gốc hệ điều hành (`/`, `/etc`, `/usr`, `/bin`, `/sbin`, `/lib`, `/lib64`, `/boot`, `/system`, `/library`, `/applications`, `C:\`, `C:\Windows`, `C:\Program Files`, `C:\Program Files (x86)`) lẫn các thư mục nhạy cảm của người dùng (`$HOME` gốc, `Desktop`, `Documents`, `Downloads`, `.ssh`, `.gnupg`, `.aws`, `.usbat`, `AppData`, `Startup`, `Library/LaunchAgents`, `.config/autostart`).
   - `/api/oneclick-copy` chặn cứng gốc hệ điều hành trên cả nguồn và đích, kiểm tra `is_dest_inside_source` sau chuẩn hóa ancestor của đích, và cấm ghi vào thư mục khởi động/khóa (`Startup`/`LaunchAgents`/`.config/autostart`/`.ssh`/`.usbat`). Đã gỡ bỏ hoàn toàn `key_dir` và `verifying_key_hex` khỏi mọi payload JSON qua HTTP.
4. **Chống DNS Rebinding, CSRF, Slowloris & Dọn tiến trình tự động (`Host`/`Origin`/Deadline/Heartbeat):**
   - **Mọi yêu cầu HTTP** bắt buộc có header `Host` khớp đúng allowlist `127.0.0.1:<port>` hoặc `localhost:<port>`; bất kỳ tên miền lạ nào (ví dụ `attacker.example:port`) bị chặn cứng **`403 Forbidden`**.
   - Mọi yêu cầu trên `/api/*` bắt buộc vượt qua kiểm tra `Origin` (`http://127.0.0.1:<port>` hoặc `http://localhost:<port>`) và `Sec-Fetch-Site`.
   - Giới hạn cứng kích thước HTTP header tối đa **`16 KiB`** (`431`), thân yêu cầu (body) tối đa **`64 KiB`** (`413`), thời gian chờ socket **`5 giây`** và **tổng thời hạn 10 giây** cho toàn bộ chu trình đọc header + body (`408 Request Timeout`).
   - Trình duyệt gửi `POST /api/heartbeat` mỗi `10 giây`; khi người dùng đóng tab và không còn tác vụ nào đang chạy, máy chủ tự thoát sạch sau thời gian nhàn rỗi (`45 giây` mặc định sau `60 giây` khởi động ban đầu) để không để sót tiến trình nền.
5. **Tiêu đề bảo mật trình duyệt nghiêm ngặt, Không DOM-XSS & Không phụ thuộc tài nguyên ngoài:**
   - Mọi phản hồi HTTP đều đính kèm đầy đủ:
     - `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-<random_hex>'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'`
     - `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`.
   - **Zero DOM-XSS & Zero External Assets:** Mã JavaScript nhúng tuyệt đối không đưa tên tệp trên USB, đường dẫn hay dữ liệu API vào `innerHTML`/`outerHTML`/`document.write`, đồng thời mọi biểu tượng SVG đều dựng thuần qua `document.createElementNS('http://www.w3.org/2000/svg', ...)` cùng `document.createElement`, `.textContent` và `.replaceChildren` (`0` yêu cầu mạng ra ngoài loopback, `0` emoji giao diện, xác nhận 2 bước trực tiếp không gọi `window.confirm()`).
6. **Giới hạn trung thực của Local Web UI:**
   - Ranh giới trên bảo vệ triệt để trước **trang web độc hại đang mở cùng trình duyệt**, **tấn công mạng LAN**, **DNS rebinding**, **CSRF**, **lộ token qua `argv`/`Referer`**, **thao tác ngoài phạm vi USB** và **tên tệp mang mã XSS trên USB**.
   - Local Web UI **không thể bảo vệ nếu chính máy tính cá nhân của bạn đã bị chiếm quyền cục bộ bởi mã độc chạy cùng tài khoản người dùng** (có quyền đọc bộ nhớ/quy trình hoặc tệp của user). Luôn vận hành trên máy tính cá nhân sạch.

---

## 5. Ranh giới Tự khởi động Người dùng (`Autostart`) & Mở Thư mục Tài liệu Sạch An toàn

### 5.1. Ranh giới Tự khởi động Phạm vi Người dùng (`usbat-cli autostart` / `/api/autostart` / Win32 GUI)

1. **Tuyệt đối chỉ trong phạm vi người dùng hiện tại (Zero Admin / Zero Root / Zero System Mutation):**
   - Tính năng bật/tắt tự khởi động (`Tự chạy khi bật máy` trên Web UI và hộp chọn **`Tự chạy nền khi bật Windows`** trên `USBAnToan_v3.exe`) chỉ đọc, tạo hoặc xóa **duy nhất 1 tệp cấu hình khởi động thuộc quyền ghi của tài khoản người dùng hiện tại** bằng `std::fs` thuần Rust (từ chối mọi ký tự điều khiển `c.is_control()` kể cả `\0`/`\r`/`\n`, từ chối ghi qua symlink đích, thoát chuẩn ký tự XDG/XML/CMD) — **không bao giờ ghi `HKLM`, không cài Windows Service, không tạo macOS LaunchDaemon (`/Library/LaunchDaemons`), không chạm `/etc` hay `systemd` toàn hệ thống**:
     - **Windows:** `%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup\USBAnToan_AutoGuard.cmd` *(chạy `@echo off` + `chcp 65001 >nul`, ưu tiên gọi `USBAnToan_v3.exe --watch-bg` ẩn cửa sổ hoàn toàn hoặc `start "" /min "<usbat-cli>" watch`)*
     - **macOS:** `~/Library/LaunchAgents/vn.usbantoan.guard.plist` *(XML thoát ký tự chuẩn, `RunAtLoad=true`, `KeepAlive=false`; phiên bản chạy trực tiếp còn gọi `/bin/launchctl bootstrap`/`bootout` cho `gui/<uid>`)*
     - **Linux:** `~/.config/autostart/usb-antoan-guard.desktop` *(chuẩn XDG Autostart, thoát đúng `\\`, `\"`, `` \` ``, `\$`, `%%`)*
2. **Hành vi tối giản, chỉ đọc và đảo ngược 1 chạm:**
   - Mục khởi động chỉ khởi chạy lại chính tệp thực thi cục bộ ở chế độ theo dõi chỉ đọc (`--watch-bg` / `watch` với khóa đơn bản `Local\USBAnToan_v3_WatchBg` hoặc lockfile theo người dùng) — không tự động định dạng ổ, không bật kết nối mạng và không tự tải cập nhật ngoài.
   - Bỏ tích / tắt công tắc hoặc chạy `usbat-cli autostart disable` sẽ gỡ sạch đúng tệp mục khởi động do phần mềm tạo ra.
   - Lệnh `usbat-cli autostart status --json` (dùng trong CI và Pilot) là **hoàn toàn chỉ đọc**, không làm thay đổi trạng thái hệ thống.
3. **Giới hạn trung thực:**
   - Chỉ hoạt động sau khi người dùng đăng nhập vào phiên làm việc cá nhân; không thay thế được chính sách điểm cuối cấp hệ thống (`deploy/gpo-wdac/` AppLocker/WDAC/ASR) trong môi trường tổ chức và không chống được mã độc đã chạy với quyền của chính tài khoản người dùng.

### 5.2. Ranh giới Mở Thư mục Tài liệu Sạch 1 Chạm (`open_folder_in_file_manager`)

1. **Gọi trực tiếp tiến trình qua `argv` — Tuyệt đối KHÔNG qua Shell (Zero Shell Injection):**
   - Sau khi `oneclick_safe_copy` giải độc OOXML/lọc mã độc xong và ghi vào thư mục đích cục bộ (mặc định `<Desktop>/USBAnToan_TaiLieuSach/<YYYYMMDD_HHMMSS>`, trên Windows phân giải chuẩn qua `SHGetKnownFolderPath(FOLDERID_Desktop)`), hàm `open_folder_in_file_manager(dir)` chỉ thực thi nếu `open_folder == true` và xác nhận `dir.is_dir() == true`.
   - Phần mềm dùng trực tiếp `std::process::Command` truyền đường dẫn dưới dạng 1 đối số `argv` tách biệt — **tuyệt đối không nối chuỗi vào `cmd.exe /c`, `sh -c`, `/bin/bash -c` hay PowerShell**:
     - **Windows:** `explorer.exe <dir>`
     - **macOS:** `/usr/bin/open <dir>`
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

### Điều kiện Vận hành Đúng chuẩn (`GO Conditions` — `v3.3.2`)

- **Đối với Cá nhân (Windows / macOS / Linux):**
  1. Giữ khóa bí mật `~/.usbat/personal.key` chỉ trên máy cá nhân sạch (`0600` / Owner-only DACL), không chép lên USB.
  2. Luôn bấm **`Bảo vệ USB này`** trước khi mang USB ra ngoài; bật **`Tự chạy khi bật máy`** (hoặc **`Tự chạy nền khi bật Windows`**) / **Auto-Guard** và **luôn bấm `Quét & Làm sạch` → `Lấy tài liệu sạch`** trước khi mở bất kỳ tệp nào mang từ máy lạ về.
  3. Dùng `--cdr dangerzone` đối với PDF/Office từ người lạ rủi ro cao; dùng USB có công tắc Hardware-RO (kiểm chứng bằng `selftest-ro`) nếu cần đọc/in một chiều an toàn tuyệt đối.
- **Đối với Tổ chức (Cấp độ II Windows):**
  1. Chỉ vận hành bộ công cụ `3.3.2` đã xác thực `SHA256SUMS.txt` + Authenticode nội bộ trên máy cấp phát Windows 10 LTSC (1809+) / Windows 11 `x64` sạch.
  2. Ghép cặp [`deploy/gpo-wdac/Apply-USBAnToan-Baseline.ps1`](../deploy/gpo-wdac/Apply-USBAnToan-Baseline.ps1) (`Audit → Enforce`, thay thế hash TBS mẫu trong WDAC bằng `-CertPath` PKI nội bộ) và chuyển tiếp sự kiện `USBAnToan` về SIEM theo [`SIEM_EventForwarding_Query.xml`](../deploy/gpo-wdac/SIEM_EventForwarding_Query.xml).
  3. Bảo quản khóa ký Ed25519 của tổ chức trên máy cấp phát và lưu phiếu BitLocker Recovery Key (đã xác thực 48 chữ số thực tế) vào sổ quản lý an toàn thông tin trước khi bàn giao USB.
