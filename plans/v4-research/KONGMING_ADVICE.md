# Kongming Counsel, Brainstorm Contract & Product Priority Call — USB An Toàn v4.0 (Cross-OS Anti-Virus & Zero-Propagation)

**Ngày lập:** 2026-12-05 | **Vai trò:** `kongming-advisor` (Principal Security Strategist)  
**Baseline hiện có:** `usb-antoan-v3` (`3.0.0`, Rust workspace: `usbat-core`, `usbat-cli`, `usbat-gui`, `deploy/gpo-wdac/`)  
**Nguồn bằng chứng đã kiểm chứng:** `EVIDENCE_PACKET.md`, `cand-1.md`..`cand-5.md`, và mã nguồn thực tế `crates/usbat-core/src/{lib.rs,manifest.rs,backend/mod.rs}`.

---

## 1. Sự Thật Nguyên Lý Gốc #1 — Kongming Reality Check

**Một chiếc USB phổ thông thụ động đang mở quyền ghi (passive writable MSC flash drive) VỀ MẶT VẬT LÝ KHÔNG THỂ vừa tránh bị nhiễm virus (Direction A) vừa ngăn lây lan virus (Direction B) khi cắm qua lại giữa Windows, Linux và macOS.** Lý do nằm ở vật lý tầng block, không phải do thiếu phần mềm thông minh: theo *Block-Layer Sovereignty Law*, ngay giây USB ở chế độ `RW`, hệ điều hành chủ toàn quyền gửi lệnh `SCSI WRITE(10)` xuống bộ nhớ NAND — bất kỳ mã độc nào trên máy bẩn (Windows user-mode trong thư mục ghi được, Windows Admin/`SYSTEM`, Linux `root`, hay macOS) đều có thể tạo `.lnk` giả mạo (Raspberry Robin, shortcut worm 2026), giấu thư mục thật + cấy DLL side-loading (PlugX), chèn macro `.docm`/PDF 0-day, hoặc mã hóa ransomware toàn ổ. Toàn bộ cơ chế Windows NTFS DACL sụp đổ hoàn toàn ngay khi cắm sang Linux (`ntfs3`/`ntfs-3g`), macOS, WinPE hay máy in (*NTFS ACL Cross-OS Collapse*), còn mã hóa ổ đĩa (BitLocker/VeraCrypt/AES-256-XTS) chỉ bảo vệ **bí mật khi thất lạc**, hoàn toàn vô tác dụng trước virus ngay khi máy nhiễm mở khóa ổ để đọc/ghi (*Encryption != Anti-Virus*). Vì *Read-Write Paradox*, muốn giải đồng thời Direction A và Direction B xuyên OS, **bắt buộc phải tách ranh giới chủ động (active boundary)** — hoặc khóa ghi bằng phần cứng tại controller USB (Hardware Write-Protect / Firmware RO), hoặc đưa chiều ghi về đi qua biên khử độc nội dung (Offline CDR Sanitizer) độc lập với hệ điều hành máy đích.

### Vị trí trung thực của `usb-antoan-v3` (`3.0.0`) hiện tại (đối chiếu mã nguồn thực tế)

| Năng lực | `usb-antoan-v3` (`3.0.0`) ĐÃ làm tốt | `usb-antoan-v3` (`3.0.0`) TUYỆT ĐỐI KHÔNG giải quyết được |
| :--- | :--- | :--- |
| **Direction A (Chống nhiễm ngược USB)** | Khóa NTFS Root, `$RECYCLE.BIN`, `System Volume Information` bằng Well-Known SIDs + `DATA_*` No-Exec trên **Windows Standard User**; phát hiện giả mạo Root file & SDDL qua `usbat-manifest.json` ký Ed25519 (`ed25519-dalek` `verify_strict`). | **Sụp đổ 100%** trên Linux (`ntfs3`/`ntfs-3g`), macOS, WinPE, máy in, và Windows Local Admin/`SYSTEM`. Mã độc vẫn tự do ghi `.lnk`/macro/ransomware vào chính thư mục ghi được `DATA_*`; `UsbManifest` hiện tại chỉ hash `root_files_sha256` + `expected_sddl`, **chưa hash dữ liệu bên trong `DATA_*`**. |
| **Direction B (Chống lây lan sang máy đích)** | Cung cấp `deploy/gpo-wdac/` (AppLocker/WDAC/ASR) làm lưới đỡ trên máy **Windows nội bộ**; `DATA_*` đặt No-Exec cản chạy `.exe` trực tiếp trên Windows Standard User. | **Không có lớp kiểm duyệt nội dung / CDR**: tệp `.lnk` gọi LOLBins (`cmd.exe`, `powershell.exe`, `msiexec.exe`), Office macro `.docm`/`.xlsm`, PDF/ảnh 0-day, Linux `.desktop`/ELF, macOS `.app`/`.command`, và BadUSB HID đi xuyên thẳng sang máy đích. |
| **Kiến trúc Cross-OS** | `usbat-core` đã tách `windows-sys` sau `cfg(windows)`; `manifest.rs` và `audit.rs` (chuỗi băm SHA-256) đã là thuần Rust đa nền tảng. | `SystemBackend` (`crates/usbat-core/src/backend/mod.rs`) đang khóa cứng vào `drive_letter: char`, `format_ntfs`, `apply_acl_spec`, `read_sddl`; trên Linux/macOS hiện chỉ rơi về `MockBackend::new_demo()`. |

---

## 2. Ngã Rẽ Quyết Định 2 Tình Huống (2-Scenario Decision Fork)

> **Nguyên tắc Kongming:** Không bao giờ đoán mò bối cảnh triển khai của người dùng để ép chung một kiến trúc. Một cấu hình thắng tuyệt đối ở văn phòng có thể vô dụng ngoài tiệm in — và ngược lại.

| Tiêu chí so sánh | **Tình huống A — Cá nhân / Di động / Cắm nhiều máy lạ**<br>*(Windows, Linux, macOS, tiệm in, máy đối tác — KHÔNG kiểm soát máy kia)* | **Tình huống B — Tổ chức / Doanh nghiệp / Mạng nội bộ**<br>*(Kiểm soát được máy trạm Win/Linux/macOS, cần trao đổi 2 chiều chuẩn hóa)* |
| :--- | :--- | :--- |
| **Cấu hình chiến thắng nhỏ nhất (Smallest Winning Setup)** | **Cặp 2 USB phân vai + Local Sandbox CDR (`cand-2` + `cand-5`):**<br>1. **Stick XANH (Outbound RO):** 1× USB **Hardware Write-Protect cấp controller** (`Kanguru SS3/FlashBlu30` hoặc `IronKey Keypad 200` nếu cần mã hóa PIN-pad + chống quên gạt) định dạng **`exFAT`** (`FAT32` cho máy in cũ) + `usbat-cli seal` (Ed25519).<br>2. **Stick ĐỎ (Inbound Untrusted):** 1× USB `exFAT` phổ thông chuyên hứng file từ máy lạ.<br>3. **Biên khử độc trên laptop cá nhân:** **Dangerzone v0.10.0** (gVisor Pixel-CDR, không cần Docker Desktop) + `usbat-cli intake` (allowlist magic-byte + OOXML strip khi cần sửa). | **Risk-Tiered Hybrid Appliance + Admin Global RO + Endpoint Lock (`cand-5` + `cand-4` + `cand-2`):**<br>1. **Đội Clean USB XANH:** **IronKey Keypad 200 / Apricorn Aegis 3NX** bật **Admin Global Read-Only** (nhân viên *không thể* tự tắt RO) + `exFAT` + Ed25519.<br>2. **Trạm Offline Sanitization Kiosk dùng chung (10–50 người/trạm):** **Mini-PC `x86_64` tân trang** (16 GB RAM, Intel VT-x Ingest MicroVM, TPM 2.0, UEFI Secure Boot, gói Dangerzone `x86_64` chính thức) *hoặc* **Pi 5 8 GB** cho điểm di động — OS Read-Only `SquashFS`/`dm-verity`, tắt mạng vật lý, `USBGuard` MSC-only + modprobe blacklist `usbhid`/`cdc_ether`, ClamAV + `YARA-X` + Dangerzone Profile 1/2 + `usbat-core` ký Ed25519.<br>3. **Khóa chốt đầu cuối (Bắt buộc):** GPO/WDAC/ASR (Win) + `USBGuard` (Linux) + MDM/Santa (macOS) **chỉ cho mount Serial thuộc Clean Fleet**. |
| **Luồng 1 chiều (Đi ra máy lạ / máy in)** | Copy + `usbat-cli seal` trên máy sạch → gạt **RO** → cắm Win/Linux/macOS/máy in đọc trực tiếp (**0 phần mềm host, 100% Direction A**). | Kiosk hoặc máy cấp phát ghi + ký Ed25519 → khóa **Admin Global RO** → cắm mọi OS/máy in (**0 phần mềm host, 100% Direction A**, loại bỏ lỗi quên gạt công tắc). |
| **Luồng 2 chiều (Nhận file về máy sạch)** | Máy lạ ghi lên **Stick ĐỎ** → về laptop cá nhân tuyệt đối không mở Explorer/Finder → chạy `usbat-cli intake` đẩy qua **Dangerzone v0.10.0** tạo PDF/A sạch (hoặc Structural OOXML + mở trong Sandbox). | Máy ngoài ghi lên **Stick ĐỎ** → cắm Cổng ĐỎ Kiosk (cách ly hoàn toàn bus USB khỏi máy trạm!) → Kiosk diệt payload/0-day → ghi ra **Stick XANH** + ký Ed25519 → gạt RO → cắm máy trạm nội bộ (`usbat-cli verify`). |
| **Chi phí thực tế (USD)** | **75–100 USD** / người (Kanguru SS3 + USB Đỏ + OSS 0 USD)<br>hoặc **125–180 USD** / người (IronKey KP200 + USB Đỏ). | **170–240 USD / trạm Kiosk** (x86_64 Mini-PC tân trang, rẻ hơn >98% OPSWAT 10k–30k+ USD/năm) + **75–160 USD / người** cho cặp USB. |
| **Điểm gãy lớn nhất (Honest Limit)** | **Bề mặt bus USB laptop & kỷ luật cá nhân:** Nếu cắm nhầm USB *của người lạ* (BadUSB HID) vào laptop cá nhân hoặc quên gạt công tắc RO trên Kanguru, bảo vệ sụp đổ. Không dùng Dangerzone được trên Windows cũ thiếu WSL2/VT-x. | **Human Bypass (LBA-1) & Editable Office:** Nếu không khóa cổng USB trên máy trạm (bước 3), nhân viên vội sẽ đi vòng qua Kiosk; nếu 100% ép Pixel-CDR khiến mất công thức Excel, người dùng sẽ tìm cách lách. |

---

## 3. `ak-brainstorm` Delivery Contract — `USB An Toàn v4.0`

### Outcome
Xây dựng hệ sinh thái **`USB An Toàn v4.0`** (tiến hóa trực tiếp từ codebase Rust `usb-antoan-v3` `3.0.0`) cung cấp giao thức truyền tệp an toàn xuyên hệ điều hành (**Windows, Linux, macOS, máy in/thiết bị nhúng**) hoạt động **100% offline/air-gapped**, đạt đồng thời:
1. **Direction A (USB Immunity):** USB sạch mang đi (Outbound) được khóa ghi ở tầng controller phần cứng (Hardware-RO) trên phân vùng `exFAT`/`FAT32`, miễn nhiễm hoàn toàn trước mã độc user-mode lẫn `Admin`/`SYSTEM`/`root` trên mọi OS và máy in.
2. **Direction B (Zero Propagation):** Toàn bộ dữ liệu thu về từ máy không tin cậy đi qua cổng kiểm duyệt + **Content Disarm & Reconstruction (CDR)** đa tầng (Profile 1: Dangerzone gVisor Pixel-CDR mặc định; Profile 2: Structural OOXML Stripper opt-in gắn nhãn rủi ro) và được đóng dấu chứng thư mật mã **Ed25519 (`usbat-manifest.json` + `.sig`)** kèm chính sách chống bypass tại máy trạm.

### Constraints
1. **Bất biến vật lý:** Tuân thủ tuyệt đối 5 Định luật trong `EVIDENCE_PACKET.md`; chấm dứt dùng Windows NTFS ACL làm biên bảo vệ xuyên OS (chỉ giữ làm profile legacy cho thuần Windows).
2. **Air-Gap 100%:** Toàn bộ xác thực Ed25519, `YARA-X`, `ClamAV` (`.cvd`), và `Dangerzone` container vận hành không Internet; gói cập nhật DB offline phải ký Ed25519 kèm số `epoch` tăng đơn điệu chống rollback.
3. **Ranh giới bản quyền mã nguồn (Licensing Boundary):** Vì `usb-antoan-v3` đang ở giấy phép `Proprietary`, các công cụ copyleft như `ClamAV` (GPLv2) và `Dangerzone` (AGPLv3) **BẮT BUỘC gọi qua tiến trình độc lập (subprocess/IPC)** — tuyệt đối không static-link; chỉ nhúng trực tiếp các crate permissive (`ed25519-dalek`, `sha2`, `yara-x` BSD-3).
4. **Zero-Install chiều đọc:** USB đầu ra (Clean RO) phải đọc/in nguyên bản trên Windows, Linux, macOS và máy in mà không cần cài driver hay chạy binary từ trên USB (chống *Bootstrap Paradox*).
5. **Kế thừa tối đa `usb-antoan-v3`:** Dùng chung một Cargo workspace Rust (`usbat-core` + `usbat-cli` + `usbat-sanitizer`/`usbat-kiosk`), không bỏ phí lõi Ed25519, chuỗi băm audit, và gói `deploy/gpo-wdac/` đã phát hành.

### Non-Goals
- **KHÔNG** hứa hẹn biến USB phổ thông giá rẻ không có khóa phần cứng thành bất khả xâm phạm khi cắm `RW` vào máy bẩn.
- **KHÔNG** tự thiết kế PCB/ASIC hay xây Smart USB-Ethernet (`CDC-NCM`/`RNDIS`) làm hướng sản phẩm chính trong `v4.0`.
- **KHÔNG** "làm sạch an toàn" cho file nhị phân thực thi bắt buộc chạy (`.exe`, `.msi`, `.dmg`, ELF, firmware) hoặc file nén đặt mật khẩu không thể quét (mặc định **fail-closed**: chặn/cách ly).
- **KHÔNG** giải quyết bài toán DLP (người dùng hợp pháp cố ý tuồn bí mật) hay lừa đảo ngữ nghĩa (URL phishing dạng chữ nằm trong PDF sạch).

### Acceptance Criteria
- **AC-1 (Direction A — Cross-OS Hardware RO Proof):** `usbat-cli selftest-ro` chứng minh lệnh ghi file và raw write thất bại ở tầng controller (`ERROR_WRITE_PROTECT` / `EROFS` / SCSI `0x07/0x27`) trên cả Windows Admin, Linux `root` và macOS; hash phân vùng đổi `0 byte`.
- **AC-2 (Direction B — Adversarial Pack 100%):** Bộ kiểm thử đỏ gồm PE/ELF/Mach-O đổi đuôi `.pdf`, `.lnk` gọi `cmd.exe`/`powershell.exe`/`msiexec.exe`, cặp binary ký số + DLL side-load (PlugX), `.docm`/`.xlsm` chứa VBA/DDE/External Template, PDF `/JavaScript` + `/OpenAction` + JPEG polyglot, `.desktop`/`.app`/`.command`, zip-bomb (`>20:1`), encrypted zip, và BiDi `U+202E` bị chặn/vô hiệu hóa **100%** ở Profile 1 (đầu ra PDF/A sạch + OCR, 0 macro/JS/active object) và tước sạch VBA/OLE/DDE/External Rel ở Profile 2.
- **AC-3 (Cross-OS Tamper-Evidence):** `usbat-cli verify --require-key <pubkey> --strict-no-extra` chạy native trên Windows, Linux và macOS trong `<200ms`, phát hiện 100% lỗi sửa 1 bit, xóa file, hoặc chèn thêm 1 file thừa (`.lnk`/ẩn) ngoài manifest.
- **AC-4 (BadUSB Bus Isolation tại Kiosk):** Cắm thiết bị composite HID+MSC (`03:*:*` + `08:*:*`) hoặc USB-NIC (`02:*:*`/`e0:*:*`) vào Cổng Đỏ của Kiosk → `USBGuard` + modprobe blacklist (`usbhid`/`cdc_ether`/`rndis_host`) từ chối 100% giao diện độc trước khi gắn driver; `0` phím được tiêm.
- **AC-5 (Thực dụng & Bền bỉ):** Clean USB `exFAT`/`FAT32` đọc/in nguyên bản trên Windows 11, Ubuntu 24.04, macOS và máy in USB; Kiosk `x86_64` xử lý 10 tài liệu (~50 trang) `<=90 giây`; rút nguồn đột ngột 20 lần không hỏng ảnh OS Read-Only (`SquashFS`/`dm-verity`).

### Trade-offs (So sánh Top 3 Phương án Khả thi trên Worst Plausible Case)

| Phương án | Giả định chịu tải lớn nhất (Load-Bearing Assumption) | Điều kiện sụp đổ đầu tiên (Fails First When...) | So sánh Kịch bản Xấu nhất Thực tế (Worst Plausible Case) | Chi phí rời bỏ (Cost to Abandon) |
| :--- | :--- | :--- | :--- | :--- |
| **Option 1 (Khuyến nghị): Risk-Tiered Hybrid** *(HW-RO `exFAT` + Offline Kiosk x86_64/Pi 5 + Local Dangerzone + Endpoint Guard — tổng hợp `cand-5`/`cand-4`/`cand-2`)* | Người dùng tách đúng 2 thanh USB (Xanh RO / Đỏ Bẩn) và tổ chức khóa cổng USB máy trạm để chặn đi vòng qua Kiosk. | Nhân viên vội cắm thẳng USB Đỏ vào máy trạm chưa khóa cổng USB (hoặc quên gạt nút RO nếu dùng công tắc cơ thay vì Admin Global RO); hoặc file Office editable (Profile 2) dính 0-day XML parser của MS Office. | **Kiểm soát được thiệt hại:** Trên máy quản lý có Endpoint Allowlist, USB Đỏ bị chặn cứng từ đầu; nếu dùng Admin Global RO, nhân viên không thể quên bật RO; Kiosk `x86_64` có KVM MicroVM + Read-Only OS + TPM 2.0 nhốt được cả 0-day FS kernel & 0-day parser mà không lây sang máy trạm. | **Rất thấp:** USB HW-RO và Mini-PC là phần cứng thương mại chuẩn (tái dùng việc khác bình thường); codebase Rust tiến hóa tuần tự từ `v3.0.0`. |
| **Option 2: Pure Cross-OS Software Vault** *(`cand-1` — `$0` HW, `.usbat` + `usbat-guard` + `JIT-RW` trên mọi máy trạm)* | **100% máy đích** đều phải cài sẵn `usbat-guard` đã ký số và áp chính sách chặn người dùng mở raw USB bằng Explorer/Finder. | USB mang đi cắm vào **bất kỳ máy không quản lý nào** (máy đối tác, tiệm in, laptop cá nhân không cài `usbat-guard`) hoặc cắm vào máy nhiễm Admin/ransomware. | **Sụp đổ hoàn toàn trên máy ngoài vòng kiểm soát:** Worm thả `.lnk` lên `exFAT` trên máy bẩn A → người dùng cắm vào máy đối tác B mở Explorer → **B bị chiếm quyền tức thì**; ransomware trên A xóa sạch toàn bộ `.usbat/` (mất 100% dữ liệu). Chưa kể OPEX đẩy gói 350–650 MB + cập nhật `.cvd` xuống mọi máy trạm, WSL2 hỏng trên Win10 cũ và `yara-x` JIT bị macOS Hardened Runtime bắn `SIGKILL`. | **Trung bình – Cao:** Tốn 14–18 tuần xây agent đa nền tảng + UI + đóng gói MSI/`.pkg`/`.deb` trước khi va tường vật lý ở kịch bản cắm máy ngoài. |
| **Option 3: Active Self-Defending Smart USB** *(`cand-3` — Linux SBC bỏ túi chuyển mạch GPIO `RO-MSC` / `CDC-NCM`)* | Máy cần nạp file (`INGEST`) cho phép kết nối USB Network Adapter (`CDC-NCM`/`RNDIS`), cấp đủ dòng điện đỉnh CDR (`700 mA–1.2 A`), và nhân Linux trên USB không bị xuyên thủng. | Cắm chế độ `INGEST` vào máy doanh nghiệp bật **GPO/NAC/802.1X/USBGuard chặn Rogue USB NIC**; hoặc cắm vào cổng **USB 2.0 500 mA** gây brown-out; hoặc gặp 0-day gadget kernel (`CVE-2026-31412`). | **Thảm họa Reverse BadUSB:** Nếu APT chiếm `root` trên thanh Smart USB (không có OTP Secure Boot + Secure Element), chính thiết bị bảo mật biến thành **BadUSB/HID vũ khí hóa ngược** và dùng khóa Ed25519 đánh cắp để ký hợp lệ cho mã độc! Kèm ma sát UX nặng (chờ boot 5–25s, cảnh báo TLS tự ký, hỏng lưu trữ nếu rút nóng). | **Rất cao:** Chôn nhiều tháng vào Custom Buildroot Linux, vỏ cơ khí/công tắc/siêu tụ, và quản trị firmware/CVE cho đội phần cứng tự chế. |

#### Extensibility Trace across 2nd OS / Variant (Kiểm chứng Biên Kiến Trúc)
Khi mở rộng từ biến thể #1 (**Windows NTFS `v3.0.0`**) sang biến thể #2 có thực (**macOS Apple Silicon + Thiết bị máy in/MFP nhúng**, và **Kiosk `x86_64` Mini-PC vs `ARM64` Pi 5**):
- **Cái gì PHẢI thay đổi:**
  1. `crates/usbat-core/src/backend/mod.rs`: Thay `drive_letter: char` thành `MountTarget` (`WindowsDrive(char)` | `UnixMount(PathBuf)`), và tách trait thành **capability-aware boundary** (phân biệt rõ `StorageTransport` phổ quát: `detect_hardware_ro()`, `format_exfat()`, `list_tree()`, `read/write` với `WindowsNtfsPolicy` riêng chỉ dùng cho `--profile legacy-win-ntfs`). **Tuyệt đối không giả vờ** macOS/Linux/máy in hỗ trợ cùng primitive ACL với Windows!
  2. `crates/usbat-core/src/manifest.rs`: Nâng `UsbManifest` (schema mới, giữ parser đọc tương thích ngược schema cũ) để hash **toàn bộ cây tệp dữ liệu** (`files_sha256`), bổ sung `fs_type` (`exfat`/`fat32`/`ntfs`), `ro_enforced: bool`, `cdr_tier` (`pixel-cdr`/`structural-ooxml`/`none`), `station_id`, và `quarantined_files[]`.
  3. Kiosk runtime (`x86_64` vs `ARM64` Pi 5): Do gói chính thức Dangerzone Linux hiện mới phát hành `x86_64` (còn `linux/aarch64` đang backlog `freedomofpress/dangerzone#1380`), biên gọi CDR phải trừu tượng hóa ở mức **Podman + gVisor container runner** (`dangerzone-cli` trên `x86_64` và gọi trực tiếp OCI `freedomofpress/dangerzone-image` bản `linux/arm64` trên Pi 5), đồng thời tách **Ingest MicroVM (KVM)** cho `x86_64` và **FUSE/bwrap namespace** cho Pi 5.
- **Cái gì GIỮ NGUYÊN (0% lãng phí từ `3.0.0`):** Lõi `ed25519-dalek` (`verify_strict`), `sha2`, `audit.rs` chuỗi băm JSONL, logic Pre-Flight Drive Safety Guard trong `safety.rs` (mở rộng nguồn dữ liệu sang `/sys/block` và `diskutil`), và toàn bộ `deploy/gpo-wdac/` cho Windows.
- **Chi phí trừu tượng hóa:** Chỉ mở đúng 2 đường nối hẹp có 2+ biến thể thật (`MountTarget`/RO sensor và `CdrRunner` subprocess). Không tạo plugin registry, không xây framework động — chi phí đọc/bảo trì thấp hơn hẳn việc fork repo riêng cho từng OS.

### Better Approaches (Thứ đánh bại Passive Software-Only USB)
- **Kết luận rõ ràng:** **Risk-Tiered Hybrid (Hardware-RO Controller + `exFAT` + Decoupled Offline CDR Sanitizer + Cross-OS Endpoint Allowlist)** đánh bại toàn diện mô hình Passive Software-Only USB (`v3.0.0` NTFS ACL và cả phương án nâng trần phần mềm `cand-1`).
- **Bằng chứng vận hành cụ thể:**
  1. Chặn **100% Direction A** trước Windows Admin/`SYSTEM`, Linux `root`, macOS và máy in ở tầng silicon (thứ phần mềm thuần có thể *phát hiện* nhưng **vĩnh viễn không thể ngăn chặn**).
  2. Đọc/in **Zero-Install** trên máy đối tác, tiệm in và thiết bị nhúng (nơi `cand-1` sụp đổ hoàn toàn cả 2 chiều).
  3. Cách ly vật lý hoàn toàn bus USB của máy trạm khỏi BadUSB HID/NIC và 0-day filesystem parser khi có Kiosk dùng chung.
- **Chi phí chuyển đổi:** Chỉ **75–100 USD** (cá nhân) hoặc **170–240 USD/trạm dùng chung** (tổ chức) + 2–3 tuần refactor `usbat-core`, tái sử dụng ~75% nền Rust sẵn có.

---

## 4. `ak-sowat` Product-Owner Priority Call

### 1. So what (Ý nghĩa chiến lược của bước ngoặt này)
`usb-antoan-v3` (`3.0.0`) đã hoàn thành xuất sắc vai trò chứng minh năng lực mật mã (`Ed25519` + chuỗi băm kiểm toán + GPO/WDAC), nhưng **trần kỹ thuật của mô hình "1 USB NTFS thuần phần mềm" đã chạm đỉnh tuyệt đối**. Nếu cố kéo mô hình đó sang Linux/macOS/máy in, sản phẩm sẽ rơi vào bẫy *security theater* (tạo cảm giác an toàn giả trong khi thực tế thủng hoàn toàn). Bước ngoặt sang `v4.0` biến dự án từ **"tool harden USB cho Windows"** thành **"hệ sinh thái Biên giới Truyền tệp An toàn Xuyên OS (Hardware-RO + Offline CDR + Ed25519 Provenance)"** — giải đúng 100% bài toán gốc của người dùng mà chi phí rẻ hơn >98% giải pháp kiosk thương mại.

### 2. Priority Correction (Chỉnh hướng ưu tiên thẳng mặt)
> **NGỪNG NGAY hai hướng đầu tư sai trọng tâm nhưng rất dễ sa đà:**
> 1. **KHÔNG tự thiết kế phần cứng / chế tạo Smart USB-Ethernet (`cand-3`, PCB/Buildroot/CDC-NCM):** Đây là hố đen kỹ thuật cho một đội phần mềm — vừa đụng tường GPO/NAC/USBGuard chặn Rogue NIC ở doanh nghiệp, vừa ăn rủi ro sụt áp 500 mA USB 2.0, vừa tự mở ra lỗ hổng *Reverse BadUSB* cực nguy hiểm ở nhân USB gadget (`CVE-2026-31412`).
> 2. **KHÔNG over-engineer thêm các mẹo NTFS ACL trên `v3.0.0`** (viết Windows Minifilter Driver, nhồi thêm SDDL phức tạp, hay đóng gói AV portable chạy ngay từ USB): Nút thắt thật sự **không nằm ở NTFS ACL**, mà nằm ở **Cross-OS Hardware-RO + CDR Sanitization + Endpoint USB Allowlist**. Mọi giờ lập trình đổ thêm vào NTFS ACL lúc này đều có biên lợi ích gần bằng 0 đối với bài toán Cross-OS.

### 3. Top 3 Ordered Next Steps (Thứ tự hành động tạo tác động cao nhất)

1. **Bước 1 (`v3.1` — Tuần 1–3 | Chi phí: 0 USD phần mềm + ~150 USD mua 2 USB mẫu): Refactor `usbat-core` Cross-OS + `exFAT` Hardware-RO Gate (`usbat-cli`)**
   - **Action:** Refactor `SystemBackend` (`drive_letter: char` → `MountTarget`), nâng `UsbManifest` hash toàn bộ dữ liệu + thêm `fs_type`/`ro_enforced`/`cdr_tier`, biên dịch native `usbat-cli` cho **Windows + Linux + macOS** với 3 lệnh cốt lõi: `selftest-ro` (thử ghi thật chống USB công tắc giả/SD adapter), `seal` (`exFAT`/`FAT32` + allowlist magic-byte chặn `.exe`/`.lnk`/macro trước khi xuất), và `verify --strict-no-extra`. Giữ nguyên NTFS ACL ở cờ `--profile legacy-win-ntfs`. Mua mẫu kiểm chứng thực tế 1× `Kanguru SS3` + 1× `IronKey Keypad 200` trên Win11/Ubuntu/macOS/máy in.
   - **Why now:** Nhỏ nhất, rẻ nhất, mở khóa ngay **100% Direction A xuyên OS** chỉ trong 2–3 tuần, phục vụ trực tiếp cho cả Tình huống A lẫn Tình huống B mà không dính rủi ro khóa phần cứng.
   - **Observable success signal:** `usbat-cli selftest-ro` đạt `PASS` và kịch bản tấn công ghi ở quyền Windows Admin / Linux `root` / macOS thay đổi đúng `0 byte`; `usbat-cli verify --strict-no-extra` phát hiện 100% file `.lnk` chèn thêm trong `<200ms` trên cả 3 OS.

2. **Bước 2 (`v3.2` — Tuần 4–5 | Chi phí: 0 USD): Cross-OS Endpoint Anti-Bypass Baseline + Local CDR Wrapper (`usbat-cli intake`)**
   - **Action:** Phát hành đồng bộ gói chống bypass cho 3 OS (nâng `deploy/gpo-wdac/` thêm chặn Preview Pane + USB Serial Allowlist; thêm `deploy/linux-usbguard/` chặn HID/NIC + `udev` mount `ro,noexec,nosuid,nodev`; thêm `deploy/macos/` dùng Santa + baseline quarantine/MDM) và thêm lệnh `usbat-cli intake` gọi subprocess **Dangerzone v0.10.0** (Profile 1 Pixel-CDR) + Structural OOXML Stripper (Profile 2 opt-in) + `YARA-X` cục bộ.
   - **Why now:** Hoàn thiện trọn gói **Tình huống A (Cá nhân/Di động)** ngay ở tuần 5 với 0 USD phần cứng thêm, đồng thời bịt sẵn tử huyệt số 1 (**Human Bypass**) trước khi đưa Kiosk vào tổ chức.
   - **Observable success signal:** Chạy tự động bộ `tests/adversarial-pack/` đạt **100%** chặn/vô hiệu hóa toàn bộ mẫu `.lnk`, DLL sideload, `.docm` VBA/DDE/external link, PDF `/JS`, `.desktop`, `.app`, zip-bomb, BiDi `U+202E` trên cả 3 OS; máy Linux chạy `USBGuard` từ chối 100% thiết bị giả lập HID/NIC.

3. **Bước 3 (`v4.0` — Tuần 6–10 | Chi phí Pilot: 170–240 USD / 1 trạm): Offline Sanitization Kiosk Appliance (`usbat-kiosk`)**
   - **Action:** Tái sử dụng 100% pipeline Rust ở Bước 1–2 đóng gói thành daemon `crates/usbat-kiosk` chạy trên ảnh Debian Read-Only (`SquashFS` + `dm-verity`, tắt mạng vật lý, `USBGuard` `via-port` + modprobe blacklist `usbhid`/`cdc_ether`/`rndis_host`, `ClamAV` + `YARA-X` + Dangerzone gVisor). **Ưu tiên triển khai chuẩn trên Mini-PC `x86_64` tân trang (~170–240 USD: 16 GB RAM, Intel VT-x Ingest MicroVM, TPM 2.0, gói Dangerzone `x86_64` chính thức)**; duy trì profile phụ cho **Raspberry Pi 5 8 GB** (gọi trực tiếp OCI `linux/arm64`) cho điểm cần nhỏ gọn/điện thấp. Kèm công cụ `usbat-admin-pack` ký Ed25519 gói cập nhật offline chống rollback.
   - **Why now:** Chỉ nên dựng Kiosk sau khi lõi Rust + CDR ở Bước 1–2 đã ổn định và nhu cầu tổ chức (Tình huống B) được xác nhận — tận dụng ~80% code sẵn có để cách ly hoàn toàn bus USB của máy trạm khỏi BadUSB và 0-day FS parser.
   - **Observable success signal:** Trạm Pilot air-gapped xử lý lô 10 file Office/PDF/ảnh (~50 trang, có cài bẫy malware) trong `<=90 giây`, chặn 100% BadUSB HID+MSC ở Cổng Đỏ, xuất Clean USB được `usbat-cli verify` xác nhận hợp lệ trên Win/Linux/macOS, và chịu được 20 lần rút điện đột ngột không lỗi OS.

### 4. Defer or Ignore (Các cạm bẫy hấp dẫn cần bỏ qua ngay lúc này)
- **Tự chế Smart USB-Ethernet (`cand-3`) / thiết kế PCB riêng / mua USB Armory Mk II:** Lãi bảo mật không bù nổi chi phí kỹ thuật, xung đột GPO/NAC và rủi ro Reverse BadUSB.
- **Viết lại Desktop GUI bóng bẩy đa nền tảng (`Tauri`/`egui`) sớm:** Đừng đốt 4–6 tuần làm UI trước khi `usbat-cli` và luồng Kiosk 3 bước chứng minh được tỷ lệ tuân thủ thực địa; chỉ làm GUI mỏng sau khi lõi ổn định.
- **Mua sắm OPSWAT MetaDefender Kiosk (10.000–30.000+ USD/trạm) ở giai đoạn kiểm chứng:** Chỉ cân nhắc nếu có yêu cầu kiểm toán pháp lý bắt buộc 30+ commercial AV engine hoặc Deep Commercial CDR giữ nguyên macro/công thức phức tạp.
- **Viết Windows Minifilter Driver / tinh chỉnh sâu thêm NTFS ACL trên `v3.0.0`:** Chi phí chứng chỉ ký kernel + bảo trì cực cao nhưng vô nghĩa trên Linux/macOS/máy in.
- **Xây tính năng "quét thông minh cho qua file `.exe`/archive đặt mật khẩu":** Tự đục thủng toàn bộ mô hình Zero-Propagation; giữ cứng nguyên tắc fail-closed.

### 5. 3 Câu Hỏi Chưa Ngã Ngũ Quyết Định Trực Tiếp Đường Đi `v4.0`

Trả lời 3 câu hỏi này trước khi khóa plan `ak-plan` — mỗi câu trả lời sẽ bẻ lái trực tiếp phạm vi xây dựng:

1. **Bối cảnh triển khai ưu tiên số 1 là gì — Cá nhân/Di động hay Tổ chức có kiểm soát máy trạm?**
   - *Tác động kiến trúc:* Nếu ưu tiên **Cá nhân/Di động** (Tình huống A) → dừng gọn ở **Bước 1 + Bước 2** (Hardware-RO `exFAT` Dual-Stick + Local Dangerzone), **không cần build Kiosk cố định**. Nếu ưu tiên **Tổ chức** (Tình huống B) → đi trọn **Bước 1 → 2 → 3** (Kiosk + Clean Fleet Endpoint Lock). Chỉ chọn hướng phần mềm `$0` (`cand-1`) nếu tổ chức bị khóa cứng ngân sách phần cứng = `0 USD` **VÀ** cam kết 100% không bao giờ cắm USB vào máy ngoài vòng quản trị.
2. **Tỷ lệ tài liệu chiều vào bắt buộc giữ nguyên khả năng chỉnh sửa (`.xlsx` công thức, `.docx` biên tập, mã nguồn/CAD) so với tài liệu chỉ cần đọc/in (`PDF/A`) là bao nhiêu?**
   - *Tác động kiến trúc:* Nếu `>=85%` chấp nhận `PDF/A` có OCR → **Dangerzone Pixel-CDR (Profile 1)** là vũ khí tối thượng diệt 0-day với chi phí `0 USD` bản quyền. Nếu `>50%` bắt buộc trao đổi file Office chỉnh sửa hai chiều liên tục → phải ưu tiên hoàn thiện **Profile 2 Structural OOXML Stripper + quy trình mở trong Disposable VM / Windows Sandbox** (và chấp nhận rõ rủi ro dư 0-day XML parser, hoặc đánh giá Deep CDR thương mại), vì ép Pixel-CDR 100% chắc chắn dẫn tới người dùng vượt rào.
3. **Ngân sách phần cứng thực tế là bao nhiêu, và hệ thống có bắt buộc tiếp nhận USB vật lý do bên thứ ba/người lạ mang tới không?**
   - *Tác động kiến trúc:* Nếu **bắt buộc nhận USB từ người lạ** (nguy cơ BadUSB HID/NIC) → **bắt buộc xây Trạm Kiosk vật lý tách bus USB** (chọn **x86_64 Mini-PC ~200 USD** cho văn phòng có VT-x + TPM 2.0, hoặc **Pi 5 8 GB ~180 USD** nếu cần mang theo), **cấm** cắm USB lạ vào laptop chạy Local Dangerzone. Về phía USB đi ra: ngân sách ~75 USD/người chọn `Kanguru SS3` (tự giác gạt nút RO), còn nếu cần chống quên gạt RO + chống lộ dữ liệu khi mất USB thì chốt **125–170 USD/người** cho `IronKey Keypad 200` / `Apricorn Aegis 3NX` (**Admin Global RO**).

---

### Handoff Brief (Sẵn sàng chuyển thẳng sang `ak-plan` / `ak-cook` sau khi chốt 3 câu hỏi trên)

```text
Objective: Tiến hóa usb-antoan-v3 (3.0.0) thành hệ sinh thái USB An Toàn v4.0 theo hướng Risk-Tiered Hybrid (Bước 1: usbat-core Cross-OS + exFAT Hardware-RO selftest/seal/verify; Bước 2: Endpoint Anti-Bypass 3 OS + Local Dangerzone/OOXML intake; Bước 3: Offline Sanitization Kiosk trên x86_64 Mini-PC ưu tiên / Pi 5 8 GB phụ).
Done means: AC-1 (Hardware RO 0-byte change trên Win Admin/Linux root/macOS), AC-2 (100% chặn/vô hiệu hóa adversarial pack), AC-3 (usbat-cli verify <200ms trên 3 OS), AC-4 (USBGuard + modprobe blacklist chặn BadUSB HID/NIC), AC-5 (đọc/in exFAT trên 3 OS + máy in, Kiosk <=90s/50 trang, sống sót 20 lần rút điện đột ngột).
Out of scope: Tự chế PCB/Smart USB-Ethernet (CDC-NCM/RNDIS), Windows Minifilter Driver/over-engineering NTFS ACL, làm sạch file thực thi (.exe/.dmg) hoặc archive có mật khẩu, Desktop GUI phức tạp trước khi khóa lõi CLI/Kiosk.
Constraints: Tuân thủ 5 định luật vật lý EVIDENCE_PACKET.md; 100% air-gapped; gọi ClamAV (GPLv2) & Dangerzone (AGPLv3) qua subprocess/IPC (không static-link vào repo Proprietary); Zero-Install chiều đọc; qua cổng scripts/docs_release_gate.py --strict với branding trung tính USBAnToan.
Stop and ask only if: 3 câu hỏi chưa ngã ngũ ở Mục 4.5 chưa được chốt bối cảnh triển khai, hoặc xuất hiện yêu cầu mở passthrough cho file thực thi/archive mã hóa làm phá vỡ ranh giới fail-closed.
```
