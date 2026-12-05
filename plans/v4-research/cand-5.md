# Candidate 5 (`cand-5`): Risk-Tiered Hybrid System — "Don't Force One Stick to Violate Physics"

> **Paradigm:** `ak-problem-solving` **Inversion Exercise + Simplification Cascade**
> **Thesis:** Mọi nỗ lực nhồi nhét vừa **miễn nhiễm ghi chéo OS (Direction A)** vừa **chống lây lan file 2 chiều chéo OS (Direction B)** vào *một chiếc USB thụ động duy nhất* đều thất bại vì vi phạm vật lý tầng block (`Block-Layer Sovereignty Law` + `Read-Write Paradox`). Giải pháp nhỏ nhất, rẻ nhất và tuân thủ vật lý 100% là **tách đôi vai trò vật lý theo chiều luồng dữ liệu** (1-Way Hardware-RO Outbound vs 2-Way Offline CDR Sanitizer Inbound) kết hợp **Cross-OS Endpoint Guard**, kế thừa trực tiếp codebase Rust `usb-antoan-v3`.

---

## 1. Brainstorm Contract

### Outcome (Kết quả mục tiêu)
Xây dựng hệ sinh thái **`USB An Toàn v4.0 Ecosystem`** giúp người dùng và tổ chức trao đổi tài liệu giữa các máy **Windows, Linux, macOS và thiết bị nhúng (máy in/máy chiếu)** đạt đồng thời:
1. **Direction A (USB Immunity):** USB sạch mang đi cắm vào máy đã nhiễm mã độc (Windows/Linux/macOS, kể cả quyền `Admin`/`root`) **không thể bị ghi đè, ẩn file, mã hóa ransomware hay cấy `.lnk`/malware**.
2. **Direction B (Zero Propagation):** Tài liệu thu về từ máy không tin cậy / máy khác OS trước khi chạm vào máy sạch phải được **vô hiệu hóa hoàn toàn payload** (`.exe`, `.lnk`, DLL side-loading, script, Office macro, PDF/ảnh 0-day, payload macOS/Linux) và **đóng dấu mật mã Ed25519**.

### Constraints (Ràng buộc cứng)
- **Tuân thủ 5 định luật nền tảng:** Không bao giờ dựa vào NTFS ACL cho kịch bản chéo OS; không đánh đồng mã hóa (`BitLocker`/AES-256) với chống virus; không giả định USB thụ động ở chế độ ghi (`RW`) có thể tự bảo vệ trước SCSI `WRITE(10)`.
- **Vận hành Air-Gapped / Offline-First:** Toàn bộ luồng seal, sanitize, CDR và verify chạy 100% offline, không phụ thuộc cloud.
- **Tương thích chéo OS thực tế:** Hỗ trợ Windows 10/11, Linux, macOS và máy in/máy chiếu chuẩn USB MSC (không đòi cài driver lạ trên máy khách/máy in).
- **Kế thừa `usb-antoan-v3`:** Tái sử dụng trực tiếp Rust core (`Ed25519 Signed Manifest`, `Auto-Verify`, `deploy/gpo-wdac/`), không đập bỏ công sức đã làm ở `v3.0`.
- **Chi phí thực tế:** Triển khai được cho cá nhân (~$35–$85) lẫn nhóm/văn phòng (~$100–$115 cho 1 trạm sanitizer dùng chung, giảm >98% chi phí so với kiosk thương mại như OPSWAT).

### Non-Goals (Không ôm đồm)
- **Không giải quyết DLP / chống rò rỉ dữ liệu nội bộ** (người dùng hợp pháp cố tình copy bí mật ra ngoài).
- **Không chặn social engineering ở tầng ngữ nghĩa** (ví dụ: đường link lừa đảo dạng text in trong file PDF đã được render lại thành pixel sạch).
- **Không kiểm tra được file nén mã hóa mật khẩu (encrypted ZIP/7z)** nếu người dùng không cung cấp mật khẩu giải nén tại trạm Sanitizer (mặc định phải **chặn/cách ly**).
- **Không tự chế tạo phần cứng ASIC/firmware USB từ đầu** (dùng phần cứng Hardware-RO đã kiểm chứng trên thị trường).

### Acceptance Criteria (Tiêu chí nghiệm thu đo đếm được)
1. **AC-1 (Direction A — Cross-OS Hardware RO Proof):** `usbat-cli selftest-ro` chứng minh ghi vào GREEN stick khi gạt `RO` thất bại ở tầng controller (`ERROR_WRITE_PROTECT` / `EROFS`) trên cả Windows Admin, Linux `root` và macOS.
2. **AC-2 (Direction B — Adversarial Fixture Suite):** Trạm `usbat-sanitizer` chặn/vô hiệu hóa 100% bộ mẫu kiểm thử đỏ gồm: `.lnk` gọi `cmd.exe`/`powershell.exe`/`msiexec.exe`, thư mục ẩn + cặp binary ký số/DLL side-load, `.docm`/`.xlsm` chứa VBA + external template link, PE/ELF đổi đuôi thành `.pdf`, `.desktop`/`.app`/`.command`, zip-bomb, và file `.txt` chứa BiDi Trojan Source.
3. **AC-3 (Cryptographic Chain of Custody):** `usbat-cli verify --require-key <pubkey> --strict-no-extra` chạy native trên Windows, Linux và macOS; phát hiện 100% trường hợp thiếu file, sửa 1 byte, hoặc xuất hiện thêm 1 file lạ ngoài manifest.
4. **AC-4 (BadUSB Bus Protection on Mode 2A):** Trạm Raspberry Pi 5 với `USBGuard` từ chối enumerate thiết bị USB khai báo class HID (`03:*:*`) hoặc CDC/RNDIS (`02:*:*`, `e0:*:*`), chỉ cho phép MSC đơn LUN (`08:*:*`).
5. **AC-5 (Usability & Printer Compatibility):** GREEN stick định dạng `exFAT` (hoặc `FAT32` profile) đọc/in bình thường trên Windows, Linux, macOS và máy in văn phòng không cần cài thêm phần mềm; thời gian sanitize 5 tài liệu Office/PDF tiêu chuẩn <45 giây.

### Trade-offs & Inversion Analysis (Vì sao MỌI giải pháp đơn cơ chế đều gãy một nửa mục tiêu)

Áp dụng **Inversion Exercise**: thay vì hỏi *"Làm sao để 1 chiếc USB thụ động vừa ghi được mọi nơi vừa không dính virus?"*, hãy lật ngược câu hỏi: *"Đâu là giới hạn vật lý khiến mỗi cơ chế đơn lẻ sụp đổ?"*

| Cách tiếp cận đơn cơ chế | Giả định chịu tải lớn nhất (Load-Bearing Assumption) | Điều kiện sụp đổ đầu tiên (Fails First) | Case 1: Văn phòng Air-Gapped (Win/Linux/Mac + Máy in) | Case 2: Kỹ sư hiện trường đi khách hàng (2 chiều, `.docx`/`.xlsx`) |
| :--- | :--- | :--- | :--- | :--- |
| **1. Passive Software-Only** *(như `v3.0` NTFS ACLs)* | Mọi máy đều là Windows Standard User tuân thủ NTFS DACL và chỉ bị đánh vào thư mục Root. | Cắm vào Linux (`ntfs3`/`ntfs-3g`), macOS, WinPE, Windows Admin (gãy Direction A); hoặc worm thả `.lnk`/macro `.docm` vào `DATA_*` (gãy Direction B). | Gãy ngay khi cắm sang Linux/macOS hoặc máy in (không đọc NTFS / bỏ qua ACL). | Gãy hoàn toàn cả 2 chiều trên máy khách không tin cậy. |
| **2. Hardware RO Switch Alone** *(Kanguru SS3 / IronKey Keypad 200)* | Luồng công việc chỉ cần truyền 1 chiều từ máy sạch đi. | Ngay khi cần nhận file từ máy ngoài (2 chiều): phải gạt sang `RW` → máy nhiễm độc chiếm quyền `WRITE(10)` ngay lập tức; và không làm sạch được macro/PDF 0-day bên trong file nhận về. | Tuyệt đối an toàn cho chiều đi (in ấn/trình chiếu), **bó tay** chiều nhận file về. | Không dùng được cho chiều nhận file về máy sạch nếu không có bước CDR. |
| **3. Smart USB-Ethernet Gadget** *(Pi `rpi-usb-gadget`, USB Armory MK II)* | Mọi máy đích đều cho phép tạo network interface mới (`RNDIS`/`CDC-ECM`), mở web/SFTP và chấp nhận trễ boot 15–25s. | Gặp máy công ty/tổ chức đặc thù chặn USB NIC qua GPO/`USBGuard`, macOS/Windows hỏi driver/firewall, hoặc máy in/máy chiếu chỉ hỗ trợ USB MSC. | **Chết ngay trên máy in/máy chiếu** và máy trạm khóa USB NIC. | Ma sát UX rất cao (chờ boot Linux, cấu hình IP/trình duyệt trên máy khách lạ). |
| **4. Pure Stationary Kiosk** *(OPSWAT Kiosk / CIRCLean cố định)* | Mọi luồng file đều đi qua phòng/cổng đặt Kiosk trước khi tới tay người dùng. | Người dùng di chuyển ngoài hiện trường (khách hàng, tiệm in, công tác) không có Kiosk bên cạnh → buộc phải cắm thẳng USB bẩn vào laptop. | Rất mạnh tại văn phòng (nhưng OPSWAT cực đắt: $10k–$30k+/năm). | **Vô dụng hoàn toàn** ngoài hiện trường. |
| **5. Paradigm 5: Risk-Tiered Hybrid (`USB An Toàn v4.0`)** *(Đề xuất)* | Người dùng tuân thủ phân tách 2 thanh USB màu (GREEN RO / RED Dirty) và đi qua cổng Mode 2 cho chiều vào (có Mode 3 làm lưới đỡ). | Người dùng chịu áp lực deadline cố tình bỏ qua Mode 2 trên thiết bị chưa bật Mode 3 chặn USB lạ; hoặc yêu cầu file sửa được (Tier 2 Structural CDR) gặp 0-day parser OOXML. | **Đạt 100% Direction A** (GREEN RO + exFAT chạy mọi OS/máy in) + **Mode 2A Pi 5 Air-Gap** (~$115) chặn cả BadUSB & 0-day. | **Hoạt động thực tế ngoài hiện trường:** GREEN RO cho chiều ra + RED + Mode 2B (Dangerzone v0.10.0 local) cho chiều vào. |

### Better Approaches (Bằng chứng vượt trội của Hướng Lai ghép)
- **Simplification Cascade:** Một khi chấp nhận quy tắc vật lý **"Thanh USB mang vào máy sạch (GREEN) không bao giờ được bật `RW` trên máy không tin cậy"**, ta loại bỏ đồng thời 4 nguồn phức tạp vô ích:
  1. Bỏ ảo tưởng bảo vệ chéo OS bằng NTFS ACL (chuyển sang `exFAT` phổ quát + Hardware RO).
  2. Bỏ driver mạng ảo `RNDIS`/`CDC-ECM` gây gãy tương thích máy in và bị GPO/USBGuard chặn.
  3. Bỏ ảo tưởng chạy phần mềm diệt virus từ chính chiếc USB đang cắm trên máy đã nhiễm độc.
  4. Dùng **chung một engine Rust (`usbat-core` + `usbat-sanitizer`)** cho cả trạm Pi 5 cố định (Mode 2A) lẫn laptop di động (Mode 2B), giữ chi phí chuyển đổi từ `v3.0` rất thấp (tái sử dụng toàn bộ Ed25519 manifest & Windows GPO/WDAC).

---

## 2. Architecture & Cross-OS Data Flow (1-Way & 2-Way)

### Tổng quan 3 Mode + Quy ước 2 thanh USB vật lý

| Tài sản vật lý | Vai trò duy nhất | Phần cứng & Filesystem | Bất biến an ninh (Security Invariant) |
| :--- | :--- | :--- | :--- |
| **GREEN Stick** *(Outbound / Verified Clean)* | Mang dữ liệu **từ Máy Sạch / Trạm Sanitizer → Bất kỳ OS / Máy in nào** | **Hardware Write-Protect cấp Controller** (`Kanguru SS3/FlashBlu30` hoặc `IronKey Keypad 200` / `Aegis 3NX` bật Read-Only) + **`exFAT`** (hoặc `FAT32` cho máy in cũ) + `usbat-manifest.json/.sig` | **CHỈ được gạt `RW`** trên Máy Sạch hoặc cổng `OUT` của Mode 2A. **BẮT BUỘC ở trạng thái `RO`** trước khi cắm vào bất kỳ máy ngoài/máy in nào. |
| **RED Stick** *(Untrusted Courier)* | Thanh USB dùng để **thu thập file từ máy lạ / máy khác OS** | USB `exFAT` phổ thông ($5–$10), dán nhãn đỏ nổi bật | **Mặc định là độc hại (Hostile by Default).** TUYỆT ĐỐI KHÔNG cắm trực tiếp vào hệ điều hành của Máy Sạch. Chỉ cắm vào cổng `IN` của Mode 2. |

---

### Mode 1: 1-Way Outbound (`Clean Machine → Untrusted Windows / Linux / macOS / Printer`)

```text
[Clean Machine (Win/Linux/macOS)]
   │ 1. Gạt GREEN stick -> RW
   │ 2. Copy tài liệu + chạy `usbat-cli seal <mount>`
   │    (Check allowlist -> SHA-256 -> ký Ed25519 manifest)
   │ 3. Eject -> GẠT VẬT LÝ SANG [RO] (Controller ASIC Lock)
   ▼
[GREEN Hardware-RO Stick (exFAT + Signed Manifest)]
   │ 4. Cắm vào máy đích (Windows Admin / Linux root / macOS / Máy in)
   │    -> Mọi lệnh SCSI WRITE(10)/WRITE(16) bị controller từ chối
   │       (Sense Key 0x07 DATA PROTECT). Zero driver, zero GPO conflict.
   ▼
[Quay về Clean Machine (nếu cần đối soát)]
   └─► `usbat-cli verify <mount> --strict-no-extra`
       (Chứng minh 0 byte thay đổi; bắt ngay lỗi nếu người dùng quên gạt RO!)
```

### Mode 2: 2-Way Cross-OS Intake (`Untrusted / Mixed OS → Clean Machine`)

Chạy cùng một lõi Rust **`crates/usbat-sanitizer`** với 2 hình thái triển khai để phủ kín cả văn phòng lẫn người dùng di động:

#### Biến thể 2A (Văn phòng / Air-Gapped — Mức đảm bảo cao nhất): Trạm Pi 5 Sanitizer (~$100–$115)
- Phần cứng: **Raspberry Pi 5 (4GB)** + OS Linux **Read-Only** (squashfs/overlayfs, tắt hoàn toàn Wi-Fi/Bluetooth/Ethernet, cảm hứng từ CIRCL CIRCLean) + 2 dây nối USB phân màu `IN (RED)` và `OUT (GREEN)` + LED/còi báo trạng thái.
- **Đặc tính quyết định:** Thanh RED **không bao giờ chạm vào bus USB của Máy Sạch** (cách ly vật lý hoàn toàn chống BadUSB & lỗi kernel USB).

#### Biến thể 2B (Di động / Hiện trường — $0 phần cứng thêm): Local Sandbox Sanitizer
- Phần mềm: `usbat-sanitizer --local` chạy trên Windows/Linux/macOS sử dụng **Dangerzone v0.10.0** (gVisor sandbox, đã bỏ yêu cầu Docker Desktop trên Win/Mac) + bộ lọc Rust OOXML/allowlist + ClamAV/YARA trong rootless container/Micro-VM.
- **Ràng buộc trung thực:** Không thay thế được cách ly phần cứng của 2A trước BadUSB HID/kernel exploit vì thanh RED vẫn cắm vào cổng USB của laptop; chỉ dùng với RED stick của chính mình (không cắm USB không rõ nguồn gốc của người lạ) và luôn kết hợp Mode 3 Endpoint Guard.

#### Pipeline 5 tầng bên trong `usbat-sanitizer` (Tách quyền nghiêm ngặt — Privilege Separation)

```text
[Untrusted Host: Win/Linux/macOS] ──(RW)──► [RED Dirty Stick (exFAT)]
                                                    │
                  ┌─────────────────────────────────▼─────────────────────────────────┐
                  │         MODE 2: `usbat-sanitizer` (Pi 5 RO OS hoặc Local)         │
                  │                                                                   │
                  │ [Stage 1: Bus & Mount Gate]                                       │
                  │  • USBGuard: CHỈ cho MSC (08:*:*), 1 LUN; BLOCK HID (03) & NIC    │
                  │  • Mount read-only: ro,noexec,nosuid,nodev; TẮT mọi thumbnailer   │
                  │                                                                   │
                  │ [Stage 2: Allowlist & Structural Hygiene (Rust, Non-Root)]        │
                  │  • Hard-Drop: .lnk .url .exe .dll .msi .ps1 .vbs .js .wsf .hta    │
                  │    .app .dmg .pkg .command .desktop .sh .elf .so autorun.inf      │
                  │  • Magic-Byte Check (chặn PE/ELF/LNK giả đuôi .pdf/.jpg)          │
                  │  • Archive Sandbox: giải nén giới hạn độ sâu/tỷ lệ (chống bomb),  │
                  │    từ chối archive mã hóa mật khẩu (không quét được -> log cảnh báo)│
                  │                                                                   │
                  │ [Stage 3: Offline Static Detection (Defense-in-Depth)]            │
                  │  • ClamAV (DB cập nhật offline qua GREEN stick có chữ ký) + YARA  │
                  │    (bắt USB worm, LOLBin .lnk, VBA stomping, polyglot PDF)        │
                  │                                                                   │
                  │ [Stage 4: Risk-Tiered CDR (Inside gVisor / Unprivileged Sandbox)] │
                  │  • TIER 1 (Mặc định - An toàn tối đa): Dangerzone v0.10.0         │
                  │    PDF/Office/Ảnh -> raw RGB pixels -> dựng lại PDF/A có OCR      │
                  │    (hoặc re-encode PNG/JPEG sạch metadata/EXIF/polyglot).         │
                  │  • TIER 2 (Opt-in - Cần sửa file Office): Structural OOXML CDR    │
                  │    Legacy .doc/.xls/.ppt -> LibreOffice sandbox -> .docx/.xlsx -> │
                  │    giải nén XML, XÓA vbaProject.bin, activeX/, embeddings/, DDE,  │
                  │    External Relationships (template injection), XLM4 macrosheets. │
                  │  • TIER 3 (Text/Code): chuẩn hóa UTF-8, xóa BiDi Trojan Source.   │
                  │                                                                   │
                  │ [Stage 5: Privilege-Separated Signer (Outside Sandbox)]           │
                  │  • Tiến trình Rust tối giản đọc output sạch, kiểm tra định dạng   │
                  │    độc lập, ký Ed25519 `usbat-manifest.json/.sig` (ghi rõ         │
                  │    `cdr_tier` từng file) + tạo `SANITIZE_REPORT.txt`.             │
                  └─────────────────────────────────┬─────────────────────────────────┘
                                                    ▼
              [GREEN Stick (gạt RW tại cổng OUT -> nhận file sạch -> gạt lại RO)]
                                                    │
                                                    ▼
              [Clean Machine (Win/Linux/macOS) + Mode 3 Baseline + `usbat-cli verify`]
```

### Mode 3: Cross-OS Endpoint Guard Baseline (`deploy/cross-os-baseline/` + `usbat-cli v4`)

Lưới bảo vệ tầng máy trạm (giảm thiệt hại khi con người bỏ qua quy trình):
- **Windows (Kế thừa & mở rộng `deploy/gpo-wdac/` từ `v3.0`):** GPO chặn AutoPlay/Preview Pane trên removable media + WDAC/AppLocker cấm chạy binary/script từ ổ rời + Defender ASR chặn process chưa ký từ USB (`b2b3f03d-...`) và chặn Office macro gọi Win32/child process.
- **Linux (`deploy/linux/`):** Cấu hình mẫu `USBGuard` (allow-list VID/PID/Serial các GREEN stick của tổ chức, chặn HID/NIC BadUSB, tùy chọn chặn MSC lạ trên máy trọng yếu) + rule `udev`/`udisks2` ép mount `noexec,nosuid,nodev` + tắt GNOME Tracker/Tumbler thumbnailer cho removable mounts.
- **macOS (`deploy/macos/`):** Thừa nhận rõ giới hạn của macOS native MDM từ Big Sur không khóa chi tiết USB storage → cung cấp baseline thực dụng: **Santa** (binary authorization chặn thực thi từ `/Volumes/*`), **BlockBlock** (giám sát persistence), hướng dẫn **Defender for Endpoint Device Control / Jamf Protect** cho doanh nghiệp, quy tắc không mở QuickLook trên ổ lạ và bắt buộc kiểm `com.apple.quarantine`.
- **Cross-OS Verification Gate (`usbat-cli verify`):** 1 codebase Rust biên dịch native cho Windows (`x86_64`), Linux (`x86_64`/`aarch64` musl) và macOS (`arm64`/`x86_64`). Kiểm tra chữ ký Ed25519 theo public key của trạm Sanitizer, khớp SHA-256 từng file, **cấm mọi file thừa ngoài manifest (`--strict-no-extra`)**, và kiểm tra chính sách `cdr_tier`.

---

## 3. Matrix vs All Attack Vectors (Direction A & B across Windows / Linux / macOS)

> **Ký hiệu:** `BLOCKED (HW/Math)` = chặn cứng bằng vật lý phần cứng hoặc tái cấu trúc pixel; `BLOCKED (Policy/SW)` = chặn bằng allowlist/kernel/endpoint control; `MITIGATED` = giảm mạnh rủi ro nhưng còn rủi ro dư (nêu rõ).

| # | Vector tấn công (2024–2026) | Hướng | Windows | Linux | macOS | Cơ chế chặn trong `v4.0` & Rủi ro dư trung thực |
| :-: | :--- | :-: | :--- | :--- | :--- | :--- |
| 1 | **USB Shortcut Worm** *(Raspberry Robin, 2026 crypto-stealing `.lnk`)* ghi đè/ẩn file trên USB | **A** | `BLOCKED (HW)` | `BLOCKED (HW)` | `BLOCKED (HW)` | GREEN stick ở chế độ `RO` cấp controller từ chối mọi `WRITE(10)`. Nếu lỡ quên gạt `RO`, `usbat-cli verify` phát hiện file thừa ngay khi về máy sạch. |
| 2 | **Windows Admin / Linux `root` / Ransomware** mã hóa toàn ổ hoặc phá NTFS ACL | **A** | `BLOCKED (HW)` | `BLOCKED (HW)` | `BLOCKED (HW)` | Không phụ thuộc NTFS ACL hay quyền OS. Controller ASIC từ chối ghi bất kể quyền `SYSTEM`/`root` hay driver `ntfs3`. |
| 3 | **Máy in / thiết bị nhúng** tự tạo file rác hoặc bị cấy firmware ghi lén vào USB | **A** | `BLOCKED (HW)` | `BLOCKED (HW)` | `BLOCKED (HW)` | GREEN stick `exFAT`/`FAT32` + Hardware RO: máy in chỉ đọc được, không ghi được. |
| 4 | **Thực thi `.exe`, `.msi`, `.ps1`, `.vbs`, `.wsf`, `.hta`, `.bat`** mang từ máy lạ | **B** | `BLOCKED (SW)` | `BLOCKED (SW)` | `BLOCKED (SW)` | Stage 2 Mode 2 hard-drop theo allowlist + magic-byte (PE/script). Mode 3 Windows WDAC/ASR chặn thêm nếu người dùng bỏ qua Mode 2. |
| 5 | **`.lnk` gọi LOLBins** (`cmd.exe`, `powershell.exe`, `msiexec.exe`) trên USB thu về | **B** | `BLOCKED (SW)` | `BLOCKED (SW)` | `BLOCKED (SW)` | Stage 2 xóa tuyệt đối `.lnk`/`.url`/`.scf` và không bao giờ giữ thuộc tính hidden/system của cây thư mục gốc. |
| 6 | **PlugX / Sogu Hidden Folder + Signed Binary DLL Side-Loading** | **B** | `BLOCKED (SW)` | `BLOCKED (SW)` | `BLOCKED (SW)` | Cả file `.exe` đã ký số lẫn `.dll` đi kèm đều bị Stage 2 loại bỏ hoàn toàn (không nằm trong allowlist tài liệu); thư mục ẩn bị bỏ qua/làm phẳng. |
| 7 | **Office Macros (`.docm`/`.xlsm`, VBA, XLM4, DDE, Remote Template Injection)** | **B** | `BLOCKED (Math/SW)` | `BLOCKED (Math/SW)` | `BLOCKED (Math/SW)` | **Tier 1 (Dangerzone Pixel-CDR):** hủy diệt 100% ở mức toán học. **Tier 2 (Structural OOXML CDR):** xóa `vbaProject.bin`, `activeX`, DDE, `External Relationships` + Mode 3 ASR chặn macro. |
| 8 | **PDF / Image Parser 0-Day & Polyglot & Thumbnailer Parser Exploit** | **B** | `BLOCKED (Math)` *(Tier 1)* | `BLOCKED (Math)` *(Tier 1)* | `BLOCKED (Math)` *(Tier 1)* | Dangerzone v0.10.0 render trong gVisor → raw RGB pixels → tái tạo PDF/A & ảnh sạch; Mode 2A tắt hoàn toàn thumbnailer khi mount RED stick. *(Lưu ý: Tier 2 OOXML editable vẫn còn rủi ro dư nếu có 0-day parser XML của Word/Excel).* |
| 9 | **macOS Payloads (`.app`, `.command`, `.dmg`, `.pkg`, Gatekeeper/TCC bypass carriers)** | **B** | `BLOCKED (SW)` | `BLOCKED (SW)` | `BLOCKED (SW)` | Stage 2 chặn toàn bộ Mach-O, `.app` bundle, `.command`, `.dmg`, `.pkg` theo magic-byte + allowlist; Mode 3 macOS dùng Santa + quarantine. |
| 10 | **Linux Payloads (ELF, `.so`, `.desktop`, `.sh`, symlink escape)** | **B** | `BLOCKED (SW)` | `BLOCKED (SW)` | `BLOCKED (SW)` | Stage 2 chặn ELF/script/`.desktop` và từ chối symlink trỏ ra ngoài gốc mount; Mode 3 Linux mount `noexec,nosuid,nodev`. |
| 11 | **BadUSB / Composite HID (Rubber Ducky) & Rogue USB-Ethernet** | **B** | `BLOCKED` *(2A)* / `MITIGATED` *(2B)* | `BLOCKED` *(2A & 3)* | `BLOCKED` *(2A)* / **Rủi ro dư** *(2B)* | **Mode 2A (Pi 5):** `USBGuard` khóa cứng chỉ cho MSC (`08:*:*`), chặn hoàn toàn HID/NIC và cách ly khỏi Máy Sạch. **Mode 2B (Mobile):** laptop Windows/macOS không có `USBGuard` vẫn dính rủi ro nếu cắm USB không rõ nguồn gốc của người lạ! |
| 12 | **Archive mã hóa mật khẩu / Phishing link trong văn bản sạch** | **B** | `BLOCKED` *(Archive)* / **Rủi ro dư** *(Phishing)* | `BLOCKED` *(Archive)* / **Rủi ro dư** *(Phishing)* | `BLOCKED` *(Archive)* / **Rủi ro dư** *(Phishing)* | Archive có mật khẩu bị từ chối mặc định tại Stage 2 (fail-closed). Nội dung lừa đảo tầng ngữ nghĩa nằm ngoài phạm vi kỹ thuật CDR. |

---

## 4. Load-Bearing Assumptions & Worst-Case Failure Path

Phân tích trung thực không "security theater" — chỉ rõ 5 giả định chịu tải và đường sụp đổ tệ nhất khả dĩ:

### LBA-1: Kỷ luật vận hành của con người (Điểm gãy số 1 trong thực tế)
- **Giả định:** Người dùng (a) luôn gạt GREEN stick sang `RO` trước khi cắm vào máy ngoài, và (b) luôn đưa RED stick qua Mode 2 trước khi mở trên Máy Sạch.
- **Worst-Plausible-Case Failure Path 1A ("Áp lực deadline bỏ qua Mode 2"):** Sếp giục gửi báo cáo gấp → nhân viên cắm thẳng RED stick từ máy khách vào laptop sạch macOS/Windows để mở file `.docx`/`.pdf` ngay.
  - *Hệ quả thực tế:* Trên máy Linux/Windows đã cài chặt Mode 3 (`USBGuard` allow-list VID/PID hoặc GPO chặn ổ lạ + WDAC/ASR), thao tác bị chặn hoặc vô hiệu hóa thực thi binary/macro. Nhưng trên **macOS chưa có MDM/Device Control** hoặc khi mở file PDF 0-day trực tiếp trong Preview/Acrobat, máy sạch vẫn có thể bị khai thác.
  - *Giảm thiểu bắt buộc:* Thiết kế UX Mode 2A "cắm là chạy, <30 giây, không cần click" để chi phí tuân thủ thấp hơn chi phí lách; trên máy trọng yếu, ép Mode 3 khóa cứng chỉ cho phép đọc USB đã ký bởi Sanitizer.
- **Worst-Plausible-Case Failure Path 1B ("Quên gạt nút RO trên GREEN stick"):** Sau khi `usbat-cli seal` xong trên Máy Sạch, người dùng quên gạt công tắc sang `RO` rồi đem ra tiệm in nhiễm Raspberry Robin → worm ghi đè `.lnk` vào GREEN stick.
  - *Lưới đỡ kỹ thuật:* Khi quay về Máy Sạch, `usbat-cli verify --strict-no-extra` lập tức báo động phát hiện file thừa / sai hash (chặn lây ngược). Với nhân sự rủi ro cao, dùng thanh **Hardware PIN-pad có chế độ Admin Global Read-Only / tự khóa RO khi rút** (Kingston IronKey Keypad 200 / Apricorn Aegis 3NX) để lỗi con người rơi về trạng thái **fail-closed (`RO`)** thay vì fail-open (`RW`).

### LBA-2: Độ chân thực của công tắc Write-Protect phần cứng
- **Giả định:** Công tắc `RO` của GREEN stick được thực thi bởi **ASIC của controller USB**, không phải công tắc cơ học báo hiệu qua phần mềm (như lẫy khóa trên thẻ nhớ SD + đầu đọc rẻ tiền vốn dễ bị driver/malware bỏ qua!).
- **Worst-Plausible-Case Failure Path 2:** Mua nhầm USB "write-protect" giả hoặc dùng đầu đọc thẻ SD lẫy cơ → malware quyền Admin/Linux `root` ghi xuyên qua khóa, làm Direction A sụp đổ trong im lặng.
- **Giảm thiểu bắt buộc:** Chỉ mua phần cứng đã xác minh (Kanguru SS3/FlashBlu30, IronKey Keypad 200, Aegis 3NX) và **bắt buộc chạy `usbat-cli selftest-ro`** (thử ghi file + raw sector khi bật RO) trong bước nghiệm thu từng chiếc USB trước khi phát hành.

### LBA-3: Xung đột giữa File Office cần sửa được (Editable) và Pixel-CDR
- **Giả định:** Phần lớn tài liệu trao đổi (báo cáo, công văn, slide, ảnh) chấp nhận đầu ra PDF/A sạch từ Tier 1 Pixel-CDR; chỉ một phần nhỏ cần giữ định dạng sửa được (`.xlsx` có công thức, `.docx` cần biên tập tiếp).
- **Worst-Plausible-Case Failure Path 3:** Nếu áp cứng 100% Pixel-CDR → người dùng kế toán/kỹ thuật không sửa được bảng tính Excel → họ chắc chắn bỏ hệ thống! Ngược lại, nếu mở rộng Tier 2 (Structural OOXML CDR) quá dễ dãi → dù đã xóa sạch macro/OLE/DDE/external link, một **0-day trong bộ parser XML/font của Microsoft Office** vẫn có khả năng lọt qua.
- **Giảm thiểu bắt buộc:** Phân tầng rõ ràng trong manifest (`cdr_tier=pixel-cdr` mặc định vs `cdr_tier=structural-cdr` opt-in có kiểm soát); file nhị phân cũ `.doc`/`.xls`/`.ppt` **không bao giờ** đi thẳng — luôn ép chuyển đổi sang `.docx`/`.xlsx`/`.pptx` trong sandbox LibreOffice rồi mới chạy bộ lột OOXML; máy sạch bật Protected View + Defender ASR.

### LBA-4: Bề mặt tấn công USB Bus trên Mode 2B (Mobile Sanitizer)
- **Giả định:** Người dùng di động dùng Mode 2B chỉ cắm RED stick của chính mình (hoặc thiết bị đã kiểm soát), không cắm USB nhặt được / USB của người lạ.
- **Worst-Plausible-Case Failure Path 4:** Đối phương đưa thanh BadUSB (Rubber Ducky giả dạng USB thường) cho kỹ sư hiện trường cắm vào laptop macOS/Windows chạy Mode 2B → giao diện HID gõ phím tiêm lệnh chiếm quyền trước khi `usbat-sanitizer` kịp khởi chạy.
- **Giảm thiểu bắt buộc:** Quy tắc cứng: **USB của bên thứ ba chưa rõ nguồn gốc CHỈ được cắm vào Mode 2A (Pi 5 có `USBGuard` MSC-only)**, không cắm vào laptop chạy Mode 2B. (Lưu ý trung thực: "USB data blocker" $10 ngoài thị trường chỉ cắt chân D+/D- để sạc điện, không lọc được HID vs MSC — chỉ có lớp host Linux + `USBGuard` mới lọc được USB interface class.)

### LBA-5: Rủi ro bị xâm nhập ngược chính Trạm Sanitizer (Mode 2A) & Trễ cập nhật AV
- **Giả định:** Sandbox gVisor + phân tách tiến trình ký ngăn mã độc trong file đầu vào leo thang lên hệ điều hành Pi 5 và đánh cắp khóa ký Ed25519.
- **Worst-Plausible-Case Failure Path 5:** Chuỗi 0-day (parser PDF/LibreOffice + thoát gVisor) chiếm quyền trong container CDR. Nếu tiến trình CDR nắm giữ trực tiếp khóa ký Ed25519 hoặc ghi thẳng vào cổng `OUT`, kẻ tấn công có thể ký giả malware lên GREEN stick.
- **Giảm thiểu bắt buộc:**
  1. **Privilege Separation:** Container CDR không có mạng, không thấy khóa Ed25519, không được mount ổ `OUT`; chỉ xuất raw pixels / file đã tái tạo qua pipe/tmpfs tạm sang tiến trình Rust Signer tối giản kiểm chứng lại cấu trúc định dạng rồi mới ký.
  2. **OS Read-Only & Ephemeral:** Hệ điều hành Pi 5 chạy Read-Only (mọi tiến trình chuyển đổi chạy trong RAM `tmpfs`, tự xóa sau mỗi phiên, reboot là sạch tinh), kiểm chứng hash SD định kỳ.
  3. **Không phụ thuộc vào ClamAV mới nhất:** CDR mới là tuyến chặn chính của Direction B; ClamAV/YARA chỉ là tuyến phòng thủ cộng thêm (cập nhật offline định kỳ qua GREEN stick có chữ ký).

---

## 5. Cost, UX & Phased Upgrade Roadmap (`v3.0 → v3.5 → v4.0`)

### Bảng phân tích chi phí triển khai (3 quy mô thực tế)

| Quy mô triển khai | Thành phần phần cứng & phần mềm | Chi phí ước tính (USD) | Ghi chú hiệu quả |
| :--- | :--- | :---: | :--- |
| **1. Cá nhân / Di động** *(Mode 1 + Mode 2B + Mode 3)* | • 1× GREEN Hardware-RO (Kanguru FlashBlu30 32GB ~$65, hoặc dòng RO switch kiểm chứng qua `selftest-ro` ~$25–$40)<br>• 1× RED exFAT 32GB (~$7)<br>• `usbat-cli v4` + `usbat-sanitizer --local` + Dangerzone v0.10.0 + Mode 3 scripts ($0 OSS) | **~$35 – $75** *(1 lần)* | Chạy ngay trên Windows/Linux/macOS hiện có; đủ mạnh cho in ấn, trình chiếu và nhận file từ máy lạ. |
| **2. Nhóm / Văn phòng Air-Gapped** *(5–20 người; Mode 1 + Mode 2A + Mode 3)* | • 1× **Trạm Pi 5 Sanitizer dùng chung:** Raspberry Pi 5 4GB ($60) + nguồn/vỏ nhôm ($20) + microSD High-Endurance 32GB ($10) + 2 cáp màu + LED/còi ($15) = **~$105**<br>• Mỗi người: 1× GREEN Hardware-RO (~$65) + 1× RED (~$7) = ~$72/người | **~$105/trạm** + **~$72/người** *(~ $465 cho nhóm 5 người)* | Rẻ hơn **>98%** so với OPSWAT MetaDefender Kiosk ($10k–$30k+/năm) nhưng vẫn có Hardware RO + gVisor Pixel-CDR + `USBGuard` + Ed25519. |
| **3. Đơn vị trọng yếu / Dữ liệu mật** *(Thêm bảo mật khi mất thiết bị)* | • Trạm Pi 5 Sanitizer mỗi phòng (~$115) + khóa ký Ed25519 lưu trên YubiKey/HSM (~$55)<br>• GREEN stick mã hóa phần cứng + Admin Global RO: **Kingston IronKey Keypad 200 / Apricorn Aegis 3NX** (~$90–$130/chiếc)<br>• Mode 3 Enterprise (Windows GPO/WDAC/ASR + Linux USBGuard + macOS Santa/MDM) | **~$170/trạm** + **~$100–$140/người** | Chống đồng thời virus 2 chiều **VÀ** chống lộ dữ liệu khi mất USB (AES-256-XTS độc lập OS, không cần cài driver). |

### Đánh giá ma sát trải nghiệm người dùng (UX Friction)
- **Chiều đi (Mode 1 — in ấn, gửi tài liệu, thuyết trình):** Copy file → `usbat-cli seal` (~3s) → gạt công tắc `RO` (~1s). **Tổng ma sát: +4 giây.** Cắm chạy trực tiếp 100% trên Windows, Linux, macOS, máy in, máy chiếu mà không cần cài gì trên máy đích.
- **Chiều về tại văn phòng (Mode 2A — Pi 5 Appliance):** Cắm RED vào cổng đỏ, cắm GREEN (gạt `RW`) vào cổng xanh → đợi 15–45 giây (cho 5–10 tài liệu PDF/Office) → nghe tiếng bíp & đèn xanh → gạt GREEN về `RO` → rút mang về Máy Sạch. **Zero màn hình, zero thao tác kỹ thuật cho người dùng cuối.**
- **Chiều về di động (Mode 2B):** Chạy 1 lệnh `usbat-sanitizer sanitize --in <RED> --out <CleanDir>` (hoặc giao diện desktop đơn giản) → 20–60 giây.

### Lộ trình nâng cấp phân kỳ từ `usb-antoan-v3` (`v3.0 → v3.5 → v4.0`)

Tái cấu trúc trực tiếp repository `usb-antoan-v3` thành Rust Cargo Workspace để **không lãng phí 1 dòng code nào của `v3.0`**:

```text
usb-antoan-v3/ (evolved to v4.0 Cargo Workspace)
├── crates/
│   ├── usbat-core/         # [v3.5] Manifest v2 (Ed25519 + SHA-256 + cdr_tier), magic-byte allowlist
│   ├── usbat-cli/          # [v3.5] Cross-OS CLI (Win/Linux/macOS): seal, verify, selftest-ro, --profile win-legacy-ntfs
│   └── usbat-sanitizer/    # [v4.0] Mode 2 orchestrator: USBGuard/RO mount, ClamAV/YARA, Dangerzone Tier 1, OOXML Tier 2, priv-sep signer
├── deploy/
│   ├── windows/            # [v3.0 -> v3.5] Kế thừa nguyên vẹn deploy/gpo-wdac/ + bổ sung chặn Preview Pane ổ rời
│   ├── linux/              # [v3.5] USBGuard MSC-only/VID-PID templates + udev noexec,nosuid,nodev + tắt thumbnailer
│   └── macos/              # [v3.5] Santa binary-auth rules + BlockBlock/MDM & quarantine/QuickLook baseline guide
├── appliance/
│   └── pi5-image/          # [v4.0] Script build image Raspberry Pi 5 Read-Only headless sanitizer + offline ClamAV DB updater
└── tests/
    └── adversarial-pack/   # [v4.0] Bộ test đỏ tự động (.lnk, DLL sideload, .docm macro, PE-as-PDF, zip-bomb, BiDi, RO-bypass)
```

| Giai đoạn | Thời gian | Sản phẩm bàn giao (Deliverables) | Mục tiêu an ninh mở khóa |
| :--- | :---: | :--- | :--- |
| **`v3.0` *(Đã có)*** | Baseline | Windows NTFS Well-Known SIDs ACL (`Root`/`SVI`/`$RECYCLE.BIN` locked, `DATA_*` No-Exec), Ed25519 Manifest, Auto-Verify, BitLocker To Go, `deploy/gpo-wdac/`. | Bảo vệ cơ bản nội bộ Windows Standard User. |
| **`v3.5` *(Mode 1 + Mode 3 Cross-OS)*** | **2–3 tuần** | 1. Tách `usbat-core` + biên dịch cross-platform `usbat-cli` (Windows, Linux, macOS).<br>2. Thêm `usbat-cli selftest-ro` (kiểm chứng phần cứng RO thật), `seal`/`verify --require-key --strict-no-extra` cho `exFAT` GREEN stick (giữ ACL Windows ở cờ `--profile win-legacy-ntfs`).<br>3. Phát hành `deploy/linux/` (`USBGuard` + `udev noexec`) và `deploy/macos/` (Santa + hướng dẫn hygiene/MDM). | **Đạt 100% Direction A chéo OS** (Win/Linux/macOS/Admin/máy in) và dựng xong lưới phòng thủ Endpoint chéo OS. |
| **`v4.0` *(Complete Mode 2 Hybrid Sanitizer)*** | **4–6 tuần** | 1. Xây dựng `crates/usbat-sanitizer` với pipeline 5 tầng tách quyền (allowlist + magic-byte + zip-bomb guard + ClamAV/YARA + Tier 1 Dangerzone v0.10.0 Pixel-CDR + Tier 2 Structural OOXML Stripper + priv-sep Ed25519 signer).<br>2. Đóng gói **Mode 2A** (`appliance/pi5-image/` Read-Only headless Pi 5 + LED/còi + cập nhật DB offline có chữ ký) và **Mode 2B** (`usbat-sanitizer --local` cho laptop di động).<br>3. Hoàn thiện CI `tests/adversarial-pack/` chứng minh đạt toàn bộ AC-1 → AC-5. | **Đạt đầy đủ cả Direction A + Direction B cho luồng 1 chiều lẫn 2 chiều chéo OS**, sẵn sàng triển khai thực tế từ cá nhân đến tổ chức air-gapped. |
