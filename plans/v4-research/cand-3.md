# Candidate 3 (`cand-3`) — Paradigm 3: Active Self-Defending Smart USB ("USB-Sized Linux Security Gateway")

**Phương pháp tư duy:** `ak-problem-solving` — **Collision-Zone Thinking** (*"Nếu bản thân chiếc USB KHÔNG còn là bộ nhớ flash thụ động, mà LÀ một tường lửa Air-Gap + cổng CDR chủ động bỏ túi không bao giờ phơi raw writable block storage cho bất kỳ Host OS nào?"*).  
**Ngày lập:** 2026-12-05 | **Đối tượng kế thừa:** `usb-antoan-v3` (Rust, Ed25519 Signed Manifest, GPO/WDAC baseline).

---

## 1. Brainstorm Contract

### 1.1 Outcome
Xây dựng **Active Self-Defending Smart USB** (`usbat-gw`) — một máy tính Linux nhúng siêu nhỏ cỡ thanh USB đóng vai trò **Active Security Boundary** độc lập hoàn toàn với Host OS, giải quyết đồng thời hai chiều an toàn trên Windows, Linux, macOS, Android và máy in/thiết bị nhúng:
- **Hướng A (USB Immunity — "Không bị dính virus"):** Không một Host OS nào (kể cả Windows Local Admin, Linux `root`, macOS `root`) có thể gửi SCSI `WRITE(10)` để ghi đè, mã hóa (ransomware), ẩn file, thả `.lnk` hay sửa hệ điều hành/dữ liệu cũ trên USB.
- **Hướng B (Zero Propagation — "Không bị lây lan virus"):** Mọi tệp đưa từ Máy A (không tin cậy, bất kỳ OS nào) vào USB đều bị cách ly trong RAM `tmpfs`, lọc allowlist magic-byte, quét YARA-X (+ ClamAV ở Tier 2), giải giáp **CDR (Content Disarm & Reconstruction)** trong sandbox cục bộ trên chính USB, rồi ký số **Ed25519** vào kho **WORM (Write-Once-Read-Many)** trước khi xuất cho Máy B.

### 1.2 Constraints
- **Tuân thủ tuyệt đối 5 Định luật Vật lý & OS Internals (`EVIDENCE_PACKET.md`):** Không dựa vào NTFS DACL xuyên OS, không phơi phân vùng `MSC` có quyền ghi cho Host OS, không đánh đồng mã hóa (BitLocker/AES-XTS) với miễn nhiễm virus.
- **Tương thích đa nền tảng + thiết bị nhúng/máy in:** Phải đọc được dữ liệu sạch trên Windows, Linux, macOS **và cả máy in/CNC/máy chiếu** (vốn không có trình duyệt, không hỗ trợ USB Ethernet và thường kén thiết bị USB composite phức tạp).
- **Hoạt động Air-Gap 100%:** Không cần Internet hay cloud API khi vận hành; vô hiệu hóa cứng Wi-Fi/Bluetooth khi triển khai bảo mật để tránh phá vỡ air-gap.
- **Giới hạn vật lý cổng USB:** Phải tính toán dòng điện thực tế (USB 2.0 = `5V / 500 mA`, USB 3.0 = `900 mA`, USB-C = `1.5 A–3 A`), giới hạn RAM (`512 MB` vs `2–4 GB`) và thời gian boot (`4–25s`).
- **Tái sử dụng `usb-antoan-v3`:** Giữ tương thích định dạng `SignedManifest` Ed25519, mở rộng `usbat-core` sang ARM64 Linux thay vì viết lại từ đầu.

### 1.3 Non-Goals
- **Không làm ổ lưu trữ tốc độ cao cho file dung lượng cực lớn** (video 4K, máy ảo ISO/VHD hàng chục GB, bản build phần mềm cần thực thi `.exe`/ELF nguyên bản) — CDR chỉ thiết kế cho tài liệu/ảnh/dữ liệu văn phòng & kỹ thuật.
- **Không thay thế hoàn toàn EDR/MDM trên máy trạm** hay chống mất cắp dữ liệu vật lý nếu không kết hợp mã hóa LUKS + PIN/biometric (mã hóa giải quyết confidentiality, không giải quyết anti-virus).
- **Không hứa hẹn "zero-IT plug-and-play" ở chế độ `INGEST` trên máy doanh nghiệp đang chặn cứng USB Ethernet bằng GPO/NAC/USBGuard** — bắt buộc phải có bước allowlist VID/PID/Serial từ IT nếu dùng 2 chiều trong mạng doanh nghiệp khóa chặt.

### 1.4 Acceptance Criteria (Observable Evidence)
1. **Chứng minh Hướng A:** Cắm USB ở chế độ `RO-MSC` vào máy Windows/Linux/macOS có quyền Admin/`root` chạy script tấn công (mô phỏng Raspberry Robin, PlugX, shortcut worm 2026, ransomware, `dd` ghi đè raw block `/dev/sdX`) → 100% lệnh ghi bị từ chối ở tầng USB UDC với SCSI Sense `DATA PROTECT (0x07/0x27)`, hash của toàn bộ phân vùng `RO-MSC` và WORM Vault không đổi `0 byte`.
2. **Chứng minh Hướng B:** Upload bộ mẫu kiểm thử (`.exe`, `.lnk` gọi `powershell.exe`, `.pdf.exe` dùng Unicode RLO, `.docm` chứa macro VBA, PDF chứa `/JavaScript` + `/OpenAction`, ảnh JPEG polyglot chứa payload, `.desktop`, `.app`, zip-bomb 10 GB) từ Máy A ở chế độ `INGEST` → mọi thực thi/shortcut/zip-bomb bị drop ở Stage 1–2; mọi tài liệu/ảnh hợp lệ được tái tạo bằng CDR, mất sạch macro/JS/metadata/payload ẩn và có chữ ký `Ed25519` hợp lệ khi kiểm tra bằng `usbat verify` trên Máy B (Win/Linux/macOS).
3. **Chứng minh tương thích thực địa:** Đọc và in thành công file PDF sạch từ chế độ `RO-MSC` trên máy Windows 11, Ubuntu Linux, macOS và ít nhất 1 máy in USB độc lập (không cần cài driver).
4. **Chứng minh bền bỉ & tự vệ:** Rút điện đột ngột giữa lúc đang upload/CDR không làm hỏng WORM Vault hay phân vùng OS (`squashfs` + `dm-verity`); boot time đo thực tế `< 8 giây` trên image Buildroot tối ưu; không OOM khi xử lý liên tiếp 20 file PDF/Office/ảnh.

### 1.5 Trade-offs (So sánh 3 biến thể phần cứng & giao thức trong Paradigm 3)

| Biến thể | Đặc tả cốt lõi | Giả định gánh tải lớn nhất (Load-Bearing Assumption) | Điều kiện thất bại đầu tiên (Fails First When...) | Khuyến nghị |
| :--- | :--- | :--- | :--- | :--- |
| **Option 3A — Pure `CDC-NCM` trên Pi Zero 2 W (512 MB)** | ~$28, 1 chế độ USB Ethernet duy nhất, chỉ chạy YARA-X + MuPDF/Rust CDR (không ClamAV, không LibreOffice). | Mọi thiết bị đích đều có trình duyệt và cho phép USB Network Adapter (`CDC-NCM`). | Cắm vào **máy in/CNC** (không hỗ trợ USB Ethernet) hoặc **PC doanh nghiệp bật GPO/NAC/USBGuard chặn NIC USB** → thiết bị vô dụng 100%. | Không dùng đơn lẻ; chỉ dùng làm PoC giai đoạn 0. |
| **Option 3B — Dual-Mode Physical Switch (`RO-MSC` + `INGEST-NCM`) trên Tier 2 (Radxa Zero 3W 4 GB / CM4-CM5 4 GB)** | ~$55–$85, công tắc vật lý chọn `RO-MSC` (thuần Mass Storage `ro=1`) hoặc `INGEST` (`CDC-NCM` + HTTPS Portal), đủ RAM chạy **ClamAV + YARA-X + LibreOffice/MuPDF Pixel-CDR**. | Cổng USB tại máy `INGEST` cấp đủ dòng (`≥900 mA` USB 3.0/USB-C), và kernel/sandbox trên USB không bị Host APT xuyên thủng. | Cắm vào cổng **USB 2.0 cũ (500 mA)** chạy CDR nặng gây sụt áp/reboot; hoặc gặp PC doanh nghiệp chặn `CDC-NCM` chưa allowlist VID/PID. | **Khuyến nghị triển khai chính** (cân bằng tốt nhất giữa CDR đầy đủ, giá thành và tương thích máy in). |
| **Option 3C — High-Assurance trên USB Armory Mk II (i.MX6ULZ, HABv4, Secure Elements)** | ~$175–$230, `<500 mA`, Secure Boot OTP (HABv4), ARM TrustZone, ATECC608A + A71CH, eMMC RPMB, 512 MB–1 GB RAM. | Chấp nhận không chạy `clamd`/LibreOffice nặng trên USB (dựa vào YARA-X + Structural/MuPDF CDR) để đổi lấy chống giả mạo phần cứng/Evil-Maid. | Người dùng cần giải giáp Office `.docx`/`.xlsx` phức tạp (không đủ RAM chạy LibreOffice headless) hoặc ngân sách không cho phép ~$200/chiếc. | Dùng cho khối **Chính phủ / hạ tầng trọng yếu / Air-gap tối mật** nơi chống Evil-Maid & khóa ký phần cứng là bắt buộc. |

**Better approaches:** *Không có cách tiếp cận nào tốt hơn bên trong cùng không gian phần cứng bỏ túi nếu yêu cầu vừa 2 chiều xuyên OS vừa không phụ thuộc phần mềm trên Host; tuy nhiên với môi trường doanh nghiệp đã có hạ tầng cố định, nên kết hợp chiếc Smart USB này với Allowlist `USBGuard`/GPO hoặc cân nhắc đối chiếu với kiến trúc Kiosk CDR cố định + USB công tắc RO vật lý ở vòng chấm điểm tổng.*

---

## 2. Architecture & Cross-OS Data Flow (1-Way & 2-Way)

### 2.1 Kiến trúc tổng thể Smart USB (`usbat-gw`)

Điểm mấu chốt của Collision-Zone Thinking: **tách rời hoàn toàn giao diện vật lý với lưu trữ dữ liệu**. Host OS **không bao giờ** chạm trực tiếp vào phân vùng lưu trữ chính. Chiếc USB sử dụng **công tắc gạt phần cứng 2 vị trí nối GPIO** (tuyệt đối không cho Host OS gửi lệnh USB để tự chuyển mode!) để chọn 1 trong 2 cấu hình `libcomposite` (`configfs`) đơn chức năng tại một thời điểm:

- **Vị trí `OUTBOUND (RO-MSC)` (Mặc định):** USB chỉ khai báo **single-function `usb_f_mass_storage` (`ro=1, removable=1, stall=0`)** ánh xạ vào file ảnh đĩa chỉ-đọc `clean_view.img` (FAT32 hoặc exFAT). Không có giao diện mạng, không có HID, không có composite descriptor → tương thích 100% với Windows, Linux, macOS, **máy in, máy chiếu, thiết bị nhúng**, và không kích hoạt cảnh báo rogue-NIC trên hệ thống NAC doanh nghiệp. CPU tự động hạ xung (`cpufreq` powersave `≤ 600 MHz`) để giữ dòng điện `< 350 mA` (an toàn trên mọi cổng USB 2.0 500 mA).
- **Vị trí `INGEST (USB-NET Gateway)`:** Chỉ bật khi người dùng chủ động gạt công tắc sang `INGEST` để nạp file mới. USB khai báo **`usb_f_ncm` (`CDC-NCM`)** kèm MS OS 2.0 Descriptors (chạy native `UsbNcm` trên Windows 10 1903+/Win11, macOS, Linux, Android; tùy chọn cấu hình phụ `RNDIS` chỉ khi cần hỗ trợ Win10 LTSC cũ).
  - **Networking Zero-Hijack:** DHCP trên `usb0` cấp dải điểm-điểm `10.55.0.2/30` (gateway `10.55.0.1`), **TUYỆT ĐỐI KHÔNG gửi DHCP Option 3 (Default Router) và Option 6 (DNS)** để không bao giờ cướp lưu lượng mạng/VPN của Host hay bị nhận diện như thiết bị tấn công PoisonTap/Responder.
  - **Firewall nội bộ (`nftables`):** Default `DROP` toàn bộ input/forward; chỉ mở `TCP/443` (`usbat-httpd` Rust/Axum + TLS 1.3), `UDP/67` (DHCP), `UDP/5353` (mDNS `usbat.local` tùy chọn). Tắt hoàn toàn IP forwarding (`net.ipv4.ip_forward=0`), vô hiệu hóa cứng Wi-Fi & Bluetooth (`dtoverlay=disable-wifi,disable-bt`).

```text
+-----------------------------------------------------------------------------------+
|                    ACTIVE SELF-DEFENDING SMART USB (usbat-gw)                     |
|  [GPIO Physical Switch: OUTBOUND (RO-MSC)  <--->  INGEST (CDC-NCM HTTPS Portal)]  |
+-----------------------------------------+-----------------------------------------+
                                          |
        (Switch = INGEST)                 |                 (Switch = OUTBOUND)
   USB-C / USB-A UDC (CDC-NCM)            |           USB-C / USB-A UDC (MSC ro=1)
   IP: 10.55.0.1/30 (No GW/No DNS)        |           SCSI WRITE(10) -> DATA PROTECT
                 |                        |                          ^
                 v                        |                          |
+-----------------------------------+     |     +-----------------------------------+
| 1. usbat-httpd (Rust/Axum TLS1.3) |     |     |   clean_view.img (FAT32/exFAT)    |
|    Quota, Anti-BiDi, Anti-ZipBomb |     |     |   - /CLEAN_FILES/<session>/...    |
+----------------+------------------+     |     |   - /usbat-manifest.json + .sig   |
                 | (RAM tmpfs, noexec)    |     |   - /USBAT_VERIFY_PUBKEY.pub      |
                 v                        |     +--------------------+--------------+
+-----------------------------------+     |                          ^
| 2. usbat-core Filter & Scan       |     |          (Atomic Swap Rebuild)
|    - Magic-Byte & Struct Allowlist|     |                          |
|    - Drop PE/ELF/Mach-O/LNK/Macro |     |     +--------------------+--------------+
|    - YARA-X (Rust/NEON, ~30MB RAM)|     |     | 5. usbat-vaultd (Isolated UID)    |
|    - ClamAV clamd (Tier 2, 4GB)   |     |     |    - Append-Only WORM Vault       |
+----------------+------------------+     |     |    - Ed25519 Sign (SE/ATECC608B)  |
                 |                        |     |    - Audit Hash-Chain Log         |
                 v                        |     +--------------------+--------------+
+-----------------------------------+     |                          ^
| 3-4. Ephemeral Sandboxed CDR      |     |       (One-way FD/Pipe: Clean Bytes)
|   [bwrap + seccomp + Landlock +   |-----+--------------------------+
|    cgroups v2 + No-Net + SIGKILL] |
|   - Image -> Raw RGBA -> Clean PNG|     +-----------------------------------------+
|   - PDF   -> MuPDF RGB -> Safe PDF|     | OS Partition: Read-Only squashfs +      |
|   - Office-> LibreOffice->Safe PDF|     | dm-verity (+ HABv4/Secure Boot Tier 3)  |
|   - CSV/TXT -> UTF-8 & FormulaFix |     +-----------------------------------------+
+-----------------------------------+
```

### 2.2 Luồng dữ liệu 1 chiều (1-Way Cross-OS Transfer: Máy sạch A → Máy nhiễm/Máy in B)
1. **Nạp tại Máy A (Sạch — Windows/Linux/macOS):** Người dùng gạt công tắc sang `INGEST` → cắm vào Máy A (đợi ~5–10s LED xanh ổn định) → mở `https://10.55.0.1` (hoặc chạy `usbat push ./baocao.pdf` qua CLI có pin chứng chỉ) → tải file lên.
2. **Xác thực & Đóng gói trên USB:** `usbat-core` kiểm tra magic-byte + YARA-X (+ CDR tùy chính sách) → `usbat-vaultd` ghi bản sao vào **WORM Vault** theo thư mục phiên bất biến (`S20261205_001/`), ký `usbat-manifest.sig` bằng khóa riêng **Ed25519** nằm trong phần cứng USB → tái tạo ảnh đĩa `clean_view.img` nguyên tử → LED báo xanh đậm (xong).
3. **Đọc tại Máy B (Không tin cậy / Nhiễm virus / Máy in / Kiosk):** Rút USB, gạt công tắc sang `OUTBOUND (RO-MSC)` → cắm vào Máy B.
   - Máy B (Windows, Linux, macOS, máy in) nhận ngay ổ đĩa USB tiêu chuẩn ở chế độ **chỉ-đọc**.
   - Nếu Máy B bị nhiễm Raspberry Robin, PlugX, Shortcut Worm 2026 hay Ransomware (kể cả quyền Local Admin / `root`): mọi nỗ lực tạo `.lnk`, ẩn thư mục, sửa file hay ghi đè MBR/GPT đều bị `usb_f_mass_storage` trả lỗi SCSI `WRITE PROTECT` ngay tầng controller.
   - Người dùng đọc/in/copy file ra Máy B bình thường; khi rút USB mang về Máy A, USB **sạch tuyệt đối 100%**.

### 2.3 Luồng dữ liệu 2 chiều (2-Way Cross-OS Transfer: Máy không tin cậy A ↔ Máy sạch B)
Đây là kịch bản **tử huyệt của mọi USB thụ động** (kể cả USB có công tắc RO vật lý, vì để nhận file từ Máy A, USB thụ động buộc phải gạt sang RW và lập tức bị nhiễm!). Smart USB giải quyết như sau:

1. **Chiều đi (Máy A không tin cậy [Win/Linux/macOS] → USB):**
   - Gạt công tắc sang `INGEST` → cắm vào Máy A (đang bị nhiễm worm/ransomware).
   - **Tại sao worm trên Máy A không tự lây lan vào USB?**
     - Không có ổ đĩa rời (`MSC`) nào được mount → toàn bộ họ worm theo dõi ổ đĩa gắn ngoài (Raspberry Robin, PlugX, Crypto-Shortcut Worm 2026) **mù hoàn toàn**.
     - Ransomware trên Máy A không thể nhìn thấy hay mã hóa các file đã lưu trước đó trong WORM Vault (Portal ở chế độ `INGEST` chỉ cho **Upload vào hàng đợi Quarantine** và **Download chỉ-đọc** các file sạch đã ký — tuyệt đối không có API `DELETE` hay `OVERWRITE` từ Host chưa xác thực Admin PIN!).
   - Người dùng kéo-thả tệp cần chuyển (ví dụ `hopdong.docm`, `baocao.pdf`, `anh.jpg`) vào giao diện web `https://10.55.0.1` (hoặc `usbat push`).
2. **Giải giáp tự trị ngay trên chip ARM của USB (6 Stage Pipeline):**
   - **Stage 1 (Ingest Guard):** Nhận luồng ghi thẳng vào RAM `tmpfs` (`noexec,nosuid,nodev`), kiểm tra quota (≤ 100 MB/file), chống path traversal, loại bỏ ký tự Unicode BiDi giả đuôi (`U+202E`).
   - **Stage 2 (Strict Magic-Byte & Allowlist):** Từ chối ngay lập tức mọi PE (`.exe`/`.dll`/`.scr`), `.lnk`, ELF, Mach-O, `.app`/`.dmg`, `.desktop`, script (`.ps1`/`.bat`/`.vbs`/`.wsf`/`.sh`/`.command`), archive có mật khẩu (không quét được = không cho qua), zip-bomb.
   - **Stage 3 (Static Scan):** Quét bằng **YARA-X** (Rust native, biên dịch sẵn automaton, dùng SIMD ARM NEON) phát hiện dấu hiệu malware/macro/PDF-exploit/polyglot; trên Tier 2 (≥4 GB RAM) quét thêm **ClamAV (`clamd`)**. File dính cảnh báo bị xóa khỏi RAM (`zeroize`) và ghi log sự cố.
   - **Stage 4 (Sandboxed CDR — Triệt tiêu 0-day):**
     - Spawn tiến trình sandbox dùng một lần (`bwrap` + `seccomp-bpf` + `Landlock` + `cgroups v2` limit + timeout 30s, không mạng, UID cô lập).
     - **Ảnh:** Giải mã sang raw RGBA (`image` crate Rust) → mã hóa lại PNG/JPEG sạch (bỏ sạch EXIF/XMP/ICC/trailing polyglot).
     - **PDF (Strict Mode):** Render từng trang thành raw RGB bitmap (`mutool` / Poppler) → dựng lại thành PDF thuần ảnh (tùy chọn OCR text ở Tier 2). Diệt 100% JS/OpenAction/Launch/JBIG2/Font 0-day.
     - **Office (`.docx`/`.xlsx`/`.pptx`):** Mặc định **Strict Safe Mode** (Tier 2: LibreOffice headless trong sandbox → PDF → rasterize pixel sang Safe PDF, diệt 100% Macro VBA/XLM4/DDE/OLE/Office 0-day). Nếu công việc bắt buộc giữ định dạng sửa được (**Editable Mode**, cần người dùng bật rõ ràng kèm cảnh báo): thực thi **Structural OOXML CDR** — bung ZIP, xóa sạch `vbaProject.bin`, `activeX/`, `embeddings/`, `externalLinks`, `customXml`, stripping metadata (`mat2`), re-encode ảnh nhúng và đóng gói lại.
     - Sau khi hoàn tất 1 file, `SIGKILL` sandbox và xóa sạch vùng RAM `tmpfs` của phiên đó.
   - **Stage 5 (WORM Commit & Ed25519 Sign):** `usbat-vaultd` nhận luồng byte sạch qua pipe một chiều → ghi vào ngăn mới `/INBOX_SANITIZED/<session_id>/` (không bao giờ ghi đè file cũ) → ký `usbat-manifest.sig` bằng khóa Ed25519 phần cứng.
   - **Stage 6 (Atomic Publish):** Dựng lại `clean_view.img` mới chứa tệp đã giải giáp; giao diện Web hiển thị báo cáo chi tiết từng file (*"Đã loại bỏ 1 file `.lnk`, đã tái tạo `hopdong.docm` → `hopdong_SAFE.pdf` [2 trang, xóa VBA macro]"*).
3. **Chiều nhận tại Máy B (Sạch — Windows/Linux/macOS):**
   - Rút USB khỏi Máy A → gạt công tắc về `OUTBOUND (RO-MSC)` → cắm vào Máy B.
   - Máy B mở ổ `RO-MSC` copy tệp sạch (`*_SAFE.pdf`, `*_SAFE.png`, ...) về dùng trực tiếp. Nếu Máy B cài `usbat-cli` (từ `usb-antoan-v3`), chạy `usbat verify` xác nhận chữ ký Ed25519 chứng minh 100% tệp đã đi qua đúng quy trình CDR của chiếc USB hợp lệ.
4. **Chiều ngược lại (Máy B → Máy A):** Gạt `INGEST` trên Máy B → upload file phản hồi vào WORM Vault → gạt về `RO-MSC` → cắm lại Máy A để đọc an toàn.

---

## 3. Matrix vs All Attack Vectors (Direction A & B across Win/Linux/macOS/Embedded)

*Ký hiệu: **BLOCKED** = chặn triệt để ở tầng kiến trúc/vật lý; **MITIGATED** = giảm thiểu mạnh, có điều kiện biên ghi rõ; **RESIDUAL** = rủi ro tồn dư không thể xóa sạch.*

| Vector tấn công (theo `EVIDENCE_PACKET.md`) | Chiều | Windows | Linux | macOS | Máy in / Nhúng | Cơ chế phòng thủ thực tế & Rủi ro tồn dư (Honest) |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| **Raspberry Robin / Storm-0856** (`.lnk` + hidden payload + LOLBins + DLL sideload + CVE-2024-38196) | A & B | **BLOCKED** | **BLOCKED** | **BLOCKED** | **BLOCKED** | Hướng A: `RO-MSC` chặn mọi ghi; chế độ `INGEST` không mount ổ đĩa nên worm không thấy target. Hướng B: Magic-byte drop 100% `.lnk`/`.dll`/`.exe`/`.wsf`. |
| **PlugX / Sogu / Korplug USB Worm** (ẩn thư mục gốc + signed binary DLL side-loading xuyên air-gap) | A & B | **BLOCKED** | **BLOCKED** | **BLOCKED** | **BLOCKED** | Không thể ẩn thư mục gốc (WORM Vault + `RO-MSC` bất biến). Binary PE & DLL bị drop hoàn toàn tại Stage 2 (không có khái niệm "signed PE allow" trên cổng tài liệu). |
| **Crypto-Stealing Shortcut Worm (June 2026)** (ẩn tài liệu thật, thay bằng `.lnk` trùng tên) | A & B | **BLOCKED** | **BLOCKED** | **BLOCKED** | **BLOCKED** | Host không thể đặt thuộc tính `Hidden/System`, không thể xóa/đổi tên file gốc trong WORM Vault, không thể upload `.lnk`. |
| **Ransomware / Wiper trên Host (kể cả Local Admin / `root`)** | A | **BLOCKED** | **BLOCKED** | **BLOCKED** | **BLOCKED** | `RO-MSC` trả SCSI `DATA PROTECT`; ở chế độ `INGEST`, Portal chỉ cho Append mới vào Quarantine, không có API ghi đè/xóa kho WORM (xóa kho đòi xác thực vật lý + Admin PIN riêng trên máy sạch). |
| **Cross-OS NTFS ACL Bypass** (`ntfs3`/`ntfs-3g`, macOS NTFS, WinPE, Android OTG) | A | **BLOCKED** | **BLOCKED** | **BLOCKED** | **BLOCKED** | **Không dùng NTFS ACL để bảo vệ.** Mọi quyền ghi bị chặn bởi bộ điều khiển Linux trên USB trước khi chạm vào block storage. |
| **Office Macros (`.docm`/`.xlsm`, VBA, XLM4, DDE, External Templates)** | B | **BLOCKED** | **BLOCKED** | **BLOCKED** | **BLOCKED** | Strict Mode (Tier 2): LibreOffice sandbox → Pixel-PDF xóa 100% logic thực thi. Editable Mode: Structural OOXML CDR xóa `vbaProject.bin`/`externalLinks` (nhưng còn rủi ro nhỏ XML parser 0-day). |
| **PDF / Image Parser 0-days & OS Thumbnailer Exploits** | B | **BLOCKED** | **BLOCKED** | **BLOCKED** | **BLOCKED** | Render thành raw RGB bitmap trong sandbox `bwrap` rồi dựng lại tệp sạch (kiểu Dangerzone) → triệt tiêu JS, JBIG2, Font 0-day, EXIF/ICC exploit & polyglot. *Lưu ý:* 0-day có thể nổ **trong sandbox của USB**, không lan sang Máy B trừ khi kèm kernel escape. |
| **Linux Payloads (ELF, `.desktop`, `.sh`, Symlink/Tar slip)** | B | **BLOCKED** | **BLOCKED** | **BLOCKED** | **BLOCKED** | Stage 2 từ chối magic byte `7F 45 4C 46`, `.desktop`, `.sh`, và bỏ qua mọi symlink/FIFO/hardlink khi bung archive trong `tmpfs`. |
| **macOS Payloads (`.app`, `.dmg`, `.pkg`, `.command`, Gatekeeper/TCC/SIP bypass)** | B | **BLOCKED** | **BLOCKED** | **BLOCKED** | **BLOCKED** | Stage 2 từ chối Mach-O, `.dmg`, `.pkg`, `.command`, không cho cấu trúc bundle `.app` vượt qua bộ lọc phẳng; tài liệu đi ra chỉ là PDF/ảnh/text thuần. |
| **BadUSB / Rogue HID Injection (từ USB sang Host B)** | B | **MITIGATED** | **MITIGATED** | **MITIGATED** | **MITIGATED** | Kernel trên USB biên dịch **loại bỏ hoàn toàn `CONFIG_USB_F_HID`** + khóa `squashfs`/`dm-verity`. *Rủi ro tồn dư:* Nếu APT chiếm được `root` trên bản Tier 1 không có Secure Boot OTP → có thể nạp lại kernel có HID! |
| **Host-to-Gadget Kernel / USB Stack Exploitation** (vd. **CVE-2026-31412** trên `usb_f_mass_storage`, fuzzing `usb_f_ncm`) | A (vào USB) | **RESIDUAL** | **RESIDUAL** | **RESIDUAL** | N/A | **Bề mặt rủi ro mới của Paradigm 3.** Giảm thiểu bằng kernel LTS vá mới nhất (`check_shl_overflow()`), `dm-verity` read-only rootfs, tắt mọi module gadget không dùng, và Secure Boot OTP ở Tier 3. |
| **Malware trên Host A tự động Upload file độc qua `https://10.55.0.1`** | A & B | **MITIGATED** | **MITIGATED** | **MITIGATED** | N/A | Malware có thể dùng API upload để gửi file rác/DoS đầy dung lượng (chặn bằng phiên upload yêu cầu **nhấn nút vật lý trên USB** để mở cửa sổ nhận file 60 giây + rate limit!), nhưng file độc vẫn bị Pipeline CDR chặn trước khi vào WORM Vault. |
| **Password-Protected Archive / Custom Binary Exchange** | B | **BLOCKED (Strict)** | **BLOCKED (Strict)** | **BLOCKED (Strict)** | N/A | Mặc định **TỪ CHỐI** file nén có mật khẩu & binary vì không thể giải giáp. Nếu người dùng bật ngoại lệ passthrough thì mất hoàn toàn bảo vệ Hướng B. |

---

## 4. Load-Bearing Assumptions & Worst-Case Failure Path (Brutal Honesty)

Paradigm 3 là kiến trúc duy nhất trong nhóm thiết bị cầm tay giải quyết được *Read-Write Paradox* cho luồng 2 chiều mà không cần Kiosk rời hay cài đặt agent phức tạp. Tuy nhiên, **nó KHÔNG phải viên đạn bạc** — đánh đổi của việc nhét một máy tính Linux đầy đủ vào vỏ USB mang theo 6 điểm gãy thực tế rất đau nếu không xử lý thẳng thắn:

### 4.1 Các Giả Định Gánh Tải Sống Còn (Load-Bearing Assumptions)
1. **TCB trên USB không bị xuyên thủng (Kernel + Sandbox Integrity):** Toàn bộ mô hình sụp đổ nếu Host A độc hại chiếm được quyền `root` trên nhân Linux của chiếc USB (thông qua lỗi USB gadget kernel hoặc chuỗi 0-day parser + sandbox escape).
2. **Môi trường `INGEST` chấp nhận USB Network Adapter (`CDC-NCM`/`RNDIS`):** Để upload 2 chiều, Host A phải cho phép hệ điều hành nạp driver USB Ethernet và cho trình duyệt kết nối tới `10.55.0.1`.
3. **Ngân sách nguồn điện cổng USB đáp ứng được đỉnh tải CDR:** Chạy CDR nặng (ClamAV + LibreOffice) trên SBC 4 GB có đỉnh dòng **700 mA – 1.2 A**; cổng USB 2.0 cũ (chỉ cấp `500 mA`) sẽ gây sụt áp (`brown-out`) làm USB tự khởi động lại giữa chừng.
4. **Kỷ luật vận hành không tắt CDR & vá lỗ hổng định kỳ:** Người dùng không tự mở khóa passthrough cho file `.zip` mã hóa/binary; quản trị viên thực hiện cập nhật gói ký số offline (YARA-X, ClamAV CVD, bản vá kernel như CVE-2026-31412) định kỳ.

### 4.2 Ma sát & Chế độ lỗi thực địa (Real-World Failure Modes)
1. **Killer Friction #1 — Doanh nghiệp chặn USB Ethernet như thiết bị tấn công Rogue NIC:**
   - Trong môi trường doanh nghiệp/chính phủ, **Windows GPO/Intune ("Prevent installation of network devices")**, **802.1X NAC**, **EDR**, và **Linux `USBGuard`** thường **chặn cứng hoặc đẩy cảnh báo SOC mức High** ngay khi một thiết bị `CDC-NCM` / `RNDIS` xuất hiện (vì trùng hành vi PoisonTap / LAN Turtle / Responder).
   - *Hệ quả thật:* Chế độ `OUTBOUND (RO-MSC)` vẫn hoạt động bình thường trên máy in và PC cho phép USB storage, nhưng chế độ `INGEST` sẽ **bị khóa cứng** trừ khi bộ phận IT thêm đúng `VID:PID:Serial` của Smart USB vào Allowlist (mất tính tự trị tuyệt đối khi cắm vào máy đối tác lạ).
2. **Killer Friction #2 — Độ trễ Boot (Boot Latency) & Nguy cơ rút điện đột ngột:**
   - USB flash thường hiện ổ trong `<1 giây`. Smart USB chạy Linux OS tiêu chuẩn (Raspberry Pi OS Trixie) tốn **12–25 giây** mới boot xong (kể cả tối ưu mạnh bằng Buildroot + tắt HDMI/EDID/Wi-Fi + kernel giải nén sẵn cũng chỉ hạ xuống mức **3.5–6 giây**). Người dùng thiếu kiên nhẫn sẽ tưởng USB hỏng và rút sớm.
   - Nếu rút điện đột ngột trong lúc đang commit WORM Vault hoặc ghi lại `clean_view.img`, thẻ nhớ/eMMC có thể hỏng metadata nếu không dùng filesystem journaling (`ext4` `data=journal` / `btrfs`), atomic rename và mạch siêu tụ điện (`supercapacitor`) giữ nguồn 1–2 giây để `sync`.
3. **Ma sát Windows 10 RNDIS/NCM & Cảnh báo TLS Self-Signed:**
   - Gói `rpi-usb-gadget` chính chủ (Jan 2026) mặc định dùng `RNDIS` trên Windows và **đòi cài `rpi-usb-gadget-driver-setup.exe` bằng quyền Admin** — vi phạm nặng nguyên tắc Zero-Install! Chuyển sang `CDC-NCM` + MS OS 2.0 Descriptors giải quyết tốt cho Windows 11, macOS, Linux, Android, nhưng một số máy Windows 10 bản cũ/LTSC vẫn cần gán thủ công driver `Microsoft UsbNcm Host Device` trong Device Manager.
   - Truy cập `https://10.55.0.1` bằng trình duyệt luôn gặp màn hình đỏ cảnh báo chứng chỉ tự ký (`NET::ERR_CERT_AUTHORITY_INVALID`) gây bối rối cho người dùng phổ thông (trừ khi tổ chức đã triển khai nội bộ Root CA hoặc dùng `usbat-cli` đã pin Public Key).
4. **Bức tường RAM/CPU của Pi Zero 2 W (512 MB) vs Bức tường Nguồn điện của SBC 2–4 GB:**
   - **Pi Zero 2 W (512 MB RAM)** và **USB Armory Mk II (512 MB RAM)** **KHÔNG THỂ** chạy `clamd` (ngốn thực tế **800 MB – 1.1 GB RAM** năm 2025–2026) cùng LibreOffice headless (~300–400 MB RAM) — sẽ lập tức bị Linux OOM Killer giết tiến trình hoặc dùng swap trên microSD làm chậm hàng phút và hỏng nhanh thẻ nhớ.
   - Nâng lên **Radxa Zero 3W (4 GB RAM)** hoặc **Pi CM4/CM5 (4 GB RAM)** giải quyết sạch bài toán RAM/ClamAV/LibreOffice, nhưng yêu cầu nguồn `5V/1A–2A` — sẽ **brown-out** nếu chạy CDR nặng trên cổng USB 2.0 `500 mA` (bắt buộc phải hạ xung ở chế độ `RO-MSC` <350 mA và khuyến cáo cổng USB-C/USB 3.0 hoặc cổng nguồn phụ khi chạy `INGEST` CDR).
5. **Tốc độ xử lý CDR & Giới hạn tương tác file:**
   - Giải giáp 1 file PDF 20 trang hoặc `.docx` nhiều ảnh trên ARM Cortex-A55 mất **8–25 giây** (chậm hơn nhiều so với kéo-thả USB thường); hơn nữa **Pixel-PDF CDR làm mất khả năng chỉnh sửa trực tiếp văn bản/công thức Excel** (nếu cần sửa công thức Excel 2 chiều phải chuyển sang Editable Structural CDR và chấp nhận rủi ro tồn dư cao hơn).

### 4.3 Worst-Plausible-Case Failure Path ("Reverse BadUSB — Vũ khí hóa ngược thiết bị bảo mật")
Đây là kịch bản thất bại nguy hiểm nhất mà **chỉ riêng Smart USB (Paradigm 3) mắc phải** (một chiếc USB thụ động có công tắc RO vật lý không thể bị biến thành BadUSB theo cách này):

```text
[1] Host A bị nhiễm APT (Admin/root) phát hiện Smart USB cắm vào ở chế độ INGEST hoặc RO-MSC
        |
        v
[2] APT khai thác 1 trong 2 cửa ngõ vào nhân Linux của Smart USB:
    (a) Gửi gói SCSI crafted khai thác lỗi kernel USB gadget (vd. CVE-2026-31412 trên
        usb_f_mass_storage) hoặc lỗi driver usb_f_ncm/RNDIS; HOẶC
    (b) Upload PDF/Office chứa 0-day khai thác MuPDF/LibreOffice bên trong sandbox CDR,
        kết hợp 0-day Linux kernel (vd. io_uring / netfilter) thoát khỏi bwrap+seccomp
        |
        v
[3] Chiếm quyền root trên Smart USB:
    - Nếu là Tier 1 (Pi Zero 2 W microSD, không Secure Boot OTP): APT ghi đè firmware/kernel
      trên thẻ nhớ, chiếm khóa ký Ed25519 lưu trên file, bật lại module usb_f_hid!
        |
        v
[4] THẢM HỌA TẠI MÁY B (Air-Gap Clean Host):
    - Smart USB biến thành thiết bị BadUSB/HID siêu cấp gõ lệnh chiếm quyền Máy B;
    - Đồng thời dùng chính khóa Ed25519 đã cướp để KÝ HỢP LỆ cho mã độc, đánh lừa hoàn toàn
      công cụ `usbat verify` của đội bảo mật!
```

**Biện pháp chặn chuỗi tấn công này (Bắt buộc cho bản Production):**
1. **Không bao giờ dùng microSD rời + khóa file cho bản Production:** Chuyển lên **eMMC hàn chết + Secure Boot OTP (`HABv4` / Pi CM4-CM5 Signed Boot) + `dm-verity` rootfs read-only** để kể cả khi kernel bị khai thác trong RAM, APT **không thể cài persistent backdoor qua lần rút điện**.
2. **Khóa ký Ed25519 nằm chết trong Secure Element (`ATECC608B` / `A71CH` / TPM 2.0):** Private key không bao giờ xuất hiện trong RAM của CPU Linux; chỉ ký khi nhận lệnh từ tiến trình `usbat-vaultd` tách biệt.
3. **Biên dịch kernel tối giản (Hardened Custom Kernel):** Tắt cứng từ thời điểm biên dịch (`# CONFIG_USB_F_HID is not set`, tắt `io_uring`, tắt `CONFIG_MODULES` — không cho load kernel module ngoài sau khi boot!), luôn bám sát bản vá Linux LTS cho nhánh `drivers/usb/gadget/`.
4. **Xác nhận vật lý cho phiên Upload (`Physical Presence Button`):** Muốn đẩy file vào `https://10.55.0.1` phải bấm nút cứng trên thân USB để mở cửa sổ nhận file trong 60 giây → ngăn malware chạy nền trên Máy A âm thầm gửi exploit hoặc tấn công làm tràn bộ nhớ USB.

---

## 5. Cost, BOM, UX & Concrete Prototype Roadmap Reusing `usbat-core`

### 5.1 So sánh BOM & Chi phí theo 3 cấp độ triển khai (Giá tham chiếu 2025–2026)

| Hạng mục | **Tier 1: PoC Prototype** (Pi Zero 2 W) | **Tier 2: Full-CDR Appliance (Khuyến nghị)** | **Tier 3: High-Assurance Gov/Air-Gap** |
| :--- | :--- | :--- | :--- |
| **Bo mạch chính (SoC + RAM + Flash)** | Raspberry Pi Zero 2 W (Quad A53, **512 MB**, microSD) — `$15–$20` | **Radxa Zero 3W/3E** (RK3566, **4 GB RAM, 32 GB eMMC**) `$35–$45` *hoặc* **Pi CM4/CM5 (4 GB + 32 GB eMMC) + Waveshare Nano USB-C Carrier** `$65–$80` | **USB Armory Mk II** (i.MX6ULZ, **512 MB–1 GB**, 16 GB eMMC, HABv4, TrustZone, ATECC608A+A71CH) `$165–$210` |
| **Lưu trữ / Bảo mật khóa** | microSD Industrial A2 32 GB (`$6`) — *Không Secure Element* | eMMC hàn chết + module I2C **ATECC608B** (`$3`) | Tích hợp sẵn eMMC RPMB + 2 Secure Elements + OTP Secure Boot |
| **Giao tiếp, Vỏ, Công tắc, LED, Nguồn đệm** | USB-A Stem adapter (`$5`) + vỏ nhôm (`$4`) + công tắc GPIO & nút bấm/LED (`$2`) | Vỏ nhôm CNC tản nhiệt (`$6`) + công tắc gạt 2 chế độ + nút xác nhận + LED RGB (`$3`) + mạch siêu tụ giữ nguồn `sync` (`$5`) | Vỏ nhôm kèm sẵn + công tắc/adapter USB-C (`$10–$20`) |
| **Tổng BOM ước tính / chiếc** | **`$32 – $37`** (~800k – 950k VNĐ) | **`$52 – $97`** (~1.3tr – 2.4tr VNĐ) | **`$175 – $230`** (~4.4tr – 5.8tr VNĐ) |
| **Năng lực quét & CDR trên USB** | Magic-Byte + **YARA-X** + Rust Image CDR + MuPDF Pixel-PDF + Structural OOXML. *(Không `clamd`, không LibreOffice)* | **Đầy đủ:** Magic-Byte + **YARA-X** + **ClamAV `clamd`** + **LibreOffice/MuPDF Pixel-CDR** + OCR tùy chọn | Magic-Byte + **YARA-X** + Rust Image CDR + MuPDF Pixel-PDF + Structural OOXML. *(Không `clamd`/LibreOffice)* |
| **Yêu cầu dòng điện** | `< 450 mA` (chạy được USB 2.0 500 mA khi tắt Wi-Fi/HDMI) | `RO-MSC`: `< 350 mA` (hạ xung); `INGEST` CDR: cần **USB 3.0/USB-C (900 mA–1.5 A)** | `< 500 mA` chuẩn USB 2.0 |
| **Chống Evil-Maid / Reverse BadUSB** | Thấp (microSD rút được, không OTP Secure Boot) | Trung bình–Cao (eMMC hàn chết, CM4/CM5 có Signed Boot + ATECC608B) | **Rất cao** (HABv4 OTP, TrustZone, RPMB, dual Secure Elements) |

### 5.2 Thiết kế UX thực tế (Giảm tối đa ma sát người dùng)
- **Tín hiệu đèn LED 3 trạng thái rõ ràng** (tránh rút nóng khi đang boot/CDR):
  - **Vàng nhấp nháy:** Đang boot hoặc đang chạy CDR/ghi WORM Vault → **KHÔNG RÚT USB**.
  - **Xanh lá tĩnh (`RO-MSC`):** Ổ đĩa chỉ-đọc sạch đã sẵn sàng trên Windows/Linux/macOS/Máy in.
  - **Xanh dương tĩnh (`INGEST`):** Cổng `https://10.55.0.1` sẵn sàng; nhấn nút vật lý trên thân USB để mở cửa sổ nhận file 60 giây (nhấp nháy xanh dương).
  - **Đỏ nhấp nháy:** Phát hiện file độc hại/bị chặn hoặc lỗi sụt áp nguồn USB (xem chi tiết tại báo cáo trên Portal).
- **Zero-Install UX tại Máy đích:** Ở chế độ `RO-MSC`, máy đích cắm là thấy ngay ổ `USBAT_CLEAN` như mọi USB bình thường. Trong ổ kèm sẵn 1 file `README_VERIFY.txt` và `USBAT_VERIFY_PUBKEY.pub` (không kèm file `.exe` thực thi để tránh chính sách chặn thực thi trên USB và tránh mâu thuẫn mô hình Zero-Exec!).
- **QR Code / Fingerprint trên vỏ USB:** In mã SHA-256 fingerprint của chứng chỉ TLS và Public Key Ed25519 trực tiếp trên vỏ nhôm để người dùng/CLI đối chiếu chống MITM cục bộ.

### 5.3 Chiến lược tái sử dụng `usb-antoan-v3` (Rust Monorepo Evolution)
Không vứt bỏ bất kỳ thành phần cốt lõi nào của `usb-antoan-v3`; tái cấu trúc thành **Cargo Workspace v4** dùng chung `usbat-core` giữa **Host Windows/Linux/macOS** và **Smart USB ARM64 Linux**:

```text
usb-antoan-v4/
├── crates/
│   ├── usbat-core/         # [TÁI SỬ DỤNG 100%] Ed25519 SignedManifest, SHA-256 streaming,
│   │                       # + MỚI (OS-agnostic): usbat-magic (magic-byte, anti-BiDi, zip-bomb),
│   │                       #   usbat-yara (tích hợp crate `yara-x`), usbat-policy (allowlist JSON)
│   ├── usbat-win-ntfs/     # [GIỮ NGUYÊN v3] Legacy NTFS SID ACL hardening + BitLocker cho USB thụ động
│   ├── usbat-cdr/          # [MỚI] Orchestrator gọi `image` crate + `bwrap`/seccomp sandbox (MuPDF/LibreOffice/mat2)
│   ├── usbat-gatewayd/     # [MỚI - cross-compile aarch64-unknown-linux-musl]
│   │                       #   HTTPS Portal (axum + rustls), GPIO switch watcher, libcomposite configfs,
│   │                       #   usbat-vaultd (WORM append-only, ATECC608B/Ed25519 signing, atomic clean_view.img)
│   └── usbat-cli/          # [MỞ RỘNG v3 -> Win/Linux/macOS]
│                           #   `usbat verify` (check chữ ký Ed25519 trên ổ RO-MSC),
│                           #   `usbat push` (upload tự động qua HTTPS pin-cert),
│                           #   `usbat ota-sign / ota-apply` (nạp rule YARA-X / ClamAV / firmware offline có ký số)
├── firmware/
│   └── buildroot-usbat/    # Custom minimal Linux image: read-only squashfs + dm-verity,
│                           # kernel tắt CONFIG_USB_F_HID & CONFIG_MODULES, boot < 6s
└── deploy/
    ├── gpo-wdac/           # [TÁI SỬ DỤNG + MỞ RỘNG v3] Thêm GPO/Intune VID:PID:Serial Allowlist cho CDC-NCM
    ├── linux-usbguard/     # [MỚI] Template rule USBGuard chỉ cho phép Smart USB (chặn rogue HID/NIC khác)
    └── macos-mdm/          # [MỚI] Cấu hình Device Control / Santa allowlist
```

### 5.4 Lộ trình Prototype Thực Chiến (12 Tuần — 4 Phase)

- **Phase 0 — Hardware Bring-up & Core Split (Tuần 1–2 | Mục tiêu: PoC trên Pi Zero 2 W `$35`):**
  - Tách `usbat-core` (không phụ thuộc Win32 API), cross-compile thành công binary tĩnh `aarch64-unknown-linux-musl`.
  - Dựng script `libcomposite` (`configfs`) chuyển đổi sạch giữa `OUTBOUND (usb_f_mass_storage ro=1)` và `INGEST (usb_f_ncm + MS OS 2.0 Descriptor, DHCP không Option 3/6)`.
  - **Cổng kiểm định (Gate 0):** Đo thực tế độ tương thích zero-driver trên Windows 11, Windows 10, Ubuntu, macOS và 1 máy in USB; đo dòng điện đỉnh (`< 450 mA`) và thời gian boot.
- **Phase 1 — Hardened Gateway, YARA-X & Light CDR (Tuần 3–5 | Mục tiêu: Hoạt động 2 chiều an toàn trên Tier 1):**
  - Hoàn thiện `usbat-gatewayd` (Axum TLS 1.3 Web UI + nút xác nhận vật lý) và `usbat-vaultd` (WORM Vault + ký Ed25519 dùng chung schema `usb-antoan-v3` + atomic `clean_view.img`).
  - Tích hợp `usbat-magic`, `yara-x` Rust crate, và `bwrap` + `seccomp` + `Landlock` sandbox cho `image` crate (ảnh) + `mutool` (PDF Pixel-CDR) + Structural OOXML stripper.
  - Đóng gói ảnh **Buildroot Linux** read-only `squashfs` + `dm-verity`, kernel vá `CVE-2026-31412`, tắt cứng `CONFIG_USB_F_HID`/`CONFIG_MODULES`/Wi-Fi/BT, tối ưu boot xuống `< 6s`.
- **Phase 2 — Tier 2 Full-CDR Appliance & Red-Team Hardening (Tuần 6–9 | Mục tiêu: Đủ ClamAV + LibreOffice + ATECC608B):**
  - Port Buildroot image sang **Radxa Zero 3W (4 GB + 32 GB eMMC)** hoặc **Pi CM4/CM5 (4 GB + 32 GB eMMC)**; bổ sung `clamd` + LibreOffice sandboxed Pixel-CDR + DVFS hạ xung ở chế độ `RO-MSC` + ATECC608B ký Ed25519 + mạch siêu tụ bảo vệ rút nóng.
  - Chạy bộ kiểm thử Red-Team thực chiến: EICAR, mẫu macro `.docm`/`.xlsm`, PDF `/JavaScript` + `/OpenAction`, `.lnk` shortcut worm, Unicode RLO, zip-bomb, `dd` raw write ở quyền Admin/`root`, SCSI fuzzing, và kiểm thử rút điện đột ngột 50 lần liên tiếp.
- **Phase 3 — Enterprise Integration & Air-Gap Lifecycle (Tuần 10–12 | Mục tiêu: Triển khai Pilot thực tế):**
  - Hoàn thiện `usbat-cli` đa nền tảng (`verify`, `push`, `ota-apply` ký số offline để cập nhật YARA-X/ClamAV/kernel qua một máy quản trị sạch).
  - Xuất bản gói `deploy/` đồng bộ (Windows GPO/Intune + Linux `USBGuard` + macOS MDM) để cấp phép đúng VID/PID/Serial của Smart USB mà vẫn chặn toàn bộ USB Ethernet/HID lạ khác trong doanh nghiệp.
  - Thử nghiệm Pilot 2 tuần trao đổi tài liệu 2 chiều giữa máy Windows, Linux, macOS và máy in văn phòng, thu thập chỉ số UX (thời gian chờ boot, thời gian CDR trung bình, tỷ lệ lỗi kết nối Win10) trước khi quyết định sản xuất loạt nhỏ hoặc nâng cấp Tier 3 (USB Armory Mk II / CM5 OTP).
