# Đề xuất Paradigm 4: Trạm Làm Sạch USB Ngoại Tuyến Độc Lập (Decoupled Offline Sanitization Kiosk / Clean-Transfer Station)

> **Mã ứng viên:** `cand-4` | **Ngày:** 2026-12-05 | **Cơ sở tham chiếu:** `EVIDENCE_PACKET.md`
> **Kiến trúc lõi:** **CIRCL CIRCLean** + **Dangerzone v0.10.0+ (Podman + gVisor Pixel-CDR)** + **2-USB Dirty/Clean Lifecycle (kết hợp Hardware-RO Clean USB)** + **`usbat-core` Ed25519 Signed Sanitization Certificate** — 100% mã nguồn mở, tự vận hành (self-hosted), cách ly mạng tuyệt đối (air-gapped).

---

## 1. Brainstorm Contract

### 1.1 Outcome (Mục tiêu đầu ra)
Xây dựng một **biên giới chủ động (active security boundary) vật lý và logic nằm ngoài mọi máy trạm vận hành** để giải quyết đồng thời hai chiều bảo mật xuyên hệ điều hành (**Windows, Linux, macOS, máy in/thiết bị nhúng**):
- **Chiều A — USB Immunity (Miễn nhiễm lây ngược vào USB):** Phá vỡ *Read-Write Paradox* bằng cách tách biệt hoàn toàn vòng đời USB thành **Dirty Source USB** (chấp nhận bị nhiễm khi cắm vào máy không tin cậy) và **Clean Target USB** (chỉ được ghi bởi Kiosk sạch, khuyến nghị kèm **công tắc chống ghi phần cứng — Hardware Write-Protect** để khóa RO ở tầng controller trước khi cắm vào máy đích).
- **Chiều B — Zero Propagation (Không lây lan mã độc sang máy đích):** Không bao giờ cắm USB chưa tin cậy trực tiếp vào máy trạm làm việc. Mọi dữ liệu phải đi qua trạm **Offline Sanitization Kiosk** (air-gapped, read-only OS) để lọc danh sách trắng theo magic-byte, quét đa lớp (ClamAV + YARA), và **tái cấu trúc nội dung ở mức pixel (Pixel-CDR bằng Dangerzone + gVisor)** nhằm triệt tiêu cả mã độc thực thi, shortcut `.lnk`, DLL side-loading, macro Office lẫn **0-day khai thác trình đọc PDF/Office/ảnh**, trước khi xuất ra Clean USB kèm chứng thư ký số **Ed25519 (`usbat-manifest.json` + `.sig`)**.

### 1.2 Constraints (Ràng buộc bắt buộc)
1. **Tuân thủ tuyệt đối 5 Định luật Vật lý & OS Internals (`EVIDENCE_PACKET.md`):** Không dựa vào NTFS ACL để bảo vệ xuyên OS; không coi mã hóa (BitLocker/VeraCrypt) là chống virus; không giả định một USB đang mở ghi (RW) trên máy nhiễm độc có thể tự bảo vệ khỏi SCSI `WRITE(10)`.
2. **Air-gapped & Stateless:** Trạm Kiosk không kết nối mạng (gỡ vật lý Wi-Fi/Bluetooth, bịt cổng Ethernet), chạy hệ điều hành bất biến chỉ đọc (`dm-verity` / `SquashFS` + `OverlayFS` trong RAM), mọi dấu vết phiên xử lý bị xóa sạch sau mỗi phiên hoặc khi khởi động lại.
3. **100% Open-Source & Chi phí thực tế:** Không dùng phần mềm thương mại đắt đỏ (OPSWAT MetaDefender Kiosk / TYREX giá 5.000–25.000+ USD). Toàn bộ trạm có BOM **~170–320 USD** (x86_64 Mini-PC) hoặc **~125–240 USD** (Raspberry Pi 5 8GB), phục vụ dùng chung cho nhóm 10–50 người.
4. **Tương thích xuyên OS thực tế:** Clean Target USB mặc định dùng **exFAT** (đọc gốc trên Windows, Linux kernel 5.7+, macOS, máy in đời mới) hoặc tùy chọn **FAT32** (máy in/CNC/OT cũ), loại bỏ hoàn toàn rác metadata xuyên OS (`._*`, `.DS_Store`, `Thumbs.db`, `$RECYCLE.BIN`).
5. **Tái sử dụng `usb-antoan-v3` (`usbat-core`):** Kế thừa trực tiếp crate Rust `usbat-core` (Ed25519 manifest signing/verification, SHA-256 hashing) và baseline `deploy/gpo-wdac/`, không đập đi làm lại.

### 1.3 Non-Goals (Ngoài phạm vi — Nói thẳng ngay từ đầu)
- **Không** biến một USB phổ thông không có công tắc RO thành "bất khả xâm phạm khi cắm RW vào máy nhiễm rootkit" (vi phạm *Block-Layer Sovereignty Law*).
- **Không** hỗ trợ mang theo một máy trạm Kiosk lớn cho kịch bản cá nhân đi công tác 1-1 ngoài văn phòng (trừ khi mang phiên bản Raspberry Pi 5 bỏ túi + pin dự phòng — vẫn cồng kềnh hơn USB đơn lẻ).
- **Không** thể "khử độc an toàn 100%" đối với **file nhị phân thực thi bắt buộc phải chạy** (`.exe` installer, `.dmg`, firmware `.bin`) hay **file mã hóa có mật khẩu** không thể mở để kiểm tra (các file này bị chặn/cách ly mặc định; nếu buộc phải chuyển thì phải đi qua quy trình ngoại lệ/ký số nguồn riêng, ngoài phạm vi CDR).
- **Không** tự động ép người dùng tuân thủ nếu tổ chức bỏ trống kiểm soát cổng USB trên máy trạm đầu cuối (endpoint port control).

### 1.4 Acceptance Criteria (Tiêu chí nghiệm thu đo lường được)
- **AC-1 (Chiều A — Immunity):** Clean Target USB (chế độ Hardware-RO bật) cắm vào máy Windows (SYSTEM/Admin), Linux (`root`), và macOS bị nhiễm ransomware/worm mô phỏng -> **0 byte thay đổi**, SHA-256 của toàn bộ partition & `usbat-manifest.json` giữ nguyên 100%.
- **AC-2 (Chiều B — Payload & 0-Day Neutralization):** Khi đưa Dirty USB chứa bộ mẫu kiểm thử gồm: (a) EICAR + PE `.exe`/`.dll` giả mạo tên `.pdf`, (b) `.lnk` gọi `cmd.exe`/`powershell.exe` + thư mục ẩn kiểu Raspberry Robin/PlugX, (c) `.docm`/`.xlsm` chứa VBA macro + DDE + external template, (d) PDF chứa JavaScript + embedded file + polyglot JPEG, (e) macOS `.app`/`.command` + Linux `.desktop`/ELF + symlink trỏ `/etc/shadow`, (f) zip bomb & zip đặt mật khẩu -> Kiosk **chặn/cách ly 100% file thực thi/script/encrypted archive**, và **100% tài liệu đầu ra ở Profile 1 là PDF/A rasterized + OCR sạch** không còn macro/JS/OLE/link ngoài.
- **AC-3 (BadUSB Hardware Defense):** Cắm thiết bị BadUSB mô phỏng composite Mass Storage + HID Keyboard (`08:*:*` + `03:*:*`) hoặc USB Ethernet (`02:*:*`) vào Cổng 1 (Dirty) -> `USBGuard` + kernel blacklist **từ chối tuyệt đối giao diện HID/Network trước khi driver gắn kết**, 0 phím được gõ vào Kiosk.
- **AC-4 (Cryptographic Provenance):** Clean USB chứa `usbat-manifest.json` + `usbat-manifest.sig` do Kiosk ký Ed25519 (khóa nằm trong TPM 2.0 / HSM nội bộ); công cụ `usbat-verify` trên Windows, Linux và macOS xác thực thành công trong `< 200ms` và phát hiện ngay nếu bất kỳ 1 bit nào bị sửa sau khi rời Kiosk.
- **AC-5 (Offline Maintainability & Latency):** Cập nhật offline ClamAV CVD + YARA rules qua **Admin Update USB ký Ed25519** thành công và từ chối gói giả mạo/rollback; thời gian xử lý gói 10 tài liệu Office/PDF (~50 trang) đạt **<= 90 giây** trên Intel N100/i5 Mini-PC.

---

## 2. Architecture & Cross-OS Data Flow (1-Way & 2-Way)

### 2.1 Kiến trúc tổng thể Trạm Kiosk Ngoại Tuyến (Layered Air-Gapped Appliance)

```mermaid
flowchart LR
    subgraph UNTRUSTED["Vùng Không Tin Cậy (Win / Linux / macOS)"]
        A["Máy A (Có thể nhiễm độc)"]
        D_USB["Dirty Source USB (Vỏ ĐỎ)\n[Mặc định coi là đã nhiễm độc]"]
        A -->|"Copy file gốc (RW)"| D_USB
    end

    subgraph KIOSK["Offline Sanitization Kiosk (Air-Gapped, Read-Only OS, Zero Network)"]
        direction TB
        P1["Cổng 1 [ĐỎ - DIRTY IN]\n+ USB Surge Protector\n+ USBGuard: CHỈ 08:06:50/62\n+ Blacklist usbhid/cdc_ether"]
        
        subgraph INGEST["Vùng Cách Ly Tiếp Nhận (Ingest MicroVM trên x86_64 KVM / FUSE RO)"]
            MNT["Mount ro,noexec,nosuid,nodev\n(Không follow symlink/ADS/special)"]
            FILTER["1. Allowlist + Magic-Byte Check\n(Chặn PE/ELF/Mach-O/.lnk/Script/EncZip)"]
            SCAN["2. ClamAV (clamd) + YARA-X\n(Offline Signed DB)"]
            CDR["3. Dangerzone v0.10.0+ CDR\n(Podman -> gVisor Sandbox)\nOffice/PDF/Ảnh -> Raw RGB Pixels"]
            EDIT["3b. [Tùy chọn Profile 2]\nEditable OOXML Stripper\n(Xóa VBA/OLE/DDE/ExtLink + mat2)"]
        end

        subgraph OUTPUT["Vùng Tái Tạo & Ký Số (Clean Host Stage - Cách ly với Ingest)"]
            RECON["4. Reconstructor\nRaw RGB -> Tesseract OCR -> PDF/A\nẢnh -> Re-encode PNG/JPEG sạch"]
            FMT["5. Wipe & Format Clean USB\n(exFAT / FAT32, xóa sạch metadata rác)"]
            SIGN["6. usbat-core Ed25519 Signer\n(Private Key trong TPM 2.0 / YubiHSM)\nXuất usbat-manifest.json + .sig"]
            AUDIT["7. Hash-Chained Audit Log\n(Append-only cục bộ + QR/Screen)"]
        end

        P2["Cổng 2 [XANH - CLEAN OUT]\n(Allowlist Serial Clean Fleet)"]
        
        P1 --> MNT --> FILTER --> SCAN
        SCAN -->|"Profile 1 (Mặc định)"| CDR --> RECON
        SCAN -->|"Profile 2 (Opt-in)"| EDIT --> FMT
        RECON --> FMT --> SIGN --> P2
        SIGN --> AUDIT
    end

    subgraph TRUSTED["Vùng Đích (Win / Linux / macOS / Máy in)"]
        C_USB["Clean Target USB (Vỏ XANH)\n[Gạt Hardware-RO = LOCK ngay khi rút]"]
        B["Máy B / Máy in\n(+ usbat-verify CLI tùy chọn)"]
        C_USB -->|"Chỉ đọc phần cứng (RO)"| B
    end

    D_USB -->|"Cắm vật lý"| P1
    P2 -->|"Eject + Đèn XANH"| C_USB
```

### 2.2 Chi tiết 6 lớp phòng thủ bên trong Trạm Kiosk

1. **Lớp 0 — Cách ly Vật lý & Hệ điều hành Bất biến (Hardware Air-Gap & Immutable OS):**
   - **Zero Network:** Tháo bỏ vật lý card M.2 Wi-Fi/Bluetooth; vô hiệu hóa trong UEFI + bịt vật lý cổng RJ45 (trên Pi 5 dùng `dtoverlay=disable-wifi,disable-bt` + cắt/vô hiệu hóa module mạng trong kernel).
   - **Immutable Read-Only RootFS:** Hệ điều hành Debian Trixie tối giản đóng gói dưới dạng `SquashFS` bảo vệ bằng **`dm-verity`** (gắn với UEFI Secure Boot trên x86_64); mọi ghi tạm nằm hoàn toàn trên `tmpfs` (RAM) và bị hủy sạch sau mỗi phiên (bắt buộc reboot nóng/lạnh nếu phát hiện cảnh báo bất thường hoặc lỗi sandbox).
   - **Chống BadUSB ngay lúc boot:** Tắt USB Boot trong UEFI, khóa mật khẩu UEFI Admin; trang bị mạch **USB Overvoltage/Surge Protector** (~15 USD) nối tiếp trước Cổng 1 (ĐỎ) để chống tấn công vật lý USB Killer làm cháy bo mạch.

2. **Lớp 1 — Kiểm soát Thiết bị USB (`USBGuard` + Kernel Driver Blacklist):**
   - Cổng 1 (ĐỎ) và Cổng 2 (XANH) được gán cố định theo **đường dẫn vật lý (`via-port`)**.
   - Quy tắc `USBGuard` nghiêm ngặt:
     ```text
     # Từ chối mọi thiết bị composite chứa HID (03), CDC/Network (02/e0), hoặc Hub (09)
     reject with-interface one-of { 03:*:* 02:*:* e0:*:* 09:*:* }
     # Chỉ cho phép đúng thiết bị thuần USB Mass Storage (BOT 08:06:50 hoặc UAS 08:06:62)
     allow with-interface equals { 08:06:50 } via-port "1-1"
     allow with-interface equals { 08:06:62 } via-port "1-1"
     # Cổng 2 (Clean) có thể khóa chặt thêm theo danh sách Serial nội bộ
     ```
   - **Vá lỗ hổng bypass `USBGuard` theo VID:PID (Pulse Security 2024):** Blacklist cứng các kernel module `usbhid`, `hid_generic`, `cdc_ether`, `rndis_host`, `usbserial`, `btusb`, `iwlwifi`, `r8152` (`install <mod> /bin/false` trong `/etc/modprobe.d/`) để dù thiết bị có giả mạo VID:PID nhằm tải driver đặc thù của kernel cũng hoàn toàn vô hiệu.

3. **Lớp 2 — Tiếp nhận An toàn & Chống 0-Day Trình phân tích Filesystem (Ingest Isolation):**
   - **Điểm yếu tinh vi của Kiosk thông thường (như CIRCLean đời cũ):** Gắn (mount) trực tiếp phân vùng NTFS/exFAT/ext4 từ USB bẩn vào Linux host kernel có thể bị khai thác **0-day trong driver filesystem của kernel**.
   - **Giải pháp hai cấp độ của Paradigm 4:**
     - **Chế độ High-Assurance (Khuyến nghị trên x86_64 Intel N100/i5 có Intel VT-x):** Truyền block device của Cổng 1 ở chế độ `readonly=on` vào một **Ingest MicroVM dùng một lần (QEMU/KVM hoặc Firecracker)** không có quyền truy cập Cổng 2 và không thấy khóa ký Ed25519. Dữ liệu sau khi giải mã thành mảng pixel RGB thô đi qua kênh `virtio-vsock` ra vùng Output để tái tạo PDF/A và ký số. Xong phiên, hủy toàn bộ MicroVM!
     - **Chế độ Standard (Raspberry Pi 5 ARM64 / tối giản):** Mount trong mount-namespace tách biệt với `ro,noexec,nosuid,nodev` ưu tiên user-space FUSE (`ntfs-3g`, `fuse-exfat` chạy trong sandbox `bubblewrap`/seccomp), tuyệt đối không follow symlink, bỏ qua NTFS Alternate Data Streams (ADS), special device nodes, và file ẩn hệ thống.

4. **Lớp 3 — Lọc Danh sách trắng theo Magic-Byte + Quét Đa Lớp (Allowlist + ClamAV + YARA-X):**
   - Kiểm tra **magic bytes thực tế** (không tin phần mở rộng tên file): chặn và cách ly ngay toàn bộ PE (`4D 5A` — `.exe/.dll/.sys/.scr`), ELF (`7F 45 4C 46`), Mach-O (`CF FA ED FE` / `CA FE BA BE`), `.lnk` (`4C 00 00 00`), `.msi`/OLE installer, `.iso/.img/.vhd`, `.hta`, `.chm`, `.desktop`, macOS `.app` bundle, mọi script (`.ps1/.bat/.vbs/.js/.wsf/.sh/.py/.command`).
   - **Giải nén đệ quy an toàn (Archive Unpacking):** `.zip/.7z/.rar/.tar.gz` được giải nén trong sandbox với giới hạn cứng: `max_depth = 3`, `max_compression_ratio = 50:1` (chống zip bomb), `max_unpacked_size = 2 GB`. Mọi file bên trong phải qua lại toàn bộ pipeline từ Lớp 3. **File nén đặt mật khẩu (encrypted archive) bị cách ly mặc định** vì là kênh qua mặt AV/CDR phổ biến nhất.
   - Quét bằng **ClamAV (`clamd`)** + **YARA-X** (Rust native, bộ rule phát hiện macro độc hại, script nhúng, polyglot, PlugX/Raspberry Robin IOC).

5. **Lớp 4 — Tái cấu trúc Nội dung CDR Hai Chế độ (Tiered CDR):**
   - **Profile 1 — STRICT PIXEL-CDR (Mặc định, độ đảm bảo cao nhất):**
     - **Tài liệu (`.docx/.doc/.xlsx/.xls/.pptx/.ppt/.odt/.rtf/.pdf`):** Chạy qua **Dangerzone v0.10.0+** (container Debian Trixie + LibreOffice 25.x + PyMuPDF chạy bên trong **gVisor sandbox** lồng trong rootless Podman với `--network=none`, không mount host FS, đọc input qua `stdin` và trả **raw uncompressed RGB pixels** qua `stdout`). Bên ngoài gVisor, tiến trình Reconstructor sạch tạo mới **PDF/A có thể tìm kiếm (Tesseract OCR `vie+eng`)**. Toàn bộ macro, JavaScript, font độc hại, đối tượng OLE nhúng, liên kết ngoài, và 0-day parser bị tiêu diệt hoàn toàn ở biên giới pixel.
     - **Hình ảnh (`.jpg/.png/.webp/.bmp/.tif/.gif`):** Giải mã ra raw RGB bitmap trong sandbox -> mã hóa lại thành PNG/JPEG mới hoàn toàn (xóa sạch EXIF, ICC profile lạ, thumbnail, dữ liệu ẩn cuối file/polyglot). Chặn hoặc rasterize `.svg`/`.eps` (vì chứa JS/XXE).
     - **Văn bản thuần (`.txt/.csv/.json/.md`):** Chuẩn hóa UTF-8 hợp lệ, loại bỏ ký tự điều khiển ẩn/bidi override (`U+202E` giả mạo đuôi file!), kiểm tra và cảnh báo/vô hiệu hóa CSV Formula Injection (`=`, `+`, `-`, `@`).
   - **Profile 2 — EDITABLE XML SANITIZE (Tùy chọn chủ động — Opt-in có cảnh báo):**
     - Dành riêng cho nghiệp vụ bắt buộc phải chỉnh sửa tiếp file `.xlsx` (giữ công thức) hoặc `.docx` (giữ định dạng/bảng biểu).
     - Chạy trong sandbox gVisor/bubblewrap: chuyển đổi định dạng nhị phân cũ (`.doc/.xls/.ppt`) sang OOXML; giải nén cấu trúc XML -> **xóa cưỡng bức** `vbaProject.bin` (macro), `activeX/`, `embeddings/` (OLE), trường DDE, mọi quan hệ `TargetMode="External"` (ngăn tải remote template/UNC SMB leak), chạy `mat2`/OOXML scrubber xóa metadata -> đóng gói lại ZIP chuẩn hóa -> quét lại ClamAV + YARA.
     - **Ghi nhãn minh bạch:** File xuất ra từ Profile 2 được ghi rõ `"sanitization_profile": "editable_ooxml_strip"` trong `usbat-manifest.json` để người nhận và hệ thống đầu cuối biết rõ đây **không phải** độ đảm bảo chống 0-day mức pixel.

6. **Lớp 5 — Làm sạch Đích, Ký Chứng thư `usbat-core` & Audit Chuỗi Băm:**
   - Xóa sạch bảng phân vùng & định dạng mới Cổng 2 (`wipefs -a` + `mkfs.exfat` hoặc `mkfs.vfat` theo tùy chọn tương thích máy in/OT), đảm bảo không còn rác/file ẩn từ phiên trước.
   - Ghi dữ liệu sạch + tạo báo cáo tóm tắt (`SANITATION_REPORT.txt`) liệt kê file đã làm sạch và file bị chặn/lý do chặn.
   - Dùng **`usbat-core` (Ed25519)** ký `usbat-manifest.json` -> `usbat-manifest.sig` (chứa SHA-256 mọi file sạch, `sanitization_profile`, phiên bản ClamAV/YARA/Dangerzone digest, `station_id`, timestamp, và `audit_chain_hash`). Khóa bí mật Ed25519 lưu trong **TPM 2.0** (x86_64) hoặc **YubiHSM/Nitrokey nội bộ** (không trích xuất được ra RAM/đĩa).
   - Đồng bộ dữ liệu (`sync`), ngắt gắn kết (`umount`), cắt nguồn cổng USB nếu hỗ trợ (`uhubctl`), bật đèn **XANH** + bíp hoàn tất -> nhắc người dùng **gạt khóa cứng Hardware-RO sang LOCK** trước khi rút cắm sang máy đích.

---

### 2.3 Luồng dữ liệu Xuyên Hệ điều hành (1-Chiều & 2-Chiều)

#### A. Luồng 1-Chiều (1-Way Read-Only Delivery: Máy A [Bất kỳ OS] -> Máy B [Win / Linux / macOS / Máy in])
1. **Tại Máy A (Windows / Linux / macOS — coi là không tin cậy):** Cắm **Dirty USB (ĐỎ)** (định dạng exFAT/NTFS/FAT32 đều được Kiosk đọc), sao chép tài liệu cần chuyển.
2. **Tại Trạm Kiosk:**
   - Cắm **Dirty USB (ĐỎ)** vào `PORT 1 [DIRTY]`.
   - Gạt khóa **Clean Target USB (XANH)** về chế độ `RW`, cắm vào `PORT 2 [CLEAN]`.
   - Kiosk tự chạy pipeline (mặc định Profile 1 Strict Pixel-CDR). Xong phiên -> báo XANH & eject.
3. **Chuyển giao & Khóa phần cứng:** Rút **Clean Target USB (XANH)** và **gạt công tắc Hardware-RO sang `LOCK` ngay tại trạm Kiosk**.
4. **Tại Máy B (Windows / Linux / macOS / Máy in):**
   - Cắm Clean USB (đang ở trạng thái **Hardware-RO**).
   - Nếu là máy tính (Win/Linux/macOS): chạy `usbat-verify` (hoặc daemon tự động kiểm tra chữ ký Ed25519 khớp khóa công khai của Kiosk tổ chức) -> mở/sao chép dữ liệu an toàn.
   - Nếu là máy in / máy chiếu / thiết bị nhúng: đọc thẳng file PDF/A chuẩn hóa từ phân vùng exFAT/FAT32; thiết bị nhúng không thể ghi ngược bất kỳ thứ gì lên USB.

#### B. Luồng 2-Chiều (2-Way Bidirectional Cross-OS: Máy A <-> Máy B)
> **Quy tắc bất biến (No-Backflow Rule):** **TUYỆT ĐỐI KHÔNG** mở khóa Clean USB trên Máy B để ghi ngược dữ liệu rồi cắm thẳng về Máy A (làm vậy sẽ tái tạo *Read-Write Paradox*). **Mọi chiều di chuyển giữa hai máy thuộc hai miền tin cậy khác nhau ĐỀU phải đi qua Trạm Kiosk.**

- **Chiều đi (A -> B):** Thực hiện y hệt Luồng 1-Chiều ở trên (`Máy A -> Dirty USB ĐỎ -> Kiosk -> Clean USB XANH [LOCK RO] -> Máy B`).
- **Chiều về (B -> A):** Có 2 mô hình triển khai tùy phân cấp tin cậy:
  1. **Mô hình Đối xứng (Peer-to-Peer Cross-OS — cả A và B đều không tin cậy tuyệt đối):**
     - Máy B ghi tài liệu phản hồi ra **Dirty USB ĐỎ #2** (hoặc người dùng dùng chính Clean USB mở khóa RW để nhận file từ B, nhưng **theo quy ước vận hành nó lập tức hạ cấp thành "Bẩn"** — khuyến nghị dùng cặp 2 USB riêng ĐỎ/XANH để không bao giờ nhầm lẫn!).
     - Mang USB chứa dữ liệu từ B quay lại Cổng 1 (`DIRTY`) của Kiosk -> Kiosk khử độc -> xuất sang Clean USB XANH -> gạt `LOCK RO` -> cắm vào Máy A.
  2. **Mô hình Mạng Mật <-> Mạng Ngoài (High-Trust Zone -> Low-Trust Zone):**
     - Khi xuất tài liệu *từ vùng sạch (High-Trust)* ra *vùng không tin cậy (Low-Trust)*: Máy B (High-Trust) ghi ra USB Xuất chuyên dụng -> **gạt khóa cứng sang `LOCK RO`** -> cắm vào Máy A (Low-Trust). Máy A chỉ đọc được, không thể lây virus vào USB Xuất. Tuy nhiên, nếu USB Xuất quay trở lại vùng High-Trust thì **bắt buộc qua Kiosk xóa trắng (wipe) ở cấp block** trước khi tái sử dụng (đề phòng rủi ro phần cứng/tráo USB).

#### C. Luồng Cập nhật Offline cho Trạm Kiosk (Signed Offline Update Bundle)
- Trên 1 máy Admin có mạng sạch: chạy script `usbat-admin-pack` dùng **`cvdupdate`** tải bản mới nhất của ClamAV (`main.cvd`, `daily.cvd`, `bytecode.cvd`), đồng bộ YARA rules và tùy chọn OCI tarball đã ký Cosign của `dangerzone-image`.
- Đóng gói thành `usbat-update-<epoch>.tar.zst`, ký bằng **Ed25519 Admin Update Key** (khóa riêng biệt, khác khóa ký manifest của Kiosk) -> chép lên **Admin Update USB (VÀNG)**.
- Cắm vào Kiosk cùng nút/chế độ Maintenance -> Kiosk xác thực chữ ký Ed25519 bằng khóa công khai nướng cứng trong `SquashFS` read-only + kiểm tra số **`epoch` tăng đơn điệu (chống downgrade/rollback attack)** -> nạp DB vào phân vùng dữ liệu đã ký (tách biệt rootfs) -> tự khởi động lại.

---

## 3. Matrix vs All Attack Vectors (Direction A & B across Windows / Linux / macOS)

### 3.1 Kiểm định Tuân thủ 5 Định luật First-Principles (`EVIDENCE_PACKET.md`)

| Định luật First-Principles | Cách Paradigm 4 xử lý | Tuân thủ? |
| :--- | :--- | :---: |
| **1. Block-Layer Sovereignty** | Không ảo tưởng chặn ghi bằng phần mềm khi USB ở chế độ RW. Chấp nhận Dirty USB bị ghi/nhiễm; bảo vệ Clean USB bằng **Hardware Write-Protect** ở tầng controller khi cắm máy đích. | **100%** |
| **2. NTFS ACL Cross-OS Collapse** | Không dùng NTFS ACL làm biên giới bảo mật xuyên OS. Clean USB dùng **exFAT/FAT32** + Hardware-RO + chữ ký **Ed25519** kiểm chứng toàn vẹn độc lập OS. | **100%** |
| **3. Writable Folder Malware Channel** | Loại bỏ hoàn toàn thư mục ghi chung (`DATA_*`) trên USB khi đi qua máy đích: trên máy đích Clean USB ở chế độ **chỉ đọc vật lý (RO)**; mọi ghi chép chỉ diễn ra trên Dirty USB bị cô lập trước Kiosk. | **100%** |
| **4. Encryption != Anti-Virus** | Không dùng mã hóa để chống virus. Mã hóa (ví dụ IronKey PIN-pad AES-256-XTS) chỉ là lớp tùy chọn bảo vệ **bí mật dữ liệu khi mất USB**; chống virus do **Kiosk CDR + Hardware-RO** đảm nhiệm. | **100%** |
| **5. Read-Write Paradox** | Giải quyết triệt để bằng **Active Physical Boundary (Kiosk 2-USB + Hardware-RO)**: không có một chiếc USB bị động nào vừa mở ghi trên máy bẩn vừa đi thẳng sang máy sạch. | **100%** |

### 3.2 Ma trận Phòng thủ theo Vector Tấn công (Chiều A & Chiều B trên Win / Linux / macOS / Nhúng)

> **Ký hiệu mức bảo vệ:** `BLOCKED (Cứng)` = chặn ở tầng phần cứng/kiến trúc, không phụ thuộc chữ ký AV; `NEUTRALIZED (CDR)` = tiêu diệt cấu trúc tấn công nhờ tái cấu trúc pixel; `DETECTED` = phát hiện giả mạo/chặn theo chữ ký; `PARTIAL / RESIDUAL` = còn rủi ro tồn dư (nêu rõ).

| Chiều | Vector tấn công cụ thể | Windows (User & Admin/SYSTEM) | Linux (User & Root) | macOS (User & Root/SIP bypass) | Máy in / Thiết bị nhúng | Cơ chế bảo vệ lõi của Paradigm 4 |
| :---: | :--- | :--- | :--- | :--- | :--- | :--- |
| **A** | **Worm lây ngược / giấu file / tạo `.lnk` lên USB** (Raspberry Robin, PlugX, 2026 crypto-stealer) | **BLOCKED (Cứng)** với Clean USB Hardware-RO *(nếu USB thường: DETECTED qua Ed25519 khi kiểm tra lại)* | **BLOCKED (Cứng)** với Hardware-RO | **BLOCKED (Cứng)** với Hardware-RO | **BLOCKED (Cứng)** với Hardware-RO | Dirty USB bị nhiễm không gây hại vì không bao giờ cắm máy sạch. Clean USB khóa RO ở tầng firmware controller -> SCSI `WRITE(10)` bị từ chối ở mọi OS. |
| **A** | **Ransomware mã hóa toàn bộ dữ liệu trên USB** | **BLOCKED (Cứng)** với Hardware-RO | **BLOCKED (Cứng)** với Hardware-RO | **BLOCKED (Cứng)** với Hardware-RO | N/A | Công tắc vật lý ngắt ghi ở controller -> ngay cả `SYSTEM`/`root` cũng không ghi đè được sector. |
| **A** | **Phá hoại MBR/GPT, xóa/sửa Root & vượt NTFS ACL** | **BLOCKED (Cứng)** với Hardware-RO | **BLOCKED (Cứng)** với Hardware-RO *(không còn phụ thuộc NTFS ACL)* | **BLOCKED (Cứng)** với Hardware-RO | **BLOCKED (Cứng)** | Không dựa vào NTFS ACL. Chữ ký Ed25519 phát hiện ngay bất kỳ thay đổi nào nếu dùng USB không có khóa RO. |
| **B** | **File thực thi nhị phân & DLL Side-Loading** (`.exe`, `.dll`, `.msi`, ELF, Mach-O, PlugX signed loader + rogue DLL) | **BLOCKED (Cứng)** | **BLOCKED (Cứng)** | **BLOCKED (Cứng)** | **BLOCKED (Cứng)** | Magic-byte allowlist chặn 100% header PE (`MZ`), ELF, Mach-O bất kể đổi tên hay giấu trong thư mục ẩn/file nén. |
| **B** | **Shortcut & Launcher độc hại** (`.lnk`, `.url`, `.scf`, `autorun.inf`, Linux `.desktop`, macOS `.app`/`.command`) | **BLOCKED (Cứng)** | **BLOCKED (Cứng)** | **BLOCKED (Cứng)** | **BLOCKED (Cứng)** | Chặn theo magic-byte + đuôi file + cấu trúc thư mục `.app`; Clean USB được format mới hoàn toàn, xóa mọi file ẩn/ADS. |
| **B** | **Script & LOLBin Trigger** (`.ps1`, `.bat`, `.vbs`, `.js`, `.wsf`, `.hta`, `.sh`, `.py`, `.scpt`) | **BLOCKED (Cứng)** | **BLOCKED (Cứng)** | **BLOCKED (Cứng)** | **BLOCKED (Cứng)** | Không nằm trong danh sách trắng; bị cách ly tại Lớp 3 trước khi sao chép. |
| **B** | **Office Macro, DDE, ActiveX, External Template** (`.docm`, `.xlsm`, `.doc`, `.rtf`, `.odt`) | **NEUTRALIZED (CDR)** *(Profile 1: 100%; Profile 2: chặn macro/DDE/ExtLink)* | **NEUTRALIZED (CDR)** | **NEUTRALIZED (CDR)** | **NEUTRALIZED (CDR)** | Dangerzone chuyển đổi sang raw RGB pixels -> PDF/A (không còn mã VBA/OLE/XML). Profile 2 tước bỏ `vbaProject.bin`, OLE, `TargetMode="External"`. |
| **B** | **0-Day trình đọc PDF / Office / Ảnh / OS Thumbnailer** (Adobe, Preview.app, Evince, WebP/JPEG/TIFF/Font/JBIG2) | **NEUTRALIZED (CDR)** *(Profile 1)* / **PARTIAL** *(Profile 2 Editable)* | **NEUTRALIZED (CDR)** *(Profile 1)* | **NEUTRALIZED (CDR)** *(Profile 1)* | **NEUTRALIZED (CDR)** *(Profile 1)* | Profile 1 tiêu diệt toàn bộ cấu trúc parser phức tạp qua biên giới **raw RGB pixel trong gVisor**. *(Lưu ý: Profile 2 Editable còn rủi ro tồn dư với 0-day XML parser của MS Office!)* |
| **B** | **File nén lồng nhau, Zip Bomb, Polyglot, Encrypted Zip** | **BLOCKED / NEUTRALIZED** | **BLOCKED / NEUTRALIZED** | **BLOCKED / NEUTRALIZED** | **BLOCKED / NEUTRALIZED** | Giải nén có giới hạn độ sâu/tỷ lệ trong sandbox; từng file con qua lại full CDR; **file nén có mật khẩu bị chặn mặc định**. |
| **B** | **Container vượt MOTW / Quarantine** (`.iso`, `.img`, `.vhd`, `.dmg`, `.pkg`) | **BLOCKED (Cứng)** | **BLOCKED (Cứng)** | **BLOCKED (Cứng)** | **BLOCKED (Cứng)** | Không nằm trong allowlist -> chặn 100%, không cho phép mount lồng. |
| **B** | **BadUSB (Composite HID Keyboard / Rogue USB Ethernet / RNDIS)** | **BLOCKED (Kiến trúc)** | **BLOCKED (Kiến trúc)** | **BLOCKED (Kiến trúc)** | **BLOCKED (Kiến trúc)** | USB lạ **KHÔNG BAO GIỜ cắm vào máy trạm B**; tại Kiosk bị chặn cứng bằng `USBGuard` (`08:06:50/62` only) + blacklist kernel driver `usbhid`/`cdc_ether`/`rndis_host` + không có mạng. |
| **B** | **Rác metadata xuyên OS & Bidi spoofing** (`._*`, `.DS_Store`, `U+202E` RLO fake `.pdf.exe`, EXIF GPS) | **BLOCKED (Cứng)** | **BLOCKED (Cứng)** | **BLOCKED (Cứng)** | **BLOCKED (Cứng)** | Chuẩn hóa tên file ASCII/UTF-8 sạch (tước ký tự điều khiển Bidi), loại bỏ toàn bộ resource fork/ADS, re-encode ảnh xóa sạch EXIF. |

---

## 4. Load-Bearing Assumptions & Worst-Case Failure Path (Đánh giá thẳng thắn — Không tô hồng)

### 4.1 5 Giả định Chịu lực (Load-Bearing Assumptions — LBA)

1. **LBA-1 — Tuân thủ của Con người (Điểm yếu lớn nhất của Paradigm 4):**
   - Toàn bộ kiến trúc Kiosk sụp đổ nếu người dùng vội việc, lười đi bộ 20 mét ra trạm Kiosk, và **cắm thẳng Dirty USB vào laptop** ("chỉ lần này thôi").
   - **Sự thật phũ phàng:** Một Kiosk đứng một mình *không có* chính sách chặn USB lạ trên máy trạm đầu cuối chỉ là biện pháp **tự nguyện (advisory)**, tỷ lệ bị qua mặt trong thực tế văn phòng rất cao.
   - **Điều kiện cần để LBA-1 đứng vững:** Bắt buộc kết hợp kiểm soát đầu cuối (Endpoint Enforcement): Windows GPO/Device Installation Restrictions (`deploy/gpo-wdac/`), Linux `USBGuard`, macOS MDM/Defender Device Control chỉ cho phép mount **đúng lô Clean Target USB đã đăng ký Serial/VID:PID** (hoặc yêu cầu `usbat-verify` xác nhận chữ ký Kiosk trước khi mở file).

2. **LBA-2 — Kỷ luật Phân vai 2 USB (Dirty ĐỎ vs Clean XANH) & Thao tác Gạt khóa RO:**
   - Nếu người dùng cắm nhầm USB Xanh (đang mở khóa RW) vào máy bẩn, hoặc quên gạt khóa Hardware-RO trước khi cắm sang máy đích có ẩn virus, **Chiều A bị phá vỡ** (dù chữ ký Ed25519 vẫn phát hiện được tệp bị sửa ở bước kiểm tra tiếp theo).
   - **Giảm thiểu cơ học:** Vỏ/dây đeo phân màu rõ ràng (ĐỎ = Bẩn, XANH = Sạch), Kiosk chỉ chấp nhận ghi lên Cổng 2 đối với các USB có Serial thuộc `Clean Fleet` đã đăng ký, và màn hình Kiosk hiện cảnh báo lớn nhắc gạt khóa RO.

3. **LBA-3 — Đánh đổi Độ trung thực Định dạng (Pixel-CDR vs File cần Chỉnh sửa / Phi tài liệu):**
   - **Dangerzone Pixel-CDR là vũ khí diệt 0-day mạnh nhất**, nhưng nó **phá hủy hoàn toàn tính năng chỉnh sửa**: bảng tính Excel mất toàn bộ công thức/PivotTable, file Word mất style/Track Changes, file PowerPoint thành slide tĩnh, dung lượng PDF tăng 2x–5x, và thời gian xử lý chậm hơn copy thường (40–90 giây/lô 10 file).
   - Khi người dùng *bắt buộc* phải trao đổi file `.xlsx` giữ công thức (kế toán), file `.dwg` (CAD), hoặc mã nguồn/installer -> họ phải dùng **Profile 2 (Editable OOXML Strip)** hoặc kênh ngoại lệ. **Thừa nhận thẳng:** Ngay khi tắt Pixel-CDR để chuyển sang Profile 2, khả năng phòng vệ trước **0-day khai thác XML/DrawingML parser của Microsoft Office** giảm xuống mức phụ thuộc chữ ký ClamAV/YARA (vẫn chặn được macro, DDE, OLE, remote template).

4. **LBA-4 — Kỷ luật Cập nhật Offline (Air-Gap Maintenance Debt):**
   - Vì Kiosk không có mạng, nếu quản trị viên quên chạy quy trình nạp **Admin Update USB ký Ed25519** hàng tuần/tháng, bộ chữ ký ClamAV & YARA sẽ cũ dần và lỗ hổng mới trong LibreOffice/gVisor/Linux kernel sẽ chậm được vá.
   - *Điểm vớt thực tế:* Nhờ có **Pixel-CDR (Dangerzone)** làm tuyến chính, ngay cả khi chữ ký ClamAV cũ 3 tháng, Kiosk vẫn vô hiệu hóa được 0-day tài liệu & macro mới nhất. Tuy nhiên, rủi ro bị khai thác chính bộ parser bên trong Kiosk sẽ tăng lên nếu không cập nhật định kỳ bản ảnh OS & container.

5. **LBA-5 — Giới hạn Tính di động (Stationary Footprint Gap):**
   - Trạm Kiosk đặt cố định tại văn phòng/phòng kỹ thuật **không bảo vệ được kịch bản cá nhân đi công tác 1-1** tại khách hàng, quán cà phê, hay đi in ngoài tiệm (trừ khi mang theo bộ Kiosk mini Raspberry Pi 5 + pin dự phòng 27W ~350g và chấp nhận chờ 2–4 phút). Trong bối cảnh công tác lưu động, Paradigm 4 cần kết hợp với **Clean USB khóa cứng Hardware-RO** (cho chiều mang tài liệu ra ngoài in/trình chiếu mà không bị lây ngược).

### 4.2 Các Kịch bản Thất bại Nghiêm trọng Nhất (Worst-Plausible-Case Failure Paths)

| # | Kịch bản Thất bại (Attack Tree) | Khả năng xảy ra | Hậu quả nếu xảy ra | Biện pháp Chặn / Giảm thiểu trong thiết kế | Rủi ro tồn dư (Residual Risk) |
| :-: | :--- | :---: | :--- | :--- | :--- |
| **F1** | **Human Bypass (Người dùng cắm thẳng Dirty USB vào máy trạm):** Bỏ qua Kiosk vì vội hoặc Kiosk báo chặn file `.xlsm`/`.zip` có mật khẩu -> cắm trực tiếp vào laptop Windows/Mac/Linux -> Raspberry Robin / PlugX lây lan ngay lập tức. | **CAO** *(nếu thiếu Endpoint Control)* | Phá vỡ toàn bộ mục tiêu Chiều A & B. | Khóa cổng USB trên endpoint (`deploy/gpo-wdac/`, `USBGuard`, MDM) chỉ cho phép Serial của Clean Fleet; triển khai Profile 2 có kiểm soát cho file Office cần sửa để giảm động cơ vượt rào. | Trung bình trên thiết bị cá nhân không được quản trị (BYOD) hoặc máy in ngoài tiệm. |
| **F2** | **Khai thác 0-Day Kernel Filesystem / USB Stack tại Cổng 1 Kiosk:** Kẻ tấn công tạo ảnh phân vùng NTFS/exFAT/ext4 dị dạng có chủ đích trên Dirty USB -> khi Kiosk mount Cổng 1 -> kích hoạt 0-day trong Linux kernel FS driver (hoặc xHCI USB stack) -> chiếm quyền root trên Kiosk -> chèn mã độc vào Clean USB Cổng 2. | **THẤP** *(nhắm mục tiêu / APT)* | Kiosk bị chiếm quyền trong phiên; tệ nhất là tạo file bẩn trên Clean USB. | **(1) Ingest MicroVM (KVM/VT-x trên x86_64)** cô lập hoàn toàn việc mount filesystem khỏi host & Cổng 2; **(2) Read-only `dm-verity` OS + Cold Reset** chặn bền bỉ (persistence); **(3) Khóa ký Ed25519 nằm trong TPM 2.0** (không trích xuất được) + **Output Gate** trên Host chỉ ký file vượt qua kiểm tra cấu trúc PDF/A sạch. | **0-day tầng USB xHCI Host Controller** (bên dưới lớp MicroVM) vẫn có thể chiếm host trong 1 phiên trước khi reboot. |
| **F3** | **Chuỗi Escape 3 tầng khỏi Dangerzone (APT cấp quốc gia):** Tài liệu khai thác đồng thời: (1) 0-day LibreOffice/PyMuPDF + (2) 0-day thoát gVisor `runsc` + (3) 0-day thoát Linux container -> lây sang Cổng 2. | **RẤT THẤP** *(chi phí chuỗi 3x 0-day cực lớn)* | Nhiễm Clean USB trong 1 phiên; không thể tự truyền dữ liệu ra ngoài (air-gapped). | Kiosk air-gapped (không mạng để C2/exfiltrate), chạy trong Ingest MicroVM (tầng cách ly thứ 4), cập nhật container Dangerzone đã ký Cosign định kỳ, và reset trạng thái sau phiên. | Tồn dư cực nhỏ nhưng khác 0 (chính tài liệu security model của Dangerzone cũng khẳng định điều này). |
| **F4** | **Tấn công Chuỗi cung ứng / Rò rỉ Khóa ký hoặc USB Killer vật lý:** (a) Admin Update USB bị giả mạo; (b) Kẻ tấn công cắm USB Killer phóng điện cao áp đốt chết cổng USB của Kiosk gây gián đoạn (DoS). | **TRUNG BÌNH** *(với DoS vật lý)* | Kiosk ngừng hoạt động -> buộc người dùng dễ phát sinh hành vi **F1 (Bypass)**. | (a) Update bundle phải ký Ed25519 + monotonic epoch; (b) Lắp **USB Surge/Overvoltage Protector** (~15 USD) phía trước Cổng 1 (hỏng thay ngay trong 1 phút) và luôn giữ 1 trạm/thẻ nhớ OS dự phòng (cold spare). | Thiết bị phần cứng Kiosk vẫn có thể bị phá hoại vật lý nếu đặt nơi không có giám sát; Kiosk đóng vai trò **"lá chắn hy sinh" (~200 USD)** bảo vệ mạng/máy trạm đắt tiền hơn. |

---

## 5. Cost, BOM, UX & Concrete Build Roadmap Reusing `usbat-core`

### 5.1 So sánh Phần cứng & Bảng Dự toán BOM Thực tế (Cập nhật giá thị trường cuối 2026)

> **Cảnh báo kỹ thuật thực tế (Kiểm chứng 2025–2026):**
> 1. **Gói cài đặt chính thức Dangerzone trên Linux (`v0.10.0` / `0.11.1`) hiện mới hỗ trợ `x86_64`**, trong khi gói `.deb`/`.rpm` cho `linux/aarch64` vẫn ở backlog (`freedomofpress/dangerzone#1380`). Tuy nhiên, container image đã ký Cosign `freedomofpress/dangerzone-image` **CÓ sẵn bản `linux/arm64`** (phục vụ Apple Silicon), nên Raspberry Pi 5 vẫn chạy được bằng cách để daemon Rust `usbat-kiosk` gọi trực tiếp container `linux/arm64` qua Podman + gVisor!
> 2. Do giá RAM tăng trong năm 2026, tổng chi phí trọn bộ **Raspberry Pi 5 8GB + nguồn + vỏ + tản nhiệt + NVMe/SD** (~180–240 USD) đã tiến rất sát một **Mini-PC x86_64** (Intel N100/N150 hoặc Mini-PC doanh nghiệp tân trang có sẵn **Intel VT-x, TPM 2.0, UEFI Secure Boot, RAM 16GB**).

#### A. BOM Trạm Kiosk (1 trạm dùng chung cho 10–50 người)

| Hạng mục | Lựa chọn A — **Khuyến nghị Production (x86_64 Mini-PC)** | Lựa chọn B — **Di động / Tiết kiệm điện (ARM64 Pi 5)** | Tham chiếu Thương mại (OPSWAT / TYREX) |
| :--- | :--- | :--- | :--- |
| **Máy chủ Kiosk** | Mini-PC cũ doanh nghiệp (ThinkCentre M720q / OptiPlex Micro i3/i5, 16GB RAM, SSD 256GB, **TPM 2.0 + Intel VT-x**): **~115–160 USD** *(hoặc Intel N100/N150 16GB mới: **~190–260 USD**)* | Raspberry Pi 5 **8GB** *(bản 4GB dễ OOM khi chạy đồng thời `clamd` ~1.5GB + LibreOffice + OCR)* + Active Cooler + Nguồn 27W + Vỏ + SD/NVMe 64GB: **~170–220 USD** *(bản 4GB tuần tự: ~115–140 USD)* | Phần cứng Kiosk chuyên dụng + License hàng năm |
| **Hiển thị & Tương tác** | Màn hình cảm ứng HDMI 5"–7" (hiện tiến trình, danh sách file chặn, nút chọn Profile): **~35–50 USD** | 3 đèn LED GPIO (Đỏ/Vàng/Xanh) + Còi Buzzer + Màn OLED nhỏ (hoặc HDMI 5"): **~10–35 USD** | Màn hình tích hợp sẵn |
| **Cổng vật lý & Bảo vệ** | 2 dây nối panel-mount USB 3.0 gắn nhãn **ĐỎ (DIRTY)** / **XANH (CLEAN)** + 1 **USB Surge Protector** cho Cổng ĐỎ + nắp bịt RJ45: **~20–30 USD** | Tương tự: **~20–30 USD** | Tích hợp sẵn |
| **TỔNG CHI PHÍ / TRẠM** | **~170–240 USD** (máy tân trang) / **~245–340 USD** (N100/N150 mới) | **~145–285 USD** | **5.000 – 25.000+ USD / trạm** |
| **Năng lực cách ly vượt trội** | Có **Intel VT-x (Ingest MicroVM)** + **TPM 2.0** + **UEFI Secure Boot** + gói Dangerzone `x86_64` chính thức; nhanh gấp **2–3x** khi OCR. | Nhỏ gọn, tiêu thụ ~5–10W, dễ bỏ balo kèm pin dự phòng; không có TPM 2.0 tích hợp (cần thêm USB HSM ~40 USD nếu muốn khóa phần cứng). | Multi-AV (30+ engine) + Deep CDR thương mại |

#### B. BOM USB Cặp Đôi (Chi phí theo mỗi người dùng / bộ luân chuyển)

| Cấu hình Cặp USB | Dirty Source USB (Vỏ ĐỎ) | Clean Target USB (Vỏ XANH) | Tổng / cặp | Mức bảo vệ Chiều A |
| :--- | :--- | :--- | :---: | :--- |
| **Gói Chuẩn (Tối ưu chi phí)** | USB 3.2 32–64GB phổ thông (**~6–8 USD**) | **Netac U335S** (có công tắc Hardware-RO cơ học, 32–64GB): **~15–25 USD** | **~21–33 USD** | **Mạnh** (Hardware-RO vật lý) |
| **Gói Doanh nghiệp / Chính phủ** | USB 3.2 64GB (**~8 USD**) | **Kanguru FlashBlu30 / SS3** (Hardware-RO cấp doanh nghiệp): **~65–90 USD** *(hoặc **IronKey Keypad 200** PIN-pad AES-256 + Global/Session RO: **~95–140 USD**)* | **~73–148 USD** | **Tuyệt đối** (+ bảo mật dữ liệu khi thất lạc nếu dùng IronKey) |
| **Gói Tiết kiệm tối đa** | USB 3.2 32GB (**~6 USD**) | USB 3.2 32GB thường (**~8 USD**) | **~14 USD** | **Cảnh báo:** Chỉ *phát hiện sửa đổi* qua Ed25519; không chặn được ghi nếu máy đích nhiễm độc. |

---

### 5.2 Trải nghiệm Người dùng (UX — Quy trình 3 Bước kiểu cây ATM) & Độ trễ Thực tế

- **Bước 1:** Cắm **USB ĐỎ (Dirty)** vào khe **ĐỎ** của Kiosk.
- **Bước 2:** Gạt công tắc **USB XANH (Clean)** sang `RW`, cắm vào khe **XANH**. Kiosk tự động chạy **Profile 1 (Strict Pixel-CDR)** ngay lập tức (không cần bàn phím/chuột/mật khẩu). *Nếu người dùng cần giữ công thức `.xlsx`/định dạng sửa được `.docx`, chạm nút `Editable Mode (Profile 2)` trên màn hình cảm ứng trong 5 giây đầu và xác nhận cảnh báo rủi ro.*
- **Bước 3:** Màn hình chuyển màu **XANH LÁ** + còi bíp đôi + hiển thị tóm tắt:
  > `HOÀN TẤT | 11 file đã làm sạch (PDF/A + PNG) | 2 file ĐÃ CHẶN: HoaDon.pdf.lnk, update.exe | ĐÃ NGẮT USB AN TOÀN — HÃY GẠT KHÓA CỨNG SANG RO TRƯỚC KHI RÚT!`
- **Hiệu năng & Độ trễ ước tính thực tế:**
  - Lô 20 ảnh JPEG/PNG + 10 file `.txt/.csv` (~30 MB): **5–15 giây** (N100) / **15–25 giây** (Pi 5).
  - Lô 10 tài liệu Office/PDF (~50 trang tổng cộng, bật OCR `vie+eng`): **40–90 giây** (Intel N100/i5) / **2–4 phút** (Raspberry Pi 5 8GB).
  - *Cải tiến UX quan trọng:* Hiển thị thanh tiến độ từng file theo thời gian thực để người dùng không rút ngang giữa chừng.

---

### 5.3 Tái sử dụng & Tiến hóa sạch từ `usb-antoan-v3` (`usbat-core`)

Không bỏ phí bất kỳ thành quả nào của `usb-antoan-v3` (`v3.0.0`). Kiến trúc `v4` mở rộng chính Cargo workspace hiện có theo nguyên tắc tách biệt rành mạch:

| Thành phần trong `usb-antoan-v3` hiện có | Trạng thái trong Paradigm 4 (`v4`) | Chi tiết tiến hóa cụ thể |
| :--- | :--- | :--- |
| **`usbat-core` (Rust crate)** | **TÁI SỬ DỤNG TRỰC TIẾP & MỞ RỘNG** | Biên dịch chéo (`x86_64-unknown-linux-musl` & `aarch64-unknown-linux-musl`). Kế thừa engine ký/xác thực **Ed25519 + SHA-256 Manifest**, nâng cấp schema `v3 -> v4` bổ sung: `station_id`, `kiosk_os_verity_hash`, `clamav_db_ver`, `yara_hash`, `dangerzone_digest`, `sanitization_profile`, `quarantined_files[]`, `audit_chain_prev_hash`. Dùng cùng primitive Ed25519 cho module xác thực gói cập nhật offline (`usbat-update`). |
| **Auto-Verify Mode (v3)** | **MỞ RỘNG XUYÊN OS (`usbat-verify` [Đề xuất mới])** | Đóng gói CLI/tray nhẹ bằng Rust dùng `usbat-core` cho **cả Windows, Linux và macOS** (nhị phân tĩnh <3MB). Xác thực `usbat-manifest.sig` khớp khóa công khai của Kiosk, hiển thị rõ huy hiệu `STRICT PIXEL-CDR` hay `EDITABLE XML-STRIP` trước khi người dùng mở file. |
| **`deploy/gpo-wdac/` (Windows GPO/WDAC/ASR)** | **GIỮ NGUYÊN & NÂNG CẤP** | Bổ sung chính sách **Device Installation Restrictions Allowlist** theo Hardware Instance/Serial của lô **Clean Target USB** — đây là mảnh ghép bắt buộc để bịt lỗ hổng **LBA-1 (Human Bypass)** trên máy Windows. |
| **NTFS Well-Known SIDs ACL & BitLocker (v3)** | **CHUYỂN THÀNH TÙY CHỌN BỔ TRỢ** | Ghi nhận trung thực: NTFS ACL chỉ có giá trị phòng thủ chiều sâu cho môi trường thuần Windows khi không có USB Hardware-RO; BitLocker/IronKey chỉ dùng cho yêu cầu bảo mật dữ liệu khi thất lạc (Confidentiality). |
| **Thành phần mới cần thêm vào repo (`v4`)** | **[Đề xuất mới]** | 1. `crates/usbat-kiosk/`: Daemon điều phối Rust (udev monitor, magic-byte filter dùng `infer`, quét `yara-x` + `clamdscan`, gọi Dangerzone Podman+gVisor, OOXML scrubber, format `exfat`, gọi `usbat-core` ký & ghi audit chain).<br>2. `kiosk-os/`: Script build ảnh Debian Trixie read-only (`dm-verity` + `SquashFS` + `USBGuard` + kernel modprobe blacklist + KVM MicroVM launcher).<br>3. `deploy/linux-usbguard/` & `deploy/macos-mdm/`: Mẫu chính sách khóa cổng USB cho Linux/macOS endpoint. |

---

### 5.4 Lộ trình Xây dựng & Kiểm thử Thực chiến (4 Giai đoạn — 8 đến 10 Tuần)

- **Giai đoạn 1 (Tuần 1–2) — Nâng cấp `usbat-core` v4 & Công cụ Xuyên OS:**
  - Nâng cấp schema `usbat-manifest.json` v4 (hỗ trợ `sanitization_profile`, danh sách file bị chặn, hash-chain audit, TPM 2.0/PKCS#11 signing trait).
  - Build và test `usbat-verify` trên Windows 11, Ubuntu 24.04 và macOS; hoàn thiện `usbat-admin-pack` ký gói cập nhật offline ClamAV (`cvdupdate`) + YARA.
  - *Đầu ra nghiệm thu:* Ký/xác thực chéo thành công trên 3 OS; gói update bị sửa 1 byte hoặc hạ phiên bản (rollback) bị từ chối 100%.

- **Giai đoạn 2 (Tuần 3–5) — Lõi `usbat-kiosk` & Ảnh OS Bất biến (MVP trên x86_64 Mini-PC):**
  - Xây dựng ảnh Debian Trixie tối giản (`SquashFS` + `OverlayFS` RAM + `dm-verity`, tắt hoàn toàn mạng, blacklist `usbhid`/`cdc_ether`/`rndis_host`, cấu hình `USBGuard` theo `via-port`).
  - Lập trình `usbat-kiosk` (Rust): tự phát hiện Cổng ĐỎ/XANH, kiểm tra magic-byte, giải nén có giới hạn chống zip bomb, quét ClamAV + `yara-x`, gọi **Dangerzone v0.10.0+ (Podman + gVisor)** cho Profile 1 và OOXML stripper cho Profile 2, format `mkfs.exfat`, ký Ed25519 và eject an toàn.
  - *Đầu ra nghiệm thu:* Xử lý trọn vẹn 1 lô tài liệu hỗn hợp (Word/Excel/PDF/Ảnh) <= 90 giây trên N100/i5, xuất Clean USB đọc mượt trên Win/Linux/macOS/Máy in.

- **Giai đoạn 3 (Tuần 6–7) — Gia cố Kiến trúc Cấp cao & Giao diện Vận hành:**
  - Bọc giai đoạn mount Cổng 1 + quét + Dangerzone vào **Ingest MicroVM (QEMU/KVM)** giao tiếp `virtio-vsock` tách khỏi Host & Cổng 2; gắn khóa ký Ed25519 vào **TPM 2.0**.
  - Hoàn thiện giao diện màn hình cảm ứng 5" (trạng thái trực quan, nút chuyển Profile 2 có xác nhận, báo cáo file bị chặn) + port cấu hình thứ cấp cho Raspberry Pi 5 8GB (chạy trực tiếp `dangerzone-image` `linux/arm64`).
  - *Đầu ra nghiệm thu:* Rút điện đột ngột giữa phiên không hỏng OS; khởi động lại sạch 100% trạng thái tạm.

- **Giai đoạn 4 (Tuần 8–10) — Red-Team Kiểm định Độc lập & Triển khai Endpoint Anti-Bypass:**
  - Chạy bộ kịch bản tấn công thực nghiệm (AC-1 đến AC-5): mẫu `.lnk` + thư mục ẩn, DLL side-loading giả lập PlugX, `.docm` macro/DDE/external template, PDF chứa JS + polyglot ảnh, `.app`/`.desktop`/ELF/symlink, zip bomb, encrypted zip, thiết bị **BadUSB HID+MSC composite** (Pico/Teensy), ảnh phân vùng exFAT/NTFS bị fuzz lỗi, và kiểm thử cắm Clean USB (bật Hardware-RO) vào máy nhiễm ransomware/worm trên Win/Linux/macOS.
  - Triển khai song song `deploy/gpo-wdac/` + `deploy/linux-usbguard/` + `deploy/macos-mdm/` để khóa cổng USB máy trạm chỉ chấp nhận **Clean Target USB Fleet**, đóng chặt điểm yếu LBA-1 trước khi đưa vào vận hành chính thức.
