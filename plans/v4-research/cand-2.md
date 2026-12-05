# Candidate 2 — Paradigm 2: Hardware Write-Protect / Firmware Read-Only USB + Unidirectional Clean-Room Protocol

**Author:** `cand-2` | **Date:** 2026-12-05 | **Target:** Cross-OS Anti-Virus & Zero-Propagation Safe USB (`usb-antoan-v4`)

---

## 1. Brainstorm Contract

### Outcome (Mục tiêu đầu ra)
Xây dựng kiến trúc trao đổi tệp đa nền tảng (**Windows, Linux, macOS, máy in/MFP, thiết bị nhúng/OT**) đạt đồng thời:
- **Direction A (USB Immunity — 100% ở lớp phần cứng cho luồng 1 chiều):** Ngăn tuyệt đối host đã nhiễm mã độc (kể cả `SYSTEM`/`root` trên mọi OS) ghi đè, xóa, mã hóa (ransomware), ẩn thư mục hoặc chèn `.lnk`/worm lên USB bằng cơ chế **Hardware Write-Protect / Firmware Read-Only** tại tầng USB controller.
- **Direction B (Zero Propagation — có biên kiểm duyệt nội dung):** Ngăn lây nhiễm chéo từ máy bẩn sang máy sạch thông qua **Clean-Room Provisioning Gate** (luồng đi) và **Asymmetric Two-Stick Diode + Mandatory CDR Intake** (luồng về), tích hợp trực tiếp với `usb-antoan-v3` (Rust + Ed25519 Signed Manifest).

### Constraints (Ràng buộc bất biến)
1. **Tuân thủ tuyệt đối 5 First-Principles Laws** trong `EVIDENCE_PACKET.md`:
   - *Block-Layer Sovereignty:* Khi USB mở quyền ghi (RW), host OS luôn kiểm soát tuyệt đối SCSI `WRITE(10)`/`WRITE(16)`. Không tồn tại "phần mềm trên USB" nào chặn được mã độc ở chế độ RW.
   - *NTFS ACL Cross-OS Collapse:* Loại bỏ sự phụ thuộc vào Windows NTFS DACLs cho kịch bản đa hệ điều hành; chuyển sang **exFAT/FAT32 + Hardware RO + Ed25519 Manifest**.
   - *Encryption ≠ Anti-Virus:* Mã hóa phần cứng (AES-256-XTS) chỉ bảo vệ bí mật dữ liệu khi mất USB, **không** chặn mã độc khi ổ đang unlock ở chế độ RW.
   - *Read-Write Paradox:* Một chiếc USB thụ động duy nhất **không thể** vừa ghi tự do trên máy bẩn vừa đảm bảo sạch khi mang về máy sạch nếu thiếu biên khử độc trung gian (CDR/Sanitizer).
2. **Zero host-driver dependency cho luồng đọc 1 chiều:** USB phải hoạt động nguyên bản (Plug-and-Play) trên Windows, Linux, macOS, máy in tiệm photo và thiết bị nhúng mà không cần cài agent hay chạy file thực thi từ USB.
3. **Hoạt động 100% Air-Gapped:** Mọi bước ký Ed25519, xác thực manifest, và khử độc nội dung (CIRCLean / Dangerzone v0.10.0 offline) không phụ thuộc Internet/Cloud.
4. **Kế thừa tối đa `usb-antoan-v3`:** Tái sử dụng lõi Rust + Ed25519 + Auto-Verify + GPO/WDAC/ASR, không đập đi làm lại vô ích.

### Non-Goals (Không cam kết — chống Security Theater)
- **KHÔNG** biến USB giá rẻ $5 thành phần cứng chống ghi vật lý bằng phần mềm (bất khả thi về vật lý trên mọi OS).
- **KHÔNG** tuyên bố một chiếc USB Hardware RO đơn lẻ có thể làm trao đổi 2 chiều an toàn mà không cần quy trình 2-USB + CDR Intake.
- **KHÔNG** tuyên bố Hardware RO hoặc chữ ký Ed25519 tự động vô hiệu hóa macro `.docm` hay PDF 0-day nếu file đó bị nhiễm ngay trên máy nguồn trước khi bật RO.
- **KHÔNG** đảm bảo giữ nguyên 100% định dạng chỉnh sửa (editable `.docx`/`.xlsx` có macro phức tạp, mã nguồn, CAD) qua pixel-based CDR (Dangerzone); các định dạng này có rủi ro tồn dư phải khoanh vùng rõ ràng.

### Acceptance Criteria (Tiêu chí nghiệm thu)
1. **AC-1 (Direction A — Cross-OS Hardware Immunity):** Ở trạng thái Hardware RO (công tắc vật lý hoặc Global/Session RO), mọi lệnh ghi ở user-mode, `Administrator`/`SYSTEM` (Windows), `root` (`dd if=/dev/zero of=/dev/sdX` trên Linux), `diskutil eraseDisk` (macOS) đều thất bại ngay tại controller với SCSI Sense `0x07 DATA PROTECT / ASC 0x27 WRITE PROTECTED`; hash toàn bộ phân vùng không đổi 1 bit.
2. **AC-2 (Cross-OS & Printer Compatibility):** USB định dạng `exFAT` (hoặc `FAT32` ≤32GB cho máy in cũ) ở chế độ Hardware RO đọc được nguyên bản trên Windows 10/11, Ubuntu/Debian/RHEL, macOS, và máy in/MFP hỗ trợ USB print mà không cần phần mềm host.
3. **AC-3 (Direction B — Outbound & Inbound Gate):** Mọi file ra khỏi Clean-Room đều qua Pre-Flight Gate + ký `MANIFEST.ed25519`; mọi file quay về từ máy không tin cậy đều đi qua Stick B (Red) → CDR Intake (CIRCLean hoặc Dangerzone v0.10.0) trước khi chạm máy sạch.
4. **AC-4 (Tamper & Discipline Detection):** Nếu người dùng vi phạm kỷ luật (quên gạt công tắc RO trên máy bẩn), `usb-antoan-v4 verify` trên máy sạch lập tức phát hiện trạng thái `RW` bất thường hoặc sai lệch `MANIFEST.ed25519` (file `.lnk`/file lạ/hash sai) trong <2 giây và chặn mở file.

---

## 2. Architecture & Cross-OS Data Flow (1-Way & 2-Way)

### 2.1 Cơ chế vật lý tại USB Controller (Vì sao thắng mọi OS & Admin/Root)
Khác với NTFS ACL (chỉ do Windows NTFS driver thực thi ở tầng phần mềm), Hardware Write-Protect / Firmware Read-Only cắt đứt quyền ghi ngay trong **vi điều khiển (MCU/Controller)** bên trong USB:
1. Khi công tắc vật lý đóng (hoặc firmware ở trạng thái **Global/Session Read-Only**), controller đặt cờ `WP = 1` trong phản hồi SCSI `MODE SENSE (6)/(10)` (Device-Specific Parameter bit 7). Mọi OS (Windows, Linux, macOS, firmware máy in) tự động mount ở chế độ read-only.
2. Quan trọng hơn: ngay cả khi mã độc có quyền `SYSTEM`/`root` bỏ qua driver filesystem và bắn trực tiếp raw SCSI CDB (`WRITE(10)`, `WRITE(16)`, `FORMAT UNIT`, `UNMAP`) qua `IOCTL_SCSI_PASS_THROUGH` / Linux `SG_IO`, chính **firmware/mạch logic của controller từ chối ghi vào NAND** và trả về `CHECK CONDITION (Sense Key = 0x07 DATA PROTECT, ASC = 0x27 WRITE PROTECTED)`.
3. Kết hợp với **Digitally Signed Firmware** (chữ ký RSA/ECDSA trong ROM của controller) và đổ keo epoxy (FIPS 140-2/3 Level 3), máy bẩn cũng không thể nạp lại firmware để biến USB thành BadUSB hay vô hiệu hóa công tắc RO.

### 2.2 So sánh phần cứng thực chiến (2025–2026 Hardware Matrix)

| Tiêu chí | Kanguru SS3 / FlashBlu30 *(+ FlashTrust)* | Apricorn Aegis Secure Key 3NX / 3NXC | Kingston IronKey Keypad 200 (KP200 / 200C) | Kingston IronKey D500S | Hardware CDFS / WORM Dual-LUN *(Flexxon WORM / Nexcopy CDFS)* |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Cơ chế RO** | Công tắc trượt vật lý trên thân máy (Controller WP pin) | PIN-pad phần cứng: **Admin Global RO** + **User Session RO** | PIN-pad phần cứng: **Admin Global RO** + **User Session RO** | Phần mềm unlock từ ổ ảo: **Admin Global RO** + **Session RO** + Dual Partition | **WORM:** ghi 1 lần khóa vĩnh viễn LBA.<br>**Dual-LUN:** LUN 0 `CD-ROM (0x05)` + LUN 1 `RW` |
| **OS & Máy in / Nhúng** | **100% OS-agnostic** (Win/Linux/Mac/máy in/CNC/BIOS), 0 phần mềm | **100% OS-agnostic** (mở khóa bằng pin nội bộ trước khi cắm), 0 phần mềm | **100% OS-agnostic** (mở khóa bằng pin nội bộ trước khi cắm), 0 phần mềm | **KHÔNG hỗ trợ máy in/nhúng**; cần chạy app unlock trên host (Linux bị giới hạn CLI, không có Passphrase, thường cần `root`) | **WORM:** tốt.<br>**CDFS LUN 0:** nhiều máy in/MFP bỏ qua thiết bị SCSI `0x05` (CD-ROM) |
| **Chống quên gạt RO (Admin Lock)** | **KHÔNG** — phụ thuộc 100% kỷ luật người dùng gạt công tắc | **CÓ** — Admin khóa **Global RO**, User không thể tắt RO | **CÓ** — Admin khóa **Global RO**, User không thể tắt RO | **CÓ** — Admin khóa Global RO, nhưng nhập mật khẩu trên host bẩn dễ lộ qua keylogger | **CÓ** cho LUN 0 / LBA đã ghi; nhưng **LUN 1 (RW) vẫn dính virus 100%** |
| **Mã hóa & Chứng chỉ** | Không mã hóa (Plaintext). *FlashTrust* thêm RSA-2048 signed FW | AES-256-XTS, **FIPS 140-2 Level 3**, IP67, epoxy-potted | AES-256-XTS, **FIPS 140-3 Level 3 (CMVP #5133)**, IP57, epoxy | AES-256-XTS, **FIPS 140-3 Level 3 (CMVP #5029)**, IP67, kẽm đúc | Thường không mã hóa (hoặc tùy biến OEM) |
| **Chống BadUSB (Host → USB FW)** | SS3/FlashBlu30: không ký FW.<br>*FlashTrust:* RSA-2048 signed FW | Firmware khóa cứng + epoxy chống can thiệp | Signed firmware + epoxy chống BadUSB & brute-force wipe | Signed firmware + TAA/CMMC trusted supply chain | Rủi ro cao nếu dùng chip Phison/SMI MP-tool phổ thông; Flexxon WORM tốt hơn |
| **Tốc độ & Thực dụng** | Rất nhanh (SS3 đọc ~400 MB/s), không pin, dễ dùng nhất | Đọc ~77 MB/s, có pin sạc nội bộ | Đọc ~145 MB/s (USB-A/C), có pin sạc nội bộ | Đọc ~260 MB/s, chỉ USB-A | Nạp lại CDFS cần tool Windows/duplicator chuyên dụng; WORM không tái sử dụng được dung lượng đã ghi |
| **Giá tham khảo (16–64GB)** | **~$65–$90** *(FlashTrust ~$85–$130+)* | **~$90–$170** *(128GB ~$200+)* | **~$110–$170** *(128GB ~$260–$320)* | **~$135–$220** | **~$50–$150** *(+ duplicator $500+ cho CDFS)* |
| **Khuyến nghị vai trò** | **Tier Phổ thông / Tiệm in / Cá nhân** (nên ưu tiên *FlashTrust* nếu lo BadUSB) | **Tier Doanh nghiệp / Bảo mật** (thay thế KP200 khi cần Configurator hàng loạt) | **LỰA CHỌN TỐI ƯU NHẤT (Flagship)** cho môi trường đa OS + máy in + bí mật | Chỉ dùng cho máy tính Win/Mac được quản trị (kết hợp OPSWAT Kiosk); **loại khỏi kịch bản máy in/Linux** | **Loại làm giải pháp chính:** WORM lãng phí (dùng 1 lần); Dual-LUN tạo ảo giác an toàn vì LUN 1 bị nhiễm ngay |

> **Quyết định Filesystem:** Chuyển mặc định từ `NTFS` (v3) sang **`exFAT`** (hoặc **`FAT32`** cho ổ ≤32GB cần in ấn trên máy photo đời cũ). Lý do: NTFS ACL vô dụng trên Linux/macOS/máy in (Law #2), trong khi Hardware RO đã thay thế hoàn toàn vai trò khóa ghi của NTFS ở tầng vật lý. Tính toàn vẹn file (integrity) được chuyển lên tầng mật mã bằng **`MANIFEST.ed25519`**.

### 2.3 Kiến trúc tổng thể & Luồng dữ liệu 1 Chiều + 2 Chiều (Asymmetric Two-Stick Diode)

Do **Law #5 (Read-Write Paradox)**, Paradigm 2 **cấm tuyệt đối** dùng chung một USB ở chế độ RW trên máy không tin cậy. Mọi giao tiếp được tách thành **2 kênh vật lý một chiều (Data Diodes)**:
- **Stick A — BLUE (Outbound Distribution Stick, Hardware RO):** Chỉ ghi tại Clean-Room, sau đó khóa Hardware RO. Cắm vào mọi máy bẩn Win/Linux/macOS/máy in để đọc/in. **Miễn nhiễm Direction A 100%.**
- **Stick B — RED (Inbound Return Shuttle, Permanently Untrusted):** Dùng USB phổ thông exFAT giá rẻ ($5–$10) hoặc một KP200/3NX thứ hai (chỉ để mã hóa dữ liệu trên đường vận chuyển — **không bao giờ tin cậy về virus**). Máy bẩn ghi file trả về lên Stick B; Stick B **không bao giờ** cắm trực tiếp vào máy sạch nghiệp vụ mà bắt buộc đi qua **Quarantine CDR Intake Gate** rồi xóa sạch (wipe/crypto-erase).

```mermaid
flowchart TD
    subgraph CLEAN_OUT["1. CLEAN-ROOM PROVISIONING (Luồng đi - 1 chiều)"]
        S1["Clean Workstation (Win/Linux/macOS)"] --> G1["usb-antoan-v4 provision: Allowlist + Magic-Byte + Optional CDR"]
        G1 --> S2["Ghi exFAT/FAT32 + Ký MANIFEST.ed25519 (Offline Ed25519 Key)"]
        S2 --> LOCK["KHÓA HARDWARE RO trước khi rút: Admin Global RO (KP200/3NX) hoặc Gạt LOCK (Kanguru)"]
        LOCK --> CHK["usb-antoan-v4 xác nhận SCSI WP=1 / RO=true -> Cấp nhãn SAFE"]
    end

    CHK --> STICK_A["STICK A (BLUE - Hardware RO)"]

    subgraph UNTRUSTED["2. UNTRUSTED HOST (Win / Linux / macOS / Máy in / Nhúng - Có thể nhiễm Worm/Admin Malware)"]
        STICK_A --> READ["Đọc / In ấn nguyên bản (0 host software) - SCSI WRITE bị phần cứng chặn 100%"]
        RET_DATA["File cần mang về từ máy bẩn"] --> STICK_B["STICK B (RED - Return Shuttle, RW trên máy bẩn -> Coi là BẨN 100%)"]
    end

    subgraph CLEAN_IN["3. RETURN QUARANTINE & CDR INTAKE GATE (Luồng về - 2 chiều an toàn)"]
        STICK_B --> OPT{"Chọn Biên Khử Độc (Intake Boundary)"}
        OPT -->|"Tier Doanh nghiệp / Air-Gap (Khuyến nghị)"| PI["Headless Hardware Sanitizer: CIRCLean (RPi RO-OS) hoặc OPSWAT Kiosk"]
        OPT -->|"Tier Cá nhân / SMB (Rủi ro OS Parser cao hơn)"| DZ["usb-antoan-v4 intake (Mount RO) + Dangerzone v0.10.0 (gVisor CDR)"]
        PI --> SAN["Lọc thực thi/shortcut/macro + CDR tái tạo PDF sạch + Quét YARA/AV"]
        DZ --> SAN
        SAN --> CLEAN_DEST["Máy sạch nghiệp vụ (hoặc ghi sang USB sạch + ký Manifest mới)"]
        STICK_B -.->|"Bắt buộc sau mỗi chuyến"| WIPE["Secure Wipe / Crypto-Erase Stick B"]
    end

    STICK_A -.->|"Quay lại máy sạch"| VER["usb-antoan-v4 verify: Kiểm tra RO flag + Ed25519 Manifest (Bắt lỗi quên gạt RO)"]
```

#### Chi tiết Luồng 1 Chiều (1-Way Clean → Untrusted)
1. **Stage & Content Gate (Clean PC):** Người dùng đưa tài liệu vào thư mục staging. `usb-antoan-v4 provision` kiểm tra allowlist phần mở rộng (`.pdf`, `.png`, `.jpg`, `.txt`, `.csv`, `.docx` đã làm sạch...), kiểm tra magic bytes (chặn `.exe` đổi đuôi thành `.pdf`), quét và báo lỗi nếu có macro VBA/DDE, `.lnk`, `.desktop`, `.app`, ELF/PE, hoặc khuyến nghị chạy qua **Dangerzone v0.10.0** để phẳng hóa thành PDF sạch trước khi xuất xưởng.
2. **Write & Sign:** Ghi vào phân vùng `exFAT`/`FAT32` của Stick A, sinh `MANIFEST.ed25519` chứa SHA-256 từng file, số lượng file tuyệt đối, timestamp, và **Hardware Binding** (`VID:PID:Serial`, `ro_enforced: true`), ký bằng Ed25519 private key lưu cục bộ/YubiKey.
3. **Engage Hardware RO & Verify:**
   - *Với IronKey KP200 / Apricorn 3NX:* Admin bật **Admin Global Read-Only** trên bàn phím cứng → rút ra. Người mang đi dùng User PIN mở khóa ở bất kỳ đâu vẫn bị khóa cứng RO (không thể tự tắt!).
   - *Với Kanguru SS3 / FlashTrust:* Gạt công tắc vật lý sang `LOCK` trước khi rút; cắm lại 2 giây để `usb-antoan-v4` xác nhận phần cứng đã báo `RO = true` (`IOCTL_DISK_IS_WRITABLE == FALSE` / `/sys/block/sdX/ro == 1`).
4. **Consume Anywhere:** Cắm vào máy tiệm in, máy đối tác Windows/Linux/macOS bị nhiễm Raspberry Robin hay PlugX. Dữ liệu đọc bình thường; mọi nỗ lực tạo `.lnk`, ẩn thư mục, mã hóa ransomware hay ghi raw sector bị controller chặn đứng.

#### Chi tiết Luồng 2 Chiều (2-Way Return — Giải quyết thực tế & Chỉ rõ giới hạn vật lý)
- **Giới hạn vật lý không thể né tránh:** Bạn **KHÔNG THỂ** giữ nguyên Hardware RO mà vẫn ghi file trả về lên Stick A. Nếu ai đó thiết kế "gạt sang RW rồi copy file về rồi gạt lại RO", ngay trong 1 giây ở chế độ RW trên máy bẩn, worm đã nhiễm toàn bộ Stick A (Law #1).
- **Giải pháp thực tế (Two-Stick Diode):**
  1. Dùng **Stick B (RED)** ghi file trên máy bẩn (nếu Stick B là Kanguru, có thể gạt sang RO *ngay sau khi rút khỏi máy bẩn* để đóng băng bằng chứng trước khi cắm vào trạm khử độc).
  2. **Đường vào chuẩn (High Assurance — Air-Gap):** Cắm Stick B vào trạm **CIRCLean** (Raspberry Pi chạy OS Read-Only, ~$80, không màn hình, không nối mạng) cùng một USB đích sạch. CIRCLean mount Stick B với cờ `ro,noexec,nosuid,nodev`, xóa sạch executable/shortcut/`autorun.inf`/dotfile, giải nén an toàn, chuyển đổi tài liệu/PDF/ảnh sang định dạng an toàn, rồi xuất sang USB đích sạch. **Máy tính nghiệp vụ KHÔNG BAO GIỜ tiếp xúc điện vật lý với Stick B.**
  3. **Đường vào gọn nhẹ (Cá nhân / SMB):** Cắm Stick B vào máy sạch đã khóa auto-mount/thumbnailer (hoặc VM cách ly), chạy `usb-antoan-v4 intake`: quét cấu trúc, chặn tuyệt đối file thực thi/shortcut/script, tự động đẩy PDF/Office/ảnh qua **Dangerzone v0.10.0** (sandbox gVisor độc lập, không cần Docker Desktop trên Win/Mac/Linux) để dựng lại PDF sạch từ raw RGB pixels + OCR.
  4. **Giới hạn trung thực với file cần chỉnh sửa (Editable Files):** Dangerzone biến `.docx`/`.xlsx`/`.pptx` thành PDF chỉ đọc (mất công thức Excel, mất khả năng sửa văn bản, không áp dụng được cho `.zip` mã nguồn hay file CAD). Với nhu cầu lấy về **file editable**, Paradigm 2 bắt buộc phải kết hợp thêm: (a) **Deep Structural CDR** thương mại (OPSWAT MetaDefender Kiosk — tước VBA/OLE/DDE nhưng giữ nguyên cấu trúc OOXML), HOẶC (b) chấp nhận rủi ro có kiểm soát: chạy `usb-antoan-v4 intake --strip-active` (tước macro/external-links trong OOXML, quét YARA/AV đa nguồn) và **chỉ mở trong Disposable VM / Windows Sandbox**.

---

## 3. Matrix vs All Attack Vectors (Direction A & B across Win/Linux/macOS/Embedded)

Ký hiệu: `BLOCKED [HW]` = Chặn tuyệt đối tại tầng silicon/firmware USB; `BLOCKED [Gate+CDR]` = Chặn bởi Clean-Room Gate / CIRCLean / Dangerzone / Manifest; `PARTIAL` = Giảm thiểu nhưng còn lỗ hổng/điều kiện; `NOT SOLVED` = Không chống được nếu đứng riêng lẻ.

| # | Vector tấn công (Direction & OS) | Chỉ Hardware RO đơn lẻ | Paradigm 2 Full Stack *(HW RO + Two-Stick + Ed25519 + CDR)* | Cơ chế thực thi & Ghi chú trung thực |
| :-: | :--- | :---: | :---: | :--- |
| **A1** | **USB Shortcut Worms** (Raspberry Robin, 2026 Crypto-stealing `.lnk`, ẩn folder) — *Win* | **BLOCKED [HW]** *(Stick A RO)* | **BLOCKED [HW]** *(Stick A)* / **BLOCKED [Gate]** *(Stick B)* | Controller từ chối `WRITE(10)` trên Stick A. Trên Stick B, `intake` loại bỏ mọi `.lnk`/file ẩn trước khi vào máy sạch. |
| **A2** | **Admin / `SYSTEM` / `root` Ransomware & Raw Sector Wipe** — *Win / Linux / macOS* | **BLOCKED [HW]** *(Stick A RO)* | **BLOCKED [HW]** *(Stick A)* | Ngay cả `dd` với `root` hay `SYSTEM` gọi `IOCTL_SCSI_PASS_THROUGH` đều nhận `DATA PROTECT (0x07/0x27)`. |
| **A3** | **PlugX / Sogu Hidden Dir + DLL Sideload Persistence** — *Cross-OS trên USB* | **BLOCKED [HW]** *(Stick A RO)* | **BLOCKED [HW + Manifest]** | Không thể tạo thư mục ẩn hay chèn `.exe`/`.dll` lên Stick A. Nếu bị bypass RO, `MANIFEST.ed25519` bắt ngay file lạ. |
| **A4** | **OS Background Metadata Writes** (`System Volume Info`, `.Spotlight-V100`, `.DS_Store`) — *Win/Mac/Linux* | **BLOCKED [HW]** | **BLOCKED [HW]** | Không có bất kỳ ghi ngầm nào lên Stick A; giữ hash toàn ổ bất biến 100% qua mọi OS. |
| **A5** | **Host → USB Firmware Reflashing (Biến USB thành BadUSB)** — *Win/Linux/macOS* | **PARTIAL** *(SS3 không ký FW)* | **BLOCKED [HW]** *(KP200 / 3NX / FlashTrust)* | Yêu cầu bắt buộc phần cứng có **Signed Firmware + Epoxy** (KP200/3NX/FlashTrust). SS3/FlashBlu30 tiêu chuẩn dễ tổn thương nếu hãng chip lộ MP-tool. |
| **A6** | **Mất / Bị đánh cắp USB vật lý (Confidentiality)** — *Mọi nơi* | **PARTIAL** *(SS3 plaintext)* | **BLOCKED [HW]** *(KP200 / 3NX AES-256-XTS)* | FIPS 140-2/3 Level 3 + crypto-erase sau 10 lần sai PIN. Kanguru SS3 không có mã hóa phần cứng. |
| **B1** | **Executables & Scripts** (`.exe`, `.ps1`, `.bat`, `.wsf`, ELF, `.sh`, macOS `.app`/`.command`) — *Win/Linux/macOS* | **NOT SOLVED** | **BLOCKED [Gate+CDR]** | Hardware RO không ngăn việc *chạy* file đã có sẵn. `provision` và `intake`/CIRCLean chặn tuyệt đối theo allowlist + magic bytes (kết hợp GPO/WDAC/noexec trên endpoint). |
| **B2** | **Cross-OS Shortcuts** (`.lnk` LOLBins, Linux `.desktop`, macOS `.webloc`/symlink) | **NOT SOLVED** | **BLOCKED [Gate+CDR]** | Bị loại bỏ tự động ở cả 2 đầu (`provision` và `intake`/CIRCLean); `MANIFEST.ed25519` không cho phép tồn tại file ngoài danh sách. |
| **B3** | **DLL Side-Loading** (Signed `.exe` + Trojan `.dll` cạnh nhau) — *Win* | **NOT SOLVED** | **BLOCKED [Gate+CDR]** | Cấm hoàn toàn nhị phân PE (`.exe`/`.dll`) trong dữ liệu trao đổi tiêu chuẩn; ngoại lệ phần mềm phải qua quy trình đóng gói/ký riêng. |
| **B4** | **Office Macro / DDE / Remote Template** (`.docm`, `.xlsm`, `.doc`) — *Win/macOS* | **NOT SOLVED** | **BLOCKED [CDR]** *(PDF)* / **PARTIAL** *(Editable)* | Dangerzone / CIRCLean triệt tiêu 100% khi dựng lại PDF từ pixel. Nếu cần giữ `.docx`/`.xlsx` editable → chỉ còn `PARTIAL` (cần Deep CDR hoặc mở trong Sandbox VM). |
| **B5** | **PDF / Image Parser 0-Days & OS Thumbnailer Exploits** — *Win/Linux/macOS* | **NOT SOLVED** | **BLOCKED [CIRCLean Pi]** / **PARTIAL [Local PC]** | **Điểm cốt tử:** Nếu cắm Stick B trực tiếp vào PC sạch (Option 2B), Explorer/Spotlight/Thumbnailer có thể dính 0-day *trước khi* Dangerzone chạy! Chỉ **CIRCLean phần cứng độc lập** mới chặn triệt để bề mặt OS Parser. |
| **B6** | **Poisoned Source PC ("Garbage In, Immutable Malware Out")** | **NOT SOLVED** | **PARTIAL** | Nếu máy Clean-Room bị chiếm quyền từ trước, nó có thể nhồi file độc rồi tự ký manifest trước khi khóa RO. Giảm thiểu bằng máy Clean-Room air-gapped + CDR bắt buộc ở cả đầu ra. |
| **B7** | **USB → Host BadUSB (Rogue HID Keyboard / Fake NIC)** — *Win/Linux/macOS* | **PARTIAL** *(Chỉ tin USB của mình)* | **BLOCKED [HW + Endpoint]** | USB tự cấp phát dùng phần cứng có Signed FW (KP200/3NX) + **Linux `USBGuard` / Windows GPO / macOS Device Control** khóa cứng danh sách `VID:PID:Serial` và cấm interface HID từ cổng USB dữ liệu. |

---

## 4. Load-Bearing Assumptions & Worst-Case Failure Path

Phần này nói thẳng không che giấu mọi điểm gãy của Paradigm 2.

### 4.1 Các Giả định Chịu tải (Load-Bearing Assumptions — LBA)
1. **LBA-1 — Kỷ luật trạng thái RO (Điểm gãy lớn nhất trên USB công tắc trượt):** Với Kanguru SS3/FlashBlu30 hoặc chế độ User Session-RO, toàn bộ tuyến phòng thủ Direction A sụp đổ về **0%** nếu người dùng quên gạt công tắc sang `LOCK` trước khi cắm vào máy bẩn. *Cách khử giả định này cho luồng 1 chiều:* Bắt buộc dùng **Admin Global Read-Only** trên IronKey KP200 / Apricorn 3NX (người dùng cuối không có quyền tắt RO).
2. **LBA-2 — Tính sạch của máy nguồn (Clean Source Integrity):** Hardware RO khóa cứng mọi thứ được ghi lên nó — bao gồm cả mã độc nếu máy provisioning đã bị nhiễm sẵn. **Chữ ký Ed25519 chỉ chứng minh tính toàn vẹn và nguồn gốc ("không bị sửa sau khi ký"), tuyệt đối KHÔNG chứng minh file vô hại.**
3. **LBA-3 — Kỷ luật tách đôi 2 USB (Two-Stick Discipline):** Dưới áp lực thời gian ("sếp cần copy lại file Word gấp ở tiệm in"), người dùng có xu hướng phá rào, dùng chính Stick A mở RW trên máy bẩn thay vì dùng Stick B + trạm Intake.
4. **LBA-4 — Niềm tin vào chuỗi cung ứng & Silicon của USB Controller:** Ta đặt trọn niềm tin vào việc firmware của Kanguru/Kingston/Apricorn không chứa lỗ hổng backdoor hay bị giả mạo trên kênh phân phối xám (grey market). Công tắc trượt trên USB trôi nổi giá rẻ (không phải Kanguru chính hãng) thường chỉ là nút báo mềm bị bỏ qua hoặc lỗi mạch sau vài tháng.
5. **LBA-5 — Phơi nhiễm OS Parser khi thiếu trạm khử độc phần cứng:** Trong mô hình tiết kiệm (Option 2B — không có Raspberry Pi CIRCLean), việc cắm Stick B vào máy tính sạch để chạy Dangerzone vẫn phơi bày nhân OS (exFAT parser), Windows Explorer, macOS Spotlight/QuickLook, và Linux file manager thumbnailer trước file độc ngay tại thời điểm mount.

### 4.2 Worst-Plausible-Case Failure Paths (Kịch bản sụp đổ thực tế nhất)

#### Kịch bản A: "Phá rào 2 chiều vì vội" (Human Bypass + Worm Propagation)
1. Nhân viên mang **Kanguru SS3** chứa hợp đồng (đang ở chế độ RO) ra tiệm in hoặc máy đối tác (đã nhiễm Raspberry Robin + shortcut worm 2026).
2. Đối tác yêu cầu sửa trực tiếp và copy lại file phản hồi `.docx` + bản scan `.pdf`. Vì không mang Stick B, nhân viên rút ra **gạt công tắc sang RW** rồi cắm lại máy đối tác.
3. Trong <2 giây, worm phát hiện ổ ghi được (`DBT_DEVICEARRIVAL`), ẩn toàn bộ thư mục gốc (`attrib +h +s`), thả `.lnk` mạo danh gọi `cmd.exe`/`msiexec.exe` + payload ẩn, đồng thời đối tác copy một file `.docm` chứa macro độc lên USB.
4. Nhân viên mang về cắm vào laptop cá nhân/văn phòng (không cài `usb-antoan-v4` Auto-Verify hoặc bấm "Bỏ qua cảnh báo"), click mở `.lnk` (Windows) hoặc bật Enable Content cho `.docm` → **lây nhiễm thành công vào mạng nội bộ**.
- **Hàng rào phát hiện của Paradigm 2:** Nếu dùng **KP200 Admin Global RO**, bước (2) bị **chặn vật lý 100%** (nhân viên không có Admin PIN nên không thể chuyển sang RW!). Nếu dùng Kanguru và máy sạch có chạy `usb-antoan-v4` Auto-Verify, bước (4) sẽ **báo động đỏ và khóa truy cập** vì phát hiện ổ ở trạng thái `RW` + `MANIFEST.ed25519` sai lệch hoàn toàn (phát hiện file lạ `.lnk`, file bị ẩn/xóa).

#### Kịch bản B: "Nhiễm từ nguồn & Tin mù quáng vào dấu tích xanh" (Poisoned Source + 0-Day)
1. Máy nguồn (tưởng là sạch, nhưng thực tế đã nhiễm infostealer/trojan nội bộ) chèn exploit PDF 0-day hoặc macro vào tài liệu trước khi `usb-antoan-v4 provision` đóng gói.
2. Nếu quản trị viên bỏ qua bước CDR đầu ra (vì muốn giữ file gốc), `provision` ký Ed25519 hợp lệ cho chính file nhiễm độc đó, rồi Admin khóa Global RO.
3. USB chuyển sang máy đích (macOS/Windows/Linux). `usb-antoan-v4 verify` báo **VERIFIED (Xanh)** vì hash khớp chữ ký. Người nhận tin tưởng tuyệt đối và mở PDF → **0-day thực thi trên máy đích**.
- **Bài học kiến trúc:** Phải ghi rõ trên UI của `usb-antoan-v4`: *"Integrity Verified (Không bị sửa trên đường truyền) — KHÔNG thay thế CDR/AV cho máy nguồn không tin cậy"*, và bật CDR mặc định cho tài liệu phát hành ra bên ngoài.

### 4.3 Ràng buộc chi phí & Mua sắm thực tế (Procurement Reality)
- **Chi phí đơn vị cao gấp 10–30 lần USB thường:** $65–$90 (Kanguru SS3) đến $110–$200+ (Apricorn 3NX / IronKey KP200 16–64GB), thậm chí $260–$320 cho bản 128GB. Với cơ quan cần cấp phát 200 chiếc, ngân sách phần cứng riêng USB là **$15,000–$40,000**.
- **Rủi ro mua sắm tại Việt Nam / APAC:** Kanguru và Apricorn không phổ biến ở kênh bán lẻ nội địa (thường phải nhập khẩu B2B qua nhà phân phối TAA/enterprise, lead time 2–6 tuần, dễ dính hàng giả/refurbished nếu mua sàn TMĐT). **Kingston IronKey KP200** có lợi thế lớn nhất về đại lý phân phối chính hãng và bảo hành toàn cầu.
- **Hao mòn phần cứng:** KP200/3NX có pin sạc nội bộ để bấm PIN trước khi cắm (sau 3–5 năm pin chai cần sạc qua cục sạc dự phòng/USB data-blocker chỉ có nguồn 5V — **không** cắm vào máy bẩn để sạc trước khi unlock). Công tắc cơ khí trên Kanguru có thể bị lỏng/gạt nhầm trong túi quần nếu không dùng nắp bảo vệ cứng.

---

## 5. Cost, UX & Concrete Integration Roadmap with `usb-antoan-v3`

### 5.1 Tận dụng tối đa `usb-antoan-v3` (Zero Wasted Work)
Codebase hiện tại (`usb-antoan-v3` v3.0.0 — Rust, Ed25519 Signed Manifest, Auto-Verify, NTFS ACL, BitLocker, `deploy/gpo-wdac/`) tiến hóa sạch sẽ thành **`usb-antoan-v4`** mà **không bỏ phí bất kỳ module lõi nào**:

| Thành phần `usb-antoan-v3` hiện có | Tiến hóa trong `usb-antoan-v4` (Paradigm 2) |
| :--- | :--- |
| **Lõi ký & kiểm tra Ed25519 Manifest (Rust)** | **Giữ nguyên & mở rộng đa nền tảng:** Biên dịch static binary cho **Windows x64, Linux x64/arm64, macOS arm64/x64**. Nâng cấp `MANIFEST.ed25519` v2 thêm: `hw_serial`, `hw_vid_pid`, `ro_required: true`, `fs_type: exfat\|fat32`, `cdr_attested: bool`, và `magic_mime` cho từng file. |
| **Auto-Verify Mode (Windows)** | **Bổ sung Hardware RO Sensor + Port sang Linux/macOS:** Tự động kiểm tra trạng thái RO ở tầng block (`IOCTL_DISK_IS_WRITABLE` trên Win, `/sys/block/sdX/ro` trên Linux, `DADiskDescriptionMediaWritableKey` trên macOS). Nếu Stick A xuất hiện ở chế độ `RW` hoặc có file ngoài manifest → cảnh báo đỏ & tự động cách ly/unmount. |
| **NTFS ACL Hardening + BitLocker** | **Giữ làm `--profile legacy-ntfs-win`:** Vẫn phục vụ các đơn vị chưa mua kịp USB Hardware RO và chỉ chạy thuần Windows; mặc định mới chuyển sang `--profile hw-ro-cross-os` (`exFAT`/`FAT32`). |
| **`deploy/gpo-wdac/` (GPO/WDAC/ASR)** | **Mở rộng thành `deploy/cross-os-endpoint/`:** Giữ nguyên GPO/WDAC/ASR cho Windows, bổ sung ruleset **`USBGuard` cho Linux** (whitelist `VID:PID:Serial` của đội USB Kanguru/KP200/3NX, chặn toàn bộ HID/CDC BadUSB + chính sách mount `noexec,nosuid,nodev`) và template cấu hình cho **macOS** (Santa / Defender Device Control). |

#### 3 Module mới cần viết trong `usb-antoan-v4` (Rust)
1. **`usb-antoan provision` (Clean-Room Provisioner):**
   - Kiểm tra phần cứng USB thuộc danh sách đã đăng ký (`Stick A`).
   - Quét **Pre-Flight Content Gate**: chặn toàn bộ đuôi nguy hiểm (`.exe`, `.dll`, `.lnk`, `.bat`, `.ps1`, `.wsf`, `.vbs`, `.hta`, `.scr`, `.app`, `.command`, `.desktop`, ELF/Mach-O/PE qua magic bytes), kiểm tra ZIP bomb, kiểm tra macro VBA trong OOXML/OLE2.
   - Tích hợp cờ `--cdr` gọi trực tiếp **Dangerzone v0.10.0 CLI** offline để chuyển đổi PDF/Office/ảnh sang PDF sạch trước khi ghi.
   - Ghi dữ liệu lên phân vùng `exFAT`/`FAT32`, ký `MANIFEST.ed25519`, rồi yêu cầu người dùng bật Hardware RO → **kiểm chứng tự động `RO == true`** trước khi báo `READY FOR UNTRUSTED USE`.
2. **`usb-antoan intake` (2-Way Return Quarantine & Sanitizer Wrapper):**
   - Nhận diện Stick B (không thuộc danh sách Stick A RO). Cấm tuyệt đối thực thi; đọc liệt kê an toàn các file ẩn, dotfile, double-extension, shortcut, macro.
   - Tự động gọi **Dangerzone v0.10.0** (hoặc kiểm chứng kết quả xuất từ trạm **CIRCLean** độc lập) để tái tạo tài liệu sạch vào thư mục cách ly trên máy nhận.
   - In biên bản kiểm duyệt (audit log) và cung cấp lệnh `usb-antoan wipe` (zero-fill / quick-reformat exFAT sạch) cho Stick B sau khi lấy dữ liệu xong.
3. **`usb-antoan fleet` (Hardware Serial Registry):**
   - Quản lý danh bạ USB bằng JSON/SQLite ký cục bộ: phân rõ mã Serial nào là `OUTBOUND_RO (Blue)`, mã nào là `RETURN_SHUTTLE (Red)`, ngày cấp phát, và tự sinh file policy `USBGuard` (Linux) / Device Control ID list (Windows/macOS).

### 5.2 Phân tích Chi phí & Trải nghiệm người dùng (Cost & UX by Tier)

| Mô hình triển khai | Cấu hình phần cứng chuẩn | Chi phí ước tính (USD) | UX & Mức độ phù hợp |
| :--- | :--- | :--- | :--- |
| **Tier 1: Cá nhân / Freelancer / Tiệm in** | 1x **Kanguru SS3 32GB** (Stick A - Blue) + 2x USB 32GB thường (Stick B - Red) + `usb-antoan-v4` + **Dangerzone v0.10.0** (miễn phí) | **~$85–$100 / người** | Gạt công tắc mất 1 giây; đọc được ở mọi máy in & OS. *Yêu cầu tự giác gạt công tắc và không mở trực tiếp file trên Stick B.* |
| **Tier 2: Đội nhóm / Doanh nghiệp / Cơ quan (Khuyến nghị tối ưu)** | 1x **Kingston IronKey KP200 32GB** (Stick A - Admin Global RO) + 1x USB thường hoặc KP200 phụ (Stick B) + **1 trạm CIRCLean Raspberry Pi 4/5 chung cho cả phòng** + `usb-antoan-v4` | **~$160–$180 / người** *(Stick B thường)* + **~$90–$110 / trạm CIRCLean dùng chung** | **Cân bằng đỉnh cao:** Nhân viên không thể quên bật RO (Admin khóa Global RO); cắm mọi OS/máy in; luồng về đi qua trạm CIRCLean tự động (chỉ cần cắm 2 USB chờ đèn xanh). |
| **Tier 3: Đơn vị mật / Air-Gap tuyệt đối** | Đội **IronKey KP200 / D500S** (FIPS 140-3 L3) + **OPSWAT MetaDefender Kiosk** (30+ AV + Deep Structural CDR giữ nguyên file editable) + `usb-antoan-v4` + Endpoint `USBGuard`/WDAC | **$200+ / USB** + **Bản quyền Kiosk doanh nghiệp** ($10k–$50k+/trạm) | Giải quyết luôn bài toán **file editable** (Deep CDR) và kiểm toán tập trung. Chỉ phù hợp tổ chức ngân sách lớn. |

### 5.3 Lộ trình triển khai 8 tuần (Concrete Engineering Roadmap)
- **Tuần 1–2 (Procurement & Hardware Bench):** Mua mẫu kiểm thử 2x Kingston IronKey KP200 (32GB, Type-A & Type-C), 2x Kanguru SS3/FlashTrust (32GB), 1x Raspberry Pi 4/5 cài **CIRCLean** image. Kiểm chứng hành vi SCSI `WRITE(10)` & RO detection trên Windows 11, Ubuntu 24.04, macOS Sequoia và 2 dòng máy in/MFP phổ biến.
- **Tuần 3–4 (Cross-OS Rust Core & RO Sensor):** Tách lõi `ed25519` + `manifest v2` của `usb-antoan-v3` thành crate độc lập OS; triển khai module phát hiện Hardware RO đa nền tảng (`win32 IOCTL`, Linux `sysfs`/SCSI `SG_IO`, macOS `DiskArbitration`); thiết lập CI cross-compile cho 3 hệ điều hành.
- **Tuần 5–6 (`provision`, `intake` & CDR Integration):** Xây dựng Pre-Flight Content Gate (allowlist + magic bytes + OOXML macro scanner), wrapper gọi **Dangerzone v0.10.0 CLI**, và công cụ kiểm chứng biên bản CIRCLean + `fleet` serial registry.
- **Tuần 7 (Cross-OS Auto-Verify & Endpoint Guard):** Triển khai watcher tự động kiểm tra manifest & cờ RO khi cắm USB (`udev`/systemd trên Linux, `launchd` trên macOS, nâng cấp service Windows) + hoàn thiện `deploy/cross-os-endpoint/` (`USBGuard` rules + hướng dẫn macOS).
- **Tuần 8 (Red-Team Validation & SOP Ban hành):** Diễn tập thực tế: cắm Stick A (RO) vào VM Windows/Linux/macOS giả lập worm `.lnk` & `root dd` (nghiệm thu AC-1); giả lập người dùng quên gạt công tắc để kiểm chứng Auto-Verify chặn ngay (AC-4); diễn tập luồng về Stick B → CIRCLean/Dangerzone với mẫu `.docm` macro & PDF độc hại (AC-3); phát hành nhãn dán màu (Xanh = RO đi, Đỏ = Bẩn về) và SOP 1 trang cho người dùng cuối.
