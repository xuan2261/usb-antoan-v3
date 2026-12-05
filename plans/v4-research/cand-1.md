# Đề xuất Paradigm 1 — Cross-OS Zero-Trust Software Vault + Portable CDR/AV Guard trên USB Phổ thông (`usb-antoan-v4` Software Evolution)

- **Ứng viên:** `cand-1` | **Phạm vi:** Đẩy giải pháp **100% phần mềm trên USB Flash phổ thông** (commodity USB MSC, \$0 phần cứng mới) tới **trần lý thuyết tối đa** trên **Windows + Linux + macOS**.
- **Nguyên tắc cốt lõi:** Tuân thủ tuyệt đối 5 Định luật Vật lý & OS Internals (`EVIDENCE_PACKET.md`). Từ bỏ ảo tưởng "NTFS ACL chống ghi xuyên HĐH"; chuyển sang mô hình **Zero-Trust Untrusted Carrier** — coi mọi USB phổ thông là kênh truyền thù địch, kết hợp **Cryptographic Append-Only Vault (`.usbat`)** cho tính phát hiện giả mạo toàn diện (Tamper-Evidence) và **Host-Side Fail-Closed Guard (`usbat-guard` + YARA-X + ClamAV + Dangerzone gVisor CDR)** cho miễn nhiễm lây lan (Zero-Propagation).

---

## 1. Brainstorm Contract (`ak-brainstorm`)

### 1.1 Outcome (Mục tiêu đầu ra)
Xây dựng `usb-antoan-v4` nâng cấp trực tiếp từ codebase Rust `usb-antoan-v3`: biến mọi USB phổ thông (`exFAT`) thành vật mang chứa **Vault mật mã ký Ed25519 + Merkle tree (`.usbat`)** kết hợp công cụ điểm cuối đa nền tảng **`usbat-guard`** (Windows 10/11, Linux, macOS) chạy hoàn toàn **offline/air-gapped**.
- **Chiều A (USB Immunity — Miễn nhiễm ở mức tối đa vật lý cho phép của phần mềm):** Phát hiện 100% mọi chỉnh sửa, chèn tệp lạ, ẩn thư mục, mã hóa ransomware trên bất kỳ HĐH nào (Tamper-Evidence xuyên OS); kết hợp khóa ghi mềm **Just-In-Time Read-Write (`JIT-RW`)** trên máy được quản lý và cờ `GPT Read-Only` cho phân phối 1 chiều trên Windows.
- **Chiều B (Zero Propagation — Chặn lây lan xuyên HĐH):** Ngăn chặn tuyệt đối việc tệp mang từ Máy A (kể cả đã nhiễm mã độc, mọi HĐH) lây nhiễm sang Máy B (Windows/Linux/macOS có cài `usbat-guard`), bao gồm: `.exe`/`.dll` sideload, `.lnk` (Raspberry Robin, PlugX, shortcut worm 2026), script LOLBins, Office Macro/OLE/DDE, PDF/image parser 0-day, macOS `.app`/`.command`/AppleDouble, và Linux `.desktop`/ELF/thumbnailer.

### 1.2 Constraints (Ràng buộc bất biến)
1. **Phần cứng:** Chỉ dùng USB Flash MSC phổ thông hiện có (\$0 mua mới phần cứng chuyên dụng).
2. **Đa nền tảng:** Vận hành đồng nhất trên **Windows 10/11 (x64)**, **Linux (Ubuntu/Debian/RHEL/Fedora x64/arm64)** và **macOS (Apple Silicon & Intel)**.
3. **Air-Gapped 100%:** Toàn bộ xác thực Ed25519, quy tắc `YARA-X`, cơ sở dữ liệu `ClamAV` (`.cvd`), container `Dangerzone` (`dangerzone-full` / bundled image) hoạt động không cần Internet; cập nhật bằng gói ngoại tuyến có chữ ký số.
4. **Quy tắc Anti-Bootstrap Paradox:** `usbat-guard` **BẮT BUỘC cài đặt cục bộ & ký số trên máy chủ (host OS)** — **TUYỆT ĐỐI KHÔNG** chạy file thực thi từ trên USB (vì theo Định luật #1, máy nhiễm A có thể trojan hóa file nhị phân nằm trên USB).
5. **Tuân thủ bản quyền mã nguồn:** `usb-antoan-v3` đang ở giấy phép `Proprietary`. Khi tích hợp `YARA-X` (BSD-3-Clause — nhúng trực tiếp) cùng `ClamAV` (GPLv2) và `Dangerzone` (AGPLv3) / `mat2` (LGPLv3), **bắt buộc gọi ClamAV/Dangerzone qua tiến trình độc lập (subprocess/IPC)**, không static-link để tránh xung đột copyleft.

### 1.3 Non-Goals (Ngoài phạm vi — Nói thẳng theo First Principles)
- **KHÔNG** tuyên bố chống được máy không quản lý (unmanaged infected host) hoặc mã độc quyền `Local Admin`/`root` ghi đè, xóa sạch, hoặc mã hóa phá hủy (DoS) sector USB qua SCSI `WRITE(10)` (Định luật #1: *Block-Layer Sovereignty*).
- **KHÔNG** bảo vệ được máy đích **không cài `usbat-guard`** nếu người dùng cắm USB bị nhiễm vào máy lạ rồi mở trực tiếp bằng Explorer/Finder/Nautilus.
- **KHÔNG** chống được USB giả lập phần cứng **BadUSB/HID** bằng riêng phần mềm lưu trữ (chỉ giảm nhẹ bằng lớp endpoint `USBGuard` / GPO Device Installation Restrictions).
- **KHÔNG** thay thế USB mật mã phần cứng **FIPS 140-3 / Hardware WORM** cho dữ liệu **Mật / Tối mật** (Cấp độ III trong `SECURITY_BOUNDARY_CONTRACT.md`).

### 1.4 Acceptance Criteria (Tiêu chí nghiệm thu đo lường được)
| ID | Tiêu chí kiểm thử | Ngưỡng đạt |
| :--- | :--- | :--- |
| **AC-1** | **Tamper-Evidence xuyên HĐH:** Sửa 1 byte trong `sealed/`, xóa 1 blob, hoặc chèn 1 tệp `.lnk`/ẩn bất kỳ trên Linux/macOS/Windows Admin → cắm sang HĐH khác chạy `usbat-guard verify`. | **100%** phát hiện, trả exit code `3` (`TAMPERED`), chặn trích xuất mặc định (fail-closed) & ghi audit log. |
| **AC-2** | **Chặn tuyệt đối thực thi & lối tắt xuyên OS:** Thả bộ mẫu kiểm thử gồm PE (`.exe`/`.dll`), `.lnk` gọi `powershell`/`msiexec`, `.ps1`/`.vbs`/`.bat`, ELF, `.desktop`, `.sh`, Mach-O, `.app`, `.command`, RTLO (`U+202E`), zip-bomb (tỉ lệ >20:1), symlink traversal (`../`). | **100%** bị loại bỏ ở Stage 2 trước khi chạm ổ đĩa đích hoặc trình duyệt tệp của OS. |
| **AC-3** | **Vô hiệu hóa Macro & 0-day tài liệu (CDR):** Đưa `.docm`/`.xlsm` chứa VBA/XLM4/DDE/External Template và PDF chứa `/JavaScript` + `/OpenAction` + ảnh chứa EXIF/payload qua Stage 3 + Stage 4. | Chế độ mặc định (Mode A — Dangerzone Pixel-CDR) tạo ra `*_safe.pdf` sạch 100% (0 macro, 0 JS, 0 active object, có OCR). Chế độ chỉnh sửa (Mode B) sạch 100% VBA/OLE/DDE/External Rel/metadata. |
| **AC-4** | **Chống tấn công Thumbnailer/Preview:** Cắm USB nhiễm chứa `.lnk` / PDF độc hại vào máy quản lý Win/Linux/macOS. | Không tiến trình Explorer/Finder/QuickLook/Spotlight/`tumbler` nào phân tích cú pháp tệp gốc trên USB trước khi `usbat-guard` xử lý. |
| **AC-5** | **Hoạt động Air-Gap & 2-Way:** Thực hiện trọn vòng khép kín `Windows → USB → Linux (chỉnh sửa) → USB → macOS → USB → Windows` trong mạng ngắt Internet 100%. | 0 lỗi tương thích FS (`exFAT`), 0 mất dữ liệu, audit chain nguyên vẹn 100% trên cả 3 HĐH. |

---

## 2. Architecture & Cross-OS Data Flow

### 2.1 Cấu trúc Vault mật mã trên USB (`exFAT` + `.usbat` Content-Addressed Append-Only)
Thay thế hoàn toàn kiến trúc NTFS-ACL của v3 bằng phân vùng **`exFAT` tiêu chuẩn** (tương thích native R/W trên Windows 10/11, Linux kernel `>= 5.7`, macOS `>= 10.6.5`, và thiết bị nhúng/máy in) chứa cấu trúc **Vault bất biến theo từng phiên**:

```text
/<USB_EXFAT_ROOT>/
├── .usbat/
│   ├── vault.header.cbor           # Metadata cố định: schema v2, usb_serial_sha256, org_key_id
│   ├── vault.header.sig            # Chữ ký Ed25519 của Org Provisioning Key (offline/HSM)
│   ├── sealed/                     # [TRUST TIER 1] Gói phân phối 1 chiều ký bởi Org Key
│   │   ├── s0001_<merkle_root>.cbor        # Manifest chuẩn tắc (canonical CBOR) danh sách tệp + SHA-256
│   │   ├── s0001_<merkle_root>.ed25519.sig # Chữ ký Ed25519 + expires_at_utc (chống replay cũ)
│   │   └── blobs/<ab>/<blake3_or_sha256>   # Nội dung nén Zstd (tùy chọn AEAD XChaCha20-Poly1305)
│   └── inbox/                      # [TRUST TIER 2] Gói ghi 2 chiều append-only (mặc định UNTRUSTED)
│       ├── sess_0002_<ts>_<host_id>.cbor   # Liên kết prev_head_hash -> hash chain chống cắt ghép
│       ├── sess_0002_<ts>_<host_id>.sig    # Chữ ký khóa thiết bị cục bộ (nếu có)
│       └── blobs/<ab>/<sha256>             # Chunks bất biến, KHÔNG BAO GIỜ ghi đè phiên cũ
├── DROPBOX_RAW/                    # (Tùy chọn cho máy không cài guard) Thả tệp thô -> luôn bị ép CDR 100%
└── README_DO_NOT_OPEN_RAW.txt      # Hướng dẫn mở qua usbat-guard (tệp tĩnh có hash trong vault.header)
```

> **Ghi chú kỹ thuật về Partition Flags (Trung thực theo Vật lý):**
> - **Không dùng phân vùng `ISO9660`/`SquashFS` giả lập CD-ROM trên USB phổ thông:** Windows `cdfs.sys` chỉ mount ISO9660 trên thiết bị SCSI loại `0x05` (CD-ROM), **từ chối mount trên USB Flash chuẩn (`0x00 Direct Access`)**.
> - **Dùng `GPT_BASIC_DATA_ATTRIBUTE_READ_ONLY` (bit 60)** cho chế độ phân phối 1 chiều: Windows tự mount Read-Only (chặn worm User-mode trên Windows chưa cài guard), nhưng **Linux và macOS bỏ qua bit 60** — do đó chỉ coi là lớp ma sát phụ trợ, **không bao giờ là biên giới bảo mật**.

### 2.2 Kiến trúc 5 Tầng của `usbat-guard` (Cài sẵn cục bộ trên Win/Linux/macOS)

```text
[USB Phổ thông (Untrusted Carrier)]
       │
       ▼  (Stage 0: OS Mount Quarantine — chặn Explorer/Finder/Thumbnailer/AutoPlay)
       │  • Win: GPO/WDAC/ASR + ẩn/chặn raw exec & auto-thumbnail
       │  • Linux: USBGuard (chỉ cho phép MSC 08:06:50, chặn HID BadUSB) + udev mount ro,noexec,nosuid,nodev vào /run/usbat-quarantine/
       │  • macOS: LaunchDaemon DiskArbitration mount rdonly,noexec,nosuid + .metadata_never_index (chặn Spotlight/QuickLook)
       ▼
┌────────────────────────────────────────────────────────────────────────────┐
│ Stage 1: Cryptographic Integrity & Carrier Hygiene (Pure Rust usbat-vault) │
│ • Kiểm tra chữ ký Ed25519 bằng Org Public Key GIM SẴN trên máy (NOT USB!)  │
│ • Xác minh Merkle/SHA-256 từng blob + đối chiếu Local Anti-Rollback Ledger │
│ • Quét toàn bộ cây thư mục USB tìm tệp lạ (.lnk, autorun.inf, ẩn, ADS)    │
│ • Phân luồng tin cậy: VERIFIED_ORG_SEALED | UNTRUSTED_INBOX | TAMPERED     │
└──────────────────────────────────┬─────────────────────────────────────────┘
                                   ▼
┌────────────────────────────────────────────────────────────────────────────┐
│ Stage 2: Strict Allow-List, Magic-Byte & Archive-Bomb Gate (Pure Rust)     │
│ • DENY-BY-DEFAULT: chỉ cho qua whitelist định dạng tài liệu/dữ liệu sạch   │
│ • Chặn cứng cả đuôi tệp lẫn Magic Bytes: PE/MZ, LNK, MSI, ELF, Mach-O,     │
│   #! script, .ps1/.vbs/.bat/.hta/.chm/.iso/.vhdx/.desktop/.app/.command    │
│ • Chặn Unicode RTLO (U+202E), double extension, symlink/junction, ../,     │
│   ADS ẩn, archive nén mật khẩu, zip-bomb (tỉ lệ >20:1, sâu >2 tầng)        │
└──────────────────────────────────┬─────────────────────────────────────────┘
                                   ▼
┌────────────────────────────────────────────────────────────────────────────┐
│ Stage 3: Offline Multi-Engine Detection (YARA-X + ClamAV)                  │
│ • YARA-X (Rust native, BSD-3): bộ luật Raspberry Robin, PlugX, VBA/XLM4,   │
│   DDE, PDF /JS /OpenAction /Launch, SVG <script>, polyglot                 │
│ • ClamAV (local clamd/clamscan subprocess, offline signed .cvd DB)         │
│ • Khớp bất kỳ chữ ký nào -> DROP & QUARANTINE + ghi Audit/SIEM             │
└──────────────────────────────────┬─────────────────────────────────────────┘
                                   ▼
┌────────────────────────────────────────────────────────────────────────────┐
│ Stage 4: Sandboxed Content Disarm & Reconstruction (CDR)                   │
│ • [Mode A — Mặc định An toàn tối đa] Dangerzone v0.10.0+ (dangerzone-cli): │
│   Office/PDF/Ảnh -> Sandbox gVisor (0 mạng, Podman/WSL2/vfkit nhúng) ->    │
│   Raw RGB pixels -> Tái tạo PDF sạch có OCR (*_safe.pdf). Diệt 0-day!      │
│ • [Mode B — Opt-In Chỉnh sửa 2 chiều] Sandboxed Structural Deep-CDR:       │
│   Giải nén OOXML trong sandbox -> cắt sạch vbaProject.bin, ActiveX, OLE,   │
│   External Relationship (chặn Follina/Template Injection), DDE -> chạy     │
│   mat2 xóa metadata -> giải mã/mã hóa lại toàn bộ ảnh nhúng -> đóng gói    │
│   sạch .docx/.xlsx/.pptx (CẤM tuyệt đối .docm/.xlsm/.doc/.xls cũ).         │
│ • [Text/CSV/JSON]: kiểm tra UTF-8 thuần, cắt ANSI escape & CSV formula (=) │
│ • [Ảnh gốc PNG/JPG]: decode raw RGB trong sandbox -> re-encode sạch EXIF   │
└──────────────────────────────────┬─────────────────────────────────────────┘
                                   ▼
[Thư mục đích sạch trên Host: ~/USBAnToan_Clean/<session_id>/ (mode 0644, noexec)]
  + Ghi chuỗi băm kiểm toán AuditLogger (JSONL) + Windows Event Log / journald / Unified Log
```

### 2.3 Luồng dữ liệu 1 Chiều, 2 Chiều & Ngoại lệ Máy in / Thiết bị nhúng

1. **Luồng 1 chiều (1-Way Distribution: Máy sạch A → USB → Máy B [Win/Linux/macOS]):**
   - Máy sạch A chạy `usbat-guard seal --in <thư_mục> --usb <thiết_bị> --org-key <HSM/YubiKey> [--encrypt] [--ttl 30d]`: tự động kiểm tra Stage 2 (không vô tình đóng gói file thực thi), nén nội dung theo content-address vào `.usbat/sealed/`, ký Ed25519, tùy chọn đặt `GPT Read-Only` (Windows friction).
   - Khi cắm qua máy trung gian nhiễm mã độc X: mã độc có thể thả `.lnk` rác vào gốc USB hoặc phá hỏng blob.
   - Tại Máy B (có `usbat-guard`):
     - Nếu `sealed/` nguyên vẹn & 0 tệp lạ → trích xuất thẳng (`VERIFIED_ORG_SEALED`, thời gian `< 2s`).
     - Nếu `sealed/` nguyên vẹn nhưng phát hiện `.lnk`/tệp lạ ở gốc USB → báo động đỏ **`CARRIER_INFECTED_STRAY_FILES`**, cô lập bỏ qua toàn bộ tệp lạ, cho phép trích xuất phần `sealed/` hợp lệ (hoặc ép chạy CDR theo chính sách) và **yêu cầu format lại USB ngay lập tức**.
     - Nếu `sealed/` sai chữ ký/sai hash → **`TAMPERED` (Exit Code 3)**, khóa cứng fail-closed, ghi SIEM.

2. **Luồng 2 chiều (2-Way Bidirectional: Máy A [Windows] ↔ USB ↔ Máy B [Linux] ↔ USB ↔ Máy C [macOS]):**
   - **Ghi lên USB (`usbat-guard pack`):** Người dùng **chỉ làm việc trên ổ đĩa cục bộ** (`~/USBAnToan_Work/`), không bao giờ mở sửa trực tiếp trên USB. Khi cần chuyển tệp, chạy `usbat-guard pack`:
     - Trên máy quản lý dùng **Just-In-Time Read-Write (`JIT-RW`)**: helper đặc quyền tạm remount USB từ `ro` → `rw` trong **1–3 giây**, ghi phiên bất biến mới `inbox/sess_<seq+1>.cbor` (nối chuỗi `prev_head_hash`), `fsync`, rồi **lập tức chuyển lại `ro`**.
     - Nếu Máy A là máy ngoài không cài `usbat-guard`: người dùng thả tệp thô vào `DROPBOX_RAW/` (chấp nhận USB bị coi là bẩn).
   - **Nhận tệp về (`usbat-guard ingest`):** Tại Máy B/C, **MỌI phiên `inbox/` từ máy khác và MỌI tệp trong `DROPBOX_RAW/` đều mặc định là `UNTRUSTED`**, bắt buộc chạy trọn **Stage 1 → 2 → 3 → 4 (CDR)**:
     - Tài liệu chỉ cần đọc/duyệt → **Mode A (Dangerzone Pixel-CDR → `*_safe.pdf`)**.
     - Tài liệu bắt buộc đồng chỉnh sửa qua lại → **Mode B (Structural Deep-CDR → `.docx`/`.xlsx`/`.pptx` sạch)**.
   - **Quay ngược lại Máy A:** Máy A chạy lại chính quy trình `usbat-guard ingest` → không máy nào tin tưởng USB hay tin tưởng hệ điều hành của máy kia!

3. **Ngoại lệ Máy in / Máy photocopy / Thiết bị nhúng (Không thể chạy `usbat-guard`):**
   - Dùng hồ sơ **`PrintDrop` (1 chiều dùng 1 lần)**: `usbat-guard` xuất duy nhất 1 tệp `*_safe.pdf` (đã qua CDR) lên một **USB giá rẻ tách biệt chuyên dùng để in** (không dùng chung với USB dữ liệu nội bộ), ghi nhận trạng thái `TAINTED_EXTERNAL`.
   - **Trung thực:** Máy in/photocopy (thường chạy Linux nhúng/VxWorks cũ mở quyền ghi USB) **CÓ THỂ** lây worm lên USB phổ thông trong lúc in. Khi USB đó quay về máy tính, `usbat-guard` sẽ chặn 100% lây ngược (Chiều B), nhưng bắt buộc **re-format/re-provision** USB trước khi tái sử dụng. Nếu cần chống lây lên USB tại máy in ở Chiều A, phần mềm thuần không thể giải quyết (phải dùng công tắc chống ghi vật lý).

---

## 3. Matrix vs All Attack Vectors (Direction A & B across Win / Linux / macOS)

*Ký hiệu: **BLOCKED** = chặn cứng trước khi gây hại; **DETECTED** = không chặn được ghi vật lý nhưng phát hiện 100% & chặn lây lan ở đích; **MITIGATED** = giảm thiểu mạnh (có điều kiện); **VULNERABLE** = giới hạn vật lý không thể chống bằng phần mềm.*

### 3.1 Direction A — USB Immunity ("Không bị dính virus" khi cắm vào máy đã nhiễm)

| Vector tấn công (Chiều A) | Windows (Managed) | Windows (Unmanaged) | Linux (Managed) | Linux (Unmanaged) | macOS (Managed) | macOS (Unmanaged) | Cơ chế & Giới hạn trung thực |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **User-mode Worm thả `.lnk`/ẩn tệp** (Raspberry Robin, PlugX, 2026 shortcut worm) | **MITIGATED** (`JIT-RW` `ro` + GPT RO 1-way) + **DETECTED** | **DETECTED** *(1-way GPT RO chặn User; 2-way `exFAT` ghi được)* | **MITIGATED** (`udev ro` mount) + **DETECTED** | **DETECTED** *(Linux bỏ qua GPT RO)* | **MITIGATED** (`rdonly` mount) + **DETECTED** | **DETECTED** *(macOS bỏ qua GPT RO)* | Trên máy quản lý `JIT-RW` giữ `ro` 99.9% thời gian (chỉ mở cửa sổ 1–3s khi `pack`). Trên máy không quản lý, worm ghi rác được vào `exFAT` nhưng **100% bị Stage 1+2 phát hiện & vứt bỏ** tại máy đích. |
| **User-mode sửa đổi nội dung gói `sealed/`** | **BLOCKED** (khi `ro`) / **DETECTED** | **BLOCKED** (nếu GPT RO) / **DETECTED** | **BLOCKED** (khi `ro`) / **DETECTED** | **DETECTED** | **BLOCKED** (khi `ro`) / **DETECTED** | **DETECTED** | Mọi sửa đổi 1 bit đều phá vỡ chữ ký Ed25519 + Merkle hash → `TAMPERED` (exit `3`). Kẻ tấn công không có Org Private Key nên không thể giả mạo. |
| **Local Admin / `root` mã độc sửa tệp hoặc ghi đè raw block (`WRITE(10)`)** | **DETECTED** (Tính toàn vẹn) / **VULNERABLE** (Xóa/DoS) | **DETECTED** / **VULNERABLE** (DoS) | **DETECTED** / **VULNERABLE** (DoS) | **DETECTED** / **VULNERABLE** (DoS) | **DETECTED** / **VULNERABLE** (DoS) | **DETECTED** / **VULNERABLE** (DoS) | **Định luật #1:** Admin/`root` luôn remount `rw` hoặc gọi raw SCSI `WRITE(10)` được. Phần mềm phát hiện 100% giả mạo nhưng **không chống được phá hủy/mã hóa DoS dữ liệu trên USB**. |
| **Ransomware mã hóa toàn bộ tệp trên USB** | **MITIGATED** (`JIT-RW` `ro`) / **VULNERABLE** nếu Admin hoặc đang mở `pack` | **VULNERABLE** (Mất dữ liệu) / **DETECTED** | **MITIGATED** (`ro`) / **VULNERABLE** nếu `root` | **VULNERABLE** (Mất dữ liệu) / **DETECTED** | **MITIGATED** (`rdonly`) / **VULNERABLE** nếu `root` | **VULNERABLE** (Mất dữ liệu) / **DETECTED** | Mã độc có thể mã hóa mất tính sẵn sàng (Availability), nhưng không thể đánh lừa `usbat-guard` nhận tệp đã bị thay đổi làm tệp gốc. |
| **Rollback / Replay phiên `sealed/` cũ hợp lệ** | **DETECTED** (Local Ledger + TTL) | **MITIGATED** (Chỉ qua `expires_at_utc` TTL) | **DETECTED** (Local Ledger + TTL) | **MITIGATED** (TTL) | **DETECTED** (Local Ledger + TTL) | **MITIGATED** (TTL) | Máy đích đã từng thấy `seq=5` sẽ báo `ROLLBACK` nếu gặp `seq=4`. Máy mới hoàn toàn chỉ phát hiện nếu gói quá hạn TTL (thiếu monotonic counter phần cứng). |
| **Nạp firmware độc hại (BadUSB reflash)** | **VULNERABLE** *(Phụ thuộc firmware USB)* | **VULNERABLE** | **VULNERABLE** | **VULNERABLE** | **VULNERABLE** | **VULNERABLE** | Phần mềm tầng OS không khóa được flash controller của USB phổ thông giá rẻ. |

### 3.2 Direction B — Zero Propagation ("Không bị lây lan virus" sang Máy B sạch có cài `usbat-guard`)

| Vector tấn công (Chiều B) | Windows (có `usbat-guard` + GPO/WDAC) | Linux (có `usbat-guard` + USBGuard/udev) | macOS (có `usbat-guard` + MDM/LaunchDaemon) | Cơ chế vô hiệu hóa cụ thể |
| :--- | :---: | :---: | :---: | :--- |
| **Thực thi trực tiếp** (`.exe`, `.dll` sideload, `.msi`, ELF, Mach-O) | **BLOCKED** | **BLOCKED** | **BLOCKED** | Stage 0 chặn chạy từ removable (`WDAC`/`noexec`); Stage 2 loại cứng theo cả đuôi lẫn Magic Bytes (`MZ`, `ELF`, `Mach-O`) trước khi chạm đĩa đích. |
| **Shortcut & Worm lây lan** (`.lnk` Raspberry Robin / PlugX / 2026 worm, `.url`, `.desktop`, `.command`, `.webloc`) | **BLOCKED** | **BLOCKED** | **BLOCKED** | Stage 0 ẩn/cách ly raw USB khỏi Explorer/Finder/Nautilus; Stage 2 chặn cứng header `LNK`, `.desktop`, `.command`, `.webloc`, Unicode RTLO (`U+202E`). |
| **Script & LOLBins** (`.ps1`, `.vbs`, `.bat`, `.wsf`, `.hta`, `.sh`, `.py`, `.scpt`) | **BLOCKED** | **BLOCKED** | **BLOCKED** | Whitelist Stage 2 loại bỏ 100% file kịch bản và tệp có header `#!` / XML HTA; GPO ASR chặn thêm tiến trình con từ USB trên Windows. |
| **Office Macro / OLE / DDE / External Template** (`.docm`, `.xlsm`, `.doc`, Follina) | **BLOCKED** | **BLOCKED** | **BLOCKED** | Stage 3 (`YARA-X` + `ClamAV`) phát hiện mẫu biết trước; Stage 4 **Mode A (Dangerzone)** nghiền thành pixel -> PDF (diệt 100%); **Mode B** tước sạch `vbaProject.bin`, OLE, ActiveX, External Rel, DDE. |
| **PDF / Image / Font Parser 0-Day** (JBIG2, WebP, PNG, PDF JS, EXIF/ICC) | **BLOCKED** *(Mode A)* / **MITIGATED** *(Mode B)* | **BLOCKED** *(Mode A)* / **MITIGATED** *(Mode B)* | **BLOCKED** *(Mode A)* / **MITIGATED** *(Mode B)* | **Mode A (Dangerzone gVisor):** Exploit bị nhốt trong sandbox gVisor không mạng, đầu ra chỉ là mảng RGB thuần -> tái tạo PDF sạch. Ảnh gốc qua decode/re-encode RGB trong sandbox. |
| **OS Thumbnailer / Preview / Spotlight 0-Day** | **BLOCKED** | **BLOCKED** | **BLOCKED** | Stage 0: Không mount raw USB vào Explorer/Finder với quyền preview; Linux mount ẩn `/run/usbat-quarantine/` (mode `0700`); macOS đặt `.metadata_never_index` + chặn QuickLook. |
| **macOS Gatekeeper / Quarantine / TCC / AppleDouble (`._*`)** | N/A | N/A | **BLOCKED** | Stage 2 xóa sạch mọi tệp `._*`, `.DS_Store`, `.app` bundle, `.dmg`, `.pkg`, resource forks; mọi đầu ra giữ cờ non-exec `0644`. |
| **Archive Bomb / Encrypted Zip / Path Traversal (`../`) / Symlink** | **BLOCKED** | **BLOCKED** | **BLOCKED** | Stage 2 chặn tuyệt đối archive đặt mật khẩu (fail-closed vì không quét/CDR được), giới hạn tỉ lệ giải nén `<= 20:1`, độ sâu `<= 2`, cấm symlink & path traversal. |
| **BadUSB / Giả lập HID bàn phím / CDC-Ethernet** | **MITIGATED** *(GPO Device Install)* | **MITIGATED** *(USBGuard allow-list)* | **MITIGATED** *(MDM/Endpoint Security)* | **Lưu ý:** `usbat-guard` tầng user KHÔNG chặn được BadUSB — bảo vệ phụ thuộc hoàn toàn vào lớp `USBGuard` (Linux) / GPO Device Restrictions (Win) / MDM (macOS) chặn interface class `HID`/`CDC` lạ. |

---

## 4. Load-Bearing Assumptions & Worst-Case Failure Path (Trung thực tuyệt đối)

### 4.1 Ba Giả định Chịu tải (Load-Bearing Assumptions)
Nếu **BẤT KỲ** giả định nào dưới đây sụp đổ trong thực tế vận hành, cam kết an toàn của Paradigm 1 sẽ gãy ngay lập tức:
1. **LBA-1 (Độ phủ điểm cuối — Quan trọng nhất):** **Mọi máy tính đích (Windows/Linux/macOS)** cần bảo vệ chống lây lan **PHẢI** cài sẵn `usbat-guard` cục bộ đã ký số **VÀ** áp chính sách hệ điều hành chặn người dùng tự mở duyệt/chạy tệp trực tiếp từ raw USB (Explorer/Finder/Nautilus). Không có `usbat-guard` trên Máy B → USB phổ thông trở lại hoàn toàn trần trụi như USB thường!
2. **LBA-2 (Độ sạch hạ tầng vận hành & Khóa ký):** Khóa bí mật Ed25519 (`Org Signing Key`) **không bao giờ** nằm trên USB hay máy trạm thường (chỉ lưu trong HSM/YubiKey/máy cấp phát sạch); đồng thời bản thân máy đích hỗ trợ sandbox hóa (trên Windows, Dangerzone v0.10.0 yêu cầu **WSL2 / ảo hóa phần cứng**; trên macOS cần signed notarized entitlement `com.apple.security.cs.allow-jit` cho `yara-x`/`wasmtime` hoặc tách worker!).
3. **LBA-3 (Chuỗi cung ứng phần cứng & Kỷ luật không vượt rào):** USB phổ thông không bị cấy firmware BadUSB từ nhà cung cấp, và người dùng không cố tình vượt rào quy trình `usbat-guard` (copy thẳng file raw khi tắt chính sách).

### 4.2 Năm Kịch bản Thất bại Tệ nhất có thể xảy ra (Worst-Plausible-Case Failure Paths)

1. **Failure Path #1 — Cắm USB vào Máy B không được quản lý (Unmanaged PC / Máy đối tác / Máy ở nhà):**
   - *Chuỗi tấn công:* USB đi qua Máy A bị nhiễm Raspberry Robin hoặc 2026 shortcut worm → mã độc trên A thả `BaoCao_TaiChinh.pdf.lnk` + payload ẩn ngay tại gốc `exFAT` (vì `exFAT` không có ACL và USB không có công tắc khóa ghi vật lý). Người dùng mang USB cắm vào laptop cá nhân hoặc máy đối tác **không cài `usbat-guard`** → mở Windows Explorer thấy ngay file giả mạo → double-click → **MÁY B BỊ CHIẾM TOÀN QUYỀN NGAY LẬP TỨC**.
   - *Kết luận trung thực:* Paradigm 1 **CHỈ bảo vệ biên giới giữa các máy có triển khai `usbat-guard`**. Nếu kịch bản sử dụng thường xuyên cắm USB vào máy lạ không kiểm soát rồi mở tệp trực tiếp, giải pháp phần mềm thuần thất bại hoàn toàn ở kịch bản này.

2. **Failure Path #2 — Mã độc phá hủy / Ransomware trên Máy A (hoặc quyền Admin/`root`):**
   - *Chuỗi tấn công:* USB cắm vào máy nhiễm ransomware (hoặc máy có Admin/`root` malware). Mã độc gọi `WRITE(10)` mã hóa hoặc format sạch toàn bộ thư mục `.usbat/` và `inbox/`.
   - *Hậu quả:* `usbat-guard` trên Máy B phát hiện ngay `TAMPERED` nên **Máy B không bị lây virus**, nhưng **toàn bộ dữ liệu trên USB bị phá hủy hoàn toàn (100% Availability Loss)**. Phần mềm không thể thắng Định luật #1.

3. **Failure Path #3 — Ma sát UX của Pixel-CDR dẫn tới "Shadow IT Bypass" hoặc rủi ro dư của Mode B:**
   - *Chuỗi tấn công:* Dangerzone Pixel-CDR mất 5–20 giây/tài liệu và biến file Word/Excel thành **PDF chỉ đọc**. Nhân viên kế toán/kỹ thuật cần sửa file `.xlsx` gấp bị ức chế → hoặc tìm cách tắt/vượt qua `usbat-guard` để lấy file thô, hoặc ép tổ chức mở **Mode B (Structural Deep-CDR)** để giữ định dạng `.docx`/`.xlsx`.
   - *Rủi ro dư của Mode B:* Dù đã cắt sạch VBA/OLE/DDE/External links, kẻ tấn công tinh vi vẫn có xác suất nhỏ khai thác **0-day trong bộ phân tích XML/DrawingML của MS Word/Excel** thông qua một cấu trúc OOXML hợp lệ không chứa macro — điều chỉ Mode A (Pixel-CDR) mới loại trừ hoàn toàn.

4. **Failure Path #4 — Windows Legacy không chạy được WSL2 (Gãy Dangerzone v0.10.0) & Cạm bẫy macOS Hardened Runtime (`yara-x`):**
   - *Thực tế kỹ thuật 2026:*
     - `Dangerzone v0.10.0` bỏ được Docker Desktop nhưng dùng **Podman nhúng trên WSL2** (Windows). Các máy Windows 10 LTSC cũ (1809) hoặc máy tắt VT-x/Hyper-V trong BIOS **không chạy được WSL2** → buộc phải fallback xuống Mode B (Structural CDR không dùng gVisor, yếu hơn trước 0-day!) hoặc trạm làm sạch riêng.
     - Crate Rust `yara-x` dùng `wasmtime` JIT (`MAP_JIT`). Khi phát hành binary notarized trên macOS với Hardened Runtime, kernel sẽ bắn **`SIGKILL` im lặng** nếu thiếu entitlement `com.apple.security.cs.allow-jit` (cần cô lập `yara-x` vào helper process riêng để không hạ chuẩn bảo vệ tiến trình chính).

5. **Failure Path #5 — Cửa sổ Race Condition của `JIT-RW` & Lây nhiễm ngược từ Máy đích đã nhiễm sẵn:**
   - Trong 1–3 giây `usbat-guard pack` chuyển USB sang `rw` trên một máy quản lý đã bị nhiễm mã độc tầng user ẩn mình, một tiến trình theo dõi sự kiện mount (như Raspberry Robin) có thể đua tốc độ ghi payload lên `exFAT` trước khi khóa lại `ro` (dù payload đó sẽ bị Máy B chặn ở Stage 1+2). Ngoài ra, nếu Máy B đã bị chiếm quyền Admin/`root` từ trước, mã độc có thể vô hiệu hóa chính `usbat-guard`.

---

## 5. Cost, UX & Concrete Build Roadmap from `usb-antoan-v3`

### 5.1 Phân tích Chi phí, UX & Khả năng Triển khai Air-Gapped

| Hạng mục | Đánh giá định lượng & Thực tế |
| :--- | :--- |
| **Chi phí phần cứng (CAPEX)** | **\$0 bổ sung** — tái sử dụng 100% đội USB phổ thông sẵn có (\$5–\$15/chiếc). Với tổ chức 500–2.000 USB, tiết kiệm \$35.000–\$200.000 so với thay mới toàn bộ bằng USB phần cứng có phím PIN/công tắc ghi (\$65–\$150/chiếc). |
| **Chi phí bản quyền phần mềm** | **\$0** (Rust sở hữu nội bộ + `YARA-X` BSD-3 + `ClamAV` GPLv2 subprocess + `Dangerzone` AGPLv3 subprocess + `mat2` LGPLv3 subprocess). |
| **Chi phí triển khai & vận hành (OPEX)** | **Trung bình – Cao:** Cần đóng gói và đẩy bộ cài `usbat-guard` (~350–650 MB/máy gồm ClamAV `.cvd` + Dangerzone sandbox image) qua GPO/Intune (Windows), Ansible/APT/RPM (Linux), MDM/Jamf `.pkg` (macOS) tới **toàn bộ máy trạm**; cập nhật gói offline chữ ký `.cvd`/`.yar` hàng tuần/tháng cho mạng air-gap. |
| **Độ trễ & Trải nghiệm người dùng (UX)** | • **1-Way `VERIFIED_ORG_SEALED`:** `< 1–2s` (gần như tức thời).<br>• **2-Way Mode B (Editable OOXML/Text/Ảnh):** `2–5s` cho lô 10 tệp (dùng `clamd` nền).<br>• **2-Way Mode A (Dangerzone Pixel-CDR → PDF):** `5–20s/tài liệu` (tốn CPU; dùng cờ `--linger` của `dangerzone-cli` để không phải khởi động lại VM Podman trên Win/macOS giữa các tệp).<br>• **Thay đổi thói quen (Điểm trừ lớn nhất):** Người dùng **không được mở USB bằng Explorer/Finder** mà phải thao tác kéo-thả qua giao diện `usbat-guard`. |
| **Mức độ phù hợp Air-Gap** | **Rất cao (9/10):** 100% chạy cục bộ; Linux dùng gói `dangerzone-full` có sẵn `container.tar`; Windows/macOS dùng bộ cài bundled image + offline delta `.cvd`/`.yar` ký Ed25519 nội bộ. |

### 5.2 Kế thừa & Tiến hóa trực tiếp từ Codebase `usb-antoan-v3`

Không đập đi xây lại — **tái sử dụng ~70–75% lõi `crates/usbat-core`** và giữ tương thích ngược để xác minh USB v3 cũ (`NTFS`):

| Thành phần `usb-antoan-v3` hiện tại | Hành động trong `usb-antoan-v4` | Chi tiết kỹ thuật cụ thể |
| :--- | :--- | :--- |
| [`crates/usbat-core/src/manifest.rs`](file:///home/antigravity/usb-antoan-v3/crates/usbat-core/src/manifest.rs) | **Nâng cấp v1 → v2** | Giữ nguyên `ed25519-dalek` (`verify_strict`) và `sha2`; bổ sung `VaultManifestV2` (canonical CBOR/JSON, `sealed/` Merkle root, `expires_at_utc`, `prev_head_hash` cho `inbox/`, giữ parser v1 để verify USB v3 cũ). |
| [`crates/usbat-core/src/audit.rs`](file:///home/antigravity/usb-antoan-v3/crates/usbat-core/src/audit.rs) | **Tái sử dụng 100%** | `AuditLogger` chuỗi băm SHA-256 JSONL đã thuần Rust cross-OS! Chỉ đổi `drive_letter: char` → `device_target: String` và thêm sink `journald`/`syslog` (Linux) + Unified Log (macOS). |
| [`crates/usbat-core/src/model.rs`](file:///home/antigravity/usb-antoan-v3/crates/usbat-core/src/model.rs) & `safety.rs` | **Khái quát hóa Cross-OS** | Đổi `drive_letter: char` thành `enum MountTarget { WindowsDrive(char), UnixMount(PathBuf) }`. Mở rộng Pre-Flight Drive Safety Guard (chặn đĩa hệ thống/HDD quay/`>256 GiB`) sang Linux (`/sys/block` + `lsblk`) và macOS (`IOKit`/`diskutil`). |
| [`crates/usbat-core/src/backend/mod.rs`](file:///home/antigravity/usb-antoan-v3/crates/usbat-core/src/backend/mod.rs) | **Mở rộng trait `SystemBackend`** | Giữ `backend/win32.rs` (thêm `format_exfat` + `GPT Read-Only` bit 60 + giữ NTFS legacy). Thêm `backend/linux.rs` (`udev`/`mkfs.exfat`/`mount ro,noexec`) và `backend/macos.rs` (`diskutil`/`newfs_exfat`/DiskArbitration). |
| `crates/usbat-vault` *(Mới)* | **Tạo mới** | Content-addressed `.usbat` blob store (Zstd + SHA-256/BLAKE3), tùy chọn mã hóa AEAD `XChaCha20-Poly1305` (thay BitLocker-only trên Linux/macOS!), và Local Anti-Rollback Ledger (SQLite/JSONL). |
| `crates/usbat-guard` *(Mới)* | **Tạo mới** | Động cơ 4 tầng fail-closed: Stage 1 (Vault verify & stray-file sweep), Stage 2 (Allow-list + Magic-Byte/RTLO/Zip-bomb), Stage 3 (`yara-x` + `clamd` IPC), Stage 4 (`dangerzone-cli --linger` Mode A + Sandboxed Structural OOXML/`mat2`/RGB Mode B). |
| `crates/usbat-gui` (Win32) → `crates/usbat-ui` | **Thay thế tầng UI** | Chuyển từ `win32_ui.rs` thuần Windows sang UI đa nền tảng nhẹ (`egui`/`iced` hoặc `Tauri`) cho Win/Linux/macOS; giữ `usbat-cli` headless cho quản trị viên & CI/automation. |
| [`deploy/gpo-wdac/`](file:///home/antigravity/usb-antoan-v3/deploy/gpo-wdac/) | **Giữ + Bổ sung Linux/macOS** | Giữ nguyên gói GPO/WDAC/AppLocker/ASR cho Windows; thêm `deploy/linux-usbguard/` (`usbguard` rules + `udev` auto-quarantine `ro` + `systemd`) và `deploy/macos-mdm/` (LaunchDaemon + `.mobileconfig` + notarized `.pkg`). |

### 5.3 Lộ trình Xây dựng Thực chiến (4 Giai đoạn — Tổng ~14–18 Tuần, Đội 2–3 Kỹ sư)

1. **Giai đoạn 1 (Tuần 1–4) — Cross-OS Core & `.usbat` Vault (`v4.0-alpha`):**
   - Refactor `usbat-core` (`MountTarget`, `backend/linux.rs`, `backend/macos.rs`, `format_exfat`, giữ legacy verify v3).
   - Xây `crates/usbat-vault` (Ed25519 v2, Merkle store, `sealed/` + `inbox/` append-only, AEAD encryption, Anti-Rollback Ledger).
   - *Cổng nghiệm thu:* Test tích hợp tự động Win/Linux/macOS đạt **AC-1** (100% tamper detection, 1-byte flip fail-closed).

2. **Giai đoạn 2 (Tuần 5–9) — `usbat-guard` 4-Stage Pipeline (`v4.0-beta`):**
   - Xây Stage 2 (Strict allow-list + magic bytes + RTLO/zip-bomb/symlink) + Stage 3 (`yara-x` helper process có entitlement macOS + `clamd`/`clamscan` offline `.cvd`).
   - Tích hợp Stage 4: gọi `dangerzone-cli --linger` (Mode A Pixel-CDR) + xây Sandboxed Structural OOXML/`mat2`/text/image CDR (Mode B).
   - *Cổng nghiệm thu:* Chạy bộ malware corpus vô hiệu hóa (EICAR, `.lnk` giả lập Raspberry Robin, `.docm`/VBA, PDF `/JS`, `.desktop`, `.command`, zip-bomb) đạt **AC-2 & AC-3** trên cả 3 HĐH.

3. **Giai đoạn 3 (Tuần 10–14) — OS Mount Quarantine (`JIT-RW`) & Cross-OS UI (`v4.0-rc1`):**
   - Hoàn thiện `deploy/linux-usbguard/` (`udev` quarantine + `USBGuard`), `deploy/macos-mdm/` (DiskArbitration `rdonly` + chặn Spotlight/QuickLook), cập nhật `deploy/gpo-wdac/` (chặn AutoPlay/thumbnailer + hướng dẫn ẩn raw drive).
   - Xây `usbat-ui` kéo-thả trực quan (2 nút chính: **Nhận tệp an toàn** / **Đóng gói gửi đi**), đóng gói ký số (Authenticode MSI, `.deb`/`.rpm`, Apple Notarized `.pkg`) kèm gói cập nhật offline air-gap.
   - *Cổng nghiệm thu:* Đạt **AC-4 & AC-5** (vòng lặp 2 chiều Win ↔ Linux ↔ macOS ngắt Internet 100%).

4. **Giai đoạn 4 (Tuần 15–18) — Red-Team Pilot & Chốt Ranh giới (`v4.0.0 GA`):**
   - Thử nghiệm thực địa (Pilot 30–50 máy Win/Linux/macOS) đo thời gian CDR thực tế, tỷ lệ false-positive, và kiểm thử đỏ (Red Team cố vượt Stage 0–4 bằng polyglot, `.lnk` ẩn, WSL2-disabled host).
   - Phát hành `SECURITY_BOUNDARY_CONTRACT_v4.md` ghi rõ các `STOP Trigger` (chuyển sang phần cứng/Kiosk nếu bắt buộc cắm máy không cài `usbat-guard`, cần chống phá hủy DoS trên máy nhiễm, hoặc xử lý dữ liệu Mật Cấp độ III).

---

### Kết luận Thẳng thắn của Paradigm 1
**Điểm mạnh tuyệt đối:** \$0 chi phí phần cứng USB mới, kế thừa 75% `usb-antoan-v3`, đạt **phòng thủ Chiều B (Zero-Propagation) ở mức gần tối đa** trên Windows/Linux/macOS nhờ `usbat-guard` + `YARA-X`/`ClamAV` + `Dangerzone gVisor CDR`, và đạt **100% Tamper-Evidence** xuyên HĐH.
**Trần vật lý không thể vượt qua:** Không chống được xóa/mã hóa phá hủy USB (Chiều A DoS) từ máy nhiễm không quản lý hoặc quyền Admin/`root`, và **sụp đổ ngay lập tức ở Chiều B nếu cắm sang máy đích không cài `usbat-guard`**. Do đó, Paradigm 1 tối ưu cho **tổ chức có đội máy trạm Win/Linux/macOS được quản lý tập trung** muốn nâng cấp miễn phí đội USB phổ thông lên mức an toàn Chiều B rất cao — và nên kết hợp với **phần cứng khóa ghi vật lý** hoặc **trạm làm sạch trung chuyển (Sanitization Kiosk)** ở các điểm giao tiếp với máy lạ/máy in ngoài vòng kiểm soát.
