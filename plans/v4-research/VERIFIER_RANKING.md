# Best-of-5 Independent Verifier Ranking — Cross-OS Anti-Virus & Zero-Propagation Safe USB (`USBAnToan`)

- **Vai trò:** `ultra-verifier` (Đánh giá độc lập dựa trên `EVIDENCE_PACKET.md`, đối chiếu mã nguồn thực tế `usb-antoan-v3` `3.0.0` và kiểm định `scripts/docs_release_gate.py`).
- **Nguyên tắc chấm điểm:** Chấm theo **Worst Plausible Case (Kịch bản thất bại tệ nhất có khả năng xảy ra)**, không chấm theo best-case marketing; kiểm tra nghiêm ngặt **5 First-Principles Laws** và đối chiếu sự thật kỹ thuật phần cứng/phần mềm năm 2025–2026.

---

## 1. Cổng kiểm định `reject-all` & Kết luận Chọn Ứng viên Thắng cuộc

### 1.1 Kiểm định `reject-all` Gate: **KHÔNG KÍCH HOẠT (PASS — Có ứng viên khả thi)**
- **Lý do:** Cả 5 ứng viên đều **KHÔNG vi phạm trắng trợn** 5 First-Principles Laws (không ai ảo tưởng NTFS ACL chạy được trên Linux/macOS, không ai đánh đồng mã hóa BitLocker/AES với chống virus, không ai hứa USB thụ động mở ghi vẫn bất khả xâm phạm).
- **3/5 ứng viên (`cand-4`, `cand-5`, `cand-2`) đạt ngưỡng triển khai thực tế (`>= 80/100`)**, kế thừa trực tiếp lõi Rust `usbat-core` (`3.0.0`) và vận hành được 100% air-gapped. Do đó, cổng `reject-all` **không** kích hoạt.

### 1.2 Ứng viên Thắng cuộc duy nhất (Single Winner): **`cand-4` — Paradigm 4: Decoupled Offline Sanitization Kiosk (`90 / 100`)**
- **Vì sao `cand-4` thắng sát nút nhưng thuyết phục trước `cand-5` (`87/100`) và `cand-2` (`83/100`):**
  1. **Mạnh nhất tuyệt đối ở 70 điểm lõi An ninh & Trung thực Kỹ thuật (`65/70` vs `61/70` của `cand-5`):** `cand-4` là ứng viên **duy nhất** giải quyết triệt để **0-day driver filesystem của nhân Linux** khi mount USB bẩn bằng **x86_64 KVM Ingest MicroVM**, vá lỗi vượt mặt `USBGuard` theo VID:PID (Pulse Security 2024) bằng **kernel `/etc/modprobe.d/` driver blacklist**, chặn USB Killer bằng **USB Surge Protector ($15)**, và thiết kế hoàn chỉnh cơ chế **cập nhật offline ký Ed25519 + monotonic `epoch` chống rollback** (`cvdupdate`).
  2. **Không dính bẫy kỹ thuật 2025–2026 như `cand-5` và `cand-3`:** `cand-4` kiểm chứng đúng thực tế **Dangerzone Linux package hiện mới có bản `x86_64`** (ARM64 chưa có `.deb`/`.rpm` chính thức — `dangerzone#1380`), phát hiện **bẫy OOM trên Raspberry Pi 5 4 GB** khi chạy `clamd` + `tmpfs` + LibreOffice/OCR, và chứng minh **Mini-PC x86_64 tân trang (16 GB RAM + Intel VT-x + TPM 2.0, ~$170–$240)** ngang giá Pi 5 8 GB nhưng cách ly vượt trội và nhanh gấp 2–3x.
  3. **Tương thích `usb-antoan-v3` (`3.0.0`) chính xác & Sạch OPSEC 100%:** Dùng đúng tên schema `usbat-manifest.json` + `.sig`, kế thừa `usbat-core` và `deploy/gpo-wdac/`, đồng thời **PASS `scripts/docs_release_gate.py` với 0 lỗi** (trong khi `cand-3` và `cand-5` đều vướng `OPSEC-BRAND-LEAK`).
- **Điểm yếu chí mạng của `cand-4` bắt buộc phải vá bằng cross-pollination (Mục 5):** (a) Thiếu luồng 2 chiều di động/cá nhân ngoài văn phòng, (b) đề xuất USB giá rẻ `Netac U335S` không có signed firmware & thiếu `selftest-ro`, (c) đẩy Endpoint Anti-Bypass xuống Giai đoạn 4 (quá muộn), và (d) nhầm nhẹ rằng TPM 2.0 PC tiêu chuẩn ký trực tiếp Ed25519 (thực tế cần **TPM 2.0 PCR-sealed Ed25519 seed** hoặc **YubiHSM 2**).

---

## 2. Bảng Xếp hạng & So sánh Toàn diện 5 Ứng viên (Thang 100 Điểm)

| Hạng | Ứng viên & Paradigm | 1. Dir A: Cross-OS Immunity *(25)* | 2. Dir B: Zero-Propagation *(25)* | 3. First-Principles Honesty *(20)* | 4. Usability, Cost & Air-Gap *(15)* | 5. Actionability & `v3` Synergy *(15)* | **TỔNG *(100)*** | `docs_release_gate.py` |
| :-: | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **#1 (WINNER)** | **`cand-4`** — Offline Sanitization Kiosk (`x86_64` KVM MicroVM + Dangerzone + 2-USB HW-RO) | 22 | **24** | **19** | 11 | **14** | **90** | **PASS (0)** |
| **#2** | **`cand-5`** — Risk-Tiered Hybrid (GREEN HW-RO + Mode 2A Pi 5 / 2B Local + Mode 3 Guard) | 23 | 21 | 17 | **13** | 13 | **87** | **FAIL (1)** *(org-15)* |
| **#3** | **`cand-2`** — Hardware RO / Admin Global RO (KP200/3NX/SS3) + Two-Stick Clean-Room | **24** | 18 | 18 | 11 | 12 | **83** | **PASS (0)** |
| **#4** | **`cand-3`** — Active Smart USB Linux Gateway (GPIO Switch `RO-MSC` / `CDC-NCM`) | 19 | 21 | 17 | 7 | 9 | **73** | **FAIL (1)** *(org-19)* |
| **#5** | **`cand-1`** — 100% Software `.usbat` Vault + Cross-OS `usbat-guard` (`exFAT` + CDR) | 9 | 18 | **19** | 9 | 13 | **68** | **PASS (0)** |

---

## 3. Kiểm định Tuân thủ 5 First-Principles Laws & Thực tế Kỹ thuật

| Kiểm định / Bẫy thực tế | `cand-1` | `cand-2` | `cand-3` | `cand-4` | `cand-5` |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **5 First-Principles Laws (`EVIDENCE_PACKET`)** | Tuân thủ (chấp nhận trần phần mềm) | Tuân thủ 100% | Tuân thủ 100% | Tuân thủ 100% | Tuân thủ 100% |
| **Giải quyết máy in / thiết bị nhúng (Win/Linux/Mac/MFP)** | Yếu (dùng USB in bỏ đi, dính Chiều A) | **Xuất sắc** (`exFAT`/`FAT32` + HW RO) | Tốt (`RO-MSC` đơn chức năng) | **Xuất sắc** (`exFAT`/`FAT32` + HW RO) | **Xuất sắc** (`exFAT`/`FAT32` + HW RO) |
| **Chống Corporate GPO/NAC/USBGuard chặn USB Ethernet** | N/A | N/A | **GÃY** ở chế độ `INGEST` (`CDC-NCM`) | N/A | N/A |
| **Chống Human Bypass (vượt rào cắm thẳng USB bẩn)** | **GÃY** ở máy đích không cài guard | Yếu (Endpoint Guard xếp phụ) | Trung bình (dễ tắt CDR vì chậm/lỗi TLS) | Có GPO/USBGuard/MDM *(xếp muộn Phase 4)* | **Tốt nhất** (Mode 3 đi cùng `v3.5` ngay từ đầu) |
| **Xử lý ma sát Editable Office (`.xlsx`/`.docx`) vs Pixel-PDF** | Tốt (Mode A Pixel + Mode B OOXML) | Yếu (đẩy sang OPSWAT $10k+ hoặc VM) | Tốt (Strict + Editable OOXML) | **Rất tốt** (Profile 1 + Profile 2 gắn nhãn manifest) | **Rất tốt** (Tier 1 + Tier 2 gắn nhãn manifest) |
| **Lỗi thực tế phần cứng / đóng gói bị phát hiện** | Nhẹ (Windows Stage 0 mount quarantine chưa rõ) | Nhẹ (gọi nhầm `MANIFEST.ed25519`, tin CIRCLean gốc) | **NẶNG:** `ATECC608B` **không ký được Ed25519** (chỉ P-256!); brown-out 500 mA | Nhẹ (TPM 2.0 PC chuẩn không ký native Ed25519; Netac U335S rủi ro) | **TRUNG BÌNH–NẶNG:** Pi 5 **4 GB OOM** với `clamd`+`tmpfs`+CDR; sót ARM64 Dangerzone & WSL2 Mode 2B |

---

## 4. Phân tích Chấm điểm Chi tiết từng Ứng viên (Chấm theo Worst Plausible Case)

### 4.1 `cand-4` — Paradigm 4: Decoupled Offline Sanitization Kiosk (**90 / 100 — WINNER**)
- **Điểm mạnh quyết định:**
  - **Direction B xuất sắc nhất (`24/25`):** Kiến trúc cách ly nhiều tầng chặt chẽ nhất: `x86_64` Mini-PC có **KVM Ingest MicroVM** (chặn 0-day driver `exFAT`/`NTFS` của nhân Linux), OS Read-Only `SquashFS` + `dm-verity`, `USBGuard` theo `via-port` kết hợp **`/etc/modprobe.d/` blacklist `usbhid`/`cdc_ether`/`rndis_host`** (bịt lỗ hổng bypass VID:PID), **USB Surge Protector** ($15) chống USB Killer, Magic-Byte + Archive-Bomb/Encrypted-Zip reject, ClamAV + YARA-X, **Dangerzone v0.10.0+ gVisor Pixel-CDR** chính chủ `x86_64` (16 GB RAM không OOM), và Profile 2 Editable OOXML gắn cờ minh bạch trong `usbat-manifest.json`.
  - **Trung thực & kiểm chứng 2026 sắc bén (`19/20`):** Phát hiện `dangerzone#1380` (thiếu gói Linux ARM64), tính đúng giá RAM 2026 khiến Pi 5 8 GB gần ngang Mini-PC tân trang có VT-x + TPM 2.0, gọi thẳng Human Bypass (`F1`) là rủi ro **CAO** nếu thiếu khóa cổng USB máy trạm, và có quy trình `cvdupdate` + `usbat-admin-pack` ký Ed25519 kèm `epoch` tăng đơn điệu chống rollback.
  - **Kế thừa `usb-antoan-v3` chuẩn xác (`14/15`):** Khớp đúng cấu trúc `usbat-core`, `usbat-manifest.json/.sig`, `deploy/gpo-wdac/`, lộ trình 8–10 tuần thực tế, và **0 lỗi `docs_release_gate.py`**.
- **Worst-Plausible-Case trừ điểm:**
  - **(-3 ở Dir A → `22/25`):** Mục "Gói Chuẩn" khuyến nghị **Netac U335S ($15–$25)** — USB công tắc trượt giá rẻ không có signed firmware và không có lệnh `selftest-ro` kiểm tra phần cứng RO thật; đồng thời Cổng 2 bắt người dùng tự gạt `RW → LOCK RO` sau mỗi phiên (dễ quên gạt RO).
  - **(-4 ở Usability/Deployability → `11/15`):** **Khoảng trống di động (Stationary Footprint Gap)** — vô dụng cho chiều về 2 chiều khi cá nhân đi công tác/gặp khách hàng (mang Pi 5 + pin 27W là phi thực tế); thời gian đi bộ + chờ 40–90s tạo áp lực vượt rào nếu thiếu Endpoint Control.
  - **(-1 ở Honesty, -1 ở Synergy):** Khẳng định TPM 2.0 lưu khóa bí mật Ed25519 không trích xuất được (thực tế TPM 2.0 PC tiêu chuẩn chỉ hỗ trợ RSA/NIST P-256 native; với Ed25519 phải dùng cơ chế **TPM2 PCR-Sealed Seed** hoặc **YubiHSM 2**); đặt Endpoint Anti-Bypass ở tận Giai đoạn 4 (Tuần 8–10) là ngược thứ tự ưu tiên.

### 4.2 `cand-5` — Paradigm 5: Risk-Tiered Hybrid System (**87 / 100 — Á quân sát nút**)
- **Điểm mạnh quyết định:**
  - **Độ phủ kịch bản & Triển khai thực tế nhất (`13/15`):** Giải quyết được **cả 2 tệp người dùng** — Văn phòng Air-Gap (Mode 2A) **VÀ** Cá nhân/Kỹ sư hiện trường (Mode 2B Local Dangerzone, chỉ $35–$75) — với +4 giây ma sát cho chiều đi Mode 1.
  - **Chiến lược phân kỳ tốt nhất (`v3.0 → v3.5 → v4.0`):** Ra mắt ngay `v3.5` (2–3 tuần: `usbat-cli` đa nền tảng + **`selftest-ro`** kiểm chứng công tắc RO thật + `deploy/linux/` + `deploy/macos/` với **Santa + BlockBlock**) giúp đạt 100% Direction A và dựng rào chống Human Bypass *trước* khi xây trạm Sanitizer `v4.0`.
  - **Direction A vững (`23/25`):** Nhờ `selftest-ro` bắt tại trận USB công tắc giả/đầu đọc SD lẫy cơ.
- **Worst-Plausible-Case trừ điểm (Vì sao thua `cand-4` 3 điểm):**
  - **(-4 ở Dir B → `21/25` & -3 ở Honesty → `17/20`):**
    1. **Bẫy OOM & Đóng gói trên Mode 2A:** Đề xuất **Raspberry Pi 5 4 GB ($105)** chạy đồng thời `clamd` (~1–1.5 GB) + `tmpfs` Read-Only OverlayFS + Dangerzone gVisor + LibreOffice + OCR sẽ **OOM crash** trên tệp PDF/Office lớn; đồng thời bỏ sót việc Dangerzone chưa có gói `.deb`/`.rpm` Linux `arm64` chính thức.
    2. **Thiếu lớp cách ly phần cứng/nhân so với `cand-4`:** Mount trực tiếp RED stick trên nhân host Pi 5 (không KVM MicroVM / không FUSE sandbox, dễ dính 0-day driver FS), chỉ dùng `USBGuard` mà thiếu `/etc/modprobe.d/` blacklist driver HID/NIC (Pulse Security 2024), và thiếu USB Surge Protector.
    3. **Phơi nhiễm Mode 2B:** Cắm RED stick trực tiếp vào laptop Win/Mac phơi bày kernel FS parser + Explorer/QuickLook thumbnailer + BadUSB (đã thừa nhận BadUSB nhưng bỏ sót yêu cầu **WSL2** của Dangerzone v0.10.0 trên Windows legacy).
  - **(-2 ở Usability/Cost → `13/15` & -2 ở Synergy → `13/15`):** BOM $105 bị tính thiếu (thực tế cần ~$170–$240 để không OOM); thiếu đặc tả chi tiết cập nhật DB offline chống rollback (`epoch`/Admin Key); **FAIL `docs_release_gate.py`** (1 lỗi `OPSEC-BRAND-LEAK` pattern `org-15` tại dòng 43).

### 4.3 `cand-2` — Paradigm 2: Hardware Write-Protect / Firmware RO + Clean-Room (**83 / 100**)
- **Điểm mạnh quyết định:**
  - **Direction A đỉnh nhất trong cả 5 ứng viên (`24/25`):** Phân tích xuất sắc cơ chế SCSI `WP=1` / `0x07/0x27`, nâng tầm **Admin Global Read-Only** trên **Kingston IronKey Keypad 200 (FIPS 140-3 L3)** và **Apricorn Aegis 3NX** — triệt tiêu hoàn toàn lỗi con người "quên gạt công tắc RO" vì user cuối không có quyền tắt RO! Yêu cầu **Signed Firmware + Epoxy** chống Host→USB firmware reflash, và bác bỏ chính xác bẫy Dual-LUN CDFS & WORM.
  - **Sáng kiến Cross-OS Hardware RO Sensor:** Kiểm tra phần cứng RO tầng block trên 3 OS (`IOCTL_DISK_IS_WRITABLE`, `/sys/block/sdX/ro`, `DADiskDescriptionMediaWritableKey`) và `fleet` serial registry.
- **Worst-Plausible-Case trừ điểm:**
  - **(-7 ở Dir B → `18/25`):** Tuyến Intake 2 chiều mỏng và phụ thuộc hộp đen — coi **CIRCLean** gốc như giải pháp hoàn chỉnh (bỏ qua việc CIRCLean tiêu chuẩn không có gVisor Pixel-CDR, không có KVM MicroVM, không ký `usbat-core` Ed25519); bài toán file Office editable phải dựa vào **OPSWAT ($10k–$50k+)** hoặc VM rời mơ hồ; Endpoint Enforcement chống cắm thẳng Stick B chỉ là phần phụ.
  - **(-4 ở Cost/UX → `11/15`):** CAPEX rất cao ($110–$170/chiếc KP200, bản 128 GB tới $260–$320), pin sạc nội bộ chai sau 3–5 năm, nguồn cung Kanguru/Apricorn khó tại APAC.
  - **(-3 ở Synergy → `12/15`):** Gọi nhầm tên tệp `MANIFEST.ed25519` (code `v3.0.0` dùng `usbat-manifest.json` + `.sig`).

### 4.4 `cand-3` — Paradigm 3: Active Self-Defending Smart USB Linux Gateway (**73 / 100**)
- **Điểm mạnh quyết định:**
  - Tư duy kiến trúc sáng tạo nhất: công tắc vật lý GPIO tách đơn chức năng `OUTBOUND (RO-MSC ro=1)` (tương thích máy in & không kích hoạt Rogue-NIC) và `INGEST (CDC-NCM HTTPS, bỏ DHCP Option 3/6)`.
  - Rất dũng cảm khi tự vạch trần 6 chế độ lỗi chết người: GPO/NAC/USBGuard chặn `CDC-NCM`, boot latency 3.5–25s, OOM 512 MB RAM, brown-out 500 mA USB 2.0, `CVE-2026-31412`, và **Reverse BadUSB**.
- **Worst-Plausible-Case trừ điểm (Lý do không thể thắng):**
  - **Gãy nặng ở Usability & Deployability (`7/15`):** Trong Worst Plausible Case doanh nghiệp/đối tác, chế độ `INGEST` (`CDC-NCM`) **bị GPO/802.1X NAC/EDR/USBGuard khóa cứng như Rogue NIC**; trên cổng USB 2.0 cũ (500 mA), bản khuyến nghị Tier 2 (Radxa Zero 3W / CM4-CM5 4 GB) **sụt áp tự reboot giữa chừng khi chạy CDR**; cảnh báo đỏ TLS tự ký trên trình duyệt; đợi boot + 8–25s/file trên ARM; và biến dự án phần mềm thành dự án R&D phần cứng + distro Buildroot + siêu tụ điện + OTA đội thiết bị.
  - **Mở rộng bề mặt tấn công mới (`19/25` Dir A, `21/25` Dir B):** Chính chiếc USB nay là một Linux host chịu phơi nhiễm lỗi kernel USB gadget (`CVE-2026-31412`); sandbox `bwrap` dùng chung nhân với Vault/gadget; nếu bị chiếm `root` trên Tier 2 không có OTP Secure Boot → **Reverse BadUSB** (biến công cụ bảo mật thành vũ khí gõ phím HID + ký giả Ed25519!).
  - **Lỗi kỹ thuật phần cứng & OPSEC (`17/20` Honesty, `9/15` Synergy):** Tuyên bố dùng **`ATECC608B` ký Ed25519** — **SAI VỀ PHẦN CỨNG** (`ATECC608A/B` chỉ hỗ trợ NIST P-256 ECDSA, hoàn toàn không hỗ trợ Ed25519!); lộ trình 12 tuần cho custom hardware + Buildroot + OTA quá lạc quan; **FAIL `docs_release_gate.py`** (1 lỗi `OPSEC-BRAND-LEAK` pattern `org-19` tại dòng 39).

### 4.5 `cand-1` — Paradigm 1: 100% Software `.usbat` Vault + Cross-OS `usbat-guard` (**68 / 100**)
- **Điểm mạnh quyết định:**
  - **Trung thực & am hiểu codebase `usb-antoan-v3` thuộc hàng xuất sắc nhất (`19/20` Honesty, `13/15` Synergy):** Chỉ rõ từng file `manifest.rs`, `audit.rs`, `model.rs`, `safety.rs`, `backend/mod.rs`; chỉ rõ ranh giới giấy phép **`Proprietary` vs GPLv2 (ClamAV) / AGPLv3 (Dangerzone)** bắt buộc dùng subprocess/IPC; bắt đúng bẫy **`yara-x`/`wasmtime` `MAP_JIT` bị `SIGKILL`** trên macOS Hardened Runtime và bẫy **Windows 10 LTSC không có WSL2** làm gãy Dangerzone v0.10.0.
  - $0 CAPEX phần cứng USB mới; **PASS `docs_release_gate.py`**.
- **Worst-Plausible-Case trừ điểm (Trần vật lý không thể vượt):**
  - **Thất bại nặng ở Direction A (`9/25`):** Không thể ngăn máy nhiễm không quản lý hoặc Admin/`root` thả `.lnk`, ẩn thư mục, hay ransomware xóa sạch USB — chỉ đạt *Tamper-Evidence* (biết sau khi đã bị nhiễm/phá hủy). Ngay cả trên máy quản lý, `JIT-RW` vẫn có cửa sổ race condition 1–3 giây cho worm theo dõi sự kiện mount.
  - **Sụp đổ hoàn toàn Direction B ở máy đích không cài `usbat-guard` (`18/25`):** Cắm USB đã qua máy nhiễm sang laptop đối tác/máy ở nhà/máy in → worm `.lnk` trên gốc `exFAT` lây nhiễm 100%; chưa kể luôn phơi bày bus USB & kernel FS của máy sạch trước USB bẩn.
  - **Bẫy OPEX & UX (`9/15`):** Đẩy bộ cài **350–650 MB** (ClamAV + Dangerzone Podman/WSL2) xuống *mọi máy trạm*, cập nhật offline `.cvd` cho toàn bộ đội máy, yêu cầu bật ảo hóa WSL2 trong BIOS, và cấm người dùng mở USB qua Explorer/Finder.

---

## 5. Cross-Pollination Blueprint: Đưa gì vào `cand-4` & Loại bỏ gì?

Để đưa kiến trúc thắng cuộc **`cand-4` (90/100)** lên mức thực chiến hoàn hảo cho **`USBAnToan v4.0`**, thực hiện đúng **3 mảnh ghép tinh hoa** từ các ứng viên khác và **loại bỏ dứt khoát 5 cạm bẫy**:

### 5.1 Đúng 3 Killer Elements cần Cross-Pollinate vào `cand-4`
1. **Từ `cand-5` — Lộ trình Phân kỳ `v3.5 → v4.0` + `selftest-ro` + Mode 2B Mobile Fallback:**
   - **Đảo thứ tự triển khai:** Phát hành **`v3.5` (2–3 tuần)** gồm Cross-OS `usbat-cli` + **`usbat-cli selftest-ro`** (test ghi raw block bắt công tắc RO giả) + **Mode 3 Endpoint Anti-Bypass** (Windows `deploy/gpo-wdac/` + Linux `USBGuard` + **macOS Santa/BlockBlock**) *trước* khi triển khai Kiosk `v4.0`, bịt ngay lỗ hổng Human Bypass (`F1`) từ ngày đầu.
   - Bổ sung **`usbat-sanitizer --local` (Mode 2B)** dùng Dangerzone v0.10.0 cục bộ cho tình huống cá nhân/kỹ sư đi hiện trường với RED stick cá nhân (kèm quy tắc cứng: *tuyệt đối không cắm USB của bên thứ ba chưa rõ nguồn gốc vào laptop*, và cảnh báo yêu cầu WSL2 trên Windows).
2. **Từ `cand-2` — Phần cứng `Admin Global Read-Only` + Signed Firmware + Cross-OS RO Block Sensor:**
   - **Xóa bỏ `Netac U335S`** khỏi "Gói Chuẩn" của `cand-4`. Chuẩn hóa 2 hạng phần cứng Clean USB đã kiểm chứng: **Kanguru SS3 / FlashTrust** (công tắc cứng + RSA-2048 signed FW cho tier phổ thông) và **Kingston IronKey Keypad 200 / Apricorn Aegis 3NX** (bật **Admin Global RO** cho tổ chức/dữ liệu mật để loại trừ 100% lỗi người dùng quên gạt khóa RO).
   - Tích hợp **Cross-OS Hardware RO Sensor** (`IOCTL_DISK_IS_WRITABLE`, `/sys/block/sdX/ro`, `DADiskDescriptionMediaWritableKey`) vào `usbat-verify` để báo động đỏ nếu Clean USB xuất hiện ở trạng thái `RW`.
3. **Từ `cand-1` — Ranh giới Copyleft Subprocess/IPC + MacOS `yara-x` JIT Guard + Anti-Rollback Ledger:**
   - Giữ sạch bản quyền `Proprietary` của `usb-antoan-v3`: chỉ nhúng trực tiếp **`yara-x` (BSD-3)** (cô lập thành helper process riêng trên macOS Hardened Runtime vì `wasmtime` `MAP_JIT`), gọi **ClamAV (GPLv2)**, **Dangerzone (AGPLv3)**, **`mat2` (LGPLv3)** hoàn toàn qua tiến trình độc lập/IPC.
   - Bổ sung **Local Anti-Rollback Ledger** vào `usbat-verify` và **sửa lỗi TPM 2.0 trong `cand-4`**: dùng **TPM 2.0 PCR-Sealed Seed** (mở niêm phong seed Ed25519 gắn với trạng thái UEFI Secure Boot/`dm-verity` PCR) hoặc **YubiHSM 2** thay vì giả định TPM 2.0 PC chuẩn ký Ed25519 trực tiếp.

### 5.2 Các yếu tố Bắt buộc LOẠI BỎ (Explicitly Rejected)
1. **LOẠI BỎ (`cand-3`):** Chế độ tạo phần cứng Smart USB Linux dùng `CDC-NCM`/`RNDIS` USB Ethernet `INGEST` (chết trước GPO/NAC/USBGuard doanh nghiệp, sụt áp USB 2.0 500 mA, bề mặt tấn công Reverse BadUSB, lỗi phần cứng `ATECC608B` + Ed25519, chi phí R&D phần cứng/distro quá cao).
2. **LOẠI BỎ (`cand-1`):** Mô hình chỉ dùng phần mềm + đẩy gói 350–650 MB (WSL2/Podman/ClamAV) xuống mọi máy trạm làm tuyến phòng thủ duy nhất, và dùng `JIT-RW` mềm thay khóa ghi phần cứng.
3. **LOẠI BỎ (`cand-5`):** Cấu hình trạm Kiosk dùng **Raspberry Pi 5 4 GB ($105)** làm bản Production (sẽ OOM với `clamd` + `tmpfs` + CDR và thiếu gói Dangerzone Linux ARM64 chính chủ; dùng **x86_64 Mini-PC 16 GB có VT-x** của `cand-4` làm chuẩn Production).
4. **LOẠI BỎ (`cand-4` tự chỉnh):** USB công tắc giá rẻ không signed firmware (`Netac U335S`), trì hoãn Endpoint Allowlist sang Phase 4, và giả định TPM 2.0 ký native Ed25519.
5. **LOẠI BỎ (`cand-2`):** Dựa vào CIRCLean nguyên bản như hộp đen không có gVisor/MicroVM hoặc dựa vào OPSWAT thương mại ($10k–$50k+) cho file editable.
6. **Sửa tuân thủ trước khi phát hành:** Dọn dẹp 2 chuỗi vi phạm `docs_release_gate.py` nếu trích dẫn từ `cand-3` (dòng 39, pattern `org-19`) hoặc `cand-5` (dòng 43, pattern `org-15`).
