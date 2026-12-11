# USB Safe Import — Hệ Thống Quản Lý Thiết Bị I/O, CDR & Phản Ứng Sự Cố SOC

![.NET 8](https://img.shields.io/badge/.NET-8.0.428-512BD4?logo=dotnet)
![Platform](https://img.shields.io/badge/Platform-Windows%2010%2F11%20(19041%2B)-0078D6?logo=windows)
![UI](https://img.shields.io/badge/Desktop%20Apps-WinForms%20(Endpoint%20%2B%20Admin%20SOC)-0ea5e9)
![License](https://img.shields.io/badge/License-MIT-10b981)

**USB Safe Import** là hệ thống kiểm soát thiết bị USB / I/O ở cấp hệ điều hành Windows kết hợp kiểm tra đa engine, tái tạo tệp an toàn (**CDR — Content Disarm & Reconstruction**), mở cô lập trong **Windows Sandbox (WSB)**, ghi nhật ký chống sửa đổi bằng chuỗi băm SHA-256 (**SQLite Hash Chain + External Checkpoint**), và **Trung tâm Giám sát & Phản ứng sự cố (Admin SOC)** tự động cảnh báo + **tạm thời chặn kết nối mạng (Network Quarantine)** khi phát hiện USB lạ cắm vào máy nội bộ.

---

## Mục lục

1. [Tính năng nổi bật](#1-tính-năng-nổi-bật)
2. [Kiến trúc hệ thống](#2-kiến-trúc-hệ-thống)
3. [Yêu cầu hệ thống](#3-yêu-cầu-hệ-thống)
4. [Hướng dẫn cài đặt chi tiết](#4-hướng-dẫn-cài-đặt-chi-tiết)
5. [Hướng dẫn triển khai (1 máy Demo vs Mạng nội bộ LAN)](#5-hướng-dẫn-triển-khai-1-máy-demo-vs-mạng-nội-bộ-lan)
6. [Hướng dẫn sử dụng chi tiết](#6-hướng-dẫn-sử-dụng-chi-tiết)
   - [6.1 Luồng người dùng phổ thông (3 bước)](#61-luồng-người-dùng-phổ-thông-3-bước)
   - [6.2 Luồng phát hiện USB lạ → Cảnh báo Admin SOC → Tạm chặn kết nối → Điều tra làm rõ](#62-luồng-phát-hiện-usb-lạ--cảnh-báo-admin-soc--tạm-chặn-kết-nối--điều-tra-làm-rõ)
   - [6.3 Quản trị thiết bị Windows, Baseline chống tự khóa & Hoàn tác](#63-quản-trị-thiết-bị-windows-baseline-chống-tự-khóa--hoàn-tác)
   - [6.4 Nhật ký chuỗi băm SHA-256 & Xuất báo cáo PDF](#64-nhật-ký-chuỗi-băm-sha-256--xuất-báo-cáo-pdf)
7. [Cấu trúc thư mục & Tài liệu API Admin SOC](#7-cấu-trúc-thư-mục--tài-liệu-api-admin-soc)
8. [Xử lý sự cố & Hoàn tác khẩn cấp (Rollback)](#8-xử-lý-sự-cố--hoàn-tác-khẩn-cấp-rollback)
9. [Phạm vi bảo đảm & Giới hạn kỹ thuật](#9-phạm-vi-bảo-đảm--giới-hạn-kỹ-thuật)

---

## 1. Tính năng nổi bật

- **Kiểm soát thiết bị I/O ở cấp Windows (có hiệu lực cả khi app đã đóng)**:
  - Nhận diện lạ/quen bằng khóa băm SHA-256 từ `VID`, `PID`, `SerialNumber`; tự động phát hiện USB thiếu serial ổn định và buộc xác nhận từng phiên.
  - 3 mức quyết định rõ ràng: `Allow` (cho phép nhập có kiểm tra), `Block` (chặn trong app — mặc định với thiết bị lạ), `Reject` (ghi Group Policy `DeviceInstall\Restrictions` hoặc vô hiệu hóa qua `pnputil`).
  - **Baseline chống tự khóa**: quét & duyệt sẵn Hub, Host Controller, Bàn phím, Chuột; hệ thống **chặn cứng** không cho bật `DenyUnspecified = 1` nếu thiếu Baseline.
  - **HID & Thiết bị tổng hợp (Composite)**: hiển thị cây thiết bị phần cứng USB/HID và từ chối thiết bị tổng hợp (Storage + HID / nguy cơ BadUSB) chưa được duyệt trong cấu hình nghiêm ngặt.
  - **Chính sách nâng cao**: Bật **Chỉ đọc USB** (`StorageDevicePolicies\WriteProtect`), **Tắt AutoRun** (`NoDriveTypeAutoRun = 0xFF`), kiểm thử **Hạn chế đọc qua Explorer** (NTFS ACL / kiểm tra trạng thái Defender for Endpoint Device Control).
- **Cảnh báo tập trung & Tạm thời chặn kết nối mạng (Admin SOC + Network Quarantine)**:
  - Khi máy nội bộ cắm **USB lạ**, Endpoint Agent lập tức chặn cục bộ và đẩy sự cố về **Admin SOC Server** (Web Console thời gian thực qua SSE + cảnh báo âm thanh).
  - Tự động phát lệnh **Tạm thời chặn kết nối mạng (`QuarantineHost`)** của máy nội bộ — chỉ giữ lại đúng kênh quản trị tới máy chủ Admin SOC (hỗ trợ cả **Chế độ mô phỏng an toàn** cho lab/demo và **Windows Defender Firewall thực tế**).
  - Quy trình **Điều tra & Làm rõ**: tiếp nhận điều tra (`Investigating`), ghi nhật ký timeline, thu thập chẩn đoán thiết bị từ xa, ra kết luận **Duyệt USB (`Allow`)** hoặc **Khóa cứng (`Reject`)**, đồng thời **Gỡ chặn kết nối mạng (`ReleaseQuarantine`)**.
- **Xác minh hai bước (Two-Step Verification)**:
  - Kết hợp **Windows Hello / PIN** (`UserConsentVerifier`) + **Mật khẩu ứng dụng** lưu bằng **PBKDF2-SHA256 kèm salt ngẫu nhiên**, khóa tạm sau 5 lần nhập sai liên tiếp, hỗ trợ khôi phục qua tài khoản Quản trị viên Windows, và **Nonce dùng một lần** chống tấn công phát lại (replay).
- **Quét đa Engine & Tái tạo tệp (CDR) trong tiến trình Worker cô lập**:
  - `UsbSafeImport.Worker` chạy ngoài quyền quản trị và bị giới hạn bởi **Windows Job Object** (giới hạn RAM 512MB, số tiến trình con tối đa, tự hủy khi hết thời gian timeout).
  - Đọc **một bản sao giới hạn dung lượng duy nhất** cho cả bước quét và bước tái tạo (chống TOCTOU).
  - **Engine quét**: `LocalStaticRules` (magic bytes, chặn đuôi kép `.pdf.exe`, chặn giả mạo đuôi `.txt -> .png`, chặn VBA Macro / ActiveX / Zip-Bomb / PDF mã hóa), **Windows Defender (`MpCmdRun.exe`)**, **VirusTotal** (tùy chọn tắt mặc định, chỉ gửi SHA-256). Bất kỳ engine bắt buộc nào báo lỗi/timeout đều **chặn tệp**.
  - **Tái tạo CDR**:
    - **Ảnh (`PNG/JPG/BMP → PNG`)**: trích xuất pixel ARGB thuần sang ảnh mới, xóa 100% metadata (`EXIF`, `tEXt`, `zTXt`, `iTXt`) và kiểm chứng lại kích thước + độ trong suốt.
    - **PDF**: raster hóa từng trang qua `Windows.Data.Pdf` rồi đóng gói lại thành PDF ảnh thuần (vô hiệu hóa JavaScript/OpenAction/Form/Embedded Files; ghi rõ mất lớp văn bản chọn được).
    - **Office (`DOCX`, `XLSX`, `PPTX`)**: tạo tài liệu mới theo mô hình allowlist (văn bản/bảng/ô/slide thuần), vô hiệu hóa công thức Excel chống DDE/Formula Injection, loại bỏ macro, OLE, liên kết ngoài và metadata.
- **Mở cô lập trong Windows Sandbox (WSB)**:
  - Chỉ ánh xạ thư mục đầu ra đã kiểm chứng của nhóm đang chọn với quyền `ReadOnly`, tắt toàn bộ `Networking`, `ClipboardRedirection`, `VideoInput`, `AudioInput`, `PrinterRedirection`, `VGpu`.
  - Nếu máy thiếu WSB hoặc khởi chạy lỗi: báo lỗi rõ ràng và **dừng bước mở — tuyệt đối không tự mở bằng Windows Explorer**.
- **Nhật ký SQLite nối băm SHA-256 & Xuất báo cáo PDF**:
  - Mọi sự kiện được nối chuỗi bằng SHA-256 kèm tệp **External Checkpoint** nằm ngoài database để phát hiện cả sửa/xóa bản ghi giữa chuỗi lẫn cắt đuôi/thay thế database.
  - Xuất **Báo cáo PDF** tiếng Việt sắc nét cho từng phiên nhập tệp.

---

## 2. Kiến trúc hệ thống

```mermaid
flowchart LR
    subgraph Endpoint["Máy Nội Bộ (Windows 10/11)"]
        APP["UsbSafeImport.App\n(WinForms - User thường)"]
        WORKER["UsbSafeImport.Worker\n(Job Object + Timeout\nQuét đa Engine + CDR)"]
        HELPER["UsbSafeImport.Helper\n(Admin - Registry GPO,\nPnP, Firewall Quarantine)"]
        WSB["Windows Sandbox\n(ReadOnly, No Net/HW)"]
        SQLITE["SQLite Audit DB\n+ External Checkpoint"]

        APP -->|Bản sao giới hạn| WORKER
        APP -->|Lệnh kiểu cố định + Proof| HELPER
        APP -->|Chỉ đầu ra Có thể mở| WSB
        APP --> SQLITE
    end

    subgraph SOC["Hệ Thống Admin SOC Trung Tâm"]
        CONSOLE["UsbSafeImport.AdminConsole\n(Phần mềm Desktop WinForms\nnhúng sẵn SOC Server :5080)"]
        API["UsbSafeImport.AdminServer\n(API REST + SSE + Bản Web dự phòng)"]
        SOCDB["SQLite SOC DB\n(Endpoints, Incidents, Commands)"]

        CONSOLE --> API
        API --> SOCDB
    end

    APP -->|Heartbeat + Cảnh báo USB lạ| API
    API -->|QuarantineHost / Release /\nApproveDevice / RejectDevice| APP
```

| Dự án | Target | Trách nhiệm chính |
|---|---|---|
| `src/UsbSafeImport.Contracts` | `net8.0` | Các model/DTO dùng chung |
| `src/UsbSafeImport.Core` | `net8.0-windows10.0.19041.0` | Định danh USB, Policy Engine, Two-Step Auth, Scanners, CDR, WSB, Audit Hash Chain, PDF Report, Job Object Runner, SOC Agent |
| `src/UsbSafeImport.Helper` | `net8.0-windows10.0.19041.0` | Helper quản trị: Group Policy, PnP, WriteProtect, AutoRun, Explorer ACL, Backup/Rollback, Windows Firewall Quarantine |
| `src/UsbSafeImport.Worker` | `net8.0-windows10.0.19041.0` | Tiến trình cô lập quét & tái tạo tệp (kèm `--generate-samples`) |
| `src/UsbSafeImport.App` | `net8.0-windows10.0.19041.0` | **Phần mềm Máy Nội Bộ (WinForms)**: luồng 3 bước + Quản lý USB & lịch sử |
| `src/UsbSafeImport.AdminConsole` | `net8.0-windows10.0.19041.0` | **Phần mềm Quản Trị Trung Tâm (Admin SOC Desktop App)**: giao diện WinForms chuyên dụng, nhúng sẵn máy chủ SOC cổng 5080, cảnh báo âm thanh + khay hệ thống |
| `src/UsbSafeImport.AdminServer` | `net8.0` | Nhân dịch vụ REST API + SSE + giao diện web dự phòng (`http://localhost:5080`) |
| `tests/UsbSafeImport.Tests` | `net8.0-windows10.0.19041.0` | 18 kiểm thử tự động xUnit (đơn vị + tích hợp tiến trình thực tế) |

---

## 3. Yêu cầu hệ thống

| Thành phần | Yêu cầu | Ghi chú |
|---|---|---|
| **Hệ điều hành** | Windows 10 (build 19041+) hoặc Windows 11 Pro / Enterprise (khuyến nghị Win 11 Enterprise) | Cần Windows 10/11 cho WinRT (`Windows.Data.Pdf`, `UserConsentVerifier`) |
| **.NET SDK** | **.NET 8.0 SDK** (`8.0.428` được ghim trong `global.json`, tự động `rollForward: latestFeature`) | Tải tại [dotnet.microsoft.com](https://dotnet.microsoft.com/en-us/download/dotnet/8.0) |
| **Windows Defender** | Có sẵn `C:\Program Files\Windows Defender\MpCmdRun.exe` | Mặc định có trên Windows 10/11 |
| **Windows Sandbox (WSB)** | Bật tính năng `Containers-DisposableClientVM` | Chỉ có trên Windows 10/11 Pro/Enterprise/Education |
| **Quyền quản trị** | Tài khoản Administrator (UAC) khi áp Group Policy / PnP / Windows Firewall thực tế | Ứng dụng máy trạm (`App`) và `Worker` chạy bằng tài khoản thường |

---

## 4. Hướng dẫn cài đặt chi tiết

### Bước 1: Cài đặt .NET 8 SDK & Git (nếu chưa có)
Mở **PowerShell** và kiểm tra:
```powershell
dotnet --list-sdks
```
Nếu chưa có .NET 8 SDK, cài nhanh qua `winget`:
```powershell
winget install Microsoft.DotNet.SDK.8
```

### Bước 2: (Khuyến nghị) Bật Windows Sandbox (WSB)
Mở **PowerShell với quyền Administrator** (chỉ áp dụng cho Windows 10/11 Pro/Enterprise):
```powershell
Enable-WindowsOptionalFeature -FeatureName "Containers-DisposableClientVM" -All -Online
```
Khởi động lại máy sau khi bật để có `C:\Windows\System32\WindowsSandbox.exe`.  
*(Lưu ý: nếu máy chưa bật WSB, hệ thống vẫn chạy đầy đủ kiểm tra, tái tạo CDR, quản lý thiết bị và Admin SOC; riêng bước mở tệp trong WSB sẽ báo lỗi và dừng an toàn thay vì mở bằng Explorer).*

### Bước 3: Clone mã nguồn từ GitHub
```powershell
git clone https://github.com/jihuyn21/usb-safe-import.git
cd usb-safe-import
```

### Bước 4: Khôi phục gói NuGet, Biên dịch, Tạo bộ mẫu & Chạy kiểm thử
Chạy một lệnh duy nhất bằng script tự động:
```powershell
powershell -ExecutionPolicy Bypass -File .\setup-and-build.ps1
```
Hoặc chạy thủ công từng bước:
```powershell
# 1. Tải các gói NuGet (Microsoft.Data.Sqlite, DocumentFormat.OpenXml, System.Management, xUnit...)
dotnet restore UsbSafeImport.sln

# 2. Biên dịch toàn bộ 7 dự án
dotnet build UsbSafeImport.sln --no-restore

# 3. Tạo bộ 8 tệp mẫu kiểm thử trong thư mục samples/
powershell -ExecutionPolicy Bypass -File .\generate-samples.ps1

# 4. Chạy bộ 18 kiểm thử tự động xUnit
dotnet test tests\UsbSafeImport.Tests\UsbSafeImport.Tests.csproj --no-build
```
Khi kiểm thử thành công, bạn sẽ thấy `Total tests: 18, Passed: 18`.

---

## 5. Hướng dẫn triển khai (1 máy Demo vs Mạng nội bộ LAN)

### Mô hình A: Chạy Demo / Phòng Lab trên cùng 1 máy (Click đúp trực tiếp!)
1. **Cách nhanh nhất (không cần mở PowerShell)** — mở thư mục dự án trong File Explorer và click đúp:
   - **`Mo-Phan-Mem-Admin-SOC.bat`** → Mở **Phần mềm Quản Trị Trung Tâm (`UsbSafeImport.AdminConsole.exe`)** (tự động chạy nhúng dịch vụ SOC ở cổng `5080`).
   - **`Mo-Phan-Mem-May-Noi-Bo.bat`** → Mở **Phần mềm Máy Nội Bộ (`UsbSafeImport.App.exe`)**.
2. **Hoặc chạy qua PowerShell** (từ thư mục gốc dự án):
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\start-admin-soc.ps1
   powershell -ExecutionPolicy Bypass -File .\start-endpoint-app.ps1
   ```
   *(Muốn chạy riêng server không giao diện trên máy chủ Linux/Windows Server, thêm cờ `-HeadlessServerOnly`).*
3. *(Tùy chọn)* Nếu muốn Helper chạy sẵn ở nền (không hiện hộp thoại UAC mỗi lần thao tác), chạy:
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\start-helper-admin.ps1
   ```

### Mô hình B: Triển khai nhiều máy trong mạng nội bộ LAN
1. **Trên máy chủ Admin SOC** (ví dụ IP tĩnh `192.168.1.10`):
   - Mở cổng TCP `5080` trên Windows Firewall (PowerShell Administrator):
     ```powershell
     netsh advfirewall firewall add rule name="UsbSafeImport-AdminSOC-5080" dir=in action=allow protocol=TCP localport=5080
     ```
   - Chạy máy chủ với biến môi trường địa chỉ máy chủ để lệnh cách ly trên máy trạm biết địa chỉ được phép giữ kết nối:
     ```powershell
     $env:USBSAFE_ADMIN_HOST = "192.168.1.10"
     .\start-admin-soc.ps1 -Port 5080 -BindHost "0.0.0.0"
     ```
   - Truy cập Dashboard tại `http://192.168.1.10:5080`.
2. **Trên từng máy trạm nội bộ**:
   - Chạy `.\start-endpoint-app.ps1`.
   - Vào **`⚙ Quản lý USB và lịch sử`** (xác minh 2 bước) → Tab **4. Hệ thống Admin SOC & Tạm chặn kết nối**:
     - Nhập **Địa chỉ máy chủ Admin SOC**: `http://192.168.1.10:5080`
     - Đặt **Định danh máy nội bộ (EndpointId)**: ví dụ `PC-KETOAN-01`
     - Tích chọn **Tự động gửi cảnh báo về Admin SOC VÀ tạm thời chặn kết nối mạng khi phát hiện cắm USB lạ**.
     - Nếu triển khai thực tế, tích chọn **Dùng Windows Defender Firewall thực tế** (và chạy sẵn `start-helper-admin.ps1` bằng quyền Administrator).
     - Bấm **`💾 Lưu cấu hình SOC`**.

---

## 6. Hướng dẫn sử dụng chi tiết

### Thông tin đăng nhập mặc định (cần đổi ngay sau khi cài)
- **Mật khẩu quản trị ứng dụng mặc định lần đầu**: `Admin@123456`
- Nơi đổi mật khẩu: **`⚙ Quản lý USB và lịch sử`** → Tab **5. Engine quét & Xác thực** → **Đổi mật khẩu ứng dụng**.
- *(Nếu nhập sai 5 lần liên tiếp, tài khoản quản trị ứng dụng sẽ bị khóa 5 phút; chạy ứng dụng bằng `Run as Administrator` và bấm **Khôi phục (Admin)** trong hộp thoại xác minh để mở khóa & đặt lại mật khẩu).*

---

### 6.1 Luồng người dùng phổ thông (3 bước)

1. **Bước 1 — Chọn ổ USB**:
   - Cắm USB đã được duyệt, hoặc bấm **`📁 Gắn USB mẫu đã duyệt (Demo tệp)`** để dùng ngay thư mục `samples/` có sẵn.
   - Ứng dụng hiển thị rõ: Ký tự ổ, Tên thiết bị, `VID/PID/Serial`, Trạng thái `Quen / Lạ / Nhập 1 lần`, Quyết định `Allow / Block / Reject`, và Trạng thái xác nhận cấp Windows.
   - Nếu USB là thiết bị lạ (đang `Block`), nút chọn tệp ở Bước 2 bị khóa. Người quản trị có thể bấm **`✓ Duyệt nhập 1 lần (Xác minh 2 bước)`** nếu cần nhập tạm cho 1 phiên.
2. **Bước 2 — Chọn tệp**:
   - Bấm **`+ Chọn tệp từ ổ USB...`** và chọn các tệp cần kiểm tra (`PNG`, `JPG`, `BMP`, `PDF`, `DOCX`, `XLSX`, `PPTX` — hoặc thử chọn thêm tệp giả mạo `van_ban_gia_duoi.png`, `tai_lieu_ma_hoa.pdf` trong `samples/`).
   - Bấm **`▶ Kiểm tra đa Engine & Tái tạo (Worker cô lập)`**.
3. **Bước 3 — Xem kết quả & Mở trong Windows Sandbox**:
   - Bảng kết quả hiển thị màu xanh **`Có thể mở`** hoặc đỏ **`Không thể mở`** kèm lý do chi tiết, trạng thái từng Engine và trạng thái CDR.
   - Tích chọn nhóm tệp hợp lệ muốn xem — nút **`🛡 Mở N tệp trong Windows Sandbox (WSB)`** tự động đếm đúng số đầu ra `Có thể mở` đang được chọn.
   - Bấm **`🛡 Mở N tệp`** để mở bản tái tạo sạch trong WSB (chỉ đọc, tắt mạng/camera/micro/clipboard/máy in/vGPU).
   - Bấm **`📄 Xuất báo cáo PDF phiên này`** để lưu báo cáo nghiệm thu định dạng `.pdf`.

---

### 6.2 Luồng phát hiện USB lạ → Cảnh báo Admin SOC → Tạm chặn kết nối → Điều tra làm rõ

1. **Phát hiện trên máy nội bộ**:
   - Khi có USB vật lý chưa được duyệt cắm vào (hoặc bấm nút **`🚨 Mô phỏng cắm USB lạ (Test SOC)`** trên màn hình chính):
     - Máy nội bộ lập tức chặn USB (`Block`, hoặc `Reject` nếu là thiết bị tổng hợp Storage + HID).
     - Gửi sự cố (`POST /api/incidents/usb-alert`) gồm tên máy, IP, user, VID/PID/Serial, PnP ID, cờ Composite HID về **Admin SOC Server**.
     - **Đồng thời tạm thời chặn kết nối mạng của máy** (hiện thanh cảnh báo đỏ trên cùng của ứng dụng máy trạm; ở chế độ Firewall thực tế sẽ chặn toàn bộ kết nối ra/vào và chỉ mở duy nhất cổng kết nối về Admin SOC).
2. **Cảnh báo & Điều tra trên bảng điều khiển Admin SOC (`http://localhost:5080`)**:
   - Bảng điều khiển phát **banner cảnh báo đỏ + âm thanh + thông báo góc phải** theo thời gian thực.
   - Admin chọn sự cố trong bảng **Sự cố USB lạ & Điều tra** để xem thông tin phần cứng USB và trạng thái cách ly mạng của máy trạm.
   - Bấm **`🔍 Bắt đầu điều tra`** (trạng thái chuyển sang `Đang điều tra`), bấm **`📊 Thu thập chẩn đoán`** nếu cần cập nhật trạng thái máy trạm.
   - Ghi lại quá trình xác minh vào mục **Nhật ký điều tra làm rõ (Timeline)** (VD: *"Đã liên hệ nhân viên Nguyễn Văn A, xác nhận USB cá nhân không rõ nguồn gốc"*).
3. **Kết luận & Đóng sự cố**:
   - Nhập kết luận vào ô **Kết luận sau điều tra**, tích hoặc bỏ tích **Gỡ tạm chặn kết nối mạng**:
     - Chọn **`✅ Duyệt USB (Allow) & Đóng sự cố`**: gửi lệnh duyệt thiết bị + gỡ chặn mạng xuống máy nội bộ.
     - Chọn **`⛔ Khóa cứng USB (Reject) & Đóng sự cố`**: gửi lệnh khóa thiết bị + gỡ (hoặc tiếp tục giữ) cách ly mạng.
   - Trong vòng ~3 giây, máy nội bộ tự động nhận lệnh, thực thi, cập nhật giao diện, ghi vào chuỗi băm kiểm toán và gửi xác nhận (ACK) ngược lại Admin SOC.

---

### 6.3 Quản trị thiết bị Windows, Baseline chống tự khóa & Hoàn tác

Mở **`⚙ Quản lý USB và lịch sử`** (qua hộp thoại **Xác minh hai bước**):
- **Tab 1 — Thiết bị USB & Cây HID/Tổng hợp**:
  - Gán `Allow + Ghi nhớ`, `Allow (Nhập 1 lần)`, `Block`, `Reject`, `Bỏ ghi nhớ`, hoặc bật/tắt trực tiếp thiết bị qua `pnputil`.
  - Xem **Cây thiết bị phần cứng USB / HID** phía dưới để kiểm tra thiết bị tổng hợp (Composite).
- **Tab 2 — Baseline chống tự khóa & Group Policy**:
  1. Bấm **`🔍 Quét lại & Duyệt Baseline hiện tại`** để liệt kê và bảo vệ toàn bộ Host Controller, USB Hub, Bàn phím, Chuột đang dùng.
  2. Bấm **`✔ Kiểm tra an toàn chống tự khóa`** để xác nhận Baseline hợp lệ.
  3. Tích chọn chính sách mong muốn (`DenyUnspecified`, `Composite nghiêm ngặt`, `Chỉ đọc USB`, `Tắt AutoRun`, `Hạn chế Explorer`), bấm **`Xem trước (Diff)`** để kiểm tra trước khi áp.
  4. Bấm **`Áp Group Policy & Storage (Helper)`** và xác nhận UAC — Helper tự sao lưu Registry trước khi ghi và đọc lại để xác nhận trạng thái thực tế.
  5. Khi cần đưa máy về nguyên trạng, bấm **`⏪ Hoàn tác (Rollback)`**.

---

### 6.4 Nhật ký chuỗi băm SHA-256 & Xuất báo cáo PDF

Trong **Tab 3 — Nhật ký SQLite, Chuỗi băm & Báo cáo PDF**:
- Bấm **`🛡 Kiểm tra toàn vẹn chuỗi băm & Checkpoint ngoài DB`**: kiểm chứng toàn bộ liên kết `PrevHash -> EntryHash` trong SQLite và đối chiếu với tệp neo ngoài DB (`%LocalAppData%\UsbSafeImport\checkpoint_anchor\audit_checkpoint.json`) nhằm phát hiện mọi hành vi sửa/xóa bản ghi hoặc xóa đuôi nhật ký.
- Chọn một phiên nhập tệp bất kỳ và bấm **`📄 Xuất báo cáo PDF phiên đang chọn`** để xuất báo cáo chi tiết (thông tin phiên, chính sách, kết quả từng engine & CDR, trạng thái toàn vẹn hash chain, phiên bản công cụ).

---

## 7. Cấu trúc thư mục & Tài liệu API Admin SOC

```text
UsbSafeImport/
├── global.json                        # Ghim .NET SDK 8.0.428
├── UsbSafeImport.sln                  # Solution tổng (8 dự án)
├── Cai-Dat-Va-Build.bat               # Click đúp: restore, build, tạo mẫu & chạy test
├── Mo-Phan-Mem-Admin-SOC.bat          # Click đúp: mở Phần mềm Quản Trị Admin SOC (WinForms)
├── Mo-Phan-Mem-May-Noi-Bo.bat         # Click đúp: mở Phần mềm Máy Nội Bộ (WinForms)
├── setup-and-build.ps1                # Script cài đặt, build, tạo mẫu và chạy test
├── start-admin-soc.ps1                # Khởi chạy Phần mềm Admin SOC (hoặc -HeadlessServerOnly)
├── start-endpoint-app.ps1             # Khởi chạy Ứng dụng WinForms máy nội bộ
├── start-helper-admin.ps1             # Khởi chạy Admin Helper nền (RunAs Admin)
├── generate-samples.ps1               # Tạo lại 8 tệp mẫu trong samples/
├── HUONG_DAN_BAO_VE.md                # Kịch bản trình diễn & nghiệm thu
├── samples/                           # Bộ 8 tệp mẫu kiểm thử CDR & lọc giả mạo
├── src/
│   ├── UsbSafeImport.Contracts/
│   ├── UsbSafeImport.Core/
│   ├── UsbSafeImport.Helper/
│   ├── UsbSafeImport.Worker/
│   ├── UsbSafeImport.App/             # Phần mềm WinForms máy nội bộ
│   ├── UsbSafeImport.AdminConsole/    # Phần mềm WinForms Quản Trị Trung Tâm (Admin SOC)
│   └── UsbSafeImport.AdminServer/     # Nhân API + SSE + Web dự phòng
└── tests/
    └── UsbSafeImport.Tests/           # 18 test xUnit tự động
```

### API Chính của Admin SOC Server (`http://<host>:5080`)

| Method | Endpoint | Mô tả |
|---|---|---|
| `POST` | `/api/endpoints/heartbeat` | Máy trạm gửi trạng thái online, chính sách & trạng thái cách ly |
| `GET` | `/api/endpoints` | Danh sách toàn bộ máy nội bộ đang quản lý |
| `POST` | `/api/incidents/usb-alert` | Máy trạm báo cáo sự cố cắm USB lạ (tự tạo lệnh `QuarantineHost` nếu bật) |
| `GET` | `/api/incidents` | Danh sách cảnh báo & sự cố USB lạ |
| `POST` | `/api/incidents/{id}/investigate` | Chuyển trạng thái sự cố sang Đang điều tra |
| `POST` | `/api/incidents/{id}/notes` | Thêm ghi chú điều tra vào Timeline |
| `POST` | `/api/incidents/{id}/quarantine` | Admin chủ động gửi lệnh tạm chặn kết nối mạng |
| `POST` | `/api/incidents/{id}/release-quarantine` | Admin gửi lệnh gỡ chặn kết nối mạng |
| `POST` | `/api/incidents/{id}/resolve` | Kết luận điều tra (`ApproveDevice`/`RejectDevice` + tùy chọn `ReleaseQuarantine`) |
| `GET` | `/api/endpoints/{endpointId}/commands/pending` | Máy trạm lấy danh sách lệnh từ xa chờ thực thi |
| `POST` | `/api/commands/{commandId}/ack` | Máy trạm gửi xác nhận kết quả thực thi lệnh |
| `DELETE` | `/api/incidents/{id}` | Xóa 1 sự cố cụ thể khỏi bảng Admin SOC |
| `DELETE` | `/api/endpoints/{endpointId}` | Xóa 1 máy trạm khỏi danh sách Endpoints |
| `POST` | `/api/admin/reset-data` | Xóa sạch toàn bộ dữ liệu demo (sự cố, endpoints, lệnh) |
| `GET` | `/api/events/stream` | Luồng Server-Sent Events (SSE) đẩy cảnh báo thời gian thực lên trình duyệt |

---

## 8. Xử lý sự cố & Hoàn tác khẩn cấp (Rollback)

### 1. Hoàn tác khẩn cấp Windows Firewall Quarantine (nếu máy bị cô lập mạng và mất liên lạc với Admin SOC)
Mở **PowerShell với quyền Administrator** trên máy trạm và chạy:
```powershell
netsh advfirewall set allprofiles firewallpolicy blockinbound,allowoutbound
netsh advfirewall firewall delete rule name="UsbSafeImport-Quarantine-AllowAdminOut"
netsh advfirewall firewall delete rule name="UsbSafeImport-Quarantine-AllowAdminIn"
netsh advfirewall firewall delete rule name="UsbSafeImport-Quarantine-AllowLoopback"
```

### 2. Hoàn tác thủ công Group Policy Thiết bị USB / Chỉ đọc USB
- Khuyến nghị dùng nút **`⏪ Hoàn tác (Rollback)`** trong Tab 2 (tự khôi phục từ `%LocalAppData%\UsbSafeImport\PolicyBackups\`).
- Hoặc xóa khóa Registry trực tiếp bằng PowerShell (Administrator):
```powershell
Remove-Item -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions" -Recurse -ErrorAction SilentlyContinue
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\StorageDevicePolicies" -Name "WriteProtect" -Value 0 -ErrorAction SilentlyContinue
```

### 3. Lỗi thường gặp
- **"Windows Sandbox chưa được cài đặt/bật"**: Đây là hành vi bảo vệ có chủ đích (không mở bằng Explorer). Hãy bật Windows Sandbox ở [Bước 2](#bước-2-khuyến-nghị-bật-windows-sandbox-wsb) trên Windows Pro/Enterprise.
- **"Windows Defender trả lỗi hoặc timeout"**: Kiểm tra dịch vụ `WinDefend` đang chạy hoặc kiểm thử trên máy có Defender hoạt động; nếu dùng môi trường lab không bật Defender, có thể tạm tắt ở Tab 5 (lưu ý: hành vi này được ghi rõ trong nhật ký audit).
- **Máy trạm không kết nối được Admin SOC qua LAN**: Kiểm tra đã mở cổng `5080` trên Firewall của máy chủ Admin SOC và cấu hình đúng `http://<IP_ADMIN>:5080` ở Tab 4.

---

## 9. Phạm vi bảo đảm & Giới hạn kỹ thuật

- **Firmware USB & giai đoạn nhận diện phần cứng ban đầu của Windows** nằm ngoài phạm vi bảo đảm của phần mềm user-mode.
- **Nhận diện thiết bị lạ/quen** dựa trên thuộc tính `VID/PID/Serial` tự khai báo; thiết bị thiếu định danh ổn định luôn buộc xác nhận từng phiên.
- **Tiến trình phân tích & tái tạo tệp (`Worker`)** hoạt động trước bước mở WSB, được giảm thiểu rủi ro bằng cách chạy ngoài quyền quản trị trong Windows Job Object có giới hạn bộ nhớ, số tiến trình con, kích thước tệp đầu vào và timeout.
- Dữ liệu cục bộ được lưu tại `%LocalAppData%\UsbSafeImport\` (SQLite audit DB, checkpoint ngoài DB, policy backups, session outputs).
