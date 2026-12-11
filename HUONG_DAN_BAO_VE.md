# Hướng Dẫn Bảo Vệ & Nghiệm Thu Hệ Thống USB Safe Import

Tài liệu này tóm tắt kịch bản demo thực tế theo **Kế hoạch triển khai đầy đủ** và yêu cầu **Giám sát USB lạ tập trung + Tạm thời chặn kết nối mạng (Admin SOC)**.

## 1. Kịch bản bảo vệ 1 — USB lạ cắm ở máy nội bộ → Cảnh báo Admin → Điều tra làm rõ & Tạm chặn kết nối
1. Khởi động **Phần mềm Quản Trị Trung Tâm (Admin SOC Desktop App)**: click đúp `Mo-Phan-Mem-Admin-SOC.bat` (hoặc `powershell -ExecutionPolicy Bypass -File .\start-admin-soc.ps1`).
2. Khởi động **Phần mềm Máy Nội Bộ**: click đúp `Mo-Phan-Mem-May-Noi-Bo.bat` (hoặc `powershell -ExecutionPolicy Bypass -File .\start-endpoint-app.ps1`).
3. Xác nhận biểu tượng trạng thái ở thanh tiêu đề máy nội bộ hiển thị `🟢 Đã kết nối Admin SOC`.
4. Cắm USB vật lý chưa được duyệt (hoặc bấm `🚨 Mô phỏng cắm USB lạ (Test SOC)` để trình diễn tức thì).
5. **Kết quả quan sát đồng thời**:
   - Máy nội bộ chặn USB ở trạng thái `Block` (hoặc `Reject` nếu phát hiện thiết bị tổng hợp Storage + HID).
   - Hệ thống gửi sự cố `POST /api/incidents/usb-alert` về Admin SOC → Bảng điều khiển Admin SOC bật **cảnh báo đỏ + âm thanh + toast**.
   - Lệnh `QuarantineHost` được phát ngay lập tức xuống máy nội bộ → Máy nội bộ hiện **thanh cảnh báo đỏ khóa mạng tạm thời** (chỉ duy trì kênh điều khiển Admin SOC; hỗ trợ cả chế độ **Mô phỏng an toàn** và **Windows Defender Firewall thực tế**).
6. **Điều tra & làm rõ trên Admin SOC**:
   - Chọn sự cố → bấm `🔍 Bắt đầu điều tra`.
   - Bấm `📊 Thu thập chẩn đoán` để cập nhật trạng thái thiết bị từ máy nội bộ.
   - Ghi nhận kết quả xác minh vào Timeline (`+ Ghi chú`).
   - Kết luận:
     - **Trường hợp USB hợp lệ**: Chọn `✅ Duyệt USB (Allow) & Đóng sự cố` (kèm tích `Gỡ tạm chặn kết nối mạng`).
     - **Trường hợp USB trái phép / nguy hiểm**: Chọn `⛔ Khóa cứng USB (Reject) & Đóng sự cố` (có thể giữ cách ly hoặc gỡ cách ly sau khi rút USB).
7. Xác nhận trên máy nội bộ: thanh cảnh báo đỏ biến mất khi gỡ chặn, trạng thái USB cập nhật theo quyết định của Admin, và toàn bộ sự kiện được nối vào chuỗi băm SHA-256 trong SQLite.

## 2. Kịch bản bảo vệ 2 — Chính sách cấp Windows khi ứng dụng đã đóng
1. Mở `⚙ Quản lý USB và lịch sử` (nhập xác minh 2 bước: Windows Hello/PIN + Mật khẩu ứng dụng).
2. Vào Tab **2. Baseline chống tự khóa & Group Policy**:
   - Bấm `🔍 Quét lại & Duyệt Baseline hiện tại` và xác nhận bàn phím, chuột, Hub và Host Controller đều có mặt.
   - Bấm `Xem trước (Diff)` để đối chiếu chính sách sẽ áp dụng.
   - Bấm `Áp Group Policy & Storage (Helper)` (duyệt UAC) → Helper tự tạo snapshot dự phòng tại `%LocalAppData%\UsbSafeImport\PolicyBackups\`, ghi `HKLM\SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions`, `WriteProtect`, `NoDriveTypeAutoRun` và đọc lại để xác nhận.
3. **Đóng hoàn toàn ứng dụng**, cắm 2 USB vật lý (1 USB đã duyệt trong `AllowDeviceIDs`, 1 USB chưa duyệt) để chứng minh Windows tự thực thi chính sách.
4. Khi hoàn tất, mở lại Tab 2 và bấm **`⏪ Hoàn tác (Rollback)`** để khôi phục nguyên trạng máy thử.

## 3. Kịch bản bảo vệ 3 — Kiểm tra đa engine, tái tạo CDR và mở trong WSB
1. Mở ứng dụng với USB đã duyệt (hoặc bấm `📁 Gắn USB mẫu đã duyệt (Demo tệp)`).
2. Chọn các tệp trong thư mục `samples/`:
   - `anh_co_metadata.png` (PNG thật có chunk `tEXt` + kênh Alpha) → **Có thể mở** (`anh_co_metadata_..._safe.png` sạch metadata, giữ nguyên kích thước & độ trong suốt).
   - `van_ban_gia_duoi.png` (văn bản thuần giả đuôi `.png`) → **Không thể mở** (`LocalStaticRules` từ chối).
   - `tai_lieu_mau.pdf`, `bao_cao_mau.docx`, `bang_tinh_co_cong_thuc.xlsx`, `trinh_chieu_mau.pptx` → **Có thể mở** sau khi tái tạo CDR an toàn.
3. Bấm **`🛡 Mở N tệp trong Windows Sandbox (WSB)`**:
   - Nút chỉ đếm các tệp `Có thể mở` đang được chọn.
   - Cấu hình `.wsb` chỉ ánh xạ thư mục đầu ra phiên ở chế độ `ReadOnly`, tắt hoàn toàn `Networking`, `ClipboardRedirection`, `VideoInput`, `AudioInput`, `PrinterRedirection`, `VGpu`.
   - Nếu máy chưa bật WSB, hệ thống dừng bước mở và báo lỗi rõ ràng — **tuyệt đối không tự mở bằng Windows Explorer**.
4. Vào Tab **3. Nhật ký SQLite, Chuỗi băm & Báo cáo PDF**:
   - Bấm `🛡 Kiểm tra toàn vẹn chuỗi băm & Checkpoint ngoài DB`.
   - Bấm `📄 Xuất báo cáo PDF phiên đang chọn`.

## 4. Tách biệt kết quả kiểm thử tự động & phạm vi giới hạn
- Toàn bộ kiểm thử tự động xUnit trong `UsbSafeImport.Tests` chạy độc lập và kiểm chứng logic thiết bị, baseline, xác thực 2 bước chống replay, quét đa engine, tái tạo PNG/PDF/DOCX/XLSX/PPTX, phát hiện sửa/xóa/cắt đuôi hash chain, cấu hình WSB, xuất PDF và quy trình SOC Quarantine.
- **Giới hạn đã công bố**: firmware USB, bước enum ban đầu của hệ điều hành, thuộc tính VID/PID/Serial tự khai báo, và việc Worker phân tích/CDR chạy trước khi mở WSB.
