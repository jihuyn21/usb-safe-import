using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.Drawing.Text;
using System.IO;
using System.Linq;
using UsbSafeImport.Contracts;
using UsbSafeImport.Core.Cdr;

namespace UsbSafeImport.Core.Audit;

/// <summary>
/// Renders a crisp, multi-page A4 Vietnamese PDF report for an import session, including policy state,
/// per-file multi-engine scan results, CDR status, audit hash-chain integrity, and tool version.
/// </summary>
public static class SessionPdfReportGenerator
{
    public const string ToolVersion = "USB Safe Import v1.0.0 (.NET 8.0.428 / Windows 11)";

    public static void GenerateSessionReportPdf(
        ImportSessionRecord session,
        GlobalSecurityConfig config,
        AuditIntegrityReport integrityReport,
        string outputPdfPath)
    {
        const int pageW = 1240; // ~150 DPI A4
        const int pageH = 1754;
        const int margin = 65;

        var pages = new List<RasterPdfPage>();
        Bitmap currentBmp = NewPage(pageW, pageH);
        Graphics g = Graphics.FromImage(currentBmp);
        ConfigureGraphics(g);

        using var titleFont = new Font("Segoe UI", 22, FontStyle.Bold);
        using var subtitleFont = new Font("Segoe UI", 11, FontStyle.Regular);
        using var sectionFont = new Font("Segoe UI", 14, FontStyle.Bold);
        using var bodyFont = new Font("Segoe UI", 10.5f, FontStyle.Regular);
        using var boldFont = new Font("Segoe UI", 10.5f, FontStyle.Bold);
        using var monoFont = new Font("Consolas", 9.5f, FontStyle.Regular);

        using var navyBrush = new SolidBrush(Color.FromArgb(15, 35, 66));
        using var textBrush = new SolidBrush(Color.FromArgb(30, 41, 59));
        using var mutedBrush = new SolidBrush(Color.FromArgb(100, 116, 139));
        using var greenBrush = new SolidBrush(Color.FromArgb(21, 128, 61));
        using var redBrush = new SolidBrush(Color.FromArgb(185, 28, 28));
        using var cardBrush = new SolidBrush(Color.FromArgb(241, 245, 249));
        using var borderPen = new Pen(Color.FromArgb(203, 213, 225), 1.5f);

        int y = margin;

        void FlushAndStartNewPage()
        {
            g.Dispose();
            pages.Add(ToRasterPage(currentBmp));
            currentBmp.Dispose();
            currentBmp = NewPage(pageW, pageH);
            g = Graphics.FromImage(currentBmp);
            ConfigureGraphics(g);
            y = margin;
        }

        void EnsureSpace(int neededHeight)
        {
            if (y + neededHeight > pageH - margin - 40)
                FlushAndStartNewPage();
        }

        // Header banner
        g.FillRectangle(navyBrush, margin, y, pageW - 2 * margin, 98);
        g.DrawString("BÁO CÁO PHIÊN NHẬP TỆP USB AN TOÀN (CDR & AUDIT)", titleFont, Brushes.White, margin + 22, y + 18);
        g.DrawString($"Phiên bản công cụ: {ToolVersion}  |  Xuất lúc: {DateTime.Now:yyyy-MM-dd HH:mm:ss}", subtitleFont, Brushes.LightSteelBlue, margin + 24, y + 62);
        y += 120;

        // Section 1: Session & Device summary card
        g.DrawString("1. THÔNG TIN PHIÊN & THIẾT BỊ USB", sectionFont, navyBrush, margin, y);
        y += 32;

        var infoBox = new Rectangle(margin, y, pageW - 2 * margin, 172);
        g.FillRectangle(cardBrush, infoBox);
        g.DrawRectangle(borderPen, infoBox);

        int iy = y + 14;
        g.DrawString($"Mã phiên: {session.SessionId}", boldFont, textBrush, margin + 16, iy); iy += 25;
        g.DrawString($"Thời điểm phiên (UTC): {session.StartedUtc:yyyy-MM-dd HH:mm:ss}   |   Máy trạm: {Environment.MachineName}", bodyFont, textBrush, margin + 16, iy); iy += 24;
        g.DrawString($"Thiết bị USB: {session.DeviceName}   ({(session.IsKnownDevice ? "Thiết bị quen / đã duyệt" : "Thiết bị lạ")})", bodyFont, textBrush, margin + 16, iy); iy += 24;
        g.DrawString($"Khóa định danh (DeviceHash): {session.DeviceHash}", monoFont, mutedBrush, margin + 16, iy); iy += 24;
        g.DrawString($"Quyết định ứng dụng: {session.PolicyDecision}   |   Xác nhận cấp Windows: {session.WindowsVerifiedStatus}", boldFont, navyBrush, margin + 16, iy); iy += 24;
        g.DrawString($"Mở trong Windows Sandbox (WSB): {(session.SandboxLaunched ? "Đã khởi chạy (chỉ đọc, tắt mạng/hardware)" : "Chưa mở / Dừng an toàn")}", bodyFont, textBrush, margin + 16, iy);
        y += 192;

        // Section 2: Active Security Policy Snapshot
        g.DrawString("2. CHÍNH SÁCH BẢO MẬT ĐANG ÁP DỤNG", sectionFont, navyBrush, margin, y);
        y += 32;
        g.DrawString($"• Mặc định từ chối USB chưa duyệt ở Windows: {(config.DefaultDenyUnknownWindows ? "BẬT" : "TẮT")}   |   Chặn Composite chưa duyệt: {(config.StrictRejectUnapprovedComposite ? "BẬT" : "TẮT")}", bodyFont, textBrush, margin + 10, y); y += 24;
        g.DrawString($"• Chế độ chỉ đọc USB: {(config.EnforceUsbReadOnly ? "BẬT" : "TẮT")}   |   Tắt AutoRun: {(config.DisableAutoRun ? "BẬT" : "TẮT")}   |   Hạn chế Explorer: {(config.RestrictExplorerWithServiceIdentity ? "BẬT" : "TẮT")}", bodyFont, textBrush, margin + 10, y); y += 24;
        g.DrawString($"• Engine quét: LocalStaticRules (Bắt buộc), Windows Defender ({(config.EnableDefender ? "Bật" : "Tắt")}), VirusTotal SHA-256 ({(config.EnableVirusTotal ? "Bật" : "Tắt")})", bodyFont, textBrush, margin + 10, y); y += 24;
        g.DrawString($"• Tự động cảnh báo SOC & tạm chặn kết nối khi có USB lạ: {(config.AutoQuarantineOnUnknownUsb ? "BẬT" : "TẮT")} ({config.AdminServerUrl})", bodyFont, textBrush, margin + 10, y); y += 36;

        // Section 3: Audit Hash Chain Integrity
        g.DrawString("3. KIỂM CHỨNG TOÀN VẸN NHẬT KÝ (SHA-256 HASH CHAIN)", sectionFont, navyBrush, margin, y);
        y += 32;
        var integrityBrush = integrityReport.IsValid ? greenBrush : redBrush;
        g.DrawString($"Trạng thái: {(integrityReport.IsValid ? "HỢP LỆ — KHÔNG PHÁT HIỆN CAN THIỆP" : "CẢNH BÁO — PHÁT HIỆN BẤT THƯỜNG")}", boldFont, integrityBrush, margin + 10, y); y += 24;
        g.DrawString(integrityReport.Message, bodyFont, textBrush, new RectangleF(margin + 10, y, pageW - 2 * margin - 20, 44));
        y += 52;

        // Section 4: Per-File Results
        g.DrawString($"4. KẾT QUẢ KIỂM TRA & TÁI TẠO TỪNG TỆP ({session.Files.Count} tệp)", sectionFont, navyBrush, margin, y);
        y += 34;

        if (session.Files.Count == 0)
        {
            g.DrawString("Không có tệp nào được xử lý trong phiên này.", bodyFont, mutedBrush, margin + 10, y);
            y += 30;
        }
        else
        {
            foreach (var f in session.Files)
            {
                EnsureSpace(165);
                var cardRect = new Rectangle(margin, y, pageW - 2 * margin, 148);
                g.FillRectangle(cardBrush, cardRect);
                g.DrawRectangle(borderPen, cardRect);

                bool canOpen = f.Verdict == FileProcessVerdict.CanOpen;
                var vBrush = canOpen ? greenBrush : redBrush;

                int fy = y + 10;
                g.DrawString($"{f.FileName}  ({f.FileSizeBytes:N0} bytes, định dạng: {f.DetectedFormat})", boldFont, textBrush, margin + 14, fy);
                g.DrawString(canOpen ? "[CÓ THỂ MỞ]" : "[KHÔNG THỂ MỞ]", boldFont, vBrush, pageW - margin - 175, fy);
                fy += 24;

                g.DrawString($"SHA-256 gốc: {f.SourceSha256}", monoFont, mutedBrush, margin + 14, fy);
                fy += 20;

                string enginesSummary = string.Join(" | ", f.EngineResults.Select(e => $"{e.EngineName}: {e.Verdict}"));
                g.DrawString($"Engine: {enginesSummary}", bodyFont, textBrush, new RectangleF(margin + 14, fy, pageW - 2 * margin - 28, 24));
                fy += 24;

                string cdrSummary = f.CdrResult != null && f.CdrResult.Success
                    ? $"CDR OK → {Path.GetFileName(f.CdrResult.OutputPath)} (SHA-256 mới: {f.CdrResult.OutputSha256[..Math.Min(16, f.CdrResult.OutputSha256.Length)]}...)"
                    : "CDR: Không tạo đầu ra (bị chặn hoặc lỗi).";
                g.DrawString(cdrSummary, bodyFont, navyBrush, new RectangleF(margin + 14, fy, pageW - 2 * margin - 28, 22));
                fy += 22;

                g.DrawString($"Lý do / Ghi chú: {f.Reason}", bodyFont, mutedBrush, new RectangleF(margin + 14, fy, pageW - 2 * margin - 28, 34));

                y += 160;
            }
        }

        // Footer
        g.DrawLine(borderPen, margin, pageH - 55, pageW - margin, pageH - 55);
        g.DrawString($"USB Safe Import Audit Report • Trang {pages.Count + 1}", mutedFont(bodyFont), mutedBrush, margin, pageH - 46);

        g.Dispose();
        pages.Add(ToRasterPage(currentBmp));
        currentBmp.Dispose();

        MinimalPdfBuilder.BuildFromJpegPages(pages, outputPdfPath);
    }

    private static Font mutedFont(Font f) => f;

    private static Bitmap NewPage(int w, int h)
    {
        var bmp = new Bitmap(w, h, PixelFormat.Format24bppRgb);
        using var g = Graphics.FromImage(bmp);
        g.Clear(Color.White);
        return bmp;
    }

    private static void ConfigureGraphics(Graphics g)
    {
        g.SmoothingMode = SmoothingMode.AntiAlias;
        g.TextRenderingHint = TextRenderingHint.ClearTypeGridFit;
    }

    private static RasterPdfPage ToRasterPage(Bitmap bmp)
    {
        return new RasterPdfPage
        {
            JpegBytes = PdfRasterReconstructor.EncodeJpeg(bmp, 88L),
            PixelWidth = bmp.Width,
            PixelHeight = bmp.Height,
            PageWidthPoints = 595.0,
            PageHeightPoints = 842.0
        };
    }
}
