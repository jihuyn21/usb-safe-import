using System;
using System.Drawing;
using System.Drawing.Imaging;
using System.IO;
using System.Text;
using DocumentFormat.OpenXml;
using DocumentFormat.OpenXml.Packaging;
using UsbSafeImport.Core.Cdr;
using W = DocumentFormat.OpenXml.Wordprocessing;
using S = DocumentFormat.OpenXml.Spreadsheet;
using P = DocumentFormat.OpenXml.Presentation;
using A = DocumentFormat.OpenXml.Drawing;

namespace UsbSafeImport.Worker;

internal static class SampleFixtureGenerator
{
    public static void GenerateAllSamples(string outputDir)
    {
        Directory.CreateDirectory(outputDir);

        // 1. Valid PNG with injected tEXt metadata & alpha transparency (Expect: CanOpen, metadata stripped)
        CreatePngWithMetadata(Path.Combine(outputDir, "anh_co_metadata.png"), 360, 220);

        // 2. Plain text spoofed as .png (Expect: CannotOpen - magic mismatch)
        File.WriteAllText(
            Path.Combine(outputDir, "van_ban_gia_duoi.png"),
            "Đây là tệp văn bản thuần đổi đuôi thành .png để kiểm chứng bộ lọc chữ ký định dạng (Magic Bytes)!",
            Encoding.UTF8);

        // 3. Double extension executable spoofed (Expect: CannotOpen - double extension + MZ header)
        File.WriteAllBytes(
            Path.Combine(outputDir, "hoa_don_nguy_hiem.pdf.exe"),
            new byte[] { 0x4D, 0x5A, 0x90, 0x00, 0x03, 0x00, 0x00, 0x00 });

        // 4. Encrypted PDF (Expect: CannotOpen - /Encrypt rejected)
        File.WriteAllText(
            Path.Combine(outputDir, "tai_lieu_ma_hoa.pdf"),
            "%PDF-1.4\n1 0 obj << /Encrypt 2 0 R >> endobj\n%%EOF",
            Encoding.ASCII);

        // 5. Valid 2-page PDF (Expect: CanOpen - rasterized to clean image-only PDF)
        CreateSamplePdf(Path.Combine(outputDir, "tai_lieu_mau.pdf"));

        // 6. Valid DOCX with text + table (Expect: CanOpen - rebuilt clean DOCX)
        CreateSampleDocx(Path.Combine(outputDir, "bao_cao_mau.docx"));

        // 7. Valid XLSX with formula (Expect: CanOpen - formulas stripped/neutralized)
        CreateSampleXlsx(Path.Combine(outputDir, "bang_tinh_co_cong_thuc.xlsx"));

        // 8. Valid PPTX (Expect: CanOpen - rebuilt clean slides)
        CreateSamplePptx(Path.Combine(outputDir, "trinh_chieu_mau.pptx"));
    }

    private static void CreatePngWithMetadata(string path, int w, int h)
    {
        string tmp = path + ".tmp.png";
        using (var bmp = new Bitmap(w, h, PixelFormat.Format32bppArgb))
        {
            using var g = Graphics.FromImage(bmp);
            g.Clear(Color.FromArgb(215, 29, 78, 216));
            using var font = new Font("Segoe UI", 16, FontStyle.Bold);
            g.DrawString("USB Safe Import\nPNG + Alpha + tEXt", font, Brushes.White, 28, 68);
            bmp.Save(tmp, ImageFormat.Png);
        }

        byte[] orig = File.ReadAllBytes(tmp);
        File.Delete(tmp);

        byte[] payload = Encoding.Latin1.GetBytes("Author\0UntrustedExternalUsbMetadata");
        byte[] typeBytes = Encoding.ASCII.GetBytes("tEXt");
        byte[] lenBytes = BitConverter.GetBytes((uint)payload.Length);
        if (BitConverter.IsLittleEndian) Array.Reverse(lenBytes);

        byte[] crcInput = new byte[4 + payload.Length];
        Buffer.BlockCopy(typeBytes, 0, crcInput, 0, 4);
        Buffer.BlockCopy(payload, 0, crcInput, 4, payload.Length);
        uint crc = 0xFFFFFFFF;
        foreach (byte b in crcInput)
        {
            crc ^= b;
            for (int i = 0; i < 8; i++)
                crc = (crc & 1) != 0 ? (crc >> 1) ^ 0xEDB88320 : crc >> 1;
        }
        crc = ~crc;
        byte[] crcBytes = BitConverter.GetBytes(crc);
        if (BitConverter.IsLittleEndian) Array.Reverse(crcBytes);

        using var ms = new MemoryStream();
        ms.Write(orig, 0, orig.Length - 12);
        ms.Write(lenBytes);
        ms.Write(typeBytes);
        ms.Write(payload);
        ms.Write(crcBytes);
        ms.Write(orig, orig.Length - 12, 12);
        File.WriteAllBytes(path, ms.ToArray());
    }

    private static void CreateSamplePdf(string path)
    {
        byte[] MakePage(string title, Color bg)
        {
            using var bmp = new Bitmap(600, 800, PixelFormat.Format24bppRgb);
            using var g = Graphics.FromImage(bmp);
            g.Clear(bg);
            using var f1 = new Font("Segoe UI", 24, FontStyle.Bold);
            using var f2 = new Font("Segoe UI", 13);
            g.DrawString(title, f1, Brushes.Navy, 40, 60);
            g.DrawString("Tài liệu PDF mẫu kiểm thử tái tạo dạng ảnh từng trang (PDF Raster CDR).", f2, Brushes.Black, new RectangleF(40, 140, 520, 200));
            return PdfRasterReconstructor.EncodeJpeg(bmp, 88L);
        }

        MinimalPdfBuilder.BuildFromJpegPages(new[]
        {
            new RasterPdfPage { JpegBytes = MakePage("Trang 1 — USB Safe Import", Color.WhiteSmoke), PixelWidth = 600, PixelHeight = 800 },
            new RasterPdfPage { JpegBytes = MakePage("Trang 2 — Kiểm chứng CDR", Color.AliceBlue), PixelWidth = 600, PixelHeight = 800 }
        }, path);
    }

    private static void CreateSampleDocx(string path)
    {
        using var doc = WordprocessingDocument.Create(path, WordprocessingDocumentType.Document);
        var main = doc.AddMainDocumentPart();
        main.Document = new W.Document(new W.Body(
            new W.Paragraph(new W.Run(new W.RunProperties(new W.Bold()), new W.Text("BÁO CÁO MẪU KIỂM THỬ USB SAFE IMPORT (DOCX)"))),
            new W.Paragraph(new W.Run(new W.Text("Nội dung văn bản hợp lệ được giữ lại sau khi tái tạo CDR theo mô hình allowlist."))),
            new W.Table(
                new W.TableRow(
                    new W.TableCell(new W.Paragraph(new W.Run(new W.Text("Hạng mục")))),
                    new W.TableCell(new W.Paragraph(new W.Run(new W.Text("Trạng thái"))))),
                new W.TableRow(
                    new W.TableCell(new W.Paragraph(new W.Run(new W.Text("Tái tạo DOCX an toàn")))),
                    new W.TableCell(new W.Paragraph(new W.Run(new W.Text("Đạt"))))))));
        main.Document.Save();
    }

    private static void CreateSampleXlsx(string path)
    {
        using var doc = SpreadsheetDocument.Create(path, SpreadsheetDocumentType.Workbook);
        var wbPart = doc.AddWorkbookPart();
        wbPart.Workbook = new S.Workbook();
        var wsPart = wbPart.AddNewPart<WorksheetPart>();
        wsPart.Worksheet = new S.Worksheet(new S.SheetData(
            new S.Row(
                new S.Cell { CellReference = "A1", DataType = S.CellValues.InlineString, InlineString = new S.InlineString(new S.Text("Khoản mục")) },
                new S.Cell { CellReference = "B1", DataType = S.CellValues.InlineString, InlineString = new S.InlineString(new S.Text("Giá trị")) }) { RowIndex = 1 },
            new S.Row(
                new S.Cell { CellReference = "A2", DataType = S.CellValues.InlineString, InlineString = new S.InlineString(new S.Text("Tổng kiểm thử")) },
                new S.Cell { CellReference = "B2", CellFormula = new S.CellFormula("=SUM(100,250)"), CellValue = new S.CellValue("350") }) { RowIndex = 2 }));
        var sheets = wbPart.Workbook.AppendChild(new S.Sheets());
        sheets.Append(new S.Sheet { Id = wbPart.GetIdOfPart(wsPart), SheetId = 1, Name = "DuLieuMau" });
        wbPart.Workbook.Save();
    }

    private static void CreateSamplePptx(string path)
    {
        using var doc = PresentationDocument.Create(path, PresentationDocumentType.Presentation);
        var presPart = doc.AddPresentationPart();
        presPart.Presentation = new P.Presentation();
        var slidePart = presPart.AddNewPart<SlidePart>();
        slidePart.Slide = new P.Slide(
            new P.CommonSlideData(new P.ShapeTree(
                new P.NonVisualGroupShapeProperties(new P.NonVisualDrawingProperties { Id = 1U, Name = "" }, new P.NonVisualGroupShapeDrawingProperties(), new P.ApplicationNonVisualDrawingProperties()),
                new P.GroupShapeProperties(new A.TransformGroup()),
                new P.Shape(
                    new P.NonVisualShapeProperties(new P.NonVisualDrawingProperties { Id = 2U, Name = "Title" }, new P.NonVisualShapeDrawingProperties(), new P.ApplicationNonVisualDrawingProperties()),
                    new P.ShapeProperties(),
                    new P.TextBody(new A.BodyProperties(), new A.ListStyle(),
                        new A.Paragraph(new A.Run(new A.Text("USB Safe Import — Bản trình chiếu mẫu (PPTX)"))),
                        new A.Paragraph(new A.Run(new A.Text("Văn bản sạch được giữ nguyên sau khi loại bỏ macro và liên kết ngoài."))))))));
        presPart.Presentation.Append(new P.SlideIdList(new P.SlideId { Id = 256U, RelationshipId = presPart.GetIdOfPart(slidePart) }));
        presPart.Presentation.Save();
    }
}
