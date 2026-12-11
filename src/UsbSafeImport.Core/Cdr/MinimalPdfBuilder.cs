using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace UsbSafeImport.Core.Cdr;

public sealed class RasterPdfPage
{
    public byte[] JpegBytes { get; set; } = Array.Empty<byte>();
    public int PixelWidth { get; set; }
    public int PixelHeight { get; set; }
    public double PageWidthPoints { get; set; } = 595.0;  // A4 width (72 DPI)
    public double PageHeightPoints { get; set; } = 842.0; // A4 height (72 DPI)
}

/// <summary>
/// Pure-C# minimal PDF 1.4 generator that writes clean, image-only pages (/XObject /Image /DCTDecode)
/// with zero JavaScript, zero annotations, zero embedded files, and zero forms.
/// </summary>
public static class MinimalPdfBuilder
{
    public static void BuildFromJpegPages(IReadOnlyList<RasterPdfPage> pages, string outputPdfPath)
    {
        if (pages == null || pages.Count == 0)
            throw new ArgumentException("Cần ít nhất 1 trang ảnh để tạo tệp PDF.");

        var dir = Path.GetDirectoryName(outputPdfPath);
        if (!string.IsNullOrEmpty(dir))
            Directory.CreateDirectory(dir);

        using var ms = new MemoryStream();
        var offsets = new List<long> { 0 }; // Object 0 is free head

        WriteAscii(ms, "%PDF-1.4\n%\xE2\xE3\xCF\xD3\n");

        // Object numbering:
        // 1 = Catalog
        // 2 = Pages
        // For each page i (0..n-1):
        //   3 + i*3 + 0 = Page object
        //   3 + i*3 + 1 = Image XObject (/DCTDecode)
        //   3 + i*3 + 2 = Content stream drawing the image full page
        int totalObjects = 2 + pages.Count * 3;
        var pageObjIds = new List<int>();
        for (int i = 0; i < pages.Count; i++)
            pageObjIds.Add(3 + i * 3);

        // Obj 1: Catalog
        offsets.Add(ms.Position);
        WriteAscii(ms, "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n");

        // Obj 2: Pages
        offsets.Add(ms.Position);
        var kids = new StringBuilder();
        foreach (var id in pageObjIds)
            kids.Append($"{id} 0 R ");
        WriteAscii(ms, $"2 0 obj\n<< /Type /Pages /Kids [ {kids}] /Count {pages.Count} >>\nendobj\n");

        for (int i = 0; i < pages.Count; i++)
        {
            var page = pages[i];
            int pageId = 3 + i * 3;
            int imgId = pageId + 1;
            int contentId = pageId + 2;

            string wStr = page.PageWidthPoints.ToString("0.##", System.Globalization.CultureInfo.InvariantCulture);
            string hStr = page.PageHeightPoints.ToString("0.##", System.Globalization.CultureInfo.InvariantCulture);

            // Page object
            offsets.Add(ms.Position);
            WriteAscii(ms,
                $"{pageId} 0 obj\n" +
                $"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {wStr} {hStr}] " +
                $"/Resources << /XObject << /Im0 {imgId} 0 R >> >> /Contents {contentId} 0 R >>\n" +
                "endobj\n");

            // Image XObject
            offsets.Add(ms.Position);
            WriteAscii(ms,
                $"{imgId} 0 obj\n" +
                $"<< /Type /XObject /Subtype /Image /Width {page.PixelWidth} /Height {page.PixelHeight} " +
                $"/ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode /Length {page.JpegBytes.Length} >>\n" +
                "stream\n");
            ms.Write(page.JpegBytes, 0, page.JpegBytes.Length);
            WriteAscii(ms, "\nendstream\nendobj\n");

            // Content stream
            var drawCmd = $"q\n{wStr} 0 0 {hStr} 0 0 cm\n/Im0 Do\nQ\n";
            var drawBytes = Encoding.ASCII.GetBytes(drawCmd);
            offsets.Add(ms.Position);
            WriteAscii(ms, $"{contentId} 0 obj\n<< /Length {drawBytes.Length} >>\nstream\n");
            ms.Write(drawBytes, 0, drawBytes.Length);
            WriteAscii(ms, "\nendstream\nendobj\n");
        }

        // Cross-reference table
        long xrefPos = ms.Position;
        WriteAscii(ms, $"xref\n0 {totalObjects + 1}\n");
        WriteAscii(ms, "0000000000 65535 f \n");
        for (int i = 1; i <= totalObjects; i++)
        {
            WriteAscii(ms, $"{offsets[i]:0000000000} 00000 n \n");
        }

        WriteAscii(ms,
            $"trailer\n<< /Size {totalObjects + 1} /Root 1 0 R >>\n" +
            $"startxref\n{xrefPos}\n%%EOF\n");

        File.WriteAllBytes(outputPdfPath, ms.ToArray());
    }

    private static void WriteAscii(Stream stream, string text)
    {
        var bytes = Encoding.ASCII.GetBytes(text);
        stream.Write(bytes, 0, bytes.Length);
    }
}
