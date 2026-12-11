using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Imaging;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using DocumentFormat.OpenXml;
using DocumentFormat.OpenXml.Packaging;
using UsbSafeImport.Contracts;
using UsbSafeImport.Core.Cdr;
using UsbSafeImport.Core.Scanning;
using Xunit;
using W = DocumentFormat.OpenXml.Wordprocessing;
using S = DocumentFormat.OpenXml.Spreadsheet;
using P = DocumentFormat.OpenXml.Presentation;
using A = DocumentFormat.OpenXml.Drawing;

namespace UsbSafeImport.Tests;

public sealed class ScanningAndCdrTests : IDisposable
{
    private readonly string _tempDir;

    public ScanningAndCdrTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "UsbSafeImport_Tests_" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(_tempDir);
    }

    [Fact]
    public async Task PngWithInjectedMetadata_ReconstructsCleanly_PreservingDimensionsAndAlpha_AndStrippingTextChunk()
    {
        string srcPng = Path.Combine(_tempDir, "sample_with_meta.png");
        CreatePngWithTextMetadata(srcPng, 64, 48, "Author", "UntrustedExternalUSBPayload");

        var preChunks = ImagePngReconstructor.InspectPngAncillaryChunks(srcPng);
        Assert.Contains("tEXt", preChunks);

        var pipeline = new MultiEngineScanPipeline(new IFileScanEngine[] { new LocalStaticRulesEngine() });
        var coordinator = new FileProcessingCoordinator(pipeline);

        var res = await coordinator.ProcessFileAsync(
            srcPng,
            Path.Combine(_tempDir, "stage"),
            Path.Combine(_tempDir, "out"),
            new WorkerJobRequest { SessionId = "T1", EnableDefender = false });

        Assert.Equal(FileProcessVerdict.CanOpen, res.Verdict);
        Assert.NotNull(res.CdrResult);
        Assert.True(res.CdrResult!.Success);
        Assert.True(File.Exists(res.CdrResult.OutputPath));

        // Verify metadata chunk is 100% gone & dimensions + alpha transparency are preserved
        var postChunks = ImagePngReconstructor.InspectPngAncillaryChunks(res.CdrResult.OutputPath);
        Assert.DoesNotContain("tEXt", postChunks);

        using var outBmp = new Bitmap(res.CdrResult.OutputPath);
        Assert.Equal(64, outBmp.Width);
        Assert.Equal(48, outBmp.Height);
        Assert.Equal(128, outBmp.GetPixel(10, 10).A);
    }

    [Fact]
    public async Task TextFileRenamedToPng_IsRejectedByStaticRulesEngine()
    {
        string fakePng = Path.Combine(_tempDir, "spoofed_text.png");
        await File.WriteAllTextAsync(fakePng, "This is actually plain text pretending to be a PNG image!");

        var pipeline = new MultiEngineScanPipeline(new IFileScanEngine[] { new LocalStaticRulesEngine() });
        var coordinator = new FileProcessingCoordinator(pipeline);

        var res = await coordinator.ProcessFileAsync(
            fakePng,
            Path.Combine(_tempDir, "stage"),
            Path.Combine(_tempDir, "out"),
            new WorkerJobRequest { SessionId = "T2", EnableDefender = false });

        Assert.Equal(FileProcessVerdict.CannotOpen, res.Verdict);
        Assert.Null(res.CdrResult);
        Assert.Contains("không khớp", res.Reason, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task DoubleExtensionFile_IsRejectedAsMalicious()
    {
        string doubleExt = Path.Combine(_tempDir, "invoice.pdf.exe");
        await File.WriteAllBytesAsync(doubleExt, new byte[] { 0x4D, 0x5A, 0x90, 0x00, 0x03, 0x00 });

        var engine = new LocalStaticRulesEngine();
        var r = await engine.ScanAsync(new ScanContext
        {
            StagedFilePath = doubleExt,
            OriginalFileName = "invoice.pdf.exe",
            FileSizeBytes = 6
        });

        Assert.Equal(EngineVerdict.Malicious, r.Verdict);
    }

    [Fact]
    public async Task MandatoryEngineFailureOrTimeout_BlocksFileFromProceeding()
    {
        string png = Path.Combine(_tempDir, "clean.png");
        CreatePngWithTextMetadata(png, 16, 16, "Note", "ok");

        var failingMandatoryEngine = new StubEngine("SimulatedDefender", mandatory: true, EngineVerdict.Timeout, "Simulated Defender Timeout");
        var pipeline = new MultiEngineScanPipeline(new IFileScanEngine[] { new LocalStaticRulesEngine(), failingMandatoryEngine });

        var (passed, reason, _) = await pipeline.ExecuteAsync(new ScanContext
        {
            StagedFilePath = png,
            OriginalFileName = "clean.png",
            FileSizeBytes = new FileInfo(png).Length
        });

        Assert.False(passed);
        Assert.Contains("Timeout", reason, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task OfficeDocxXlsxPptx_ReconstructsSafelyAndNeutralizesFormulas()
    {
        var cdr = new OfficeCdrReconstructor();
        var outDir = Path.Combine(_tempDir, "office_out");

        // 1. DOCX
        string srcDocx = Path.Combine(_tempDir, "report.docx");
        CreateSampleDocx(srcDocx, "Báo cáo thử nghiệm USB Safe Import");
        var docxRes = await cdr.ReconstructAsync(srcDocx, outDir, "report", new CdrOptions());
        Assert.True(docxRes.Success, docxRes.ErrorMessage);
        using (var d = WordprocessingDocument.Open(docxRes.OutputPath, false))
        {
            Assert.Contains("Báo cáo thử nghiệm USB Safe Import", d.MainDocumentPart!.Document.Body!.InnerText);
        }

        // 2. XLSX with dangerous formula
        string srcXlsx = Path.Combine(_tempDir, "sheet.xlsx");
        CreateSampleXlsxWithFormula(srcXlsx);
        var xlsxRes = await cdr.ReconstructAsync(srcXlsx, outDir, "sheet", new CdrOptions());
        Assert.True(xlsxRes.Success, xlsxRes.ErrorMessage);
        using (var x = SpreadsheetDocument.Open(xlsxRes.OutputPath, false))
        {
            var ws = x.WorkbookPart!.WorksheetParts.First().Worksheet;
            Assert.Empty(ws.Descendants<S.CellFormula>()); // All formulas stripped!
            Assert.Contains("Doanh thu", ws.InnerText);
        }

        // 3. PPTX
        string srcPptx = Path.Combine(_tempDir, "deck.pptx");
        CreateSamplePptx(srcPptx, "Slide bảo vệ đồ án USB Safe Import");
        var pptxRes = await cdr.ReconstructAsync(srcPptx, outDir, "deck", new CdrOptions());
        Assert.True(pptxRes.Success, pptxRes.ErrorMessage);
        using (var p = PresentationDocument.Open(pptxRes.OutputPath, false))
        {
            var slideText = p.PresentationPart!.SlideParts.First().Slide.InnerText;
            Assert.Contains("Slide bảo vệ đồ án USB Safe Import", slideText);
        }
    }

    [Fact]
    public async Task PdfRasterReconstructor_RasterizesValidPdf_AndRejectsEncryptedPdf()
    {
        // Build a valid 2-page source PDF using MinimalPdfBuilder
        string srcPdf = Path.Combine(_tempDir, "two_page.pdf");
        byte[] sampleJpeg;
        using (var bmp = new Bitmap(200, 200, PixelFormat.Format24bppRgb))
        {
            using var g = Graphics.FromImage(bmp);
            g.Clear(Color.CornflowerBlue);
            sampleJpeg = PdfRasterReconstructor.EncodeJpeg(bmp, 85L);
        }
        MinimalPdfBuilder.BuildFromJpegPages(new[]
        {
            new RasterPdfPage { JpegBytes = sampleJpeg, PixelWidth = 200, PixelHeight = 200 },
            new RasterPdfPage { JpegBytes = sampleJpeg, PixelWidth = 200, PixelHeight = 200 }
        }, srcPdf);

        var pdfCdr = new PdfRasterReconstructor();
        var res = await pdfCdr.ReconstructAsync(srcPdf, Path.Combine(_tempDir, "pdf_out"), "two_page", new CdrOptions());

        Assert.True(res.Success, res.ErrorMessage);
        Assert.True(File.Exists(res.OutputPath));
        var outAscii = Encoding.Latin1.GetString(await File.ReadAllBytesAsync(res.OutputPath));
        Assert.StartsWith("%PDF-1.4", outAscii);
        Assert.Contains("/Count 2", outAscii);
        Assert.Contains("lớp văn bản", res.FidelityNote, StringComparison.OrdinalIgnoreCase);

        // Encrypted PDF must be rejected
        string encPdf = Path.Combine(_tempDir, "encrypted.pdf");
        await File.WriteAllTextAsync(encPdf, "%PDF-1.4\n1 0 obj << /Encrypt 2 0 R >> endobj\n%%EOF");
        var encRes = await pdfCdr.ReconstructAsync(encPdf, Path.Combine(_tempDir, "pdf_out"), "enc", new CdrOptions());
        Assert.False(encRes.Success);
    }

    // --- Test Fixture Builders ---

    private static void CreatePngWithTextMetadata(string path, int width, int height, string keyword, string text)
    {
        string rawTmp = path + ".raw.png";
        using (var bmp = new Bitmap(width, height, PixelFormat.Format32bppArgb))
        {
            for (int y = 0; y < height; y++)
                for (int x = 0; x < width; x++)
                    bmp.SetPixel(x, y, Color.FromArgb(128, 40, 140, 220));
            bmp.Save(rawTmp, ImageFormat.Png);
        }

        byte[] orig = File.ReadAllBytes(rawTmp);
        File.Delete(rawTmp);

        // Insert a valid tEXt chunk right before IEND (last 12 bytes)
        byte[] payload = Encoding.Latin1.GetBytes($"{keyword}\0{text}");
        byte[] typeBytes = Encoding.ASCII.GetBytes("tEXt");
        byte[] lenBytes = BitConverter.GetBytes((uint)payload.Length);
        if (BitConverter.IsLittleEndian) Array.Reverse(lenBytes);

        byte[] crcInput = new byte[4 + payload.Length];
        Buffer.BlockCopy(typeBytes, 0, crcInput, 0, 4);
        Buffer.BlockCopy(payload, 0, crcInput, 4, payload.Length);
        uint crc = ComputeCrc32(crcInput);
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

    private static uint ComputeCrc32(byte[] data)
    {
        uint crc = 0xFFFFFFFF;
        foreach (byte b in data)
        {
            crc ^= b;
            for (int i = 0; i < 8; i++)
                crc = (crc & 1) != 0 ? (crc >> 1) ^ 0xEDB88320 : crc >> 1;
        }
        return ~crc;
    }

    private static void CreateSampleDocx(string path, string content)
    {
        using var doc = WordprocessingDocument.Create(path, WordprocessingDocumentType.Document);
        var main = doc.AddMainDocumentPart();
        main.Document = new W.Document(new W.Body(
            new W.Paragraph(new W.Run(new W.RunProperties(new W.Bold()), new W.Text(content))),
            new W.Table(new W.TableRow(new W.TableCell(new W.Paragraph(new W.Run(new W.Text("Ô bảng an toàn"))))))));
        main.Document.Save();
    }

    private static void CreateSampleXlsxWithFormula(string path)
    {
        using var doc = SpreadsheetDocument.Create(path, SpreadsheetDocumentType.Workbook);
        var wbPart = doc.AddWorkbookPart();
        wbPart.Workbook = new S.Workbook();
        var wsPart = wbPart.AddNewPart<WorksheetPart>();
        var data = new S.SheetData(
            new S.Row(
                new S.Cell { CellReference = "A1", DataType = S.CellValues.InlineString, InlineString = new S.InlineString(new S.Text("Doanh thu")) },
                new S.Cell { CellReference = "B1", CellFormula = new S.CellFormula("=SUM(1,2)"), CellValue = new S.CellValue("3") }
            ) { RowIndex = 1 });
        wsPart.Worksheet = new S.Worksheet(data);
        var sheets = wbPart.Workbook.AppendChild(new S.Sheets());
        sheets.Append(new S.Sheet { Id = wbPart.GetIdOfPart(wsPart), SheetId = 1, Name = "BaoCao" });
        wbPart.Workbook.Save();
    }

    private static void CreateSamplePptx(string path, string slideText)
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
                    new P.TextBody(new A.BodyProperties(), new A.ListStyle(), new A.Paragraph(new A.Run(new A.Text(slideText))))))));
        presPart.Presentation.Append(new P.SlideIdList(new P.SlideId { Id = 256U, RelationshipId = presPart.GetIdOfPart(slidePart) }));
        presPart.Presentation.Save();
    }

    private sealed class StubEngine : IFileScanEngine
    {
        public string EngineName { get; }
        public bool IsMandatory { get; }
        private readonly EngineVerdict _verdict;
        private readonly string _reason;

        public StubEngine(string name, bool mandatory, EngineVerdict verdict, string reason)
        {
            EngineName = name;
            IsMandatory = mandatory;
            _verdict = verdict;
            _reason = reason;
        }

        public Task<EngineScanResult> ScanAsync(ScanContext context, CancellationToken ct = default) =>
            Task.FromResult(new EngineScanResult { EngineName = EngineName, Mandatory = IsMandatory, Verdict = _verdict, Reason = _reason });
    }

    public void Dispose()
    {
        try { if (Directory.Exists(_tempDir)) Directory.Delete(_tempDir, true); } catch { }
    }
}
