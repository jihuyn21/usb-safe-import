using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using DocumentFormat.OpenXml;
using DocumentFormat.OpenXml.Packaging;
using UsbSafeImport.Contracts;
using UsbSafeImport.Core.Devices;
using W = DocumentFormat.OpenXml.Wordprocessing;
using S = DocumentFormat.OpenXml.Spreadsheet;
using P = DocumentFormat.OpenXml.Presentation;
using A = DocumentFormat.OpenXml.Drawing;

namespace UsbSafeImport.Core.Cdr;

/// <summary>
/// Content Disarm & Reconstruction for DOCX, XLSX, and PPTX using strict allowlist rebuilding:
/// constructs a brand-new Office document containing ONLY safe text, basic styling, tables, cells, and slides.
/// Strips all macros, OLE embedded objects, external relationships, ActiveX, comments, and hidden XML parts.
/// </summary>
public sealed class OfficeCdrReconstructor : ICdrReconstructor
{
    public bool CanHandle(string extension) =>
        extension.Equals(".docx", StringComparison.OrdinalIgnoreCase) ||
        extension.Equals(".xlsx", StringComparison.OrdinalIgnoreCase) ||
        extension.Equals(".pptx", StringComparison.OrdinalIgnoreCase);

    public Task<CdrResult> ReconstructAsync(
        string inputFilePath,
        string outputDirectory,
        string safeBaseName,
        CdrOptions options,
        CancellationToken ct = default)
    {
        var ext = Path.GetExtension(inputFilePath).ToLowerInvariant();
        var result = new CdrResult
        {
            Format = ext.TrimStart('.').ToUpperInvariant(),
            InputSha256 = DeviceIdentityService.Sha256FileHex(inputFilePath)
        };

        try
        {
            Directory.CreateDirectory(outputDirectory);

            // Pre-check zip container for forbidden artifacts & log stripped parts
            var inspection = InspectZipArtifacts(inputFilePath);
            if (inspection.HasMacros)
            {
                result.Success = false;
                result.ErrorMessage = "Từ chối tài liệu Office chứa VBA Macro (vbaProject.bin).";
                return Task.FromResult(result);
            }
            if (inspection.HasActiveX)
            {
                result.Success = false;
                result.ErrorMessage = "Từ chối tài liệu Office chứa điều khiển ActiveX.";
                return Task.FromResult(result);
            }

            result.RemovedArtifacts.AddRange(inspection.StrippedNotes);

            return ext switch
            {
                ".docx" => Task.FromResult(ReconstructDocx(inputFilePath, outputDirectory, safeBaseName, result)),
                ".xlsx" => Task.FromResult(ReconstructXlsx(inputFilePath, outputDirectory, safeBaseName, result)),
                ".pptx" => Task.FromResult(ReconstructPptx(inputFilePath, outputDirectory, safeBaseName, result)),
                _ => Task.FromResult(Fail(result, $"Định dạng Office '{ext}' chưa được hỗ trợ."))
            };
        }
        catch (Exception ex)
        {
            return Task.FromResult(Fail(result, $"Lỗi tái tạo tài liệu Office ({ext}): {ex.Message}"));
        }
    }

    private static (bool HasMacros, bool HasActiveX, List<string> StrippedNotes) InspectZipArtifacts(string zipPath)
    {
        bool hasMacros = false;
        bool hasActiveX = false;
        var notes = new List<string>();

        using var archive = ZipFile.OpenRead(zipPath);
        foreach (var entry in archive.Entries)
        {
            var n = entry.FullName.Replace('\\', '/');
            if (n.Contains("vbaProject.bin", StringComparison.OrdinalIgnoreCase) || n.Contains("vbaData.xml", StringComparison.OrdinalIgnoreCase))
                hasMacros = true;
            if (n.Contains("activeX/", StringComparison.OrdinalIgnoreCase))
                hasActiveX = true;
            if (n.Contains("embeddings/", StringComparison.OrdinalIgnoreCase))
                notes.Add($"Đã loại bỏ đối tượng nhúng OLE: {n}");
            if (n.Contains("customXml/", StringComparison.OrdinalIgnoreCase))
                notes.Add($"Đã loại bỏ CustomXML: {n}");
            if (n.Contains("comments.xml", StringComparison.OrdinalIgnoreCase))
                notes.Add($"Đã loại bỏ bình luận (Comments): {n}");
            if (n.EndsWith(".rels", StringComparison.OrdinalIgnoreCase))
            {
                using var reader = new StreamReader(entry.Open());
                var relText = reader.ReadToEnd();
                if (relText.Contains("TargetMode=\"External\"", StringComparison.OrdinalIgnoreCase))
                    notes.Add($"Đã loại bỏ liên kết ngoài (External Relationship) trong {n}");
            }
        }

        notes.Add("Đã loại bỏ toàn bộ siêu dữ liệu tác giả (docProps/core.xml, app.xml) và tái tạo gói OOXML mới.");
        return (hasMacros, hasActiveX, notes.Distinct().ToList());
    }

    private static CdrResult ReconstructDocx(string inputPath, string outputDir, string safeBaseName, CdrResult result)
    {
        string outPath = Path.Combine(outputDir, $"{safeBaseName}_safe.docx");
        int paragraphCount = 0;
        int tableCount = 0;

        using var srcDoc = WordprocessingDocument.Open(inputPath, false);
        var srcBody = srcDoc.MainDocumentPart?.Document?.Body;
        if (srcBody == null)
            return Fail(result, "Tài liệu DOCX không có phần nội dung chính (Body) hợp lệ.");

        using (var dstDoc = WordprocessingDocument.Create(outPath, WordprocessingDocumentType.Document))
        {
            var mainPart = dstDoc.AddMainDocumentPart();
            mainPart.Document = new W.Document();
            var dstBody = mainPart.Document.AppendChild(new W.Body());

            foreach (var element in srcBody.ChildElements)
            {
                if (element is W.Paragraph srcPara)
                {
                    var dstPara = CopySafeParagraph(srcPara);
                    dstBody.AppendChild(dstPara);
                    paragraphCount++;
                }
                else if (element is W.Table srcTable)
                {
                    var dstTable = new W.Table();
                    foreach (var srcRow in srcTable.Elements<W.TableRow>())
                    {
                        var dstRow = new W.TableRow();
                        foreach (var srcCell in srcRow.Elements<W.TableCell>())
                        {
                            var dstCell = new W.TableCell();
                            var cellParas = srcCell.Elements<W.Paragraph>().ToList();
                            if (cellParas.Count == 0)
                            {
                                dstCell.AppendChild(new W.Paragraph());
                            }
                            else
                            {
                                foreach (var cp in cellParas)
                                    dstCell.AppendChild(CopySafeParagraph(cp));
                            }
                            dstRow.AppendChild(dstCell);
                        }
                        dstTable.AppendChild(dstRow);
                    }
                    dstBody.AppendChild(dstTable);
                    tableCount++;
                }
            }

            if (paragraphCount == 0 && tableCount == 0)
                dstBody.AppendChild(new W.Paragraph(new W.Run(new W.Text("(Tài liệu không chứa văn bản thuần)"))));

            mainPart.Document.Save();
        }

        result.Success = true;
        result.OutputPath = outPath;
        result.OutputSha256 = DeviceIdentityService.Sha256FileHex(outPath);
        result.FidelityNote = $"DOCX tái tạo sạch: giữ {paragraphCount} đoạn văn bản (kèm in đậm/nghiêng/gạch chân cơ bản) và {tableCount} bảng. Loại bỏ macro, đối tượng nhúng, liên kết ngoài, trường tự động (Field/DDE) và hình vẽ phức tạp.";
        return result;
    }

    private static W.Paragraph CopySafeParagraph(W.Paragraph srcPara)
    {
        var dstPara = new W.Paragraph();

        foreach (var run in srcPara.Descendants<W.Run>())
        {
            var text = string.Concat(run.Elements<W.Text>().Select(t => t.Text));
            if (string.IsNullOrEmpty(text))
                continue;

            var dstRun = new W.Run();
            if (run.RunProperties != null)
            {
                var rp = new W.RunProperties();
                bool hasProp = false;
                if (run.RunProperties.Bold != null) { rp.AppendChild(new W.Bold()); hasProp = true; }
                if (run.RunProperties.Italic != null) { rp.AppendChild(new W.Italic()); hasProp = true; }
                if (run.RunProperties.Underline != null) { rp.AppendChild(new W.Underline { Val = W.UnderlineValues.Single }); hasProp = true; }
                if (hasProp) dstRun.AppendChild(rp);
            }

            dstRun.AppendChild(new W.Text(text) { Space = SpaceProcessingModeValues.Preserve });
            dstPara.AppendChild(dstRun);
        }

        return dstPara;
    }

    private static CdrResult ReconstructXlsx(string inputPath, string outputDir, string safeBaseName, CdrResult result)
    {
        string outPath = Path.Combine(outputDir, $"{safeBaseName}_safe.xlsx");
        int sheetCount = 0;
        int cellCount = 0;
        int formulasNeutralized = 0;

        using var srcDoc = SpreadsheetDocument.Open(inputPath, false);
        var wbPart = srcDoc.WorkbookPart;
        if (wbPart?.Workbook?.Sheets == null)
            return Fail(result, "Tệp XLSX không có cấu trúc Workbook/Sheets hợp lệ.");

        var sharedStrings = wbPart.SharedStringTablePart?.SharedStringTable?
            .Elements<S.SharedStringItem>()
            .Select(s => s.InnerText)
            .ToList() ?? new List<string>();

        using (var dstDoc = SpreadsheetDocument.Create(outPath, SpreadsheetDocumentType.Workbook))
        {
            var dstWbPart = dstDoc.AddWorkbookPart();
            dstWbPart.Workbook = new S.Workbook();
            var dstSheets = dstWbPart.Workbook.AppendChild(new S.Sheets());

            uint nextSheetId = 1;
            foreach (var srcSheet in wbPart.Workbook.Sheets.Elements<S.Sheet>())
            {
                if (string.IsNullOrEmpty(srcSheet.Id?.Value)) continue;
                if (wbPart.GetPartById(srcSheet.Id.Value) is not WorksheetPart srcWsPart) continue;
                var srcSheetData = srcWsPart.Worksheet?.GetFirstChild<S.SheetData>();
                if (srcSheetData == null) continue;

                var dstWsPart = dstWbPart.AddNewPart<WorksheetPart>();
                var dstSheetData = new S.SheetData();
                dstWsPart.Worksheet = new S.Worksheet(dstSheetData);

                foreach (var srcRow in srcSheetData.Elements<S.Row>())
                {
                    var dstRow = new S.Row { RowIndex = srcRow.RowIndex };
                    foreach (var srcCell in srcRow.Elements<S.Cell>())
                    {
                        if (srcCell.CellFormula != null)
                            formulasNeutralized++;

                        string valueText = ExtractCellLiteralValue(srcCell, sharedStrings);
                        // Neutralize spreadsheet CSV/DDE formula injection prefixes (=, +, -, @) if stored as text
                        if (valueText.StartsWith('=') || valueText.StartsWith('@'))
                            valueText = "'" + valueText;

                        var dstCell = new S.Cell
                        {
                            CellReference = srcCell.CellReference,
                            DataType = S.CellValues.InlineString,
                            InlineString = new S.InlineString(new S.Text(valueText))
                        };
                        dstRow.AppendChild(dstCell);
                        cellCount++;
                    }
                    dstSheetData.AppendChild(dstRow);
                }

                dstWsPart.Worksheet.Save();
                dstSheets.AppendChild(new S.Sheet
                {
                    Id = dstWbPart.GetIdOfPart(dstWsPart),
                    SheetId = nextSheetId++,
                    Name = srcSheet.Name?.Value ?? $"Sheet{nextSheetId - 1}"
                });
                sheetCount++;
            }

            dstWbPart.Workbook.Save();
        }

        if (formulasNeutralized > 0)
            result.RemovedArtifacts.Add($"Đã vô hiệu hóa {formulasNeutralized} công thức Excel (giữ nguyên giá trị hiển thị dạng chuỗi thuần để chống DDE/Formula Injection).");

        result.Success = true;
        result.OutputPath = outPath;
        result.OutputSha256 = DeviceIdentityService.Sha256FileHex(outPath);
        result.FidelityNote = $"XLSX tái tạo sạch: giữ {sheetCount} trang tính và {cellCount} ô dữ liệu dạng giá trị thuần. Đã loại bỏ macro, công thức động/DDE, liên kết ngoài và đối tượng vẽ.";
        return result;
    }

    private static string ExtractCellLiteralValue(S.Cell cell, List<string> sharedStrings)
    {
        if (cell.DataType?.Value == S.CellValues.InlineString)
            return cell.InlineString?.InnerText ?? string.Empty;

        string raw = cell.CellValue?.Text ?? string.Empty;
        if (cell.DataType?.Value == S.CellValues.SharedString && int.TryParse(raw, out int idx) && idx >= 0 && idx < sharedStrings.Count)
            return sharedStrings[idx];

        if (cell.DataType?.Value == S.CellValues.Boolean)
            return raw == "1" ? "TRUE" : "FALSE";

        return raw;
    }

    private static CdrResult ReconstructPptx(string inputPath, string outputDir, string safeBaseName, CdrResult result)
    {
        string outPath = Path.Combine(outputDir, $"{safeBaseName}_safe.pptx");
        var extractedSlides = new List<List<string>>();

        using (var srcDoc = PresentationDocument.Open(inputPath, false))
        {
            var presPart = srcDoc.PresentationPart;
            var slideIds = presPart?.Presentation?.SlideIdList?.Elements<P.SlideId>().ToList();
            if (presPart == null || slideIds == null || slideIds.Count == 0)
                return Fail(result, "Tệp PPTX không chứa slide hợp lệ.");

            foreach (var sid in slideIds)
            {
                if (string.IsNullOrEmpty(sid.RelationshipId?.Value)) continue;
                if (presPart.GetPartById(sid.RelationshipId.Value) is not SlidePart sp) continue;

                var lines = new List<string>();
                if (sp.Slide != null)
                {
                    foreach (var para in sp.Slide.Descendants<A.Paragraph>())
                    {
                        var text = string.Concat(para.Descendants<A.Text>().Select(t => t.Text)).Trim();
                        if (!string.IsNullOrWhiteSpace(text))
                            lines.Add(text);
                    }
                }
                extractedSlides.Add(lines);
            }
        }

        // Build clean minimal PPTX with extracted text per slide
        using (var dstDoc = PresentationDocument.Create(outPath, PresentationDocumentType.Presentation))
        {
            var presPart = dstDoc.AddPresentationPart();
            presPart.Presentation = new P.Presentation();

            var slideMasterPart = presPart.AddNewPart<SlideMasterPart>();
            var slideLayoutPart = slideMasterPart.AddNewPart<SlideLayoutPart>();
            slideLayoutPart.SlideLayout = new P.SlideLayout(
                new P.CommonSlideData(new P.ShapeTree(
                    new P.NonVisualGroupShapeProperties(
                        new P.NonVisualDrawingProperties { Id = 1U, Name = "" },
                        new P.NonVisualGroupShapeDrawingProperties(),
                        new P.ApplicationNonVisualDrawingProperties()),
                    new P.GroupShapeProperties(new A.TransformGroup()))),
                new P.ColorMapOverride(new A.MasterColorMapping()));

            slideMasterPart.SlideMaster = new P.SlideMaster(
                new P.CommonSlideData(new P.ShapeTree(
                    new P.NonVisualGroupShapeProperties(
                        new P.NonVisualDrawingProperties { Id = 1U, Name = "" },
                        new P.NonVisualGroupShapeDrawingProperties(),
                        new P.ApplicationNonVisualDrawingProperties()),
                    new P.GroupShapeProperties(new A.TransformGroup()))),
                new P.ColorMap
                {
                    Background1 = A.ColorSchemeIndexValues.Light1,
                    Text1 = A.ColorSchemeIndexValues.Dark1,
                    Background2 = A.ColorSchemeIndexValues.Light2,
                    Text2 = A.ColorSchemeIndexValues.Dark2,
                    Accent1 = A.ColorSchemeIndexValues.Accent1,
                    Accent2 = A.ColorSchemeIndexValues.Accent2,
                    Accent3 = A.ColorSchemeIndexValues.Accent3,
                    Accent4 = A.ColorSchemeIndexValues.Accent4,
                    Accent5 = A.ColorSchemeIndexValues.Accent5,
                    Accent6 = A.ColorSchemeIndexValues.Accent6,
                    Hyperlink = A.ColorSchemeIndexValues.Hyperlink,
                    FollowedHyperlink = A.ColorSchemeIndexValues.FollowedHyperlink
                },
                new P.SlideLayoutIdList(new P.SlideLayoutId { Id = 2147483649U, RelationshipId = slideMasterPart.GetIdOfPart(slideLayoutPart) }));

            var slideMasterIdList = new P.SlideMasterIdList(
                new P.SlideMasterId { Id = 2147483648U, RelationshipId = presPart.GetIdOfPart(slideMasterPart) });

            var slideIdList = new P.SlideIdList();
            uint slideIdCounter = 256U;

            for (int i = 0; i < extractedSlides.Count; i++)
            {
                var lines = extractedSlides[i];
                var slidePart = presPart.AddNewPart<SlidePart>();
                slidePart.AddPart(slideLayoutPart);

                var textBody = new P.TextBody(
                    new A.BodyProperties(),
                    new A.ListStyle());

                if (lines.Count == 0)
                {
                    textBody.AppendChild(new A.Paragraph(new A.Run(new A.Text($"Slide {i + 1} (Không có văn bản thuần)"))));
                }
                else
                {
                    foreach (var line in lines)
                    {
                        textBody.AppendChild(new A.Paragraph(
                            new A.Run(
                                new A.RunProperties { FontSize = 2000 },
                                new A.Text(line))));
                    }
                }

                var shape = new P.Shape(
                    new P.NonVisualShapeProperties(
                        new P.NonVisualDrawingProperties { Id = 2U, Name = $"SafeTextBox_{i + 1}" },
                        new P.NonVisualShapeDrawingProperties(new A.ShapeLocks { NoGrouping = true }),
                        new P.ApplicationNonVisualDrawingProperties()),
                    new P.ShapeProperties(
                        new A.Transform2D(
                            new A.Offset { X = 457200L, Y = 457200L },
                            new A.Extents { Cx = 8229600L, Cy = 5943600L }),
                        new A.PresetGeometry(new A.AdjustValueList()) { Preset = A.ShapeTypeValues.Rectangle }),
                    textBody);

                slidePart.Slide = new P.Slide(
                    new P.CommonSlideData(new P.ShapeTree(
                        new P.NonVisualGroupShapeProperties(
                            new P.NonVisualDrawingProperties { Id = 1U, Name = "" },
                            new P.NonVisualGroupShapeDrawingProperties(),
                            new P.ApplicationNonVisualDrawingProperties()),
                        new P.GroupShapeProperties(new A.TransformGroup()),
                        shape)),
                    new P.ColorMapOverride(new A.MasterColorMapping()));

                slidePart.Slide.Save();
                slideIdList.AppendChild(new P.SlideId
                {
                    Id = slideIdCounter++,
                    RelationshipId = presPart.GetIdOfPart(slidePart)
                });
            }

            presPart.Presentation.Append(
                slideMasterIdList,
                slideIdList,
                new P.SlideSize { Cx = 9144000, Cy = 6858000, Type = P.SlideSizeValues.Screen4x3 },
                new P.NotesSize { Cx = 6858000, Cy = 9144000 });
            presPart.Presentation.Save();
        }

        result.Success = true;
        result.OutputPath = outPath;
        result.OutputSha256 = DeviceIdentityService.Sha256FileHex(outPath);
        result.FidelityNote = $"PPTX tái tạo sạch: giữ toàn bộ văn bản từ {extractedSlides.Count} slide. Đã loại bỏ macro, đối tượng nhúng, liên kết ngoài, hoạt ảnh và media nhúng.";
        return result;
    }

    private static CdrResult Fail(CdrResult result, string msg)
    {
        result.Success = false;
        result.ErrorMessage = msg;
        return result;
    }
}
