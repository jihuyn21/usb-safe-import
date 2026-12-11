using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Imaging;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using UsbSafeImport.Contracts;
using UsbSafeImport.Core.Devices;
using Windows.Data.Pdf;
using Windows.Storage;
using Windows.Storage.Streams;

namespace UsbSafeImport.Core.Cdr;

/// <summary>
/// Reconstructs PDF documents by rasterizing each page via Windows.Data.Pdf into clean pixel bitmaps
/// and packing them into a brand-new minimal image-only PDF (eliminating JS, forms, links, embedded objects).
/// </summary>
public sealed class PdfRasterReconstructor : ICdrReconstructor
{
    public bool CanHandle(string extension) =>
        extension.Equals(".pdf", StringComparison.OrdinalIgnoreCase);

    public async Task<CdrResult> ReconstructAsync(
        string inputFilePath,
        string outputDirectory,
        string safeBaseName,
        CdrOptions options,
        CancellationToken ct = default)
    {
        var result = new CdrResult
        {
            Format = "PDF (Rasterized)",
            InputSha256 = DeviceIdentityService.Sha256FileHex(inputFilePath)
        };

        try
        {
            Directory.CreateDirectory(outputDirectory);

            // Inspect raw PDF for active hazards being disarmed
            var rawBytes = await File.ReadAllBytesAsync(inputFilePath, ct);
            var rawAscii = Encoding.Latin1.GetString(rawBytes);

            if (rawAscii.Contains("/Encrypt", StringComparison.Ordinal))
            {
                result.Success = false;
                result.ErrorMessage = "Từ chối PDF được mã hóa (/Encrypt).";
                return result;
            }

            if (rawAscii.Contains("/JavaScript", StringComparison.Ordinal) || rawAscii.Contains("/JS", StringComparison.Ordinal))
                result.RemovedArtifacts.Add("PDF JavaScript / Active Script");
            if (rawAscii.Contains("/OpenAction", StringComparison.Ordinal) || rawAscii.Contains("/Launch", StringComparison.Ordinal))
                result.RemovedArtifacts.Add("PDF OpenAction / Launch Action");
            if (rawAscii.Contains("/EmbeddedFile", StringComparison.Ordinal))
                result.RemovedArtifacts.Add("PDF Embedded Files");
            if (rawAscii.Contains("/AcroForm", StringComparison.Ordinal))
                result.RemovedArtifacts.Add("PDF Interactive AcroForm");
            result.RemovedArtifacts.Add("Lớp văn bản gốc, siêu liên kết, chú thích và font nhúng (đã chuyển sang ảnh từng trang).");

            var storageFile = await StorageFile.GetFileFromPathAsync(Path.GetFullPath(inputFilePath));
            var pdfDoc = await PdfDocument.LoadFromFileAsync(storageFile);

            if (pdfDoc.IsPasswordProtected)
            {
                result.Success = false;
                result.ErrorMessage = "Từ chối PDF bảo vệ bằng mật khẩu.";
                return result;
            }

            if (pdfDoc.PageCount == 0)
            {
                result.Success = false;
                result.ErrorMessage = "Tệp PDF không có trang hợp lệ.";
                return result;
            }

            if (pdfDoc.PageCount > options.MaxPdfPages)
            {
                result.Success = false;
                result.ErrorMessage = $"Số trang PDF ({pdfDoc.PageCount}) vượt giới hạn cho phép tối đa ({options.MaxPdfPages} trang).";
                return result;
            }

            var rasterPages = new List<RasterPdfPage>();
            uint maxRasterDim = (uint)Math.Min(options.MaxImageDimension, 1800);

            for (uint i = 0; i < pdfDoc.PageCount; i++)
            {
                ct.ThrowIfCancellationRequested();
                using var page = pdfDoc.GetPage(i);
                var size = page.Size; // in DIPs (~96 DPI)

                double scale = Math.Min(1.75, Math.Min(maxRasterDim / Math.Max(1.0, size.Width), maxRasterDim / Math.Max(1.0, size.Height)));
                uint destWidth = Math.Max(1, (uint)Math.Round(size.Width * scale));
                uint destHeight = Math.Max(1, (uint)Math.Round(size.Height * scale));

                using var ras = new InMemoryRandomAccessStream();
                var renderOptions = new PdfPageRenderOptions
                {
                    DestinationWidth = destWidth,
                    DestinationHeight = destHeight,
                    BackgroundColor = Windows.UI.Color.FromArgb(255, 255, 255, 255)
                };
                await page.RenderToStreamAsync(ras, renderOptions);
                ras.Seek(0);

                // Re-encode rendered bitmap cleanly via GDI+ to standard RGB JPEG (no alpha, no metadata)
                using var netStream = ras.AsStreamForRead();
                using var rawBmp = new Bitmap(netStream);
                using var cleanRgb = new Bitmap(rawBmp.Width, rawBmp.Height, PixelFormat.Format24bppRgb);
                using (var g = Graphics.FromImage(cleanRgb))
                {
                    g.Clear(Color.White);
                    g.DrawImage(rawBmp, 0, 0, rawBmp.Width, rawBmp.Height);
                }

                byte[] jpegBytes = EncodeJpeg(cleanRgb, 85L);

                // Convert DIPs (96 DPI) -> PDF Points (72 DPI)
                double ptsW = size.Width * 72.0 / 96.0;
                double ptsH = size.Height * 72.0 / 96.0;

                rasterPages.Add(new RasterPdfPage
                {
                    JpegBytes = jpegBytes,
                    PixelWidth = cleanRgb.Width,
                    PixelHeight = cleanRgb.Height,
                    PageWidthPoints = Math.Max(72, ptsW),
                    PageHeightPoints = Math.Max(72, ptsH)
                });
            }

            string outPath = Path.Combine(outputDirectory, $"{safeBaseName}_safe.pdf");
            MinimalPdfBuilder.BuildFromJpegPages(rasterPages, outPath);

            result.Success = true;
            result.OutputPath = outPath;
            result.OutputSha256 = DeviceIdentityService.Sha256FileHex(outPath);
            result.FidelityNote = $"Đã tái tạo PDF gồm {rasterPages.Count} trang dưới dạng ảnh raster an toàn. Lưu ý: lớp văn bản chọn được (selectable text) và siêu liên kết đã bị loại bỏ có chủ đích.";
            result.Warnings.Add("Lớp văn bản không thể chọn/copy do PDF đã được tái tạo thành ảnh từng trang.");
            return result;
        }
        catch (Exception ex)
        {
            result.Success = false;
            result.ErrorMessage = $"Lỗi tái tạo PDF dạng ảnh: {ex.Message}";
            return result;
        }
    }

    public static byte[] EncodeJpeg(Bitmap bmp, long quality)
    {
        var codec = ImageCodecInfo.GetImageEncoders().First(c => c.FormatID == ImageFormat.Jpeg.Guid);
        using var encoderParams = new EncoderParameters(1);
        encoderParams.Param[0] = new EncoderParameter(System.Drawing.Imaging.Encoder.Quality, quality);
        using var ms = new MemoryStream();
        bmp.Save(ms, codec, encoderParams);
        return ms.ToArray();
    }
}
