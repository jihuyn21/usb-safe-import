using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Imaging;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using UsbSafeImport.Contracts;
using UsbSafeImport.Core.Devices;

namespace UsbSafeImport.Core.Cdr;

public interface ICdrReconstructor
{
    bool CanHandle(string extension);
    Task<CdrResult> ReconstructAsync(string inputFilePath, string outputDirectory, string safeBaseName, CdrOptions options, CancellationToken ct = default);
}

public sealed class CdrOptions
{
    public int MaxImageDimension { get; set; } = 8192;
    public int MaxPdfPages { get; set; } = 25;
}

/// <summary>
/// Reconstructs PNG/JPG/BMP images from raw ARGB pixel buffer into a brand-new clean PNG,
/// completely eliminating EXIF, tEXt, zTXt, iTXt, ICC, comments, and trailing polyglot payloads.
/// </summary>
public sealed class ImagePngReconstructor : ICdrReconstructor
{
    public bool CanHandle(string extension) =>
        extension.Equals(".png", StringComparison.OrdinalIgnoreCase) ||
        extension.Equals(".jpg", StringComparison.OrdinalIgnoreCase) ||
        extension.Equals(".jpeg", StringComparison.OrdinalIgnoreCase) ||
        extension.Equals(".bmp", StringComparison.OrdinalIgnoreCase);

    public Task<CdrResult> ReconstructAsync(
        string inputFilePath,
        string outputDirectory,
        string safeBaseName,
        CdrOptions options,
        CancellationToken ct = default)
    {
        var result = new CdrResult
        {
            Format = "PNG",
            InputSha256 = DeviceIdentityService.Sha256FileHex(inputFilePath)
        };

        try
        {
            Directory.CreateDirectory(outputDirectory);
            var ext = Path.GetExtension(inputFilePath);

            // Inspect original PNG ancillary chunks (tEXt, iTXt, zTXt, eXIf, etc.) to log exactly what gets stripped
            if (ext.Equals(".png", StringComparison.OrdinalIgnoreCase))
            {
                var foundAncillary = InspectPngAncillaryChunks(inputFilePath);
                foreach (var chunk in foundAncillary)
                    result.RemovedArtifacts.Add($"PNG ancillary chunk: {chunk}");
            }
            else
            {
                result.RemovedArtifacts.Add($"Chuyển đổi hoàn toàn từ {ext.ToUpperInvariant()} sang pixel thuần PNG (loại bỏ toàn bộ EXIF/APP markers).");
            }

            using var sourceImage = Image.FromFile(inputFilePath);
            int width = sourceImage.Width;
            int height = sourceImage.Height;

            if (width <= 0 || height <= 0 || width > options.MaxImageDimension || height > options.MaxImageDimension)
            {
                result.Success = false;
                result.ErrorMessage = $"Kích thước ảnh ({width}x{height}) vượt giới hạn an toàn tối đa {options.MaxImageDimension}px.";
                return Task.FromResult(result);
            }

            // Convert source to standardized 32bpp ARGB bitmap
            using var srcArgb = new Bitmap(width, height, PixelFormat.Format32bppArgb);
            using (var g = Graphics.FromImage(srcArgb))
            {
                g.CompositingMode = System.Drawing.Drawing2D.CompositingMode.SourceCopy;
                g.DrawImage(sourceImage, new Rectangle(0, 0, width, height));
            }

            // Extract ONLY raw pixel bytes via LockBits (zero metadata/property items survive)
            var rect = new Rectangle(0, 0, width, height);
            var srcData = srcArgb.LockBits(rect, ImageLockMode.ReadOnly, PixelFormat.Format32bppArgb);
            byte[] rawPixels;
            try
            {
                int byteCount = Math.Abs(srcData.Stride) * height;
                rawPixels = new byte[byteCount];
                Marshal.Copy(srcData.Scan0, rawPixels, 0, byteCount);
            }
            finally
            {
                srcArgb.UnlockBits(srcData);
            }

            // Allocate a fresh Bitmap and write raw ARGB pixels directly into it
            using var cleanBitmap = new Bitmap(width, height, PixelFormat.Format32bppArgb);
            var dstData = cleanBitmap.LockBits(rect, ImageLockMode.WriteOnly, PixelFormat.Format32bppArgb);
            try
            {
                Marshal.Copy(rawPixels, 0, dstData.Scan0, rawPixels.Length);
            }
            finally
            {
                cleanBitmap.UnlockBits(dstData);
            }

            string outPath = Path.Combine(outputDirectory, $"{safeBaseName}_safe.png");
            cleanBitmap.Save(outPath, ImageFormat.Png);

            // Verify reconstructed output dimensions and absence of text/metadata chunks
            using (var verifyBmp = new Bitmap(outPath))
            {
                if (verifyBmp.Width != width || verifyBmp.Height != height)
                {
                    result.Success = false;
                    result.ErrorMessage = "Kiểm chứng sau tái tạo thất bại: kích thước ảnh đầu ra không khớp.";
                    return Task.FromResult(result);
                }
            }

            var remainingMeta = InspectPngAncillaryChunks(outPath);
            if (remainingMeta.Exists(c => c is "tEXt" or "zTXt" or "iTXt" or "eXIf"))
            {
                result.Success = false;
                result.ErrorMessage = "Kiểm chứng sau tái tạo thất bại: vẫn còn metadata text/EXIF.";
                return Task.FromResult(result);
            }

            result.Success = true;
            result.OutputPath = outPath;
            result.OutputSha256 = DeviceIdentityService.Sha256FileHex(outPath);
            result.FidelityNote = $"Tái tạo PNG thuần từ pixel ({width}x{height}px, giữ kênh trong suốt ARGB, loại bỏ 100% metadata/EXIF/payload ẩn).";
            return Task.FromResult(result);
        }
        catch (Exception ex)
        {
            result.Success = false;
            result.ErrorMessage = $"Lỗi tái tạo ảnh PNG: {ex.Message}";
            return Task.FromResult(result);
        }
    }

    public static List<string> InspectPngAncillaryChunks(string pngPath)
    {
        var chunks = new List<string>();
        try
        {
            using var fs = File.OpenRead(pngPath);
            var sig = new byte[8];
            if (fs.Read(sig, 0, 8) < 8) return chunks;
            if (sig[0] != 0x89 || sig[1] != 0x50 || sig[2] != 0x4E || sig[3] != 0x47) return chunks;

            var lenBuf = new byte[4];
            var typeBuf = new byte[4];
            while (fs.Position + 12 <= fs.Length)
            {
                if (fs.Read(lenBuf, 0, 4) < 4) break;
                if (fs.Read(typeBuf, 0, 4) < 4) break;
                uint length = ((uint)lenBuf[0] << 24) | ((uint)lenBuf[1] << 16) | ((uint)lenBuf[2] << 8) | lenBuf[3];
                string chunkType = Encoding.ASCII.GetString(typeBuf);

                // Critical PNG chunks are IHDR, PLTE, IDAT, IEND; everything else is ancillary
                if (chunkType is not ("IHDR" or "PLTE" or "IDAT" or "IEND"))
                {
                    if (!chunks.Contains(chunkType))
                        chunks.Add(chunkType);
                }

                long nextPos = fs.Position + length + 4; // skip payload + CRC
                if (nextPos > fs.Length || nextPos < 0) break;
                fs.Position = nextPos;
                if (chunkType == "IEND")
                {
                    if (fs.Position < fs.Length)
                        chunks.Add($"TrailingData({fs.Length - fs.Position} bytes)");
                    break;
                }
            }
        }
        catch
        {
            // Ignore inspection error
        }
        return chunks;
    }
}
