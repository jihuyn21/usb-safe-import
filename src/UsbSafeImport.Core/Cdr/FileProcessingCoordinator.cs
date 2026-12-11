using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using UsbSafeImport.Contracts;
using UsbSafeImport.Core.Scanning;

namespace UsbSafeImport.Core.Cdr;

/// <summary>
/// Processes a single file using ONE bounded input copy for BOTH scanning and CDR reconstruction
/// (preventing TOCTOU swap attacks on untrusted USB media).
/// </summary>
public sealed class FileProcessingCoordinator
{
    private readonly MultiEngineScanPipeline _scanPipeline;
    private readonly IReadOnlyList<ICdrReconstructor> _reconstructors;

    public FileProcessingCoordinator(
        MultiEngineScanPipeline scanPipeline,
        IEnumerable<ICdrReconstructor>? reconstructors = null)
    {
        _scanPipeline = scanPipeline;
        _reconstructors = (reconstructors ?? new ICdrReconstructor[]
        {
            new ImagePngReconstructor(),
            new PdfRasterReconstructor(),
            new OfficeCdrReconstructor()
        }).ToList();
    }

    public async Task<FileProcessResult> ProcessFileAsync(
        string sourceFilePath,
        string stagingDirectory,
        string sessionOutputDirectory,
        WorkerJobRequest jobOptions,
        CancellationToken ct = default)
    {
        var fileName = Path.GetFileName(sourceFilePath);
        var ext = Path.GetExtension(fileName);
        var result = new FileProcessResult
        {
            FileName = fileName,
            SourcePath = sourceFilePath,
            DetectedFormat = ext.TrimStart('.').ToUpperInvariant(),
            Verdict = FileProcessVerdict.CannotOpen,
            ProcessedUtc = DateTime.UtcNow
        };

        Directory.CreateDirectory(stagingDirectory);
        Directory.CreateDirectory(sessionOutputDirectory);

        string safeBaseName = SanitizeFileName(Path.GetFileNameWithoutExtension(fileName)) + "_" + Guid.NewGuid().ToString("N")[..6];
        string stagedPath = Path.Combine(stagingDirectory, safeBaseName + ext);

        try
        {
            if (!File.Exists(sourceFilePath))
            {
                result.Reason = "Tệp nguồn không tồn tại hoặc USB đã bị rút.";
                return result;
            }

            // Copy bounded snapshot ONCE from USB while computing SHA-256 simultaneously (defends against TOCTOU & huge files)
            var (copiedBytes, sha256, exceededLimit) = await CopyBoundedWithHashAsync(
                sourceFilePath, stagedPath, jobOptions.MaxFileSizeBytes, ct);

            result.FileSizeBytes = copiedBytes;
            result.SourceSha256 = sha256;

            if (exceededLimit)
            {
                result.Reason = $"Tệp vượt giới hạn kích thước tối đa ({jobOptions.MaxFileSizeBytes:N0} bytes) — dừng đọc và từ chối.";
                return result;
            }

            // Step 1: Multi-engine scan on the SAME bounded copy
            var scanContext = new ScanContext
            {
                StagedFilePath = stagedPath,
                OriginalFileName = fileName,
                FileSizeBytes = copiedBytes,
                Sha256 = sha256,
                MaxFileSizeBytes = jobOptions.MaxFileSizeBytes,
                EngineTimeoutSeconds = Math.Max(10, jobOptions.TimeoutSeconds / 2),
                EnableDefender = jobOptions.EnableDefender,
                EnableVirusTotal = jobOptions.EnableVirusTotal,
                VirusTotalApiKey = jobOptions.VirusTotalApiKey
            };

            var (scanPassed, blockingReason, engineResults) = await _scanPipeline.ExecuteAsync(scanContext, ct);
            result.EngineResults = engineResults;

            var localResult = engineResults.FirstOrDefault(e => e.EngineName == "LocalStaticRules");
            if (localResult != null && localResult.Details.TryGetValue("DetectedMagic", out var magic))
                result.DetectedFormat = magic;

            if (!scanPassed)
            {
                result.Verdict = FileProcessVerdict.CannotOpen;
                result.Reason = blockingReason;
                return result;
            }

            // Step 2: Content Disarm & Reconstruction on the SAME bounded copy
            var reconstructor = _reconstructors.FirstOrDefault(r => r.CanHandle(ext));
            if (reconstructor == null)
            {
                result.Verdict = FileProcessVerdict.CannotOpen;
                result.Reason = $"Không có bộ tái tạo an toàn (CDR) cho định dạng '{ext}'.";
                return result;
            }

            var cdrOptions = new CdrOptions
            {
                MaxImageDimension = jobOptions.MaxImageDimension,
                MaxPdfPages = jobOptions.MaxPdfPages
            };

            var cdr = await reconstructor.ReconstructAsync(stagedPath, sessionOutputDirectory, safeBaseName, cdrOptions, ct);
            result.CdrResult = cdr;

            if (!cdr.Success || string.IsNullOrWhiteSpace(cdr.OutputPath) || !File.Exists(cdr.OutputPath))
            {
                result.Verdict = FileProcessVerdict.CannotOpen;
                result.Reason = $"Tái tạo tệp (CDR) thất bại: {cdr.ErrorMessage}";
                return result;
            }

            result.Verdict = FileProcessVerdict.CanOpen;
            result.Reason = $"Đạt tất cả kiểm tra và đã tái tạo an toàn ({cdr.Format}). {cdr.FidelityNote}";
            return result;
        }
        catch (OperationCanceledException)
        {
            result.Verdict = FileProcessVerdict.CannotOpen;
            result.Reason = "Quá thời gian xử lý tệp (Timeout).";
            return result;
        }
        catch (Exception ex)
        {
            result.Verdict = FileProcessVerdict.CannotOpen;
            result.Reason = $"Lỗi xử lý tệp: {ex.Message}";
            return result;
        }
        finally
        {
            try { if (File.Exists(stagedPath)) File.Delete(stagedPath); } catch { }
        }
    }

    private static async Task<(long BytesCopied, string Sha256, bool ExceededLimit)> CopyBoundedWithHashAsync(
        string src, string dst, long maxBytes, CancellationToken ct)
    {
        using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        await using var input = new FileStream(src, FileMode.Open, FileAccess.Read, FileShare.Read, 65536, useAsync: true);
        await using var output = new FileStream(dst, FileMode.Create, FileAccess.Write, FileShare.None, 65536, useAsync: true);

        byte[] buffer = new byte[65536];
        long total = 0;
        int read;
        while ((read = await input.ReadAsync(buffer, ct)) > 0)
        {
            total += read;
            if (total > maxBytes)
            {
                return (total, string.Empty, true);
            }
            sha.AppendData(buffer, 0, read);
            await output.WriteAsync(buffer.AsMemory(0, read), ct);
        }

        return (total, Convert.ToHexString(sha.GetHashAndReset()), false);
    }

    private static string SanitizeFileName(string name)
    {
        var cleaned = Regex.Replace(name ?? "file", @"[^A-Za-z0-9_\-]", "_");
        return string.IsNullOrWhiteSpace(cleaned) ? "file" : (cleaned.Length > 48 ? cleaned[..48] : cleaned);
    }
}
