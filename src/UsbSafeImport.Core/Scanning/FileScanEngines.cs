using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using UsbSafeImport.Contracts;
using UsbSafeImport.Core.Devices;

namespace UsbSafeImport.Core.Scanning;

public sealed class ScanContext
{
    public string StagedFilePath { get; set; } = string.Empty;
    public string OriginalFileName { get; set; } = string.Empty;
    public long FileSizeBytes { get; set; }
    public string Sha256 { get; set; } = string.Empty;
    public long MaxFileSizeBytes { get; set; } = 25 * 1024 * 1024;
    public int EngineTimeoutSeconds { get; set; } = 30;
    public bool EnableDefender { get; set; } = true;
    public bool EnableVirusTotal { get; set; } = false;
    public string VirusTotalApiKey { get; set; } = string.Empty;
}

public interface IFileScanEngine
{
    string EngineName { get; }
    bool IsMandatory { get; }
    Task<EngineScanResult> ScanAsync(ScanContext context, CancellationToken ct = default);
}

public sealed class LocalStaticRulesEngine : IFileScanEngine
{
    public string EngineName => "LocalStaticRules";
    public bool IsMandatory => true;

    private static readonly HashSet<string> AllowedExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".png", ".jpg", ".jpeg", ".bmp", ".pdf", ".docx", ".xlsx", ".pptx"
    };

    private static readonly HashSet<string> DangerousExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".dll", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jse", ".wsf", ".scr",
        ".com", ".msi", ".hta", ".lnk", ".pif", ".reg", ".docm", ".xlsm", ".pptm", ".iso", ".img"
    };

    public Task<EngineScanResult> ScanAsync(ScanContext context, CancellationToken ct = default)
    {
        var sw = Stopwatch.StartNew();
        var result = new EngineScanResult
        {
            EngineName = EngineName,
            Mandatory = IsMandatory
        };

        try
        {
            if (!File.Exists(context.StagedFilePath))
            {
                result.Verdict = EngineVerdict.Error;
                result.Reason = "Không tìm thấy bản sao tệp tạm để phân tích.";
                return Task.FromResult(Finish(result, sw));
            }

            if (context.FileSizeBytes <= 0)
            {
                result.Verdict = EngineVerdict.Suspicious;
                result.Reason = "Tệp rỗng (0 byte).";
                return Task.FromResult(Finish(result, sw));
            }

            if (context.FileSizeBytes > context.MaxFileSizeBytes)
            {
                result.Verdict = EngineVerdict.Suspicious;
                result.Reason = $"Kích thước tệp ({context.FileSizeBytes:N0} bytes) vượt giới hạn cho phép ({context.MaxFileSizeBytes:N0} bytes).";
                return Task.FromResult(Finish(result, sw));
            }

            var fileName = context.OriginalFileName;
            var ext = Path.GetExtension(fileName);
            result.Details["Extension"] = ext;

            // Check double extension attacks (e.g., report.pdf.exe, photo.txt.png, doc.docx.vbs)
            var parts = fileName.Split('.', StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length >= 3)
            {
                var prevExt = "." + parts[^2];
                var finalExt = "." + parts[^1];
                if (DangerousExtensions.Contains(finalExt) || DangerousExtensions.Contains(prevExt) ||
                    prevExt.Equals(".txt", StringComparison.OrdinalIgnoreCase) ||
                    prevExt.Equals(".exe", StringComparison.OrdinalIgnoreCase) ||
                    prevExt.Equals(".pdf", StringComparison.OrdinalIgnoreCase) ||
                    prevExt.Equals(".docx", StringComparison.OrdinalIgnoreCase))
                {
                    result.Verdict = EngineVerdict.Malicious;
                    result.Reason = $"Phát hiện đuôi kép đáng ngờ ('{prevExt}{finalExt}') trong tên tệp '{fileName}'.";
                    return Task.FromResult(Finish(result, sw));
                }
            }

            if (DangerousExtensions.Contains(ext))
            {
                result.Verdict = EngineVerdict.Malicious;
                result.Reason = $"Định dạng thực thi/macro nguy hiểm '{ext}' bị cấm tuyệt đối.";
                return Task.FromResult(Finish(result, sw));
            }

            if (!AllowedExtensions.Contains(ext))
            {
                result.Verdict = EngineVerdict.Suspicious;
                result.Reason = $"Định dạng '{ext}' nằm ngoài danh sách cho phép (chỉ hỗ trợ PNG, JPG, BMP, PDF, DOCX, XLSX, PPTX).";
                return Task.FromResult(Finish(result, sw));
            }

            // Read magic bytes header
            byte[] header = new byte[Math.Min(16, context.FileSizeBytes)];
            using (var fs = File.OpenRead(context.StagedFilePath))
            {
                int read = fs.Read(header, 0, header.Length);
                if (read < 4)
                {
                    result.Verdict = EngineVerdict.Suspicious;
                    result.Reason = "Tệp quá nhỏ để chứa chữ ký định dạng hợp lệ.";
                    return Task.FromResult(Finish(result, sw));
                }
            }

            string detectedMagic = DetectMagicFormat(header);
            result.Details["DetectedMagic"] = detectedMagic;

            // Verify magic bytes strictly match claimed extension!
            bool magicMatches = ext.ToLowerInvariant() switch
            {
                ".png" => detectedMagic == "PNG",
                ".jpg" or ".jpeg" => detectedMagic == "JPEG",
                ".bmp" => detectedMagic == "BMP",
                ".pdf" => detectedMagic == "PDF",
                ".docx" or ".xlsx" or ".pptx" => detectedMagic == "ZIP_OOXML",
                _ => false
            };

            if (!magicMatches)
            {
                if (detectedMagic == "PE_EXE")
                {
                    result.Verdict = EngineVerdict.Malicious;
                    result.Reason = $"Phát hiện tệp thực thi Windows PE (MZ) giả mạo đuôi '{ext}'!";
                }
                else if (detectedMagic == "OLE_CFB" && (ext.Equals(".docx", StringComparison.OrdinalIgnoreCase) ||
                                                        ext.Equals(".xlsx", StringComparison.OrdinalIgnoreCase) ||
                                                        ext.Equals(".pptx", StringComparison.OrdinalIgnoreCase)))
                {
                    result.Verdict = EngineVerdict.Suspicious;
                    result.Reason = $"Tệp Office '{ext}' có chữ ký OLE/CFB (nhiều khả năng bị mã hóa mật khẩu hoặc định dạng cũ không hỗ trợ).";
                }
                else
                {
                    result.Verdict = EngineVerdict.Malicious;
                    result.Reason = $"Chữ ký định dạng thực tế ({detectedMagic}) không khớp phần mở rộng '{ext}' — từ chối tệp giả mạo định dạng.";
                }
                return Task.FromResult(Finish(result, sw));
            }

            // Extra structural validation for OOXML Office packages
            if (detectedMagic == "ZIP_OOXML")
            {
                var ooxmlCheck = ValidateOoxmlContainer(context.StagedFilePath, ext);
                if (!ooxmlCheck.IsValid)
                {
                    result.Verdict = ooxmlCheck.IsMalicious ? EngineVerdict.Malicious : EngineVerdict.Suspicious;
                    result.Reason = ooxmlCheck.Reason;
                    return Task.FromResult(Finish(result, sw));
                }
            }

            // Extra quick scan for PDF encryption / active JS markers
            if (detectedMagic == "PDF")
            {
                var pdfBytes = File.ReadAllBytes(context.StagedFilePath);
                var ascii = Encoding.Latin1.GetString(pdfBytes);
                if (ascii.Contains("/Encrypt", StringComparison.Ordinal))
                {
                    result.Verdict = EngineVerdict.Suspicious;
                    result.Reason = "Tệp PDF có mã hóa (/Encrypt) — không thể kiểm chứng và tái tạo an toàn.";
                    return Task.FromResult(Finish(result, sw));
                }
                if (ascii.Contains("/JavaScript", StringComparison.Ordinal) || ascii.Contains("/JS ", StringComparison.Ordinal))
                {
                    result.Details["PdfActiveContentWarning"] = "Phát hiện từ khóa /JavaScript trong PDF gốc (sẽ bị vô hiệu hóa khi tái tạo ảnh raster).";
                }
            }

            result.Verdict = EngineVerdict.Clean;
            result.Reason = $"Hợp lệ theo quy tắc cục bộ (định dạng {detectedMagic}, khớp phần mở rộng {ext}).";
            return Task.FromResult(Finish(result, sw));
        }
        catch (Exception ex)
        {
            result.Verdict = EngineVerdict.Error;
            result.Reason = $"Lỗi bộ kiểm tra quy tắc cục bộ: {ex.Message}";
            return Task.FromResult(Finish(result, sw));
        }
    }

    public static string DetectMagicFormat(byte[] header)
    {
        if (header.Length >= 8 &&
            header[0] == 0x89 && header[1] == 0x50 && header[2] == 0x4E && header[3] == 0x47 &&
            header[4] == 0x0D && header[5] == 0x0A && header[6] == 0x1A && header[7] == 0x0A)
            return "PNG";

        if (header.Length >= 3 && header[0] == 0xFF && header[1] == 0xD8 && header[2] == 0xFF)
            return "JPEG";

        if (header.Length >= 2 && header[0] == 0x42 && header[1] == 0x4D)
            return "BMP";

        if (header.Length >= 5 && header[0] == 0x25 && header[1] == 0x50 && header[2] == 0x44 && header[3] == 0x46 && header[4] == 0x2D)
            return "PDF";

        if (header.Length >= 4 && header[0] == 0x50 && header[1] == 0x4B && header[2] == 0x03 && header[3] == 0x04)
            return "ZIP_OOXML";

        if (header.Length >= 2 && header[0] == 0x4D && header[1] == 0x5A)
            return "PE_EXE";

        if (header.Length >= 8 &&
            header[0] == 0xD0 && header[1] == 0xCF && header[2] == 0x11 && header[3] == 0xE0 &&
            header[4] == 0xA1 && header[5] == 0xB1 && header[6] == 0x1A && header[7] == 0xE1)
            return "OLE_CFB";

        // Check if mostly plain ASCII/UTF-8 text
        bool printable = header.All(b => b == 0x09 || b == 0x0A || b == 0x0D || (b >= 0x20 && b <= 0x7E));
        return printable ? "PLAIN_TEXT" : "UNKNOWN_BINARY";
    }

    private static (bool IsValid, bool IsMalicious, string Reason) ValidateOoxmlContainer(string path, string ext)
    {
        try
        {
            using var archive = ZipFile.OpenRead(path);
            var entries = archive.Entries.Select(e => e.FullName.Replace('\\', '/')).ToList();

            if (!entries.Any(e => e.Equals("[Content_Types].xml", StringComparison.OrdinalIgnoreCase)))
                return (false, true, "Tệp ZIP thiếu [Content_Types].xml — không phải gói Office OOXML hợp lệ.");

            if (entries.Any(e => e.Contains("vbaProject.bin", StringComparison.OrdinalIgnoreCase) ||
                                 e.Contains("vbaData.xml", StringComparison.OrdinalIgnoreCase)))
            {
                return (false, true, "Phát hiện mã VBA Macro (vbaProject.bin) nhúng trong tài liệu Office — từ chối!");
            }

            if (entries.Any(e => e.Contains("activeX/", StringComparison.OrdinalIgnoreCase)))
            {
                return (false, true, "Phát hiện điều khiển ActiveX nhúng trong tài liệu Office — từ chối!");
            }

            // Zip bomb guard: total uncompressed size cap (150 MB)
            long totalUncompressed = archive.Entries.Sum(e => e.Length);
            if (totalUncompressed > 150 * 1024 * 1024)
            {
                return (false, true, $"Phát hiện nguy cơ Zip-Bomb: dung lượng giải nén vượt giới hạn ({totalUncompressed:N0} bytes).");
            }

            string requiredPrefix = ext.ToLowerInvariant() switch
            {
                ".docx" => "word/document.xml",
                ".xlsx" => "xl/workbook.xml",
                ".pptx" => "ppt/presentation.xml",
                _ => string.Empty
            };

            if (!string.IsNullOrEmpty(requiredPrefix) &&
                !entries.Any(e => e.Equals(requiredPrefix, StringComparison.OrdinalIgnoreCase)))
            {
                return (false, true, $"Cấu trúc OOXML không khớp định dạng {ext} (thiếu {requiredPrefix}).");
            }

            return (true, false, "OK");
        }
        catch (InvalidDataException)
        {
            return (false, false, "Gói Office OOXML bị hỏng hoặc cấu trúc ZIP không hợp lệ.");
        }
    }

    private static EngineScanResult Finish(EngineScanResult r, Stopwatch sw)
    {
        sw.Stop();
        r.DurationMs = sw.ElapsedMilliseconds;
        return r;
    }
}

public sealed class WindowsDefenderEngine : IFileScanEngine
{
    public string EngineName => "WindowsDefender";
    public bool IsMandatory { get; }
    private readonly string _mpCmdRunPath;

    public WindowsDefenderEngine(bool isMandatory = true, string? mpCmdRunPathOverride = null)
    {
        IsMandatory = isMandatory;
        _mpCmdRunPath = string.IsNullOrWhiteSpace(mpCmdRunPathOverride)
            ? @"C:\Program Files\Windows Defender\MpCmdRun.exe"
            : mpCmdRunPathOverride;
    }

    public async Task<EngineScanResult> ScanAsync(ScanContext context, CancellationToken ct = default)
    {
        var sw = Stopwatch.StartNew();
        var result = new EngineScanResult
        {
            EngineName = EngineName,
            Mandatory = IsMandatory
        };

        if (!context.EnableDefender)
        {
            result.Verdict = EngineVerdict.NotScanned;
            result.Reason = "Windows Defender đang tắt trong cấu hình.";
            sw.Stop();
            result.DurationMs = sw.ElapsedMilliseconds;
            return result;
        }

        if (!File.Exists(_mpCmdRunPath))
        {
            result.Verdict = EngineVerdict.Error;
            result.Reason = $"Không tìm thấy Windows Defender CLI tại '{_mpCmdRunPath}'.";
            sw.Stop();
            result.DurationMs = sw.ElapsedMilliseconds;
            return result;
        }

        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = _mpCmdRunPath,
                Arguments = $"-Scan -ScanType 3 -File \"{context.StagedFilePath}\" -DisableRemediation",
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true
            };

            using var proc = new Process { StartInfo = psi };
            proc.Start();

            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(TimeSpan.FromSeconds(Math.Max(5, context.EngineTimeoutSeconds)));

            var stdoutTask = proc.StandardOutput.ReadToEndAsync(timeoutCts.Token);
            var stderrTask = proc.StandardError.ReadToEndAsync(timeoutCts.Token);

            try
            {
                await proc.WaitForExitAsync(timeoutCts.Token);
            }
            catch (OperationCanceledException)
            {
                try { if (!proc.HasExited) proc.Kill(entireProcessTree: true); } catch { }
                result.Verdict = EngineVerdict.Timeout;
                result.Reason = $"Windows Defender quá thời gian chờ ({context.EngineTimeoutSeconds}s).";
                sw.Stop();
                result.DurationMs = sw.ElapsedMilliseconds;
                return result;
            }

            string stdout = await stdoutTask;
            string stderr = await stderrTask;
            result.Details["ExitCode"] = proc.ExitCode.ToString();
            if (!string.IsNullOrWhiteSpace(stdout))
                result.Details["Output"] = stdout.Length > 400 ? stdout[..400] : stdout;

            // MpCmdRun exit codes: 0 = no threats, 2 = threats found
            if (proc.ExitCode == 0)
            {
                result.Verdict = EngineVerdict.Clean;
                result.Reason = "Windows Defender quét hoàn tất: Không phát hiện mã độc.";
            }
            else if (proc.ExitCode == 2)
            {
                result.Verdict = EngineVerdict.Malicious;
                result.Reason = "Windows Defender PHÁT HIỆN MỐI ĐE DỌA trong tệp!";
            }
            else if (stderr.Contains("Access is denied", StringComparison.OrdinalIgnoreCase) ||
                     stdout.Contains("0x80070005", StringComparison.OrdinalIgnoreCase))
            {
                result.Verdict = EngineVerdict.AccessDenied;
                result.Reason = $"Windows Defender thiếu quyền truy cập hoặc dịch vụ bị hạn chế (mã {proc.ExitCode}).";
            }
            else
            {
                result.Verdict = EngineVerdict.Error;
                result.Reason = $"Windows Defender trả lỗi không xác định (mã {proc.ExitCode}): {(string.IsNullOrWhiteSpace(stderr) ? stdout : stderr).Trim()}";
            }
        }
        catch (UnauthorizedAccessException ex)
        {
            result.Verdict = EngineVerdict.AccessDenied;
            result.Reason = $"Thiếu quyền khởi chạy Windows Defender: {ex.Message}";
        }
        catch (Exception ex)
        {
            result.Verdict = EngineVerdict.Error;
            result.Reason = $"Lỗi khi chạy Windows Defender: {ex.Message}";
        }

        sw.Stop();
        result.DurationMs = sw.ElapsedMilliseconds;
        return result;
    }
}

public sealed class VirusTotalHashEngine : IFileScanEngine
{
    public string EngineName => "VirusTotal(SHA256)";
    public bool IsMandatory => false;

    private readonly HttpClient _httpClient;

    public VirusTotalHashEngine(HttpClient? httpClient = null)
    {
        _httpClient = httpClient ?? new HttpClient { Timeout = TimeSpan.FromSeconds(15) };
    }

    public async Task<EngineScanResult> ScanAsync(ScanContext context, CancellationToken ct = default)
    {
        var sw = Stopwatch.StartNew();
        var result = new EngineScanResult
        {
            EngineName = EngineName,
            Mandatory = IsMandatory
        };

        if (!context.EnableVirusTotal)
        {
            result.Verdict = EngineVerdict.NotScanned;
            result.Reason = "VirusTotal đang tắt (chỉ tra cứu SHA-256 khi quản trị viên bật tùy chọn).";
            sw.Stop();
            result.DurationMs = sw.ElapsedMilliseconds;
            return result;
        }

        if (string.IsNullOrWhiteSpace(context.VirusTotalApiKey))
        {
            result.Verdict = EngineVerdict.NotScanned;
            result.Reason = "Chưa cấu hình khóa API VirusTotal — bỏ qua tra cứu SHA-256.";
            sw.Stop();
            result.DurationMs = sw.ElapsedMilliseconds;
            return result;
        }

        try
        {
            var sha = string.IsNullOrWhiteSpace(context.Sha256)
                ? DeviceIdentityService.Sha256FileHex(context.StagedFilePath)
                : context.Sha256;

            using var req = new HttpRequestMessage(HttpMethod.Get, $"https://www.virustotal.com/api/v3/files/{sha}");
            req.Headers.Add("x-apikey", context.VirusTotalApiKey);

            using var resp = await _httpClient.SendAsync(req, ct);
            if (resp.StatusCode == HttpStatusCode.NotFound)
            {
                result.Verdict = EngineVerdict.NotScanned;
                result.Reason = "Hash SHA-256 chưa có trên VirusTotal (không quét được, không đồng nghĩa an toàn).";
            }
            else if (resp.StatusCode == HttpStatusCode.Unauthorized || resp.StatusCode == HttpStatusCode.Forbidden)
            {
                result.Verdict = EngineVerdict.AccessDenied;
                result.Reason = "API Key VirusTotal không hợp lệ hoặc hết quyền.";
            }
            else if (!resp.IsSuccessStatusCode)
            {
                result.Verdict = EngineVerdict.Error;
                result.Reason = $"VirusTotal trả mã lỗi HTTP {(int)resp.StatusCode}.";
            }
            else
            {
                var body = await resp.Content.ReadAsStringAsync(ct);
                using var doc = JsonDocument.Parse(body);
                var stats = doc.RootElement
                    .GetProperty("data")
                    .GetProperty("attributes")
                    .GetProperty("last_analysis_stats");

                int malicious = stats.TryGetProperty("malicious", out var m) ? m.GetInt32() : 0;
                int suspicious = stats.TryGetProperty("suspicious", out var s) ? s.GetInt32() : 0;
                int harmless = stats.TryGetProperty("harmless", out var h) ? h.GetInt32() : 0;

                result.Details["Malicious"] = malicious.ToString();
                result.Details["Suspicious"] = suspicious.ToString();
                result.Details["Harmless"] = harmless.ToString();

                if (malicious > 0)
                {
                    result.Verdict = EngineVerdict.Malicious;
                    result.Reason = $"VirusTotal cảnh báo {malicious} engine phát hiện độc hại!";
                }
                else if (suspicious > 0)
                {
                    result.Verdict = EngineVerdict.Suspicious;
                    result.Reason = $"VirusTotal ghi nhận {suspicious} engine nghi ngờ.";
                }
                else
                {
                    result.Verdict = EngineVerdict.Clean;
                    result.Reason = $"VirusTotal không phát hiện mã độc ({harmless} đánh giá an toàn).";
                }
            }
        }
        catch (TaskCanceledException)
        {
            result.Verdict = EngineVerdict.Timeout;
            result.Reason = "Hết thời gian chờ kết nối VirusTotal.";
        }
        catch (Exception ex)
        {
            result.Verdict = EngineVerdict.Error;
            result.Reason = $"Không thể tra cứu VirusTotal: {ex.Message}";
        }

        sw.Stop();
        result.DurationMs = sw.ElapsedMilliseconds;
        return result;
    }
}

public sealed class MultiEngineScanPipeline
{
    private readonly IReadOnlyList<IFileScanEngine> _engines;

    public MultiEngineScanPipeline(IEnumerable<IFileScanEngine> engines)
    {
        _engines = engines.ToList();
    }

    public async Task<(bool Passed, string BlockingReason, List<EngineScanResult> Results)> ExecuteAsync(
        ScanContext context,
        CancellationToken ct = default)
    {
        var results = new List<EngineScanResult>();
        string? firstBlockReason = null;

        foreach (var engine in _engines)
        {
            var r = await engine.ScanAsync(context, ct);
            results.Add(r);

            bool isThreat = r.Verdict == EngineVerdict.Malicious || r.Verdict == EngineVerdict.Suspicious;
            bool isMandatoryFailure = r.Mandatory && r.Verdict != EngineVerdict.Clean;

            if (isThreat || isMandatoryFailure)
            {
                firstBlockReason ??= $"[{r.EngineName}: {r.Verdict}] {r.Reason}";
            }
        }

        return (firstBlockReason == null, firstBlockReason ?? "Tất cả engine bắt buộc đều đạt.", results);
    }
}
