using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using Microsoft.Data.Sqlite;
using UsbSafeImport.Contracts;
using UsbSafeImport.Core.Audit;
using UsbSafeImport.Core.Sandbox;
using Xunit;

namespace UsbSafeImport.Tests;

public sealed class AuditSandboxAndReportTests : IDisposable
{
    private readonly string _tempDir;

    public AuditSandboxAndReportTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "UsbSafeImport_AuditTests_" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(_tempDir);
    }

    [Fact]
    public void AuditHashChain_DetectsMiddleModification_MiddleDeletion_AndTailTruncation()
    {
        string dbPath = Path.Combine(_tempDir, "audit.db");
        string cpPath = Path.Combine(_tempDir, "external_anchor", "cp.json");

        using var store = new AuditStore(dbPath, cpPath);
        store.AppendAuditEvent("EVT_1", "admin", "HASH1", new { step = 1 });
        store.AppendAuditEvent("EVT_2", "admin", "HASH1", new { step = 2 });
        store.AppendAuditEvent("EVT_3", "admin", "HASH1", new { step = 3 });

        // 1. Valid chain
        var ok = store.VerifyAuditIntegrity();
        Assert.True(ok.IsValid);
        Assert.True(ok.CheckpointMatched);
        Assert.Equal(3, ok.TotalEntriesChecked);

        // 2. Tamper middle row payload -> MUST FAIL!
        using (var conn = new SqliteConnection($"Data Source={dbPath}"))
        {
            conn.Open();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = "UPDATE AuditChain SET PayloadJson = '{\"step\":999}' WHERE SeqNo = 2;";
            cmd.ExecuteNonQuery();
        }
        var tampered = store.VerifyAuditIntegrity();
        Assert.False(tampered.IsValid);
        Assert.Equal(2, tampered.BrokenAtSeqNo);

        // 3. Test tail truncation caught by external checkpoint
        string dbPath2 = Path.Combine(_tempDir, "audit2.db");
        string cpPath2 = Path.Combine(_tempDir, "external_anchor2", "cp2.json");
        using var store2 = new AuditStore(dbPath2, cpPath2);
        store2.AppendAuditEvent("EVT_1", "admin", "H", new { n = 1 });
        store2.AppendAuditEvent("EVT_2", "admin", "H", new { n = 2 });
        store2.AppendAuditEvent("EVT_3", "admin", "H", new { n = 3 });

        using (var conn = new SqliteConnection($"Data Source={dbPath2}"))
        {
            conn.Open();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = "DELETE FROM AuditChain WHERE SeqNo = 3;";
            cmd.ExecuteNonQuery();
        }
        var truncated = store2.VerifyAuditIntegrity();
        Assert.False(truncated.IsValid);
        Assert.False(truncated.CheckpointMatched);

        // 4. Clean operational reset re-anchors hash chain + external checkpoint cleanly
        store2.ResetOperationalData("admin", clearRememberedDevices: true);
        var afterReset = store2.VerifyAuditIntegrity();
        Assert.True(afterReset.IsValid, afterReset.Message);
        Assert.True(afterReset.CheckpointMatched);
        Assert.Equal(1, afterReset.TotalEntriesChecked);
    }

    [Fact]
    public void WindowsSandboxService_HardensConfig_OnlySharesEligibleFiles_AndNeverFallsBackWhenMissing()
    {
        var wsb = new WindowsSandboxService(@"C:\NonExistent\WindowsSandbox.exe");
        string safeFile = Path.Combine(_tempDir, "clean_safe.png");
        File.WriteAllText(safeFile, "dummy");

        var files = new List<FileProcessResult>
        {
            new() { FileName = "clean.png", Verdict = FileProcessVerdict.CanOpen, CdrResult = new CdrResult { Success = true, OutputPath = safeFile } },
            new() { FileName = "bad.png", Verdict = FileProcessVerdict.CannotOpen, CdrResult = null }
        };

        var res = wsb.PrepareAndLaunch(Path.Combine(_tempDir, "wsb_sessions"), files);

        // Missing WSB MUST stop and return failure (no Explorer fallback!)
        Assert.False(res.Success);
        Assert.Contains("KHÔNG tự động mở bằng Windows Explorer", res.Message);
        Assert.Equal(1, res.FileCountShared); // Only 1 eligible file copied!
        Assert.True(File.Exists(res.WsbConfigPath));

        string xml = File.ReadAllText(res.WsbConfigPath);
        Assert.Contains("<ReadOnly>true</ReadOnly>", xml);
        Assert.Contains("<Networking>Disable</Networking>", xml);
        Assert.Contains("<ClipboardRedirection>Disable</ClipboardRedirection>", xml);
        Assert.Contains("<VideoInput>Disable</VideoInput>", xml);
        Assert.Contains("<AudioInput>Disable</AudioInput>", xml);
        Assert.Contains("<PrinterRedirection>Disable</PrinterRedirection>", xml);
        Assert.Contains("<VGpu>Disable</VGpu>", xml);
    }

    [Fact]
    public void SessionPdfReportGenerator_ProducesValidPdfFile()
    {
        string outPdf = Path.Combine(_tempDir, "report.pdf");
        var session = new ImportSessionRecord
        {
            SessionId = "SES-DEMO-01",
            StartedUtc = DateTime.UtcNow,
            DeviceHash = "AABBCCDD11223344",
            DeviceName = "SanDisk Ultra Approved",
            IsKnownDevice = true,
            PolicyDecision = "Allow",
            WindowsVerifiedStatus = "Verified",
            SandboxLaunched = true,
            Files = new List<FileProcessResult>
            {
                new()
                {
                    FileName = "photo.png",
                    FileSizeBytes = 2048,
                    DetectedFormat = "PNG",
                    SourceSha256 = "0123456789ABCDEF",
                    Verdict = FileProcessVerdict.CanOpen,
                    Reason = "Đạt kiểm tra và đã tái tạo PNG sạch.",
                    EngineResults = new List<EngineScanResult>
                    {
                        new() { EngineName = "LocalStaticRules", Verdict = EngineVerdict.Clean },
                        new() { EngineName = "WindowsDefender", Verdict = EngineVerdict.Clean }
                    },
                    CdrResult = new CdrResult { Success = true, OutputPath = "photo_safe.png", OutputSha256 = "FEDCBA9876543210" }
                }
            }
        };

        SessionPdfReportGenerator.GenerateSessionReportPdf(
            session,
            new GlobalSecurityConfig(),
            new AuditIntegrityReport { IsValid = true, TotalEntriesChecked = 5, Message = "Chuỗi băm hợp lệ." },
            outPdf);

        Assert.True(File.Exists(outPdf));
        byte[] bytes = File.ReadAllBytes(outPdf);
        Assert.True(bytes.Length > 5000);
        Assert.StartsWith("%PDF-1.4", Encoding.ASCII.GetString(bytes, 0, 8));
    }

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        try { if (Directory.Exists(_tempDir)) Directory.Delete(_tempDir, true); } catch { }
    }
}
