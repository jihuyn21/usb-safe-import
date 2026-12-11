using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using UsbSafeImport.Contracts;
using UsbSafeImport.Core.Helper;
using UsbSafeImport.Core.Processes;
using Xunit;

namespace UsbSafeImport.Tests;

public sealed class EndToEndProcessTests : IDisposable
{
    private readonly string _tempDir;

    public EndToEndProcessTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "UsbSafeImport_E2E_" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(_tempDir);
    }

    [Fact]
    public async Task JobObjectWorkerRunner_ExecutesRealWorkerProcess_AcceptsValidPngAndRejectsSpoofedPng()
    {
        string workerExe = JobObjectWorkerRunner.ResolveDefaultWorkerPath();
        Assert.True(File.Exists(workerExe), $"Worker executable not found at {workerExe}");

        string samplesDir = Path.Combine(_tempDir, "in");
        string outDir = Path.Combine(_tempDir, "out");

        // Generate real samples using Worker's fixture generator
        var genProc = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo
        {
            FileName = workerExe,
            Arguments = $"--generate-samples \"{samplesDir}\"",
            UseShellExecute = false,
            CreateNoWindow = true
        })!;
        await genProc.WaitForExitAsync();
        Assert.Equal(0, genProc.ExitCode);

        var runner = new JobObjectWorkerRunner(workerExe);
        var resp = await runner.RunJobAsync(new WorkerJobRequest
        {
            SessionId = "E2E-WORKER-01",
            SourceFiles = new List<string>
            {
                Path.Combine(samplesDir, "anh_co_metadata.png"),
                Path.Combine(samplesDir, "van_ban_gia_duoi.png"),
                Path.Combine(samplesDir, "bao_cao_mau.docx"),
                Path.Combine(samplesDir, "bang_tinh_co_cong_thuc.xlsx"),
                Path.Combine(samplesDir, "trinh_chieu_mau.pptx"),
                Path.Combine(samplesDir, "tai_lieu_mau.pdf"),
                Path.Combine(samplesDir, "tai_lieu_ma_hoa.pdf")
            },
            SessionOutputDir = outDir,
            EnableDefender = false, // tested independently so CI/sandbox doesn't stall on Defender update
            EnableVirusTotal = false,
            TimeoutSeconds = 45
        });

        Assert.True(resp.Success, resp.ErrorMessage);
        Assert.True(resp.WorkerPid > 0);
        Assert.Equal(7, resp.Results.Count);

        Assert.Equal(FileProcessVerdict.CanOpen, resp.Results.Single(r => r.FileName == "anh_co_metadata.png").Verdict);
        Assert.Equal(FileProcessVerdict.CannotOpen, resp.Results.Single(r => r.FileName == "van_ban_gia_duoi.png").Verdict);
        Assert.Equal(FileProcessVerdict.CanOpen, resp.Results.Single(r => r.FileName == "bao_cao_mau.docx").Verdict);
        Assert.Equal(FileProcessVerdict.CanOpen, resp.Results.Single(r => r.FileName == "bang_tinh_co_cong_thuc.xlsx").Verdict);
        Assert.Equal(FileProcessVerdict.CanOpen, resp.Results.Single(r => r.FileName == "trinh_chieu_mau.pptx").Verdict);
        Assert.Equal(FileProcessVerdict.CanOpen, resp.Results.Single(r => r.FileName == "tai_lieu_mau.pdf").Verdict);
        Assert.Equal(FileProcessVerdict.CannotOpen, resp.Results.Single(r => r.FileName == "tai_lieu_ma_hoa.pdf").Verdict);
    }

    [Fact]
    public async Task HelperClient_ExecutesRealHelperProcess_VerifiesWindowsState_BaselineGuard_AndQuarantineCycle()
    {
        string helperExe = HelperClient.ResolveDefaultHelperPath();
        Assert.True(File.Exists(helperExe), $"Helper executable not found at {helperExe}");

        var client = new HelperClient(helperExe);

        // 1. Verify Windows State
        var verifyResp = await client.SendAsync(new HelperRequest { Operation = HelperOperation.VerifyWindowsState });
        Assert.True(verifyResp.Success, verifyResp.Message);
        Assert.NotNull(verifyResp.VerifiedState);

        // 2. Anti-lockout guard MUST block DenyUnspecified when baseline is empty!
        var unsafeResp = await client.SendAsync(new HelperRequest
        {
            Operation = HelperOperation.ApplyDevicePolicy,
            DryRun = true,
            DevicePolicy = new DevicePolicyHelperPayload
            {
                DefaultDenyUnspecified = true,
                ApprovedBaseline = new List<BaselineDeviceEntry>()
            }
        });
        Assert.False(unsafeResp.Success);
        Assert.Contains("Baseline", unsafeResp.Message, StringComparison.OrdinalIgnoreCase);

        // 3. Apply & Release simulated network quarantine via Helper
        var qApply = await client.SendAsync(new HelperRequest
        {
            Operation = HelperOperation.ApplyNetworkQuarantine,
            Quarantine = new QuarantineHelperPayload
            {
                AdminServerHost = "127.0.0.1",
                AdminServerPort = 5080,
                Reason = "E2E test unknown USB quarantine",
                UseRealWindowsFirewall = false
            }
        });
        Assert.True(qApply.Success, qApply.Message);
        Assert.True(qApply.VerifiedState!.QuarantineSimulatedActive);

        var qRelease = await client.SendAsync(new HelperRequest
        {
            Operation = HelperOperation.ReleaseNetworkQuarantine
        });
        Assert.True(qRelease.Success, qRelease.Message);
        Assert.False(qRelease.VerifiedState!.QuarantineSimulatedActive);
    }

    public void Dispose()
    {
        try { if (Directory.Exists(_tempDir)) Directory.Delete(_tempDir, true); } catch { }
    }
}
