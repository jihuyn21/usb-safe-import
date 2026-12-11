using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Security;
using UsbSafeImport.Contracts;

namespace UsbSafeImport.Core.Sandbox;

public sealed class SandboxLaunchResult
{
    public bool Success { get; set; }
    public string WsbConfigPath { get; set; } = string.Empty;
    public string MappedFolderPath { get; set; } = string.Empty;
    public int FileCountShared { get; set; }
    public string Message { get; set; } = string.Empty;
}

/// <summary>
/// Prepares a dedicated read-only folder containing ONLY the eligible outputs of the selected group
/// and launches Windows Sandbox with Networking, Clipboard, Camera, Microphone, Printer, and vGPU disabled.
/// NEVER falls back to Windows Explorer if WSB is unavailable or fails to start.
/// </summary>
public sealed class WindowsSandboxService
{
    private readonly string _wsbExecutablePath;

    public WindowsSandboxService(string? wsbExecutablePathOverride = null)
    {
        _wsbExecutablePath = string.IsNullOrWhiteSpace(wsbExecutablePathOverride)
            ? @"C:\Windows\System32\WindowsSandbox.exe"
            : wsbExecutablePathOverride;
    }

    public bool IsWindowsSandboxInstalled() => File.Exists(_wsbExecutablePath);

    public string GenerateHardenedWsbXml(string hostReadOnlyFolder)
    {
        var escapedHostFolder = SecurityElement.Escape(Path.GetFullPath(hostReadOnlyFolder));
        const string sandboxFolder = @"C:\Users\WDAGUtilityAccount\Desktop\SafeOutputs";

        return $"""
                <Configuration>
                  <VGpu>Disable</VGpu>
                  <Networking>Disable</Networking>
                  <AudioInput>Disable</AudioInput>
                  <VideoInput>Disable</VideoInput>
                  <ProtectedClient>Enable</ProtectedClient>
                  <PrinterRedirection>Disable</PrinterRedirection>
                  <ClipboardRedirection>Disable</ClipboardRedirection>
                  <MemoryInMB>2048</MemoryInMB>
                  <MappedFolders>
                    <MappedFolder>
                      <HostFolder>{escapedHostFolder}</HostFolder>
                      <SandboxFolder>{sandboxFolder}</SandboxFolder>
                      <ReadOnly>true</ReadOnly>
                    </MappedFolder>
                  </MappedFolders>
                  <LogonCommand>
                    <Command>explorer.exe "{sandboxFolder}"</Command>
                  </LogonCommand>
                </Configuration>
                """;
    }

    public SandboxLaunchResult PrepareAndLaunch(
        string sessionRootDir,
        IEnumerable<FileProcessResult> selectedGroupFiles,
        bool dryRunWithoutLaunchingProcess = false)
    {
        var eligible = selectedGroupFiles
            .Where(f => f.Verdict == FileProcessVerdict.CanOpen
                        && f.CdrResult != null
                        && f.CdrResult.Success
                        && !string.IsNullOrWhiteSpace(f.CdrResult.OutputPath)
                        && File.Exists(f.CdrResult.OutputPath))
            .ToList();

        if (eligible.Count == 0)
        {
            return new SandboxLaunchResult
            {
                Success = false,
                Message = "Không có tệp hợp lệ ('Có thể mở') nào trong nhóm đang chọn để mở trong Windows Sandbox."
            };
        }

        // Create a fresh per-open read-only export directory containing ONLY the selected eligible files!
        string openBatchId = "wsb_" + DateTime.UtcNow.ToString("yyyyMMdd_HHmmss") + "_" + Guid.NewGuid().ToString("N")[..6];
        string shareFolder = Path.Combine(sessionRootDir, openBatchId, "SafeOutputs");
        Directory.CreateDirectory(shareFolder);

        foreach (var item in eligible)
        {
            string src = item.CdrResult!.OutputPath;
            string dst = Path.Combine(shareFolder, Path.GetFileName(src));
            File.Copy(src, dst, overwrite: true);
            File.SetAttributes(dst, FileAttributes.ReadOnly);
        }

        string wsbPath = Path.Combine(sessionRootDir, openBatchId, "SafeImportSession.wsb");
        string xml = GenerateHardenedWsbXml(shareFolder);
        File.WriteAllText(wsbPath, xml);

        if (!IsWindowsSandboxInstalled())
        {
            // Strict requirement: DO NOT fall back to Explorer! Stop and report error!
            return new SandboxLaunchResult
            {
                Success = false,
                WsbConfigPath = wsbPath,
                MappedFolderPath = shareFolder,
                FileCountShared = eligible.Count,
                Message = $"KHÔNG THỂ MỞ: Windows Sandbox chưa được cài đặt/bật tại '{_wsbExecutablePath}'. " +
                          $"Hệ thống đã DỪNG bước mở và KHÔNG tự động mở bằng Windows Explorer để đảm bảo an toàn. " +
                          $"Cấu hình .wsb an toàn đã được tạo sẵn tại: {wsbPath}"
            };
        }

        if (dryRunWithoutLaunchingProcess)
        {
            return new SandboxLaunchResult
            {
                Success = true,
                WsbConfigPath = wsbPath,
                MappedFolderPath = shareFolder,
                FileCountShared = eligible.Count,
                Message = $"Đã chuẩn bị thành công cấu hình WSB cho {eligible.Count} tệp (chế độ Dry-Run)."
            };
        }

        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = _wsbExecutablePath,
                Arguments = $"\"{wsbPath}\"",
                UseShellExecute = false
            };
            var proc = Process.Start(psi);
            if (proc == null)
            {
                return new SandboxLaunchResult
                {
                    Success = false,
                    WsbConfigPath = wsbPath,
                    MappedFolderPath = shareFolder,
                    FileCountShared = eligible.Count,
                    Message = "Không thể khởi chạy tiến trình Windows Sandbox. Đã dừng bước mở (không mở bằng Explorer)."
                };
            }

            return new SandboxLaunchResult
            {
                Success = true,
                WsbConfigPath = wsbPath,
                MappedFolderPath = shareFolder,
                FileCountShared = eligible.Count,
                Message = $"Đã khởi chạy Windows Sandbox (chỉ đọc, tắt mạng/clipboard/camera/micro/máy in/vGPU) với {eligible.Count} tệp đã tái tạo."
            };
        }
        catch (Exception ex)
        {
            return new SandboxLaunchResult
            {
                Success = false,
                WsbConfigPath = wsbPath,
                MappedFolderPath = shareFolder,
                FileCountShared = eligible.Count,
                Message = $"Lỗi khởi chạy Windows Sandbox: {ex.Message}. Đã dừng bước mở (không tự mở bằng Explorer)."
            };
        }
    }
}
