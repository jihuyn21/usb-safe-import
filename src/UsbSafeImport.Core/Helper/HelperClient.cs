using System;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using UsbSafeImport.Contracts;

namespace UsbSafeImport.Core.Helper;

/// <summary>
/// Typed client communicating with the privileged Admin Helper via Named Pipe (if running as service/daemon)
/// or on-demand typed JSON CLI invocation (with optional UAC elevation for real OS policy changes).
/// </summary>
public sealed class HelperClient
{
    public const string PipeName = "UsbSafeImport.AdminHelper.v1";
    private readonly string _helperExePath;

    public HelperClient(string? helperExePath = null)
    {
        _helperExePath = string.IsNullOrWhiteSpace(helperExePath)
            ? ResolveDefaultHelperPath()
            : helperExePath;
    }

    public static string ResolveDefaultHelperPath()
    {
        string baseDir = AppContext.BaseDirectory;
        string sameDir = Path.Combine(baseDir, "UsbSafeImport.Helper.exe");
        if (File.Exists(sameDir)) return sameDir;

        var dir = new DirectoryInfo(baseDir);
        for (int i = 0; i < 6 && dir != null; i++)
        {
            var candidate = Path.Combine(dir.FullName, "src", "UsbSafeImport.Helper", "bin", "Debug", "net8.0-windows10.0.19041.0", "UsbSafeImport.Helper.exe");
            if (File.Exists(candidate)) return candidate;
            candidate = Path.Combine(dir.FullName, "src", "UsbSafeImport.Helper", "bin", "Release", "net8.0-windows10.0.19041.0", "UsbSafeImport.Helper.exe");
            if (File.Exists(candidate)) return candidate;
            dir = dir.Parent;
        }
        return sameDir;
    }

    public async Task<HelperResponse> SendAsync(HelperRequest request, bool requestElevationIfNeeded = false, CancellationToken ct = default)
    {
        // First try connecting to an already-running privileged Helper pipe
        var pipeResult = await TrySendViaNamedPipeAsync(request, ct);
        if (pipeResult != null)
            return pipeResult;

        // Otherwise invoke Helper executable via strict typed JSON files
        if (!File.Exists(_helperExePath))
        {
            return new HelperResponse
            {
                RequestId = request.RequestId,
                Success = false,
                Status = PolicyApplyStatus.Failed,
                Message = $"Không tìm thấy Admin Helper tại '{_helperExePath}'."
            };
        }

        string ipcDir = Path.Combine(Path.GetTempPath(), "UsbSafeImport_HelperIPC", request.RequestId);
        Directory.CreateDirectory(ipcDir);
        string reqPath = Path.Combine(ipcDir, "req.json");
        string resPath = Path.Combine(ipcDir, "res.json");

        try
        {
            await File.WriteAllTextAsync(reqPath, JsonSerializer.Serialize(request, new JsonSerializerOptions { WriteIndented = true }), ct);

            var psi = new ProcessStartInfo
            {
                FileName = _helperExePath,
                Arguments = $"--request \"{reqPath}\" --response \"{resPath}\"",
                UseShellExecute = requestElevationIfNeeded,
                Verb = requestElevationIfNeeded ? "runas" : string.Empty,
                CreateNoWindow = !requestElevationIfNeeded,
                WindowStyle = requestElevationIfNeeded ? ProcessWindowStyle.Hidden : ProcessWindowStyle.Normal
            };

            using var proc = Process.Start(psi);
            if (proc == null)
            {
                return new HelperResponse
                {
                    RequestId = request.RequestId,
                    Success = false,
                    Status = PolicyApplyStatus.Failed,
                    Message = "Không thể khởi chạy tiến trình Helper quản trị."
                };
            }

            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(TimeSpan.FromSeconds(45));
            await proc.WaitForExitAsync(cts.Token);

            if (File.Exists(resPath))
            {
                var json = await File.ReadAllTextAsync(resPath, ct);
                var resp = JsonSerializer.Deserialize<HelperResponse>(json);
                if (resp != null) return resp;
            }

            return new HelperResponse
            {
                RequestId = request.RequestId,
                Success = false,
                Status = PolicyApplyStatus.Failed,
                Message = $"Helper quản trị kết thúc (exit={proc.ExitCode}) nhưng không ghi phản hồi."
            };
        }
        catch (System.ComponentModel.Win32Exception w32) when (w32.NativeErrorCode == 1223)
        {
            return new HelperResponse
            {
                RequestId = request.RequestId,
                Success = false,
                Status = PolicyApplyStatus.Failed,
                Message = "Người dùng đã hủy hộp thoại cấp quyền Quản trị viên (UAC)."
            };
        }
        catch (Exception ex)
        {
            return new HelperResponse
            {
                RequestId = request.RequestId,
                Success = false,
                Status = PolicyApplyStatus.Failed,
                Message = $"Lỗi gọi Admin Helper: {ex.Message}"
            };
        }
        finally
        {
            try { if (Directory.Exists(ipcDir)) Directory.Delete(ipcDir, true); } catch { }
        }
    }

    private static async Task<HelperResponse?> TrySendViaNamedPipeAsync(HelperRequest request, CancellationToken ct)
    {
        try
        {
            using var pipe = new NamedPipeClientStream(".", PipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
            using var connectCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            connectCts.CancelAfter(350);
            await pipe.ConnectAsync(connectCts.Token);

            var payload = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(request) + "\n");
            await pipe.WriteAsync(payload, ct);
            await pipe.FlushAsync(ct);

            using var reader = new StreamReader(pipe, Encoding.UTF8, leaveOpen: true);
            string? line = await reader.ReadLineAsync(ct);
            if (!string.IsNullOrWhiteSpace(line))
            {
                return JsonSerializer.Deserialize<HelperResponse>(line);
            }
        }
        catch
        {
            // Pipe service not running — fall back to CLI invocation
        }
        return null;
    }
}
