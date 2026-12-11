using System;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using UsbSafeImport.Contracts;

namespace UsbSafeImport.Core.Processes;

/// <summary>
/// Launches UsbSafeImport.Worker in an isolated child process bound to a Windows Job Object
/// enforcing memory cap, active process limit, automatic kill-on-close, and strict execution timeout.
/// </summary>
public sealed class JobObjectWorkerRunner
{
    private readonly string _workerExecutablePath;

    public JobObjectWorkerRunner(string? workerExecutablePath = null)
    {
        _workerExecutablePath = string.IsNullOrWhiteSpace(workerExecutablePath)
            ? ResolveDefaultWorkerPath()
            : workerExecutablePath;
    }

    public static string ResolveDefaultWorkerPath()
    {
        string baseDir = AppContext.BaseDirectory;
        string sameDir = Path.Combine(baseDir, "UsbSafeImport.Worker.exe");
        if (File.Exists(sameDir)) return sameDir;

        // Dev build sibling lookup: src\UsbSafeImport.Worker\bin\...\UsbSafeImport.Worker.exe
        var dir = new DirectoryInfo(baseDir);
        for (int i = 0; i < 6 && dir != null; i++)
        {
            var candidate = Path.Combine(dir.FullName, "src", "UsbSafeImport.Worker", "bin", "Debug", "net8.0-windows10.0.19041.0", "UsbSafeImport.Worker.exe");
            if (File.Exists(candidate)) return candidate;
            candidate = Path.Combine(dir.FullName, "src", "UsbSafeImport.Worker", "bin", "Release", "net8.0-windows10.0.19041.0", "UsbSafeImport.Worker.exe");
            if (File.Exists(candidate)) return candidate;
            dir = dir.Parent;
        }
        return sameDir;
    }

    public async Task<WorkerJobResponse> RunJobAsync(WorkerJobRequest request, CancellationToken ct = default)
    {
        var sw = Stopwatch.StartNew();

        if (!File.Exists(_workerExecutablePath))
        {
            return new WorkerJobResponse
            {
                SessionId = request.SessionId,
                Success = false,
                ErrorMessage = $"Không tìm thấy tiến trình Worker cô lập tại: '{_workerExecutablePath}'."
            };
        }

        string tempWorkDir = Path.Combine(Path.GetTempPath(), "UsbSafeImport_WorkerIPC", request.SessionId + "_" + Guid.NewGuid().ToString("N")[..6]);
        Directory.CreateDirectory(tempWorkDir);
        string reqPath = Path.Combine(tempWorkDir, "request.json");
        string resPath = Path.Combine(tempWorkDir, "response.json");

        try
        {
            await File.WriteAllTextAsync(reqPath, JsonSerializer.Serialize(request, new JsonSerializerOptions { WriteIndented = true }), ct);

            IntPtr hJob = CreateRestrictedJobObject(memoryLimitBytes: 512L * 1024 * 1024, maxProcesses: 4);
            try
            {
                var psi = new ProcessStartInfo
                {
                    FileName = _workerExecutablePath,
                    Arguments = $"--request \"{reqPath}\" --response \"{resPath}\"",
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardError = true,
                    RedirectStandardOutput = true
                };

                using var proc = new Process { StartInfo = psi };
                proc.Start();

                if (hJob != IntPtr.Zero)
                {
                    AssignProcessToJobObject(hJob, proc.Handle);
                }

                using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                timeoutCts.CancelAfter(TimeSpan.FromSeconds(Math.Max(10, request.TimeoutSeconds)));

                var stderrTask = proc.StandardError.ReadToEndAsync(timeoutCts.Token);

                try
                {
                    await proc.WaitForExitAsync(timeoutCts.Token);
                }
                catch (OperationCanceledException)
                {
                    // Kill entire Job Object tree cleanly on timeout!
                    if (hJob != IntPtr.Zero) TerminateJobObject(hJob, 1);
                    try { if (!proc.HasExited) proc.Kill(entireProcessTree: true); } catch { }

                    sw.Stop();
                    return new WorkerJobResponse
                    {
                        SessionId = request.SessionId,
                        Success = false,
                        WorkerPid = proc.Id,
                        DurationMs = sw.ElapsedMilliseconds,
                        ErrorMessage = $"Worker xử lý tệp vượt quá giới hạn thời gian ({request.TimeoutSeconds}s) và đã bị buộc dừng qua Job Object."
                    };
                }

                string stderr = await stderrTask;
                sw.Stop();

                if (File.Exists(resPath))
                {
                    var json = await File.ReadAllTextAsync(resPath, ct);
                    var resp = JsonSerializer.Deserialize<WorkerJobResponse>(json);
                    if (resp != null)
                    {
                        resp.WorkerPid = proc.Id;
                        resp.DurationMs = sw.ElapsedMilliseconds;
                        return resp;
                    }
                }

                return new WorkerJobResponse
                {
                    SessionId = request.SessionId,
                    Success = false,
                    WorkerPid = proc.Id,
                    DurationMs = sw.ElapsedMilliseconds,
                    ErrorMessage = $"Worker kết thúc (exit={proc.ExitCode}) nhưng không trả kết quả hợp lệ. {stderr}".Trim()
                };
            }
            finally
            {
                if (hJob != IntPtr.Zero) CloseHandle(hJob);
            }
        }
        finally
        {
            try { if (Directory.Exists(tempWorkDir)) Directory.Delete(tempWorkDir, true); } catch { }
        }
    }

    // --- Win32 Job Object P/Invoke ---

    private const int JobObjectExtendedLimitInformation = 9;
    private const uint JOB_OBJECT_LIMIT_ACTIVE_PROCESS = 0x00000008;
    private const uint JOB_OBJECT_LIMIT_PROCESS_MEMORY = 0x00000100;
    private const uint JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000;

    private static IntPtr CreateRestrictedJobObject(long memoryLimitBytes, uint maxProcesses)
    {
        IntPtr hJob = CreateJobObjectW(IntPtr.Zero, null);
        if (hJob == IntPtr.Zero) return IntPtr.Zero;

        var info = new JOBOBJECT_EXTENDED_LIMIT_INFORMATION
        {
            BasicLimitInformation = new JOBOBJECT_BASIC_LIMIT_INFORMATION
            {
                LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_PROCESS_MEMORY | JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
                ActiveProcessLimit = maxProcesses
            },
            ProcessMemoryLimit = (UIntPtr)memoryLimitBytes
        };

        int length = Marshal.SizeOf<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>();
        IntPtr ptr = Marshal.AllocHGlobal(length);
        try
        {
            Marshal.StructureToPtr(info, ptr, false);
            SetInformationJobObject(hJob, JobObjectExtendedLimitInformation, ptr, (uint)length);
        }
        finally
        {
            Marshal.FreeHGlobal(ptr);
        }

        return hJob;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr CreateJobObjectW(IntPtr lpJobAttributes, string? lpName);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetInformationJobObject(IntPtr hJob, int infoType, IntPtr lpJobObjectInfo, uint cbJobObjectInfoLength);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool AssignProcessToJobObject(IntPtr hJob, IntPtr hProcess);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool TerminateJobObject(IntPtr hJob, uint uExitCode);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);

    [StructLayout(LayoutKind.Sequential)]
    private struct JOBOBJECT_BASIC_LIMIT_INFORMATION
    {
        public long PerProcessUserTimeLimit;
        public long PerJobUserTimeLimit;
        public uint LimitFlags;
        public UIntPtr MinimumWorkingSetSize;
        public UIntPtr MaximumWorkingSetSize;
        public uint ActiveProcessLimit;
        public UIntPtr Affinity;
        public uint PriorityClass;
        public uint SchedulingClass;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct IO_COUNTERS
    {
        public ulong ReadOperationCount;
        public ulong WriteOperationCount;
        public ulong OtherOperationCount;
        public ulong ReadTransferCount;
        public ulong WriteTransferCount;
        public ulong OtherTransferCount;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION
    {
        public JOBOBJECT_BASIC_LIMIT_INFORMATION BasicLimitInformation;
        public IO_COUNTERS IoInfo;
        public UIntPtr ProcessMemoryLimit;
        public UIntPtr JobMemoryLimit;
        public UIntPtr PeakProcessMemoryUsed;
        public UIntPtr PeakJobMemoryUsed;
    }
}
