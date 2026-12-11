using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using UsbSafeImport.Contracts;
using UsbSafeImport.Core.Cdr;
using UsbSafeImport.Core.Scanning;

namespace UsbSafeImport.Worker;

internal static class Program
{
    public static async Task<int> Main(string[] args)
    {
        var sw = Stopwatch.StartNew();
        string? reqPath = null;
        string? resPath = null;

        for (int i = 0; i < args.Length; i++)
        {
            if (args[i].Equals("--generate-samples", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
            {
                SampleFixtureGenerator.GenerateAllSamples(args[++i]);
                Console.WriteLine("Đã tạo bộ tệp mẫu hoàn chỉnh.");
                return 0;
            }
            if (args[i].Equals("--request", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
                reqPath = args[++i];
            else if (args[i].Equals("--response", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
                resPath = args[++i];
        }

        if (string.IsNullOrWhiteSpace(reqPath) || string.IsNullOrWhiteSpace(resPath) || !File.Exists(reqPath))
        {
            Console.Error.WriteLine("Usage: UsbSafeImport.Worker --request <req.json> --response <res.json>");
            return 2;
        }

        WorkerJobResponse response;
        try
        {
            var reqJson = await File.ReadAllTextAsync(reqPath);
            var request = JsonSerializer.Deserialize<WorkerJobRequest>(reqJson);
            if (request == null)
                throw new InvalidOperationException("Không thể giải mã WorkerJobRequest.");

            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(Math.Max(10, request.TimeoutSeconds)));

            var engines = new IFileScanEngine[]
            {
                new LocalStaticRulesEngine(),
                new WindowsDefenderEngine(isMandatory: request.EnableDefender),
                new VirusTotalHashEngine()
            };

            var pipeline = new MultiEngineScanPipeline(engines);
            var coordinator = new FileProcessingCoordinator(pipeline);

            string stagingDir = string.IsNullOrWhiteSpace(request.WorkingStagingDir)
                ? Path.Combine(Path.GetTempPath(), "UsbSafeImport_Stage", request.SessionId)
                : request.WorkingStagingDir;

            Directory.CreateDirectory(stagingDir);
            Directory.CreateDirectory(request.SessionOutputDir);

            var results = new List<FileProcessResult>();
            foreach (var srcFile in request.SourceFiles)
            {
                var r = await coordinator.ProcessFileAsync(srcFile, stagingDir, request.SessionOutputDir, request, cts.Token);
                results.Add(r);
            }

            try { if (Directory.Exists(stagingDir)) Directory.Delete(stagingDir, true); } catch { }

            sw.Stop();
            response = new WorkerJobResponse
            {
                SessionId = request.SessionId,
                Success = true,
                Results = results,
                WorkerPid = Environment.ProcessId,
                DurationMs = sw.ElapsedMilliseconds
            };
        }
        catch (Exception ex)
        {
            sw.Stop();
            response = new WorkerJobResponse
            {
                Success = false,
                ErrorMessage = $"Lỗi tiến trình Worker: {ex.Message}",
                WorkerPid = Environment.ProcessId,
                DurationMs = sw.ElapsedMilliseconds
            };
        }

        await File.WriteAllTextAsync(resPath, JsonSerializer.Serialize(response, new JsonSerializerOptions { WriteIndented = true }));
        return response.Success ? 0 : 1;
    }
}
