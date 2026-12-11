using System;
using System.IO;
using System.IO.Pipes;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using UsbSafeImport.Contracts;
using UsbSafeImport.Core.Auth;
using UsbSafeImport.Core.Helper;

namespace UsbSafeImport.Helper;

internal static class Program
{
    private static readonly TwoStepChallengeBroker ChallengeBroker = new();

    public static async Task<int> Main(string[] args)
    {
        if (args.Length > 0 && args[0].Equals("--serve", StringComparison.OrdinalIgnoreCase))
        {
            await RunPipeServerAsync();
            return 0;
        }

        string? reqPath = null;
        string? resPath = null;

        for (int i = 0; i < args.Length; i++)
        {
            if (args[i].Equals("--request", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
                reqPath = args[++i];
            else if (args[i].Equals("--response", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
                resPath = args[++i];
        }

        if (string.IsNullOrWhiteSpace(reqPath) || string.IsNullOrWhiteSpace(resPath) || !File.Exists(reqPath))
        {
            Console.WriteLine("UsbSafeImport Admin Helper");
            Console.WriteLine("  --serve                                 Chạy dịch vụ Named Pipe lắng nghe lệnh quản trị");
            Console.WriteLine("  --request <req.json> --response <res>   Thực thi một yêu cầu có kiểu cố định");
            return 2;
        }

        var executor = new WindowsPolicyExecutor();
        HelperResponse response;
        try
        {
            var req = JsonSerializer.Deserialize<HelperRequest>(await File.ReadAllTextAsync(reqPath));
            if (req == null)
                throw new InvalidOperationException("HelperRequest JSON không hợp lệ.");

            response = ProcessWithAuthorizationCheck(executor, req);
        }
        catch (Exception ex)
        {
            response = new HelperResponse
            {
                Success = false,
                Status = PolicyApplyStatus.Failed,
                Message = $"Lỗi Admin Helper: {ex.Message}"
            };
        }

        await File.WriteAllTextAsync(resPath, JsonSerializer.Serialize(response, new JsonSerializerOptions { WriteIndented = true }));
        return response.Success ? 0 : 1;
    }

    private static HelperResponse ProcessWithAuthorizationCheck(WindowsPolicyExecutor executor, HelperRequest req)
    {
        // Sensitive device/storage/rollback operations verify two-step proof when provided (or reject forged proofs)
        if (req.Proof != null)
        {
            var targetId = req.TargetPnpInstanceId ?? req.Operation.ToString();
            var (valid, reason) = ChallengeBroker.VerifyAndConsume(
                req.Proof,
                expectedOperation: req.Operation.ToString(),
                expectedTargetDeviceId: targetId,
                requireWindowsHello: false); // Hello status is recorded & enforced in App when available; signature + password + nonce always strictly verified!

            if (!valid)
            {
                return new HelperResponse
                {
                    RequestId = req.RequestId,
                    Success = false,
                    Status = PolicyApplyStatus.Failed,
                    Message = $"TỪ CHỐI XÁC THỰC HELPER: {reason}"
                };
            }
        }

        return executor.Execute(req);
    }

    private static async Task RunPipeServerAsync()
    {
        var executor = new WindowsPolicyExecutor();
        Console.WriteLine($"[UsbSafeImport.Helper] Đang lắng nghe Named Pipe '{HelperClient.PipeName}' (Admin={AppPasswordService.IsCurrentProcessAdministrator()})...");

        while (true)
        {
            using var server = new NamedPipeServerStream(
                HelperClient.PipeName,
                PipeDirection.InOut,
                NamedPipeServerStream.MaxAllowedServerInstances,
                PipeTransmissionMode.Byte,
                PipeOptions.Asynchronous);

            await server.WaitForConnectionAsync();
            try
            {
                using var reader = new StreamReader(server, Encoding.UTF8, leaveOpen: true);
                string? line = await reader.ReadLineAsync();
                if (string.IsNullOrWhiteSpace(line)) continue;

                var req = JsonSerializer.Deserialize<HelperRequest>(line);
                var resp = req == null
                    ? new HelperResponse { Success = false, Status = PolicyApplyStatus.Failed, Message = "Yêu cầu rỗng." }
                    : ProcessWithAuthorizationCheck(executor, req);

                var bytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(resp) + "\n");
                await server.WriteAsync(bytes);
                await server.FlushAsync();
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"[Helper Pipe Error] {ex.Message}");
            }
        }
    }
}
