using System;
using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Threading.Tasks;
using UsbSafeImport.Contracts;

namespace UsbSafeImport.Core.Auth;

public sealed class AppPasswordCredential
{
    public string SaltBase64 { get; set; } = string.Empty;
    public string HashBase64 { get; set; } = string.Empty;
    public int Iterations { get; set; } = 200_000;
    public int FailedAttempts { get; set; }
    public DateTime? LockedUntilUtc { get; set; }
    public DateTime UpdatedUtc { get; set; } = DateTime.UtcNow;
}

public sealed class PasswordVerifyResult
{
    public bool Success { get; set; }
    public bool IsLockedOut { get; set; }
    public int RemainingAttempts { get; set; }
    public DateTime? LockedUntilUtc { get; set; }
    public string Message { get; set; } = string.Empty;
}

public sealed class AppPasswordService
{
    public const int MaxFailedAttempts = 5;
    public static readonly TimeSpan LockoutDuration = TimeSpan.FromMinutes(5);

    public AppPasswordCredential CreateCredential(string plainPassword)
    {
        if (string.IsNullOrWhiteSpace(plainPassword) || plainPassword.Length < 6)
            throw new ArgumentException("Mật khẩu ứng dụng phải có ít nhất 6 ký tự.");

        byte[] salt = RandomNumberGenerator.GetBytes(16);
        int iterations = 200_000;
        byte[] hash = Rfc2898DeriveBytes.Pbkdf2(
            Encoding.UTF8.GetBytes(plainPassword),
            salt,
            iterations,
            HashAlgorithmName.SHA256,
            32);

        return new AppPasswordCredential
        {
            SaltBase64 = Convert.ToBase64String(salt),
            HashBase64 = Convert.ToBase64String(hash),
            Iterations = iterations,
            FailedAttempts = 0,
            LockedUntilUtc = null,
            UpdatedUtc = DateTime.UtcNow
        };
    }

    public PasswordVerifyResult VerifyPassword(AppPasswordCredential credential, string candidatePassword, DateTime? nowUtc = null)
    {
        var now = nowUtc ?? DateTime.UtcNow;

        if (credential.LockedUntilUtc.HasValue && credential.LockedUntilUtc.Value > now)
        {
            var remaining = (int)Math.Ceiling((credential.LockedUntilUtc.Value - now).TotalSeconds);
            return new PasswordVerifyResult
            {
                Success = false,
                IsLockedOut = true,
                RemainingAttempts = 0,
                LockedUntilUtc = credential.LockedUntilUtc,
                Message = $"Tài khoản quản trị ứng dụng đang bị khóa tạm thời do nhập sai nhiều lần. Thử lại sau {remaining}s hoặc khôi phục qua quản trị viên Windows."
            };
        }

        byte[] salt = Convert.FromBase64String(credential.SaltBase64);
        byte[] expected = Convert.FromBase64String(credential.HashBase64);
        byte[] actual = Rfc2898DeriveBytes.Pbkdf2(
            Encoding.UTF8.GetBytes(candidatePassword ?? string.Empty),
            salt,
            credential.Iterations,
            HashAlgorithmName.SHA256,
            expected.Length);

        if (CryptographicOperations.FixedTimeEquals(expected, actual))
        {
            credential.FailedAttempts = 0;
            credential.LockedUntilUtc = null;
            return new PasswordVerifyResult
            {
                Success = true,
                IsLockedOut = false,
                RemainingAttempts = MaxFailedAttempts,
                Message = "Xác minh mật khẩu ứng dụng thành công."
            };
        }

        credential.FailedAttempts++;
        if (credential.FailedAttempts >= MaxFailedAttempts)
        {
            credential.LockedUntilUtc = now.Add(LockoutDuration);
            return new PasswordVerifyResult
            {
                Success = false,
                IsLockedOut = true,
                RemainingAttempts = 0,
                LockedUntilUtc = credential.LockedUntilUtc,
                Message = $"Sai mật khẩu {MaxFailedAttempts} lần liên tiếp — đã khóa tạm thời {LockoutDuration.TotalMinutes:0} phút. Có thể khôi phục bằng quyền Quản trị viên Windows."
            };
        }

        int left = MaxFailedAttempts - credential.FailedAttempts;
        return new PasswordVerifyResult
        {
            Success = false,
            IsLockedOut = false,
            RemainingAttempts = left,
            Message = $"Mật khẩu ứng dụng không đúng. Còn {left} lần thử."
        };
    }

    public bool RecoverByWindowsAdmin(AppPasswordCredential credential, string newPassword, bool? overrideIsAdmin = null)
    {
        bool isAdmin = overrideIsAdmin ?? IsCurrentProcessAdministrator();
        if (!isAdmin)
            return false;

        var fresh = CreateCredential(newPassword);
        credential.SaltBase64 = fresh.SaltBase64;
        credential.HashBase64 = fresh.HashBase64;
        credential.Iterations = fresh.Iterations;
        credential.FailedAttempts = 0;
        credential.LockedUntilUtc = null;
        credential.UpdatedUtc = DateTime.UtcNow;
        return true;
    }

    public static bool IsCurrentProcessAdministrator()
    {
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            var principal = new WindowsPrincipal(identity);
            return principal.IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch
        {
            return false;
        }
    }
}

public sealed class WindowsHelloResult
{
    public bool Verified { get; set; }
    public string StatusCode { get; set; } = string.Empty;
    public string Message { get; set; } = string.Empty;
}

public interface IWindowsHelloVerifier
{
    Task<WindowsHelloResult> CheckAvailabilityAsync();
    Task<WindowsHelloResult> RequestVerificationAsync(string promptMessage);
}

public sealed class WindowsHelloVerifier : IWindowsHelloVerifier
{
    public async Task<WindowsHelloResult> CheckAvailabilityAsync()
    {
        try
        {
            var availability = await Windows.Security.Credentials.UI.UserConsentVerifier.CheckAvailabilityAsync();
            return availability switch
            {
                Windows.Security.Credentials.UI.UserConsentVerifierAvailability.Available =>
                    new WindowsHelloResult { Verified = true, StatusCode = "Available", Message = "Windows Hello / PIN sẵn sàng." },
                Windows.Security.Credentials.UI.UserConsentVerifierAvailability.DeviceNotPresent =>
                    new WindowsHelloResult { Verified = false, StatusCode = "DeviceNotPresent", Message = "Không tìm thấy thiết bị sinh trắc học / Windows Hello." },
                Windows.Security.Credentials.UI.UserConsentVerifierAvailability.NotConfiguredForUser =>
                    new WindowsHelloResult { Verified = false, StatusCode = "NotConfiguredForUser", Message = "Người dùng chưa thiết lập Windows Hello / PIN." },
                Windows.Security.Credentials.UI.UserConsentVerifierAvailability.DisabledByPolicy =>
                    new WindowsHelloResult { Verified = false, StatusCode = "DisabledByPolicy", Message = "Windows Hello đang bị tắt bởi Group Policy." },
                _ =>
                    new WindowsHelloResult { Verified = false, StatusCode = availability.ToString(), Message = $"Trạng thái Windows Hello: {availability}" }
            };
        }
        catch (Exception ex)
        {
            return new WindowsHelloResult
            {
                Verified = false,
                StatusCode = "UnavailableError",
                Message = $"Không thể kiểm tra Windows Hello: {ex.Message}"
            };
        }
    }

    public async Task<WindowsHelloResult> RequestVerificationAsync(string promptMessage)
    {
        try
        {
            var avail = await CheckAvailabilityAsync();
            if (!avail.Verified)
                return avail;

            var consent = await Windows.Security.Credentials.UI.UserConsentVerifier.RequestVerificationAsync(promptMessage);
            return consent switch
            {
                Windows.Security.Credentials.UI.UserConsentVerificationResult.Verified =>
                    new WindowsHelloResult { Verified = true, StatusCode = "Verified", Message = "Xác minh Windows Hello / PIN thành công." },
                Windows.Security.Credentials.UI.UserConsentVerificationResult.Canceled =>
                    new WindowsHelloResult { Verified = false, StatusCode = "Canceled", Message = "Người dùng đã hủy xác minh Windows Hello." },
                Windows.Security.Credentials.UI.UserConsentVerificationResult.RetriesExhausted =>
                    new WindowsHelloResult { Verified = false, StatusCode = "RetriesExhausted", Message = "Quá số lần thử Windows Hello." },
                _ =>
                    new WindowsHelloResult { Verified = false, StatusCode = consent.ToString(), Message = $"Xác minh Windows Hello không thành công: {consent}" }
            };
        }
        catch (Exception ex)
        {
            return new WindowsHelloResult
            {
                Verified = false,
                StatusCode = "Exception",
                Message = $"Lỗi gọi API Windows Hello: {ex.Message}"
            };
        }
    }
}

/// <summary>
/// Issues and verifies single-use operation-bound Two-Step Verification proofs (anti-replay + operation binding).
/// </summary>
public sealed class TwoStepChallengeBroker
{
    private readonly byte[] _hmacKey;
    private readonly ConcurrentDictionary<string, DateTime> _consumedNonces = new(StringComparer.OrdinalIgnoreCase);

    public TwoStepChallengeBroker(string? sharedSecret = null)
    {
        var secret = string.IsNullOrWhiteSpace(sharedSecret)
            ? $"UsbSafeImport-TwoStep-{Environment.MachineName}-v1"
            : sharedSecret;
        _hmacKey = SHA256.HashData(Encoding.UTF8.GetBytes(secret));
    }

    public TwoStepProof IssueProof(
        string operation,
        string targetDeviceId,
        string approverIdentity,
        bool windowsHelloVerified,
        string windowsHelloStatus,
        bool appPasswordVerified,
        TimeSpan? ttl = null)
    {
        var now = DateTime.UtcNow;
        var proof = new TwoStepProof
        {
            ChallengeId = Guid.NewGuid().ToString("N")[..12],
            Nonce = Convert.ToHexString(RandomNumberGenerator.GetBytes(16)),
            Operation = operation,
            TargetDeviceId = targetDeviceId ?? string.Empty,
            ApproverIdentity = approverIdentity,
            WindowsHelloVerified = windowsHelloVerified,
            WindowsHelloStatus = windowsHelloStatus,
            AppPasswordVerified = appPasswordVerified,
            IssuedUtc = now,
            ExpiresUtc = now.Add(ttl ?? TimeSpan.FromMinutes(3))
        };

        proof.Signature = ComputeSignature(proof);
        return proof;
    }

    public (bool Valid, string Reason) VerifyAndConsume(
        TwoStepProof? proof,
        string expectedOperation,
        string expectedTargetDeviceId,
        bool requireWindowsHello = true,
        DateTime? nowUtc = null)
    {
        if (proof == null)
            return (false, "Thiếu bằng chứng xác minh hai bước (gọi trực tiếp bị từ chối).");

        var now = nowUtc ?? DateTime.UtcNow;
        if (now > proof.ExpiresUtc)
            return (false, "Phiên xác minh hai bước đã hết hạn.");

        if (!proof.AppPasswordVerified)
            return (false, "Bước xác minh mật khẩu ứng dụng chưa đạt.");

        if (requireWindowsHello && !proof.WindowsHelloVerified)
            return (false, $"Bước xác minh Windows Hello / PIN chưa đạt ({proof.WindowsHelloStatus}).");

        if (!string.Equals(proof.Operation, expectedOperation, StringComparison.OrdinalIgnoreCase))
            return (false, $"Bằng chứng không khớp thao tác (kỳ vọng '{expectedOperation}', nhận '{proof.Operation}').");

        if (!string.Equals(proof.TargetDeviceId ?? string.Empty, expectedTargetDeviceId ?? string.Empty, StringComparison.OrdinalIgnoreCase))
            return (false, "Bằng chứng không khớp thiết bị mục tiêu.");

        var expectedSig = ComputeSignature(proof);
        if (!CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(expectedSig), Encoding.UTF8.GetBytes(proof.Signature ?? string.Empty)))
            return (false, "Chữ ký xác minh không hợp lệ (có dấu hiệu giả mạo).");

        if (!_consumedNonces.TryAdd(proof.Nonce, now))
            return (false, "Phát hiện phát lại yêu cầu (Replay attack bị từ chối: nonce đã sử dụng).");

        return (true, "Xác minh hai bước hợp lệ.");
    }

    private string ComputeSignature(TwoStepProof p)
    {
        var payload = $"{p.ChallengeId}|{p.Nonce}|{p.Operation}|{p.TargetDeviceId}|{p.ApproverIdentity}|{p.WindowsHelloVerified}|{p.AppPasswordVerified}|{p.IssuedUtc:O}|{p.ExpiresUtc:O}";
        using var hmac = new HMACSHA256(_hmacKey);
        return Convert.ToHexString(hmac.ComputeHash(Encoding.UTF8.GetBytes(payload)));
    }
}
