using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using UsbSafeImport.Contracts;
using UsbSafeImport.Core.Devices;

namespace UsbSafeImport.Core.Policy;

public sealed class PolicyEvaluationResult
{
    public DeviceTrustState TrustState { get; set; }
    public DevicePolicyAction IntendedAction { get; set; }
    public PolicyApplyStatus WindowsVerifiedStatus { get; set; }
    public bool CanImportFiles { get; set; }
    public bool ShouldTriggerUnknownUsbAlert { get; set; }
    public string Reason { get; set; } = string.Empty;
    public List<string> Warnings { get; set; } = new();
}

public sealed class BaselineValidationResult
{
    public bool IsSafeForDefaultDeny { get; set; }
    public bool HasHostControllerOrHub { get; set; }
    public bool HasKeyboardOrInput { get; set; }
    public int ProtectedCount { get; set; }
    public string Message { get; set; } = string.Empty;
}

public sealed class DevicePolicyEngine
{
    private readonly HashSet<string> _sessionApprovedHashes = new(StringComparer.OrdinalIgnoreCase);

    public void GrantSessionApproval(string deviceHash)
    {
        if (!string.IsNullOrWhiteSpace(deviceHash))
            _sessionApprovedHashes.Add(deviceHash);
    }

    public void RevokeSessionApproval(string deviceHash)
    {
        if (!string.IsNullOrWhiteSpace(deviceHash))
            _sessionApprovedHashes.Remove(deviceHash);
    }

    public bool HasSessionApproval(string deviceHash) => _sessionApprovedHashes.Contains(deviceHash);

    public void ClearSessionApprovals() => _sessionApprovedHashes.Clear();

    public BaselineValidationResult ValidateBaselineBeforeDefaultDeny(IEnumerable<BaselineDeviceEntry> baseline)
    {
        var list = baseline.ToList();
        bool hasHubOrCtrl = list.Any(b =>
            b.Category.Equals("HostController", StringComparison.OrdinalIgnoreCase) ||
            b.Category.Equals("Hub", StringComparison.OrdinalIgnoreCase));

        bool hasInput = list.Any(b =>
            b.Category.Equals("Keyboard", StringComparison.OrdinalIgnoreCase) ||
            b.Category.Equals("Mouse", StringComparison.OrdinalIgnoreCase) ||
            b.Category.Equals("Input", StringComparison.OrdinalIgnoreCase));

        bool safe = list.Count > 0 && hasHubOrCtrl && hasInput;
        var msg = safe
            ? $"Baseline hợp lệ ({list.Count} thiết bị thiết yếu: Hub/Controller và thiết bị nhập liệu đã được bảo vệ chống tự khóa)."
            : "KHÔNG AN TOÀN để bật mặc định từ chối (DenyUnspecified): Baseline bắt buộc phải có ít nhất Hub/Host Controller và thiết bị nhập liệu (Bàn phím/Chuột) đã được quản trị viên duyệt!";

        return new BaselineValidationResult
        {
            IsSafeForDefaultDeny = safe,
            HasHostControllerOrHub = hasHubOrCtrl,
            HasKeyboardOrInput = hasInput,
            ProtectedCount = list.Count,
            Message = msg
        };
    }

    public PolicyEvaluationResult EvaluateDevice(
        UsbDeviceInfo device,
        IReadOnlyDictionary<string, DevicePolicyRecord> storedPolicies,
        IReadOnlyCollection<BaselineDeviceEntry> baseline,
        GlobalSecurityConfig config,
        WindowsPolicyVerificationSnapshot? verifiedWindowsState = null)
    {
        DeviceIdentityService.PopulateIdentity(device);

        var result = new PolicyEvaluationResult();

        // Check baseline essential first
        if (baseline.Any(b => b.PnpInstanceId.Equals(device.PnpInstanceId, StringComparison.OrdinalIgnoreCase)))
        {
            result.TrustState = DeviceTrustState.Remembered;
            result.IntendedAction = DevicePolicyAction.Allow;
            result.CanImportFiles = device.IsStorage;
            result.WindowsVerifiedStatus = PolicyApplyStatus.Verified;
            result.Reason = "Thiết bị thuộc Baseline thiết yếu đã được quản trị viên duyệt.";
            return result;
        }

        storedPolicies.TryGetValue(device.DeviceHash, out var record);
        bool hasOneTimeApproval = _sessionApprovedHashes.Contains(device.DeviceHash);

        // Strict composite rejection when unapproved
        if (device.IsComposite && config.StrictRejectUnapprovedComposite)
        {
            bool explicitlyApproved = (record != null && record.IntendedAction == DevicePolicyAction.Allow && record.TrustState == DeviceTrustState.Remembered)
                                      || hasOneTimeApproval;
            if (!explicitlyApproved)
            {
                result.TrustState = DeviceTrustState.Unknown;
                result.IntendedAction = DevicePolicyAction.Reject;
                result.CanImportFiles = false;
                result.ShouldTriggerUnknownUsbAlert = true;
                result.WindowsVerifiedStatus = record?.WindowsVerifiedStatus ?? PolicyApplyStatus.NotApplied;
                result.Reason = "Thiết bị tổng hợp (Composite: Lưu trữ + HID) chưa được duyệt bị từ chối theo cấu hình nghiêm ngặt.";
                result.Warnings.Add("Cảnh báo BadUSB/HID: Thiết bị khai báo đồng thời giao diện lưu trữ và giao diện nhập liệu HID.");
                return result;
            }
        }

        // Unstable identity: NEVER permanently remembered; always requires per-session confirmation
        if (!device.HasStableIdentity)
        {
            result.Warnings.Add("USB thiếu định danh ổn định (thiếu VID/PID hoặc Serial hợp lệ) — bắt buộc xác nhận từng phiên, không thể ghi nhớ vĩnh viễn.");
            if (hasOneTimeApproval)
            {
                result.TrustState = DeviceTrustState.ApprovedOnce;
                result.IntendedAction = DevicePolicyAction.Allow;
                result.CanImportFiles = true;
                result.WindowsVerifiedStatus = PolicyApplyStatus.NotApplied;
                result.Reason = "USB thiếu serial ổn định đã được duyệt nhập một lần trong phiên hiện tại (tệp vẫn phải qua kiểm tra và tái tạo).";
                return result;
            }

            result.TrustState = DeviceTrustState.Unknown;
            result.IntendedAction = DevicePolicyAction.Block;
            result.CanImportFiles = false;
            result.ShouldTriggerUnknownUsbAlert = true;
            result.WindowsVerifiedStatus = PolicyApplyStatus.NotApplied;
            result.Reason = "USB lạ thiếu định danh ổn định — mặc định Block trong ứng dụng cho đến khi được xác nhận.";
            return result;
        }

        // Known policy record
        if (record != null)
        {
            result.TrustState = record.TrustState;
            result.IntendedAction = record.IntendedAction;
            result.WindowsVerifiedStatus = ResolveVerifiedStatus(device, record, verifiedWindowsState);

            if (record.IntendedAction == DevicePolicyAction.Reject)
            {
                result.CanImportFiles = false;
                result.Reason = "Thiết bị đang bị Reject ở cấp Windows (từ chối cài đặt / vô hiệu hóa PnP).";
                return result;
            }

            if (record.IntendedAction == DevicePolicyAction.Block)
            {
                result.CanImportFiles = false;
                result.Reason = "Thiết bị đang ở trạng thái Block (từ chối nhập trong ứng dụng).";
                return result;
            }

            if (record.IntendedAction == DevicePolicyAction.Allow && (record.TrustState == DeviceTrustState.Remembered || hasOneTimeApproval))
            {
                result.CanImportFiles = true;
                result.Reason = "USB đã được duyệt (Allow). Mọi tệp nhập từ USB vẫn bắt buộc qua kiểm tra nhiều engine, tái tạo CDR và mở trong WSB.";
                return result;
            }
        }

        // Session one-time approval for stable unknown device
        if (hasOneTimeApproval)
        {
            result.TrustState = DeviceTrustState.ApprovedOnce;
            result.IntendedAction = DevicePolicyAction.Allow;
            result.CanImportFiles = true;
            result.WindowsVerifiedStatus = PolicyApplyStatus.NotApplied;
            result.Reason = "USB được duyệt nhập một lần trong phiên này.";
            return result;
        }

        // Default: Unknown device -> Block in app + trigger SOC Unknown USB alert!
        result.TrustState = DeviceTrustState.Unknown;
        result.IntendedAction = DevicePolicyAction.Block;
        result.CanImportFiles = false;
        result.ShouldTriggerUnknownUsbAlert = true;
        result.WindowsVerifiedStatus = ResolveVerifiedStatus(device, null, verifiedWindowsState);
        result.Reason = "USB lạ chưa được ghi nhớ — mặc định Block trong ứng dụng và gửi cảnh báo về hệ thống Admin SOC.";
        return result;
    }

    private static PolicyApplyStatus ResolveVerifiedStatus(
        UsbDeviceInfo device,
        DevicePolicyRecord? record,
        WindowsPolicyVerificationSnapshot? verifiedWindowsState)
    {
        if (verifiedWindowsState == null)
            return record?.WindowsVerifiedStatus ?? PolicyApplyStatus.NotApplied;

        var hwId = DeviceIdentityService.ExtractHardwareId(device);

        if (record?.IntendedAction == DevicePolicyAction.Reject)
        {
            bool deniedInOs = verifiedWindowsState.DenyDeviceIds.Any(id =>
                id.Equals(hwId, StringComparison.OrdinalIgnoreCase) ||
                id.Equals(device.PnpInstanceId, StringComparison.OrdinalIgnoreCase));

            if (deniedInOs || verifiedWindowsState.DenyUnspecifiedEnabled)
                return PolicyApplyStatus.Verified;

            return record.WindowsVerifiedStatus;
        }

        if (record?.IntendedAction == DevicePolicyAction.Allow)
        {
            bool allowedInOs = !verifiedWindowsState.DenyUnspecifiedEnabled ||
                               verifiedWindowsState.AllowDeviceIds.Any(id =>
                                   id.Equals(hwId, StringComparison.OrdinalIgnoreCase) ||
                                   id.Equals(device.PnpInstanceId, StringComparison.OrdinalIgnoreCase));
            return allowedInOs ? PolicyApplyStatus.Verified : PolicyApplyStatus.Pending;
        }

        return record?.WindowsVerifiedStatus ?? PolicyApplyStatus.NotApplied;
    }

    public DevicePolicyHelperPayload BuildWindowsPolicyPayload(
        IEnumerable<DevicePolicyRecord> policies,
        IEnumerable<BaselineDeviceEntry> baseline,
        GlobalSecurityConfig config)
    {
        var baselineList = baseline.ToList();
        var allowIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var denyIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        // Always include essential baseline hardware/instance IDs in allowlist!
        foreach (var b in baselineList)
        {
            if (!string.IsNullOrWhiteSpace(b.HardwareId))
                allowIds.Add(b.HardwareId);
            if (!string.IsNullOrWhiteSpace(b.PnpInstanceId))
                allowIds.Add(b.PnpInstanceId);
        }

        foreach (var p in policies)
        {
            var id = !string.IsNullOrWhiteSpace(p.Vid) && !string.IsNullOrWhiteSpace(p.Pid)
                ? $"USB\\VID_{p.Vid}&PID_{p.Pid}"
                : p.PnpInstanceId;

            if (string.IsNullOrWhiteSpace(id)) continue;

            if (p.IntendedAction == DevicePolicyAction.Allow && p.TrustState == DeviceTrustState.Remembered && p.HasStableIdentity)
            {
                allowIds.Add(id);
                if (!string.IsNullOrWhiteSpace(p.PnpInstanceId))
                    allowIds.Add(p.PnpInstanceId);
            }
            else if (p.IntendedAction == DevicePolicyAction.Reject)
            {
                denyIds.Add(id);
                if (!string.IsNullOrWhiteSpace(p.PnpInstanceId))
                    denyIds.Add(p.PnpInstanceId);
            }
        }

        return new DevicePolicyHelperPayload
        {
            DefaultDenyUnspecified = config.DefaultDenyUnknownWindows,
            RetroactiveDeny = true,
            AllowDeviceIds = allowIds.OrderBy(x => x).ToList(),
            DenyDeviceIds = denyIds.OrderBy(x => x).ToList(),
            ApprovedBaseline = baselineList
        };
    }

    public string BuildPolicyPreviewSummary(DevicePolicyHelperPayload payload, GlobalSecurityConfig config)
    {
        var sb = new StringBuilder();
        sb.AppendLine("=== XEM TRƯỚC THAY ĐỔI CHÍNH SÁCH WINDOWS (GROUP POLICY) ===");
        sb.AppendLine($"• Mặc định từ chối thiết bị chưa duyệt (DenyUnspecified): {(payload.DefaultDenyUnspecified ? "BẬT (1)" : "TẮT (0)")}");
        sb.AppendLine($"• Áp dụng hồi tố với thiết bị từng cài (DenyDeviceIDsRetroactive): {(payload.RetroactiveDeny ? "BẬT (1)" : "TẮT (0)")}");
        sb.AppendLine($"• Số thiết bị Baseline chống tự khóa được bảo vệ: {payload.ApprovedBaseline.Count}");
        sb.AppendLine($"• Tổng số ID trong danh sách cho phép (AllowDeviceIDs): {payload.AllowDeviceIds.Count}");
        sb.AppendLine($"• Tổng số ID trong danh sách từ chối (DenyDeviceIDs): {payload.DenyDeviceIds.Count}");
        sb.AppendLine($"• Chế độ chỉ đọc USB (StorageDevicePolicies\\WriteProtect): {(config.EnforceUsbReadOnly ? "BẬT (Chỉ đọc)" : "TẮT")}");
        sb.AppendLine($"• Tắt AutoRun (Explorer\\NoDriveTypeAutoRun = 0xFF): {(config.DisableAutoRun ? "BẬT" : "TẮT")}");
        sb.AppendLine($"• Từ chối thiết bị tổng hợp (Composite) chưa duyệt: {(config.StrictRejectUnapprovedComposite ? "BẬT (Nghiêm ngặt)" : "TẮT")}");
        return sb.ToString();
    }
}
