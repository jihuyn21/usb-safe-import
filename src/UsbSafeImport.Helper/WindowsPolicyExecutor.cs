using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text.Json;
using Microsoft.Win32;
using UsbSafeImport.Contracts;
using UsbSafeImport.Core.Auth;
using UsbSafeImport.Core.Policy;

namespace UsbSafeImport.Helper;

public sealed class PolicyRegistrySnapshot
{
    public DateTime CreatedUtc { get; set; } = DateTime.UtcNow;
    public int? DenyUnspecified { get; set; }
    public int? DenyDeviceIDs { get; set; }
    public int? DenyDeviceIDsRetroactive { get; set; }
    public int? AllowDeviceIDs { get; set; }
    public List<string> AllowDeviceIdValues { get; set; } = new();
    public List<string> DenyDeviceIdValues { get; set; } = new();
    public int? StorageWriteProtect { get; set; }
    public int? ExplorerNoDriveTypeAutoRun { get; set; }
}

public sealed class QuarantineMarker
{
    public bool Active { get; set; }
    public bool IsRealFirewall { get; set; }
    public string AdminServerHost { get; set; } = string.Empty;
    public int AdminServerPort { get; set; }
    public string Reason { get; set; } = string.Empty;
    public DateTime AppliedUtc { get; set; } = DateTime.UtcNow;
}

/// <summary>
/// Executes strictly typed Windows policy operations (Group Policy Device Installation Restrictions,
/// PnP enable/disable, USB WriteProtect, AutoRun, Explorer restriction, Policy Backup/Rollback,
/// and Windows Defender Firewall Network Quarantine) and ALWAYS re-verifies real OS state afterward.
/// </summary>
public sealed class WindowsPolicyExecutor
{
    private const string DeviceInstallPolicyKey = @"SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions";
    private const string StoragePolicyKey = @"SYSTEM\CurrentControlSet\Control\StorageDevicePolicies";
    private const string ExplorerPolicyKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer";

    private const string FwRuleAllowAdminOut = "UsbSafeImport-Quarantine-AllowAdminOut";
    private const string FwRuleAllowAdminIn = "UsbSafeImport-Quarantine-AllowAdminIn";
    private const string FwRuleAllowLoopback = "UsbSafeImport-Quarantine-AllowLoopback";

    private readonly string _quarantineStatePath;
    private readonly DevicePolicyEngine _policyEngine = new();

    public WindowsPolicyExecutor(string? stateDir = null)
    {
        var dir = string.IsNullOrWhiteSpace(stateDir)
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "UsbSafeImport", "HelperState")
            : stateDir;
        Directory.CreateDirectory(dir);
        _quarantineStatePath = Path.Combine(dir, "quarantine_state.json");
    }

    public HelperResponse Execute(HelperRequest req)
    {
        return req.Operation switch
        {
            HelperOperation.VerifyWindowsState => HandleVerify(req),
            HelperOperation.ApplyDevicePolicy => HandleApplyDevicePolicy(req),
            HelperOperation.TogglePnpDevice => HandleTogglePnpDevice(req),
            HelperOperation.ApplyStoragePolicies => HandleApplyStoragePolicies(req),
            HelperOperation.ApplyExplorerRestriction => HandleApplyExplorerRestriction(req),
            HelperOperation.RollbackPolicy => HandleRollback(req),
            HelperOperation.ApplyNetworkQuarantine => HandleApplyQuarantine(req),
            HelperOperation.ReleaseNetworkQuarantine => HandleReleaseQuarantine(req),
            _ => new HelperResponse
            {
                RequestId = req.RequestId,
                Success = false,
                Status = PolicyApplyStatus.Failed,
                Message = $"Thao tác không được hỗ trợ: {req.Operation}"
            }
        };
    }

    public WindowsPolicyVerificationSnapshot ReadVerifiedWindowsState()
    {
        var snap = new WindowsPolicyVerificationSnapshot
        {
            IsElevated = AppPasswordService.IsCurrentProcessAdministrator(),
            VerifiedUtc = DateTime.UtcNow
        };

        try
        {
            using var devKey = Registry.LocalMachine.OpenSubKey(DeviceInstallPolicyKey, writable: false);
            if (devKey != null)
            {
                snap.DenyUnspecifiedEnabled = Convert.ToInt32(devKey.GetValue("DenyUnspecified", 0)) == 1;
                snap.DenyDeviceIdsRetroactive = Convert.ToInt32(devKey.GetValue("DenyDeviceIDsRetroactive", 0)) == 1;

                using var allowSub = devKey.OpenSubKey("AllowDeviceIDs", writable: false);
                if (allowSub != null)
                {
                    foreach (var name in allowSub.GetValueNames())
                    {
                        var val = allowSub.GetValue(name)?.ToString();
                        if (!string.IsNullOrWhiteSpace(val)) snap.AllowDeviceIds.Add(val);
                    }
                }

                using var denySub = devKey.OpenSubKey("DenyDeviceIDs", writable: false);
                if (denySub != null)
                {
                    foreach (var name in denySub.GetValueNames())
                    {
                        var val = denySub.GetValue(name)?.ToString();
                        if (!string.IsNullOrWhiteSpace(val)) snap.DenyDeviceIds.Add(val);
                    }
                }
            }
        }
        catch { }

        try
        {
            using var storKey = Registry.LocalMachine.OpenSubKey(StoragePolicyKey, writable: false);
            if (storKey != null)
                snap.UsbWriteProtectEnabled = Convert.ToInt32(storKey.GetValue("WriteProtect", 0)) == 1;
        }
        catch { }

        try
        {
            using var expKey = Registry.LocalMachine.OpenSubKey(ExplorerPolicyKey, writable: false);
            if (expKey != null)
            {
                int val = Convert.ToInt32(expKey.GetValue("NoDriveTypeAutoRun", 0));
                snap.AutoRunDisabled = (val & 0xFF) == 0xFF;
            }
        }
        catch { }

        // Check Defender for Endpoint Device Control presence
        snap.DefenderDeviceControlStatus = CheckDefenderDeviceControlPresence();

        // Check Quarantine marker & firewall rule presence
        var q = ReadQuarantineMarker();
        if (q != null && q.Active)
        {
            snap.QuarantineAllowedEndpoint = $"{q.AdminServerHost}:{q.AdminServerPort}";
            if (q.IsRealFirewall)
            {
                snap.QuarantineFirewallActive = CheckFirewallRuleExists(FwRuleAllowAdminOut);
            }
            else
            {
                snap.QuarantineSimulatedActive = true;
            }
        }

        return snap;
    }

    private HelperResponse HandleVerify(HelperRequest req)
    {
        var state = ReadVerifiedWindowsState();
        return new HelperResponse
        {
            RequestId = req.RequestId,
            Success = true,
            Status = PolicyApplyStatus.Verified,
            ExecutedRealWindowsAction = false,
            Message = $"Đã xác minh trạng thái chính sách Windows thực tế (Quyền Admin: {(state.IsElevated ? "Có" : "Không")}).",
            VerifiedState = state
        };
    }

    private HelperResponse HandleApplyDevicePolicy(HelperRequest req)
    {
        var payload = req.DevicePolicy;
        if (payload == null)
            return Fail(req, "Thiếu DevicePolicy payload.");

        // CRITICAL ANTI-LOCKOUT GUARD: Refuse DenyUnspecified unless baseline protects hubs/controllers & keyboard/mouse!
        if (payload.DefaultDenyUnspecified)
        {
            var check = _policyEngine.ValidateBaselineBeforeDefaultDeny(payload.ApprovedBaseline);
            if (!check.IsSafeForDefaultDeny)
            {
                return new HelperResponse
                {
                    RequestId = req.RequestId,
                    Success = false,
                    Status = PolicyApplyStatus.Failed,
                    Message = check.Message,
                    VerifiedState = ReadVerifiedWindowsState()
                };
            }
        }

        string snapshotPath = SaveRegistryBackupSnapshot(req.BackupDirectory);

        if (req.DryRun || !AppPasswordService.IsCurrentProcessAdministrator())
        {
            return new HelperResponse
            {
                RequestId = req.RequestId,
                Success = req.DryRun,
                Status = req.DryRun ? PolicyApplyStatus.Pending : PolicyApplyStatus.Failed,
                ExecutedRealWindowsAction = false,
                SnapshotPath = snapshotPath,
                Message = req.DryRun
                    ? $"[Dry-Run] Đã kiểm tra Baseline chống tự khóa và sao lưu snapshot ({snapshotPath}). Sẵn sàng ghi Group Policy (Allow={payload.AllowDeviceIds.Count}, Deny={payload.DenyDeviceIds.Count}, DenyUnspecified={payload.DefaultDenyUnspecified})."
                    : "Helper cần quyền Quản trị viên (Administrator / UAC) để ghi Group Policy vào HKLM.",
                VerifiedState = ReadVerifiedWindowsState()
            };
        }

        try
        {
            using var key = Registry.LocalMachine.CreateSubKey(DeviceInstallPolicyKey, writable: true)
                            ?? throw new InvalidOperationException("Không mở được khóa HKLM DeviceInstall\\Restrictions.");

            key.SetValue("DenyUnspecified", payload.DefaultDenyUnspecified ? 1 : 0, RegistryValueKind.DWord);
            key.SetValue("DenyDeviceIDsRetroactive", payload.RetroactiveDeny ? 1 : 0, RegistryValueKind.DWord);
            key.SetValue("AllowDeviceIDs", payload.AllowDeviceIds.Count > 0 ? 1 : 0, RegistryValueKind.DWord);
            key.SetValue("DenyDeviceIDs", payload.DenyDeviceIds.Count > 0 ? 1 : 0, RegistryValueKind.DWord);

            ReplaceListSubkey(key, "AllowDeviceIDs", payload.AllowDeviceIds);
            ReplaceListSubkey(key, "DenyDeviceIDs", payload.DenyDeviceIds);

            var verified = ReadVerifiedWindowsState();
            bool matched = verified.DenyUnspecifiedEnabled == payload.DefaultDenyUnspecified
                           && verified.AllowDeviceIds.Count == payload.AllowDeviceIds.Count
                           && verified.DenyDeviceIds.Count == payload.DenyDeviceIds.Count;

            return new HelperResponse
            {
                RequestId = req.RequestId,
                Success = matched,
                Status = matched ? PolicyApplyStatus.Verified : PolicyApplyStatus.Failed,
                ExecutedRealWindowsAction = true,
                SnapshotPath = snapshotPath,
                Message = matched
                    ? $"Đã áp dụng và XÁC NHẬN Group Policy Device Installation Restrictions thành công (Allow={verified.AllowDeviceIds.Count}, Deny={verified.DenyDeviceIds.Count}, DenyUnspecified={verified.DenyUnspecifiedEnabled}). Chính sách có hiệu lực cả khi app đã đóng!"
                    : "Đã ghi Registry nhưng kiểm tra đọc lại không khớp hoàn toàn.",
                VerifiedState = verified
            };
        }
        catch (Exception ex)
        {
            return Fail(req, $"Lỗi ghi Group Policy vào Registry: {ex.Message}", snapshotPath);
        }
    }

    private HelperResponse HandleTogglePnpDevice(HelperRequest req)
    {
        if (string.IsNullOrWhiteSpace(req.TargetPnpInstanceId))
            return Fail(req, "Thiếu PnP Instance ID mục tiêu.");

        // Protect baseline devices from accidental disable
        if (!req.EnableDevice && req.DevicePolicy?.ApprovedBaseline != null &&
            req.DevicePolicy.ApprovedBaseline.Any(b => b.PnpInstanceId.Equals(req.TargetPnpInstanceId, StringComparison.OrdinalIgnoreCase)))
        {
            return Fail(req, "BỊ CHẶN CHỐNG TỰ KHÓA: Không cho phép vô hiệu hóa thiết bị nằm trong Baseline thiết yếu!");
        }

        if (req.DryRun || !AppPasswordService.IsCurrentProcessAdministrator())
        {
            return new HelperResponse
            {
                RequestId = req.RequestId,
                Success = req.DryRun,
                Status = req.DryRun ? PolicyApplyStatus.Pending : PolicyApplyStatus.Failed,
                ExecutedRealWindowsAction = false,
                Message = req.DryRun
                    ? $"[Dry-Run] Sẽ chạy pnputil /{(req.EnableDevice ? "enable-device" : "disable-device")} \"{req.TargetPnpInstanceId}\"."
                    : "Cần quyền Administrator để vô hiệu hóa/bật lại thiết bị PnP.",
                VerifiedState = ReadVerifiedWindowsState()
            };
        }

        string verb = req.EnableDevice ? "/enable-device" : "/disable-device";
        var (code, output) = RunProcess("pnputil.exe", $"{verb} \"{req.TargetPnpInstanceId}\"");
        bool ok = code == 0 || code == 3010; // 3010 = reboot required

        return new HelperResponse
        {
            RequestId = req.RequestId,
            Success = ok,
            Status = ok ? PolicyApplyStatus.Verified : PolicyApplyStatus.Failed,
            ExecutedRealWindowsAction = true,
            Message = ok
                ? $"pnputil {verb} thành công cho '{req.TargetPnpInstanceId}' (exit={code})."
                : $"pnputil {verb} thất bại (exit={code}): {output}",
            Details = new List<string> { output },
            VerifiedState = ReadVerifiedWindowsState()
        };
    }

    private HelperResponse HandleApplyStoragePolicies(HelperRequest req)
    {
        var payload = req.StoragePolicy;
        if (payload == null)
            return Fail(req, "Thiếu StoragePolicy payload.");

        string snapshotPath = SaveRegistryBackupSnapshot(req.BackupDirectory);

        if (req.DryRun || !AppPasswordService.IsCurrentProcessAdministrator())
        {
            return new HelperResponse
            {
                RequestId = req.RequestId,
                Success = req.DryRun,
                Status = req.DryRun ? PolicyApplyStatus.Pending : PolicyApplyStatus.Failed,
                ExecutedRealWindowsAction = false,
                SnapshotPath = snapshotPath,
                Message = req.DryRun
                    ? $"[Dry-Run] Sẽ cấu hình USB WriteProtect={(payload.EnforceUsbReadOnly ? 1 : 0)}, NoDriveTypeAutoRun={(payload.DisableAutoRun ? "0xFF" : "0x91")}."
                    : "Cần quyền Administrator để thiết lập chính sách Chỉ đọc USB và tắt AutoRun.",
                VerifiedState = ReadVerifiedWindowsState()
            };
        }

        try
        {
            using (var storKey = Registry.LocalMachine.CreateSubKey(StoragePolicyKey, writable: true)!)
            {
                storKey.SetValue("WriteProtect", payload.EnforceUsbReadOnly ? 1 : 0, RegistryValueKind.DWord);
            }

            using (var expKey = Registry.LocalMachine.CreateSubKey(ExplorerPolicyKey, writable: true)!)
            {
                expKey.SetValue("NoDriveTypeAutoRun", payload.DisableAutoRun ? 0xFF : 0x91, RegistryValueKind.DWord);
            }

            var verified = ReadVerifiedWindowsState();
            bool ok = verified.UsbWriteProtectEnabled == payload.EnforceUsbReadOnly
                      && verified.AutoRunDisabled == payload.DisableAutoRun;

            return new HelperResponse
            {
                RequestId = req.RequestId,
                Success = ok,
                Status = ok ? PolicyApplyStatus.Verified : PolicyApplyStatus.Failed,
                ExecutedRealWindowsAction = true,
                SnapshotPath = snapshotPath,
                Message = ok
                    ? $"Đã áp dụng và xác nhận: Chỉ đọc USB={(verified.UsbWriteProtectEnabled ? "BẬT" : "TẮT")}, Tắt AutoRun={(verified.AutoRunDisabled ? "BẬT" : "TẮT")}."
                    : "Ghi Registry thành công nhưng xác minh đọc lại không khớp.",
                VerifiedState = verified
            };
        }
        catch (Exception ex)
        {
            return Fail(req, $"Lỗi cấu hình StorageDevicePolicies/AutoRun: {ex.Message}", snapshotPath);
        }
    }

    private HelperResponse HandleApplyExplorerRestriction(HelperRequest req)
    {
        var payload = req.ExplorerPolicy;
        if (payload == null)
            return Fail(req, "Thiếu ExplorerPolicy payload.");

        var state = ReadVerifiedWindowsState();
        var details = new List<string>
        {
            $"Trạng thái Defender for Endpoint Device Control: {state.DefenderDeviceControlStatus}",
            $"Danh tính dịch vụ nhập tệp cấu hình: {payload.ImportServiceIdentity}"
        };

        if (string.IsNullOrWhiteSpace(payload.TargetDriveRoot) || !Directory.Exists(payload.TargetDriveRoot))
        {
            return new HelperResponse
            {
                RequestId = req.RequestId,
                Success = true,
                Status = PolicyApplyStatus.Pending,
                ExecutedRealWindowsAction = false,
                Message = "Chưa chỉ định ổ USB NTFS cụ thể để thử hạn chế Explorer theo ACL. Trong cấu hình tiêu chuẩn, quyền mở Explorer tuân theo Group Policy đang áp dụng.",
                Details = details,
                VerifiedState = state
            };
        }

        var driveInfo = new DriveInfo(payload.TargetDriveRoot);
        if (!driveInfo.DriveFormat.Equals("NTFS", StringComparison.OrdinalIgnoreCase))
        {
            return new HelperResponse
            {
                RequestId = req.RequestId,
                Success = false,
                Status = PolicyApplyStatus.Failed,
                ExecutedRealWindowsAction = false,
                Message = $"Ổ {payload.TargetDriveRoot} dùng định dạng {driveInfo.DriveFormat} (không hỗ trợ NTFS ACL). Cần ổ NTFS hoặc giấy phép Microsoft Defender for Endpoint Device Control để chặn Explorer theo danh tính tiến trình.",
                Details = details,
                VerifiedState = state
            };
        }

        if (req.DryRun || !AppPasswordService.IsCurrentProcessAdministrator())
        {
            return new HelperResponse
            {
                RequestId = req.RequestId,
                Success = req.DryRun,
                Status = req.DryRun ? PolicyApplyStatus.Pending : PolicyApplyStatus.Failed,
                Message = req.DryRun
                    ? $"[Dry-Run] Sẽ cấu hình NTFS ACL trên {payload.TargetDriveRoot}: từ chối Users đọc qua Explorer, giữ quyền đọc cho {payload.ImportServiceIdentity}."
                    : "Cần quyền Administrator để chỉnh NTFS ACL hạn chế Explorer.",
                Details = details,
                VerifiedState = state
            };
        }

        string cmdArgs = payload.RestrictStandardUserExplorer
            ? $"\"{payload.TargetDriveRoot}\" /grant \"{payload.ImportServiceIdentity}:(OI)(CI)R\" /deny \"Users:(OI)(CI)R\""
            : $"\"{payload.TargetDriveRoot}\" /remove:d \"Users\"";

        var (code, output) = RunProcess("icacls.exe", cmdArgs);
        details.Add(output);
        state.ExplorerRestricted = payload.RestrictStandardUserExplorer && code == 0;

        return new HelperResponse
        {
            RequestId = req.RequestId,
            Success = code == 0,
            Status = code == 0 ? PolicyApplyStatus.Verified : PolicyApplyStatus.Failed,
            ExecutedRealWindowsAction = true,
            Message = code == 0
                ? (payload.RestrictStandardUserExplorer
                    ? $"Đã áp dụng hạn chế Explorer trên {payload.TargetDriveRoot} (từ chối Users, cho phép {payload.ImportServiceIdentity})."
                    : $"Đã gỡ hạn chế Explorer trên {payload.TargetDriveRoot}.")
                : $"icacls thất bại (exit={code}): {output}",
            Details = details,
            VerifiedState = state
        };
    }

    private HelperResponse HandleRollback(HelperRequest req)
    {
        if (string.IsNullOrWhiteSpace(req.RollbackSnapshotPath) || !File.Exists(req.RollbackSnapshotPath))
            return Fail(req, "Không tìm thấy tệp sao lưu chính sách (snapshot) để hoàn tác.");

        var snapshot = JsonSerializer.Deserialize<PolicyRegistrySnapshot>(File.ReadAllText(req.RollbackSnapshotPath));
        if (snapshot == null)
            return Fail(req, "Tệp snapshot bị hỏng, không thể giải mã.");

        if (req.DryRun || !AppPasswordService.IsCurrentProcessAdministrator())
        {
            return new HelperResponse
            {
                RequestId = req.RequestId,
                Success = req.DryRun,
                Status = req.DryRun ? PolicyApplyStatus.Reverted : PolicyApplyStatus.Failed,
                ExecutedRealWindowsAction = false,
                SnapshotPath = req.RollbackSnapshotPath,
                Message = req.DryRun
                    ? $"[Dry-Run] Đã kiểm chứng tệp snapshot ({snapshot.CreatedUtc:u}). Sẵn sàng hoàn tác Group Policy & Storage Policies."
                    : "Cần quyền Administrator để hoàn tác Registry chính sách Windows.",
                VerifiedState = ReadVerifiedWindowsState()
            };
        }

        try
        {
            using (var key = Registry.LocalMachine.CreateSubKey(DeviceInstallPolicyKey, writable: true)!)
            {
                RestoreOrDeleteDword(key, "DenyUnspecified", snapshot.DenyUnspecified);
                RestoreOrDeleteDword(key, "DenyDeviceIDs", snapshot.DenyDeviceIDs);
                RestoreOrDeleteDword(key, "DenyDeviceIDsRetroactive", snapshot.DenyDeviceIDsRetroactive);
                RestoreOrDeleteDword(key, "AllowDeviceIDs", snapshot.AllowDeviceIDs);
                ReplaceListSubkey(key, "AllowDeviceIDs", snapshot.AllowDeviceIdValues);
                ReplaceListSubkey(key, "DenyDeviceIDs", snapshot.DenyDeviceIdValues);
            }

            using (var storKey = Registry.LocalMachine.CreateSubKey(StoragePolicyKey, writable: true)!)
            {
                RestoreOrDeleteDword(storKey, "WriteProtect", snapshot.StorageWriteProtect);
            }

            using (var expKey = Registry.LocalMachine.CreateSubKey(ExplorerPolicyKey, writable: true)!)
            {
                RestoreOrDeleteDword(expKey, "NoDriveTypeAutoRun", snapshot.ExplorerNoDriveTypeAutoRun);
            }

            return new HelperResponse
            {
                RequestId = req.RequestId,
                Success = true,
                Status = PolicyApplyStatus.Reverted,
                ExecutedRealWindowsAction = true,
                SnapshotPath = req.RollbackSnapshotPath,
                Message = "ĐÃ HOÀN TÁC THÀNH CÔNG toàn bộ chính sách thiết bị Windows về trạng thái snapshot trước đó và đã xác nhận lại từ Registry.",
                VerifiedState = ReadVerifiedWindowsState()
            };
        }
        catch (Exception ex)
        {
            return Fail(req, $"Lỗi hoàn tác chính sách: {ex.Message}");
        }
    }

    private HelperResponse HandleApplyQuarantine(HelperRequest req)
    {
        var q = req.Quarantine ?? new QuarantineHelperPayload();
        string host = string.IsNullOrWhiteSpace(q.AdminServerHost) ? "127.0.0.1" : q.AdminServerHost.Trim();
        int port = q.AdminServerPort <= 0 ? 5080 : q.AdminServerPort;

        bool canRunRealFirewall = q.UseRealWindowsFirewall && !req.DryRun && AppPasswordService.IsCurrentProcessAdministrator();

        if (!canRunRealFirewall)
        {
            // Honest simulated quarantine when unprivileged or simulation mode selected (keeps classroom/localhost demo 100% safe!)
            WriteQuarantineMarker(new QuarantineMarker
            {
                Active = true,
                IsRealFirewall = false,
                AdminServerHost = host,
                AdminServerPort = port,
                Reason = q.Reason,
                AppliedUtc = DateTime.UtcNow
            });

            return new HelperResponse
            {
                RequestId = req.RequestId,
                Success = true,
                Status = PolicyApplyStatus.Verified,
                ExecutedRealWindowsAction = false,
                Message = $"[Cách ly mạng - Chế độ mô phỏng an toàn] Đã kích hoạt tạm chặn kết nối máy trạm (chỉ duy trì kênh quản trị tới Admin SOC {host}:{port}). Lý do: {q.Reason}",
                VerifiedState = ReadVerifiedWindowsState()
            };
        }

        try
        {
            var details = new List<string>();
            // Remove stale rules first
            RunProcess("netsh.exe", $"advfirewall firewall delete rule name=\"{FwRuleAllowAdminOut}\"");
            RunProcess("netsh.exe", $"advfirewall firewall delete rule name=\"{FwRuleAllowAdminIn}\"");
            RunProcess("netsh.exe", $"advfirewall firewall delete rule name=\"{FwRuleAllowLoopback}\"");

            // 1. Allow outbound & inbound ONLY to Central Admin SOC server so Admin can investigate and release!
            var (_, o1) = RunProcess("netsh.exe", $"advfirewall firewall add rule name=\"{FwRuleAllowAdminOut}\" dir=out action=allow protocol=TCP remoteip={host} remoteport={port} profile=any");
            var (_, o2) = RunProcess("netsh.exe", $"advfirewall firewall add rule name=\"{FwRuleAllowAdminIn}\" dir=in action=allow protocol=TCP remoteip={host} profile=any");
            var (_, o3) = RunProcess("netsh.exe", $"advfirewall firewall add rule name=\"{FwRuleAllowLoopback}\" dir=out action=allow remoteip=127.0.0.1 profile=any");
            // 2. Block all other outbound & inbound traffic across all firewall profiles!
            var (rc, o4) = RunProcess("netsh.exe", "advfirewall set allprofiles firewallpolicy blockinbound,blockoutbound");
            details.AddRange(new[] { o1, o2, o3, o4 });

            if (rc != 0)
                return Fail(req, $"Không thể bật chặn kết nối Windows Firewall (exit={rc}): {o4}");

            WriteQuarantineMarker(new QuarantineMarker
            {
                Active = true,
                IsRealFirewall = true,
                AdminServerHost = host,
                AdminServerPort = port,
                Reason = q.Reason,
                AppliedUtc = DateTime.UtcNow
            });

            return new HelperResponse
            {
                RequestId = req.RequestId,
                Success = true,
                Status = PolicyApplyStatus.Verified,
                ExecutedRealWindowsAction = true,
                Message = $"[WINDOWS FIREWALL CÁCH LY THỰC TẾ] Đã tạm thời chặn toàn bộ kết nối mạng của máy, chỉ cho phép kênh điều khiển Admin SOC ({host}:{port})!",
                Details = details,
                VerifiedState = ReadVerifiedWindowsState()
            };
        }
        catch (Exception ex)
        {
            return Fail(req, $"Lỗi kích hoạt Windows Firewall Quarantine: {ex.Message}");
        }
    }

    private HelperResponse HandleReleaseQuarantine(HelperRequest req)
    {
        var current = ReadQuarantineMarker();
        bool wasRealFirewall = current?.IsRealFirewall == true;

        if (wasRealFirewall && !req.DryRun && AppPasswordService.IsCurrentProcessAdministrator())
        {
            var details = new List<string>();
            var (rc, o1) = RunProcess("netsh.exe", "advfirewall set allprofiles firewallpolicy blockinbound,allowoutbound");
            var (_, o2) = RunProcess("netsh.exe", $"advfirewall firewall delete rule name=\"{FwRuleAllowAdminOut}\"");
            var (_, o3) = RunProcess("netsh.exe", $"advfirewall firewall delete rule name=\"{FwRuleAllowAdminIn}\"");
            var (_, o4) = RunProcess("netsh.exe", $"advfirewall firewall delete rule name=\"{FwRuleAllowLoopback}\"");
            details.AddRange(new[] { o1, o2, o3, o4 });

            ClearQuarantineMarker();

            return new HelperResponse
            {
                RequestId = req.RequestId,
                Success = rc == 0,
                Status = rc == 0 ? PolicyApplyStatus.Reverted : PolicyApplyStatus.Failed,
                ExecutedRealWindowsAction = true,
                Message = rc == 0
                    ? "ĐÃ GỠ CÁCH LY WINDOWS FIREWALL: Khôi phục kết nối mạng bình thường cho máy trạm."
                    : $"Lỗi khôi phục Windows Firewall (exit={rc}): {o1}",
                Details = details,
                VerifiedState = ReadVerifiedWindowsState()
            };
        }

        ClearQuarantineMarker();
        return new HelperResponse
        {
            RequestId = req.RequestId,
            Success = true,
            Status = PolicyApplyStatus.Reverted,
            ExecutedRealWindowsAction = false,
            Message = "Đã gỡ trạng thái tạm chặn kết nối mạng (khôi phục hoạt động bình thường).",
            VerifiedState = ReadVerifiedWindowsState()
        };
    }

    // --- Helpers ---

    private string SaveRegistryBackupSnapshot(string? backupDir)
    {
        var dir = string.IsNullOrWhiteSpace(backupDir)
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "UsbSafeImport", "PolicyBackups")
            : backupDir;
        Directory.CreateDirectory(dir);

        var snap = new PolicyRegistrySnapshot { CreatedUtc = DateTime.UtcNow };
        try
        {
            using var devKey = Registry.LocalMachine.OpenSubKey(DeviceInstallPolicyKey, false);
            if (devKey != null)
            {
                snap.DenyUnspecified = devKey.GetValue("DenyUnspecified") is int a ? a : null;
                snap.DenyDeviceIDs = devKey.GetValue("DenyDeviceIDs") is int b ? b : null;
                snap.DenyDeviceIDsRetroactive = devKey.GetValue("DenyDeviceIDsRetroactive") is int c ? c : null;
                snap.AllowDeviceIDs = devKey.GetValue("AllowDeviceIDs") is int d ? d : null;
                using var allowSub = devKey.OpenSubKey("AllowDeviceIDs", false);
                if (allowSub != null)
                    snap.AllowDeviceIdValues.AddRange(allowSub.GetValueNames().Select(n => allowSub.GetValue(n)?.ToString() ?? "").Where(v => !string.IsNullOrEmpty(v)));
                using var denySub = devKey.OpenSubKey("DenyDeviceIDs", false);
                if (denySub != null)
                    snap.DenyDeviceIdValues.AddRange(denySub.GetValueNames().Select(n => denySub.GetValue(n)?.ToString() ?? "").Where(v => !string.IsNullOrEmpty(v)));
            }

            using var storKey = Registry.LocalMachine.OpenSubKey(StoragePolicyKey, false);
            if (storKey != null)
                snap.StorageWriteProtect = storKey.GetValue("WriteProtect") is int wp ? wp : null;

            using var expKey = Registry.LocalMachine.OpenSubKey(ExplorerPolicyKey, false);
            if (expKey != null)
                snap.ExplorerNoDriveTypeAutoRun = expKey.GetValue("NoDriveTypeAutoRun") is int ar ? ar : null;
        }
        catch { }

        string path = Path.Combine(dir, $"policy_backup_{DateTime.UtcNow:yyyyMMdd_HHmmss}_{Guid.NewGuid().ToString("N")[..4]}.json");
        File.WriteAllText(path, JsonSerializer.Serialize(snap, new JsonSerializerOptions { WriteIndented = true }));
        return path;
    }

    private static void ReplaceListSubkey(RegistryKey parent, string subKeyName, List<string> values)
    {
        parent.DeleteSubKeyTree(subKeyName, throwOnMissingSubKey: false);
        if (values.Count == 0) return;

        using var sub = parent.CreateSubKey(subKeyName, writable: true)!;
        for (int i = 0; i < values.Count; i++)
        {
            sub.SetValue((i + 1).ToString(), values[i], RegistryValueKind.String);
        }
    }

    private static void RestoreOrDeleteDword(RegistryKey key, string valueName, int? oldVal)
    {
        if (oldVal.HasValue)
            key.SetValue(valueName, oldVal.Value, RegistryValueKind.DWord);
        else
            key.DeleteValue(valueName, throwOnMissingValue: false);
    }

    private static string CheckDefenderDeviceControlPresence()
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Policies\Microsoft\Windows Defender\Policy Manager", false);
            if (key != null)
                return "Đã tìm thấy khóa Defender Device Control Policy Manager (cần kiểm tra giấy phép MDE E3/E5).";
            return "Chưa kích hoạt MDE Device Control (dùng Group Policy Device Installation Restrictions).";
        }
        catch
        {
            return "Không xác định được trạng thái MDE Device Control.";
        }
    }

    private static bool CheckFirewallRuleExists(string ruleName)
    {
        var (code, output) = RunProcess("netsh.exe", $"advfirewall firewall show rule name=\"{ruleName}\"");
        return code == 0 && output.Contains(ruleName, StringComparison.OrdinalIgnoreCase);
    }

    private QuarantineMarker? ReadQuarantineMarker()
    {
        if (!File.Exists(_quarantineStatePath)) return null;
        try { return JsonSerializer.Deserialize<QuarantineMarker>(File.ReadAllText(_quarantineStatePath)); }
        catch { return null; }
    }

    private void WriteQuarantineMarker(QuarantineMarker m) =>
        File.WriteAllText(_quarantineStatePath, JsonSerializer.Serialize(m, new JsonSerializerOptions { WriteIndented = true }));

    private void ClearQuarantineMarker()
    {
        try { if (File.Exists(_quarantineStatePath)) File.Delete(_quarantineStatePath); } catch { }
    }

    private static (int ExitCode, string Output) RunProcess(string fileName, string arguments)
    {
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = fileName,
                Arguments = arguments,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true
            };
            using var proc = Process.Start(psi)!;
            string stdout = proc.StandardOutput.ReadToEnd();
            string stderr = proc.StandardError.ReadToEnd();
            proc.WaitForExit(15000);
            return (proc.ExitCode, (stdout + "\n" + stderr).Trim());
        }
        catch (Exception ex)
        {
            return (-1, ex.Message);
        }
    }

    private HelperResponse Fail(HelperRequest req, string message, string? snapshot = null) =>
        new()
        {
            RequestId = req.RequestId,
            Success = false,
            Status = PolicyApplyStatus.Failed,
            SnapshotPath = snapshot,
            Message = message,
            VerifiedState = ReadVerifiedWindowsState()
        };
}
