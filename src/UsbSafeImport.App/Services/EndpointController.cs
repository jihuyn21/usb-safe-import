using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Management;
using System.Threading;
using System.Threading.Tasks;
using UsbSafeImport.Contracts;
using UsbSafeImport.Core.Audit;
using UsbSafeImport.Core.Auth;
using UsbSafeImport.Core.Central;
using UsbSafeImport.Core.Devices;
using UsbSafeImport.Core.Helper;
using UsbSafeImport.Core.Policy;
using UsbSafeImport.Core.Processes;
using UsbSafeImport.Core.Sandbox;

namespace UsbSafeImport.App.Services;

public sealed class EndpointController : IDisposable
{
    public string AppDataDir { get; }
    public string SessionsRootDir { get; }
    public string PolicyBackupsDir { get; }

    public AuditStore AuditStore { get; }
    public WindowsDeviceDiscoveryProvider DeviceDiscovery { get; }
    public DevicePolicyEngine PolicyEngine { get; }
    public AppPasswordService PasswordService { get; }
    public WindowsHelloVerifier WindowsHello { get; }
    public TwoStepChallengeBroker ChallengeBroker { get; }
    public JobObjectWorkerRunner WorkerRunner { get; }
    public WindowsSandboxService SandboxService { get; }
    public HelperClient HelperClient { get; }
    public EndpointSocAgent SocAgent { get; }

    public GlobalSecurityConfig Config { get; private set; }
    public WindowsPolicyVerificationSnapshot? LastVerifiedWindowsState { get; private set; }
    public QuarantineState CurrentQuarantineState { get; private set; } = QuarantineState.None;
    public string QuarantineReason { get; private set; } = string.Empty;
    public string? LastSnapshotPath { get; private set; }
    public bool IsSocConnected => SocAgent.IsConnected;

    private readonly HashSet<string> _alertedDeviceHashes = new(StringComparer.OrdinalIgnoreCase);
    private readonly CancellationTokenSource _bgCts = new();
    private ManagementEventWatcher? _usbPlugWatcher;

    public event Action? StateChanged;
    public event Action<string, bool>? NotificationRaised; // (message, isAlert)

    public EndpointController()
    {
        AppDataDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "UsbSafeImport");
        SessionsRootDir = Path.Combine(AppDataDir, "Sessions");
        PolicyBackupsDir = Path.Combine(AppDataDir, "PolicyBackups");
        Directory.CreateDirectory(AppDataDir);
        Directory.CreateDirectory(SessionsRootDir);
        Directory.CreateDirectory(PolicyBackupsDir);

        AuditStore = new AuditStore(Path.Combine(AppDataDir, "audit.db"));
        DeviceDiscovery = new WindowsDeviceDiscoveryProvider();
        PolicyEngine = new DevicePolicyEngine();
        PasswordService = new AppPasswordService();
        WindowsHello = new WindowsHelloVerifier();
        ChallengeBroker = new TwoStepChallengeBroker();
        WorkerRunner = new JobObjectWorkerRunner();
        SandboxService = new WindowsSandboxService();
        HelperClient = new HelperClient();

        Config = AuditStore.GetSecurityConfig();
        SocAgent = new EndpointSocAgent(Config.AdminServerUrl);

        // Initialize default admin app password on first launch (PBKDF2-SHA256 salted)
        if (AuditStore.GetAppPasswordCredential() == null)
        {
            var defaultCred = PasswordService.CreateCredential("Admin@123456");
            AuditStore.SaveAppPasswordCredential(defaultCred);
            AuditStore.AppendAuditEvent("AUTH_INIT", "System", "", new { note = "Khởi tạo mật khẩu ứng dụng mặc định (PBKDF2-SHA256 có salt)." });
        }

        // Seed initial baseline if empty
        if (AuditStore.GetBaselineDevices().Count == 0)
        {
            var discovered = DeviceDiscovery.DiscoverEssentialBaselineDevices("InitialAutoBaseline");
            if (discovered.Count > 0)
            {
                AuditStore.SaveBaselineDevices(discovered);
                AuditStore.AppendAuditEvent("BASELINE_INIT", "System", "", new { count = discovered.Count });
            }
        }

        StartUsbWmiWatcher();
        _ = Task.Run(() => BackgroundSocLoopAsync(_bgCts.Token));
    }

    public void SaveConfig(GlobalSecurityConfig newConfig)
    {
        Config = newConfig;
        AuditStore.SaveSecurityConfig(newConfig);
        SocAgent.UpdateServerUrl(newConfig.AdminServerUrl);
        AuditStore.AppendAuditEvent("CONFIG_UPDATED", Environment.UserName, "", new
        {
            newConfig.DefaultDenyUnknownWindows,
            newConfig.StrictRejectUnapprovedComposite,
            newConfig.EnforceUsbReadOnly,
            newConfig.DisableAutoRun,
            newConfig.AutoQuarantineOnUnknownUsb,
            newConfig.UseRealFirewallQuarantine,
            newConfig.AdminServerUrl,
            newConfig.EnableDefender,
            newConfig.EnableVirusTotal
        });
        StateChanged?.Invoke();
    }

    public async Task RefreshWindowsVerifiedStateAsync()
    {
        var resp = await HelperClient.SendAsync(new HelperRequest
        {
            Operation = HelperOperation.VerifyWindowsState,
            DryRun = false
        });
        if (resp.VerifiedState != null)
        {
            LastVerifiedWindowsState = resp.VerifiedState;
            if (resp.VerifiedState.QuarantineFirewallActive)
                CurrentQuarantineState = QuarantineState.ActiveFirewall;
            else if (resp.VerifiedState.QuarantineSimulatedActive)
                CurrentQuarantineState = QuarantineState.ActiveSimulated;
            else if (CurrentQuarantineState is QuarantineState.ActiveFirewall or QuarantineState.ActiveSimulated)
                CurrentQuarantineState = QuarantineState.None;
        }
        StateChanged?.Invoke();
    }

    public List<(UsbDeviceInfo Device, PolicyEvaluationResult Eval)> ScanDevicesAndEvaluate(bool triggerAlertsForUnknown = true)
    {
        var devices = DeviceDiscovery.DiscoverUsbStorageAndCompositeDevices();
        var policies = AuditStore.GetAllDevicePolicies();
        var baseline = AuditStore.GetBaselineDevices();

        var results = new List<(UsbDeviceInfo, PolicyEvaluationResult)>();
        foreach (var dev in devices)
        {
            var eval = PolicyEngine.EvaluateDevice(dev, policies, baseline, Config, LastVerifiedWindowsState);
            results.Add((dev, eval));

            if (triggerAlertsForUnknown && eval.ShouldTriggerUnknownUsbAlert && _alertedDeviceHashes.Add(dev.DeviceHash))
            {
                _ = Task.Run(() => HandleUnknownUsbDetectedAsync(dev, eval));
            }
        }

        return results;
    }

    public async Task HandleUnknownUsbDetectedAsync(UsbDeviceInfo device, PolicyEvaluationResult eval)
    {
        AuditStore.AppendAuditEvent("UNKNOWN_USB_DETECTED", Environment.UserName, device.DeviceHash, new
        {
            device.FriendlyName,
            device.Vid,
            device.Pid,
            device.SerialNumber,
            device.PnpInstanceId,
            device.IsComposite,
            eval.IntendedAction,
            eval.Reason
        });

        NotificationRaised?.Invoke(
            $"🚨 PHÁT HIỆN USB LẠ: '{device.FriendlyName}' ({device.DisplayId})! Đang gửi cảnh báo về hệ thống Admin SOC và kích hoạt tạm chặn kết nối...",
            true);

        var alert = new UsbAlertEvent
        {
            EndpointId = Config.EndpointId,
            MachineName = Environment.MachineName,
            UserName = $"{Environment.UserDomainName}\\{Environment.UserName}",
            IpAddress = EndpointSocAgent.GetLocalIpAddress(),
            Device = device,
            LocalActionTaken = $"{eval.IntendedAction} ({eval.Reason})",
            RequestAutoQuarantine = Config.AutoQuarantineOnUnknownUsb,
            TimestampUtc = DateTime.UtcNow
        };

        var resp = await SocAgent.ReportUnknownUsbAlertAsync(alert);
        if (resp != null && resp.ImmediateCommands.Count > 0)
        {
            foreach (var cmd in resp.ImmediateCommands)
            {
                await ExecuteRemoteCommandAsync(cmd);
            }
        }
        else if (Config.AutoQuarantineOnUnknownUsb)
        {
            // Even if SOC server is temporarily unreachable, enforce local temporary quarantine protection!
            await ApplyLocalQuarantineAsync(
                $"Tự động tạm chặn kết nối cục bộ do phát hiện USB lạ '{device.FriendlyName}' (chờ Admin SOC làm rõ).",
                requestElevation: Config.UseRealFirewallQuarantine);
        }

        StateChanged?.Invoke();
    }

    public async Task<HelperResponse> ApplyLocalQuarantineAsync(string reason, string? adminHost = null, int? adminPort = null, bool requestElevation = false)
    {
        var uri = TryParseServerUri(Config.AdminServerUrl);
        string host = adminHost ?? uri.Host;
        int port = adminPort ?? uri.Port;

        var resp = await HelperClient.SendAsync(new HelperRequest
        {
            Operation = HelperOperation.ApplyNetworkQuarantine,
            DryRun = false,
            Quarantine = new QuarantineHelperPayload
            {
                AdminServerHost = host,
                AdminServerPort = port,
                Reason = reason,
                UseRealWindowsFirewall = Config.UseRealFirewallQuarantine
            }
        }, requestElevationIfNeeded: requestElevation);

        if (resp.Success)
        {
            CurrentQuarantineState = resp.ExecutedRealWindowsAction
                ? QuarantineState.ActiveFirewall
                : QuarantineState.ActiveSimulated;
            QuarantineReason = reason;
            LastVerifiedWindowsState = resp.VerifiedState ?? LastVerifiedWindowsState;

            AuditStore.AppendAuditEvent("HOST_QUARANTINED", "SOC/Helper", "", new
            {
                CurrentQuarantineState,
                resp.ExecutedRealWindowsAction,
                reason,
                allowedAdmin = $"{host}:{port}"
            });

            NotificationRaised?.Invoke($"🔒 ĐÃ TẠM CHẶN KẾT NỐI MẠNG CỦA MÁY: {resp.Message}", true);
        }

        StateChanged?.Invoke();
        return resp;
    }

    public async Task<HelperResponse> ReleaseLocalQuarantineAsync(string reason, bool requestElevation = false)
    {
        var resp = await HelperClient.SendAsync(new HelperRequest
        {
            Operation = HelperOperation.ReleaseNetworkQuarantine,
            DryRun = false
        }, requestElevationIfNeeded: requestElevation);

        if (resp.Success)
        {
            CurrentQuarantineState = QuarantineState.None;
            QuarantineReason = string.Empty;
            LastVerifiedWindowsState = resp.VerifiedState ?? LastVerifiedWindowsState;

            AuditStore.AppendAuditEvent("HOST_QUARANTINE_RELEASED", "SOC/Admin", "", new
            {
                reason,
                resp.Message
            });

            NotificationRaised?.Invoke($"🔓 ĐÃ GỠ TẠM CHẶN KẾT NỐI MẠNG: {reason}", false);
        }

        StateChanged?.Invoke();
        return resp;
    }

    public async Task ExecuteRemoteCommandAsync(RemoteCommand cmd)
    {
        bool success = false;
        string message = string.Empty;

        try
        {
            switch (cmd.Type)
            {
                case RemoteCommandType.QuarantineHost:
                {
                    var resp = await ApplyLocalQuarantineAsync(
                        cmd.Reason, cmd.AdminServerHost, cmd.AdminServerPort,
                        requestElevation: Config.UseRealFirewallQuarantine);
                    success = resp.Success;
                    message = resp.Message;
                    break;
                }
                case RemoteCommandType.ReleaseQuarantine:
                {
                    var resp = await ReleaseLocalQuarantineAsync(cmd.Reason, requestElevation: CurrentQuarantineState == QuarantineState.ActiveFirewall);
                    success = resp.Success;
                    message = resp.Message;
                    break;
                }
                case RemoteCommandType.ApproveDevice:
                {
                    if (!string.IsNullOrWhiteSpace(cmd.DeviceHash))
                    {
                        var dev = DeviceDiscovery.DiscoverUsbStorageAndCompositeDevices()
                            .FirstOrDefault(d => d.DeviceHash.Equals(cmd.DeviceHash, StringComparison.OrdinalIgnoreCase));

                        var rec = new DevicePolicyRecord
                        {
                            DeviceHash = cmd.DeviceHash,
                            PnpInstanceId = cmd.PnpInstanceId ?? dev?.PnpInstanceId ?? string.Empty,
                            FriendlyName = dev?.FriendlyName ?? "Approved USB (Remote SOC)",
                            Vid = dev?.Vid ?? string.Empty,
                            Pid = dev?.Pid ?? string.Empty,
                            SerialHint = dev?.SerialNumber ?? string.Empty,
                            HasStableIdentity = dev?.HasStableIdentity ?? true,
                            TrustState = (dev?.HasStableIdentity ?? true) ? DeviceTrustState.Remembered : DeviceTrustState.ApprovedOnce,
                            IntendedAction = DevicePolicyAction.Allow,
                            WindowsVerifiedStatus = PolicyApplyStatus.Pending,
                            WindowsVerificationDetail = $"Phê duyệt từ xa bởi {cmd.IssuedBy}: {cmd.Reason}",
                            UpdatedUtc = DateTime.UtcNow,
                            UpdatedBy = cmd.IssuedBy
                        };

                        if (rec.HasStableIdentity)
                            AuditStore.UpsertDevicePolicy(rec);
                        else
                            PolicyEngine.GrantSessionApproval(rec.DeviceHash);

                        AuditStore.AppendAuditEvent("SOC_REMOTE_APPROVE_DEVICE", cmd.IssuedBy, rec.DeviceHash, new { cmd.CommandId, cmd.Reason });
                        success = true;
                        message = $"Đã phê duyệt USB '{rec.FriendlyName}' (Allow). Tệp nhập từ USB vẫn bắt buộc qua kiểm tra CDR & WSB.";
                        NotificationRaised?.Invoke($"✅ Admin SOC đã DUYỆT thiết bị USB: {rec.FriendlyName}", false);
                    }
                    break;
                }
                case RemoteCommandType.RejectDevice:
                case RemoteCommandType.BlockDevice:
                {
                    if (!string.IsNullOrWhiteSpace(cmd.DeviceHash))
                    {
                        var dev = DeviceDiscovery.DiscoverUsbStorageAndCompositeDevices()
                            .FirstOrDefault(d => d.DeviceHash.Equals(cmd.DeviceHash, StringComparison.OrdinalIgnoreCase));
                        var action = cmd.Type == RemoteCommandType.RejectDevice ? DevicePolicyAction.Reject : DevicePolicyAction.Block;

                        var rec = new DevicePolicyRecord
                        {
                            DeviceHash = cmd.DeviceHash,
                            PnpInstanceId = cmd.PnpInstanceId ?? dev?.PnpInstanceId ?? string.Empty,
                            FriendlyName = dev?.FriendlyName ?? "Rejected USB (Remote SOC)",
                            Vid = dev?.Vid ?? string.Empty,
                            Pid = dev?.Pid ?? string.Empty,
                            SerialHint = dev?.SerialNumber ?? string.Empty,
                            HasStableIdentity = dev?.HasStableIdentity ?? true,
                            TrustState = DeviceTrustState.Unknown,
                            IntendedAction = action,
                            WindowsVerifiedStatus = PolicyApplyStatus.Pending,
                            WindowsVerificationDetail = $"Khóa từ xa bởi {cmd.IssuedBy}: {cmd.Reason}",
                            UpdatedUtc = DateTime.UtcNow,
                            UpdatedBy = cmd.IssuedBy
                        };

                        AuditStore.UpsertDevicePolicy(rec);
                        PolicyEngine.RevokeSessionApproval(rec.DeviceHash);

                        if (action == DevicePolicyAction.Reject && !string.IsNullOrWhiteSpace(rec.PnpInstanceId) && dev?.IsSimulated != true)
                        {
                            var hResp = await HelperClient.SendAsync(new HelperRequest
                            {
                                Operation = HelperOperation.TogglePnpDevice,
                                TargetPnpInstanceId = rec.PnpInstanceId,
                                EnableDevice = false,
                                DryRun = !AppPasswordService.IsCurrentProcessAdministrator()
                            });
                            rec.WindowsVerifiedStatus = hResp.Status;
                            rec.WindowsVerificationDetail = hResp.Message;
                            AuditStore.UpsertDevicePolicy(rec);
                        }

                        AuditStore.AppendAuditEvent("SOC_REMOTE_REJECT_DEVICE", cmd.IssuedBy, rec.DeviceHash, new { action, cmd.CommandId, cmd.Reason });
                        success = true;
                        message = $"Đã áp dụng {action} cho USB '{rec.FriendlyName}'.";
                        NotificationRaised?.Invoke($"⛔ Admin SOC đã KHÓA CỨNG ({action}) thiết bị USB: {rec.FriendlyName}", true);
                    }
                    break;
                }
                case RemoteCommandType.CollectDiagnostics:
                {
                    await RefreshWindowsVerifiedStateAsync();
                    success = true;
                    message = $"Đã thu thập chẩn đoán ({DeviceDiscovery.DiscoverUsbStorageAndCompositeDevices().Count} USB đang gắn, AdminElevated={LastVerifiedWindowsState?.IsElevated}).";
                    break;
                }
            }
        }
        catch (Exception ex)
        {
            success = false;
            message = $"Lỗi thực thi lệnh từ xa: {ex.Message}";
        }

        await SocAgent.AcknowledgeCommandAsync(new CommandAckRequest
        {
            CommandId = cmd.CommandId,
            EndpointId = Config.EndpointId,
            Success = success,
            QuarantineState = CurrentQuarantineState,
            Message = message,
            VerifiedWindowsState = LastVerifiedWindowsState
        });

        StateChanged?.Invoke();
    }

    public void InjectSimulatedUnknownUsb()
    {
        var rnd = Random.Shared.Next(1000, 9999);
        var dev = new UsbDeviceInfo
        {
            Vid = "0951",
            Pid = "1666",
            SerialNumber = $"UNK{rnd}LAB",
            PnpInstanceId = $@"USB\VID_0951&PID_1666\UNK{rnd}LAB",
            FriendlyName = $"USB Lạ Chưa Duyệt #{rnd} (Composite Storage+HID)",
            Description = "Simulated Untrusted USB Flash + HID Interface",
            DeviceClass = "DiskDrive",
            DriveLetters = new List<string> { "Z:\\" },
            IsStorage = true,
            IsHid = true,
            IsComposite = true,
            IsSimulated = true,
            Children = new List<UsbDeviceNode>
            {
                new() { PnpInstanceId = $@"USB\VID_0951&PID_1666&MI_00\UNK{rnd}LAB", FriendlyName = "USB Mass Storage Interface", DeviceClass = "USB", IsStorage = true, Status = "Simulated" },
                new() { PnpInstanceId = $@"HID\VID_0951&PID_1666&MI_01\UNK{rnd}LAB", FriendlyName = "USB HID Keyboard Interface (Nguy cơ BadUSB!)", DeviceClass = "HIDClass", IsHid = true, Status = "Simulated" }
            }
        };
        DeviceDiscovery.AddSimulatedDevice(dev);
        ScanDevicesAndEvaluate(triggerAlertsForUnknown: true);
        StateChanged?.Invoke();
    }

    public UsbDeviceInfo MountSimulatedApprovedSampleUsb(string sampleFolderPath)
    {
        Directory.CreateDirectory(sampleFolderPath);
        var dev = new UsbDeviceInfo
        {
            Vid = "0781",
            Pid = "5583",
            SerialNumber = "SAFE2026DEMO01",
            PnpInstanceId = @"USB\VID_0781&PID_5583\SAFE2026DEMO01",
            FriendlyName = "SanDisk Ultra (USB Mẫu Đã Duyệt - Demo)",
            Description = "Simulated Approved USB pointing to SampleFiles",
            DeviceClass = "DiskDrive",
            DriveLetters = new List<string> { sampleFolderPath },
            IsStorage = true,
            IsComposite = false,
            IsSimulated = true
        };
        DeviceIdentityService.PopulateIdentity(dev);
        DeviceDiscovery.AddSimulatedDevice(dev);

        AuditStore.UpsertDevicePolicy(new DevicePolicyRecord
        {
            DeviceHash = dev.DeviceHash,
            PnpInstanceId = dev.PnpInstanceId,
            FriendlyName = dev.FriendlyName,
            Vid = dev.Vid,
            Pid = dev.Pid,
            SerialHint = dev.SerialNumber,
            HasStableIdentity = true,
            TrustState = DeviceTrustState.Remembered,
            IntendedAction = DevicePolicyAction.Allow,
            WindowsVerifiedStatus = PolicyApplyStatus.Verified,
            WindowsVerificationDetail = "USB mẫu đã duyệt để demo kiểm thử luồng tệp CDR & WSB",
            UpdatedUtc = DateTime.UtcNow,
            UpdatedBy = Environment.UserName
        });

        AuditStore.AppendAuditEvent("DEMO_APPROVED_USB_MOUNTED", Environment.UserName, dev.DeviceHash, new { sampleFolderPath });
        StateChanged?.Invoke();
        return dev;
    }

    public async Task ResetDemoDataAsync(bool clearRememberedDevices = true, bool alsoResetSocServer = false)
    {
        // Release active quarantine safely before clearing
        if (CurrentQuarantineState is QuarantineState.ActiveSimulated or QuarantineState.ActiveFirewall)
        {
            await ReleaseLocalQuarantineAsync("Reset dữ liệu demo cục bộ.", requestElevation: CurrentQuarantineState == QuarantineState.ActiveFirewall);
        }

        DeviceDiscovery.ClearSimulatedDevices();
        PolicyEngine.ClearSessionApprovals();
        _alertedDeviceHashes.Clear();

        AuditStore.ResetOperationalData(Environment.UserName, clearRememberedDevices);

        // Clean temporary reconstructed output folders from demo sessions
        try
        {
            if (Directory.Exists(SessionsRootDir))
            {
                foreach (var dir in Directory.GetDirectories(SessionsRootDir))
                {
                    try { Directory.Delete(dir, recursive: true); } catch { }
                }
            }
        }
        catch { }

        if (alsoResetSocServer)
        {
            try
            {
                using var http = new System.Net.Http.HttpClient { Timeout = TimeSpan.FromSeconds(4) };
                await http.PostAsync($"{Config.AdminServerUrl.TrimEnd('/')}/api/admin/reset-data", null);
            }
            catch { }
        }

        NotificationRaised?.Invoke("🧹 Đã xóa sạch dữ liệu demo (giữ nguyên mật khẩu ứng dụng và Baseline chống tự khóa).", false);
        StateChanged?.Invoke();
    }

    private async Task BackgroundSocLoopAsync(CancellationToken ct)
    {
        await RefreshWindowsVerifiedStateAsync();

        while (!ct.IsCancellationRequested)
        {
            try
            {
                var devices = DeviceDiscovery.DiscoverUsbStorageAndCompositeDevices();
                var hb = new EndpointHeartbeatRequest
                {
                    EndpointId = Config.EndpointId,
                    MachineName = Environment.MachineName,
                    UserName = $"{Environment.UserDomainName}\\{Environment.UserName}",
                    IpAddress = EndpointSocAgent.GetLocalIpAddress(),
                    OsVersion = Environment.OSVersion.VersionString,
                    AppVersion = "1.0.0",
                    QuarantineState = CurrentQuarantineState,
                    QuarantineReason = QuarantineReason,
                    AppliedPolicySummary = $"DenyUnknown={Config.DefaultDenyUnknownWindows}, ReadOnly={Config.EnforceUsbReadOnly}, AutoRunOff={Config.DisableAutoRun}",
                    ConnectedDevices = devices
                };

                await SocAgent.SendHeartbeatAsync(hb, ct);

                if (SocAgent.IsConnected)
                {
                    var pending = await SocAgent.PollPendingCommandsAsync(Config.EndpointId, ct);
                    foreach (var cmd in pending)
                    {
                        await ExecuteRemoteCommandAsync(cmd);
                    }
                }

                StateChanged?.Invoke();
            }
            catch
            {
                // Keep looping smoothly when server offline
            }

            try { await Task.Delay(3000, ct); } catch { break; }
        }
    }

    private void StartUsbWmiWatcher()
    {
        try
        {
            var query = new WqlEventQuery("SELECT * FROM Win32_VolumeChangeEvent WHERE EventType = 2 OR EventType = 3");
            _usbPlugWatcher = new ManagementEventWatcher(query);
            _usbPlugWatcher.EventArrived += (_, _) =>
            {
                try
                {
                    ScanDevicesAndEvaluate(triggerAlertsForUnknown: true);
                    StateChanged?.Invoke();
                }
                catch { }
            };
            _usbPlugWatcher.Start();
        }
        catch
        {
            // WMI watcher may fail in restricted sandboxes; manual refresh still works
        }
    }

    private static (string Host, int Port) TryParseServerUri(string url)
    {
        if (Uri.TryCreate(url, UriKind.Absolute, out var u))
            return (u.Host == "localhost" ? "127.0.0.1" : u.Host, u.Port);
        return ("127.0.0.1", 5080);
    }

    public void Dispose()
    {
        _bgCts.Cancel();
        try { _usbPlugWatcher?.Stop(); _usbPlugWatcher?.Dispose(); } catch { }
        SocAgent.Dispose();
        AuditStore.Dispose();
    }
}
