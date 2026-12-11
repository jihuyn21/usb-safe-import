using System;
using System.Collections.Generic;

namespace UsbSafeImport.Contracts;

public enum DeviceTrustState
{
    Unknown = 0,
    ApprovedOnce = 1,
    Remembered = 2
}

public enum DevicePolicyAction
{
    Allow = 0,
    Block = 1,
    Reject = 2
}

public enum PolicyApplyStatus
{
    NotApplied = 0,
    Pending = 1,
    Verified = 2,
    Failed = 3,
    Reverted = 4
}

public sealed class UsbDeviceNode
{
    public string PnpInstanceId { get; set; } = string.Empty;
    public string FriendlyName { get; set; } = string.Empty;
    public string DeviceClass { get; set; } = string.Empty;
    public string ClassGuid { get; set; } = string.Empty;
    public string Status { get; set; } = string.Empty;
    public bool IsHid { get; set; }
    public bool IsStorage { get; set; }
    public bool IsHubOrController { get; set; }
    public List<UsbDeviceNode> Children { get; set; } = new();
}

public sealed class UsbDeviceInfo
{
    public string Vid { get; set; } = string.Empty;
    public string Pid { get; set; } = string.Empty;
    public string SerialNumber { get; set; } = string.Empty;
    public bool HasStableIdentity { get; set; }
    public string DeviceHash { get; set; } = string.Empty;
    public string PnpInstanceId { get; set; } = string.Empty;
    public string DeviceClass { get; set; } = string.Empty;
    public string ClassGuid { get; set; } = string.Empty;
    public string FriendlyName { get; set; } = string.Empty;
    public string Description { get; set; } = string.Empty;
    public List<string> DriveLetters { get; set; } = new();
    public bool IsStorage { get; set; }
    public bool IsHid { get; set; }
    public bool IsComposite { get; set; }
    public bool IsBaselineEssential { get; set; }
    public bool IsSimulated { get; set; }
    public string ParentPnpId { get; set; } = string.Empty;
    public List<UsbDeviceNode> Children { get; set; } = new();
    public DateTime DetectedUtc { get; set; } = DateTime.UtcNow;

    public string PrimaryDrive => DriveLetters.Count > 0 ? DriveLetters[0] : string.Empty;
    public string DisplayId => $"VID_{Vid}&PID_{Pid}" + (string.IsNullOrWhiteSpace(SerialNumber) ? " (No Serial)" : $" ({SerialNumber})");
}

public sealed class DevicePolicyRecord
{
    public string DeviceHash { get; set; } = string.Empty;
    public string PnpInstanceId { get; set; } = string.Empty;
    public string FriendlyName { get; set; } = string.Empty;
    public string Vid { get; set; } = string.Empty;
    public string Pid { get; set; } = string.Empty;
    public string SerialHint { get; set; } = string.Empty;
    public bool HasStableIdentity { get; set; }
    public DeviceTrustState TrustState { get; set; } = DeviceTrustState.Unknown;
    public DevicePolicyAction IntendedAction { get; set; } = DevicePolicyAction.Block;
    public PolicyApplyStatus WindowsVerifiedStatus { get; set; } = PolicyApplyStatus.NotApplied;
    public string WindowsVerificationDetail { get; set; } = string.Empty;
    public DateTime UpdatedUtc { get; set; } = DateTime.UtcNow;
    public string UpdatedBy { get; set; } = string.Empty;
}

public sealed class BaselineDeviceEntry
{
    public string PnpInstanceId { get; set; } = string.Empty;
    public string HardwareId { get; set; } = string.Empty;
    public string DeviceClass { get; set; } = string.Empty;
    public string FriendlyName { get; set; } = string.Empty;
    public string Category { get; set; } = string.Empty; // HostController, Hub, Keyboard, Mouse, Input
    public string ApprovedBy { get; set; } = string.Empty;
    public DateTime ApprovedUtc { get; set; } = DateTime.UtcNow;
}

public sealed class GlobalSecurityConfig
{
    public bool DefaultDenyUnknownWindows { get; set; } = false;
    public bool StrictRejectUnapprovedComposite { get; set; } = true;
    public bool EnforceUsbReadOnly { get; set; } = false;
    public bool DisableAutoRun { get; set; } = true;
    public bool RestrictExplorerWithServiceIdentity { get; set; } = false;
    public bool AutoQuarantineOnUnknownUsb { get; set; } = true;
    public bool UseRealFirewallQuarantine { get; set; } = false; // default safe simulation until Admin opts into real netsh firewall rules
    public string AdminServerUrl { get; set; } = "http://localhost:5080";
    public string EndpointId { get; set; } = Environment.MachineName;
    public bool EnableDefender { get; set; } = true;
    public bool EnableVirusTotal { get; set; } = false;
    public string VirusTotalApiKey { get; set; } = string.Empty;
    public long MaxFileSizeBytes { get; set; } = 25 * 1024 * 1024; // 25 MB
    public int MaxPdfPages { get; set; } = 25;
    public int MaxImageDimension { get; set; } = 8192;
    public int WorkerTimeoutSeconds { get; set; } = 60;
}
