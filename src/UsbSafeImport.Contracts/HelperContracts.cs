using System;
using System.Collections.Generic;

namespace UsbSafeImport.Contracts;

public enum HelperOperation
{
    VerifyWindowsState = 0,
    ApplyDevicePolicy = 1,
    TogglePnpDevice = 2,
    ApplyStoragePolicies = 3,
    ApplyExplorerRestriction = 4,
    RollbackPolicy = 5,
    ApplyNetworkQuarantine = 6,
    ReleaseNetworkQuarantine = 7
}

public sealed class TwoStepProof
{
    public string ChallengeId { get; set; } = string.Empty;
    public string Nonce { get; set; } = string.Empty;
    public string Operation { get; set; } = string.Empty;
    public string TargetDeviceId { get; set; } = string.Empty;
    public string ApproverIdentity { get; set; } = string.Empty;
    public bool WindowsHelloVerified { get; set; }
    public string WindowsHelloStatus { get; set; } = string.Empty;
    public bool AppPasswordVerified { get; set; }
    public DateTime IssuedUtc { get; set; }
    public DateTime ExpiresUtc { get; set; }
    public string Signature { get; set; } = string.Empty;
}

public sealed class DevicePolicyHelperPayload
{
    public bool DefaultDenyUnspecified { get; set; }
    public bool RetroactiveDeny { get; set; } = true;
    public List<string> AllowDeviceIds { get; set; } = new();
    public List<string> DenyDeviceIds { get; set; } = new();
    public List<BaselineDeviceEntry> ApprovedBaseline { get; set; } = new();
}

public sealed class StoragePolicyHelperPayload
{
    public bool EnforceUsbReadOnly { get; set; }
    public bool DisableAutoRun { get; set; }
}

public sealed class ExplorerRestrictionHelperPayload
{
    public bool RestrictStandardUserExplorer { get; set; }
    public string TargetDriveRoot { get; set; } = string.Empty;
    public string ImportServiceIdentity { get; set; } = "NT AUTHORITY\\SYSTEM";
}

public sealed class QuarantineHelperPayload
{
    public string AdminServerHost { get; set; } = "127.0.0.1";
    public int AdminServerPort { get; set; } = 5080;
    public string Reason { get; set; } = string.Empty;
    public bool UseRealWindowsFirewall { get; set; } = false;
}

public sealed class HelperRequest
{
    public string RequestId { get; set; } = Guid.NewGuid().ToString("N");
    public HelperOperation Operation { get; set; }
    public bool DryRun { get; set; }
    public TwoStepProof? Proof { get; set; }
    public string? TargetPnpInstanceId { get; set; }
    public bool EnableDevice { get; set; }
    public DevicePolicyHelperPayload? DevicePolicy { get; set; }
    public StoragePolicyHelperPayload? StoragePolicy { get; set; }
    public ExplorerRestrictionHelperPayload? ExplorerPolicy { get; set; }
    public QuarantineHelperPayload? Quarantine { get; set; }
    public string? RollbackSnapshotPath { get; set; }
    public string? BackupDirectory { get; set; }
}

public sealed class WindowsPolicyVerificationSnapshot
{
    public bool IsElevated { get; set; }
    public bool DenyUnspecifiedEnabled { get; set; }
    public bool DenyDeviceIdsRetroactive { get; set; }
    public List<string> AllowDeviceIds { get; set; } = new();
    public List<string> DenyDeviceIds { get; set; } = new();
    public bool UsbWriteProtectEnabled { get; set; }
    public bool AutoRunDisabled { get; set; }
    public bool ExplorerRestricted { get; set; }
    public string DefenderDeviceControlStatus { get; set; } = "Chưa kiểm tra";
    public bool QuarantineFirewallActive { get; set; }
    public bool QuarantineSimulatedActive { get; set; }
    public string QuarantineAllowedEndpoint { get; set; } = string.Empty;
    public DateTime VerifiedUtc { get; set; } = DateTime.UtcNow;
}

public sealed class HelperResponse
{
    public string RequestId { get; set; } = string.Empty;
    public bool Success { get; set; }
    public PolicyApplyStatus Status { get; set; }
    public bool ExecutedRealWindowsAction { get; set; }
    public string Message { get; set; } = string.Empty;
    public string? SnapshotPath { get; set; }
    public WindowsPolicyVerificationSnapshot? VerifiedState { get; set; }
    public List<string> Details { get; set; } = new();
    public DateTime TimestampUtc { get; set; } = DateTime.UtcNow;
}
