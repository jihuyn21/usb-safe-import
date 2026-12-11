using System;
using System.Collections.Generic;

namespace UsbSafeImport.Contracts;

public enum IncidentStatus
{
    New = 0,
    Quarantined = 1,
    Investigating = 2,
    ResolvedApproved = 3,
    ResolvedRejected = 4
}

public enum QuarantineState
{
    None = 0,
    ActiveSimulated = 1,
    ActiveFirewall = 2,
    Releasing = 3,
    Failed = 4
}

public enum RemoteCommandType
{
    QuarantineHost = 0,
    ReleaseQuarantine = 1,
    ApproveDevice = 2,
    RejectDevice = 3,
    BlockDevice = 4,
    CollectDiagnostics = 5
}

public sealed class EndpointInfo
{
    public string EndpointId { get; set; } = string.Empty;
    public string MachineName { get; set; } = string.Empty;
    public string UserName { get; set; } = string.Empty;
    public string IpAddress { get; set; } = string.Empty;
    public string OsVersion { get; set; } = string.Empty;
    public string AppVersion { get; set; } = "1.0.0";
    public bool IsOnline { get; set; }
    public DateTime LastHeartbeatUtc { get; set; } = DateTime.UtcNow;
    public QuarantineState QuarantineState { get; set; } = QuarantineState.None;
    public string QuarantineReason { get; set; } = string.Empty;
    public string? ActiveIncidentId { get; set; }
    public string AppliedPolicySummary { get; set; } = string.Empty;
    public List<UsbDeviceInfo> ConnectedDevices { get; set; } = new();
}

public sealed class UsbAlertEvent
{
    public string EndpointId { get; set; } = string.Empty;
    public string MachineName { get; set; } = string.Empty;
    public string UserName { get; set; } = string.Empty;
    public string IpAddress { get; set; } = string.Empty;
    public UsbDeviceInfo Device { get; set; } = new();
    public string LocalActionTaken { get; set; } = "Block";
    public bool RequestAutoQuarantine { get; set; } = true;
    public DateTime TimestampUtc { get; set; } = DateTime.UtcNow;
}

public sealed class InvestigationNote
{
    public string NoteId { get; set; } = Guid.NewGuid().ToString("N")[..10];
    public string Author { get; set; } = "SOC Admin";
    public string Content { get; set; } = string.Empty;
    public DateTime TimestampUtc { get; set; } = DateTime.UtcNow;
}

public sealed class IncidentRecord
{
    public string IncidentId { get; set; } = string.Empty;
    public string EndpointId { get; set; } = string.Empty;
    public string MachineName { get; set; } = string.Empty;
    public string UserName { get; set; } = string.Empty;
    public string IpAddress { get; set; } = string.Empty;
    public UsbDeviceInfo Device { get; set; } = new();
    public IncidentStatus Status { get; set; } = IncidentStatus.New;
    public QuarantineState QuarantineState { get; set; } = QuarantineState.None;
    public string LocalActionTaken { get; set; } = string.Empty;
    public DateTime CreatedUtc { get; set; } = DateTime.UtcNow;
    public DateTime UpdatedUtc { get; set; } = DateTime.UtcNow;
    public string AssignedAdmin { get; set; } = string.Empty;
    public string ResolutionSummary { get; set; } = string.Empty;
    public List<InvestigationNote> Notes { get; set; } = new();
}

public sealed class RemoteCommand
{
    public string CommandId { get; set; } = Guid.NewGuid().ToString("N")[..12];
    public string EndpointId { get; set; } = string.Empty;
    public string? IncidentId { get; set; }
    public RemoteCommandType Type { get; set; }
    public string? DeviceHash { get; set; }
    public string? PnpInstanceId { get; set; }
    public string IssuedBy { get; set; } = "SOC Admin";
    public string Reason { get; set; } = string.Empty;
    public string AdminServerHost { get; set; } = "127.0.0.1";
    public int AdminServerPort { get; set; } = 5080;
    public DateTime IssuedUtc { get; set; } = DateTime.UtcNow;
    public string Status { get; set; } = "Pending"; // Pending, Completed, Failed
    public string AckMessage { get; set; } = string.Empty;
    public DateTime? AckUtc { get; set; }
}

public sealed class CommandAckRequest
{
    public string CommandId { get; set; } = string.Empty;
    public string EndpointId { get; set; } = string.Empty;
    public bool Success { get; set; }
    public QuarantineState QuarantineState { get; set; }
    public string Message { get; set; } = string.Empty;
    public WindowsPolicyVerificationSnapshot? VerifiedWindowsState { get; set; }
}

public sealed class EndpointHeartbeatRequest
{
    public string EndpointId { get; set; } = string.Empty;
    public string MachineName { get; set; } = string.Empty;
    public string UserName { get; set; } = string.Empty;
    public string IpAddress { get; set; } = string.Empty;
    public string OsVersion { get; set; } = string.Empty;
    public string AppVersion { get; set; } = "1.0.0";
    public QuarantineState QuarantineState { get; set; }
    public string QuarantineReason { get; set; } = string.Empty;
    public string AppliedPolicySummary { get; set; } = string.Empty;
    public List<UsbDeviceInfo> ConnectedDevices { get; set; } = new();
}

public sealed class IncidentAlertResponse
{
    public IncidentRecord Incident { get; set; } = new();
    public List<RemoteCommand> ImmediateCommands { get; set; } = new();
}
