using System;
using System.IO;
using System.Linq;
using Microsoft.Data.Sqlite;
using UsbSafeImport.AdminServer.Services;
using UsbSafeImport.Contracts;
using Xunit;

namespace UsbSafeImport.Tests;

public sealed class CentralSocIncidentTests : IDisposable
{
    private readonly string _tempDir;

    public CentralSocIncidentTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "UsbSafeImport_SocTests_" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(_tempDir);
    }

    [Fact]
    public void UnknownUsbAlert_CreatesAlert_AutoQuarantinesHost_SupportsInvestigation_AndReleasesAfterResolution()
    {
        var hub = new SocEventHub();
        using var store = new SocStore(Path.Combine(_tempDir, "soc.db"), hub, "127.0.0.1", 5080);

        // 1. Endpoint reports an unknown USB plugged into an internal PC
        var alertResp = store.HandleUnknownUsbAlert(new UsbAlertEvent
        {
            EndpointId = "PC-FINANCE-07",
            MachineName = "PC-FINANCE-07",
            UserName = "CORP\\tran.thi.b",
            IpAddress = "10.10.2.45",
            LocalActionTaken = "Block",
            RequestAutoQuarantine = true,
            Device = new UsbDeviceInfo
            {
                Vid = "0951",
                Pid = "1666",
                SerialNumber = "STRANGE9876",
                DeviceHash = "HASH_UNKNOWN_USB_01",
                PnpInstanceId = @"USB\VID_0951&PID_1666\STRANGE9876",
                FriendlyName = "Unknown Kingston USB",
                IsStorage = true,
                IsComposite = true
            }
        });

        Assert.NotNull(alertResp.Incident);
        Assert.Equal(IncidentStatus.Quarantined, alertResp.Incident.Status);
        Assert.Single(alertResp.ImmediateCommands);
        Assert.Equal(RemoteCommandType.QuarantineHost, alertResp.ImmediateCommands[0].Type);

        // 2. Endpoint acknowledges executing QuarantineHost (temporary network isolation active)
        var qCmd = alertResp.ImmediateCommands[0];
        var ack1 = store.AcknowledgeCommand(new CommandAckRequest
        {
            CommandId = qCmd.CommandId,
            EndpointId = "PC-FINANCE-07",
            Success = true,
            QuarantineState = QuarantineState.ActiveFirewall,
            Message = "Đã tạm chặn toàn bộ kết nối trừ kênh Admin SOC."
        });
        Assert.Equal("Completed", ack1!.Status);
        Assert.Equal(QuarantineState.ActiveFirewall, store.GetAllEndpoints().Single().QuarantineState);

        // 3. Admin starts investigation & logs findings
        var inv = store.StartInvestigation(alertResp.Incident.IncidentId, "Admin Tuan", "Đang gọi kiểm tra người dùng phòng tài chính.");
        Assert.Equal(IncidentStatus.Investigating, inv!.Status);
        var noted = store.AddNote(inv.IncidentId, "Admin Tuan", "Xác nhận USB cá nhân mang từ ngoài vào — yêu cầu khóa cứng.");
        Assert.True(noted!.Notes.Count >= 4);

        // 4. Admin resolves incident: Reject device permanently + Release network quarantine!
        var (resolved, cmds) = store.ResolveIncident(
            inv.IncidentId,
            approveDevice: false,
            releaseQuarantine: true,
            adminName: "Admin Tuan",
            summary: "USB trái phép — khóa cứng ở cấp Windows và mở lại mạng sau khi rút USB.");

        Assert.Equal(IncidentStatus.ResolvedRejected, resolved!.Status);
        Assert.Equal(2, cmds.Count);
        Assert.Contains(cmds, c => c.Type == RemoteCommandType.RejectDevice);
        Assert.Contains(cmds, c => c.Type == RemoteCommandType.ReleaseQuarantine);

        // 5. Endpoint polls pending commands and ACKs ReleaseQuarantine
        var pending = store.GetPendingCommands("PC-FINANCE-07");
        Assert.Equal(2, pending.Count);

        var relCmd = pending.Single(c => c.Type == RemoteCommandType.ReleaseQuarantine);
        store.AcknowledgeCommand(new CommandAckRequest
        {
            CommandId = relCmd.CommandId,
            EndpointId = "PC-FINANCE-07",
            Success = true,
            QuarantineState = QuarantineState.None,
            Message = "Đã khôi phục kết nối mạng bình thường."
        });

        Assert.Equal(QuarantineState.None, store.GetAllEndpoints().Single().QuarantineState);
    }

    [Fact]
    public void DeleteAndResetAllData_ClearsIncidentsEndpointsAndCommandsCleanly()
    {
        var hub = new SocEventHub();
        using var store = new SocStore(Path.Combine(_tempDir, "soc_reset.db"), hub);

        var r1 = SocWebServerHost.CreateDemoAlert(store);
        var r2 = SocWebServerHost.CreateDemoAlert(store);
        Assert.Equal(2, store.GetAllIncidents().Count);

        Assert.True(store.DeleteIncident(r1.Incident.IncidentId));
        Assert.Single(store.GetAllIncidents());

        store.ResetAllData();
        Assert.Empty(store.GetAllIncidents());
        Assert.Empty(store.GetAllEndpoints());
        Assert.Empty(store.GetAllCommands());
    }

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        try { if (Directory.Exists(_tempDir)) Directory.Delete(_tempDir, true); } catch { }
    }
}
