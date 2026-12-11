using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading.Channels;
using Microsoft.Data.Sqlite;
using UsbSafeImport.Contracts;

namespace UsbSafeImport.AdminServer.Services;

public sealed class SocEventHub
{
    private readonly ConcurrentDictionary<Guid, Channel<string>> _subscribers = new();

    public (Guid Id, ChannelReader<string> Reader) Subscribe()
    {
        var id = Guid.NewGuid();
        var channel = Channel.CreateBounded<string>(new BoundedChannelOptions(100)
        {
            FullMode = BoundedChannelFullMode.DropOldest
        });
        _subscribers[id] = channel;
        return (id, channel.Reader);
    }

    public void Unsubscribe(Guid id)
    {
        if (_subscribers.TryRemove(id, out var ch))
            ch.Writer.TryComplete();
    }

    public event Action<string, object>? OnEventBroadcast;

    public void Broadcast(string eventType, object data)
    {
        try { OnEventBroadcast?.Invoke(eventType, data); } catch { }
        string json = JsonSerializer.Serialize(new { type = eventType, timestampUtc = DateTime.UtcNow, data });
        foreach (var kv in _subscribers)
        {
            kv.Value.Writer.TryWrite(json);
        }
    }
}

public sealed class SocStore : IDisposable
{
    private readonly string _connectionString;
    private readonly SocEventHub _hub;
    private readonly object _lock = new();
    private readonly string _serverHost;
    private readonly int _serverPort;

    public SocStore(string dbPath, SocEventHub hub, string serverHost = "127.0.0.1", int serverPort = 5080)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(dbPath))!);
        _connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = Path.GetFullPath(dbPath),
            Mode = SqliteOpenMode.ReadWriteCreate
        }.ToString();
        _hub = hub;
        _serverHost = serverHost;
        _serverPort = serverPort;
        InitializeSchema();
    }

    private SqliteConnection OpenConn()
    {
        var c = new SqliteConnection(_connectionString);
        c.Open();
        return c;
    }

    private void InitializeSchema()
    {
        lock (_lock)
        {
            using var conn = OpenConn();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = """
                CREATE TABLE IF NOT EXISTS Endpoints (
                    EndpointId TEXT PRIMARY KEY,
                    DataJson TEXT NOT NULL,
                    LastHeartbeatUtc TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS Incidents (
                    IncidentId TEXT PRIMARY KEY,
                    EndpointId TEXT NOT NULL,
                    Status INTEGER NOT NULL,
                    CreatedUtc TEXT NOT NULL,
                    UpdatedUtc TEXT NOT NULL,
                    DataJson TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS RemoteCommands (
                    CommandId TEXT PRIMARY KEY,
                    EndpointId TEXT NOT NULL,
                    Status TEXT NOT NULL,
                    IssuedUtc TEXT NOT NULL,
                    DataJson TEXT NOT NULL
                );
                """;
            cmd.ExecuteNonQuery();
        }
    }

    public EndpointInfo UpsertHeartbeat(EndpointHeartbeatRequest hb)
    {
        EndpointInfo ep;
        lock (_lock)
        {
            ep = GetEndpointInternal(hb.EndpointId) ?? new EndpointInfo { EndpointId = hb.EndpointId };
            ep.MachineName = string.IsNullOrWhiteSpace(hb.MachineName) ? hb.EndpointId : hb.MachineName;
            ep.UserName = hb.UserName;
            ep.IpAddress = hb.IpAddress;
            ep.OsVersion = hb.OsVersion;
            ep.AppVersion = hb.AppVersion;
            ep.IsOnline = true;
            ep.LastHeartbeatUtc = DateTime.UtcNow;
            ep.QuarantineState = hb.QuarantineState;
            if (!string.IsNullOrWhiteSpace(hb.QuarantineReason))
                ep.QuarantineReason = hb.QuarantineReason;
            ep.AppliedPolicySummary = hb.AppliedPolicySummary;
            ep.ConnectedDevices = hb.ConnectedDevices ?? new List<UsbDeviceInfo>();

            SaveEndpointInternal(ep);
        }

        _hub.Broadcast("endpoint_updated", ep);
        return ep;
    }

    public IncidentAlertResponse HandleUnknownUsbAlert(UsbAlertEvent alert)
    {
        IncidentRecord incident;
        var immediateCommands = new List<RemoteCommand>();

        lock (_lock)
        {
            var ep = GetEndpointInternal(alert.EndpointId) ?? new EndpointInfo
            {
                EndpointId = alert.EndpointId,
                MachineName = alert.MachineName,
                UserName = alert.UserName,
                IpAddress = alert.IpAddress
            };

            ep.MachineName = string.IsNullOrWhiteSpace(alert.MachineName) ? ep.MachineName : alert.MachineName;
            ep.UserName = string.IsNullOrWhiteSpace(alert.UserName) ? ep.UserName : alert.UserName;
            ep.IpAddress = string.IsNullOrWhiteSpace(alert.IpAddress) ? ep.IpAddress : alert.IpAddress;
            ep.IsOnline = true;
            ep.LastHeartbeatUtc = DateTime.UtcNow;

            string incId = "INC-" + DateTime.UtcNow.ToString("yyyyMMdd-HHmmss") + "-" + Guid.NewGuid().ToString("N")[..4].ToUpperInvariant();
            incident = new IncidentRecord
            {
                IncidentId = incId,
                EndpointId = alert.EndpointId,
                MachineName = ep.MachineName,
                UserName = ep.UserName,
                IpAddress = ep.IpAddress,
                Device = alert.Device,
                LocalActionTaken = alert.LocalActionTaken,
                Status = alert.RequestAutoQuarantine ? IncidentStatus.Quarantined : IncidentStatus.New,
                QuarantineState = alert.RequestAutoQuarantine ? QuarantineState.ActiveSimulated : QuarantineState.None,
                CreatedUtc = DateTime.UtcNow,
                UpdatedUtc = DateTime.UtcNow,
                Notes = new List<InvestigationNote>
                {
                    new()
                    {
                        Author = "Hệ thống SOC Tự động",
                        Content = $"Phát hiện USB lạ '{alert.Device.FriendlyName}' ({alert.Device.DisplayId}) cắm vào máy {ep.MachineName} ({ep.IpAddress}). Hành động cục bộ: {alert.LocalActionTaken}." +
                                  (alert.Device.IsComposite ? " [CẢNH BÁO CAO: Thiết bị tổng hợp Storage+HID!]" : ""),
                        TimestampUtc = DateTime.UtcNow
                    }
                }
            };

            ep.ActiveIncidentId = incident.IncidentId;

            if (alert.RequestAutoQuarantine)
            {
                var qCmd = new RemoteCommand
                {
                    EndpointId = alert.EndpointId,
                    IncidentId = incident.IncidentId,
                    Type = RemoteCommandType.QuarantineHost,
                    DeviceHash = alert.Device.DeviceHash,
                    PnpInstanceId = alert.Device.PnpInstanceId,
                    IssuedBy = "SOC Auto-Containment",
                    Reason = $"Tạm thời chặn kết nối mạng do phát hiện USB lạ ({alert.Device.FriendlyName}) chờ Admin điều tra làm rõ.",
                    AdminServerHost = _serverHost,
                    AdminServerPort = _serverPort,
                    IssuedUtc = DateTime.UtcNow,
                    Status = "Pending"
                };

                SaveCommandInternal(qCmd);
                immediateCommands.Add(qCmd);

                ep.QuarantineState = QuarantineState.ActiveSimulated;
                ep.QuarantineReason = qCmd.Reason;

                incident.Notes.Add(new InvestigationNote
                {
                    Author = "Hệ thống SOC Tự động",
                    Content = $"Đã phát lệnh TẠM THỜI CHẶN KẾT NỐI MẠNG (QuarantineHost #{qCmd.CommandId}) tới máy {ep.MachineName}. Duy trì riêng kênh quản trị Admin SOC để điều tra.",
                    TimestampUtc = DateTime.UtcNow
                });
            }

            SaveEndpointInternal(ep);
            SaveIncidentInternal(incident);
        }

        _hub.Broadcast("incident_alert", new { incident, immediateCommands });
        return new IncidentAlertResponse
        {
            Incident = incident,
            ImmediateCommands = immediateCommands
        };
    }

    public IncidentRecord? StartInvestigation(string incidentId, string adminName, string note)
    {
        IncidentRecord? inc;
        lock (_lock)
        {
            inc = GetIncidentInternal(incidentId);
            if (inc == null) return null;

            inc.Status = IncidentStatus.Investigating;
            inc.AssignedAdmin = string.IsNullOrWhiteSpace(adminName) ? "SOC Admin" : adminName;
            inc.UpdatedUtc = DateTime.UtcNow;
            inc.Notes.Add(new InvestigationNote
            {
                Author = inc.AssignedAdmin,
                Content = string.IsNullOrWhiteSpace(note)
                    ? "Admin đã tiếp nhận sự cố và bắt đầu quy trình điều tra làm rõ."
                    : note,
                TimestampUtc = DateTime.UtcNow
            });
            SaveIncidentInternal(inc);
        }

        _hub.Broadcast("incident_updated", inc);
        return inc;
    }

    public IncidentRecord? AddNote(string incidentId, string author, string content)
    {
        IncidentRecord? inc;
        lock (_lock)
        {
            inc = GetIncidentInternal(incidentId);
            if (inc == null) return null;

            inc.UpdatedUtc = DateTime.UtcNow;
            inc.Notes.Add(new InvestigationNote
            {
                Author = string.IsNullOrWhiteSpace(author) ? "SOC Admin" : author,
                Content = content,
                TimestampUtc = DateTime.UtcNow
            });
            SaveIncidentInternal(inc);
        }

        _hub.Broadcast("incident_updated", inc);
        return inc;
    }

    public (IncidentRecord? Incident, RemoteCommand? Command) TriggerQuarantine(string incidentId, string adminName, string reason)
    {
        IncidentRecord? inc;
        RemoteCommand? cmd;
        lock (_lock)
        {
            inc = GetIncidentInternal(incidentId);
            if (inc == null) return (null, null);

            cmd = new RemoteCommand
            {
                EndpointId = inc.EndpointId,
                IncidentId = inc.IncidentId,
                Type = RemoteCommandType.QuarantineHost,
                DeviceHash = inc.Device.DeviceHash,
                PnpInstanceId = inc.Device.PnpInstanceId,
                IssuedBy = string.IsNullOrWhiteSpace(adminName) ? "SOC Admin" : adminName,
                Reason = string.IsNullOrWhiteSpace(reason) ? "Admin yêu cầu tạm chặn kết nối để điều tra sự cố USB lạ." : reason,
                AdminServerHost = _serverHost,
                AdminServerPort = _serverPort,
                IssuedUtc = DateTime.UtcNow,
                Status = "Pending"
            };

            SaveCommandInternal(cmd);

            if (inc.Status == IncidentStatus.New)
                inc.Status = IncidentStatus.Quarantined;
            inc.QuarantineState = QuarantineState.ActiveSimulated;
            inc.UpdatedUtc = DateTime.UtcNow;
            inc.Notes.Add(new InvestigationNote
            {
                Author = cmd.IssuedBy,
                Content = $"Admin kích hoạt TẠM CHẶN KẾT NỐI MẠNG (Lệnh #{cmd.CommandId}): {cmd.Reason}",
                TimestampUtc = DateTime.UtcNow
            });
            SaveIncidentInternal(inc);

            var ep = GetEndpointInternal(inc.EndpointId);
            if (ep != null)
            {
                ep.QuarantineState = QuarantineState.ActiveSimulated;
                ep.QuarantineReason = cmd.Reason;
                SaveEndpointInternal(ep);
            }
        }

        _hub.Broadcast("incident_updated", inc);
        _hub.Broadcast("command_issued", cmd);
        return (inc, cmd);
    }

    public (IncidentRecord? Incident, RemoteCommand? Command) ReleaseQuarantine(string incidentId, string adminName, string reason)
    {
        IncidentRecord? inc;
        RemoteCommand? cmd;
        lock (_lock)
        {
            inc = GetIncidentInternal(incidentId);
            if (inc == null) return (null, null);

            cmd = new RemoteCommand
            {
                EndpointId = inc.EndpointId,
                IncidentId = inc.IncidentId,
                Type = RemoteCommandType.ReleaseQuarantine,
                IssuedBy = string.IsNullOrWhiteSpace(adminName) ? "SOC Admin" : adminName,
                Reason = string.IsNullOrWhiteSpace(reason) ? "Admin gỡ tạm chặn kết nối mạng sau khi kiểm tra." : reason,
                AdminServerHost = _serverHost,
                AdminServerPort = _serverPort,
                IssuedUtc = DateTime.UtcNow,
                Status = "Pending"
            };

            SaveCommandInternal(cmd);

            inc.QuarantineState = QuarantineState.Releasing;
            inc.UpdatedUtc = DateTime.UtcNow;
            inc.Notes.Add(new InvestigationNote
            {
                Author = cmd.IssuedBy,
                Content = $"Admin gửi lệnh GỠ CHẶN KẾT NỐI MẠNG (Lệnh #{cmd.CommandId}): {cmd.Reason}",
                TimestampUtc = DateTime.UtcNow
            });
            SaveIncidentInternal(inc);

            var ep = GetEndpointInternal(inc.EndpointId);
            if (ep != null)
            {
                ep.QuarantineState = QuarantineState.Releasing;
                SaveEndpointInternal(ep);
            }
        }

        _hub.Broadcast("incident_updated", inc);
        _hub.Broadcast("command_issued", cmd);
        return (inc, cmd);
    }

    public (IncidentRecord? Incident, List<RemoteCommand> Commands) ResolveIncident(
        string incidentId,
        bool approveDevice,
        bool releaseQuarantine,
        string adminName,
        string summary)
    {
        IncidentRecord? inc;
        var issued = new List<RemoteCommand>();

        lock (_lock)
        {
            inc = GetIncidentInternal(incidentId);
            if (inc == null) return (null, issued);

            string actor = string.IsNullOrWhiteSpace(adminName) ? "SOC Admin" : adminName;
            string resolutionText = string.IsNullOrWhiteSpace(summary)
                ? (approveDevice ? "Đã xác minh USB hợp lệ — phê duyệt cho phép sử dụng có kiểm tra CDR." : "Xác nhận USB trái phép/nguy hiểm — khóa cứng ở cấp Windows (Reject).")
                : summary;

            // 1. Device action command (Approve or Reject)
            var devCmd = new RemoteCommand
            {
                EndpointId = inc.EndpointId,
                IncidentId = inc.IncidentId,
                Type = approveDevice ? RemoteCommandType.ApproveDevice : RemoteCommandType.RejectDevice,
                DeviceHash = inc.Device.DeviceHash,
                PnpInstanceId = inc.Device.PnpInstanceId,
                IssuedBy = actor,
                Reason = resolutionText,
                AdminServerHost = _serverHost,
                AdminServerPort = _serverPort,
                IssuedUtc = DateTime.UtcNow,
                Status = "Pending"
            };
            SaveCommandInternal(devCmd);
            issued.Add(devCmd);

            // 2. Optional Release Quarantine command
            if (releaseQuarantine)
            {
                var relCmd = new RemoteCommand
                {
                    EndpointId = inc.EndpointId,
                    IncidentId = inc.IncidentId,
                    Type = RemoteCommandType.ReleaseQuarantine,
                    IssuedBy = actor,
                    Reason = $"Gỡ tạm chặn kết nối sau khi đóng sự cố {inc.IncidentId}.",
                    AdminServerHost = _serverHost,
                    AdminServerPort = _serverPort,
                    IssuedUtc = DateTime.UtcNow,
                    Status = "Pending"
                };
                SaveCommandInternal(relCmd);
                issued.Add(relCmd);
                inc.QuarantineState = QuarantineState.Releasing;
            }

            inc.Status = approveDevice ? IncidentStatus.ResolvedApproved : IncidentStatus.ResolvedRejected;
            inc.AssignedAdmin = actor;
            inc.ResolutionSummary = resolutionText;
            inc.UpdatedUtc = DateTime.UtcNow;
            inc.Notes.Add(new InvestigationNote
            {
                Author = actor,
                Content = $"KẾT LUẬN ĐIỀU TRA ({(approveDevice ? "DUYỆT USB - ALLOW" : "KHÓA CỨNG USB - REJECT")}): {resolutionText}" +
                          (releaseQuarantine ? " + Đã phát lệnh gỡ chặn kết nối mạng." : " + Duy trì trạng thái cách ly mạng."),
                TimestampUtc = DateTime.UtcNow
            });
            SaveIncidentInternal(inc);

            var ep = GetEndpointInternal(inc.EndpointId);
            if (ep != null)
            {
                if (ep.ActiveIncidentId == inc.IncidentId)
                    ep.ActiveIncidentId = null;
                if (releaseQuarantine)
                    ep.QuarantineState = QuarantineState.Releasing;
                SaveEndpointInternal(ep);
            }
        }

        _hub.Broadcast("incident_resolved", new { incident = inc, commands = issued });
        return (inc, issued);
    }

    public RemoteCommand EnqueueDiagnosticsCommand(string endpointId, string adminName)
    {
        RemoteCommand cmd;
        lock (_lock)
        {
            cmd = new RemoteCommand
            {
                EndpointId = endpointId,
                Type = RemoteCommandType.CollectDiagnostics,
                IssuedBy = string.IsNullOrWhiteSpace(adminName) ? "SOC Admin" : adminName,
                Reason = "Thu thập cây thiết bị USB/HID và trạng thái chính sách Windows mới nhất.",
                AdminServerHost = _serverHost,
                AdminServerPort = _serverPort,
                IssuedUtc = DateTime.UtcNow,
                Status = "Pending"
            };
            SaveCommandInternal(cmd);
        }
        _hub.Broadcast("command_issued", cmd);
        return cmd;
    }

    public RemoteCommand TriggerHostQuarantineDirect(string endpointId, string adminName, string reason)
    {
        RemoteCommand cmd;
        lock (_lock)
        {
            cmd = new RemoteCommand
            {
                EndpointId = endpointId,
                Type = RemoteCommandType.QuarantineHost,
                IssuedBy = string.IsNullOrWhiteSpace(adminName) ? "SOC Admin" : adminName,
                Reason = string.IsNullOrWhiteSpace(reason) ? "Admin chủ động tạm chặn kết nối máy nội bộ từ phần mềm quản trị SOC." : reason,
                AdminServerHost = _serverHost,
                AdminServerPort = _serverPort,
                IssuedUtc = DateTime.UtcNow,
                Status = "Pending"
            };
            SaveCommandInternal(cmd);

            var ep = GetEndpointInternal(endpointId);
            if (ep != null)
            {
                ep.QuarantineState = QuarantineState.ActiveSimulated;
                ep.QuarantineReason = cmd.Reason;
                SaveEndpointInternal(ep);
            }
        }
        _hub.Broadcast("command_issued", cmd);
        return cmd;
    }

    public RemoteCommand ReleaseHostQuarantineDirect(string endpointId, string adminName, string reason)
    {
        RemoteCommand cmd;
        lock (_lock)
        {
            cmd = new RemoteCommand
            {
                EndpointId = endpointId,
                Type = RemoteCommandType.ReleaseQuarantine,
                IssuedBy = string.IsNullOrWhiteSpace(adminName) ? "SOC Admin" : adminName,
                Reason = string.IsNullOrWhiteSpace(reason) ? "Admin gỡ tạm chặn kết nối mạng từ phần mềm quản trị SOC." : reason,
                AdminServerHost = _serverHost,
                AdminServerPort = _serverPort,
                IssuedUtc = DateTime.UtcNow,
                Status = "Pending"
            };
            SaveCommandInternal(cmd);

            var ep = GetEndpointInternal(endpointId);
            if (ep != null)
            {
                ep.QuarantineState = QuarantineState.Releasing;
                SaveEndpointInternal(ep);
            }
        }
        _hub.Broadcast("command_issued", cmd);
        return cmd;
    }

    public List<RemoteCommand> GetPendingCommands(string endpointId)
    {
        lock (_lock)
        {
            var list = new List<RemoteCommand>();
            using var conn = OpenConn();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = "SELECT DataJson FROM RemoteCommands WHERE EndpointId = $ep AND Status = 'Pending' ORDER BY IssuedUtc ASC;";
            cmd.Parameters.AddWithValue("$ep", endpointId);
            using var r = cmd.ExecuteReader();
            while (r.Read())
            {
                var c = JsonSerializer.Deserialize<RemoteCommand>(r.GetString(0));
                if (c != null) list.Add(c);
            }
            return list;
        }
    }

    public RemoteCommand? AcknowledgeCommand(CommandAckRequest ack)
    {
        RemoteCommand? cmd;
        lock (_lock)
        {
            cmd = GetCommandInternal(ack.CommandId);
            if (cmd == null) return null;

            cmd.Status = ack.Success ? "Completed" : "Failed";
            cmd.AckMessage = ack.Message;
            cmd.AckUtc = DateTime.UtcNow;
            SaveCommandInternal(cmd);

            var ep = GetEndpointInternal(ack.EndpointId);
            if (ep != null)
            {
                ep.QuarantineState = ack.QuarantineState;
                if (ack.QuarantineState == QuarantineState.None)
                    ep.QuarantineReason = string.Empty;
                ep.LastHeartbeatUtc = DateTime.UtcNow;
                ep.IsOnline = true;
                SaveEndpointInternal(ep);
            }

            if (!string.IsNullOrWhiteSpace(cmd.IncidentId))
            {
                var inc = GetIncidentInternal(cmd.IncidentId);
                if (inc != null)
                {
                    inc.QuarantineState = ack.QuarantineState;
                    inc.UpdatedUtc = DateTime.UtcNow;
                    inc.Notes.Add(new InvestigationNote
                    {
                        Author = $"Endpoint {ack.EndpointId}",
                        Content = $"Xác nhận thực thi lệnh {cmd.Type} (#{cmd.CommandId}): {(ack.Success ? "THÀNH CÔNG" : "THẤT BẠI")} — {ack.Message}",
                        TimestampUtc = DateTime.UtcNow
                    });
                    SaveIncidentInternal(inc);
                }
            }
        }

        _hub.Broadcast("command_acked", new { command = cmd, ack });
        return cmd;
    }

    public List<EndpointInfo> GetAllEndpoints()
    {
        lock (_lock)
        {
            var list = new List<EndpointInfo>();
            using var conn = OpenConn();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = "SELECT DataJson FROM Endpoints ORDER BY LastHeartbeatUtc DESC;";
            using var r = cmd.ExecuteReader();
            while (r.Read())
            {
                var ep = JsonSerializer.Deserialize<EndpointInfo>(r.GetString(0));
                if (ep != null)
                {
                    ep.IsOnline = (DateTime.UtcNow - ep.LastHeartbeatUtc) < TimeSpan.FromSeconds(45);
                    list.Add(ep);
                }
            }
            return list;
        }
    }

    public List<IncidentRecord> GetAllIncidents()
    {
        lock (_lock)
        {
            var list = new List<IncidentRecord>();
            using var conn = OpenConn();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = "SELECT DataJson FROM Incidents ORDER BY CreatedUtc DESC LIMIT 100;";
            using var r = cmd.ExecuteReader();
            while (r.Read())
            {
                var inc = JsonSerializer.Deserialize<IncidentRecord>(r.GetString(0));
                if (inc != null) list.Add(inc);
            }
            return list;
        }
    }

    public List<RemoteCommand> GetAllCommands(int limit = 100)
    {
        lock (_lock)
        {
            var list = new List<RemoteCommand>();
            using var conn = OpenConn();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = "SELECT DataJson FROM RemoteCommands ORDER BY IssuedUtc DESC LIMIT $lim;";
            cmd.Parameters.AddWithValue("$lim", limit);
            using var r = cmd.ExecuteReader();
            while (r.Read())
            {
                var c = JsonSerializer.Deserialize<RemoteCommand>(r.GetString(0));
                if (c != null) list.Add(c);
            }
            return list;
        }
    }

    public bool DeleteIncident(string incidentId)
    {
        bool deleted;
        lock (_lock)
        {
            using var conn = OpenConn();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = "DELETE FROM Incidents WHERE IncidentId = $id;";
            cmd.Parameters.AddWithValue("$id", incidentId);
            deleted = cmd.ExecuteNonQuery() > 0;
        }
        if (deleted) _hub.Broadcast("data_reset", new { incidentId });
        return deleted;
    }

    public bool DeleteEndpoint(string endpointId)
    {
        bool deleted;
        lock (_lock)
        {
            using var conn = OpenConn();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = "DELETE FROM Endpoints WHERE EndpointId = $id;";
            cmd.Parameters.AddWithValue("$id", endpointId);
            deleted = cmd.ExecuteNonQuery() > 0;
        }
        if (deleted) _hub.Broadcast("data_reset", new { endpointId });
        return deleted;
    }

    public void ResetAllData()
    {
        lock (_lock)
        {
            using var conn = OpenConn();
            using var tx = conn.BeginTransaction();
            using var cmd = conn.CreateCommand();
            cmd.Transaction = tx;
            cmd.CommandText = """
                DELETE FROM Incidents;
                DELETE FROM RemoteCommands;
                DELETE FROM Endpoints;
                """;
            cmd.ExecuteNonQuery();
            tx.Commit();
        }
        _hub.Broadcast("data_reset", new { scope = "all" });
    }

    // --- Internal SQLite Helpers ---

    private EndpointInfo? GetEndpointInternal(string endpointId)
    {
        using var conn = OpenConn();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT DataJson FROM Endpoints WHERE EndpointId = $id;";
        cmd.Parameters.AddWithValue("$id", endpointId);
        var val = cmd.ExecuteScalar();
        return val is string s ? JsonSerializer.Deserialize<EndpointInfo>(s) : null;
    }

    private void SaveEndpointInternal(EndpointInfo ep)
    {
        using var conn = OpenConn();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "INSERT OR REPLACE INTO Endpoints (EndpointId, DataJson, LastHeartbeatUtc) VALUES ($id, $j, $ts);";
        cmd.Parameters.AddWithValue("$id", ep.EndpointId);
        cmd.Parameters.AddWithValue("$j", JsonSerializer.Serialize(ep));
        cmd.Parameters.AddWithValue("$ts", ep.LastHeartbeatUtc.ToString("O"));
        cmd.ExecuteNonQuery();
    }

    private IncidentRecord? GetIncidentInternal(string id)
    {
        using var conn = OpenConn();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT DataJson FROM Incidents WHERE IncidentId = $id;";
        cmd.Parameters.AddWithValue("$id", id);
        var val = cmd.ExecuteScalar();
        return val is string s ? JsonSerializer.Deserialize<IncidentRecord>(s) : null;
    }

    private void SaveIncidentInternal(IncidentRecord inc)
    {
        using var conn = OpenConn();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "INSERT OR REPLACE INTO Incidents (IncidentId, EndpointId, Status, CreatedUtc, UpdatedUtc, DataJson) VALUES ($id, $ep, $st, $cr, $up, $j);";
        cmd.Parameters.AddWithValue("$id", inc.IncidentId);
        cmd.Parameters.AddWithValue("$ep", inc.EndpointId);
        cmd.Parameters.AddWithValue("$st", (int)inc.Status);
        cmd.Parameters.AddWithValue("$cr", inc.CreatedUtc.ToString("O"));
        cmd.Parameters.AddWithValue("$up", inc.UpdatedUtc.ToString("O"));
        cmd.Parameters.AddWithValue("$j", JsonSerializer.Serialize(inc));
        cmd.ExecuteNonQuery();
    }

    private RemoteCommand? GetCommandInternal(string id)
    {
        using var conn = OpenConn();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT DataJson FROM RemoteCommands WHERE CommandId = $id;";
        cmd.Parameters.AddWithValue("$id", id);
        var val = cmd.ExecuteScalar();
        return val is string s ? JsonSerializer.Deserialize<RemoteCommand>(s) : null;
    }

    private void SaveCommandInternal(RemoteCommand c)
    {
        using var conn = OpenConn();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "INSERT OR REPLACE INTO RemoteCommands (CommandId, EndpointId, Status, IssuedUtc, DataJson) VALUES ($id, $ep, $st, $ts, $j);";
        cmd.Parameters.AddWithValue("$id", c.CommandId);
        cmd.Parameters.AddWithValue("$ep", c.EndpointId);
        cmd.Parameters.AddWithValue("$st", c.Status);
        cmd.Parameters.AddWithValue("$ts", c.IssuedUtc.ToString("O"));
        cmd.Parameters.AddWithValue("$j", JsonSerializer.Serialize(c));
        cmd.ExecuteNonQuery();
    }

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
    }
}
