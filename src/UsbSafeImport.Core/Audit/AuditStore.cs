using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using UsbSafeImport.Contracts;
using UsbSafeImport.Core.Auth;

namespace UsbSafeImport.Core.Audit;

public sealed class ImportSessionRecord
{
    public string SessionId { get; set; } = string.Empty;
    public DateTime StartedUtc { get; set; }
    public string DeviceHash { get; set; } = string.Empty;
    public string DeviceName { get; set; } = string.Empty;
    public bool IsKnownDevice { get; set; }
    public string PolicyDecision { get; set; } = string.Empty;
    public string WindowsVerifiedStatus { get; set; } = string.Empty;
    public string OutputDirectory { get; set; } = string.Empty;
    public bool SandboxLaunched { get; set; }
    public string Notes { get; set; } = string.Empty;
    public List<FileProcessResult> Files { get; set; } = new();
}

public sealed class AuditChainEntry
{
    public long SeqNo { get; set; }
    public DateTime TimestampUtc { get; set; }
    public string EventType { get; set; } = string.Empty;
    public string Actor { get; set; } = string.Empty;
    public string DeviceHash { get; set; } = string.Empty;
    public string PayloadJson { get; set; } = string.Empty;
    public string PrevHash { get; set; } = string.Empty;
    public string EntryHash { get; set; } = string.Empty;
}

public sealed class ExternalAuditCheckpoint
{
    public long LatestSeqNo { get; set; }
    public string LatestEntryHash { get; set; } = "GENESIS";
    public DateTime UpdatedUtc { get; set; } = DateTime.UtcNow;
    public string CheckpointSignature { get; set; } = string.Empty;
}

public sealed class AuditIntegrityReport
{
    public bool IsValid { get; set; }
    public int TotalEntriesChecked { get; set; }
    public long? BrokenAtSeqNo { get; set; }
    public bool CheckpointMatched { get; set; }
    public string Message { get; set; } = string.Empty;
}

public sealed class AuditStore : IDisposable
{
    private readonly string _connectionString;
    private readonly string _checkpointFilePath;
    private readonly byte[] _checkpointKey;
    private readonly object _dbLock = new();
    private static readonly JsonSerializerOptions JsonOpts = new() { WriteIndented = false };

    public string DatabasePath { get; }
    public string CheckpointFilePath => _checkpointFilePath;

    public AuditStore(string databasePath, string? externalCheckpointPath = null)
    {
        DatabasePath = Path.GetFullPath(databasePath);
        Directory.CreateDirectory(Path.GetDirectoryName(DatabasePath)!);

        _checkpointFilePath = string.IsNullOrWhiteSpace(externalCheckpointPath)
            ? Path.Combine(Path.GetDirectoryName(DatabasePath)!, "checkpoint_anchor", "audit_checkpoint.json")
            : Path.GetFullPath(externalCheckpointPath);
        Directory.CreateDirectory(Path.GetDirectoryName(_checkpointFilePath)!);

        _checkpointKey = SHA256.HashData(Encoding.UTF8.GetBytes($"UsbSafeImport-AuditAnchor-{Environment.MachineName}"));
        _connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = DatabasePath,
            Mode = SqliteOpenMode.ReadWriteCreate
        }.ToString();

        InitializeSchema();
    }

    private SqliteConnection OpenConn()
    {
        var conn = new SqliteConnection(_connectionString);
        conn.Open();
        return conn;
    }

    private void InitializeSchema()
    {
        lock (_dbLock)
        {
            using var conn = OpenConn();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = """
                CREATE TABLE IF NOT EXISTS Devices (
                    DeviceHash TEXT PRIMARY KEY,
                    PnpInstanceId TEXT NOT NULL,
                    FriendlyName TEXT NOT NULL,
                    Vid TEXT NOT NULL,
                    Pid TEXT NOT NULL,
                    SerialHint TEXT NOT NULL,
                    HasStableIdentity INTEGER NOT NULL,
                    TrustState INTEGER NOT NULL,
                    IntendedAction INTEGER NOT NULL,
                    WindowsVerifiedStatus INTEGER NOT NULL,
                    WindowsVerificationDetail TEXT NOT NULL,
                    UpdatedUtc TEXT NOT NULL,
                    UpdatedBy TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS BaselineDevices (
                    PnpInstanceId TEXT PRIMARY KEY,
                    HardwareId TEXT NOT NULL,
                    DeviceClass TEXT NOT NULL,
                    FriendlyName TEXT NOT NULL,
                    Category TEXT NOT NULL,
                    ApprovedBy TEXT NOT NULL,
                    ApprovedUtc TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS Sessions (
                    SessionId TEXT PRIMARY KEY,
                    StartedUtc TEXT NOT NULL,
                    DeviceHash TEXT NOT NULL,
                    DeviceName TEXT NOT NULL,
                    IsKnownDevice INTEGER NOT NULL,
                    PolicyDecision TEXT NOT NULL,
                    WindowsVerifiedStatus TEXT NOT NULL,
                    OutputDirectory TEXT NOT NULL,
                    SandboxLaunched INTEGER NOT NULL,
                    Notes TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS FileRecords (
                    RecordId INTEGER PRIMARY KEY AUTOINCREMENT,
                    SessionId TEXT NOT NULL,
                    FileName TEXT NOT NULL,
                    SourcePath TEXT NOT NULL,
                    FileSizeBytes INTEGER NOT NULL,
                    DetectedFormat TEXT NOT NULL,
                    SourceSha256 TEXT NOT NULL,
                    Verdict INTEGER NOT NULL,
                    Reason TEXT NOT NULL,
                    EngineResultsJson TEXT NOT NULL,
                    CdrResultJson TEXT NOT NULL,
                    ProcessedUtc TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS AuditChain (
                    SeqNo INTEGER PRIMARY KEY AUTOINCREMENT,
                    TimestampUtc TEXT NOT NULL,
                    EventType TEXT NOT NULL,
                    Actor TEXT NOT NULL,
                    DeviceHash TEXT NOT NULL,
                    PayloadJson TEXT NOT NULL,
                    PrevHash TEXT NOT NULL,
                    EntryHash TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS AppSettings (
                    Key TEXT PRIMARY KEY,
                    ValueJson TEXT NOT NULL,
                    UpdatedUtc TEXT NOT NULL
                );
                """;
            cmd.ExecuteNonQuery();
        }
    }

    // --- Audit Hash Chain ---

    public AuditChainEntry AppendAuditEvent(string eventType, string actor, string deviceHash, object payload)
    {
        lock (_dbLock)
        {
            using var conn = OpenConn();
            using var tx = conn.BeginTransaction();

            long prevSeq = 0;
            string prevHash = "GENESIS";

            using (var lastCmd = conn.CreateCommand())
            {
                lastCmd.Transaction = tx;
                lastCmd.CommandText = "SELECT SeqNo, EntryHash FROM AuditChain ORDER BY SeqNo DESC LIMIT 1;";
                using var r = lastCmd.ExecuteReader();
                if (r.Read())
                {
                    prevSeq = r.GetInt64(0);
                    prevHash = r.GetString(1);
                }
            }

            long nextSeq = prevSeq + 1;
            var ts = DateTime.UtcNow;
            string tsStr = ts.ToString("O");
            string payloadJson = JsonSerializer.Serialize(payload, JsonOpts);
            string entryHash = ComputeEntryHash(nextSeq, tsStr, eventType, actor, deviceHash ?? string.Empty, payloadJson, prevHash);

            using (var insCmd = conn.CreateCommand())
            {
                insCmd.Transaction = tx;
                insCmd.CommandText = """
                    INSERT INTO AuditChain (SeqNo, TimestampUtc, EventType, Actor, DeviceHash, PayloadJson, PrevHash, EntryHash)
                    VALUES ($seq, $ts, $type, $actor, $dev, $payload, $prev, $hash);
                    """;
                insCmd.Parameters.AddWithValue("$seq", nextSeq);
                insCmd.Parameters.AddWithValue("$ts", tsStr);
                insCmd.Parameters.AddWithValue("$type", eventType);
                insCmd.Parameters.AddWithValue("$actor", actor);
                insCmd.Parameters.AddWithValue("$dev", deviceHash ?? string.Empty);
                insCmd.Parameters.AddWithValue("$payload", payloadJson);
                insCmd.Parameters.AddWithValue("$prev", prevHash);
                insCmd.Parameters.AddWithValue("$hash", entryHash);
                insCmd.ExecuteNonQuery();
            }

            tx.Commit();

            // Persist external checkpoint anchor outside DB to detect tail truncation / DB replacement!
            WriteExternalCheckpoint(nextSeq, entryHash);

            return new AuditChainEntry
            {
                SeqNo = nextSeq,
                TimestampUtc = ts,
                EventType = eventType,
                Actor = actor,
                DeviceHash = deviceHash ?? string.Empty,
                PayloadJson = payloadJson,
                PrevHash = prevHash,
                EntryHash = entryHash
            };
        }
    }

    public AuditIntegrityReport VerifyAuditIntegrity()
    {
        lock (_dbLock)
        {
            using var conn = OpenConn();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = "SELECT SeqNo, TimestampUtc, EventType, Actor, DeviceHash, PayloadJson, PrevHash, EntryHash FROM AuditChain ORDER BY SeqNo ASC;";

            long expectedSeq = 1;
            string expectedPrevHash = "GENESIS";
            string latestHash = "GENESIS";
            long latestSeq = 0;
            int count = 0;

            using (var r = cmd.ExecuteReader())
            {
                while (r.Read())
                {
                    count++;
                    long seq = r.GetInt64(0);
                    string ts = r.GetString(1);
                    string ev = r.GetString(2);
                    string actor = r.GetString(3);
                    string dev = r.GetString(4);
                    string payload = r.GetString(5);
                    string prev = r.GetString(6);
                    string hash = r.GetString(7);

                    if (seq != expectedSeq)
                    {
                        return new AuditIntegrityReport
                        {
                            IsValid = false,
                            TotalEntriesChecked = count,
                            BrokenAtSeqNo = expectedSeq,
                            CheckpointMatched = false,
                            Message = $"PHÁT HIỆN XÓA BẢN GHI GIỮA CHUỖI: Thiếu số thứ tự #{expectedSeq} (tìm thấy #{seq})."
                        };
                    }

                    if (!string.Equals(prev, expectedPrevHash, StringComparison.Ordinal))
                    {
                        return new AuditIntegrityReport
                        {
                            IsValid = false,
                            TotalEntriesChecked = count,
                            BrokenAtSeqNo = seq,
                            CheckpointMatched = false,
                            Message = $"PHÁT HIỆN ĐỨT GÃY LIÊN KẾT HASH tại bản ghi #{seq} (PrevHash không khớp)."
                        };
                    }

                    string recomputed = ComputeEntryHash(seq, ts, ev, actor, dev, payload, prev);
                    if (!string.Equals(recomputed, hash, StringComparison.Ordinal))
                    {
                        return new AuditIntegrityReport
                        {
                            IsValid = false,
                            TotalEntriesChecked = count,
                            BrokenAtSeqNo = seq,
                            CheckpointMatched = false,
                            Message = $"PHÁT HIỆN SỬA ĐỔI NỘI DUNG BẢN GHI #{seq} (EntryHash không khớp dữ liệu thực tế)."
                        };
                    }

                    expectedPrevHash = hash;
                    latestHash = hash;
                    latestSeq = seq;
                    expectedSeq++;
                }
            }

            // Cross-check against external checkpoint anchor outside SQLite DB!
            var cp = ReadExternalCheckpoint();
            if (cp != null)
            {
                string expectedSig = ComputeCheckpointSig(cp.LatestSeqNo, cp.LatestEntryHash);
                if (!string.Equals(expectedSig, cp.CheckpointSignature, StringComparison.Ordinal))
                {
                    return new AuditIntegrityReport
                    {
                        IsValid = false,
                        TotalEntriesChecked = count,
                        CheckpointMatched = false,
                        Message = "CẢNH BÁO: Tệp checkpoint ngoài database đã bị sửa đổi trái phép!"
                    };
                }

                if (latestSeq < cp.LatestSeqNo)
                {
                    return new AuditIntegrityReport
                    {
                        IsValid = false,
                        TotalEntriesChecked = count,
                        BrokenAtSeqNo = cp.LatestSeqNo,
                        CheckpointMatched = false,
                        Message = $"PHÁT HIỆN XÓA ĐUÔI NHẬT KÝ HOẶC THAY DATABASE: Checkpoint ghi nhận tới #{cp.LatestSeqNo} nhưng database chỉ có #{latestSeq}!"
                    };
                }

                if (latestSeq == cp.LatestSeqNo && !string.Equals(latestHash, cp.LatestEntryHash, StringComparison.Ordinal))
                {
                    return new AuditIntegrityReport
                    {
                        IsValid = false,
                        TotalEntriesChecked = count,
                        BrokenAtSeqNo = latestSeq,
                        CheckpointMatched = false,
                        Message = $"PHÁT HIỆN DỰNG LẠI TOÀN BỘ CHUỖI NHẬT KÝ: Hash cuối cùng tại #{latestSeq} không khớp điểm kiểm tra ngoài database!"
                    };
                }
            }

            return new AuditIntegrityReport
            {
                IsValid = true,
                TotalEntriesChecked = count,
                CheckpointMatched = cp != null || count == 0,
                Message = count == 0
                    ? "Chuỗi nhật ký hiện đang rỗng và hợp lệ."
                    : $"TOÀN VẸN HỢP LỆ: {count} bản ghi liên kết SHA-256 chuẩn xác và khớp điểm kiểm tra ngoài database (#{latestSeq})."
            };
        }
    }

    public List<AuditChainEntry> GetAuditEntries(int limit = 200)
    {
        lock (_dbLock)
        {
            var list = new List<AuditChainEntry>();
            using var conn = OpenConn();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = "SELECT SeqNo, TimestampUtc, EventType, Actor, DeviceHash, PayloadJson, PrevHash, EntryHash FROM AuditChain ORDER BY SeqNo DESC LIMIT $lim;";
            cmd.Parameters.AddWithValue("$lim", limit);
            using var r = cmd.ExecuteReader();
            while (r.Read())
            {
                list.Add(new AuditChainEntry
                {
                    SeqNo = r.GetInt64(0),
                    TimestampUtc = DateTime.Parse(r.GetString(1), null, System.Globalization.DateTimeStyles.RoundtripKind),
                    EventType = r.GetString(2),
                    Actor = r.GetString(3),
                    DeviceHash = r.GetString(4),
                    PayloadJson = r.GetString(5),
                    PrevHash = r.GetString(6),
                    EntryHash = r.GetString(7)
                });
            }
            return list;
        }
    }

    private static string ComputeEntryHash(long seq, string ts, string eventType, string actor, string deviceHash, string payloadJson, string prevHash)
    {
        string raw = $"{seq}|{ts}|{eventType}|{actor}|{deviceHash}|{payloadJson}|{prevHash}";
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(raw)));
    }

    private void WriteExternalCheckpoint(long seqNo, string entryHash)
    {
        var cp = new ExternalAuditCheckpoint
        {
            LatestSeqNo = seqNo,
            LatestEntryHash = entryHash,
            UpdatedUtc = DateTime.UtcNow,
            CheckpointSignature = ComputeCheckpointSig(seqNo, entryHash)
        };
        File.WriteAllText(_checkpointFilePath, JsonSerializer.Serialize(cp, new JsonSerializerOptions { WriteIndented = true }));
    }

    private ExternalAuditCheckpoint? ReadExternalCheckpoint()
    {
        if (!File.Exists(_checkpointFilePath)) return null;
        try
        {
            return JsonSerializer.Deserialize<ExternalAuditCheckpoint>(File.ReadAllText(_checkpointFilePath));
        }
        catch
        {
            return null;
        }
    }

    private string ComputeCheckpointSig(long seq, string hash)
    {
        using var hmac = new HMACSHA256(_checkpointKey);
        return Convert.ToHexString(hmac.ComputeHash(Encoding.UTF8.GetBytes($"{seq}|{hash}")));
    }

    // --- Device Policies ---

    public void UpsertDevicePolicy(DevicePolicyRecord rec)
    {
        lock (_dbLock)
        {
            using var conn = OpenConn();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = """
                INSERT INTO Devices (DeviceHash, PnpInstanceId, FriendlyName, Vid, Pid, SerialHint, HasStableIdentity, TrustState, IntendedAction, WindowsVerifiedStatus, WindowsVerificationDetail, UpdatedUtc, UpdatedBy)
                VALUES ($h, $pnp, $name, $vid, $pid, $ser, $stable, $trust, $act, $wstat, $wdet, $upd, $by)
                ON CONFLICT(DeviceHash) DO UPDATE SET
                    PnpInstanceId = excluded.PnpInstanceId,
                    FriendlyName = excluded.FriendlyName,
                    Vid = excluded.Vid,
                    Pid = excluded.Pid,
                    SerialHint = excluded.SerialHint,
                    HasStableIdentity = excluded.HasStableIdentity,
                    TrustState = excluded.TrustState,
                    IntendedAction = excluded.IntendedAction,
                    WindowsVerifiedStatus = excluded.WindowsVerifiedStatus,
                    WindowsVerificationDetail = excluded.WindowsVerificationDetail,
                    UpdatedUtc = excluded.UpdatedUtc,
                    UpdatedBy = excluded.UpdatedBy;
                """;
            cmd.Parameters.AddWithValue("$h", rec.DeviceHash);
            cmd.Parameters.AddWithValue("$pnp", rec.PnpInstanceId);
            cmd.Parameters.AddWithValue("$name", rec.FriendlyName);
            cmd.Parameters.AddWithValue("$vid", rec.Vid);
            cmd.Parameters.AddWithValue("$pid", rec.Pid);
            cmd.Parameters.AddWithValue("$ser", rec.SerialHint);
            cmd.Parameters.AddWithValue("$stable", rec.HasStableIdentity ? 1 : 0);
            cmd.Parameters.AddWithValue("$trust", (int)rec.TrustState);
            cmd.Parameters.AddWithValue("$act", (int)rec.IntendedAction);
            cmd.Parameters.AddWithValue("$wstat", (int)rec.WindowsVerifiedStatus);
            cmd.Parameters.AddWithValue("$wdet", rec.WindowsVerificationDetail);
            cmd.Parameters.AddWithValue("$upd", rec.UpdatedUtc.ToString("O"));
            cmd.Parameters.AddWithValue("$by", rec.UpdatedBy);
            cmd.ExecuteNonQuery();
        }
    }

    public void DeleteDevicePolicy(string deviceHash)
    {
        lock (_dbLock)
        {
            using var conn = OpenConn();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = "DELETE FROM Devices WHERE DeviceHash = $h;";
            cmd.Parameters.AddWithValue("$h", deviceHash);
            cmd.ExecuteNonQuery();
        }
    }

    public Dictionary<string, DevicePolicyRecord> GetAllDevicePolicies()
    {
        lock (_dbLock)
        {
            var dict = new Dictionary<string, DevicePolicyRecord>(StringComparer.OrdinalIgnoreCase);
            using var conn = OpenConn();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = "SELECT DeviceHash, PnpInstanceId, FriendlyName, Vid, Pid, SerialHint, HasStableIdentity, TrustState, IntendedAction, WindowsVerifiedStatus, WindowsVerificationDetail, UpdatedUtc, UpdatedBy FROM Devices;";
            using var r = cmd.ExecuteReader();
            while (r.Read())
            {
                var rec = new DevicePolicyRecord
                {
                    DeviceHash = r.GetString(0),
                    PnpInstanceId = r.GetString(1),
                    FriendlyName = r.GetString(2),
                    Vid = r.GetString(3),
                    Pid = r.GetString(4),
                    SerialHint = r.GetString(5),
                    HasStableIdentity = r.GetInt32(6) != 0,
                    TrustState = (DeviceTrustState)r.GetInt32(7),
                    IntendedAction = (DevicePolicyAction)r.GetInt32(8),
                    WindowsVerifiedStatus = (PolicyApplyStatus)r.GetInt32(9),
                    WindowsVerificationDetail = r.GetString(10),
                    UpdatedUtc = DateTime.Parse(r.GetString(11), null, System.Globalization.DateTimeStyles.RoundtripKind),
                    UpdatedBy = r.GetString(12)
                };
                dict[rec.DeviceHash] = rec;
            }
            return dict;
        }
    }

    // --- Baseline Devices ---

    public void SaveBaselineDevices(IEnumerable<BaselineDeviceEntry> entries)
    {
        lock (_dbLock)
        {
            using var conn = OpenConn();
            using var tx = conn.BeginTransaction();
            using (var del = conn.CreateCommand())
            {
                del.Transaction = tx;
                del.CommandText = "DELETE FROM BaselineDevices;";
                del.ExecuteNonQuery();
            }

            foreach (var e in entries)
            {
                using var ins = conn.CreateCommand();
                ins.Transaction = tx;
                ins.CommandText = """
                    INSERT OR REPLACE INTO BaselineDevices (PnpInstanceId, HardwareId, DeviceClass, FriendlyName, Category, ApprovedBy, ApprovedUtc)
                    VALUES ($pnp, $hw, $cls, $name, $cat, $by, $utc);
                    """;
                ins.Parameters.AddWithValue("$pnp", e.PnpInstanceId);
                ins.Parameters.AddWithValue("$hw", e.HardwareId);
                ins.Parameters.AddWithValue("$cls", e.DeviceClass);
                ins.Parameters.AddWithValue("$name", e.FriendlyName);
                ins.Parameters.AddWithValue("$cat", e.Category);
                ins.Parameters.AddWithValue("$by", e.ApprovedBy);
                ins.Parameters.AddWithValue("$utc", e.ApprovedUtc.ToString("O"));
                ins.ExecuteNonQuery();
            }
            tx.Commit();
        }
    }

    public List<BaselineDeviceEntry> GetBaselineDevices()
    {
        lock (_dbLock)
        {
            var list = new List<BaselineDeviceEntry>();
            using var conn = OpenConn();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = "SELECT PnpInstanceId, HardwareId, DeviceClass, FriendlyName, Category, ApprovedBy, ApprovedUtc FROM BaselineDevices;";
            using var r = cmd.ExecuteReader();
            while (r.Read())
            {
                list.Add(new BaselineDeviceEntry
                {
                    PnpInstanceId = r.GetString(0),
                    HardwareId = r.GetString(1),
                    DeviceClass = r.GetString(2),
                    FriendlyName = r.GetString(3),
                    Category = r.GetString(4),
                    ApprovedBy = r.GetString(5),
                    ApprovedUtc = DateTime.Parse(r.GetString(6), null, System.Globalization.DateTimeStyles.RoundtripKind)
                });
            }
            return list;
        }
    }

    // --- Sessions & File Records ---

    public void SaveSession(ImportSessionRecord session)
    {
        lock (_dbLock)
        {
            using var conn = OpenConn();
            using var tx = conn.BeginTransaction();

            using (var cmd = conn.CreateCommand())
            {
                cmd.Transaction = tx;
                cmd.CommandText = """
                    INSERT OR REPLACE INTO Sessions (SessionId, StartedUtc, DeviceHash, DeviceName, IsKnownDevice, PolicyDecision, WindowsVerifiedStatus, OutputDirectory, SandboxLaunched, Notes)
                    VALUES ($id, $ts, $dh, $dn, $known, $pol, $ws, $out, $wsb, $notes);
                    """;
                cmd.Parameters.AddWithValue("$id", session.SessionId);
                cmd.Parameters.AddWithValue("$ts", session.StartedUtc.ToString("O"));
                cmd.Parameters.AddWithValue("$dh", session.DeviceHash);
                cmd.Parameters.AddWithValue("$dn", session.DeviceName);
                cmd.Parameters.AddWithValue("$known", session.IsKnownDevice ? 1 : 0);
                cmd.Parameters.AddWithValue("$pol", session.PolicyDecision);
                cmd.Parameters.AddWithValue("$ws", session.WindowsVerifiedStatus);
                cmd.Parameters.AddWithValue("$out", session.OutputDirectory);
                cmd.Parameters.AddWithValue("$wsb", session.SandboxLaunched ? 1 : 0);
                cmd.Parameters.AddWithValue("$notes", session.Notes);
                cmd.ExecuteNonQuery();
            }

            using (var delFiles = conn.CreateCommand())
            {
                delFiles.Transaction = tx;
                delFiles.CommandText = "DELETE FROM FileRecords WHERE SessionId = $id;";
                delFiles.Parameters.AddWithValue("$id", session.SessionId);
                delFiles.ExecuteNonQuery();
            }

            foreach (var f in session.Files)
            {
                using var fcmd = conn.CreateCommand();
                fcmd.Transaction = tx;
                fcmd.CommandText = """
                    INSERT INTO FileRecords (SessionId, FileName, SourcePath, FileSizeBytes, DetectedFormat, SourceSha256, Verdict, Reason, EngineResultsJson, CdrResultJson, ProcessedUtc)
                    VALUES ($sid, $fn, $sp, $sz, $fmt, $sha, $ver, $rsn, $eng, $cdr, $utc);
                    """;
                fcmd.Parameters.AddWithValue("$sid", session.SessionId);
                fcmd.Parameters.AddWithValue("$fn", f.FileName);
                fcmd.Parameters.AddWithValue("$sp", f.SourcePath);
                fcmd.Parameters.AddWithValue("$sz", f.FileSizeBytes);
                fcmd.Parameters.AddWithValue("$fmt", f.DetectedFormat);
                fcmd.Parameters.AddWithValue("$sha", f.SourceSha256);
                fcmd.Parameters.AddWithValue("$ver", (int)f.Verdict);
                fcmd.Parameters.AddWithValue("$rsn", f.Reason);
                fcmd.Parameters.AddWithValue("$eng", JsonSerializer.Serialize(f.EngineResults, JsonOpts));
                fcmd.Parameters.AddWithValue("$cdr", JsonSerializer.Serialize(f.CdrResult, JsonOpts));
                fcmd.Parameters.AddWithValue("$utc", f.ProcessedUtc.ToString("O"));
                fcmd.ExecuteNonQuery();
            }

            tx.Commit();
        }
    }

    public List<ImportSessionRecord> GetRecentSessions(int limit = 50)
    {
        lock (_dbLock)
        {
            var sessions = new List<ImportSessionRecord>();
            using var conn = OpenConn();
            using (var cmd = conn.CreateCommand())
            {
                cmd.CommandText = "SELECT SessionId, StartedUtc, DeviceHash, DeviceName, IsKnownDevice, PolicyDecision, WindowsVerifiedStatus, OutputDirectory, SandboxLaunched, Notes FROM Sessions ORDER BY StartedUtc DESC LIMIT $lim;";
                cmd.Parameters.AddWithValue("$lim", limit);
                using var r = cmd.ExecuteReader();
                while (r.Read())
                {
                    sessions.Add(new ImportSessionRecord
                    {
                        SessionId = r.GetString(0),
                        StartedUtc = DateTime.Parse(r.GetString(1), null, System.Globalization.DateTimeStyles.RoundtripKind),
                        DeviceHash = r.GetString(2),
                        DeviceName = r.GetString(3),
                        IsKnownDevice = r.GetInt32(4) != 0,
                        PolicyDecision = r.GetString(5),
                        WindowsVerifiedStatus = r.GetString(6),
                        OutputDirectory = r.GetString(7),
                        SandboxLaunched = r.GetInt32(8) != 0,
                        Notes = r.GetString(9)
                    });
                }
            }

            foreach (var s in sessions)
            {
                using var fcmd = conn.CreateCommand();
                fcmd.CommandText = "SELECT FileName, SourcePath, FileSizeBytes, DetectedFormat, SourceSha256, Verdict, Reason, EngineResultsJson, CdrResultJson, ProcessedUtc FROM FileRecords WHERE SessionId = $sid;";
                fcmd.Parameters.AddWithValue("$sid", s.SessionId);
                using var fr = fcmd.ExecuteReader();
                while (fr.Read())
                {
                    s.Files.Add(new FileProcessResult
                    {
                        FileName = fr.GetString(0),
                        SourcePath = fr.GetString(1),
                        FileSizeBytes = fr.GetInt64(2),
                        DetectedFormat = fr.GetString(3),
                        SourceSha256 = fr.GetString(4),
                        Verdict = (FileProcessVerdict)fr.GetInt32(5),
                        Reason = fr.GetString(6),
                        EngineResults = JsonSerializer.Deserialize<List<EngineScanResult>>(fr.GetString(7)) ?? new(),
                        CdrResult = JsonSerializer.Deserialize<CdrResult>(fr.GetString(8)),
                        ProcessedUtc = DateTime.Parse(fr.GetString(9), null, System.Globalization.DateTimeStyles.RoundtripKind)
                    });
                }
            }

            return sessions;
        }
    }

    // --- Settings & Auth Credential ---

    public T GetSetting<T>(string key, Func<T> defaultFactory)
    {
        lock (_dbLock)
        {
            using var conn = OpenConn();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = "SELECT ValueJson FROM AppSettings WHERE Key = $k;";
            cmd.Parameters.AddWithValue("$k", key);
            var obj = cmd.ExecuteScalar();
            if (obj is string json && !string.IsNullOrWhiteSpace(json))
            {
                var parsed = JsonSerializer.Deserialize<T>(json);
                if (parsed != null) return parsed;
            }
            return defaultFactory();
        }
    }

    public void SaveSetting<T>(string key, T value)
    {
        lock (_dbLock)
        {
            using var conn = OpenConn();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = """
                INSERT OR REPLACE INTO AppSettings (Key, ValueJson, UpdatedUtc)
                VALUES ($k, $v, $u);
                """;
            cmd.Parameters.AddWithValue("$k", key);
            cmd.Parameters.AddWithValue("$v", JsonSerializer.Serialize(value, JsonOpts));
            cmd.Parameters.AddWithValue("$u", DateTime.UtcNow.ToString("O"));
            cmd.ExecuteNonQuery();
        }
    }

    public GlobalSecurityConfig GetSecurityConfig() => GetSetting("SecurityConfig", () => new GlobalSecurityConfig());
    public void SaveSecurityConfig(GlobalSecurityConfig cfg) => SaveSetting("SecurityConfig", cfg);

    public AppPasswordCredential? GetAppPasswordCredential()
    {
        lock (_dbLock)
        {
            using var conn = OpenConn();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = "SELECT ValueJson FROM AppSettings WHERE Key = 'AppPasswordCredential';";
            var obj = cmd.ExecuteScalar();
            if (obj is string json && !string.IsNullOrWhiteSpace(json))
                return JsonSerializer.Deserialize<AppPasswordCredential>(json);
            return null;
        }
    }

    public void SaveAppPasswordCredential(AppPasswordCredential cred) => SaveSetting("AppPasswordCredential", cred);

    /// <summary>
    /// Resets operational demo/test data (Sessions, FileRecords, AuditChain, non-baseline Devices)
    /// and cleanly re-anchors the external checkpoint while preserving App Password, Security Config, and Baseline protection.
    /// </summary>
    public void ResetOperationalData(string actor, bool clearRememberedDevices = true)
    {
        lock (_dbLock)
        {
            using var conn = OpenConn();
            using var tx = conn.BeginTransaction();
            using var cmd = conn.CreateCommand();
            cmd.Transaction = tx;
            cmd.CommandText = clearRememberedDevices
                ? """
                  DELETE FROM FileRecords;
                  DELETE FROM Sessions;
                  DELETE FROM AuditChain;
                  DELETE FROM Devices;
                  DELETE FROM sqlite_sequence WHERE name IN ('FileRecords', 'AuditChain');
                  """
                : """
                  DELETE FROM FileRecords;
                  DELETE FROM Sessions;
                  DELETE FROM AuditChain;
                  DELETE FROM sqlite_sequence WHERE name IN ('FileRecords', 'AuditChain');
                  """;
            cmd.ExecuteNonQuery();
            tx.Commit();

            // Remove old external checkpoint before appending fresh genesis event
            try { if (File.Exists(_checkpointFilePath)) File.Delete(_checkpointFilePath); } catch { }
        }

        AppendAuditEvent("OPERATIONAL_DATA_RESET", actor, "", new { clearRememberedDevices, note = "Quản trị viên đã reset sạch dữ liệu phiên & lịch sử." });
    }

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
    }
}
