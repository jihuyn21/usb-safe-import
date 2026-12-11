using System;
using System.Collections.Generic;

namespace UsbSafeImport.Contracts;

public enum EngineVerdict
{
    Clean = 0,
    Suspicious = 1,
    Malicious = 2,
    NotScanned = 3,
    Timeout = 4,
    Error = 5,
    AccessDenied = 6
}

public sealed class EngineScanResult
{
    public string EngineName { get; set; } = string.Empty;
    public bool Mandatory { get; set; }
    public EngineVerdict Verdict { get; set; }
    public string Reason { get; set; } = string.Empty;
    public long DurationMs { get; set; }
    public Dictionary<string, string> Details { get; set; } = new();
}

public sealed class CdrResult
{
    public bool Success { get; set; }
    public string Format { get; set; } = string.Empty;
    public string OutputPath { get; set; } = string.Empty;
    public string InputSha256 { get; set; } = string.Empty;
    public string OutputSha256 { get; set; } = string.Empty;
    public string FidelityNote { get; set; } = string.Empty;
    public List<string> RemovedArtifacts { get; set; } = new();
    public List<string> Warnings { get; set; } = new();
    public string ErrorMessage { get; set; } = string.Empty;
}

public enum FileProcessVerdict
{
    CanOpen = 0,
    CannotOpen = 1
}

public sealed class FileProcessResult
{
    public string FileName { get; set; } = string.Empty;
    public string SourcePath { get; set; } = string.Empty;
    public long FileSizeBytes { get; set; }
    public string DetectedFormat { get; set; } = string.Empty;
    public string SourceSha256 { get; set; } = string.Empty;
    public FileProcessVerdict Verdict { get; set; } = FileProcessVerdict.CannotOpen;
    public string Reason { get; set; } = string.Empty;
    public List<EngineScanResult> EngineResults { get; set; } = new();
    public CdrResult? CdrResult { get; set; }
    public DateTime ProcessedUtc { get; set; } = DateTime.UtcNow;

    public string VerdictVietnamese => Verdict == FileProcessVerdict.CanOpen ? "Có thể mở" : "Không thể mở";
}

public sealed class WorkerJobRequest
{
    public string SessionId { get; set; } = string.Empty;
    public List<string> SourceFiles { get; set; } = new();
    public string SessionOutputDir { get; set; } = string.Empty;
    public string WorkingStagingDir { get; set; } = string.Empty;
    public long MaxFileSizeBytes { get; set; } = 25 * 1024 * 1024;
    public int MaxPdfPages { get; set; } = 25;
    public int MaxImageDimension { get; set; } = 8192;
    public bool EnableDefender { get; set; } = true;
    public bool EnableVirusTotal { get; set; } = false;
    public string VirusTotalApiKey { get; set; } = string.Empty;
    public int TimeoutSeconds { get; set; } = 60;
}

public sealed class WorkerJobResponse
{
    public string SessionId { get; set; } = string.Empty;
    public bool Success { get; set; }
    public string ErrorMessage { get; set; } = string.Empty;
    public List<FileProcessResult> Results { get; set; } = new();
    public int WorkerPid { get; set; }
    public long DurationMs { get; set; }
}
