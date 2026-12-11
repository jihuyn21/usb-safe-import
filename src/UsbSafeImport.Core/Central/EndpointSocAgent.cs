using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Json;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using UsbSafeImport.Contracts;

namespace UsbSafeImport.Core.Central;

/// <summary>
/// Endpoint SOC Agent communicating with UsbSafeImport.AdminServer:
/// - Sends heartbeats with endpoint & quarantine status
/// - Immediately pushes Unknown USB Alerts to Admin SOC
/// - Polls and executes remote SOC commands (QuarantineHost, ReleaseQuarantine, ApproveDevice, RejectDevice, CollectDiagnostics)
/// - Sends back verified execution acknowledgements
/// </summary>
public sealed class EndpointSocAgent : IDisposable
{
    private readonly HttpClient _http;
    private string _serverBaseUrl;

    public bool IsConnected { get; private set; }
    public string LastError { get; private set; } = string.Empty;

    public EndpointSocAgent(string serverBaseUrl, HttpClient? httpClient = null)
    {
        _serverBaseUrl = NormalizeBaseUrl(serverBaseUrl);
        _http = httpClient ?? new HttpClient { Timeout = TimeSpan.FromSeconds(6) };
    }

    public void UpdateServerUrl(string url) => _serverBaseUrl = NormalizeBaseUrl(url);

    private static string NormalizeBaseUrl(string url) =>
        (url ?? "http://localhost:5080").Trim().TrimEnd('/');

    public static string GetLocalIpAddress()
    {
        try
        {
            var host = Dns.GetHostEntry(Dns.GetHostName());
            var ip = host.AddressList.FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(a));
            return ip?.ToString() ?? "127.0.0.1";
        }
        catch
        {
            return "127.0.0.1";
        }
    }

    public async Task<bool> SendHeartbeatAsync(EndpointHeartbeatRequest heartbeat, CancellationToken ct = default)
    {
        try
        {
            using var resp = await _http.PostAsJsonAsync($"{_serverBaseUrl}/api/endpoints/heartbeat", heartbeat, ct);
            IsConnected = resp.IsSuccessStatusCode;
            LastError = IsConnected ? string.Empty : $"HTTP {(int)resp.StatusCode}";
            return IsConnected;
        }
        catch (Exception ex)
        {
            IsConnected = false;
            LastError = ex.Message;
            return false;
        }
    }

    public async Task<IncidentAlertResponse?> ReportUnknownUsbAlertAsync(UsbAlertEvent alert, CancellationToken ct = default)
    {
        try
        {
            using var resp = await _http.PostAsJsonAsync($"{_serverBaseUrl}/api/incidents/usb-alert", alert, ct);
            if (!resp.IsSuccessStatusCode)
            {
                IsConnected = false;
                LastError = $"HTTP {(int)resp.StatusCode}";
                return null;
            }
            IsConnected = true;
            LastError = string.Empty;
            return await resp.Content.ReadFromJsonAsync<IncidentAlertResponse>(cancellationToken: ct);
        }
        catch (Exception ex)
        {
            IsConnected = false;
            LastError = ex.Message;
            return null;
        }
    }

    public async Task<List<RemoteCommand>> PollPendingCommandsAsync(string endpointId, CancellationToken ct = default)
    {
        try
        {
            var list = await _http.GetFromJsonAsync<List<RemoteCommand>>(
                $"{_serverBaseUrl}/api/endpoints/{Uri.EscapeDataString(endpointId)}/commands/pending", ct);
            IsConnected = true;
            LastError = string.Empty;
            return list ?? new List<RemoteCommand>();
        }
        catch (Exception ex)
        {
            IsConnected = false;
            LastError = ex.Message;
            return new List<RemoteCommand>();
        }
    }

    public async Task<bool> AcknowledgeCommandAsync(CommandAckRequest ack, CancellationToken ct = default)
    {
        try
        {
            using var resp = await _http.PostAsJsonAsync($"{_serverBaseUrl}/api/commands/{Uri.EscapeDataString(ack.CommandId)}/ack", ack, ct);
            return resp.IsSuccessStatusCode;
        }
        catch
        {
            return false;
        }
    }

    public void Dispose()
    {
        _http.Dispose();
    }
}
