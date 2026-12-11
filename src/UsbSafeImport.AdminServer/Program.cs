using System;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using UsbSafeImport.AdminServer.Services;
using UsbSafeImport.Contracts;

var builder = WebApplication.CreateBuilder(args);

string dataDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "UsbSafeImport", "AdminServer");
Directory.CreateDirectory(dataDir);
string dbPath = Environment.GetEnvironmentVariable("USBSAFE_ADMIN_DB") ?? Path.Combine(dataDir, "admin_soc.db");
string serverHost = Environment.GetEnvironmentVariable("USBSAFE_ADMIN_HOST") ?? "127.0.0.1";
int serverPort = int.TryParse(Environment.GetEnvironmentVariable("USBSAFE_ADMIN_PORT"), out var p) ? p : 5080;

builder.Services.AddSingleton<SocEventHub>();
builder.Services.AddSingleton(sp => new SocStore(dbPath, sp.GetRequiredService<SocEventHub>(), serverHost, serverPort));

var app = builder.Build();
app.UseDefaultFiles();
app.UseStaticFiles();

// --- Endpoint Telemetry & Heartbeat ---
app.MapPost("/api/endpoints/heartbeat", (EndpointHeartbeatRequest req, SocStore store) =>
{
    var ep = store.UpsertHeartbeat(req);
    return Results.Ok(ep);
});

app.MapGet("/api/endpoints", (SocStore store) => Results.Ok(store.GetAllEndpoints()));

app.MapPost("/api/endpoints/{endpointId}/diagnostics", (string endpointId, AdminActionDto? body, SocStore store) =>
{
    var cmd = store.EnqueueDiagnosticsCommand(endpointId, body?.AdminName ?? "SOC Admin");
    return Results.Ok(cmd);
});

// --- Unknown USB Incident Alert & Investigation Workflow ---
app.MapPost("/api/incidents/usb-alert", (UsbAlertEvent alert, SocStore store) =>
{
    var resp = store.HandleUnknownUsbAlert(alert);
    return Results.Ok(resp);
});

app.MapGet("/api/incidents", (SocStore store) => Results.Ok(store.GetAllIncidents()));

app.MapPost("/api/incidents/{id}/investigate", (string id, AdminActionDto body, SocStore store) =>
{
    var inc = store.StartInvestigation(id, body.AdminName ?? "SOC Admin", body.Note ?? string.Empty);
    return inc == null ? Results.NotFound() : Results.Ok(inc);
});

app.MapPost("/api/incidents/{id}/notes", (string id, AdminActionDto body, SocStore store) =>
{
    if (string.IsNullOrWhiteSpace(body.Note))
        return Results.BadRequest(new { error = "Nội dung ghi chú không được trống." });
    var inc = store.AddNote(id, body.AdminName ?? "SOC Admin", body.Note);
    return inc == null ? Results.NotFound() : Results.Ok(inc);
});

app.MapPost("/api/incidents/{id}/quarantine", (string id, AdminActionDto body, SocStore store) =>
{
    var (inc, cmd) = store.TriggerQuarantine(id, body.AdminName ?? "SOC Admin", body.Reason ?? string.Empty);
    return inc == null ? Results.NotFound() : Results.Ok(new { incident = inc, command = cmd });
});

app.MapPost("/api/incidents/{id}/release-quarantine", (string id, AdminActionDto body, SocStore store) =>
{
    var (inc, cmd) = store.ReleaseQuarantine(id, body.AdminName ?? "SOC Admin", body.Reason ?? string.Empty);
    return inc == null ? Results.NotFound() : Results.Ok(new { incident = inc, command = cmd });
});

app.MapPost("/api/incidents/{id}/resolve", (string id, ResolveIncidentDto body, SocStore store) =>
{
    var (inc, cmds) = store.ResolveIncident(
        id,
        body.ApproveDevice,
        body.ReleaseQuarantine,
        body.AdminName ?? "SOC Admin",
        body.Summary ?? string.Empty);
    return inc == null ? Results.NotFound() : Results.Ok(new { incident = inc, commands = cmds });
});

// --- Remote Commands & Acknowledgements ---
app.MapGet("/api/endpoints/{endpointId}/commands/pending", (string endpointId, SocStore store) =>
    Results.Ok(store.GetPendingCommands(endpointId)));

app.MapPost("/api/commands/{commandId}/ack", (string commandId, CommandAckRequest ack, SocStore store) =>
{
    ack.CommandId = commandId;
    var cmd = store.AcknowledgeCommand(ack);
    return cmd == null ? Results.NotFound() : Results.Ok(cmd);
});

app.MapGet("/api/commands", (SocStore store) => Results.Ok(store.GetAllCommands()));

// --- Dashboard Summary ---
app.MapGet("/api/dashboard/summary", (SocStore store) =>
{
    var endpoints = store.GetAllEndpoints();
    var incidents = store.GetAllIncidents();
    return Results.Ok(new
    {
        totalEndpoints = endpoints.Count,
        onlineEndpoints = endpoints.Count(e => e.IsOnline),
        quarantinedEndpoints = endpoints.Count(e => e.QuarantineState is QuarantineState.ActiveFirewall or QuarantineState.ActiveSimulated),
        openIncidents = incidents.Count(i => i.Status is IncidentStatus.New or IncidentStatus.Quarantined or IncidentStatus.Investigating),
        resolvedIncidents = incidents.Count(i => i.Status is IncidentStatus.ResolvedApproved or IncidentStatus.ResolvedRejected),
        serverTimeUtc = DateTime.UtcNow
    });
});

// --- Built-in Demo Simulation Trigger (for instant testing from SOC Web UI) ---
app.MapPost("/api/demo/simulate-alert", (SocStore store) =>
{
    var rnd = Random.Shared.Next(1000, 9999);
    var alert = new UsbAlertEvent
    {
        EndpointId = $"PC-KETOAN-{rnd % 50:00}",
        MachineName = $"PC-KETOAN-{rnd % 50:00}",
        UserName = "CORP\\nguyen.van.a",
        IpAddress = $"10.20.1.{100 + (rnd % 120)}",
        LocalActionTaken = "Block (Mặc định thiết bị lạ + cảnh báo Composite HID)",
        RequestAutoQuarantine = true,
        Device = new UsbDeviceInfo
        {
            Vid = "0951",
            Pid = "1666",
            SerialNumber = $"UNK{rnd}BADUSB",
            HasStableIdentity = true,
            DeviceHash = $"DEMO-HASH-{rnd}",
            PnpInstanceId = $@"USB\VID_0951&PID_1666\UNK{rnd}BADUSB",
            FriendlyName = "Kingston DataTraveler (USB Lạ + Composite HID)",
            DeviceClass = "DiskDrive",
            IsStorage = true,
            IsHid = true,
            IsComposite = true,
            IsSimulated = true
        }
    };
    return Results.Ok(store.HandleUnknownUsbAlert(alert));
});

// --- Real-time SSE Stream ---
app.MapGet("/api/events/stream", async (HttpContext ctx, SocEventHub hub, CancellationToken ct) =>
{
    ctx.Response.Headers.ContentType = "text/event-stream";
    ctx.Response.Headers.CacheControl = "no-cache";
    ctx.Response.Headers.Connection = "keep-alive";

    var (subId, reader) = hub.Subscribe();
    try
    {
        await ctx.Response.WriteAsync($"data: {JsonSerializer.Serialize(new { type = "connected", timestampUtc = DateTime.UtcNow })}\n\n", ct);
        await ctx.Response.Body.FlushAsync(ct);

        await foreach (var msg in reader.ReadAllAsync(ct))
        {
            await ctx.Response.WriteAsync($"data: {msg}\n\n", ct);
            await ctx.Response.Body.FlushAsync(ct);
        }
    }
    catch (OperationCanceledException) { }
    finally
    {
        hub.Unsubscribe(subId);
    }
});

string urls = Environment.GetEnvironmentVariable("ASPNETCORE_URLS") ?? $"http://0.0.0.0:{serverPort}";
app.Urls.Clear();
foreach (var u in urls.Split(';', StringSplitOptions.RemoveEmptyEntries))
    app.Urls.Add(u.Trim());

Console.WriteLine($"[USB Safe Import — Admin SOC Server] Đang chạy tại {urls}");
app.Run();

public sealed record AdminActionDto(string? AdminName, string? Note, string? Reason);
public sealed record ResolveIncidentDto(bool ApproveDevice, bool ReleaseQuarantine, string? AdminName, string? Summary);
