using System;
using UsbSafeImport.AdminServer.Services;

var (app, _, _, urls) = SocWebServerHost.BuildServer(args);
Console.WriteLine($"[USB Safe Import — Admin SOC Server] Đang chạy tại {urls}");
app.Run();
