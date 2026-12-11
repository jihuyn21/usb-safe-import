param(
    [int]$Port = 5080,
    [string]$BindHost = "0.0.0.0"
)

$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

$localNuget = Join-Path (Split-Path $PSScriptRoot -Parent) ".nuget-packages"
if (Test-Path $localNuget) {
    $env:NUGET_PACKAGES = $localNuget
}

$env:USBSAFE_ADMIN_PORT = "$Port"
$env:ASPNETCORE_URLS = "http://${BindHost}:${Port}"

$dll = Join-Path $PSScriptRoot "src\UsbSafeImport.AdminServer\bin\Debug\net8.0\UsbSafeImport.AdminServer.dll"
if (-not (Test-Path $dll)) {
    Write-Host "Chưa thấy bản build, đang biên dịch AdminServer..." -ForegroundColor Yellow
    dotnet build src\UsbSafeImport.AdminServer\UsbSafeImport.AdminServer.csproj
}

Write-Host "=== Khởi chạy Hệ thống Admin SOC (http://localhost:$Port) ===" -ForegroundColor Cyan
Write-Host "Mở bảng điều khiển SOC trên trình duyệt tại: http://localhost:$Port" -ForegroundColor Green
dotnet run --project src\UsbSafeImport.AdminServer\UsbSafeImport.AdminServer.csproj --no-build
