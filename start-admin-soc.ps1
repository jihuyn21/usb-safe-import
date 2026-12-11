param(
    [int]$Port = 5080,
    [switch]$HeadlessServerOnly
)

$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

$localNuget = Join-Path (Split-Path $PSScriptRoot -Parent) ".nuget-packages"
if (Test-Path $localNuget) {
    $env:NUGET_PACKAGES = $localNuget
}

$env:USBSAFE_ADMIN_PORT = "$Port"

if ($HeadlessServerOnly) {
    $env:ASPNETCORE_URLS = "http://0.0.0.0:$Port"
    Write-Host "=== Khởi chạy Máy chủ Admin SOC không giao diện (http://localhost:$Port) ===" -ForegroundColor Cyan
    dotnet run --project src\UsbSafeImport.AdminServer\UsbSafeImport.AdminServer.csproj --no-build
    exit 0
}

$consoleExe = Join-Path $PSScriptRoot "src\UsbSafeImport.AdminConsole\bin\Debug\net8.0-windows10.0.19041.0\UsbSafeImport.AdminConsole.exe"
if (-not (Test-Path $consoleExe)) {
    Write-Host "Chưa thấy bản build, đang biên dịch UsbSafeImport.AdminConsole..." -ForegroundColor Yellow
    dotnet build src\UsbSafeImport.AdminConsole\UsbSafeImport.AdminConsole.csproj
}

Write-Host "=== Khởi chạy Phần Mềm Quản Trị Trung Tâm (Admin SOC Desktop App) ===" -ForegroundColor Green
Start-Process -FilePath $consoleExe
