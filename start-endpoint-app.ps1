$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

$localNuget = Join-Path (Split-Path $PSScriptRoot -Parent) ".nuget-packages"
if (Test-Path $localNuget) {
    $env:NUGET_PACKAGES = $localNuget
}

$appDll = Join-Path $PSScriptRoot "src\UsbSafeImport.App\bin\Debug\net8.0-windows10.0.19041.0\UsbSafeImport.App.dll"
if (-not (Test-Path $appDll)) {
    Write-Host "Chưa thấy bản build, đang biên dịch toàn bộ giải pháp..." -ForegroundColor Yellow
    dotnet build UsbSafeImport.sln
}

Write-Host "=== Khởi chạy Ứng dụng Máy Nội Bộ (USB Safe Import WinForms Client) ===" -ForegroundColor Cyan
dotnet run --project src\UsbSafeImport.App\UsbSafeImport.App.csproj --no-build
