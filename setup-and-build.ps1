$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

$localNuget = Join-Path (Split-Path $PSScriptRoot -Parent) ".nuget-packages"
if (Test-Path $localNuget) {
    $env:NUGET_PACKAGES = $localNuget
}

Write-Host "=== [1/4] Khôi phục gói NuGet (dotnet restore) ===" -ForegroundColor Cyan
dotnet restore UsbSafeImport.sln

Write-Host "=== [2/4] Biên dịch toàn bộ 7 dự án (dotnet build) ===" -ForegroundColor Cyan
dotnet build UsbSafeImport.sln --no-restore

Write-Host "=== [3/4] Tạo bộ tệp mẫu kiểm thử trong thư mục samples/ ===" -ForegroundColor Cyan
& (Join-Path $PSScriptRoot "generate-samples.ps1")

Write-Host "=== [4/4] Chạy toàn bộ kiểm thử tự động xUnit (dotnet test) ===" -ForegroundColor Cyan
dotnet test tests\UsbSafeImport.Tests\UsbSafeImport.Tests.csproj --no-build

Write-Host ""
Write-Host "✔ Cài đặt, biên dịch và kiểm thử hoàn tất!" -ForegroundColor Green
Write-Host "  • Chạy Admin SOC Server : .\start-admin-soc.ps1  (http://localhost:5080)" -ForegroundColor Yellow
Write-Host "  • Chạy Ứng dụng máy trạm: .\start-endpoint-app.ps1" -ForegroundColor Yellow
