$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

$helperExe = Join-Path $PSScriptRoot "src\UsbSafeImport.Helper\bin\Debug\net8.0-windows10.0.19041.0\UsbSafeImport.Helper.exe"
if (-not (Test-Path $helperExe)) {
    Write-Host "Chưa thấy Helper, đang biên dịch UsbSafeImport.Helper..." -ForegroundColor Yellow
    dotnet build src\UsbSafeImport.Helper\UsbSafeImport.Helper.csproj
}

Write-Host "=== Khởi chạy Admin Helper (Named Pipe --serve) với quyền Administrator (UAC) ===" -ForegroundColor Yellow
Start-Process -FilePath $helperExe -ArgumentList "--serve" -Verb RunAs
