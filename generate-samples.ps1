$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
$worker = Join-Path $PSScriptRoot "src\UsbSafeImport.Worker\bin\Debug\net8.0-windows10.0.19041.0\UsbSafeImport.Worker.exe"
$samples = Join-Path $PSScriptRoot "samples"
& $worker --generate-samples $samples
Get-ChildItem $samples | Format-Table Name, Length
