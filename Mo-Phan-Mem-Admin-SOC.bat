@echo off
chcp 65001 >nul
cd /d "%~dp0"
set "EXE=%~dp0src\UsbSafeImport.AdminConsole\bin\Debug\net8.0-windows10.0.19041.0\UsbSafeImport.AdminConsole.exe"
if not exist "%EXE%" (
    echo Dang bien dich Phan mem Quan tri Admin SOC...
    powershell -ExecutionPolicy Bypass -File "%~dp0setup-and-build.ps1"
)
echo Dang mo Phan mem Quan tri Trung tam (Admin SOC Desktop)...
start "" "%EXE%"
