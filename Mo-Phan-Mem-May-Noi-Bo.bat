@echo off
chcp 65001 >nul
cd /d "%~dp0"
set "EXE=%~dp0src\UsbSafeImport.App\bin\Debug\net8.0-windows10.0.19041.0\UsbSafeImport.App.exe"
if not exist "%EXE%" (
    echo Dang bien dich Ung dung May Noi Bo...
    powershell -ExecutionPolicy Bypass -File "%~dp0setup-and-build.ps1"
)
echo Dang mo Ung dung May Noi Bo (USB Safe Import)...
start "" "%EXE%"
