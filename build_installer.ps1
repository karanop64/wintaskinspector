$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $Root

Write-Host "1. Building standalone desktop WinTaskInspector.exe (Pure Native Software)..."
python -m PyInstaller --noconfirm --clean --onefile --windowed `
    --name WinTaskInspector `
    --icon "assets\app.ico" `
    --version-file "version_info.txt" `
    --add-data "assets;assets" `
    --add-data "update.json;." `
    desktop_app.py
if ($LASTEXITCODE -ne 0) {
    throw "PyInstaller build for WinTaskInspector.exe failed."
}

$DistDir = Join-Path $Root "dist"
$AppExe = Join-Path $DistDir "WinTaskInspector.exe"
$UninstallPs1 = Join-Path $Root "installer\uninstall.ps1"
$UninstallBat = Join-Path $Root "installer\uninstall.bat"

Write-Host "2. Building GUI Windows Installer (WinTaskInspector-Setup.exe)..."
python -m PyInstaller --noconfirm --clean --onefile --windowed `
    --name WinTaskInspector-Setup `
    --icon "assets\app.ico" `
    --version-file "version_info.txt" `
    --add-data "$AppExe;." `
    --add-data "$UninstallPs1;." `
    --add-data "$UninstallBat;." `
    installer\setup_gui.py

if ($LASTEXITCODE -ne 0) {
    throw "PyInstaller build for WinTaskInspector-Setup.exe failed."
}

Write-Host "3. Build complete!"
Get-Item (Join-Path $DistDir "WinTaskInspector.exe"), (Join-Path $DistDir "WinTaskInspector-Setup.exe") |
    Select-Object Name, Length, FullName
