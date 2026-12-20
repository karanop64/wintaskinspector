$ErrorActionPreference = "SilentlyContinue"
$AppName = "WinTask Inspector"
$InstallDir = Join-Path $env:LOCALAPPDATA "WinTaskInspector"

# Stop running instance if any
Get-Process -Name "WinTaskInspector" -ErrorAction SilentlyContinue | Stop-Process -Force

# Remove shortcuts
$DesktopLink = Join-Path ([Environment]::GetFolderPath("Desktop")) "$AppName.lnk"
$StartMenuLink = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs\$AppName.lnk"
Remove-Item -Path $DesktopLink -Force -ErrorAction SilentlyContinue
Remove-Item -Path $StartMenuLink -Force -ErrorAction SilentlyContinue

# Remove Uninstall registry key
Remove-Item -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\WinTaskInspector" -Recurse -Force -ErrorAction SilentlyContinue

# Remove install directory (schedule self-cleanup if needed)
if (Test-Path $InstallDir) {
    Start-Process -FilePath "cmd.exe" -ArgumentList "/c timeout /t 2 >nul & rmdir /s /q `"$InstallDir`"" -WindowStyle Hidden
}

Write-Host "$AppName has been uninstalled."
