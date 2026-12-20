param(
    [switch]$Silent
)

$ErrorActionPreference = "Stop"
$AppName = "WinTask Inspector"
$Version = "1.0.0"
$Publisher = "WinTask Inspector"
$InstallDir = Join-Path $env:LOCALAPPDATA "WinTaskInspector"
$SourceDir = Split-Path -Parent $MyInvocation.MyCommand.Path

Write-Host "Installing $AppName v$Version to $InstallDir..."

New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null

# Copy executable and uninstaller
Copy-Item -Path (Join-Path $SourceDir "WinTaskInspector.exe") -Destination (Join-Path $InstallDir "WinTaskInspector.exe") -Force
Copy-Item -Path (Join-Path $SourceDir "uninstall.ps1") -Destination (Join-Path $InstallDir "uninstall.ps1") -Force
Copy-Item -Path (Join-Path $SourceDir "uninstall.bat") -Destination (Join-Path $InstallDir "uninstall.bat") -Force

$ExePath = Join-Path $InstallDir "WinTaskInspector.exe"
$UninstallCmd = "`"$InstallDir\uninstall.bat`""

# Create Desktop and Start Menu shortcuts
$WshShell = New-Object -ComObject WScript.Shell

$DesktopDir = [Environment]::GetFolderPath("Desktop")
$DesktopShortcut = $WshShell.CreateShortcut((Join-Path $DesktopDir "$AppName.lnk"))
$DesktopShortcut.TargetPath = $ExePath
$DesktopShortcut.WorkingDirectory = $InstallDir
$DesktopShortcut.Description = "Windows Task Manager & Suspicious Running File Inspector"
$DesktopShortcut.Save()

$StartMenuDir = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs"
New-Item -ItemType Directory -Path $StartMenuDir -Force | Out-Null
$StartShortcut = $WshShell.CreateShortcut((Join-Path $StartMenuDir "$AppName.lnk"))
$StartShortcut.TargetPath = $ExePath
$StartShortcut.WorkingDirectory = $InstallDir
$StartShortcut.Description = "Windows Task Manager & Suspicious Running File Inspector"
$StartShortcut.Save()

# Register in Windows Add or Remove Programs (HKCU - no admin required)
$RegPath = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\WinTaskInspector"
New-Item -Path $RegPath -Force | Out-Null
Set-ItemProperty -Path $RegPath -Name "DisplayName" -Value $AppName
Set-ItemProperty -Path $RegPath -Name "DisplayVersion" -Value $Version
Set-ItemProperty -Path $RegPath -Name "Publisher" -Value $Publisher
Set-ItemProperty -Path $RegPath -Name "InstallLocation" -Value $InstallDir
Set-ItemProperty -Path $RegPath -Name "DisplayIcon" -Value $ExePath
Set-ItemProperty -Path $RegPath -Name "UninstallString" -Value $UninstallCmd
Set-ItemProperty -Path $RegPath -Name "NoModify" -Value 1 -Type DWord
Set-ItemProperty -Path $RegPath -Name "NoRepair" -Value 1 -Type DWord

Write-Host "$AppName installed successfully!"

if (-not $Silent) {
    Start-Process -FilePath $ExePath -WorkingDirectory $InstallDir
}
