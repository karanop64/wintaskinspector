<#
.SYNOPSIS
  Sign WinTaskInspector.exe and WinTaskInspector-Setup.exe with signtool.exe.
.EXAMPLE
  .\sign.ps1 -PfxPath "C:\path\to\cert.pfx" -PfxPassword "your-password"
.EXAMPLE
  .\sign.ps1 -Thumbprint "YOUR_CERT_THUMBPRINT"
#>
param(
    [string]$PfxPath = "",
    [string]$PfxPassword = "",
    [string]$Thumbprint = "",
    [string]$TimestampUrl = "http://timestamp.digicert.com"
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path

# Locate signtool.exe from Windows 10/11 SDK
$SignTool = Get-ChildItem -Path "${env:ProgramFiles(x86)}\Windows Kits\10\bin" -Recurse -Filter "signtool.exe" -ErrorAction SilentlyContinue |
    Where-Object { $_.FullName -match "\\x64\\" } |
    Sort-Object FullName -Descending |
    Select-Object -First 1 -ExpandProperty FullName

if (-not $SignTool) {
    $cmd = Get-Command signtool.exe -ErrorAction SilentlyContinue
    if ($cmd) { $SignTool = $cmd.Source }
}

if (-not $SignTool) {
    throw "signtool.exe not found. Install Windows SDK Signing Tools (e.g. 'winget install Microsoft.WindowsSDK.10.0.26100')."
}

$Targets = @(
    (Join-Path $Root "dist\WinTaskInspector.exe"),
    (Join-Path $Root "dist\WinTaskInspector-Setup.exe")
)

foreach ($File in $Targets) {
    if (-not (Test-Path $File)) {
        Write-Warning "Skipping missing file: $File"
        continue
    }

    Write-Host "Signing $File..."
    if ($PfxPath) {
        & $SignTool sign /fd SHA256 /tr $TimestampUrl /td SHA256 /f $PfxPath /p $PfxPassword $File
    } elseif ($Thumbprint) {
        & $SignTool sign /fd SHA256 /tr $TimestampUrl /td SHA256 /sha1 $Thumbprint $File
    } else {
        & $SignTool sign /fd SHA256 /tr $TimestampUrl /td SHA256 /a $File
    }

    if ($LASTEXITCODE -ne 0) {
        throw "signtool failed for $File with exit code $LASTEXITCODE"
    }

    & $SignTool verify /pa /v $File
}

Write-Host "All binaries signed successfully!"
