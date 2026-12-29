# SPDX-License-Identifier: GPL-3.0-or-later
<#
.SYNOPSIS
  Elevated smoke test for the Nettle NSIS installer (run in a clean VM or Windows Sandbox).
#>
param(
    [Parameter(Mandatory = $true)]
    [string]$InstallerPath,
    [string]$UpgradeInstallerPath,
    [switch]$TestLockedReinstall
)

$ErrorActionPreference = "Stop"

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "installer-smoke.ps1 must be run as Administrator."
}

$InstallDir = "C:\Program Files\Nettle"
$ProgramDataDir = Join-Path $env:ProgramData "Nettle"

Write-Host "1. Silent install: $InstallerPath"
$proc = Start-Process -FilePath $InstallerPath -ArgumentList "/S" -Wait -PassThru
if ($proc.ExitCode -ne 0) { throw "Installer exited with $($proc.ExitCode)" }

foreach ($f in @("ui.exe", "nettle-service.exe", "LICENSE", "THIRD-PARTY-NOTICES.txt", "windivert\WinDivert.dll", "windivert\WinDivert64.sys")) {
    $p = Join-Path $InstallDir $f
    if (-not (Test-Path $p)) { throw "Missing installed file: $p" }
}

$svc = Get-Service -Name "Nettle" -ErrorAction Stop
if ($svc.Status -ne "Running") { throw "Service status is $($svc.Status), expected Running" }

$tokPath = Join-Path $ProgramDataDir "api.token"
if (-not (Test-Path $tokPath)) { throw "Missing api.token at $tokPath" }
$tok = (Get-Content $tokPath -Raw).Trim()
$status = Invoke-RestMethod -Uri "http://127.0.0.1:47821/v1/status" -Headers @{ Authorization = "Bearer $tok" }
Write-Host "   /v1/status OK: version=$($status.version) capture_running=$($status.capture_running)"

if ($TestLockedReinstall) {
    Write-Host "Reinstall with WinDivert files open for shared reads only"
    $locks = @()
    try {
        foreach ($name in @('WinDivert.dll', 'WinDivert64.sys')) {
            $path = Join-Path $InstallDir "windivert\$name"
            $locks += [IO.File]::Open($path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
        }
        $reinstall = Start-Process -FilePath $InstallerPath -ArgumentList "/S" -WindowStyle Hidden -Wait -PassThru
        if ($reinstall.ExitCode -ne 0) { throw "Locked reinstall exited with $($reinstall.ExitCode)" }
        foreach ($lock in $locks) {
            if (!(Test-Path -LiteralPath $lock.Name)) { throw "Missing $($lock.Name)" }
            if (Test-Path -LiteralPath "$($lock.Name).new") { throw "Staged copy still present for $($lock.Name)" }
        }
        if ((Get-Service Nettle).Status -ne 'Running') { throw 'Service stopped after locked reinstall' }
    } finally {
        foreach ($lock in $locks) { $lock.Dispose() }
    }
}

if ($UpgradeInstallerPath) {
    Write-Host "2. Silent upgrade: $UpgradeInstallerPath"
    $uproc = Start-Process -FilePath $UpgradeInstallerPath -ArgumentList "/S" -Wait -PassThru
    if ($uproc.ExitCode -ne 0) { throw "Upgrade installer exited with $($uproc.ExitCode)" }
    $svc2 = Get-Service -Name "Nettle" -ErrorAction Stop
    if ($svc2.Status -ne "Running") { throw "Service status after upgrade is $($svc2.Status)" }
    if (-not (Test-Path $tokPath)) { throw "api.token was lost during upgrade" }
}

Write-Host "3. Silent uninstall (removes rules, keeps ProgramData)"
$uninst = Join-Path $InstallDir "uninstall.exe"
$unproc = Start-Process -FilePath $uninst -ArgumentList "/S" -Wait -PassThru
if ($unproc.ExitCode -ne 0) { throw "Uninstaller exited with $($unproc.ExitCode)" }

Start-Sleep -Seconds 2
if (Get-Service -Name "Nettle" -ErrorAction SilentlyContinue) {
    throw "Service 'Nettle' still exists after uninstall"
}
if (Test-Path $InstallDir) {
    throw "Install directory still exists after uninstall: $InstallDir"
}
$fwRules = Get-NetFirewallRule -Group "Nettle" -ErrorAction SilentlyContinue
if ($fwRules) {
    throw "Leftover Nettle firewall rules found after silent uninstall"
}
if (Get-ScheduledTask -TaskName "*Nettle*" -ErrorAction SilentlyContinue) {
    throw "Leftover Nettle scheduled task found"
}
$runVal = Get-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run" -Name "Nettle" -ErrorAction SilentlyContinue
if ($runVal) {
    throw "Leftover Run registry entry found"
}

Write-Host "Smoke test passed!"
