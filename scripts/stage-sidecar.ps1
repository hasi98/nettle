# SPDX-License-Identifier: GPL-3.0-or-later
param(
    [switch]$Debug
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$TargetDir = Join-Path $RepoRoot "ui\src-tauri\binaries"
New-Item -ItemType Directory -Force -Path $TargetDir | Out-Null

if ($Debug) {
    cargo build --locked -p nettle-service
    $Src = Join-Path $RepoRoot "target\debug\nettle-service.exe"
} else {
    cargo build --release --locked -p nettle-service
    $Src = Join-Path $RepoRoot "target\release\nettle-service.exe"
}

$Dst = Join-Path $TargetDir "nettle-service-x86_64-pc-windows-msvc.exe"
Copy-Item -Force $Src $Dst
Write-Host "Staged sidecar: $Dst"
