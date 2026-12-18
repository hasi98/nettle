# SPDX-License-Identifier: GPL-3.0-or-later
# Build an isolated Devices test UI. Does not install or replace the Windows service.
param([string]$Destination)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
if (!$Destination) { $Destination = Join-Path $root 'target/devices-preview' }
$previousConfig = $env:TAURI_CONFIG
Push-Location (Join-Path $root 'ui')
try {
    npm.cmd run build
    if ($LASTEXITCODE) { throw 'Frontend build failed' }
    Set-Location src-tauri
    $env:TAURI_CONFIG = '{"bundle":{"externalBin":[]}}'
    cargo build --locked --release --features custom-protocol,devices-preview --bin ui
    if ($LASTEXITCODE) { throw 'Devices test build failed' }
    New-Item -ItemType Directory -Path $Destination -Force | Out-Null
    $exe = Join-Path $Destination 'Nettle-Devices-Test.exe'
    Copy-Item -LiteralPath 'target/release/ui.exe' -Destination $exe
    Get-FileHash -LiteralPath $exe -Algorithm SHA256
} finally {
    $env:TAURI_CONFIG = $previousConfig
    Pop-Location
}
