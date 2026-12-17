# SPDX-License-Identifier: GPL-3.0-or-later
# Build the WebView2 desktop executable, without NSIS or an external service binary.
param([string]$Destination)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$previousConfig = $env:TAURI_CONFIG
Push-Location (Join-Path $root 'ui')
try {
    npm.cmd run build
    if ($LASTEXITCODE) { throw 'Frontend build failed' }
    Set-Location src-tauri
    $env:TAURI_CONFIG = '{"bundle":{"externalBin":[]}}'
    cargo build --locked --release --features custom-protocol,portable --bin ui
    if ($LASTEXITCODE) { throw 'Portable build failed' }
    if (!$Destination) { $Destination = Join-Path $root 'target/portable' }
    New-Item -ItemType Directory -Path $destination -Force | Out-Null
    Copy-Item -LiteralPath 'target/release/ui.exe' -Destination (Join-Path $destination 'Nettle.exe')
    $driverDestination = Join-Path $destination 'windivert'
    New-Item -ItemType Directory -Path $driverDestination -Force | Out-Null
    foreach ($name in @('WinDivert.dll', 'WinDivert64.sys', 'LICENSE.txt')) {
        Copy-Item -LiteralPath (Join-Path $root "vendor/windivert/$name") -Destination $driverDestination
    }
    Get-FileHash -LiteralPath (Join-Path $destination 'Nettle.exe')
} finally {
    $env:TAURI_CONFIG = $previousConfig
    Pop-Location
}
