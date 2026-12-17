# SPDX-License-Identifier: GPL-3.0-or-later
# Explicit live test. UAC is required for WinDivert. Does not alter firewall rules.
param([switch]$RunElevated, [string]$RunDirectory)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
if ($RunElevated) {
    if (!$RunDirectory -or !(Test-Path -LiteralPath $RunDirectory)) { throw 'Missing test directory' }
    $log = Join-Path $RunDirectory 'results.txt'
    $ErrorActionPreference = 'Continue'
    & (Join-Path $root 'target\debug\examples\speed-smoke.exe') --live (Join-Path $RunDirectory 'curl.exe') (Join-Path $RunDirectory 'upload.bin') 2>&1 | Out-File -LiteralPath $log
    exit $LASTEXITCODE
}
Push-Location $root
try {
    cargo build --locked -p nettle-service --example speed-smoke
    if ($LASTEXITCODE) { throw 'Smoke test build failed' }
    $run = Join-Path $root ('target\limit-lab\speed-smoke-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $run | Out-Null
    $curl = Join-Path $env:SystemRoot 'System32\curl.exe'
    if ((Get-AuthenticodeSignature -LiteralPath $curl).Status -ne 'Valid') { throw 'Windows curl signature check failed' }
    Copy-Item -LiteralPath $curl -Destination (Join-Path $run 'curl.exe')
    [IO.File]::WriteAllBytes((Join-Path $run 'upload.bin'), [byte[]]::new(1MB))
    $config = sc.exe qc WinDivert | Out-String
    if ($LASTEXITCODE -eq 0) {
        if ($config -notmatch 'BINARY_PATH_NAME\s*:\s*\\\?\?\\(.+WinDivert64\.sys)') { throw 'Unrecognized existing WinDivert service path' }
        $driver = $Matches[1].Trim()
        if (!(Test-Path -LiteralPath $driver) -or
            (Get-FileHash -LiteralPath $driver).Hash -ne '8DA085332782708D8767BCACE5327A6EC7283C17CFB85E40B03CD2323A90DDC2') {
            throw 'Existing WinDivert service has a different driver'
        }
    }
    $arguments = "-NoProfile -ExecutionPolicy RemoteSigned -File ""$PSCommandPath"" -RunElevated -RunDirectory ""$run"""
    $process = Start-Process powershell.exe -Verb RunAs -ArgumentList $arguments -Wait -PassThru
    Get-Content -LiteralPath (Join-Path $run 'results.txt')
    if ($process.ExitCode) { throw "Live test failed with exit $($process.ExitCode). Results: $run" }
    Write-Host "Results: $run"
} finally { Pop-Location }
