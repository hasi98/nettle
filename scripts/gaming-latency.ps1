# SPDX-License-Identifier: GPL-3.0-or-later
# Run alongside a match. This does not read game memory or change network settings.
[CmdletBinding()]
param(
    [ValidateRange(1, 7200)][int]$Seconds = 1800,
    [switch]$Internet,
    [ipaddress]$Gateway,
    [string]$OutputDirectory = $PSScriptRoot
)
$ErrorActionPreference = 'Stop'
if (-not $Gateway) {
    $route = Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' |
        Where-Object { $_.NextHop -ne '0.0.0.0' } |
        Sort-Object { $_.RouteMetric + $_.InterfaceMetric } | Select-Object -First 1
    if (-not $route) { throw 'No IPv4 gateway found. Supply -Gateway with your router address.' }
    $Gateway = [ipaddress]$route.NextHop
}
$targets = [ordered]@{ gateway = $Gateway }
if ($Internet) { $targets.internet = [ipaddress]'1.1.1.1' }
$path = Join-Path $OutputDirectory ('nettle-latency-' + (Get-Date -Format yyyyMMdd-HHmmss-fff) + '.csv')
$probes = @{}
$writer = [System.IO.StreamWriter]::new($path, $false)
try {
    $writer.AutoFlush = $true
    $writer.WriteLine('utc,target,status,round_trip_ms')
    foreach ($key in $targets.Keys) { $probes[$key] = [System.Net.NetworkInformation.Ping]::new() }
    Write-Host "Testing the default gateway for up to $Seconds seconds. Ctrl+C stops early."
    if ($Internet) { Write-Host 'Also testing 1.1.1.1. This is an internet comparison, not game server ping.' }
    Write-Host "Saving to $path"
    $clock = [Diagnostics.Stopwatch]::StartNew()
    while ($clock.Elapsed.TotalSeconds -lt $Seconds) {
        $start = $clock.ElapsedMilliseconds
        $utc = [datetime]::UtcNow.ToString('o')
        $pending = @{}
        foreach ($key in $targets.Keys) {
            try { $pending[$key] = $probes[$key].SendPingAsync($targets[$key], 950) }
            catch { $pending[$key] = $null }
        }
        foreach ($key in $targets.Keys) {
            $ms = ''
            try {
                $reply = $pending[$key].GetAwaiter().GetResult()
                $status = $reply.Status.ToString()
                if ($status -eq 'Success') { $ms = $reply.RoundtripTime }
            } catch { $status = 'ProbeError' }
            $writer.WriteLine("$utc,$key,$status,$ms")
        }
        $delay = 1000 - ($clock.ElapsedMilliseconds - $start)
        if ($delay -gt 0) { Start-Sleep -Milliseconds $delay }
    }
} finally {
    $writer.Dispose()
    foreach ($probe in $probes.Values) { $probe.Dispose() }
}
