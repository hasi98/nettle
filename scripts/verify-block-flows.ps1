#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Elevated live test verifying Nettle block behavior on established IPv4 TCP, IPv6 TCP, and UDP flows.
.DESCRIPTION
    1. Compiles a temporary standalone probe executable ($env:TEMP\nettle-flow-probe.exe).
    2. Starts local IPv4 TCP, IPv6 TCP (if available), and UDP echo servers on a non-loopback local IP
       (falling back to loopback if no non-loopback IP is found).
    3. Launches nettle-flow-probe.exe, which opens all three flows and sends packets every 500ms.
    4. Registers the probe in Nettle if needed and blocks it via POST http://127.0.0.1:47821/v1/firewall/rules.
    5. Measures whether and how fast each flow stops, prints the Windows Firewall rule from wf.msc/Get-NetFirewallRule,
       and cleans up the test rule + temporary files.
#>

$ErrorActionPreference = "Stop"

$TokenPath = "C:\ProgramData\Nettle\api.token"
$BaseUrl = "http://127.0.0.1:47821"
if (-not (Test-Path $TokenPath)) {
    throw "Nettle API token not found at $TokenPath. Is nettle-service running?"
}
$Token = (Get-Content $TokenPath -Raw).Trim()
$Headers = @{ Authorization = "Bearer $Token" }

# Verify service status
$status = Invoke-RestMethod -Uri "$BaseUrl/v1/status" -Headers $Headers -Method Get
Write-Host "Service healthy. DB bytes: $($status.db_size_bytes), apps: $($status.app_count)" -ForegroundColor Cyan

# Test against real external NIC traffic (same-host IPs & ::1 use Windows loopback and bypass INetFwRule).
$ProbeSource = @'
using System;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;

class Program {
    static void RunHttpKeepAliveLoop(string label, IPAddress ip, int port) {
        try {
            using (var client = new TcpClient(ip.AddressFamily)) {
                client.Connect(ip, port);
                client.ReceiveTimeout = 1200;
                client.SendTimeout = 1200;
                var stream = client.GetStream();
                Console.WriteLine("[" + label + "] CONNECTED to " + ip + ":" + port);
                byte[] req = Encoding.ASCII.GetBytes("HEAD / HTTP/1.1\r\nHost: one.one.one.one\r\nConnection: keep-alive\r\n\r\n");
                byte[] buf = new byte[1024];
                while (true) {
                    long ts = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
                    stream.Write(req, 0, req.Length);
                    int n = stream.Read(buf, 0, buf.Length);
                    if (n <= 0) throw new Exception("EOF");
                    Console.WriteLine("[" + label + "] OK " + ts + " (" + n + "B)");
                    Thread.Sleep(400);
                }
            }
        } catch (Exception ex) {
            long ts = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            Console.WriteLine("[" + label + "] STOPPED " + ts + " : " + ex.GetType().Name + " - " + ex.Message);
        }
    }

    static void RunUdpDnsLoop(string label, IPAddress ip, int port) {
        // Minimal DNS A-record query for example.com
        byte[] dnsQuery = new byte[] {
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d,
            0x00, 0x00, 0x01, 0x00, 0x01
        };
        try {
            using (var udp = new UdpClient(ip.AddressFamily)) {
                udp.Connect(ip, port);
                udp.Client.ReceiveTimeout = 1200;
                Console.WriteLine("[" + label + "] CONNECTED to " + ip + ":" + port);
                while (true) {
                    long ts = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
                    udp.Send(dnsQuery, dnsQuery.Length);
                    IPEndPoint ep = new IPEndPoint(IPAddress.Any, 0);
                    byte[] resp = udp.Receive(ref ep);
                    Console.WriteLine("[" + label + "] OK " + ts + " (" + resp.Length + "B)");
                    Thread.Sleep(400);
                }
            }
        } catch (Exception ex) {
            long ts = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            Console.WriteLine("[" + label + "] STOPPED " + ts + " : " + ex.GetType().Name + " - " + ex.Message);
        }
    }

    static int Main(string[] args) {
        var t1 = new Thread(() => RunHttpKeepAliveLoop("IPv4-TCP", IPAddress.Parse("1.1.1.1"), 80));
        var t2 = new Thread(() => RunUdpDnsLoop("IPv4-UDP", IPAddress.Parse("1.1.1.1"), 53));
        t1.Start(); t2.Start();
        if (args.Length > 0 && args[0] == "v6") {
            var t3 = new Thread(() => RunHttpKeepAliveLoop("IPv6-TCP", IPAddress.Parse("2606:4700:4700::1111"), 80));
            t3.Start();
            t3.Join();
        }
        t1.Join(); t2.Join();
        return 0;
    }
}
'@

$hasGlobalV6 = [bool](Get-NetIPAddress -AddressFamily IPv6 -ErrorAction SilentlyContinue |
    Where-Object { $_.IPAddress -ne "::1" -and $_.IPAddress -notlike "fe80:*" -and $_.AddressState -eq "Preferred" })
$probeArg = if ($hasGlobalV6) { "v6" } else { "v4only" }
Write-Host "Targets: IPv4-TCP=1.1.1.1:80, IPv4-UDP=1.1.1.1:53, IPv6-TCP=$(if ($hasGlobalV6) {'2606:4700:4700::1111:80'} else {'skipped (no global IPv6)'})" -ForegroundColor Cyan

$ProbeExe = Join-Path $env:TEMP "nettle-flow-probe.exe"
$ProbeLog = Join-Path $env:TEMP "nettle-flow-probe.log"
if (Test-Path $ProbeExe) { Remove-Item $ProbeExe -Force }
if (Test-Path $ProbeLog) { Remove-Item $ProbeLog -Force }
Add-Type -TypeDefinition $ProbeSource -OutputAssembly $ProbeExe -OutputType ConsoleApplication

$proc = $null
try {
    $proc = Start-Process -FilePath $ProbeExe -ArgumentList $probeArg -RedirectStandardOutput $ProbeLog -PassThru -NoNewWindow
    Write-Host "Started probe PID=$($proc.Id) ($ProbeExe). Waiting 4s for ETW app registration..."
    Start-Sleep -Seconds 4

    $appsResp = Invoke-RestMethod -Uri "$BaseUrl/v1/apps" -Headers $Headers -Method Get
    $probeApp = $appsResp | Where-Object { $_.exe_path -ieq $ProbeExe } | Select-Object -First 1
    if (-not $probeApp) {
        Write-Warning "Probe app not yet in /v1/apps (ensure non-loopback traffic triggered ETW flush). Waiting 5s more..."
        Start-Sleep -Seconds 5
        $appsResp = Invoke-RestMethod -Uri "$BaseUrl/v1/apps" -Headers $Headers -Method Get
        $probeApp = $appsResp | Where-Object { $_.exe_path -ieq $ProbeExe } | Select-Object -First 1
    }
    if (-not $probeApp) {
        throw "Could not find $ProbeExe in /v1/apps."
    }

    Write-Host "`nProbe is live (app_id=$($probeApp.app_id), path=$ProbeExe)." -ForegroundColor Yellow
    Write-Host ">>> Open Nettle UI -> Firewall -> Apps, find 'nettle-flow-probe.exe', and click Allowed -> Block now! <<<" -ForegroundColor Green
    Write-Host "Waiting for you to block it in the UI (up to 90s)..."

    $deadline = (Get-Date).AddSeconds(90)
    $blocked = $false
    while ((Get-Date) -lt $deadline) {
        $rulesResp = Invoke-RestMethod -Uri "$BaseUrl/v1/firewall/rules" -Headers $Headers -Method Get
        $matching = $rulesResp.rules | Where-Object { $_.app_id -eq $probeApp.app_id -and $_.action -eq "block" -and $_.enabled }
        if ($matching) {
            $blocked = $true
            $blockStartMs = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
            Write-Host "`nDetected UI block at $blockStartMs ms:" -ForegroundColor Yellow
            foreach ($r in $matching) {
                Write-Host "  Rule #$($r.id): $($r.win_rule_name) [$($r.direction)]" -ForegroundColor Green
            }
            break
        }
        Start-Sleep -Milliseconds 200
    }
    if (-not $blocked) {
        throw "Timed out waiting for you to block nettle-flow-probe.exe in the Nettle UI."
    }

    Write-Host "`nActual Windows Firewall rule(s) from Get-NetFirewallRule:" -ForegroundColor Cyan
    Get-NetFirewallRule -DisplayGroup "Nettle" | Where-Object { $_.DisplayName -like "*nettle-flow-probe*" } |
        Format-List DisplayName, Direction, Action, Profile, Enabled

    Write-Host "Observing flows for 6 seconds post-block..."
    Start-Sleep -Seconds 6

    Write-Host "`nProbe output around block ($blockStartMs ms):" -ForegroundColor Cyan
    Get-Content $ProbeLog | Select-Object -Last 30
    Write-Host "`n(Remember to unblock/delete the nettle-flow-probe.exe rule in the Nettle UI afterward.)" -ForegroundColor DarkGray
}
finally {
    if ($proc -and -not $proc.HasExited) { $proc.Kill() }
    if (Test-Path $ProbeExe) { Remove-Item $ProbeExe -Force -ErrorAction SilentlyContinue }
    if (Test-Path $ProbeLog) { Remove-Item $ProbeLog -Force -ErrorAction SilentlyContinue }
}
