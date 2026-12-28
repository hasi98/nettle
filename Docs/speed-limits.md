# Speed limits and automatic rules

## Per-app speed limits

Open Firewall, select an application and choose its speed limit action. Enter whole KiB/s for upload and download. Leave either field blank to leave that direction unlimited. Remove the limit to stop shaping that application. Saved limits are restored when the monitoring service starts.

The limit dialog lists detected related programs with eligible helpers selected by default. Deselect any helper to exclude it. Selected programs share one budget per direction, including all their connections. Editing any member opens the group. Existing limits belonging to another group must be removed before adding that program. Steam library games are excluded from Steam helper discovery. Discovery is based on running descendants and known applications in the install folder, so it can miss helpers.

Supported rates range from 64 KiB/s to 1 GiB/s. Windows system applications and Nettle itself are excluded. Existing TCP connections are discovered where Windows exposes their owner. Reconnect existing UDP sessions to apply a limit.

## Whole computer limit

One limit for all internet traffic of the PC, from 64 KiB/s to 1 GiB/s per direction. An empty field means unlimited. Limits per app stay in force inside it.

- **Never slowed:** traffic inside the PC and in the local network (private, link-local, multicast and broadcast addresses), DNS and DHCP. Local devices that are reached by a public IPv6 address count as internet.
- **Small packets** of up to 128 bytes are counted, but never wait and are never dropped. This keeps connections responsive.
- **VPN traffic** is counted once, on the real network adapter. That includes the traffic of the VPN itself, also to private addresses behind it.
- **Not slowed:** traffic that Windows forwards for others, such as virtual machines behind NAT, WSL 2 and the mobile hotspot.

A limit manages bandwidth. It does not promise that every packet is slowed.

## Automatic rules

A rule blocks or slows apps, or slows the whole computer, on a schedule (days and times) or after an amount of data per day, week or month. It can also block websites on a schedule. A rule can hold up to 32 apps or 100 websites, and there can be up to 64 rules.

- If several limits apply to an app, the strictest one wins for each direction. Any block wins over limits. Your own blocks and limits are never changed.
- A schedule uses the clock of the PC. From 22:00 to 06:00 on Monday ends on Tuesday morning. The same time twice means the whole day. Someone who may change the time or the time zone can shift a schedule.
- An allowance counts downloads and uploads of all its apps together, without local traffic. It can be exceeded by a few seconds of traffic. It ends when the next period starts or you raise the amount. Nettle tells you once per period when it is used up.
- When a block starts, open connections of the app are closed.
- Websites are blocked for all programs, and only while the service runs. Restart the browser if a page still opens. See [what this cannot do](protection.md#what-it-cannot-do).
- Blocks of apps need Windows Firewall to be on. They stay while the service is stopped, and the service removes those that are over when it starts. Speed limits end with the service.
- **Clear all rules** also turns off the computer limit and switches off all automatic rules, but keeps them. The same goes for [Protection](protection.md).
- While Nettle is locked, rules keep working and can be looked at, but not changed.

If a settings file is damaged, Nettle says so, leaves the file alone and changes nothing until you save again.

## Runtime and safety

The service uses the unmodified official WinDivert 2.2.2-A DLL and signed x64 driver in the `windivert` directory beside the executable. Keep that directory with the executable. Loading the driver requires administrator privileges. Windows can retain a driver service entry after use. Nettle does not change firewall or Windows security settings to enable shaping. If the driver cannot load, the UI reports the failure and traffic remains unshaped. The limiter releases its handles on shutdown or failure.

The shaper uses a bounded 250 ms queue and a 50 ms pacing allowance. It may drop packets when the queue fills. Rates count IP packet bytes, so application payload rates can be lower. Loopback, link-local, unsupported packet formats and flows without verified ownership pass through. Applying limits takes one system-wide TCP snapshot to discover already established connections. Subsequent connections use WinDivert flow events and cached process identities. A further TCP snapshot is used only under capacity pressure to reclaim stale snapshot entries. UDP relies on flow events. The engine supports up to 256 concurrently shaped flows and reports capacity and discovery failures in Firewall. Flow discovery can leave a transition window, and a limit is not a guarantee that every packet is shaped.

The computer limit uses its own WinDivert handles, below those of the limits per app, so a packet sent on by the app limiter is still counted. Each direction has a queue of at most 150 ms and 32 MiB, and unused time of 40 ms can be caught up on. Exempt traffic is left out by the driver filter and does not leave the kernel. If one of the two limiters fails, the other one goes on, and the traffic of the failed one is released.

## Verification and remaining work

The computer limit is tested with simulated traffic. It still needs live tests at high speed, with a VPN, with PPPoE and with a Hyper-V switch.

The live smoke test exercised two simultaneous downloads sharing a 512 KiB/s limit, a simultaneous 256 KiB/s upload, removing a cap mid-transfer, and applying a cap to an existing TCP connection. See `scripts/test-speed-limits.ps1` for the opt-in elevated test. It transfers data to and from Cloudflare. Results depend on network conditions.

Exact kernel cleanup timing and clean-machine antivirus behavior remain unverified. Treat speed limits as bandwidth management. Unattributed traffic and traffic beyond the flow capacity can pass through. A signed third-party driver can still be blocked by Windows security policy or antivirus. Review any reported error before relying on a limit.

To build a portable executable without an installer, run `scripts/build-portable.ps1`. WebView2 Runtime and administrator approval for monitoring are required.
