# Per-app speed limits

Open Firewall, select an application and choose its speed limit action. Enter whole KiB/s for upload and download. Leave either field blank to leave that direction unlimited. Remove the limit to stop shaping that application. Saved limits are restored when the monitoring service starts.

The limit dialog lists detected related programs with eligible helpers selected by default. Deselect any helper to exclude it. Selected programs share one budget per direction, including all their connections. Editing any member opens the group. Existing limits belonging to another group must be removed before adding that program. Steam library games are excluded from Steam helper discovery. Discovery is based on running descendants and known applications in the install folder, so it can miss helpers.

Supported rates range from 64 KiB/s to 1 GiB/s. Windows system applications and Nettle itself are excluded. Existing TCP connections are discovered where Windows exposes their owner. Reconnect existing UDP sessions to apply a limit.

## Runtime and safety

The service uses the unmodified official WinDivert 2.2.2-A DLL and signed x64 driver in the `windivert` directory beside the executable. Keep that directory with the executable. Loading the driver requires administrator privileges. Windows can retain a driver service entry after use. Nettle does not change firewall or Windows security settings to enable shaping. If the driver cannot load, the UI reports the failure and traffic remains unshaped. The limiter releases its handles on shutdown or failure.

The shaper uses a bounded 250 ms queue and a 50 ms pacing allowance. It may drop packets when the queue fills. Rates count IP packet bytes, so application payload rates can be lower. Loopback, link-local, unsupported packet formats and flows without verified ownership pass through. Applying limits takes one system-wide TCP snapshot to discover already established connections. Subsequent connections use WinDivert flow events and cached process identities. A further TCP snapshot is used only under capacity pressure to reclaim stale snapshot entries. UDP relies on flow events. The engine supports up to 256 concurrently shaped flows and reports capacity and discovery failures in Firewall. Flow discovery can leave a transition window, and a limit is not a guarantee that every packet is shaped.

## Verification and remaining work

The live smoke test exercised two simultaneous downloads sharing a 512 KiB/s limit, a simultaneous 256 KiB/s upload, removing a cap mid-transfer, and applying a cap to an existing TCP connection. See `scripts/test-speed-limits.ps1` for the opt-in elevated test. It transfers data to and from Cloudflare. Results depend on network conditions.

Exact kernel cleanup timing and clean-machine antivirus behavior remain unverified. Treat speed limits as bandwidth management. Unattributed traffic and traffic beyond the flow capacity can pass through. A signed third-party driver can still be blocked by Windows security policy or antivirus. Review any reported error before relying on a limit.

To build a portable executable without an installer, run `scripts/build-portable.ps1`. WebView2 Runtime and administrator approval for monitoring are required.
