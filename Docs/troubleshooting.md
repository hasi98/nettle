# Troubleshooting & Recovery

## Service Won't Start
1. Check service status in an elevated PowerShell:
   ```powershell
   Get-Service Nettle
   ```
2. Check the rolling service logs in:
   `%ProgramData%\Nettle\logs\` (e.g., `C:\ProgramData\Nettle\logs\nettle.log.*`)
3. Try running in foreground console mode (stop the service first, then run elevated):
   ```powershell
   & "C:\Program Files\Nettle\nettle-service.exe" stop
   & "C:\Program Files\Nettle\nettle-service.exe" run-console
   ```
4. If the UI reports *"API Token Permission Error"*, verify Interactive Users (`*S-1-5-4`) has read access on `%ProgramData%\Nettle\api.token`:
   ```powershell
   icacls "$env:ProgramData\Nettle\api.token" /grant "*S-1-5-4:(R)"
   ```

## Internet or an App Is Blocked
1. **In the Nettle UI**: Open the **Firewall** tab and choose **Clear all rules**, or use **Panic: Remove all Nettle rules** in the system tray menu.
   Both also turn off everything in [Protection](protection.md). If only one of its features is in the way, turn that one off under **Firewall > Protection**.
2. **If the UI or service is unresponsive**: Run in an elevated PowerShell:
   ```powershell
   & "C:\Program Files\Nettle\nettle-service.exe" panic
   ```
   This removes the firewall rules at once, even if the service or its files are broken. It also tells the service to remove all blocks and speed limits and to turn automatic rules and Protection off, so that nothing comes back. A service that is not running does this when it starts, before it applies anything. The command prints what it did and what it could not do.
3. **Manual Windows fallback**:
   ```powershell
   Remove-NetFirewallRule -Group "Nettle"
   ```
   While the service runs, it makes its rules again. Stop it first with `Stop-Service Nettle`.

   Blocks of **Protection** are not in Windows Firewall. They end when the service stops, and come back when it starts if the feature is still on.

   Or open `wf.msc`, sort/filter by Group `"Nettle"`, and delete the rules.

## Only Some Things Do Not Connect
| What you see | Look here |
| --- | --- |
| A new program does not connect | **Firewall > Protection**: it may wait for your answer. After you allow it, try again in the program. |
| One website or a part of it does not load | **Firewall > Protection > Websites**: load the page again and look at "Blocked just now". Choose **Allow** next to the name that belongs to it. **Check** tells what blocks a website. |
| A blocked website still opens | Restart the browser. If that does not help, turn on **Block encrypted DNS in browsers**. |
| Some websites or apps stopped working | **Blocked countries**: "Blocked today" shows which country and program. Make an exception for the program, or remove the country. |
| No internet, and the page says "VPN is off, internet is blocked" | Connect the VPN, or turn off the **VPN guard**. |
| The VPN does not connect while the VPN guard is on | Choose the program that makes the connection as **VPN program**. It is often a service, not the window of the VPN. |
| No website opens although the VPN is connected | The VPN may use a DNS server outside of it. Turn on the VPN's own DNS, or turn off the **VPN guard**. |

## Where Everything Lives
- **Binaries**: `C:\Program Files\Nettle\`
- **Database & API token**: `%ProgramData%\Nettle\nettle.db`, `%ProgramData%\Nettle\api.token`
- **Service logs**: `%ProgramData%\Nettle\logs\` (7-day rotation)
- **GeoIP databases**: `%ProgramData%\Nettle\geo\`
- **UI settings**: `%APPDATA%\Nettle\ui-settings.json`
- **Window size and position**: `%APPDATA%\Nettle\window.json` (delete it to go back to the usual size)
