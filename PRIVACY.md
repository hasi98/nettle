# Privacy policy

Nettle has no account, no telemetry and no server of its own. Your traffic history, devices and settings stay on your computer, and the makers of Nettle receive nothing from it.

## When Nettle contacts other computers

| What | Who receives it | When, and how to turn it off |
| --- | --- | --- |
| Reverse DNS lookups of addresses your apps connect to | The DNS server your computer uses | On by default. Windows: **Settings → Privacy & GeoIP**. Linux: `reverse_dns` in `/etc/nettle/config.json` |
| Monthly download of the country and network lists | [DB-IP](https://db-ip.com/about/privacy) | On by default. Windows: **Settings → Privacy & GeoIP**. Linux: `geoip_auto_download` in `/etc/nettle/config.json` |
| Block lists of ads, trackers and malware, checked once a day | [jsDelivr](https://www.jsdelivr.com/terms/privacy-policy) for the lists by HaGeZi, [GitHub](https://docs.github.com/en/site-policy/privacy-policies/github-general-privacy-statement) for the list by AdGuard | Off by default. Only for the lists you turn on, under **Protection > Websites** |
| Check for a new version, and the download if you accept it | [GitHub](https://docs.github.com/en/site-policy/privacy-policies/github-general-privacy-statement) | Windows only. On by default: **Settings → Updates** |
| Device scan | Computers on your local network | Only when you start a scan or turn on auto-scan |
| Remote control | The servers you add, and the PCs you pair | Off until you add a computer or allow remote control |

A download or lookup shows the receiver your internet address, as any connection does. Nettle sends no app names or history with it.

## Blocked websites

Nettle decides on your computer whether a website is blocked. It asks nobody about the websites you open.

- **In memory only:** the last 100 blocked names and the number for today. They are never written to disk and are gone when Nettle or the computer restarts.
- **Saved on your computer:** the websites you block or allow yourself, and the last copy of each block list you turned on.
- **Computers you pair or connect with** can see the blocked names, like the websites your apps contacted.

This does not change what Nettle keeps anyway: the traffic history on your computer has the names of the servers your apps contacted.

## Removing your data

Uninstalling asks whether to delete your history and settings. See [How Nettle for Windows works](Docs/how-it-works.md#uninstall) and the [Linux guide](linux/README.md).

## Questions

[Open an issue](https://github.com/hasi98/nettle/issues). Report security problems privately, as described in [SECURITY.md](SECURITY.md).
