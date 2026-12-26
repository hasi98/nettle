// SPDX-License-Identifier: GPL-3.0-or-later

// Plain words for ports, from the IANA port list and the documentation of well-known software.
// A port only shows the usual purpose: every program can use every port.

type Proto = "tcp" | "udp";
const PORTS: Array<[ports: string, text: string, proto?: Proto]> = [
  ["20-21", "File transfer (FTP)", "tcp"],
  ["22", "Remote login (SSH)", "tcp"],
  ["23", "Remote login (Telnet)", "tcp"],
  ["25", "Email delivery", "tcp"],
  ["53", "Name lookup (DNS)"],
  ["67-68", "Network setup (DHCP)", "udp"],
  ["80", "Web"],
  ["88", "Sign-in (Kerberos)"],
  ["110", "Email", "tcp"],
  ["123", "Clock sync", "udp"],
  ["135", "Windows services (RPC)", "tcp"],
  ["137-138", "Windows network names", "udp"],
  ["139", "Windows file sharing", "tcp"],
  ["143", "Email", "tcp"],
  ["161-162", "Device status (SNMP)", "udp"],
  ["389", "Company directory (LDAP)"],
  ["443", "Web (encrypted)"],
  ["445", "Windows file sharing", "tcp"],
  ["465", "Sending email (encrypted)", "tcp"],
  ["500", "VPN (IPsec)", "udp"],
  ["515", "Printing", "tcp"],
  ["546-547", "Network setup (DHCP)", "udp"],
  ["554", "Video streaming (RTSP)"],
  ["587", "Sending email", "tcp"],
  ["631", "Printing"],
  ["636", "Company directory (encrypted)", "tcp"],
  ["853", "Name lookup (encrypted)"],
  ["990", "File transfer (encrypted)", "tcp"],
  ["993", "Email (encrypted)", "tcp"],
  ["995", "Email (encrypted)", "tcp"],
  ["1194", "VPN (OpenVPN)"],
  ["1433", "Database (SQL Server)", "tcp"],
  ["1701", "VPN (L2TP)", "udp"],
  ["1723", "VPN (PPTP)", "tcp"],
  ["1883", "Smart devices (MQTT)", "tcp"],
  ["1900", "Device discovery", "udp"],
  ["1935", "Video streaming (RTMP)", "tcp"],
  ["2049", "File sharing (NFS)"],
  ["3074", "Xbox network"],
  ["3306", "Database (MySQL)", "tcp"],
  ["3389", "Remote Desktop"],
  ["3478", "Voice and video calls"],
  ["3702", "Device discovery", "udp"],
  ["4070", "Spotify", "tcp"],
  ["4500", "VPN (IPsec)", "udp"],
  ["5060", "Internet calls (SIP)"],
  ["5061", "Internet calls (encrypted)", "tcp"],
  ["5222", "Chat (XMPP)", "tcp"],
  ["5228-5230", "Google notifications", "tcp"],
  ["5349", "Voice and video calls"],
  ["5353", "Device discovery", "udp"],
  ["5355", "Local name lookup (LLMNR)"],
  ["5357", "Device discovery", "tcp"],
  ["5432", "Database (PostgreSQL)", "tcp"],
  ["5900", "Remote screen (VNC)", "tcp"],
  ["5938", "TeamViewer"],
  ["6379", "Database (Redis)", "tcp"],
  ["6881-6889", "File sharing (BitTorrent)"],
  ["7680", "Windows Update sharing", "tcp"],
  ["8009", "Google Cast", "tcp"],
  ["8080", "Web", "tcp"],
  ["8443", "Web (encrypted)"],
  ["8883", "Smart devices (encrypted)", "tcp"],
  ["9100", "Printing", "tcp"],
  ["17500", "Dropbox on your network"],
  ["19302-19309", "Google calls (Meet)"],
  ["25565", "Minecraft", "tcp"],
  ["27015-27016", "Steam"],
  ["32400", "Plex", "tcp"],
  ["41641", "VPN (Tailscale)", "udp"],
  ["51820", "VPN (WireGuard)", "udp"],
];

const names = new Map<string, string>();
for (const [ports, text, proto] of PORTS) {
  const [first, last = first] = ports.split("-").map(Number);
  for (let port = first; port <= last; port++) {
    for (const way of proto ? [proto] : ["tcp", "udp"]) names.set(`${way}:${port}`, text);
  }
}

export interface PortLabel {
  text: string;
  /** Small second text: the number, when the main text does not have it. */
  port: string | null;
  note: string;
}

/** Without a protocol, as in groups by port, either one counts. `service` is what the monitoring service calls the port. */
export function portLabel(port: number, proto?: string | null, service?: string | null): PortLabel {
  const ways = proto ? [proto.toLowerCase()] : ["tcp", "udp"];
  const text = ways.map(way => names.get(`${way}:${port}`)).find(Boolean) ?? service;
  const number = `port ${port}${proto ? ` (${proto.toUpperCase()})` : ""}`;
  return text
    ? { text, port: String(port), note: `${number[0].toUpperCase()}${number.slice(1)} is normally used for this.` }
    : { text: `Port ${port}`, port: null, note: `No common use is known for ${number}.` };
}
