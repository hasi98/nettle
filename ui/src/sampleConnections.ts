// SPDX-License-Identifier: GPL-3.0-or-later
// Made-up connections for the ?preview page in a browser. Imported only in development builds.
import type { AppDomainRow, ConnectionRow, GroupRow } from "./types";
import type { Snapshot } from "./utils/devices";

type Host = [
  app: number, address: string, port: number, proto: "tcp" | "udp", domain: string | null, likely: boolean,
  country: string | null, asn: number | null, org: string | null, service: string | null,
];
// Addresses for documentation where possible. The owners show how real network lists write them.
const hosts: Host[] = [
  [1, "198.51.100.18", 443, "tcp", "video.example.com", false, "US", 64500, "Example Video Inc.", "https"],
  [1, "203.0.113.110", 443, "udp", null, false, "US", 15169, "Google LLC", "https"],
  [1, "203.0.113.44", 443, "tcp", "ec2-203-0-113-44.eu-central-1.compute.example.net", true, "DE", 16509, "AMAZON-02", "https"],
  [1, "198.51.100.77", 443, "tcp", null, false, "DE", 16509, "AMAZON-02", "https"],
  [1, "203.0.113.188", 5228, "tcp", null, false, "US", 15169, "Google LLC", null],
  [2, "192.0.2.180", 27015, "udp", null, false, "FR", 32590, "Valve Corporation", null],
  [2, "198.51.100.200", 443, "tcp", "cache3.games.example.net", false, "FR", 64501, "EXAMPLE-GAMES-AS", "https"],
  [2, "239.255.255.250", 1900, "udp", null, false, null, null, null, "ssdp"],
  [2, "192.168.1.255", 27036, "udp", null, false, null, null, null, null],
  [3, "224.0.0.251", 5353, "udp", null, false, null, null, null, "mdns"],
  [3, "192.168.1.31", 8009, "tcp", null, false, null, null, null, null],
  [3, "192.168.1.60", 49671, "tcp", null, false, null, null, null, null],
  [3, "203.0.113.25", 4070, "tcp", null, false, "SE", 64502, "Example Music AB", null],
  [3, "2001:db8:85a3::8a2e:370:7334", 51822, "udp", null, false, "LK", 64503, "Example Telecom (Pvt) Ltd.", null],
  [4, "198.51.100.90", 443, "tcp", "files.example.com", false, "IE", 8075, "Microsoft Corporation", "https"],
  [4, "192.168.1.1", 53, "udp", null, false, null, null, null, "domain"],
  [4, "203.0.113.200", 12345, "tcp", null, false, null, null, null, null],
  [4, "fe80::1c2d:3eff:fe4f:5a6b", 5355, "udp", null, false, null, null, null, null],
];

const now = () => Math.floor(Date.now() / 1000);
const connections = (): ConnectionRow[] => hosts.flatMap(([app_id, remote_addr, remote_port, proto, domain, likely, country_code, asn, asn_org, service], i) =>
  (["in", "out"] as const).map((direction, j): ConnectionRow => ({
    id: i * 2 + j + 1, app_id, day_ts: now() - 40_000, direction, proto, remote_addr, remote_port,
    first_seen: now() - 9000 - i * 700, last_seen: now() - i * 41 - j,
    bytes_down: j ? 0 : Math.round(8.4e7 / (i + 1) ** 1.6), bytes_up: j ? Math.round(6.1e6 / (i + 1) ** 1.4) : 0,
    domain, domain_source: domain ? (likely ? "reverse-dns" : "dns-query") : null, domain_is_hint: likely,
    country_code, asn, asn_org, service, likely_encrypted: remote_port === 443,
  })));

function groups(by: string, app: number | null): GroupRow[] {
  const found = new Map<string, GroupRow>();
  for (const c of connections()) {
    if (app != null && c.app_id !== app) continue;
    const [key, label] = ({
      host: [c.domain ?? c.remote_addr, c.domain ?? c.remote_addr],
      country: [c.country_code ?? "unknown", c.country_code ?? "unknown"],
      asn: [c.asn == null ? "unknown" : String(c.asn), c.asn_org ?? "unknown"],
      port: [String(c.remote_port), c.service ? `${c.remote_port} (${c.service})` : String(c.remote_port)],
      protocol: [c.proto, c.proto.toUpperCase()],
    } as Record<string, [string, string]>)[by];
    const group = found.get(key) ?? { key, label, country_code: ["port", "protocol"].includes(by) ? null : c.country_code, bytes_down: 0, bytes_up: 0, connection_count: 0 };
    group.bytes_down += c.bytes_down;
    group.bytes_up += c.bytes_up;
    group.connection_count += 1;
    found.set(key, group);
  }
  return [...found.values()].sort((a, b) => b.bytes_down + b.bytes_up - a.bytes_down - a.bytes_up);
}

const device = (mac: string, ip: string, alias: string | null, name: string | null, manufacturer: string | null) => (
  { key: `mac:${mac}`, mac, alias, name, manufacturer, addresses: [ip], first_seen: now() - 900_000, last_seen: now() - 300 });

function devices(): Snapshot {
  const records = [
    device("02:00:00:00:00:01", "192.168.1.104", null, "DESK-PC", null),
    device("02:00:00:00:00:02", "192.168.1.1", null, null, "Example Networks"),
    device("02:00:00:00:00:03", "192.168.1.31", "Living room speaker", "cast-7f31", "Example Audio"),
  ];
  return {
    networks: [{ id: "home", name: "Home", local_mac: "02:00:00:00:00:01", subnets: [{ address: "192.168.1.104", prefix: 24 }] }], selected: "home",
    preferences: { auto_scan: false, interval_minutes: 10, last_scan: now() - 300, baseline: true },
    scan: { phase: "complete", completed: 254, total: 254, error: null },
    records, observations: records.map(r => ({ ip: r.addresses[0], mac: r.mac, name: r.name, online: true })),
  };
}

export function answer(command: string, args: Record<string, unknown>): unknown {
  const app = (args.appId ?? null) as number | null;
  switch (command) {
    case "get_connections": return connections().filter(c => c.app_id === app).sort((a, b) => b.last_seen - a.last_seen);
    case "get_groups": return groups(String(args.by), app);
    case "get_app_domains":
      return connections().filter(c => c.app_id === app && c.domain && c.direction === "in").map((c): AppDomainRow => (
        { ...c, domain: c.domain!, domain_source: c.domain_source! }));
    case "device_request": return devices();
    default: throw new Error(`No sample answer for ${command}`);
  }
}
