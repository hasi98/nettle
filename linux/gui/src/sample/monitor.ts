// SPDX-License-Identifier: GPL-3.0-or-later
import type { Params } from "../api";
import type { Alerts, Breakdown, BreakdownBy, Connection, FeedItem, Flow, LiveApp, History, Live, LiveFlow, OpenPort, Resolution } from "../types";
import { answer as manage, protection } from "./manage";

// A developer's machine that is also a small server. Hosts and addresses are reserved for documentation.

type Row = [exe: string, pid: number, user: string, service: string, proto: string, incoming: boolean, host: string | null,
  addr: string, country: string | null, port: number, usual: string | null, down: number, up: number];

const ROWS: Row[] = [
  ["/usr/lib/firefox/firefox", 4121, "maya", "user session", "udp", false, "video.example.com", "203.0.113.20", "US", 443, "https", 2_400_000, 41_000],
  ["/usr/lib/firefox/firefox", 4121, "maya", "user session", "tcp", false, "www.example.org", "198.51.100.14", "DE", 443, "https", 96_000, 9_000],
  ["/usr/lib/firefox/firefox", 4121, "maya", "user session", "tcp", false, "a-very-long-subdomain-for-assets.static.cdn.example.net", "2001:db8:20::7", "NL", 443, "https", 310_000, 12_000],
  ["/usr/sbin/nginx", 912, "www-data", "nginx.service", "tcp", true, null, "198.51.100.77", "IN", 443, "https", 14_000, 420_000],
  ["/usr/sbin/nginx", 912, "www-data", "nginx.service", "tcp", true, "client-8.example.net", "203.0.113.88", "GB", 443, "https", 9_000, 260_000],
  ["/usr/sbin/nginx", 913, "www-data", "nginx.service", "tcp", true, null, "2001:db8:4::12", "LK", 443, "https", 6_000, 88_000],
  ["/usr/sbin/nginx", 913, "www-data", "nginx.service", "tcp", true, null, "198.51.100.9", "FR", 80, "http", 900, 1_800],
  ["/usr/bin/node", 2210, "deploy", "container api", "tcp", false, "api.payments.example.com", "203.0.113.40", "IE", 443, "https", 22_000, 31_000],
  ["/usr/bin/node", 2210, "deploy", "container api", "tcp", false, "db.internal.example", "192.168.1.30", null, 5432, "postgresql", 140_000, 26_000],
  ["/usr/bin/node", 7345, "maya", "user session", "tcp", false, "registry.example.org", "198.51.100.60", "US", 443, "https", 780_000, 8_000],
  ["/usr/lib/postgresql/16/bin/postgres", 1033, "postgres", "postgresql@16-main.service", "tcp", true, "replica.internal.example", "192.168.1.31", null, 5432, "postgresql", 18_000, 210_000],
  ["/usr/bin/redis-server", 2301, "999", "container cache", "tcp", true, null, "192.168.1.30", null, 6379, "redis", 4_000, 7_000],
  ["/usr/sbin/sshd", 5120, "root", "ssh.service", "tcp", true, "laptop.internal.example", "192.168.1.22", null, 22, "ssh", 1_200, 5_400],
  ["/usr/bin/ssh", 6011, "maya", "user session", "tcp", false, "build.example.com", "203.0.113.120", "SG", 22, "ssh", 3_800, 1_100],
  ["/usr/bin/git", 7402, "maya", "user session", "tcp", false, "git.example.org", "198.51.100.33", "US", 443, "https", 540_000, 6_000],
  ["/usr/bin/dockerd", 780, "root", "docker.service", "tcp", false, "images.example.net", "203.0.113.7", "US", 443, "https", 1_900_000, 22_000],
  ["/usr/lib/systemd/systemd-resolved", 611, "systemd-resolve", "systemd-resolved.service", "udp", false, "dns.example.net", "192.0.2.53", null, 53, "domain", 700, 420],
  ["/usr/sbin/chronyd", 690, "_chrony", "chrony.service", "udp", false, "time.example.net", "192.0.2.123", "SE", 123, "ntp", 90, 90],
  ["/usr/bin/prometheus", 1440, "prometheus", "prometheus.service", "tcp", false, null, "192.168.1.31", null, 9100, null, 12_000, 900],
  ["/usr/bin/python3.12", 8123, "maya", "backup.service", "tcp", false, "storage.example.com", "203.0.113.200", "CA", 443, "https", 5_000, 640_000],
  // Two programs with one name, as on every Ubuntu, and one that has to look up its name.
  ["/usr/lib/snapd/snapd", 802, "root", "snapd.service", "tcp", false, "store.example.net", "203.0.113.61", "GB", 443, "https", 410_000, 5_000],
  ["/snap/snapd/21759/usr/lib/snapd/snapd", 803, "root", "snapd.service", "tcp", false, null, "203.0.113.62", "GB", 443, "https", 120_000, 2_000],
  ["/usr/lib/apt/methods/https", 9120, "_apt", "apt-daily.service", "tcp", false, null, "198.51.100.91", "FR", 443, "https", 250_000, 3_000],
  ["/usr/sbin/avahi-daemon", 655, "avahi", "avahi-daemon.service", "udp", false, null, "224.0.0.251", null, 5353, "mdns", 200, 400],
];

const name = (exe: string) => (exe.startsWith("/usr/lib/apt/methods/") ? "apt" : exe.slice(exe.lastIndexOf("/") + 1));
const COUNTRIES = ["US", "DE", "FR", "GB", "BR", "JP", "ZA", "AU", "PL", "MX"];

/** `&many` in the address adds visitors of nginx, to try long lists. */
const many = new URLSearchParams(globalThis.location?.search ?? "").has("many") ? 1900 : 24;
for (let i = 0; i < many; i += 1) {
  ROWS.push(["/usr/sbin/nginx", 912 + (i % 2), "www-data", "nginx.service", "tcp", true, i % 3 ? null : `visitor-${i}.example.net`,
    `2001:db8:${(i >> 4).toString(16)}::${(i + 16).toString(16)}`, COUNTRIES[(i * 7) % COUNTRIES.length], 443, "https", 300 + i % 90, 4_000 + (i % 17) * 900]);
}

const flowOf = ([exe, pid, user, service, proto, incoming, domain, remote_addr, country, port, service_name]: Row): Flow =>
  ({ app: name(exe), exe_path: exe, pid, user, service, proto, incoming, remote_addr, domain, country, port, service_name });

/** The same second always gives the same traffic. */
function wave(i: number, ts: number): number {
  const swing = 0.55 + 0.45 * Math.sin(ts / (17 + (i * 5) % 40) + i * 1.7);
  const noise = 0.75 + 0.5 * ((Math.sin(ts * 12.9898 + i * 78.233) * 43758.5453) % 1 + 1) % 1;
  // Some connections pause now and then.
  const awake = i % 4 === 1 && Math.floor(ts / 9 + i) % 3 === 0 ? 0 : 1;
  return swing * swing * noise * awake;
}

function flowsAt(ts: number): LiveFlow[] {
  return ROWS.map((row, i) => ({ ...flowOf(row), down_bps: Math.round(row[11] * wave(i, ts)), up_bps: Math.round(row[12] * wave(i, ts + 3)) }))
    .filter((f) => f.down_bps + f.up_bps > 0)
    .sort((a, b) => b.down_bps + b.up_bps - a.down_bps - a.up_bps);
}

const sum = (rows: readonly LiveFlow[], key: "down_bps" | "up_bps") => rows.reduce((total, r) => total + r[key], 0);

function liveAt(ts: number): Live {
  const flows = flowsAt(ts);
  const apps = new Map<string, LiveApp>();
  for (const f of flows) {
    const app = apps.get(f.exe_path) ?? { exe_path: f.exe_path, name: f.app, down_bps: 0, up_bps: 0 };
    app.down_bps += f.down_bps;
    app.up_bps += f.up_bps;
    apps.set(f.exe_path, app);
  }
  return { ts, total_down_bps: sum(flows, "down_bps"), total_up_bps: sum(flows, "up_bps"), dropped_events: 0, apps: [...apps.values()] };
}

const start = Math.floor(Date.now() / 1000);
const now = () => Math.floor(Date.now() / 1000);
const midnight = () => new Date().setHours(0, 0, 0, 0) / 1000;

const totals = (row: Row, i: number, secs: number) => ({
  bytes_down: Math.round(row[11] * secs * (0.05 + (i % 5) * 0.02)), bytes_up: Math.round(row[12] * secs * (0.05 + (i % 5) * 0.02)),
});

function sumBy(rows: Array<{ key: string; label: string; bytes_down: number; bytes_up: number }>) {
  const groups = new Map<string, (typeof rows)[number]>();
  for (const row of rows) {
    const old = groups.get(row.key);
    if (old) { old.bytes_down += row.bytes_down; old.bytes_up += row.bytes_up; } else groups.set(row.key, { ...row });
  }
  return [...groups.values()].sort((a, b) => b.bytes_down + b.bytes_up - a.bytes_down - a.bytes_up);
}

const picked = (app: unknown) => ROWS.filter((r) => typeof app !== "string" || r[0] === app || name(r[0]) === app);
const from = (days: number) => midnight() - (days - 1) * 86_400;

function breakdown(by: BreakdownBy, app: unknown, days: number): Breakdown {
  const rows = picked(app);
  const base = from(days);
  if (by === "hour" || by === "day") {
    const step = by === "hour" ? 3600 : 86_400;
    const down = rows.reduce((t, r) => t + r[11], 0);
    const up = rows.reduce((t, r) => t + r[12], 0);
    const steps = Math.floor((now() - base) / step) + 1;
    return { from: base, by, rows: Array.from({ length: steps }, (_, i) => {
      const ts = base + i * step;
      const hour = by === "hour" ? new Date(ts * 1000).getHours() : 14;
      const busy = (0.03 + 0.12 * Math.max(0, Math.sin(((hour - 6) / 18) * Math.PI))) * (0.6 + 0.4 * Math.sin(i * 2.3));
      const secs = Math.min(step, now() - ts);
      return { key: ts, label: String(ts), bytes_down: Math.round(down * secs * busy), bytes_up: Math.round(up * secs * busy) };
    }) };
  }
  const label = (r: Row): [string, string] => {
    const f = flowOf(r);
    switch (by) {
      case "host": return [f.domain ?? f.remote_addr, f.domain ?? f.remote_addr];
      case "country": return [f.country ?? "unknown", f.country ?? "unknown"];
      case "network": return f.country ? [`645${COUNTRIES.indexOf(f.country) + 10}`, `Example Network ${f.country}`] : ["unknown", "unknown"];
      case "port": {
        const text = f.service_name ? `${f.port} (${f.service_name})` : String(f.port);
        return f.incoming ? [`in:${f.port}`, `${text}, incoming`] : [String(f.port), text];
      }
      case "service": return [f.service, f.service];
      default: return [f.user, f.user];
    }
  };
  return { from: base, by, rows: sumBy(rows.map((r) => {
    const [key, text] = label(r);
    return { key, label: text, ...totals(r, ROWS.indexOf(r), now() - base) };
  })).slice(0, 200) };
}

const STEPS: Record<Resolution, number> = { "1m": 60, "1h": 3600, "1d": 86_400 };

/** `wave` once per step stands for the whole step. Nights are quiet. */
function history(params: Params): History {
  const to = Math.min(number(params.to, now()), now());
  const base = number(params.from, to - 3600);
  const resolution = (params.resolution === "auto" || !params.resolution ? (to - base <= 7200 ? "1m" : to - base <= 3 * 86_400 ? "1h" : "1d") : params.resolution) as Resolution;
  const step = STEPS[resolution];
  const first = resolution === "1d" ? new Date(base * 1000).setHours(0, 0, 0, 0) / 1000 : Math.floor(base / step) * step;
  const starts = Array.from({ length: Math.floor((to - first) / step) + 1 }, (_, i) => first + i * step);
  const busy = (ts: number) => (step === 60 ? 1 : step === 3600 ? 0.1 + Math.max(0, Math.sin(((new Date(ts * 1000).getHours() - 6) / 18) * Math.PI)) : 0.35);
  const series = new Map<string, History["series"][number]>();
  for (const row of picked(params.app)) {
    const i = ROWS.indexOf(row);
    const app = series.get(row[0]) ?? { name: name(row[0]), exe_path: row[0], points: [] };
    starts.forEach((ts, at) => {
      const secs = Math.max(1, Math.min(step, to - ts));
      const part = wave(i, ts / step * 7) * busy(ts) * secs;
      const point = app.points[at] ?? [ts, 0, 0];
      app.points[at] = [ts, point[1] + Math.round(row[11] * part), point[2] + Math.round(row[12] * part)];
    });
    series.set(row[0], app);
  }
  const total = (s: History["series"][number]) => s.points.reduce((all, p) => all + p[1] + p[2], 0);
  return {
    from: base, to, resolution, bucket_secs: step,
    series: [...series.values()].sort((a, b) => total(b) - total(a)).map((s) => ({ ...s, points: s.points.filter((p) => p[1] + p[2] > 0) })),
  };
}

function perApp(secs: number, app?: unknown) {
  return sumBy(picked(app).map((r) => ({ key: r[0], label: name(r[0]), ...totals(r, ROWS.indexOf(r), secs) })))
    .map(({ key, label, bytes_down, bytes_up }) => ({ name: label, exe_path: key, bytes_down, bytes_up }));
}

/** A new connection about every two seconds. */
function feedItem(seq: number): FeedItem {
  return { ...flowOf(ROWS[(seq * 13) % ROWS.length]), seq, ts: start - 400 + seq * 2 };
}

function connections(app: unknown, limit: number): Connection[] {
  return picked(app).map((r) => {
    const f = flowOf(r);
    const i = ROWS.indexOf(r);
    const first = Math.min(now(), midnight() + (i * 397) % 20_000);
    return {
      app: f.app, proto: f.proto, incoming: f.incoming, remote_addr: f.remote_addr, remote_port: f.port, domain: f.domain,
      domain_source: f.domain ? (f.incoming ? "reverse-dns" : "dns-query") : null, country: f.country, organization: f.country ? `Example Network ${f.country}` : null,
      service: f.service_name, first_seen: first, last_seen: Math.max(first, now() - (i * 11) % 9000), ...totals(r, i, now() - midnight()),
    };
  }).sort((a, b) => b.last_seen - a.last_seen).slice(0, limit);
}

const PORTS: OpenPort[] = ([
  ["tcp", "0.0.0.0", 22, "all", "/usr/sbin/sshd", 840, "root", "ssh.service", "ssh"],
  ["tcp", "::", 22, "all", "/usr/sbin/sshd", 840, "root", "ssh.service", "ssh"],
  ["udp", "127.0.0.53", 53, "local", "/usr/lib/systemd/systemd-resolved", 611, "systemd-resolve", "systemd-resolved.service", "domain"],
  ["tcp", "127.0.0.53", 53, "local", "/usr/lib/systemd/systemd-resolved", 611, "systemd-resolve", "systemd-resolved.service", "domain"],
  ["tcp", "0.0.0.0", 80, "all", "/usr/sbin/nginx", 910, "root", "nginx.service", "http"],
  ["tcp", "0.0.0.0", 443, "all", "/usr/sbin/nginx", 910, "root", "nginx.service", "https"],
  ["tcp", "::", 443, "all", "/usr/sbin/nginx", 910, "root", "nginx.service", "https"],
  ["udp", "127.0.0.1", 323, "local", "/usr/sbin/chronyd", 690, "_chrony", "chrony.service", null],
  ["tcp", "127.0.0.1", 631, "local", "/usr/sbin/cupsd", 701, "root", "cups.service", "ipp"],
  ["tcp", "127.0.0.1", 3000, "local", "/usr/bin/node", 7345, "maya", "user session", null],
  ["tcp", "192.168.1.30", 5432, "address", "/usr/lib/postgresql/16/bin/postgres", 1033, "postgres", "postgresql@16-main.service", "postgresql"],
  ["udp", "0.0.0.0", 5353, "all", "/usr/sbin/avahi-daemon", 655, "avahi", "avahi-daemon.service", "mdns"],
  ["tcp", "0.0.0.0", 6379, "all", "/usr/bin/redis-server", 2301, "999", "container cache", "redis"],
  ["tcp", "0.0.0.0", 8080, "all", "/usr/bin/node", 2210, "deploy", "container api", "http-alt"],
  ["tcp", "127.0.0.1", 9090, "local", "/usr/bin/prometheus", 1440, "prometheus", "prometheus.service", null],
] as const).map(([proto, address, port, reach, exe_path, pid, user, service, service_name]) =>
  ({ proto, address, port, reach, app: name(exe_path), exe_path, pid, user, service, service_name }));

const number = (value: unknown, fallback: number) => (typeof value === "number" ? value : fallback);

/** Made-up answers for `?preview`. `undefined` when another file knows the request. */
export function answer(cmd: string, params: Params): unknown {
  const ts = now();
  // `&offline` in the address shows what the app does without the service.
  if (new URLSearchParams(location.search).has("offline")) {
    throw new Error("The Nettle service is not running. Start it with: sudo systemctl start nettled");
  }
  switch (cmd) {
    case "status": {
      const live = liveAt(ts);
      const today = perApp(ts - midnight());
      return {
        version: "0.5.0", uptime_secs: ts - start + 93_000, today_bytes_down: today.reduce((t, a) => t + a.bytes_down, 0),
        today_bytes_up: today.reduce((t, a) => t + a.bytes_up, 0), down_bps: live.total_down_bps, up_bps: live.total_up_bps,
        blocked_apps: 1, limited_apps: 1, uncounted_packets: 0, reverse_dns: true, include_loopback: false, geoip_auto_download: true,
        geoip_date: ts - 9 * 86_400, unread_alerts: (manage("alerts", { after: null, unread: false, limit: 0 }) as Alerts).unread, database_bytes: 18_400_000, metrics_listen: null,
        waiting_programs: protection.waiting(),
      };
    }
    case "live": return liveAt(ts);
    // `&old` in the address behaves like a service that does not know these two yet.
    case "recent":
    case "history": {
      if (new URLSearchParams(location.search).has("old")) throw new Error(`Unknown request: ${cmd}`);
      return cmd === "recent" ? { ticks: Array.from({ length: 300 }, (_, i) => liveAt(ts - 299 + i)) } : history(params);
    }
    case "flows": {
      const flows = flowsAt(ts);
      return { ts, total_down_bps: sum(flows, "down_bps"), total_up_bps: sum(flows, "up_bps"), truncated: false, flows };
    }
    case "feed": {
      const last = Math.floor((ts - start + 400) / 2);
      if (params.after === null) return { last, connections: [] };
      const first = Math.max(1, last - 999, number(params.after, 0) + 1);
      return { last, connections: Array.from({ length: Math.max(0, last - first + 1) }, (_, i) => feedItem(first + i)) };
    }
    case "ports": return { ports: PORTS };
    case "apps": return { apps: perApp(ts - midnight()).map((a, i) => (
      { app_id: i + 1, name: a.name, exe_path: a.exe_path, today_bytes_down: a.bytes_down, today_bytes_up: a.bytes_up })) };
    case "usage": {
      const days = number(params.days, 1);
      const by = breakdown("day", params.app, days);
      return { from: by.from, apps: perApp(ts - by.from, params.app), by_day: by.rows.map((r) => ({ day: r.key, bytes_down: r.bytes_down, bytes_up: r.bytes_up })) };
    }
    case "breakdown": return breakdown(params.by as BreakdownBy, params.app, number(params.days, 1));
    case "connections": return { connections: connections(params.app, number(params.limit, 100)) };
    case "metrics": return { text: "# TYPE nettle_up gauge\nnettle_up 1\n" };
    default: return undefined;
  }
}
