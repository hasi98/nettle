// SPDX-License-Identifier: GPL-3.0-or-later

// Sample computers for the browser preview (`?preview`). Not part of production builds.
//   ?preview&empty     no computers yet
//   ?preview&nobody    no other PC is found on the network
//   ?preview&icons     every app of a PC has a (plain blue) icon
//   ?preview&locked    this PC is locked, with &passcode (it is "secret1") or &managed by another PC
//   ?preview&control   the Windows PC allows changes, so it can be locked like the Linux one
//   ?preview&nolock    the paired PCs cannot be locked: Windows runs the portable Nettle, Linux an older one
//   ?preview&lockme    another PC asks to manage this one after 2 seconds
//   ?preview&asking    another PC asks for access after 2 seconds, on any tab
//   ?preview&rules=…   see ../rules/sample.ts
//   ?preview&protect=… see ../protection/sample.ts
// The code 1234 5678 is right. A server address that contains an error code, such as
// not_installed.example.com, answers with that error. "Show code" leads to a request after 8 seconds.

import type {
  HostStatus, LockStatus, RemoteAccess, RemoteConnection, RemoteDevice, RemoteErrorCode, RemoteHello, RemoteLimit, RemoteRule, RemoteState, ServerInput,
} from "../../remoteTypes";
import { sampleApps } from "../../sampleTraffic";
import { sampleProtection, type SampleProtection } from "../protection/sample";
import { sampleRules, type SampleRules } from "../rules/sample";

type Args = Record<string, unknown>;
interface App { name: string; path: string; down: number; up: number; today: number }
interface Computer { hello: RemoteHello; apps: App[]; rules: RemoteRule[]; limits: RemoteLimit[]; hosts: Array<[app: string, domain: string | null, address: string, country: string | null, port: number, service: string, owner?: string]> }

const options = new URLSearchParams(location.search);
const now = () => Math.floor(Date.now() / 1000);
const SAMPLE_ICON = "iVBORw0KGgoAAAANSUhEUgAAACAAAAAgCAYAAABzenr0AAAAmUlEQVR42sXGEZYCAABF0becv8QgCIIgCIIgCIIgCAYGgiAIgiAIgoEgCILx+rt4cM+5ZHD/mMiwEZFRIyLjRkQmjYhMGxGZNSIyb0Rk0YjIshGRVSMi60ZENo2IbBsR2TUi8tOIyG8jIvtGRA6NiBwbETk1InJuROTSiMi1EZFbIyL3RkT+GhF5NCLybETk1YjIuxGR/0b0BaLi5Jf9TCNjAAAAAElFTkSuQmCC";
const later = (ms: number) => new Promise(resolve => setTimeout(resolve, ms));
const fail = (code: RemoteErrorCode, message: string) => { throw { code, message }; };
const handlers = new Map<string, Set<(payload: unknown) => void>>();
const emit = (event: string, payload: unknown) => handlers.get(event)?.forEach(handler => handler(structuredClone(payload)));

export async function subscribe(event: string, handler: (payload: unknown) => void): Promise<() => void> {
  const set = handlers.get(event) ?? new Set();
  handlers.set(event, set.add(handler));
  return () => { set.delete(handler); };
}

const KB = 1000, MB = 1e6, GB = 1e9;
const linux: Computer = {
  hello: { version: "1.2.0", os: "linux", name: "atlas-web", can_control: true },
  apps: [
    { name: "nginx", path: "/usr/sbin/nginx", down: 420 * KB, up: 3.1 * MB, today: 48.2 * GB },
    { name: "node", path: "/opt/atlas/shop/releases/2026-11-30-build-4821/node_modules/.bin/node", down: 96 * KB, up: 210 * KB, today: 3.4 * GB },
    { name: "postgres", path: "/usr/lib/postgresql/17/bin/postgres", down: 38 * KB, up: 64 * KB, today: 890 * MB },
    { name: "restic", path: "/usr/bin/restic", down: 2 * KB, up: 490 * KB, today: 12.6 * GB },
    { name: "sshd", path: "/usr/sbin/sshd", down: 3 * KB, up: 6 * KB, today: 41 * MB },
    { name: "certbot", path: "/usr/bin/certbot", down: 0, up: 0, today: 184 * KB },
    { name: "apt", path: "/usr/bin/apt", down: 0, up: 0, today: 212 * MB },
    { name: "kernel", path: "kernel", down: 200, up: 300, today: 6.1 * MB },
  ],
  rules: (["in", "out"] as const).map(direction => (
    { app_name: "nc.openbsd", exe_path: "/usr/bin/nc.openbsd", direction, action: "block", expires_at: null, enabled: true })),
  limits: [{ app: "restic", exe_path: "/usr/bin/restic", download_bps: null, upload_bps: 500 * KB }],
  hosts: [
    ["nginx", "crawler.example.net", "198.51.100.24", "US", 443, "https"], ["nginx", null, "203.0.113.77", "LK", 443, "https", "Example Telecom (Pvt) Ltd."],
    ["nginx", "monitor.example.org", "203.0.113.12", "DE", 443, "https"], ["node", "api.payments.example.com", "198.51.100.140", "IE", 443, "https"],
    ["postgres", "replica.atlas.example.com", "192.0.2.45", null, 5432, "postgresql"], ["restic", "eu-central.storage.example.com", "198.51.100.61", "DE", 443, "https"],
    ["sshd", null, "2001:db8:85a3::8a2e:370:7334", "NL", 51822, "", "EXAMPLE-HOSTING-AS"], ["node", null, "10.0.4.12", null, 6379, "redis"], ["certbot", "acme.example.org", "203.0.113.200", "US", 443, "https"],
  ],
};
const windows: Computer = {
  hello: { version: "1.2.0", os: "windows", name: "STUDY-PC", can_control: options.has("control") },
  apps: [
    { name: "Firefox", path: "C:\\Program Files\\Mozilla Firefox\\firefox.exe", down: 1.4 * MB, up: 88 * KB, today: 5.7 * GB },
    { name: "Steam", path: "C:\\Program Files (x86)\\Steam\\steam.exe", down: 6.2 * MB, up: 120 * KB, today: 21.3 * GB },
    { name: "OneDrive", path: "C:\\Program Files\\Microsoft OneDrive\\OneDrive.exe", down: 12 * KB, up: 340 * KB, today: 640 * MB },
    { name: "Host Process for Windows Services", path: "C:\\Windows\\System32\\svchost.exe", down: 4 * KB, up: 3 * KB, today: 96 * MB },
    { name: "System", path: "System", down: 700, up: 400, today: 2.2 * MB },
  ],
  rules: [{ app_name: "Updater", exe_path: "C:\\Program Files\\Example Tools\\updater.exe", direction: "out", action: "block", expires_at: now() + 5400, enabled: true }],
  limits: [{ app: "Steam", exe_path: "C:\\Program Files (x86)\\Steam\\steam.exe", download_bps: 8 * MB, upload_bps: 1 * MB }],
  hosts: [
    ["Firefox", "news.example.org", "203.0.113.5", "GB", 443, "https"], ["Firefox", "video.example.com", "198.51.100.18", "US", 443, "https"],
    ["Steam", "cache3.games.example.net", "192.0.2.180", "FR", 443, "https"], ["OneDrive", "files.example.com", "198.51.100.90", "IE", 443, "https"],
    ["Host Process for Windows Services", "time.example.org", "203.0.113.123", "DE", 123, "ntp"],
  ],
};
const desktop: Computer = {
  hello: { version: "0.2.0", os: "linux", name: "loft-linux", can_control: true },
  apps: [
    { name: "Firefox", path: "/usr/lib/firefox/firefox", down: 2.3 * MB, up: 74 * KB, today: 3.9 * GB },
    { name: "Thunderbird", path: "/usr/lib/thunderbird/thunderbird", down: 9 * KB, up: 4 * KB, today: 118 * MB },
    { name: "Nextcloud", path: "/usr/bin/nextcloud", down: 24 * KB, up: 610 * KB, today: 1.7 * GB },
    { name: "Transmission", path: "/usr/bin/transmission-gtk", down: 880 * KB, up: 120 * KB, today: 6.4 * GB },
    { name: "NetworkManager", path: "/usr/sbin/NetworkManager", down: 200, up: 100, today: 320 * KB },
    { name: "kernel", path: "kernel", down: 100, up: 200, today: 1.4 * MB },
  ],
  rules: [{ app_name: "Telemetry helper", exe_path: "/opt/example/telemetry-helper", direction: "out", action: "block", expires_at: null, enabled: true }],
  limits: [{ app: "Transmission", exe_path: "/usr/bin/transmission-gtk", download_bps: 1 * MB, upload_bps: null }],
  hosts: [
    ["Firefox", "news.example.org", "203.0.113.5", "GB", 443, "https"], ["Nextcloud", "cloud.example.net", "198.51.100.33", "DE", 443, "https"],
    ["Thunderbird", "imap.example.com", "192.0.2.25", "US", 993, "imaps"], ["Transmission", null, "203.0.113.140", "SE", 51413, "", "Example Telecom (Pvt) Ltd."],
  ],
};
const small = (hello: Partial<RemoteHello>): Computer => ({
  ...linux, hello: { ...linux.hello, name: "server", ...hello }, apps: linux.apps.slice(3, 5), rules: [], limits: [], hosts: linux.hosts.slice(5, 7),
});

const server = (name: string, host: string, user: string, more: Partial<ServerInput> = {}): ServerInput =>
  ({ name, host, user, port: null, identity_file: null, view_only: false, ...more });
const addressOf = (s: ServerInput) => `${s.user ? `${s.user}@` : ""}${s.host}${s.port ? `:${s.port}` : ""}`;
const fromServer = (id: string, s: ServerInput): RemoteDevice =>
  ({ id, kind: "server", name: s.name, address: addressOf(s), added_at: now(), server: s, status: { state: "disconnected" } });

let devices: RemoteDevice[] = options.has("empty") ? [] : [
  fromServer("web", server("Web server", "atlas.example.com", "admin")),
  { id: "study", kind: "pc", name: "Study PC", address: "STUDY-PC", added_at: now() - 86_400 * 12, server: null, status: { state: "disconnected" } },
  { id: "loft", kind: "pc", name: "Loft PC", address: "loft-linux", added_at: now() - 86_400 * 3, server: null, status: { state: "disconnected" } },
  fromServer("vault", server("Backup server", "vault-backup.example.net", "backup", { port: 2222 })),
];
const computers = new Map<string, Computer>([["web", linux], ["study", windows], ["loft", desktop]]);
const trusted = new Set(["web"]);
let host: HostStatus = {
  enabled: options.has("asking"), name: "DESK-PC", error: null, pairing: null, request: null, lock_request: null,
  controllers: [{ id: "tablet", name: "GARDEN-LAPTOP", access: "view", paired_at: now() - 86_400 * 20, last_seen: now() - 7200, connected: false }],
};
let searches = 0;
let badCodes = 0;
let request: ReturnType<typeof setTimeout> | undefined;

function setHost(change: Partial<HostStatus>): HostStatus {
  host = { ...host, ...change };
  emit("nettle:remote-host", host);
  return host;
}
const askSoon = (ms: number) => { request = setTimeout(() => setHost({ pairing: null, request: { id: `r${now()}`, name: "KITCHEN-LAPTOP" } }), ms); };
if (options.has("asking")) askSoon(2000);
if (options.has("lockme")) setTimeout(() => setHost({ lock_request: { id: "tablet", name: "GARDEN-LAPTOP" } }), 2000);

const OPEN: LockStatus = { available: true, locked: false, open_until: null, owner: null, has_passcode: false, wait_until: null, admin_account: options.has("admin") };
let lock: LockStatus = {
  ...OPEN, locked: options.has("locked"), has_passcode: options.has("passcode"), owner: options.has("managed") ? { id: "tablet", name: "GARDEN-LAPTOP" } : null,
};
let passcode = "secret1";
let wrong = 0;
const remoteLocks = new Map<string, LockStatus & { mine: boolean }>();
const setLock = (change: Partial<LockStatus>) => { lock = { ...lock, ...change }; emit("nettle:lock-changed", null); };
function checkPasscode(tried: unknown) {
  if (tried === passcode) return;
  if (++wrong < 5) throw "Wrong passcode.";
  setLock({ wait_until: now() + 60 });
  throw "Wrong passcode. Wait 1 minute before the next try.";
}

function setStatus(id: string, status: RemoteState) {
  if (!devices.some(d => d.id === id)) return;
  devices = devices.map(d => (d.id === id ? { ...d, status } : d));
  emit("nettle:remote-state", { id, status });
}

const FAILURES: Partial<Record<RemoteErrorCode, string>> = {
  ssh_missing: "ssh.exe was not found.",
  host_key_changed: "WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!",
  auth_failed: "admin@server: Permission denied (publickey).",
  unreachable: "connect to host server port 22: Connection timed out",
  not_installed: "bash: line 1: nettle: command not found",
  outdated: "Nettle 1.1.0 on the server speaks an older protocol.",
  not_running: "Connection refused: /run/nettle/nettled.sock",
  no_permission: "Permission denied: /run/nettle/nettled.sock",
  not_paired: "The other PC refused the connection.",
  other: "The connection closed unexpectedly.",
};

async function connect(id: string) {
  setStatus(id, { state: "connecting" });
  await later(600);
  const device = devices.find(d => d.id === id);
  if (device?.status.state !== "connecting") return;
  const code = (Object.keys(FAILURES) as RemoteErrorCode[]).find(c => device.server?.host.startsWith(c));
  if (code) return setStatus(id, { state: "error", error: { code, message: FAILURES[code]! } });
  if (device.kind === "server" && !trusted.has(id)) {
    return setStatus(id, { state: "error", error: { code: "host_key_unknown", message: "Host key verification failed." } });
  }
  const computer = computers.get(id) ?? small({ name: device.name, os: device.name === "KITCHEN-LAPTOP" ? "windows" : "linux", can_control: !device.server?.view_only });
  computers.set(id, computer);
  setStatus(id, { state: "connected", hello: computer.hello });
}

const wave = (seed: number) => {
  const t = Date.now() / 1000;
  return Math.max(0, 1 + 0.45 * Math.sin(t / 7 + seed) + 0.25 * Math.sin(t / 2.3 + seed * 3) + (Math.random() - 0.5) * 0.3);
};
const day = (ago: number) => { const d = new Date(); d.setHours(0, 0, 0, 0); d.setDate(d.getDate() - ago); return d.getTime() / 1000; };

const LONG_APPS = options.has("long") ? [
  { name: "Host Process for Example Cloud Synchronisation and Backup Services (64 bit)", exe_path: "C:\\Program Files\\Example Corporation\\Cloud Synchronisation Services\\2026.11.4821.0\\ExampleCloudSynchronisationHost.exe" },
  { name: "ExampleCompanyVideoConferencingAndCollaborationClientLauncher.exe", exe_path: "C:\\Users\\someone\\AppData\\Local\\ExampleCompanyVideoConferencingAndCollaborationClientLauncher.exe" },
] : [];
const ownApps = [...LONG_APPS, ...sampleApps].map(a => ({ name: a.name, path: a.exe_path }));
const ownRules = sampleRules(ownApps);
const ownProtection = sampleProtection(ownApps, "windows");
const computerProtection = new Map<string, SampleProtection>();
function protectionOf(id: string, { apps, hello }: Computer): SampleProtection {
  const found = computerProtection.get(id) ?? sampleProtection(apps, hello.os);
  computerProtection.set(id, found);
  return found;
}
const computerRules = new Map<string, SampleRules>();
function rulesOf(id: string, { apps }: Computer): SampleRules {
  const found = computerRules.get(id) ?? sampleRules(apps);
  computerRules.set(id, found);
  return found;
}
/** Changes on this PC while it is locked are refused like by the service, which also opens the unlock window. */
function changeOwn(command: string, args: Args): unknown {
  if (lock.locked && !lock.open_until) {
    emit("nettle:locked", "main");
    throw "Nettle is locked on this PC.";
  }
  return ownRules.answer(command, args) ?? ownProtection.answer(command, args);
}

function answerRequest(id: string, ask: Args): unknown {
  const computer = computers.get(id);
  if (!computer || devices.find(d => d.id === id)?.status.state !== "connected") return fail("unreachable", "Not connected.");
  const { apps } = computer;
  const app = apps.find(a => a.path === ask.app) ?? { name: String(ask.app).split(/[/\\]/).pop()!, path: String(ask.app) };
  const isBlocked = (path: string) => computer.rules.some(r => r.exe_path === path);
  if (["block", "unblock", "limit", "panic", "computer_limit_set", "auto_rule_save", "auto_rule_delete", "countries_set", "ask_set", "ask_answer", "ask_forget", "vpn_guard_set", "sites_set"].includes(ask.cmd as string) && !computer.hello.can_control) fail("no_permission", "This connection is view only.");
  const ruled = rulesOf(id, computer).answer(ask.cmd as string, ask) ?? protectionOf(id, computer).answer(ask.cmd as string, ask);
  if (ruled !== undefined) return ruled;
  switch (ask.cmd) {
    case "live": {
      const rows = apps.map((a, i) => {
        const limit = computer.limits.find(l => l.exe_path === a.path);
        const rate = (bps: number, max: number | null | undefined) => (isBlocked(a.path) ? 0 : Math.round(Math.min(bps * wave(i * 2 + bps % 7), max ?? Infinity)));
        return { exe_path: a.path, name: a.name, down_bps: rate(a.down, limit?.download_bps), up_bps: rate(a.up, limit?.upload_bps) };
      }).filter(a => a.down_bps + a.up_bps > 0);
      const sum = (key: "down_bps" | "up_bps") => rows.reduce((total, a) => total + a[key], 0);
      return { ts: now(), total_down_bps: sum("down_bps"), total_up_bps: sum("up_bps"), apps: rows };
    }
    case "status": {
      const today = apps.reduce((sum, a) => sum + a.today, 0);
      return {
        version: computer.hello.version, uptime_secs: 86_400, today_bytes_down: today * 0.3, today_bytes_up: today * 0.7, down_bps: 0, up_bps: 0,
        blocked_apps: new Set(computer.rules.map(r => r.exe_path)).size, limited_apps: computer.limits.length,
      };
    }
    case "apps":
      return { apps: apps.map((a, i) => ({ app_id: i + 1, name: a.name, exe_path: a.path, today_bytes_down: a.today * 0.3, today_bytes_up: a.today * 0.7 })) };
    case "icon": return { png: options.has("icons") ? SAMPLE_ICON : null };
    case "rules": return { rules: computer.rules };
    case "limits": return { limits: computer.limits, error: null };
    case "connections":
      return {
        connections: Array.from({ length: 40 }, (_, i): RemoteConnection => {
          const [name, domain, address, country, port, service, owner] = computer.hosts[i % computer.hosts.length];
          return {
            app: name, proto: port === 123 ? "udp" : "tcp", remote_addr: address, remote_port: port, domain, domain_source: domain ? (i % 3 ? "dns-query" : "reverse-dns") : null,
            country, organization: owner ?? null, service: service || null, first_seen: now() - 4000 - i * 60, last_seen: now() - i * 47,
            bytes_down: Math.round(9.1 * MB / (i + 1)), bytes_up: Math.round(2.3 * MB / (i + 2)),
          };
        }),
      };
    case "usage": {
      const days = Number(ask.days);
      const by_day = Array.from({ length: days }, (_, i) => ({ day: day(days - 1 - i), size: (Math.sin(i * 1.7) + 1.4) * 9 * GB }))
        .filter((_, i) => i % 11 !== 4).map(d => ({ day: d.day, bytes_down: d.size * 0.6, bytes_up: d.size * 0.4 }));
      const all = by_day.reduce((sum, d) => sum + d.bytes_down + d.bytes_up, 0) / apps.reduce((sum, a) => sum + a.today, 0);
      return {
        from: day(days - 1), by_day,
        apps: apps.map(a => ({ name: a.name, exe_path: a.path, bytes_down: a.today * all * 0.6, bytes_up: a.today * all * 0.4 })),
      };
    }
    case "block": {
      const expires_at = ask.seconds == null ? null : now() + Number(ask.seconds);
      const rules = (ask.directions as Array<"in" | "out">).map(direction => (
        { app_name: app.name, exe_path: app.path, direction, action: "block" as const, expires_at, enabled: true }));
      computer.rules = [...computer.rules.filter(r => r.exe_path !== app.path), ...rules];
      return {};
    }
    case "unblock": computer.rules = computer.rules.filter(r => r.exe_path !== app.path); return {};
    case "limit": {
      const before = computer.limits.find(l => l.exe_path === app.path);
      computer.limits = computer.limits.filter(l => l.exe_path !== app.path);
      if (!ask.off) {
        computer.limits.push({
          app: app.name, exe_path: app.path,
          download_bps: (ask.down as number | null) ?? before?.download_bps ?? null, upload_bps: (ask.up as number | null) ?? before?.upload_bps ?? null,
        });
      }
      return {};
    }
    case "panic": computer.rules = []; computer.limits = []; rulesOf(id, computer).off(); protectionOf(id, computer).off(); return {};
    default: return fail("other", `Unknown request ${String(ask.cmd)}`);
  }
}

async function run(command: string, args: Args): Promise<unknown> {
  const id = args.id as string;
  const device = devices.find(d => d.id === id);
  await later(120 + Math.random() * 120);
  switch (command) {
    case "remote_list": return devices;
    case "remote_add_server": {
      const added = fromServer(`s${Date.now()}`, args.input as ServerInput);
      if (!options.has("empty")) trusted.add(added.id);
      devices = [...devices, added];
      return added;
    }
    case "remote_update_server": {
      const input = args.input as ServerInput;
      devices = devices.map(d => (d.id === id ? { ...d, name: input.name, address: addressOf(input), server: input } : d));
      const computer = computers.get(id);
      if (computer) computer.hello = { ...computer.hello, can_control: !input.view_only };
      return devices.find(d => d.id === id);
    }
    case "remote_rename": devices = devices.map(d => (d.id === id ? { ...d, name: String(args.name) } : d)); return devices.find(d => d.id === id);
    case "remote_remove": devices = devices.filter(d => d.id !== id); return null;
    case "remote_connect": void connect(id); return null;
    case "remote_disconnect": setStatus(id, { state: "disconnected" }); return null;
    case "remote_request": await later(80); return answerRequest(id, args.request as Args);
    case "remote_icon": return answerRequest(id, { cmd: "icon", app: args.app });
    case "remote_host_keys":
      await later(500);
      return [
        { key_type: "ED25519", fingerprint: "SHA256:7kQ2mXv9LrT4bWc1ZpNf6sYhJd8uGeA3oRiKx5VtMqE" },
        { key_type: "RSA", fingerprint: "SHA256:Bn4tHw0eUyC6gLaS2xPjV9rDk7mQzFi1NcTo8GbWsXR" },
      ];
    case "remote_trust_host": trusted.add(id); return null;
    case "remote_find_pcs":
      return options.has("nobody") || ++searches < 2 ? [] : [{ endpoint_id: "k1f3a9c2", name: "KITCHEN-LAPTOP" }, { endpoint_id: "l8d7e6b5", name: "living-room" }];
    case "remote_pair": {
      if (args.code !== "12345678") {
        await later(700);
        badCodes += 1;
        return fail("other", badCodes < 5 ? `This code is not right. ${5 - badCodes} tries left.` : "Too many wrong tries. Show a new code on the other PC.");
      }
      await later(5000);
      const added: RemoteDevice = { id: String(args.endpointId), kind: "pc", name: String(args.name), address: String(args.name), added_at: now(), server: null, status: { state: "disconnected" } };
      devices = [...devices, added];
      return added;
    }
    case "remote_host_status": return host;
    case "remote_host_enable": clearTimeout(request); return setHost({ enabled: Boolean(args.enabled), pairing: null, request: null });
    case "remote_host_start_pairing":
      clearTimeout(request);
      askSoon(8000);
      return setHost({ pairing: { code: String(Math.floor(1e7 + Math.random() * 9e7)), expires_at: now() + 600 } });
    case "remote_host_stop_pairing": clearTimeout(request); return setHost({ pairing: null });
    case "remote_host_answer": {
      const access = args.access as RemoteAccess | null;
      const controllers = access && host.request
        ? [...host.controllers, { id: args.requestId as string, name: host.request.name, access, paired_at: now(), last_seen: now(), connected: true }] : host.controllers;
      return setHost({ request: null, controllers });
    }
    case "remote_host_set_access":
      return setHost({ controllers: host.controllers.map(c => (c.id === id ? { ...c, access: args.access as RemoteAccess } : c)) });
    case "remote_host_forget": return setHost({ controllers: host.controllers.filter(c => c.id !== id) });
    case "remote_lock_status":
      if (options.has("nolock")) return computers.get(id)?.hello.os === "windows" ? { ...OPEN, available: false, mine: false } : fail("other", "unknown command");
      return remoteLocks.get(id) ?? { ...OPEN, admin_account: true, mine: false };
    case "remote_lock_request":
      setTimeout(() => remoteLocks.set(id, { ...OPEN, locked: true, owner: { id: "us", name: host.name }, mine: true }), 5000);
      return null;
    case "remote_lock_passcode": remoteLocks.set(id, { ...remoteLocks.get(id)!, has_passcode: args.passcode !== null }); return null;
    case "remote_lock_off": remoteLocks.delete(id); return null;
    case "get_computer_limit": return ownRules.answer("computer_limit", args);
    case "set_computer_limit": return changeOwn("computer_limit_set", { down: args.downloadBps, up: args.uploadBps });
    case "get_auto_rules": return ownRules.answer("auto_rules", args);
    case "save_auto_rule": return changeOwn("auto_rule_save", args);
    case "delete_auto_rule": return changeOwn("auto_rule_delete", args);
    case "get_speed_group_related":
      return args.appId === 2 ? [{ name: "Steam Web Helper", exe_path: "Apps/steamwebhelper.exe" }, { name: "Steam Service", exe_path: "Apps/steamservice.exe" }] : [];
    case "get_countries": return ownProtection.answer("countries", args);
    case "set_countries": return changeOwn("countries_set", { enabled: args.enabled, codes: args.codes, except_apps: args.exceptApps });
    case "get_ask": return ownProtection.answer("ask", args);
    case "set_ask": return changeOwn("ask_set", args);
    case "answer_ask": return changeOwn("ask_answer", args);
    case "forget_ask": return changeOwn("ask_forget", args);
    case "get_vpn_guard": return ownProtection.answer("vpn_guard", args);
    case "set_vpn_guard": return changeOwn("vpn_guard_set", { enabled: args.enabled, adapter: args.adapter, programs: args.programs, allow_lan: args.allowLan });
    case "get_sites": return ownProtection.answer("sites", args);
    case "set_sites": {
      const { blockEncryptedDns: block_encrypted_dns, ...sites } = args;
      return changeOwn("sites_set", { ...sites, block_encrypted_dns });
    }
    case "check_site": return ownProtection.answer("sites_check", args);
    case "ask_popup_later": return [];
    case "ask_popup_close": case "ask_popup_open_nettle": document.title = command; return null;
    case "take_pending_protection": return null;
    case "lock_status": return lock;
    case "lock_open": checkPasscode(args.passcode); setLock({ open_until: now() + 600 }); return null;
    case "lock_close": setLock({ open_until: null }); return null;
    case "lock_remove": checkPasscode(args.passcode); setLock(OPEN); return null;
    case "lock_set_passcode": checkPasscode(args.old); passcode = String(args.new); setLock({ has_passcode: args.new !== null }); return null;
    case "lock_as_admin":
      await later(1500);
      if (args.passcode) passcode = String(args.passcode);
      if (args.action === "on") setLock({ ...OPEN, locked: true, has_passcode: Boolean(args.passcode) });
      if (args.action === "off") setLock(OPEN);
      if (args.action === "open") setLock({ open_until: now() + 600 });
      if (args.action === "passcode") setLock({ has_passcode: true, wait_until: null });
      return true;
    case "lock_answer":
      if (args.accept) setLock({ ...OPEN, locked: true, owner: host.lock_request });
      return setHost({ lock_request: null });
    default: throw new Error(`No sample answer for ${command}${device ? "" : " (unknown computer)"}`);
  }
}

export async function answer(command: string, args: Args = {}): Promise<unknown> {
  return structuredClone(await run(command, args));
}
