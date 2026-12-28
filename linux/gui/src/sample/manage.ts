// SPDX-License-Identifier: GPL-3.0-or-later
// Made-up blocks, alerts, data plan and devices that react to changes like the service does.
import type { Params } from "../api";
import { formatRate } from "../format";
import { sampleProtection } from "../protection/sample";
import { sampleRules } from "../rules/sample";
import type { Alert, AlertKind, Alerts, Device, Devices, Limit, LogEntry, Plan, Rule } from "../types";

const now = () => Math.floor(Date.now() / 1000);
const start = now();
const MINUTE = 60, HOUR = 3600, DAY = 86_400;
const FIREFOX = "/usr/lib/firefox/firefox";
const PROTECTED = ["nettle", "nettled", "sshd", "systemd", "systemd-networkd", "systemd-resolved", "NetworkManager", "wpa_supplicant"];

const nameOf = (path: string) => path.split("/").pop() || path;

let rules: Rule[] = [
  { app_name: "python3.12", exe_path: "/usr/bin/python3.12", direction: "out", action: "block", expires_at: start + 42 * MINUTE, enabled: true },
  { app_name: "rclone", exe_path: "/usr/bin/rclone", direction: "in", action: "block", expires_at: null, enabled: true },
  { app_name: "rclone", exe_path: "/usr/bin/rclone", direction: "out", action: "block", expires_at: null, enabled: true },
];
export const protection = sampleProtection([FIREFOX, "/usr/bin/git", "/usr/bin/node", "/usr/bin/curl"].map((path) => ({ name: nameOf(path), path })), "linux");
const autoRules = sampleRules(["/usr/bin/python3.12", "/usr/bin/node", "/usr/bin/git", "/usr/bin/restic", FIREFOX].map((path) => ({ name: nameOf(path), path })));
let limits: Limit[] = [{ app: "dockerd", exe_path: "/usr/bin/dockerd", download_bps: 5_000_000, upload_bps: null }];
let log: LogEntry[] = [
  { ts: start - 6 * MINUTE, action: "create", actor: "cli", detail: "Speed limit: dockerd (/usr/bin/dockerd) down 5.00 MB/s, up no limit" },
  { ts: start - 18 * MINUTE, action: "create", actor: "cli", detail: `python3.12 (/usr/bin/python3.12) created out block rule (expires_at=Some(${start + 42 * MINUTE}))` },
  { ts: start - 5 * HOUR, action: "expire", actor: "service", detail: "curl (/usr/bin/curl) expire out block rule" },
  { ts: start - 6 * HOUR, action: "create", actor: "cli", detail: `curl (/usr/bin/curl) created out block rule (expires_at=Some(${start - 5 * HOUR}))` },
  { ts: start - 2 * DAY, action: "create", actor: "cli", detail: "rclone (/usr/bin/rclone) created out block rule (expires_at=None)" },
  { ts: start - 2 * DAY, action: "create", actor: "cli", detail: "rclone (/usr/bin/rclone) created in block rule (expires_at=None)" },
  { ts: start - 3 * DAY, action: "panic", actor: "cli", detail: "Panic: removed all Nettle firewall rules" },
];

function record(action: string, detail: string, actor = "cli") {
  log = [{ ts: now(), action, detail, actor }, ...log];
}

function expire() {
  const ended = rules.filter((r) => r.expires_at !== null && r.expires_at <= now());
  for (const r of ended) record("expire", `${r.app_name} (${r.exe_path}) expire ${r.direction} block rule`, "service");
  if (ended.length) rules = rules.filter((r) => !ended.includes(r));
}

function refuseProtected(path: string) {
  if (PROTECTED.includes(nameOf(path))) throw new Error(`${nameOf(path)} is a protected system/Nettle process and cannot be blocked.`);
}

function block(path: string, directions: Rule["direction"][], seconds: number | null, replace: boolean) {
  refuseProtected(path);
  const expires_at = seconds === null ? null : now() + seconds;
  const shown = expires_at === null ? "None" : `Some(${expires_at})`;
  for (const direction of directions) {
    const known = rules.some((r) => r.exe_path === path && r.direction === direction);
    rules = [...rules.filter((r) => r.exe_path !== path || r.direction !== direction),
      { app_name: nameOf(path), exe_path: path, direction, action: "block", expires_at, enabled: true }];
    record(known ? "enable" : "create", `${nameOf(path)} (${path}) ${known ? "updated" : "created"} ${direction} block rule (expires_at=${shown})`);
  }
  if (replace) {
    for (const r of rules.filter((r) => r.exe_path === path && !directions.includes(r.direction))) {
      rules = rules.filter((other) => other !== r);
      record("delete", `${r.app_name} (${path}) delete ${r.direction} block rule`);
    }
  }
  return { app: nameOf(path), exe_path: path, expires_at };
}

function unblock(path: string) {
  const removed = rules.filter((r) => r.exe_path === path);
  if (!removed.length) throw new Error(`${nameOf(path)} is not blocked.`);
  rules = rules.filter((r) => r.exe_path !== path);
  for (const r of removed) record("delete", `${r.app_name} (${path}) delete ${r.direction} block rule`);
  const rule = autoRules.blocking(path);
  return { app: nameOf(path), exe_path: path, still_blocked_by: rule && { id: rule.id, name: rule.name } };
}

function limit(path: string, down: number | null, up: number | null, off: boolean, replace: boolean) {
  refuseProtected(path);
  const old = limits.find((l) => l.exe_path === path);
  if (off && !old) throw new Error(`${nameOf(path)} has no speed limit.`);
  const kept = off || replace ? undefined : old;
  const next: Limit = {
    app: old?.app ?? nameOf(path), exe_path: path,
    download_bps: off ? null : down ?? kept?.download_bps ?? null, upload_bps: off ? null : up ?? kept?.upload_bps ?? null,
  };
  limits = limits.filter((l) => l.exe_path !== path);
  if (!off) limits = [...limits, next];
  const speed = (bps: number | null) => bps === null ? "no limit" : formatRate(bps);
  if (off) record("delete", `Speed limit removed: ${next.app} (${path})`);
  else record("create", `Speed limit: ${next.app} (${path}) down ${speed(next.download_bps)}, up ${speed(next.upload_bps)}`);
  return next;
}

const kinds: Record<AlertKind, boolean> = { "new-app": true, "new-hosts": true, spike: true, "data-plan": true, "new-device": true };
let muted: Alerts["muted"] = [{ name: "steam", exe_path: "/usr/lib/steam/steam" }];
const sampleAlert = (id: number, kind: AlertKind, severity: Alert["severity"], path: string | null, title: string, body: string, ago: number): Alert =>
  ({ id, kind, severity, app: path && nameOf(path), exe_path: path, title, body, created_at: start - ago, read: id < 39, notify: severity !== "info" });
let alerts: Alert[] = [
  sampleAlert(42, "data-plan", "high", null, "Data allowance used up: restic (Backups on the mobile plan)", "All 20.00 GB used. Slowed down until the next period starts.", 2 * MINUTE),
  sampleAlert(41, "spike", "high", "/usr/bin/node", "node sent much more than usual", "It uploaded 12.40 GB in the last hour. On other days it sends about 310.00 MB per hour.", 4 * MINUTE),
  sampleAlert(40, "new-app", "info", "/usr/bin/python3.12", "python3.12 used the network for the first time", "It connected to pypi.org.", 22 * MINUTE),
  sampleAlert(39, "new-device", "warning", null, "New device on your network", "Espressif Inc. at 192.168.1.87 (a0:b7:65:12:4e:9c)", 2 * HOUR),
  sampleAlert(38, "new-hosts", "warning", FIREFOX, "firefox contacted many new addresses", "148 addresses in 5 minutes that it did not use before.", 7 * HOUR),
  sampleAlert(37, "data-plan", "warning", null, "80% of the data plan is used", "400.12 GB of 500.00 GB. The period starts again in 9 days.", DAY + HOUR),
  sampleAlert(36, "new-app", "info", "/usr/bin/curl", "curl used the network for the first time", "It connected to github.com.", 3 * DAY),
  ...Array.from({ length: 14 }, (_, i) => sampleAlert(35 - i, "new-app", "info", `/opt/tools/bin/tool-${14 - i}`, `tool-${14 - i} used the network for the first time`, "It connected to updates.example.net.", (4 + i) * DAY)),
];

let plan = { enabled: true, limit_bytes: 500e9, cycle: "monthly" as Plan["cycle"], reset_day: 1, include_lan: false, used: 412.6e9 };

function planAnswer(): Plan {
  const today = new Date();
  today.setHours(0, 0, 0, 0);
  const from = new Date(today);
  const to = new Date(today);
  if (plan.cycle === "daily") to.setDate(to.getDate() + 1);
  else if (plan.cycle === "weekly") {
    from.setDate(from.getDate() - (from.getDay() - plan.reset_day + 7) % 7);
    to.setTime(from.getTime());
    to.setDate(to.getDate() + 7);
  } else {
    from.setDate(plan.reset_day);
    if (from > today) from.setMonth(from.getMonth() - 1);
    to.setTime(from.getTime());
    to.setMonth(to.getMonth() + 1);
  }
  return {
    enabled: plan.enabled, limit_bytes: plan.limit_bytes, cycle: plan.cycle, reset_day: plan.reset_day, include_lan: plan.include_lan,
    cycle_start: from.getTime() / 1000, cycle_end: to.getTime() / 1000, bytes_down: 361.2e9, bytes_up: 51.4e9,
    used_bytes: plan.used, remaining_bytes: Math.max(0, plan.limit_bytes - plan.used), overage_bytes: Math.max(0, plan.used - plan.limit_bytes),
    used_pct: plan.limit_bytes ? plan.used / plan.limit_bytes * 100 : 0,
  };
}

function planSet(p: Params) {
  plan = {
    enabled: true,
    limit_bytes: p.limit_bytes as number ?? plan.limit_bytes, cycle: p.cycle as Plan["cycle"] ?? plan.cycle,
    reset_day: p.reset_day as number ?? plan.reset_day, include_lan: p.include_lan as boolean ?? plan.include_lan, used: p.used_bytes as number ?? plan.used,
  };
  return planAnswer();
}

const SCAN_MS = 6000;
const device = (last: number, name: string | null, mac: string | null, manufacturer: string | null, online: boolean, router = false): Device =>
  ({ name, address: `192.168.1.${last}`, mac, manufacturer, router, online, first_seen: start - (last % 9 + 1) * 9 * DAY, last_seen: online ? start - 8 * MINUTE : start - last % 6 * DAY - 5 * HOUR });
const found: Device[] = [
  device(1, "gateway", "9c:3d:cf:41:0a:10", "NETGEAR", true, true),
  device(12, "nas", "00:11:32:aa:5b:7e", "Synology Incorporated", true),
  device(20, "workshop-printer", "3c:2a:f4:90:11:c2", "Brother Industries, LTD.", true),
  device(34, null, "dc:a6:32:77:03:fe", "Raspberry Pi Trading Ltd", true),
  device(51, "living-room-tv", "64:1c:ae:20:9d:44", "Samsung Electronics Co.,Ltd", false),
  device(66, null, "b2:44:10:9e:77:01", null, true),
  device(87, null, "a0:b7:65:12:4e:9c", "Espressif Inc.", true),
  device(102, null, null, null, false),
  device(140, "old-laptop", "f8:59:71:3b:20:65", "Intel Corporate", false),
];
// `?preview&scanned` starts with a network that was scanned before.
const scannedBefore = new URLSearchParams(globalThis.location?.search ?? "").has("scanned");
const devices: Devices = {
  network: null, auto_scan: false, every_minutes: 15, last_scan: null, scanning: false, progress: 0, error: null, devices: [],
};
let scanStarted = 0;
function finishScan(iface: string) {
  devices.network = { id: "sample", interface: iface, range: "192.168.1.0/24" };
  devices.last_scan = now();
  const names = new Map(devices.devices.map((d) => [d.mac, d.name]));
  devices.devices = found.map((d) => ({ ...d, name: names.has(d.mac) ? names.get(d.mac)! : d.name, last_seen: d.online ? now() : d.last_seen }));
}
if (scannedBefore) { finishScan("wlan0"); devices.last_scan = start - 8 * MINUTE; }
let scanInterface = "wlan0";

function devicesAnswer(): Devices {
  if (devices.scanning) {
    devices.progress = Math.min(100, Math.round((Date.now() - scanStarted) / SCAN_MS * 100));
    if (devices.progress >= 100) { devices.scanning = false; finishScan(scanInterface); }
  }
  return structuredClone(devices);
}

function scan(name: string | null) {
  // Like a computer with two networks, until an interface was chosen once.
  if (!name && !devices.network) throw new Error("This computer is connected to several networks: wlan0 (192.168.1.0/24), docker0 (172.17.0.0/16). Name one interface.");
  if (name && !["wlan0", "docker0"].includes(name)) throw new Error(`There is no usable network on ${name}.`);
  scanInterface = name ?? devices.network!.interface;
  Object.assign(devices, { scanning: true, progress: 0, error: null });
  scanStarted = Date.now();
  return devicesAnswer();
}

function rename(wanted: string, name: string) {
  const target = devices.devices.find((d) => d.mac === wanted || d.address === wanted || d.name === wanted);
  if (!target) throw new Error(`No device matches "${wanted}".`);
  target.name = name || null;
  return { name: target.name, address: target.address, mac: target.mac };
}

/** `undefined` when another file knows the request. */
export function answer(cmd: string, p: Params): unknown {
  expire();
  const path = String(p.app ?? "");
  const ruled = autoRules.answer(cmd, p) ?? protection.answer(cmd, p);
  if (ruled !== undefined) return ruled;
  switch (cmd) {
    case "rules": return { rules };
    case "limits": return { limits, error: null };
    case "log": return { log: log.slice(0, Number(p.limit)) };
    case "block": return block(path, p.directions as Rule["direction"][], p.seconds as number | null, Boolean(p.replace));
    case "unblock": return unblock(path);
    case "limit": return limit(path, p.down as number | null, p.up as number | null, Boolean(p.off), Boolean(p.replace));
    case "panic": {
      const answered = { blocks: rules.length, limits: limits.length, ...autoRules.off() };
      protection.off();
      rules = [];
      limits = [];
      record("panic", "Panic: removed all Nettle firewall rules");
      return answered;
    }
    case "alerts": return {
      unread: alerts.filter((a) => !a.read).length, last_id: alerts[0].id, kinds: { ...kinds }, muted,
      alerts: alerts.filter((a) => (!p.unread || !a.read) && a.id > Number(p.after ?? 0)).slice(0, Number(p.limit)),
    } satisfies Alerts;
    case "alerts_read": {
      const upTo = Number(p.up_to ?? Infinity);
      const changed = alerts.filter((a) => !a.read && a.id <= upTo).length;
      alerts = alerts.map((a) => ({ ...a, read: a.read || a.id <= upTo }));
      return { changed };
    }
    case "alerts_mute":
      muted = muted.filter((m) => m.exe_path !== path);
      if (p.muted) muted = [...muted, { name: nameOf(path), exe_path: path }];
      return { app: nameOf(path), exe_path: path, muted: p.muted };
    case "alerts_kind": kinds[p.kind as AlertKind] = Boolean(p.on); return { kind: p.kind, on: p.on };
    case "plan": return planAnswer();
    case "plan_set": return planSet(p);
    case "plan_off": plan = { ...plan, enabled: false }; return planAnswer();
    case "devices": return devicesAnswer();
    case "device_scan": return scan(p.interface as string | null);
    case "device_rename": return rename(String(p.device), String(p.name));
    case "device_watch":
      devices.auto_scan = Boolean(p.on);
      devices.every_minutes = Number(p.every_minutes ?? devices.every_minutes);
      return devicesAnswer();
    default: return undefined;
  }
}
