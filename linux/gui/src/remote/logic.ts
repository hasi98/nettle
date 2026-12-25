// SPDX-License-Identifier: GPL-3.0-or-later

import type {
  HostKey, RemoteApp, RemoteDevice, RemoteError, RemoteErrorCode, RemoteHello, RemoteLimit, RemoteLive,
  RemoteRule, RemoteUsage, ServerInput,
} from "../remoteTypes";

/** Text from another computer, without characters that hide or reorder what is shown. */
export function plain(text: string): string {
  return text.replace(/[\u0000-\u001f\u007f-\u009f\u200e\u200f\u202a-\u202e\u2066-\u2069]/g, " ").replace(/\s+/g, " ").trim();
}

/** Only a real two-letter code may become part of a CSS class name. */
export function countryCode(code: string | null): string | null {
  return code && /^[a-z]{2}$/i.test(code) ? code : null;
}

// --- Problems ---

const CODES: readonly RemoteErrorCode[] = [
  "ssh_missing", "host_key_unknown", "host_key_changed", "auth_failed", "unreachable", "not_installed",
  "outdated", "not_running", "no_permission", "not_paired", "other",
];

export function toRemoteError(e: unknown): RemoteError {
  if (e && typeof e === "object" && "message" in e) {
    const { code, message } = e as { code?: RemoteErrorCode; message: unknown };
    return { code: code && CODES.includes(code) ? code : "other", message: String(message) };
  }
  return { code: "other", message: String(e) };
}

export interface Help {
  title: string;
  text: string;
  steps?: string[];
  /** Says where to run `command`. */
  where?: string;
  command?: string;
  after?: string;
}

const INSTALL = "tar xzf nettle-linux-*.tar.gz && cd nettle-linux-*/ && sudo ./install.sh";
const safeWord = (text: string | null | undefined) => (text && /^[A-Za-z0-9._:-]+$/.test(text) && !text.startsWith("-") ? text : null);

/** What went wrong in plain words, and the next step. */
export function problemHelp(code: RemoteErrorCode, device: Pick<RemoteDevice, "kind" | "server">): Help {
  const server = device.kind === "server";
  const user = safeWord(device.server?.user);
  switch (code) {
    case "ssh_missing":
      return {
        title: "This PC has no SSH client",
        text: "Nettle reaches Linux servers with the OpenSSH client of your system. It is not installed here.",
        where: "On Debian or Ubuntu, open a terminal on this PC and run:",
        command: "sudo apt install openssh-client",
        after: "On Fedora the package is called openssh-clients, on Arch openssh. Then try again.",
      };
    case "host_key_unknown":
      return {
        title: "Is this the right server?",
        text: "This PC has not connected to this server before. Compare its fingerprint with the one the server itself shows. If they are the same, it is safe to continue.",
      };
    case "host_key_changed":
      return {
        title: "Stop: this may not be your server",
        text: "It shows a different key than last time. Someone may be pretending to be your server, or it was installed again. Nettle does not connect, to keep you safe.",
        steps: [
          "Ask the person who looks after the server if it was installed again or got new keys.",
          "Only if they say yes: delete the old key of this server from the SSH known_hosts file on this PC, then choose Connect in the menu.",
        ],
      };
    case "auth_failed": {
      const target = `${user ? `${user}@` : ""}${safeWord(device.server?.host) ?? "SERVER"}`;
      const port = device.server?.port ? `-p ${device.server.port} ` : "";
      const file = device.server?.identity_file;
      // Inside quotes the shell does not replace ~ with the home folder.
      const key = file && /^[~/][\w ./()-]*$/.test(file) ? `-i "${file.replace(/^~(?=\/)/, "$HOME")}.pub" ` : "";
      return {
        title: "The server did not accept your key",
        text: "Nettle signs in with your SSH key and never asks for a password. Check the user name and the key file, or add your key to the server.",
        where: "To add your key, open a terminal on this PC and run:",
        command: `ssh-copy-id ${key}${port}${target}`,
        after: "No key yet? Run ssh-keygen first. Then try again.",
      };
    }
    case "unreachable":
      return server ? {
        title: "Can’t reach this server",
        text: "Check that it is turned on, and that the address and port are right. A firewall can also block the connection.",
      } : {
        title: "Can’t reach this PC",
        text: "Check that:",
        steps: [
          "it is turned on and uses the same network as this PC",
          "Nettle is open there, or in the tray",
          "remote control is on there, under Remote > This PC",
          "if it runs Linux, its firewall lets Nettle through. Remote > This PC there shows how",
        ],
      };
    case "not_installed":
      return server ? {
        title: "Nettle is not installed on this server",
        text: "Download Nettle for Linux to the server first.",
        where: "Then run this on the server, in the folder with the download:",
        command: INSTALL,
        after: "Then try again.",
      } : {
        title: "Nettle is not installed on that PC",
        text: "Install Nettle on that PC, open it, and turn on remote control under Remote > This PC.",
      };
    case "outdated":
      return server ? {
        title: "Nettle on this server is too old",
        text: "Download the newest Nettle for Linux to the server first.",
        where: "Then run this on the server, in the folder with the download:",
        command: INSTALL,
        after: "Your history and rules stay. Then try again.",
      } : {
        title: "Nettle on that PC is too old",
        text: "Install the newest Nettle on that PC. On Windows, open Settings > Updates there. Then try again.",
      };
    case "not_running":
      return server ? {
        title: "Nettle is not running on this server",
        text: "It is installed, but its service is stopped.",
        where: "Run this on the server:",
        command: "sudo systemctl enable --now nettled",
        after: "Then try again.",
      } : {
        title: "Nettle is not monitoring on that PC",
        text: "On Windows, open Nettle on that PC and press Start monitoring at the top. On Linux, start the nettled service there. Then try again.",
      };
    case "no_permission":
      return server ? {
        title: "This user is not allowed to use Nettle",
        text: `Add ${user ?? "the user"} to the nettle group on the server.`,
        where: "Run this on the server:",
        command: `sudo usermod -aG nettle ${user ?? "$USER"}`,
        after: "Then connect again.",
      } : {
        title: "That PC does not allow this",
        text: "To change what you may do, open Nettle on that PC and go to Remote > This PC.",
      };
    case "not_paired":
      return {
        title: "That PC no longer knows this one",
        text: "It was removed from the list on that PC. Remove it here too, then add it again with a new code.",
      };
    case "other":
      return {
        title: "Something went wrong",
        text: "Try again. If it keeps happening, the details below can help.",
      };
  }
}

/** The command that prints, on the server, the fingerprint to compare with. */
export function hostKeyCommand(keys: HostKey[]): string {
  const type = ["ed25519", "ecdsa", "rsa"].find(t => keys.some(k => k.key_type.toLowerCase().includes(t))) ?? "ed25519";
  return `ssh-keygen -lf /etc/ssh/ssh_host_${type}_key.pub`;
}

/** Why nothing can be changed on a computer that is view only. */
export function viewOnlyReason(device: Pick<RemoteDevice, "kind" | "server">): string {
  if (device.kind === "pc") return "To allow changes, open Nettle on that PC and go to Remote > This PC.";
  return device.server?.view_only
    ? "You added this server as view only. To allow changes, choose Edit in the menu."
    : "The server does not let this user block or limit apps.";
}

/** Some messages about this PC end with `run in a terminal: COMMAND`. */
export function splitCommand(text: string): { message: string; command: string | null } {
  const [, message, command] = /^([^]*\bin a terminal:)\s+(\S[^]*)$/.exec(text) ?? [];
  return command ? { message: plain(message), command: plain(command) } : { message: plain(text), command: null };
}

// --- Server form ---

export interface ServerFields { name: string; host: string; user: string; port: string; key: string; view_only: boolean }

export function serverFields(server: ServerInput | null): ServerFields {
  return {
    name: server?.name ?? "", host: server?.host ?? "", user: server?.user ?? "", port: server?.port ? String(server.port) : "",
    key: server?.identity_file ?? "", view_only: server?.view_only ?? false,
  };
}

/** Turns the form into server details, or says which field needs another look. */
export function readServerFields(form: ServerFields): { input: ServerInput } | { field: keyof ServerFields; error: string } {
  let host = form.host.trim();
  let user = form.user.trim();
  // People often paste `user@address`.
  const at = host.lastIndexOf("@");
  if (at > 0) {
    user ||= host.slice(0, at);
    host = host.slice(at + 1);
  }
  if (!host) return { field: "host", error: "Type the address of the server." };
  if (/[\s/\\"'@]/.test(host) || host.startsWith("-")) return { field: "host", error: "Use a name like server.example.com or an IP address." };
  if (/[\s"'@]/.test(user) || user.startsWith("-")) return { field: "user", error: "The user name cannot have spaces or signs like @." };
  const port = form.port.trim();
  if (port && !(/^\d{1,5}$/.test(port) && Number(port) >= 1 && Number(port) <= 65535)) {
    return { field: "port", error: "Use a number from 1 to 65535." };
  }
  // A path that was copied from a terminal can have quotes.
  const key = form.key.trim().replace(/^(["'])(.*)\1$/, "$2");
  if (/\.pub$/i.test(key)) return { field: "key", error: "Use the private key: the same file name without .pub." };
  return {
    input: {
      name: form.name.trim() || host, host, user, port: port ? Number(port) : null, identity_file: key || null, view_only: form.view_only,
    },
  };
}

// --- Pairing code ---

export const CODE_LENGTH = 8;

export function codeDigits(text: string): string {
  return text.normalize("NFKC").replace(/\D/g, "").slice(0, CODE_LENGTH);
}

/** 12345678 becomes "1234 5678", the way the other PC shows it. */
export function formatCode(text: string): string {
  return codeDigits(text).replace(/^(\d{4})(?=\d)/, "$1 ");
}

export function countdown(expiresAt: number, now: number): string {
  const left = Math.max(0, Math.ceil(expiresAt - now));
  return `${Math.floor(left / 60)}:${String(left % 60).padStart(2, "0")}`;
}

// --- Lock ---

export const MIN_PASSCODE = 6;
export const MAX_PASSCODE = 128;

/** Why a new passcode cannot be used yet, or null. Counts like the service does. */
export function newPasscodeProblem(passcode: string, again: string): string | null {
  const length = [...passcode].length;
  if (length < MIN_PASSCODE) return `Use at least ${MIN_PASSCODE} characters.`;
  if (length > MAX_PASSCODE) return `Use at most ${MAX_PASSCODE} characters.`;
  return passcode === again ? null : "The two passcodes are not the same.";
}

// --- Speed limits ---

export type SpeedUnit = "K" | "M";
export interface Speeds { down: number | null; up: number | null }

/** The service accepts 64 KiB/s to 1 GiB/s. */
const MIN_LIMIT = 64 * 1024;
const MAX_LIMIT = 1024 ** 3;

const unitSize = (unit: SpeedUnit, binary: boolean) => (binary ? 1024 : 1000) ** (unit === "K" ? 1 : 2);
export const unitLabel = (unit: SpeedUnit, binary: boolean) => `${unit}${binary ? "iB/s" : "B/s"}`;

/** Reads a typed speed as bytes per second. Empty means no limit. Throws a message for the user. */
export function parseSpeed(text: string, unit: SpeedUnit, binary: boolean): number | null {
  const typed = text.trim();
  if (!typed) return null;
  if (!/^\d+([.,]\d{1,2})?$/.test(typed)) throw new Error("Write a number like 500 or 1.5.");
  const speed = Math.round(Number(typed.replace(",", ".")) * unitSize(unit, binary));
  if (speed < MIN_LIMIT) throw new Error(`The lowest limit is ${Math.ceil(MIN_LIMIT / unitSize("K", binary))} ${unitLabel("K", binary)}.`);
  if (speed > MAX_LIMIT) throw new Error(`The highest limit is ${Math.floor(MAX_LIMIT / unitSize("M", binary))} ${unitLabel("M", binary)}.`);
  return speed;
}

/** How a saved limit is shown in the form. */
export function speedField(speed: number | null, binary: boolean): { text: string; unit: SpeedUnit } {
  const unit: SpeedUnit = speed != null && speed >= unitSize("M", binary) ? "M" : "K";
  return { text: speed == null ? "" : String(Number((speed / unitSize(unit, binary)).toFixed(2))), unit };
}

/**
 * The `limit` requests that turn one setting into another. A request changes only the directions
 * it names, so clearing one of two directions means removing both and setting the other again.
 */
export function limitRequests(before: Speeds, after: Speeds): Array<Speeds & { off: boolean }> {
  if (before.down === after.down && before.up === after.up) return [];
  const off = { down: null, up: null, off: true };
  if (after.down == null && after.up == null) return [off];
  if ((before.down != null && after.down == null) || (before.up != null && after.up == null)) {
    return [off, { ...after, off: false }];
  }
  return [{
    down: after.down === before.down ? null : after.down,
    up: after.up === before.up ? null : after.up,
    off: false,
  }];
}

// --- Apps ---

export interface BlockState { in: boolean; out: boolean; until: number | null }

export interface AppRow {
  path: string;
  name: string;
  down: number;
  up: number;
  todayDown: number;
  todayUp: number;
  block: BlockState | null;
  limit: Speeds | null;
}

/** One row per program path: today's totals, live speeds, blocks and limits. */
export function mergeApps(apps: RemoteApp[], live: RemoteLive["apps"], rules: RemoteRule[], limits: RemoteLimit[]): AppRow[] {
  const rows = new Map<string, AppRow>();
  const row = (path: string, name: string) => {
    let found = rows.get(path);
    if (!found) {
      found = { path, name: plain(name) || plain(path), down: 0, up: 0, todayDown: 0, todayUp: 0, block: null, limit: null };
      rows.set(path, found);
    }
    return found;
  };
  for (const a of apps) {
    const r = row(a.exe_path, a.name);
    r.todayDown = a.today_bytes_down;
    r.todayUp = a.today_bytes_up;
  }
  for (const a of live) {
    const r = row(a.exe_path, a.name);
    r.down = a.down_bps;
    r.up = a.up_bps;
  }
  for (const rule of rules) {
    if (!rule.enabled || rule.action !== "block") continue;
    const r = row(rule.exe_path, rule.app_name);
    // Show a time only when it is the same for everything that is blocked.
    const until = r.block && r.block.until !== rule.expires_at ? null : rule.expires_at;
    r.block = { in: rule.direction === "in" || !!r.block?.in, out: rule.direction === "out" || !!r.block?.out, until };
  }
  for (const l of limits) row(l.exe_path, l.app).limit = { down: l.download_bps, up: l.upload_bps };
  return [...rows.values()];
}

export type AppSort = "name" | "down" | "up" | "today" | "block" | "limit";

export function sortApps(rows: AppRow[], key: AppSort, ascending: boolean): AppRow[] {
  const today = (r: AppRow) => r.todayDown + r.todayUp;
  const value = (r: AppRow) => {
    switch (key) {
      case "down": return r.down;
      case "up": return r.up;
      case "block": return r.block ? 1 : 0;
      case "limit": return r.limit ? 1 : 0;
      default: return today(r);
    }
  };
  const byName = (a: AppRow, b: AppRow) => a.name.localeCompare(b.name) || a.path.localeCompare(b.path);
  const sign = ascending ? 1 : -1;
  return [...rows].sort((a, b) => key === "name"
    ? sign * byName(a, b)
    : sign * (value(a) - value(b)) || today(b) - today(a) || byName(a, b));
}

/** Keeps rows where they are while someone is about to press a button in them. */
export function keepOrder(rows: AppRow[], order: string[]): AppRow[] {
  const place = new Map(order.map((path, i) => [path, i]));
  return [...rows].sort((a, b) => (place.get(a.path) ?? order.length) - (place.get(b.path) ?? order.length));
}

// Programs `nettled` refuses to block or limit, because the server could become unreachable.
const LINUX_PROTECTED = new Set([
  "nettle", "nettled", "sshd", "sshd-session", "sshd-auth", "dropbear", "systemd", "systemd-networkd",
  "systemd-resolved", "NetworkManager", "wpa_supplicant", "iwd", "dhclient", "dhcpcd",
]);

const WINDOWS_PROTECTED = new Set([
  "nettle-service.exe", "nettle-ui.exe", "ui.exe", "nettle-spike.exe", "system", "ntoskrnl.exe", "lsass.exe",
  "services.exe", "wininit.exe", "csrss.exe", "dnscache", "dhcp",
]);

function isUnidentifiedPath(path: string): boolean {
  return !path.trim() || /^(unknown|exited):/i.test(path.trim());
}

function windowsRefusal(path: string): string | null {
  const lower = path.trim().toLowerCase();
  if (/[\\/]windowsapps[\\/]/.test(lower)) return "Microsoft Store (UWP) apps are not supported yet.";
  const file = lower.split(/[\\/]/).pop() ?? lower;
  if (file === "svchost.exe") return "svchost.exe is shared by multiple Windows services; per-service control is a later layer.";
  return WINDOWS_PROTECTED.has(file) ? `${file} is a protected system/Nettle process and cannot be blocked.` : null;
}

/** Why an app on the other computer cannot be blocked or limited, or null. */
export function changeRefusal(path: string, os: RemoteHello["os"]): string | null {
  if (isUnidentifiedPath(path)) return "Nettle does not know which program this is.";
  if (os === "windows") return windowsRefusal(path);
  if (path === "kernel") return "This is traffic of the system itself.";
  return LINUX_PROTECTED.has(path.split("/").pop() ?? "") ? "Protected, so that the computer stays reachable." : null;
}

export function blockedDirections(block: BlockState): string {
  return block.in && block.out ? "" : block.out ? "outgoing" : "incoming";
}

/** Like "47 min left", with spaces that do not break the line. */
export function timeLeft(until: number, now: number): string {
  const minutes = Math.max(1, Math.ceil((until - now) / 60));
  const [amount, unit] = minutes < 90 ? [minutes, "min"] : minutes < 36 * 60 ? [Math.round(minutes / 60), "h"] : [Math.round(minutes / 1440), "days"];
  return `${amount}\u00a0${unit}\u00a0left`;
}

const isToday = (ts: number, now: number) => new Date(ts * 1000).toDateString() === new Date(now * 1000).toDateString();
const clock = (ts: number) => new Date(ts * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });

export function shortDate(ts: number, now: number): string {
  const date = new Date(ts * 1000);
  const thisYear = date.getFullYear() === new Date(now * 1000).getFullYear();
  return date.toLocaleDateString([], { day: "numeric", month: "short", year: thisYear ? undefined : "numeric" });
}

/** The time when it was today, else the date. */
export const seenText = (ts: number, now: number) => (isToday(ts, now) ? clock(ts) : shortDate(ts, now));

/** "until 15:20", with the date when it is not today. */
export const untilText = (until: number, now: number) =>
  `until ${isToday(until, now) ? "" : `${shortDate(until, now)}, `}${clock(until)}`;

// --- Graph and history ---

export type TrailPoint = [ms: number, down: number | null, up: number | null];
export const TRAIL_MS = 5 * 60_000;

/** Adds a reading. A pause in the readings becomes a gap instead of a straight line. */
export function addPoint(trail: TrailPoint[], ms: number, down: number, up: number): TrailPoint[] {
  const next = trail.filter(p => p[0] > ms - TRAIL_MS && p[0] < ms);
  const last = next[next.length - 1];
  if (last && ms - last[0] > 8000) next.push([last[0] + 1, null, null]);
  next.push([ms, down, up]);
  return next;
}

/**
 * Puts the speeds that the other computer remembers in front of those seen here. Its clock can be
 * wrong, so its newest reading counts as now.
 */
export function fillTrail(trail: TrailPoint[], recent: RemoteLive[], ms: number): TrailPoint[] {
  const last = recent[recent.length - 1]?.ts;
  if (!last) return trail;
  let filled: TrailPoint[] = [];
  for (const tick of recent) if (tick.ts <= last) filled = addPoint(filled, ms - (last - tick.ts) * 1000, tick.total_down_bps, tick.total_up_bps);
  const start = filled[0][0];
  return [...trail.filter(p => p[0] < start && p[0] > ms - TRAIL_MS), ...filled, ...trail.filter(p => p[0] > ms)];
}

const DAY = 86_400;

/**
 * The calendar day of a midnight on the other computer, as midnight UTC. Its time zone is not
 * known, but its midnight shows how far it is from UTC.
 */
export function calendarDay(midnight: number): number {
  const here = new Date(midnight * 1000);
  if (here.getHours() === 0 && here.getMinutes() === 0) {
    return Date.UTC(here.getFullYear(), here.getMonth(), here.getDate()) / 1000;
  }
  const rest = midnight % DAY;
  // Up to Hawaii (UTC-10) midnight comes after midnight UTC, else it comes before.
  return rest <= 10 * 3600 ? midnight - rest : midnight - rest + DAY;
}

export interface UsageDay { day: number; down: number; up: number }

/** Every day of the period, also those without traffic. */
export function usageDays(usage: RemoteUsage, days: number): UsageDay[] {
  const start = calendarDay(usage.from);
  const totals = new Map(usage.by_day.map(d => [calendarDay(d.day), d]));
  return Array.from({ length: days }, (_, i) => {
    const day = start + i * DAY;
    const total = totals.get(day);
    return { day, down: total?.bytes_down ?? 0, up: total?.bytes_up ?? 0 };
  });
}

export function dayLabel(day: number): string {
  return new Date(day * 1000).toLocaleDateString(undefined, { day: "numeric", month: "short", timeZone: "UTC" });
}
