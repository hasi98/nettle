// SPDX-License-Identifier: GPL-3.0-or-later
import type { AskMark } from "../protection/logic";
import type { AppMark } from "../rules/logic";
import type { AppRow, Limit, Live, LogEntry, Plan, Rule } from "../types";

export type Direction = "in" | "out";

export interface FirewallApp {
  name: string; exe_path: string; today: number; down_bps: number; up_bps: number;
  blocked: Direction[]; limit: Limit | null;
  /** An automatic rule that blocks or slows it now. */
  mark?: AppMark;
  /** It waits for an answer, or got a no, so it cannot connect. */
  ask?: AskMark;
}

const active = (rule: Rule) => rule.enabled && rule.action === "block";

/** One row per program file, also for blocked or limited programs without traffic. */
export function mergeApps(
  apps: AppRow[], live: Live | null, rules: Rule[], limits: Limit[],
  marks: ReadonlyMap<string, AppMark> = new Map(), asking: ReadonlyMap<string, AskMark> = new Map(),
): FirewallApp[] {
  const rows = new Map<string, FirewallApp>();
  const row = (exe_path: string, name: string) => {
    let found = rows.get(exe_path);
    if (!found) {
      found = { name, exe_path, today: 0, down_bps: 0, up_bps: 0, blocked: [], limit: null, mark: marks.get(exe_path), ask: asking.get(exe_path) };
      rows.set(exe_path, found);
    }
    return found;
  };
  for (const app of apps) row(app.exe_path, app.name).today = app.today_bytes_down + app.today_bytes_up;
  for (const app of live?.apps ?? []) Object.assign(row(app.exe_path, app.name), { down_bps: app.down_bps, up_bps: app.up_bps });
  for (const rule of rules) if (active(rule)) row(rule.exe_path, rule.app_name).blocked.push(rule.direction);
  for (const limit of limits) row(limit.exe_path, limit.app).limit = limit;
  return [...rows.values()];
}

/** The service writes this when it could not find the program file of a process. */
export const isUnidentified = (path: string): boolean => !path.startsWith("/");

export interface AppGroup { id: "managed" | "active" | "idle" | "unidentified"; title: string; apps: FirewallApp[] }

/** Programs with rules or limits come first and by name, so that they stay in one place. */
export function groupApps(apps: FirewallApp[]): AppGroup[] {
  const groups: AppGroup[] = [
    { id: "managed", title: "Pinned · Managed apps", apps: [] }, { id: "active", title: "Active Apps", apps: [] },
    { id: "idle", title: "Inactive / Earlier Today", apps: [] }, { id: "unidentified", title: "Unidentified processes", apps: [] },
  ];
  const [managed, active, idle, unidentified] = groups;
  for (const app of apps) {
    const group = isUnidentified(app.exe_path) ? unidentified : app.blocked.length || app.limit || app.mark || app.ask ? managed : app.down_bps + app.up_bps > 0 ? active : idle;
    group.apps.push(app);
  }
  managed.apps.sort((a, b) => a.name.localeCompare(b.name) || a.exe_path.localeCompare(b.exe_path));
  return groups.filter((group) => group.apps.length > 0);
}

/**
 * The service only unblocks whole programs. To let one direction through, the other one is blocked again
 * for the time it still had.
 */
export function allowRequest(rules: Rule[], path: string, way: Direction, now: number): { cmd: "unblock" | "block"; params: Record<string, unknown> } {
  const other = rules.find((r) => active(r) && r.exe_path === path && r.direction !== way && (r.expires_at === null || r.expires_at > now));
  if (!other) return { cmd: "unblock", params: { app: path } };
  const seconds = other.expires_at === null ? null : Math.max(1, Math.ceil(other.expires_at - now));
  return { cmd: "block", params: { app: path, directions: [other.direction], seconds, replace: true } };
}

export function timeLeft(expiresAt: number | null, now: number): string {
  if (expiresAt === null) return "Until unblocked";
  const seconds = expiresAt - now;
  if (seconds <= 0) return "Ending now";
  if (seconds < 60) return "Less than a minute left";
  const minutes = Math.ceil(seconds / 60);
  if (minutes < 60) return `${minutes} min left`;
  if (minutes < 48 * 60) return `${Math.floor(minutes / 60)} h ${minutes % 60} min left`;
  return `${Math.floor(minutes / 1440)} days left`;
}

/** Until midnight here, also on days that are not 24 hours long. */
export function secondsUntilTomorrow(now = new Date()): number {
  const midnight = new Date(now.getFullYear(), now.getMonth(), now.getDate() + 1);
  return Math.max(1, Math.ceil((midnight.getTime() - now.getTime()) / 1000));
}

export type SpeedUnit = "KB" | "MB";
/** The limits of the service: 64 KiB/s to 1 GiB/s. */
const MIN_SPEED = 65_536;
const MAX_SPEED = 1_073_741_824;

/** Bytes per second, null for an empty field, or a message. */
export function parseSpeed(text: string, unit: SpeedUnit): number | null | string {
  if (text.trim() === "") return null;
  const value = Number(text.trim().replace(",", "."));
  if (!Number.isFinite(value)) return "Enter a number, or leave the field empty.";
  const speed = Math.round(value * (unit === "KB" ? 1e3 : 1e6));
  if (speed < MIN_SPEED || speed > MAX_SPEED) return "Choose a speed from 66 KB/s to 1073 MB/s.";
  return speed;
}

export function speedField(speed: number | null | undefined): { text: string; unit: SpeedUnit } {
  if (!speed) return { text: "", unit: "MB" };
  return speed >= 1e6 ? { text: String(+(speed / 1e6).toFixed(6)), unit: "MB" } : { text: String(+(speed / 1e3).toFixed(3)), unit: "KB" };
}

/** Without an app it is about Nettle itself, such as its lock. */
export interface Change { text: string; app: string | null; path: string | null }

/**
 * The service writes: NAME (PATH) created out block rule (expires_at=Some(123)),
 * Speed limit: NAME (PATH) down 1.00 MB/s, up no limit, and Speed limit removed: NAME (PATH).
 */
export function describeChange(entry: LogEntry, time: (seconds: number) => string): Change {
  if (entry.action === "panic") return { text: "All blocks and limits removed", app: "All apps", path: null };
  const limit = /^Speed limit: (.*?) \((\/.*)\) down (no limit|[\d.]+ \w+\/s), up (no limit|[\d.]+ \w+\/s)$/.exec(entry.detail);
  if (limit) return { text: `Speed limit set: download ${limit[3]}, upload ${limit[4]}`, app: limit[1], path: limit[2] };
  const unlimited = /^Speed limit removed: (.*?) \((\/.*)\)$/.exec(entry.detail);
  if (unlimited) return { text: "Speed limit removed", app: unlimited[1], path: unlimited[2] };
  const parts = /^(.*?) \((\/.*)\) \w+ (in|out) \w+ rule(?: \(expires_at=(?:Some\((\d+)\)|None)\))?$/.exec(entry.detail);
  if (!parts) return { text: entry.detail || entry.action, app: null, path: null };
  const [, app, path, direction, until] = parts;
  const what = direction === "in" ? "Inbound" : "Outbound";
  const texts: Record<string, string> = {
    create: `${what} blocked${until ? ` until ${time(Number(until))}` : ""}`,
    enable: `${what} block changed${until ? `, now until ${time(Number(until))}` : ", now until unblocked"}`,
    disable: `${what} block paused`,
    delete: `${what} unblocked`,
    expire: `${what} block ended, its time was up`,
  };
  return { text: texts[entry.action] ?? entry.detail, app, path };
}

export type SizeUnit = "GB" | "TB";
const SIZE = { GB: 1e9, TB: 1e12 };

/** Bytes, null for an empty field, or a message. */
export function parseSize(text: string, unit: SizeUnit, least = 0): number | null | string {
  if (text.trim() === "") return null;
  const value = Number(text.trim().replace(",", "."));
  if (!Number.isFinite(value) || value < 0 || value * SIZE[unit] > 1e15) return "Enter a number up to 1000 TB.";
  const bytes = Math.round(value * SIZE[unit]);
  return bytes < least ? "Enter a number greater than 0." : bytes;
}

export function sizeField(bytes: number): { text: string; unit: SizeUnit } {
  if (bytes <= 0) return { text: "", unit: "GB" };
  const unit = bytes >= 1e12 ? "TB" : "GB";
  return { text: String(+(bytes / SIZE[unit]).toFixed(9)), unit };
}

export const WEEKDAYS = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"];

export function planState(plan: Plan): "ok" | "near" | "over" {
  return plan.used_bytes > plan.limit_bytes ? "over" : plan.used_pct >= 80 ? "near" : "ok";
}

export function duration(seconds: number): string {
  const minutes = Math.floor(seconds / 60);
  if (minutes < 1) return "Less than a minute";
  if (minutes < 60) return `${minutes} min`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours} h ${minutes % 60} min`;
  const days = Math.floor(hours / 24);
  return `${days} ${days === 1 ? "day" : "days"} ${hours % 24} h`;
}

export function compareAddresses(a: string, b: string): number {
  return a.localeCompare(b, "en", { numeric: true });
}
