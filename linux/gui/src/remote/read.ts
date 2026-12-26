// SPDX-License-Identifier: GPL-3.0-or-later

// Answers come from another computer, possibly an older version. Missing or odd fields become
// empty values here, so one bad answer cannot break the tab.

import type {
  RemoteApp, RemoteConnection, RemoteLimit, RemoteLive, RemoteLockStatus, RemoteRule, RemoteStatusInfo, RemoteUsage,
} from "../remoteTypes";

type Fields = Record<string, unknown>;

const fields = (v: unknown): Fields => (v && typeof v === "object" ? (v as Fields) : {});
const list = (v: unknown): Fields[] => (Array.isArray(v) ? v.map(fields) : []);
const text = (v: unknown) => (typeof v === "string" ? v : "");
const num = (v: unknown) => (typeof v === "number" && Number.isFinite(v) ? v : 0);
const orNull = <T>(v: T) => v || null;
const named = (rows: Fields[]) => rows.filter(r => text(r.exe_path));

export function readStatus(answer: unknown): RemoteStatusInfo {
  const a = fields(answer);
  return {
    version: text(a.version), uptime_secs: num(a.uptime_secs),
    today_bytes_down: num(a.today_bytes_down), today_bytes_up: num(a.today_bytes_up),
    down_bps: num(a.down_bps), up_bps: num(a.up_bps),
    blocked_apps: num(a.blocked_apps), limited_apps: num(a.limited_apps),
  };
}

export function readLive(answer: unknown): RemoteLive {
  const a = fields(answer);
  return {
    ts: num(a.ts), total_down_bps: num(a.total_down_bps), total_up_bps: num(a.total_up_bps),
    apps: named(list(a.apps)).map(r => ({
      exe_path: text(r.exe_path), name: text(r.name), down_bps: num(r.down_bps), up_bps: num(r.up_bps),
    })),
  };
}

export const readRecent = (answer: unknown): RemoteLive[] => list(fields(answer).ticks).map(readLive);

export function readApps(answer: unknown): RemoteApp[] {
  return named(list(fields(answer).apps)).map(r => ({
    app_id: num(r.app_id), name: text(r.name), exe_path: text(r.exe_path),
    today_bytes_down: num(r.today_bytes_down), today_bytes_up: num(r.today_bytes_up),
  }));
}

export function readUsage(answer: unknown): RemoteUsage {
  const a = fields(answer);
  const bytes = (r: Fields) => ({ bytes_down: num(r.bytes_down), bytes_up: num(r.bytes_up) });
  return {
    from: num(a.from),
    apps: named(list(a.apps)).map(r => ({ name: text(r.name), exe_path: text(r.exe_path), ...bytes(r) })),
    by_day: list(a.by_day).map(r => ({ day: num(r.day), ...bytes(r) })),
  };
}

export function readConnections(answer: unknown): RemoteConnection[] {
  return list(fields(answer).connections).map(r => ({
    app: text(r.app), proto: text(r.proto), remote_addr: text(r.remote_addr), remote_port: num(r.remote_port),
    domain: orNull(text(r.domain)), domain_source: orNull(text(r.domain_source)),
    country: orNull(text(r.country)), organization: orNull(text(r.organization)), service: orNull(text(r.service)),
    first_seen: num(r.first_seen), last_seen: num(r.last_seen),
    bytes_down: num(r.bytes_down), bytes_up: num(r.bytes_up),
  }));
}

export function readRules(answer: unknown): RemoteRule[] {
  return named(list(fields(answer).rules)).map(r => ({
    app_name: text(r.app_name), exe_path: text(r.exe_path),
    direction: r.direction === "in" ? "in" : "out", action: r.action === "block" ? "block" : "allow",
    expires_at: orNull(num(r.expires_at)), enabled: r.enabled !== false,
  }));
}

export function readLock(answer: unknown): RemoteLockStatus {
  const a = fields(answer);
  const owner = fields(a.owner);
  const is = (v: unknown) => v === true;
  return {
    available: is(a.available), locked: is(a.locked), open_until: orNull(num(a.open_until)),
    owner: text(owner.id) ? { id: text(owner.id), name: text(owner.name) } : null,
    has_passcode: is(a.has_passcode), wait_until: orNull(num(a.wait_until)), admin_account: is(a.admin_account), mine: is(a.mine),
  };
}

/** An icon as an image address, or null. A small picture file can unpack to a huge one, so its real size is checked. */
export function readIcon(answer: unknown): string | null {
  const png = text(fields(answer).png);
  if (png.length < 44 || png.length > 90_000 || !/^[A-Za-z0-9+/]+={0,2}$/.test(png)) return null;
  const head = Uint8Array.from(atob(png.slice(0, 32)), c => c.charCodeAt(0));
  const view = new DataView(head.buffer);
  if (view.getUint32(0) !== 0x89504e47 || view.getUint32(4) !== 0x0d0a1a0a || view.getUint32(12) !== 0x49484452) return null;
  const fits = (n: number) => n > 0 && n <= 256;
  return fits(view.getUint32(16)) && fits(view.getUint32(20)) ? `data:image/png;base64,${png}` : null;
}

export function readLimits(answer: unknown): { limits: RemoteLimit[]; error: string | null } {
  const a = fields(answer);
  return {
    limits: named(list(a.limits)).map(r => ({
      app: text(r.app), exe_path: text(r.exe_path),
      download_bps: orNull(num(r.download_bps)), upload_bps: orNull(num(r.upload_bps)),
    })),
    error: orNull(text(a.error)),
  };
}
