// SPDX-License-Identifier: GPL-3.0-or-later
// Searching, grouping and describing connections.

import type { Connection, Feed, FeedItem, Flow, LiveFlow, OpenPort } from "./types";
import { countryName } from "./ui";

/** The fields that a search can look at. What a list does not know is undefined. */
export interface Searchable {
  app: string; path?: string; pid?: number; user?: string; service?: string;
  host?: string; country?: string | null; port: number; usual?: string | null; proto: string; org?: string | null;
}

export const flowFields = (f: Flow): Searchable => ({
  app: f.app, path: f.exe_path, pid: f.pid, user: f.user, service: f.service, host: `${f.domain ?? ""} ${f.remote_addr}`,
  country: f.country, port: f.port, usual: f.service_name, proto: f.proto,
});

export const connectionFields = (c: Connection): Searchable => ({
  app: c.app, host: `${c.domain ?? ""} ${c.remote_addr}`, country: c.country, port: c.remote_port, usual: c.service, proto: c.proto, org: c.organization,
});

export const portFields = (p: OpenPort): Searchable => ({
  app: p.app, path: p.exe_path, pid: p.pid, user: p.user, service: p.service, host: p.address, port: p.port, usual: p.service_name, proto: p.proto,
});

const FIELDS = ["app", "pid", "user", "service", "host", "country", "port", "proto"] as const;
type Field = (typeof FIELDS)[number];
const isField = (name: string): name is Field => FIELDS.includes(name as Field);

/** `value` is in lower case, `raw` as typed. */
export interface Term { field: Field | null; value: string; raw: string; exact: boolean; not: boolean }

/** `app:node` contains, `app=node` is equal, `-user:root` excludes. Anything else is looked for in every field. */
export function parseSearch(text: string): Term[] {
  const terms: Term[] = [];
  for (const [token] of text.matchAll(/(?:-?[a-z]+[:=])?"[^"]*"?|\S+/gi)) {
    const not = token.length > 1 && token.startsWith("-");
    const rest = not ? token.slice(1) : token;
    const [, name, sign, value] = /^([a-z]+)([:=])(.*)$/i.exec(rest) ?? [];
    const field = name?.toLowerCase();
    const known = field !== undefined && isField(field);
    const raw = (known ? value : rest).replace(/^"|"$/g, "");
    if (raw) terms.push({ field: known ? field : null, value: raw.toLowerCase(), raw, exact: known && sign === "=", not });
  }
  return terms;
}

/** One term of a search, for links. */
export const term = (field: Field, value: string | number): string => {
  const text = String(value).replace(/"/g, "");
  return /\s/.test(text) ? `${field}="${text}"` : `${field}=${text}`;
};

function valuesOf(row: Searchable, field: Field): Array<string | number | null | undefined> {
  switch (field) {
    case "app": return [row.app, row.path];
    case "service": return [row.service];
    case "host": return row.host?.trim().split(" ") ?? [];
    case "country": return [row.country, countryName(row.country)];
    case "port": return [row.port, row.usual];
    default: return [row[field]];
  }
}

function fits(row: Searchable, { field, value, exact }: Term): boolean {
  if (field) {
    // Part of a number is rarely what someone means: port:80 is not 8080.
    const whole = exact || field === "pid" || field === "port" || field === "proto" || (field === "country" && value.length === 2);
    return valuesOf(row, field).some((v) => {
      const text = String(v ?? "").toLowerCase();
      return whole ? text === value : text.includes(value);
    });
  }
  return [row.app, row.path, row.pid, row.user, row.service, row.host, row.port, row.usual, row.proto, row.org, row.country && countryName(row.country)]
    .some((v) => String(v ?? "").toLowerCase().includes(value));
}

export const matches = (row: Searchable, terms: readonly Term[]): boolean => terms.every((t) => fits(row, t) !== t.not);

/** Fields someone asks for that this list does not have. */
export function missing(terms: readonly Term[], absent: readonly Field[]): Field[] {
  return absent.filter((field) => terms.some((t) => t.field === field));
}

export const flowKey = (f: Flow): string => `${f.exe_path}|${f.pid}|${f.proto}|${f.incoming}|${f.remote_addr}|${f.port}`;

interface Moving { down_bps: number; up_bps: number }

const QUIET_SECS = 5;

/**
 * Rows that just went quiet stay for a few seconds with speed 0, so that the list does not flicker.
 * `memory` is changed.
 */
export function settle<T extends Moving>(memory: Map<string, { row: T; ts: number }>, rows: readonly T[], ts: number, key: (row: T) => string): T[] {
  const now = new Map<string, T>();
  for (const row of rows) {
    const id = key(row);
    const same = now.get(id);
    now.set(id, same ? { ...same, down_bps: same.down_bps + row.down_bps, up_bps: same.up_bps + row.up_bps } : row);
  }
  for (const [id, row] of now) memory.set(id, { row, ts });
  const quiet: T[] = [];
  for (const [id, old] of memory) {
    if (now.has(id)) continue;
    if (ts - old.ts > QUIET_SECS || ts < old.ts) memory.delete(id);
    else quiet.push({ ...old.row, down_bps: 0, up_bps: 0 });
  }
  return [...now.values(), ...quiet];
}

export type LiveBy = "service" | "user" | "process" | "host" | "country" | "port";

export interface Group {
  key: string; label: string; detail?: string; country?: string | null;
  down: number; up: number; count: number;
  /** The search that finds these connections. */
  search: string; way?: "in" | "out";
}

export const hostOf = (f: { domain: string | null; remote_addr: string }): string => f.domain || f.remote_addr;

export const portLabel = (port: number, usual: string | null): string => (usual ? `${port} (${usual})` : String(port));

function groupOf(f: Flow, by: LiveBy): Omit<Group, "down" | "up" | "count"> {
  switch (by) {
    case "service": return { key: f.service, label: f.service || "Unknown", search: term("service", f.service) };
    case "user": return { key: f.user, label: f.user || "Unknown", search: term("user", f.user) };
    case "process": return { key: `${f.pid}|${f.exe_path}`, label: f.app, detail: String(f.pid), search: `${term("pid", f.pid)} ${term("app", f.exe_path)}` };
    case "host": return { key: hostOf(f), label: hostOf(f), country: f.country, search: term("host", hostOf(f)) };
    case "country": return { key: f.country ?? "", label: countryName(f.country), country: f.country, search: term("country", f.country ?? countryName(null)) };
    case "port": return {
      key: `${f.incoming}|${f.proto}|${f.port}`, label: portLabel(f.port, f.service_name),
      detail: `${f.proto.toUpperCase()}, ${f.incoming ? "on this computer" : "on other computers"}`,
      search: `${term("port", f.port)} ${term("proto", f.proto)}`, way: f.incoming ? "in" : "out",
    };
  }
}

export function groupFlows(flows: readonly LiveFlow[], by: LiveBy): Group[] {
  const groups = new Map<string, Group>();
  for (const f of flows) {
    const group = groupOf(f, by);
    const old = groups.get(group.key) ?? { ...group, down: 0, up: 0, count: 0 };
    old.down += f.down_bps;
    old.up += f.up_bps;
    old.count += 1;
    groups.set(group.key, old);
  }
  return [...groups.values()];
}

/** Who opened the connection to whom, in one sentence. */
export function sentence(c: { app: string; incoming: boolean; host: string; port: string; proto: string }): string {
  const port = `${c.proto.toUpperCase()} port ${c.port}`;
  return c.incoming ? `${c.host} connected to ${c.app} on this computer, ${port}.` : `${c.app} on this computer connected to ${c.host}, ${port}.`;
}

/** `seq` starts again with the service, `id` does not. */
export type FeedRow = FeedItem & { id: number };
/** `after` is null when the next answer only has to tell where the service is now. */
export interface FeedState { after: number | null; rows: readonly FeedRow[] }

const FEED_ROWS = 5000;

/** Adds an answer, newest first. After a restart of the service `after` becomes null and the rows stay. */
export function addFeed(old: FeedState, answer: Feed): FeedState {
  const { after, rows } = old;
  if (after === null) return { after: answer.last, rows };
  if (answer.last < after) return { after: null, rows };
  const next = (rows[0]?.id ?? 0) + 1;
  const fresh = answer.connections.filter((c) => c.seq > after).map((c, i) => ({ ...c, id: next + i })).reverse();
  return { after: answer.last, rows: fresh.length ? [...fresh, ...rows].slice(0, FEED_ROWS) : rows };
}

export interface PortRow extends OpenPort { addresses: string[] }

/** One row for a port that is open on several addresses, such as 0.0.0.0 and ::. */
export function mergePorts(ports: readonly OpenPort[]): PortRow[] {
  const merged = new Map<string, PortRow>();
  for (const p of ports) {
    const key = portKey(p);
    const old = merged.get(key);
    if (!old) merged.set(key, { ...p, addresses: [p.address] });
    else if (!old.addresses.includes(p.address)) old.addresses.push(p.address);
  }
  return [...merged.values()];
}

export const portKey = (p: OpenPort): string => `${p.proto}|${p.port}|${p.reach}|${p.pid}|${p.exe_path}`;

export const CONNECTION_GROUPS = ["host", "country", "network", "port", "protocol"] as const;
export type ConnectionGroup = (typeof CONNECTION_GROUPS)[number];

export interface GroupOfConnections {
  key: string; rows: Connection[]; bytes: number;
  /** The search that finds these connections, or null when there is none for it. */
  search: string | null;
}

const groupKey: Record<ConnectionGroup, (c: Connection) => string> = {
  host: hostOf, country: (c) => c.country ?? "", network: (c) => c.organization ?? "", port: (c) => String(c.remote_port), protocol: (c) => c.proto,
};
const groupSearch: Record<ConnectionGroup, (key: string) => string | null> = {
  host: (key) => term("host", key), country: (key) => term("country", key || countryName(null)),
  network: (key) => (key ? `"${key.replace(/"/g, "")}"` : null), port: (key) => term("port", key), protocol: (key) => term("proto", key),
};

/** The biggest group first. */
export function groupConnections(rows: readonly Connection[], by: ConnectionGroup): GroupOfConnections[] {
  const groups = new Map<string, GroupOfConnections>();
  for (const row of rows) {
    const key = groupKey[by](row);
    let group = groups.get(key);
    if (!group) groups.set(key, group = { key, rows: [], bytes: 0, search: groupSearch[by](key) });
    group.rows.push(row);
    group.bytes += row.bytes_down + row.bytes_up;
  }
  return [...groups.values()].sort((a, b) => b.bytes - a.bytes);
}
