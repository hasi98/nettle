// SPDX-License-Identifier: GPL-3.0-or-later
import type { AppSummary, ConnectionRow, GroupRow, UsageResponse } from "../types";
import { hostLabel, type Lan } from "./hostLabel";

export interface ExportTable {
  header: string[];
  rows: Array<Array<string | number | null>>;
}

// ISO order in local time, with a space so that spreadsheets recognise it as a date.
export function localTime(ts: number, dayOnly = false): string {
  const d = new Date(ts * 1000);
  const two = (n: number) => String(n).padStart(2, "0");
  const day = `${d.getFullYear()}-${two(d.getMonth() + 1)}-${two(d.getDate())}`;
  return dayOnly ? day : `${day} ${two(d.getHours())}:${two(d.getMinutes())}:${two(d.getSeconds())}`;
}

export function usageTable(usage: UsageResponse): ExportTable {
  const daily = usage.resolution === "1d";
  return {
    header: [daily ? "Day" : "Start (local time)", "Application", "Program file", "Downloaded (bytes)", "Uploaded (bytes)"],
    rows: usage.series.flatMap(app => app.points
      .filter(p => p.bytes_down > 0 || p.bytes_up > 0)
      .map(p => [localTime(p.ts, daily), app.name, app.exe_path, Math.round(p.bytes_down), Math.round(p.bytes_up)])),
  };
}

export function connectionsTable(rows: Array<ConnectionRow & { appName: string }>, apps: AppSummary[], lan?: Lan | null): ExportTable {
  const paths = new Map(apps.map(a => [a.app_id, a.exe_path]));
  return {
    header: ["Application", "Program file", "Domain", "Domain is a guess", "IP address", "Country", "Network", "AS number", "Service",
      "Remote port", "Protocol", "Direction", "First seen (local time)", "Last seen (local time)", "Downloaded (bytes)", "Uploaded (bytes)", "Shown as"],
    rows: rows.map(c => [c.appName, paths.get(c.app_id) ?? null, c.domain, c.domain ? (c.domain_is_hint ? "yes" : "no") : null,
      c.remote_addr, c.country_code, c.asn_org, c.asn, c.service, c.remote_port, c.proto.toUpperCase(), c.direction,
      localTime(c.first_seen), localTime(c.last_seen), Math.round(c.bytes_down), Math.round(c.bytes_up), hostLabel(c, lan).text]),
  };
}

export function groupsTable(title: string, groups: GroupRow[]): ExportTable {
  const own = title === "Country";
  return {
    header: [title, ...(own ? [] : ["Country"]), "Connections", "Downloaded (bytes)", "Uploaded (bytes)"],
    rows: groups.map(g => [g.label, ...(own ? [] : [g.country_code]), g.connection_count, Math.round(g.bytes_down), Math.round(g.bytes_up)]),
  };
}
