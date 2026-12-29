// SPDX-License-Identifier: GPL-3.0-or-later
// Answers of the service. See ../../docs/SOCKET.md.

export interface Status {
  version: string; uptime_secs: number; today_bytes_down: number; today_bytes_up: number;
  down_bps: number; up_bps: number; blocked_apps: number; limited_apps: number; uncounted_packets: number;
  reverse_dns: boolean; include_loopback: boolean; geoip_auto_download: boolean; geoip_date: number | null;
  unread_alerts: number; database_bytes: number; metrics_listen: string | null;
  /** New programs that wait for an answer. Older services do not know it. */
  waiting_programs?: number;
}
export interface LiveApp { exe_path: string; name: string; down_bps: number; up_bps: number }
export interface Live { ts: number; total_down_bps: number; total_up_bps: number; dropped_events: number; apps: LiveApp[] }
/** One tick per second for the last minutes, oldest first. Older services do not know it. */
export interface Recent { ticks: Live[] }
export type Resolution = "1m" | "1h" | "1d";
export interface HistorySeries { name: string; exe_path: string; points: Array<[ts: number, down: number, up: number]> }
/** Traffic per program over time, biggest first. Empty buckets are left out. Older services do not know it. */
export interface History { from: number; to: number; resolution: Resolution; bucket_secs: number; series: HistorySeries[] }
export interface Flow {
  app: string; exe_path: string; pid: number; user: string; service: string; proto: string;
  /** The other computer opened the connection; `port` is then on this computer. */
  incoming: boolean;
  remote_addr: string; domain: string | null; country: string | null; port: number; service_name: string | null;
}
export type LiveFlow = Flow & { down_bps: number; up_bps: number };
export interface Flows { ts: number; total_down_bps: number; total_up_bps: number; truncated: boolean; flows: LiveFlow[] }
export type FeedItem = Flow & { seq: number; ts: number };
export interface Feed { last: number; connections: FeedItem[] }
export interface OpenPort {
  proto: string; address: string; port: number; reach: "all" | "local" | "address";
  app: string; exe_path: string; pid: number; user: string; service: string; service_name: string | null;
}
export interface AppRow { app_id: number; name: string; exe_path: string; today_bytes_down: number; today_bytes_up: number }
export interface Bytes { bytes_down: number; bytes_up: number }
export interface Usage { from: number; apps: (Bytes & { name: string; exe_path: string })[]; by_day: (Bytes & { day: number })[] }
export type BreakdownBy = "hour" | "day" | "host" | "country" | "network" | "port" | "service" | "user";
export interface Breakdown { from: number; by: BreakdownBy; rows: (Bytes & { key: string | number; label: string })[] }
export interface Connection extends Bytes {
  app: string; proto: string; incoming: boolean; remote_addr: string; remote_port: number;
  domain: string | null; domain_source: string | null; country: string | null; organization: string | null;
  service: string | null; first_seen: number; last_seen: number;
}
export type AlertKind = "new-app" | "new-hosts" | "spike" | "data-plan" | "new-device";
export interface Alert {
  id: number; kind: AlertKind; severity: "info" | "warning" | "high"; app: string | null; exe_path: string | null;
  title: string; body: string; created_at: number; read: boolean; notify: boolean;
}
export interface Alerts {
  unread: number; last_id: number; kinds: Record<AlertKind, boolean>;
  muted: { name: string; exe_path: string }[]; alerts: Alert[];
}
export interface Plan extends Bytes {
  enabled: boolean; limit_bytes: number; cycle: "daily" | "weekly" | "monthly" | "custom"; reset_day: number; include_lan: boolean;
  cycle_start: number; cycle_end: number | null; used_bytes: number; remaining_bytes: number; overage_bytes: number; used_pct: number;
}
export interface Device {
  name: string | null; address: string; mac: string | null; manufacturer: string | null; router: boolean; online: boolean;
  first_seen: number; last_seen: number;
}
export interface Devices {
  network: { id: string; interface: string; range: string } | null; auto_scan: boolean; every_minutes: number;
  last_scan: number | null; scanning: boolean; progress: number; error: string | null; devices: Device[];
}
export interface LogEntry { ts: number; action: string; detail: string; actor: string }
export interface Rule {
  app_name: string; exe_path: string; direction: "in" | "out"; action: string; expires_at: number | null; enabled: boolean;
}
export interface Limit { app: string; exe_path: string; download_bps: number | null; upload_bps: number | null }
