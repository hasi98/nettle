// SPDX-License-Identifier: GPL-3.0-or-later

export type ConnectionStateEvent =
  | { kind: "connected" }
  | { kind: "service_not_running"; message: string }
  | { kind: "token_permission_error"; message: string };

export interface ServiceStatus {
  version: string;
  uptime_secs: number;
  capture_running: boolean;
  dropped_events: number;
  db_size_bytes: number;
}

export interface AppSummary {
  app_id: number;
  name: string;
  exe_path: string;
  today_bytes_down: number;
  today_bytes_up: number;
  down_bps: number;
  up_bps: number;
}

export interface UsagePoint {
  ts: number;
  bytes_down: number;
  bytes_up: number;
}

export interface AppUsageSeries {
  app_id: number;
  name: string;
  exe_path: string;
  points: UsagePoint[];
}

export interface UsageResponse {
  resolution: string;
  from: number;
  to: number;
  series: AppUsageSeries[];
}

export interface LiveAppRate {
  exe_path: string;
  name: string;
  down_bps: number;
  up_bps: number;
}

export interface LiveTick {
  ts: number;
  total_down_bps: number;
  total_up_bps: number;
  dropped_events: number;
  apps: LiveAppRate[];
}

export interface ConnectionRow {
  id: number;
  app_id: number;
  day_ts: number;
  direction: string;
  proto: string;
  remote_addr: string;
  remote_port: number;
  first_seen: number;
  last_seen: number;
  bytes_down: number;
  bytes_up: number;
}

export type ThemeMode = "dark" | "light" | "system";

export interface UiSettings {
  theme: ThemeMode;
  reduce_transparency: boolean;
  window_vibrancy: boolean;
}
