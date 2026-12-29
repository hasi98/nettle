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
  domain: string | null;
  domain_source: string | null;
  domain_is_hint: boolean;
  country_code: string | null;
  asn: number | null;
  asn_org: string | null;
  service: string | null;
  likely_encrypted: boolean;
}

export interface AppDomainRow {
  domain: string;
  domain_source: string;
  country_code: string | null;
  first_seen: number;
  last_seen: number;
  bytes_down: number;
  bytes_up: number;
}

export interface GroupRow {
  key: string;
  label: string;
  country_code: string | null;
  bytes_down: number;
  bytes_up: number;
  connection_count: number;
}

export interface GeoIpStatus {
  city_db_date: number | null;
  asn_db_date: number | null;
  source: string;
}

export interface EnrichmentStatus {
  geoip: GeoIpStatus;
  rdns_queue_depth: number;
  rdns_cache_size: number;
  dns_cache_size: number;
  dropped_lookups: number;
}

export type ThemeMode = "dark" | "light" | "system";
export type AccentColor = "emerald" | "ocean" | "indigo" | "teal" | "amber" | "rose";

export interface UiSettings {
  theme: ThemeMode;
  accent_color?: AccentColor;
  reduce_transparency: boolean;
  window_vibrancy: boolean;
  reverse_dns_enabled: boolean;
  geoip_auto_download: boolean;
  autostart_prompted: boolean;
  desktop_notifications_enabled: boolean;
  mode_notifications?: boolean;
  mode_effects?: "off" | "subtle" | "enhanced";
  notification_duration_secs?: number;
  auto_check_updates?: boolean;
  binary_units?: boolean;
}

export interface UpdateCheckResult {
  current_version: string;
  latest_version: string;
  update_available: boolean;
  no_releases_yet: boolean;
  release_name: string;
  release_notes: string;
  release_url: string;
  published_at: string | null;
  installer_name: string | null;
  installer_url: string | null;
  installer_size: number | null;
  sha256sums_url: string | null;
}

export interface UpdateProgressEvent {
  stage: "downloading" | "verifying" | "launching";
  downloaded: number;
  total: number | null;
  percent: number | null;
}

export type AlertKind = "first-app" | "new-hosts" | "spike" | "data-plan" | "new-device";
export type AlertSeverity = "info" | "warning" | "high";

export interface AlertRow {
  id: number;
  kind: AlertKind;
  severity: AlertSeverity;
  app_id: number | null;
  app_name: string | null;
  exe_path: string | null;
  title: string;
  body: string;
  data_json: string;
  dedupe_key: string;
  created_at: number;
  read_at: number | null;
  dismissed_at: number | null;
}

export interface AlertsResponse {
  alerts: AlertRow[];
  unread_count: number;
  baseline_started_at: number;
  baseline_ends_at: number;
}

export interface AlertSettings {
  history_first_app: boolean;
  history_new_hosts: boolean;
  history_spike: boolean;
  history_data_plan: boolean;
  history_device: boolean;
  toast_first_app: boolean;
  toast_new_hosts: boolean;
  toast_spike: boolean;
  toast_data_plan: boolean;
  toast_device: boolean;
  first_app_min_bytes: number;
  first_app_debounce_secs: number;
  new_host_baseline_days: number;
  new_host_seen_window_days: number;
  spike_multiplier: number;
  spike_min_down_bytes: number;
  spike_min_up_bytes: number;
  spike_min_history_days: number;
  binary_units?: boolean;
}

export type DataPlanCycle = "daily" | "weekly" | "monthly" | "custom";

export interface DataPlanConfig {
  enabled: boolean;
  limit_bytes: number;
  cycle: DataPlanCycle;
  reset_day: number;
  custom_start_ts: number;
  offset_bytes: number;
  warn_pct_1: number;
  warn_pct_2: number;
  warn_at_100: boolean;
  exclude_lan: boolean;
  updated_at: number;
}

export interface DataPlanStatus {
  config: DataPlanConfig;
  cycle_start_ts: number;
  cycle_end_ts: number | null;
  bytes_down: number;
  bytes_up: number;
  used_bytes: number;
  remaining_bytes: number;
  overage_bytes: number;
  used_pct: number;
}

export interface AppAlertPrefRow {
  app_id: number;
  app_name: string;
  exe_path: string;
  muted: boolean;
  updated_at: number;
}

export interface AwayTopApp {
  app_id: number;
  name: string;
  bytes_down: number;
  bytes_up: number;
}

export interface AwaySummary {
  since_ts: number;
  until_ts: number;
  total_down: number;
  total_up: number;
  top_apps: AwayTopApp[];
  new_apps_count: number;
  alerts_info: number;
  alerts_warning: number;
  alerts_high: number;
}

export interface DriftRule {
  win_rule_name: string;
  app_path: string;
  direction: string;
  action: string;
  profiles: number;
}

export interface FirewallStatus {
  backend_ok: boolean;
  active_profile_enabled: boolean;
  domain_enabled: boolean;
  private_enabled: boolean;
  public_enabled: boolean;
  gp_override: boolean;
  third_party_firewalls: string[];
  drift: DriftRule[];
  last_error: string | null;
  lockdown_active: boolean;
}

export interface FwRuleRow {
  id: number;
  app_id: number;
  app_name: string;
  exe_path: string;
  direction: "in" | "out";
  action: "block" | "allow";
  profiles: number;
  created_at: number;
  expires_at: number | null;
  source: string;
  win_rule_name: string;
  enabled: boolean;
  exe_missing: boolean;
}

export interface FwLogRow {
  id: number;
  ts: number;
  action: string;
  rule_id: number | null;
  detail: string;
  actor: string;
}

export type PresetState = "off" | "on" | "partial";

export interface PresetProgram {
  path: string;
  status: "open" | "blocked" | "own_rule" | "conflict";
}

export interface FirewallPreset {
  id: string;
  state: PresetState;
  programs: PresetProgram[];
}

export interface PolicyCheckItem {
  id: string;
  profile: "domain" | "private" | "public";
  title: string;
  status: "pass" | "fail" | "not_applicable" | "manual" | "unknown";
  current: string | null;
  expected: string;
  note: string | null;
  fix: { command: string; effect: string } | null;
}

export interface PolicyCheck {
  standard: string;
  items: PolicyCheckItem[];
}
