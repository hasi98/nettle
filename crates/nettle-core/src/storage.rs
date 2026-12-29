// SPDX-License-Identifier: GPL-3.0-or-later

//! SQLite storage, batched flushing, local-midnight rollups, and retention pruning.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use serde::{Deserialize, Serialize};
use windows::Win32::Foundation::SYSTEMTIME;
use windows::Win32::System::Time::{
    GetTimeZoneInformation, TzSpecificLocalTimeToSystemTime, TIME_ZONE_INFORMATION,
};

use crate::config::{RetentionConfig, StorageConfig};
use crate::ports::lookup_port;

#[path = "device_storage.rs"]
mod device_storage;
pub use device_storage::*;

/// Start of the `meta` keys that hold the rule ids created by each firewall preset.
pub const FW_PRESET_META_PREFIX: &str = "fw_preset:";
const MIGRATION_V1_SQL: &str = r#"
CREATE TABLE apps (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    exe_path   TEXT NOT NULL UNIQUE,
    name       TEXT NOT NULL,
    sha256     TEXT,
    first_seen INTEGER NOT NULL,
    last_seen  INTEGER NOT NULL
);

CREATE TABLE usage_1m (
    app_id     INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
    minute_ts  INTEGER NOT NULL,
    bytes_down INTEGER NOT NULL DEFAULT 0,
    bytes_up   INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (app_id, minute_ts)
);
CREATE INDEX idx_usage_1m_ts ON usage_1m(minute_ts);

CREATE TABLE usage_1h (
    app_id     INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
    hour_ts    INTEGER NOT NULL,
    bytes_down INTEGER NOT NULL DEFAULT 0,
    bytes_up   INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (app_id, hour_ts)
);
CREATE INDEX idx_usage_1h_ts ON usage_1h(hour_ts);

CREATE TABLE usage_1d (
    app_id     INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
    day_ts     INTEGER NOT NULL,
    bytes_down INTEGER NOT NULL DEFAULT 0,
    bytes_up   INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (app_id, day_ts)
);
CREATE INDEX idx_usage_1d_ts ON usage_1d(day_ts);

CREATE TABLE connections (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    app_id      INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
    day_ts      INTEGER NOT NULL,
    direction   TEXT NOT NULL,
    proto       TEXT NOT NULL,
    remote_addr TEXT NOT NULL,
    remote_port INTEGER NOT NULL,
    first_seen  INTEGER NOT NULL,
    last_seen   INTEGER NOT NULL,
    bytes_down  INTEGER NOT NULL DEFAULT 0,
    bytes_up    INTEGER NOT NULL DEFAULT 0,
    UNIQUE (app_id, day_ts, direction, proto, remote_addr, remote_port)
);
CREATE INDEX idx_connections_day_ts ON connections(day_ts);
CREATE INDEX idx_connections_app_day ON connections(app_id, day_ts);
"#;

const MIGRATION_V2_SQL: &str = r#"
ALTER TABLE connections ADD COLUMN domain TEXT;
ALTER TABLE connections ADD COLUMN domain_source TEXT
    CHECK (domain_source IS NULL OR domain_source IN ('dns-query', 'reverse-dns'));

CREATE TABLE hosts (
    ip            TEXT PRIMARY KEY,
    domain        TEXT,
    domain_source TEXT CHECK (domain_source IS NULL OR domain_source IN ('dns-query', 'reverse-dns')),
    country_code  TEXT,
    asn           INTEGER,
    asn_org       TEXT,
    resolved_at   INTEGER NOT NULL,
    expires_at    INTEGER NOT NULL
);
CREATE INDEX idx_hosts_expires_at ON hosts(expires_at);

CREATE TABLE app_domains (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    app_id        INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
    day_ts        INTEGER NOT NULL,
    domain        TEXT NOT NULL CHECK (domain = lower(domain) AND length(domain) > 0 AND domain NOT LIKE '%.'),
    domain_source TEXT NOT NULL CHECK (domain_source IN ('dns-query', 'reverse-dns')),
    first_seen    INTEGER NOT NULL,
    last_seen     INTEGER NOT NULL,
    bytes_down    INTEGER NOT NULL DEFAULT 0,
    bytes_up      INTEGER NOT NULL DEFAULT 0,
    UNIQUE (app_id, day_ts, domain)
);
CREATE INDEX idx_app_domains_day_ts ON app_domains(day_ts);
CREATE INDEX idx_app_domains_app_day ON app_domains(app_id, day_ts);
"#;

const MIGRATION_V3_SQL: &str = r#"
ALTER TABLE apps ADD COLUMN known_since INTEGER;
UPDATE apps SET known_since = unixepoch('now') WHERE known_since IS NULL;

CREATE TABLE alerts (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    kind         TEXT NOT NULL CHECK (kind IN ('first-app', 'new-hosts', 'spike')),
    severity     TEXT NOT NULL CHECK (severity IN ('info', 'warning', 'high')),
    app_id       INTEGER REFERENCES apps(id) ON DELETE CASCADE,
    title        TEXT NOT NULL,
    body         TEXT NOT NULL,
    data_json    TEXT NOT NULL DEFAULT '{}',
    dedupe_key   TEXT NOT NULL,
    created_at   INTEGER NOT NULL,
    read_at      INTEGER,
    dismissed_at INTEGER
);
CREATE UNIQUE INDEX idx_alerts_dedupe_key ON alerts(dedupe_key);
CREATE INDEX idx_alerts_created_at ON alerts(created_at);
CREATE INDEX idx_alerts_unread ON alerts(read_at, dismissed_at, created_at);

CREATE TABLE alert_settings (
    key        TEXT PRIMARY KEY,
    value      TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE app_alert_prefs (
    app_id     INTEGER PRIMARY KEY REFERENCES apps(id) ON DELETE CASCADE,
    muted      INTEGER NOT NULL DEFAULT 0 CHECK (muted IN (0, 1)),
    updated_at INTEGER NOT NULL
);

CREATE TABLE meta (
    key        TEXT PRIMARY KEY,
    value      TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);

INSERT OR IGNORE INTO meta (key, value, updated_at)
VALUES ('baseline_started_at', CAST(unixepoch('now') AS TEXT), unixepoch('now'));
"#;

const MIGRATION_V4_SQL: &str = r#"
CREATE TABLE fw_rules (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    app_id        INTEGER NOT NULL REFERENCES apps(id) ON DELETE RESTRICT,
    direction     TEXT NOT NULL CHECK (direction IN ('in', 'out')),
    action        TEXT NOT NULL CHECK (action IN ('block', 'allow')),
    profiles      INTEGER NOT NULL DEFAULT 2147483647,
    created_at    INTEGER NOT NULL,
    expires_at    INTEGER,
    source        TEXT NOT NULL CHECK (source IN ('user', 'alert', 'panic-restore')),
    win_rule_name TEXT NOT NULL UNIQUE,
    enabled       INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    UNIQUE (app_id, direction, action)
);
CREATE INDEX idx_fw_rules_app_id ON fw_rules(app_id);
CREATE INDEX idx_fw_rules_expires_at ON fw_rules(expires_at);

CREATE TABLE fw_log (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    ts      INTEGER NOT NULL,
    action  TEXT NOT NULL CHECK (action IN (
                'create', 'enable', 'disable', 'delete', 'expire',
                'panic', 'reconcile', 'lockdown_on', 'lockdown_off'
            )),
    rule_id INTEGER REFERENCES fw_rules(id) ON DELETE SET NULL,
    detail  TEXT NOT NULL DEFAULT '',
    actor   TEXT NOT NULL CHECK (actor IN ('ui', 'cli', 'service'))
);
CREATE INDEX idx_fw_log_ts ON fw_log(ts);
"#;

const MIGRATION_V5_SQL: &str = r#"
CREATE TABLE alerts_v5 (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    kind         TEXT NOT NULL CHECK (kind IN ('first-app', 'new-hosts', 'spike', 'data-plan')),
    severity     TEXT NOT NULL CHECK (severity IN ('info', 'warning', 'high')),
    app_id       INTEGER REFERENCES apps(id) ON DELETE CASCADE,
    title        TEXT NOT NULL,
    body         TEXT NOT NULL,
    data_json    TEXT NOT NULL DEFAULT '{}',
    dedupe_key   TEXT NOT NULL,
    created_at   INTEGER NOT NULL,
    read_at      INTEGER,
    dismissed_at INTEGER
);
INSERT INTO alerts_v5 (id, kind, severity, app_id, title, body, data_json, dedupe_key, created_at, read_at, dismissed_at)
SELECT id, kind, severity, app_id, title, body, data_json, dedupe_key, created_at, read_at, dismissed_at FROM alerts;
DROP TABLE alerts;
ALTER TABLE alerts_v5 RENAME TO alerts;
CREATE UNIQUE INDEX idx_alerts_dedupe_key ON alerts(dedupe_key);
CREATE INDEX idx_alerts_created_at ON alerts(created_at);
CREATE INDEX idx_alerts_unread ON alerts(read_at, dismissed_at, created_at);
"#;

pub fn normalize_ip(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                v4.to_string()
            } else {
                v6.to_string()
            }
        }
    }
}

pub fn is_local_or_lan_ip(ip_str: &str) -> bool {
    ip_str.trim().parse().is_ok_and(is_local_ip)
}

pub fn is_local_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_unspecified()
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return v4.is_private()
                    || v4.is_loopback()
                    || v4.is_link_local()
                    || v4.is_multicast()
                    || v4.is_broadcast()
                    || v4.is_unspecified();
            }
            let seg0 = v6.segments()[0];
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (seg0 & 0xfe00) == 0xfc00 // fc00::/7 ULA
                || (seg0 & 0xffc0) == 0xfe80 // fe80::/10 link-local
        }
    }
}

pub fn normalize_ip_str(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        normalize_ip(ip)
    } else {
        trimmed.to_ascii_lowercase()
    }
}

#[derive(Debug)]
pub enum StorageError {
    Sqlite(rusqlite::Error),
    Io(std::io::Error),
}

impl fmt::Display for StorageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StorageError::Sqlite(e) => write!(f, "SQLite error: {e}"),
            StorageError::Io(e) => write!(f, "I/O error: {e}"),
        }
    }
}

impl std::error::Error for StorageError {}

impl From<rusqlite::Error> for StorageError {
    fn from(err: rusqlite::Error) -> Self {
        StorageError::Sqlite(err)
    }
}

impl From<std::io::Error> for StorageError {
    fn from(err: std::io::Error) -> Self {
        StorageError::Io(err)
    }
}

#[derive(Debug, Clone)]
pub struct AppBatchEntry {
    pub name: String,
    pub sha256: Option<String>,
    pub first_seen: i64,
    pub last_seen: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ConnectionKey {
    pub exe_path: String,
    pub day_ts: i64,
    pub direction: &'static str,
    pub proto: &'static str,
    pub remote_addr: String,
    pub remote_port: u16,
}

#[derive(Debug, Clone, Default)]
pub struct ConnectionTotals {
    pub first_seen: i64,
    pub last_seen: i64,
    pub bytes_down: u64,
    pub bytes_up: u64,
    pub domain: Option<String>,
    pub domain_source: Option<&'static str>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AppDomainKey {
    pub exe_path: String,
    pub day_ts: i64,
    pub domain: String,
}

#[derive(Debug, Clone, Default)]
pub struct AppDomainTotals {
    pub domain_source: &'static str,
    pub first_seen: i64,
    pub last_seen: i64,
    pub bytes_down: u64,
    pub bytes_up: u64,
}

#[derive(Debug, Default)]
pub struct FlushBatch {
    pub apps: HashMap<String, AppBatchEntry>,
    pub usage_1m: HashMap<(String, i64), (u64, u64)>,
    pub connections: HashMap<ConnectionKey, ConnectionTotals>,
    pub app_domains: HashMap<AppDomainKey, AppDomainTotals>,
}

impl FlushBatch {
    pub fn is_empty(&self) -> bool {
        self.apps.is_empty()
            && self.usage_1m.is_empty()
            && self.connections.is_empty()
            && self.app_domains.is_empty()
    }
}

#[derive(Debug, Clone, Default)]
pub struct HostRecord {
    pub ip: String,
    pub domain: Option<String>,
    pub domain_source: Option<String>,
    pub country_code: Option<String>,
    pub asn: Option<u32>,
    pub asn_org: Option<String>,
    pub resolved_at: i64,
    pub expires_at: i64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MaintenanceStats {
    pub hours_rolled: usize,
    pub days_rolled: usize,
    pub pruned_1m: usize,
    pub pruned_1h: usize,
    pub pruned_connections: usize,
    pub pruned_app_domains: usize,
    pub pruned_hosts: usize,
    pub pruned_alerts: usize,
    pub pruned_fw_log: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppUsageReport {
    pub name: String,
    pub exe_path: String,
    pub bytes_down: u64,
    pub bytes_up: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum UsageResolution {
    #[serde(rename = "1m")]
    OneMinute,
    #[serde(rename = "1h")]
    OneHour,
    #[serde(rename = "1d")]
    OneDay,
}

impl UsageResolution {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "1m" => Some(Self::OneMinute),
            "1h" => Some(Self::OneHour),
            "1d" => Some(Self::OneDay),
            _ => None,
        }
    }

    pub fn pick_auto(from: i64, to: i64) -> Self {
        let span = to - from;
        if span <= 3 * 3600 {
            Self::OneMinute
        } else if span <= 14 * 86400 {
            Self::OneHour
        } else {
            Self::OneDay
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct AppSummaryRow {
    pub app_id: i64,
    pub name: String,
    pub exe_path: String,
    pub today_bytes_down: u64,
    pub today_bytes_up: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct UsagePoint {
    pub ts: i64,
    pub bytes_down: u64,
    pub bytes_up: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct AppUsageSeries {
    pub app_id: i64,
    pub name: String,
    pub exe_path: String,
    pub points: Vec<UsagePoint>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ConnectionRow {
    pub id: i64,
    pub app_id: i64,
    pub day_ts: i64,
    pub direction: String,
    pub proto: String,
    pub remote_addr: String,
    pub remote_port: u16,
    pub first_seen: i64,
    pub last_seen: i64,
    pub bytes_down: u64,
    pub bytes_up: u64,
    pub domain: Option<String>,
    pub domain_source: Option<String>,
    pub domain_is_hint: bool,
    pub country_code: Option<String>,
    pub asn: Option<u32>,
    pub asn_org: Option<String>,
    pub service: Option<String>,
    pub likely_encrypted: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct AppDomainRow {
    pub domain: String,
    pub domain_source: String,
    pub country_code: Option<String>,
    pub first_seen: i64,
    pub last_seen: i64,
    pub bytes_down: u64,
    pub bytes_up: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupBy {
    Host,
    Country,
    Asn,
    Port,
    Protocol,
}

impl GroupBy {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "host" => Some(Self::Host),
            "country" => Some(Self::Country),
            "asn" => Some(Self::Asn),
            "port" => Some(Self::Port),
            "protocol" => Some(Self::Protocol),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct GroupRow {
    pub key: String,
    pub label: String,
    pub country_code: Option<String>,
    pub bytes_down: u64,
    pub bytes_up: u64,
    pub connection_count: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct CountryOrNetworkRow {
    pub key: String,
    pub label: String,
    pub bytes_down: u64,
    pub bytes_up: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertRow {
    pub id: i64,
    pub kind: String,
    pub severity: String,
    pub app_id: Option<i64>,
    pub app_name: Option<String>,
    pub exe_path: Option<String>,
    pub title: String,
    pub body: String,
    pub data_json: String,
    pub dedupe_key: String,
    pub created_at: i64,
    pub read_at: Option<i64>,
    pub dismissed_at: Option<i64>,
}

#[derive(Debug, Clone, Default)]
pub struct AlertQuery {
    pub since: Option<i64>,
    pub unread_only: bool,
    pub kind: Option<String>,
    pub limit: usize,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AlertSettings {
    pub history_first_app: bool,
    pub history_new_hosts: bool,
    pub history_spike: bool,
    #[serde(default = "default_true")]
    pub history_data_plan: bool,
    pub toast_first_app: bool,
    pub toast_new_hosts: bool,
    pub toast_spike: bool,
    #[serde(default = "default_true")]
    pub toast_data_plan: bool,
    #[serde(default = "default_true")]
    pub history_device: bool,
    #[serde(default = "default_true")]
    pub toast_device: bool,
    pub first_app_min_bytes: u64,
    pub first_app_debounce_secs: i64,
    pub new_host_baseline_days: i64,
    pub new_host_seen_window_days: i64,
    pub spike_multiplier: f64,
    pub spike_min_down_bytes: u64,
    pub spike_min_up_bytes: u64,
    pub spike_min_history_days: i64,
    #[serde(default)]
    pub binary_units: bool,
}

impl Default for AlertSettings {
    fn default() -> Self {
        Self {
            history_first_app: true,
            history_new_hosts: true,
            history_spike: true,
            history_data_plan: true,
            toast_first_app: true,
            toast_new_hosts: false,
            toast_spike: true,
            toast_data_plan: true,
            history_device: true,
            toast_device: true,
            first_app_min_bytes: 10_000,
            first_app_debounce_secs: 60,
            new_host_baseline_days: 7,
            new_host_seen_window_days: 30,
            spike_multiplier: 5.0,
            spike_min_down_bytes: 200_000_000,
            spike_min_up_bytes: 50_000_000,
            spike_min_history_days: 3,
            binary_units: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DataPlanConfig {
    pub enabled: bool,
    pub limit_bytes: u64,
    /// "daily" | "weekly" | "monthly" | "custom"
    pub cycle: String,
    /// 1..=31 for monthly, 0..=6 (Sun..Sat) for weekly
    pub reset_day: u32,
    /// Manual override / reset timestamp (UTC secs)
    pub custom_start_ts: i64,
    /// Already used bytes before Nettle started counting in this cycle
    pub offset_bytes: u64,
    pub warn_pct_1: u8,
    pub warn_pct_2: u8,
    pub warn_at_100: bool,
    #[serde(default = "default_true")]
    pub exclude_lan: bool,
    pub updated_at: i64,
}

impl Default for DataPlanConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            limit_bytes: 100 * 1_000_000_000, // 100 GB (decimal)
            cycle: "monthly".to_string(),
            reset_day: 1,
            custom_start_ts: 0,
            offset_bytes: 0,
            warn_pct_1: 75,
            warn_pct_2: 90,
            warn_at_100: true,
            exclude_lan: true,
            updated_at: 0,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DataPlanStatus {
    pub config: DataPlanConfig,
    pub cycle_start_ts: i64,
    pub cycle_end_ts: Option<i64>,
    pub bytes_down: u64,
    pub bytes_up: u64,
    pub used_bytes: u64,
    pub remaining_bytes: u64,
    pub overage_bytes: u64,
    pub used_pct: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppAlertPrefRow {
    pub app_id: i64,
    pub app_name: String,
    pub exe_path: String,
    pub muted: bool,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AwayTopApp {
    pub app_id: i64,
    pub name: String,
    pub bytes_down: u64,
    pub bytes_up: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AwaySummary {
    pub since_ts: i64,
    pub until_ts: i64,
    pub total_down: u64,
    pub total_up: u64,
    pub top_apps: Vec<AwayTopApp>,
    pub new_apps_count: usize,
    pub alerts_info: usize,
    pub alerts_warning: usize,
    pub alerts_high: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct NewAppHostInfo {
    pub host: String,
    pub country_code: Option<String>,
    pub bytes: u64,
}

#[derive(Debug, Clone)]
pub struct NewAppCandidate {
    pub app_id: i64,
    pub name: String,
    pub exe_path: String,
    pub sha256: Option<String>,
    pub first_seen: i64,
    pub bytes_down: u64,
    pub bytes_up: u64,
    pub sample_hosts: Vec<NewAppHostInfo>,
}

#[derive(Debug, Clone)]
pub struct NewHostCandidate {
    pub app_id: i64,
    pub app_name: String,
    pub exe_path: String,
    pub new_hosts: Vec<String>,
    pub prev_domains: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct SpikeCandidate {
    pub app_id: Option<i64>,
    pub app_name: String,
    pub exe_path: Option<String>,
    pub down_10m: u64,
    pub up_10m: u64,
    pub p95_down_10m: Option<u64>,
    pub p95_up_10m: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppInfoRow {
    pub id: i64,
    pub exe_path: String,
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FwRuleRow {
    pub id: i64,
    pub app_id: i64,
    pub app_name: String,
    pub exe_path: String,
    pub direction: String,
    pub action: String,
    pub profiles: i32,
    pub created_at: i64,
    pub expires_at: Option<i64>,
    pub source: String,
    pub win_rule_name: String,
    pub enabled: bool,
    pub exe_missing: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FwLogRow {
    pub id: i64,
    pub ts: i64,
    pub action: String,
    pub rule_id: Option<i64>,
    pub detail: String,
    pub actor: String,
}

#[derive(Debug)]
pub enum UsageQueryError {
    Storage(StorageError),
    TooManyPoints,
}

impl From<StorageError> for UsageQueryError {
    fn from(e: StorageError) -> Self {
        Self::Storage(e)
    }
}

impl From<rusqlite::Error> for UsageQueryError {
    fn from(e: rusqlite::Error) -> Self {
        Self::Storage(StorageError::Sqlite(e))
    }
}

pub fn resolve_db_path(config: &StorageConfig) -> PathBuf {
    if let Some(path) = &config.db_path {
        return path.clone();
    }
    if let Some(env_path) = std::env::var_os("NETTLE_DB") {
        if !env_path.is_empty() {
            return PathBuf::from(env_path);
        }
    }
    let program_data = std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    program_data.join("Nettle").join("nettle.db")
}

/// Returns the current local timezone offset from UTC in seconds (e.g. +19800 for +05:30).
pub fn local_tz_offset_secs() -> i64 {
    let mut tzi = TIME_ZONE_INFORMATION::default();
    let state = unsafe { GetTimeZoneInformation(&mut tzi) };
    // Windows TIME_ZONE_ID_STANDARD = 1, TIME_ZONE_ID_DAYLIGHT = 2.
    let bias_minutes = match state {
        1 => tzi.Bias.saturating_add(tzi.StandardBias),
        2 => tzi.Bias.saturating_add(tzi.DaylightBias),
        _ => tzi.Bias,
    };
    -(bias_minutes as i64) * 60
}

/// Unix time of a time on the wall clock (seconds since 1970 in local time), with the summer time
/// rules of that day instead of today's.
pub fn local_to_utc(local: i64) -> i64 {
    let (year, month, day) = civil_from_days(local.div_euclid(86400));
    let secs = local.rem_euclid(86400);
    let convert = || {
        let wall = SYSTEMTIME {
            wYear: u16::try_from(year).ok()?,
            wMonth: month as u16,
            wDay: day as u16,
            wHour: (secs / 3600) as u16,
            wMinute: (secs / 60 % 60) as u16,
            wSecond: (secs % 60) as u16,
            ..Default::default()
        };
        let mut utc = SYSTEMTIME::default();
        unsafe { TzSpecificLocalTimeToSystemTime(None, &wall, &mut utc) }.ok()?;
        let days = days_from_civil(utc.wYear.into(), utc.wMonth.into(), utc.wDay.into());
        let secs = i64::from(utc.wHour) * 3600 + i64::from(utc.wMinute) * 60 + i64::from(utc.wSecond);
        Some(days * 86400 + secs)
    };
    convert().unwrap_or_else(|| local - local_tz_offset_secs())
}

/// Returns the UTC unix timestamp corresponding to local midnight for `utc_ts`.
pub fn local_midnight_utc(utc_ts: i64, tz_offset_secs: i64) -> i64 {
    (utc_ts + tz_offset_secs).div_euclid(86400) * 86400 - tz_offset_secs
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let y = y + if m <= 2 { 1 } else { 0 };
    (y, m as u32, d as u32)
}

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let m = m as i64;
    let d = d as i64;
    let y = y - if m <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn days_in_month(y: i64, m: u32) -> u32 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            let leap = (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0);
            if leap { 29 } else { 28 }
        }
        _ => 30,
    }
}

/// Computes `(cycle_start_ts, cycle_end_ts)` in UTC seconds for the active Data Plan cycle.
pub fn compute_data_plan_cycle(
    cfg: &DataPlanConfig,
    now_utc: i64,
    tz_offset_secs: i64,
) -> (i64, Option<i64>) {
    let today_start = local_midnight_utc(now_utc, tz_offset_secs);
    let (natural_start, next_end) = match cfg.cycle.as_str() {
        "daily" => (today_start, Some(today_start + 86400)),
        "weekly" => {
            // 1970-01-01 was Thursday (dow = 4).
            let local_days = (now_utc + tz_offset_secs).div_euclid(86400);
            let dow = (local_days + 4).rem_euclid(7); // 0=Sun..6=Sat
            let target_dow = (cfg.reset_day % 7) as i64;
            let diff = (dow - target_dow).rem_euclid(7);
            let start = today_start - diff * 86400;
            (start, Some(start + 7 * 86400))
        }
        "monthly" => {
            let local_days = (now_utc + tz_offset_secs).div_euclid(86400);
            let (year, month, day) = civil_from_days(local_days);
            let reset_day = cfg.reset_day.clamp(1, 31);
            let this_dim = days_in_month(year, month);
            let this_reset_day = reset_day.min(this_dim);

            let (start_y, start_m, start_d, end_y, end_m) = if day >= this_reset_day {
                let (ny, nm) = if month == 12 { (year + 1, 1) } else { (year, month + 1) };
                (year, month, this_reset_day, ny, nm)
            } else {
                let (py, pm) = if month == 1 { (year - 1, 12) } else { (year, month - 1) };
                let prev_dim = days_in_month(py, pm);
                (py, pm, reset_day.min(prev_dim), year, month)
            };
            let end_d = reset_day.min(days_in_month(end_y, end_m));
            let start_utc = days_from_civil(start_y, start_m, start_d) * 86400 - tz_offset_secs;
            let end_utc = days_from_civil(end_y, end_m, end_d) * 86400 - tz_offset_secs;
            (start_utc, Some(end_utc))
        }
        _ => (cfg.custom_start_ts.max(0), None),
    };

    let effective_start = if cfg.custom_start_ts > natural_start && cfg.custom_start_ts <= now_utc {
        cfg.custom_start_ts
    } else {
        natural_start
    };
    (effective_start, next_end)
}

pub struct Database {
    conn: Connection,
}

impl Database {
    pub fn open_default(config: &StorageConfig) -> Result<Self, StorageError> {
        let path = resolve_db_path(config);
        Self::open(&path)
    }

    pub fn open(path: &Path) -> Result<Self, StorageError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let mut conn = Connection::open(path)?;
        configure_connection(&conn, true)?;
        migrate(&mut conn)?;
        Ok(Self { conn })
    }

    pub fn open_in_memory() -> Result<Self, StorageError> {
        let mut conn = Connection::open_in_memory()?;
        configure_connection(&conn, false)?;
        migrate(&mut conn)?;
        Ok(Self { conn })
    }

    pub fn open_read_only(path: &Path) -> Result<Self, StorageError> {
        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI,
        )?;
        conn.execute_batch(
            "PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000; PRAGMA query_only = ON;",
        )?;
        Ok(Self { conn })
    }

    pub fn connection(&self) -> &Connection {
        &self.conn
    }

    pub fn flush_batch(
        &mut self,
        batch: &FlushBatch,
        max_connections_per_app_per_day: usize,
    ) -> Result<(), StorageError> {
        if batch.is_empty() {
            return Ok(());
        }

        let tx = self.conn.transaction()?;
        let mut app_ids: HashMap<String, i64> = HashMap::with_capacity(batch.apps.len());

        {
            let mut upsert_app = tx.prepare_cached(
                "INSERT INTO apps (exe_path, name, sha256, first_seen, last_seen)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(exe_path) DO UPDATE SET
                     name = excluded.name,
                     sha256 = COALESCE(excluded.sha256, apps.sha256),
                     first_seen = MIN(apps.first_seen, excluded.first_seen),
                     last_seen = MAX(apps.last_seen, excluded.last_seen)
                 RETURNING id",
            )?;

            for (exe_path, app) in &batch.apps {
                let id: i64 = upsert_app.query_row(
                    params![
                        exe_path,
                        app.name,
                        app.sha256,
                        app.first_seen,
                        app.last_seen
                    ],
                    |row| row.get(0),
                )?;
                app_ids.insert(exe_path.clone(), id);
            }
        }

        {
            let mut upsert_1m = tx.prepare_cached(
                "INSERT INTO usage_1m (app_id, minute_ts, bytes_down, bytes_up)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(app_id, minute_ts) DO UPDATE SET
                     bytes_down = usage_1m.bytes_down + excluded.bytes_down,
                     bytes_up = usage_1m.bytes_up + excluded.bytes_up",
            )?;

            for ((exe_path, minute_ts), (down, up)) in &batch.usage_1m {
                if let Some(&app_id) = app_ids.get(exe_path) {
                    upsert_1m.execute(params![app_id, minute_ts, *down as i64, *up as i64])?;
                }
            }
        }

        if !batch.connections.is_empty() {
            let mut existing_counts: HashMap<(i64, i64), usize> = HashMap::new();
            let mut warned_cap: HashSet<(i64, i64)> = HashSet::new();

            let mut count_stmt = tx.prepare_cached(
                "SELECT COUNT(*) FROM connections WHERE app_id = ?1 AND day_ts = ?2",
            )?;
            let mut find_conn = tx.prepare_cached(
                "SELECT id FROM connections
                 WHERE app_id = ?1 AND day_ts = ?2 AND direction = ?3 AND proto = ?4
                   AND remote_addr = ?5 AND remote_port = ?6",
            )?;
            let mut update_conn = tx.prepare_cached(
                "UPDATE connections
                 SET first_seen = MIN(first_seen, ?1),
                     last_seen = MAX(last_seen, ?2),
                     bytes_down = bytes_down + ?3,
                     bytes_up = bytes_up + ?4,
                     domain = COALESCE(?5, domain),
                     domain_source = COALESCE(?6, domain_source)
                 WHERE id = ?7",
            )?;
            let mut upsert_conn = tx.prepare_cached(
                "INSERT INTO connections (
                     app_id, day_ts, direction, proto, remote_addr, remote_port,
                     first_seen, last_seen, bytes_down, bytes_up, domain, domain_source
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
                 ON CONFLICT(app_id, day_ts, direction, proto, remote_addr, remote_port) DO UPDATE SET
                     first_seen = MIN(connections.first_seen, excluded.first_seen),
                     last_seen = MAX(connections.last_seen, excluded.last_seen),
                     bytes_down = connections.bytes_down + excluded.bytes_down,
                     bytes_up = connections.bytes_up + excluded.bytes_up,
                     domain = COALESCE(excluded.domain, connections.domain),
                     domain_source = COALESCE(excluded.domain_source, connections.domain_source)",
            )?;

            for (key, totals) in &batch.connections {
                let Some(&app_id) = app_ids.get(&key.exe_path) else {
                    continue;
                };
                let norm_addr = normalize_ip_str(&key.remote_addr);

                let existing_id: Option<i64> = find_conn
                    .query_row(
                        params![
                            app_id,
                            key.day_ts,
                            key.direction,
                            key.proto,
                            norm_addr,
                            key.remote_port as i64
                        ],
                        |row| row.get(0),
                    )
                    .optional()?;

                if let Some(conn_id) = existing_id {
                    update_conn.execute(params![
                        totals.first_seen,
                        totals.last_seen,
                        totals.bytes_down as i64,
                        totals.bytes_up as i64,
                        totals.domain,
                        totals.domain_source,
                        conn_id
                    ])?;
                    continue;
                }

                let count = match existing_counts.get(&(app_id, key.day_ts)) {
                    Some(&c) => c,
                    None => {
                        let c: i64 =
                            count_stmt.query_row(params![app_id, key.day_ts], |r| r.get(0))?;
                        let c_usize = c.max(0) as usize;
                        existing_counts.insert((app_id, key.day_ts), c_usize);
                        c_usize
                    }
                };

                if count < max_connections_per_app_per_day {
                    upsert_conn.execute(params![
                        app_id,
                        key.day_ts,
                        key.direction,
                        key.proto,
                        norm_addr,
                        key.remote_port as i64,
                        totals.first_seen,
                        totals.last_seen,
                        totals.bytes_down as i64,
                        totals.bytes_up as i64,
                        totals.domain,
                        totals.domain_source
                    ])?;
                    existing_counts.insert((app_id, key.day_ts), count + 1);
                } else {
                    if warned_cap.insert((app_id, key.day_ts)) {
                        tracing::warn!(
                            app_id,
                            day_ts = key.day_ts,
                            cap = max_connections_per_app_per_day,
                            "Connection cardinality cap reached; merging extra endpoints into 'other'"
                        );
                    }
                    upsert_conn.execute(params![
                        app_id,
                        key.day_ts,
                        key.direction,
                        key.proto,
                        "other",
                        0i64,
                        totals.first_seen,
                        totals.last_seen,
                        totals.bytes_down as i64,
                        totals.bytes_up as i64,
                        None::<String>,
                        None::<String>
                    ])?;
                }
            }
        }

        if !batch.app_domains.is_empty() {
            let mut domain_counts: HashMap<(i64, i64), usize> = HashMap::new();
            let mut count_dom = tx.prepare_cached(
                "SELECT COUNT(*) FROM app_domains WHERE app_id = ?1 AND day_ts = ?2",
            )?;
            let mut find_dom = tx.prepare_cached(
                "SELECT id FROM app_domains WHERE app_id = ?1 AND day_ts = ?2 AND domain = ?3",
            )?;
            let mut update_dom = tx.prepare_cached(
                "UPDATE app_domains
                 SET first_seen = MIN(first_seen, ?1),
                     last_seen = MAX(last_seen, ?2),
                     bytes_down = bytes_down + ?3,
                     bytes_up = bytes_up + ?4
                 WHERE id = ?5",
            )?;
            let mut upsert_dom = tx.prepare_cached(
                "INSERT INTO app_domains (
                     app_id, day_ts, domain, domain_source, first_seen, last_seen, bytes_down, bytes_up
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT(app_id, day_ts, domain) DO UPDATE SET
                     first_seen = MIN(app_domains.first_seen, excluded.first_seen),
                     last_seen = MAX(app_domains.last_seen, excluded.last_seen),
                     bytes_down = app_domains.bytes_down + excluded.bytes_down,
                     bytes_up = app_domains.bytes_up + excluded.bytes_up",
            )?;

            for (key, totals) in &batch.app_domains {
                let Some(&app_id) = app_ids.get(&key.exe_path) else {
                    continue;
                };
                let clean_domain = key.domain.trim().trim_end_matches('.').to_ascii_lowercase();
                if clean_domain.is_empty() {
                    continue;
                }

                let existing_id: Option<i64> = find_dom
                    .query_row(params![app_id, key.day_ts, clean_domain], |r| r.get(0))
                    .optional()?;
                if let Some(dom_id) = existing_id {
                    update_dom.execute(params![
                        totals.first_seen,
                        totals.last_seen,
                        totals.bytes_down as i64,
                        totals.bytes_up as i64,
                        dom_id
                    ])?;
                    continue;
                }

                let count = match domain_counts.get(&(app_id, key.day_ts)) {
                    Some(&c) => c,
                    None => {
                        let c: i64 =
                            count_dom.query_row(params![app_id, key.day_ts], |r| r.get(0))?;
                        let c_usize = c.max(0) as usize;
                        domain_counts.insert((app_id, key.day_ts), c_usize);
                        c_usize
                    }
                };

                if count < max_connections_per_app_per_day {
                    upsert_dom.execute(params![
                        app_id,
                        key.day_ts,
                        clean_domain,
                        totals.domain_source,
                        totals.first_seen,
                        totals.last_seen,
                        totals.bytes_down as i64,
                        totals.bytes_up as i64
                    ])?;
                    domain_counts.insert((app_id, key.day_ts), count + 1);
                } else {
                    upsert_dom.execute(params![
                        app_id,
                        key.day_ts,
                        "*other*",
                        totals.domain_source,
                        totals.first_seen,
                        totals.last_seen,
                        totals.bytes_down as i64,
                        totals.bytes_up as i64
                    ])?;
                }
            }
        }

        tx.commit()?;
        Ok(())
    }

    pub fn upsert_hosts(&mut self, hosts: &[HostRecord]) -> Result<(), StorageError> {
        if hosts.is_empty() {
            return Ok(());
        }
        let tx = self.conn.transaction()?;
        {
            // The name an app asked for says more than the reverse DNS name, so it is kept.
            let mut stmt = tx.prepare_cached(
                "INSERT INTO hosts (
                     ip, domain, domain_source, country_code, asn, asn_org, resolved_at, expires_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT(ip) DO UPDATE SET
                     domain = CASE
                         WHEN hosts.domain_source = 'dns-query' AND excluded.domain_source = 'reverse-dns'
                         THEN hosts.domain ELSE COALESCE(excluded.domain, hosts.domain) END,
                     domain_source = CASE
                         WHEN hosts.domain_source = 'dns-query'
                         THEN hosts.domain_source ELSE COALESCE(excluded.domain_source, hosts.domain_source) END,
                     country_code = COALESCE(excluded.country_code, hosts.country_code),
                     asn = COALESCE(excluded.asn, hosts.asn),
                     asn_org = COALESCE(excluded.asn_org, hosts.asn_org),
                     resolved_at = excluded.resolved_at,
                     expires_at = excluded.expires_at",
            )?;
            for h in hosts {
                let norm_ip = normalize_ip_str(&h.ip);
                stmt.execute(params![
                    norm_ip,
                    h.domain,
                    h.domain_source,
                    h.country_code,
                    h.asn.map(|v| v as i64),
                    h.asn_org,
                    h.resolved_at,
                    h.expires_at
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Adds names an app asked for to addresses that have no name or only a reverse DNS name.
    /// An address that already has such a name keeps it until its next check.
    pub fn name_hosts(&mut self, names: &[(String, String)], expires_at: i64) -> Result<usize, StorageError> {
        if names.is_empty() {
            return Ok(0);
        }
        let tx = self.conn.transaction()?;
        let mut changed = 0;
        {
            let mut stmt = tx.prepare_cached(
                "UPDATE hosts SET domain = ?2, domain_source = 'dns-query', expires_at = ?3
                 WHERE ip = ?1 AND domain_source IS NOT 'dns-query'",
            )?;
            for (ip, domain) in names {
                changed += stmt.execute(params![ip, domain, expires_at])?;
            }
        }
        tx.commit()?;
        Ok(changed)
    }

    /// Makes addresses without a name due again now if they would wait longer than `max_wait_secs`.
    pub fn expire_unnamed_hosts(&self, now_utc: i64, max_wait_secs: i64) -> Result<usize, StorageError> {
        Ok(self.conn.execute(
            "UPDATE hosts SET expires_at = ?1 WHERE domain IS NULL AND expires_at > ?1 + ?2",
            params![now_utc, max_wait_secs],
        )?)
    }

    /// Addresses due for a check, last used first, and whether an app asked for their saved name.
    pub fn read_ips_needing_enrichment(
        &self,
        since_ts: i64,
        now_utc: i64,
        limit: usize,
    ) -> Result<Vec<(String, bool)>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT c.remote_addr, h.domain_source IS 'dns-query'
             FROM connections c
             LEFT JOIN hosts h ON h.ip = c.remote_addr
             WHERE c.last_seen >= ?1
               AND c.remote_addr != 'other'
               AND (h.ip IS NULL OR h.expires_at <= ?2)
             GROUP BY c.remote_addr
             ORDER BY MAX(c.last_seen) DESC
             LIMIT ?3",
        )?;
        let rows = stmt
            .query_map(params![since_ts, now_utc, limit as i64], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn run_maintenance(
        &mut self,
        now_utc: i64,
        tz_offset_secs: i64,
        retention: &RetentionConfig,
    ) -> Result<MaintenanceStats, StorageError> {
        let tx = self.conn.transaction()?;

        let current_hour_ts = now_utc.div_euclid(3600) * 3600;
        let current_local_day_ts = local_midnight_utc(now_utc, tz_offset_secs);

        // A total never becomes smaller: once the first minutes of an hour or day are pruned, the
        // rest adds up to less.
        // 1. Roll complete UTC minutes into UTC hours.
        let hours_rolled = tx.execute(
            "INSERT INTO usage_1h (app_id, hour_ts, bytes_down, bytes_up)
             SELECT app_id, (minute_ts / 3600) * 3600 AS hour_ts,
                    SUM(bytes_down), SUM(bytes_up)
             FROM usage_1m
             WHERE minute_ts < ?1
             GROUP BY app_id, hour_ts
             ON CONFLICT(app_id, hour_ts) DO UPDATE SET
                 bytes_down = MAX(usage_1h.bytes_down, excluded.bytes_down),
                 bytes_up = MAX(usage_1h.bytes_up, excluded.bytes_up)",
            params![current_hour_ts],
        )?;

        // 2. Roll complete local-midnight days from usage_1m BEFORE pruning usage_1m.
        let days_rolled = tx.execute(
            "INSERT INTO usage_1d (app_id, day_ts, bytes_down, bytes_up)
             SELECT app_id,
                    (((minute_ts + ?1) / 86400) * 86400) - ?1 AS day_ts,
                    SUM(bytes_down),
                    SUM(bytes_up)
             FROM usage_1m
             WHERE minute_ts < ?2
             GROUP BY app_id, day_ts
             ON CONFLICT(app_id, day_ts) DO UPDATE SET
                 bytes_down = MAX(usage_1d.bytes_down, excluded.bytes_down),
                 bytes_up = MAX(usage_1d.bytes_up, excluded.bytes_up)",
            params![tz_offset_secs, current_local_day_ts],
        )?;

        // 3. Prune expired rows.
        let cutoff_1m = now_utc - retention.usage_1m_days * 86400;
        let cutoff_1h = now_utc - retention.usage_1h_days * 86400;
        let cutoff_conn_day = current_local_day_ts - retention.connections_days * 86400;

        let pruned_1m = tx.execute(
            "DELETE FROM usage_1m WHERE minute_ts < ?1",
            params![cutoff_1m],
        )?;
        let pruned_1h = tx.execute(
            "DELETE FROM usage_1h WHERE hour_ts < ?1",
            params![cutoff_1h],
        )?;
        let pruned_connections = tx.execute(
            "DELETE FROM connections WHERE day_ts < ?1",
            params![cutoff_conn_day],
        )?;
        let pruned_app_domains = tx.execute(
            "DELETE FROM app_domains WHERE day_ts < ?1",
            params![cutoff_conn_day],
        )?;
        // Names stay as long as the history still shows the address.
        let cutoff_hosts = now_utc - 7 * 86400;
        let pruned_hosts = tx.execute(
            "DELETE FROM hosts WHERE expires_at < ?1
               AND ip NOT IN (SELECT remote_addr FROM connections)",
            params![cutoff_hosts],
        )?;
        let cutoff_alerts = now_utc - retention.alerts_days * 86400;
        let pruned_alerts = tx.execute(
            "DELETE FROM alerts WHERE created_at < ?1",
            params![cutoff_alerts],
        )?;
        let cutoff_fw_log = now_utc - retention.fw_log_days * 86400;
        let pruned_fw_log = tx.execute(
            "DELETE FROM fw_log WHERE ts < ?1",
            params![cutoff_fw_log],
        )?;

        tx.commit()?;

        Ok(MaintenanceStats {
            hours_rolled,
            days_rolled,
            pruned_1m,
            pruned_1h,
            pruned_connections,
            pruned_app_domains,
            pruned_hosts,
            pruned_alerts,
            pruned_fw_log,
        })
    }

    pub fn today_report(
        &self,
        now_utc: i64,
        tz_offset_secs: i64,
    ) -> Result<Vec<AppUsageReport>, StorageError> {
        let today_start = local_midnight_utc(now_utc, tz_offset_secs);
        let mut stmt = self.conn.prepare(
            "SELECT a.name, a.exe_path,
                    COALESCE(SUM(u.bytes_down), 0) AS down_bytes,
                    COALESCE(SUM(u.bytes_up), 0) AS up_bytes
             FROM usage_1m u
             JOIN apps a ON a.id = u.app_id
             WHERE u.minute_ts >= ?1
             GROUP BY a.id
             ORDER BY (down_bytes + up_bytes) DESC, a.name ASC",
        )?;

        let rows = stmt
            .query_map(params![today_start], |row| {
                Ok(AppUsageReport {
                    name: row.get(0)?,
                    exe_path: row.get(1)?,
                    bytes_down: row.get::<_, i64>(2)?.max(0) as u64,
                    bytes_up: row.get::<_, i64>(3)?.max(0) as u64,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;

        Ok(rows)
    }

    pub fn read_apps_with_today_totals(
        &self,
        now_utc: i64,
        tz_offset_secs: i64,
    ) -> Result<Vec<AppSummaryRow>, StorageError> {
        let today_start = local_midnight_utc(now_utc, tz_offset_secs);
        let mut stmt = self.conn.prepare(
            "SELECT a.id, a.name, a.exe_path,
                    COALESCE(SUM(u.bytes_down), 0) AS down_bytes,
                    COALESCE(SUM(u.bytes_up), 0) AS up_bytes
             FROM apps a
             LEFT JOIN usage_1m u ON u.app_id = a.id AND u.minute_ts >= ?1
             GROUP BY a.id
             ORDER BY (down_bytes + up_bytes) DESC, a.name ASC",
        )?;

        let rows = stmt
            .query_map(params![today_start], |row| {
                Ok(AppSummaryRow {
                    app_id: row.get(0)?,
                    name: row.get(1)?,
                    exe_path: row.get(2)?,
                    today_bytes_down: row.get::<_, i64>(3)?.max(0) as u64,
                    today_bytes_up: row.get::<_, i64>(4)?.max(0) as u64,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;

        Ok(rows)
    }

    pub fn read_usage(
        &self,
        from: i64,
        to: i64,
        resolution: UsageResolution,
        app_id: Option<i64>,
        max_points: usize,
    ) -> Result<Vec<AppUsageSeries>, UsageQueryError> {
        let (table, ts_col) = match resolution {
            UsageResolution::OneMinute => ("usage_1m", "minute_ts"),
            UsageResolution::OneHour => ("usage_1h", "hour_ts"),
            UsageResolution::OneDay => ("usage_1d", "day_ts"),
        };

        let limit = (max_points + 1) as i64;
        let sql = if app_id.is_some() {
            format!(
                "SELECT a.id, a.name, a.exe_path, u.{ts_col}, u.bytes_down, u.bytes_up
                 FROM {table} u
                 JOIN apps a ON a.id = u.app_id
                 WHERE u.{ts_col} >= ?1 AND u.{ts_col} <= ?2 AND u.app_id = ?3
                 ORDER BY u.{ts_col} ASC, a.id ASC
                 LIMIT ?4"
            )
        } else {
            format!(
                "SELECT a.id, a.name, a.exe_path, u.{ts_col}, u.bytes_down, u.bytes_up
                 FROM {table} u
                 JOIN apps a ON a.id = u.app_id
                 WHERE u.{ts_col} >= ?1 AND u.{ts_col} <= ?2
                 ORDER BY u.{ts_col} ASC, a.id ASC
                 LIMIT ?3"
            )
        };

        let mut stmt = self.conn.prepare(&sql)?;
        let map_row = |row: &rusqlite::Row<'_>| -> rusqlite::Result<(i64, String, String, UsagePoint)> {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                UsagePoint {
                    ts: row.get(3)?,
                    bytes_down: row.get::<_, i64>(4)?.max(0) as u64,
                    bytes_up: row.get::<_, i64>(5)?.max(0) as u64,
                },
            ))
        };

        let raw_rows: Vec<(i64, String, String, UsagePoint)> = if let Some(aid) = app_id {
            stmt.query_map(params![from, to, aid, limit], map_row)?
                .collect::<Result<Vec<_>, _>>()?
        } else {
            stmt.query_map(params![from, to, limit], map_row)?
                .collect::<Result<Vec<_>, _>>()?
        };

        if raw_rows.len() > max_points {
            return Err(UsageQueryError::TooManyPoints);
        }

        let mut by_app: HashMap<i64, AppUsageSeries> = HashMap::new();
        for (aid, name, exe_path, pt) in raw_rows {
            let entry = by_app.entry(aid).or_insert_with(|| AppUsageSeries {
                app_id: aid,
                name,
                exe_path,
                points: Vec::new(),
            });
            entry.points.push(pt);
        }

        let mut series: Vec<AppUsageSeries> = by_app.into_values().collect();
        series.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.app_id.cmp(&b.app_id)));
        Ok(series)
    }

    /// Reads usage series and merges any unrolled recent `usage_1m` buckets (such as the
    /// in-progress current hour or current local day) into `OneHour` / `OneDay` queries.
    #[allow(clippy::too_many_arguments)]
    pub fn read_usage_with_live(
        &self,
        from: i64,
        to: i64,
        resolution: UsageResolution,
        app_id: Option<i64>,
        max_points: usize,
        now_utc: i64,
        tz_offset_secs: i64,
    ) -> Result<Vec<AppUsageSeries>, UsageQueryError> {
        if resolution == UsageResolution::OneMinute {
            return self.read_usage(from, to, resolution, app_id, max_points);
        }

        let mut base = self.read_usage(from, to, resolution, app_id, max_points)?;

        let (live_from, bucket_expr, needs_tz) = match resolution {
            UsageResolution::OneHour => {
                let current_hour_ts = now_utc.div_euclid(3600) * 3600;
                let max_rolled_hour: Option<i64> = self.conn.query_row(
                    "SELECT MAX(hour_ts) FROM usage_1h WHERE hour_ts < ?1",
                    params![current_hour_ts],
                    |row| row.get(0),
                )?;
                let live_from = max_rolled_hour
                    .map(|h| h + 3600)
                    .unwrap_or(i64::MIN)
                    .max(from);
                (live_from, "(u.minute_ts / 3600) * 3600", false)
            }
            UsageResolution::OneDay => {
                let current_local_day_ts = local_midnight_utc(now_utc, tz_offset_secs);
                let max_rolled_day: Option<i64> = self.conn.query_row(
                    "SELECT MAX(day_ts) FROM usage_1d WHERE day_ts < ?1",
                    params![current_local_day_ts],
                    |row| row.get(0),
                )?;
                let live_from = max_rolled_day
                    .map(|d| d + 86400)
                    .unwrap_or(i64::MIN)
                    .max(from);
                (
                    live_from,
                    "(((u.minute_ts + ?1) / 86400) * 86400) - ?1",
                    true,
                )
            }
            UsageResolution::OneMinute => unreachable!(),
        };

        if live_from > to {
            return Ok(base);
        }

        let existing_count: usize = base.iter().map(|s| s.points.len()).sum();
        let remaining_points = max_points.saturating_sub(existing_count);
        let limit = (remaining_points + 1) as i64;

        let live_rows: Vec<(i64, String, String, UsagePoint)> = if needs_tz {
            let sql = if app_id.is_some() {
                format!(
                    "SELECT a.id, a.name, a.exe_path,
                            {bucket_expr} AS bucket_ts,
                            SUM(u.bytes_down), SUM(u.bytes_up)
                     FROM usage_1m u
                     JOIN apps a ON a.id = u.app_id
                     WHERE u.minute_ts >= ?2 AND u.minute_ts <= ?3 AND u.app_id = ?4
                     GROUP BY a.id, bucket_ts
                     ORDER BY bucket_ts ASC, a.id ASC
                     LIMIT ?5"
                )
            } else {
                format!(
                    "SELECT a.id, a.name, a.exe_path,
                            {bucket_expr} AS bucket_ts,
                            SUM(u.bytes_down), SUM(u.bytes_up)
                     FROM usage_1m u
                     JOIN apps a ON a.id = u.app_id
                     WHERE u.minute_ts >= ?2 AND u.minute_ts <= ?3
                     GROUP BY a.id, bucket_ts
                     ORDER BY bucket_ts ASC, a.id ASC
                     LIMIT ?4"
                )
            };
            let mut stmt = self.conn.prepare(&sql)?;
            let map_row = |row: &rusqlite::Row<'_>| -> rusqlite::Result<(i64, String, String, UsagePoint)> {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    UsagePoint {
                        ts: row.get(3)?,
                        bytes_down: row.get::<_, i64>(4)?.max(0) as u64,
                        bytes_up: row.get::<_, i64>(5)?.max(0) as u64,
                    },
                ))
            };
            if let Some(aid) = app_id {
                stmt.query_map(params![tz_offset_secs, live_from, to, aid, limit], map_row)?
                    .collect::<Result<Vec<_>, _>>()?
            } else {
                stmt.query_map(params![tz_offset_secs, live_from, to, limit], map_row)?
                    .collect::<Result<Vec<_>, _>>()?
            }
        } else {
            let sql = if app_id.is_some() {
                format!(
                    "SELECT a.id, a.name, a.exe_path,
                            {bucket_expr} AS bucket_ts,
                            SUM(u.bytes_down), SUM(u.bytes_up)
                     FROM usage_1m u
                     JOIN apps a ON a.id = u.app_id
                     WHERE u.minute_ts >= ?1 AND u.minute_ts <= ?2 AND u.app_id = ?3
                     GROUP BY a.id, bucket_ts
                     ORDER BY bucket_ts ASC, a.id ASC
                     LIMIT ?4"
                )
            } else {
                format!(
                    "SELECT a.id, a.name, a.exe_path,
                            {bucket_expr} AS bucket_ts,
                            SUM(u.bytes_down), SUM(u.bytes_up)
                     FROM usage_1m u
                     JOIN apps a ON a.id = u.app_id
                     WHERE u.minute_ts >= ?1 AND u.minute_ts <= ?2
                     GROUP BY a.id, bucket_ts
                     ORDER BY bucket_ts ASC, a.id ASC
                     LIMIT ?3"
                )
            };
            let mut stmt = self.conn.prepare(&sql)?;
            let map_row = |row: &rusqlite::Row<'_>| -> rusqlite::Result<(i64, String, String, UsagePoint)> {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    UsagePoint {
                        ts: row.get(3)?,
                        bytes_down: row.get::<_, i64>(4)?.max(0) as u64,
                        bytes_up: row.get::<_, i64>(5)?.max(0) as u64,
                    },
                ))
            };
            if let Some(aid) = app_id {
                stmt.query_map(params![live_from, to, aid, limit], map_row)?
                    .collect::<Result<Vec<_>, _>>()?
            } else {
                stmt.query_map(params![live_from, to, limit], map_row)?
                    .collect::<Result<Vec<_>, _>>()?
            }
        };

        if existing_count + live_rows.len() > max_points {
            return Err(UsageQueryError::TooManyPoints);
        }

        let mut by_app: HashMap<i64, AppUsageSeries> =
            base.drain(..).map(|s| (s.app_id, s)).collect();
        for (aid, name, exe_path, pt) in live_rows {
            let entry = by_app.entry(aid).or_insert_with(|| AppUsageSeries {
                app_id: aid,
                name,
                exe_path,
                points: Vec::new(),
            });
            if let Some(existing_pt) = entry.points.iter_mut().find(|p| p.ts == pt.ts) {
                existing_pt.bytes_down = existing_pt.bytes_down.saturating_add(pt.bytes_down);
                existing_pt.bytes_up = existing_pt.bytes_up.saturating_add(pt.bytes_up);
            } else {
                entry.points.push(pt);
            }
        }

        let mut series: Vec<AppUsageSeries> = by_app.into_values().collect();
        for s in &mut series {
            s.points.sort_by_key(|p| p.ts);
        }
        series.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.app_id.cmp(&b.app_id)));
        Ok(series)
    }

    pub fn read_connections(
        &self,
        app_id: i64,
        day_ts: Option<i64>,
        limit: usize,
    ) -> Result<Vec<ConnectionRow>, StorageError> {
        let lim = limit.min(500) as i64;
        let sql = if day_ts.is_some() {
            "SELECT c.id, c.app_id, c.day_ts, c.direction, c.proto, c.remote_addr, c.remote_port,
                    c.first_seen, c.last_seen, c.bytes_down, c.bytes_up,
                    COALESCE(c.domain, h.domain) AS domain,
                    COALESCE(c.domain_source, h.domain_source) AS domain_source,
                    CASE WHEN c.domain IS NULL AND h.domain IS NOT NULL THEN 1 ELSE 0 END AS domain_is_hint,
                    h.country_code, h.asn, h.asn_org
             FROM connections c
             LEFT JOIN hosts h ON h.ip = c.remote_addr
             WHERE c.app_id = ?1 AND c.day_ts = ?2
             ORDER BY c.last_seen DESC, c.id DESC
             LIMIT ?3"
        } else {
            "SELECT c.id, c.app_id, c.day_ts, c.direction, c.proto, c.remote_addr, c.remote_port,
                    c.first_seen, c.last_seen, c.bytes_down, c.bytes_up,
                    COALESCE(c.domain, h.domain) AS domain,
                    COALESCE(c.domain_source, h.domain_source) AS domain_source,
                    CASE WHEN c.domain IS NULL AND h.domain IS NOT NULL THEN 1 ELSE 0 END AS domain_is_hint,
                    h.country_code, h.asn, h.asn_org
             FROM connections c
             LEFT JOIN hosts h ON h.ip = c.remote_addr
             WHERE c.app_id = ?1
             ORDER BY c.last_seen DESC, c.id DESC
             LIMIT ?2"
        };

        let mut stmt = self.conn.prepare(sql)?;
        let map_row = |row: &rusqlite::Row<'_>| -> rusqlite::Result<ConnectionRow> {
            let proto: String = row.get(4)?;
            let remote_port = row.get::<_, i64>(6)?.clamp(0, u16::MAX as i64) as u16;
            let port_info = lookup_port(&proto, remote_port);
            Ok(ConnectionRow {
                id: row.get(0)?,
                app_id: row.get(1)?,
                day_ts: row.get(2)?,
                direction: row.get(3)?,
                proto,
                remote_addr: row.get(5)?,
                remote_port,
                first_seen: row.get(7)?,
                last_seen: row.get(8)?,
                bytes_down: row.get::<_, i64>(9)?.max(0) as u64,
                bytes_up: row.get::<_, i64>(10)?.max(0) as u64,
                domain: row.get(11)?,
                domain_source: row.get(12)?,
                domain_is_hint: row.get::<_, i64>(13)? != 0,
                country_code: row.get(14)?,
                asn: row.get::<_, Option<i64>>(15)?.map(|v| v.max(0) as u32),
                asn_org: row.get(16)?,
                service: port_info.service.map(str::to_string),
                likely_encrypted: port_info.likely_encrypted,
            })
        };

        let rows = if let Some(day) = day_ts {
            stmt.query_map(params![app_id, day, lim], map_row)?
                .collect::<Result<Vec<_>, _>>()?
        } else {
            stmt.query_map(params![app_id, lim], map_row)?
                .collect::<Result<Vec<_>, _>>()?
        };
        Ok(rows)
    }

    pub fn read_app_domains(
        &self,
        app_id: i64,
        day_ts: Option<i64>,
        limit: usize,
    ) -> Result<Vec<AppDomainRow>, StorageError> {
        let lim = limit.min(200) as i64;
        let sql = if day_ts.is_some() {
            "SELECT d.domain, d.domain_source,
                    (SELECT h.country_code FROM hosts h WHERE h.domain = d.domain AND h.country_code IS NOT NULL LIMIT 1) AS country_code,
                    d.first_seen, d.last_seen, d.bytes_down, d.bytes_up
             FROM app_domains d
             WHERE d.app_id = ?1 AND d.day_ts = ?2
             ORDER BY (d.bytes_down + d.bytes_up) DESC
             LIMIT ?3"
        } else {
            "SELECT d.domain, MAX(d.domain_source),
                    (SELECT h.country_code FROM hosts h WHERE h.domain = d.domain AND h.country_code IS NOT NULL LIMIT 1) AS country_code,
                    MIN(d.first_seen), MAX(d.last_seen), SUM(d.bytes_down), SUM(d.bytes_up)
             FROM app_domains d
             WHERE d.app_id = ?1
             GROUP BY d.domain
             ORDER BY (SUM(d.bytes_down) + SUM(d.bytes_up)) DESC
             LIMIT ?2"
        };

        let mut stmt = self.conn.prepare(sql)?;
        let map_row = |row: &rusqlite::Row<'_>| -> rusqlite::Result<AppDomainRow> {
            Ok(AppDomainRow {
                domain: row.get(0)?,
                domain_source: row.get(1)?,
                country_code: row.get(2)?,
                first_seen: row.get(3)?,
                last_seen: row.get(4)?,
                bytes_down: row.get::<_, i64>(5)?.max(0) as u64,
                bytes_up: row.get::<_, i64>(6)?.max(0) as u64,
            })
        };

        let rows = if let Some(day) = day_ts {
            stmt.query_map(params![app_id, day, lim], map_row)?
                .collect::<Result<Vec<_>, _>>()?
        } else {
            stmt.query_map(params![app_id, lim], map_row)?
                .collect::<Result<Vec<_>, _>>()?
        };
        Ok(rows)
    }

    pub fn read_groups(
        &self,
        by: GroupBy,
        from: i64,
        to: i64,
        app_id: Option<i64>,
        limit: usize,
    ) -> Result<Vec<GroupRow>, StorageError> {
        let lim = limit.min(200) as i64;
        let (key_expr, label_expr, cc_expr) = match by {
            GroupBy::Host => (
                "COALESCE(c.domain, h.domain, c.remote_addr)",
                "COALESCE(c.domain, h.domain, c.remote_addr)",
                "MAX(h.country_code)",
            ),
            GroupBy::Country => (
                "COALESCE(h.country_code, 'unknown')",
                "COALESCE(h.country_code, 'unknown')",
                "h.country_code",
            ),
            GroupBy::Asn => (
                "COALESCE(CAST(h.asn AS TEXT), 'unknown')",
                "COALESCE(h.asn_org, 'unknown')",
                "MAX(h.country_code)",
            ),
            GroupBy::Port => (
                "CAST(c.remote_port AS TEXT)",
                "CAST(c.remote_port AS TEXT)",
                "NULL",
            ),
            GroupBy::Protocol => ("c.proto", "UPPER(c.proto)", "NULL"),
        };

        let app_filter = if app_id.is_some() {
            "AND c.app_id = ?3"
        } else {
            ""
        };
        let limit_param = if app_id.is_some() { "?4" } else { "?3" };

        let sql = format!(
            "SELECT {key_expr} AS grp_key, {label_expr} AS grp_label, {cc_expr} AS cc,
                    COALESCE(SUM(c.bytes_down), 0) AS down_b,
                    COALESCE(SUM(c.bytes_up), 0) AS up_b,
                    COUNT(*) AS conn_cnt
             FROM connections c
             LEFT JOIN hosts h ON h.ip = c.remote_addr
             WHERE c.last_seen >= ?1 AND c.last_seen <= ?2 {app_filter}
             GROUP BY grp_key
             ORDER BY (down_b + up_b) DESC
             LIMIT {limit_param}"
        );

        let mut stmt = self.conn.prepare(&sql)?;
        let map_row = |row: &rusqlite::Row<'_>| -> rusqlite::Result<GroupRow> {
            let key: String = row.get(0)?;
            let mut label: String = row.get(1)?;
            if by == GroupBy::Port {
                if let Ok(port_num) = key.parse::<u16>() {
                    if let Some(svc) = lookup_port("tcp", port_num)
                        .service
                        .or_else(|| lookup_port("udp", port_num).service)
                    {
                        label = format!("{port_num} ({svc})");
                    }
                }
            }
            Ok(GroupRow {
                key,
                label,
                country_code: row.get(2)?,
                bytes_down: row.get::<_, i64>(3)?.max(0) as u64,
                bytes_up: row.get::<_, i64>(4)?.max(0) as u64,
                connection_count: row.get::<_, i64>(5)?.max(0) as u64,
            })
        };

        let rows = if let Some(aid) = app_id {
            stmt.query_map(params![from, to, aid, lim], map_row)?
                .collect::<Result<Vec<_>, _>>()?
        } else {
            stmt.query_map(params![from, to, lim], map_row)?
                .collect::<Result<Vec<_>, _>>()?
        };
        Ok(rows)
    }

    pub fn get_meta(&self, key: &str) -> Result<Option<String>, StorageError> {
        Ok(self
            .conn
            .query_row(
                "SELECT value FROM meta WHERE key = ?1",
                params![key],
                |r| r.get(0),
            )
            .optional()?)
    }

    pub fn set_meta(&self, key: &str, value: &str, now_utc: i64) -> Result<(), StorageError> {
        self.conn.execute(
            "INSERT INTO meta (key, value, updated_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
            params![key, value, now_utc],
        )?;
        Ok(())
    }

    pub fn reset_learning_period(&self, now_utc: i64) -> Result<(), StorageError> {
        self.set_meta("baseline_started_at", &now_utc.to_string(), now_utc)?;
        self.conn.execute(
            "UPDATE apps SET known_since = ?1 WHERE known_since IS NULL",
            params![now_utc],
        )?;
        Ok(())
    }

    pub fn read_alert_settings(&self) -> Result<AlertSettings, StorageError> {
        let mut settings = AlertSettings::default();
        let mut stmt = self
            .conn
            .prepare("SELECT key, value FROM alert_settings")?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        for row in rows {
            let (k, v) = row?;
            match k.as_str() {
                "history_first_app" => {
                    if let Ok(b) = v.parse() {
                        settings.history_first_app = b;
                    }
                }
                "history_new_hosts" => {
                    if let Ok(b) = v.parse() {
                        settings.history_new_hosts = b;
                    }
                }
                "history_spike" => {
                    if let Ok(b) = v.parse() {
                        settings.history_spike = b;
                    }
                }
                "history_data_plan" => {
                    if let Ok(b) = v.parse() {
                        settings.history_data_plan = b;
                    }
                }
                "toast_first_app" => {
                    if let Ok(b) = v.parse() {
                        settings.toast_first_app = b;
                    }
                }
                "toast_new_hosts" => {
                    if let Ok(b) = v.parse() {
                        settings.toast_new_hosts = b;
                    }
                }
                "toast_spike" => {
                    if let Ok(b) = v.parse() {
                        settings.toast_spike = b;
                    }
                }
                "toast_data_plan" => {
                    if let Ok(b) = v.parse() {
                        settings.toast_data_plan = b;
                    }
                }
                "history_device" => { if let Ok(b) = v.parse() { settings.history_device = b; } }
                "toast_device" => { if let Ok(b) = v.parse() { settings.toast_device = b; } }
                "first_app_min_bytes" => {
                    if let Ok(n) = v.parse() {
                        settings.first_app_min_bytes = n;
                    }
                }
                "first_app_debounce_secs" => {
                    if let Ok(n) = v.parse() {
                        settings.first_app_debounce_secs = n;
                    }
                }
                "new_host_baseline_days" => {
                    if let Ok(n) = v.parse() {
                        settings.new_host_baseline_days = n;
                    }
                }
                "new_host_seen_window_days" => {
                    if let Ok(n) = v.parse() {
                        settings.new_host_seen_window_days = n;
                    }
                }
                "spike_multiplier" => {
                    if let Ok(n) = v.parse() {
                        settings.spike_multiplier = n;
                    }
                }
                "spike_min_down_bytes" => {
                    if let Ok(n) = v.parse() {
                        settings.spike_min_down_bytes = n;
                    }
                }
                "spike_min_up_bytes" => {
                    if let Ok(n) = v.parse() {
                        settings.spike_min_up_bytes = n;
                    }
                }
                "spike_min_history_days" => {
                    if let Ok(n) = v.parse() {
                        settings.spike_min_history_days = n;
                    }
                }
                "binary_units" => {
                    if let Ok(b) = v.parse() {
                        settings.binary_units = b;
                    }
                }
                _ => {}
            }
        }
        Ok(settings)
    }

    pub fn write_alert_settings(
        &mut self,
        s: &AlertSettings,
        now_utc: i64,
    ) -> Result<(), StorageError> {
        let tx = self.conn.transaction()?;
        let pairs: [(&str, String); 19] = [
            ("history_first_app", s.history_first_app.to_string()),
            ("history_new_hosts", s.history_new_hosts.to_string()),
            ("history_spike", s.history_spike.to_string()),
            ("history_data_plan", s.history_data_plan.to_string()),
            ("toast_first_app", s.toast_first_app.to_string()),
            ("toast_new_hosts", s.toast_new_hosts.to_string()),
            ("toast_spike", s.toast_spike.to_string()),
            ("toast_data_plan", s.toast_data_plan.to_string()),
            ("history_device", s.history_device.to_string()),
            ("toast_device", s.toast_device.to_string()),
            ("first_app_min_bytes", s.first_app_min_bytes.to_string()),
            (
                "first_app_debounce_secs",
                s.first_app_debounce_secs.to_string(),
            ),
            (
                "new_host_baseline_days",
                s.new_host_baseline_days.to_string(),
            ),
            (
                "new_host_seen_window_days",
                s.new_host_seen_window_days.to_string(),
            ),
            ("spike_multiplier", s.spike_multiplier.to_string()),
            ("spike_min_down_bytes", s.spike_min_down_bytes.to_string()),
            ("spike_min_up_bytes", s.spike_min_up_bytes.to_string()),
            (
                "spike_min_history_days",
                s.spike_min_history_days.to_string(),
            ),
            ("binary_units", s.binary_units.to_string()),
        ];
        {
            let mut stmt = tx.prepare(
                "INSERT INTO alert_settings (key, value, updated_at) VALUES (?1, ?2, ?3)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
            )?;
            for (k, v) in &pairs {
                stmt.execute(params![k, v, now_utc])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn read_data_plan_config(&self) -> Result<DataPlanConfig, StorageError> {
        let mut cfg = DataPlanConfig::default();
        let mut stmt = self
            .conn
            .prepare("SELECT key, value, updated_at FROM alert_settings WHERE key LIKE 'data_plan_%'")?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
            ))
        })?;
        for row in rows {
            let (k, v, updated_at) = row?;
            cfg.updated_at = cfg.updated_at.max(updated_at);
            match k.as_str() {
                "data_plan_enabled" => {
                    if let Ok(b) = v.parse() {
                        cfg.enabled = b;
                    }
                }
                "data_plan_limit_bytes" => {
                    if let Ok(n) = v.parse() {
                        cfg.limit_bytes = n;
                    }
                }
                "data_plan_cycle" => {
                    if matches!(v.as_str(), "daily" | "weekly" | "monthly" | "custom") {
                        cfg.cycle = v;
                    }
                }
                "data_plan_reset_day" => {
                    if let Ok(n) = v.parse() {
                        cfg.reset_day = n;
                    }
                }
                "data_plan_custom_start_ts" => {
                    if let Ok(n) = v.parse() {
                        cfg.custom_start_ts = n;
                    }
                }
                "data_plan_offset_bytes" => {
                    if let Ok(n) = v.parse() {
                        cfg.offset_bytes = n;
                    }
                }
                "data_plan_warn_pct_1" => {
                    if let Ok(n) = v.parse() {
                        cfg.warn_pct_1 = n;
                    }
                }
                "data_plan_warn_pct_2" => {
                    if let Ok(n) = v.parse() {
                        cfg.warn_pct_2 = n;
                    }
                }
                "data_plan_warn_at_100" => {
                    if let Ok(b) = v.parse() {
                        cfg.warn_at_100 = b;
                    }
                }
                "data_plan_exclude_lan" => {
                    if let Ok(b) = v.parse() {
                        cfg.exclude_lan = b;
                    }
                }
                _ => {}
            }
        }
        Ok(cfg)
    }

    pub fn write_data_plan_config(
        &mut self,
        cfg: &DataPlanConfig,
        now_utc: i64,
    ) -> Result<(), StorageError> {
        let tx = self.conn.transaction()?;
        let cycle = match cfg.cycle.as_str() {
            "daily" | "weekly" | "monthly" | "custom" => cfg.cycle.as_str(),
            _ => "monthly",
        };
        let pairs: [(&str, String); 10] = [
            ("data_plan_enabled", cfg.enabled.to_string()),
            ("data_plan_limit_bytes", cfg.limit_bytes.to_string()),
            ("data_plan_cycle", cycle.to_string()),
            ("data_plan_reset_day", cfg.reset_day.to_string()),
            ("data_plan_custom_start_ts", cfg.custom_start_ts.to_string()),
            ("data_plan_offset_bytes", cfg.offset_bytes.to_string()),
            ("data_plan_warn_pct_1", cfg.warn_pct_1.to_string()),
            ("data_plan_warn_pct_2", cfg.warn_pct_2.to_string()),
            ("data_plan_warn_at_100", cfg.warn_at_100.to_string()),
            ("data_plan_exclude_lan", cfg.exclude_lan.to_string()),
        ];
        {
            let mut stmt = tx.prepare(
                "INSERT INTO alert_settings (key, value, updated_at) VALUES (?1, ?2, ?3)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
            )?;
            for (k, v) in &pairs {
                stmt.execute(params![k, v, now_utc])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn read_data_plan_status(
        &self,
        now_utc: i64,
        tz_offset_secs: i64,
    ) -> Result<DataPlanStatus, StorageError> {
        let config = self.read_data_plan_config()?;
        let (cycle_start_ts, cycle_end_ts) =
            compute_data_plan_cycle(&config, now_utc, tz_offset_secs);

        let (mut bytes_down, mut bytes_up) =
            self.sum_usage_since(cycle_start_ts, now_utc, tz_offset_secs)?;
        if config.exclude_lan {
            let (lan_down, lan_up) =
                self.sum_lan_usage_since(cycle_start_ts, now_utc, tz_offset_secs)?;
            bytes_down = bytes_down.saturating_sub(lan_down);
            bytes_up = bytes_up.saturating_sub(lan_up);
        }
        let used_bytes = bytes_down
            .saturating_add(bytes_up)
            .saturating_add(config.offset_bytes);
        let remaining_bytes = config.limit_bytes.saturating_sub(used_bytes);
        let overage_bytes = used_bytes.saturating_sub(config.limit_bytes);
        let used_pct = if config.limit_bytes > 0 {
            (used_bytes as f64 / config.limit_bytes as f64) * 100.0
        } else {
            0.0
        };

        Ok(DataPlanStatus {
            config,
            cycle_start_ts,
            cycle_end_ts,
            bytes_down,
            bytes_up,
            used_bytes,
            remaining_bytes,
            overage_bytes,
            used_pct,
        })
    }

    fn sum_usage_since(
        &self,
        from_ts: i64,
        to_ts: i64,
        tz_offset_secs: i64,
    ) -> Result<(u64, u64), StorageError> {
        if from_ts > to_ts {
            return Ok((0, 0));
        }
        let current_local_day_ts = local_midnight_utc(to_ts, tz_offset_secs);
        let max_rolled_day: Option<i64> = self.conn.query_row(
            "SELECT MAX(day_ts) FROM usage_1d WHERE day_ts < ?1",
            params![current_local_day_ts],
            |row| row.get(0),
        )?;

        let mut total_down = 0u64;
        let mut total_up = 0u64;
        let mut live_from = from_ts;

        if let Some(max_d) = max_rolled_day {
            let first_full_day = {
                let day_start = local_midnight_utc(from_ts, tz_offset_secs);
                if day_start == from_ts {
                    day_start
                } else {
                    day_start + 86400
                }
            };
            if first_full_day <= max_d {
                let (d_down, d_up): (i64, i64) = self.conn.query_row(
                    "SELECT COALESCE(SUM(bytes_down), 0), COALESCE(SUM(bytes_up), 0)
                     FROM usage_1d WHERE day_ts >= ?1 AND day_ts <= ?2",
                    params![first_full_day, max_d],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )?;
                total_down = total_down.saturating_add(d_down.max(0) as u64);
                total_up = total_up.saturating_add(d_up.max(0) as u64);

                if from_ts < first_full_day {
                    let (h_down, h_up): (i64, i64) = self.conn.query_row(
                        "SELECT COALESCE(SUM(bytes_down), 0), COALESCE(SUM(bytes_up), 0)
                         FROM usage_1m WHERE minute_ts >= ?1 AND minute_ts < ?2",
                        params![from_ts, first_full_day],
                        |row| Ok((row.get(0)?, row.get(1)?)),
                    )?;
                    total_down = total_down.saturating_add(h_down.max(0) as u64);
                    total_up = total_up.saturating_add(h_up.max(0) as u64);
                }
                live_from = (max_d + 86400).max(from_ts);
            }
        }

        if live_from <= to_ts {
            let (m_down, m_up): (i64, i64) = self.conn.query_row(
                "SELECT COALESCE(SUM(bytes_down), 0), COALESCE(SUM(bytes_up), 0)
                 FROM usage_1m WHERE minute_ts >= ?1 AND minute_ts <= ?2",
                params![live_from, to_ts],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?;
            total_down = total_down.saturating_add(m_down.max(0) as u64);
            total_up = total_up.saturating_add(m_up.max(0) as u64);
        }

        Ok((total_down, total_up))
    }

    fn sum_lan_usage_since(
        &self,
        from_ts: i64,
        to_ts: i64,
        tz_offset_secs: i64,
    ) -> Result<(u64, u64), StorageError> {
        if from_ts > to_ts {
            return Ok((0, 0));
        }
        let start_day = local_midnight_utc(from_ts, tz_offset_secs);
        let mut stmt = self.conn.prepare(
            "SELECT remote_addr, COALESCE(SUM(bytes_down), 0), COALESCE(SUM(bytes_up), 0)
             FROM connections
             WHERE day_ts >= ?1 AND last_seen >= ?2 AND first_seen <= ?3
             GROUP BY remote_addr",
        )?;
        let rows = stmt.query_map(params![start_day, from_ts, to_ts], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
            ))
        })?;
        let mut lan_down = 0u64;
        let mut lan_up = 0u64;
        for row in rows {
            let (ip_str, d, u) = row?;
            if is_local_or_lan_ip(&ip_str) {
                lan_down = lan_down.saturating_add(d.max(0) as u64);
                lan_up = lan_up.saturating_add(u.max(0) as u64);
            }
        }
        Ok((lan_down, lan_up))
    }

    /// Download plus upload since `from_ts` (a local midnight) without local network traffic, of
    /// these apps or of all. Uses hours instead of days, because the days of the table move when
    /// summer time starts or ends.
    pub fn read_internet_bytes(
        &self,
        app_ids: Option<&[i64]>,
        from_ts: i64,
        to_ts: i64,
    ) -> Result<u64, StorageError> {
        let apps = match app_ids {
            None => String::new(),
            Some(ids) => {
                let ids: Vec<String> = ids.iter().map(i64::to_string).collect();
                format!(" AND app_id IN ({})", ids.join(","))
            }
        };
        let last_hour: Option<i64> = self.conn.query_row(
            "SELECT MAX(hour_ts) FROM usage_1h WHERE hour_ts < ?1",
            params![to_ts],
            |r| r.get(0),
        )?;
        let first_hour = from_ts.saturating_add(3599).div_euclid(3600) * 3600;
        // Whole hours, and the minutes before and after them.
        let hours_end = last_hour.map_or(first_hour, |h| (h + 3600).max(first_hour));
        let total: i64 = self.conn.query_row(
            &format!(
                "SELECT (SELECT COALESCE(SUM(bytes_down + bytes_up), 0) FROM usage_1h
                         WHERE hour_ts >= ?2 AND hour_ts < ?3{apps})
                      + (SELECT COALESCE(SUM(bytes_down + bytes_up), 0) FROM usage_1m
                         WHERE minute_ts >= ?1 AND minute_ts < ?2{apps})
                      + (SELECT COALESCE(SUM(bytes_down + bytes_up), 0) FROM usage_1m
                         WHERE minute_ts >= ?3 AND minute_ts <= ?4{apps})"
            ),
            params![from_ts, first_hour, hours_end, to_ts],
            |r| r.get(0),
        )?;
        // The first day may have been saved with another time zone.
        let mut stmt = self.conn.prepare(&format!(
            "SELECT remote_addr, SUM(bytes_down + bytes_up) FROM connections
             WHERE day_ts > ?1 - 43200 AND last_seen >= ?1 AND first_seen <= ?2{apps}
             GROUP BY remote_addr"
        ))?;
        let rows = stmt.query_map(params![from_ts, to_ts], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
        })?;
        let mut local = 0i64;
        for row in rows {
            let (address, bytes) = row?;
            if is_local_or_lan_ip(&address) {
                local = local.saturating_add(bytes);
            }
        }
        Ok(total.saturating_sub(local).max(0) as u64)
    }

    pub fn is_app_muted(&self, app_id: i64) -> Result<bool, StorageError> {
        let muted: Option<i64> = self
            .conn
            .query_row(
                "SELECT muted FROM app_alert_prefs WHERE app_id = ?1",
                params![app_id],
                |r| r.get(0),
            )
            .optional()?;
        Ok(muted.unwrap_or(0) != 0)
    }

    pub fn set_app_muted(
        &self,
        app_id: i64,
        muted: bool,
        now_utc: i64,
    ) -> Result<bool, StorageError> {
        let exists: Option<i64> = self
            .conn
            .query_row("SELECT id FROM apps WHERE id = ?1", params![app_id], |r| {
                r.get(0)
            })
            .optional()?;
        if exists.is_none() {
            return Ok(false);
        }
        self.conn.execute(
            "INSERT INTO app_alert_prefs (app_id, muted, updated_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(app_id) DO UPDATE SET muted = excluded.muted, updated_at = excluded.updated_at",
            params![app_id, if muted { 1i64 } else { 0i64 }, now_utc],
        )?;
        Ok(true)
    }

    pub fn read_app_alert_prefs(&self) -> Result<Vec<AppAlertPrefRow>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT p.app_id, a.name, a.exe_path, p.muted, p.updated_at
             FROM app_alert_prefs p
             JOIN apps a ON a.id = p.app_id
             WHERE p.muted = 1
             ORDER BY a.name ASC",
        )?;
        let rows = stmt
            .query_map([], |r| {
                Ok(AppAlertPrefRow {
                    app_id: r.get(0)?,
                    app_name: r.get(1)?,
                    exe_path: r.get(2)?,
                    muted: r.get::<_, i64>(3)? != 0,
                    updated_at: r.get(4)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn insert_alert_if_new(
        &self,
        kind: &str,
        severity: &str,
        app_id: Option<i64>,
        title: &str,
        body: &str,
        data_json: &str,
        dedupe_key: &str,
        created_at: i64,
    ) -> Result<Option<AlertRow>, StorageError> {
        let inserted = self.conn.execute(
            "INSERT INTO alerts (kind, severity, app_id, title, body, data_json, dedupe_key, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(dedupe_key) DO NOTHING",
            params![kind, severity, app_id, title, body, data_json, dedupe_key, created_at],
        )?;
        if inserted == 0 {
            return Ok(None);
        }
        let id = self.conn.last_insert_rowid();
        self.read_alert_by_id(id)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn upsert_spike_alert(
        &self,
        severity: &str,
        app_id: Option<i64>,
        title: &str,
        body: &str,
        data_json: &str,
        dedupe_key: &str,
        created_at: i64,
    ) -> Result<(AlertRow, bool), StorageError> {
        let existing: Option<i64> = self
            .conn
            .query_row(
                "SELECT id FROM alerts WHERE dedupe_key = ?1",
                params![dedupe_key],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(id) = existing {
            self.conn.execute(
                "UPDATE alerts SET title = ?1, body = ?2, data_json = ?3 WHERE id = ?4",
                params![title, body, data_json, id],
            )?;
            let row = self.read_alert_by_id(id)?.ok_or_else(|| {
                StorageError::Sqlite(rusqlite::Error::QueryReturnedNoRows)
            })?;
            Ok((row, false))
        } else {
            self.conn.execute(
                "INSERT INTO alerts (kind, severity, app_id, title, body, data_json, dedupe_key, created_at)
                 VALUES ('spike', ?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![severity, app_id, title, body, data_json, dedupe_key, created_at],
            )?;
            let id = self.conn.last_insert_rowid();
            let row = self.read_alert_by_id(id)?.ok_or_else(|| {
                StorageError::Sqlite(rusqlite::Error::QueryReturnedNoRows)
            })?;
            Ok((row, true))
        }
    }

    pub fn read_alert_by_id(&self, id: i64) -> Result<Option<AlertRow>, StorageError> {
        Ok(self
            .conn
            .query_row(
                "SELECT al.id, al.kind, al.severity, al.app_id, a.name, a.exe_path,
                        al.title, al.body, al.data_json, al.dedupe_key, al.created_at,
                        al.read_at, al.dismissed_at
                 FROM alerts al
                 LEFT JOIN apps a ON a.id = al.app_id
                 WHERE al.id = ?1",
                params![id],
                |r| {
                    Ok(AlertRow {
                        id: r.get(0)?,
                        kind: r.get(1)?,
                        severity: r.get(2)?,
                        app_id: r.get(3)?,
                        app_name: r.get(4)?,
                        exe_path: r.get(5)?,
                        title: r.get(6)?,
                        body: r.get(7)?,
                        data_json: r.get(8)?,
                        dedupe_key: r.get(9)?,
                        created_at: r.get(10)?,
                        read_at: r.get(11)?,
                        dismissed_at: r.get(12)?,
                    })
                },
            )
            .optional()?)
    }

    pub fn read_alerts(&self, query: &AlertQuery) -> Result<Vec<AlertRow>, StorageError> {
        let limit = if query.limit == 0 {
            100usize
        } else {
            query.limit.min(500)
        } as i64;
        let since = query.since.unwrap_or(0);
        let unread_flag = if query.unread_only { 1i64 } else { 0i64 };
        let kind_filter = query.kind.as_deref().unwrap_or("");

        let mut stmt = self.conn.prepare(
            "SELECT al.id, al.kind, al.severity, al.app_id, a.name, a.exe_path,
                    al.title, al.body, al.data_json, al.dedupe_key, al.created_at,
                    al.read_at, al.dismissed_at
             FROM alerts al
             LEFT JOIN apps a ON a.id = al.app_id
             WHERE al.dismissed_at IS NULL
               AND al.created_at >= ?1
               AND (?2 = 0 OR al.read_at IS NULL)
               AND (?3 = '' OR al.kind = ?3)
             ORDER BY al.created_at DESC, al.id DESC
             LIMIT ?4",
        )?;
        let rows = stmt
            .query_map(params![since, unread_flag, kind_filter, limit], |r| {
                Ok(AlertRow {
                    id: r.get(0)?,
                    kind: r.get(1)?,
                    severity: r.get(2)?,
                    app_id: r.get(3)?,
                    app_name: r.get(4)?,
                    exe_path: r.get(5)?,
                    title: r.get(6)?,
                    body: r.get(7)?,
                    data_json: r.get(8)?,
                    dedupe_key: r.get(9)?,
                    created_at: r.get(10)?,
                    read_at: r.get(11)?,
                    dismissed_at: r.get(12)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn unread_alert_count(&self) -> Result<usize, StorageError> {
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM alerts WHERE dismissed_at IS NULL AND read_at IS NULL",
            [],
            |r| r.get(0),
        )?;
        Ok(count.max(0) as usize)
    }

    pub fn mark_alert_read(&self, id: i64, now_utc: i64) -> Result<bool, StorageError> {
        let changed = self.conn.execute(
            "UPDATE alerts SET read_at = COALESCE(read_at, ?1) WHERE id = ?2",
            params![now_utc, id],
        )?;
        Ok(changed > 0)
    }

    pub fn dismiss_alert(&self, id: i64, now_utc: i64) -> Result<bool, StorageError> {
        let changed = self.conn.execute(
            "UPDATE alerts SET dismissed_at = COALESCE(dismissed_at, ?1), read_at = COALESCE(read_at, ?1) WHERE id = ?2",
            params![now_utc, id],
        )?;
        Ok(changed > 0)
    }

    pub fn mark_app_known(&self, app_id: i64, now_utc: i64) -> Result<(), StorageError> {
        self.conn.execute(
            "UPDATE apps SET known_since = COALESCE(known_since, ?1) WHERE id = ?2",
            params![now_utc, app_id],
        )?;
        Ok(())
    }

    pub fn read_away_summary(&self, since_ts: i64, until_ts: i64) -> Result<AwaySummary, StorageError> {
        let (total_down, total_up): (u64, u64) = self.conn.query_row(
            "SELECT COALESCE(SUM(bytes_down), 0), COALESCE(SUM(bytes_up), 0)
             FROM (
                 SELECT bytes_down, bytes_up FROM usage_1m WHERE minute_ts >= ?1 AND minute_ts <= ?2
                 UNION ALL
                 SELECT bytes_down, bytes_up FROM usage_1h
                 WHERE hour_ts >= ?1 AND hour_ts <= ?2
                   AND hour_ts < COALESCE((SELECT MIN(minute_ts) FROM usage_1m), ?2 + 1)
             )",
            params![since_ts, until_ts],
            |r| {
                Ok((
                    r.get::<_, i64>(0)?.max(0) as u64,
                    r.get::<_, i64>(1)?.max(0) as u64,
                ))
            },
        )?;

        let mut stmt = self.conn.prepare(
            "SELECT u.app_id, a.name, SUM(u.bytes_down) AS down_b, SUM(u.bytes_up) AS up_b
             FROM (
                 SELECT app_id, bytes_down, bytes_up FROM usage_1m WHERE minute_ts >= ?1 AND minute_ts <= ?2
                 UNION ALL
                 SELECT app_id, bytes_down, bytes_up FROM usage_1h
                 WHERE hour_ts >= ?1 AND hour_ts <= ?2
                   AND hour_ts < COALESCE((SELECT MIN(minute_ts) FROM usage_1m), ?2 + 1)
             ) u
             JOIN apps a ON a.id = u.app_id
             GROUP BY u.app_id
             ORDER BY (down_b + up_b) DESC
             LIMIT 3",
        )?;
        let top_apps = stmt
            .query_map(params![since_ts, until_ts], |r| {
                Ok(AwayTopApp {
                    app_id: r.get(0)?,
                    name: r.get(1)?,
                    bytes_down: r.get::<_, i64>(2)?.max(0) as u64,
                    bytes_up: r.get::<_, i64>(3)?.max(0) as u64,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;

        let new_apps_count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM apps WHERE first_seen >= ?1 AND first_seen <= ?2",
            params![since_ts, until_ts],
            |r| r.get(0),
        )?;

        let (mut info, mut warning, mut high) = (0usize, 0usize, 0usize);
        let mut astmt = self.conn.prepare(
            "SELECT severity, COUNT(*) FROM alerts
             WHERE dismissed_at IS NULL AND created_at >= ?1 AND created_at <= ?2
             GROUP BY severity",
        )?;
        let arows = astmt.query_map(params![since_ts, until_ts], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
        })?;
        for row in arows {
            let (sev, cnt) = row?;
            let n = cnt.max(0) as usize;
            match sev.as_str() {
                "info" => info = n,
                "warning" => warning = n,
                "high" => high = n,
                _ => {}
            }
        }

        Ok(AwaySummary {
            since_ts,
            until_ts,
            total_down,
            total_up,
            top_apps,
            new_apps_count: new_apps_count.max(0) as usize,
            alerts_info: info,
            alerts_warning: warning,
            alerts_high: high,
        })
    }

    pub fn read_new_app_candidates(
        &self,
        now_utc: i64,
        debounce_secs: i64,
        min_bytes: u64,
    ) -> Result<Vec<NewAppCandidate>, StorageError> {
        let debounce_cutoff = now_utc - debounce_secs;
        let mut stmt = self.conn.prepare(
            "SELECT a.id, a.name, a.exe_path, a.sha256, a.first_seen,
                    COALESCE((SELECT SUM(bytes_down) FROM usage_1m WHERE app_id = a.id), 0),
                    COALESCE((SELECT SUM(bytes_up) FROM usage_1m WHERE app_id = a.id), 0)
             FROM apps a
             WHERE a.known_since IS NULL
               AND a.first_seen <= ?1
             ORDER BY a.first_seen ASC",
        )?;
        let rows = stmt
            .query_map(params![debounce_cutoff], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, Option<String>>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, i64>(5)?.max(0) as u64,
                    r.get::<_, i64>(6)?.max(0) as u64,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;

        let mut out = Vec::new();
        for (app_id, name, exe_path, sha256, first_seen, bytes_down, bytes_up) in rows {
            if bytes_down + bytes_up < min_bytes {
                continue;
            }
            let mut hstmt = self.conn.prepare(
                "SELECT COALESCE(c.domain, h.domain, c.remote_addr) AS host,
                        h.country_code,
                        SUM(c.bytes_down + c.bytes_up) AS total_b
                 FROM connections c
                 LEFT JOIN hosts h ON h.ip = c.remote_addr
                 WHERE c.app_id = ?1
                 GROUP BY host, h.country_code
                 ORDER BY total_b DESC
                 LIMIT 5",
            )?;
            let sample_hosts = hstmt
                .query_map(params![app_id], |r| {
                    Ok(NewAppHostInfo {
                        host: r.get(0)?,
                        country_code: r.get(1)?,
                        bytes: r.get::<_, i64>(2)?.max(0) as u64,
                    })
                })?
                .collect::<Result<Vec<_>, _>>()?;

            out.push(NewAppCandidate {
                app_id,
                name,
                exe_path,
                sha256,
                first_seen,
                bytes_down,
                bytes_up,
                sample_hosts,
            });
        }
        Ok(out)
    }

    pub fn read_new_host_candidates(
        &self,
        day_ts: i64,
        baseline_cutoff_ts: i64,
        seen_window_cutoff_day_ts: i64,
    ) -> Result<Vec<NewHostCandidate>, StorageError> {
        let mut apps_stmt = self.conn.prepare(
            "SELECT id, name, exe_path FROM apps
             WHERE known_since IS NOT NULL
               AND first_seen <= ?1",
        )?;
        let apps = apps_stmt
            .query_map(params![baseline_cutoff_ts], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;

        let mut out = Vec::new();
        for (app_id, app_name, exe_path) in apps {
            let mut dstmt = self.conn.prepare(
                "SELECT DISTINCT d.domain
                 FROM app_domains d
                 WHERE d.app_id = ?1
                   AND d.day_ts = ?2
                   AND d.domain <> '*other*'
                   AND NOT EXISTS (
                       SELECT 1 FROM app_domains prev
                       WHERE prev.app_id = ?1 AND prev.day_ts < ?2 AND prev.domain = d.domain
                   )
                   AND NOT EXISTS (
                       SELECT 1 FROM app_domains any_app
                       WHERE any_app.day_ts >= ?3 AND any_app.day_ts < ?2 AND any_app.domain = d.domain
                   )",
            )?;
            let mut new_hosts = dstmt
                .query_map(
                    params![app_id, day_ts, seen_window_cutoff_day_ts],
                    |r| r.get::<_, String>(0),
                )?
                .collect::<Result<Vec<_>, _>>()?;

            // Also include un-resolved remote IPs seen today that have no domain and weren't seen in the last 30 days.
            // A reverse DNS name does not count: the owner of the address can choose any name.
            let mut istmt = self.conn.prepare(
                "SELECT DISTINCT c.remote_addr
                 FROM connections c
                 LEFT JOIN hosts h ON h.ip = c.remote_addr
                 WHERE c.app_id = ?1
                   AND c.day_ts = ?2
                   AND c.remote_addr <> 'other'
                   AND c.domain IS NULL
                   AND (h.domain IS NULL OR h.domain_source = 'reverse-dns')
                   AND NOT EXISTS (
                       SELECT 1 FROM connections prev
                       WHERE prev.app_id = ?1 AND prev.day_ts < ?2 AND prev.remote_addr = c.remote_addr
                   )
                   AND NOT EXISTS (
                       SELECT 1 FROM connections any_app
                       WHERE any_app.day_ts >= ?3 AND any_app.day_ts < ?2 AND any_app.remote_addr = c.remote_addr
                   )",
            )?;
            let new_ips = istmt
                .query_map(
                    params![app_id, day_ts, seen_window_cutoff_day_ts],
                    |r| r.get::<_, String>(0),
                )?
                .collect::<Result<Vec<_>, _>>()?;
            new_hosts.extend(new_ips);

            if new_hosts.is_empty() {
                continue;
            }

            let mut pstmt = self.conn.prepare(
                "SELECT DISTINCT domain FROM app_domains
                 WHERE app_id = ?1 AND day_ts < ?2 AND domain <> '*other*'",
            )?;
            let prev_domains = pstmt
                .query_map(params![app_id, day_ts], |r| r.get::<_, String>(0))?
                .collect::<Result<Vec<_>, _>>()?;

            out.push(NewHostCandidate {
                app_id,
                app_name,
                exe_path,
                new_hosts,
                prev_domains,
            });
        }
        Ok(out)
    }

    pub fn read_spike_candidates(
        &self,
        now_utc: i64,
        min_history_days: i64,
    ) -> Result<Vec<SpikeCandidate>, StorageError> {
        let win_end = (now_utc / 60) * 60;
        let win_start = win_end - 9 * 60;
        let current_hour = now_utc.div_euclid(3600) * 3600;
        let history_cutoff = now_utc - 30 * 86400;
        let min_oldest_ts = now_utc - min_history_days * 86400;

        let mut stmt = self.conn.prepare(
            "SELECT u.app_id, a.name, a.exe_path, a.first_seen,
                    SUM(u.bytes_down) AS down_10m, SUM(u.bytes_up) AS up_10m
             FROM usage_1m u
             JOIN apps a ON a.id = u.app_id
             WHERE u.minute_ts >= ?1 AND u.minute_ts <= ?2
             GROUP BY u.app_id",
        )?;
        let rows = stmt
            .query_map(params![win_start, win_end], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, i64>(4)?.max(0) as u64,
                    r.get::<_, i64>(5)?.max(0) as u64,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;

        let mut out = Vec::new();
        let mut total_down_10m = 0u64;
        let mut total_up_10m = 0u64;

        for (app_id, app_name, exe_path, first_seen, down_10m, up_10m) in rows {
            total_down_10m = total_down_10m.saturating_add(down_10m);
            total_up_10m = total_up_10m.saturating_add(up_10m);

            let (p95_down_10m, p95_up_10m) = if first_seen <= min_oldest_ts {
                let mut hstmt = self.conn.prepare(
                    "SELECT bytes_down, bytes_up FROM usage_1h
                     WHERE app_id = ?1 AND hour_ts >= ?2 AND hour_ts < ?3",
                )?;
                let mut downs = Vec::new();
                let mut ups = Vec::new();
                let hrows = hstmt.query_map(
                    params![app_id, history_cutoff, current_hour],
                    |r| Ok((r.get::<_, i64>(0)?.max(0) as u64, r.get::<_, i64>(1)?.max(0) as u64)),
                )?;
                for hr in hrows {
                    let (d, u) = hr?;
                    downs.push(d / 6);
                    ups.push(u / 6);
                }
                (percentile_95(&mut downs), percentile_95(&mut ups))
            } else {
                (None, None)
            };

            out.push(SpikeCandidate {
                app_id: Some(app_id),
                app_name,
                exe_path: Some(exe_path),
                down_10m,
                up_10m,
                p95_down_10m,
                p95_up_10m,
            });
        }

        // Total-network candidate.
        let oldest_any: Option<i64> = self
            .conn
            .query_row("SELECT MIN(first_seen) FROM apps", [], |r| r.get(0))
            .optional()?
            .flatten();
        let (total_p95_down, total_p95_up) = match oldest_any {
            Some(oldest) if oldest <= min_oldest_ts => {
                let mut hstmt = self.conn.prepare(
                    "SELECT SUM(bytes_down), SUM(bytes_up) FROM usage_1h
                     WHERE hour_ts >= ?1 AND hour_ts < ?2
                     GROUP BY hour_ts",
                )?;
                let mut downs = Vec::new();
                let mut ups = Vec::new();
                let hrows = hstmt.query_map(params![history_cutoff, current_hour], |r| {
                    Ok((r.get::<_, i64>(0)?.max(0) as u64, r.get::<_, i64>(1)?.max(0) as u64))
                })?;
                for hr in hrows {
                    let (d, u) = hr?;
                    downs.push(d / 6);
                    ups.push(u / 6);
                }
                (percentile_95(&mut downs), percentile_95(&mut ups))
            }
            _ => (None, None),
        };
        out.push(SpikeCandidate {
            app_id: None,
            app_name: "Total network".to_string(),
            exe_path: None,
            down_10m: total_down_10m,
            up_10m: total_up_10m,
            p95_down_10m: total_p95_down,
            p95_up_10m: total_p95_up,
        });

        Ok(out)
    }

    pub fn read_app_by_id(&self, app_id: i64) -> Result<Option<AppInfoRow>, StorageError> {
        Ok(self
            .conn
            .query_row(
                "SELECT id, exe_path, name FROM apps WHERE id = ?1",
                params![app_id],
                |r| {
                    Ok(AppInfoRow {
                        id: r.get(0)?,
                        exe_path: r.get(1)?,
                        name: r.get(2)?,
                    })
                },
            )
            .optional()?)
    }

    pub fn read_all_app_infos(&self) -> Result<Vec<AppInfoRow>, StorageError> {
        let mut stmt = self
            .conn
            .prepare("SELECT id, exe_path, name FROM apps ORDER BY name ASC, id ASC")?;
        let rows = stmt
            .query_map([], |r| {
                Ok(AppInfoRow {
                    id: r.get(0)?,
                    exe_path: r.get(1)?,
                    name: r.get(2)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn ensure_app_for_exe(
        &mut self,
        exe_path: &str,
        name: &str,
        now_utc: i64,
    ) -> Result<AppInfoRow, StorageError> {
        let id: i64 = self.conn.query_row(
            "INSERT INTO apps (exe_path, name, sha256, first_seen, last_seen)
             VALUES (?1, ?2, NULL, ?3, ?3)
             ON CONFLICT(exe_path) DO UPDATE SET
                 last_seen = MAX(apps.last_seen, excluded.last_seen)
             RETURNING id",
            params![exe_path, name, now_utc],
            |r| r.get(0),
        )?;
        Ok(AppInfoRow {
            id,
            exe_path: exe_path.to_string(),
            name: name.to_string(),
        })
    }

    pub fn find_app_by_exe_path(&self, exe_path: &str) -> Result<Option<AppInfoRow>, StorageError> {
        Ok(self
            .conn
            .query_row(
                "SELECT id, exe_path, name FROM apps WHERE lower(exe_path) = lower(?1) LIMIT 1",
                params![exe_path],
                |r| {
                    Ok(AppInfoRow {
                        id: r.get(0)?,
                        exe_path: r.get(1)?,
                        name: r.get(2)?,
                    })
                },
            )
            .optional()?)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn upsert_fw_rule(
        &mut self,
        app_id: i64,
        direction: &str,
        action: &str,
        profiles: i32,
        now_utc: i64,
        expires_at: Option<i64>,
        source: &str,
        actor: &str,
    ) -> Result<(FwRuleRow, bool), StorageError> {
        let app = self
            .read_app_by_id(app_id)?
            .ok_or(StorageError::Sqlite(rusqlite::Error::QueryReturnedNoRows))?;

        let tx = self.conn.transaction()?;
        let existing_id: Option<i64> = tx
            .query_row(
                "SELECT id FROM fw_rules WHERE app_id = ?1 AND direction = ?2 AND action = ?3",
                params![app_id, direction, action],
                |r| r.get(0),
            )
            .optional()?;

        let (rule_id, created) = if let Some(id) = existing_id {
            let win_name = format!("Nettle: {} {} {} #{}", app.name, direction, action, id);
            tx.execute(
                "UPDATE fw_rules
                 SET expires_at = ?1, source = ?2, enabled = 1, profiles = ?3, win_rule_name = ?4
                 WHERE id = ?5",
                params![expires_at, source, profiles, win_name, id],
            )?;
            let detail = format!(
                "{} ({}) updated {} {} rule (expires_at={:?})",
                app.name, app.exe_path, direction, action, expires_at
            );
            tx.execute(
                "INSERT INTO fw_log (ts, action, rule_id, detail, actor) VALUES (?1, 'enable', ?2, ?3, ?4)",
                params![now_utc, id, detail, actor],
            )?;
            (id, false)
        } else {
            let pending = format!("Nettle: __pending_{}_{}_{}", app_id, direction, action);
            tx.execute(
                "INSERT INTO fw_rules (app_id, direction, action, profiles, created_at, expires_at, source, win_rule_name, enabled)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 1)",
                params![app_id, direction, action, profiles, now_utc, expires_at, source, pending],
            )?;
            let id = tx.last_insert_rowid();
            let win_name = format!("Nettle: {} {} {} #{}", app.name, direction, action, id);
            tx.execute(
                "UPDATE fw_rules SET win_rule_name = ?1 WHERE id = ?2",
                params![win_name, id],
            )?;
            let detail = format!(
                "{} ({}) created {} {} rule (expires_at={:?})",
                app.name, app.exe_path, direction, action, expires_at
            );
            tx.execute(
                "INSERT INTO fw_log (ts, action, rule_id, detail, actor) VALUES (?1, 'create', ?2, ?3, ?4)",
                params![now_utc, id, detail, actor],
            )?;
            (id, true)
        };
        tx.commit()?;

        let row = self
            .read_fw_rule_by_id(rule_id)?
            .ok_or(StorageError::Sqlite(rusqlite::Error::QueryReturnedNoRows))?;
        Ok((row, created))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn adopt_fw_rule(
        &mut self,
        app_id: i64,
        direction: &str,
        action: &str,
        profiles: i32,
        now_utc: i64,
        win_rule_name: &str,
        actor: &str,
    ) -> Result<FwRuleRow, StorageError> {
        let app = self
            .read_app_by_id(app_id)?
            .ok_or(StorageError::Sqlite(rusqlite::Error::QueryReturnedNoRows))?;

        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT INTO fw_rules (app_id, direction, action, profiles, created_at, expires_at, source, win_rule_name, enabled)
             VALUES (?1, ?2, ?3, ?4, ?5, NULL, 'user', ?6, 1)
             ON CONFLICT(app_id, direction, action) DO UPDATE SET
                 win_rule_name = excluded.win_rule_name,
                 enabled = 1",
            params![app_id, direction, action, profiles, now_utc, win_rule_name],
        )?;
        let id: i64 = tx.query_row(
            "SELECT id FROM fw_rules WHERE app_id = ?1 AND direction = ?2 AND action = ?3",
            params![app_id, direction, action],
            |r| r.get(0),
        )?;
        let detail = format!(
            "{} ({}) adopted existing Windows rule '{}'",
            app.name, app.exe_path, win_rule_name
        );
        tx.execute(
            "INSERT INTO fw_log (ts, action, rule_id, detail, actor) VALUES (?1, 'reconcile', ?2, ?3, ?4)",
            params![now_utc, id, detail, actor],
        )?;
        tx.commit()?;
        self.read_fw_rule_by_id(id)?
            .ok_or(StorageError::Sqlite(rusqlite::Error::QueryReturnedNoRows))
    }

    pub fn read_fw_rule_by_id(&self, id: i64) -> Result<Option<FwRuleRow>, StorageError> {
        Ok(self
            .conn
            .query_row(
                "SELECT r.id, r.app_id, a.name, a.exe_path, r.direction, r.action, r.profiles,
                        r.created_at, r.expires_at, r.source, r.win_rule_name, r.enabled
                 FROM fw_rules r
                 JOIN apps a ON a.id = r.app_id
                 WHERE r.id = ?1",
                params![id],
                |r| {
                    let exe_path: String = r.get(3)?;
                    let exe_missing = !exe_path.starts_with("unknown:") && !Path::new(&exe_path).exists();
                    Ok(FwRuleRow {
                        id: r.get(0)?,
                        app_id: r.get(1)?,
                        app_name: r.get(2)?,
                        exe_path,
                        direction: r.get(4)?,
                        action: r.get(5)?,
                        profiles: r.get(6)?,
                        created_at: r.get(7)?,
                        expires_at: r.get(8)?,
                        source: r.get(9)?,
                        win_rule_name: r.get(10)?,
                        enabled: r.get::<_, i64>(11)? != 0,
                        exe_missing,
                    })
                },
            )
            .optional()?)
    }

    pub fn read_fw_rules(&self) -> Result<Vec<FwRuleRow>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT r.id, r.app_id, a.name, a.exe_path, r.direction, r.action, r.profiles,
                    r.created_at, r.expires_at, r.source, r.win_rule_name, r.enabled
             FROM fw_rules r
             JOIN apps a ON a.id = r.app_id
             ORDER BY r.created_at DESC, r.id DESC",
        )?;
        let rows = stmt
            .query_map([], |r| {
                let exe_path: String = r.get(3)?;
                let exe_missing = !exe_path.starts_with("unknown:") && !Path::new(&exe_path).exists();
                Ok(FwRuleRow {
                    id: r.get(0)?,
                    app_id: r.get(1)?,
                    app_name: r.get(2)?,
                    exe_path,
                    direction: r.get(4)?,
                    action: r.get(5)?,
                    profiles: r.get(6)?,
                    created_at: r.get(7)?,
                    expires_at: r.get(8)?,
                    source: r.get(9)?,
                    win_rule_name: r.get(10)?,
                    enabled: r.get::<_, i64>(11)? != 0,
                    exe_missing,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn set_fw_rule_enabled(
        &mut self,
        id: i64,
        enabled: bool,
        now_utc: i64,
        actor: &str,
    ) -> Result<Option<FwRuleRow>, StorageError> {
        let Some(rule) = self.read_fw_rule_by_id(id)? else {
            return Ok(None);
        };
        let tx = self.conn.transaction()?;
        tx.execute(
            "UPDATE fw_rules SET enabled = ?1 WHERE id = ?2",
            params![if enabled { 1i64 } else { 0i64 }, id],
        )?;
        let action_str = if enabled { "enable" } else { "disable" };
        let detail = format!(
            "{} ({}) {}d {} {} rule",
            rule.app_name, rule.exe_path, action_str, rule.direction, rule.action
        );
        tx.execute(
            "INSERT INTO fw_log (ts, action, rule_id, detail, actor) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![now_utc, action_str, id, detail, actor],
        )?;
        tx.commit()?;
        self.read_fw_rule_by_id(id)
    }

    pub fn delete_fw_rule(
        &mut self,
        id: i64,
        now_utc: i64,
        log_action: &str,
        actor: &str,
    ) -> Result<Option<FwRuleRow>, StorageError> {
        let Some(rule) = self.read_fw_rule_by_id(id)? else {
            return Ok(None);
        };
        let tx = self.conn.transaction()?;
        let detail = format!(
            "{} ({}) {} {} {} rule",
            rule.app_name, rule.exe_path, log_action, rule.direction, rule.action
        );
        tx.execute(
            "INSERT INTO fw_log (ts, action, rule_id, detail, actor) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![now_utc, log_action, id, detail, actor],
        )?;
        tx.execute("DELETE FROM fw_rules WHERE id = ?1", params![id])?;
        tx.commit()?;
        Ok(Some(rule))
    }

    pub fn delete_all_fw_rules_on_panic(&mut self, now_utc: i64, actor: &str) -> Result<usize, StorageError> {
        let tx = self.conn.transaction()?;
        let count = tx.execute("DELETE FROM fw_rules", [])?;
        tx.execute("DELETE FROM meta WHERE key GLOB ?1 || '*'", params![FW_PRESET_META_PREFIX])?;
        tx.execute(
            "INSERT INTO fw_log (ts, action, rule_id, detail, actor)
             VALUES (?1, 'panic', NULL, 'Panic: removed all Nettle firewall rules', ?2)",
            params![now_utc, actor],
        )?;
        tx.commit()?;
        Ok(count)
    }

    pub fn append_fw_log(
        &self,
        now_utc: i64,
        action: &str,
        rule_id: Option<i64>,
        detail: &str,
        actor: &str,
    ) -> Result<(), StorageError> {
        self.conn.execute(
            "INSERT INTO fw_log (ts, action, rule_id, detail, actor) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![now_utc, action, rule_id, detail, actor],
        )?;
        Ok(())
    }

    pub fn read_fw_log(&self, limit: usize) -> Result<Vec<FwLogRow>, StorageError> {
        let lim = if limit == 0 { 100 } else { limit.min(500) } as i64;
        let mut stmt = self.conn.prepare(
            "SELECT id, ts, action, rule_id, detail, actor
             FROM fw_log
             ORDER BY ts DESC, id DESC
             LIMIT ?1",
        )?;
        let rows = stmt
            .query_map(params![lim], |r| {
                Ok(FwLogRow {
                    id: r.get(0)?,
                    ts: r.get(1)?,
                    action: r.get(2)?,
                    rule_id: r.get(3)?,
                    detail: r.get(4)?,
                    actor: r.get(5)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }
}

fn percentile_95(values: &mut [u64]) -> Option<u64> {
    if values.is_empty() {
        return None;
    }
    values.sort_unstable();
    let idx = ((values.len() as f64) * 0.95).ceil() as usize;
    let clamped = idx.saturating_sub(1).min(values.len() - 1);
    Some(values[clamped])
}

fn configure_connection(conn: &Connection, is_file: bool) -> Result<(), StorageError> {
    conn.execute_batch("PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;")?;
    if is_file {
        conn.pragma_update(None, "journal_mode", "WAL")?;
    }
    Ok(())
}

fn migrate(conn: &mut Connection) -> Result<(), StorageError> {
    let version: i64 = conn.pragma_query_value(None, "user_version", |row| row.get(0))?;
    if version < 1 {
        let tx = conn.transaction()?;
        tx.execute_batch(MIGRATION_V1_SQL)?;
        tx.pragma_update(None, "user_version", 1i64)?;
        tx.commit()?;
    }
    let version: i64 = conn.pragma_query_value(None, "user_version", |row| row.get(0))?;
    if version < 2 {
        let tx = conn.transaction()?;
        tx.execute_batch(MIGRATION_V2_SQL)?;
        tx.pragma_update(None, "user_version", 2i64)?;
        tx.commit()?;
    }
    let version: i64 = conn.pragma_query_value(None, "user_version", |row| row.get(0))?;
    if version < 3 {
        let tx = conn.transaction()?;
        tx.execute_batch(MIGRATION_V3_SQL)?;
        tx.pragma_update(None, "user_version", 3i64)?;
        tx.commit()?;
    }
    let version: i64 = conn.pragma_query_value(None, "user_version", |row| row.get(0))?;
    if version < 4 {
        let tx = conn.transaction()?;
        tx.execute_batch(MIGRATION_V4_SQL)?;
        tx.pragma_update(None, "user_version", 4i64)?;
        tx.commit()?;
    }
    let version: i64 = conn.pragma_query_value(None, "user_version", |row| row.get(0))?;
    if version < 5 {
        let tx = conn.transaction()?;
        tx.execute_batch(MIGRATION_V5_SQL)?;
        tx.pragma_update(None, "user_version", 5i64)?;
        tx.commit()?;
    }
    let version: i64 = conn.pragma_query_value(None, "user_version", |row| row.get(0))?;
    if version < 6 {
        let tx = conn.transaction()?;
        tx.execute_batch(device_storage::MIGRATION_V6_SQL)?;
        tx.pragma_update(None, "user_version", 6i64)?;
        tx.commit()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_batch(
        exe_path: &str,
        name: &str,
        minute_ts: i64,
        down: u64,
        up: u64,
    ) -> FlushBatch {
        let mut batch = FlushBatch::default();
        batch.apps.insert(
            exe_path.to_string(),
            AppBatchEntry {
                name: name.to_string(),
                sha256: Some("abc123".to_string()),
                first_seen: minute_ts,
                last_seen: minute_ts,
            },
        );
        batch
            .usage_1m
            .insert((exe_path.to_string(), minute_ts), (down, up));
        batch
    }

    #[test]
    fn internet_bytes_of_a_period() {
        let mut db = Database::open_in_memory().unwrap();
        // Midnight in India: not on a whole UTC hour.
        let tz = 19_800;
        let start = local_midnight_utc(1_700_000_000, tz);
        let mut add = |app: &str, ts: i64, lan: u64| {
            let mut batch = make_batch(app, app, ts, 1000, 100);
            for (address, bytes) in [("192.168.1.5", lan), ("93.184.216.34", 1100 - lan)] {
                batch.connections.insert(
                    ConnectionKey {
                        exe_path: app.into(),
                        day_ts: local_midnight_utc(ts, tz),
                        direction: "in",
                        proto: "tcp",
                        remote_addr: address.into(),
                        remote_port: 443,
                    },
                    ConnectionTotals {
                        first_seen: ts,
                        last_seen: ts,
                        bytes_down: bytes,
                        ..Default::default()
                    },
                );
            }
            db.flush_batch(&batch, 500).unwrap();
        };
        add("a", start - 60, 100);
        add("a", start, 100);
        add("a", start + 5 * 3600, 0);
        add("b", start + 26 * 3600, 1100);
        add("b", start + 27 * 3600, 0);
        let id = |db: &Database, app: &str| db.find_app_by_exe_path(app).unwrap().unwrap().id;
        let read = |db: &Database, apps: Option<&[i64]>| {
            db.read_internet_bytes(apps, start, start + 28 * 3600).unwrap()
        };
        // Before and after the hours are rolled up, also with other days after a time change.
        for tz in [None, Some(tz), Some(tz + 3600)] {
            if let Some(tz) = tz {
                db.run_maintenance(start + 27 * 3600 + 60, tz, &RetentionConfig::default()).unwrap();
            }
            assert_eq!(read(&db, None), 1000 + 1100 + 1100, "{tz:?}");
            assert_eq!(read(&db, Some(&[id(&db, "a")])), 2100);
            assert_eq!(read(&db, Some(&[id(&db, "a"), id(&db, "b")])), 3200);
            assert_eq!(read(&db, Some(&[])), 0);
        }
    }

    #[test]
    fn wall_clock_times_convert_back() {
        let now = 1_700_000_000;
        // Whatever the time zone of this PC is: the same second within one day of it.
        let utc = local_to_utc(now);
        assert!((utc - now).abs() <= 86_400 && (utc - now) % 900 == 0);
        assert_eq!(local_to_utc(now + 60) - utc, 60);
        local_to_utc(i64::MAX / 2);
        local_to_utc(-1);
    }

    #[test]
    fn flush_batching_writes_right_totals() {
        let mut db = Database::open_in_memory().unwrap();
        let fk: i64 = db
            .connection()
            .pragma_query_value(None, "foreign_keys", |r| r.get(0))
            .unwrap();
        assert_eq!(fk, 1);

        let b1 = make_batch(r"C:\app.exe", "App", 1_700_000_040, 1000, 250);
        let b2 = make_batch(r"C:\app.exe", "App", 1_700_000_040, 500, 150);
        db.flush_batch(&b1, 500).unwrap();
        db.flush_batch(&b2, 500).unwrap();

        let (down, up): (i64, i64) = db
            .connection()
            .query_row(
                "SELECT bytes_down, bytes_up FROM usage_1m WHERE minute_ts = ?1",
                params![1_700_000_040i64],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(down, 1500);
        assert_eq!(up, 400);
    }

    #[test]
    fn rollup_minute_to_hour_to_day_is_correct_and_idempotent() {
        let mut db = Database::open_in_memory().unwrap();
        let retention = RetentionConfig::default();

        // Day 0 UTC: 2026-12-01 00:00:00Z = 1796083200
        let day_start = 1_796_083_200i64;
        // Two minutes in hour 0, one minute in hour 1 (all complete when now = day_start + 86400 + 3600).
        let mut b = FlushBatch::default();
        b.apps.insert(
            r"C:\fx.exe".to_string(),
            AppBatchEntry {
                name: "Firefox".to_string(),
                sha256: None,
                first_seen: day_start,
                last_seen: day_start + 3660,
            },
        );
        b.usage_1m
            .insert((r"C:\fx.exe".to_string(), day_start), (100, 10));
        b.usage_1m
            .insert((r"C:\fx.exe".to_string(), day_start + 60), (200, 20));
        b.usage_1m
            .insert((r"C:\fx.exe".to_string(), day_start + 3600), (400, 40));
        // Incomplete current day minute should NOT roll into usage_1d yet.
        let next_day_now = day_start + 86400 + 120;
        b.usage_1m
            .insert((r"C:\fx.exe".to_string(), day_start + 86400), (999, 99));

        db.flush_batch(&b, 500).unwrap();

        // Run maintenance twice to verify idempotency.
        db.run_maintenance(next_day_now, 0, &retention).unwrap();
        db.run_maintenance(next_day_now, 0, &retention).unwrap();

        let (h0_down, h0_up): (i64, i64) = db
            .connection()
            .query_row(
                "SELECT bytes_down, bytes_up FROM usage_1h WHERE hour_ts = ?1",
                params![day_start],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!((h0_down, h0_up), (300, 30));

        let (d0_down, d0_up): (i64, i64) = db
            .connection()
            .query_row(
                "SELECT bytes_down, bytes_up FROM usage_1d WHERE day_ts = ?1",
                params![day_start],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!((d0_down, d0_up), (700, 70));

        // Incomplete next day must NOT appear in usage_1d.
        let next_day_count: i64 = db
            .connection()
            .query_row(
                "SELECT COUNT(*) FROM usage_1d WHERE day_ts = ?1",
                params![day_start + 86400],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(next_day_count, 0);
    }

    #[test]
    fn totals_stay_when_their_minutes_are_deleted() {
        let mut db = Database::open_in_memory().unwrap();
        let day = 1_796_083_200i64;
        for hour in 0..24 {
            for minute in [0, 1800] {
                db.flush_batch(&make_batch("C:\\a.exe", "a", day + hour * 3600 + minute, 100, 10), 500).unwrap();
            }
        }
        // Every hour, until the minutes of that day are gone. They go in the middle of an hour.
        for hour in 24..(9 * 24) {
            db.run_maintenance(day + hour * 3600 + 900, 0, &RetentionConfig::default()).unwrap();
        }
        let sum = |table: &str| -> (i64, i64, i64) {
            let sql = format!("SELECT COUNT(*), COALESCE(SUM(bytes_down), 0), COALESCE(SUM(bytes_up), 0) FROM {table}");
            db.connection().query_row(&sql, [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).unwrap()
        };
        assert_eq!((sum("usage_1m"), sum("usage_1h"), sum("usage_1d")), ((0, 0, 0), (24, 4800, 480), (1, 4800, 480)));
    }

    #[test]
    fn rollup_after_gap_catches_up() {
        let mut db = Database::open_in_memory().unwrap();
        let retention = RetentionConfig::default();

        let h0 = 1_796_083_200i64;
        let mut b = FlushBatch::default();
        b.apps.insert(
            r"C:\app.exe".to_string(),
            AppBatchEntry {
                name: "App".to_string(),
                sha256: None,
                first_seen: h0,
                last_seen: h0 + 5 * 3600,
            },
        );
        b.usage_1m.insert((r"C:\app.exe".to_string(), h0), (500, 50));
        // Service was off for hours 1..4, then recorded traffic in hour 5.
        b.usage_1m
            .insert((r"C:\app.exe".to_string(), h0 + 5 * 3600), (600, 60));
        db.flush_batch(&b, 500).unwrap();

        // Catch up at hour 8.
        db.run_maintenance(h0 + 8 * 3600, 0, &retention).unwrap();

        let hour_count: i64 = db
            .connection()
            .query_row("SELECT COUNT(*) FROM usage_1h", [], |r| r.get(0))
            .unwrap();
        assert_eq!(hour_count, 2);
    }

    #[test]
    fn rollup_local_midnight_plus_0530_timezone() {
        let mut db = Database::open_in_memory().unwrap();
        let retention = RetentionConfig::default();
        let offset_0530 = 5 * 3600 + 30 * 60; // +19800s

        // 2026-12-01 00:00:00 UTC
        let utc_midnight = 1_796_083_200i64;
        // Local midnight for 2026-12-02 +05:30 is 2026-12-01 18:30:00 UTC
        let local_dec2_midnight_utc = utc_midnight + 18 * 3600 + 30 * 60;
        let local_dec1_midnight_utc = local_dec2_midnight_utc - 86400;

        let mut b = FlushBatch::default();
        b.apps.insert(
            r"C:\tz.exe".to_string(),
            AppBatchEntry {
                name: "TZ".to_string(),
                sha256: None,
                first_seen: local_dec2_midnight_utc - 60,
                last_seen: local_dec2_midnight_utc + 60,
            },
        );
        // 23:59 +05:30 on Dec 1 (still Dec 1 local, even though Dec 1 18:29 UTC)
        b.usage_1m.insert(
            (r"C:\tz.exe".to_string(), local_dec2_midnight_utc - 60),
            (111, 11),
        );
        // 00:01 +05:30 on Dec 2 (Dec 2 local, even though Dec 1 18:31 UTC)
        b.usage_1m.insert(
            (r"C:\tz.exe".to_string(), local_dec2_midnight_utc + 60),
            (222, 22),
        );
        db.flush_batch(&b, 500).unwrap();

        // Run maintenance on Dec 3 +05:30 so both Dec 1 and Dec 2 local days are complete.
        let now_dec3_local = local_dec2_midnight_utc + 86400 + 600;
        db.run_maintenance(now_dec3_local, offset_0530, &retention)
            .unwrap();

        let (d1_down, d1_up): (i64, i64) = db
            .connection()
            .query_row(
                "SELECT bytes_down, bytes_up FROM usage_1d WHERE day_ts = ?1",
                params![local_dec1_midnight_utc],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!((d1_down, d1_up), (111, 11));

        let (d2_down, d2_up): (i64, i64) = db
            .connection()
            .query_row(
                "SELECT bytes_down, bytes_up FROM usage_1d WHERE day_ts = ?1",
                params![local_dec2_midnight_utc],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!((d2_down, d2_up), (222, 22));
    }

    #[test]
    fn retention_pruning_removes_only_expired_rows() {
        let mut db = Database::open_in_memory().unwrap();
        let retention = RetentionConfig {
            usage_1m_days: 7,
            usage_1h_days: 365,
            connections_days: 30,
            ..RetentionConfig::default()
        };

        let now = 1_800_000_000i64;
        let old_1m = now - 8 * 86400;
        let recent_1m = now - 2 * 86400;
        let today_local = local_midnight_utc(now, 0);
        let old_conn_day = today_local - 31 * 86400;
        let recent_conn_day = today_local - 5 * 86400;

        let mut b = FlushBatch::default();
        b.apps.insert(
            r"C:\app.exe".to_string(),
            AppBatchEntry {
                name: "App".to_string(),
                sha256: None,
                first_seen: old_1m,
                last_seen: recent_1m,
            },
        );
        b.usage_1m.insert((r"C:\app.exe".to_string(), old_1m), (10, 1));
        b.usage_1m
            .insert((r"C:\app.exe".to_string(), recent_1m), (20, 2));
        b.connections.insert(
            ConnectionKey {
                exe_path: r"C:\app.exe".to_string(),
                day_ts: old_conn_day,
                direction: "out",
                proto: "tcp",
                remote_addr: "1.1.1.1".to_string(),
                remote_port: 443,
            },
            ConnectionTotals {
                first_seen: old_conn_day,
                last_seen: old_conn_day,
                bytes_down: 100,
                bytes_up: 10,
                ..Default::default()
            },
        );
        b.connections.insert(
            ConnectionKey {
                exe_path: r"C:\app.exe".to_string(),
                day_ts: recent_conn_day,
                direction: "out",
                proto: "tcp",
                remote_addr: "8.8.8.8".to_string(),
                remote_port: 443,
            },
            ConnectionTotals {
                first_seen: recent_conn_day,
                last_seen: recent_conn_day,
                bytes_down: 200,
                bytes_up: 20,
                ..Default::default()
            },
        );
        db.flush_batch(&b, 500).unwrap();

        let stats = db.run_maintenance(now, 0, &retention).unwrap();
        assert_eq!(stats.pruned_1m, 1);
        assert_eq!(stats.pruned_connections, 1);

        let rem_1m: i64 = db
            .connection()
            .query_row("SELECT COUNT(*) FROM usage_1m", [], |r| r.get(0))
            .unwrap();
        assert_eq!(rem_1m, 1);

        let rem_conn: i64 = db
            .connection()
            .query_row("SELECT COUNT(*) FROM connections", [], |r| r.get(0))
            .unwrap();
        assert_eq!(rem_conn, 1);
    }

    #[test]
    fn connection_cap_merges_into_other() {
        let mut db = Database::open_in_memory().unwrap();
        let cap = 5;
        let day_ts = 1_796_083_200i64;

        let mut b = FlushBatch::default();
        b.apps.insert(
            r"C:\chatty.exe".to_string(),
            AppBatchEntry {
                name: "Chatty".to_string(),
                sha256: None,
                first_seen: day_ts,
                last_seen: day_ts,
            },
        );
        for port in 1000u16..1008u16 {
            b.connections.insert(
                ConnectionKey {
                    exe_path: r"C:\chatty.exe".to_string(),
                    day_ts,
                    direction: "out",
                    proto: "tcp",
                    remote_addr: "93.184.216.34".to_string(),
                    remote_port: port,
                },
                ConnectionTotals {
                    first_seen: day_ts,
                    last_seen: day_ts,
                    bytes_down: 100,
                    bytes_up: 50,
                    ..Default::default()
                },
            );
        }

        db.flush_batch(&b, cap).unwrap();

        let total_rows: i64 = db
            .connection()
            .query_row("SELECT COUNT(*) FROM connections", [], |r| r.get(0))
            .unwrap();
        // 5 distinct + 1 'other' row = 6 rows.
        assert_eq!(total_rows, 6);

        let (other_down, other_up): (i64, i64) = db
            .connection()
            .query_row(
                "SELECT bytes_down, bytes_up FROM connections WHERE remote_addr = 'other'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!((other_down, other_up), (300, 150));
    }

    #[test]
    fn read_connection_works_while_writer_is_flushing() {
        let dir = std::env::temp_dir().join(format!("nettle_wal_test_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("wal.db");

        let mut writer = Database::open(&db_path).unwrap();
        let reader = Database::open_read_only(&db_path).unwrap();

        let b1 = make_batch(r"C:\wal.exe", "WAL App", 1_796_083_200, 1234, 567);
        writer.flush_batch(&b1, 500).unwrap();

        let apps = reader
            .read_apps_with_today_totals(1_796_083_260, 0)
            .unwrap();
        assert_eq!(apps.len(), 1);
        assert_eq!(apps[0].today_bytes_down, 1234);

        drop(reader);
        drop(writer);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn normalize_ip_handles_mapped_and_uncompressed_ipv6() {
        assert_eq!(normalize_ip_str("::ffff:192.0.2.1"), "192.0.2.1");
        assert_eq!(
            normalize_ip_str("2001:0DB8:0000:0000:0000:0000:0000:0001"),
            "2001:db8::1"
        );
        assert_eq!(normalize_ip_str("8.8.8.8"), "8.8.8.8");
    }

    #[test]
    fn migration_v1_to_v2_preserves_populated_data() {
        let dir = std::env::temp_dir().join(format!("nettle_mig_v2_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("v1.db");

        {
            let mut conn = Connection::open(&db_path).unwrap();
            configure_connection(&conn, true).unwrap();
            let tx = conn.transaction().unwrap();
            tx.execute_batch(MIGRATION_V1_SQL).unwrap();
            tx.pragma_update(None, "user_version", 1i64).unwrap();
            tx.commit().unwrap();

            conn.execute(
                "INSERT INTO apps (exe_path, name, sha256, first_seen, last_seen)
                 VALUES (?1, ?2, NULL, 1000, 2000)",
                params![r"C:\v1.exe", "V1 App"],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO usage_1m (app_id, minute_ts, bytes_down, bytes_up)
                 VALUES (1, 1020, 5000, 1000)",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO connections (
                     app_id, day_ts, direction, proto, remote_addr, remote_port,
                     first_seen, last_seen, bytes_down, bytes_up
                 ) VALUES (1, 0, 'out', 'tcp', '93.184.216.34', 443, 1000, 2000, 5000, 1000)",
                [],
            )
            .unwrap();
        }

        // Re-open with Database::open -> runs v1 -> v2 migration.
        let mut db = Database::open(&db_path).unwrap();
        let ver: i64 = db
            .connection()
            .pragma_query_value(None, "user_version", |r| r.get(0))
            .unwrap();
        assert!(ver >= 2);

        let conns = db.read_connections(1, None, 100).unwrap();
        assert_eq!(conns.len(), 1);
        assert_eq!(conns[0].remote_addr, "93.184.216.34");
        assert_eq!(conns[0].service.as_deref(), Some("https"));
        assert!(conns[0].likely_encrypted);

        // Verify hosts join + domain_is_hint.
        db.upsert_hosts(&[HostRecord {
            ip: "::ffff:93.184.216.34".to_string(),
            domain: Some("example.com".to_string()),
            domain_source: Some("reverse-dns".to_string()),
            country_code: Some("US".to_string()),
            asn: Some(15133),
            asn_org: Some("Edgecast".to_string()),
            resolved_at: 2000,
            expires_at: 2000 + 86400,
        }])
        .unwrap();

        let enriched = db.read_connections(1, None, 100).unwrap();
        assert_eq!(enriched[0].domain.as_deref(), Some("example.com"));
        assert!(enriched[0].domain_is_hint);
        assert_eq!(enriched[0].country_code.as_deref(), Some("US"));

        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn host(ip: &str, name: Option<(&str, &str)>, expires_at: i64) -> HostRecord {
        HostRecord {
            ip: ip.to_string(),
            domain: name.map(|n| n.0.to_string()),
            domain_source: name.map(|n| n.1.to_string()),
            country_code: None,
            asn: None,
            asn_org: None,
            resolved_at: 1_000,
            expires_at,
        }
    }

    #[test]
    fn reverse_dns_never_replaces_the_name_an_app_asked_for() {
        let mut db = Database::open_in_memory().unwrap();
        let saved = |db: &Database| -> (String, String, i64) {
            db.connection()
                .query_row("SELECT domain, domain_source, expires_at FROM hosts", [], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                })
                .unwrap()
        };
        let steps = [
            (("old.isp.example", "reverse-dns"), ("old.isp.example", "reverse-dns")),
            (("new.isp.example", "reverse-dns"), ("new.isp.example", "reverse-dns")),
            (("www.example.com", "dns-query"), ("www.example.com", "dns-query")),
            (("new.isp.example", "reverse-dns"), ("www.example.com", "dns-query")),
            (("mail.example.com", "dns-query"), ("mail.example.com", "dns-query")),
        ];
        for (i, (name, expected)) in steps.into_iter().enumerate() {
            let expires_at = 2_000 + i as i64;
            db.upsert_hosts(&[host("93.184.216.34", Some(name), expires_at)]).unwrap();
            assert_eq!(saved(&db), (expected.0.into(), expected.1.into(), expires_at), "step {i}");
        }
    }

    #[test]
    fn only_unnamed_hosts_with_a_long_wait_are_due_again() {
        let mut db = Database::open_in_memory().unwrap();
        let now = 1_800_000_000i64;
        db.upsert_hosts(&[
            host("192.0.2.1", None, now + 86_400),
            host("192.0.2.2", None, now + 3_600),
            host("192.0.2.3", Some(("a.example", "reverse-dns")), now + 86_400),
        ])
        .unwrap();
        assert_eq!(db.expire_unnamed_hosts(now, 3_600).unwrap(), 1);
        assert_eq!(db.expire_unnamed_hosts(now, 3_600).unwrap(), 0);
        let due: Vec<String> = db
            .connection()
            .prepare("SELECT ip FROM hosts WHERE expires_at <= ?1")
            .unwrap()
            .query_map([now], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(due, ["192.0.2.1"]);
    }

    fn add_connection(db: &mut Database, ip: &str, seen: i64) {
        let mut batch = make_batch(r"C:\app.exe", "App", seen, 1, 1);
        batch.connections.insert(
            ConnectionKey {
                exe_path: r"C:\app.exe".to_string(),
                day_ts: local_midnight_utc(seen, 0),
                direction: "out",
                proto: "tcp",
                remote_addr: ip.to_string(),
                remote_port: 443,
            },
            ConnectionTotals { first_seen: seen, last_seen: seen, ..Default::default() },
        );
        db.flush_batch(&batch, 500).unwrap();
    }

    #[test]
    fn name_asked_for_later_is_shown_on_earlier_connections() {
        let mut db = Database::open_in_memory().unwrap();
        let now = 1_800_000_000i64;
        for ip in ["192.0.2.1", "192.0.2.2", "192.0.2.3"] {
            add_connection(&mut db, ip, now);
        }
        db.upsert_hosts(&[
            host("192.0.2.1", None, now + 3_600),
            host("192.0.2.2", Some(("edge.isp.example", "reverse-dns")), now + 86_400),
            host("192.0.2.3", Some(("first.example", "dns-query")), now + 86_400),
        ])
        .unwrap();
        let names: Vec<(String, String)> = (1..=4)
            .map(|i| (format!("192.0.2.{i}"), format!("www{i}.example")))
            .collect();
        // The third already has the name of an app, and nothing connected to the fourth.
        assert_eq!(db.name_hosts(&names, now + 86_400).unwrap(), 2);
        assert_eq!(db.name_hosts(&names, now + 86_400).unwrap(), 0);

        let mut shown: Vec<_> = db
            .read_connections(1, None, 100)
            .unwrap()
            .into_iter()
            .map(|c| (c.remote_addr, c.domain.unwrap(), c.domain_source.unwrap(), c.domain_is_hint))
            .collect();
        shown.sort();
        let expected = [("192.0.2.1", "www1.example"), ("192.0.2.2", "www2.example"), ("192.0.2.3", "first.example")]
            .map(|(ip, name)| (ip.to_string(), name.to_string(), "dns-query".to_string(), true));
        assert_eq!(shown, expected);
    }

    #[test]
    fn addresses_used_last_are_named_first() {
        let mut db = Database::open_in_memory().unwrap();
        let now = 1_800_000_000i64;
        for i in 1..=5 {
            add_connection(&mut db, &format!("192.0.2.{i}"), now + i);
        }
        db.upsert_hosts(&[
            host("192.0.2.4", Some(("www.example", "dns-query")), now),
            host("192.0.2.3", Some(("edge.isp.example", "reverse-dns")), now + 86_400),
        ])
        .unwrap();
        let due = db.read_ips_needing_enrichment(now, now + 5, 3).unwrap();
        assert_eq!(
            due,
            [("192.0.2.5".to_string(), false), ("192.0.2.4".to_string(), true), ("192.0.2.2".to_string(), false)]
        );
    }

    #[test]
    fn maintenance_keeps_names_of_addresses_still_in_the_history() {
        let mut db = Database::open_in_memory().unwrap();
        let now = 1_800_000_000i64;
        add_connection(&mut db, "192.0.2.1", now - 20 * 86_400);
        db.upsert_hosts(&[
            host("192.0.2.1", Some(("www.example", "dns-query")), now - 19 * 86_400),
            host("192.0.2.2", Some(("gone.example", "dns-query")), now - 19 * 86_400),
        ])
        .unwrap();
        let stats = db.run_maintenance(now, 0, &RetentionConfig::default()).unwrap();
        assert_eq!(stats.pruned_hosts, 1);
        assert_eq!(db.read_connections(1, None, 10).unwrap()[0].domain.as_deref(), Some("www.example"));
        // Once the connection is gone, its name goes too.
        let stats = db.run_maintenance(now + 30 * 86_400, 0, &RetentionConfig::default()).unwrap();
        assert_eq!((stats.pruned_connections, stats.pruned_hosts), (1, 1));
    }

    #[test]
    fn maintenance_prunes_hosts_expired_more_than_7_days_and_app_domains() {
        let mut db = Database::open_in_memory().unwrap();
        let now = 1_800_000_000i64;
        let retention = RetentionConfig::default();

        db.upsert_hosts(&[
            HostRecord {
                ip: "1.1.1.1".to_string(),
                domain: Some("stale.example".to_string()),
                domain_source: Some("reverse-dns".to_string()),
                country_code: None,
                asn: None,
                asn_org: None,
                resolved_at: now - 10 * 86400,
                expires_at: now - 8 * 86400, // expired > 7 days ago -> pruned
            },
            HostRecord {
                ip: "8.8.8.8".to_string(),
                domain: None,
                domain_source: None,
                country_code: None,
                asn: None,
                asn_org: None,
                resolved_at: now - 2 * 86400,
                expires_at: now - 2 * 86400 + 3600, // expired < 7 days ago -> kept
            },
        ])
        .unwrap();

        let stats = db.run_maintenance(now, 0, &retention).unwrap();
        assert_eq!(stats.pruned_hosts, 1);

        let remaining: i64 = db
            .connection()
            .query_row("SELECT COUNT(*) FROM hosts", [], |r| r.get(0))
            .unwrap();
        assert_eq!(remaining, 1);
    }

    #[test]
    fn migrate_v2_to_v3_snapshots_existing_apps_and_preserves_data() {
        let mut conn = Connection::open_in_memory().unwrap();
        configure_connection(&conn, false).unwrap();
        {
            let tx = conn.transaction().unwrap();
            tx.execute_batch(MIGRATION_V1_SQL).unwrap();
            tx.execute_batch(MIGRATION_V2_SQL).unwrap();
            tx.execute(
                "INSERT INTO apps (exe_path, name, first_seen, last_seen)
                 VALUES ('C:\\app.exe', 'app.exe', 1000, 2000)",
                [],
            )
            .unwrap();
            tx.pragma_update(None, "user_version", 2i64).unwrap();
            tx.commit().unwrap();
        }

        migrate(&mut conn).unwrap();
        let ver: i64 = conn
            .pragma_query_value(None, "user_version", |r| r.get(0))
            .unwrap();
        assert!(ver >= 3);

        let known_since: Option<i64> = conn
            .query_row(
                "SELECT known_since FROM apps WHERE exe_path = 'C:\\app.exe'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(known_since.is_some());

        let baseline: String = conn
            .query_row(
                "SELECT value FROM meta WHERE key = 'baseline_started_at'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(baseline.parse::<i64>().is_ok());
    }

    #[test]
    fn alert_dedupe_and_90_day_pruning() {
        let mut db = Database::open_in_memory().unwrap();
        let now = 1_800_000_000i64;

        let first = db
            .insert_alert_if_new(
                "first-app",
                "warning",
                None,
                "New app",
                "Body",
                "{}",
                "first-app:1",
                now - 95 * 86400,
            )
            .unwrap();
        assert!(first.is_some());

        let dup = db
            .insert_alert_if_new(
                "first-app",
                "warning",
                None,
                "New app",
                "Body",
                "{}",
                "first-app:1",
                now,
            )
            .unwrap();
        assert!(dup.is_none());

        let recent = db
            .insert_alert_if_new(
                "spike",
                "high",
                None,
                "Spike",
                "Body",
                "{}",
                "spike:total:up:100",
                now - 10 * 86400,
            )
            .unwrap();
        assert!(recent.is_some());

        let stats = db
            .run_maintenance(now, 0, &RetentionConfig::default())
            .unwrap();
        assert_eq!(stats.pruned_alerts, 1);

        let alerts = db.read_alerts(&AlertQuery::default()).unwrap();
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].dedupe_key, "spike:total:up:100");
    }

    #[test]
    fn migrate_v3_to_v4_preserves_data_and_enforces_restrict_and_upsert() {
        let mut conn = Connection::open_in_memory().unwrap();
        configure_connection(&conn, false).unwrap();
        {
            let tx = conn.transaction().unwrap();
            tx.execute_batch(MIGRATION_V1_SQL).unwrap();
            tx.execute_batch(MIGRATION_V2_SQL).unwrap();
            tx.execute_batch(MIGRATION_V3_SQL).unwrap();
            tx.execute(
                "INSERT INTO apps (exe_path, name, first_seen, last_seen)
                 VALUES ('C:\\keep.exe', 'keep.exe', 1000, 2000)",
                [],
            )
            .unwrap();
            tx.pragma_update(None, "user_version", 3i64).unwrap();
            tx.commit().unwrap();
        }
        migrate(&mut conn).unwrap();
        let ver: i64 = conn
            .pragma_query_value(None, "user_version", |r| r.get(0))
            .unwrap();
        assert_eq!(ver, 6);

        let mut db = Database { conn };
        let app_id: i64 = db
            .connection()
            .query_row("SELECT id FROM apps WHERE exe_path = 'C:\\keep.exe'", [], |r| r.get(0))
            .unwrap();

        let (r1, created1) = db
            .upsert_fw_rule(app_id, "out", "block", 0x7fff_ffff, 100, Some(500), "user", "ui")
            .unwrap();
        assert!(created1);
        assert_eq!(
            r1.win_rule_name,
            format!("Nettle: keep.exe out block #{}", r1.id)
        );

        // Conflict updates expires_at (temp -> forever) instead of erroring.
        let (r2, created2) = db
            .upsert_fw_rule(app_id, "out", "block", 0x7fff_ffff, 200, None, "user", "ui")
            .unwrap();
        assert!(!created2);
        assert_eq!(r2.id, r1.id);
        assert_eq!(r2.expires_at, None);

        // ON DELETE RESTRICT prevents deleting app while rule exists.
        assert!(db
            .connection()
            .execute("DELETE FROM apps WHERE id = ?1", params![app_id])
            .is_err());

        // fw_log pruning after 180 days.
        db.append_fw_log(100, "create", Some(r1.id), "keep.exe (C:\\keep.exe) old", "ui")
            .unwrap();
        let stats = db
            .run_maintenance(100 + 200 * 86400, 0, &RetentionConfig::default())
            .unwrap();
        assert!(stats.pruned_fw_log >= 1);
    }

    #[test]
    fn read_usage_with_live_includes_current_hour_and_day() {
        let mut db = Database::open_in_memory().unwrap();
        let day1_ts = 86400 * 10;
        let day2_ts = 86400 * 11;
        let now_utc = day2_ts + 3600 + 900;

        let mut b = FlushBatch::default();
        b.apps.insert(
            "C:\\app.exe".to_string(),
            AppBatchEntry {
                name: "app.exe".to_string(),
                sha256: None,
                first_seen: day1_ts + 23 * 3600,
                last_seen: now_utc,
            },
        );
        b.usage_1m.insert(("C:\\app.exe".to_string(), day1_ts + 23 * 3600), (100, 10));
        b.usage_1m.insert(("C:\\app.exe".to_string(), day2_ts + 60), (200, 20));
        b.usage_1m.insert(("C:\\app.exe".to_string(), day2_ts + 3600 + 60), (300, 30));
        db.flush_batch(&b, 500).unwrap();
        db.run_maintenance(now_utc, 0, &RetentionConfig::default()).unwrap();

        let hourly = db
            .read_usage_with_live(day1_ts, now_utc, UsageResolution::OneHour, None, 1000, now_utc, 0)
            .unwrap();
        assert_eq!(hourly.len(), 1);
        assert_eq!(hourly[0].points.iter().map(|p| p.bytes_down).sum::<u64>(), 600);
        assert_eq!(hourly[0].points.len(), 3);

        let daily = db
            .read_usage_with_live(day1_ts, now_utc, UsageResolution::OneDay, None, 1000, now_utc, 0)
            .unwrap();
        assert_eq!(daily.len(), 1);
        assert_eq!(daily[0].points.iter().map(|p| p.bytes_down).sum::<u64>(), 600);
        assert_eq!(daily[0].points.len(), 2);
    }
}
