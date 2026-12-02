// SPDX-License-Identifier: GPL-3.0-or-later

//! SQLite storage, batched flushing, local-midnight rollups, and retention pruning.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use serde::Serialize;
use windows::Win32::System::Time::{GetTimeZoneInformation, TIME_ZONE_INFORMATION};

use crate::config::{RetentionConfig, StorageConfig};
use crate::ports::lookup_port;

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

/// Returns the UTC unix timestamp corresponding to local midnight for `utc_ts`.
pub fn local_midnight_utc(utc_ts: i64, tz_offset_secs: i64) -> i64 {
    (utc_ts + tz_offset_secs).div_euclid(86400) * 86400 - tz_offset_secs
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
            let mut stmt = tx.prepare_cached(
                "INSERT INTO hosts (
                     ip, domain, domain_source, country_code, asn, asn_org, resolved_at, expires_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT(ip) DO UPDATE SET
                     domain = COALESCE(excluded.domain, hosts.domain),
                     domain_source = COALESCE(excluded.domain_source, hosts.domain_source),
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

    pub fn read_ips_needing_enrichment(
        &self,
        since_ts: i64,
        now_utc: i64,
        limit: usize,
    ) -> Result<Vec<String>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT DISTINCT c.remote_addr
             FROM connections c
             LEFT JOIN hosts h ON h.ip = c.remote_addr
             WHERE c.last_seen >= ?1
               AND c.remote_addr != 'other'
               AND (h.ip IS NULL OR h.expires_at <= ?2)
             LIMIT ?3",
        )?;
        let rows = stmt
            .query_map(params![since_ts, now_utc, limit as i64], |r| r.get(0))?
            .collect::<Result<Vec<String>, _>>()?;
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

        // 1. Roll complete UTC minutes into UTC hours.
        let hours_rolled = tx.execute(
            "INSERT INTO usage_1h (app_id, hour_ts, bytes_down, bytes_up)
             SELECT app_id, (minute_ts / 3600) * 3600 AS hour_ts,
                    SUM(bytes_down), SUM(bytes_up)
             FROM usage_1m
             WHERE minute_ts < ?1
             GROUP BY app_id, hour_ts
             ON CONFLICT(app_id, hour_ts) DO UPDATE SET
                 bytes_down = excluded.bytes_down,
                 bytes_up = excluded.bytes_up",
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
                 bytes_down = excluded.bytes_down,
                 bytes_up = excluded.bytes_up",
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
        let cutoff_hosts = now_utc - 7 * 86400;
        let pruned_hosts = tx.execute(
            "DELETE FROM hosts WHERE expires_at < ?1",
            params![cutoff_hosts],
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
        assert_eq!(ver, 2);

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
}
