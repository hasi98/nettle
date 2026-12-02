// SPDX-License-Identifier: GPL-3.0-or-later

//! SQLite storage, batched flushing, local-midnight rollups, and retention pruning.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::path::{Path, PathBuf};

use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use serde::Serialize;
use windows::Win32::System::Time::{GetTimeZoneInformation, TIME_ZONE_INFORMATION};

use crate::config::{RetentionConfig, StorageConfig};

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

#[derive(Debug, Clone, Copy, Default)]
pub struct ConnectionTotals {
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
}

impl FlushBatch {
    pub fn is_empty(&self) -> bool {
        self.apps.is_empty() && self.usage_1m.is_empty() && self.connections.is_empty()
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MaintenanceStats {
    pub hours_rolled: usize,
    pub days_rolled: usize,
    pub pruned_1m: usize,
    pub pruned_1h: usize,
    pub pruned_connections: usize,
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
                     bytes_up = bytes_up + ?4
                 WHERE id = ?5",
            )?;
            let mut upsert_conn = tx.prepare_cached(
                "INSERT INTO connections (
                     app_id, day_ts, direction, proto, remote_addr, remote_port,
                     first_seen, last_seen, bytes_down, bytes_up
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
                 ON CONFLICT(app_id, day_ts, direction, proto, remote_addr, remote_port) DO UPDATE SET
                     first_seen = MIN(connections.first_seen, excluded.first_seen),
                     last_seen = MAX(connections.last_seen, excluded.last_seen),
                     bytes_down = connections.bytes_down + excluded.bytes_down,
                     bytes_up = connections.bytes_up + excluded.bytes_up",
            )?;

            for (key, totals) in &batch.connections {
                let Some(&app_id) = app_ids.get(&key.exe_path) else {
                    continue;
                };

                let existing_id: Option<i64> = find_conn
                    .query_row(
                        params![
                            app_id,
                            key.day_ts,
                            key.direction,
                            key.proto,
                            key.remote_addr,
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
                        key.remote_addr,
                        key.remote_port as i64,
                        totals.first_seen,
                        totals.last_seen,
                        totals.bytes_down as i64,
                        totals.bytes_up as i64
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
                        totals.bytes_up as i64
                    ])?;
                }
            }
        }

        tx.commit()?;
        Ok(())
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

        tx.commit()?;

        Ok(MaintenanceStats {
            hours_rolled,
            days_rolled,
            pruned_1m,
            pruned_1h,
            pruned_connections,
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
            "SELECT id, app_id, day_ts, direction, proto, remote_addr, remote_port,
                    first_seen, last_seen, bytes_down, bytes_up
             FROM connections
             WHERE app_id = ?1 AND day_ts = ?2
             ORDER BY last_seen DESC, id DESC
             LIMIT ?3"
        } else {
            "SELECT id, app_id, day_ts, direction, proto, remote_addr, remote_port,
                    first_seen, last_seen, bytes_down, bytes_up
             FROM connections
             WHERE app_id = ?1
             ORDER BY last_seen DESC, id DESC
             LIMIT ?2"
        };

        let mut stmt = self.conn.prepare(sql)?;
        let map_row = |row: &rusqlite::Row<'_>| -> rusqlite::Result<ConnectionRow> {
            Ok(ConnectionRow {
                id: row.get(0)?,
                app_id: row.get(1)?,
                day_ts: row.get(2)?,
                direction: row.get(3)?,
                proto: row.get(4)?,
                remote_addr: row.get(5)?,
                remote_port: row.get::<_, i64>(6)?.clamp(0, u16::MAX as i64) as u16,
                first_seen: row.get(7)?,
                last_seen: row.get(8)?,
                bytes_down: row.get::<_, i64>(9)?.max(0) as u64,
                bytes_up: row.get::<_, i64>(10)?.max(0) as u64,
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
}
