// SPDX-License-Identifier: GPL-3.0-or-later

//! How much internet traffic an app or the whole computer moved since the start of a period. Like
//! the data plan, it is all traffic without that of the local network.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use nettle_core::storage::{is_local_or_lan_ip, Database, FlushBatch, StorageError};

use crate::history::Unsaved;

const HOUR: i64 = 3600;
/// After this the database is asked again, in case it knows better.
const TRUST: Duration = Duration::from_secs(900);

#[derive(Debug, Clone, Copy, Default, PartialEq)]
struct Count {
    /// Since the service started.
    total: u64,
    /// The part that is not in the database yet.
    unsaved: u64,
}

/// Bytes down and up together, without the local network.
#[derive(Default)]
pub struct Internet {
    apps: HashMap<String, Count>,
    all: Count,
}

impl Internet {
    pub fn add(&mut self, exe_path: &str, bytes: u64) {
        if !self.apps.contains_key(exe_path) {
            self.apps.insert(exe_path.into(), Count::default());
        }
        for count in self.apps.get_mut(exe_path).into_iter().chain([&mut self.all]) {
            count.total = count.total.saturating_add(bytes);
            count.unsaved = count.unsaved.saturating_add(bytes);
        }
    }

    /// Called under the same lock as `Unsaved::saved`.
    pub fn saved(&mut self, batch: &FlushBatch) {
        for (key, moved) in &batch.connections {
            if is_local_or_lan_ip(&key.remote_addr) {
                continue;
            }
            let bytes = moved.bytes_down.saturating_add(moved.bytes_up);
            for count in self.apps.get_mut(&key.exe_path).into_iter().chain([&mut self.all]) {
                count.unsaved = count.unsaved.saturating_sub(bytes);
            }
        }
    }

    /// `None` is the whole computer.
    fn count(&self, apps: Option<&[String]>) -> Count {
        let Some(apps) = apps else { return self.all };
        apps.iter().filter_map(|app| self.apps.get(app)).fold(Count::default(), |sum, count| Count {
            total: sum.total.saturating_add(count.total),
            unsaved: sum.unsaved.saturating_add(count.unsaved),
        })
    }
}

/// Knows the use of one period. Only its start needs the database.
pub struct Meter {
    pub start: i64,
    apps: Option<Vec<String>>,
    used: u64,
    /// The count when `used` was right.
    mark: u64,
    read_at: Instant,
}

impl Meter {
    pub fn read(
        db: &Database,
        unsaved: &Mutex<Unsaved>,
        apps: Option<&[String]>,
        start: i64,
        now: i64,
    ) -> Result<Self, String> {
        // The database as it is at the moment of the count, as in `history::read`.
        let transaction;
        let count = {
            let unsaved = unsaved.lock().unwrap_or_else(|e| e.into_inner());
            transaction = db.connection().unchecked_transaction().map_err(|e| e.to_string())?;
            transaction
                .query_row("SELECT COUNT(*) FROM sqlite_master", [], |row| row.get::<_, i64>(0))
                .map_err(|e| e.to_string())?;
            unsaved.internet.count(apps)
        };
        let saved = saved(db, apps, start, now).map_err(|e| e.to_string())?;
        Ok(Self {
            start,
            apps: apps.map(<[String]>::to_vec),
            used: saved.saturating_add(count.unsaved),
            mark: count.total,
            read_at: Instant::now(),
        })
    }

    pub fn fits(&self, apps: Option<&[String]>, start: i64) -> bool {
        self.start == start && self.apps.as_deref() == apps && self.read_at.elapsed() < TRUST
    }

    pub fn used(&self, unsaved: &Mutex<Unsaved>) -> u64 {
        let unsaved = unsaved.lock().unwrap_or_else(|e| e.into_inner());
        let count = unsaved.internet.count(self.apps.as_deref());
        self.used.saturating_add(count.total.saturating_sub(self.mark))
    }
}

/// From the totals per hour and, for the hours that have none yet, per minute. Totals per day depend
/// on the time zone they were made in, so they are no help when the clocks change.
fn saved(db: &Database, apps: Option<&[String]>, start: i64, now: i64) -> Result<u64, StorageError> {
    let conn = db.connection();
    let filters: Vec<String> = match apps {
        None => vec![String::new()],
        Some(apps) => {
            let mut find = conn.prepare("SELECT id FROM apps WHERE exe_path = ?1")?;
            let mut filters = Vec::new();
            for app in apps {
                for id in find.query_map([app], |row| row.get::<_, i64>(0))? {
                    filters.push(format!("app_id = {} AND ", id?));
                }
            }
            filters
        }
    };
    let first_hour = (start + HOUR - 1).div_euclid(HOUR) * HOUR;
    let last_hour: Option<i64> = conn.query_row(
        "SELECT MAX(hour_ts) FROM usage_1h WHERE hour_ts < ?1",
        [now.div_euclid(HOUR) * HOUR],
        |row| row.get(0),
    )?;
    let hours_end = last_hour.map_or(first_hour, |hour| (hour + HOUR).max(first_hour));
    let mut total = 0u64;
    for filter in filters {
        let sum = |table: &str, column: &str, from: i64, to: i64| {
            let sql = format!(
                "SELECT COALESCE(SUM(bytes_down + bytes_up), 0) FROM {table} WHERE {filter}{column} >= ?1 AND {column} < ?2"
            );
            conn.query_row(&sql, [from, to], |row| row.get::<_, i64>(0)).map(|bytes| bytes.max(0) as u64)
        };
        let all = sum("usage_1h", "hour_ts", first_hour, hours_end)?
            .saturating_add(sum("usage_1m", "minute_ts", start, first_hour.min(now + 1))?)
            .saturating_add(sum("usage_1m", "minute_ts", hours_end, now + 1)?);
        // The day of a connection is local midnight, which can be an hour off when the clocks changed.
        let sql = format!(
            "SELECT remote_addr, SUM(bytes_down + bytes_up) FROM connections WHERE {filter}day_ts > ?1 GROUP BY remote_addr"
        );
        let mut local = 0u64;
        let mut query = conn.prepare(&sql)?;
        for row in query.query_map([start - 12 * HOUR], |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)))? {
            let (address, bytes) = row?;
            if is_local_or_lan_ip(&address) {
                local = local.saturating_add(bytes.max(0) as u64);
            }
        }
        total = total.saturating_add(all.saturating_sub(local));
    }
    Ok(total)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use nettle_core::config::RetentionConfig;
    use nettle_core::storage::{AppBatchEntry, ConnectionKey, ConnectionTotals};

    /// Monday, 1 March 2027, midnight UTC.
    const START: i64 = 1_803_859_200;

    /// Traffic of one app at one time: (address, bytes).
    pub fn batch(exe_path: &str, at: i64, moved: &[(&str, u64)]) -> FlushBatch {
        let mut batch = FlushBatch::default();
        let app = AppBatchEntry { name: exe_path.into(), sha256: None, first_seen: at, last_seen: at };
        batch.apps.insert(exe_path.into(), app);
        let total = moved.iter().map(|(_, bytes)| bytes).sum();
        batch.usage_1m.insert((exe_path.into(), at.div_euclid(60) * 60), (total, 0));
        for (address, bytes) in moved {
            batch.connections.insert(
                ConnectionKey {
                    exe_path: exe_path.into(),
                    day_ts: at.div_euclid(86_400) * 86_400,
                    direction: "in",
                    proto: "tcp",
                    remote_addr: (*address).into(),
                    remote_port: 443,
                },
                ConnectionTotals {
                    first_seen: at,
                    last_seen: at,
                    bytes_down: *bytes,
                    bytes_up: 0,
                    domain: None,
                    domain_source: None,
                },
            );
        }
        batch
    }

    #[test]
    fn counts_the_internet_since_the_start_wherever_it_is_kept() {
        let mut db = Database::open_in_memory().unwrap();
        let unsaved = Mutex::new(Unsaved::default());
        let now = START + 9 * 86_400 + 5000;
        let (a, both) = (["/a".to_string()], ["/a".to_string(), "/b".to_string()]);
        for (app, at, moved) in [
            ("/a", START - 60, &[("8.8.8.8", 1)][..]),
            ("/a", START, &[("8.8.8.8", 10), ("192.168.1.2", 5000)]),
            ("/b", START + 86_400, &[("8.8.8.8", 100)]),
        ] {
            db.flush_batch(&batch(app, at, moved), 500).unwrap();
        }
        // Rolls minutes up into hours, and then deletes the old minutes.
        for _ in 0..2 {
            db.run_maintenance(now, 0, &RetentionConfig::default()).unwrap();
        }
        db.flush_batch(&batch("/a", now - 60, &[("8.8.8.8", 1000)]), 500).unwrap();
        // Counted, but not saved yet.
        unsaved.lock().unwrap().internet.add("/a", 20_000);

        let read = |apps: Option<&[String]>, start| Meter::read(&db, &unsaved, apps, start, now).unwrap();
        let meter = read(Some(&a), START);
        assert_eq!(meter.used(&unsaved), 21_010);
        assert_eq!(read(Some(&both), START).used(&unsaved), 21_110);
        assert_eq!(read(None, START).used(&unsaved), 21_110);
        assert_eq!(read(Some(&a), now - 3000).used(&unsaved), 21_000);
        assert_eq!(read(Some(&["/never".into()]), START).used(&unsaved), 0);
        assert!(meter.fits(Some(&a), START) && !meter.fits(Some(&both), START) && !meter.fits(Some(&a), START + 1));

        // The meter follows without the database, and saving changes nothing.
        unsaved.lock().unwrap().internet.add("/a", 300_000);
        assert_eq!(meter.used(&unsaved), 321_010);
        let saved = batch("/a", now, &[("8.8.8.8", 320_000), ("10.0.0.1", 9)]);
        db.flush_batch(&saved, 500).unwrap();
        unsaved.lock().unwrap().saved(&saved);
        assert_eq!(meter.used(&unsaved), 321_010);
        assert_eq!(Meter::read(&db, &unsaved, Some(&a), START, now).unwrap().used(&unsaved), 321_010);
    }

    #[test]
    fn a_period_can_start_within_an_hour() {
        // India: midnight is at half past six in the evening in UTC.
        let start = START - 19_800;
        let now = start + 3 * HOUR;
        let mut db = Database::open_in_memory().unwrap();
        for (at, bytes) in [(start - 60, 1), (start, 10), (start + HOUR, 100), (now, 1000)] {
            db.flush_batch(&batch("/a", at, &[("8.8.8.8", bytes)]), 500).unwrap();
        }
        assert_eq!(saved(&db, None, start, now).unwrap(), 1110);
        db.run_maintenance(now, 19_800, &RetentionConfig::default()).unwrap();
        assert_eq!(saved(&db, None, start, now).unwrap(), 1110);
    }
}
