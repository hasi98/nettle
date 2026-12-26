// SPDX-License-Identifier: GPL-3.0-or-later

//! Traffic per hour by something other than an app, such as a service or a user.

use rusqlite::params;

use crate::storage::{Database, StorageError};

const HOUR: i64 = 3600;

#[derive(Debug, Clone, PartialEq)]
pub struct LabelUsage {
    pub kind: &'static str,
    pub label: String,
    pub bytes_down: u64,
    pub bytes_up: u64,
}

impl Database {
    /// Creates the table. Call once before the other functions here.
    pub fn prepare_labels(&self) -> Result<(), StorageError> {
        self.connection().execute_batch(
            "CREATE TABLE IF NOT EXISTS usage_labels (
                hour_ts    INTEGER NOT NULL,
                kind       TEXT NOT NULL,
                label      TEXT NOT NULL,
                bytes_down INTEGER NOT NULL,
                bytes_up   INTEGER NOT NULL,
                PRIMARY KEY (hour_ts, kind, label)
            ) WITHOUT ROWID;",
        )?;
        Ok(())
    }

    /// Adds to the UTC hour that `now` is in. Saves all rows or none.
    pub fn add_labels(&self, now: i64, rows: &[LabelUsage]) -> Result<(), StorageError> {
        if rows.is_empty() {
            return Ok(());
        }
        let tx = self.connection().unchecked_transaction()?;
        {
            let mut add = tx.prepare_cached(
                "INSERT INTO usage_labels (hour_ts, kind, label, bytes_down, bytes_up) VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT (hour_ts, kind, label) DO UPDATE SET
                    bytes_down = bytes_down + excluded.bytes_down, bytes_up = bytes_up + excluded.bytes_up",
            )?;
            let hour = now - now.rem_euclid(HOUR);
            for row in rows {
                add.execute(params![hour, row.kind, row.label, row.bytes_down as i64, row.bytes_up as i64])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Label, bytes down and bytes up between two times, biggest first. The hour that `from` is in
    /// counts completely, because local midnight is not at a full UTC hour everywhere.
    pub fn read_labels(&self, kind: &str, from: i64, to: i64) -> Result<Vec<(String, u64, u64)>, StorageError> {
        let mut read = self.connection().prepare_cached(
            "SELECT label, SUM(bytes_down), SUM(bytes_up) FROM usage_labels
             WHERE kind = ?1 AND hour_ts > ?2 AND hour_ts <= ?3
             GROUP BY label ORDER BY SUM(bytes_down) + SUM(bytes_up) DESC, label",
        )?;
        let rows = read.query_map(params![kind, from - HOUR, to], |row| {
            Ok((row.get(0)?, row.get::<_, i64>(1)? as u64, row.get::<_, i64>(2)? as u64))
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    pub fn prune_labels(&self, before: i64) -> Result<(), StorageError> {
        self.connection().execute("DELETE FROM usage_labels WHERE hour_ts < ?1", [before])?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn usage(kind: &'static str, label: &str, bytes_down: u64, bytes_up: u64) -> LabelUsage {
        LabelUsage { kind, label: label.into(), bytes_down, bytes_up }
    }

    #[test]
    fn adds_reads_and_prunes_by_hour() {
        let db = Database::open_in_memory().unwrap();
        db.prepare_labels().unwrap();
        db.prepare_labels().unwrap();
        let start = 1_700_000_000 / HOUR * HOUR;
        db.add_labels(start + 5, &[usage("service", "a", 10, 1), usage("user", "a", 99, 99)]).unwrap();
        db.add_labels(start + 10, &[usage("service", "a", 10, 1), usage("service", "b", 100, 0)]).unwrap();
        db.add_labels(start + HOUR, &[usage("service", "a", 1000, 0)]).unwrap();

        let read = |from, to| db.read_labels("service", from, to).unwrap();
        assert_eq!(read(start, start + 2 * HOUR), [("a".into(), 1020, 2), ("b".into(), 100, 0)]);
        // Half past, as local midnight is in India.
        assert_eq!(read(start + 1800, start + 1900), [("b".into(), 100, 0), ("a".into(), 20, 2)]);
        assert_eq!(read(start + HOUR, start + HOUR), [("a".into(), 1000, 0)]);

        db.prune_labels(start + HOUR).unwrap();
        assert_eq!(read(0, i64::MAX), [("a".into(), 1000, 0)]);
        assert_eq!(db.read_labels("user", 0, i64::MAX).unwrap(), []);
    }
}
