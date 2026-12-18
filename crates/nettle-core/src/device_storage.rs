// SPDX-License-Identifier: GPL-3.0-or-later
//! Local device history. Only MAC addresses are durable identities.
use super::{params, AlertRow, Database, OptionalExtension, StorageError};
use serde::{Deserialize, Serialize};

pub(super) const MIGRATION_V6_SQL: &str = r#"
CREATE TABLE alerts_v6 (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 kind TEXT NOT NULL CHECK(kind IN ('first-app','new-hosts','spike','data-plan','new-device')),
 severity TEXT NOT NULL CHECK(severity IN ('info','warning','high')),
 app_id INTEGER REFERENCES apps(id) ON DELETE CASCADE,
 title TEXT NOT NULL, body TEXT NOT NULL, data_json TEXT NOT NULL DEFAULT '{}',
 dedupe_key TEXT NOT NULL, created_at INTEGER NOT NULL, read_at INTEGER, dismissed_at INTEGER
);
INSERT INTO alerts_v6 SELECT * FROM alerts;
DROP TABLE alerts;
ALTER TABLE alerts_v6 RENAME TO alerts;
CREATE UNIQUE INDEX idx_alerts_dedupe_key ON alerts(dedupe_key);
CREATE INDEX idx_alerts_created_at ON alerts(created_at);
CREATE INDEX idx_alerts_unread ON alerts(read_at,dismissed_at,created_at);
CREATE TABLE device_networks (
 network_id TEXT PRIMARY KEY, auto_scan INTEGER NOT NULL DEFAULT 0,
 interval_minutes INTEGER NOT NULL DEFAULT 10, baseline INTEGER NOT NULL DEFAULT 0,
 last_scan INTEGER
);
CREATE TABLE device_selection (singleton INTEGER PRIMARY KEY CHECK(singleton=1), network_id TEXT NOT NULL);
CREATE TABLE devices (
 network_id TEXT NOT NULL, device_key TEXT NOT NULL, mac TEXT,
 alias TEXT, name TEXT, manufacturer TEXT, first_seen INTEGER NOT NULL,
 last_seen INTEGER NOT NULL, confirmed INTEGER NOT NULL DEFAULT 0,
 PRIMARY KEY(network_id,device_key)
);
CREATE TABLE device_addresses (
 network_id TEXT NOT NULL, device_key TEXT NOT NULL, ip TEXT NOT NULL,
 last_seen INTEGER NOT NULL, PRIMARY KEY(network_id,device_key,ip),
 FOREIGN KEY(network_id,device_key) REFERENCES devices(network_id,device_key) ON DELETE CASCADE
);
"#;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceObservation {
    pub ip: String,
    pub mac: Option<String>,
    pub name: Option<String>,
    pub online: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceRecord {
    pub key: String,
    pub mac: Option<String>,
    pub alias: Option<String>,
    pub name: Option<String>,
    pub manufacturer: Option<String>,
    pub addresses: Vec<String>,
    pub first_seen: i64,
    pub last_seen: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DevicePreferences {
    pub auto_scan: bool,
    pub interval_minutes: u32,
    pub last_scan: Option<i64>,
    pub baseline: bool,
}

impl Default for DevicePreferences {
    fn default() -> Self {
        Self {
            auto_scan: false,
            interval_minutes: 10,
            last_scan: None,
            baseline: false,
        }
    }
}

impl Database {
    pub fn selected_device_network(&self) -> Result<Option<String>, StorageError> {
        Ok(self
            .conn
            .query_row(
                "SELECT network_id FROM device_selection WHERE singleton=1",
                [],
                |r| r.get(0),
            )
            .optional()?)
    }
    pub fn select_device_network(&self, network: &str) -> Result<(), StorageError> {
        self.conn.execute(
            "INSERT INTO device_selection(singleton,network_id) VALUES(1,?1)
            ON CONFLICT(singleton) DO UPDATE SET network_id=excluded.network_id",
            [network],
        )?;
        Ok(())
    }
    pub fn device_preferences(&self, network: &str) -> Result<DevicePreferences, StorageError> {
        Ok(self.conn.query_row(
            "SELECT auto_scan,interval_minutes,last_scan,baseline FROM device_networks WHERE network_id=?1",
            [network], |r| Ok(DevicePreferences {
                auto_scan: r.get(0)?, interval_minutes: r.get(1)?,
                last_scan: r.get(2)?, baseline: r.get(3)?,
            }),
        ).optional()?.unwrap_or_default())
    }

    pub fn set_device_preferences(
        &self,
        network: &str,
        enabled: bool,
        minutes: u32,
    ) -> Result<(), StorageError> {
        self.conn.execute(
            "INSERT INTO device_networks(network_id,auto_scan,interval_minutes) VALUES(?1,?2,?3)
             ON CONFLICT(network_id) DO UPDATE SET auto_scan=excluded.auto_scan,interval_minutes=excluded.interval_minutes",
            params![network, enabled, minutes.clamp(5, 1440)],
        )?;
        Ok(())
    }

    pub fn device_records(&self, network: &str) -> Result<Vec<DeviceRecord>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT device_key,mac,alias,name,manufacturer,first_seen,last_seen FROM devices
             WHERE network_id=?1 ORDER BY last_seen DESC LIMIT 4096",
        )?;
        let mut rows = stmt
            .query_map([network], |r| {
                Ok(DeviceRecord {
                    key: r.get(0)?,
                    mac: r.get(1)?,
                    alias: r.get(2)?,
                    name: r.get(3)?,
                    manufacturer: r.get(4)?,
                    first_seen: r.get(5)?,
                    last_seen: r.get(6)?,
                    addresses: Vec::new(),
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        let indices: std::collections::HashMap<_, _> = rows
            .iter()
            .enumerate()
            .map(|(i, r)| (r.key.clone(), i))
            .collect();
        for row in &mut rows {
            if row.manufacturer.is_none() {
                row.manufacturer = row.mac.as_deref().and_then(crate::mac_vendors::manufacturer).map(str::to_owned);
            }
        }
        let mut addresses = self.conn.prepare(
            "SELECT device_key,ip FROM device_addresses WHERE network_id=?1 ORDER BY last_seen DESC"
        )?;
        for pair in addresses.query_map([network], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })? {
            let (key, ip) = pair?;
            if let Some(&i) = indices.get(&key) {
                rows[i].addresses.push(ip);
            }
        }
        Ok(rows)
    }

    pub fn rename_device(
        &self,
        network: &str,
        key: &str,
        alias: Option<&str>,
    ) -> Result<bool, StorageError> {
        Ok(self.conn.execute(
            "UPDATE devices SET alias=?3 WHERE network_id=?1 AND device_key=?2 AND mac IS NOT NULL",
            params![network, key, alias],
        )? > 0)
    }

    /// Baseline and alerts require a complete scan. Partial scans can retain reachable identities.
    pub fn commit_device_scan(
        &self,
        network: &str,
        observations: &[DeviceObservation],
        now: i64,
        complete: bool,
        silent: bool,
    ) -> Result<Vec<AlertRow>, StorageError> {
        let baseline = self.device_preferences(network)?.baseline;
        let alert_enabled = self.read_alert_settings()?.history_device;
        let tx = self.conn.unchecked_transaction()?;
        tx.execute(
            "INSERT OR IGNORE INTO device_networks(network_id) VALUES(?1)",
            [network],
        )?;
        let mut alert_ids = Vec::new();
        let has_mac = observations.iter().any(|o| o.mac.is_some() && o.online);
        for o in observations.iter().filter(|o| o.online && o.mac.is_some()) {
            let key = match &o.mac {
                Some(mac) => format!("mac:{mac}"),
                None => format!("ip:{}", o.ip),
            };
            let confirmed: bool = tx
                .query_row(
                    "SELECT confirmed FROM devices WHERE network_id=?1 AND device_key=?2",
                    params![network, key],
                    |r| r.get(0),
                )
                .optional()?
                .unwrap_or(false);
            let identify = complete && o.mac.is_some();
            tx.execute(
                "INSERT INTO devices(network_id,device_key,mac,name,first_seen,last_seen,confirmed,manufacturer)
                 VALUES(?1,?2,?3,?4,?5,?5,?6,?7)
                 ON CONFLICT(network_id,device_key) DO UPDATE SET
                 name=COALESCE(excluded.name,devices.name),last_seen=excluded.last_seen,
                 manufacturer=COALESCE(excluded.manufacturer,devices.manufacturer),
                 confirmed=MAX(devices.confirmed,excluded.confirmed)",
                params![network, key, o.mac, o.name, now, o.mac.is_some(), o.mac.as_deref().and_then(crate::mac_vendors::manufacturer)],
            )?;
            tx.execute(
                "INSERT INTO device_addresses(network_id,device_key,ip,last_seen) VALUES(?1,?2,?3,?4)
                 ON CONFLICT(network_id,device_key,ip) DO UPDATE SET last_seen=excluded.last_seen",
                params![network,key,o.ip,now],
            )?;
            if baseline && !silent && identify && !confirmed && alert_enabled {
                let dedupe = format!("device:{network}:{}", o.mac.as_deref().unwrap_or_default());
                let name = o.name.as_deref().unwrap_or(&o.ip);
                let inserted = tx.execute(
                    "INSERT INTO alerts(kind,severity,app_id,title,body,data_json,dedupe_key,created_at)
                     VALUES('new-device','info',NULL,'New device detected',?1,?2,?3,?4)
                     ON CONFLICT(dedupe_key) DO NOTHING",
                    params![format!("{name} joined the selected network."),
                        serde_json::json!({"network_id":network,"mac":o.mac,"ip":o.ip}).to_string(),dedupe,now],
                )?;
                if inserted > 0 {
                    alert_ids.push(tx.last_insert_rowid());
                }
            }
        }
        if complete {
            tx.execute(
                "UPDATE device_networks SET baseline=MAX(baseline,?2),last_scan=?3 WHERE network_id=?1",
                params![network,has_mac,now],
            )?;
        }
        tx.commit()?;
        let mut alerts = Vec::new();
        for id in alert_ids {
            if let Some(alert) = self.read_alert_by_id(id)? {
                alerts.push(alert);
            }
        }
        Ok(alerts)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn device(ip: &str, mac: &str, online: bool) -> DeviceObservation {
        DeviceObservation {
            ip: ip.into(),
            mac: Some(mac.into()),
            name: None,
            online,
        }
    }
    #[test]
    fn baseline_alias_renewal_isolation_and_deduplicated_alerts() {
        let db = Database::open_in_memory().unwrap();
        let a = device("192.168.1.10", "AA:00:00:00:00:01", true);
        let b = device("192.168.1.11", "AA:00:00:00:00:02", true);
        assert!(!db.device_preferences("home").unwrap().auto_scan);
        assert!(db
            .commit_device_scan("home", std::slice::from_ref(&a), 1, true, false)
            .unwrap()
            .is_empty());
        assert!(db
            .rename_device("home", "mac:AA:00:00:00:00:01", Some("Laptop"))
            .unwrap());
        let mut renewed = a.clone();
        renewed.ip = "192.168.1.22".into();
        renewed.name = Some("laptop.local".into());
        assert!(db
            .commit_device_scan("home", &[renewed.clone()], 2, true, false)
            .unwrap()
            .is_empty());
        let saved = db.device_records("home").unwrap();
        assert_eq!(saved[0].alias.as_deref(), Some("Laptop"));
        assert_eq!(saved[0].addresses.len(), 2);
        assert!(db
            .commit_device_scan("other", std::slice::from_ref(&b), 3, true, false)
            .unwrap()
            .is_empty());
        assert!(db
            .commit_device_scan("home", std::slice::from_ref(&b), 4, false, false)
            .unwrap()
            .is_empty());
        assert!(db
            .commit_device_scan(
                "home",
                &[device("192.168.1.33", "AA:00:00:00:00:03", false)],
                5,
                true,
                false
            )
            .unwrap()
            .is_empty());
        assert!(db
            .commit_device_scan("home", &[b], 6, true, false)
            .unwrap()
            .is_empty());
        let c = device("192.168.1.12", "AA:00:00:00:00:04", true);
        assert_eq!(
            db.commit_device_scan("home", &[c.clone(), c.clone()], 7, true, false)
                .unwrap()
                .len(),
            1
        );
        assert!(db
            .commit_device_scan("home", &[c], 8, true, false)
            .unwrap()
            .is_empty());
        assert_eq!(db.device_records("other").unwrap().len(), 1);
    }
    #[test]
    fn silent_reconnect_and_preferences() {
        let db = Database::open_in_memory().unwrap();
        db.set_device_preferences("home", true, 2).unwrap();
        assert_eq!(db.device_preferences("home").unwrap().interval_minutes, 5);
        db.select_device_network("home").unwrap();
        assert_eq!(
            db.selected_device_network().unwrap().as_deref(),
            Some("home")
        );
        let a = device("192.168.1.1", "AA:00:00:00:00:01", true);
        let b = device("192.168.1.2", "AA:00:00:00:00:02", true);
        db.commit_device_scan("home", &[a], 1, true, false).unwrap();
        assert!(db
            .commit_device_scan("home", std::slice::from_ref(&b), 2, true, true)
            .unwrap()
            .is_empty());
        assert!(db
            .commit_device_scan("home", &[b], 3, true, false)
            .unwrap()
            .is_empty());
    }
    #[test]
    fn device_alias_survives_database_reopen_and_address_change() {
        let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let path = std::env::temp_dir().join(format!("nettle-device-test-{}-{stamp}.sqlite", std::process::id()));
        {
            let db = Database::open(&path).unwrap();
            db.commit_device_scan("home", &[device("192.168.1.4", "AA:00:00:00:00:01", true)], 1, true, false).unwrap();
            db.rename_device("home", "mac:AA:00:00:00:00:01", Some("Desk")).unwrap();
        }
        {
            let db = Database::open(&path).unwrap();
            assert!(db.commit_device_scan("home", &[device("192.168.1.9", "AA:00:00:00:00:01", true)], 2, true, false).unwrap().is_empty());
            let records = db.device_records("home").unwrap();
            assert_eq!(records[0].alias.as_deref(), Some("Desk"));
            assert_eq!(records[0].addresses.len(), 2);
        }
        let _ = std::fs::remove_file(path);
    }
}

