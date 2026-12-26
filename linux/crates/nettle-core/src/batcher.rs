// SPDX-License-Identifier: GPL-3.0-or-later

//! In-memory event batcher that aggregates capture events before flushing to SQLite.

use crate::app_id::AppIdentifier;
use crate::capture::{CaptureEvent, Direction};
use crate::storage::{
    local_midnight_utc, normalize_ip, AppBatchEntry, AppDomainKey, AppDomainTotals,
    ConnectionKey, ConnectionTotals, FlushBatch,
};

/// `direction` in the connections table for traffic of connections that another computer opened.
/// Their `remote_port` is the port on this computer.
pub const SERVED_IN: &str = "served-in";
pub const SERVED_OUT: &str = "served-out";

pub struct EventBatcher {
    identifier: AppIdentifier,
    pending: FlushBatch,
}

impl EventBatcher {
    pub fn new(identifier: AppIdentifier) -> Self {
        Self {
            identifier,
            pending: FlushBatch::default(),
        }
    }

    pub fn record(&mut self, event: &CaptureEvent, tz_offset_secs: i64) -> (String, String) {
        self.record_with_dns(event, tz_offset_secs, None)
    }

    pub fn record_with_dns(
        &mut self,
        event: &CaptureEvent,
        tz_offset_secs: i64,
        dns_domain: Option<(&str, &'static str)>,
    ) -> (String, String) {
        let app = self.identifier.resolve(event.pid);
        let ts = event.timestamp;
        let minute_ts = ts.div_euclid(60) * 60;
        let day_ts = local_midnight_utc(ts, tz_offset_secs);

        let app_entry = self
            .pending
            .apps
            .entry(app.exe_path.clone())
            .or_insert_with(|| AppBatchEntry {
                name: app.name.clone(),
                sha256: app.sha256.clone(),
                first_seen: ts,
                last_seen: ts,
            });
        app_entry.name = app.name.clone();
        if app_entry.sha256.is_none() {
            app_entry.sha256 = app.sha256;
        }
        app_entry.first_seen = app_entry.first_seen.min(ts);
        app_entry.last_seen = app_entry.last_seen.max(ts);

        let (down, up) = match event.direction {
            Direction::Download => (event.bytes, 0),
            Direction::Upload => (0, event.bytes),
        };

        let usage = self
            .pending
            .usage_1m
            .entry((app.exe_path.clone(), minute_ts))
            .or_insert((0, 0));
        usage.0 = usage.0.saturating_add(down);
        usage.1 = usage.1.saturating_add(up);

        if let Some(remote_addr) = event.remote_addr {
            let norm_addr = normalize_ip(remote_addr);
            // For connections opened by the other computer only the port on this one means anything.
            let served = event.remote_port.is_none() && event.local_port.is_some();
            let dir_str = match (event.direction, served) {
                (Direction::Download, false) => "in",
                (Direction::Upload, false) => "out",
                (Direction::Download, true) => SERVED_IN,
                (Direction::Upload, true) => SERVED_OUT,
            };
            let key = ConnectionKey {
                exe_path: app.exe_path.clone(),
                day_ts,
                direction: dir_str,
                proto: event.proto.as_str(),
                remote_addr: norm_addr,
                remote_port: event.remote_port.or(event.local_port).unwrap_or(0),
            };
            let conn = self
                .pending
                .connections
                .entry(key)
                .or_insert(ConnectionTotals {
                    first_seen: ts,
                    last_seen: ts,
                    bytes_down: 0,
                    bytes_up: 0,
                    domain: None,
                    domain_source: None,
                });
            conn.first_seen = conn.first_seen.min(ts);
            conn.last_seen = conn.last_seen.max(ts);
            conn.bytes_down = conn.bytes_down.saturating_add(down);
            conn.bytes_up = conn.bytes_up.saturating_add(up);
            if let Some((dom, src)) = dns_domain {
                let clean = dom.trim().trim_end_matches('.').to_ascii_lowercase();
                if !clean.is_empty() {
                    conn.domain = Some(clean.clone());
                    conn.domain_source = Some(src);
                    let dom_entry = self
                        .pending
                        .app_domains
                        .entry(AppDomainKey {
                            exe_path: app.exe_path.clone(),
                            day_ts,
                            domain: clean,
                        })
                        .or_insert(AppDomainTotals {
                            domain_source: src,
                            first_seen: ts,
                            last_seen: ts,
                            bytes_down: 0,
                            bytes_up: 0,
                        });
                    dom_entry.first_seen = dom_entry.first_seen.min(ts);
                    dom_entry.last_seen = dom_entry.last_seen.max(ts);
                    dom_entry.bytes_down = dom_entry.bytes_down.saturating_add(down);
                    dom_entry.bytes_up = dom_entry.bytes_up.saturating_add(up);
                }
            }
        }

        (app.exe_path, app.name)
    }

    pub fn take_batch(&mut self) -> FlushBatch {
        let mut batch = std::mem::take(&mut self.pending);
        for (exe_path, app) in &mut batch.apps {
            if app.sha256.is_none() {
                app.sha256 = self.identifier.cached_sha256(exe_path);
            }
        }
        batch
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capture::Protocol;
    use crate::storage::Database;
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn stores_remote_endpoint_for_both_receive_and_send() {
        let mut batcher = EventBatcher::new(AppIdentifier::new());
        let lan = Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 22)));
        let nasa = Some(IpAddr::V4(Ipv4Addr::new(198, 118, 240, 10)));

        let (dl_la, dl_lp, dl_ra, dl_rp) =
            (lan, Some(12116), nasa, Some(443));
        let recv_event = CaptureEvent {
            pid: std::process::id(),
            direction: Direction::Download,
            bytes: 1_000_000,
            proto: Protocol::Tcp,
            local_addr: dl_la,
            local_port: dl_lp,
            remote_addr: dl_ra,
            remote_port: dl_rp,
            timestamp: 1_796_900_000,
        };

        let (ul_la, ul_lp, ul_ra, ul_rp) =
            (lan, Some(12116), nasa, Some(443));
        let send_event = CaptureEvent {
            pid: std::process::id(),
            direction: Direction::Upload,
            bytes: 2_500,
            proto: Protocol::Tcp,
            local_addr: ul_la,
            local_port: ul_lp,
            remote_addr: ul_ra,
            remote_port: ul_rp,
            timestamp: 1_796_900_001,
        };

        batcher.record(&recv_event, 0);
        batcher.record(&send_event, 0);

        let mut db = Database::open_in_memory().unwrap();
        let batch = batcher.take_batch();
        db.flush_batch(&batch, 500).unwrap();

        let conns = db.read_connections(1, None, 100).unwrap();
        assert_eq!(conns.len(), 2);
        for c in &conns {
            assert_eq!(c.remote_addr, "198.118.240.10");
            assert_eq!(c.remote_port, 443);
        }
    }
}
