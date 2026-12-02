// SPDX-License-Identifier: GPL-3.0-or-later

//! In-memory event batcher that aggregates capture events before flushing to SQLite.

use crate::app_id::AppIdentifier;
use crate::capture::{CaptureEvent, Direction};
use crate::storage::{
    local_midnight_utc, normalize_ip, AppBatchEntry, AppDomainKey, AppDomainTotals,
    ConnectionKey, ConnectionTotals, FlushBatch,
};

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
            let dir_str = match event.direction {
                Direction::Download => "in",
                Direction::Upload => "out",
            };
            let key = ConnectionKey {
                exe_path: app.exe_path.clone(),
                day_ts,
                direction: dir_str,
                proto: event.proto.as_str(),
                remote_addr: norm_addr,
                remote_port: event.remote_port.unwrap_or(0),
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
