// SPDX-License-Identifier: GPL-3.0-or-later

//! Bounded 60-minute (3600-second) in-memory ring buffer for live 1-second traffic rates.

use std::collections::{HashMap, VecDeque};

use serde::Serialize;

pub const RING_BUFFER_CAPACITY_SECS: usize = 3600;

#[derive(Debug, Clone, Serialize)]
pub struct AppRate {
    pub exe_path: String,
    pub name: String,
    pub down_bps: u64,
    pub up_bps: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct LiveTick {
    pub ts: i64,
    pub total_down_bps: u64,
    pub total_up_bps: u64,
    pub dropped_events: u64,
    pub apps: Vec<AppRate>,
}

#[derive(Debug, Clone)]
struct SecondBucket {
    ts: i64,
    total_down: u64,
    total_up: u64,
    apps: HashMap<String, (String, u64, u64)>,
}

impl SecondBucket {
    fn new(ts: i64) -> Self {
        Self {
            ts,
            total_down: 0,
            total_up: 0,
            apps: HashMap::new(),
        }
    }
}

#[derive(Debug)]
pub struct LiveRingBuffer {
    capacity: usize,
    buckets: VecDeque<SecondBucket>,
}

impl LiveRingBuffer {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            buckets: VecDeque::with_capacity(capacity.min(RING_BUFFER_CAPACITY_SECS)),
        }
    }

    pub fn record(&mut self, ts: i64, exe_path: &str, name: &str, down_bytes: u64, up_bytes: u64) {
        let bucket = match self.buckets.back_mut() {
            Some(last) if last.ts == ts => last,
            Some(last) if ts < last.ts => {
                // Out-of-order within buffer: find matching bucket or ignore if older than window.
                if let Some(existing) = self.buckets.iter_mut().find(|b| b.ts == ts) {
                    existing
                } else {
                    return;
                }
            }
            _ => {
                if self.buckets.len() >= self.capacity {
                    self.buckets.pop_front();
                }
                self.buckets.push_back(SecondBucket::new(ts));
                self.buckets.back_mut().expect("just pushed")
            }
        };

        bucket.total_down = bucket.total_down.saturating_add(down_bytes);
        bucket.total_up = bucket.total_up.saturating_add(up_bytes);

        let entry = bucket
            .apps
            .entry(exe_path.to_string())
            .or_insert_with(|| (name.to_string(), 0, 0));
        entry.0 = name.to_string();
        entry.1 = entry.1.saturating_add(down_bytes);
        entry.2 = entry.2.saturating_add(up_bytes);
    }

    /// Returns a snapshot for `ts` (typically `now - 1` or latest complete second).
    pub fn snapshot_second(&self, ts: i64, dropped_events: u64) -> LiveTick {
        let Some(bucket) = self.buckets.iter().rev().find(|b| b.ts == ts) else {
            return LiveTick {
                ts,
                total_down_bps: 0,
                total_up_bps: 0,
                dropped_events,
                apps: Vec::new(),
            };
        };

        let mut apps: Vec<AppRate> = bucket
            .apps
            .iter()
            .map(|(exe_path, (name, down, up))| AppRate {
                exe_path: exe_path.clone(),
                name: name.clone(),
                down_bps: *down,
                up_bps: *up,
            })
            .collect();

        apps.sort_by(|a, b| {
            (b.down_bps + b.up_bps)
                .cmp(&(a.down_bps + a.up_bps))
                .then_with(|| a.name.cmp(&b.name))
        });

        LiveTick {
            ts,
            total_down_bps: bucket.total_down,
            total_up_bps: bucket.total_up,
            dropped_events,
            apps,
        }
    }

    pub fn len(&self) -> usize {
        self.buckets.len()
    }

    pub fn is_empty(&self) -> bool {
        self.buckets.is_empty()
    }
}

impl Default for LiveRingBuffer {
    fn default() -> Self {
        Self::new(RING_BUFFER_CAPACITY_SECS)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_buffer_is_bounded_and_returns_correct_rates() {
        let mut rb = LiveRingBuffer::new(3);
        rb.record(10, "a.exe", "App A", 100, 50);
        rb.record(10, "b.exe", "App B", 300, 100);
        rb.record(11, "a.exe", "App A", 200, 0);
        rb.record(12, "a.exe", "App A", 400, 0);
        rb.record(13, "a.exe", "App A", 500, 0);

        // Capacity is 3 -> ts=10 must have been evicted.
        assert_eq!(rb.len(), 3);
        let evicted = rb.snapshot_second(10, 0);
        assert_eq!(evicted.total_down_bps, 0);

        let snap = rb.snapshot_second(13, 2);
        assert_eq!(snap.total_down_bps, 500);
        assert_eq!(snap.total_up_bps, 0);
        assert_eq!(snap.dropped_events, 2);
        assert_eq!(snap.apps.len(), 1);
        assert_eq!(snap.apps[0].name, "App A");
    }
}
