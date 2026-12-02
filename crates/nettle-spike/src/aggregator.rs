// SPDX-License-Identifier: GPL-3.0-or-later

use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Download,
    Upload,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetworkEvent {
    pub pid: u32,
    /// Optional OS process creation timestamp (e.g. FILETIME as u64) used to detect PID reuse.
    pub start_time: Option<u64>,
    pub direction: Direction,
    pub bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessTraffic {
    pub pid: u32,
    pub start_time: Option<u64>,
    pub total_rx_bytes: u64,
    pub total_tx_bytes: u64,
    pub interval_rx_bytes: u64,
    pub interval_tx_bytes: u64,
}

#[derive(Debug, Default)]
pub struct TrafficAggregator {
    processes: HashMap<u32, ProcessTraffic>,
}

impl TrafficAggregator {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record_event(&mut self, event: NetworkEvent) {
        let entry = self.processes.entry(event.pid).or_insert(ProcessTraffic {
            pid: event.pid,
            start_time: event.start_time,
            total_rx_bytes: 0,
            total_tx_bytes: 0,
            interval_rx_bytes: 0,
            interval_tx_bytes: 0,
        });

        // If both timestamps are known and differ, the OS reused this PID for a new process.
        // Reset counters so the new process does not inherit the previous process's totals.
        if let (Some(prev), Some(curr)) = (entry.start_time, event.start_time) {
            if prev != curr {
                entry.start_time = Some(curr);
                entry.total_rx_bytes = 0;
                entry.total_tx_bytes = 0;
                entry.interval_rx_bytes = 0;
                entry.interval_tx_bytes = 0;
            }
        } else if entry.start_time.is_none() && event.start_time.is_some() {
            entry.start_time = event.start_time;
        }

        match event.direction {
            Direction::Download => {
                entry.total_rx_bytes = entry.total_rx_bytes.saturating_add(event.bytes);
                entry.interval_rx_bytes = entry.interval_rx_bytes.saturating_add(event.bytes);
            }
            Direction::Upload => {
                entry.total_tx_bytes = entry.total_tx_bytes.saturating_add(event.bytes);
                entry.interval_tx_bytes = entry.interval_tx_bytes.saturating_add(event.bytes);
            }
        }
    }

    #[cfg(test)]
    pub fn record_events(&mut self, events: impl IntoIterator<Item = NetworkEvent>) {
        for event in events {
            self.record_event(event);
        }
    }

    /// Returns the top `top_n` processes ordered by current interval throughput,
    /// then cumulative total bytes, then PID ascending. Resets interval counters.
    pub fn snapshot_and_reset_interval(&mut self, top_n: usize) -> Vec<ProcessTraffic> {
        let mut rows: Vec<ProcessTraffic> = self.processes.values().copied().collect();

        for stats in self.processes.values_mut() {
            stats.interval_rx_bytes = 0;
            stats.interval_tx_bytes = 0;
        }

        rows.sort_by(|a, b| {
            let a_rate = a.interval_rx_bytes.saturating_add(a.interval_tx_bytes);
            let b_rate = b.interval_rx_bytes.saturating_add(b.interval_tx_bytes);
            let a_total = a.total_rx_bytes.saturating_add(a.total_tx_bytes);
            let b_total = b.total_rx_bytes.saturating_add(b.total_tx_bytes);

            b_rate
                .cmp(&a_rate)
                .then_with(|| b_total.cmp(&a_total))
                .then_with(|| a.pid.cmp(&b.pid))
        });

        rows.truncate(top_n);
        rows
    }
}

pub fn bytes_to_kbps(bytes: u64, elapsed_secs: f64) -> f64 {
    if elapsed_secs <= 0.0 {
        return 0.0;
    }
    (bytes as f64 / 1024.0) / elapsed_secs
}

pub fn bytes_to_mb(bytes: u64) -> f64 {
    bytes as f64 / (1024.0 * 1024.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aggregates_multiple_pids_and_sorts_top_n() {
        let mut agg = TrafficAggregator::new();
        agg.record_events([
            NetworkEvent {
                pid: 100,
                start_time: Some(1),
                direction: Direction::Download,
                bytes: 2048,
            },
            NetworkEvent {
                pid: 100,
                start_time: Some(1),
                direction: Direction::Upload,
                bytes: 1024,
            },
            NetworkEvent {
                pid: 200,
                start_time: Some(2),
                direction: Direction::Download,
                bytes: 8192,
            },
            NetworkEvent {
                pid: 300,
                start_time: Some(3),
                direction: Direction::Upload,
                bytes: 512,
            },
        ]);

        let top = agg.snapshot_and_reset_interval(2);
        assert_eq!(top.len(), 2);
        assert_eq!(top[0].pid, 200);
        assert_eq!(top[0].interval_rx_bytes, 8192);
        assert_eq!(top[0].total_rx_bytes, 8192);

        assert_eq!(top[1].pid, 100);
        assert_eq!(top[1].interval_rx_bytes, 2048);
        assert_eq!(top[1].interval_tx_bytes, 1024);
        assert_eq!(top[1].total_rx_bytes, 2048);
        assert_eq!(top[1].total_tx_bytes, 1024);

        // Next interval with no new events should have 0 interval bytes but preserve totals.
        let top_next = agg.snapshot_and_reset_interval(10);
        assert_eq!(top_next.len(), 3);
        assert_eq!(top_next[0].pid, 200);
        assert_eq!(top_next[0].interval_rx_bytes, 0);
        assert_eq!(top_next[0].total_rx_bytes, 8192);
    }

    #[test]
    fn handles_pid_reuse_by_resetting_counters() {
        let mut agg = TrafficAggregator::new();
        agg.record_event(NetworkEvent {
            pid: 4242,
            start_time: Some(1000),
            direction: Direction::Download,
            bytes: 50_000,
        });
        agg.record_event(NetworkEvent {
            pid: 4242,
            start_time: Some(1000),
            direction: Direction::Upload,
            bytes: 10_000,
        });

        // Same PID, different start_time -> OS reused PID 4242.
        agg.record_event(NetworkEvent {
            pid: 4242,
            start_time: Some(2000),
            direction: Direction::Download,
            bytes: 1_500,
        });

        let snap = agg.snapshot_and_reset_interval(10);
        assert_eq!(snap.len(), 1);
        assert_eq!(snap[0].pid, 4242);
        assert_eq!(snap[0].start_time, Some(2000));
        assert_eq!(snap[0].total_rx_bytes, 1_500);
        assert_eq!(snap[0].total_tx_bytes, 0);
        assert_eq!(snap[0].interval_rx_bytes, 1_500);
        assert_eq!(snap[0].interval_tx_bytes, 0);
    }

    #[test]
    fn handles_zero_traffic() {
        let mut agg = TrafficAggregator::new();
        assert!(agg.snapshot_and_reset_interval(10).is_empty());

        agg.record_event(NetworkEvent {
            pid: 555,
            start_time: None,
            direction: Direction::Download,
            bytes: 0,
        });

        let snap = agg.snapshot_and_reset_interval(10);
        assert_eq!(snap.len(), 1);
        assert_eq!(snap[0].total_rx_bytes, 0);
        assert_eq!(snap[0].total_tx_bytes, 0);
        assert_eq!(bytes_to_kbps(snap[0].interval_rx_bytes, 1.0), 0.0);
        assert_eq!(bytes_to_mb(snap[0].total_rx_bytes), 0.0);
    }

    #[test]
    fn handles_large_byte_counts_without_overflow() {
        let mut agg = TrafficAggregator::new();
        let five_gib: u64 = 5 * 1024 * 1024 * 1024;
        let three_gib: u64 = 3 * 1024 * 1024 * 1024;

        agg.record_events([
            NetworkEvent {
                pid: 999,
                start_time: Some(42),
                direction: Direction::Download,
                bytes: five_gib,
            },
            NetworkEvent {
                pid: 999,
                start_time: Some(42),
                direction: Direction::Download,
                bytes: three_gib,
            },
        ]);

        let snap = agg.snapshot_and_reset_interval(10);
        assert_eq!(snap.len(), 1);
        assert_eq!(snap[0].total_rx_bytes, five_gib + three_gib);
        assert!((bytes_to_mb(snap[0].total_rx_bytes) - 8192.0).abs() < 1e-6);
    }
}
