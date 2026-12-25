// SPDX-License-Identifier: GPL-3.0-or-later

//! The speeds of the last five minutes, so that a graph is full as soon as somebody opens it.

use std::collections::VecDeque;
use std::sync::Arc;

use nettle_core::ring_buffer::LiveTick;
use serde_json::{json, Value};

const KEPT_SECS: i64 = 300;
/// Size of the answer. Nettle on another computer refuses more than 4 MB.
const MAX_BYTES: usize = 3 * 1024 * 1024;

struct Kept {
    tick: Arc<LiveTick>,
    bytes: usize,
}

/// Oldest first, never empty, and never two for the same second.
pub struct Recent {
    ticks: VecDeque<Kept>,
    bytes: usize,
}

impl Recent {
    pub fn new(first: LiveTick) -> Self {
        let mut recent = Self { ticks: VecDeque::new(), bytes: 0 };
        recent.push(first);
        recent
    }

    pub fn push(&mut self, tick: LiveTick) {
        // Only after the clock was set back.
        while self.ticks.back().is_some_and(|kept| kept.tick.ts >= tick.ts) {
            self.bytes -= self.ticks.pop_back().map_or(0, |kept| kept.bytes);
        }
        let too_old = tick.ts - KEPT_SECS;
        let bytes = serde_json::to_string(&tick).map_or(0, |text| text.len());
        self.bytes += bytes;
        self.ticks.push_back(Kept { tick: Arc::new(tick), bytes });
        while self.ticks.len() > 1 && (self.bytes > MAX_BYTES || self.ticks[0].tick.ts <= too_old) {
            self.bytes -= self.ticks.pop_front().map_or(0, |kept| kept.bytes);
        }
    }

    pub fn latest(&self) -> Arc<LiveTick> {
        Arc::clone(&self.ticks.back().expect("never empty").tick)
    }

    /// For `answer`, which takes longer and does not need the lock.
    pub fn all(&self) -> Vec<Arc<LiveTick>> {
        self.ticks.iter().map(|kept| Arc::clone(&kept.tick)).collect()
    }
}

/// The `recent` answer.
pub fn answer(ticks: &[Arc<LiveTick>]) -> Value {
    json!({ "ticks": ticks.iter().map(|tick| json!(**tick)).collect::<Vec<_>>() })
}

#[cfg(test)]
mod tests {
    use super::*;
    use nettle_core::ring_buffer::AppRate;

    fn tick(ts: i64, path: &str) -> LiveTick {
        let app = AppRate { exe_path: path.into(), name: "app".into(), down_bps: 1, up_bps: 2 };
        LiveTick { ts, total_down_bps: 1, total_up_bps: 2, dropped_events: 0, apps: vec![app] }
    }

    fn seconds(recent: &Recent) -> Vec<i64> {
        recent.all().iter().map(|t| t.ts).collect()
    }

    #[test]
    fn keeps_five_minutes_in_order() {
        let mut recent = Recent::new(tick(1000, "/a"));
        for ts in 1001..=1400 {
            recent.push(tick(ts, "/a"));
        }
        assert_eq!(seconds(&recent), (1101..=1400).collect::<Vec<_>>());
        // The same form as the `live` answer.
        assert_eq!(answer(&recent.all())["ticks"][299], json!(*recent.latest()));
        // After the computer slept.
        recent.push(tick(9000, "/a"));
        assert_eq!(seconds(&recent), [9000]);
    }

    #[test]
    fn a_clock_that_is_set_back_does_not_mix_the_order() {
        let mut recent = Recent::new(tick(1000, "/a"));
        recent.push(tick(1001, "/a"));
        recent.push(tick(1002, "/a"));
        recent.push(tick(1001, "/b"));
        assert_eq!(seconds(&recent), [1000, 1001]);
        assert_eq!(recent.latest().apps[0].exe_path, "/b");
        recent.push(tick(5, "/a"));
        assert_eq!(seconds(&recent), [5]);
        assert_eq!(recent.bytes, recent.ticks[0].bytes);
    }

    #[test]
    fn many_apps_with_long_paths_do_not_fill_the_memory() {
        let long = "x".repeat(MAX_BYTES / 100);
        let mut recent = Recent::new(tick(1, &long));
        for ts in 2..=250 {
            recent.push(tick(ts, &long));
        }
        assert!(recent.bytes <= MAX_BYTES && recent.ticks.len() > 90);
        assert_eq!(recent.latest().ts, 250);
        recent.push(tick(251, &"x".repeat(2 * MAX_BYTES)));
        assert_eq!(seconds(&recent), [251]);
    }
}
