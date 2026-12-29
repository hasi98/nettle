// SPDX-License-Identifier: GPL-3.0-or-later
//! Speed priorities: how much the Low programs may use together, from what the others use now.
//! Pure logic without I/O or a clock. The Windows and Linux copies are identical.
//!
//! Call `Controller::tick` about 4 times a second, and at least once a second.

use std::collections::VecDeque;
use std::time::Duration;

/// Low programs never get less than this, or 5 % of the room if that is more.
pub const MIN_RATE: u64 = 64 * 1024;
/// Without a measurement for this long, nothing is limited.
pub const PATIENCE: Duration = Duration::from_secs(3);
/// How long a High program counts as active after it used the internet.
pub const HIGH_STAYS: Duration = Duration::from_secs(10);
/// Use is averaged over this time, because one short measurement says little.
const WINDOW: Duration = Duration::from_millis(500);
/// Bytes per second from which a High program is in use. A sign of life now and then is less.
const HIGH_USE: u64 = 1024;

/// One value for each direction.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Both {
    pub down: u64,
    pub up: u64,
}

impl Both {
    fn zip(self, other: Self, f: impl Fn(u64, u64) -> u64) -> Self {
        Self { down: f(self.down, other.down), up: f(self.up, other.up) }
    }
}

/// Bytes since the last sample, without local traffic, and without counting a VPN twice.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Sample {
    /// Of all programs that are not Low, High ones included.
    pub others: Both,
    /// Of High programs, both directions together.
    pub high: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Output {
    /// What the Low programs may use together, in bytes per second. None: no limit.
    pub low: Option<Both>,
    pub high_active: bool,
}

/// What may be used without filling the queue of the router: 90 % of the entered speed of the
/// connection, or the limit of the whole computer if that is lower. Bytes per second.
pub fn room(entered: Both, computer_down: Option<u64>, computer_up: Option<u64>) -> Both {
    let one = |entered: u64, computer: Option<u64>| {
        (entered / 10 * 9 + entered % 10 * 9 / 10).min(computer.unwrap_or(u64::MAX))
    };
    Both { down: one(entered.down, computer_down), up: one(entered.up, computer_up) }
}

#[derive(Debug, Default)]
pub struct Controller {
    /// When the last sample came.
    last: Option<Duration>,
    /// The newest samples and the time each one covers.
    window: VecDeque<(Duration, Sample)>,
    high_until: Option<Duration>,
    low: Option<Both>,
}

impl Controller {
    /// `now` is the time since any fixed moment. `sample` is None if measuring failed. The next
    /// sample then covers the time since the last one that worked.
    ///
    /// The first sample only starts the measurement, so there is no limit yet.
    pub fn tick(&mut self, now: Duration, room: Both, sample: Option<Sample>) -> Output {
        let passed = self.last.map(|last| now.saturating_sub(last));
        if passed.is_some_and(|passed| passed >= PATIENCE) {
            *self = Self::default();
        }
        if let Some(sample) = sample {
            match passed.filter(|_| self.last.is_some()) {
                Some(span) if !span.is_zero() => self.measure(now, span, room, sample),
                _ => self.last = Some(now),
            }
        }
        Output {
            low: self.low,
            high_active: self.high_until.is_some_and(|until| now < until),
        }
    }

    fn measure(&mut self, now: Duration, span: Duration, room: Both, sample: Sample) {
        self.last = Some(now);
        self.window.push_back((span, sample));
        let mut time: Duration = self.window.iter().map(|(span, _)| *span).sum();
        while let Some((oldest, _)) = self.window.front().filter(|(span, _)| time - *span >= WINDOW) {
            time -= *oldest;
            self.window.pop_front();
        }
        let rate = |bytes: &dyn Fn(&Sample) -> u64| {
            let bytes: u128 = self.window.iter().map(|(_, s)| u128::from(bytes(s))).sum();
            u64::try_from(bytes * 1000 / time.as_millis().max(1)).unwrap_or(u64::MAX)
        };
        let others = Both { down: rate(&|s| s.others.down), up: rate(&|s| s.others.up) };
        if rate(&|s| s.high) >= HIGH_USE {
            self.high_until = Some(now + HIGH_STAYS);
        }
        let high = self.high_until.is_some_and(|until| now < until);
        let target = room.zip(others, |room, others| {
            let left = room.saturating_sub(others).min(if high { room / 2 } else { room });
            left.max(room / 20).max(MIN_RATE)
        });
        // Down at once, up by a fifth of the room each second, so that it does not swing.
        let step = |room: u64| u128::from(room / 5) * span.as_millis() / 1000;
        self.low = Some(match self.low {
            None => target,
            Some(old) => {
                let highest = old.zip(room, |old, room| {
                    old.saturating_add(u64::try_from(step(room)).unwrap_or(u64::MAX).max(1))
                });
                target.zip(highest, u64::min)
            }
        });
    }
}

#[cfg(test)]
mod tests;
