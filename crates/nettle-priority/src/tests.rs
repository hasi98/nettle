// SPDX-License-Identifier: GPL-3.0-or-later
use super::*;

const MB: u64 = 1_000_000;
/// 10 MB/s down and 2 MB/s up.
const LINE: Both = Both { down: 10 * MB, up: 2 * MB };
const STEP: u64 = 50;

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

/// A line that programs share. What Low may use changes a measurement after it was decided, as the
/// packets that wait in the limiter still go at the old speed.
struct Sim {
    controller: Controller,
    now: u64,
    tick: u64,
    /// What the other programs want, and what they get: a download needs a moment to speed up.
    wanted: Both,
    others: Both,
    high: u64,
    low: Both,
    limit: Option<Both>,
    next_limit: Option<Both>,
    sample: Sample,
    noise: u64,
}

impl Sim {
    fn new(tick: u64) -> Self {
        Self {
            controller: Controller::default(),
            now: 0,
            tick,
            wanted: Both::default(),
            others: Both::default(),
            high: 0,
            low: Both::default(),
            limit: None,
            next_limit: None,
            sample: Sample::default(),
            noise: 7,
        }
    }

    /// 0 to 99, the same in each run.
    fn random(&mut self) -> u64 {
        self.noise = self.noise.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        (self.noise >> 33) % 100
    }

    /// Runs for a time and gives what Low could use at each measurement. Low always wants all.
    fn run(&mut self, time: u64) -> Vec<Both> {
        let mut seen = Vec::new();
        for _ in 0..time / STEP {
            self.now += STEP;
            let free = LINE.zip(self.low, u64::saturating_sub);
            let goal = self.wanted.zip(free, |want, free| want.min(free.max(want / 10)));
            self.others = self.others.zip(goal, |now, goal| if goal > now { now + (goal - now) / 4 + 1 } else { goal });
            self.low = self.limit.unwrap_or(LINE).zip(LINE.zip(self.others, u64::saturating_sub), u64::min);
            // Bursts of 40 % around the mean.
            let burst = 80 + self.random() * 2 / 5;
            let bytes = |rate: u64| rate * STEP / 1000 * burst / 100;
            self.sample.others.down += bytes(self.others.down);
            self.sample.others.up += bytes(self.others.up);
            self.sample.high += bytes(self.high);
            if self.now.is_multiple_of(self.tick) {
                let sample = std::mem::take(&mut self.sample);
                self.limit = self.next_limit;
                let output = self.controller.tick(ms(self.now), room(LINE, None, None), Some(sample));
                self.next_limit = output.low;
                seen.extend(output.low);
            }
        }
        seen
    }
}

const ROOM: Both = Both { down: 9 * MB, up: 1_800_000 };

#[test]
fn the_room_is_the_lower_of_both() {
    assert_eq!(room(LINE, None, None), ROOM);
    assert_eq!(room(LINE, Some(MB), Some(50 * MB)), Both { down: MB, up: ROOM.up });
    assert_eq!(room(Both { down: u64::MAX, up: 0 }, None, None).up, 0);
}

#[test]
fn low_gets_everything_when_nothing_competes() {
    assert_eq!(Sim::new(250).run(5000).last(), Some(&ROOM));
}

#[test]
fn low_gives_way_within_a_second_when_a_call_starts() {
    for tick in [250, 1000] {
        let mut sim = Sim::new(tick);
        sim.run(5000);
        // A call needs little, but short queues.
        (sim.wanted, sim.high) = (Both { down: 300_000, up: 300_000 }, 600_000);
        let seen = sim.run(1000);
        let last = seen.last().unwrap();
        assert!(last.down <= ROOM.down / 2 && last.up <= ROOM.up / 2, "{tick} {seen:?}");
        // After the call it stays so for 10 seconds, and then comes back slowly.
        (sim.wanted, sim.high) = (Both::default(), 0);
        let seen = sim.run(9000);
        assert!(seen.iter().all(|low| low.down <= ROOM.down / 2), "{tick} {seen:?}");
        let mut seen = sim.run(8000);
        assert_eq!(seen.last(), Some(&ROOM), "{tick}");
        seen.retain(|low| low.down < ROOM.down);
        for two in seen.windows(2) {
            assert!(two[1].down - two[0].down <= ROOM.down / 5 * tick / 1000 + 1, "{tick} {two:?}");
        }
    }
}

#[test]
fn a_download_of_another_program_gets_the_line_and_low_does_not_starve() {
    let mut sim = Sim::new(250);
    sim.run(5000);
    sim.wanted = Both { down: 50 * MB, up: 0 };
    let seen = sim.run(8000);
    assert!(sim.others.down > ROOM.down * 9 / 10, "{:?} {seen:?}", sim.others);
    let seen = sim.run(20_000);
    let floor = ROOM.down / 20;
    assert!(seen.iter().all(|low| low.down >= floor && low.down <= ROOM.down / 5), "{seen:?}");
    // The other direction is free.
    assert!(seen.iter().all(|low| low.up == ROOM.up));
}

#[test]
fn a_steady_neighbour_does_not_make_it_swing() {
    let mut sim = Sim::new(250);
    sim.wanted = Both { down: 4 * MB, up: 0 };
    sim.run(10_000);
    let seen: Vec<u64> = sim.run(60_000).iter().map(|low| low.down).collect();
    let (low, high) = (seen.iter().min().unwrap(), seen.iter().max().unwrap());
    let fair = ROOM.down - 4 * MB;
    assert!(*low >= fair * 8 / 10 && *high <= fair * 11 / 10, "{low} to {high}, fair is {fair}");
}

#[test]
fn the_limit_ends_when_the_measurements_stop() {
    let mut sim = Sim::new(250);
    sim.wanted = Both { down: 4 * MB, up: 0 };
    sim.high = MB;
    sim.run(5000);
    let mut at = |after: u64, sample| sim.controller.tick(ms(5000 + after), ROOM, sample);
    assert!(at(2900, None).low.is_some());
    assert_eq!(at(3000, None), Output::default());
    // What was counted meanwhile says nothing about now, so the first one only starts again.
    let busy = Some(Sample { others: Both { down: 100 * MB, up: 0 }, high: 0 });
    assert_eq!(at(3250, busy).low, None);
    assert_eq!(at(3500, Some(Sample::default())).low, Some(ROOM));
    // The same after a pause, such as sleep.
    assert_eq!(at(60_000, busy).low, None);
}

#[test]
fn a_sign_of_life_is_not_use() {
    let mut controller = Controller::default();
    let mut high = |at, high| controller.tick(ms(at), ROOM, Some(Sample { high, ..Default::default() })).high_active;
    assert!(!high(0, 0) && !high(250, 100) && !high(500, 0));
    assert!(high(750, 5000) && high(1000, 0));
}

#[test]
fn odd_values_do_no_harm() {
    let huge = Both { down: u64::MAX, up: u64::MAX };
    let mut controller = Controller::default();
    for (at, room) in [(0, huge), (0, huge), (1, huge), (2, Both::default()), (1, huge), (2_000, huge), (9_000_000, huge), (9_000_001, huge)] {
        let sample = Sample { others: huge, high: u64::MAX };
        for sample in [None, Some(sample), Some(Sample::default())] {
            let low = controller.tick(ms(at), room, sample).low;
            assert!(low.is_none_or(|low| low.down >= MIN_RATE && low.up >= MIN_RATE));
        }
    }
}
