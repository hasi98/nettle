// SPDX-License-Identifier: GPL-3.0-or-later
//! Automatic rules: when a schedule or a data allowance applies, and which limit wins.
//! Pure logic without I/O or a clock. The Windows and Linux copies are identical.

use serde::{Deserialize, Deserializer, Serialize};
use std::collections::BTreeMap;

pub const MIN_RATE: u64 = 64 * 1024;
pub const MAX_RATE: u64 = 1024 * 1024 * 1024;
pub const MAX_RULES: usize = 64;
pub const MAX_APPS: usize = 32;
pub const MAX_SITES: usize = 100;
const MAX_NAME: usize = 60;
const MAX_ALLOWANCE: u64 = 1 << 50;
const DAY: i64 = 86_400;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoRule {
    /// 0 or null in a request: a new rule.
    #[serde(default, deserialize_with = "null_is_zero")]
    pub id: i64,
    #[serde(default)]
    pub name: String,
    #[serde(default = "yes")]
    pub enabled: bool,
    pub target: Target,
    pub when: When,
    pub then: Then,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Target {
    Computer,
    /// Full program paths.
    Apps {
        apps: Vec<String>,
    },
    /// Names such as `example.com`, which include their subdomains. Turn what a user typed into
    /// this form before `validate`.
    Websites {
        sites: Vec<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum When {
    /// 1 = Monday to 7 = Sunday, times as "HH:MM".
    Schedule {
        days: Vec<u8>,
        from: String,
        to: String,
    },
    /// `reset_day`: 1 to 7 for a week, 1 to 31 for a month, ignored for a day.
    Allowance {
        bytes: u64,
        period: Period,
        #[serde(default = "first")]
        reset_day: u8,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Period {
    Day,
    Week,
    Month,
}

/// Rates are bytes per second.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Then {
    Block,
    Limit { down: Option<u64>, up: Option<u64> },
}

fn null_is_zero<'de, D: Deserializer<'de>>(d: D) -> Result<i64, D::Error> {
    Ok(Option::deserialize(d)?.unwrap_or(0))
}
fn yes() -> bool {
    true
}
fn first() -> u8 {
    1
}

impl AutoRule {
    /// The error is a message for people.
    pub fn validate(&self) -> Result<(), String> {
        if self.name.chars().count() > MAX_NAME {
            return Err(format!("The name can have at most {MAX_NAME} characters."));
        }
        if self.name.chars().any(char::is_control) {
            return Err("The name must be one line of text.".into());
        }
        if let Target::Apps { apps } = &self.target {
            if apps.is_empty() {
                return Err("Choose at least one app.".into());
            }
            if apps.len() > MAX_APPS {
                return Err(format!("A rule can have at most {MAX_APPS} apps."));
            }
            if apps.iter().any(|a| a.trim().is_empty() || a.contains('\0')) {
                return Err("An app of this rule has no valid path.".into());
            }
        }
        if let Target::Websites { sites } = &self.target {
            if sites.is_empty() {
                return Err("Enter at least one website.".into());
            }
            if sites.len() > MAX_SITES {
                return Err(format!("A rule can have at most {MAX_SITES} websites."));
            }
            if let Some(bad) = sites.iter().find(|s| !is_site(s)) {
                let bad: String = bad.chars().filter(|c| !c.is_control()).take(60).collect();
                return Err(format!(
                    "\"{bad}\" is not the name of a website, such as example.com."
                ));
            }
            if !matches!(self.when, When::Schedule { .. }) {
                return Err("Websites can only be blocked on a schedule.".into());
            }
            if self.then != Then::Block {
                return Err("Websites can only be blocked, not slowed down.".into());
            }
        }
        match &self.when {
            When::Schedule { days, from, to } => {
                validate_schedule(days, from, to)?;
            }
            When::Allowance {
                bytes,
                period,
                reset_day,
            } => {
                if *bytes == 0 || *bytes > MAX_ALLOWANCE {
                    return Err("Enter an amount of data above 0 and up to 1024 TB.".into());
                }
                match period {
                    Period::Week if !(1..=7).contains(reset_day) => {
                        return Err("A week starts on day 1 (Monday) to 7 (Sunday).".into());
                    }
                    Period::Month if !(1..=31).contains(reset_day) => {
                        return Err("A month starts on day 1 to 31.".into());
                    }
                    _ => {}
                }
            }
        }
        match &self.then {
            Then::Block if self.target == Target::Computer => {
                Err("The whole computer can only be slowed down, not blocked.".into())
            }
            Then::Limit {
                down: None,
                up: None,
            } => Err("Enter a download or an upload speed.".into()),
            Then::Limit { down, up }
                if [down, up]
                    .into_iter()
                    .flatten()
                    .any(|r| !(MIN_RATE..=MAX_RATE).contains(r)) =>
            {
                Err("Speeds go from 64 KiB/s to 1 GiB/s.".into())
            }
            _ => Ok(()),
        }
    }
}

/// A plain name in lower case: no address, port or path, and not one label or an IP address.
fn is_site(name: &str) -> bool {
    name.len() <= 253
        && name.contains('.')
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && label
                    .bytes()
                    .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_'))
        })
        && !name
            .rsplit('.')
            .next()
            .is_some_and(|last| last.bytes().all(|b| b.is_ascii_digit()))
}

/// Shared by automatic rules and Work mode.
pub fn validate_schedule(days: &[u8], from: &str, to: &str) -> Result<(), String> {
    if days.is_empty() {
        return Err("Choose at least one day.".into());
    }
    if days.iter().any(|d| !(1..=7).contains(d)) {
        return Err("Days go from 1 (Monday) to 7 (Sunday).".into());
    }
    if seconds(from).is_none() || seconds(to).is_none() {
        return Err("Enter the times as hours and minutes, such as 22:00.".into());
    }
    Ok(())
}

/// "HH:MM" as seconds since midnight.
fn seconds(text: &str) -> Option<i64> {
    let b = text.as_bytes();
    if b.len() != 5 || b[2] != b':' || [0, 1, 3, 4].iter().any(|&i| !b[i].is_ascii_digit()) {
        return None;
    }
    let two = |i: usize| i64::from(b[i] - b'0') * 10 + i64::from(b[i + 1] - b'0');
    let (h, m) = (two(0), two(3));
    (h < 24 && m < 60).then_some(h * 3600 + m * 60)
}

/// Keeps the arithmetic below far away from an overflow.
fn sane(local: i64) -> i64 {
    local.clamp(-100_000_000_000, 100_000_000_000)
}

/// 1 = Monday to 7 = Sunday. 1 January 1970 was a Thursday.
fn weekday(day: i64) -> u8 {
    ((day + 3).rem_euclid(7) + 1) as u8
}

/// `local` is seconds since 1970 of the wall clock. Always false for an allowance.
pub fn schedule_active(when: &When, local: i64) -> bool {
    let When::Schedule { days, from, to } = when else {
        return false;
    };
    let (Some(from), Some(to)) = (seconds(from), seconds(to)) else {
        return false;
    };
    let local = sane(local);
    let (day, time) = (local.div_euclid(DAY), local.rem_euclid(DAY));
    let on = |day| days.contains(&weekday(day));
    if from == to {
        on(day)
    } else if from < to {
        on(day) && (from..to).contains(&time)
    } else {
        (on(day) && time >= from) || (on(day - 1) && time < to)
    }
}

/// When the schedule next starts or ends, on the wall clock. None if it never does.
pub fn schedule_next_change(when: &When, local: i64) -> Option<i64> {
    let When::Schedule { from, to, .. } = when else {
        return None;
    };
    let (from, to) = (seconds(from)?, seconds(to)?);
    let local = sane(local);
    let now = schedule_active(when, local);
    let mut edges = [0, from, to];
    edges.sort_unstable();
    let today = local.div_euclid(DAY);
    (today..=today + 8)
        .flat_map(|day| edges.map(|edge| day * DAY + edge))
        .find(|&at| at > local && schedule_active(when, at) != now)
}

/// Start and end of the current period, on the wall clock. None for a schedule.
pub fn allowance_period(when: &When, local: i64) -> Option<(i64, i64)> {
    let When::Allowance {
        period, reset_day, ..
    } = when
    else {
        return None;
    };
    let today = sane(local).div_euclid(DAY);
    let (start, end) = match period {
        Period::Day => (today, today + 1),
        Period::Week => {
            let first = i64::from((*reset_day).clamp(1, 7));
            let start = today - (i64::from(weekday(today)) - first).rem_euclid(7);
            (start, start + 7)
        }
        Period::Month => {
            let (year, month) = year_month(today);
            // Months as one number, so that the next and the last one are simple.
            let index = year * 12 + month - 1;
            let start = |index| month_start(index, i64::from((*reset_day).clamp(1, 31)));
            if today >= start(index) {
                (start(index), start(index + 1))
            } else {
                (start(index - 1), start(index))
            }
        }
    };
    Some((start * DAY, end * DAY))
}

/// The day a period starts in this month: `day`, or the last one of a shorter month.
fn month_start(index: i64, day: i64) -> i64 {
    let first = |index: i64| days_from_civil(index.div_euclid(12), index.rem_euclid(12) + 1);
    (first(index) + day - 1).min(first(index + 1) - 1)
}

/// Days since 1970 of the first day of a month (Gregorian calendar).
fn days_from_civil(year: i64, month: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let of_era = year.rem_euclid(400);
    let of_year = (153 * ((month + 9) % 12) + 2) / 5;
    era * 146_097 + of_era * 365 + of_era / 4 - of_era / 100 + of_year - 719_468
}

fn year_month(day: i64) -> (i64, i64) {
    let day = day + 719_468;
    let era = day.div_euclid(146_097);
    let of_era = day.rem_euclid(146_097);
    let year = (of_era - of_era / 1460 + of_era / 36_524 - of_era / 146_096) / 365;
    let of_year = of_era - (365 * year + year / 4 - year / 100);
    let shifted = (5 * of_year + 2) / 153;
    let month = (shifted + 2) % 12 + 1;
    (year + era * 400 + i64::from(month <= 2), month)
}

/// Whose budget a limit uses: that of a manual limit or of an automatic rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Owner {
    Manual(i64),
    Auto(i64),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Rate {
    pub bps: u64,
    pub owner: Owner,
}

/// A manual rule, or an automatic rule that is active now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    pub owner: Owner,
    pub apps: Vec<String>,
    pub block: bool,
    pub down: Option<u64>,
    pub up: Option<u64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Effective {
    pub blocked: bool,
    pub down: Option<Rate>,
    pub up: Option<Rate>,
}

/// What applies to each app: any block, and the lowest rate per direction with its owner.
/// `same` gives paths of the same program the same text (it folds case on Windows).
/// Between equal rates a manual one wins, then the lower id, in any order of `sources`.
pub fn effective(sources: &[Source], same: impl Fn(&str) -> String) -> BTreeMap<String, Effective> {
    let mut all: BTreeMap<String, Effective> = BTreeMap::new();
    let lowest = |slot: &mut Option<Rate>, bps: Option<u64>, owner: Owner| {
        if let Some(bps) = bps {
            if slot.is_none_or(|now| (bps, owner) < (now.bps, now.owner)) {
                *slot = Some(Rate { bps, owner });
            }
        }
    };
    for source in sources {
        for app in &source.apps {
            let entry = all.entry(same(app)).or_default();
            entry.blocked |= source.block;
            lowest(&mut entry.down, source.down, source.owner);
            lowest(&mut entry.up, source.up, source.owner);
        }
    }
    all
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(day: i64, hour: i64, minute: i64) -> i64 {
        day * DAY + hour * 3600 + minute * 60
    }
    /// Monday, 5 January 1970.
    const MON: i64 = 4;

    fn schedule(days: &[u8], from: &str, to: &str) -> When {
        When::Schedule {
            days: days.to_vec(),
            from: from.into(),
            to: to.into(),
        }
    }
    fn allowance(period: Period, reset_day: u8) -> When {
        When::Allowance {
            bytes: 1,
            period,
            reset_day,
        }
    }
    fn rule(target: Target, when: When, then: Then) -> AutoRule {
        AutoRule {
            id: 0,
            name: String::new(),
            enabled: true,
            target,
            when,
            then,
        }
    }
    fn slow() -> Then {
        Then::Limit {
            down: Some(MIN_RATE),
            up: None,
        }
    }

    #[test]
    fn same_day_schedule() {
        let s = schedule(&[1], "09:00", "17:30");
        assert!(!schedule_active(&s, at(MON, 8, 59)));
        assert!(schedule_active(&s, at(MON, 9, 0)));
        assert!(!schedule_active(&s, at(MON, 17, 30)));
        assert!(!schedule_active(&s, at(MON + 1, 10, 0)));
        assert_eq!(schedule_next_change(&s, at(MON, 8, 0)), Some(at(MON, 9, 0)));
        assert_eq!(
            schedule_next_change(&s, at(MON, 9, 0)),
            Some(at(MON, 17, 30))
        );
        assert_eq!(
            schedule_next_change(&s, at(MON, 17, 30)),
            Some(at(MON + 7, 9, 0))
        );
    }

    #[test]
    fn overnight_belongs_to_the_day_it_starts() {
        let s = schedule(&[7], "22:00", "07:00");
        let sun = MON + 6;
        assert!(!schedule_active(&s, at(sun, 6, 0)));
        assert!(schedule_active(&s, at(sun, 22, 0)));
        assert!(schedule_active(&s, at(sun + 1, 6, 59)), "day 7 runs into 1");
        assert!(!schedule_active(&s, at(sun + 1, 7, 0)));
        assert!(!schedule_active(&s, at(sun + 1, 23, 0)));
        assert_eq!(
            schedule_next_change(&s, at(sun, 23, 0)),
            Some(at(sun + 1, 7, 0))
        );
        let midnight = schedule(&[1], "22:00", "00:00");
        assert!(schedule_active(&midnight, at(MON, 23, 59)));
        assert!(!schedule_active(&midnight, at(MON + 1, 0, 0)));
    }

    #[test]
    fn equal_times_are_the_whole_day() {
        let s = schedule(&[6, 7], "08:00", "08:00");
        let sat = MON + 5;
        assert!(schedule_active(&s, at(sat, 0, 0)));
        assert!(schedule_active(&s, at(sat + 1, 23, 59)));
        assert!(!schedule_active(&s, at(sat + 2, 0, 0)));
        assert_eq!(
            schedule_next_change(&s, at(sat, 12, 0)),
            Some(at(sat + 2, 0, 0))
        );
        let always = schedule(&[1, 2, 3, 4, 5, 6, 7], "00:00", "00:00");
        assert_eq!(schedule_next_change(&always, at(sat, 12, 0)), None);
    }

    #[test]
    fn periods() {
        // 1 January 2026 is day 20454, a Thursday.
        let jan = 20_454;
        let month = |day, reset| {
            allowance_period(&allowance(Period::Month, reset), at(day, 12, 0)).unwrap()
        };
        assert_eq!(month(jan, 1), (jan * DAY, (jan + 31) * DAY));
        // Reset day 31: 31 January, 28 February, 31 March.
        assert_eq!(month(jan, 31), ((jan - 1) * DAY, (jan + 30) * DAY));
        assert_eq!(month(jan + 40, 31), ((jan + 30) * DAY, (jan + 58) * DAY));
        assert_eq!(month(jan + 58, 31), ((jan + 58) * DAY, (jan + 89) * DAY));
        // Leap year: 29 February 2028 is day 21243.
        assert_eq!(month(21_243, 30).0, 21_243 * DAY);
        let week = allowance_period(&allowance(Period::Week, 7), at(MON, 0, 0)).unwrap();
        assert_eq!(week, ((MON - 1) * DAY, (MON + 6) * DAY));
        let day = allowance_period(&allowance(Period::Day, 0), at(MON, 23, 59)).unwrap();
        assert_eq!(day, (MON * DAY, (MON + 1) * DAY));
        // The calendar arithmetic agrees with itself over many years.
        let mut end = 0;
        for d in -20_000..40_000 {
            let (start, next) = month(d, 29);
            assert!(start <= d * DAY && d * DAY < next);
            assert!(d == -20_000 || start == end || next == end, "day {d}");
            end = next;
        }
    }

    #[test]
    fn odd_input_does_not_panic() {
        for local in [i64::MIN, -1, i64::MAX] {
            schedule_next_change(&schedule(&[0, 200], "22:00", "07:00"), local);
            allowance_period(&allowance(Period::Month, 0), local);
            allowance_period(&allowance(Period::Week, 255), local);
        }
        assert!(!schedule_active(
            &schedule(&[1], "7:00", "x"),
            at(MON, 8, 0)
        ));
    }

    #[test]
    fn validation() {
        let apps = |n: usize| Target::Apps {
            apps: vec!["C:\\a.exe".into(); n],
        };
        let week = schedule(&[1], "22:00", "07:00");
        let ok = |target, when, then| rule(target, when, then).validate().is_ok();
        assert!(ok(apps(1), week.clone(), Then::Block));
        assert!(ok(Target::Computer, week.clone(), slow()));
        assert!(!ok(Target::Computer, week.clone(), Then::Block));
        assert!(!ok(apps(0), week.clone(), Then::Block));
        assert!(!ok(apps(33), week.clone(), Then::Block));
        assert!(!ok(apps(1), schedule(&[], "22:00", "07:00"), Then::Block));
        assert!(!ok(apps(1), schedule(&[8], "22:00", "07:00"), Then::Block));
        for bad in ["24:00", "07:60", "7:00", "", "07-00", "0\u{e9}:00"] {
            assert!(!ok(apps(1), schedule(&[1], bad, "07:00"), Then::Block));
        }
        for (down, up) in [(None, None), (Some(1), None), (None, Some(MAX_RATE + 1))] {
            assert!(!ok(apps(1), week.clone(), Then::Limit { down, up }));
        }
        assert!(!ok(apps(1), allowance(Period::Month, 32), Then::Block));
        let sites = |name: &str, n: usize| Target::Websites {
            sites: vec![name.into(); n],
        };
        assert!(ok(sites("a-1.example.com", 100), week.clone(), Then::Block));
        assert!(!ok(sites("example.com", 101), week.clone(), Then::Block));
        assert!(!ok(sites("example.com", 0), week.clone(), Then::Block));
        assert!(!ok(sites("example.com", 1), week.clone(), slow()));
        let day = allowance(Period::Day, 0);
        assert!(!ok(sites("example.com", 1), day, Then::Block));
        for bad in [
            "com",
            "Example.com",
            "https://example.com",
            "a..com",
            "example.com.",
            "127.0.0.1",
            "",
        ] {
            assert!(!ok(sites(bad, 1), week.clone(), Then::Block), "{bad}");
        }
        assert!(!ok(apps(1), allowance(Period::Week, 8), Then::Block));
        assert!(ok(apps(1), allowance(Period::Day, 0), Then::Block));
        let mut named = rule(apps(1), week, Then::Block);
        named.name = "\u{e9}".repeat(60);
        assert!(named.validate().is_ok());
        named.name.push('x');
        assert!(named.validate().is_err());
        named.name = "two\nlines".into();
        assert!(named.validate().is_err());
    }

    #[test]
    fn json_is_the_agreed_one() {
        let text = r#"{"id":null,"name":"n","enabled":false,"later":1,
            "target":{"kind":"apps","apps":["/usr/bin/steam"]},
            "when":{"kind":"allowance","bytes":5,"period":"month","reset_day":3},
            "then":{"kind":"limit","down":65536,"up":null}}"#;
        let rule: AutoRule = serde_json::from_str(text).unwrap();
        assert_eq!(rule.id, 0);
        assert_eq!(
            serde_json::to_string(&rule).unwrap(),
            r#"{"id":0,"name":"n","enabled":false,"target":{"kind":"apps","apps":["/usr/bin/steam"]},"when":{"kind":"allowance","bytes":5,"period":"month","reset_day":3},"then":{"kind":"limit","down":65536,"up":null}}"#
        );
        let target: Target = serde_json::from_str(r#"{"kind":"computer"}"#).unwrap();
        assert_eq!(target, Target::Computer);
        let text = r#"{"kind":"websites","sites":["youtube.com"]}"#;
        let target: Target = serde_json::from_str(text).unwrap();
        assert_eq!(serde_json::to_string(&target).unwrap(), text);
    }

    #[test]
    fn the_strictest_wins_per_direction() {
        let source = |owner, app: &str, block, down, up| Source {
            owner,
            apps: vec![app.into()],
            block,
            down,
            up,
        };
        let mut sources = vec![
            source(Owner::Manual(1), "A.exe", false, Some(100), Some(500)),
            source(Owner::Auto(1), "a.exe", false, Some(200), Some(300)),
            source(Owner::Auto(2), "a.EXE", false, Some(100), None),
            source(Owner::Auto(3), "b.exe", true, None, None),
        ];
        let result = effective(&sources, str::to_lowercase);
        let rate = |bps, owner| Some(Rate { bps, owner });
        assert_eq!(
            result["a.exe"],
            Effective {
                blocked: false,
                down: rate(100, Owner::Manual(1)),
                up: rate(300, Owner::Auto(1)),
            }
        );
        assert!(result["b.exe"].blocked);
        sources.reverse();
        assert_eq!(effective(&sources, str::to_lowercase), result);
    }
}
