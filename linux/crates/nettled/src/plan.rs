// SPDX-License-Identifier: GPL-3.0-or-later

//! The data plan: how much of a data limit is used in the current period.

use nettle_core::alerts::format_bytes;
use nettle_core::storage::{compute_data_plan_cycle, DataPlanConfig, DataPlanStatus, Database};
use serde_json::{json, Value};

/// What to change. None leaves a value as it is.
#[derive(Debug, Default)]
pub struct Change {
    pub limit_bytes: Option<u64>,
    /// `daily`, `weekly` or `monthly`.
    pub cycle: Option<String>,
    /// 1 to 31, or 0 (Sunday) to 6 for a weekly plan.
    pub reset_day: Option<u32>,
    /// What the provider says is used in this period, with everything Nettle counted.
    pub used_bytes: Option<u64>,
    pub include_lan: Option<bool>,
}

fn text(e: impl std::fmt::Display) -> String {
    e.to_string()
}

/// The saved plan. Use from before Nettle counted belongs to one period, so an amount saved in
/// an earlier period is left out.
fn load(db: &Database, now: i64, tz: i64) -> Result<DataPlanConfig, String> {
    let mut config = db.read_data_plan_config().map_err(text)?;
    if config.updated_at < compute_data_plan_cycle(&config, now, tz).0 {
        config.offset_bytes = 0;
    }
    Ok(config)
}

fn read_status(db: &Database, now: i64, tz: i64) -> Result<DataPlanStatus, String> {
    let mut status = db.read_data_plan_status(now, tz).map_err(text)?;
    status.config = load(db, now, tz)?;
    let limit = status.config.limit_bytes;
    let counted = status.bytes_down.saturating_add(status.bytes_up);
    status.used_bytes = counted.saturating_add(status.config.offset_bytes);
    status.remaining_bytes = limit.saturating_sub(status.used_bytes);
    status.overage_bytes = status.used_bytes.saturating_sub(limit);
    status.used_pct = if limit == 0 { 0.0 } else { status.used_bytes as f64 / limit as f64 * 100.0 };
    Ok(status)
}

/// Forgets the use from before Nettle counted once a new period has begun.
pub fn roll(db: &mut Database, now: i64, tz: i64) -> Result<(), String> {
    let saved = db.read_data_plan_config().map_err(text)?;
    let current = load(db, now, tz)?;
    if current != saved {
        db.write_data_plan_config(&current, now).map_err(text)?;
    }
    Ok(())
}

pub fn status(db: &Database, now: i64, tz: i64) -> Result<Value, String> {
    let s = read_status(db, now, tz)?;
    Ok(json!({
        "enabled": s.config.enabled,
        "limit_bytes": s.config.limit_bytes,
        "cycle": s.config.cycle,
        "reset_day": s.config.reset_day,
        "include_lan": !s.config.exclude_lan,
        "cycle_start": s.cycle_start_ts,
        "cycle_end": s.cycle_end_ts,
        "bytes_down": s.bytes_down,
        "bytes_up": s.bytes_up,
        "used_bytes": s.used_bytes,
        "remaining_bytes": s.remaining_bytes,
        "overage_bytes": s.overage_bytes,
        "used_pct": s.used_pct,
    }))
}

/// Applies a change to everything except the used amount, which needs the new period first.
fn changed(old: &DataPlanConfig, change: &Change) -> Result<DataPlanConfig, String> {
    let mut config = DataPlanConfig { enabled: true, ..old.clone() };
    match change.limit_bytes {
        Some(0) => return Err("The limit must be more than 0.".into()),
        Some(limit) => config.limit_bytes = limit,
        // Nothing was ever saved, so the limit is only a default.
        None if old.updated_at == 0 => {
            return Err("Set a limit first, for example `nettle plan set 500G`.".into())
        }
        None => {}
    }
    if let Some(cycle) = &change.cycle {
        if !matches!(cycle.as_str(), "daily" | "weekly" | "monthly") {
            return Err("The period must be daily, weekly or monthly.".into());
        }
        if *cycle != old.cycle {
            // The old day has another meaning now. Start on the 1st or on Monday.
            config.reset_day = 1;
            config.cycle.clone_from(cycle);
        }
    }
    if let Some(day) = change.reset_day {
        match config.cycle.as_str() {
            "weekly" if day > 6 => return Err("A weekly plan starts on a day from mon to sun.".into()),
            "monthly" if !(1..=31).contains(&day) => {
                return Err("A monthly plan starts on a day from 1 to 31.".into())
            }
            "weekly" | "monthly" => config.reset_day = day,
            _ => return Err("A daily plan always starts at midnight.".into()),
        }
    }
    if let Some(include_lan) = change.include_lan {
        config.exclude_lan = !include_lan;
    }
    Ok(config)
}

/// Switches the plan on and changes the given values.
pub fn set(db: &mut Database, change: Change, now: i64, tz: i64) -> Result<Value, String> {
    let old = load(db, now, tz)?;
    let mut config = changed(&old, &change)?;
    if compute_data_plan_cycle(&config, now, tz).0 != compute_data_plan_cycle(&old, now, tz).0 {
        config.offset_bytes = 0;
    }
    if let Some(used) = change.used_bytes {
        // Storage can only count for a saved plan, so save the new period, and undo that if
        // the amount turns out to be wrong.
        let saved = db.read_data_plan_config().map_err(text)?;
        db.write_data_plan_config(&config, now).map_err(text)?;
        let s = read_status(db, now, tz)?;
        let counted = s.bytes_down.saturating_add(s.bytes_up);
        if used < counted {
            db.write_data_plan_config(&saved, saved.updated_at).map_err(text)?;
            return Err(format!(
                "Nettle itself counted {} in this period, more than the {} you gave. Nothing was changed.",
                format_bytes(counted, false),
                format_bytes(used, false)
            ));
        }
        config.offset_bytes = used - counted;
    }
    db.write_data_plan_config(&config, now).map_err(text)?;
    status(db, now, tz)
}

/// Switches the plan off. Its values stay saved for the next time.
pub fn off(db: &mut Database, now: i64, tz: i64) -> Result<Value, String> {
    let mut config = load(db, now, tz)?;
    if config.enabled {
        config.enabled = false;
        db.write_data_plan_config(&config, now).map_err(text)?;
    }
    status(db, now, tz)
}

#[cfg(test)]
mod tests {
    use super::*;
    use nettle_core::storage::{AppBatchEntry, FlushBatch};

    const DAY: i64 = 86_400;
    /// 15 January 2027, a Friday, at 08:00 UTC.
    const NOW: i64 = 1_800_000_000;
    const GB: u64 = 1_000_000_000;

    fn with_usage(at: i64, bytes: u64) -> Database {
        let mut db = Database::open_in_memory().unwrap();
        let mut batch = FlushBatch::default();
        let app = AppBatchEntry { name: "curl".into(), sha256: None, first_seen: at, last_seen: at };
        batch.apps.insert("/usr/bin/curl".into(), app);
        batch.usage_1m.insert(("/usr/bin/curl".into(), at / 60 * 60), (bytes, 0));
        db.flush_batch(&batch, 500).unwrap();
        db
    }

    fn limit(bytes: u64) -> Change {
        Change { limit_bytes: Some(bytes), ..Default::default() }
    }

    fn used(bytes: u64) -> Change {
        Change { used_bytes: Some(bytes), ..Default::default() }
    }

    fn cycle(name: &str, reset_day: Option<u32>) -> Change {
        Change { cycle: Some(name.into()), reset_day, ..Default::default() }
    }

    #[test]
    fn use_from_before_counts_in_one_period_only() {
        let mut db = with_usage(NOW, 2 * GB);
        assert!(set(&mut db, used(10 * GB), NOW, 0).unwrap_err().contains("limit first"));
        let first = Change { used_bytes: Some(10 * GB), ..limit(100 * GB) };
        let plan = set(&mut db, first, NOW, 0).unwrap();
        assert_eq!((&plan["used_bytes"], &plan["bytes_down"]), (&json!(10 * GB), &json!(2 * GB)));
        assert_eq!((&plan["used_pct"], &plan["enabled"]), (&json!(10.0), &json!(true)));

        let plan = set(&mut db, limit(20 * GB), NOW + DAY, 0).unwrap();
        assert_eq!((&plan["used_bytes"], &plan["remaining_bytes"]), (&json!(10 * GB), &json!(10 * GB)));

        let february = NOW + 20 * DAY;
        assert_eq!(status(&db, february, 0).unwrap()["used_bytes"], 0);
        roll(&mut db, february, 0).unwrap();
        assert_eq!(db.read_data_plan_config().unwrap().offset_bytes, 0);
        assert_eq!(status(&db, february, 0).unwrap()["limit_bytes"], 20 * GB);
    }

    #[test]
    fn a_wrong_amount_changes_nothing() {
        let mut db = with_usage(NOW, 2 * GB);
        let wrong = Change { used_bytes: Some(GB), ..limit(100 * GB) };
        assert!(set(&mut db, wrong, NOW, 0).unwrap_err().contains("2.00 GB"));
        assert_eq!(status(&db, NOW, 0).unwrap()["enabled"], false);
        assert!(set(&mut db, Change::default(), NOW, 0).is_err(), "still no limit");

        set(&mut db, Change { used_bytes: Some(5 * GB), ..limit(100 * GB) }, NOW, 0).unwrap();
        let wrong = Change { used_bytes: Some(GB), ..cycle("daily", None) };
        assert!(set(&mut db, wrong, NOW, 0).is_err());
        let plan = status(&db, NOW, 0).unwrap();
        assert_eq!((&plan["cycle"], &plan["used_bytes"]), (&json!("monthly"), &json!(5 * GB)));
    }

    #[test]
    fn changing_the_period_starts_over() {
        let mut db = with_usage(NOW - 3 * DAY, 2 * GB);
        set(&mut db, Change { used_bytes: Some(9 * GB), ..limit(10 * GB) }, NOW, 0).unwrap();
        let plan = set(&mut db, cycle("weekly", None), NOW, 0).unwrap();
        // Monday, 4 days before.
        assert_eq!(plan["cycle_start"], NOW - 4 * DAY - 8 * 3600);
        assert_eq!((&plan["reset_day"], &plan["used_bytes"]), (&json!(1), &json!(2 * GB)));

        assert!(set(&mut db, cycle("weekly", Some(7)), NOW, 0).is_err());
        assert!(set(&mut db, cycle("daily", Some(1)), NOW, 0).is_err());
        assert!(set(&mut db, cycle("yearly", None), NOW, 0).is_err());
        assert!(set(&mut db, limit(0), NOW, 0).is_err());
        let day = |d| Change { reset_day: Some(d), ..Default::default() };
        assert_eq!(set(&mut db, day(0), NOW, 0).unwrap()["reset_day"], 0);
        assert!(set(&mut db, cycle("monthly", Some(0)), NOW, 0).is_err());
    }

    #[test]
    fn off_keeps_the_values() {
        let mut db = with_usage(NOW, GB);
        assert_eq!(off(&mut db, NOW, 0).unwrap()["enabled"], false);
        assert!(set(&mut db, Change::default(), NOW, 0).is_err(), "off saved no limit");
        set(&mut db, limit(7 * GB), NOW, 0).unwrap();
        assert_eq!(off(&mut db, NOW, 0).unwrap()["enabled"], false);
        let plan = set(&mut db, Change::default(), NOW, 0).unwrap();
        assert_eq!((&plan["enabled"], &plan["limit_bytes"]), (&json!(true), &json!(7 * GB)));
    }
}
