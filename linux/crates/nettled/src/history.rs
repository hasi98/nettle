// SPDX-License-Identifier: GPL-3.0-or-later

//! Traffic per app over time, for graphs. Includes what is not saved yet.

use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;

use nettle_core::config::RetentionConfig;
use nettle_core::storage::{
    local_midnight_utc, AppSummaryRow, AppUsageSeries, Database, FlushBatch, UsageQueryError, UsageResolution,
};
use serde_json::{json, Value};

use crate::allowance::Internet;

const DAY: i64 = 86_400;
/// Makes an answer of about 2 MB. Nettle on another computer refuses more than 4 MB.
const MAX_POINTS: usize = 50_000;
/// The end of the year 9999.
const LAST_TIME: i64 = 253_402_300_799;
const FINEST_FIRST: [UsageResolution; 3] =
    [UsageResolution::OneMinute, UsageResolution::OneHour, UsageResolution::OneDay];

/// Bytes down and up per minute, or per another step.
type Points = BTreeMap<i64, (u64, u64)>;

#[derive(Clone)]
struct App {
    name: String,
    points: Points,
}

impl App {
    fn add(&mut self, ts: i64, down: u64, up: u64) {
        let point = self.points.entry(ts).or_default();
        *point = (point.0.saturating_add(down), point.1.saturating_add(up));
    }
}

/// Traffic that was counted but is not in the database yet.
#[derive(Default)]
pub struct Unsaved {
    /// By path.
    apps: HashMap<String, App>,
    pub internet: Internet,
}

impl Unsaved {
    pub fn add(&mut self, exe_path: &str, name: &str, ts: i64, down: u64, up: u64) {
        if !self.apps.contains_key(exe_path) {
            self.apps.insert(exe_path.into(), App { name: name.into(), points: Points::new() });
        }
        if let Some(app) = self.apps.get_mut(exe_path) {
            app.add(ts - ts.rem_euclid(60), down, up);
        }
    }

    /// Keep the lock from before the batch is written until after this, so that nobody counts it twice.
    pub fn saved(&mut self, batch: &FlushBatch) {
        for ((exe_path, minute), (down, up)) in &batch.usage_1m {
            let Some(app) = self.apps.get_mut(exe_path) else { continue };
            if let Some(point) = app.points.get_mut(minute) {
                *point = (point.0.saturating_sub(*down), point.1.saturating_sub(*up));
                if *point == (0, 0) {
                    app.points.remove(minute);
                }
            }
            if app.points.is_empty() {
                self.apps.remove(exe_path);
            }
        }
        self.internet.saved(batch);
    }
}

pub struct Query {
    pub from: i64,
    pub to: i64,
    pub resolution: String,
    pub app: Option<String>,
}

fn text(e: impl std::fmt::Display) -> String {
    e.to_string()
}

fn step_secs(step: UsageResolution) -> i64 {
    match step {
        UsageResolution::OneMinute => 60,
        UsageResolution::OneHour => 3600,
        UsageResolution::OneDay => DAY,
    }
}

fn start_of(ts: i64, step: UsageResolution, tz: i64) -> i64 {
    match step {
        UsageResolution::OneDay => local_midnight_utc(ts, tz),
        _ => ts - ts.rem_euclid(step_secs(step)),
    }
}

/// The resolutions to try, in this order.
fn choose(from: i64, to: i64, resolution: &str, now: i64) -> Result<&'static [UsageResolution], String> {
    if from < 0 || to <= from || to > LAST_TIME {
        return Err("The start must be before the end, both in Unix seconds.".into());
    }
    let index = |step| FINEST_FIRST.iter().position(|s| *s == step).unwrap_or(0);
    let longest_days = |step| match step {
        UsageResolution::OneMinute => 2,
        UsageResolution::OneHour => 62,
        UsageResolution::OneDay => 3660,
    };
    let steps = if resolution == "auto" {
        let kept = RetentionConfig::default();
        // Older traffic is only kept in larger steps.
        let kept = if from < now - kept.usage_1h_days * DAY {
            UsageResolution::OneDay
        } else if from < now - kept.usage_1m_days * DAY {
            UsageResolution::OneHour
        } else {
            UsageResolution::OneMinute
        };
        &FINEST_FIRST[index(kept).max(index(UsageResolution::pick_auto(from, to)))..]
    } else {
        let Some(step) = UsageResolution::parse(resolution) else {
            return Err(format!("There is no resolution \"{resolution}\". Use auto, 1m, 1h or 1d."));
        };
        &FINEST_FIRST[index(step)..=index(step)]
    };
    let longest = longest_days(steps[0]);
    if to - from > longest * DAY {
        return Err(format!("This is too long. At most {longest} days are possible with steps of this size."));
    }
    Ok(steps)
}

/// The `history` answer. The first and last step count completely.
pub fn read(db: &Database, unsaved: &Mutex<Unsaved>, query: &Query, now: i64, tz: i64) -> Result<Value, String> {
    let Query { from, to, .. } = *query;
    let steps = choose(from, to, &query.resolution, now)?;

    // The database as it is now, together with what is not in it. Everything slow happens after
    // the lock is free again, because counting needs it.
    let transaction;
    let mut unsaved = {
        let unsaved = unsaved.lock().unwrap_or_else(|e| e.into_inner());
        transaction = db.connection().unchecked_transaction().map_err(text)?;
        // A transaction sees the database as it was at its first question.
        transaction.query_row("SELECT COUNT(*) FROM sqlite_master", [], |row| row.get::<_, i64>(0)).map_err(text)?;
        unsaved.apps.clone()
    };

    let mut app_id = None;
    if let Some(wanted) = &query.app {
        let mut known = db.read_apps_with_today_totals(now, tz).map_err(text)?;
        for (exe_path, app) in &unsaved {
            if known.iter().all(|k| k.exe_path != *exe_path) {
                known.push(AppSummaryRow {
                    // Not in the database, where numbers start at 1.
                    app_id: 0,
                    name: app.name.clone(),
                    exe_path: exe_path.clone(),
                    today_bytes_down: 0,
                    today_bytes_up: 0,
                });
            }
        }
        let app = crate::api::find_app(&known, wanted)?;
        app_id = Some(app.app_id);
        unsaved.retain(|exe_path, _| *exe_path == app.exe_path);
    }

    for &step in steps {
        let (first, last) = (start_of(from, step, tz), start_of(to - 1, step, tz));
        let end = last + step_secs(step) - 1;
        match db.read_usage_with_live(first, end, step, app_id, MAX_POINTS, now, tz) {
            Err(UsageQueryError::TooManyPoints) => {}
            Err(UsageQueryError::Storage(error)) => return Err(error.to_string()),
            Ok(saved) => {
                let start = |minute| start_of(minute, step, tz);
                return Ok(json!({
                    "from": first, "to": to, "resolution": step, "bucket_secs": step_secs(step),
                    "series": merge(saved, unsaved, |minute| {
                        Some(start(minute)).filter(|ts| (first..=last).contains(ts))
                    }),
                }));
            }
        }
    }
    Err("Too much data. Use a shorter time, larger steps or one app.".into())
}

/// `step_of` gives the step that a minute belongs to, if that is wanted.
fn merge(
    saved: Vec<AppUsageSeries>,
    unsaved: HashMap<String, App>,
    step_of: impl Fn(i64) -> Option<i64>,
) -> Vec<Value> {
    let mut apps: HashMap<String, App> = HashMap::new();
    for series in saved {
        let points = series.points.iter().map(|p| (p.ts, (p.bytes_down, p.bytes_up))).collect();
        apps.insert(series.exe_path, App { name: series.name, points });
    }
    for (exe_path, new) in unsaved {
        for (minute, (down, up)) in new.points {
            if let Some(ts) = step_of(minute) {
                let app = apps
                    .entry(exe_path.clone())
                    .or_insert_with(|| App { name: new.name.clone(), points: Points::new() });
                app.add(ts, down, up);
            }
        }
    }
    let mut apps: Vec<(u64, String, App)> = apps
        .into_iter()
        .map(|(exe_path, app)| {
            let total = app.points.values().fold(0u64, |sum, (down, up)| sum.saturating_add(*down).saturating_add(*up));
            (total, exe_path, app)
        })
        .collect();
    apps.sort_by(|a, b| (Reverse(a.0), &a.1).cmp(&(Reverse(b.0), &b.1)));
    apps.into_iter()
        .map(|(_, exe_path, app)| {
            let points: Vec<Value> = app.points.iter().map(|(ts, (down, up))| json!([ts, down, up])).collect();
            json!({ "name": app.name, "exe_path": exe_path, "points": points })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use nettle_core::storage::AppBatchEntry;

    /// Midnight, and ten past nine on the same day.
    const TODAY: i64 = 1_796_083_200;
    const NOW: i64 = TODAY + 9 * 3600 + 600;

    fn batch(rows: &[(&str, i64, u64)]) -> FlushBatch {
        let mut batch = FlushBatch::default();
        for (path, minute, down) in rows {
            let name = path.rsplit('/').next().unwrap().to_string();
            batch.apps.insert(
                path.to_string(),
                AppBatchEntry { name, sha256: None, first_seen: *minute, last_seen: *minute },
            );
            batch.usage_1m.insert((path.to_string(), *minute), (*down, 1));
        }
        batch
    }

    fn database(rows: &[(&str, i64, u64)]) -> Database {
        let mut db = Database::open_in_memory().unwrap();
        db.flush_batch(&batch(rows), 500).unwrap();
        db.run_maintenance(NOW, 0, &RetentionConfig::default()).unwrap();
        db
    }

    fn ask(db: &Database, unsaved: &Mutex<Unsaved>, from: i64, to: i64, resolution: &str, app: Option<&str>) -> Result<Value, String> {
        let query = Query { from, to, resolution: resolution.into(), app: app.map(Into::into) };
        read(db, unsaved, &query, NOW, 0)
    }

    #[test]
    fn saved_and_unsaved_traffic_are_shown_together() {
        let minute = NOW - 120;
        let db = database(&[("/bin/a", TODAY - 3600, 500), ("/bin/a", minute, 100), ("/bin/b", minute, 9000)]);
        let mut new = Unsaved::default();
        new.add("/bin/a", "a", minute + 61, 5, 0);
        new.add("/bin/a", "a", minute + 5, 20, 2);
        new.add("/bin/new", "new", minute + 70, 7, 0);
        let new = Mutex::new(new);

        let minutes = ask(&db, &new, NOW - 3600, NOW, "auto", None).unwrap();
        assert_eq!((&minutes["resolution"], &minutes["bucket_secs"]), (&json!("1m"), &json!(60)));
        assert_eq!(
            minutes["series"],
            json!([
                { "name": "b", "exe_path": "/bin/b", "points": [[minute, 9000, 1]] },
                { "name": "a", "exe_path": "/bin/a", "points": [[minute, 120, 3], [minute + 60, 5, 0]] },
                { "name": "new", "exe_path": "/bin/new", "points": [[minute + 60, 7, 0]] },
            ])
        );
        let hours = ask(&db, &new, NOW - 86_400, NOW, "auto", Some("a")).unwrap();
        assert_eq!(hours["resolution"], "1h");
        assert_eq!(hours["from"], NOW - 600 - 86_400);
        assert_eq!(hours["series"][0]["points"], json!([[TODAY - 3600, 500, 1], [TODAY + 9 * 3600, 125, 3]]));
        assert_eq!(hours["series"].as_array().unwrap().len(), 1);
        let days = ask(&db, &new, NOW - 30 * DAY, NOW, "1d", Some("/bin/a")).unwrap();
        assert_eq!(days["series"][0]["points"], json!([[TODAY - DAY, 500, 1], [TODAY, 125, 3]]));

        // An app that is not in the database yet.
        assert_eq!(ask(&db, &new, NOW - 3600, NOW, "1m", Some("new")).unwrap()["series"][0]["points"][0][1], 7);
        assert!(ask(&db, &new, NOW - 3600, NOW, "1m", Some("curl")).unwrap_err().contains("No app matches"));
        // The step that begins at the end does not belong to it.
        assert_eq!(ask(&db, &new, minute - 60, minute, "1m", None).unwrap()["series"], json!([]));
    }

    #[test]
    fn saving_moves_traffic_without_counting_it_twice() {
        let mut new = Unsaved::default();
        new.add("/bin/a", "a", 60, 100, 1);
        new.add("/bin/a", "a", 125, 10, 0);
        new.add("/bin/b", "b", 60, 3, 1);
        // The batch was taken before the last traffic arrived.
        new.add("/bin/a", "a", 70, 5, 0);
        new.saved(&batch(&[("/bin/a", 60, 100), ("/bin/b", 60, 3)]));
        assert_eq!(new.apps.len(), 1);
        assert_eq!(new.apps["/bin/a"].points, Points::from([(60, (5, 0)), (120, (10, 0))]));
        new.saved(&batch(&[("/bin/never", 60, 1)]));
        assert_eq!(new.apps.len(), 1);
    }

    #[test]
    fn resolutions_and_times_are_checked() {
        let steps = |from, to, resolution| choose(from, to, resolution, NOW).map(<[_]>::to_vec);
        use UsageResolution::{OneDay, OneHour, OneMinute};
        assert_eq!(steps(NOW - 3600, NOW, "auto"), Ok(vec![OneMinute, OneHour, OneDay]));
        assert_eq!(steps(NOW - 7 * DAY, NOW, "auto"), Ok(vec![OneHour, OneDay]));
        assert_eq!(steps(NOW - 90 * DAY, NOW, "auto"), Ok(vec![OneDay]));
        // Minutes from last month are gone, and hours from two years ago too.
        assert_eq!(steps(NOW - 30 * DAY, NOW - 30 * DAY + 600, "auto"), Ok(vec![OneHour, OneDay]));
        assert_eq!(steps(NOW - 700 * DAY, NOW - 699 * DAY, "auto"), Ok(vec![OneDay]));
        assert_eq!(steps(NOW - DAY, NOW, "1h"), Ok(vec![OneHour]));
        for (from, to, resolution) in [
            (NOW, NOW, "auto"),
            (NOW, NOW - 1, "1m"),
            (-1, NOW, "1d"),
            (i64::MIN, i64::MAX, "auto"),
            (NOW, i64::MAX, "auto"),
            (0, NOW, "auto"),
            (NOW - 3 * DAY, NOW, "1m"),
            (NOW - 63 * DAY, NOW, "1h"),
            (NOW - 60, NOW, "1s"),
            (NOW - 60, NOW, ""),
        ] {
            assert!(steps(from, to, resolution).is_err(), "{from} {to} {resolution}");
        }
    }

    #[test]
    fn days_begin_at_local_midnight() {
        // India, where midnight is at half past six in the evening in UTC.
        let tz = 19_800;
        let new = Mutex::new(Unsaved::default());
        new.lock().unwrap().add("/bin/a", "a", NOW, 5, 0);
        let query = Query { from: NOW - 60, to: NOW + 1, resolution: "1d".into(), app: None };
        let days = read(&Database::open_in_memory().unwrap(), &new, &query, NOW, tz).unwrap();
        assert_eq!((&days["from"], &days["series"][0]["points"][0][0]), (&json!(TODAY - tz), &json!(TODAY - tz)));
    }

    #[test]
    fn too_many_points_lead_to_larger_steps() {
        let mut db = Database::open_in_memory().unwrap();
        let mut rows = FlushBatch::default();
        for app in 0..500 {
            for minute in 0..120 {
                let path = format!("/bin/{app}");
                rows.apps.entry(path.clone()).or_insert_with(|| AppBatchEntry {
                    name: "x".into(),
                    sha256: None,
                    first_seen: NOW,
                    last_seen: NOW,
                });
                rows.usage_1m.insert((path, TODAY + minute * 60), (1, 0));
            }
        }
        db.flush_batch(&rows, 500).unwrap();
        let none = Mutex::new(Unsaved::default());
        assert_eq!(ask(&db, &none, TODAY, TODAY + 7200, "auto", None).unwrap()["resolution"], "1h");
        assert!(ask(&db, &none, TODAY, TODAY + 7200, "1m", None).unwrap_err().starts_with("Too much data"));
        assert!(ask(&db, &none, TODAY, TODAY + 7200, "1m", Some("/bin/7")).is_ok());
    }
}
