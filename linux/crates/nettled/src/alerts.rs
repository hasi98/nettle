// SPDX-License-Identifier: GPL-3.0-or-later

//! Alerts as `nettle` shows them.

use nettle_core::storage::{AlertQuery, AlertSettings, Database};
use serde_json::{json, Value};

use crate::plan;

const HOUR: i64 = 3600;
/// Set when alerts were checked for the first time.
const STARTED_KEY: &str = "alerts_started_at";
/// The most that storage returns at once.
const MAX_ALERTS: usize = 500;

fn text(e: impl std::fmt::Display) -> String {
    e.to_string()
}

/// The stored name of a kind is older than the one people see.
fn shown_kind(stored: &str) -> &str {
    if stored == "first-app" {
        "new-app"
    } else {
        stored
    }
}

/// Checks for new alerts and returns how many there are.
pub fn evaluate(db: &mut Database, now: i64, tz: i64) -> Result<usize, String> {
    plan::roll(db, now, tz)?;
    learn_apps(db, now)?;
    nettle_core::alerts::evaluate_alerts(db, now, tz).map(|created| created.len()).map_err(text)
}

/// Programs that are already in use when Nettle arrives are not news.
fn learn_apps(db: &Database, now: i64) -> Result<(), String> {
    let baseline = db.get_meta("baseline_started_at").map_err(text)?;
    let mut until = baseline.and_then(|v| v.parse::<i64>().ok()).unwrap_or(now) + HOUR;
    if db.get_meta(STARTED_KEY).map_err(text)?.is_none() {
        // An older version may have recorded apps for weeks without checking for alerts.
        until = until.max(now - HOUR);
        db.set_meta(STARTED_KEY, &now.to_string(), now).map_err(text)?;
    }
    db.connection()
        .execute("UPDATE apps SET known_since = ?1 WHERE known_since IS NULL AND first_seen < ?2", [now, until])
        .map(|_| ())
        .map_err(text)
}

pub fn list(db: &Database, after: Option<i64>, unread: bool, limit: usize) -> Result<Value, String> {
    let settings = db.read_alert_settings().map_err(text)?;
    let last_id: i64 = db
        .connection()
        .query_row("SELECT COALESCE(MAX(id), 0) FROM alerts", [], |r| r.get(0))
        .map_err(text)?;
    let query = AlertQuery { unread_only: unread, limit: MAX_ALERTS, ..Default::default() };
    let alerts: Vec<Value> = db
        .read_alerts(&query)
        .map_err(text)?
        .into_iter()
        .filter(|a| after.is_none_or(|id| a.id > id))
        .take(limit)
        .map(|a| {
            let notify = match a.kind.as_str() {
                "first-app" => settings.toast_first_app,
                "new-hosts" => settings.toast_new_hosts,
                "spike" => settings.toast_spike,
                "data-plan" => settings.toast_data_plan,
                "new-device" => settings.toast_device,
                _ => false,
            };
            json!({
                "id": a.id, "kind": shown_kind(&a.kind), "severity": a.severity,
                "app": a.app_name, "exe_path": a.exe_path, "title": a.title, "body": a.body,
                "created_at": a.created_at, "read": a.read_at.is_some(), "notify": notify,
            })
        })
        .collect();
    let muted: Vec<Value> = db
        .read_app_alert_prefs()
        .map_err(text)?
        .into_iter()
        .map(|a| json!({ "name": a.app_name, "exe_path": a.exe_path }))
        .collect();
    Ok(json!({
        "unread": db.unread_alert_count().map_err(text)?,
        "last_id": last_id,
        "kinds": {
            "new-app": settings.history_first_app,
            "new-hosts": settings.history_new_hosts,
            "spike": settings.history_spike,
            "data-plan": settings.history_data_plan,
            "new-device": settings.history_device,
        },
        "muted": muted,
        "alerts": alerts,
    }))
}

/// Marks alerts as read. With `up_to`, newer ones than that id stay unread, because nobody has
/// seen them yet.
pub fn mark_read(db: &Database, up_to: Option<i64>, now: i64) -> Result<Value, String> {
    let changed = db
        .connection()
        .execute(
            "UPDATE alerts SET read_at = ?1 WHERE read_at IS NULL AND id <= ?2",
            [now, up_to.unwrap_or(i64::MAX)],
        )
        .map_err(text)?;
    Ok(json!({ "changed": changed }))
}

pub fn mute(db: &Database, app: &str, muted: bool, now: i64) -> Result<Value, String> {
    let apps = db.read_apps_with_today_totals(now, 0).map_err(text)?;
    let app = crate::api::find_app(&apps, app)?;
    db.set_app_muted(app.app_id, muted, now).map_err(text)?;
    Ok(json!({ "app": app.name, "exe_path": app.exe_path, "muted": muted }))
}

pub fn set_kind(db: &mut Database, kind: &str, on: bool, now: i64) -> Result<Value, String> {
    let mut settings: AlertSettings = db.read_alert_settings().map_err(text)?;
    let setting = match kind {
        "new-app" => &mut settings.history_first_app,
        "new-hosts" => &mut settings.history_new_hosts,
        "spike" => &mut settings.history_spike,
        "data-plan" => &mut settings.history_data_plan,
        "new-device" => &mut settings.history_device,
        _ => {
            return Err(format!(
                "There is no alert kind \"{kind}\". Use new-app, new-hosts, spike, data-plan or new-device."
            ))
        }
    };
    *setting = on;
    db.write_alert_settings(&settings, now).map_err(text)?;
    Ok(json!({ "kind": kind, "on": on }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use nettle_core::storage::{AppBatchEntry, FlushBatch};

    const DAY: i64 = 86_400;

    fn use_app(db: &mut Database, path: &str, first_seen: i64, now: i64) {
        let mut batch = FlushBatch::default();
        let name = path.rsplit('/').next().unwrap().to_string();
        batch.apps.insert(path.into(), AppBatchEntry { name, sha256: None, first_seen, last_seen: now });
        batch.usage_1m.insert((path.into(), now / 60 * 60), (50_000, 5_000));
        db.flush_batch(&batch, 500).unwrap();
    }

    #[test]
    fn only_apps_that_appear_after_the_first_hour_are_new() {
        let start = 1_800_000_000;
        let mut db = Database::open_in_memory().unwrap();
        db.set_meta("baseline_started_at", &start.to_string(), start).unwrap();
        use_app(&mut db, "/usr/bin/early", start + 10, start + 20);
        assert_eq!(evaluate(&mut db, start + 200, 0), Ok(0));
        use_app(&mut db, "/usr/bin/late", start + HOUR - 5, start + HOUR);
        assert_eq!(evaluate(&mut db, start + HOUR + 200, 0), Ok(0));

        let now = start + 2 * HOUR;
        use_app(&mut db, "/usr/bin/curl", now, now);
        use_app(&mut db, "/usr/bin/wget", now, now);
        mute(&db, "wget", true, now).unwrap();
        assert_eq!(evaluate(&mut db, now + 100, 0), Ok(1));

        let shown = list(&db, None, true, 50).unwrap();
        let alert = &shown["alerts"][0];
        assert_eq!((&alert["kind"], &alert["app"]), (&json!("new-app"), &json!("curl")));
        assert_eq!((&alert["read"], &alert["notify"]), (&json!(false), &json!(true)));
        assert_eq!((&shown["unread"], &shown["muted"][0]["name"]), (&json!(1), &json!("wget")));
        let last = shown["last_id"].as_i64();
        assert_eq!(list(&db, last, false, 50).unwrap()["alerts"], json!([]));
        assert_eq!(list(&db, Some(0), false, 0).unwrap()["alerts"], json!([]));

        assert_eq!(mark_read(&db, last.map(|id| id - 1), now).unwrap()["changed"], 0);
        assert_eq!(mark_read(&db, last, now).unwrap()["changed"], 1);
        assert_eq!(mark_read(&db, None, now).unwrap()["changed"], 0);
        assert_eq!(list(&db, None, true, 50).unwrap()["alerts"], json!([]));
    }

    #[test]
    fn updating_from_a_version_without_alerts_is_quiet() {
        let start = 1_800_000_000;
        let now = start + 20 * DAY;
        let mut db = Database::open_in_memory().unwrap();
        db.set_meta("baseline_started_at", &start.to_string(), start).unwrap();
        use_app(&mut db, "/usr/bin/old", start + 10 * DAY, now);
        assert_eq!(evaluate(&mut db, now, 0), Ok(0));
        use_app(&mut db, "/usr/bin/new", now, now);
        assert_eq!(evaluate(&mut db, now + 100, 0), Ok(1));
    }

    #[test]
    fn kinds_can_be_switched_off() {
        let mut db = Database::open_in_memory().unwrap();
        set_kind(&mut db, "new-app", false, 1).unwrap();
        let shown = list(&db, None, false, 50).unwrap();
        assert_eq!((&shown["kinds"]["new-app"], &shown["kinds"]["spike"]), (&json!(false), &json!(true)));
        assert_eq!(shown["last_id"], 0);
        assert!(set_kind(&mut db, "first-app", true, 1).is_err());
    }
}
