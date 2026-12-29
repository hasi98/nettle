// SPDX-License-Identifier: GPL-3.0-or-later

//! The limit of the whole computer, and rules that start by themselves: on a schedule or when an
//! amount of data is used up. `nettle-rules` decides, this keeps the settings and tells `enforce.rs`.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};

use nettle_core::alerts::format_bytes;
use nettle_core::firewall::{current_exe_path, validate_blockable_app};
use nettle_core::storage::{civil_from_days, Database, StorageError};
use nettle_rules::{
    allowance_period, effective, schedule_active, schedule_next_change, AutoRule, Effective, Owner, Source, Target,
    Then, When, MAX_RULES,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::allowance::Meter;
use crate::enforce::{ComputerRates, Enforcer};
use crate::history::Unsaved;
use crate::settings_file::{read, write};
use crate::sites::Sites;
use crate::speed_limits::validate_rate;

#[derive(Clone, Default, Serialize, Deserialize)]
struct Saved {
    download_bps: Option<u64>,
    upload_bps: Option<u64>,
    /// Numbers are not used again, because alerts and the change log name them.
    next_id: i64,
    rules: Vec<AutoRule>,
}

impl Saved {
    fn check(&self) -> Result<(), String> {
        if !validate_rate(self.download_bps) || !validate_rate(self.upload_bps) {
            return Err("invalid speed".into());
        }
        let ids: HashSet<i64> = self.rules.iter().map(|r| r.id).filter(|id| *id > 0).collect();
        if self.rules.len() > MAX_RULES || ids.len() != self.rules.len() {
            return Err("invalid list of rules".into());
        }
        self.rules.iter().try_for_each(check_rule)
    }
}

/// What a rule does at the moment.
#[derive(Default)]
struct Now {
    active: bool,
    next_change: Option<i64>,
    used: Option<u64>,
    period: Option<(i64, i64)>,
    meter: Option<Meter>,
    error: Option<String>,
}

#[derive(Default)]
struct State {
    saved: Saved,
    now: HashMap<i64, Now>,
    /// The file cannot be read. It stays as it is until somebody saves something.
    damaged: Option<String>,
    /// From the kernel.
    error: Option<String>,
    /// Why websites are not blocked.
    site_error: Option<String>,
}

pub struct Automatic {
    path: PathBuf,
    enforcer: Arc<Enforcer>,
    unsaved: Arc<Mutex<Unsaved>>,
    sites: Arc<Sites>,
    state: Mutex<State>,
}

/// The time, and the offset of local time from UTC at any time.
pub struct Clock<'a> {
    pub utc: i64,
    pub offset: &'a dyn Fn(i64) -> i64,
}

impl Clock<'_> {
    fn local(&self) -> i64 {
        self.utc + (self.offset)(self.utc)
    }

    /// The offset can change between now and then, so it is looked up twice.
    fn to_utc(&self, local: i64) -> i64 {
        let near = local - (self.offset)(local);
        local - (self.offset)(near)
    }
}

pub fn check_rule(rule: &AutoRule) -> Result<(), String> {
    rule.validate()?;
    if let Target::Apps { apps } = &rule.target {
        for app in apps {
            validate_blockable_app(app, current_exe_path().as_deref()).map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

/// For messages.
pub fn label(rule: &AutoRule) -> String {
    if rule.name.is_empty() { format!("rule {}", rule.id) } else { format!("rule {} \"{}\"", rule.id, rule.name) }
}

fn source(rule: &AutoRule) -> Source {
    let apps = match &rule.target {
        // Stands for the whole computer.
        Target::Computer => vec![String::new()],
        Target::Apps { apps } => apps.clone(),
        // `sites` blocks those.
        Target::Websites { .. } => Vec::new(),
    };
    let (block, down, up) = match rule.then {
        Then::Block => (true, None, None),
        Then::Limit { down, up } => (false, down, up),
    };
    Source { owner: Owner::Auto(rule.id), apps, block, down, up }
}

impl State {
    fn is_active(&self, rule: &AutoRule) -> bool {
        self.now.get(&rule.id).is_some_and(|now| now.active)
    }

    fn active(&self) -> impl Iterator<Item = &AutoRule> {
        self.saved.rules.iter().filter(|rule| self.is_active(rule))
    }

    fn computer(&self) -> Effective {
        let manual = Source {
            owner: Owner::Manual(0),
            apps: vec![String::new()],
            block: false,
            down: self.saved.download_bps,
            up: self.saved.upload_bps,
        };
        let rules = self.active().filter(|rule| rule.target == Target::Computer).map(source);
        let sources: Vec<Source> = rules.chain([manual]).collect();
        effective(&sources, str::to_string).remove("").unwrap_or_default()
    }

    fn computer_rates(&self) -> ComputerRates {
        let computer = self.computer();
        (computer.down.map(|r| r.bps), computer.up.map(|r| r.bps))
    }

    fn answer(&self, rule: &AutoRule, db: &Database) -> Value {
        let nothing = Now::default();
        let now = self.now.get(&rule.id).unwrap_or(&nothing);
        let names: Vec<String> = match &rule.target {
            Target::Computer | Target::Websites { .. } => Vec::new(),
            Target::Apps { apps } => apps.iter().map(|app| name_of(db, app)).collect(),
        };
        let mut answer = json!(rule);
        answer["app_names"] = json!(names);
        answer["active"] = json!(now.active);
        answer["next_change"] = json!(now.next_change);
        answer["used_bytes"] = json!(now.used);
        answer["period_start"] = json!(now.period.map(|p| p.0));
        answer["period_end"] = json!(now.period.map(|p| p.1));
        let is_about_sites = matches!(rule.target, Target::Websites { .. });
        let error = if is_about_sites { &self.site_error } else { &self.error };
        answer["error"] = json!(now.error.as_ref().or(error.as_ref()));
        answer
    }
}

pub fn name_of(db: &Database, exe_path: &str) -> String {
    db.connection()
        .query_row("SELECT name FROM apps WHERE exe_path = ?1", [exe_path], |row| row.get(0))
        .unwrap_or_else(|_| nettle_core::app_id::app_name(exe_path))
}

impl Automatic {
    pub fn load(path: PathBuf, enforcer: Arc<Enforcer>, unsaved: Arc<Mutex<Unsaved>>, sites: Arc<Sites>) -> Self {
        let mut state = State::default();
        match read(&path).and_then(|saved: Saved| saved.check().map(|()| saved)) {
            Ok(saved) => state.saved = saved,
            Err(e) => {
                let error = format!(
                    "The automatic rules and the limit of the whole computer cannot be read, so none of them is active ({}: {e}). \
                     Saving a new one replaces the file.",
                    path.display()
                );
                tracing::error!("{error}");
                state.damaged = Some(error);
            }
        }
        Self { path, enforcer, unsaved, sites, state: Mutex::new(state) }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Finds out which rules apply now, and applies them. Call it often: this is also how the use of
    /// data and a change of the clock or the time zone are noticed.
    pub fn evaluate(&self, db: &Database, clock: &Clock) {
        self.evaluate_state(&mut self.state(), db, clock);
    }

    fn evaluate_state(&self, state: &mut State, db: &Database, clock: &Clock) {
        let mut old = std::mem::take(&mut state.now);
        for rule in &state.saved.rules {
            let before = old.remove(&rule.id).unwrap_or_default();
            let was_active = before.active;
            let now = self.look_at(rule, before, db, clock);
            // Turning a rule off has its own line.
            if now.active != was_active && rule.enabled {
                let (action, what) = if now.active { ("enable", "started") } else { ("disable", "ended") };
                let detail = format!("Automatic {} {what}", label(rule));
                if let Err(error) = db.append_fw_log(clock.utc, action, None, &detail, "service") {
                    tracing::warn!(%error, "Could not record a change");
                }
            }
            state.now.insert(rule.id, now);
        }
        self.apply(state);
    }

    fn look_at(&self, rule: &AutoRule, before: Now, db: &Database, clock: &Clock) -> Now {
        let local = clock.local();
        let Some((start, end)) = allowance_period(&rule.when, local) else {
            let next = schedule_next_change(&rule.when, local).filter(|_| rule.enabled);
            return Now {
                active: rule.enabled && schedule_active(&rule.when, local),
                next_change: next.map(|at| clock.to_utc(at)),
                ..Now::default()
            };
        };
        let When::Allowance { bytes, .. } = rule.when else { return Now::default() };
        let period = (clock.to_utc(start), clock.to_utc(end));
        let apps = match &rule.target {
            Target::Computer => None,
            Target::Apps { apps } => Some(apps.as_slice()),
            // Only on a schedule.
            Target::Websites { .. } => return Now::default(),
        };
        let meter = match before.meter.filter(|meter| meter.fits(apps, period.0)) {
            Some(meter) => meter,
            None => match Meter::read(db, &self.unsaved, apps, period.0, clock.utc) {
                Ok(meter) => meter,
                Err(e) => {
                    tracing::warn!(rule = rule.id, error = %e, "Could not read the used data of a rule");
                    return Now {
                        // Until the period ends.
                        active: rule.enabled && before.active && before.period == Some(period),
                        next_change: before.next_change,
                        used: before.used,
                        period: Some(period),
                        meter: None,
                        error: Some(format!("The used data cannot be read: {e}")),
                    };
                }
            },
        };
        let used = meter.used(&self.unsaved);
        let active = rule.enabled && used >= bytes;
        if active {
            if let Err(error) = alert(db, rule, bytes, start, clock.utc) {
                tracing::warn!(%error, "Could not save an alert");
            }
        }
        Now {
            active,
            next_change: active.then_some(period.1),
            used: Some(used),
            period: Some(period),
            meter: Some(meter),
            error: None,
        }
    }

    fn apply(&self, state: &mut State) {
        let sites = state.active().filter_map(|rule| match &rule.target {
            Target::Websites { sites } => Some(sites.clone()),
            _ => None,
        });
        let sites = sites.flatten().collect();
        state.site_error = self.sites.set_scheduled(sites);
        let apps = state.active().filter(|rule| matches!(rule.target, Target::Apps { .. })).map(source).collect();
        let error = self.enforcer.set_automatic(apps, state.computer_rates()).err();
        if let Some(error) = error.as_ref().filter(|e| state.error.as_ref() != Some(e)) {
            tracing::error!(%error, "Could not apply the automatic rules");
        }
        state.error = error;
    }

    /// Saves first, so that what is active is also what comes back after a restart.
    fn change(&self, state: &mut State, saved: Saved) -> Result<(), String> {
        write(&self.path, &saved).map_err(|e| format!("The change could not be saved: {e}"))?;
        state.saved = saved;
        state.damaged = None;
        Ok(())
    }

    pub fn set_computer(&self, down: Option<u64>, up: Option<u64>, db: &Database, clock: &Clock) -> Result<Value, String> {
        if !validate_rate(down) || !validate_rate(up) {
            return Err("Speeds go from 64 KiB/s to 1 GiB/s.".into());
        }
        let mut state = self.state();
        let saved = Saved { download_bps: down, upload_bps: up, ..state.saved.clone() };
        self.change(&mut state, saved)?;
        self.evaluate_state(&mut state, db, clock);
        drop(state);
        Ok(self.computer())
    }

    pub fn computer(&self) -> Value {
        let state = self.state();
        let computer = state.computer();
        let owners: Vec<Owner> = [computer.down, computer.up].into_iter().flatten().map(|rate| rate.owner).collect();
        let source = match owners.as_slice() {
            [] => None,
            owners if owners.iter().any(|o| matches!(o, Owner::Auto(_))) => Some("auto"),
            _ => Some("manual"),
        };
        json!({
            "download_bps": state.saved.download_bps, "upload_bps": state.saved.upload_bps,
            "active_download_bps": computer.down.map(|r| r.bps), "active_upload_bps": computer.up.map(|r| r.bps),
            "source": source,
            "available": self.enforcer.is_active() && state.error.is_none(),
            "error": state.damaged.as_ref().or(state.error.as_ref()),
        })
    }

    /// The paths of the apps must be known already. Returns the rule before the change, if any, and
    /// the answer.
    pub fn save(&self, mut rule: AutoRule, db: &Database, clock: &Clock) -> Result<(Option<AutoRule>, AutoRule, Value), String> {
        rule.name = rule.name.trim().into();
        if let Target::Apps { apps } = &mut rule.target {
            let mut seen = HashSet::new();
            apps.retain(|app| seen.insert(app.clone()));
        }
        check_rule(&rule)?;
        let mut state = self.state();
        let mut saved = state.saved.clone();
        let mut before = None;
        if rule.id == 0 {
            if saved.rules.len() >= MAX_RULES {
                return Err(format!("There can be at most {MAX_RULES} automatic rules."));
            }
            let highest = saved.rules.iter().map(|r| r.id).max().unwrap_or(0);
            rule.id = saved.next_id.max(highest.saturating_add(1)).max(1);
            saved.next_id = rule.id.saturating_add(1);
            saved.rules.push(rule.clone());
        } else {
            let place = saved.rules.iter_mut().find(|r| r.id == rule.id).ok_or_else(|| missing(rule.id))?;
            before = Some(std::mem::replace(place, rule.clone()));
        }
        self.change(&mut state, saved)?;
        self.evaluate_state(&mut state, db, clock);
        let answer = state.answer(&rule, db);
        Ok((before, rule, answer))
    }

    pub fn delete(&self, id: i64, db: &Database, clock: &Clock) -> Result<AutoRule, String> {
        let mut state = self.state();
        let mut saved = state.saved.clone();
        let place = saved.rules.iter().position(|r| r.id == id).ok_or_else(|| missing(id))?;
        let rule = saved.rules.remove(place);
        self.change(&mut state, saved)?;
        self.evaluate_state(&mut state, db, clock);
        Ok(rule)
    }

    pub fn list(&self, db: &Database) -> Value {
        let state = self.state();
        let rules: Vec<Value> = state.saved.rules.iter().map(|rule| state.answer(rule, db)).collect();
        json!({ "rules": rules, "error": state.damaged })
    }

    /// The paths that this rule names. Empty if there is no such rule.
    pub fn apps_of(&self, id: i64) -> Vec<String> {
        match self.state().saved.rules.iter().find(|r| r.id == id).map(|r| &r.target) {
            Some(Target::Apps { apps }) => apps.clone(),
            _ => Vec::new(),
        }
    }

    /// The active rule that blocks this app, if any.
    pub fn blocks(&self, exe_path: &str) -> Option<AutoRule> {
        let state = self.state();
        let blocks = |rule: &&AutoRule| {
            rule.then == Then::Block && matches!(&rule.target, Target::Apps { apps } if apps.iter().any(|a| a == exe_path))
        };
        let found = state.active().find(blocks).cloned();
        found
    }

    /// Turns everything off and keeps the rules. Returns how many rules were on, and whether the
    /// computer had a limit.
    pub fn panic(&self) -> Result<(usize, bool), String> {
        let mut state = self.state();
        let off = (
            state.saved.rules.iter().filter(|r| r.enabled).count(),
            state.saved.download_bps.or(state.saved.upload_bps).is_some(),
        );
        state.saved.rules.iter_mut().for_each(|rule| rule.enabled = false);
        (state.saved.download_bps, state.saved.upload_bps) = (None, None);
        for now in state.now.values_mut() {
            (now.active, now.next_change) = (false, None);
        }
        self.apply(&mut state);
        if let Some(error) = &state.error {
            return Err(error.clone());
        }
        // A file that cannot be read has no effect, and somebody may want to repair it.
        if state.damaged.is_none() && off != (0, false) {
            write(&self.path, &state.saved).map_err(|e| format!("The change could not be saved: {e}"))?;
        }
        Ok(off)
    }

    /// The limit of the whole computer that applies now, and the number of active rules.
    pub fn summary(&self) -> (ComputerRates, usize) {
        let state = self.state();
        let active = state.active().count();
        (state.computer_rates(), active)
    }
}

fn missing(id: i64) -> String {
    format!("There is no automatic rule {id}.")
}

fn alert(db: &Database, rule: &AutoRule, bytes: u64, start: i64, now: i64) -> Result<(), StorageError> {
    let settings = db.read_alert_settings()?;
    if !settings.history_data_plan {
        return Ok(());
    }
    let amount = format_bytes(bytes, settings.binary_units);
    let who = match &rule.target {
        Target::Computer => "this computer".to_string(),
        Target::Apps { apps } => match apps.as_slice() {
            [app] => name_of(db, app),
            [app, others @ ..] => format!("{} and {} more", name_of(db, app), others.len()),
            [] => return Ok(()),
        },
        Target::Websites { .. } => return Ok(()),
    };
    let name = if rule.name.is_empty() { String::new() } else { format!(" ({})", rule.name) };
    let what = if rule.then == Then::Block { "Blocked" } else { "Slowed down" };
    // By the calendar, so another time zone does not make it a new period.
    let (year, month, day) = civil_from_days(start.div_euclid(86_400));
    db.insert_alert_if_new(
        // The kind of the data plan, as on Windows. Older apps know no other one that fits.
        "data-plan",
        "high",
        None,
        &format!("Data allowance used up: {who}{name}"),
        &format!("All {amount} used. {what} until the next period starts."),
        &json!({ "auto_rule_id": rule.id, "limit_bytes": bytes, "toast_enabled": settings.toast_data_plan }).to_string(),
        &format!("auto-rule:{}:{year}-{month:02}-{day:02}", rule.id),
        now,
    )
    .map(|_| ())
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;
    use crate::allowance::tests::batch;
    use nettle_core::storage::AlertQuery;

    /// Monday, 1 March 2027, 12:00 UTC.
    const NOON: i64 = 1_803_902_400;
    const DAY: i64 = 86_400;

    struct Test {
        folder: PathBuf,
        db: Database,
        unsaved: Arc<Mutex<Unsaved>>,
        auto: Automatic,
    }

    impl Test {
        fn new(name: &str) -> Self {
            let folder = std::env::temp_dir().join(format!("nettle-auto-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&folder);
            std::fs::create_dir_all(&folder).unwrap();
            let unsaved = Arc::new(Mutex::new(Unsaved::default()));
            let auto = Self::load(&folder, &unsaved);
            Self { folder, db: Database::open_in_memory().unwrap(), unsaved, auto }
        }

        fn load(folder: &Path, unsaved: &Arc<Mutex<Unsaved>>) -> Automatic {
            let sites = crate::sites::tests::sites_in(folder);
            Automatic::load(folder.join("auto-rules.json"), Arc::default(), Arc::clone(unsaved), sites)
        }

        fn restart(&mut self) {
            self.auto = Self::load(&self.folder, &self.unsaved);
        }

        fn save(&self, rule: Value) -> Result<Value, String> {
            self.auto.save(serde_json::from_value(rule).unwrap(), &self.db, &utc(NOON)).map(|r| r.2)
        }

        fn at(&self, now: i64) -> Value {
            self.auto.evaluate(&self.db, &utc(now));
            self.auto.list(&self.db)["rules"].clone()
        }

        fn alerts(&self) -> usize {
            self.db.read_alerts(&AlertQuery { limit: 50, ..Default::default() }).unwrap().len()
        }
    }

    impl Drop for Test {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.folder);
        }
    }

    fn utc(now: i64) -> Clock<'static> {
        Clock { utc: now, offset: &|_| 0 }
    }

    fn night() -> Value {
        json!({
            "id": null, "name": " Night ", "target": { "kind": "apps", "apps": ["/opt/game", "/opt/game"] },
            "when": { "kind": "schedule", "days": [1], "from": "22:00", "to": "07:00" }, "then": { "kind": "block" },
        })
    }

    fn data(bytes: u64) -> Value {
        json!({
            "target": { "kind": "apps", "apps": ["/opt/game"] },
            "when": { "kind": "allowance", "bytes": bytes, "period": "day" },
            "then": { "kind": "limit", "down": 65536, "up": null },
        })
    }

    #[test]
    fn a_schedule_starts_and_ends_and_survives_a_restart() {
        let mut test = Test::new("schedule");
        let rule = test.save(night()).unwrap();
        assert_eq!((&rule["id"], &rule["name"], &rule["active"]), (&json!(1), &json!("Night"), &json!(false)));
        assert_eq!((&rule["app_names"], &rule["next_change"]), (&json!(["game"]), &json!(NOON + 10 * 3600)));
        assert_eq!((&rule["used_bytes"], &rule["period_end"], &rule["error"]), (&Value::Null, &Value::Null, &Value::Null));
        test.restart();
        let rule = &test.at(NOON + 11 * 3600)[0];
        assert_eq!((&rule["active"], &rule["next_change"]), (&json!(true), &json!(NOON + 19 * 3600)));
        assert_eq!(test.auto.blocks("/opt/game").map(|r| label(&r)), Some("rule 1 \"Night\"".into()));
        assert!(test.auto.blocks("/opt/other").is_none());
        assert_eq!(test.at(NOON + 19 * 3600)[0]["active"], false);
        assert_eq!(test.auto.delete(1, &test.db, &utc(NOON)).unwrap().id, 1);
        assert!(test.auto.delete(1, &test.db, &utc(NOON)).is_err());
        // A number is not used again.
        test.restart();
        assert_eq!(test.save(night()).unwrap()["id"], 2);
    }

    #[test]
    fn an_allowance_runs_out_and_starts_again() {
        let mut test = Test::new("allowance");
        test.db.flush_batch(&batch("/opt/game", NOON - 60, &[("8.8.8.8", 700), ("10.0.0.1", 9000)]), 500).unwrap();
        let rule = test.save(data(1000)).unwrap();
        assert_eq!((&rule["used_bytes"], &rule["active"], &rule["next_change"]), (&json!(700), &json!(false), &Value::Null));
        assert_eq!((&rule["period_start"], &rule["period_end"]), (&json!(NOON - DAY / 2), &json!(NOON + DAY / 2)));
        test.unsaved.lock().unwrap().internet.add("/opt/game", 300);
        let rule = &test.at(NOON + 5)[0];
        assert_eq!((&rule["used_bytes"], &rule["active"], &rule["next_change"]), (&json!(1000), &json!(true), &rule["period_end"]));
        test.at(NOON + 10);
        assert_eq!(test.alerts(), 1);

        // Raising the amount ends it.
        let mut more = data(5000);
        more["id"] = json!(1);
        assert_eq!(test.save(more.clone()).unwrap()["active"], false);
        // Switched off, it still counts.
        (more["enabled"], more["when"]["bytes"]) = (json!(false), json!(10));
        let rule = test.save(more.clone()).unwrap();
        assert_eq!((&rule["used_bytes"], &rule["active"]), (&json!(1000), &json!(false)));
        more["enabled"] = json!(true);
        assert_eq!(test.save(more).unwrap()["active"], true);
        assert_eq!(test.alerts(), 1, "one for each period");

        // The next day begins at nothing.
        let traffic = batch("/opt/game", NOON, &[("8.8.8.8", 300)]);
        test.db.flush_batch(&traffic, 500).unwrap();
        test.unsaved.lock().unwrap().saved(&traffic);
        let rule = &test.at(NOON + DAY)[0];
        assert_eq!((&rule["used_bytes"], &rule["active"]), (&json!(0), &json!(false)));
        test.unsaved.lock().unwrap().internet.add("/opt/game", 10);
        assert_eq!(test.at(NOON + DAY + 5)[0]["active"], true);
        assert_eq!(test.alerts(), 2);
    }

    #[test]
    fn the_lower_limit_of_the_computer_applies() {
        let test = Test::new("computer");
        assert_eq!(test.auto.computer()["source"], Value::Null);
        assert!(test.auto.set_computer(Some(1), None, &test.db, &utc(NOON)).is_err());
        let limit = test.auto.set_computer(Some(300_000), Some(200_000), &test.db, &utc(NOON)).unwrap();
        assert_eq!((&limit["active_download_bps"], &limit["source"]), (&json!(300_000), &json!("manual")));
        let mut rule = json!({
            "target": { "kind": "computer" }, "then": { "kind": "limit", "down": 100_000, "up": 400_000 },
            "when": { "kind": "schedule", "days": [1, 2, 3, 4, 5, 6, 7], "from": "00:00", "to": "00:00" },
        });
        assert_eq!(test.save(rule.clone()).unwrap()["active"], true);
        assert_eq!(test.auto.computer(), json!({
            "download_bps": 300_000, "upload_bps": 200_000, "active_download_bps": 100_000, "active_upload_bps": 200_000,
            "source": "auto", "available": false, "error": null,
        }));
        assert_eq!(test.auto.summary(), ((Some(100_000), Some(200_000)), 1));
        rule["then"] = json!({ "kind": "block" });
        assert!(test.save(rule).is_err());

        assert_eq!(test.auto.panic(), Ok((1, true)));
        assert_eq!(test.auto.summary(), ((None, None), 0));
        assert_eq!((&test.at(NOON)[0]["enabled"], &test.auto.computer()["download_bps"]), (&json!(false), &Value::Null));
        assert_eq!(test.auto.panic(), Ok((0, false)));
    }

    #[test]
    fn a_damaged_file_is_left_alone_until_something_is_saved() {
        let mut test = Test::new("damaged");
        let path = test.folder.join("auto-rules.json");
        for bad in ["{", r#"{"next_id":1,"rules":[],"download_bps":5}"#] {
            std::fs::write(&path, bad).unwrap();
            test.restart();
            let list = test.auto.list(&test.db);
            assert!(list["error"].is_string() && list["rules"] == json!([]), "{bad}");
            assert!(test.auto.computer()["error"].is_string());
            assert_eq!(test.auto.panic(), Ok((0, false)));
            assert_eq!(std::fs::read_to_string(&path).unwrap(), bad);
        }
        test.save(night()).unwrap();
        assert_eq!(test.auto.list(&test.db)["error"], Value::Null);
        // A newer version may know more.
        let text = std::fs::read_to_string(&path).unwrap().replacen('{', r#"{"new": 1,"#, 1);
        std::fs::write(&path, text).unwrap();
        test.restart();
        assert_eq!(test.at(NOON).as_array().unwrap().len(), 1);
    }

    #[test]
    fn local_time_is_right_on_both_sides_of_a_clock_change() {
        // Germany: on 28 March 2027 at 01:00 UTC the offset goes from one hour to two.
        let change = 1_806_195_600;
        let offset = move |at: i64| if at < change { 3600 } else { 7200 };
        let clock = Clock { utc: change - 3600, offset: &offset };
        assert_eq!(clock.local(), change);
        assert_eq!(clock.to_utc(change - 7200), change - 10_800);
        // 07:00 on that morning is 05:00 UTC.
        assert_eq!(clock.to_utc(change + 6 * 3600), change + 4 * 3600);
        for hours in [-30, -3, 0, 3, 5, 30] {
            let at = change + hours * 3600;
            assert_eq!(clock.to_utc(at + offset(at)), at, "{hours}");
        }
    }

    #[test]
    fn a_schedule_blocks_websites() {
        let mut test = Test::new("websites");
        let mut rule = night();
        rule["target"] = json!({ "kind": "websites", "sites": ["video.com"] });
        let blocked = |test: &Test| test.auto.sites.check("m.video.com").unwrap()["reason"].clone();
        assert_eq!(test.save(rule.clone()).unwrap()["app_names"], json!([]));
        assert_eq!(blocked(&test), Value::Null);
        let night = NOON + 11 * 3600;
        assert_eq!((&test.at(night)[0]["active"], blocked(&test)), (&json!(true), json!("schedule")));
        test.restart();
        test.at(night);
        assert_eq!(blocked(&test), "schedule");
        test.auto.panic().unwrap();
        assert_eq!(blocked(&test), Value::Null);
        rule["when"] = json!({ "kind": "allowance", "period": "day", "bytes": 1, "reset_day": 1 });
        assert!(test.save(rule).is_err());
    }
}
