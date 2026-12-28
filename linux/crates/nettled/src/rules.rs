// SPDX-License-Identifier: GPL-3.0-or-later

//! Changes to blocks, speed limits and automatic rules. The database holds what people asked for, and
//! `enforce.rs` makes the kernel match it.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use nettle_core::app_id::app_name;
use nettle_core::firewall::{current_exe_path, testing_rule_ttl_secs, validate_blockable_app, ALL_PROFILES};
use nettle_core::storage::{tz_offset_at, AppInfoRow, Database};
use nettle_rules::{AutoRule, Target};
use serde_json::{json, Value};

use crate::automatic::{label, Automatic, Clock};
use crate::enforce::{ComputerRates, Enforcer};
use crate::history::Unsaved;
use crate::now_utc_secs;
use crate::protection::{countries, vpn_guard, Protection};
use crate::sites::{self, Sites};
use crate::speed_limits::{SpeedLimit, SpeedManager};

pub struct Rules {
    /// Held during every change, so two commands cannot overtake each other.
    db: Mutex<Database>,
    enforcer: Arc<Enforcer>,
    limits: SpeedManager,
    automatic: Automatic,
    pub protection: Protection,
    pub sites: Arc<Sites>,
}

fn clock() -> Clock<'static> {
    Clock { utc: now_utc_secs(), offset: &tz_offset_at }
}

fn speed(limit: Option<u64>) -> String {
    limit.map_or_else(|| "no limit".into(), |s| format!("{}/s", nettle_core::alerts::format_bytes(s, false)))
}

/// `nettle log` shows it.
fn log(db: &Database, action: &str, detail: &str) {
    if let Err(error) = db.append_fw_log(now_utc_secs(), action, None, detail, "cli") {
        tracing::warn!(%error, detail, "Could not record a change");
    }
}

fn text(e: impl std::fmt::Display) -> String {
    e.to_string()
}

impl Rules {
    pub fn load(
        db_path: &Path,
        limits_path: PathBuf,
        automatic_path: PathBuf,
        enforcer: Arc<Enforcer>,
        unsaved: Arc<Mutex<Unsaved>>,
        protection: Protection,
        sites: Arc<Sites>,
    ) -> Result<Self, String> {
        let db = Database::open(db_path).map_err(text)?;
        let limits = SpeedManager::new(limits_path, &db, Arc::clone(&enforcer));
        let automatic = Automatic::load(automatic_path, Arc::clone(&enforcer), unsaved, Arc::clone(&sites));
        let rules = Self { db: Mutex::new(db), enforcer, limits, automatic, protection, sites };
        rules.expire()?;
        rules.evaluate();
        if let Some(error) = rules.limits.status().error {
            tracing::error!("{error}");
        }
        Ok(rules)
    }

    fn db(&self) -> std::sync::MutexGuard<'_, Database> {
        self.db.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn enforce(&self, db: &Database) -> Result<(), String> {
        self.enforcer.set_blocks(&db.read_fw_rules().map_err(text)?)
    }

    /// Removes blocks whose time is up, and applies the rest.
    pub fn expire(&self) -> Result<(), String> {
        let mut db = self.db();
        let now = now_utc_secs();
        for rule in db.read_fw_rules().map_err(text)? {
            if rule.expires_at.is_some_and(|at| at <= now) {
                db.delete_fw_rule(rule.id, now, "expire", "service").map_err(text)?;
            }
        }
        self.enforce(&db)
    }

    /// Starts and ends automatic rules.
    pub fn evaluate(&self) {
        self.automatic.evaluate(&self.db(), &clock());
    }

    /// Finds a known app, or registers a program given by its full path.
    fn app(&self, db: &mut Database, query: &str) -> Result<AppInfoRow, String> {
        let now = now_utc_secs();
        let known = db.read_apps_with_today_totals(now, 0).map_err(text)?;
        let known_app = crate::api::find_app(&known, query);
        if !query.starts_with('/') || known_app.is_ok() {
            return known_app.map(|a| AppInfoRow {
                id: a.app_id,
                exe_path: a.exe_path.clone(),
                name: a.name.clone(),
            });
        }
        // The kernel reports programs by their real location, not through links.
        let path = std::fs::canonicalize(query).map_err(|e| format!("Cannot use {query}: {e}"))?;
        if !path.is_file() {
            return Err(format!("{} is not a program.", path.display()));
        }
        let mut start = [0u8; 2];
        let read = std::fs::File::open(&path).and_then(|mut f| std::io::Read::read_exact(&mut f, &mut start));
        if read.is_ok() && &start == b"#!" {
            return Err(format!(
                "{} is a script. Start it once, then use the name of the program it runs from `nettle apps`.",
                path.display()
            ));
        }
        let path = path.to_str().ok_or("The path is not valid text.")?.to_string();
        validate_blockable_app(&path, current_exe_path().as_deref()).map_err(text)?;
        db.ensure_app_for_exe(&path, &app_name(&path), now).map_err(text)
    }

    /// With `replace`, a direction that is not named is unblocked in the same step.
    pub fn block(
        &self,
        query: &str,
        directions: &[&str],
        seconds: Option<i64>,
        replace: bool,
    ) -> Result<Value, String> {
        if directions.is_empty() || directions.iter().any(|d| !matches!(*d, "in" | "out")) {
            return Err("The direction must be in, out or both.".into());
        }
        if seconds.is_some_and(|s| !(1..=366 * 86_400).contains(&s)) {
            return Err("The time must be between 1 second and 1 year.".into());
        }
        let mut db = self.db();
        let app = self.app(&mut db, query)?;
        validate_blockable_app(&app.exe_path, current_exe_path().as_deref()).map_err(text)?;
        let now = now_utc_secs();
        let seconds = seconds.into_iter().chain(testing_rule_ttl_secs()).min();
        let expires_at = seconds.map(|s| now + s);
        for direction in directions {
            db.upsert_fw_rule(app.id, direction, "block", ALL_PROFILES, now, expires_at, "user", "cli")
                .map_err(text)?;
        }
        if replace {
            for rule in db.read_fw_rules().map_err(text)? {
                if rule.app_id == app.id && !directions.contains(&rule.direction.as_str()) {
                    db.delete_fw_rule(rule.id, now, "delete", "cli").map_err(text)?;
                }
            }
        }
        self.enforce(&db)?;
        Ok(json!({ "app": app.name, "exe_path": app.exe_path, "expires_at": expires_at }))
    }

    pub fn unblock(&self, query: &str) -> Result<Value, String> {
        let mut db = self.db();
        let app = self.app(&mut db, query)?;
        let mut removed = 0;
        for rule in db.read_fw_rules().map_err(text)?.iter().filter(|r| r.app_id == app.id) {
            db.delete_fw_rule(rule.id, now_utc_secs(), "delete", "cli").map_err(text)?;
            removed += 1;
        }
        self.enforce(&db)?;
        let rule = self.automatic.blocks(&app.exe_path);
        if removed == 0 {
            return Err(match rule {
                Some(rule) => format!(
                    "{} is blocked by the automatic {}. Turn it off with: nettle auto off {}",
                    app.name, label(&rule), rule.id
                ),
                None => format!("{} is not blocked.", app.name),
            });
        }
        let still = rule.map(|rule| json!({ "id": rule.id, "name": rule.name }));
        Ok(json!({ "app": app.name, "exe_path": app.exe_path, "still_blocked_by": still }))
    }

    pub fn list(&self) -> Result<Value, String> {
        let rules = self.db().read_fw_rules().map_err(text)?;
        Ok(json!({ "rules": rules }))
    }

    /// Changes only the directions given, or with `replace` removes the limit of the other one.
    /// `off` removes both.
    pub fn limit(
        &self,
        query: &str,
        down: Option<u64>,
        up: Option<u64>,
        off: bool,
        replace: bool,
    ) -> Result<Value, String> {
        if !off && down.is_none() && up.is_none() {
            return Err("Give a speed with --down or --up, or use --off.".into());
        }
        let app = {
            let mut db = self.db();
            self.app(&mut db, query)?
        };
        let current = self.limits.status().limits.into_iter().find(|l| l.app_id == app.id);
        if off && current.is_none() {
            return Err(format!("{} has no speed limit.", app.name));
        }
        let current = current.filter(|_| !off && !replace);
        let limit = SpeedLimit {
            app_id: app.id,
            group_id: None,
            download_bps: down.or(current.as_ref().and_then(|l| l.download_bps)),
            upload_bps: up.or(current.as_ref().and_then(|l| l.upload_bps)),
        };
        let answer = json!({
            "app": app.name, "exe_path": app.exe_path,
            "download_bps": limit.download_bps, "upload_bps": limit.upload_bps,
        });
        let (action, detail) = if off {
            ("delete", format!("Speed limit removed: {} ({})", app.name, app.exe_path))
        } else {
            let (down, up) = (speed(limit.download_bps), speed(limit.upload_bps));
            ("create", format!("Speed limit: {} ({}) down {down}, up {up}", app.name, app.exe_path))
        };
        self.limits.set(limit, Some(app))?;
        log(&self.db(), action, &detail);
        Ok(answer)
    }

    pub fn limits(&self) -> Result<Value, String> {
        let status = self.limits.status();
        let db = self.db();
        let mut rows = Vec::new();
        for limit in &status.limits {
            if let Some(app) = db.read_app_by_id(limit.app_id).map_err(text)? {
                rows.push(json!({
                    "app": app.name, "exe_path": app.exe_path,
                    "download_bps": limit.download_bps, "upload_bps": limit.upload_bps,
                }));
            }
        }
        Ok(json!({ "limits": rows, "error": status.error }))
    }

    pub fn computer_limit(&self) -> Value {
        self.automatic.computer()
    }

    /// Two times `None` removes the limit.
    pub fn set_computer_limit(&self, down: Option<u64>, up: Option<u64>) -> Result<Value, String> {
        let db = self.db();
        let answer = self.automatic.set_computer(down, up, &db, &clock())?;
        if (down, up) == (None, None) {
            log(&db, "delete", "Speed limit of the whole computer removed");
        } else {
            let detail = format!("Speed limit of the whole computer: down {}, up {}", speed(down), speed(up));
            log(&db, "create", &detail);
        }
        Ok(answer)
    }

    pub fn automatic_rules(&self) -> Value {
        self.automatic.list(&self.db())
    }

    pub fn apps_of_rule(&self, id: i64) -> Vec<String> {
        self.automatic.apps_of(id)
    }

    /// Apps can be given by name or path, as for a block, and websites as people type them.
    pub fn save_automatic_rule(&self, rule: Value) -> Result<Value, String> {
        let mut rule: AutoRule = serde_json::from_value(rule).map_err(|e| format!("This is not a rule: {e}."))?;
        if let Target::Websites { sites } = &mut rule.target {
            *sites = sites::sites(sites)?;
        }
        // Before anything is looked up or registered.
        rule.validate()?;
        let mut db = self.db();
        if let Target::Apps { apps } = &mut rule.target {
            // One that the rule names already stays as it is, even if that program is gone.
            let kept = self.automatic.apps_of(rule.id);
            for app in apps.iter_mut().filter(|app| !kept.contains(app)) {
                *app = self.app(&mut db, app)?.exe_path;
            }
        }
        let (before, rule, answer) = self.automatic.save(rule, &db, &clock())?;
        let (action, what) = match before {
            None => ("create", "added"),
            Some(before) if before.enabled != rule.enabled => {
                if rule.enabled { ("enable", "turned on") } else { ("disable", "turned off") }
            }
            Some(_) => ("create", "changed"),
        };
        log(&db, action, &format!("Automatic {} {what}", label(&rule)));
        Ok(answer)
    }

    pub fn delete_automatic_rule(&self, id: i64) -> Result<Value, String> {
        let db = self.db();
        let rule = self.automatic.delete(id, &db, &clock())?;
        log(&db, "delete", &format!("Automatic {} removed", label(&rule)));
        Ok(json!({}))
    }

    /// Apps by name or path. One that is in `kept` stays as it is, even if that program is gone.
    fn paths(&self, apps: Vec<String>, kept: &[String]) -> Result<Vec<String>, String> {
        let mut db = self.db();
        let path = |app: String| if kept.contains(&app) { Ok(app) } else { self.app(&mut db, &app).map(|a| a.exe_path) };
        apps.into_iter().map(path).collect()
    }

    pub fn set_countries(&self, enabled: bool, codes: Vec<String>, except_apps: Vec<String>) -> Result<Value, String> {
        let settings = countries::Settings { enabled, codes, except_apps: Vec::new() };
        // Before anything is looked up or registered.
        settings.clone().tidy().check()?;
        let except_apps = self.paths(except_apps, &self.protection.excepted_apps())?;
        self.protection.set_countries(countries::Settings { except_apps, ..settings })?;
        let answer = self.protection.countries();
        if enabled {
            let codes: Vec<&str> = answer["codes"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
            log(&self.db(), "enable", &format!("Blocked countries: {}", codes.join(" ")));
        } else {
            log(&self.db(), "disable", "Blocking of countries turned off");
        }
        Ok(answer)
    }

    pub fn set_ask(&self, mode: &str) -> Result<Value, String> {
        let on = match mode {
            "ask" => true,
            "off" => false,
            _ => return Err("The mode must be ask or off.".into()),
        };
        let db = self.db();
        let known = db.read_apps_with_today_totals(now_utc_secs(), 0).map_err(text)?;
        self.protection.set_ask(on, known.into_iter().map(|app| (app.exe_path, app.name)).collect())?;
        let (action, what) = if on { ("enable", "on") } else { ("disable", "off") };
        log(&db, action, &format!("Asking about new programs turned {what}"));
        Ok(self.protection.ask())
    }

    /// Programs that wait or have an answer come first, then all that Nettle knows.
    fn asked_path(&self, query: &str) -> Result<String, String> {
        match self.protection.find_asked(query) {
            Some(path) => Ok(path),
            None => self.app(&mut self.db(), query).map(|app| app.exe_path),
        }
    }

    pub fn answer_ask(&self, query: &str, allow: bool, how_long: &str) -> Result<Value, String> {
        let until_restart = match how_long {
            "always" => false,
            "restart" => true,
            _ => return Err("The answer must be for always or restart.".into()),
        };
        let path = self.asked_path(query)?;
        self.protection.answer(&path, allow, until_restart)?;
        let (action, what) = if allow { ("disable", "allowed to connect") } else { ("create", "not allowed to connect") };
        let end = if until_restart { " until the next restart" } else { "" };
        log(&self.db(), action, &format!("{path} is {what}{end}"));
        Ok(self.protection.ask())
    }

    pub fn forget_ask(&self, query: &str) -> Result<Value, String> {
        let path = self.asked_path(query)?;
        self.protection.forget(&path)?;
        log(&self.db(), "delete", &format!("Answer about {path} removed"));
        Ok(self.protection.ask())
    }

    pub fn set_vpn_guard(
        &self,
        enabled: bool,
        adapter: Option<String>,
        programs: Vec<String>,
        allow_lan: bool,
    ) -> Result<Value, String> {
        let settings = vpn_guard::Settings { enabled, adapter, programs: Vec::new(), allow_lan };
        settings.clone().tidy().check()?;
        let programs = self.paths(programs, &self.protection.guard_programs())?;
        self.protection.set_guard(vpn_guard::Settings { programs, ..settings })?;
        let answer = self.protection.guard();
        if enabled {
            let adapter = answer["adapter"].as_str().unwrap_or_default();
            log(&self.db(), "enable", &format!("VPN guard: internet only through {adapter}"));
        } else {
            log(&self.db(), "disable", "VPN guard turned off");
        }
        Ok(answer)
    }

    /// The change log is not the place for names of websites.
    pub fn set_sites(&self, settings: sites::Settings) -> Result<Value, String> {
        self.sites.set(settings)?;
        let answer = self.sites.status();
        if answer["enabled"] == true {
            let count = |field: &str| answer[field].as_array().map_or(0, Vec::len);
            let lists = answer["lists"].as_array().into_iter().flatten().filter(|list| list["on"] == true);
            let lists: Vec<&str> = lists.filter_map(|list| list["id"].as_str()).collect();
            let lists = if lists.is_empty() { "none".into() } else { lists.join(" ") };
            let (blocked, allowed) = (count("blocked"), count("allowed"));
            log(&self.db(), "enable", &format!("Websites: {blocked} blocked, {allowed} allowed, block lists: {lists}"));
        } else {
            log(&self.db(), "disable", "Blocking of websites turned off");
        }
        Ok(answer)
    }

    pub fn panic(&self) -> Result<Value, String> {
        // Free the network first. Saving that comes second.
        let freed = self.enforcer.set_blocks(&[]);
        let freed = freed.and(self.enforcer.set_automatic(Vec::new(), (None, None)));
        let protection = self.protection.panic();
        let sites = self.sites.panic();
        let limits = self.limits.clear();
        let db = &mut self.db();
        let automatic = self.automatic.panic();
        let blocks = db.delete_all_fw_rules_on_panic(now_utc_secs(), "cli").map_err(text);
        freed?;
        let (rules, computer) = automatic?;
        if rules > 0 || computer {
            log(db, "disable", "Automatic rules and the limit of the whole computer turned off");
        }
        let [countries, ask, vpn_guard] = protection?;
        if countries || ask || vpn_guard {
            log(db, "disable", "Blocked countries, asking about new programs, and the VPN guard turned off");
        }
        let sites = sites?;
        if sites {
            log(db, "disable", "Blocking of websites turned off");
        }
        Ok(json!({
            "blocks": blocks?, "limits": limits?, "auto_rules": rules, "computer_limit": computer,
            "countries": countries, "ask": ask, "vpn_guard": vpn_guard, "sites": sites,
        }))
    }

    /// The limit of the whole computer that applies now, and the number of active automatic rules.
    pub fn automatic_summary(&self) -> (ComputerRates, usize) {
        self.automatic.summary()
    }

    /// (blocked apps, limited apps)
    pub fn counts(&self) -> (usize, usize) {
        let rules = self.db().read_fw_rules().unwrap_or_default();
        let apps: std::collections::HashSet<i64> = rules.iter().map(|r| r.app_id).collect();
        (apps.len(), self.limits.status().limits.len())
    }
}
