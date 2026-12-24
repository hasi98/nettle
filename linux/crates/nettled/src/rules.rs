// SPDX-License-Identifier: GPL-3.0-or-later

//! Changes to blocks and speed limits. The database holds what people asked for, and
//! `enforce.rs` makes the kernel match it.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use nettle_core::firewall::{current_exe_path, testing_rule_ttl_secs, validate_blockable_app, ALL_PROFILES};
use nettle_core::storage::{AppInfoRow, Database};
use serde_json::{json, Value};

use crate::enforce::Enforcer;
use crate::now_utc_secs;
use crate::speed_limits::{SpeedLimit, SpeedManager};

pub struct Rules {
    /// Held during every change, so two commands cannot overtake each other.
    db: Mutex<Database>,
    enforcer: Arc<Enforcer>,
    limits: SpeedManager,
}

fn text(e: impl std::fmt::Display) -> String {
    e.to_string()
}

impl Rules {
    pub fn load(db_path: &Path, limits_path: PathBuf, enforcer: Arc<Enforcer>) -> Result<Self, String> {
        let db = Database::open(db_path).map_err(text)?;
        let limits = SpeedManager::new(limits_path, &db, Arc::clone(&enforcer));
        let rules = Self { db: Mutex::new(db), enforcer, limits };
        rules.expire()?;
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
        let name = path.file_name().unwrap_or_default().to_string_lossy().to_string();
        let path = path.to_str().ok_or("The path is not valid text.")?.to_string();
        validate_blockable_app(&path, current_exe_path().as_deref()).map_err(text)?;
        db.ensure_app_for_exe(&path, &name, now).map_err(text)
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
        if removed == 0 {
            return Err(format!("{} is not blocked.", app.name));
        }
        Ok(json!({ "app": app.name, "exe_path": app.exe_path }))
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
        let speed = |limit: Option<u64>| {
            limit.map_or_else(|| "no limit".into(), |s| format!("{}/s", nettle_core::alerts::format_bytes(s, false)))
        };
        let (action, detail) = if off {
            ("delete", format!("Speed limit removed: {} ({})", app.name, app.exe_path))
        } else {
            let (down, up) = (speed(limit.download_bps), speed(limit.upload_bps));
            ("create", format!("Speed limit: {} ({}) down {down}, up {up}", app.name, app.exe_path))
        };
        self.limits.set(limit, Some(app))?;
        if let Err(error) = self.db().append_fw_log(now_utc_secs(), action, None, &detail, "cli") {
            tracing::warn!(%error, "Could not record the change of a speed limit");
        }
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

    pub fn panic(&self) -> Result<Value, String> {
        // Free the network first. Saving that comes second.
        let freed = self.enforcer.set_blocks(&[]);
        let limits = self.limits.clear();
        let blocks = self.db().delete_all_fw_rules_on_panic(now_utc_secs(), "cli").map_err(text);
        freed?;
        Ok(json!({ "blocks": blocks?, "limits": limits? }))
    }

    /// (blocked apps, limited apps)
    pub fn counts(&self) -> (usize, usize) {
        let rules = self.db().read_fw_rules().unwrap_or_default();
        let apps: std::collections::HashSet<i64> = rules.iter().map(|r| r.app_id).collect();
        (apps.len(), self.limits.status().limits.len())
    }
}
