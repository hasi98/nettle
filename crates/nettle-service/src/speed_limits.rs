// SPDX-License-Identifier: GPL-3.0-or-later
//! Persisted, opt-in application speed limits. No driver is opened until a
//! nonempty, validated configuration is activated.
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use nettle_core::firewall::{current_install_dir, validate_blockable_app};
use nettle_core::storage::{AppInfoRow, Database};
use serde::{Deserialize, Serialize};

use crate::divert::{default_directory, Divert};
use crate::speed_engine::{Engine, EngineRule};

const MIN_RATE: u64 = 64 * 1024;
const MAX_RATE: u64 = 1024 * 1024 * 1024;
const MAX_APPS: usize = 64;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SpeedLimit {
    pub app_id: i64,
    #[serde(default)]
    pub group_id: Option<i64>,
    pub upload_bps: Option<u64>,
    pub download_bps: Option<u64>,
}

#[derive(Serialize, Deserialize)]
struct SavedLimit {
    #[serde(flatten)]
    limit: SpeedLimit,
    exe_path: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SpeedStatus {
    pub limits: Vec<SpeedLimit>,
    pub available: bool,
    pub error: Option<String>,
}

struct State {
    rules: BTreeMap<i64, (SpeedLimit, String)>,
    engine: Option<Engine>,
    error: Option<String>,
    config_error: Option<String>,
}

pub struct SpeedManager {
    path: PathBuf,
    state: Mutex<State>,
}

fn validate_rate(rate: Option<u64>) -> bool {
    rate.is_none_or(|r| (MIN_RATE..=MAX_RATE).contains(&r))
}

pub(crate) fn validate_app(app: &AppInfoRow) -> Result<(), String> {
    if app.id <= 0 || !Path::new(&app.exe_path).is_absolute() {
        return Err("A known absolute application path is required.".into());
    }
    validate_blockable_app(&app.exe_path, current_install_dir().as_deref())
        .map_err(|e| format!("{e:?}"))?;
    let windows = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let root = windows.trim_end_matches(['\\', '/']).to_ascii_lowercase();
    let path = app.exe_path.to_ascii_lowercase().replace('/', "\\");
    if path.starts_with(&(root + "\\")) {
        return Err("Windows system applications cannot be speed limited.".into());
    }
    Ok(())
}

fn assets() -> Result<(), String> {
    let dir = default_directory().map_err(|e| e.to_string())?;
    Divert::load(&dir.join("WinDivert.dll"))
        .map(|_| ())
        .map_err(|e| format!("WinDivert files are unavailable or invalid: {e}"))
}

fn start(rules: &BTreeMap<i64, (SpeedLimit, String)>) -> Result<Option<Engine>, String> {
    if rules.is_empty() {
        return Ok(None);
    }
    let entries = rules
        .values()
        .map(|(r, path)| EngineRule {
            exe_path: path.clone(),
            group_id: r.group_id,
            upload_bps: r.upload_bps,
            download_bps: r.download_bps,
        })
        .collect();
    Engine::start(entries).map(Some)
}

impl SpeedManager {
    pub fn group_members(&self, root: i64) -> Vec<i64> {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state
            .rules
            .values()
            .filter_map(|(r, _)| (r.group_id == Some(root) && r.app_id != root).then_some(r.app_id))
            .collect()
    }

    pub fn new(path: PathBuf, db: &Database) -> Self {
        let mut state = State {
            rules: BTreeMap::new(),
            engine: None,
            error: None,
            config_error: None,
        };
        if path.exists() {
            let loaded = (|| -> Result<BTreeMap<i64, (SpeedLimit, String)>, String> {
                let data = std::fs::read(&path).map_err(|e| e.to_string())?;
                if data.len() > 64 * 1024 {
                    return Err("Speed limit configuration is too large.".into());
                }
                let limits: Vec<SavedLimit> =
                    serde_json::from_slice(&data).map_err(|e| e.to_string())?;
                if limits.len() > MAX_APPS {
                    return Err("Too many speed limits.".into());
                }
                let mut rules = BTreeMap::new();
                for saved in limits {
                    let limit = saved.limit;
                    if !validate_rate(limit.upload_bps)
                        || !validate_rate(limit.download_bps)
                        || (limit.upload_bps.is_none() && limit.download_bps.is_none())
                    {
                        return Err("Invalid saved speed limit.".into());
                    }
                    let app = db
                        .read_app_by_id(limit.app_id)
                        .map_err(|e| e.to_string())?
                        .ok_or("A saved application no longer exists.")?;
                    if !app.exe_path.eq_ignore_ascii_case(&saved.exe_path) {
                        return Err("A saved application identity has changed. Review the speed limit configuration.".into());
                    }
                    validate_app(&app)?;
                    if rules.insert(limit.app_id, (limit, app.exe_path)).is_some() {
                        return Err("Duplicate saved speed limit.".into());
                    }
                }
                Ok(rules)
            })();
            match loaded {
                Ok(rules) => state.rules = rules,
                Err(e) => state.config_error = Some(format!("Cannot read speed limits: {e}")),
            }
        }
        if state.config_error.is_none() {
            match start(&state.rules) {
                Ok(engine) => state.engine = engine,
                Err(e) => state.error = Some(format!("Speed limits are inactive: {e}")),
            }
        }
        Self {
            path,
            state: Mutex::new(state),
        }
    }

    pub fn status(&self) -> SpeedStatus {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state
            .engine
            .as_ref()
            .is_some_and(|engine| !engine.is_running())
        {
            let detail = state.engine.as_ref().and_then(|engine| engine.warning());
            drop(state.engine.take());
            state.error = Some(detail.unwrap_or_else(|| {
                "The speed limiter stopped and traffic was released. Save a limit to retry.".into()
            }));
        }
        let asset_error = assets().err();
        SpeedStatus {
            limits: state.rules.values().map(|(r, _)| r.clone()).collect(),
            available: asset_error.is_none() && state.config_error.is_none(),
            error: state
                .config_error
                .clone()
                .or(asset_error)
                .or_else(|| state.error.clone())
                .or_else(|| state.engine.as_ref().and_then(|engine| engine.warning())),
        }
    }

    pub fn set(&self, limit: SpeedLimit, app: Option<AppInfoRow>) -> Result<SpeedStatus, String> {
        if limit.group_id.is_some() {
            return Err("Use the group limit endpoint.".into());
        }
        if limit.app_id <= 0
            || !validate_rate(limit.upload_bps)
            || !validate_rate(limit.download_bps)
        {
            return Err("Rates must be between 64 KiB/s and 1 GiB/s.".into());
        }
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(error) = &state.config_error {
            return Err(error.clone());
        }
        let mut next = state.rules.clone();
        if next
            .get(&limit.app_id)
            .is_some_and(|(r, _)| r.group_id.is_some())
        {
            return Err("Edit this application through its speed limit group.".into());
        }
        if limit.upload_bps.is_none() && limit.download_bps.is_none() {
            next.remove(&limit.app_id);
        } else {
            let app = app.ok_or("Application not found.")?;
            if app.id != limit.app_id {
                return Err("Application ID mismatch.".into());
            }
            validate_app(&app)?;
            if !next.contains_key(&limit.app_id) && next.len() >= MAX_APPS {
                return Err("Too many speed limits.".into());
            }
            next.insert(limit.app_id, (limit, app.exe_path));
        }
        self.apply(&mut state, next)?;
        drop(state);
        Ok(self.status())
    }

    pub fn set_group(
        &self,
        root: i64,
        apps: Vec<AppInfoRow>,
        upload: Option<u64>,
        download: Option<u64>,
    ) -> Result<SpeedStatus, String> {
        if root <= 0 || !validate_rate(upload) || !validate_rate(download) || apps.len() > MAX_APPS
        {
            return Err("Invalid speed limit group.".into());
        }
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(error) = &state.config_error {
            return Err(error.clone());
        }
        let mut next = state.rules.clone();
        next.retain(|_, (r, _)| {
            r.group_id != Some(root) && !(r.app_id == root && r.group_id.is_none())
        });
        if upload.is_some() || download.is_some() {
            if !apps.iter().any(|a| a.id == root) {
                return Err("The primary application is required.".into());
            }
            for app in apps {
                validate_app(&app)?;
                if next.contains_key(&app.id) {
                    return Err(format!("{} already has another speed limit.", app.name));
                }
                let limit = SpeedLimit {
                    app_id: app.id,
                    group_id: Some(root),
                    upload_bps: upload,
                    download_bps: download,
                };
                next.insert(app.id, (limit, app.exe_path));
            }
            if next.len() > MAX_APPS {
                return Err("Too many speed limits.".into());
            }
        }
        self.apply(&mut state, next)?;
        drop(state);
        Ok(self.status())
    }

    fn apply(
        &self,
        state: &mut State,
        next: BTreeMap<i64, (SpeedLimit, String)>,
    ) -> Result<(), String> {
        // Never run two divert engines over the same packets.
        drop(state.engine.take());
        match start(&next) {
            Ok(engine) => state.engine = engine,
            Err(e) => {
                let restore = start(&state.rules);
                let restore_error = match restore {
                    Ok(engine) => {
                        state.engine = engine;
                        None
                    }
                    Err(err) => Some(err),
                };
                state.error =
                    restore_error.map(|err| format!("Previous limits are inactive: {err}"));
                return Err(format!("Could not activate speed limits: {e}"));
            }
        }
        if let Err(e) = save(&self.path, &next) {
            drop(state.engine.take());
            match start(&state.rules) {
                Ok(engine) => {
                    state.engine = engine;
                    state.error = None;
                }
                Err(err) => state.error = Some(format!("Previous limits are inactive: {err}")),
            }
            return Err(format!("Could not save speed limits: {e}"));
        }
        state.rules = next;
        state.error = None;
        Ok(())
    }

    pub fn stop(&self) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        drop(state.engine.take());
    }
}

fn save(path: &Path, rules: &BTreeMap<i64, (SpeedLimit, String)>) -> Result<(), String> {
    let rows: Vec<_> = rules
        .values()
        .map(|(r, path)| SavedLimit {
            limit: r.clone(),
            exe_path: path.clone(),
        })
        .collect();
    let data = serde_json::to_vec_pretty(&rows).map_err(|e| e.to_string())?;
    let parent = path.parent().ok_or("Missing configuration directory.")?;
    std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    let temp = parent.join(format!(".speed-limits-{}.tmp", rand::random::<u64>()));
    let result = (|| -> std::io::Result<()> {
        use std::io::Write;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)?;
        file.write_all(&data)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&temp, path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    result.map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rate_bounds_and_unlimited() {
        assert!(validate_rate(None));
        assert!(!validate_rate(Some(0)));
        assert!(!validate_rate(Some(1023)));
        assert!(validate_rate(Some(MIN_RATE)));
        assert!(validate_rate(Some(MAX_RATE)));
        assert!(!validate_rate(Some(MAX_RATE + 1)));
    }
}
