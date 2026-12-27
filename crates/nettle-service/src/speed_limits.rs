// SPDX-License-Identifier: GPL-3.0-or-later
//! Persisted, opt-in application speed limits. No driver is opened until a
//! nonempty, validated configuration is activated.
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use nettle_core::firewall::{current_install_dir, validate_blockable_app};
use nettle_core::storage::{AppInfoRow, Database};
use nettle_rules::{effective, Owner, Source};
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

const RETRY: Duration = Duration::from_secs(60);

type Rules = BTreeMap<i64, (SpeedLimit, String)>;

/// The running limiter.
pub trait Limiter: Send {
    fn is_running(&self) -> bool;
    fn warning(&self) -> Option<String>;
}
impl Limiter for Engine {
    fn is_running(&self) -> bool {
        Engine::is_running(self)
    }
    fn warning(&self) -> Option<String> {
        Engine::warning(self)
    }
}
type Start = Box<dyn Fn(Vec<EngineRule>) -> Result<Box<dyn Limiter>, String> + Send + Sync>;

struct State {
    rules: Rules,
    /// Limits of the automatic rules that are active now. Never saved here.
    auto: Vec<Source>,
    engine: Option<Box<dyn Limiter>>,
    error: Option<String>,
    config_error: Option<String>,
    /// When automatic limits that do not work are tried again.
    retry: Option<Instant>,
    stopped: bool,
}

pub struct SpeedManager {
    path: PathBuf,
    start: Start,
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
        .map_err(|e| e.to_string())?;
    let windows = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let root = windows.trim_end_matches(['\\', '/']).to_ascii_lowercase();
    let path = app.exe_path.to_ascii_lowercase().replace('/', "\\");
    if path.starts_with(&(root + "\\")) {
        return Err("Windows system applications cannot be speed limited.".into());
    }
    Ok(())
}

pub(crate) fn assets() -> Result<(), String> {
    let dir = default_directory().map_err(|e| e.to_string())?;
    Divert::load(&dir.join("WinDivert.dll"))
        .map(|_| ())
        .map_err(|e| format!("WinDivert files are unavailable or invalid: {e}"))
}

/// The strictest limit of each app per direction.
fn engine_rules(rules: &Rules, auto: &[Source]) -> Vec<EngineRule> {
    let mut sources: Vec<Source> = rules
        .values()
        .map(|(r, path)| Source {
            owner: Owner::Manual(r.group_id.unwrap_or(r.app_id)),
            apps: vec![path.clone()],
            block: false,
            down: r.download_bps,
            up: r.upload_bps,
        })
        .collect();
    sources.extend_from_slice(auto);
    effective(&sources, str::to_lowercase)
        .into_iter()
        .filter(|(_, e)| e.down.is_some() || e.up.is_some())
        .map(|(exe_path, e)| EngineRule {
            exe_path,
            upload: e.up,
            download: e.down,
        })
        .collect()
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
        Self::with_start(
            path,
            db,
            Box::new(|rules| Ok(Box::new(Engine::start(rules)?))),
        )
    }

    pub(crate) fn with_start(path: PathBuf, db: &Database, start: Start) -> Self {
        let mut state = State {
            rules: BTreeMap::new(),
            auto: Vec::new(),
            engine: None,
            error: None,
            config_error: None,
            retry: None,
            stopped: false,
        };
        if path.exists() {
            let loaded = (|| -> Result<Rules, String> {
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
            match run(&start, engine_rules(&state.rules, &[])) {
                Ok(engine) => state.engine = engine,
                Err(e) => state.error = Some(format!("Speed limits are inactive: {e}")),
            }
        }
        Self {
            path,
            start,
            state: Mutex::new(state),
        }
    }

    /// The limits of the automatic rules that are active now. Without a change nothing happens, so
    /// that connections are not interrupted. Returns why they do not work.
    pub fn set_auto(&self, auto: Vec<Source>) -> Option<String> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        notice_stop(&mut state);
        let before = engine_rules(&state.rules, &state.auto);
        let after = engine_rules(&state.rules, &auto);
        state.auto = auto;
        // Nobody is there to save an automatic limit again after a failure.
        let retry = match state.error {
            Some(_) if !state.auto.is_empty() => {
                Instant::now() >= *state.retry.get_or_insert_with(|| Instant::now() + RETRY)
            }
            _ => false,
        };
        if (before != after || retry) && !state.stopped {
            state.retry = None;
            drop(state.engine.take());
            state.error = None;
            match run(&self.start, after) {
                Ok(engine) => state.engine = engine,
                Err(e) => state.error = Some(format!("Speed limits are inactive: {e}")),
            }
        }
        state.error.clone()
    }

    pub fn status(&self) -> SpeedStatus {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        notice_stop(&mut state);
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

    /// Ends all limits of the user, also if that cannot be saved.
    pub fn clear(&self) -> Result<(), String> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let before = engine_rules(&state.rules, &state.auto);
        state.rules.clear();
        let after = engine_rules(&state.rules, &state.auto);
        if before != after || state.error.is_some() {
            drop(state.engine.take());
            state.error = None;
            if !state.stopped {
                match run(&self.start, after) {
                    Ok(engine) => state.engine = engine,
                    Err(e) => state.error = Some(format!("Speed limits are inactive: {e}")),
                }
            }
        }
        // A damaged file has no effect, and is kept for the user.
        if state.config_error.is_some() || !self.path.exists() {
            return Ok(());
        }
        save(&self.path, &state.rules).map_err(|e| format!("Could not save speed limits: {e}"))
    }

    fn apply(&self, state: &mut State, next: Rules) -> Result<(), String> {
        let start = |state: &State, rules: &Rules| {
            if state.stopped {
                return Err("Nettle is stopping.".into());
            }
            run(&self.start, engine_rules(rules, &state.auto))
        };
        // Never run two divert engines over the same packets.
        drop(state.engine.take());
        match start(state, &next) {
            Ok(engine) => state.engine = engine,
            Err(e) => {
                let restore = start(state, &state.rules);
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
            match start(state, &state.rules) {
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
        state.stopped = true;
        drop(state.engine.take());
    }
}

fn run(start: &Start, rules: Vec<EngineRule>) -> Result<Option<Box<dyn Limiter>>, String> {
    if rules.is_empty() {
        Ok(None)
    } else {
        start(rules).map(Some)
    }
}

fn notice_stop(state: &mut State) {
    if state
        .engine
        .as_ref()
        .is_some_and(|engine| !engine.is_running())
    {
        let detail = state.engine.take().and_then(|engine| engine.warning());
        state.error = Some(detail.unwrap_or_else(|| {
            "The speed limiter stopped and traffic was released. Save a limit to retry.".into()
        }));
    }
}

fn save(path: &Path, rules: &Rules) -> Result<(), String> {
    let rows: Vec<_> = rules
        .values()
        .map(|(r, path)| SavedLimit {
            limit: r.clone(),
            exe_path: path.clone(),
        })
        .collect();
    save_file(
        path,
        &serde_json::to_vec_pretty(&rows).map_err(|e| e.to_string())?,
    )
}

/// Replaces the file as a whole, so that it is never half written.
pub(crate) fn save_file(path: &Path, data: &[u8]) -> Result<(), String> {
    let parent = path.parent().ok_or("Missing configuration directory.")?;
    std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    let temp = parent.join(format!(".nettle-{}.tmp", rand::random::<u64>()));
    let result = (|| -> std::io::Result<()> {
        use std::io::Write;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)?;
        file.write_all(data)?;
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
pub(crate) mod tests {
    use super::*;
    use std::sync::Arc;

    /// The rules of every start.
    #[derive(Clone, Default)]
    pub struct FakeEngine(pub Arc<Mutex<Vec<Vec<EngineRule>>>>);
    impl Limiter for FakeEngine {
        fn is_running(&self) -> bool {
            true
        }
        fn warning(&self) -> Option<String> {
            None
        }
    }
    impl FakeEngine {
        pub fn manager(&self, path: PathBuf, db: &Database) -> SpeedManager {
            let engine = self.clone();
            SpeedManager::with_start(
                path,
                db,
                Box::new(move |rules| {
                    engine.0.lock().unwrap().push(rules);
                    Ok(Box::new(engine.clone()))
                }),
            )
        }
    }

    #[test]
    fn automatic_limits_join_the_manual_ones_and_restart_only_for_a_change() {
        let db = Database::open_in_memory().unwrap();
        let path = std::env::temp_dir().join(format!(
            "nettle-speed-{}-{}.json",
            std::process::id(),
            rand::random::<u32>()
        ));
        let engine = FakeEngine::default();
        let starts = || engine.0.lock().unwrap().clone();
        let manager = engine.manager(path.clone(), &db);
        let app = AppInfoRow {
            id: 5,
            exe_path: r"C:\Apps\A.exe".into(),
            name: "A".into(),
        };
        let limit = SpeedLimit {
            app_id: 5,
            group_id: None,
            upload_bps: Some(300_000),
            download_bps: Some(300_000),
        };
        manager.set(limit.clone(), Some(app)).unwrap();
        let auto = |down| Source {
            owner: Owner::Auto(1),
            apps: vec![r"c:\apps\a.EXE".into()],
            block: false,
            down,
            up: None,
        };
        // Weaker than the manual limit: nothing changes.
        assert_eq!(manager.set_auto(vec![auto(Some(400_000))]), None);
        assert_eq!(starts().len(), 1);
        manager.set_auto(vec![auto(Some(200_000))]);
        manager.set_auto(vec![auto(Some(200_000))]);
        assert_eq!(starts().len(), 2);
        let rule = &starts()[1][0];
        assert_eq!(rule.download.unwrap().owner, Owner::Auto(1));
        assert_eq!(rule.upload.unwrap().owner, Owner::Manual(5));
        assert_eq!(manager.status().limits, [limit]);
        manager.set_auto(Vec::new());
        assert_eq!(starts()[2], starts()[0]);
        manager.stop();
        manager.set_auto(vec![auto(Some(200_000))]);
        assert_eq!(starts().len(), 3);
        std::fs::remove_file(path).unwrap();
    }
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
