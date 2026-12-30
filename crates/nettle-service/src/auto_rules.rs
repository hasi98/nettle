// SPDX-License-Identifier: GPL-3.0-or-later
//! Automatic rules: blocks and speed limits on a schedule or after an amount of data.
//!
//! The rules are in their own file. Every few seconds, and after each change, `update` works out what
//! applies now and passes it on: limits to `SpeedManager` and `ComputerLimit`, blocks to Windows
//! Firewall, websites to `Sites`. The rules, blocks and limits that the user made by hand are never touched.
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use nettle_core::alerts::format_bytes;
use nettle_core::firewall::{
    validate_blockable_app, FirewallManager, FwRuleSpec, AUTO_RULE_PREFIX, NETTLE_RULE_GROUP,
};
use nettle_core::storage::{local_to_utc, local_tz_offset_secs, AlertRow, AppInfoRow, Database};
use nettle_rules::{
    allowance_period, schedule_active, schedule_next_change, AutoRule, Owner, Period, Source,
    Target, Then, When, MAX_RULES,
};
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;

use crate::computer_limit::{ComputerLimit, Rates};
use crate::runner::now_utc_secs;
use crate::sites::{sites, Sites};
use crate::speed_limits::{save_file, validate_app, SpeedManager};

const INTERVAL: Duration = Duration::from_secs(5);
/// How often the blocks are compared with Windows Firewall while there are some, and otherwise.
const CHECK: Duration = Duration::from_secs(60);
const CHECK_IDLE: Duration = Duration::from_secs(300);
const MAX_FILE: usize = 1024 * 1024;
/// A full gigabit line. An allowance is only counted again when it could be used up by then.
const FASTEST: u64 = 125_000_000;
const FIREWALL_OFF: &str = "Windows Firewall is off, so blocks have no effect.";

pub trait Clock: Send + Sync {
    fn now(&self) -> i64;
    /// The wall clock at a Unix time, in seconds since 1970, and back.
    fn to_local(&self, utc: i64) -> i64;
    fn to_utc(&self, local: i64) -> i64;
}

pub struct SystemClock;
impl Clock for SystemClock {
    fn now(&self) -> i64 {
        now_utc_secs()
    }
    fn to_local(&self, utc: i64) -> i64 {
        utc + local_tz_offset_secs()
    }
    fn to_utc(&self, local: i64) -> i64 {
        local_to_utc(local)
    }
}

/// Traffic that is not in the database yet, of these lower-case paths or of all, since a time.
type Pending = Box<dyn Fn(Option<&HashSet<String>>, i64) -> u64 + Send + Sync>;

pub struct Deps {
    pub fw: Arc<FirewallManager>,
    pub speed: Arc<SpeedManager>,
    pub computer: Arc<ComputerLimit>,
    pub sites: Arc<Sites>,
    /// Only for reading.
    pub db: Mutex<Database>,
    pub write_db: Arc<Mutex<Database>>,
    pub alert_tx: broadcast::Sender<AlertRow>,
    pub pending: Pending,
    pub clock: Box<dyn Clock>,
    pub close_connections: Box<dyn Fn(&str) + Send + Sync>,
}

#[derive(Serialize, Deserialize)]
struct Saved {
    /// An id is never used twice: alerts and the log refer to it.
    next_id: i64,
    rules: Vec<AutoRule>,
}

#[derive(Clone)]
struct Usage {
    /// On the wall clock, which tells one period from the next.
    period: i64,
    start: i64,
    end: i64,
    bytes: u64,
    read_at: i64,
    read_again: i64,
}

#[derive(Default)]
struct Live {
    active: bool,
    next_change: Option<i64>,
    usage: Option<Usage>,
    error: Option<String>,
}

#[derive(Default)]
struct State {
    rules: Vec<AutoRule>,
    next_id: i64,
    config_error: Option<String>,
    live: HashMap<i64, Live>,
    /// Names of the automatic blocks in Windows Firewall, and when that was last read.
    blocks: BTreeSet<String>,
    checked: Option<Instant>,
    firewall_off: bool,
    stopped: bool,
    mode_blocks: Vec<String>,
    mode_sites: Vec<String>,
    mode_error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RuleView {
    #[serde(flatten)]
    pub rule: AutoRule,
    pub app_names: Vec<String>,
    pub active: bool,
    pub next_change: Option<i64>,
    pub used_bytes: Option<u64>,
    pub period_start: Option<i64>,
    pub period_end: Option<i64>,
    pub error: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct RuleList {
    pub rules: Vec<RuleView>,
    pub error: Option<String>,
}

pub struct AutoRules {
    path: PathBuf,
    deps: Deps,
    state: Mutex<State>,
    // Diagnostics must not take the Modes lock while a rule update is in progress.
    gaming: AtomicBool,
    stop: (Mutex<bool>, Condvar),
}

fn hold<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

fn apps(rule: &AutoRule) -> &[String] {
    match &rule.target {
        Target::Computer | Target::Websites { .. } => &[],
        Target::Apps { apps } => apps,
    }
}

pub(crate) fn file_name(path: &str) -> &str {
    path.rsplit('\\').next().unwrap_or(path)
}

pub(crate) fn tidy_path(path: &str) -> String {
    Path::new(path.trim())
        .components()
        .collect::<PathBuf>()
        .to_string_lossy()
        .into_owned()
}

/// The checks of protected programs compare texts, so there must be only one way to write a path.
pub(crate) fn is_plain_path(path: &str) -> bool {
    use std::path::{Component, Prefix};
    let path = Path::new(path);
    let plain = path.components().all(|part| match part {
        Component::ParentDir => false,
        Component::Prefix(prefix) => matches!(prefix.kind(), Prefix::Disk(_) | Prefix::UNC(..)),
        _ => true,
    });
    plain && path.is_absolute()
}

fn load(path: &Path) -> Result<Saved, String> {
    let data = std::fs::read(path).map_err(|e| e.to_string())?;
    if data.len() > MAX_FILE {
        return Err("the file is too large".into());
    }
    let saved: Saved = serde_json::from_slice(&data).map_err(|e| e.to_string())?;
    let mut ids = HashSet::new();
    for rule in &saved.rules {
        rule.validate()?;
        if rule.id <= 0 || rule.id >= saved.next_id || !ids.insert(rule.id) {
            return Err("a rule has no valid number".into());
        }
    }
    if saved.rules.len() > MAX_RULES {
        return Err("there are too many rules".into());
    }
    Ok(saved)
}

/// As `turn_all_off`, for a service that has not started yet. The rules of a damaged file are off.
pub fn turn_saved_off(path: &Path) -> Result<(), String> {
    let Ok(mut saved) = load(path) else {
        return Ok(());
    };
    saved.rules.iter_mut().for_each(|r| r.enabled = false);
    save_file(
        path,
        &serde_json::to_vec_pretty(&saved).map_err(|e| e.to_string())?,
    )
}

/// The two Windows rules that block an app.
fn block_specs(path: &str) -> [FwRuleSpec; 2] {
    let digest = ring::digest::digest(&ring::digest::SHA256, path.to_lowercase().as_bytes());
    let id: String = digest.as_ref()[..8]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    ["in", "out"].map(|direction| FwRuleSpec {
        // Windows does not allow this character in a name, and no path has it.
        win_rule_name: format!("{AUTO_RULE_PREFIX}{} {direction} #{id}", file_name(path))
            .replace('|', "_"),
        exe_path: path.into(),
        app_name: file_name(path).into(),
        direction: direction.into(),
        action: "block".into(),
        profiles: i32::MAX,
        enabled: true,
        group: NETTLE_RULE_GROUP.into(),
    })
}

impl AutoRules {
    pub fn new(path: PathBuf, deps: Deps) -> Self {
        let mut state = State {
            next_id: 1,
            ..Default::default()
        };
        if path.exists() {
            match load(&path) {
                Ok(saved) => (state.rules, state.next_id) = (saved.rules, saved.next_id),
                Err(e) => {
                    tracing::error!(error = %e, "Could not read the automatic rules");
                    state.config_error = Some(format!(
                        "The automatic rules could not be read and are off: {e}"
                    ));
                }
            }
        }
        Self {
            path,
            deps,
            state: Mutex::new(state),
            gaming: AtomicBool::new(false),
            stop: Default::default(),
        }
    }

    pub fn set_gaming(&self, active: bool) {
        self.gaming.store(active, Ordering::Relaxed);
    }

    pub fn gaming(&self) -> bool {
        self.gaming.load(Ordering::Relaxed)
    }

    /// Keeps everything up to date until `stop`.
    pub fn run(&self, tick_modes: impl Fn()) {
        while !*hold(&self.stop.0) {
            tick_modes();
            self.update(&mut hold(&self.state));
            self.deps.computer.tick();
            let stopping = hold(&self.stop.0);
            drop(
                self.stop
                    .1
                    .wait_timeout_while(stopping, INTERVAL, |stop| !*stop),
            );
        }
    }

    /// Blocks stay, as those made by hand do, unless nobody would end them.
    pub fn stop(&self, remove_blocks: bool) {
        *hold(&self.stop.0) = true;
        self.stop.1.notify_all();
        let mut state = hold(&self.state);
        state.stopped = true;
        if remove_blocks {
            self.apply_blocks(&mut state, &BTreeMap::new());
        }
    }

    pub fn list(&self) -> RuleList {
        let state = hold(&self.state);
        let names = self.names();
        RuleList {
            rules: state
                .rules
                .iter()
                .map(|rule| view(&state, rule, &names))
                .collect(),
            error: state.config_error.clone(),
        }
    }

    /// Adds a rule without an id, or replaces the one with this id.
    pub fn save(&self, mut rule: AutoRule) -> Result<RuleView, String> {
        rule.name = rule.name.trim().into();
        if let Target::Apps { apps } = &mut rule.target {
            let mut seen = HashSet::new();
            *apps = std::mem::take(apps)
                .iter()
                .map(|a| tidy_path(a))
                .filter(|a| seen.insert(a.to_lowercase()))
                .collect();
        }
        if let Target::Websites { sites: names } = &mut rule.target {
            *names = sites(names)?;
        }
        if let When::Schedule { days, .. } = &mut rule.when {
            days.sort_unstable();
            days.dedup();
        }
        rule.validate()?;
        self.check_apps(&rule)?;

        let mut state = hold(&self.state);
        let mut rules = state.rules.clone();
        let mut next_id = state.next_id;
        let action = if rule.id == 0 {
            if rules.len() >= MAX_RULES {
                return Err(format!("There can be at most {MAX_RULES} automatic rules."));
            }
            rule.id = next_id;
            next_id += 1;
            rules.push(rule.clone());
            "create"
        } else {
            let old = rules
                .iter_mut()
                .find(|r| r.id == rule.id)
                .ok_or("This automatic rule does not exist any more.")?;
            let same_amount = old.target == rule.target && old.when == rule.when;
            *old = rule.clone();
            if let Some(live) = state.live.get_mut(&rule.id).filter(|_| !same_amount) {
                live.usage = None;
            }
            if rule.enabled {
                "enable"
            } else {
                "disable"
            }
        };
        self.replace(&mut state, rules, next_id)?;
        let names = self.names();
        self.log(
            action,
            &format!("Automatic rule saved: {}", title(&rule, &names)),
            "ui",
        );
        self.update(&mut state);
        Ok(view(&state, &rule, &names))
    }

    pub fn delete(&self, id: i64) -> Result<(), String> {
        let mut state = hold(&self.state);
        let mut rules = state.rules.clone();
        let at = rules
            .iter()
            .position(|r| r.id == id)
            .ok_or("This automatic rule does not exist any more.")?;
        let rule = rules.remove(at);
        let next_id = state.next_id;
        self.replace(&mut state, rules, next_id)?;
        self.log(
            "delete",
            &format!("Automatic rule deleted: {}", title(&rule, &self.names())),
            "ui",
        );
        self.update(&mut state);
        Ok(())
    }

    /// Keeps the rules, but switched off, also if that cannot be saved. Returns how many were on.
    pub fn turn_all_off(&self, actor: &str) -> Result<usize, String> {
        let mut state = hold(&self.state);
        let count = state.rules.iter().filter(|r| r.enabled).count();
        state.rules.iter_mut().for_each(|r| r.enabled = false);
        self.update(&mut state);
        if count > 0 {
            let detail = format!("All automatic rules switched off: {count}");
            self.log("disable", &detail, actor);
        }
        if !state.rules.is_empty() {
            let (rules, next_id) = (state.rules.clone(), state.next_id);
            self.replace(&mut state, rules, next_id)?;
        }
        Ok(count)
    }

    pub fn overlay(&self, apps: Vec<String>, sites: Vec<String>, hotspot: bool) -> Option<String> {
        self.deps.sites.pause_downloads(hotspot);
        let mut state = hold(&self.state);
        if state.mode_blocks != apps || state.mode_sites != sites {
            state.mode_blocks = apps;
            state.mode_sites = sites;
            self.update(&mut state);
        }
        if state.mode_blocks.is_empty() && state.mode_sites.is_empty() {
            return None;
        }
        state.config_error.clone().or_else(|| state.mode_error.clone())
    }

    /// The active rule that blocks this app, as a text for people.
    pub fn blocked_by(&self, path: &str) -> Option<String> {
        let state = hold(&self.state);
        let path = path.to_lowercase();
        if state.mode_blocks.iter().any(|a| a.to_lowercase() == path) {
            return Some("Active mode".into());
        }
        let rule = state.rules.iter().find(|r| {
            r.then == Then::Block
                && state.live.get(&r.id).is_some_and(|l| l.active)
                && apps(r).iter().any(|a| a.to_lowercase() == path)
        })?;
        Some(title(rule, &self.names()))
    }

    fn replace(&self, state: &mut State, rules: Vec<AutoRule>, next_id: i64) -> Result<(), String> {
        let saved = Saved { next_id, rules };
        let data = serde_json::to_vec_pretty(&saved).map_err(|e| e.to_string())?;
        save_file(&self.path, &data)
            .map_err(|e| format!("The automatic rules could not be saved: {e}"))?;
        (state.rules, state.next_id, state.config_error) = (saved.rules, next_id, None);
        Ok(())
    }

    /// The same check as for blocks and limits made by hand.
    fn check_apps(&self, rule: &AutoRule) -> Result<(), String> {
        for path in apps(rule) {
            let result = if !is_plain_path(path) {
                Err("The full path of the program is needed.".to_string())
            } else if rule.then == Then::Block {
                validate_blockable_app(path, self.deps.fw.install_dir.as_deref())
                    .map_err(|e| e.to_string())
            } else {
                validate_app(&AppInfoRow {
                    id: 1,
                    exe_path: path.clone(),
                    name: String::new(),
                })
            };
            result.map_err(|e| format!("{}: {e}", file_name(path)))?;
        }
        Ok(())
    }

    /// Names of the known apps by lower-case path.
    fn names(&self) -> HashMap<String, String> {
        let apps = hold(&self.deps.db).read_all_app_infos().unwrap_or_default();
        apps.into_iter()
            .map(|a| (a.exe_path.to_lowercase(), a.name))
            .collect()
    }

    fn log(&self, action: &str, detail: &str, actor: &str) {
        tracing::info!(action, detail, "Automatic rules");
        let _ = hold(&self.deps.write_db).append_fw_log(
            self.deps.clock.now(),
            action,
            None,
            detail,
            actor,
        );
    }

    fn update(&self, state: &mut State) {
        // With a damaged file it is not known what should apply, so nothing is changed.
        if state.stopped || state.config_error.is_some() {
            return;
        }
        let clock = &self.deps.clock;
        let now = clock.now();
        let local = clock.to_local(now);
        let mut live = HashMap::new();
        let mut limits = Vec::new();
        let mut computer = Rates::default();
        let mut blocks = BTreeMap::new();
        let mut websites = state.mode_sites.clone();
        blocks.extend(state.mode_blocks.iter().flat_map(|a| block_specs(a))
            .map(|spec| (spec.win_rule_name.clone(), spec)));
        for rule in &state.rules {
            let mut new = Live::default();
            match &rule.when {
                When::Schedule { .. } => {
                    new.active = schedule_active(&rule.when, local);
                    new.next_change =
                        schedule_next_change(&rule.when, local).map(|at| clock.to_utc(at));
                }
                When::Allowance { bytes, .. } => {
                    let old = state.live.get(&rule.id).and_then(|l| l.usage.clone());
                    match self.usage(rule, old, now, local) {
                        Ok(usage) => new.usage = usage,
                        Err((usage, error)) => {
                            (new.usage, new.error) =
                                (usage, Some(format!("The usage could not be read: {error}")))
                        }
                    }
                    new.active = new.usage.as_ref().is_some_and(|u| u.bytes >= *bytes);
                    new.next_change = new.usage.as_ref().filter(|_| new.active).map(|u| u.end);
                }
            }
            if !rule.enabled {
                (new.active, new.next_change) = (false, None);
            }
            if new.active {
                match (self.check_apps(rule), &rule.target, &rule.then) {
                    (Err(error), ..) => new.error = Some(error),
                    (_, Target::Computer, Then::Limit { down, up }) => {
                        computer.download_bps = strictest(computer.download_bps, *down);
                        computer.upload_bps = strictest(computer.upload_bps, *up);
                    }
                    (_, Target::Apps { apps }, Then::Limit { down, up }) => {
                        limits.push(Source {
                            owner: Owner::Auto(rule.id),
                            apps: apps.clone(),
                            block: false,
                            down: *down,
                            up: *up,
                        });
                    }
                    (_, Target::Apps { apps }, Then::Block) => {
                        blocks.extend(
                            apps.iter()
                                .flat_map(|a| block_specs(a))
                                .map(|spec| (spec.win_rule_name.clone(), spec)),
                        );
                    }
                    (_, Target::Websites { sites }, Then::Block) => {
                        websites.extend_from_slice(sites);
                    }
                    (_, Target::Computer, Then::Block)
                    | (_, Target::Websites { .. }, Then::Limit { .. }) => {}
                }
            }
            live.insert(rule.id, new);
        }

        self.deps.computer.set_auto(computer);
        let limit_error = self.deps.speed.set_auto(limits);
        let sites_error = self.deps.sites.set_scheduled(websites);
        let block_errors = self.apply_blocks(state, &blocks);
        state.mode_error = state.mode_blocks.iter().find_map(|p| block_errors.get(&p.to_lowercase()).cloned())
            .or_else(|| (state.firewall_off && !state.mode_blocks.is_empty()).then(|| FIREWALL_OFF.into()))
            .or_else(|| sites_error.clone().filter(|_| !state.mode_sites.is_empty()));
        for rule in &state.rules {
            let Some(new) = live
                .get_mut(&rule.id)
                .filter(|l| l.active && l.error.is_none())
            else {
                continue;
            };
            new.error = match (&rule.then, &rule.target) {
                (Then::Limit { .. }, Target::Computer) => self.deps.computer.failure(),
                (_, Target::Websites { .. }) => sites_error.clone(),
                (Then::Limit { .. }, _) => limit_error.clone(),
                (Then::Block, _) => {
                    let error = apps(rule)
                        .iter()
                        .find_map(|a| block_errors.get(&a.to_lowercase()).cloned());
                    error.or_else(|| state.firewall_off.then(|| FIREWALL_OFF.into()))
                }
            };
        }
        let old = std::mem::replace(&mut state.live, live);
        self.report_changes(state, &old, now);
    }

    /// What the allowance has used in the current period. An error comes with the last known value.
    fn usage(
        &self,
        rule: &AutoRule,
        old: Option<Usage>,
        now: i64,
        local: i64,
    ) -> Result<Option<Usage>, (Option<Usage>, String)> {
        let (When::Allowance { bytes: limit, .. }, Some((period, period_end))) =
            (&rule.when, allowance_period(&rule.when, local))
        else {
            return Ok(None);
        };
        let old = old.filter(|u| u.period == period);
        if old
            .as_ref()
            .is_some_and(|u| (u.read_at..u.read_again).contains(&now))
        {
            return Ok(old);
        }
        let start = self.deps.clock.to_utc(period);
        let paths: Option<HashSet<String>> = match &rule.target {
            Target::Websites { .. } => return Ok(None),
            Target::Computer => None,
            Target::Apps { apps } => Some(apps.iter().map(|a| a.to_lowercase()).collect()),
        };
        let read = || {
            let db = hold(&self.deps.db);
            let ids = match &paths {
                None => None,
                Some(paths) => Some(
                    db.read_all_app_infos()?
                        .into_iter()
                        .filter(|a| paths.contains(&a.exe_path.to_lowercase()))
                        .map(|a| a.id)
                        .collect::<Vec<_>>(),
                ),
            };
            db.read_internet_bytes(ids.as_deref(), start, now)
        };
        // First the database, then the rest. What is saved in between is missing once, not double.
        let bytes = match read() {
            Ok(bytes) => bytes.saturating_add((self.deps.pending)(paths.as_ref(), start)),
            Err(error) => return Err((old, error.to_string())),
        };
        // It never gets less within a period, or a block could end for a moment.
        let bytes = bytes.max(old.map_or(0, |u| u.bytes));
        let wait = if bytes >= *limit {
            60
        } else {
            ((limit - bytes) / FASTEST).clamp(4, 60) as i64
        };
        Ok(Some(Usage {
            period,
            start,
            end: self.deps.clock.to_utc(period_end),
            bytes,
            read_at: now,
            read_again: now + wait,
        }))
    }

    /// Makes the automatic blocks in Windows Firewall match `wanted`. Returns errors by path.
    fn apply_blocks(
        &self,
        state: &mut State,
        wanted: &BTreeMap<String, FwRuleSpec>,
    ) -> HashMap<String, String> {
        let backend = &self.deps.fw.backend;
        let every = if wanted.is_empty() { CHECK_IDLE } else { CHECK };
        let check = state.checked.is_none_or(|at| at.elapsed() >= every);
        // Somebody may have switched one off in Windows. It is then made again.
        let mut broken = HashSet::new();
        if check {
            let started = Instant::now();
            let result = backend.list_nettle_rules();
            if self.gaming() {
                tracing::info!(
                    elapsed_ms = started.elapsed().as_millis() as u64,
                    interval_secs = every.as_secs(),
                    failed = result.is_err(),
                    "Gaming automatic firewall rule scan"
                );
            }
            match result {
                Ok(rules) => {
                    let own = rules
                        .into_iter()
                        .filter(|r| r.name.starts_with(AUTO_RULE_PREFIX));
                    state.blocks = own
                        .inspect(|r| {
                            if !r.enabled || r.action != "block" {
                                broken.insert(r.name.clone());
                            }
                        })
                        .map(|r| r.name)
                        .collect();
                    state.checked = Some(Instant::now());
                }
                Err(error) => {
                    tracing::warn!(%error, "Could not read the automatic blocks in Windows Firewall")
                }
            }
        }
        state.blocks.retain(|name| {
            if wanted.contains_key(name) {
                return true;
            }
            let removed = backend.remove(name);
            if let Err(error) = &removed {
                tracing::warn!(%error, name, "Could not remove an automatic block");
            }
            removed.is_err()
        });
        let mut errors = HashMap::new();
        let mut started = BTreeSet::new();
        for (name, spec) in wanted {
            if state.blocks.contains(name) && !broken.contains(name) {
                continue;
            }
            match backend.apply(spec) {
                Ok(()) => {
                    state.blocks.insert(name.clone());
                    started.insert(&spec.exe_path);
                }
                Err(error) => {
                    errors.insert(
                        spec.exe_path.to_lowercase(),
                        format!("Windows Firewall refused the block: {error}"),
                    );
                }
            }
        }
        if wanted.is_empty() {
            state.firewall_off = false;
        } else if check || !started.is_empty() {
            state.firewall_off = backend.status().is_ok_and(|s| !s.active_profile_enabled());
        }
        for path in started {
            (self.deps.close_connections)(path);
        }
        errors
    }

    /// Log entries for rules that started or ended, and an alert for an allowance that is used up.
    fn report_changes(&self, state: &State, old: &HashMap<i64, Live>, now: i64) {
        let is_active = |live: &HashMap<i64, Live>, id| live.get(&id).is_some_and(|l| l.active);
        let changed: Vec<_> = state
            .rules
            .iter()
            .filter(|r| is_active(&state.live, r.id) != is_active(old, r.id))
            .collect();
        if changed.is_empty() {
            return;
        }
        let names = self.names();
        for rule in changed {
            let title = title(rule, &names);
            if !is_active(&state.live, rule.id) {
                self.log(
                    "disable",
                    &format!("Automatic rule ended: {title}"),
                    "service",
                );
                continue;
            }
            self.log(
                "enable",
                &format!("Automatic rule started: {title}"),
                "service",
            );
            let usage = state.live.get(&rule.id).and_then(|l| l.usage.as_ref());
            if let (Some(usage), When::Allowance { bytes, period, .. }) = (usage, &rule.when) {
                self.alert(rule, usage, *bytes, *period, now, &names);
            }
        }
    }

    fn alert(
        &self,
        rule: &AutoRule,
        usage: &Usage,
        limit: u64,
        period: Period,
        now: i64,
        names: &HashMap<String, String>,
    ) {
        let db = hold(&self.deps.write_db);
        let settings = db.read_alert_settings().unwrap_or_default();
        let bytes = |n| format_bytes(n, settings.binary_units);
        let (cycle, unit) = match period {
            Period::Day => ("daily", "day"),
            Period::Week => ("weekly", "week"),
            Period::Month => ("monthly", "month"),
        };
        let who = target_name(rule, names);
        let what = if rule.then == Then::Block {
            "Blocked"
        } else {
            "Slowed down"
        };
        let data = serde_json::json!({
            "auto_rule_id": rule.id,
            "threshold_pct": 100,
            "used_pct": (usage.bytes as f64 / limit as f64 * 1000.0).round() / 10.0,
            "used_bytes": usage.bytes,
            "limit_bytes": limit,
            "remaining_bytes": 0,
            "overage_bytes": usage.bytes - limit.min(usage.bytes),
            "cycle": cycle,
            "toast_enabled": settings.toast_data_plan,
        });
        // The kind of the data plan: the database and older apps know no other one that fits.
        let alert = db.insert_alert_if_new(
            "data-plan",
            "high",
            None,
            &format!("Data allowance used up: {who}"),
            &format!(
                "{} of {} used. {what} until the {unit} of this rule ends.",
                bytes(usage.bytes),
                bytes(limit)
            ),
            &data.to_string(),
            &format!("auto-rule:{}:{}", rule.id, usage.period),
            now,
        );
        match alert {
            Ok(Some(alert)) => drop(self.deps.alert_tx.send(alert)),
            Ok(None) => {}
            Err(error) => tracing::warn!(%error, "Could not save the alert of an automatic rule"),
        }
    }
}

fn strictest(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    a.into_iter().chain(b).min()
}

fn app_name(path: &str, names: &HashMap<String, String>) -> String {
    names
        .get(&path.to_lowercase())
        .cloned()
        .unwrap_or_else(|| file_name(path).into())
}

fn target_name(rule: &AutoRule, names: &HashMap<String, String>) -> String {
    if let Target::Websites { sites } = &rule.target {
        return match sites.len() {
            1 => "1 website".into(),
            many => format!("{many} websites"),
        };
    }
    match apps(rule) {
        [] => "this PC".into(),
        few @ ([_] | [_, _] | [_, _, _]) => few
            .iter()
            .map(|a| app_name(a, names))
            .collect::<Vec<_>>()
            .join(", "),
        many => format!("{} apps", many.len()),
    }
}

/// Also for the log, so without the names of websites. The user may have put one in the name.
fn title(rule: &AutoRule, names: &HashMap<String, String>) -> String {
    let what = if rule.then == Then::Block {
        "block"
    } else {
        "slow down"
    };
    let target = target_name(rule, names);
    if rule.name.is_empty() || matches!(rule.target, Target::Websites { .. }) {
        format!("{what} {target}")
    } else {
        format!("{} ({what} {target})", rule.name)
    }
}

fn view(state: &State, rule: &AutoRule, names: &HashMap<String, String>) -> RuleView {
    let live = state.live.get(&rule.id);
    let usage = live.and_then(|l| l.usage.as_ref());
    RuleView {
        rule: rule.clone(),
        app_names: apps(rule).iter().map(|a| app_name(a, names)).collect(),
        active: live.is_some_and(|l| l.active),
        next_change: live.and_then(|l| l.next_change),
        used_bytes: usage.map(|u| u.bytes),
        period_start: usage.map(|u| u.start),
        period_end: usage.map(|u| u.end),
        error: live.and_then(|l| l.error.clone()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::computer_limit::tests::FakePc;
    use crate::speed_limits::tests::FakeEngine;
    use nettle_core::firewall::{FakeFirewallBackend, FirewallBackend};
    use nettle_core::storage::{AppBatchEntry, FlushBatch};
    use serde_json::json;
    use std::sync::atomic::{AtomicI64, AtomicU64, Ordering::SeqCst};

    /// Monday, 2026-06-01 00:00 on the wall clock, which is two hours ahead of UTC.
    const MONDAY: i64 = 1_780_272_000;
    const ZONE: i64 = 7200;
    const HOUR: i64 = 3600;
    const GAME: &str = r"C:\Games\Game.exe";

    #[derive(Clone, Default)]
    struct FakeClock(Arc<AtomicI64>);
    impl FakeClock {
        fn set(&self, local: i64) {
            self.0.store(local - ZONE, SeqCst);
        }
    }
    impl Clock for FakeClock {
        fn now(&self) -> i64 {
            self.0.load(SeqCst)
        }
        fn to_local(&self, utc: i64) -> i64 {
            utc + ZONE
        }
        fn to_utc(&self, local: i64) -> i64 {
            local - ZONE
        }
    }

    struct Pc {
        dir: PathBuf,
        clock: FakeClock,
        firewall: Arc<FakeFirewallBackend>,
        engine: FakeEngine,
        limiter: FakePc,
        used: Arc<AtomicU64>,
        closed: Arc<Mutex<Vec<String>>>,
        alerts: broadcast::Receiver<AlertRow>,
        rules: AutoRules,
    }

    impl Pc {
        fn new() -> Self {
            Self::in_dir(
                std::env::temp_dir().join(format!(
                    "nettle-auto-{}-{}",
                    std::process::id(),
                    rand::random::<u32>()
                )),
                Default::default(),
            )
        }

        /// As after a restart of the service: files, database and firewall stay.
        fn restart(self) -> Self {
            let Pc {
                dir,
                firewall,
                clock,
                rules,
                ..
            } = self;
            drop(rules);
            let pc = Self::in_dir(dir, Some(firewall));
            pc.clock.0.store(clock.now(), SeqCst);
            pc
        }

        fn in_dir(dir: PathBuf, firewall: Option<Arc<FakeFirewallBackend>>) -> Self {
            std::fs::create_dir_all(&dir).unwrap();
            let db_path = dir.join("test.db");
            let mut db = Database::open(&db_path).unwrap();
            let mut batch = FlushBatch::default();
            batch.apps.insert(
                GAME.into(),
                AppBatchEntry {
                    name: "Great Game".into(),
                    sha256: None,
                    first_seen: 1,
                    last_seen: 1,
                },
            );
            db.flush_batch(&batch, 500).unwrap();
            let firewall = firewall.unwrap_or_else(|| Arc::new(FakeFirewallBackend::new_healthy()));
            let (engine, limiter) = (FakeEngine::default(), FakePc::default());
            let (used, closed) = (
                Arc::new(AtomicU64::new(0)),
                Arc::new(Mutex::new(Vec::new())),
            );
            let (alert_tx, alerts) = broadcast::channel(16);
            let clock = FakeClock::default();
            clock.set(MONDAY);
            let deps = Deps {
                fw: Arc::new(FirewallManager::new(firewall.clone(), None)),
                speed: Arc::new(engine.manager(dir.join("speed-limits.json"), &db)),
                computer: Arc::new(ComputerLimit::new(
                    dir.join("computer-limit.json"),
                    Box::new(limiter.clone()),
                )),
                sites: Arc::new(crate::sites::tests::FakePc::default().sites(&dir)),
                db: Mutex::new(Database::open_read_only(&db_path).unwrap()),
                write_db: Arc::new(Mutex::new(db)),
                alert_tx,
                pending: Box::new({
                    let used = used.clone();
                    move |_, _| used.load(SeqCst)
                }),
                clock: Box::new(clock.clone()),
                close_connections: Box::new({
                    let closed = closed.clone();
                    move |path| closed.lock().unwrap().push(path.into())
                }),
            };
            let rules = AutoRules::new(dir.join("auto-rules.json"), deps);
            Self {
                dir,
                clock,
                firewall,
                engine,
                limiter,
                used,
                closed,
                alerts,
                rules,
            }
        }

        fn at(&self, local: i64) {
            self.clock.set(local);
            self.rules.update(&mut hold(&self.rules.state));
        }
        fn blocks(&self) -> Vec<String> {
            let mut names: Vec<_> = self
                .firewall
                .list_nettle_rules()
                .unwrap()
                .into_iter()
                .map(|r| r.name)
                .collect();
            names.sort();
            names
        }
        fn log(&self) -> Vec<String> {
            let log = hold(&self.rules.deps.write_db).read_fw_log(100).unwrap();
            log.into_iter()
                .rev()
                .map(|l| format!("{} {}", l.action, l.actor))
                .collect()
        }
        fn remove(self) {
            let dir = self.dir.clone();
            drop(self);
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    fn rule(
        target: serde_json::Value,
        when: serde_json::Value,
        then: serde_json::Value,
    ) -> AutoRule {
        serde_json::from_value(
            json!({ "name": "Test", "target": target, "when": when, "then": then }),
        )
        .unwrap()
    }
    fn game() -> serde_json::Value {
        json!({ "kind": "apps", "apps": [GAME] })
    }
    fn evening() -> serde_json::Value {
        json!({ "kind": "schedule", "days": [1], "from": "22:00", "to": "06:00" })
    }
    fn daily(bytes: u64) -> serde_json::Value {
        json!({ "kind": "allowance", "bytes": bytes, "period": "day", "reset_day": 1 })
    }
    fn block() -> serde_json::Value {
        json!({ "kind": "block" })
    }

    #[test]
    fn a_block_starts_ends_and_survives_a_restart() {
        let pc = Pc::new();
        let saved = pc.rules.save(rule(game(), evening(), block())).unwrap();
        assert_eq!(
            (saved.active, saved.next_change),
            (false, Some(MONDAY + 22 * HOUR - ZONE))
        );
        assert_eq!(saved.app_names, ["Great Game"]);
        assert!(pc.blocks().is_empty());

        pc.at(MONDAY + 22 * HOUR);
        let blocks = pc.blocks();
        assert!(
            blocks.len() == 2 && blocks[0].starts_with("Nettle automatic: Game.exe in #"),
            "{blocks:?}"
        );
        pc.at(MONDAY + 23 * HOUR);
        assert_eq!(
            *pc.closed.lock().unwrap(),
            [GAME],
            "closed once, when the block starts"
        );
        assert!(pc
            .rules
            .blocked_by(&GAME.to_uppercase())
            .unwrap()
            .contains("Great Game"));
        assert_eq!(pc.log(), ["create ui", "enable service"]);

        // The block goes on without the service, and only the start of a new one closes connections.
        pc.rules.stop(false);
        assert_eq!(pc.blocks().len(), 2);
        let pc = pc.restart();
        pc.at(MONDAY + 24 * HOUR);
        assert_eq!(
            (pc.blocks(), pc.closed.lock().unwrap().len()),
            (blocks.clone(), 0)
        );

        // It is over when the service starts the next time.
        let pc = pc.restart();
        pc.at(MONDAY + 30 * HOUR);
        assert!(pc.blocks().is_empty());
        assert_eq!(pc.rules.blocked_by(GAME), None);
        pc.remove();
    }

    #[test]
    fn websites_are_blocked_on_a_schedule_and_stay_out_of_the_log() {
        let pc = Pc::new();
        let sites = json!({ "kind": "websites", "sites": ["https://www.YouTube.com/", "youtube.com"] });
        let saved = pc.rules.save(rule(sites.clone(), evening(), block())).unwrap();
        assert_eq!(saved.rule.target, Target::Websites { sites: vec!["youtube.com".into()] });
        assert!(saved.app_names.is_empty() && !saved.active);
        let is_blocked = || pc.rules.deps.sites.check("m.youtube.com").unwrap().blocked;
        assert!(!is_blocked());
        pc.at(MONDAY + 22 * HOUR);
        assert!(is_blocked() && pc.rules.list().rules[0].active && pc.blocks().is_empty());
        pc.at(MONDAY + 30 * HOUR);
        assert!(!is_blocked());
        pc.at(MONDAY + 7 * 24 * HOUR + 22 * HOUR);
        assert!(is_blocked());
        assert_eq!(pc.rules.turn_all_off("ui"), Ok(1));
        assert!(!is_blocked());
        let log = hold(&pc.rules.deps.write_db).read_fw_log(100).unwrap();
        assert!(log.len() >= 4 && !log.iter().any(|l| l.detail.to_lowercase().contains("youtube")), "{log:?}");

        assert!(pc.rules.save(rule(sites, daily(5), block())).is_err());
        let bad = json!({ "kind": "websites", "sites": ["co.uk"] });
        assert!(pc.rules.save(rule(bad, evening(), block())).unwrap_err().starts_with("co.uk: "));
        pc.remove();
    }

    #[test]
    fn blocks_changed_from_outside_or_refused_are_made_again() {
        let pc = Pc::new();
        pc.firewall.applies_left.store(0, SeqCst);
        let saved = pc
            .rules
            .save(rule(
                game(),
                json!({ "kind": "schedule", "days": [1], "from": "00:00", "to": "00:00" }),
                block(),
            ))
            .unwrap();
        assert!(saved.active && saved.error.unwrap().contains("access denied"));
        pc.firewall.applies_left.store(usize::MAX, SeqCst);
        pc.at(MONDAY + 5);
        assert_eq!(
            (pc.blocks().len(), &pc.rules.list().rules[0].error),
            (2, &None)
        );

        let names = pc.blocks();
        pc.firewall
            .rules
            .lock()
            .unwrap()
            .get_mut(&names[0])
            .unwrap()
            .enabled = false;
        pc.firewall.remove(&names[1]).unwrap();
        pc.firewall.status_override.lock().unwrap().private_enabled = false;
        hold(&pc.rules.state).checked = None;
        pc.at(MONDAY + 10);
        assert!(
            pc.firewall
                .list_nettle_rules()
                .unwrap()
                .iter()
                .all(|r| r.enabled)
                && pc.blocks() == names
        );
        assert_eq!(
            pc.rules.list().rules[0].error.as_deref(),
            Some(FIREWALL_OFF)
        );

        // A block that cannot be removed now is removed later.
        pc.firewall.removes_left.store(0, SeqCst);
        pc.rules.delete(1).unwrap();
        assert_eq!(pc.blocks().len(), 2);
        pc.firewall.removes_left.store(usize::MAX, SeqCst);
        pc.at(MONDAY + 15);
        assert!(pc.blocks().is_empty());
        pc.remove();
    }

    #[test]
    fn limits_reach_the_apps_and_the_computer() {
        let pc = Pc::new();
        pc.rules
            .save(rule(
                game(),
                evening(),
                json!({ "kind": "limit", "down": 100_000, "up": null }),
            ))
            .unwrap();
        pc.rules
            .save(rule(
                json!({ "kind": "computer" }),
                evening(),
                json!({ "kind": "limit", "down": 500_000, "up": 300_000 }),
            ))
            .unwrap();
        pc.rules
            .save(rule(
                json!({ "kind": "computer" }),
                evening(),
                json!({ "kind": "limit", "down": 400_000, "up": null }),
            ))
            .unwrap();
        for hour in [0, 22, 23] {
            pc.at(MONDAY + hour * HOUR);
        }
        let starts = pc.engine.0.lock().unwrap().clone();
        assert_eq!(
            (
                starts.len(),
                starts[0][0].download.unwrap().bps,
                starts[0][0].upload
            ),
            (1, 100_000, None)
        );
        assert_eq!(
            pc.limiter.calls().starts,
            [(false, vec![], 400_000), (true, vec![], 300_000)]
        );
        assert_eq!(pc.rules.deps.computer.status().source, Some("auto"));
        pc.at(MONDAY + 30 * HOUR);
        assert_eq!(
            (
                pc.limiter.calls().running,
                pc.rules.deps.computer.status().source
            ),
            (0, None)
        );
        pc.remove();
    }

    #[test]
    fn an_allowance_blocks_until_the_next_period_and_tells_once() {
        let mut pc = Pc::new();
        pc.used.store(999, SeqCst);
        let saved = pc.rules.save(rule(game(), daily(1000), block())).unwrap();
        assert_eq!(
            (saved.active, saved.used_bytes, saved.next_change),
            (false, Some(999), None)
        );
        assert_eq!(
            (saved.period_start, saved.period_end),
            (Some(MONDAY - ZONE), Some(MONDAY + 24 * HOUR - ZONE))
        );
        pc.used.store(1500, SeqCst);
        pc.at(MONDAY + 60);
        assert_eq!(pc.blocks().len(), 2);
        let alert = pc.alerts.try_recv().unwrap();
        assert_eq!(
            (alert.kind.as_str(), alert.title.as_str()),
            ("data-plan", "Data allowance used up: Great Game")
        );

        // Traffic on its way into the database is missing for a moment. The block stays.
        pc.used.store(0, SeqCst);
        pc.at(MONDAY + 200);
        let now = &pc.rules.list().rules[0];
        assert_eq!(
            (now.active, now.used_bytes, now.next_change),
            (true, Some(1500), Some(MONDAY + 24 * HOUR - ZONE))
        );

        // More data ends it at once. Using that up too gives no second alert on the same day.
        pc.used.store(1500, SeqCst);
        let more = |bytes| AutoRule {
            id: 1,
            ..rule(game(), daily(bytes), block())
        };
        assert!(!pc.rules.save(more(2000)).unwrap().active && pc.blocks().is_empty());
        pc.used.store(2000, SeqCst);
        pc.at(MONDAY + 400);
        assert_eq!(pc.blocks().len(), 2);
        assert!(pc.alerts.try_recv().is_err());

        // Not after a restart either, but in the next period.
        let mut pc = pc.restart();
        pc.used.store(2000, SeqCst);
        pc.at(MONDAY + 500);
        assert!(pc.blocks().len() == 2 && pc.alerts.try_recv().is_err());
        pc.used.store(0, SeqCst);
        pc.at(MONDAY + 24 * HOUR);
        assert!(pc.blocks().is_empty() && !pc.rules.list().rules[0].active);
        pc.used.store(5000, SeqCst);
        pc.at(MONDAY + 25 * HOUR);
        assert!(pc.alerts.try_recv().is_ok());

        // A clock that was wrong and is set back.
        pc.used.store(10, SeqCst);
        pc.at(MONDAY + HOUR);
        assert_eq!(pc.rules.list().rules[0].used_bytes, Some(10));
        pc.remove();
    }

    #[test]
    fn bad_rules_are_refused_and_ids_never_come_back() {
        let pc = Pc::new();
        let apps = |path: &str| json!({ "kind": "apps", "apps": [path] });
        let limit = || json!({ "kind": "limit", "down": 100_000, "up": null });
        for path in [
            "game.exe",
            r"C:\Windows\System32\svchost.exe",
            r"C:\Games\..\Windows\System32\svchost.exe",
            r"\\?\C:\Games\a.exe",
            "C:/x/nettle-service.exe",
        ] {
            assert!(
                pc.rules.save(rule(apps(path), evening(), block())).is_err(),
                "{path}"
            );
        }
        let windows = format!(r"{}\explorer.exe", std::env::var("SystemRoot").unwrap());
        assert!(pc
            .rules
            .save(rule(apps(&windows), evening(), limit()))
            .is_err());
        assert!(pc
            .rules
            .save(rule(json!({ "kind": "computer" }), evening(), block()))
            .is_err());
        assert!(!pc.dir.join("auto-rules.json").exists());

        let saved = pc
            .rules
            .save(rule(
                json!({ "kind": "apps", "apps": ["c:/games//game.exe", GAME] }),
                evening(),
                block(),
            ))
            .unwrap();
        assert_eq!(apps_of(&saved), [r"c:\games\game.exe"]);
        pc.rules.delete(1).unwrap();
        assert!(pc.rules.delete(1).is_err());
        let next = pc
            .rules
            .save(rule(game(), evening(), block()))
            .unwrap()
            .rule;
        assert_eq!(next.id, 2);
        hold(&pc.rules.state).rules = vec![next; MAX_RULES];
        assert!(pc.rules.save(rule(game(), evening(), block())).is_err());
        pc.remove();
    }

    fn apps_of(view: &RuleView) -> &[String] {
        apps(&view.rule)
    }

    #[test]
    fn panic_and_a_portable_exit_leave_no_block() {
        let pc = Pc::new();
        let always = json!({ "kind": "schedule", "days": [1, 2, 3, 4, 5, 6, 7], "from": "00:00", "to": "00:00" });
        pc.rules.save(rule(game(), always, block())).unwrap();
        assert_eq!(pc.blocks().len(), 2);
        assert_eq!(pc.rules.turn_all_off("ui"), Ok(1));
        assert!(pc.blocks().is_empty());
        let mut again = pc.rules.list().rules[0].rule.clone();
        assert!(!again.enabled);
        again.enabled = true;
        pc.rules.save(again).unwrap();
        assert_eq!(pc.blocks().len(), 2);
        pc.rules.stop(true);
        assert!(pc.blocks().is_empty());
        pc.at(MONDAY + HOUR);
        assert!(pc.blocks().is_empty(), "stays stopped");
        // It ends at once when it is stopped already.
        pc.rules.run(|| panic!("stopped rules must not poll modes"));
        pc.remove();
    }

    #[test]
    fn a_damaged_file_changes_nothing_until_the_user_saves() {
        let pc = Pc::new();
        pc.rules
            .save(rule(
                game(),
                json!({ "kind": "schedule", "days": [1], "from": "00:00", "to": "00:00" }),
                block(),
            ))
            .unwrap();
        let file = pc.dir.join("auto-rules.json");
        let good = std::fs::read_to_string(&file).unwrap();
        for damaged in [
            good[..good.len() / 2].to_string(),
            good.replace("\"id\": 1", "\"id\": 0"),
            good.replace("00:00", "25:00"),
        ] {
            std::fs::write(&file, &damaged).unwrap();
            let rules = AutoRules::new(
                file.clone(),
                Pc::in_dir(pc.dir.clone(), Some(pc.firewall.clone()))
                    .rules
                    .deps,
            );
            rules.update(&mut hold(&rules.state));
            assert!(rules.list().error.is_some());
            assert_eq!(
                (pc.blocks().len(), std::fs::read_to_string(&file).unwrap()),
                (2, damaged)
            );
        }
        let pc = pc.restart();
        pc.rules
            .save(rule(
                json!({ "kind": "computer" }),
                evening(),
                json!({ "kind": "limit", "down": null, "up": 100_000 }),
            ))
            .unwrap();
        assert!(pc.rules.list().error.is_none() && pc.blocks().is_empty());
        pc.remove();
    }
}
