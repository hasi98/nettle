// SPDX-License-Identifier: GPL-3.0-or-later
//! Blocks websites: those of the user, those of automatic rules, and block lists.
//!
//! WinDivert is open only while there is something to block. Names of websites are private: they
//! are in the settings and in answers, never in the log.
mod engine;
mod lists;
mod packets;
mod pc;

use std::collections::{HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use nettle_core::storage::{local_midnight_utc, local_tz_offset_secs};
use nettle_core::web::{is_public_suffix, Fetched};
use nettle_sites::{Decision, Domain, Rules};
use serde::{Deserialize, Serialize};

use crate::protection::{turn_file_off, write, Saved, Settings};
use lists::{Live, Source, LISTS};

pub use pc::ThisPc;

const MAX_SITES: usize = 500;
const MAX_RECENT: usize = 100;
/// How soon a failure of the engine is noticed.
const TICK: Duration = Duration::from_secs(5);
/// When to try again after it, and how often to look at the DNS settings of Windows.
const RETRY: Duration = Duration::from_secs(60);
const WINDOWS_DNS: &str = "Windows itself uses encrypted DNS on this PC, so encrypted DNS in browsers is not blocked.";

/// For what a user typed. The error is a message for people.
pub fn site(text: &str) -> Result<String, String> {
    let name = Domain::from_user(text, &is_public_suffix);
    name.map(|n| n.as_str().into()).map_err(|e| {
        let text: String = text.trim().chars().filter(|c| !c.is_control()).take(60).collect();
        format!("{text}: {e}")
    })
}

/// Each once, in the order given.
pub fn sites(texts: &[String]) -> Result<Vec<String>, String> {
    let mut seen = HashSet::new();
    let all: Result<Vec<String>, String> = texts.iter().map(|text| site(text)).collect();
    Ok(all?.into_iter().filter(|name| seen.insert(name.clone())).collect())
}

fn domains(names: &[String]) -> impl Iterator<Item = Domain> + '_ {
    names.iter().filter_map(|name| Domain::from_user(name, &is_public_suffix).ok())
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SitesSettings {
    pub enabled: bool,
    pub blocked: Vec<String>,
    pub allowed: Vec<String>,
    /// Ids of the lists that are on.
    pub lists: Vec<String>,
    pub block_encrypted_dns: bool,
}

impl SitesSettings {
    fn tidy(mut self) -> Result<Self, String> {
        self.blocked = sites(&self.blocked)?;
        self.allowed = sites(&self.allowed)?;
        self.lists.sort_unstable();
        self.lists.dedup();
        Ok(self)
    }
}

impl Settings for SitesSettings {
    const FILE: &'static str = "sites.json";
    const WHAT: &'static str = "blocked websites";
    fn check(&self) -> Result<(), String> {
        if self.blocked.len() > MAX_SITES || self.allowed.len() > MAX_SITES {
            return Err(format!("Enter at most {MAX_SITES} blocked and {MAX_SITES} allowed websites."));
        }
        for name in self.blocked.iter().chain(&self.allowed) {
            site(name)?;
        }
        if self.lists.iter().any(|id| !LISTS.iter().any(|l| l.id == id)) {
            return Err("Nettle on this PC does not know one of these block lists.".into());
        }
        Ok(())
    }
    fn is_on(&self) -> bool {
        self.enabled
    }
    fn turn_off(&mut self) {
        self.enabled = false;
    }
}

/// For a service that has not started yet. A damaged file is off anyway.
pub fn turn_saved_off(dir: &Path) -> Result<(), String> {
    turn_file_off::<SitesSettings>(dir)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    List,
    User,
    Schedule,
    EncryptedDns,
}

/// What the engine needs to decide.
pub struct Policy {
    rules: Rules,
    /// Blocked by automatic rules only.
    scheduled: HashSet<String>,
    /// The programs of Nettle, and the one that looks up names for Windows. In lower case.
    own: Vec<String>,
    svchost: String,
}

impl Policy {
    /// Why a name is blocked, with the list or the entry. None if it is not.
    fn reason(&self, name: &str) -> Option<(Reason, Option<&str>)> {
        match self.rules.decide(name) {
            Decision::NotListed | Decision::AllowedByUser(_) => None,
            Decision::BlockedByList(id) => Some((Reason::List, Some(id))),
            Decision::BlockedByUser(entry) if self.scheduled.contains(entry) => {
                Some((Reason::Schedule, Some(entry)))
            }
            Decision::BlockedByUser(entry) => Some((Reason::User, Some(entry))),
            Decision::BlockedEncryptedDns => Some((Reason::EncryptedDns, None)),
        }
    }
}

/// Is told about each blocked question or connection.
pub type Seen = Arc<dyn Fn(&str, Reason, Option<&str>) + Send + Sync>;

/// While it exists it blocks.
pub trait Engine: Send {
    fn set_policy(&self, policy: Arc<Policy>);
    /// Why it stopped by itself. Then all traffic passes.
    fn failure(&self) -> Option<String>;
}

/// What this module needs from Windows and the internet.
pub trait System: Send + Sync {
    /// Whether the engine could be started.
    fn check(&self) -> Result<(), String>;
    fn start(&self, policy: Arc<Policy>, seen: Seen) -> Result<Box<dyn Engine>, String>;
    /// As `nettle_core::web::fetch`.
    fn fetch(
        &self,
        url: &str,
        etag: Option<&str>,
        on_data: &mut dyn FnMut(&[u8]) -> Result<(), String>,
    ) -> Result<Fetched, String>;
    fn flush_dns(&self);
    /// Whether Windows is set to encrypted DNS on an adapter that is in use.
    fn has_encrypted_dns(&self) -> bool;
    /// Paths of the programs of Nettle, and of svchost.exe.
    fn own_programs(&self) -> Vec<String>;
    fn svchost(&self) -> String;
    fn now(&self) -> i64;
}

#[derive(Debug, Clone, Serialize)]
pub struct BlockedSite {
    name: String,
    count: u64,
    reason: Reason,
    entry: Option<String>,
    last: i64,
}

/// Only in memory.
#[derive(Default)]
struct Recent {
    day: i64,
    today: u64,
    /// The newest one first.
    rows: VecDeque<BlockedSite>,
}

impl Recent {
    fn start_day(&mut self, now: i64) {
        let day = local_midnight_utc(now, local_tz_offset_secs());
        if self.day != day {
            (self.day, self.today) = (day, 0);
        }
    }

    fn add(&mut self, name: &str, reason: Reason, entry: Option<&str>, now: i64) {
        // Firefox asks for this name to find out whether to use encrypted DNS.
        if name == nettle_sites::dns::FIREFOX_CANARY {
            return;
        }
        self.start_day(now);
        let old = self.rows.iter().position(|r| r.name == name);
        let mut row = old.and_then(|at| self.rows.remove(at)).unwrap_or_else(|| BlockedSite {
            name: name.into(),
            count: 0,
            reason,
            entry: None,
            last: 0,
        });
        // A program asks for the addresses of both kinds at once, and that is one try.
        if row.last != now {
            row.count += 1;
            self.today += 1;
        }
        (row.reason, row.entry, row.last) = (reason, entry.map(String::from), now);
        self.rows.push_front(row);
        self.rows.truncate(MAX_RECENT);
    }
}

#[derive(Debug, Serialize)]
pub struct ListView {
    id: &'static str,
    name: &'static str,
    author: &'static str,
    url: &'static str,
    licence: &'static str,
    on: bool,
    state: &'static str,
    domains: usize,
    skipped: u64,
    updated: Option<i64>,
    error: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct SitesStatus {
    enabled: bool,
    blocked: Vec<String>,
    allowed: Vec<String>,
    block_encrypted_dns: bool,
    available: bool,
    error: Option<String>,
    note: Option<&'static str>,
    lists: Vec<ListView>,
    scheduled: Vec<String>,
    blocked_today: u64,
    recent: Vec<BlockedSite>,
}

#[derive(Debug, Serialize)]
pub struct Checked {
    name: String,
    pub blocked: bool,
    reason: Option<Reason>,
    entry: Option<String>,
}

struct State {
    saved: Saved<SitesSettings>,
    scheduled: Vec<String>,
    /// In the order of `LISTS`. Empty for a list that is off.
    lists: [Live; LISTS.len()],
    policy: Option<Arc<Policy>>,
    engine: Option<Box<dyn Engine>>,
    /// Nothing is blocked because of this, and since when.
    error: Option<(String, Instant)>,
    windows_dns: bool,
    stopped: bool,
}

impl State {
    fn has_list(&self, at: usize) -> bool {
        let settings = &self.saved.value;
        !self.stopped && settings.enabled && settings.lists.iter().any(|id| id == LISTS[at].id)
    }
}

pub struct Sites {
    system: Arc<dyn System>,
    /// For the copies of the block lists.
    dir: PathBuf,
    /// New at each start, so that nobody can make names that match by accident.
    key: [u8; 16],
    own: Vec<String>,
    state: Mutex<State>,
    recent: Arc<Mutex<Recent>>,
    signal: Mutex<Signal>,
    changed: Condvar,
}

#[derive(Default)]
struct Signal {
    stop: bool,
    paused: bool,
    /// The settings changed since the lists were looked at.
    lists: bool,
}

fn hold<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

impl Sites {
    /// Blocks what is saved at once, except for the lists: `run_lists` reads them.
    pub fn new(dir: &Path, system: Arc<dyn System>) -> Self {
        let sites = Self {
            dir: dir.join("lists"),
            key: rand::random(),
            own: system.own_programs().iter().map(|p| p.to_lowercase()).collect(),
            state: Mutex::new(State {
                saved: Saved::load(dir),
                scheduled: Vec::new(),
                lists: Default::default(),
                policy: None,
                engine: None,
                error: None,
                windows_dns: system.has_encrypted_dns(),
                stopped: false,
            }),
            system,
            recent: Arc::default(),
            signal: Mutex::default(),
            changed: Condvar::new(),
        };
        let _ = sites.apply(&mut hold(&sites.state));
        sites
    }

    /// False once it is over.
    fn wait(&self, time: Duration, is_awake: impl Fn(&Signal) -> bool) -> bool {
        let signal = hold(&self.signal);
        let result = self.changed.wait_timeout_while(signal, time, |s| !s.stop && !is_awake(s));
        !result.unwrap_or_else(|e| e.into_inner()).0.stop
    }

    fn wake(&self, change: impl FnOnce(&mut Signal)) {
        change(&mut hold(&self.signal));
        self.changed.notify_all();
    }

    /// Watches the engine until `stop`.
    pub fn run(&self) {
        while self.wait(TICK, |_| false) {
            self.tick();
        }
    }

    /// Reads and downloads block lists until `stop`. A thread of its own, as this can take minutes.
    pub fn run_lists(&self) {
        loop {
            hold(&self.signal).lists = false;
            self.update_lists();
            if !self.wait(RETRY, |s| s.lists) {
                return;
            }
        }
    }

    /// Lets everything pass at once.
    pub fn stop(&self) {
        self.wake(|s| s.stop = true);
        let mut state = hold(&self.state);
        state.stopped = true;
        let _ = self.apply(&mut state);
    }

    fn tick(&self) {
        let mut state = hold(&self.state);
        let failure = state.engine.as_ref().and_then(|e| e.failure());
        if let Some(error) = failure {
            // This closes the handle.
            state.engine = None;
            state.error = Some((error, Instant::now()));
        }
        if state.error.as_ref().is_some_and(|(_, since)| since.elapsed() >= RETRY) {
            let _ = self.apply(&mut state);
        }
        if state.saved.value.enabled && state.saved.value.block_encrypted_dns {
            let now = self.system.has_encrypted_dns();
            if std::mem::replace(&mut state.windows_dns, now) != now {
                let _ = self.apply(&mut state);
                drop(state);
                self.system.flush_dns();
            }
        }
    }

    /// None if nothing is to be blocked.
    fn policy(&self, state: &State) -> Option<Policy> {
        if state.stopped {
            return None;
        }
        let settings = Some(&state.saved.value).filter(|s| s.enabled);
        let encrypted = settings.is_some_and(|s| s.block_encrypted_dns) && !state.windows_dns;
        let lists: Vec<_> = (0..LISTS.len())
            .filter(|at| state.has_list(*at))
            .filter_map(|at| Some((LISTS[at].id.to_string(), state.lists[at].list.clone()?)))
            .collect();
        let blocked = settings.map(|s| &s.blocked[..]).unwrap_or_default();
        if blocked.is_empty() && state.scheduled.is_empty() && lists.is_empty() && !encrypted {
            return None;
        }
        let allowed = settings.map(|s| &s.allowed[..]).unwrap_or_default();
        let scheduled = &state.scheduled;
        // Between equal names a block of a schedule wins, or it would do nothing.
        let allowed: Vec<_> =
            allowed.iter().filter(|name| !scheduled.contains(name)).cloned().collect();
        let all = domains(blocked).chain(domains(scheduled));
        Some(Policy {
            rules: Rules::new(all, domains(&allowed), lists, encrypted),
            scheduled: scheduled.iter().filter(|name| !blocked.contains(name)).cloned().collect(),
            own: self.own.clone(),
            svchost: self.system.svchost().to_lowercase(),
        })
    }

    /// Makes the engine do what is wanted now.
    fn apply(&self, state: &mut State) -> Result<(), String> {
        state.policy = self.policy(state).map(Arc::new);
        let Some(policy) = state.policy.clone() else {
            (state.engine, state.error) = (None, None);
            return Ok(());
        };
        if let Some(engine) = state.engine.as_ref().filter(|e| e.failure().is_none()) {
            engine.set_policy(policy);
            return Ok(());
        }
        state.engine = None;
        let (recent, system) = (Arc::clone(&self.recent), Arc::clone(&self.system));
        let seen: Seen = Arc::new(move |name: &str, reason, entry: Option<&str>| {
            hold(&recent).add(name, reason, entry, system.now());
        });
        match self.system.start(policy, seen) {
            Ok(engine) => {
                (state.engine, state.error) = (Some(engine), None);
                Ok(())
            }
            Err(error) => {
                if state.error.as_ref().is_none_or(|(old, _)| *old != error) {
                    tracing::error!(error, "Blocking websites does not work");
                }
                state.error = Some((error.clone(), Instant::now()));
                Err(error)
            }
        }
    }

    /// Applies and saves new settings, or goes back to the old ones. Turning off never goes back.
    pub fn set(&self, new: SitesSettings) -> Result<SitesStatus, String> {
        let new = new.tidy()?;
        new.check()?;
        let windows_dns = self.system.has_encrypted_dns();
        let mut state = hold(&self.state);
        if state.stopped {
            return Err("Nettle is stopping.".into());
        }
        state.windows_dns = windows_dns;
        let turns_off = !new.enabled;
        let old = std::mem::replace(&mut state.saved.value, new);
        let result = self
            .apply(&mut state)
            .and_then(|()| write(&state.saved.path, &state.saved.value));
        match &result {
            Ok(()) => state.saved.error = None,
            Err(_) if turns_off => {}
            Err(_) => {
                state.saved.value = old;
                let _ = self.apply(&mut state);
            }
        }
        // Frees the memory. A list that is turned on again starts from its copy on disk.
        for at in 0..LISTS.len() {
            if !state.has_list(at) {
                state.lists[at] = Live::default();
            }
        }
        drop(state);
        self.system.flush_dns();
        self.wake(|s| s.lists = true);
        result?;
        Ok(self.status())
    }

    /// The sites of automatic rules that apply now. They count also while the rest is off. Returns
    /// why they are not blocked.
    pub fn set_scheduled(&self, mut names: Vec<String>) -> Option<String> {
        names.sort_unstable();
        names.dedup();
        let mut state = hold(&self.state);
        let is_new = state.scheduled != names && !state.stopped;
        if is_new {
            state.scheduled = names;
            let _ = self.apply(&mut state);
        }
        let error = state.error.as_ref().map(|(error, _)| error.clone());
        drop(state);
        if is_new {
            self.system.flush_dns();
        }
        error
    }

    /// Lets everything pass, also if that cannot be saved. The entries stay. Automatic rules are
    /// turned off on their own.
    pub fn turn_off(&self) -> Result<(), String> {
        let mut state = hold(&self.state);
        if !state.saved.value.enabled {
            return Ok(());
        }
        state.saved.value.enabled = false;
        let applied = self.apply(&mut state);
        state.lists = Default::default();
        let saved = write(&state.saved.path, &state.saved.value);
        drop(state);
        self.system.flush_dns();
        // An engine that does not start blocks nothing.
        drop(applied);
        saved
    }

    pub fn status(&self) -> SitesStatus {
        let check = self.system.check();
        let state = hold(&self.state);
        let settings = &state.saved.value;
        let lists = LISTS.iter().zip(&state.lists).enumerate().map(|(at, (source, live))| {
            let is_used = state.has_list(at);
            ListView {
                id: source.id,
                name: source.name,
                author: source.author,
                url: source.url,
                licence: source.licence,
                on: settings.lists.iter().any(|id| id == source.id),
                state: match (is_used, &live.list, &live.error) {
                    (false, ..) => "off",
                    (_, Some(_), _) => "ready",
                    (_, None, Some(_)) => "failed",
                    (_, None, None) => "loading",
                },
                domains: live.list.as_ref().map_or(0, |l| l.len()),
                skipped: live.list.as_ref().map_or(0, |l| l.counts.skipped),
                updated: Some(live.meta.checked).filter(|t| *t > 0),
                error: live.error.clone(),
            }
        });
        let lists = lists.collect();
        let error = state.saved.error.clone();
        let error = error
            .or_else(|| state.error.as_ref().map(|(error, _)| error.clone()))
            .or_else(|| check.as_ref().err().cloned());
        let mut recent = hold(&self.recent);
        recent.start_day(self.system.now());
        SitesStatus {
            enabled: settings.enabled,
            blocked: settings.blocked.clone(),
            allowed: settings.allowed.clone(),
            block_encrypted_dns: settings.block_encrypted_dns,
            available: check.is_ok(),
            error,
            note: (settings.block_encrypted_dns && state.windows_dns).then_some(WINDOWS_DNS),
            lists,
            scheduled: state.scheduled.clone(),
            blocked_today: recent.today,
            recent: recent.rows.iter().cloned().collect(),
        }
    }

    /// What happens to a website now. An allowed one has the reason "user" and the entry.
    pub fn check(&self, text: &str) -> Result<Checked, String> {
        let name = site(text)?;
        let policy = hold(&self.state).policy.clone();
        let www = format!("www.{name}");
        // `site` takes the `www.` away, but a list can have the name with it.
        let has_www = text.to_ascii_lowercase().contains(&www);
        let found = policy.as_ref().and_then(|p| {
            p.reason(&name).or_else(|| p.reason(&www).filter(|_| has_www))
        });
        let (blocked, mut reason, mut entry) = match found {
            Some((reason, entry)) => (true, Some(reason), entry.map(String::from)),
            None => (false, None, None),
        };
        if let (Some(p), false) = (&policy, blocked) {
            if let Decision::AllowedByUser(allowed) = p.rules.decide(&name) {
                (reason, entry) = (Some(Reason::User), Some(allowed.into()));
            }
        }
        Ok(Checked { name, blocked, reason, entry })
    }

    /// Reads what was not read yet, and downloads what is too old.
    pub fn pause_downloads(&self, paused: bool) {
        if hold(&self.signal).paused != paused {
            self.wake(|s| {
                s.paused = paused;
                s.lists = true;
            });
        }
    }

    fn update_lists(&self) {
        for (at, source) in LISTS.iter().enumerate() {
            if !hold(&self.state).has_list(at) {
                continue;
            }
            if !hold(&self.state).lists[at].is_read {
                let copy = lists::read_copy(&self.dir, source, self.key);
                self.change_list(at, |live| {
                    live.is_read = true;
                    if let Some((list, meta)) = copy {
                        live.install(Some(list), meta);
                    }
                });
            }
            if !hold(&self.signal).paused {
                self.download(at, source);
            }
        }
    }

    fn download(&self, at: usize, source: &Source) {
        let (list, meta) = {
            let state = hold(&self.state);
            let live = &state.lists[at];
            if !state.has_list(at) || !live.is_read || !live.is_due(self.system.now()) {
                return;
            }
            (live.list.clone(), live.meta.clone())
        };
        let old = list.as_deref().map(|list| (list, &meta));
        let is_wanted = || hold(&self.state).has_list(at);
        let result = lists::update(&*self.system, &self.dir, source, self.key, old, &is_wanted);
        self.change_list(at, |live| match result {
            Ok((list, meta)) => {
                tracing::info!(list = source.id, new = list.is_some(), "Block list is up to date");
                live.install(list, meta);
            }
            Err(error) => {
                tracing::warn!(list = source.id, error, "Could not update a block list");
                live.fail(error, self.system.now());
            }
        });
    }

    /// Nothing happens if the list was turned off in the meantime.
    fn change_list(&self, at: usize, change: impl FnOnce(&mut Live)) {
        let mut state = hold(&self.state);
        if !state.has_list(at) {
            return;
        }
        let same = |a: &Live, old: &Option<_>| match (&a.list, old) {
            (Some(a), Some(b)) => Arc::ptr_eq(a, b),
            (a, b) => a.is_none() && b.is_none(),
        };
        let old = state.lists[at].list.clone();
        change(&mut state.lists[at]);
        if same(&state.lists[at], &old) {
            return;
        }
        let _ = self.apply(&mut state);
        drop(state);
        self.system.flush_dns();
    }
}

#[cfg(test)]
pub mod tests;
