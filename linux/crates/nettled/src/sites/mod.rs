// SPDX-License-Identifier: GPL-3.0-or-later

//! Blocks websites: those of the user, those of automatic rules, and block lists.
//!
//! The DNS forwarder is in use only while there is something to block. Names of websites are private:
//! they are in the settings and in answers, never in the log.

mod forwarder;
mod kernel;
mod lists;

use std::collections::{HashSet, VecDeque};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::Duration;

use nettle_core::storage::{local_midnight_utc, local_tz_offset_secs};
use nettle_core::web::{is_public_suffix, Fetched};
use nettle_sites::{Decision, Domain, Rules};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::now_utc_secs;
use crate::settings_file::Stored;
use forwarder::Forwarder;
use lists::{Live, Source, LISTS};

pub use forwarder::Kernel;
pub use kernel::SiteMaps;

const MAX_SITES: usize = 500;
const MAX_RECENT: usize = 100;
/// How often to look for lists that are too old.
const LISTS_INTERVAL: Duration = Duration::from_secs(60);
const MISSES_SOME: &str = "Programs on this computer can look up names through systemd-resolved directly, and Nettle \
    does not see all of these questions. Remove \"resolve\" from the line \"hosts\" in /etc/nsswitch.conf to block \
    websites in all programs.";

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

/// Also the fields of the request that changes them, which has to name them all.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Settings {
    pub enabled: bool,
    pub blocked: Vec<String>,
    pub allowed: Vec<String>,
    /// Ids of the lists that are on.
    pub lists: Vec<String>,
    pub block_encrypted_dns: bool,
}

impl Settings {
    fn tidy(mut self) -> Result<Self, String> {
        self.blocked = sites(&self.blocked)?;
        self.allowed = sites(&self.allowed)?;
        self.lists.sort_unstable();
        self.lists.dedup();
        Ok(self)
    }

    fn check(&self) -> Result<(), String> {
        if self.blocked.len() > MAX_SITES || self.allowed.len() > MAX_SITES {
            return Err(format!("Enter at most {MAX_SITES} blocked and {MAX_SITES} allowed websites."));
        }
        self.blocked.iter().chain(&self.allowed).try_for_each(|name| site(name).map(|_| ()))?;
        match self.lists.iter().find(|id| !LISTS.iter().any(|l| l.id == *id)) {
            Some(_) => Err("Nettle on this computer does not know one of these block lists.".into()),
            None => Ok(()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    List,
    User,
    Schedule,
    EncryptedDns,
}

/// What the forwarder needs to decide.
pub struct Policy {
    rules: Rules,
    /// Blocked by automatic rules only.
    scheduled: HashSet<String>,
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

/// Is told about each blocked question.
type Seen = Arc<dyn Fn(&str, Reason, Option<&str>) + Send + Sync>;

/// What this module needs from the system and the internet.
pub trait System: Send + Sync {
    /// As `nettle_core::web::fetch`.
    fn fetch(
        &self,
        url: &str,
        etag: Option<&str>,
        on_data: &mut dyn FnMut(&[u8]) -> Result<(), String>,
    ) -> Result<Fetched, String>;
    fn flush_dns(&self);
    /// Whether programs ask systemd-resolved without DNS.
    fn asks_resolved(&self) -> bool;
    fn now(&self) -> i64;
}

pub struct ThisComputer;

impl System for ThisComputer {
    fn fetch(
        &self,
        url: &str,
        etag: Option<&str>,
        on_data: &mut dyn FnMut(&[u8]) -> Result<(), String>,
    ) -> Result<Fetched, String> {
        nettle_core::web::fetch(url, etag, on_data)
    }

    /// Nobody waits for it. Without systemd-resolved there is no cache of the system.
    fn flush_dns(&self) {
        if Path::new("/run/systemd/resolve").exists() {
            let _ = std::thread::Builder::new().name("nettle-flush".into()).spawn(|| {
                let done = std::process::Command::new("resolvectl").arg("flush-caches").output();
                if !done.as_ref().is_ok_and(|d| d.status.success()) {
                    tracing::debug!("The DNS cache of systemd-resolved could not be emptied");
                }
            });
        }
    }

    fn asks_resolved(&self) -> bool {
        Path::new("/run/systemd/resolve").exists()
            && std::fs::read_to_string("/etc/nsswitch.conf").is_ok_and(|text| names_resolved(&text))
    }

    fn now(&self) -> i64 {
        now_utc_secs()
    }
}

/// Whether `resolve` is in the line of nsswitch.conf about names of computers.
fn names_resolved(text: &str) -> bool {
    let hosts = text.lines().filter_map(|line| line.split('#').next()?.trim().strip_prefix("hosts:"));
    hosts.flat_map(str::split_whitespace).any(|word| word == "resolve")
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

struct State {
    saved: Stored<Settings>,
    scheduled: Vec<String>,
    /// In the order of `LISTS`. Empty for a list that is off.
    lists: [Live; LISTS.len()],
    policy: Option<Arc<Policy>>,
}

impl State {
    fn has_list(&self, at: usize) -> bool {
        let settings = &self.saved.now;
        settings.enabled && settings.lists.iter().any(|id| id == LISTS[at].id)
    }
}

pub struct Sites {
    system: Arc<dyn System>,
    /// For the copies of the block lists.
    dir: PathBuf,
    /// New at each start, so that nobody can make names that match by accident.
    key: [u8; 16],
    pub forwarder: Forwarder,
    state: Mutex<State>,
    recent: Arc<Mutex<Recent>>,
    /// The settings changed since the lists were looked at.
    are_lists_due: Mutex<bool>,
    changed: Condvar,
}

fn hold<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

impl Sites {
    /// Blocks what is saved as soon as the forwarder is connected, except for the lists: `keep_lists`
    /// reads them. `servers` are the DNS servers of the system.
    pub fn load(folder: &Path, system: Arc<dyn System>, servers: fn() -> Vec<IpAddr>) -> Self {
        let recent: Arc<Mutex<Recent>> = Arc::default();
        let (rows, clock) = (Arc::clone(&recent), Arc::clone(&system));
        let seen: Seen = Arc::new(move |name: &str, reason, entry: Option<&str>| {
            hold(&rows).add(name, reason, entry, clock.now());
        });
        let sites = Self {
            dir: folder.join("lists"),
            key: rand::random(),
            forwarder: Forwarder::new(seen, servers),
            state: Mutex::new(State {
                saved: Stored::load(folder.join("sites.json"), "The settings of blocked websites", Settings::check),
                scheduled: Vec::new(),
                lists: Default::default(),
                policy: None,
            }),
            system,
            recent,
            are_lists_due: Mutex::default(),
            changed: Condvar::new(),
        };
        sites.apply(&mut hold(&sites.state));
        sites
    }

    /// Reads and downloads block lists until `stop`. A thread of its own, as this can take minutes.
    pub fn keep_lists(&self, stop: &AtomicBool) {
        while !stop.load(Ordering::SeqCst) {
            *hold(&self.are_lists_due) = false;
            self.update_lists();
            let due = hold(&self.are_lists_due);
            drop(self.changed.wait_timeout_while(due, LISTS_INTERVAL, |due| !*due));
        }
    }

    fn wake(&self) {
        *hold(&self.are_lists_due) = true;
        self.changed.notify_all();
    }

    /// None if nothing is to be blocked.
    fn policy(&self, state: &State) -> Option<Policy> {
        let settings = Some(&state.saved.now).filter(|s| s.enabled);
        let encrypted = settings.is_some_and(|s| s.block_encrypted_dns);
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
        })
    }

    fn apply(&self, state: &mut State) {
        state.policy = self.policy(state).map(Arc::new);
        self.forwarder.set_policy(state.policy.clone());
    }

    /// Applies and saves new settings, or stays with the old ones. Turning off always works.
    pub fn set(&self, new: Settings) -> Result<(), String> {
        let new = new.tidy()?;
        new.check()?;
        let turns_off = !new.enabled;
        if let Some(error) = self.forwarder.unavailable().filter(|_| !turns_off) {
            return Err(error);
        }
        let mut state = hold(&self.state);
        let result = state.saved.change(new, turns_off, |_| Ok(()));
        self.apply(&mut state);
        // Frees the memory. A list that is turned on again starts from its copy on disk.
        for at in 0..LISTS.len() {
            if !state.has_list(at) {
                state.lists[at] = Live::default();
            }
        }
        drop(state);
        self.system.flush_dns();
        self.wake();
        result
    }

    /// The sites of automatic rules that apply now. They count also while the rest is off. Returns
    /// why they are not blocked.
    pub fn set_scheduled(&self, mut names: Vec<String>) -> Option<String> {
        names.sort_unstable();
        names.dedup();
        let is_needed = !names.is_empty();
        let mut state = hold(&self.state);
        if state.scheduled != names {
            state.scheduled = names;
            self.apply(&mut state);
            drop(state);
            self.system.flush_dns();
        }
        self.forwarder.error().filter(|_| is_needed)
    }

    /// Lets everything pass, also if that cannot be saved. The entries stay. Returns whether it was on.
    pub fn panic(&self) -> Result<bool, String> {
        let mut state = hold(&self.state);
        let was_on = state.saved.now.enabled;
        state.scheduled.clear();
        // A file that cannot be read has no effect, and somebody may want to repair it.
        let new = Settings { enabled: false, ..state.saved.now.clone() };
        let saved = if was_on { state.saved.change(new, true, |_| Ok(())) } else { Ok(()) };
        self.apply(&mut state);
        state.lists = Default::default();
        drop(state);
        self.system.flush_dns();
        saved.map(|()| was_on)
    }

    /// Whether it is on, and how much was blocked today.
    pub fn summary(&self) -> (bool, u64) {
        let is_on = hold(&self.state).saved.now.enabled;
        let mut recent = hold(&self.recent);
        recent.start_day(self.system.now());
        (is_on, recent.today)
    }

    pub fn status(&self) -> Value {
        let state = hold(&self.state);
        let settings = &state.saved.now;
        let lists = LISTS.iter().zip(&state.lists).enumerate().map(|(at, (source, live))| {
            json!({
                "id": source.id, "name": source.name, "author": source.author, "url": source.url,
                "licence": source.licence, "on": settings.lists.iter().any(|id| id == source.id),
                "state": match (state.has_list(at), &live.list, &live.error) {
                    (false, ..) => "off",
                    (_, Some(_), _) => "ready",
                    (_, None, Some(_)) => "failed",
                    (_, None, None) => "loading",
                },
                "domains": live.list.as_ref().map_or(0, |l| l.len()),
                "skipped": live.list.as_ref().map_or(0, |l| l.counts.skipped),
                "updated": Some(live.meta.checked).filter(|t| *t > 0),
                "error": live.error,
            })
        });
        let lists: Vec<Value> = lists.collect();
        let unavailable = self.forwarder.unavailable();
        let is_used = settings.enabled || !state.scheduled.is_empty();
        let mut recent = hold(&self.recent);
        recent.start_day(self.system.now());
        json!({
            "enabled": settings.enabled, "blocked": settings.blocked, "allowed": settings.allowed,
            "block_encrypted_dns": settings.block_encrypted_dns,
            "available": unavailable.is_none(),
            "error": state.saved.damaged.clone().or(self.forwarder.error()).or(unavailable),
            "note": (is_used && self.system.asks_resolved()).then_some(MISSES_SOME),
            "lists": lists, "scheduled": state.scheduled,
            "blocked_today": recent.today, "recent": recent.rows,
        })
    }

    /// What happens to a website now. An allowed one has the reason "user" and the entry.
    pub fn check(&self, text: &str) -> Result<Value, String> {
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
        Ok(json!({ "name": name, "blocked": blocked, "reason": reason, "entry": entry }))
    }

    /// Reads what was not read yet, and downloads what is too old.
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
            self.download(at, source);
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
                live.fail(format!("The list could not be updated: {error}."), self.system.now());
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
        self.apply(&mut state);
        drop(state);
        self.system.flush_dns();
    }
}

#[cfg(test)]
pub mod tests;
