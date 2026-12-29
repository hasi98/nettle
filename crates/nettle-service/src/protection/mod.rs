// SPDX-License-Identifier: GPL-3.0-or-later
//! Decides who may connect: blocked countries, ask before connecting, and the VPN guard.
//!
//! The filter platform of Windows is open only while one of them is on. A change that fails leaves
//! the filters as they were.
mod ask;
mod countries;
mod filters;
mod pc;
mod vpn_guard;
mod wfp;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, RecvTimeoutError, SyncSender};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use nettle_core::geoip::CountryRanges;
use nettle_core::storage::{local_midnight_utc, local_tz_offset_secs, AlertRow};
use serde::de::DeserializeOwned;
use serde::Serialize;
use tokio::sync::broadcast;

use crate::auto_rules::{file_name, is_plain_path};
use crate::runner::now_utc_secs;
use crate::speed_limits::save_file;
use ask::{key_of, Answer, Ask, AskSettings, AskStatus, Question};
use countries::{tidy_programs, Countries, CountriesStatus, NO_DATA};
use filters::{CountryBlocks, Feature, Filter, FEATURES};
use vpn_guard::{suggest, AdapterView, GuardStatus, NetAdapter};

pub use ask::{Duration as AnswerDuration, Mode};
pub use countries::CountrySettings;
pub use pc::{net_adapters, own_programs, windows_dir, ThisPc};
pub use vpn_guard::GuardSettings;

/// How soon a change of the network is noticed.
const TICK: Duration = Duration::from_secs(2);
/// Every how many ticks the platform is checked, and what failed is tried again.
const SLOW: u32 = 5;
const MAX_FILE: usize = 16 << 20;
const MAX_PROGRAMS: usize = 64;
const EVENTS_OFF: &str = "Windows does not report blocked connections on this PC, so Nettle could not ask. Another program or an administrator turned that off (collection of network events).";

/// A connection that a filter blocked, ours or another one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Blocked {
    pub filter: u64,
    /// As the platform names it, see `Pc::normal_path`.
    pub app: String,
    pub remote: IpAddr,
    pub port: u16,
    pub protocol: u8,
}

pub enum Message {
    Blocked(Blocked),
    /// Something was turned on or off.
    Wake,
}

/// An open session of the filter platform. Dropping it removes all its filters.
pub trait Engine: Send {
    /// Does all of it or nothing. Gives the ids of the new filters, or None for a filter that fits
    /// nothing now.
    fn change(&mut self, add: &[Filter], remove: &[u64]) -> Result<Vec<Option<u64>>, String>;
    /// Whether Windows reports what is blocked. An error means that the session is gone.
    fn reports_events(&mut self) -> Result<bool, String>;
}

/// What this module needs from Windows and the rest of Nettle.
pub trait Pc: Send + Sync {
    fn open(&self, sender: SyncSender<Message>) -> Result<Box<dyn Engine>, String>;
    /// None if Windows does not tell.
    fn adapters(&self) -> Option<Vec<NetAdapter>>;
    /// When the country data was made.
    fn country_date(&self) -> Option<i64>;
    fn country_ranges(&self, codes: &[String]) -> Result<CountryRanges, String>;
    fn country(&self, ip: IpAddr) -> Option<String>;
    fn host(&self, ip: IpAddr) -> Option<String>;
    /// Path and name of every program that Nettle has seen.
    fn known_programs(&self) -> Result<Vec<(String, String)>, String>;
    fn own_programs(&self) -> Vec<String>;
    fn normal_path(&self, app: &str) -> String;
    /// Name and publisher.
    fn describe(&self, path: &str) -> (Option<String>, Option<String>);
    fn exists(&self, path: &str) -> bool;
    /// Whether only Windows and administrators can change this file or put another one there.
    fn is_protected(&self, path: &str) -> bool;
    fn boot_time(&self) -> i64;
    fn close_connections_to(&self, blocks: &CountryBlocks, except: &[String]);
    fn close_connections_of(&self, path: &str);
}

pub trait Settings: Clone + Default + Serialize + DeserializeOwned {
    const FILE: &'static str;
    const WHAT: &'static str;
    fn check(&self) -> Result<(), String>;
    fn is_on(&self) -> bool;
    fn turn_off(&mut self);
}

fn read<T: Settings>(path: &Path) -> Result<T, String> {
    let data = std::fs::read(path).map_err(|e| e.to_string())?;
    if data.len() > MAX_FILE {
        return Err("the file is too large".into());
    }
    let value: T = serde_json::from_slice(&data).map_err(|e| e.to_string())?;
    value.check()?;
    Ok(value)
}

pub fn write<T: Settings>(path: &Path, value: &T) -> Result<(), String> {
    let data = serde_json::to_vec_pretty(value).map_err(|e| e.to_string())?;
    save_file(path, &data)
        .map_err(|e| format!("The settings of {} could not be saved: {e}", T::WHAT))
}

pub struct Saved<T> {
    pub path: PathBuf,
    pub value: T,
    /// The file is damaged. It is kept until the user saves something new.
    pub error: Option<String>,
}

impl<T: Settings> Saved<T> {
    pub fn load(dir: &Path) -> Self {
        let path = dir.join(T::FILE);
        let loaded = if path.exists() {
            read(&path)
        } else {
            Ok(T::default())
        };
        let error = loaded.as_ref().err().map(|e| {
            format!(
                "The saved settings of {} are damaged, so this is off: {e}",
                T::WHAT
            )
        });
        Self {
            path,
            value: loaded.unwrap_or_default(),
            error,
        }
    }
}

/// For a service that has not started yet. A damaged file is off anyway.
pub fn turn_file_off<T: Settings>(dir: &Path) -> Result<(), String> {
    let path = dir.join(T::FILE);
    match (read::<T>(&path), std::fs::metadata(&path)) {
        (Ok(mut value), _) if value.is_on() => {
            value.turn_off();
            write(&path, &value)
        }
        // It cannot be read just now, so it may be on.
        (Err(_), Err(e)) if e.kind() != std::io::ErrorKind::NotFound => Err(e.to_string()),
        _ => Ok(()),
    }
}

pub fn turn_saved_off(dir: &Path) -> Result<(), String> {
    let results = [
        turn_file_off::<CountrySettings>(dir),
        turn_file_off::<AskSettings>(dir),
        turn_file_off::<GuardSettings>(dir),
    ];
    results.into_iter().collect()
}

fn check_programs(paths: &[String]) -> Result<(), String> {
    if paths.len() > MAX_PROGRAMS {
        return Err(format!("Choose at most {MAX_PROGRAMS} programs."));
    }
    if paths.iter().any(|p| !is_plain_path(p)) {
        return Err("The full path of each program is needed.".into());
    }
    Ok(())
}

fn hold<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

fn today(now: i64) -> i64 {
    local_midnight_utc(now, local_tz_offset_secs())
}

struct State {
    countries: Countries,
    ask: Ask,
    guard: Saved<GuardSettings>,
    engine: Option<Box<dyn Engine>>,
    /// Known while the engine is open.
    reports_events: Option<bool>,
    /// The filters that Windows has, in the order of `FEATURES`.
    active: [HashMap<Filter, Option<u64>>; 3],
    blocking: HashMap<u64, Feature>,
    errors: [Option<String>; 3],
    adapters: Vec<NetAdapter>,
    stopped: bool,
}

impl State {
    fn is_on(&self, feature: Feature) -> bool {
        !self.stopped
            && match feature {
                Feature::VpnGuard => self.guard.value.is_on(),
                Feature::Countries => self.countries.saved.value.is_on(),
                Feature::Ask => self.ask.saved.value.is_on(),
            }
    }
    fn any_on(&self) -> bool {
        FEATURES.iter().any(|f| self.is_on(*f))
    }
    fn error(&self, feature: Feature, saved: &Option<String>) -> Option<String> {
        saved.clone().or(self.errors[feature as usize].clone())
    }
    /// Windows removes all filters with it.
    fn close(&mut self) {
        self.engine = None;
        self.reports_events = None;
        self.active = Default::default();
        self.blocking.clear();
    }
}

fn guard_of(state: &mut State) -> &mut Saved<GuardSettings> {
    &mut state.guard
}
fn countries_of(state: &mut State) -> &mut Saved<CountrySettings> {
    &mut state.countries.saved
}
fn ask_of(state: &mut State) -> &mut Saved<AskSettings> {
    &mut state.ask.saved
}

pub struct Protection {
    pc: Box<dyn Pc>,
    alert_tx: broadcast::Sender<AlertRow>,
    own: Vec<String>,
    /// Held while the ranges of countries are read, which takes a moment, so that they fit the
    /// settings. Always taken before `state`.
    reading: Mutex<()>,
    state: Mutex<State>,
    sender: SyncSender<Message>,
    receiver: Mutex<Receiver<Message>>,
    stop: AtomicBool,
}

impl Protection {
    /// Blocks nothing until `run` is called.
    pub fn new(dir: &Path, pc: Box<dyn Pc>, alert_tx: broadcast::Sender<AlertRow>) -> Self {
        let mut ask: Saved<AskSettings> = Saved::load(dir);
        ask.value.forget_older_starts(pc.boot_time());
        let mut ask = Ask {
            saved: ask,
            waiting: Vec::new(),
            next_id: 1,
            other_names: BTreeMap::new(),
            unread: Vec::new(),
        };
        ask.find_unread();
        let (sender, receiver) = sync_channel(1024);
        Self {
            own: pc.own_programs(),
            pc,
            alert_tx,
            reading: Mutex::new(()),
            state: Mutex::new(State {
                countries: Countries::new(Saved::load(dir)),
                ask,
                guard: Saved::load(dir),
                engine: None,
                reports_events: None,
                active: Default::default(),
                blocking: HashMap::new(),
                errors: Default::default(),
                adapters: Vec::new(),
                stopped: false,
            }),
            sender,
            receiver: Mutex::new(receiver),
            stop: AtomicBool::new(false),
        }
    }

    /// Until `stop`. Sleeps while all three are off.
    pub fn run(&self) {
        let receiver = hold(&self.receiver);
        let (mut next, mut round) = (Instant::now(), 0u32);
        while !self.stop.load(Ordering::SeqCst) {
            if !hold(&self.state).any_on() {
                let _ = receiver.recv();
                next = Instant::now();
                continue;
            }
            match receiver.recv_timeout(next.saturating_duration_since(Instant::now())) {
                Ok(Message::Blocked(blocked)) => self.blocked(blocked),
                Ok(Message::Wake) | Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return,
            }
            if Instant::now() >= next {
                self.tick(round.is_multiple_of(SLOW));
                round = round.wrapping_add(1);
                next = Instant::now() + TICK;
            }
        }
    }

    /// Removes all filters at once.
    pub fn stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
        let mut state = hold(&self.state);
        state.stopped = true;
        state.close();
        drop(state);
        self.wake();
    }

    fn wake(&self) {
        // If there is no room, the thread is awake.
        let _ = self.sender.try_send(Message::Wake);
    }

    /// Follows the network, the country data and the platform. `slow` tries again what failed.
    fn tick(&self, slow: bool) {
        let adapters = self.pc.adapters();
        {
            let mut state = hold(&self.state);
            if slow {
                self.check_engine(&mut state);
            }
            let changed = adapters.is_some_and(|new| {
                let changed = state.adapters != new;
                state.adapters = new;
                changed
            });
            for feature in FEATURES {
                let i = feature as usize;
                if state.is_on(feature)
                    && (state.engine.is_none()
                        || (changed && feature != Feature::Ask)
                        || (slow && state.errors[i].is_some()))
                {
                    let _ = self.apply(&mut state, feature);
                }
            }
        }
        self.read_countries(slow);
        self.read_publishers();
    }

    /// Remembers who signed allowed programs, before an update removes the file. A bit at a time,
    /// because it reads whole files.
    fn read_publishers(&self) {
        let start = Instant::now();
        let mut found = Vec::new();
        while start.elapsed() < TICK / 2 {
            let path = {
                let mut state = hold(&self.state);
                if !state.is_on(Feature::Ask) {
                    return;
                }
                let Some(key) = state.ask.unread.pop() else {
                    break;
                };
                let answer = state.ask.saved.value.answers.get(&key);
                answer.map(|a| a.path.clone())
            };
            if let Some(path) = path {
                found.extend(self.pc.describe(&path).1.map(|p| (key_of(&path), p)));
            }
        }
        if found.is_empty() {
            return;
        }
        let saved = &mut hold(&self.state).ask.saved;
        for (key, publisher) in found {
            if let Some(answer) = saved.value.answers.get_mut(&key) {
                answer.publisher = Some(publisher);
            }
        }
        if let Err(error) = write(&saved.path, &saved.value) {
            tracing::warn!(error);
        }
    }

    /// The filter service of Windows may have been restarted, which removes our filters.
    fn check_engine(&self, state: &mut State) {
        let Some(engine) = &mut state.engine else {
            return;
        };
        match engine.reports_events() {
            Ok(now) if state.reports_events != Some(now) => {
                state.reports_events = Some(now);
                let _ = self.apply(state, Feature::Ask);
            }
            Ok(_) => {}
            Err(error) => {
                tracing::warn!(error, "The filters are gone. Making them again.");
                state.close();
            }
        }
    }

    fn read_countries(&self, slow: bool) {
        let _reading = hold(&self.reading);
        let (codes, date) = {
            let mut state = hold(&self.state);
            if !state.is_on(Feature::Countries) {
                return;
            }
            let codes = state.countries.saved.value.codes.clone();
            let Some(date) = self.pc.country_date() else {
                if state.countries.read.is_none() && state.countries.problem.is_none() {
                    state.countries.problem = Some(NO_DATA.into());
                    let _ = self.apply(&mut state, Feature::Countries);
                }
                return;
            };
            let countries = &state.countries;
            let is_read = countries.read.as_ref() == Some(&(codes.clone(), date));
            if is_read && (countries.problem.is_none() || !slow) {
                return;
            }
            (codes, date)
        };
        let ranges = self.pc.country_ranges(&codes);
        let mut state = hold(&self.state);
        state.countries.read = Some((codes, date));
        match ranges {
            Ok(ranges) => {
                state.countries.blocks = CountryBlocks::new(&ranges.v4, &ranges.v6);
                state.countries.problem = None;
            }
            // The ranges of before stay.
            Err(error) => state.countries.problem = Some(error),
        }
        let _ = self.apply(&mut state, Feature::Countries);
    }

    /// The filters one feature needs now.
    fn wanted(&self, state: &State, feature: Feature) -> Result<Vec<Filter>, String> {
        if !state.is_on(feature) {
            return Ok(Vec::new());
        }
        let dns = || -> Vec<IpAddr> {
            let all: HashSet<IpAddr> = state
                .adapters
                .iter()
                .filter(|a| a.up)
                .flat_map(|a| a.dns.clone())
                .collect();
            let mut all: Vec<IpAddr> = all.into_iter().collect();
            all.sort();
            all
        };
        match feature {
            Feature::VpnGuard => {
                let settings = &state.guard.value;
                let adapter = settings.find(&state.adapters).filter(|a| a.up);
                let svchost = pc::windows_dir().join(r"System32\svchost.exe");
                let guard = filters::Guard {
                    adapter: adapter.map(|a| a.luid),
                    programs: &settings.programs,
                    allow_lan: settings.allow_lan,
                    dns_servers: &dns(),
                    svchost: &svchost.to_string_lossy(),
                };
                Ok(filters::vpn_guard(&guard, &self.own))
            }
            Feature::Countries => {
                let countries = &state.countries;
                if countries.blocks.is_empty() {
                    return match &countries.problem {
                        Some(problem) => Err(problem.clone()),
                        None => Ok(Vec::new()),
                    };
                }
                let except = &countries.saved.value.except_apps;
                Ok(filters::countries(&countries.blocks, except, &dns(), &self.own))
            }
            Feature::Ask => {
                if state.reports_events == Some(false) {
                    return Err(EVENTS_OFF.into());
                }
                let parts = ask::system_parts();
                let answers = state.ask.saved.value.answers.values();
                let allowed = answers.filter(|a| a.allow).map(|a| a.path.as_str());
                let others = state.ask.other_names.values();
                let all = allowed
                    .chain(parts.iter().map(String::as_str))
                    .chain(others.map(String::as_str));
                Ok(filters::ask(all, &self.own))
            }
        }
    }

    /// Makes Windows have the filters one feature needs. If that fails, it keeps those of before.
    fn apply(&self, state: &mut State, feature: Feature) -> Result<(), String> {
        let result = self.try_apply(state, feature);
        let error = &mut state.errors[feature as usize];
        if let Err(new) = &result {
            if error.as_ref() != Some(new) {
                tracing::error!(?feature, error = new, "The filters could not be changed");
            }
        }
        *error = result.clone().err();
        result
    }

    fn try_apply(&self, state: &mut State, feature: Feature) -> Result<(), String> {
        if !state.any_on() {
            state.close();
            return Ok(());
        }
        // Without reports there is nothing to ask about, so that must be known first.
        if feature == Feature::Ask && state.is_on(feature) {
            self.open(state)?;
        }
        let wanted = self.wanted(state, feature);
        let problem = wanted.as_ref().err().cloned();
        let wanted: HashSet<Filter> = wanted.unwrap_or_default().into_iter().collect();
        let active = &state.active[feature as usize];
        let remove: Vec<Filter> = active
            .keys()
            .filter(|f| !wanted.contains(f))
            .cloned()
            .collect();
        let ids: Vec<u64> = remove.iter().filter_map(|f| active[f]).collect();
        let add: Vec<Filter> = wanted
            .into_iter()
            .filter(|f| !active.contains_key(f))
            .collect();
        if !add.is_empty() || !remove.is_empty() {
            match self.open(state)?.change(&add, &ids) {
                Ok(ids) => {
                    let active = &mut state.active[feature as usize];
                    for filter in &remove {
                        if let Some(Some(id)) = active.remove(filter) {
                            state.blocking.remove(&id);
                        }
                    }
                    for (filter, id) in add.into_iter().zip(ids) {
                        if let Some(id) = id.filter(|_| filter.block) {
                            state.blocking.insert(id, feature);
                        }
                        active.insert(filter, id);
                    }
                }
                Err(error) if state.is_on(feature) => return Err(error),
                // Turning off always works: all filters go, and the others are made again.
                Err(_) => {
                    state.close();
                    for other in FEATURES {
                        if state.is_on(other) {
                            let _ = self.apply(state, other);
                        }
                    }
                }
            }
        }
        problem.map_or(Ok(()), Err)
    }

    fn open<'a>(&self, state: &'a mut State) -> Result<&'a mut Box<dyn Engine>, String> {
        if state.engine.is_none() {
            let mut engine = self.pc.open(self.sender.clone())?;
            state.reports_events = Some(engine.reports_events()?);
            state.engine = Some(engine);
        }
        state.engine.as_mut().ok_or_else(String::new)
    }

    /// Applies and saves new settings, or goes back to the old ones. Turning off never goes back.
    fn replace<T: Settings>(
        &self,
        state: &mut State,
        feature: Feature,
        saved: fn(&mut State) -> &mut Saved<T>,
        new: T,
    ) -> Result<(), String> {
        if state.stopped {
            return Err("Nettle is stopping.".into());
        }
        let turns_off = !new.is_on();
        let old = std::mem::replace(&mut saved(state).value, new);
        let result = self.apply(state, feature).and_then(|()| {
            let saved = saved(state);
            write(&saved.path, &saved.value)
        });
        match result {
            Ok(()) => saved(state).error = None,
            Err(_) if turns_off => {}
            Err(_) => {
                saved(state).value = old;
                let _ = self.apply(state, feature);
            }
        }
        self.wake();
        result
    }

    pub fn set_countries(&self, new: CountrySettings) -> Result<CountriesStatus, String> {
        let new = new.tidy();
        new.check()?;
        {
            let _reading = hold(&self.reading);
            let read = hold(&self.state).countries.read.clone();
            let mut fresh = None;
            if new.enabled {
                let key = (new.codes.clone(), self.pc.country_date().ok_or(NO_DATA)?);
                if read.as_ref() != Some(&key) || hold(&self.state).countries.problem.is_some() {
                    let ranges = self.pc.country_ranges(&new.codes)?;
                    fresh = Some((key, CountryBlocks::new(&ranges.v4, &ranges.v6)));
                }
            }
            let adapters = self.pc.adapters();
            let mut state = hold(&self.state);
            state.adapters = adapters.unwrap_or(std::mem::take(&mut state.adapters));
            let old = fresh.map(|(key, blocks)| {
                let countries = &mut state.countries;
                (
                    countries.read.replace(key),
                    std::mem::replace(&mut countries.blocks, blocks),
                    countries.problem.take(),
                )
            });
            let result = self.replace(&mut state, Feature::Countries, countries_of, new.clone());
            if let Err(error) = result {
                if let (Some((read, blocks, problem)), true) = (old, new.enabled) {
                    let countries = &mut state.countries;
                    (countries.read, countries.blocks, countries.problem) = (read, blocks, problem);
                    let _ = self.apply(&mut state, Feature::Countries);
                }
                return Err(error);
            }
            let blocks = state.countries.blocks.clone();
            drop(state);
            if new.enabled {
                let except = [&new.except_apps[..], &self.own].concat();
                self.pc.close_connections_to(&blocks, &except);
            }
        }
        Ok(self.countries())
    }

    pub fn countries(&self) -> CountriesStatus {
        let data_date = self.pc.country_date();
        let mut state = hold(&self.state);
        let error = state.error(Feature::Countries, &state.countries.saved.error);
        let blocked_today = state.countries.blocked_today(today(now_utc_secs()));
        let countries = &state.countries;
        CountriesStatus {
            settings: countries.saved.value.clone(),
            available: data_date.is_some(),
            error: error
                .or(countries.problem.clone().filter(|_| countries.saved.value.enabled))
                .or(data_date.is_none().then(|| NO_DATA.into())),
            data_date,
            ranges: if countries.saved.value.enabled {
                countries.blocks.count()
            } else {
                0
            },
            blocked_today,
        }
    }

    pub fn set_ask(&self, mode: Mode) -> Result<AskStatus, String> {
        // Everything this PC used until now goes on working.
        let turns_on = mode == Mode::Ask && !hold(&self.state).is_on(Feature::Ask);
        let known = if turns_on {
            self.pc.known_programs()?
        } else {
            Vec::new()
        };
        let mut state = hold(&self.state);
        let mut new = state.ask.saved.value.clone();
        new.mode = mode;
        new.learn(known, now_utc_secs());
        if mode == Mode::Off {
            state.ask.waiting.clear();
            state.ask.other_names.clear();
        }
        self.replace(&mut state, Feature::Ask, ask_of, new)?;
        state.ask.find_unread();
        drop(state);
        Ok(self.ask())
    }

    pub fn answer(&self, path: &str, allow: bool, duration: AnswerDuration) -> Result<AskStatus, String> {
        let key = key_of(path);
        let until_restart = duration == AnswerDuration::Restart;
        let mut state = hold(&self.state);
        let ask = &state.ask;
        let question = ask.waiting.iter().find(|q| key_of(&q.path) == key);
        let (path, name, publisher) = question
            .map(|q| (q.path.clone(), q.name.clone(), q.publisher.clone()))
            .or_else(|| {
                let old = ask.saved.value.answers.get(&key)?;
                Some((old.path.clone(), old.name.clone(), old.publisher.clone()))
            })
            .ok_or("Nettle has not asked about this program.")?;
        let answer = Answer {
            path: path.clone(),
            name,
            allow,
            until_restart,
            time: now_utc_secs(),
            known_before: false,
            boot: until_restart.then(|| self.pc.boot_time()),
            publisher,
        };
        let mut new = ask.saved.value.clone();
        new.answers.insert(key.clone(), answer);
        self.change_answers(&mut state, new, &key, allow)?;
        state.ask.waiting.retain(|q| key_of(&q.path) != key);
        let close = !allow && state.is_on(Feature::Ask);
        drop(state);
        if close {
            self.pc.close_connections_of(&path);
        }
        Ok(self.ask())
    }

    /// The program is asked about again the next time.
    pub fn forget(&self, path: &str) -> Result<AskStatus, String> {
        let key = key_of(path);
        let mut state = hold(&self.state);
        let mut new = state.ask.saved.value.clone();
        if new.answers.remove(&key).is_none() {
            return Err("There is no answer for this program.".into());
        }
        self.change_answers(&mut state, new, &key, false)?;
        drop(state);
        Ok(self.ask())
    }

    fn change_answers(
        &self,
        state: &mut State,
        new: AskSettings,
        key: &str,
        allow: bool,
    ) -> Result<(), String> {
        let other = state.ask.other_names.remove_entry(key).filter(|_| !allow);
        let result = self.replace(state, Feature::Ask, ask_of, new);
        if let (Err(_), Some((key, name))) = (&result, other) {
            state.ask.other_names.insert(key, name);
        }
        result
    }

    pub fn ask(&self) -> AskStatus {
        let state = hold(&self.state);
        let saved = &state.ask.saved;
        let mut answers: Vec<Answer> = saved.value.answers.values().cloned().collect();
        for answer in &mut answers {
            (answer.boot, answer.publisher) = (None, None);
        }
        answers.sort_by_cached_key(|a| a.name.to_lowercase());
        AskStatus {
            mode: saved.value.mode,
            available: state.reports_events != Some(false),
            error: state.error(Feature::Ask, &saved.error),
            waiting: state.ask.waiting.clone(),
            answers,
        }
    }

    pub fn set_guard(
        &self,
        enabled: bool,
        adapter: Option<&str>,
        programs: Vec<String>,
        allow_lan: bool,
    ) -> Result<GuardStatus, String> {
        let adapters = self.pc.adapters();
        let mut state = hold(&self.state);
        state.adapters = adapters.unwrap_or(std::mem::take(&mut state.adapters));
        let mut new = GuardSettings {
            enabled,
            programs: tidy_programs(programs),
            allow_lan,
            ..Default::default()
        };
        new.choose(adapter, &state.guard.value, &state.adapters)?;
        new.check()?;
        self.replace(&mut state, Feature::VpnGuard, guard_of, new)?;
        drop(state);
        Ok(self.guard())
    }

    /// Exclude the outer connection of a known VPN from per-program measurements.
    pub(crate) fn tunnel_programs(&self) -> Vec<String> {
        let state = hold(&self.state);
        let guard = &state.guard.value;
        if guard.find(&state.adapters).is_some_and(|adapter| adapter.up) {
            guard.programs.clone()
        } else {
            Vec::new()
        }
    }

    pub fn guard(&self) -> GuardStatus {
        let adapters = self.pc.adapters();
        let known = adapters
            .iter()
            .flatten()
            .any(|a| a.likely_vpn)
            .then(|| self.pc.known_programs().ok())
            .flatten()
            .unwrap_or_default();
        let state = hold(&self.state);
        let mut settings = state.guard.value.clone();
        let mut adapters = adapters.unwrap_or_else(|| state.adapters.clone());
        let found = settings.find(&adapters).cloned();
        let adapter_up = found.as_ref().is_some_and(|a| a.up);
        if let Some(found) = found {
            (settings.adapter, settings.adapter_name) = (Some(found.id), Some(found.name));
        }
        adapters.sort_by_key(|a| (!a.likely_vpn, !a.up, a.name.to_lowercase()));
        let views = adapters.iter().map(|a| AdapterView {
            id: a.id.clone(),
            name: a.name.clone(),
            up: a.up,
            likely_vpn: a.likely_vpn,
            program: a.likely_vpn.then(|| suggest(a, &known)).flatten(),
        });
        GuardStatus {
            adapters: views.collect(),
            available: true,
            error: state.error(Feature::VpnGuard, &state.guard.error),
            blocking: !adapter_up && !state.active[Feature::VpnGuard as usize].is_empty(),
            adapter_up,
            settings,
        }
    }

    /// Turns all three off, also if that cannot be saved. The settings stay.
    pub fn turn_all_off(&self) -> Result<(), String> {
        fn off<T: Settings>(saved: &mut Saved<T>) -> Result<(), String> {
            if !saved.value.is_on() {
                return Ok(());
            }
            saved.value.turn_off();
            write(&saved.path, &saved.value)
        }
        let mut state = hold(&self.state);
        let results = [
            off(guard_of(&mut state)),
            off(countries_of(&mut state)),
            off(ask_of(&mut state)),
        ];
        state.ask.waiting.clear();
        state.ask.other_names.clear();
        state.errors = Default::default();
        state.close();
        results.into_iter().collect()
    }

    /// Counts what a country block stopped, and asks about a new program.
    fn blocked(&self, blocked: Blocked) {
        let Some(feature) = hold(&self.state).blocking.get(&blocked.filter).copied() else {
            return;
        };
        match feature {
            Feature::VpnGuard => {}
            Feature::Countries => {
                if let Some(code) = self.pc.country(blocked.remote) {
                    let path = self.pc.normal_path(&blocked.app);
                    let now = now_utc_secs();
                    let mut state = hold(&self.state);
                    state.countries.count(code, &path, now, today(now));
                }
            }
            Feature::Ask => self.ask_about(blocked),
        }
    }

    fn ask_about(&self, blocked: Blocked) {
        let path = self.pc.normal_path(&blocked.app);
        let key = key_of(&path);
        if !ask::can_be_asked(&path) {
            return;
        }
        let now = now_utc_secs();
        let remote = blocked.remote.to_canonical();
        let mut question = Question {
            id: 0,
            name: file_name(&path).into(),
            path,
            publisher: None,
            remote_ip: remote.to_string(),
            host: self.pc.host(remote),
            country: self.pc.country(remote),
            port: blocked.port,
            protocol: match blocked.protocol {
                6 => "tcp".into(),
                17 => "udp".into(),
                1 | 58 => "icmp".into(),
                other => other.to_string(),
            },
            first: now,
            last: now,
            tries: 1,
        };
        if !self.is_new(&key, &question, &blocked.app) {
            return;
        }
        // Reads the file, so nothing waits for it.
        let (name, publisher) = self.pc.describe(&question.path);
        question.name = name.unwrap_or(question.name);
        question.publisher = publisher;
        // It may have an answer by now.
        if self.is_update(&key, &question) || !self.is_new(&key, &question, &blocked.app) {
            return;
        }
        {
            let mut state = hold(&self.state);
            question.id = state.ask.next_id;
            state.ask.next_id += 1;
            state.ask.waiting.push(question.clone());
        }
        let data = serde_json::json!({ "path": question.path, "name": question.name });
        // Nobody may be listening.
        let _ = self.alert_tx.send(AlertRow {
            id: 0,
            kind: "ask".into(),
            severity: "warning".into(),
            app_id: None,
            app_name: Some(question.name.clone()),
            exe_path: Some(question.path.clone()),
            title: format!("{} wants to connect", question.name),
            body: "It cannot use the internet until you allow it.".into(),
            data_json: data.to_string(),
            dedupe_key: format!("ask:{key}"),
            created_at: now,
            read_at: None,
            dismissed_at: None,
        });
    }

    /// Gives the new version of a program the answer of the old one. A path proves nothing where
    /// everybody can write, so to be allowed it needs the same publisher or a protected folder.
    fn is_update(&self, key: &str, seen: &Question) -> bool {
        let old = hold(&self.state).ask.saved.value.of_other_version(key).cloned();
        let Some(old) = old else {
            return false;
        };
        let same_publisher = seen.publisher.is_some() && seen.publisher == old.publisher;
        if old.allow && !same_publisher && !self.pc.is_protected(&seen.path) {
            return false;
        }
        let mut state = hold(&self.state);
        let mut new = state.ask.saved.value.clone();
        if !state.is_on(Feature::Ask) || new.answers.contains_key(key) || state.ask.is_waiting(key) {
            return false;
        }
        // The user may have changed the answer in between.
        if new.of_other_version(key) != Some(&old) {
            return false;
        }
        let identity = ask::identity_of(key);
        new.answers
            .retain(|other, a| ask::identity_of(other) != identity || self.pc.exists(&a.path));
        let allow = old.allow;
        let answer = Answer {
            path: seen.path.clone(),
            name: seen.name.clone(),
            publisher: seen.publisher.clone(),
            ..old
        };
        new.answers.insert(key.into(), answer);
        self.change_answers(&mut state, new, key, allow).is_ok()
    }

    /// Whether this blocked program needs a new question. Counts it if it has one.
    fn is_new(&self, key: &str, seen: &Question, app: &str) -> bool {
        let mut state = hold(&self.state);
        if !state.is_on(Feature::Ask) {
            return false;
        }
        let allowed = match state.ask.saved.value.answers.get(key) {
            Some(answer) if !answer.allow => return false,
            Some(_) => true,
            None => {
                ask::is_system_part(&seen.path) || self.own.iter().any(|own| key_of(own) == key)
            }
        };
        if allowed {
            let new = app.to_lowercase();
            if state.ask.other_names.get(key) != Some(&new) {
                state.ask.other_names.insert(key.into(), new);
                let _ = self.apply(&mut state, Feature::Ask);
            }
            return false;
        }
        if state.ask.is_waiting(key) {
            for q in state.ask.waiting.iter_mut().filter(|q| key_of(&q.path) == key) {
                q.tries += 1;
                q.last = seen.last;
            }
            return false;
        }
        state.ask.waiting.len() < ask::MAX_WAITING
    }
}

#[cfg(test)]
pub mod tests;
