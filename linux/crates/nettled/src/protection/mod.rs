// SPDX-License-Identifier: GPL-3.0-or-later

//! Decides who may connect: blocked countries, ask before connecting, and the VPN guard. This keeps
//! the settings and the questions, and `shield.rs` makes the kernel follow them.

pub mod ask;
pub mod countries;
pub mod vpn_guard;

use std::collections::HashSet;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

use nettle_core::app_id::app_name;
use nettle_core::geoip::{country_ranges, COUNTRY_DB_FILENAME};
use nettle_core::storage::{local_midnight_utc, local_tz_offset_secs};
use serde_json::{json, Value};

use crate::now_utc_secs;
use crate::settings_file::Stored;
use crate::shield::{self, Guard, Shield};
use ask::{Answer, Question, Waiting};
use countries::Today;

const MAX_PROGRAMS: usize = 64;

fn check_paths(paths: &[String]) -> Result<(), String> {
    if paths.len() > MAX_PROGRAMS {
        return Err(format!("Choose at most {MAX_PROGRAMS} programs."));
    }
    match paths.iter().find(|path| !path.starts_with('/')) {
        Some(path) => Err(format!("\"{path}\" is not a full path.")),
        None => Ok(()),
    }
}

struct State {
    countries: Stored<countries::Settings>,
    /// Why the countries are not blocked, or why an older list is in use.
    country_error: Option<String>,
    data_date: Option<i64>,
    ranges: usize,
    today: Today,
    ask: Stored<ask::Settings>,
    waiting: Waiting,
    system: HashSet<String>,
    guard: Stored<vpn_guard::Settings>,
}

/// What is on, for `nettle status`.
pub struct Summary {
    pub countries: usize,
    pub ask: bool,
    pub waiting: usize,
    pub guard: bool,
    pub blocking: bool,
}

/// Something that the kernel refused, with what the service knows about it.
pub struct Refused {
    pub path: String,
    pub name: String,
    pub address: IpAddr,
    pub port: u16,
    pub protocol: u8,
    pub why: u32,
}

pub struct Protection {
    shield: Arc<Shield>,
    geo_dir: PathBuf,
    /// Whether the service downloads country data.
    downloads: bool,
    boot: String,
    /// Held while the addresses of countries are read and loaded, which takes a moment. Always taken
    /// before `state`.
    reading: Mutex<()>,
    state: Mutex<State>,
}

fn midnight(now: i64) -> i64 {
    local_midnight_utc(now, local_tz_offset_secs())
}

fn guard_of(settings: &vpn_guard::Settings) -> Option<Guard> {
    Some(Guard {
        adapter: settings.adapter.clone().filter(|_| settings.enabled)?,
        programs: settings.programs.iter().cloned().collect(),
        allow_lan: settings.allow_lan,
    })
}

fn excepted(settings: &countries::Settings) -> Option<HashSet<String>> {
    settings.enabled.then(|| settings.except_apps.iter().cloned().collect())
}

impl Protection {
    /// Reads the settings and hands them to the shield. Nothing is blocked before the shield is
    /// connected to the kernel.
    pub fn load(folder: &Path, geo_dir: PathBuf, downloads: bool, shield: Arc<Shield>) -> Self {
        let boot = ask::boot_id();
        let mut ask: Stored<ask::Settings> =
            Stored::load(folder.join("ask.json"), "The answers about new programs", ask::Settings::check);
        ask.now.forget_older_starts(&boot);
        let state = State {
            countries: Stored::load(folder.join("countries.json"), "The list of blocked countries", countries::Settings::check),
            country_error: None,
            data_date: None,
            ranges: 0,
            today: Today::default(),
            ask,
            waiting: Waiting::default(),
            system: ask::system_parts(),
            guard: Stored::load(folder.join("vpn-guard.json"), "The settings of the VPN guard", vpn_guard::Settings::check),
        };
        let protection =
            Self { shield, geo_dir, downloads, boot, reading: Mutex::new(()), state: Mutex::new(state) };
        protection.reload_countries();
        {
            let state = protection.state();
            let _ = protection.apply_ask(&state.system, &state.ask.now);
            let _ = protection.shield.set_guard(guard_of(&state.guard.now));
        }
        protection
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn reading(&self) -> MutexGuard<'_, ()> {
        self.reading.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Notices parts of the system that were installed later, and what changed on disk.
    pub fn tick(&self) {
        {
            let mut state = self.state();
            if state.ask.now.on {
                let system = ask::system_parts();
                if state.system != system {
                    state.system = system;
                    let _ = self.apply_ask(&state.system, &state.ask.now);
                }
            }
        }
        self.shield.tick();
    }

    // --- Countries ---

    fn no_data(&self) -> String {
        if self.downloads {
            "Nettle has no country data yet. It is being downloaded. Try again in a few minutes.".into()
        } else {
            "Nettle has no country data. Turn on geoip_auto_download in the settings (/etc/nettle/config.json), then restart Nettle."
                .into()
        }
    }

    /// Gives the kernel the addresses of these countries. Returns how many ranges, and their date.
    fn load_ranges(&self, codes: &[String]) -> Result<(usize, i64), String> {
        if !self.geo_dir.join(COUNTRY_DB_FILENAME).exists() {
            return Err(self.no_data());
        }
        let ranges = country_ranges(&self.geo_dir, codes)?;
        let list = countries::prefixes(&ranges);
        let count = list.len();
        self.shield.set_ranges(list)?;
        Ok((count, ranges.date))
    }

    /// Call when there is new country data. It takes a moment. If it fails, the old list stays.
    pub fn reload_countries(&self) {
        let _reading = self.reading();
        let settings = self.state().countries.now.clone();
        if !settings.enabled {
            return;
        }
        let loaded = self.load_ranges(&settings.codes);
        let mut state = self.state();
        // Panic does not wait for this.
        if !state.countries.now.enabled {
            drop(state);
            let _ = self.shield.set_ranges(Vec::new());
            return;
        }
        match loaded {
            Ok((ranges, date)) => {
                (state.ranges, state.data_date) = (ranges, Some(date));
                state.country_error = self.shield.set_excepted(excepted(&settings)).err();
            }
            Err(error) => {
                tracing::error!(%error, "The list of blocked countries is not up to date");
                state.country_error = Some(error);
            }
        }
    }

    pub fn set_countries(&self, settings: countries::Settings) -> Result<(), String> {
        let settings = settings.tidy();
        settings.check()?;
        let _reading = self.reading();
        let old = self.state().countries.now.clone();
        let loaded = if settings.enabled { Some(self.load_ranges(&settings.codes)?) } else { None };
        let result = {
            let mut state = self.state();
            let result = state.countries.change(settings.clone(), !settings.enabled, |now| {
                self.shield.set_excepted(excepted(now))
            });
            if result.is_ok() {
                state.country_error = None;
                (state.ranges, state.data_date) = loaded.map_or((0, state.data_date), |(count, date)| (count, Some(date)));
            }
            result
        };
        if !settings.enabled {
            let _ = self.shield.set_ranges(Vec::new());
        } else if result.is_err() {
            // The settings of before are back, so their list has to come back too.
            let _ = if old.enabled { self.load_ranges(&old.codes).map(|_| ()) } else { self.shield.set_ranges(Vec::new()) };
        }
        result
    }

    pub fn countries(&self) -> Value {
        let now = now_utc_secs();
        let mut state = self.state();
        let settings = state.countries.now.clone();
        let has_data = self.geo_dir.join(COUNTRY_DB_FILENAME).exists();
        let error = state.countries.damaged.clone().or(state.country_error.clone()).or(self.shield.error());
        json!({
            "enabled": settings.enabled, "codes": settings.codes, "except_apps": settings.except_apps,
            "available": has_data && self.shield.is_active(),
            "error": error.or_else(|| (!has_data).then(|| self.no_data())),
            "data_date": state.data_date, "ranges": state.ranges,
            "blocked_today": state.today.list(midnight(now)),
        })
    }

    pub fn excepted_apps(&self) -> Vec<String> {
        self.state().countries.now.except_apps.clone()
    }

    // --- Ask ---

    fn apply_ask(&self, system: &HashSet<String>, settings: &ask::Settings) -> Result<(), String> {
        let allowed = settings.on.then(|| settings.allowed().chain(system).cloned().collect());
        self.shield.set_allowed(allowed)
    }

    fn change_ask(&self, state: &mut State, new: ask::Settings) -> Result<(), String> {
        let turns_off = !new.on;
        let system = &state.system;
        state.ask.change(new, turns_off, |now| self.apply_ask(system, now))
    }

    /// `known` are the programs in the history. They, and all that use the network now, go on working.
    pub fn set_ask(&self, on: bool, known: Vec<(String, String)>) -> Result<(), String> {
        let mut state = self.state();
        let mut new = state.ask.now.clone();
        if on && !new.on {
            let seen = self.shield.seen().into_iter().map(|path| (path.clone(), app_name(&path)));
            new.learn(known.into_iter().chain(seen), now_utc_secs());
            state.system = ask::system_parts();
        }
        if !on {
            state.waiting.list.clear();
        }
        new.on = on;
        self.change_ask(&mut state, new)
    }

    /// A program that waits or has an answer.
    pub fn find_asked(&self, wanted: &str) -> Option<String> {
        let state = self.state();
        let waiting = state.waiting.list.iter().map(|q| (q.path.as_str(), q.name.as_str()));
        let answers = state.ask.now.answers.iter().map(|(path, a)| (path.as_str(), a.name.as_str()));
        ask::find(waiting, wanted).or_else(|| ask::find(answers, wanted))
    }

    /// `path` has to be real. A program can have an answer before it is asked about.
    pub fn answer(&self, path: &str, allow: bool, until_restart: bool) -> Result<(), String> {
        let mut state = self.state();
        if state.system.contains(path) {
            return Err(format!("{path} is a part of the system that is always allowed."));
        }
        let question = state.waiting.list.iter().find(|q| q.path == path);
        let name = question.map_or_else(|| app_name(path), |q| q.name.clone());
        let boot = until_restart.then(|| self.boot.clone());
        let mut new = state.ask.now.clone();
        new.answers.insert(path.into(), Answer { name, allow, time: now_utc_secs(), known_before: false, boot });
        self.change_ask(&mut state, new)?;
        state.waiting.list.retain(|q| q.path != path);
        Ok(())
    }

    /// The program is asked about again the next time.
    pub fn forget(&self, path: &str) -> Result<(), String> {
        let mut state = self.state();
        let mut new = state.ask.now.clone();
        if new.answers.remove(path).is_none() {
            return Err(format!("There is no answer for {path}."));
        }
        self.change_ask(&mut state, new)
    }

    pub fn ask(&self) -> Value {
        let state = self.state();
        json!({
            "mode": if state.ask.now.on { "ask" } else { "off" },
            "available": self.shield.is_active(),
            "error": state.ask.damaged.clone().or(self.shield.error()),
            "waiting": state.waiting.list,
            "answers": state.ask.now.list(),
        })
    }

    /// The waiting questions in the form of alerts.
    pub fn questions(&self) -> Vec<Value> {
        let show = |q: &Question| {
            json!({
                "id": q.id, "kind": "ask", "severity": "warning", "path": q.path, "name": q.name,
                "title": format!("{} wants to connect", q.name),
                "body": "It cannot use the internet until you allow it.", "created_at": q.first,
            })
        };
        self.state().waiting.list.iter().map(show).collect()
    }

    // --- VPN guard ---

    pub fn set_guard(&self, settings: vpn_guard::Settings) -> Result<(), String> {
        let settings = settings.tidy();
        settings.check()?;
        let turns_off = !settings.enabled;
        self.state().guard.change(settings, turns_off, |now| self.shield.set_guard(guard_of(now)))
    }

    pub fn guard(&self) -> Value {
        let adapters = vpn_guard::adapters();
        let state = self.state();
        let settings = &state.guard.now;
        let up = settings.adapter.as_ref().is_some_and(|name| shield::index_if_up(name) != 0);
        json!({
            "enabled": settings.enabled, "adapter": settings.adapter, "adapter_name": settings.adapter,
            "programs": settings.programs, "allow_lan": settings.allow_lan,
            "available": self.shield.is_active(),
            "error": state.guard.damaged.clone().or(self.shield.error()),
            "adapter_up": up, "blocking": settings.enabled && !up,
            "adapters": adapters,
        })
    }

    pub fn guard_programs(&self) -> Vec<String> {
        self.state().guard.now.programs.clone()
    }

    // --- All three ---

    /// The kernel refused something.
    pub fn refused(&self, refused: Refused, host: Option<String>, country: Option<String>) {
        let now = now_utc_secs();
        let mut state = self.state();
        match (refused.why, country) {
            (shield::COUNTRIES, Some(code)) => state.today.add(code, refused.name, now, midnight(now)),
            (shield::ASK, country) => {
                let answered = state.ask.now.answers.contains_key(&refused.path) || state.system.contains(&refused.path);
                // Right after an update an allowed program can be refused once.
                if !state.ask.now.on || answered || !refused.path.starts_with('/') {
                    return;
                }
                state.waiting.add(Question {
                    id: 0,
                    path: refused.path,
                    name: refused.name,
                    publisher: None,
                    remote_ip: refused.address.to_string(),
                    host,
                    country,
                    port: (refused.port != 0).then_some(refused.port),
                    protocol: match refused.protocol {
                        6 => "tcp".into(),
                        17 => "udp".into(),
                        1 | 58 => "icmp".into(),
                        other => other.to_string(),
                    },
                    first: now,
                    last: now,
                    tries: 1,
                });
            }
            _ => {}
        }
    }

    pub fn summary(&self) -> Summary {
        let state = self.state();
        let countries = &state.countries.now;
        let guard = &state.guard.now;
        Summary {
            countries: if countries.enabled { countries.codes.len() } else { 0 },
            ask: state.ask.now.on,
            waiting: state.waiting.list.len(),
            guard: guard.enabled,
            blocking: guard.enabled && guard.adapter.as_ref().is_none_or(|name| shield::index_if_up(name) == 0),
        }
    }

    /// Turns everything off and keeps the settings. Returns which of countries, ask and guard were on.
    /// Never waits for a list that is being loaded.
    pub fn panic(&self) -> Result<[bool; 3], String> {
        let freed = self.shield.off();
        let mut state = self.state();
        let on = [state.countries.now.enabled, state.ask.now.on, state.guard.now.enabled];
        state.waiting.list.clear();
        state.country_error = None;
        // A file that cannot be read has no effect, and somebody may want to repair it.
        let mut saved = Ok(());
        if on[0] {
            let new = countries::Settings { enabled: false, ..state.countries.now.clone() };
            saved = saved.and(state.countries.change(new, true, |_| self.shield.set_excepted(None)));
        }
        if on[1] {
            let new = ask::Settings { on: false, ..state.ask.now.clone() };
            let result = self.change_ask(&mut state, new);
            saved = saved.and(result);
        }
        if on[2] {
            let new = vpn_guard::Settings { enabled: false, ..state.guard.now.clone() };
            saved = saved.and(state.guard.change(new, true, |_| self.shield.set_guard(None)));
        }
        freed.and(saved).map(|()| on)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Test(PathBuf);

    impl Test {
        fn new(name: &str) -> Self {
            let folder = std::env::temp_dir().join(format!("nettle-protection-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&folder);
            std::fs::create_dir_all(&folder).unwrap();
            Self(folder)
        }

        fn load(&self) -> Protection {
            Protection::load(&self.0, self.0.join("geo"), false, Arc::default())
        }
    }

    impl Drop for Test {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn refused(path: &str, why: u32) -> Refused {
        let address = "203.0.113.9".parse().unwrap();
        Refused { path: path.into(), name: app_name(path), address, port: 443, protocol: 6, why }
    }

    fn known(path: &str) -> Vec<(String, String)> {
        vec![(path.into(), app_name(path))]
    }

    #[test]
    fn new_programs_are_asked_about_until_there_is_an_answer() {
        let test = Test::new("ask");
        let p = test.load();
        p.refused(refused("/new", shield::ASK), None, None);
        assert_eq!(p.ask()["waiting"], json!([]), "it is off");
        p.set_ask(true, known("/old")).unwrap();
        for path in ["/new", "/new", "/old", "unknown:sh", "/bad"] {
            p.refused(refused(path, shield::ASK), Some("example.com".into()), Some("DE".into()));
        }
        let ask = p.ask();
        assert_eq!((ask["waiting"].as_array().unwrap().len(), &ask["waiting"][0]["tries"]), (2, &json!(2)));
        assert_eq!(p.questions()[0]["path"], "/new");
        assert_eq!(p.find_asked("new").as_deref(), Some("/new"));
        p.answer("/new", true, true).unwrap();
        p.answer("/bad", false, false).unwrap();
        // Turning on what is on teaches nothing.
        p.set_ask(true, known("/later")).unwrap();

        let p = test.load();
        let ask = p.ask();
        let answers: Vec<_> = ask["answers"].as_array().unwrap().iter().map(|a| (&a["path"], &a["allow"])).collect();
        assert!(answers.contains(&(&json!("/bad"), &json!(false))) && answers.contains(&(&json!("/old"), &json!(true))));
        assert!(!answers.iter().any(|(path, _)| *path == "/later"));
        p.forget("/old").unwrap();
        assert!(p.forget("/old").is_err());
        p.refused(refused("/old", shield::ASK), None, None);
        assert_eq!(p.summary().waiting, 1);
    }

    #[test]
    fn panic_turns_all_off_and_keeps_the_settings() {
        let test = Test::new("panic");
        let settings = json!({ "enabled": true, "codes": ["CN"], "except_apps": ["/a"] });
        std::fs::write(test.0.join("countries.json"), settings.to_string()).unwrap();
        let p = test.load();
        assert!(p.countries()["error"].as_str().unwrap().contains("geoip_auto_download"), "there is no data");
        p.set_ask(true, known("/old")).unwrap();
        let guard = vpn_guard::Settings { enabled: true, adapter: Some("nettle-none".into()), ..Default::default() };
        p.set_guard(guard).unwrap();
        assert!(p.summary().blocking);
        assert_eq!(p.panic(), Ok([true; 3]));
        assert_eq!(p.panic(), Ok([false; 3]));
        let p = test.load();
        let (countries, ask, guard) = (p.countries(), p.ask(), p.guard());
        assert_eq!((&countries["enabled"], &countries["codes"]), (&json!(false), &json!(["CN"])));
        assert_eq!((&ask["mode"], &ask["answers"][0]["path"]), (&json!("off"), &json!("/old")));
        assert_eq!((&guard["enabled"], &guard["adapter"]), (&json!(false), &json!("nettle-none")));
    }

    #[test]
    fn a_damaged_file_stays_until_something_is_saved() {
        let test = Test::new("damaged");
        let file = test.0.join("vpn-guard.json");
        std::fs::write(&file, r#"{"enabled": true, "adapter": "../x"}"#).unwrap();
        let p = test.load();
        assert!(!p.summary().guard && p.guard()["error"].as_str().unwrap().contains("vpn-guard.json"));
        assert_eq!(p.panic(), Ok([false; 3]));
        assert!(std::fs::read_to_string(&file).unwrap().contains("../x"));
        p.set_guard(vpn_guard::Settings::default()).unwrap();
        assert_eq!((test.load().guard()["error"].clone(), p.guard()["error"].clone()), (Value::Null, Value::Null));
    }

    #[test]
    fn countries_need_data_and_a_failed_change_is_not_saved() {
        let test = Test::new("countries");
        let p = test.load();
        let settings = countries::Settings { enabled: true, codes: vec!["CN".into()], except_apps: Vec::new() };
        assert!(p.set_countries(settings.clone()).is_err());
        assert_eq!((p.countries()["enabled"].clone(), p.countries()["available"].clone()), (json!(false), json!(false)));
        p.set_countries(countries::Settings { enabled: false, ..settings }).unwrap();
        assert_eq!(test.load().countries()["codes"], json!(["CN"]));
        p.refused(refused("/a/b", shield::COUNTRIES), None, Some("CN".into()));
        assert_eq!(p.countries()["blocked_today"][0]["last_app"], "b");
    }
}
