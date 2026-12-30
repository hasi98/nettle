// SPDX-License-Identifier: GPL-3.0-or-later
//! Live Windows measurements and the transient Low limit. Only user choices are persisted.
use crate::auto_rules::{is_plain_path, tidy_path};
use crate::computer_limit::ComputerLimit;
use crate::speed_engine::LowRates;
use crate::speed_limits::{save_file, validate_low_path, validate_rate, SpeedManager};
use nettle_core::capture::{self, CaptureEvent, Direction};
use nettle_core::ring_buffer::LiveTick;
use nettle_core::storage::is_local_ip;
use nettle_priority::{room, Both, Controller, Output, Sample};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Level {
    High,
    Normal,
    Low,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct App {
    path: String,
    level: Level,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    enabled: bool,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    download_bps: Option<u64>,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    upload_bps: Option<u64>,
    apps: Vec<App>,
}

impl Config {
    fn speeds(&self) -> Option<Both> {
        Some(Both {
            down: self.download_bps?,
            up: self.upload_bps?,
        })
    }

    fn check(&mut self) -> Result<(), String> {
        if self.enabled && self.speeds().is_none() {
            return Err("Enter both download and upload speeds first.".into());
        }
        if !validate_rate(self.download_bps) || !validate_rate(self.upload_bps) {
            return Err("Speeds must be between 64 KiB/s and 1 GiB/s.".into());
        }
        if self.apps.len() > 64 {
            return Err("Choose at most 64 programs.".into());
        }
        let mut seen = std::collections::HashSet::new();
        for app in &mut self.apps {
            let path = &app.path;
            if !is_plain_path(path)
                || path.len() > 32767
                || path.chars().any(char::is_control)
                || !path.to_ascii_lowercase().ends_with(".exe")
            {
                return Err("The full path to an executable is needed.".into());
            }
            app.path = tidy_path(path);
            if !seen.insert(app.path.to_lowercase()) {
                return Err("Choose each program only once.".into());
            }
            if app.level == Level::Low {
                validate_low_path(&app.path)?;
            }
        }
        Ok(())
    }

    fn load(path: &Path) -> Result<Self, String> {
        let bytes = match std::fs::read(path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(e.to_string()),
        };
        let mut config: Self = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
        config.check()?;
        Ok(config)
    }

    fn save(&self, path: &Path) -> Result<(), String> {
        save_file(
            path,
            &serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?,
        )
    }
}

pub fn clear_saved(path: &Path) -> Result<(), String> {
    if let Ok(mut config) = Config::load(path) {
        if config.enabled {
            config.enabled = false;
            config.save(path)?;
        }
    }
    Ok(())
}

#[derive(Debug, Serialize)]
pub struct Status {
    #[serde(flatten)]
    config: Config,
    available: bool,
    error: Option<String>,
    active: bool,
    high_active: bool,
    low_download_bps: Option<u64>,
    low_upload_bps: Option<u64>,
}

#[derive(Default)]
struct State {
    config: Config,
    damaged: Option<String>,
    overlay: (Vec<String>, Vec<String>),
    levels: BTreeMap<String, Level>,
    low: Vec<String>,
    controller: Controller,
    output: Output,
    error: Option<String>,
    stopped: bool,
}

pub struct Priorities {
    path: PathBuf,
    speed: Arc<SpeedManager>,
    computer: Arc<ComputerLimit>,
    state: Mutex<State>,
    // Never hold this across driver, configuration or ETW calls.
    counters: Mutex<HashMap<String, Both>>,
    measuring: AtomicBool,
}

fn priority_key(path: &str) -> String {
    path.to_lowercase().replace('/', "\\")
}

impl Priorities {
    pub fn new(path: PathBuf, speed: Arc<SpeedManager>, computer: Arc<ComputerLimit>) -> Self {
        let mut state = State::default();
        match Config::load(&path) {
            Ok(config) => state.config = config,
            Err(e) => state.damaged = Some(format!("Cannot read priorities: {e}")),
        }
        let this = Self {
            path,
            speed,
            computer,
            state: Mutex::new(state),
            counters: Mutex::default(),
            measuring: AtomicBool::new(false),
        };
        this.refresh(&mut this.state());
        this
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn speeds_set(&self) -> bool {
        self.state().config.speeds().is_some()
    }

    /// Sample the existing one-second totals, including LAN and tunnel traffic.
    /// Skip a busy controller instead of waiting for driver operations.
    pub fn log_gaming_sample(&self, tick: &LiveTick) {
        let Ok(s) = self.state.try_lock() else {
            return;
        };
        let mut background = Both::default();
        for app in &tick.apps {
            if s.levels.get(&priority_key(&app.exe_path)) != Some(&Level::High) {
                background.down = background.down.saturating_add(app.down_bps);
                background.up = background.up.saturating_add(app.up_bps);
            }
        }
        let high_active = s.output.high_active;
        let low = s.output.low;
        let failed = s.error.is_some() || s.damaged.is_some();
        let speeds_set = s.config.speeds().is_some();
        let low_programs = s.low.len();
        drop(s);
        tracing::info!(
            high_active,
            shaping = low.is_some(),
            low_programs,
            low_down_bps = low.map(|b| b.down),
            low_up_bps = low.map(|b| b.up),
            speeds_set,
            failed,
            non_high_down_bps = background.down,
            non_high_up_bps = background.up,
            total_down_bps = tick.total_down_bps,
            total_up_bps = tick.total_up_bps,
            "Gaming priority and traffic sample"
        );
    }

    pub fn status(&self) -> Status {
        let driver = self.speed.status();
        let s = self.state();
        let low = s.output.low;
        Status {
            config: s.config.clone(),
            available: driver.available && s.damaged.is_none(),
            error: s
                .damaged
                .clone()
                .or_else(|| s.error.clone())
                .or(driver.error),
            active: low.is_some(),
            high_active: s.output.high_active,
            low_download_bps: low.map(|b| b.down),
            low_upload_bps: low.map(|b| b.up),
        }
    }

    pub fn set(&self, mut config: Config) -> Result<Status, String> {
        config.check()?;
        let mut s = self.state();
        if s.stopped {
            return Err("Nettle is stopping.".into());
        }
        if let Some(e) = &s.damaged {
            return Err(e.clone());
        }
        config.save(&self.path)?;
        s.config = config;
        self.refresh(&mut s);
        drop(s);
        Ok(self.status())
    }

    pub fn overlay(&self, high: Vec<String>, low: Vec<String>) {
        let mut s = self.state();
        if s.overlay.0 == high && s.overlay.1 == low {
            return;
        }
        s.overlay = (high, low);
        self.refresh(&mut s);
    }

    pub fn clear(&self) -> Result<(), String> {
        let mut s = self.state();
        s.overlay = Default::default();
        s.config.enabled = false;
        self.refresh(&mut s);
        if s.damaged.is_none() {
            clear_saved(&self.path)?;
        }
        Ok(())
    }

    pub fn stop(&self) {
        let mut s = self.state();
        s.stopped = true;
        self.refresh(&mut s);
    }

    fn refresh(&self, s: &mut State) {
        let mut levels = BTreeMap::new();
        if !s.stopped && s.config.speeds().is_some() {
            if s.config.enabled {
                for app in &s.config.apps {
                    levels.insert(priority_key(&app.path), app.level);
                }
            }
            for p in &s.overlay.1 {
                if validate_low_path(p).is_ok() {
                    levels.insert(priority_key(p), Level::Low);
                }
            }
        }
        // Classify games even without saved speeds so the diagnostics can
        // separate them from background traffic. Only Low turns on shaping.
        if !s.stopped {
            for p in &s.overlay.0 {
                levels.insert(priority_key(p), Level::High);
            }
        }
        if levels == s.levels {
            return;
        }
        let low: Vec<_> = levels
            .iter()
            .filter(|(_, l)| **l == Level::Low)
            .map(|(p, _)| p.clone())
            .collect();
        s.levels = levels;
        if low == s.low {
            return;
        }
        if !s.low.is_empty() {
            self.speed.set_low(&[], LowRates::default());
        }
        s.low = low;
        s.controller = Controller::default();
        s.output = Output::default();
        s.error = None;
        self.measuring.store(!s.low.is_empty(), Ordering::Relaxed);
        self.counters
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }

    pub fn record(&self, path: &str, ev: &CaptureEvent) {
        if !self.measuring.load(Ordering::Relaxed) || ev.remote_addr.is_some_and(is_local_ip) {
            return;
        }
        let mut counters = self.counters.lock().unwrap_or_else(|e| e.into_inner());
        let b = match counters.get_mut(path) {
            Some(b) => b,
            None => counters.entry(path.to_owned()).or_default(),
        };
        let bytes = match ev.direction {
            Direction::Download => &mut b.down,
            Direction::Upload => &mut b.up,
        };
        *bytes = bytes.saturating_add(ev.bytes);
    }

    fn tick(&self, now: Duration, measured: Result<(), String>, vpn: &[String]) {
        let mut s = self.state();
        if s.low.is_empty() {
            return;
        }
        let Some(entered) = s.config.speeds() else {
            return;
        };
        let computer = self.computer.active_rates();
        let room = room(entered, computer.download_bps, computer.upload_bps);
        let sample = measured.is_ok().then(|| {
            let mut sample = Sample::default();
            let counters =
                std::mem::take(&mut *self.counters.lock().unwrap_or_else(|e| e.into_inner()));
            for (path, b) in counters {
                if vpn.iter().any(|p| p.eq_ignore_ascii_case(&path)) {
                    continue;
                }
                let level = s.levels.get(&priority_key(&path));
                if level == Some(&Level::Low) {
                    continue;
                }
                sample.others.down = sample.others.down.saturating_add(b.down);
                sample.others.up = sample.others.up.saturating_add(b.up);
                if level == Some(&Level::High) {
                    sample.high = sample.high.saturating_add(b.down).saturating_add(b.up);
                }
            }
            sample
        });
        let mut output = s.controller.tick(now, room, sample);
        let (programs, rates) = match output.low {
            Some(b) => (
                s.low.as_slice(),
                LowRates {
                    download: Some(b.down),
                    upload: Some(b.up),
                },
            ),
            None => (&[][..], LowRates::default()),
        };
        let (error, running) = self.speed.set_low(programs, rates);
        if !running {
            output.low = None;
        }
        s.output = output;
        s.error = measured
            .err()
            .map(|e| format!("Cannot measure network use: {e}"))
            .or(error);
    }

    pub fn run(&self, session: String, protection: &crate::protection::Protection) {
        let start = Instant::now();
        while !self.state().stopped {
            let tick = Instant::now();
            if self.measuring.load(Ordering::Relaxed) {
                let vpn = protection.tunnel_programs();
                let result = capture::flush(&session);
                self.tick(start.elapsed(), result, &vpn);
            }
            std::thread::sleep(Duration::from_millis(250).saturating_sub(tick.elapsed()));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::computer_limit::tests::FakePc;
    use crate::speed_limits::tests::FakeEngine;
    use nettle_core::storage::Database;

    const LOW: &str = r"C:\sync.exe";
    const HIGH: &str = r"C:\call.exe";
    fn config() -> Config {
        Config {
            enabled: true,
            download_bps: Some(2_000_000),
            upload_bps: Some(1_000_000),
            apps: vec![
                App {
                    path: LOW.into(),
                    level: Level::Low,
                },
                App {
                    path: HIGH.into(),
                    level: Level::High,
                },
            ],
        }
    }
    fn fixture(corrupt: bool) -> (Priorities, FakeEngine) {
        let path =
            std::env::temp_dir().join(format!("nettle-priority-{}.json", rand::random::<u64>()));
        if corrupt {
            std::fs::write(&path, b"broken").unwrap();
        }
        let driver = FakeEngine::default();
        let db = Database::open_in_memory().unwrap();
        let speed = driver.manager(path.with_extension("speed"), &db);
        let computer = ComputerLimit::new(path.with_extension("pc"), Box::new(FakePc::default()));
        (
            Priorities::new(path, Arc::new(speed), Arc::new(computer)),
            driver,
        )
    }

    #[test]
    fn required_fields_and_protected_paths() {
        let mut c = config();
        let mut v = serde_json::to_value(&c).unwrap();
        v.as_object_mut().unwrap().remove("upload_bps");
        assert!(serde_json::from_value::<Config>(v).is_err());
        c.download_bps = None;
        assert!(c.check().is_err());
        c.enabled = false;
        assert!(c.check().is_ok());
        for p in [
            r"C:\Windows\System32\test.exe",
            r"C:\bin\nettle-service.exe",
            "relative.exe",
            r"C:\CALL.exe",
        ] {
            c.apps[0].path = p.into();
            assert!(c.check().is_err(), "{p}");
        }
    }

    #[test]
    fn damage_is_preserved_even_during_panic() {
        let (p, _) = fixture(true);
        assert!(p.set(config()).is_err());
        p.clear().unwrap();
        clear_saved(&p.path).unwrap();
        assert_eq!(std::fs::read(&p.path).unwrap(), b"broken");
        std::fs::remove_file(&p.path).unwrap();
    }

    #[test]
    fn measurements_filter_local_low_and_tunnel_and_release_on_failure() {
        let (p, driver) = fixture(false);
        p.set(config()).unwrap();
        p.tick(Duration::ZERO, Ok(()), &[]);
        let mut event = CaptureEvent {
            pid: 12,
            direction: Direction::Download,
            bytes: 100_000,
            proto: capture::Protocol::Tcp,
            local_addr: None,
            local_port: None,
            remote_addr: Some("192.168.2.1".parse().unwrap()),
            remote_port: None,
            timestamp: 0,
        };
        p.record(HIGH, &event);
        event.remote_addr = Some("8.8.8.8".parse().unwrap());
        for path in [LOW, "browser", "vpn"] {
            p.record(path, &event);
        }
        p.tick(Duration::from_millis(250), Ok(()), &["vpn".into()]);
        let out = p.state().output;
        assert!(!out.high_active);
        assert_eq!(
            out.low.unwrap(),
            Both {
                down: 1_400_000,
                up: 900_000
            }
        );
        p.record(&HIGH.to_uppercase(), &event);
        p.tick(Duration::from_millis(500), Ok(()), &[]);
        let out = p.state().output;
        assert!(out.high_active);
        assert_eq!(
            out.low.unwrap(),
            Both {
                down: 900_000,
                up: 450_000
            }
        );
        assert_eq!(driver.0.lock().unwrap().len(), 1);
        assert_eq!(driver.1.lock().unwrap().len(), 1);
        p.tick(Duration::from_millis(3500), Err("no session".into()), &[]);
        assert!(p.state().output.low.is_none());
        p.stop();
        std::fs::remove_file(&p.path).unwrap();
    }

    #[test]
    fn games_are_identified_without_enabling_limits_before_speeds_are_set() {
        let (p, _) = fixture(false);
        p.overlay(vec![HIGH.into()], vec![LOW.into()]);
        assert_eq!(p.state().levels[&priority_key(HIGH)], Level::High);
        assert!(p.state().low.is_empty());
        assert!(!p.measuring.load(Ordering::Relaxed));
    }

    #[test]
    fn game_overlay_releases_active_low_and_survives_global_edits() {
        let (p, _) = fixture(false);
        p.set(config()).unwrap();
        p.tick(Duration::ZERO, Ok(()), &[]);
        p.tick(Duration::from_millis(250), Ok(()), &[]);
        assert!(p.status().active);

        p.overlay(vec!["c:/SYNC.EXE".into()], vec![LOW.into()]);
        assert!(!p.status().active);
        assert!(p.state().low.is_empty());
        let mut edited = config();
        edited.apps[1].level = Level::Low;
        p.set(edited).unwrap();
        assert_eq!(p.state().low, vec![priority_key(HIGH)]);
        assert_eq!(p.state().levels[&priority_key(LOW)], Level::High);
        p.overlay(vec![], vec![]);
        assert!(p.state().low.contains(&priority_key(LOW)));
        std::fs::remove_file(&p.path).unwrap();
    }

    #[test]
    fn overlays_override_but_do_not_edit_saved_choices() {
        let (p, _) = fixture(false);
        p.set(config()).unwrap();
        p.overlay(vec![LOW.into()], vec![HIGH.into()]);
        assert_eq!(p.state().low, vec![HIGH.to_lowercase()]);
        assert_eq!(Config::load(&p.path).unwrap().apps[0].level, Level::Low);
        p.overlay(vec![], vec![]);
        assert_eq!(p.state().low, vec![LOW.to_lowercase()]);
        p.clear().unwrap();
        assert!(!Config::load(&p.path).unwrap().enabled);
        p.overlay(vec![], vec![HIGH.into()]);
        assert_eq!(p.state().low, vec![HIGH.to_lowercase()]);
        p.stop();
        assert!(p.state().low.is_empty());
        std::fs::remove_file(&p.path).unwrap();
    }
}
