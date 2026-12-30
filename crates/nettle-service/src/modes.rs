// SPDX-License-Identifier: GPL-3.0-or-later
//! Only the hand-started session is restored. Automatic sessions are derived from this PC.
use crate::auto_rules::{is_plain_path, tidy_path, AutoRules, Clock, SystemClock};
use crate::priorities::Priorities;
use crate::speed_limits::{save_file, validate_low_path};
use nettle_core::capture::CaptureEvent;
use nettle_core::storage::is_local_ip;
use nettle_rules::{schedule_active, When};
use serde::{Deserialize, Serialize};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc, Mutex, MutexGuard,
};
use windows::Win32::System::{
    ProcessStatus::EnumProcesses,
    Threading::{
        OpenProcess, QueryFullProcessImageNameW, WaitForSingleObject, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
    },
};
use windows::{
    core::PWSTR,
    Win32::Foundation::{HANDLE, WAIT_TIMEOUT},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
enum Id {
    Gaming,
    Work,
    Hotspot,
}
use Id::*;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
struct Schedule {
    days: Vec<u8>,
    from: String,
    to: String,
}

impl Schedule {
    fn when(&self) -> When {
        When::Schedule {
            days: self.days.clone(),
            from: self.from.clone(),
            to: self.to.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct Mode {
    id: Id,
    auto: bool,
    programs: Vec<String>,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    schedule: Option<Schedule>,
    high: Vec<String>,
    low: Vec<String>,
    blocked: Vec<String>,
    websites: Vec<String>,
    quiet: bool,
}
impl Mode {
    fn new(id: Id) -> Self {
        Self {
            id,
            auto: false,
            programs: vec![],
            schedule: None,
            high: vec![],
            low: vec![],
            blocked: vec![],
            websites: vec![],
            quiet: id == Gaming,
        }
    }
    fn validate(&mut self) -> Result<(), String> {
        if self.id != Gaming {
            self.programs.clear();
        }
        if self.id != Work {
            self.schedule = None;
        }
        if self.auto && self.id == Gaming && self.programs.is_empty() {
            return Err("Choose a program to start Gaming.".into());
        }
        if self.auto && self.id == Work && self.schedule.is_none() {
            return Err("Choose when Work starts.".into());
        }
        if let Some(schedule) = &self.schedule {
            nettle_rules::validate_schedule(&schedule.days, &schedule.from, &schedule.to)?;
        }
        for list in [
            &mut self.programs,
            &mut self.high,
            &mut self.low,
            &mut self.blocked,
        ] {
            if list.len() > 64 {
                return Err("Choose up to 64 programs.".into());
            }
            for path in list {
                if path.chars().any(char::is_control)
                    || !path.to_ascii_lowercase().ends_with(".exe")
                    || !is_plain_path(path)
                {
                    return Err("The full path to an executable is needed.".into());
                }
                *path = tidy_path(path);
            }
        }
        for path in self.low.iter().chain(&self.blocked) {
            validate_low_path(path)?;
        }
        if self.high.iter().any(|h| contains(&self.low, h)) {
            return Err("A program cannot be both High and Low.".into());
        }
        if self.websites.len() > nettle_rules::MAX_SITES {
            return Err("Choose up to 100 websites.".into());
        }
        self.websites = crate::sites::sites(&self.websites)?;
        Ok(())
    }
    fn levels(&self) -> (Vec<String>, Vec<String>) {
        let mut high = self.high.clone();
        let mut low = self.low.clone();
        // Older settings may also list a selected game as Low.
        low.retain(|path| !contains(&self.programs, path));
        for path in &self.programs {
            if !contains(&high, path) {
                high.push(path.clone())
            }
        }
        (high, low)
    }
}
fn contains(list: &[String], path: &str) -> bool {
    let key = path.to_lowercase();
    list.iter().any(|p| p.to_lowercase() == key)
}

#[derive(Deserialize)]
pub struct Start {
    id: Id,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    minutes: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
enum By {
    Hand,
    Network,
    Program,
    Schedule,
}

#[derive(Clone, Deserialize, Serialize)]
struct Active {
    id: Id,
    since: i64,
    until: Option<i64>,
    by: By,
    app: Option<String>,
    used_bytes: u64,
}

#[derive(Clone, Deserialize, Serialize)]
struct Saved {
    modes: [Mode; 3],
    hand: Option<Active>,
    suppressed: [bool; 3],
}
impl Default for Saved {
    fn default() -> Self {
        Self {
            modes: [Gaming, Work, Hotspot].map(Mode::new),
            hand: None,
            suppressed: [false; 3],
        }
    }
}

const MAX_FILE: usize = 1024 * 1024;
impl Saved {
    fn load(path: &Path) -> Result<Self, String> {
        if !path.try_exists().map_err(|e| e.to_string())? {
            return Ok(Self::default());
        }
        let data = std::fs::read(path).map_err(|e| e.to_string())?;
        if data.len() > MAX_FILE {
            return Err("Modes file is too large.".into());
        }
        let mut saved: Self = serde_json::from_slice(&data).map_err(|e| e.to_string())?;
        for (index, m) in saved.modes.iter_mut().enumerate() {
            if m.id as usize != index {
                return Err("Invalid mode order.".into());
            }
            m.validate()?;
        }
        if saved.hand.as_ref().is_some_and(|a| a.by != By::Hand) {
            return Err("Invalid mode session.".into());
        }
        Ok(saved)
    }
    fn write(&self, path: &Path) -> Result<(), String> {
        let data = serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?;
        if data.len() > MAX_FILE {
            return Err("Modes file is too large.".into());
        }
        save_file(path, &data)
    }
    fn clear(&mut self) {
        self.hand = None;
        self.suppressed = [false; 3];
        for m in &mut self.modes {
            m.auto = false
        }
    }
    fn select(
        &mut self,
        now: i64,
        local: i64,
        metered: Option<bool>,
        game: Option<String>,
    ) -> Option<Active> {
        let mut choice = None;
        for (id, by, trigger) in [
            (Hotspot, By::Network, metered == Some(true)),
            (Gaming, By::Program, game.is_some()),
            (
                Work,
                By::Schedule,
                self.modes[Work as usize]
                    .schedule
                    .as_ref()
                    .is_some_and(|s| schedule_active(&s.when(), local)),
            ),
        ] {
            let i = id as usize;
            if !self.modes[i].auto || !trigger {
                if id != Hotspot || metered.is_some() || !self.modes[i].auto {
                    self.suppressed[i] = false
                }
            } else if choice.is_none() && !self.suppressed[i] {
                choice = Some(Active {
                    id,
                    by,
                    since: now,
                    until: None,
                    app: game.clone().filter(|_| id == Gaming),
                    used_bytes: 0,
                });
            }
        }
        if self
            .hand
            .as_ref()
            .is_some_and(|a| a.until.is_some_and(|end| end <= now))
        {
            self.hand = None
        }
        self.hand.clone().or(choice)
    }
}
pub fn clear_saved(path: &Path) -> Result<(), String> {
    if !path.try_exists().map_err(|e| e.to_string())? {
        return Ok(());
    }
    let mut saved = Saved::load(path)?;
    saved.clear();
    saved.write(path)
}

fn metered() -> Option<bool> {
    use windows::Win32::Networking::NetworkListManager::*;
    use windows::Win32::System::Com::*;
    struct Apartment;
    impl Drop for Apartment {
        fn drop(&mut self) {
            // SAFETY: The guard is created only after successful initialization on this thread.
            unsafe { CoUninitialize() };
        }
    }
    // SAFETY: The manager is released before the apartment. A null destination
    // asks Windows for the machine's default Internet connection cost.
    let mut cost = 0;
    unsafe {
        CoInitializeEx(None, COINIT_MULTITHREADED).ok().ok()?;
        let _apartment = Apartment;
        let manager: INetworkCostManager =
            CoCreateInstance(&NetworkListManager, None, CLSCTX_ALL).ok()?;
        manager.GetCost(&mut cost, std::ptr::null()).ok()?;
    }
    if cost & (NLM_CONNECTION_COST_FIXED.0 | NLM_CONNECTION_COST_VARIABLE.0) as u32 != 0 {
        Some(true)
    } else if cost & NLM_CONNECTION_COST_UNRESTRICTED.0 as u32 != 0 {
        Some(false)
    } else {
        None
    }
}
struct GameProcess {
    path: String,
    handle: OwnedHandle,
}

impl GameProcess {
    fn running(&self) -> bool {
        // The handle identifies the original process even if its PID is reused.
        // SAFETY: The handle remains owned throughout this nonblocking wait.
        unsafe {
            WaitForSingleObject(HANDLE(self.handle.as_raw_handle() as isize), 0) == WAIT_TIMEOUT
        }
    }
}

fn running_game(mode: &Mode, cached: &mut Option<GameProcess>) -> Option<String> {
    let paths = &mode.programs;
    if !mode.auto || paths.is_empty() {
        *cached = None;
        return None;
    }
    if let Some(game) = cached {
        if game.running() && contains(paths, &game.path) {
            return Some(game.path.clone());
        }
        *cached = None;
    }
    let mut pids = vec![0u32; 16384];
    let mut bytes = 0;
    unsafe { EnumProcesses(pids.as_mut_ptr(), (pids.len() * 4) as u32, &mut bytes) }.ok()?;
    // Query paths only. The normal process inspector also reads executable resources.
    let mut buffer = vec![0u16; 32768];
    let keys: std::collections::HashSet<_> = paths.iter().map(|p| p.to_lowercase()).collect();
    for &pid in pids.iter().take(bytes as usize / 4) {
        // Preserve detection for processes that allow queries but deny waits.
        let query = PROCESS_QUERY_LIMITED_INFORMATION;
        let (handle, waitable) =
            match unsafe { OpenProcess(query | PROCESS_SYNCHRONIZE, false, pid) } {
                Ok(handle) => (handle, true),
                Err(_) => match unsafe { OpenProcess(query, false, pid) } {
                    Ok(handle) => (handle, false),
                    Err(_) => continue,
                },
            };
        // SAFETY: OpenProcess returned a new handle and ownership transfers once.
        let owned = unsafe { OwnedHandle::from_raw_handle(handle.0 as _) };
        let mut size = buffer.len() as u32;
        let result = unsafe {
            QueryFullProcessImageNameW(
                handle,
                PROCESS_NAME_WIN32,
                PWSTR(buffer.as_mut_ptr()),
                &mut size,
            )
        };
        if result.is_ok() {
            let path = String::from_utf16_lossy(&buffer[..size as usize]);
            if keys.contains(&path.to_lowercase()) {
                if waitable {
                    let game = GameProcess {
                        path: path.clone(),
                        handle: owned,
                    };
                    if !game.running() {
                        continue;
                    }
                    *cached = Some(game);
                }
                return Some(path);
            }
        }
    }
    None
}

#[derive(Serialize)]
pub struct Status {
    active: Option<Active>,
    metered: Option<bool>,
    note: Option<String>,
    error: Option<String>,
    modes: [Mode; 3],
}

#[derive(Default)]
struct State {
    saved: Saved,
    game: Option<GameProcess>,
    active: Option<Active>,
    metered: Option<bool>,
    load_error: Option<String>,
    error: Option<String>,
    stopped: bool,
}

pub struct Modes {
    path: PathBuf,
    rules: Arc<AutoRules>,
    priorities: Arc<Priorities>,
    state: Mutex<State>,
    bytes: AtomicU64,
}
impl Modes {
    pub fn new(path: PathBuf, rules: Arc<AutoRules>, priorities: Arc<Priorities>) -> Self {
        let mut state = State::default();
        match Saved::load(&path) {
            Ok(saved) => state.saved = saved,
            Err(error) => {
                state.load_error = Some(format!("Modes could not be read and are off: {error}"))
            }
        }
        Self {
            path,
            rules,
            priorities,
            state: Mutex::new(state),
            bytes: AtomicU64::new(0),
        }
    }
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn record(&self, event: &CaptureEvent) {
        if event.remote_addr.is_some_and(|ip| !is_local_ip(ip)) {
            self.bytes.fetch_add(event.bytes, Ordering::Relaxed);
        }
    }
    fn view(&self, s: &State) -> Status {
        let mut active = s.active.clone();
        let mut note = None;
        if let Some(session) = &mut active {
            session.used_bytes = self.bytes.load(Ordering::Relaxed);
            let m = &s.saved.modes[session.id as usize];
            let uses_priorities = !m.programs.is_empty() || !m.high.is_empty() || !m.low.is_empty();
            if uses_priorities && !self.priorities.speeds_set() {
                note =
                    Some("Enter both connection speeds in Priorities to use High and Low.".into());
            }
        }
        Status {
            active,
            metered: s.metered,
            note,
            error: s.load_error.clone().or_else(|| s.error.clone()),
            modes: s.saved.modes.clone(),
        }
    }
    pub fn status(&self) -> Status {
        self.view(&self.lock())
    }

    pub fn hotspot(&self) -> bool {
        self.lock().active.as_ref().is_some_and(|a| a.id == Hotspot)
    }

    pub fn gaming(&self) -> bool {
        self.rules.gaming()
    }

    pub fn tick(&self) {
        let mut s = self.lock();
        if s.stopped || s.load_error.is_some() {
            return;
        }
        self.refresh(&mut s, false);
    }
    fn refresh(&self, s: &mut State, restart: bool) {
        let now = SystemClock.now();
        let gaming = &s.saved.modes[Gaming as usize];
        let game = running_game(gaming, &mut s.game);
        s.metered = metered();
        let before = s.saved.suppressed;
        let had_hand = s.saved.hand.is_some();
        let mut next = s
            .saved
            .select(now, SystemClock.to_local(now), s.metered, game);
        let mut error = None;
        if before != s.saved.suppressed || had_hand != s.saved.hand.is_some() {
            error = s.saved.write(&self.path).err();
        }
        if let Some(session) = &mut next {
            if let Some(old) = s
                .active
                .as_ref()
                .filter(|a| !restart && a.id == session.id && a.by == session.by)
            {
                session.since = old.since;
            } else {
                self.bytes.store(session.used_bytes, Ordering::Relaxed);
            }
        }
        s.active = next;
        self.rules
            .set_gaming(s.active.as_ref().is_some_and(|a| a.id == Gaming));
        let mode = s.active.as_ref().map(|a| &s.saved.modes[a.id as usize]);
        let (high, low) = mode.map(Mode::levels).unwrap_or_default();
        self.priorities.overlay(high, low);
        let (blocks, sites, hotspot) = mode
            .map(|m| (m.blocked.clone(), m.websites.clone(), m.id == Hotspot))
            .unwrap_or_default();
        let overlay_error = self.rules.overlay(blocks, sites, hotspot);
        s.error = error.or(overlay_error);
    }
    fn change(
        &self,
        restart: bool,
        edit: impl FnOnce(&mut Saved, Option<&Active>),
    ) -> Result<Status, String> {
        let mut state = self.lock();
        if let Some(error) = &state.load_error {
            return Err(error.clone());
        }
        if state.stopped {
            return Err("The service is stopping.".into());
        }
        let mut next = state.saved.clone();
        edit(&mut next, state.active.as_ref());
        next.write(&self.path)?;
        state.saved = next;
        self.refresh(&mut state, restart);
        Ok(self.view(&state))
    }
    pub fn save(&self, mut mode: Mode) -> Result<Status, String> {
        mode.validate()?;
        let i = mode.id as usize;
        self.change(false, |saved, _| saved.modes[i] = mode)
    }
    pub fn start(&self, start: Start) -> Result<Status, String> {
        if start.minutes == Some(0) {
            return Err("Choose at least one minute.".into());
        }
        let since = SystemClock.now();
        self.change(true, |saved, _| {
            saved.hand = Some(Active {
                id: start.id,
                by: By::Hand,
                since,
                until: start.minutes.map(|m| since + i64::from(m) * 60),
                app: None,
                used_bytes: 0,
            });
        })
    }
    /// A quick switch to Normal also pauses other triggers that are already true.
    /// select() releases each suppression as soon as its trigger is false.
    pub fn normal(&self) -> Result<Status, String> {
        self.change(false, |saved, _| {
            saved.hand = None;
            saved.suppressed = [true; 3];
        })
    }
    pub fn stop(&self) -> Result<Status, String> {
        self.change(false, |saved, active| {
            if let Some(session) = active {
                saved.suppressed[session.id as usize] = true;
            }
            saved.hand = None;
        })
    }
    pub fn clear(&self) -> Result<(), String> {
        let mut s = self.lock();
        if let Some(error) = &s.load_error {
            return Err(error.clone());
        }
        s.saved.clear();
        s.game = None;
        s.active = None;
        self.rules.set_gaming(false);
        self.priorities.overlay(vec![], vec![]);
        self.rules.overlay(vec![], vec![], false);
        if self.path.try_exists().map_err(|e| e.to_string())? {
            s.saved.write(&self.path)?
        }
        Ok(())
    }
    pub fn shutdown(&self) {
        let mut s = self.lock();
        s.stopped = true;
        self.rules.set_gaming(false);
        s.game = None;
        if let Some(session) = &mut s.saved.hand {
            session.used_bytes = self.bytes.load(Ordering::Relaxed);
            if let Err(error) = s.saved.write(&self.path) {
                tracing::warn!(%error,"Mode usage could not be saved")
            }
        }
        self.priorities.overlay(vec![], vec![]);
        self.rules.overlay(vec![], vec![], false);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cached_game_respects_program_changes_and_auto_toggle() {
        let exe = std::env::current_exe().unwrap();
        let mut mode = Mode::new(Gaming);
        mode.auto = true;
        mode.programs.push(exe.to_string_lossy().into_owned());
        let mut cached = None;
        let path = running_game(&mode, &mut cached).unwrap();
        let handle = cached.as_ref().unwrap().handle.as_raw_handle();
        assert_eq!(running_game(&mode, &mut cached), Some(path));
        assert_eq!(cached.as_ref().unwrap().handle.as_raw_handle(), handle);

        mode.programs[0].push_str(".missing.exe");
        assert!(running_game(&mode, &mut cached).is_none());
        assert!(cached.is_none());
        mode.programs[0] = exe.to_string_lossy().into_owned();
        assert!(running_game(&mode, &mut cached).is_some());
        mode.auto = false;
        assert!(running_game(&mode, &mut cached).is_none());
        assert!(cached.is_none());
    }

    #[test]
    fn exited_game_is_discarded_and_another_match_is_found_immediately() {
        let exe = std::env::current_exe().unwrap();
        let mut child = std::process::Command::new(&exe)
            .arg("--list")
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        child.wait().unwrap();
        let mut mode = Mode::new(Gaming);
        mode.auto = true;
        mode.programs.push(exe.to_string_lossy().into_owned());
        let mut cached = Some(GameProcess {
            path: mode.programs[0].clone(),
            handle: child.into(),
        });
        assert!(!cached.as_ref().unwrap().running());
        assert!(running_game(&mode, &mut cached).is_some());
        assert!(cached.unwrap().running());
    }

    #[test]
    fn trigger_order_suppression_and_hand_expiry() {
        let mut saved = Saved::default();
        for mode in &mut saved.modes {
            mode.auto = true
        }
        saved.modes[Work as usize].schedule = Some(Schedule {
            days: vec![4],
            from: "00:00".into(),
            to: "01:00".into(),
        });
        let game = || Some(r"C:\game.exe".to_string());
        assert_eq!(saved.select(0, 0, Some(true), game()).unwrap().id, Hotspot);
        saved.suppressed[Hotspot as usize] = true;
        assert_eq!(saved.select(1, 1, Some(true), game()).unwrap().id, Gaming);
        assert_eq!(saved.select(2, 2, Some(true), None).unwrap().id, Work);
        assert!(saved.select(3600, 3600, Some(false), None).is_none());
        saved.hand = Some(Active {
            id: Work,
            since: 3600,
            until: Some(3660),
            by: By::Hand,
            app: None,
            used_bytes: 0,
        });
        assert_eq!(
            saved.select(3659, 3659, Some(true), game()).unwrap().id,
            Work
        );
        assert_eq!(
            saved.select(3660, 3660, Some(true), game()).unwrap().id,
            Hotspot
        );
        assert!(saved.hand.is_none());
        saved.suppressed = [true; 3];
        assert!(saved.select(12, 12, Some(true), game()).is_none());
        assert!(saved.select(13, 13, Some(true), None).is_none());
        assert_eq!(saved.select(14, 14, Some(true), game()).unwrap().id, Gaming);
    }

    #[test]
    fn selected_games_override_legacy_low_entries_only() {
        let mut mode = Mode::new(Gaming);
        mode.programs.push(r"C:\Games\Game.exe".into());
        let other = String::from(r"C:\Apps\other.exe");
        mode.low = vec![r"c:\games\game.exe".into(), other.clone()];
        assert_eq!(mode.levels(), (mode.programs.clone(), vec![other]));
    }

    #[test]
    fn protect_windows_and_prioritize_selected_games() {
        let mut mode = Mode::new(Gaming);
        mode.programs.push(r"C:\Games\game.exe".into());
        mode.validate().unwrap();
        assert_eq!(mode.levels().0, mode.programs);
        mode.blocked.push(r"C:\Windows\System32\svchost.exe".into());
        assert!(mode.validate().is_err());
        mode.low = std::mem::take(&mut mode.blocked);
        assert!(mode.validate().is_err());
    }
}
