// SPDX-License-Identifier: GPL-3.0-or-later
//! Coordinates local discovery independently of traffic capture.
use crate::{
    device_mdns,
    lan_windows::{self, LanNetwork},
};
use nettle_core::storage::{
    AlertRow, Database, DeviceObservation, DevicePreferences, DeviceRecord,
};
use serde::Serialize;
use std::{
    collections::{HashMap, HashSet},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};
use tokio::sync::broadcast;

#[derive(Clone, Serialize, Default)]
pub struct ScanStatus {
    pub phase: String,
    pub completed: usize,
    pub total: usize,
    pub error: Option<String>,
}
#[derive(Clone, Serialize)]
pub struct DeviceSnapshot {
    pub networks: Vec<LanNetwork>,
    pub selected: Option<String>,
    pub preferences: DevicePreferences,
    pub scan: ScanStatus,
    pub records: Vec<DeviceRecord>,
    pub observations: Vec<DeviceObservation>,
    pub manufacturers: HashMap<String, String>,
}
#[derive(Default)]
struct State {
    selected: Option<String>,
    opened: HashSet<String>,
    networks: Vec<LanNetwork>,
    checked: Option<Instant>,
    scan: ScanStatus,
    live: HashMap<String, DeviceObservation>,
    cancel: Option<Arc<AtomicBool>>,
    prefs: DevicePreferences,
    last_attempt: Option<Instant>,
    pending_start: bool,
    silent: bool,
}
pub struct DeviceManager {
    state: Mutex<State>,
    db: Arc<Mutex<Database>>,
    alerts: broadcast::Sender<AlertRow>,
}
impl DeviceManager {
    pub fn new(db: Arc<Mutex<Database>>, alerts: broadcast::Sender<AlertRow>) -> Self {
        let mut state = State {
            silent: true,
            ..Default::default()
        };
        if let Ok(store) = db.lock() {
            if let Ok(Some(id)) = store.selected_device_network() {
                if let Ok(prefs) = store.device_preferences(&id) {
                    if prefs.auto_scan {
                        state.selected = Some(id);
                        state.prefs = prefs;
                    }
                }
            }
        }
        Self {
            state: Mutex::new(state),
            db,
            alerts,
        }
    }
    fn refresh_networks(s: &mut State) -> Result<(), String> {
        if s.checked
            .is_some_and(|t| t.elapsed() < Duration::from_secs(5))
        {
            return Ok(());
        }
        let result = lan_windows::networks();
        s.checked = Some(Instant::now());
        match result {
            Ok(networks) => {
                if s.selected
                    .as_ref()
                    .is_some_and(|id| !networks.iter().any(|n| &n.id == id))
                {
                    if let Some(c) = &s.cancel {
                        c.store(true, Ordering::Relaxed);
                    }
                    s.selected = None;
                    s.prefs = DevicePreferences::default();
                    s.live.clear();
                    s.scan = ScanStatus {
                        phase: "error".into(),
                        error: Some("The selected network disconnected.".into()),
                        ..Default::default()
                    };
                    s.last_attempt = None;
                }
                s.networks = networks;
                Ok(())
            }
            Err(e) => {
                s.checked = None;
                s.networks.clear();
                if let Some(c) = &s.cancel {
                    c.store(true, Ordering::Relaxed);
                }
                s.selected = None;
                s.live.clear();
                Err(e)
            }
        }
    }
    pub fn snapshot(&self) -> Result<DeviceSnapshot, String> {
        let mut s = self.state.lock().unwrap();
        Self::refresh_networks(&mut s)?;
        let records = if let Some(id) = &s.selected {
            self.db
                .lock()
                .unwrap()
                .device_records(id)
                .map_err(|e| e.to_string())?
        } else {
            Vec::new()
        };
        Ok(DeviceSnapshot {
            networks: s.networks.clone(),
            selected: s.selected.clone(),
            preferences: s.prefs.clone(),
            scan: s.scan.clone(),
            records,
            observations: s.live.values().cloned().collect(),
            manufacturers: s.live.values().filter_map(|o| {
                let mac = o.mac.as_ref()?;
                Some((mac.clone(), nettle_core::mac_vendors::manufacturer(mac)?.to_owned()))
            }).collect(),
        })
    }
    pub fn select(self: &Arc<Self>, id: &str) -> Result<(), String> {
        let mut s = self.state.lock().unwrap();
        s.checked = None;
        Self::refresh_networks(&mut s)?;
        if !s.networks.iter().any(|n| n.id == id) {
            return Err("Network is no longer connected.".into());
        }
        if s.selected.as_deref() == Some(id) {
            return Ok(());
        }
        let busy = s.cancel.is_some();
        if let Some(c) = &s.cancel {
            c.store(true, Ordering::Relaxed);
        }
        {
            let db = self.db.lock().unwrap();
            let prefs = db.device_preferences(id).map_err(|e| e.to_string())?;
            db.select_device_network(id).map_err(|e| e.to_string())?;
            s.prefs = prefs;
        }
        s.selected = Some(id.into());
        s.silent = true;
        s.live.clear();
        s.scan = ScanStatus::default();
        s.last_attempt = None;
        let first = s.opened.insert(id.into());
        s.pending_start = first && busy;
        drop(s);
        if first && !busy {
            self.start(false)?;
        }
        Ok(())
    }
    pub fn preferences(&self, id: &str, auto: bool, minutes: u32) -> Result<(), String> {
        if !(5..=1440).contains(&minutes) {
            return Err("Interval must be between 5 and 1440 minutes.".into());
        }
        let mut s = self.state.lock().unwrap();
        if s.selected.as_deref() != Some(id) {
            return Err("Select the network first.".into());
        }
        self.db
            .lock()
            .unwrap()
            .set_device_preferences(id, auto, minutes)
            .map_err(|e| e.to_string())?;
        let disabling = s.prefs.auto_scan && !auto;
        s.prefs.auto_scan = auto;
        s.prefs.interval_minutes = minutes;
        if disabling {
            if let Some(c) = &s.cancel {
                c.store(true, Ordering::Relaxed);
            }
        }
        Ok(())
    }
    pub fn rename(&self, id: &str, key: &str, alias: &str) -> Result<(), String> {
        let s = self.state.lock().unwrap();
        if s.selected.as_deref() != Some(id) {
            return Err("Select the network first.".into());
        }
        let alias = alias.trim();
        if alias.chars().count() > 80 || alias.chars().any(char::is_control) {
            return Err("Use at most 80 printable characters.".into());
        }
        if !self
            .db
            .lock()
            .unwrap()
            .rename_device(id, key, (!alias.is_empty()).then_some(alias))
            .map_err(|e| e.to_string())?
        {
            return Err("Only devices with a MAC address can be renamed.".into());
        }
        Ok(())
    }
    pub fn start(self: &Arc<Self>, automatic: bool) -> Result<(), String> {
        let mut s = self.state.lock().unwrap();
        if s.cancel.is_some() {
            return if automatic {
                Ok(())
            } else {
                Err("A scan is already running.".into())
            };
        }
        s.checked = None;
        Self::refresh_networks(&mut s)?;
        let Some(id) = s.selected.clone() else {
            return Err("Select a connected LAN first.".into());
        };
        if automatic && !s.prefs.auto_scan {
            return Ok(());
        }
        let n = s
            .networks
            .iter()
            .find(|n| n.id == id)
            .cloned()
            .ok_or("Network disconnected")?;
        let cancel = Arc::new(AtomicBool::new(false));
        s.cancel = Some(cancel.clone());
        s.scan = ScanStatus {
            phase: "scanning".into(),
            ..Default::default()
        };
        s.live.clear();
        s.last_attempt = Some(Instant::now());
        let manager = self.clone();
        let spawn = std::thread::Builder::new()
            .name("nettle-lan-scan".into())
            .spawn(move || manager.run(n, cancel));
        if let Err(e) = spawn {
            s.cancel = None;
            s.scan.phase = "error".into();
            s.scan.error = Some(e.to_string());
            return Err(e.to_string());
        }
        Ok(())
    }
    fn run(self: &Arc<Self>, n: LanNetwork, cancel: Arc<AtomicBool>) {
        let mut error = None;
        let mut observations = match lan_windows::neighbors(&n) {
            Ok(v) => v,
            Err(e) => {
                error = Some(e);
                Vec::new()
            }
        };
        {
            let mut s = self.state.lock().unwrap();
            if !cancel.load(Ordering::Relaxed) {
                for o in &observations {
                    s.live.insert(o.ip.clone(), o.clone());
                }
            }
        }
        match lan_windows::targets(&n) {
            Ok(targets) => {
                {
                    let mut s = self.state.lock().unwrap();
                    if !cancel.load(Ordering::Relaxed) {
                        s.scan.total = targets.len();
                    }
                }
                let mut last_check = Instant::now();
                lan_windows::discover(&n, &targets, &cancel, |done, obs, failed| {
                    if last_check.elapsed() >= Duration::from_secs(2) {
                        last_check = Instant::now();
                        if !lan_windows::networks().is_ok_and(|nets| {
                            nets.iter().any(|x| {
                                x.id == n.id
                                    && x.subnets
                                        .iter()
                                        .map(|s| (s.address, s.prefix))
                                        .eq(n.subnets.iter().map(|s| (s.address, s.prefix)))
                            })
                        }) {
                            cancel.store(true, Ordering::Relaxed);
                        }
                    }
                    if failed {
                        error = Some("Some ARP requests failed. Results are partial; new-device alerts were suppressed.".into());
                    }
                    if cancel.load(Ordering::Relaxed) {
                        return;
                    }
                    let mut s = self.state.lock().unwrap();
                    if cancel.load(Ordering::Relaxed) || s.selected.as_deref() != Some(&n.id) {
                        return;
                    }
                    s.scan.completed = done;
                    if let Some(o) = obs {
                        observations.retain(|old| old.ip != o.ip);
                        observations.push(o.clone());
                        s.live.insert(o.ip.clone(), o);
                    }
                });
                if cancel.load(Ordering::Relaxed) && error.is_none() {
                    error = Some("Scan cancelled or timed out. No alerts were generated.".into());
                }
                if let Some(local) = targets.first().map(|x| x.1) {
                    if !cancel.load(Ordering::Relaxed) {
                        device_mdns::enrich(local, &mut observations, &cancel);
                    }
                }
            }
            Err(e) => error = Some(e),
        }
        // Revalidate the adapter and subnet before committing any results.
        if !lan_windows::networks().is_ok_and(|nets| {
            nets.iter().any(|x| {
                x.id == n.id
                    && x.subnets
                        .iter()
                        .map(|s| (s.address, s.prefix))
                        .eq(n.subnets.iter().map(|s| (s.address, s.prefix)))
            })
        }) {
            cancel.store(true, Ordering::Relaxed);
        }
        let mut s = self.state.lock().unwrap();
        let current = s.selected.as_deref() == Some(&n.id);
        if current && !cancel.load(Ordering::Relaxed) {
            let now = crate::runner::now_utc_secs();
            let db = self.db.lock().unwrap();
            match db.commit_device_scan(&n.id, &observations, now, error.is_none(), s.silent) {
                Ok(alerts) => {
                    for alert in alerts {
                        let _ = self.alerts.send(alert);
                    }
                    s.prefs = db.device_preferences(&n.id).unwrap_or_default();
                    if error.is_none() {
                        s.silent = false;
                    }
                    for o in observations {
                        s.live.insert(o.ip.clone(), o);
                    }
                    s.scan.phase = if error.is_none() {
                        "complete"
                    } else {
                        "partial"
                    }
                    .into();
                    s.scan.error = error;
                }
                Err(e) => {
                    s.scan.phase = "error".into();
                    s.scan.error = Some(e.to_string());
                }
            }
        } else if current {
            s.scan.phase = if cancel.load(Ordering::Relaxed) {
                "cancelled"
            } else {
                "partial"
            }
            .into();
            s.scan.error = error;
        }
        s.cancel = None;
        let pending = std::mem::take(&mut s.pending_start);
        drop(s);
        if pending {
            let _ = self.start(false);
        }
    }
    pub fn tick(self: &Arc<Self>) {
        let due = {
            let mut s = self.state.lock().unwrap();
            if s.selected.is_none() || !s.prefs.auto_scan || s.cancel.is_some() {
                return;
            }
            if Self::refresh_networks(&mut s).is_err() || s.selected.is_none() {
                return;
            }
            s.last_attempt.is_none_or(|t| {
                t.elapsed() >= Duration::from_secs(u64::from(s.prefs.interval_minutes) * 60)
            })
        };
        if due {
            let _ = self.start(true);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn native_network_enumeration_is_bounded() {
        let result = lan_windows::networks();
        eprintln!("Windows LAN enumeration: {result:?}");
        if let Ok(nets) = result {
            for n in nets {
                if let Ok(targets) = lan_windows::targets(&n) {
                    assert!(targets.len() <= 254);
                    assert!(targets.iter().all(|(ip, _)| ip.is_private()));
                }
            }
        }
    }
    #[test]
    #[ignore = "Performs bounded ARP and mDNS discovery on the connected LAN"]
    fn windows_live_inventory_smoke() {
        fn cpu_seconds() -> f64 {
            use windows::Win32::{
                Foundation::FILETIME,
                System::Threading::{GetCurrentProcess, GetProcessTimes},
            };
            let (mut creation, mut exit, mut kernel, mut user) = (
                FILETIME::default(),
                FILETIME::default(),
                FILETIME::default(),
                FILETIME::default(),
            );
            unsafe {
                GetProcessTimes(
                    GetCurrentProcess(),
                    &mut creation,
                    &mut exit,
                    &mut kernel,
                    &mut user,
                )
                .unwrap();
            }
            let ticks = |t: FILETIME| {
                ((u64::from(t.dwHighDateTime) << 32) | u64::from(t.dwLowDateTime)) as f64
                    / 10_000_000.0
            };
            ticks(kernel) + ticks(user)
        }
        let nets = lan_windows::networks().expect("Windows network profiles");
        let Some(n) = nets.iter().find(|n| lan_windows::targets(n).is_ok()) else {
            eprintln!("No eligible private IPv4 LAN");
            return;
        };
        let (tx, _) = broadcast::channel(16);
        let manager = Arc::new(DeviceManager::new(
            Arc::new(Mutex::new(Database::open_in_memory().unwrap())),
            tx,
        ));
        let idle_cpu = cpu_seconds();
        std::thread::sleep(Duration::from_secs(2));
        let idle_delta = cpu_seconds() - idle_cpu;
        let scan_cpu = cpu_seconds();
        let start = Instant::now();
        manager.select(&n.id).unwrap();
        assert!(
            manager.start(false).is_err(),
            "overlapping scan must be rejected"
        );
        let mut samples = 0;
        let mut max_snapshot = Duration::ZERO;
        loop {
            let t = Instant::now();
            let snapshot = manager.snapshot().unwrap();
            max_snapshot = max_snapshot.max(t.elapsed());
            samples += 1;
            if snapshot.scan.phase != "scanning" {
                eprintln!("LAN smoke: phase={}, elapsed={:?}, snapshots={}, max_snapshot={:?}, records={}, error={:?}",
                    snapshot.scan.phase, start.elapsed(), samples, max_snapshot, snapshot.records.len(), snapshot.scan.error);
                eprintln!(
                    "Process CPU seconds: 2s idle={idle_delta:.3}, scan={:.3}",
                    cpu_seconds() - scan_cpu
                );
                assert!(matches!(
                    snapshot.scan.phase.as_str(),
                    "complete" | "partial"
                ));
                assert!(!snapshot.preferences.auto_scan);
                break;
            }
            assert!(start.elapsed() < Duration::from_secs(90), "scan timed out");
            std::thread::sleep(Duration::from_millis(250));
        }
        // Manual scans remain available with auto-scan off.
        manager.start(false).unwrap();
        if let Some(c) = &manager.state.lock().unwrap().cancel {
            c.store(true, Ordering::Relaxed);
        }
        while manager.state.lock().unwrap().cancel.is_some() {
            assert!(
                start.elapsed() < Duration::from_secs(100),
                "cancel timed out"
            );
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}
