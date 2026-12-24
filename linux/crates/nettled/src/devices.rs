// SPDX-License-Identifier: GPL-3.0-or-later

//! Devices on the local network: scans, names, and automatic scans of the watched network.

use std::net::Ipv4Addr;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use nettle_core::storage::{Database, DeviceObservation, DeviceRecord};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::device_mdns;
use crate::lan::{self, Lan};
use crate::now_utc_secs;

/// Describes the last scanned network, whose id is the selected one.
const NETWORK_KEY: &str = "device_network";
/// How soon to look again for a watched network that is not connected.
const RETRY: Duration = Duration::from_secs(60);
const AWAY: &str = "The watched network is not connected.";
const NOT_SCANNED: &str = "Scan your network first with `nettle devices --scan`.";

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct Network {
    /// Made from the router's MAC address, because many networks use the same range.
    id: String,
    interface: String,
    range: String,
    router: Option<Ipv4Addr>,
    router_mac: Option<String>,
}

impl Network {
    fn new(lan: &Lan, router_mac: Option<String>) -> Self {
        Self {
            id: router_mac
                .as_ref()
                .map_or_else(|| format!("{} {}", lan.interface, lan.range()), |mac| format!("router {mac}")),
            interface: lan.interface.clone(),
            range: lan.range(),
            router: lan.gateway,
            router_mac,
        }
    }

    /// Whether `lan` can be this network, judged without sending anything.
    fn may_be(&self, lan: &Lan) -> bool {
        self.range == lan.range() && self.router == lan.gateway
    }

    fn is_router(&self, device: &DeviceRecord) -> bool {
        self.router_mac.is_some() && self.router_mac == device.mac
    }

    /// The address used last, or empty. A router can answer for others, so its own address is
    /// known better.
    fn address(&self, device: &DeviceRecord) -> String {
        self.router
            .filter(|_| self.is_router(device))
            .map(|ip| ip.to_string())
            .or_else(|| device.addresses.first().cloned())
            .unwrap_or_default()
    }
}

#[derive(Default)]
struct State {
    scanning: bool,
    progress: u32,
    error: Option<String>,
    /// When the watched network is due. None when nothing is watched.
    next: Option<Instant>,
}

pub struct Devices {
    /// Never locked together with `state`.
    db: Arc<Mutex<Database>>,
    state: Mutex<State>,
}

fn text(e: impl std::fmt::Display) -> String {
    e.to_string()
}

fn name(device: &DeviceRecord) -> Option<&str> {
    device.alias.as_deref().or(device.name.as_deref())
}

/// The last scanned network.
fn last_network(db: &Database) -> Result<Option<Network>, String> {
    let saved = db.get_meta(NETWORK_KEY).map_err(text)?;
    let network = saved.and_then(|s| serde_json::from_str::<Network>(&s).ok());
    let selected = db.selected_device_network().map_err(text)?;
    Ok(network.filter(|n| selected.as_ref() == Some(&n.id)))
}

/// Finds a device by MAC address, address, or name. `devices` starts with the one seen last.
fn find<'a>(network: &Network, devices: &'a [DeviceRecord], query: &str) -> Result<&'a DeviceRecord, String> {
    let query = query.trim();
    if query.is_empty() {
        return Err("Name a device by its address, MAC address or name.".into());
    }
    let mac = query.replace('-', ":").to_uppercase();
    let exact = devices
        .iter()
        .find(|d| d.mac.as_ref() == Some(&mac))
        .or_else(|| devices.iter().find(|d| network.address(d) == query));
    if let Some(device) = exact {
        return Ok(device);
    }
    let wanted = query.to_lowercase();
    let named: Vec<&DeviceRecord> = devices
        .iter()
        .filter(|d| {
            name(d).is_some_and(|n| {
                let n = n.to_lowercase();
                n == wanted || n.strip_suffix(".local") == Some(wanted.as_str())
            })
        })
        .collect();
    match named.as_slice() {
        [] => Err(format!("No device matches \"{query}\". Run `nettle devices` to list them.")),
        [device] => Ok(device),
        several => {
            let macs: Vec<&str> = several.iter().filter_map(|d| d.mac.as_deref()).collect();
            Err(format!(
                "\"{query}\" matches {} devices. Use a MAC address: {}",
                several.len(),
                macs.join(", ")
            ))
        }
    }
}

impl Devices {
    pub fn new(db: Arc<Mutex<Database>>) -> Arc<Self> {
        let devices = Self { db, state: Mutex::default() };
        devices.plan_next(false);
        Arc::new(devices)
    }

    fn db(&self) -> MutexGuard<'_, Database> {
        self.db.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Sets the time of the next automatic scan from what is saved. After an attempt, a whole
    /// interval passes, even if the attempt failed.
    fn plan_next(&self, attempted: bool) {
        let wait = {
            let db = self.db();
            let preferences =
                last_network(&db).ok().flatten().and_then(|n| db.device_preferences(&n.id).ok());
            preferences.filter(|p| p.auto_scan).map(|p| {
                let every = i64::from(p.interval_minutes) * 60;
                let passed = match p.last_scan {
                    _ if attempted => 0,
                    Some(at) => now_utc_secs() - at,
                    None => every,
                };
                // The clock can jump, so never wait longer than one interval.
                (every - passed).clamp(0, every) as u64
            })
        };
        self.state().next = wait.map(|secs| Instant::now() + Duration::from_secs(secs));
    }

    pub fn snapshot(&self) -> Result<Value, String> {
        // First, so that results are never missing once `scanning` is false.
        let (scanning, progress, error) = {
            let state = self.state();
            (state.scanning, state.progress, state.error.clone())
        };
        let db = self.db();
        let network = last_network(&db)?;
        let (preferences, records) = match &network {
            Some(n) => {
                (db.device_preferences(&n.id).map_err(text)?, db.device_records(&n.id).map_err(text)?)
            }
            None => Default::default(),
        };
        drop(db);
        let mut devices = Vec::new();
        for device in &records {
            let Some(network) = &network else { break };
            let address = network.address(device);
            let online = preferences.last_scan.is_none_or(|t| device.last_seen >= t);
            let order = (!online, address.parse::<Ipv4Addr>().ok());
            devices.push((order, json!({
                "name": name(device),
                "address": address,
                "mac": device.mac,
                "manufacturer": device.manufacturer,
                "router": network.is_router(device),
                "online": online,
                "first_seen": device.first_seen,
                "last_seen": device.last_seen,
            })));
        }
        devices.sort_by_key(|(order, _)| *order);
        Ok(json!({
            "network": network.map(|n| json!({ "id": n.id, "interface": n.interface, "range": n.range })),
            "auto_scan": preferences.auto_scan,
            "every_minutes": preferences.interval_minutes,
            "last_scan": preferences.last_scan,
            "scanning": scanning,
            "progress": progress,
            "error": error,
            "devices": devices.into_iter().map(|(_, d)| d).collect::<Vec<_>>(),
        }))
    }

    pub fn scan(self: &Arc<Self>, interface: Option<&str>) -> Result<Value, String> {
        if !self.state().scanning {
            let lan = lan::choose(&lan::networks()?, interface)?;
            self.start(lan, None)?;
        }
        self.snapshot()
    }

    /// Scans in the background, unless a scan is already running. With `watched`, only if `lan`
    /// turns out to be that network.
    fn start(self: &Arc<Self>, lan: Lan, watched: Option<Network>) -> Result<(), String> {
        {
            let mut state = self.state();
            if state.scanning {
                return Ok(());
            }
            state.scanning = true;
            state.progress = 0;
            state.error = None;
        }
        let devices = Arc::clone(self);
        let thread = std::thread::Builder::new().name("nettle-devices".into()).spawn(move || {
            let run = std::panic::AssertUnwindSafe(|| devices.run(&lan, watched.as_ref()));
            let result = std::panic::catch_unwind(run)
                .unwrap_or_else(|_| Err("The scan stopped unexpectedly. Try again.".into()));
            devices.finish(result);
        });
        if let Err(error) = thread {
            let error = format!("Cannot start the scan: {error}");
            self.finish(Err(error.clone()));
            return Err(error);
        }
        Ok(())
    }

    fn finish(&self, result: Result<(), String>) {
        // `tick` already planned the next look at a network that is not connected.
        if result.as_ref().err().is_none_or(|e| e != AWAY) {
            self.plan_next(true);
        }
        let mut state = self.state();
        state.scanning = false;
        state.progress = if result.is_ok() { 100 } else { 0 };
        state.error = result.err();
    }

    fn run(&self, lan: &Lan, watched: Option<&Network>) -> Result<(), String> {
        let mut network = Network::new(lan, lan::router_mac(lan)?);
        if let Some(watched) = watched {
            if network.id != watched.id {
                return Err(AWAY.into());
            }
        } else if network.router_mac.is_none() && network.router.is_some() {
            // The router did not answer. Do not lose the names and settings of its network.
            let last = last_network(&self.db())?;
            if let Some(last) = last.filter(|l| l.may_be(lan) && l.interface == lan.interface) {
                network = last;
            }
        }
        let (mut found, complete) = lan::scan(lan, |percent| self.state().progress = percent.min(95))?;
        device_mdns::enrich(lan.address, &mut found, &AtomicBool::new(false));
        // The computer may have moved to another network meanwhile.
        if !lan::networks()?.contains(lan) {
            return Err("The network changed during the scan. Try again.".into());
        }
        self.save(&network, &found, complete)?;
        if complete {
            Ok(())
        } else {
            Err("Some addresses could not be checked, so devices may be missing.".into())
        }
    }

    fn save(&self, network: &Network, found: &[DeviceObservation], complete: bool) -> Result<(), String> {
        let now = now_utc_secs();
        let db = self.db();
        db.commit_device_scan(&network.id, found, now, complete, false).map_err(text)?;
        let details = serde_json::to_string(network).map_err(text)?;
        db.set_meta(NETWORK_KEY, &details, now).map_err(text)?;
        db.select_device_network(&network.id).map_err(text)
    }

    pub fn rename(&self, device: &str, name: &str) -> Result<Value, String> {
        let name = name.trim();
        if name.chars().count() > 80 || name.chars().any(char::is_control) {
            return Err("Use a name of at most 80 printable characters.".into());
        }
        let db = self.db();
        let network = last_network(&db)?.ok_or(NOT_SCANNED)?;
        let records = db.device_records(&network.id).map_err(text)?;
        let found = find(&network, &records, device)?;
        let alias = Some(name).filter(|n| !n.is_empty());
        if !db.rename_device(&network.id, &found.key, alias).map_err(text)? {
            return Err("Only devices with a MAC address can be renamed.".into());
        }
        Ok(json!({
            "name": alias.or(found.name.as_deref()),
            "address": network.address(found),
            "mac": found.mac,
        }))
    }

    pub fn watch(&self, on: bool, every_minutes: Option<u32>) -> Result<Value, String> {
        if every_minutes.is_some_and(|m| !(5..=1440).contains(&m)) {
            return Err("The interval must be between 5 minutes and 24 hours.".into());
        }
        {
            let db = self.db();
            match last_network(&db)? {
                Some(network) => {
                    let saved = db.device_preferences(&network.id).map_err(text)?;
                    let minutes = every_minutes.unwrap_or(saved.interval_minutes);
                    db.set_device_preferences(&network.id, on, minutes).map_err(text)?;
                }
                None if on => return Err(NOT_SCANNED.into()),
                None => {}
            }
        }
        self.plan_next(false);
        {
            let mut state = self.state();
            state.error = state.error.take().filter(|e| e != AWAY);
        }
        self.snapshot()
    }

    /// Starts an automatic scan when one is due.
    pub fn tick(self: &Arc<Self>) {
        {
            let mut state = self.state();
            if state.scanning || state.next.is_none_or(|next| Instant::now() < next) {
                return;
            }
            state.next = Some(Instant::now() + RETRY);
        }
        let watched = last_network(&self.db()).ok().flatten();
        let Some(watched) = watched else { return };
        // The same router can be reached through another interface, such as Wi-Fi instead of a cable.
        let lan = lan::networks()
            .unwrap_or_default()
            .into_iter()
            .filter(|l| watched.may_be(l))
            .min_by_key(|l| l.interface != watched.interface);
        let result = match lan {
            Some(lan) => self.start(lan, Some(watched)),
            None => Err(AWAY.to_string()),
        };
        if let Err(error) = result {
            self.state().error = Some(error);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROUTER: &str = "28:6F:B9:00:00:01";
    const LAPTOP: &str = "28:6F:B9:00:00:02";

    fn seen(ip: &str, mac: &str, name: Option<&str>) -> DeviceObservation {
        DeviceObservation { ip: ip.into(), mac: Some(mac.into()), name: name.map(Into::into), online: true }
    }

    fn home() -> Network {
        let mut lan = lan::tests::lan("eth0", [192, 168, 1, 5], 24, 0, true);
        lan.gateway = Some(Ipv4Addr::new(192, 168, 1, 1));
        Network::new(&lan, Some(ROUTER.into()))
    }

    fn setup() -> (Arc<Mutex<Database>>, Arc<Devices>) {
        let db = Arc::new(Mutex::new(Database::open_in_memory().unwrap()));
        (Arc::clone(&db), Devices::new(db))
    }

    #[test]
    fn results_names_and_settings_survive_a_restart() {
        let (db, devices) = setup();
        let empty = devices.snapshot().unwrap();
        assert!(empty["network"].is_null() && empty["last_scan"].is_null());
        assert_eq!(empty["every_minutes"], 10);
        assert!(devices.watch(true, None).is_err());
        assert!(devices.rename(LAPTOP, "x").is_err());

        let found = [
            seen("192.168.1.20", LAPTOP, Some("laptop.local")),
            seen("192.168.1.1", ROUTER, None),
            seen("192.168.1.200", ROUTER, None),
        ];
        devices.save(&home(), &found, true).unwrap();
        assert_eq!(devices.rename("laptop", " Desk ").unwrap()["name"], "Desk");
        assert_eq!(devices.rename("192.168.1.1", "Router").unwrap()["mac"], ROUTER);
        assert!(devices.rename("desk", "a\nb").is_err());
        assert!(devices.watch(true, Some(4)).is_err());
        devices.watch(true, Some(30)).unwrap();

        let again = Devices::new(db);
        assert!(again.state().next.is_some());
        let shown = again.snapshot().unwrap();
        assert_eq!(shown["network"], json!({
            "id": format!("router {ROUTER}"), "interface": "eth0", "range": "192.168.1.0/24",
        }));
        assert_eq!((&shown["auto_scan"], &shown["every_minutes"]), (&json!(true), &json!(30)));
        let list = shown["devices"].as_array().unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!((&list[0]["address"], &list[0]["router"]), (&json!("192.168.1.1"), &json!(true)));
        assert_eq!((&list[1]["name"], &list[1]["online"]), (&json!("Desk"), &json!(true)));

        assert_eq!(again.rename("Desk", "").unwrap()["name"], "laptop.local");
        again.watch(false, None).unwrap();
        assert!(again.state().next.is_none());
    }

    #[test]
    fn a_name_that_fits_two_devices_is_refused() {
        let (_db, devices) = setup();
        let found = [seen("192.168.1.20", LAPTOP, Some("pc")), seen("192.168.1.21", ROUTER, Some("PC"))];
        devices.save(&home(), &found, true).unwrap();
        assert!(devices.rename("pc", "x").unwrap_err().contains(LAPTOP));
        assert!(devices.rename("28-6f-b9-00-00-02", "x").is_ok());
        assert!(devices.rename("tablet", "x").unwrap_err().contains("No device"));
    }

    #[test]
    fn another_network_with_the_same_range_is_not_the_watched_one() {
        let home = home();
        let mut cafe = lan::tests::lan("wlan0", [192, 168, 1, 77], 24, 0, true);
        assert!(!home.may_be(&cafe));
        cafe.gateway = home.router;
        assert!(home.may_be(&cafe));
        assert_ne!(Network::new(&cafe, Some(LAPTOP.into())).id, home.id);
        assert_ne!(Network::new(&cafe, None).id, home.id);
    }

    #[test]
    fn a_failed_scan_ends_and_waits_before_the_next() {
        let (_db, devices) = setup();
        devices.save(&home(), &[seen("192.168.1.1", ROUTER, None)], false).unwrap();
        devices.watch(true, None).unwrap();
        assert!(devices.state().next.unwrap() <= Instant::now(), "never scanned completely");
        devices.state().scanning = true;
        devices.finish(Err("failed".into()));
        assert!(devices.state().next.unwrap() > Instant::now() + Duration::from_secs(500));
        devices.finish(Err(AWAY.into()));
        let shown = devices.snapshot().unwrap();
        assert_eq!((&shown["scanning"], &shown["error"]), (&json!(false), &json!(AWAY)));
        assert!(devices.watch(false, None).unwrap()["error"].is_null());
    }
}
