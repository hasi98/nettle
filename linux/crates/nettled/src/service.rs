// SPDX-License-Identifier: GPL-3.0-or-later

//! Ties capture, storage, name lookups, and the socket together.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr, TcpListener};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::RecvTimeoutError;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nettle_core::app_id::AppIdentifier;
use nettle_core::batcher::EventBatcher;
use nettle_core::capture::Direction;
use nettle_core::config::{ApiConfig, StorageConfig};
use nettle_core::dns::DnsMap;
use nettle_core::geoip::{default_geo_dir, download_dbip_databases, needs_download, GeoIpReader};
use nettle_core::rdns::{
    is_non_routable_ip, ReverseDnsWorker, NEGATIVE_RDNS_TTL_SECS, POSITIVE_RDNS_TTL_SECS,
};
use nettle_core::ring_buffer::{AppRate, LiveTick};
use nettle_core::storage::{local_tz_offset_secs, resolve_db_path, Database, FlushBatch, HostRecord};
use nettle_core::usage_labels::LabelUsage;
use serde::Deserialize;

use crate::api;
use crate::capture::{self, Apps, Flow, Message, Parts};
use crate::devices::Devices;
use crate::enforce::Enforcer;
use crate::history::Unsaved;
use crate::live::Live;
use crate::lock::Lock;
use crate::lock_file::LockFile;
use crate::now_utc_secs;
use crate::protection::Protection;
use crate::recent::Recent;
use crate::rules::Rules;
use crate::shield::{self, Shield};
use crate::sites::{Sites, ThisComputer};
use crate::who::Who;
use crate::{alerts, metrics};

/// How soon to look again for a reverse DNS answer that is still on its way.
const PENDING_NAME_TTL_SECS: i64 = 10;
/// How often to end timed blocks and notice programs that were replaced on disk.
const RULE_INTERVAL: Duration = Duration::from_secs(2);
const AUTOMATIC_INTERVAL: Duration = Duration::from_secs(5);
const ALERT_INTERVAL: Duration = Duration::from_secs(30);
/// How soon to try again when the country data could not be downloaded.
const DOWNLOAD_RETRY: Duration = Duration::from_secs(6 * 3600);

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Settings {
    /// Look up names for addresses that no DNS answer explained. Asks your DNS server.
    pub reverse_dns: bool,
    /// Also record traffic between programs on this computer.
    pub include_loopback: bool,
    /// Get the free DB-IP country and network lists once a month.
    pub geoip_auto_download: bool,
    /// Answer `GET /metrics` for Prometheus on this address, without a login.
    pub metrics_listen: Option<SocketAddr>,
}

impl Default for Settings {
    fn default() -> Self {
        Self { reverse_dns: true, include_loopback: false, geoip_auto_download: true, metrics_listen: None }
    }
}

impl Settings {
    /// A broken file is an error, so a privacy choice is never silently ignored.
    pub fn load(path: &Path) -> Result<Self, String> {
        match std::fs::read_to_string(path) {
            Ok(text) => {
                serde_json::from_str(&text).map_err(|e| format!("Invalid settings in {}: {e}", path.display()))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(format!("Cannot read {}: {e}", path.display())),
        }
    }
}

struct Recorder {
    batcher: EventBatcher,
    /// A batch that could not be saved yet. New traffic collects in `batcher` meanwhile.
    unsaved: Option<FlushBatch>,
    dns: DnsMap,
    rdns: Option<ReverseDnsWorker>,
    geoip: GeoIpReader,
    db: Database,
    config: StorageConfig,
    apps: Apps,
    live: Arc<Live>,
    unsaved_usage: Arc<Mutex<Unsaved>>,
    /// Traffic by service and user that could not be saved yet.
    labels: Vec<LabelUsage>,
}

impl Recorder {
    fn record(&mut self, flows: &[Flow], now: i64, seconds: f64, lost: u64) -> LiveTick {
        let tz = local_tz_offset_secs();
        let mut rates: HashMap<String, AppRate> = HashMap::new();
        let mut internet: HashMap<String, u64> = HashMap::new();
        for event in flows.iter().flat_map(|flow| flow.events(now)) {
            let domain = event
                .remote_addr
                .and_then(|ip| self.dns.lookup(ip, event.timestamp))
                .map(|entry| (entry.domain.as_str(), "dns-query"));
            let (exe_path, name) = self.batcher.record_with_dns(&event, tz, domain);
            if event.remote_addr.is_some_and(|ip| !is_non_routable_ip(ip.to_canonical())) {
                *internet.entry(exe_path.clone()).or_default() += event.bytes;
            }
            let rate = rates.entry(exe_path.clone()).or_insert(AppRate { exe_path, name, down_bps: 0, up_bps: 0 });
            match event.direction {
                Direction::Download => rate.down_bps += event.bytes,
                Direction::Upload => rate.up_bps += event.bytes,
            }
        }
        {
            let mut unsaved = self.unsaved_usage.lock().unwrap_or_else(|e| e.into_inner());
            for app in rates.values() {
                unsaved.add(&app.exe_path, &app.name, now, app.down_bps, app.up_bps);
            }
            for (exe_path, bytes) in &internet {
                unsaved.internet.add(exe_path, *bytes);
            }
        }
        let (dns, rdns, geoip) = (&self.dns, &self.rdns, &self.geoip);
        self.live.update(flows, seconds, now, &self.apps, &|ip| {
            let asked = dns.peek(ip, now).map(|entry| entry.domain.clone());
            let name = asked.or_else(|| rdns.as_ref()?.lookup_cached(ip, now)?);
            (name, geoip.lookup(ip).country_code)
        });
        let per_second = |bytes: u64| (bytes as f64 / seconds.max(0.001)) as u64;
        let mut apps: Vec<AppRate> = rates.into_values().collect();
        for app in &mut apps {
            app.down_bps = per_second(app.down_bps);
            app.up_bps = per_second(app.up_bps);
        }
        apps.sort_by(|a, b| {
            (b.down_bps + b.up_bps).cmp(&(a.down_bps + a.up_bps)).then_with(|| a.exe_path.cmp(&b.exe_path))
        });
        LiveTick {
            ts: now,
            total_down_bps: apps.iter().map(|a| a.down_bps).sum(),
            total_up_bps: apps.iter().map(|a| a.up_bps).sum(),
            dropped_events: lost,
            apps,
        }
    }

    /// The name that the program asked for, and the country, of an address.
    fn describe(&self, ip: IpAddr, now: i64) -> (Option<String>, Option<String>) {
        (self.dns.peek(ip, now).map(|entry| entry.domain.clone()), self.geoip.lookup(ip).country_code)
    }

    fn flush(&mut self) -> Result<(), String> {
        for _ in 0..2 {
            let batch = self.unsaved.take().unwrap_or_else(|| self.batcher.take_batch());
            let mut unsaved = self.unsaved_usage.lock().unwrap_or_else(|e| e.into_inner());
            if let Err(error) = self.db.flush_batch(&batch, self.config.max_connections_per_app_per_day) {
                self.unsaved = Some(batch);
                return Err(error.to_string());
            }
            unsaved.saved(&batch);
        }
        for new in self.live.take_labels() {
            match self.labels.iter_mut().find(|l| l.kind == new.kind && l.label == new.label) {
                Some(waiting) => {
                    waiting.bytes_down += new.bytes_down;
                    waiting.bytes_up += new.bytes_up;
                }
                None => self.labels.push(new),
            }
        }
        self.db.add_labels(now_utc_secs(), &self.labels).map_err(|e| e.to_string())?;
        self.labels.clear();
        Ok(())
    }

    /// Adds names and countries to recently used addresses.
    fn enrich(&mut self, now: i64) -> Result<(), String> {
        let addresses =
            self.db.read_ips_needing_enrichment(now - 86_400, now, 200).map_err(|e| e.to_string())?;
        let mut records = Vec::new();
        for address in addresses {
            let Ok(ip) = address.parse::<IpAddr>() else { continue };
            let (mut domain, mut source, mut ttl) = (None, None, NEGATIVE_RDNS_TTL_SECS);
            if let Some(entry) = self.dns.lookup(ip, now) {
                (domain, source, ttl) = (Some(entry.domain.clone()), Some("dns-query"), POSITIVE_RDNS_TTL_SECS);
            } else if let Some(rdns) = self.rdns.as_ref().filter(|_| !is_non_routable_ip(ip)) {
                match rdns.lookup_cached(ip, now) {
                    Some(Some(host)) => {
                        (domain, source, ttl) = (Some(host), Some("reverse-dns"), POSITIVE_RDNS_TTL_SECS);
                    }
                    Some(None) => {}
                    None => {
                        rdns.enqueue(ip, now);
                        ttl = PENDING_NAME_TTL_SECS;
                    }
                }
            }
            let geo = self.geoip.lookup(ip);
            records.push(HostRecord {
                ip: address,
                domain,
                domain_source: source.map(str::to_string),
                country_code: geo.country_code,
                asn: geo.asn,
                asn_org: geo.asn_org,
                resolved_at: now,
                expires_at: now + ttl,
            });
        }
        self.db.upsert_hosts(&records).map_err(|e| e.to_string())
    }

    /// Uses newly downloaded country data, also for addresses seen before it.
    fn reload_geoip(&mut self) {
        self.geoip.reload(&default_geo_dir());
        let again = "UPDATE hosts SET expires_at = 0 WHERE country_code IS NULL AND expires_at > 0";
        if let Err(error) = self.db.connection().execute_batch(again) {
            tracing::warn!(%error, "Could not add countries to known addresses");
        }
    }

    fn maintain(&mut self, now: i64) {
        self.dns.prune_expired(now);
        if let Err(error) = self.db.run_maintenance(now, local_tz_offset_secs(), &self.config.retention) {
            tracing::warn!(%error, "Database maintenance failed");
        }
        if let Err(error) = self.db.prune_labels(now - self.config.retention.usage_1h_days * 86_400) {
            tracing::warn!(%error, "Database maintenance failed");
        }
    }
}

/// Downloads the country data when it is due. Sets `ready` when there is something new.
fn keep_geoip_fresh(stop: &AtomicBool, ready: &AtomicBool) {
    let mut last_try: Option<Instant> = None;
    while !stop.load(Ordering::SeqCst) {
        let due = last_try.is_none_or(|at| at.elapsed() >= DOWNLOAD_RETRY);
        if due && needs_download(&default_geo_dir(), now_utc_secs()) {
            last_try = Some(Instant::now());
            match download_dbip_databases(&default_geo_dir(), now_utc_secs()) {
                Ok(()) => {
                    tracing::info!("Country data updated (IP Geolocation by DB-IP)");
                    ready.store(true, Ordering::SeqCst);
                }
                Err(error) => tracing::warn!(%error, "Could not download country data; will retry"),
            }
        }
        std::thread::sleep(Duration::from_secs(2));
    }
}

/// Runs until `stop` is set.
pub fn run(stop: Arc<AtomicBool>) -> Result<(), String> {
    if let Some(problem) = crate::check::run().iter().find(|c| !c.ok) {
        return Err(format!("{}: {}. Run `nettled check` for details.", problem.name, problem.detail));
    }
    // Traffic history is private: everything created from here on is readable by root only.
    // SAFETY: umask has no preconditions.
    unsafe { libc::umask(0o077) };

    let settings = Settings::load(&nettle_core::paths::config_path())?;
    let socket_path = ApiConfig::default().socket_path;
    // Before opening the database, so a second copy stops without touching anything.
    let listener = api::listen(&socket_path)?;

    let config = StorageConfig::default();
    let db_path = resolve_db_path(&config);
    let db = Database::open(&db_path).map_err(|e| format!("Cannot open {}: {e}", db_path.display()))?;
    let apps = Apps::default();
    db.prepare_labels().map_err(|e| e.to_string())?;
    let live = Arc::new(Live::new());
    let unsaved_usage = Arc::new(Mutex::new(Unsaved::default()));
    let mut recorder = Recorder {
        batcher: EventBatcher::new(AppIdentifier::with_inspector(Box::new(apps.clone()))),
        unsaved: None,
        dns: DnsMap::new(),
        rdns: settings.reverse_dns.then(ReverseDnsWorker::new),
        geoip: GeoIpReader::open_dir(&default_geo_dir()),
        db,
        config,
        apps: apps.clone(),
        live: Arc::clone(&live),
        unsaved_usage: Arc::clone(&unsaved_usage),
        labels: Vec::new(),
    };
    recorder.maintain(now_utc_secs());

    // Rules are ready before monitoring starts, so a blocked app gets no head start.
    let enforcer = Arc::new(Enforcer::default());
    let limits_path = nettle_core::paths::data_dir().join("speed-limits.json");
    let automatic_path = nettle_core::paths::data_dir().join("auto-rules.json");
    let shield = Arc::new(Shield::default());
    let protection = Protection::load(
        &nettle_core::paths::data_dir(), default_geo_dir(), settings.geoip_auto_download, Arc::clone(&shield),
    );
    let sites = Arc::new(Sites::load(&nettle_core::paths::data_dir(), Arc::new(ThisComputer), shield::dns_servers));
    let rules = Rules::load(
        &db_path, limits_path, automatic_path, Arc::clone(&enforcer), Arc::clone(&unsaved_usage), protection,
        Arc::clone(&sites),
    )?;

    let metrics_listener = match settings.metrics_listen {
        Some(address) => Some(TcpListener::bind(address).map_err(|e| format!("Cannot answer metrics on {address}: {e}"))?),
        None => None,
    };
    let geoip_ready = Arc::new(AtomicBool::new(false));
    if settings.geoip_auto_download {
        let (stop, ready) = (Arc::clone(&stop), Arc::clone(&geoip_ready));
        std::thread::Builder::new()
            .name("nettle-geoip".into())
            .spawn(move || keep_geoip_fresh(&stop, &ready))
            .map_err(|e| e.to_string())?;
    }
    let shared_db = Database::open(&db_path).map_err(|e| format!("Cannot open {}: {e}", db_path.display()))?;
    let shared_db = Arc::new(Mutex::new(shared_db));

    let parts = Parts { apps, enforcer, shield, sites: Arc::clone(&sites) };
    let capture = capture::start(Arc::clone(&stop), parts, settings.include_loopback)?;
    for (name, work) in [
        ("nettle-sites", (|sites, stop| sites.forwarder.watch(stop)) as fn(&Sites, &AtomicBool)),
        ("nettle-lists", |sites, stop| sites.keep_lists(stop)),
    ] {
        let (sites, stop) = (Arc::clone(&sites), Arc::clone(&stop));
        std::thread::Builder::new().name(name.into()).spawn(move || work(&sites, &stop)).map_err(|e| e.to_string())?;
    }
    tracing::info!(existing_sockets = capture.existing_sockets, "Monitoring started");

    let state = Arc::new(api::State {
        recent: Mutex::new(Recent::new(LiveTick {
            ts: now_utc_secs(),
            total_down_bps: 0,
            total_up_bps: 0,
            dropped_events: 0,
            apps: Vec::new(),
        })),
        live,
        unsaved_usage,
        devices: Devices::new(Arc::clone(&shared_db)),
        db: shared_db,
        who: Mutex::new(Who::default()),
        geoip_date: Mutex::new(recorder.geoip.status().country_db_date),
        started_at: now_utc_secs(),
        db_path,
        settings,
        rules,
        lock: Lock::new(Box::new(LockFile::new(nettle_core::paths::data_dir().join("lock.json")))),
    });
    api::serve(listener, Arc::clone(&state)).map_err(|e| format!("Cannot start the socket thread: {e}"))?;

    if let Some(listener) = metrics_listener {
        let state = Arc::clone(&state);
        metrics::serve(listener, move || api::metrics_text(&state)).map_err(|e| format!("Cannot answer metrics: {e}"))?;
    }

    let flush_every = Duration::from_secs(recorder.config.flush_interval_secs);
    let maintain_every = Duration::from_secs(recorder.config.maintenance_interval_secs);
    let started = Instant::now();
    let (mut last_flush, mut last_maintenance, mut last_alerts) = (started, started, started);
    let (mut last_rules, mut last_automatic) = (started, started);
    loop {
        match capture.messages.recv_timeout(Duration::from_secs(1)) {
            Ok(Message::Dns(answer)) => {
                recorder.dns.record_answer(&answer);
            }
            Ok(Message::Traffic { flows, now, seconds, lost }) => {
                let tick = recorder.record(&flows, now, seconds, lost);
                state.recent.lock().unwrap().push(tick);
            }
            Ok(Message::Refused(refused)) => {
                let (host, country) = recorder.describe(refused.address, now_utc_secs());
                state.rules.protection.refused(refused, host, country);
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
        if last_rules.elapsed() >= RULE_INTERVAL {
            last_rules = Instant::now();
            if let Err(error) = state.rules.expire() {
                tracing::error!(%error, "Could not update rules");
            }
            state.rules.protection.tick();
            state.devices.tick();
        }
        if last_automatic.elapsed() >= AUTOMATIC_INTERVAL {
            last_automatic = Instant::now();
            state.rules.evaluate();
        }
        if last_flush.elapsed() >= flush_every {
            last_flush = Instant::now();
            if let Err(error) = recorder.flush().and_then(|()| recorder.enrich(now_utc_secs())) {
                tracing::warn!(%error, "Could not save traffic; will retry");
            }
        }
        if geoip_ready.swap(false, Ordering::SeqCst) {
            recorder.reload_geoip();
            *state.geoip_date.lock().unwrap() = recorder.geoip.status().country_db_date;
            // Traffic is recorded meanwhile.
            let state = Arc::clone(&state);
            std::thread::spawn(move || state.rules.protection.reload_countries());
        }
        if last_alerts.elapsed() >= ALERT_INTERVAL {
            last_alerts = Instant::now();
            if let Err(error) = alerts::evaluate(&mut recorder.db, now_utc_secs(), local_tz_offset_secs()) {
                tracing::warn!(%error, "Could not check for alerts");
            }
        }
        if last_maintenance.elapsed() >= maintain_every {
            last_maintenance = Instant::now();
            // Totals per hour are made from what is saved.
            if let Err(error) = recorder.flush() {
                tracing::warn!(%error, "Could not save traffic; will retry");
            }
            recorder.maintain(now_utc_secs());
        }
    }

    let _ = capture.thread.join();
    let _ = std::fs::remove_file(&socket_path);
    recorder.flush().map_err(|e| format!("Could not save the last traffic: {e}"))?;
    if stop.load(Ordering::SeqCst) {
        tracing::info!("Stopped");
        Ok(())
    } else {
        Err("Monitoring stopped unexpectedly".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_reject_typos_instead_of_ignoring_them() {
        let path = std::env::temp_dir().join(format!("nettle-settings-{}", std::process::id()));
        assert!(Settings::load(&path).unwrap().reverse_dns);
        std::fs::write(&path, r#"{"reverse_dns": false}"#).unwrap();
        assert!(!Settings::load(&path).unwrap().reverse_dns);
        std::fs::write(&path, r#"{"reverse_dsn": false}"#).unwrap();
        assert!(Settings::load(&path).is_err());
        std::fs::remove_file(&path).unwrap();
    }
}
