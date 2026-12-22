// SPDX-License-Identifier: GPL-3.0-or-later

//! Ties capture, storage, name lookups, and the socket together.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::RecvTimeoutError;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nettle_core::app_id::AppIdentifier;
use nettle_core::batcher::EventBatcher;
use nettle_core::capture::{CaptureEvent, Direction};
use nettle_core::config::{ApiConfig, StorageConfig};
use nettle_core::dns::DnsMap;
use nettle_core::geoip::{default_geo_dir, GeoIpReader};
use nettle_core::rdns::{
    is_non_routable_ip, ReverseDnsWorker, NEGATIVE_RDNS_TTL_SECS, POSITIVE_RDNS_TTL_SECS,
};
use nettle_core::ring_buffer::{AppRate, LiveTick};
use nettle_core::storage::{local_tz_offset_secs, resolve_db_path, Database, FlushBatch, HostRecord};
use serde::Deserialize;

use crate::api;
use crate::capture::{self, Apps, Message};
use crate::enforce::Enforcer;
use crate::now_utc_secs;
use crate::rules::Rules;

/// How soon to look again for a reverse DNS answer that is still on its way.
const PENDING_NAME_TTL_SECS: i64 = 10;
/// How often to end timed blocks and notice programs that were replaced on disk.
const RULE_INTERVAL: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Settings {
    /// Look up names for addresses that no DNS answer explained. Asks your DNS server.
    pub reverse_dns: bool,
    /// Also record traffic between programs on this computer.
    pub include_loopback: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self { reverse_dns: true, include_loopback: false }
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
}

impl Recorder {
    fn record(&mut self, events: &[CaptureEvent], seconds: f64, lost: u64) -> LiveTick {
        let tz = local_tz_offset_secs();
        let mut rates: HashMap<String, AppRate> = HashMap::new();
        for event in events {
            let domain = event
                .remote_addr
                .and_then(|ip| self.dns.lookup(ip, event.timestamp))
                .map(|entry| (entry.domain.as_str(), "dns-query"));
            let (exe_path, name) = self.batcher.record_with_dns(event, tz, domain);
            let rate = rates.entry(exe_path.clone()).or_insert(AppRate { exe_path, name, down_bps: 0, up_bps: 0 });
            match event.direction {
                Direction::Download => rate.down_bps += event.bytes,
                Direction::Upload => rate.up_bps += event.bytes,
            }
        }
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
            ts: now_utc_secs(),
            total_down_bps: apps.iter().map(|a| a.down_bps).sum(),
            total_up_bps: apps.iter().map(|a| a.up_bps).sum(),
            dropped_events: lost,
            apps,
        }
    }

    fn flush(&mut self) -> Result<(), String> {
        for _ in 0..2 {
            let batch = self.unsaved.take().unwrap_or_else(|| self.batcher.take_batch());
            if let Err(error) = self.db.flush_batch(&batch, self.config.max_connections_per_app_per_day) {
                self.unsaved = Some(batch);
                return Err(error.to_string());
            }
        }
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

    fn maintain(&mut self, now: i64) {
        self.dns.prune_expired(now);
        if let Err(error) = self.db.run_maintenance(now, local_tz_offset_secs(), &self.config.retention) {
            tracing::warn!(%error, "Database maintenance failed");
        }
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
    let mut recorder = Recorder {
        batcher: EventBatcher::new(AppIdentifier::with_inspector(Box::new(apps.clone()))),
        unsaved: None,
        dns: DnsMap::new(),
        rdns: settings.reverse_dns.then(ReverseDnsWorker::new),
        geoip: GeoIpReader::open_dir(&default_geo_dir()),
        db,
        config,
    };
    recorder.maintain(now_utc_secs());

    // Rules are ready before monitoring starts, so a blocked app gets no head start.
    let enforcer = Arc::new(Enforcer::default());
    let limits_path = nettle_core::paths::data_dir().join("speed-limits.json");
    let rules = Rules::load(&db_path, limits_path, Arc::clone(&enforcer))?;

    let capture = capture::start(Arc::clone(&stop), apps, Arc::clone(&enforcer), settings.include_loopback)?;
    tracing::info!(existing_sockets = capture.existing_sockets, "Monitoring started");

    let state = Arc::new(api::State {
        live: Mutex::new(LiveTick {
            ts: now_utc_secs(),
            total_down_bps: 0,
            total_up_bps: 0,
            dropped_events: 0,
            apps: Vec::new(),
        }),
        started_at: now_utc_secs(),
        db_path,
        settings,
        rules,
    });
    api::serve(listener, Arc::clone(&state)).map_err(|e| format!("Cannot start the socket thread: {e}"))?;

    let flush_every = Duration::from_secs(recorder.config.flush_interval_secs);
    let maintain_every = Duration::from_secs(recorder.config.maintenance_interval_secs);
    let (mut last_flush, mut last_maintenance, mut last_rules) = (Instant::now(), Instant::now(), Instant::now());
    loop {
        match capture.messages.recv_timeout(Duration::from_secs(1)) {
            Ok(Message::Dns(answer)) => {
                recorder.dns.record_answer(&answer);
            }
            Ok(Message::Traffic { events, seconds, lost }) => {
                *state.live.lock().unwrap() = recorder.record(&events, seconds, lost);
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
        if last_rules.elapsed() >= RULE_INTERVAL {
            last_rules = Instant::now();
            if let Err(error) = state.rules.expire() {
                tracing::error!(%error, "Could not update rules");
            }
        }
        if last_flush.elapsed() >= flush_every {
            last_flush = Instant::now();
            if let Err(error) = recorder.flush().and_then(|()| recorder.enrich(now_utc_secs())) {
                tracing::warn!(%error, "Could not save traffic; will retry");
            }
        }
        if last_maintenance.elapsed() >= maintain_every {
            last_maintenance = Instant::now();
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
