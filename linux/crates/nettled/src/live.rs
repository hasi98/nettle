// SPDX-License-Identifier: GPL-3.0-or-later

//! What happens on the network right now: current flows, new connections, and totals since the
//! service started.

use std::cmp::Reverse;
use std::collections::hash_map::RandomState;
use std::collections::{HashMap, VecDeque};
use std::hash::BuildHasher;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use nettle_core::capture::Protocol;
use nettle_core::ports::lookup_port;
use nettle_core::storage::normalize_ip;
use nettle_core::usage_labels::LabelUsage;
use serde_json::{json, Value};

use crate::capture::{Apps, Flow};
use crate::who::Who;

const MAX_FLOWS: usize = 2000;
const MAX_FEED: usize = 1000;
/// A connection that was quiet for longer than this counts as new.
const QUIET_SECS: i64 = 300;
const PRUNE_SECS: i64 = 30;
/// Connections remembered to tell new ones from known ones. Takes about 4 MB when full.
const MAX_SEEN: usize = 100_000;
/// Entries in each list of totals. More go into `OTHER`.
const MAX_TOTALS: usize = 1000;
const OTHER: &str = "other";

/// Where traffic comes from on this computer.
struct Origin {
    app: Arc<str>,
    exe_path: Arc<str>,
    service: Arc<str>,
    user: Arc<str>,
}

#[derive(Clone)]
struct Host {
    domain: Option<Arc<str>>,
    country: Option<Arc<str>>,
}

struct Row {
    app: Arc<str>,
    exe_path: Arc<str>,
    pid: u32,
    user: Arc<str>,
    service: Arc<str>,
    proto: Protocol,
    incoming: bool,
    address: IpAddr,
    host: Host,
    port: u16,
}

impl Row {
    fn json(&self) -> Value {
        let proto = self.proto.as_str();
        json!({
            "app": &*self.app, "exe_path": &*self.exe_path, "pid": self.pid, "user": &*self.user,
            "service": &*self.service, "proto": proto, "incoming": self.incoming,
            "remote_addr": normalize_ip(self.address), "domain": self.host.domain.as_deref(),
            "country": self.host.country.as_deref(), "port": self.port,
            "service_name": lookup_port(proto, self.port).service,
        })
    }
}

#[derive(Default)]
struct Snapshot {
    ts: i64,
    down_bps: u64,
    up_bps: u64,
    truncated: bool,
    rows: Vec<(Row, u64, u64)>,
}

/// Which connections were seen in the last minutes, as hashes to keep it small. The hash is seeded
/// at random, so nobody can make their connection look like a known one.
#[derive(Default)]
struct Seen {
    hasher: RandomState,
    last: HashMap<u64, i64>,
    pruned: i64,
}

impl Seen {
    fn is_new(&mut self, origin: &Origin, flow: &Flow, now: i64) -> bool {
        let key = self.hasher.hash_one((
            &*origin.exe_path,
            &*origin.service,
            flow.address,
            flow.port,
            flow.incoming,
            flow.proto,
        ));
        self.last.insert(key, now).is_none_or(|before| now - before > QUIET_SECS)
    }

    fn prune(&mut self, now: i64) {
        if self.last.len() <= MAX_SEEN && (now - self.pruned).abs() < PRUNE_SECS {
            return;
        }
        self.pruned = now;
        self.last.retain(|_, at| now - *at <= QUIET_SECS);
        if self.last.len() > MAX_SEEN {
            // For example a port scan. Forget the half that was quiet the longest.
            let mut times: Vec<i64> = self.last.values().copied().collect();
            let half = times.len() / 2;
            let cut = *times.select_nth_unstable(half).1;
            self.last.retain(|_, at| *at > cut);
        }
    }
}

#[derive(Clone)]
struct Total {
    name: Arc<str>,
    down: u64,
    up: u64,
}

/// Totals only grow: an entry is never removed, and what does not fit is added to `OTHER`.
#[derive(Default)]
struct Totals(HashMap<Arc<str>, Total>);

impl Totals {
    fn add(&mut self, key: &Arc<str>, name: &Arc<str>, down: u64, up: u64) {
        let other: Arc<str>;
        let (key, name) = if self.0.contains_key(key) || self.0.len() < MAX_TOTALS {
            (key, name)
        } else {
            other = Arc::from(OTHER);
            (&other, &other)
        };
        let total =
            self.0.entry(Arc::clone(key)).or_insert_with(|| Total { name: Arc::clone(name), down: 0, up: 0 });
        total.down = total.down.saturating_add(down);
        total.up = total.up.saturating_add(up);
    }
}

/// Totals of one app or service since the service started.
pub(crate) struct Counter {
    /// Path of an app, or name of a service.
    pub key: String,
    pub name: String,
    pub down: u64,
    pub up: u64,
}

struct Entry {
    seq: u64,
    ts: i64,
    row: Row,
}

struct State {
    snapshot: Arc<Snapshot>,
    seen: Seen,
    feed: VecDeque<Entry>,
    /// Number of the newest connection. Counts from 1 each time the service starts.
    last: u64,
    apps: Totals,
    services: Totals,
    unsaved_services: Totals,
    unsaved_users: Totals,
}

pub struct Live {
    /// Separate from `state`, so reading container names never delays an answer.
    who: Mutex<Who>,
    state: Mutex<State>,
}

impl Default for Live {
    fn default() -> Self {
        Self::new()
    }
}

impl Live {
    pub fn new() -> Self {
        let state = State {
            snapshot: Arc::default(),
            seen: Seen::default(),
            feed: VecDeque::new(),
            last: 0,
            apps: Totals::default(),
            services: Totals::default(),
            unsaved_services: Totals::default(),
            unsaved_users: Totals::default(),
        };
        Self { who: Mutex::default(), state: Mutex::new(state) }
    }

    /// Takes in the traffic of the last `seconds`. `lookup` gives the domain and country of an address.
    pub fn update(
        &self,
        flows: &[Flow],
        seconds: f64,
        now: i64,
        apps: &Apps,
        lookup: &dyn Fn(IpAddr) -> (Option<String>, Option<String>),
    ) {
        let mut names: HashMap<u32, (Arc<str>, Arc<str>)> = HashMap::new();
        let mut services: HashMap<u64, Arc<str>> = HashMap::new();
        let mut users: HashMap<u32, Arc<str>> = HashMap::new();
        let mut who = self.who.lock().unwrap();
        let origins: Vec<Origin> = flows
            .iter()
            .map(|flow| {
                let (exe_path, app) = names.entry(flow.app).or_insert_with(|| {
                    let (path, name) = apps.get(flow.app);
                    (path.into(), name.into())
                });
                let service =
                    services.entry(flow.cgroup).or_insert_with(|| who.service_of(flow.cgroup, flow.pid).into());
                let user = users.entry(flow.uid).or_insert_with(|| who.user(flow.uid).into());
                Origin {
                    app: Arc::clone(app),
                    exe_path: Arc::clone(exe_path),
                    service: Arc::clone(service),
                    user: Arc::clone(user),
                }
            })
            .collect();
        drop(who);
        self.record(flows, &origins, seconds, now, lookup);
    }

    /// `origins` belong to the flows at the same index.
    fn record(
        &self,
        flows: &[Flow],
        origins: &[Origin],
        seconds: f64,
        now: i64,
        lookup: &dyn Fn(IpAddr) -> (Option<String>, Option<String>),
    ) {
        let speed = |bytes: u64| (bytes as f64 / seconds.max(0.001)) as u64;
        let mut hosts: HashMap<IpAddr, Host> = HashMap::new();
        let mut row = |index: usize| {
            let (flow, origin) = (&flows[index], &origins[index]);
            let host = hosts.entry(flow.address).or_insert_with(|| {
                let (domain, country) = lookup(flow.address);
                Host { domain: domain.map(Into::into), country: country.map(Into::into) }
            });
            Row {
                app: Arc::clone(&origin.app),
                exe_path: Arc::clone(&origin.exe_path),
                pid: flow.pid,
                user: Arc::clone(&origin.user),
                service: Arc::clone(&origin.service),
                proto: flow.proto,
                incoming: flow.incoming,
                address: flow.address,
                host: host.clone(),
                port: flow.port,
            }
        };

        let mut order: Vec<usize> = (0..flows.len()).collect();
        let rank = |index: &usize| {
            let flow = &flows[*index];
            (Reverse(flow.down.saturating_add(flow.up)), flow.address, flow.port, flow.pid)
        };
        let truncated = order.len() > MAX_FLOWS;
        if truncated {
            order.select_nth_unstable_by_key(MAX_FLOWS, rank);
            order.truncate(MAX_FLOWS);
        }
        order.sort_unstable_by_key(rank);
        let snapshot = Arc::new(Snapshot {
            ts: now,
            down_bps: speed(flows.iter().map(|f| f.down).sum()),
            up_bps: speed(flows.iter().map(|f| f.up).sum()),
            truncated,
            rows: order.into_iter().map(|i| (row(i), speed(flows[i].down), speed(flows[i].up))).collect(),
        });

        let mut guard = self.state.lock().unwrap();
        let state = &mut *guard;
        state.snapshot = snapshot;
        let mut new = Vec::new();
        for (index, (flow, origin)) in flows.iter().zip(origins).enumerate() {
            let Flow { down, up, .. } = *flow;
            state.apps.add(&origin.exe_path, &origin.app, down, up);
            state.services.add(&origin.service, &origin.service, down, up);
            state.unsaved_services.add(&origin.service, &origin.service, down, up);
            state.unsaved_users.add(&origin.user, &origin.user, down, up);
            // Port 0 is a later part of a split packet, not a connection.
            if flow.port != 0 && state.seen.is_new(origin, flow, now) {
                new.push(index);
            }
        }
        state.seen.prune(now);
        // Skipped ones still get a number, so clients can tell that they missed some.
        let skipped = new.len().saturating_sub(MAX_FEED);
        state.last += skipped as u64;
        for index in new.into_iter().skip(skipped) {
            state.last += 1;
            state.feed.push_back(Entry { seq: state.last, ts: now, row: row(index) });
        }
        let old = state.feed.len().saturating_sub(MAX_FEED);
        state.feed.drain(..old);
    }

    /// The `flows` answer.
    pub fn flows(&self) -> Value {
        let snapshot = Arc::clone(&self.state.lock().unwrap().snapshot);
        let rows = snapshot.rows.iter().map(|(row, down, up)| {
            let mut value = row.json();
            value["down_bps"] = json!(down);
            value["up_bps"] = json!(up);
            value
        });
        json!({
            "ts": snapshot.ts,
            "total_down_bps": snapshot.down_bps,
            "total_up_bps": snapshot.up_bps,
            "truncated": snapshot.truncated,
            "flows": rows.collect::<Vec<_>>(),
        })
    }

    /// The `feed` answer. Clients pass the `last` they got as the next `after`.
    ///
    /// An `after` above `last` is from before a restart of the service. Everything since the restart
    /// is new to that client, so it gets all of it, and continues from the lower `last`. A client
    /// that was away for longer has to look at `uptime_secs` in `status`, because the new numbers
    /// may already have passed its `after`. A hole in the numbers means connections were missed.
    pub fn feed(&self, after: Option<u64>) -> Value {
        let state = self.state.lock().unwrap();
        let after = after.map_or(state.last, |after| if after > state.last { 0 } else { after });
        let start = state.feed.partition_point(|entry| entry.seq <= after);
        let connections = state.feed.range(start..).map(|entry| {
            let mut value = entry.row.json();
            value["seq"] = json!(entry.seq);
            value["ts"] = json!(entry.ts);
            value
        });
        json!({ "last": state.last, "connections": connections.collect::<Vec<_>>() })
    }

    /// Traffic by service and by user since the last call.
    pub fn take_labels(&self) -> Vec<LabelUsage> {
        let (services, users) = {
            let mut state = self.state.lock().unwrap();
            (std::mem::take(&mut state.unsaved_services), std::mem::take(&mut state.unsaved_users))
        };
        let rows = |kind: &'static str, totals: Totals| {
            totals.0.into_iter().map(move |(label, total)| LabelUsage {
                kind,
                label: label.to_string(),
                bytes_down: total.down,
                bytes_up: total.up,
            })
        };
        rows("service", services).chain(rows("user", users)).collect()
    }

    pub(crate) fn app_totals(&self) -> Vec<Counter> {
        let totals = self.state.lock().unwrap().apps.0.clone();
        counters(totals)
    }

    pub(crate) fn service_totals(&self) -> Vec<Counter> {
        let totals = self.state.lock().unwrap().services.0.clone();
        counters(totals)
    }
}

fn counters(totals: HashMap<Arc<str>, Total>) -> Vec<Counter> {
    let mut counters: Vec<Counter> = totals
        .into_iter()
        .map(|(key, t)| Counter { key: key.to_string(), name: t.name.to_string(), down: t.down, up: t.up })
        .collect();
    counters.sort_by(|a, b| a.key.cmp(&b.key));
    counters
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn flow(address: &str, port: u16, down: u64) -> Flow {
        Flow {
            app: 0,
            pid: 7,
            uid: 0,
            cgroup: 0,
            address: address.parse().unwrap(),
            port,
            incoming: false,
            proto: Protocol::Tcp,
            down,
            up: 1,
        }
    }

    /// Records the flows as traffic of an app that runs as a service of the same name.
    pub(crate) fn record(live: &Live, app: &str, flows: &[Flow], now: i64) {
        let origin = || Origin {
            app: app.into(),
            exe_path: format!("/bin/{app}").into(),
            service: format!("{app}.service").into(),
            user: "root".into(),
        };
        let origins: Vec<Origin> = flows.iter().map(|_| origin()).collect();
        live.record(flows, &origins, 2.0, now, &|_| (Some("a.example".into()), None));
    }

    pub(crate) fn traffic(live: &Live, app: &str, down: u64) {
        record(live, app, &[flow("192.0.2.1", 443, down)], 1000);
    }

    fn feed_ports(answer: &Value) -> Vec<u64> {
        answer["connections"].as_array().unwrap().iter().map(|c| c["port"].as_u64().unwrap()).collect()
    }

    #[test]
    fn flows_are_speeds_with_the_busiest_first() {
        let live = Live::new();
        record(&live, "web", &[flow("192.0.2.1", 443, 100), flow("::ffff:192.0.2.2", 8, 5000)], 1000);
        let answer = live.flows();
        assert_eq!(answer["total_down_bps"], 2550);
        assert_eq!(answer["truncated"], false);
        assert_eq!(answer["flows"][0]["remote_addr"], "192.0.2.2");
        assert_eq!(answer["flows"][0]["down_bps"], 2500);
        let second = &answer["flows"][1];
        assert_eq!((&second["service_name"], &second["domain"]), (&json!("https"), &json!("a.example")));
        assert_eq!((&second["service"], &second["country"]), (&json!("web.service"), &Value::Null));

        let many: Vec<Flow> = (0..3000).map(|i| flow("192.0.2.1", 1, i)).collect();
        record(&live, "web", &many, 1001);
        let answer = live.flows();
        assert_eq!(answer["truncated"], true);
        assert_eq!(answer["flows"].as_array().unwrap().len(), MAX_FLOWS);
        assert_eq!(answer["flows"][0]["down_bps"], 1499);

        record(&live, "web", &[], 1002);
        assert_eq!(live.flows()["flows"], json!([]));
    }

    #[test]
    fn feed_shows_a_connection_again_after_a_quiet_time() {
        let live = Live::new();
        record(&live, "web", &[flow("192.0.2.1", 1, 1), flow("192.0.2.1", 1, 1), flow("192.0.2.1", 0, 1)], 1000);
        record(&live, "web", &[flow("192.0.2.1", 1, 1), flow("192.0.2.1", 2, 1)], 1200);
        assert_eq!(feed_ports(&live.feed(Some(0))), [1, 2]);
        assert_eq!(feed_ports(&live.feed(Some(1))), [2]);
        assert_eq!(feed_ports(&live.feed(None)), [0u64; 0]);
        record(&live, "web", &[flow("192.0.2.1", 1, 1)], 1200 + QUIET_SECS);
        assert_eq!(feed_ports(&live.feed(Some(2))), [0u64; 0]);
        record(&live, "web", &[flow("192.0.2.1", 1, 1)], 1201 + 2 * QUIET_SECS);
        assert_eq!(feed_ports(&live.feed(Some(2))), [1]);
    }

    #[test]
    fn feed_continues_after_a_restart() {
        let live = Live::new();
        assert_eq!(live.feed(Some(70)), json!({ "last": 0, "connections": [] }));
        record(&live, "web", &[flow("192.0.2.1", 1, 1), flow("192.0.2.1", 2, 1)], 1000);
        let answer = live.feed(Some(70));
        assert_eq!((feed_ports(&answer), &answer["last"]), (vec![1, 2], &json!(2)));
        assert_eq!(feed_ports(&live.feed(Some(2))), [0u64; 0]);
    }

    #[test]
    fn a_scan_does_not_fill_the_memory() {
        let live = Live::new();
        for round in 0..3u32 {
            let flows: Vec<Flow> = (0..50_000u32)
                .map(|i| Flow { address: IpAddr::from((round * 50_000 + i).to_be_bytes()), ..flow("::1", 22, 1) })
                .collect();
            record(&live, "sshd", &flows, 1000 + i64::from(round));
        }
        let answer = live.feed(Some(0));
        assert_eq!(answer["connections"].as_array().unwrap().len(), MAX_FEED);
        assert_eq!(answer["last"].as_u64().unwrap(), 150_000);
        assert!(live.state.lock().unwrap().seen.last.len() <= MAX_SEEN);
    }

    #[test]
    fn totals_never_go_down() {
        let live = Live::new();
        for i in 0..MAX_TOTALS + 50 {
            traffic(&live, &format!("app{i:05}"), 10);
        }
        traffic(&live, "app00000", 10);
        let totals = live.app_totals();
        assert_eq!(totals.len(), MAX_TOTALS + 1);
        assert_eq!((totals[0].key.as_str(), totals[0].down), ("/bin/app00000", 20));
        assert_eq!(totals.iter().find(|t| t.key == OTHER).unwrap().down, 500);
        assert_eq!(totals.iter().map(|t| t.down).sum::<u64>(), 10 * (MAX_TOTALS as u64 + 51));
    }

    #[test]
    fn labels_are_handed_over_once() {
        let live = Live::new();
        traffic(&live, "web", 10);
        traffic(&live, "mail", 5);
        let labels = live.take_labels();
        assert_eq!(labels.len(), 3);
        let root = LabelUsage { kind: "user", label: "root".into(), bytes_down: 15, bytes_up: 2 };
        assert!(labels.contains(&root));
        assert!(live.take_labels().is_empty());
        assert_eq!(live.service_totals().len(), 2);
    }
}
