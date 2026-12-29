// SPDX-License-Identifier: GPL-3.0-or-later
//! Optional per-flow shaper. Unknown, pre-existing and unsupported flows pass through.
#![cfg(windows)]

use crate::divert::{default_directory, Address, Divert, Handle};
use crate::speed_primitives::{delay, packet_tuple, FlowTuple};
use nettle_core::app_id::{ProcessInspector, ProcessProbe, WindowsProcessInspector};
use nettle_core::storage::is_local_ip;
use nettle_rules::{Owner, Rate};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// Local ports that are shaped at the same time. Each direction of one has a handle and a thread,
/// and the driver shows every packet of this PC to every handle of its direction, which takes a
/// fraction of a microsecond each. More would slow down the programs that should be fast.
const MAX_ENDPOINTS: usize = 512;
/// Connections that are shaped at the same time. One more only costs an entry in a table.
const MAX_FLOWS: usize = 16 * 1024;
const EVENTS: usize = 8 * 1024;
const MAX_DELAY: Duration = Duration::from_millis(250);
const BURST: Duration = Duration::from_millis(50);
const MIN_RATE: u64 = 64 * 1024;
/// Confirmations and the like. They do not wait for the limit of Low programs, or a busy upload
/// would stop their downloads.
const SMALL: usize = 128;
/// The longest sleep, so that a stop releases the traffic quickly.
const NAP: Duration = Duration::from_millis(20);

/// What all Low programs may use together. None is no limit.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LowRates {
    pub download: Option<u64>,
    pub upload: Option<u64>,
}

/// Programs with the same owner of a direction share one budget for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EngineRule {
    pub exe_path: String,
    pub upload: Option<Rate>,
    pub download: Option<Rate>,
    /// For a program with Low priority, the same in all of them. Inside this its own limit holds.
    pub low: Option<LowRates>,
}

/// Whether a running engine only needs other speeds to go from one to the other.
pub fn differ_only_in_speed(a: &[EngineRule], b: &[EngineRule]) -> bool {
    let shape = |r: &EngineRule| {
        let owner = |rate: &Option<Rate>| rate.map(|r| r.owner);
        (r.exe_path.to_lowercase(), owner(&r.upload), owner(&r.download), r.low.is_some())
    };
    a.iter().map(shape).eq(b.iter().map(shape))
}

struct Budget {
    /// None lets everything pass.
    rate: Option<u64>,
    due: Instant,
    small_due: Instant,
}
type SharedBudget = Arc<Mutex<Budget>>;

/// The budgets that a packet of one direction must fit in.
#[derive(Clone, Default)]
struct Pace {
    own: Option<SharedBudget>,
    low: Option<SharedBudget>,
}

impl Pace {
    fn is_free(&self) -> bool {
        self.own.is_none() && self.low.is_none()
    }

    /// When a packet may go on. None if it would wait too long. Then no budget is charged.
    fn reserve(&self, now: Instant, bytes: usize) -> Option<Instant> {
        // Always in this order, so that two packets never wait for each other.
        let mut own = self.own.as_ref().map(hold);
        let mut low = self.low.as_ref().map(hold);
        let own_due = match own.as_deref() {
            Some(Budget { rate: Some(rate), due, .. }) => {
                Some(delay(*due, now, bytes as u64, *rate, BURST, MAX_DELAY)?)
            }
            _ => None,
        };
        let mut low_due = None;
        if let Some(Budget { rate: Some(rate), due, small_due }) = low.as_deref_mut() {
            if bytes > SMALL {
                low_due = Some(delay(*due, now, bytes as u64, *rate, BURST, MAX_DELAY)?);
            } else if *small_due <= now {
                // At most half of the speed, or they could stop everything else.
                let next = delay(*small_due, now, bytes as u64, *rate / 2, BURST, MAX_DELAY);
                *small_due = next.unwrap_or(*small_due);
                // This packet passes immediately. Charge it even when the queue is full,
                // or bulk traffic can consume the entire rate on top of confirmations.
                *due = delay(*due, now, bytes as u64, *rate, BURST, Duration::MAX).unwrap_or(*due);
            }
        }
        if let (Some(budget), Some(due)) = (own.as_deref_mut(), own_due) {
            budget.due = due;
        }
        if let (Some(budget), Some(due)) = (low.as_deref_mut(), low_due) {
            budget.due = due;
        }
        Some(own_due.max(low_due).unwrap_or(now))
    }
}

#[derive(Clone, Default)]
struct RuleBudgets {
    upload: Pace,
    download: Pace,
}

impl RuleBudgets {
    fn pace(&self, outbound: bool) -> &Pace {
        if outbound { &self.upload } else { &self.download }
    }

    /// For a connection to this address. Low priority is about the internet, so it leaves local
    /// traffic alone. None if nothing limits it.
    fn towards(mut self, remote: IpAddr) -> Option<Self> {
        if is_local_ip(remote) {
            (self.upload.low, self.download.low) = (None, None);
        }
        (!self.upload.is_free() || !self.download.is_free()).then_some(self)
    }
}

/// All budgets, and which programs use them.
#[derive(Default)]
struct Budgets {
    by_path: HashMap<String, RuleBudgets>,
    /// By owner and whether it is the upload.
    own: HashMap<(Owner, bool), SharedBudget>,
    /// Upload and download.
    low: Option<[SharedBudget; 2]>,
}

fn hold<T>(mutex: &Arc<Mutex<T>>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

// FLOW events carry a PID, not an executable path. Resolve each new process
// once and verify its creation time before reusing the classification.
fn resolve_budgets(
    inspector: &WindowsProcessInspector,
    pid: u32,
    by_path: &HashMap<String, RuleBudgets>,
    cache: &mut HashMap<u32, (u64, Option<RuleBudgets>)>,
) -> Option<(u64, RuleBudgets)> {
    if let Some((created, budgets)) = cache.get(&pid) {
        if inspector.same_process(pid, *created) {
            return budgets.clone().map(|b| (*created, b));
        }
    }
    cache.remove(&pid);
    let ProcessProbe::Alive {
        exe_path,
        start_time: Some(created),
        ..
    } = inspector.probe(pid)
    else {
        return None;
    };
    if !inspector.same_process(pid, created) {
        return None;
    }
    let budgets = by_path.get(&exe_path.to_lowercase()).cloned();
    if cache.len() >= 4096 {
        cache.clear();
    }
    cache.insert(pid, (created, budgets.clone()));
    budgets.map(|b| (created, b))
}

fn check_rates(rules: &[EngineRule]) -> Result<(), String> {
    let mut seen: HashMap<(Owner, bool), u64> = HashMap::new();
    let mut low = None;
    for rule in rules {
        for (rate, upload) in [(rule.upload, true), (rule.download, false)] {
            let Some(Rate { bps, owner }) = rate else { continue };
            if bps < MIN_RATE {
                return Err("Speed limits must be at least 64 KiB/s".into());
            }
            if *seen.entry((owner, upload)).or_insert(bps) != bps {
                return Err("Programs that share a limit must have the same speed.".into());
            }
        }
        if let Some(rates) = rule.low {
            if [rates.upload, rates.download].into_iter().flatten().any(|bps| bps < MIN_RATE)
                || *low.get_or_insert(rates) != rates
            {
                return Err("The speed of the programs with Low priority is not valid.".into());
            }
        }
    }
    Ok(())
}

fn build_budgets(rules: &[EngineRule]) -> Result<Budgets, String> {
    check_rates(rules)?;
    let mut budgets = Budgets::default();
    for rule in rules {
        if let Some(LowRates { upload, download }) = rule.low {
            budgets.low.get_or_insert_with(|| [upload, download].map(make_budget));
        }
        let mut pace = |rate: Option<Rate>, upload: bool| Pace {
            own: rate.map(|r| {
                let budget = budgets.own.entry((r.owner, upload));
                Arc::clone(budget.or_insert_with(|| make_budget(Some(r.bps))))
            }),
            low: budgets.low.as_ref().filter(|_| rule.low.is_some()).map(|low| Arc::clone(&low[usize::from(!upload)])),
        };
        let both = RuleBudgets { upload: pace(rule.upload, true), download: pace(rule.download, false) };
        if budgets.by_path.insert(rule.exe_path.to_lowercase(), both).is_some() {
            return Err("Duplicate application speed limit.".into());
        }
    }
    Ok(budgets)
}

impl Budgets {
    /// Packets that wait already keep their turn, so a change works fully after `MAX_DELAY`.
    fn set_rates(&self, rules: &[EngineRule]) -> Result<(), String> {
        check_rates(rules)?;
        for rule in rules {
            for (rate, upload) in [(rule.upload, true), (rule.download, false)] {
                if let Some((rate, budget)) = rate.and_then(|r| Some((r, self.own.get(&(r.owner, upload))?))) {
                    hold(budget).rate = Some(rate.bps);
                }
            }
            if let (Some(rates), Some([upload, download])) = (rule.low, &self.low) {
                hold(upload).rate = rates.upload;
                hold(download).rate = rates.download;
            }
        }
        Ok(())
    }
}

struct Worker {
    /// Only the thread keeps the handle open: one that nobody reads would hold packets back.
    handle: Weak<Handle>,
    join: JoinHandle<()>,
    stopping: Arc<AtomicBool>,
}
impl Worker {
    /// It sends what waits, and then ends. Joining it takes a moment.
    fn stop(self) -> JoinHandle<()> {
        self.stopping.store(true, Ordering::Release);
        if let Some(handle) = self.handle.upgrade() {
            handle.shutdown();
        }
        self.join
    }
}

pub struct Engine {
    stop: Arc<AtomicBool>,
    warning: Arc<Mutex<Option<String>>>,
    flow: Arc<Handle>,
    budgets: Arc<Budgets>,
    thread: Option<JoinHandle<()>>,
}
impl Drop for Engine {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        self.flow.shutdown();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

fn make_budget(rate: Option<u64>) -> SharedBudget {
    let now = Instant::now();
    Arc::new(Mutex::new(Budget { rate, due: now, small_due: now }))
}

// FLOW data consists of host-order 32-bit words, least significant first.
fn flow_address(bytes: &[u8]) -> Option<IpAddr> {
    let mut octets: [u8; 16] = bytes.try_into().ok()?;
    octets.reverse();
    let ip = Ipv6Addr::from(octets);
    Some(
        ip.to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(ip)),
    )
}
fn flow_tuple(addr: &Address) -> Option<(u64, u32, FlowTuple)> {
    let b = &addr.0;
    let endpoint = u64::from_le_bytes(b[16..24].try_into().ok()?);
    let pid = u32::from_le_bytes(b[32..36].try_into().ok()?);
    let protocol = b[72];
    if protocol != 6 && protocol != 17 {
        return None;
    }
    Some((
        endpoint,
        pid,
        FlowTuple {
            protocol,
            local: flow_address(&b[36..52])?,
            local_port: u16::from_le_bytes(b[68..70].try_into().ok()?),
            remote: flow_address(&b[52..68])?,
            remote_port: u16::from_le_bytes(b[70..72].try_into().ok()?),
        },
    ))
}
fn usable_tuple(tuple: FlowTuple) -> bool {
    let usable = |ip: IpAddr| {
        !ip.is_loopback()
            && !ip.is_unspecified()
            && !ip.is_multicast()
            && match ip {
                IpAddr::V4(v4) => !v4.is_link_local(),
                IpAddr::V6(v6) => !v6.is_unicast_link_local(),
            }
    };
    tuple.local.is_ipv4() == tuple.remote.is_ipv4() && usable(tuple.local) && usable(tuple.remote)
}
/// A local address and port. All connections of a program that shares files can use the same one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct Endpoint {
    protocol: u8,
    address: IpAddr,
    port: u16,
}
type Remote = (IpAddr, u16);
/// The connections of an endpoint that are shaped. Packets of others pass.
type Remotes = Arc<RwLock<HashMap<Remote, RuleBudgets>>>;

fn split(t: FlowTuple) -> (Endpoint, Remote) {
    let endpoint = Endpoint { protocol: t.protocol, address: t.local, port: t.local_port };
    (endpoint, (t.remote, t.remote_port))
}

fn filter_for(e: Endpoint, outbound: bool) -> String {
    let ip = if e.address.is_ipv4() { "ip" } else { "ipv6" };
    let proto = if e.protocol == 6 { "tcp" } else { "udp" };
    let (direction, side) = if outbound { ("outbound", "Src") } else { ("inbound", "Dst") };
    format!("{direction} and {proto}.{side}Port == {} and {ip}.{side}Addr == {}", e.port, e.address)
}

fn start_worker(
    api: &Arc<Divert>,
    endpoint: Endpoint,
    outbound: bool,
    remotes: Remotes,
    stop: Arc<AtomicBool>,
    discovery: Arc<Handle>,
) -> Result<Worker, String> {
    let filter = filter_for(endpoint, outbound);
    let handle = Arc::new(api.open(&filter, 0, 0, 0).map_err(|e| e.to_string())?);
    // Queue bounds limit the amount of traffic held by the driver. Many connections can share one
    // UDP port, so that queue is longer.
    let _ = handle.set_param(1, 250);
    let _ = handle.set_param(0, if endpoint.protocol == 6 { 128 } else { 1024 });
    let _ = handle.set_param(2, 1024 * 1024);
    let weak = Arc::downgrade(&handle);
    let stopping = Arc::new(AtomicBool::new(false));
    let worker_stopping = Arc::clone(&stopping);
    let join = thread::Builder::new()
        .name("nettle-speed-flow".into())
        .stack_size(128 * 1024)
        .spawn(move || {
            let is_over = || stop.load(Ordering::Acquire) || worker_stopping.load(Ordering::Acquire);
            let mut packet = vec![0u8; 65535];
            let mut addr = Address::default();
            while let Ok(n) = handle.recv(&mut packet, &mut addr) {
                let packet_outbound = addr.0[10] & 2 != 0;
                // Recheck every packet before shaping. Reinjection is always attempted.
                let tuple = Some(&packet[..n])
                    .filter(|_| !is_over() && packet_outbound == outbound)
                    .and_then(|packet| packet_tuple(packet, outbound))
                    .map(split);
                let pace = tuple.filter(|(e, _)| *e == endpoint).and_then(|(_, remote)| {
                    let remotes = remotes.read().unwrap_or_else(|e| e.into_inner());
                    remotes.get(&remote).map(|budgets| budgets.pace(outbound).clone())
                });
                if let Some(pace) = pace {
                    // A full bounded queue drops this packet. TCP may retransmit.
                    let Some(deadline) = pace.reserve(Instant::now(), n) else { continue };
                    // Short waits allow rapid fail-open shutdown.
                    while !is_over() {
                        let left = deadline.saturating_duration_since(Instant::now());
                        if left.is_zero() {
                            break;
                        }
                        thread::sleep(left.min(NAP));
                    }
                }
                if handle.send(&packet[..n], &addr).is_err() {
                    tracing::warn!("Speed limiter reinjection failed; closing flow handle");
                    stop.store(true, Ordering::Release);
                    discovery.shutdown();
                    break;
                }
            }
            if !is_over() {
                tracing::warn!("Speed limiter flow receiver stopped unexpectedly");
                stop.store(true, Ordering::Release);
                discovery.shutdown();
            }
        })
        .map_err(|e| e.to_string())?;
    Ok(Worker { handle: weak, join, stopping })
}

/// The packets of one endpoint, for `Shaped`.
trait Start {
    type Worker;
    fn start(&self, endpoint: Endpoint, outbound: bool, remotes: Remotes) -> Result<Self::Worker, String>;
    fn stop(&mut self, worker: Self::Worker);
}

struct Starter {
    api: Arc<Divert>,
    stop: Arc<AtomicBool>,
    discovery: Arc<Handle>,
    /// They send what waited, which must not hold up the discovery of new connections.
    ending: Vec<JoinHandle<()>>,
}
impl Start for Starter {
    type Worker = Worker;
    fn start(&self, endpoint: Endpoint, outbound: bool, remotes: Remotes) -> Result<Worker, String> {
        start_worker(&self.api, endpoint, outbound, remotes, Arc::clone(&self.stop), Arc::clone(&self.discovery))
    }
    fn stop(&mut self, worker: Worker) {
        self.ending.push(worker.stop());
        self.ending.retain(|join| !join.is_finished());
    }
}

struct Flow {
    /// Of the FLOW event. None for one of the snapshot.
    id: Option<u64>,
    pid: u32,
    created: u64,
}

struct Active<W> {
    remotes: Remotes,
    /// Upload and download, each once a connection needs it.
    workers: [Option<W>; 2],
}

/// Every connection that is shaped now.
struct Shaped<S: Start> {
    starter: S,
    flows: HashMap<FlowTuple, Flow>,
    endpoints: HashMap<Endpoint, Active<S::Worker>>,
}

impl<S: Start> Shaped<S> {
    fn new(starter: S) -> Self {
        Self { starter, flows: HashMap::new(), endpoints: HashMap::new() }
    }

    fn has_room(&self, tuple: FlowTuple) -> bool {
        self.flows.len() < MAX_FLOWS
            && (self.endpoints.len() < MAX_ENDPOINTS || self.endpoints.contains_key(&split(tuple).0))
    }

    fn add(&mut self, tuple: FlowTuple, flow: Flow, budgets: RuleBudgets) -> Result<(), String> {
        let (endpoint, remote) = split(tuple);
        let active = self.endpoints.entry(endpoint).or_insert_with(|| Active {
            remotes: Remotes::default(),
            workers: [None, None],
        });
        for (outbound, worker) in [true, false].into_iter().zip(&mut active.workers) {
            if worker.is_none() && !budgets.pace(outbound).is_free() {
                *worker = Some(self.starter.start(endpoint, outbound, Arc::clone(&active.remotes))?);
            }
        }
        active.remotes.write().unwrap_or_else(|e| e.into_inner()).insert(remote, budgets);
        self.flows.insert(tuple, flow);
        Ok(())
    }

    fn remove(&mut self, tuple: &FlowTuple) {
        if self.flows.remove(tuple).is_none() {
            return;
        }
        let (endpoint, remote) = split(*tuple);
        let Some(active) = self.endpoints.get(&endpoint) else { return };
        let mut remotes = active.remotes.write().unwrap_or_else(|e| e.into_inner());
        remotes.remove(&remote);
        let is_over = remotes.is_empty();
        drop(remotes);
        if is_over {
            if let Some(active) = self.endpoints.remove(&endpoint) {
                active.workers.into_iter().flatten().for_each(|w| self.starter.stop(w));
            }
        }
    }

    fn remove_snapshot(&mut self, is_over: impl Fn(&FlowTuple, &Flow) -> bool) {
        let over: Vec<_> = self
            .flows
            .iter()
            .filter(|(tuple, flow)| flow.id.is_none() && is_over(tuple, flow))
            .map(|(tuple, _)| *tuple)
            .collect();
        over.iter().for_each(|tuple| self.remove(tuple));
    }

    /// The Windows TCP table is system-wide. Consult it again only under capacity pressure to
    /// reclaim snapshot flows whose close event was unavailable.
    fn reclaim_snapshot(&mut self) {
        if self.flows.values().all(|f| f.id.is_some()) {
            return;
        }
        let owners = tcp_owners();
        self.remove_snapshot(|tuple, flow| owners.get(tuple) != Some(&Some(flow.pid)));
    }
}

/// None for a connection whose owner is not clear.
fn tcp_owners() -> HashMap<FlowTuple, Option<u32>> {
    let mut owners: HashMap<FlowTuple, Option<u32>> = HashMap::new();
    for (pid, tuple) in crate::speed_snapshot::existing_tcp_flows() {
        owners.entry(tuple).and_modify(|owner| *owner = None).or_insert(Some(pid));
    }
    owners
}

const ESTABLISHED: u8 = 1;
const DELETED: u8 = 2;
const FULL: &str = "Flow capacity reached. Some traffic may be unlimited. Reduce concurrent connections or reapply limits.";

/// Follows the connections of the programs until `stop`.
fn discover(
    shaped: &mut Shaped<Starter>,
    budgets: &Budgets,
    events: &std::sync::mpsc::Receiver<Address>,
    stop: &AtomicBool,
    warning: &Mutex<Option<String>>,
) -> Result<(), String> {
    use std::sync::mpsc::RecvTimeoutError;
    let inspector = WindowsProcessInspector;
    let mut processes = HashMap::new();
    let is_full = || *warning.lock().unwrap_or_else(|e| e.into_inner()) = Some(FULL.into());
    // FLOW observation is already open. Snapshot only TCP connections with unambiguous ownership,
    // then reconcile queued FLOW events.
    for (tuple, owner) in tcp_owners() {
        if stop.load(Ordering::Acquire) {
            return Ok(());
        }
        let Some(pid) = owner.filter(|_| usable_tuple(tuple)) else { continue };
        let Some((created, b)) = resolve_budgets(&inspector, pid, &budgets.by_path, &mut processes) else {
            continue;
        };
        let Some(b) = b.towards(tuple.remote) else { continue };
        if !shaped.has_room(tuple) {
            is_full();
            break;
        }
        shaped.add(tuple, Flow { id: None, pid, created }, b)?;
    }
    let mut next_check = Instant::now() + Duration::from_secs(1);
    let mut last_reclaim: Option<Instant> = None;
    while !stop.load(Ordering::Acquire) {
        if Instant::now() >= next_check {
            // Recheck only the process identities of flows captured in the initial snapshot. FLOW
            // events handle subsequent connections.
            let mut alive: HashMap<(u32, u64), bool> = HashMap::new();
            for flow in shaped.flows.values().filter(|f| f.id.is_none()) {
                let process = (flow.pid, flow.created);
                alive.entry(process).or_insert_with(|| inspector.same_process(flow.pid, flow.created));
            }
            shaped.remove_snapshot(|_, flow| alive.get(&(flow.pid, flow.created)) == Some(&false));
            next_check = Instant::now() + Duration::from_secs(1);
        }
        let addr = match events.recv_timeout(Duration::from_millis(100)) {
            Ok(addr) => addr,
            Err(RecvTimeoutError::Timeout) => continue,
            Err(RecvTimeoutError::Disconnected) => break,
        };
        let Some((id, pid, tuple)) = flow_tuple(&addr) else { continue };
        let known = shaped.flows.get(&tuple).map(|flow| flow.id);
        match addr.0[9] {
            DELETED if known.is_some_and(|known| known.is_none() || known == Some(id)) => {
                shaped.remove(&tuple);
            }
            // A fresh FLOW event is authoritative over a snapshot entry, including when a tuple has
            // already been reused by another PID.
            ESTABLISHED if known.flatten().is_none() => {
                let found = resolve_budgets(&inspector, pid, &budgets.by_path, &mut processes);
                // Loopback and scoped addresses have ambiguous ownership.
                let found = found
                    .filter(|_| usable_tuple(tuple))
                    .and_then(|(created, b)| Some((created, b.towards(tuple.remote)?)));
                let Some((created, b)) = found else {
                    shaped.remove(&tuple);
                    continue;
                };
                if known.is_some() {
                    // The same connection keeps its worker, so nothing passes in between.
                    shaped.add(tuple, Flow { id: Some(id), pid, created }, b)?;
                    continue;
                }
                if !shaped.has_room(tuple) && last_reclaim.is_none_or(|t| t.elapsed() >= Duration::from_secs(30)) {
                    shaped.reclaim_snapshot();
                    last_reclaim = Some(Instant::now());
                }
                if !shaped.has_room(tuple) {
                    is_full();
                    continue;
                }
                shaped.add(tuple, Flow { id: Some(id), pid, created }, b)?;
            }
            _ => {}
        }
    }
    Ok(())
}

impl Engine {
    pub fn warning(&self) -> Option<String> {
        self.warning
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn is_running(&self) -> bool {
        !self.stop.load(Ordering::Acquire) && self.thread.as_ref().is_some_and(|t| !t.is_finished())
    }

    /// Changes the speeds without touching any connection. Only for rules that differ in nothing
    /// else from those it runs with.
    pub fn set_rates(&self, rules: &[EngineRule]) -> Result<(), String> {
        self.budgets.set_rates(rules)
    }

    pub fn start(rules: &[EngineRule]) -> Result<Self, String> {
        let budgets = Arc::new(build_budgets(rules)?);
        let api = Divert::load(
            &default_directory()
                .map_err(|e| e.to_string())?
                .join("WinDivert.dll"),
        )
        .map_err(|e| e.to_string())?;
        // FLOW is observation-only; it never blocks network traffic.
        let flow = Arc::new(
            api.open("protocol == 6 or protocol == 17", 2, 0, 1 | 4)
                .map_err(|e| e.to_string())?,
        );
        let stop = Arc::new(AtomicBool::new(false));
        let warning = Arc::new(Mutex::new(None));
        let thread_warning = Arc::clone(&warning);
        let flow_thread = Arc::clone(&flow);
        let stop_thread = Arc::clone(&stop);
        let thread_budgets = Arc::clone(&budgets);
        let thread = thread::Builder::new()
            .name("nettle-speed-discovery".into())
            .spawn(move || {
                let (tx, rx) = std::sync::mpsc::sync_channel::<Address>(EVENTS);
                let read_flow = Arc::clone(&flow_thread);
                let read_stop = Arc::clone(&stop_thread);
                let reader_warning = Arc::clone(&thread_warning);
                let reader = thread::spawn(move || {
                    let mut addr = Address::default();
                    let mut unused = [0u8; 1];
                    while !read_stop.load(Ordering::Acquire)
                        && read_flow.recv(&mut unused, &mut addr).is_ok()
                    {
                        if tx.try_send(addr).is_err() {
                            *hold(&reader_warning) = Some("Flow discovery overflowed. Limits were stopped and traffic was released. Save the limits again to retry.".into());
                            tracing::warn!(
                                "Speed limiter discovery queue overflow; stopping limiter"
                            );
                            break;
                        }
                    }
                    read_stop.store(true, Ordering::Release);
                });
                let mut shaped = Shaped::new(Starter {
                    api,
                    stop: Arc::clone(&stop_thread),
                    discovery: Arc::clone(&flow_thread),
                    ending: Vec::new(),
                });
                if let Err(e) = discover(&mut shaped, &thread_budgets, &rx, &stop_thread, &thread_warning) {
                    tracing::warn!("Unable to shape flow; stopping limiter: {e}");
                }
                stop_thread.store(true, Ordering::Release);
                flow_thread.shutdown();
                let _ = reader.join();
                let Shaped { mut starter, endpoints, .. } = shaped;
                endpoints.into_values().flat_map(|a| a.workers).flatten().for_each(|w| starter.stop(w));
                for worker in starter.ending {
                    let _ = worker.join();
                }
            })
            .map_err(|e| e.to_string())?;
        Ok(Self {
            stop,
            warning,
            flow,
            budgets,
            thread: Some(thread),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rate(bps: u64, owner: Owner) -> Option<Rate> {
        Some(Rate { bps, owner })
    }
    fn rule(path: &str, upload: Option<Rate>, download: Option<Rate>) -> EngineRule {
        EngineRule { exe_path: path.into(), upload, download, low: None }
    }

    #[test]
    fn a_budget_belongs_to_one_owner_and_direction() {
        let group = Owner::Manual(1);
        let night = Owner::Auto(1);
        let rules = [
            rule("A", rate(MIN_RATE, group), rate(MIN_RATE, group)),
            // The upload limit of an automatic rule is stricter for this member of the group.
            rule("b", rate(MIN_RATE, night), rate(MIN_RATE, group)),
            rule("c", rate(MIN_RATE, night), None),
        ];
        let budgets = build_budgets(&rules).unwrap();
        let up = |app: &str| budgets.by_path[app].upload.own.as_ref().unwrap();
        let down = |app: &str| budgets.by_path[app].download.own.as_ref().unwrap();
        assert!(Arc::ptr_eq(down("a"), down("b")));
        assert!(Arc::ptr_eq(up("b"), up("c")));
        assert!(!Arc::ptr_eq(up("a"), up("b")));
        assert!(!Arc::ptr_eq(up("a"), down("a")));
        assert!(budgets.by_path["c"].download.is_free());

        let mut faster = rules.clone();
        faster[1].upload = rate(MIN_RATE * 3, night);
        faster[2].upload = faster[1].upload;
        assert!(differ_only_in_speed(&rules, &faster) && !differ_only_in_speed(&rules, &rules[1..]));
        budgets.set_rates(&faster).unwrap();
        assert_eq!((hold(up("c")).rate, hold(up("a")).rate), (Some(MIN_RATE * 3), Some(MIN_RATE)));

        let different = [rate(MIN_RATE, group), rate(MIN_RATE * 2, group)];
        assert!(build_budgets(&[rule("a", different[0], None), rule("b", different[1], None)]).is_err());
        assert!(build_budgets(&[rule("a", rate(0, group), None)]).is_err());
        assert!(build_budgets(&[rule("a", None, None), rule("A", None, None)]).is_err());
    }

    /// What passes in 10 seconds if there is always more to send.
    fn pass(paces: &[&Pace], start: Instant, bytes: usize) -> Vec<u64> {
        let mut sent = vec![0; paces.len()];
        for ms in 0..10_000 {
            let now = start + Duration::from_millis(ms);
            for (pace, sent) in paces.iter().zip(&mut sent) {
                while pace.reserve(now, bytes).is_some_and(|_| bytes > SMALL) {
                    *sent += bytes as u64;
                }
            }
        }
        sent
    }

    #[test]
    fn low_programs_share_one_budget_and_keep_their_own_limits() {
        const KB: u64 = 1024;
        let low = |down| Some(LowRates { download: Some(down), upload: None });
        let rules = |down| [
            EngineRule { low: low(down), ..rule("own", None, rate(100 * KB, Owner::Manual(1))) },
            EngineRule { low: low(down), ..rule("free", None, None) },
        ];
        let budgets = build_budgets(&rules(1000 * KB)).unwrap();
        let pace = |app: &str| &budgets.by_path[app].download;
        let start = Instant::now();
        let near = |sent: u64, rate: u64| (rate * 10 * 95 / 100..=rate * 11).contains(&sent);
        let sent = pass(&[pace("own"), pace("free")], start, 1400);
        assert!(near(sent[0], 100 * KB) && near(sent.iter().sum(), 1000 * KB), "{sent:?}");

        // The shared speed changes under the same budgets, also to less than the own limit.
        budgets.set_rates(&rules(80 * KB)).unwrap();
        let start = start + Duration::from_secs(10);
        let sent = pass(&[pace("own"), pace("free")], start, 1400);
        assert!(near(sent.iter().sum(), 80 * KB), "{sent:?}");

        // Confirmations pass even so, and leave half of it to the others.
        let start = start + Duration::from_secs(20);
        let mut sent = 0;
        for ms in 0..10_000 {
            let now = start + Duration::from_millis(ms);
            for _ in 0..5 {
                assert_eq!(pace("free").reserve(now, 60), Some(now));
            }
            sent += pace("free").reserve(now, 1000).map_or(0, |_| 1000);
        }
        assert!(near(sent, 40 * KB), "{sent}");

        // None is no limit. The other direction has none in this test.
        let mut free = rules(MIN_RATE);
        free.iter_mut().for_each(|r| r.low = Some(LowRates::default()));
        budgets.set_rates(&free).unwrap();
        assert!((0..1000).all(|_| pace("free").reserve(start, 60_000) == Some(start)));
        assert!((0..1000).all(|_| budgets.by_path["own"].upload.reserve(start, 60_000) == Some(start)));

        // Local traffic is not the internet, but a limit of the user counts there too.
        let towards = |app: &str, ip: &str| budgets.by_path[app].clone().towards(ip.parse().unwrap());
        assert!(towards("free", "192.168.1.5").is_none() && towards("free", "1.2.3.4").is_some());
        let own = towards("own", "192.168.1.5").unwrap();
        assert!(own.download.own.is_some() && own.download.low.is_none());
    }

    /// Endpoints and directions of the workers that run.
    #[derive(Default)]
    struct FakeStarter(std::cell::RefCell<Vec<(u16, bool)>>);
    impl Start for FakeStarter {
        type Worker = (u16, bool);
        fn start(&self, endpoint: Endpoint, outbound: bool, _: Remotes) -> Result<(u16, bool), String> {
            self.0.borrow_mut().push((endpoint.port, outbound));
            Ok((endpoint.port, outbound))
        }
        fn stop(&mut self, worker: (u16, bool)) {
            self.0.get_mut().retain(|w| *w != worker);
        }
    }

    fn peer(protocol: u8, local_port: u16, n: u16) -> FlowTuple {
        FlowTuple {
            protocol,
            local: "10.0.0.1".parse().unwrap(),
            local_port,
            remote: IpAddr::from([1, 2, (n >> 8) as u8, n as u8]),
            remote_port: 443,
        }
    }

    #[test]
    fn connections_over_one_port_share_a_worker() {
        let rules = [
            EngineRule { low: Some(LowRates::default()), ..rule("torrent", None, None) },
            rule("up", rate(MIN_RATE, Owner::Manual(1)), None),
        ];
        let budgets = build_budgets(&rules).unwrap().by_path;
        let mut shaped = Shaped::new(FakeStarter::default());
        let flow = |id| Flow { id, pid: 1, created: 1 };
        for n in 0..2000 {
            shaped.add(peer(17, 6881, n), flow(Some(u64::from(n))), budgets["torrent"].clone()).unwrap();
        }
        assert_eq!((shaped.endpoints.len(), &*shaped.starter.0.borrow()), (1, &vec![(6881, true), (6881, false)]));
        for n in 1..2000 {
            shaped.remove(&peer(17, 6881, n));
        }
        assert_eq!(shaped.starter.0.borrow().len(), 2);
        shaped.remove(&peer(17, 6881, 0));
        shaped.remove(&peer(17, 6881, 0));
        assert!(shaped.starter.0.borrow().is_empty() && shaped.endpoints.is_empty());

        // The second direction starts when it is needed, and connections of the snapshot can go.
        shaped.add(peer(6, 5000, 1), flow(None), budgets["up"].clone()).unwrap();
        assert_eq!(*shaped.starter.0.borrow(), [(5000, true)]);
        shaped.add(peer(6, 5000, 2), flow(Some(1)), budgets["torrent"].clone()).unwrap();
        assert_eq!(shaped.starter.0.borrow().len(), 2);
        shaped.remove_snapshot(|_, flow| flow.pid == 1);
        assert_eq!((shaped.flows.len(), shaped.endpoints.len()), (1, 1));

        for port in 0..MAX_ENDPOINTS as u16 - 1 {
            assert!(shaped.has_room(peer(6, port, 1)));
            shaped.add(peer(6, port, 1), flow(Some(1)), budgets["up"].clone()).unwrap();
        }
        assert!(!shaped.has_room(peer(6, 9000, 1)) && shaped.has_room(peer(6, 5000, 9)));
    }

    /// What `MAX_ENDPOINTS` costs, without the driver. Run it with `--ignored --nocapture`.
    #[test]
    #[ignore = "a measurement"]
    fn cost_of_endpoints() {
        // As the driver does: the same test of the packet, one after the other for each handle.
        let api = Divert::load(&default_directory().unwrap().join("WinDivert.dll")).unwrap();
        let mut packet = vec![0u8; 1400];
        packet[..4].copy_from_slice(&[0x45, 0, 5, 120]);
        (packet[8], packet[9]) = (64, 6);
        packet[12..20].copy_from_slice(&[10, 0, 0, 1, 1, 2, 3, 4]);
        packet[20..24].copy_from_slice(&[0x13, 0x88, 1, 0xbb]);
        packet[32] = 0x50;
        let mut address = Address::default();
        address.0[10] = 2;
        let (hit, _) = split(peer(6, 5000, 1));
        let (miss, _) = split(peer(6, 6000, 1));
        assert_eq!(api.matches(&filter_for(hit, true), &packet, &address), Ok(true));
        assert_eq!(api.matches(&filter_for(miss, true), &packet, &address), Ok(false));
        assert_eq!(api.matches(&filter_for(hit, false), &packet, &address), Ok(false));
        let time = api.time_filter(&filter_for(miss, true), &packet, &address, 1_000_000);
        println!("one filter: {time:?} for each packet, {MAX_ENDPOINTS}: {:?}", time * MAX_ENDPOINTS as u32);

        let start = Instant::now();
        let stop = Arc::new(AtomicBool::new(false));
        let threads: Vec<_> = (0..MAX_ENDPOINTS * 2)
            .map(|_| {
                let stop = Arc::clone(&stop);
                let work = move || {
                    let buffer = vec![0u8; 65535];
                    while !stop.load(Ordering::Acquire) {
                        thread::park();
                    }
                    buffer.len()
                };
                thread::Builder::new().stack_size(128 * 1024).spawn(work).unwrap()
            })
            .collect();
        println!("{} threads started in {:?}, memory: {} MB", threads.len(), start.elapsed(), private_bytes() >> 20);
        stop.store(true, Ordering::Release);
        for thread in threads {
            thread.thread().unpark();
            thread.join().unwrap();
        }
    }

    fn private_bytes() -> usize {
        use windows::Win32::System::{ProcessStatus::*, Threading::GetCurrentProcess};
        let mut counters = PROCESS_MEMORY_COUNTERS::default();
        // SAFETY: the structure is valid for its size.
        unsafe { GetProcessMemoryInfo(GetCurrentProcess(), &mut counters, size_of_val(&counters) as u32) }.unwrap();
        counters.PagefileUsage
    }

    #[test]
    #[ignore = "needs WinDivert.dll"]
    fn the_driver_accepts_the_filter() {
        let api = Divert::load(&default_directory().unwrap().join("WinDivert.dll")).unwrap();
        for ip in ["10.0.0.1", "2001:db8::1"] {
            for (protocol, outbound) in [(6, true), (6, false), (17, true), (17, false)] {
                let endpoint = Endpoint { protocol, address: ip.parse().unwrap(), port: 443 };
                api.matches(&filter_for(endpoint, outbound), &[0; 40], &Address::default()).unwrap();
            }
        }
    }

    #[test]
    fn decodes_host_order_mapped_ipv4_flow() {
        let mut a = Address::default();
        a.0[16..24].copy_from_slice(&42u64.to_le_bytes());
        a.0[32..36].copy_from_slice(&123u32.to_le_bytes());
        a.0[36..40].copy_from_slice(&0x0a000001u32.to_le_bytes());
        a.0[40..44].copy_from_slice(&0xffffu32.to_le_bytes());
        a.0[52..56].copy_from_slice(&0x01020304u32.to_le_bytes());
        a.0[56..60].copy_from_slice(&0xffffu32.to_le_bytes());
        a.0[68..70].copy_from_slice(&12345u16.to_le_bytes());
        a.0[70..72].copy_from_slice(&443u16.to_le_bytes());
        a.0[72] = 6;
        let (id, pid, t) = flow_tuple(&a).unwrap();
        assert_eq!((id, pid), (42, 123));
        assert_eq!(t.local, "10.0.0.1".parse::<IpAddr>().unwrap());
        assert_eq!(t.remote, "1.2.3.4".parse::<IpAddr>().unwrap());
        assert_eq!((t.local_port, t.remote_port), (12345, 443));
        assert_eq!(filter_for(split(t).0, false), "inbound and tcp.DstPort == 12345 and ip.DstAddr == 10.0.0.1");
    }
}
