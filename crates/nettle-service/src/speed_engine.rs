// SPDX-License-Identifier: GPL-3.0-or-later
//! Optional per-flow shaper. Unknown, pre-existing and unsupported flows pass through.
#![cfg(windows)]

use crate::divert::{default_directory, Address, Divert, Handle};
use crate::speed_primitives::{packet_tuple, reserve, FlowTuple};
use nettle_core::app_id::{ProcessInspector, ProcessProbe, WindowsProcessInspector};
use std::collections::HashMap;
use std::net::Ipv6Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

// Bound resource use because each shaped direction owns a handle and thread.
const MAX_FLOWS: usize = 256;
const MAX_DELAY: Duration = Duration::from_millis(250);
const BURST: Duration = Duration::from_millis(50);
const MIN_RATE: u64 = 64 * 1024;

#[derive(Clone, Debug)]
pub struct EngineRule {
    pub exe_path: String,
    pub group_id: Option<i64>,
    pub upload_bps: Option<u64>,
    pub download_bps: Option<u64>,
}

struct Budget {
    rate: u64,
    due: Instant,
}
type SharedBudget = Arc<Mutex<Budget>>;
#[derive(Clone)]
struct RuleBudgets {
    upload: Option<SharedBudget>,
    download: Option<SharedBudget>,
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

fn build_budgets(rules: Vec<EngineRule>) -> Result<HashMap<String, RuleBudgets>, String> {
    let mut by_path = HashMap::new();
    let mut groups: HashMap<i64, (Option<u64>, Option<u64>, RuleBudgets)> = HashMap::new();
    for rule in rules {
        if [rule.upload_bps, rule.download_bps]
            .into_iter()
            .flatten()
            .any(|n| n < MIN_RATE)
        {
            return Err("Speed limits must be at least 64 KiB/s".into());
        }
        let budgets = if let Some(id) = rule.group_id {
            let group = groups.entry(id).or_insert_with(|| {
                (
                    rule.upload_bps,
                    rule.download_bps,
                    RuleBudgets {
                        upload: make_budget(rule.upload_bps),
                        download: make_budget(rule.download_bps),
                    },
                )
            });
            if (group.0, group.1) != (rule.upload_bps, rule.download_bps) {
                return Err("Group members must have matching limits.".into());
            }
            group.2.clone()
        } else {
            RuleBudgets {
                upload: make_budget(rule.upload_bps),
                download: make_budget(rule.download_bps),
            }
        };
        if by_path
            .insert(rule.exe_path.to_lowercase(), budgets)
            .is_some()
        {
            return Err("Duplicate application speed limit.".into());
        }
    }
    Ok(by_path)
}
struct Worker {
    handle: Weak<Handle>,
    join: JoinHandle<()>,
    stopping: Arc<AtomicBool>,
}
impl Worker {
    fn stop(self) {
        self.stopping.store(true, Ordering::Release);
        if let Some(handle) = self.handle.upgrade() {
            handle.shutdown();
        }
        let _ = self.join.join();
    }
}

pub struct Engine {
    stop: Arc<AtomicBool>,
    warning: Arc<Mutex<Option<String>>>,
    flow: Arc<Handle>,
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

fn make_budget(rate: Option<u64>) -> Option<SharedBudget> {
    rate.filter(|n| *n > 0).map(|rate| {
        Arc::new(Mutex::new(Budget {
            rate,
            due: Instant::now(),
        }))
    })
}

// FLOW data consists of host-order 32-bit words, least significant first.
fn flow_address(bytes: &[u8]) -> Option<std::net::IpAddr> {
    let mut octets: [u8; 16] = bytes.try_into().ok()?;
    octets.reverse();
    let ip = Ipv6Addr::from(octets);
    Some(
        ip.to_ipv4_mapped()
            .map(std::net::IpAddr::V4)
            .unwrap_or(std::net::IpAddr::V6(ip)),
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
    let usable = |ip: std::net::IpAddr| {
        !ip.is_loopback()
            && !ip.is_unspecified()
            && !ip.is_multicast()
            && match ip {
                std::net::IpAddr::V4(v4) => !v4.is_link_local(),
                std::net::IpAddr::V6(v6) => !v6.is_unicast_link_local(),
            }
    };
    tuple.local.is_ipv4() == tuple.remote.is_ipv4() && usable(tuple.local) && usable(tuple.remote)
}
fn filter_for(t: FlowTuple) -> String {
    let ip = if t.local.is_ipv4() { "ip" } else { "ipv6" };
    let proto = if t.protocol == 6 { "tcp" } else { "udp" };
    format!("{proto} and ((outbound and {ip}.SrcAddr == {} and {ip}.DstAddr == {} and {proto}.SrcPort == {} and {proto}.DstPort == {}) or (inbound and {ip}.DstAddr == {} and {ip}.SrcAddr == {} and {proto}.DstPort == {} and {proto}.SrcPort == {}))",
        t.local, t.remote, t.local_port, t.remote_port,
        t.local, t.remote, t.local_port, t.remote_port)
}
fn start_direction_worker(
    api: &Arc<Divert>,
    tuple: FlowTuple,
    outbound: bool,
    budget: SharedBudget,
    stop: Arc<AtomicBool>,
    discovery: Arc<Handle>,
) -> Result<Worker, String> {
    let direction = if outbound { "outbound" } else { "inbound" };
    let filter = format!("{direction} and ({})", filter_for(tuple));
    let handle = Arc::new(api.open(&filter, 0, 0).map_err(|e| e.to_string())?);
    // Queue bounds limit the amount of traffic held by the driver.
    let _ = handle.set_param(1, 250);
    let _ = handle.set_param(0, 128);
    let _ = handle.set_param(2, 1024 * 1024);
    let weak = Arc::downgrade(&handle);
    let stopping = Arc::new(AtomicBool::new(false));
    let worker_stopping = Arc::clone(&stopping);
    let join = thread::Builder::new()
        .name("nettle-speed-flow".into())
        .spawn(move || {
            let mut packet = vec![0u8; 65535];
            let mut addr = Address::default();
            while let Ok(n) = handle.recv(&mut packet, &mut addr) {
                let packet_outbound = addr.0[10] & 2 != 0;
                // Recheck every packet before shaping. Reinjection is always attempted.
                if !stop.load(Ordering::Acquire)
                    && !worker_stopping.load(Ordering::Acquire)
                    && packet_outbound == outbound
                    && packet_tuple(&packet[..n], outbound) == Some(tuple)
                {
                    let deadline = {
                        let mut b = budget.lock().unwrap_or_else(|e| e.into_inner());
                        let rate = b.rate;
                        // Allow one packet's serialization time even when it exceeds
                        // the queue budget, preventing starvation at low rates.
                        let serialization = Duration::from_nanos(
                            ((n as u128 * 1_000_000_000).div_ceil(rate as u128))
                                .min(u64::MAX as u128) as u64,
                        );
                        reserve(
                            &mut b.due,
                            Instant::now(),
                            n as u64,
                            rate,
                            BURST,
                            MAX_DELAY.saturating_add(serialization),
                        )
                    };
                    match deadline {
                        Some(deadline) => {
                            // Short waits allow rapid fail-open shutdown.
                            while Instant::now() < deadline
                                && !stop.load(Ordering::Acquire)
                                && !worker_stopping.load(Ordering::Acquire)
                            {
                                thread::sleep(
                                    deadline
                                        .saturating_duration_since(Instant::now())
                                        .min(Duration::from_millis(5)),
                                );
                            }
                        }
                        // A full bounded queue drops this packet. TCP may retransmit.
                        None => continue,
                    }
                }
                if handle.send(&packet[..n], &addr).is_err() {
                    tracing::warn!("Speed limiter reinjection failed; closing flow handle");
                    stop.store(true, Ordering::Release);
                    discovery.shutdown();
                    break;
                }
            }
            if !worker_stopping.load(Ordering::Acquire) && !stop.load(Ordering::Acquire) {
                tracing::warn!("Speed limiter flow receiver stopped unexpectedly");
                stop.store(true, Ordering::Release);
                discovery.shutdown();
            }
        })
        .map_err(|e| e.to_string())?;
    Ok(Worker {
        handle: weak,
        join,
        stopping,
    })
}

fn start_workers(
    api: &Arc<Divert>,
    tuple: FlowTuple,
    budgets: (Option<SharedBudget>, Option<SharedBudget>),
    stop: Arc<AtomicBool>,
    discovery: Arc<Handle>,
) -> Result<Vec<Worker>, String> {
    let mut workers = Vec::new();
    for (outbound, budget) in [(true, budgets.0), (false, budgets.1)] {
        if let Some(budget) = budget {
            match start_direction_worker(
                api,
                tuple,
                outbound,
                budget,
                Arc::clone(&stop),
                Arc::clone(&discovery),
            ) {
                Ok(worker) => workers.push(worker),
                Err(error) => {
                    for worker in workers {
                        worker.stop();
                    }
                    return Err(error);
                }
            }
        }
    }
    Ok(workers)
}

// The Windows TCP table is system-wide. Consult it again only under capacity
// pressure to reclaim snapshot flows whose close event was unavailable.
fn reclaim_snapshot_workers(
    workers: &mut HashMap<FlowTuple, (Option<u64>, u32, Vec<Worker>)>,
    snapshot_created: &mut HashMap<FlowTuple, u64>,
) {
    if snapshot_created.is_empty() {
        return;
    }
    let mut owners: HashMap<FlowTuple, Option<u32>> = HashMap::new();
    for (pid, tuple) in crate::speed_snapshot::existing_tcp_flows() {
        owners
            .entry(tuple)
            .and_modify(|owner| *owner = None)
            .or_insert(Some(pid));
    }
    let stale: Vec<_> = snapshot_created
        .keys()
        .filter_map(|tuple| {
            let (_, pid, _) = workers.get(tuple)?;
            (owners.get(tuple) != Some(&Some(*pid))).then_some(*tuple)
        })
        .collect();
    for tuple in stale {
        snapshot_created.remove(&tuple);
        if let Some((_, _, directions)) = workers.remove(&tuple) {
            for worker in directions {
                worker.stop();
            }
        }
    }
    snapshot_created.retain(|tuple, _| workers.contains_key(tuple));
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

    pub fn start(rules: Vec<EngineRule>) -> Result<Self, String> {
        let by_path = build_budgets(rules)?;
        let api = Divert::load(
            &default_directory()
                .map_err(|e| e.to_string())?
                .join("WinDivert.dll"),
        )
        .map_err(|e| e.to_string())?;
        // FLOW is observation-only; it never blocks network traffic.
        let flow = Arc::new(
            api.open("protocol == 6 or protocol == 17", 2, 1 | 4)
                .map_err(|e| e.to_string())?,
        );
        let stop = Arc::new(AtomicBool::new(false));
        let warning = Arc::new(Mutex::new(None));
        let thread_warning = Arc::clone(&warning);
        let flow_thread = Arc::clone(&flow);
        let stop_thread = Arc::clone(&stop);
        let thread = thread::Builder::new()
            .name("nettle-speed-discovery".into())
            .spawn(move || {
                let inspector = WindowsProcessInspector;
                // A UDP endpoint can communicate with multiple peers.
                let mut workers: HashMap<FlowTuple, (Option<u64>, u32, Vec<Worker>)> =
                    HashMap::new();
                let mut snapshot_created: HashMap<FlowTuple, u64> = HashMap::new();
                let mut process_cache = HashMap::new();
                let (tx, rx) = std::sync::mpsc::sync_channel::<Address>(1024);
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
                            *reader_warning.lock().unwrap_or_else(|e| e.into_inner()) = Some("Flow discovery overflowed. Limits were stopped and traffic was released. Save the limits again to retry.".into());
                            tracing::warn!(
                                "Speed limiter discovery queue overflow; stopping limiter"
                            );
                            break;
                        }
                    }
                    read_stop.store(true, Ordering::Release);
                });
                // FLOW observation is already open. Snapshot only TCP connections
                // with unambiguous ownership, then reconcile queued FLOW events.
                let mut snapshot: HashMap<FlowTuple, Option<u32>> = HashMap::new();
                for (pid, tuple) in crate::speed_snapshot::existing_tcp_flows() {
                    snapshot
                        .entry(tuple)
                        .and_modify(|owner| *owner = None)
                        .or_insert(Some(pid));
                }
                for (tuple, owner) in snapshot {
                    if workers.len() >= MAX_FLOWS || stop_thread.load(Ordering::Acquire) {
                        break;
                    }
                    let Some(pid) = owner else { continue };
                    if tuple.protocol != 6 || !usable_tuple(tuple) {
                        continue;
                    }
                    let Some((created, b)) = resolve_budgets(&inspector, pid, &by_path, &mut process_cache) else {
                        continue;
                    };
                    if b.upload.is_none() && b.download.is_none() {
                        continue;
                    }
                    let budgets = (b.upload.clone(), b.download.clone());
                    match start_workers(
                        &api,
                        tuple,
                        budgets,
                        Arc::clone(&stop_thread),
                        Arc::clone(&flow_thread),
                    ) {
                        Ok(directions) => {
                            workers.insert(tuple, (None, pid, directions));
                            snapshot_created.insert(tuple, created);
                        }
                        Err(e) => {
                            tracing::warn!(
                                "Unable to shape existing TCP flow; stopping limiter: {e}"
                            );
                            stop_thread.store(true, Ordering::Release);
                        }
                    }
                }
                let mut next_check = Instant::now() + Duration::from_secs(1);
                let mut last_reclaim: Option<Instant> = None;
                while !stop_thread.load(Ordering::Acquire) {
                    if Instant::now() >= next_check {
                        // Recheck only the process identities of flows captured in the
                        // initial snapshot. FLOW events handle subsequent connections.
                        let mut alive: HashMap<(u32, u64), bool> = HashMap::new();
                        let stale: Vec<_> = snapshot_created.iter().filter_map(|(tuple, created)| {
                            let (_, pid, _) = workers.get(tuple)?;
                            let valid = *alive.entry((*pid, *created)).or_insert_with(|| inspector.same_process(*pid, *created));
                            (!valid).then_some(*tuple)
                        }).collect();
                        for tuple in stale {
                            snapshot_created.remove(&tuple);
                            if let Some((_, _, directions)) = workers.remove(&tuple) {
                                for worker in directions { worker.stop(); }
                            }
                        }
                        next_check = Instant::now() + Duration::from_secs(1);
                    }
                    let addr = match rx.recv_timeout(Duration::from_millis(100)) {
                        Ok(addr) => addr,
                        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
                        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                    };
                    let Some((endpoint, pid, tuple)) = flow_tuple(&addr) else {
                        continue;
                    };
                    workers.retain(|_, (_, _, directions)| {
                        !directions.iter().all(|worker| worker.join.is_finished())
                    });
                    // A fresh FLOW event is authoritative over a snapshot entry,
                    // including when a tuple has already been reused by another PID.
                    if addr.0[9] == 1 && workers.get(&tuple).is_some_and(|(id, _, _)| id.is_none())
                    {
                        snapshot_created.remove(&tuple);
                        if let Some((_, _, directions)) = workers.remove(&tuple) {
                            for worker in directions {
                                worker.stop();
                            }
                        }
                    }
                    match addr.0[9] {
                        2 => {
                            if workers
                                .get(&tuple)
                                .is_some_and(|(id, _, _)| id.is_none() || *id == Some(endpoint))
                            {
                                snapshot_created.remove(&tuple);
                                if let Some((_, _, directions)) = workers.remove(&tuple) {
                                    for worker in directions {
                                        worker.stop();
                                    }
                                }
                            }
                        }
                        1 if !workers.contains_key(&tuple) => {
                            let Some((_, b)) = resolve_budgets(&inspector, pid, &by_path, &mut process_cache) else { continue; };
                            if b.upload.is_none() && b.download.is_none() {
                                continue;
                            }
                            // Loopback and scoped addresses have ambiguous ownership.
                            if !usable_tuple(tuple) {
                                continue;
                            }
                            if workers.len() >= MAX_FLOWS && last_reclaim.is_none_or(|t| t.elapsed() >= Duration::from_secs(30)) {
                                reclaim_snapshot_workers(&mut workers, &mut snapshot_created);
                                last_reclaim = Some(Instant::now());
                            }
                            if workers.len() >= MAX_FLOWS {
                                *thread_warning.lock().unwrap_or_else(|e| e.into_inner()) = Some("Flow capacity reached. Some traffic may be unlimited. Reduce concurrent connections or reapply limits.".into());
                                continue;
                            }
                            let budgets = (b.upload.clone(), b.download.clone());
                            match start_workers(
                                &api,
                                tuple,
                                budgets,
                                Arc::clone(&stop_thread),
                                Arc::clone(&flow_thread),
                            ) {
                                Ok(directions) => {
                                    workers.insert(tuple, (Some(endpoint), pid, directions));
                                }
                                Err(e) => {
                                    tracing::warn!("Unable to shape flow; stopping limiter: {e}");
                                    stop_thread.store(true, Ordering::Release);
                                    break;
                                }
                            }
                        }
                        _ => {}
                    }
                }
                stop_thread.store(true, Ordering::Release);
                flow_thread.shutdown();
                let _ = reader.join();
                for (_, (_, _, directions)) in workers {
                    for worker in directions {
                        worker.stop();
                    }
                }
            })
            .map_err(|e| e.to_string())?;
        Ok(Self {
            stop,
            warning,
            flow,
            thread: Some(thread),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    #[test]
    fn group_members_share_direction_budgets() {
        let rule = |path: &str, group_id, rate| EngineRule {
            exe_path: path.into(),
            group_id,
            upload_bps: Some(rate),
            download_bps: Some(rate),
        };
        let budgets = build_budgets(vec![
            rule("a", Some(1), MIN_RATE),
            rule("b", Some(1), MIN_RATE),
            rule("c", None, MIN_RATE),
        ])
        .unwrap();
        assert!(Arc::ptr_eq(
            budgets["a"].upload.as_ref().unwrap(),
            budgets["b"].upload.as_ref().unwrap()
        ));
        assert!(Arc::ptr_eq(
            budgets["a"].download.as_ref().unwrap(),
            budgets["b"].download.as_ref().unwrap()
        ));
        assert!(!Arc::ptr_eq(
            budgets["a"].upload.as_ref().unwrap(),
            budgets["a"].download.as_ref().unwrap()
        ));
        assert!(!Arc::ptr_eq(
            budgets["a"].upload.as_ref().unwrap(),
            budgets["c"].upload.as_ref().unwrap()
        ));
        assert!(build_budgets(vec![
            rule("a", Some(1), MIN_RATE),
            rule("b", Some(1), MIN_RATE * 2)
        ])
        .is_err());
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
        assert!(filter_for(t).contains("tcp.DstPort == 443"));
    }

    #[test]
    fn zero_rate_rejected_as_budget() {
        assert!(make_budget(Some(0)).is_none());
        assert!(make_budget(None).is_none());
        assert!(make_budget(Some(1024)).is_some());
    }
}
