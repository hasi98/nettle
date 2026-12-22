// SPDX-License-Identifier: GPL-3.0-or-later
//! LAN discovery. Only directly connected private IPv4 addresses are resolved.
//!
//! Range checks and pacing are copied from the Windows version. Reading interfaces, neighbors,
//! and ARP replies is not written yet (stage 5 of `docs/PLAN.md`).
use nettle_core::storage::DeviceObservation;
use serde::Serialize;
use std::{
    net::{IpAddr, Ipv4Addr},
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    time::{Duration, Instant},
};

const UNAVAILABLE: &str = "Device discovery is not available on Linux yet.";

#[derive(Clone, Debug, Serialize)]
pub struct LanNetwork {
    pub id: String,
    pub name: String,
    pub adapter_index: u32,
    pub ipv6_index: u32,
    pub local_mac: String,
    pub subnets: Vec<Subnet>,
}
#[derive(Clone, Debug, Serialize)]
pub struct Subnet {
    pub address: IpAddr,
    pub prefix: u8,
}

fn private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => v.is_private(),
        IpAddr::V6(v) => v.is_unicast_link_local() || (v.segments()[0] & 0xfe00) == 0xfc00,
    }
}
fn in_subnet(ip: IpAddr, subnet: &Subnet) -> bool {
    match (ip, subnet.address) {
        (IpAddr::V4(a), IpAddr::V4(b)) if subnet.prefix <= 32 => {
            let mask = u32::MAX
                .checked_shl(32 - u32::from(subnet.prefix))
                .unwrap_or(0);
            u32::from(a) & mask == u32::from(b) & mask
        }
        (IpAddr::V6(a), IpAddr::V6(b)) if subnet.prefix <= 128 => {
            let mask = u128::MAX
                .checked_shl(128 - u32::from(subnet.prefix))
                .unwrap_or(0);
            u128::from(a) & mask == u128::from(b) & mask
        }
        _ => false,
    }
}
fn allowed(ip: IpAddr, n: &LanNetwork) -> bool {
    private(ip)
        && n.subnets.iter().any(|s| {
            if !in_subnet(ip, s) {
                return false;
            }
            match ip {
                IpAddr::V4(v) if s.prefix <= 30 => {
                    let mask = u32::MAX.checked_shl(32 - u32::from(s.prefix)).unwrap_or(0);
                    let host = u32::from(v) & !mask;
                    host != 0 && host != !mask
                }
                _ => true,
            }
        })
        && !n.subnets.iter().any(|s| s.address == ip)
}

pub fn networks() -> Result<Vec<LanNetwork>, String> {
    Err(UNAVAILABLE.into())
}

pub fn neighbors(_n: &LanNetwork) -> Result<Vec<DeviceObservation>, String> {
    Err(UNAVAILABLE.into())
}

pub fn targets(n: &LanNetwork) -> Result<Vec<(Ipv4Addr, Ipv4Addr)>, String> {
    let mut out = Vec::new();
    for s in &n.subnets {
        let IpAddr::V4(local) = s.address else {
            continue;
        };
        if !(24..=30).contains(&s.prefix) {
            return Err("Active discovery requires private /24–/30 IPv4 subnets. Cached neighbors remain visible.".into());
        }
        let mask = u32::MAX << (32 - s.prefix);
        let base = u32::from(local) & mask;
        let end = base | !mask;
        for value in base + 1..end {
            let ip = Ipv4Addr::from(value);
            if allowed(IpAddr::V4(ip), n) && !out.iter().any(|(x, _)| *x == ip) {
                out.push((ip, local));
            }
            if out.len() > 254 {
                return Err("Connected IPv4 range exceeds the 254-host discovery limit".into());
            }
        }
    }
    if out.is_empty() {
        return Err("Active discovery requires a private /24–/30 IPv4 subnet. Cached IPv6 neighbors remain visible.".into());
    }
    Ok(out)
}

pub fn resolve(
    n: &LanNetwork,
    ip: Ipv4Addr,
    _local: Ipv4Addr,
) -> Result<Option<DeviceObservation>, String> {
    if !allowed(IpAddr::V4(ip), n) {
        return Err("Target outside selected LAN".into());
    }
    Err(UNAVAILABLE.into())
}

/// Pace requests globally; resolution calls run on a small bounded worker pool.
pub fn discover(
    n: &LanNetwork,
    targets: &[(Ipv4Addr, Ipv4Addr)],
    cancel: &AtomicBool,
    mut progress: impl FnMut(usize, Option<DeviceObservation>, bool),
) {
    let index = AtomicUsize::new(0);
    let start = Instant::now();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::scope(|scope| {
        for _ in 0..32 {
            let tx = tx.clone();
            let index = &index;
            scope.spawn(move || loop {
                let i = index.fetch_add(1, Ordering::Relaxed);
                if i >= targets.len() {
                    break;
                }
                let due = start + Duration::from_millis(i as u64 * 65);
                while Instant::now() < due && !cancel.load(Ordering::Relaxed) {
                    std::thread::sleep(Duration::from_millis(20));
                }
                if cancel.load(Ordering::Relaxed) {
                    break;
                }
                let (ip, local) = targets[i];
                let result = resolve(n, ip, local);
                if tx
                    .send((
                        result.as_ref().ok().and_then(|v| v.clone()),
                        result.is_err(),
                    ))
                    .is_err()
                {
                    break;
                }
            });
        }
        drop(tx);
        let mut done = 0;
        loop {
            if start.elapsed() > Duration::from_secs(45) {
                cancel.store(true, Ordering::Relaxed);
            }
            match rx.recv_timeout(Duration::from_millis(200)) {
                Ok((obs, error)) => {
                    done += 1;
                    progress(done, obs, error);
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => progress(done, None, false),
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_network_broadcast_self_and_public_targets() {
        let n = LanNetwork {
            id: "test".into(), name: "LAN".into(), adapter_index: 1, ipv6_index: 1,
            local_mac: "02:00:00:00:00:01".into(),
            subnets: vec![Subnet { address: "192.168.1.104".parse().unwrap(), prefix: 24 }],
        };
        for ip in ["192.168.1.0", "192.168.1.255", "192.168.1.104", "8.8.8.8"] {
            assert!(!allowed(ip.parse().unwrap(), &n), "{ip}");
        }
        assert!(allowed("192.168.1.1".parse().unwrap(), &n));
    }
}
