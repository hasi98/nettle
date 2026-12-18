// SPDX-License-Identifier: GPL-3.0-or-later
//! Windows LAN discovery. Only directly connected private IPv4 addresses are resolved.
use nettle_core::storage::DeviceObservation;
use serde::Serialize;
use std::{
    collections::HashMap,
    ffi::CStr,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    time::{Duration, Instant},
};
use windows::Win32::{
    Foundation::*,
    NetworkManagement::{IpHelper::*, Ndis::*},
    Networking::{NetworkListManager::*, WinSock::*},
    System::Com::*,
};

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
unsafe fn sockaddr_ip(addr: *const SOCKADDR) -> Option<IpAddr> {
    if addr.is_null() {
        return None;
    }
    match (*addr).sa_family {
        AF_INET => {
            let a = &*(addr as *const SOCKADDR_IN);
            Some(IpAddr::V4(Ipv4Addr::from(
                a.sin_addr.S_un.S_addr.to_ne_bytes(),
            )))
        }
        AF_INET6 => {
            let a = &*(addr as *const SOCKADDR_IN6);
            Some(IpAddr::V6(Ipv6Addr::from(a.sin6_addr.u.Byte)))
        }
        _ => None,
    }
}

struct ComGuard(bool);
impl Drop for ComGuard {
    fn drop(&mut self) {
        if self.0 {
            unsafe { CoUninitialize() };
        }
    }
}

/// Match Windows network profiles to physical Ethernet/Wi-Fi interfaces. Fail closed if NLM is unavailable.
pub fn networks() -> Result<Vec<LanNetwork>, String> {
    unsafe {
        let _com = ComGuard(CoInitializeEx(None, COINIT_MULTITHREADED).is_ok());
        let nlm: INetworkListManager =
            CoCreateInstance(&NetworkListManager, None, CLSCTX_ALL).map_err(|e| e.to_string())?;
        let connections = nlm.GetNetworkConnections().map_err(|e| e.to_string())?;
        let mut profiles = HashMap::new();
        loop {
            let mut item = [None];
            let mut count = 0;
            connections
                .Next(&mut item, Some(&mut count))
                .map_err(|e| e.to_string())?;
            if count == 0 {
                break;
            }
            if let Some(c) = item[0].take() {
                if !c.IsConnected().map(|v| v.as_bool()).unwrap_or(false) {
                    continue;
                }
                if let (Ok(adapter), Ok(network)) = (c.GetAdapterId(), c.GetNetwork()) {
                    if let Ok(id) = network.GetNetworkId() {
                        profiles.insert(adapter.to_u128(), id.to_u128());
                    }
                }
            }
        }
        let mut size = 15000u32;
        let mut buffer = vec![0usize; (size as usize).div_ceil(std::mem::size_of::<usize>())];
        let flags = GAA_FLAG_INCLUDE_PREFIX;
        let mut result = GetAdaptersAddresses(
            AF_UNSPEC.0 as u32,
            flags,
            None,
            Some(buffer.as_mut_ptr() as _),
            &mut size,
        );
        if result == ERROR_BUFFER_OVERFLOW.0 {
            buffer.resize((size as usize).div_ceil(std::mem::size_of::<usize>()), 0);
            result = GetAdaptersAddresses(
                AF_UNSPEC.0 as u32,
                flags,
                None,
                Some(buffer.as_mut_ptr() as _),
                &mut size,
            );
        }
        if result != 0 {
            return Err(format!("Adapter enumeration failed ({result})"));
        }
        let mut p = buffer.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        let mut out = Vec::new();
        while !p.is_null() {
            let a = &*p;
            p = a.Next;
            if a.OperStatus != IfOperStatusUp
                || !matches!(a.IfType, IF_TYPE_ETHERNET_CSMACD | IF_TYPE_IEEE80211)
                || a.TunnelType != TUNNEL_TYPE_NONE
                || a.PhysicalAddressLength != 6
                || a.AdapterName.is_null()
            {
                continue;
            }
            let raw = CStr::from_ptr(a.AdapterName.0 as _).to_string_lossy();
            let hex: String = raw.chars().filter(|c| c.is_ascii_hexdigit()).collect();
            let Ok(adapter_id) = u128::from_str_radix(&hex, 16) else {
                continue;
            };
            let Some(profile) = profiles.get(&adapter_id) else {
                continue;
            };
            let name = if a.FriendlyName.is_null() {
                "LAN".to_string()
            } else {
                a.FriendlyName.to_string().unwrap_or_else(|_| "LAN".into())
            };
            let lower = name.to_lowercase();
            if [
                "vpn",
                "tunnel",
                "virtual",
                "hyper-v",
                "wireguard",
                "tailscale",
                "zerotier",
                "vethernet",
                "tap",
                "bridge",
            ]
            .iter()
            .any(|s| lower.contains(s))
            {
                continue;
            }
            let index = a.Anonymous1.Anonymous.IfIndex;
            let mut interface = MIB_IF_ROW2 {
                InterfaceIndex: index,
                ..Default::default()
            };
            // HardwareInterface is the first bit of InterfaceAndOperStatusFlags.
            if GetIfEntry2(&mut interface) != NO_ERROR
                || interface.InterfaceAndOperStatusFlags._bitfield & 1 == 0
            {
                continue;
            }
            let mut subnets = Vec::new();
            let mut u = a.FirstUnicastAddress;
            while !u.is_null() {
                let v = &*u;
                if let Some(ip) = sockaddr_ip(v.Address.lpSockaddr) {
                    let prefix = v.OnLinkPrefixLength;
                    if private(ip)
                        && ((ip.is_ipv4() && prefix <= 32) || (ip.is_ipv6() && prefix <= 128))
                    {
                        subnets.push(Subnet {
                            address: ip,
                            prefix,
                        });
                    }
                }
                u = v.Next;
            }
            if !subnets.is_empty() {
                out.push(LanNetwork {
                    id: format!("{profile:032x}:{adapter_id:032x}"),
                    name,
                    adapter_index: index,
                    ipv6_index: a.Ipv6IfIndex,
                    local_mac: mac_string(&a.PhysicalAddress[..6]).unwrap_or_default(),
                    subnets,
                });
            }
        }
        out.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(out)
    }
}

fn mac_string(bytes: &[u8]) -> Option<String> {
    if bytes.len() != 6 || bytes.iter().all(|b| *b == 0) || bytes[0] & 1 != 0 {
        return None;
    }
    Some(
        bytes
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<Vec<_>>()
            .join(":"),
    )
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

pub fn neighbors(n: &LanNetwork) -> Result<Vec<DeviceObservation>, String> {
    unsafe {
        let mut table = std::ptr::null_mut();
        let result = GetIpNetTable2(AF_UNSPEC, &mut table);
        if result != NO_ERROR {
            return Err(format!("Neighbor table unavailable ({})", result.0));
        }
        if table.is_null() {
            return Ok(Vec::new());
        }
        let rows =
            std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
        let mut out = Vec::new();
        for row in rows {
            let Some(ip) = sockaddr_ip(&row.Address as *const _ as _) else {
                continue;
            };
            if row.InterfaceIndex
                != if ip.is_ipv4() {
                    n.adapter_index
                } else {
                    n.ipv6_index
                }
            {
                continue;
            }
            if !allowed(ip, n) {
                continue;
            }
            let mac =
                mac_string(&row.PhysicalAddress[..(row.PhysicalAddressLength as usize).min(32)]);
            if mac.is_none() || row.State == NlnsIncomplete || row.State == NlnsUnreachable {
                continue;
            }
            out.push(DeviceObservation {
                ip: ip.to_string(),
                mac,
                name: None,
                online: row.State == NlnsReachable,
            });
        }
        FreeMibTable(table as _);
        if !n.local_mac.is_empty() {
            let name = std::env::var("COMPUTERNAME").unwrap_or_else(|_| "This computer".into());
            for subnet in &n.subnets {
                out.push(DeviceObservation {
                    ip: subnet.address.to_string(),
                    mac: Some(n.local_mac.clone()),
                    name: Some(name.clone()),
                    online: true,
                });
            }
        }
        Ok(out)
    }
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
    local: Ipv4Addr,
) -> Result<Option<DeviceObservation>, String> {
    if !allowed(IpAddr::V4(ip), n) {
        return Err("Target outside selected LAN".into());
    }
    unsafe {
        let address = |ip: Ipv4Addr| SOCKADDR_IN {
            sin_family: AF_INET,
            sin_addr: IN_ADDR {
                S_un: IN_ADDR_0 {
                    S_addr: u32::from_ne_bytes(ip.octets()),
                },
            },
            ..Default::default()
        };
        let mut row = MIB_IPNET_ROW2 {
            Address: SOCKADDR_INET { Ipv4: address(ip) },
            InterfaceIndex: n.adapter_index,
            ..Default::default()
        };
        let source = SOCKADDR_INET {
            Ipv4: address(local),
        };
        let result = ResolveIpNetEntry2(&mut row, Some(&source));
        if result != NO_ERROR {
            return match result.0 {
                67 | 1168 | 1460 | 1231 | 65 | 121 => Ok(None),
                _ => Err(format!("ARP resolution failed ({})", result.0)),
            };
        }
        Ok(
            mac_string(&row.PhysicalAddress[..(row.PhysicalAddressLength as usize).min(32)]).map(
                |mac| DeviceObservation {
                    ip: ip.to_string(),
                    mac: Some(mac),
                    name: None,
                    online: true,
                },
            ),
        )
    }
}

/// Pace requests globally; Windows resolution calls run on a small bounded worker pool.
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
        assert!(mac_string(&[0; 6]).is_none());
        assert!(mac_string(&[0xff; 6]).is_none());
    }
}
