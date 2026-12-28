// SPDX-License-Identifier: GPL-3.0-or-later

//! The kernel's side of blocked countries, the question about new programs, and the VPN guard.
//! `countries.rs`, `ask.rs` and `vpn_guard.rs` decide what it should do.
//!
//! As with blocks, people choose paths and the kernel knows file identities. Whatever a program needs
//! to pass is loaded before the feature that would stop it is switched on.

use std::collections::{HashMap, HashSet};
use std::fs::Metadata;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use libbpf_rs::{MapCore, MapFlags, MapHandle};
use nettle_core::firewall::current_exe_path;

use crate::enforce::{keeps_reachable, key_of, network_of, AppKey, REACHABLE_PATHS};

// All of these are in bpf/nettled.bpf.c.
pub const ASK: u32 = 1;
pub const COUNTRIES: u32 = 2;
pub const VPN_GUARD: u32 = 4;
const GUARD_LAN: u32 = 8;
const MAY_CONNECT: u8 = 1;
const ANY_COUNTRY: u8 = 2;
const VPN_PROGRAM: u8 = 4;
const ALWAYS_FREE: u8 = 8;
const DNS_SERVER: u8 = 1;
const OWN_ADDRESS: u8 = 2;
const PROTECTION_LEN: usize = 16;
const RANGE_LEN: usize = 24;
pub const REFUSAL_LEN: usize = 48;
const MAX_ADDRESSES: usize = 1000;

pub struct ShieldMaps {
    pub protection: MapHandle,
    pub programs: MapHandle,
    pub ranges: MapHandle,
    pub addresses: MapHandle,
}

/// The first address, with IPv4 as ::ffff:a.b.c.d, and how many bits of it count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Prefix {
    pub address: [u8; 16],
    pub bits: u8,
}

impl Prefix {
    /// `struct range`. The number of the set is always compared.
    fn raw(self, set: u32) -> [u8; RANGE_LEN] {
        let mut raw = [0; RANGE_LEN];
        raw[..4].copy_from_slice(&(32 + u32::from(self.bits)).to_ne_bytes());
        raw[4..8].copy_from_slice(&set.to_ne_bytes());
        raw[8..].copy_from_slice(&self.address);
        raw
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Guard {
    pub adapter: String,
    pub programs: HashSet<String>,
    pub allow_lan: bool,
}

/// What tells that a file is still the same one.
type Stamp = (u64, u64, i64, i64);

fn stamp(m: &Metadata) -> Stamp {
    (m.dev(), m.ino(), m.ctime(), m.ctime_nsec())
}

#[derive(Default)]
struct Inner {
    /// The programs that may connect while new ones are asked about. `None` is off.
    allowed: Option<HashSet<String>>,
    /// The programs that blocked countries do not apply to. `None` is off.
    excepted: Option<HashSet<String>>,
    guard: Option<Guard>,
    /// The interface of the VPN, or 0 while it is down.
    vpn: u32,
    /// The set of ranges in use.
    set: u32,
    /// Identities seen on running programs, by path.
    running: HashMap<String, HashSet<AppKey>>,
    /// Identities of files, so that not every file has to be opened again and again.
    files: HashMap<String, (Stamp, AppKey)>,
    kernel: Option<(MapHandle, MapHandle, MapHandle)>,
    loaded: HashMap<AppKey, u8>,
    loaded_addresses: HashMap<[u8; 16], u8>,
    loaded_protection: Option<[u8; PROTECTION_LEN]>,
    error: Option<String>,
}

fn refused(e: libbpf_rs::Error) -> String {
    format!("The kernel did not accept the change: {e}")
}

impl Inner {
    fn features(&self) -> u32 {
        let guard = match &self.guard {
            Some(guard) if guard.allow_lan => VPN_GUARD | GUARD_LAN,
            Some(_) => VPN_GUARD,
            None => 0,
        };
        guard | if self.allowed.is_some() { ASK } else { 0 } | if self.excepted.is_some() { COUNTRIES } else { 0 }
    }

    fn protection(&self) -> [u8; PROTECTION_LEN] {
        let mut raw = [0; PROTECTION_LEN];
        let fields = [network_of(std::process::id()), self.vpn, self.features(), self.set];
        raw.as_chunks_mut().0.iter_mut().zip(fields).for_each(|(to, field)| *to = field.to_ne_bytes());
        raw
    }

    fn flags(&self, path: &str) -> u8 {
        if self.features() == 0 {
            return 0;
        }
        let named = |list: Option<&HashSet<String>>| list.is_some_and(|list| list.contains(path));
        let flag = |on: bool, flag: u8| if on { flag } else { 0 };
        flag(named(self.allowed.as_ref()), MAY_CONNECT)
            | flag(named(self.excepted.as_ref()), ANY_COUNTRY)
            | flag(named(self.guard.as_ref().map(|g| &g.programs)), VPN_PROGRAM)
            | flag(current_exe_path().is_some_and(|own| own == Path::new(path)) || keeps_reachable(path), ALWAYS_FREE)
    }

    fn key_of_file(&mut self, path: &str) -> Option<AppKey> {
        let now = std::fs::metadata(path).ok().map(|m| stamp(&m))?;
        if let Some((_, key)) = self.files.get(path).filter(|(before, _)| *before == now) {
            return Some(*key);
        }
        let key = key_of(Path::new(path))?;
        self.files.insert(path.into(), (now, key));
        Some(key)
    }

    fn wanted(&mut self) -> HashMap<AppKey, u8> {
        let mut paths: HashSet<String> = self.running.keys().cloned().collect();
        paths.extend(REACHABLE_PATHS.map(String::from));
        paths.extend(current_exe_path().and_then(|own| own.to_str().map(String::from)));
        let lists = [self.allowed.as_ref(), self.excepted.as_ref(), self.guard.as_ref().map(|g| &g.programs)];
        paths.extend(lists.into_iter().flatten().flatten().cloned());

        let mut wanted: HashMap<AppKey, u8> = HashMap::new();
        for path in paths {
            let flags = self.flags(&path);
            if flags == 0 {
                self.files.remove(&path);
                continue;
            }
            // The file on disk may not have run yet, for example after an update.
            let file = self.key_of_file(&path);
            for key in self.running.get(&path).into_iter().flatten().copied().chain(file) {
                *wanted.entry(key).or_default() |= flags;
            }
        }
        wanted
    }

    fn sync(&mut self) -> Result<(), String> {
        let result = self.load();
        if let Some(error) = result.as_ref().err().filter(|e| self.error.as_ref() != Some(e)) {
            tracing::error!(%error, "Could not apply the protection");
        }
        self.error = result.as_ref().err().cloned();
        result
    }

    fn load(&mut self) -> Result<(), String> {
        if self.kernel.is_none() {
            return Ok(());
        }
        let on = self.features() != 0;
        let (programs, addresses) = if on { (self.wanted(), known_addresses()) } else { Default::default() };
        let protection = self.protection();
        let Some((state, program_map, address_map)) = &self.kernel else { return Ok(()) };
        for (key, flags) in &programs {
            // One that may do less than before waits until the end.
            let more = self.loaded.get(key).is_none_or(|before| before | flags != *before);
            if more {
                program_map.update(key, &[*flags], MapFlags::ANY).map_err(refused)?;
                self.loaded.insert(*key, *flags);
            }
        }
        for (address, kind) in &addresses {
            if self.loaded_addresses.get(address) != Some(kind) {
                address_map.update(address, &[*kind], MapFlags::ANY).map_err(refused)?;
                self.loaded_addresses.insert(*address, *kind);
            }
        }
        if self.loaded_protection != Some(protection) {
            state.update(&0u32.to_ne_bytes(), &protection, MapFlags::ANY).map_err(refused)?;
            self.loaded_protection = Some(protection);
        }
        for key in self.loaded.keys().copied().collect::<Vec<_>>() {
            match programs.get(&key) {
                None => {
                    program_map.delete(&key).map_err(refused)?;
                    self.loaded.remove(&key);
                }
                Some(flags) if self.loaded[&key] != *flags => {
                    program_map.update(&key, &[*flags], MapFlags::ANY).map_err(refused)?;
                    self.loaded.insert(key, *flags);
                }
                Some(_) => {}
            }
        }
        for address in self.loaded_addresses.keys().copied().collect::<Vec<_>>() {
            if !addresses.contains_key(&address) {
                address_map.delete(&address).map_err(refused)?;
                self.loaded_addresses.remove(&address);
            }
        }
        Ok(())
    }
}

#[derive(Default)]
struct Ranges {
    kernel: Option<MapHandle>,
    set: u32,
    list: Vec<Prefix>,
}

#[derive(Default)]
pub struct Shield {
    inner: Mutex<Inner>,
    /// Loading many ranges takes a moment. New programs must not wait for it.
    ranges: Mutex<Ranges>,
}

impl Shield {
    fn inner(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Loads everything. Call before the kernel programs start, so that nothing slips through.
    pub fn connect(&self, maps: ShieldMaps) -> Result<(), String> {
        let list = {
            let mut ranges = self.ranges.lock().unwrap_or_else(|e| e.into_inner());
            ranges.kernel = Some(maps.ranges);
            std::mem::take(&mut ranges.list)
        };
        self.set_ranges(list)?;
        let mut inner = self.inner();
        inner.kernel = Some((maps.protection, maps.programs, maps.addresses));
        inner.vpn = inner.guard.as_ref().map_or(0, |guard| index_if_up(&guard.adapter));
        inner.sync()
    }

    pub fn is_active(&self) -> bool {
        self.inner().kernel.is_some()
    }

    pub fn error(&self) -> Option<String> {
        self.inner().error.clone()
    }

    /// A program at `path` is running with this identity. An updated program that may connect has to
    /// wait only for this.
    pub fn announce(&self, path: &str, key: AppKey) {
        let mut inner = self.inner();
        if !inner.running.entry(path.to_string()).or_default().insert(key) {
            return;
        }
        let flags = inner.flags(path) | inner.loaded.get(&key).copied().unwrap_or(0);
        if inner.loaded.get(&key).copied().unwrap_or(0) == flags {
            return;
        }
        let Some((_, programs, _)) = &inner.kernel else { return };
        match programs.update(&key, &[flags], MapFlags::ANY) {
            Ok(()) => {
                inner.loaded.insert(key, flags);
            }
            Err(error) => tracing::error!(%error, path, "A program could not be allowed"),
        }
    }

    /// Paths of all programs that used the network since the service started.
    pub fn seen(&self) -> Vec<String> {
        self.inner().running.keys().cloned().collect()
    }

    pub fn set_allowed(&self, allowed: Option<HashSet<String>>) -> Result<(), String> {
        let mut inner = self.inner();
        inner.allowed = allowed;
        inner.sync()
    }

    pub fn set_excepted(&self, excepted: Option<HashSet<String>>) -> Result<(), String> {
        let mut inner = self.inner();
        inner.excepted = excepted;
        inner.sync()
    }

    pub fn set_guard(&self, guard: Option<Guard>) -> Result<(), String> {
        let mut inner = self.inner();
        inner.vpn = guard.as_ref().map_or(0, |guard| index_if_up(&guard.adapter));
        inner.guard = guard;
        inner.sync()
    }

    /// Frees the network at once.
    pub fn off(&self) -> Result<(), String> {
        let mut inner = self.inner();
        (inner.allowed, inner.excepted, inner.guard, inner.vpn) = (None, None, None, 0);
        inner.sync()
    }

    /// Replaces the blocked addresses. The old ones count until all new ones are there, and stay when
    /// the kernel refuses the new ones.
    pub fn set_ranges(&self, list: Vec<Prefix>) -> Result<(), String> {
        let mut ranges = self.ranges.lock().unwrap_or_else(|e| e.into_inner());
        let Some(kernel) = &ranges.kernel else {
            ranges.list = list;
            return Ok(());
        };
        let (old, new) = (ranges.set, ranges.set.wrapping_add(1));
        for (i, prefix) in list.iter().enumerate() {
            if let Err(error) = kernel.update(&prefix.raw(new), &[1], MapFlags::ANY) {
                list[..i].iter().for_each(|loaded| _ = kernel.delete(&loaded.raw(new)));
                return Err(format!("The kernel did not accept the list of addresses: {error}"));
            }
        }
        {
            let mut inner = self.inner();
            inner.set = new;
            if let Err(error) = inner.sync() {
                // The number in the kernel may be the old one, so both lists have to stay.
                inner.set = if inner.loaded_protection == Some(inner.protection()) { new } else { old };
                if inner.set == old {
                    drop(inner);
                    list.iter().for_each(|loaded| _ = kernel.delete(&loaded.raw(new)));
                    return Err(error);
                }
            }
        }
        // A packet may be in the middle of a look at the old list.
        std::thread::sleep(Duration::from_millis(10));
        // Numbers are not used again, so one that stays behind does nothing.
        ranges.list.iter().for_each(|prefix| _ = kernel.delete(&prefix.raw(old)));
        (ranges.set, ranges.list) = (new, list);
        Ok(())
    }

    /// Notices programs that were replaced on disk, and other DNS servers.
    pub fn tick(&self) {
        let mut inner = self.inner();
        // After an error also when everything is off, so that nothing stays blocked.
        if inner.features() != 0 || inner.error.is_some() {
            let _ = inner.sync();
        }
    }

    /// Many VPNs make their interface again each time they connect. Call it often.
    pub fn follow_vpn(&self) {
        let mut inner = self.inner();
        let Some(guard) = &inner.guard else { return };
        let vpn = index_if_up(&guard.adapter);
        if vpn == inner.vpn {
            return;
        }
        tracing::info!("The VPN is {}", if vpn == 0 { "down, so the internet is blocked" } else { "up" });
        inner.vpn = vpn;
        let raw = inner.protection();
        let Some((state, ..)) = &inner.kernel else { return };
        match state.update(&0u32.to_ne_bytes(), &raw, MapFlags::ANY) {
            Ok(()) => inner.loaded_protection = Some(raw),
            Err(e) => inner.error = Some(refused(e)),
        }
    }
}

/// The number of an interface, or 0 while it cannot be used.
pub fn index_if_up(name: &str) -> u32 {
    let read = |file: &str| std::fs::read_to_string(format!("/sys/class/net/{name}/{file}")).unwrap_or_default();
    let flags = u32::from_str_radix(read("flags").trim().trim_start_matches("0x"), 16).unwrap_or(0);
    // Most tunnels say "unknown" here.
    let usable = flags & 1 != 0 && !matches!(read("operstate").trim(), "down" | "lowerlayerdown" | "notpresent");
    if usable { read("ifindex").trim().parse().unwrap_or(0) } else { 0 }
}

pub fn mapped(ip: IpAddr) -> [u8; 16] {
    match ip {
        IpAddr::V4(ip) => ip.to_ipv6_mapped().octets(),
        IpAddr::V6(ip) => ip.octets(),
    }
}

fn servers_in(text: &str) -> impl Iterator<Item = IpAddr> + '_ {
    text.lines().filter_map(|line| {
        let mut words = line.split_whitespace();
        let address = words.next().filter(|word| *word == "nameserver").and(words.next())?;
        address.split('%').next()?.parse().ok()
    })
}

/// Each once.
pub fn dns_servers() -> Vec<IpAddr> {
    let mut servers = Vec::new();
    // The second one lists what systemd-resolved asks. The first then only names this computer.
    for file in ["/etc/resolv.conf", "/run/systemd/resolve/resolv.conf"] {
        let text = std::fs::read_to_string(file).unwrap_or_default();
        for ip in servers_in(&text).map(|ip| ip.to_canonical()) {
            if !servers.contains(&ip) {
                servers.push(ip);
            }
        }
    }
    servers
}

/// The DNS servers, and the addresses of this computer.
fn known_addresses() -> HashMap<[u8; 16], u8> {
    let mut known: HashMap<_, _> = dns_servers().into_iter().map(|ip| (mapped(ip), DNS_SERVER)).collect();
    known.extend(crate::lan::own_addresses().into_iter().take(MAX_ADDRESSES).map(|ip| (mapped(ip), OWN_ADDRESS)));
    known
}

/// Something that the kernel program refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refusal {
    pub app: AppKey,
    pub address: IpAddr,
    pub pid: u32,
    pub why: u32,
    pub port: u16,
    pub protocol: u8,
}

impl Refusal {
    /// `struct refusal`.
    pub fn read(raw: &[u8]) -> Option<Self> {
        let raw: &[u8; REFUSAL_LEN] = raw.get(..REFUSAL_LEN)?.try_into().ok()?;
        let address: [u8; 16] = raw[16..32].try_into().ok()?;
        let number = |at: usize| u32::from_ne_bytes([raw[at], raw[at + 1], raw[at + 2], raw[at + 3]]);
        let address = Ipv6Addr::from(address);
        Some(Self {
            app: raw[..16].try_into().ok()?,
            address: address.to_ipv4_mapped().map_or(IpAddr::V6(address), |ip: Ipv4Addr| IpAddr::V4(ip)),
            pid: number(32),
            why: number(36),
            port: u16::from_ne_bytes([raw[40], raw[41]]),
            protocol: raw[42],
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layouts_match_the_kernel_program() {
        let program = include_str!("../bpf/nettled.bpf.c");
        for (name, size) in [("protection", PROTECTION_LEN), ("range", RANGE_LEN), ("refusal", REFUSAL_LEN)] {
            assert!(program.contains(&format!("_Static_assert(sizeof(struct {name}) == {size},")), "{name}");
        }
        for (name, value) in [
            ("ASK", ASK), ("COUNTRIES", COUNTRIES), ("VPN_GUARD", VPN_GUARD), ("GUARD_LAN", GUARD_LAN),
            ("MAY_CONNECT", MAY_CONNECT.into()), ("ANY_COUNTRY", ANY_COUNTRY.into()), ("VPN_PROGRAM", VPN_PROGRAM.into()),
            ("ALWAYS_FREE", ALWAYS_FREE.into()), ("DNS_SERVER", DNS_SERVER.into()), ("OWN_ADDRESS", OWN_ADDRESS.into()),
        ] {
            assert!(program.lines().any(|line| line == format!("#define {name} {value}")), "{name}");
        }
        let ip = "198.51.100.0".parse().unwrap();
        let raw = Prefix { address: mapped(ip), bits: 120 }.raw(7);
        assert_eq!((&raw[..4], &raw[4..8]), (&152u32.to_ne_bytes()[..], &7u32.to_ne_bytes()[..]));
        assert_eq!(raw[8..], [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 198, 51, 100, 0]);
    }

    #[test]
    fn reads_what_was_refused() {
        let mut raw = [0; REFUSAL_LEN];
        raw[..16].copy_from_slice(&[9; 16]);
        raw[16..32].copy_from_slice(&mapped("203.0.113.9".parse().unwrap()));
        raw[32..36].copy_from_slice(&77u32.to_ne_bytes());
        raw[36..40].copy_from_slice(&COUNTRIES.to_ne_bytes());
        raw[40..42].copy_from_slice(&443u16.to_ne_bytes());
        raw[42] = 17;
        let address = "203.0.113.9".parse().unwrap();
        let expected = Refusal { app: [9; 16], address, pid: 77, why: COUNTRIES, port: 443, protocol: 17 };
        assert_eq!(Refusal::read(&raw), Some(expected));
        assert_eq!(Refusal::read(&raw[..47]), None);
    }

    #[test]
    fn a_program_can_need_several_exceptions() {
        let list = |paths: &[&str]| paths.iter().map(|p| p.to_string()).collect::<HashSet<_>>();
        let mut inner = Inner { allowed: Some(list(&["/a"])), excepted: Some(list(&["/a", "/b"])), ..Inner::default() };
        assert_eq!((inner.features(), inner.flags("/a"), inner.flags("/b"), inner.flags("/c")), (3, 3, 2, 0));
        inner.guard = Some(Guard { adapter: "wg0".into(), programs: list(&["/b"]), allow_lan: true });
        assert_eq!((inner.features(), inner.flags("/b")), (15, 6));
        let own = current_exe_path().unwrap();
        assert_eq!(inner.flags(own.to_str().unwrap()), ALWAYS_FREE);
        (inner.allowed, inner.excepted, inner.guard) = (None, None, None);
        assert_eq!((inner.features(), inner.flags("/a"), inner.flags(own.to_str().unwrap())), (0, 0, 0));
    }

    #[test]
    fn finds_dns_servers() {
        let text = "# nameserver 1.1.1.1\nnameserver 9.9.9.9\nnameserver fe80::1%eth0\n nameserver\t2620:fe::fe # x\nnameserver\nsearch lan\n";
        let found: Vec<String> = servers_in(text).map(|ip| ip.to_string()).collect();
        assert_eq!(found, ["9.9.9.9", "fe80::1", "2620:fe::fe"]);
    }
}
