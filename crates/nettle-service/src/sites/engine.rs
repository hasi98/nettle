// SPDX-License-Identifier: GPL-3.0-or-later
//! Looks at DNS questions and the starts of connections with WinDivert, and blocks some.
//!
//! One thread takes the packets and decides. A second one sends on what waited for too long. When
//! one of them ends for any reason, Windows sends all traffic past this handle.
#![cfg(windows)]
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use nettle_core::app_id::{ProcessInspector, ProcessProbe, WindowsProcessInspector};

use super::packets::{Inspector, Packet, Verdict, Via};
use super::{hold, Engine, Policy, Reason, Seen};
use crate::divert::{default_directory, Address, Divert, Handle};
use crate::speed_primitives::FlowTuple;

/// Above the limits per app (0) and of the computer (-100): what this one sends on still comes to
/// them, and it never sees what it, or one of them, sent.
const PRIORITY: i16 = 100;
/// The largest packet that Windows knows.
const BUFFER: usize = 40 + 0xffff;

/// DNS, the first packets of QUIC 1 and 2, the start of a ClientHello, and what may be its end: a
/// last segment that does not start as TLS data does. Everything else never leaves the kernel.
const FILTER: &str = "outbound and !loopback and (\
    udp.DstPort == 53 \
    or (tcp.DstPort == 53 and tcp.PayloadLength > 0) \
    or (udp.DstPort == 443 and udp.PayloadLength >= 1200 \
        and udp.Payload[0] >= 0xC0 and udp.Payload[0] < 0xE0 \
        and (udp.Payload32[1b] == 1 or udp.Payload32[1b] == 0x6b3343cf)) \
    or (tcp.DstPort == 443 and tcp.PayloadLength > 5 and (\
        (tcp.Payload[0] == 22 and tcp.Payload[1] == 3 and tcp.Payload[5] == 1) \
        or (tcp.Psh and tcp.PayloadLength < 1400 and tcp.Payload16[0] != 0x1703))))";

/// The websites that Nettle itself uses: updates, block lists and country data. Windows looks names
/// up for all programs, so their DNS questions pass for everybody. Connections to them are only
/// let through for Nettle.
const OWN_HOSTS: [&str; 7] = [
    "adguardteam.github.io",
    "api.github.com",
    "cdn.jsdelivr.net",
    "download.db-ip.com",
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
];

/// `program` gives the path of the program of a connection, in lower case. It is only asked for the
/// few names where it matters.
fn is_blocked(
    policy: &Policy,
    name: &str,
    via: Via,
    program: impl FnOnce() -> Option<String>,
    seen: &Seen,
) -> bool {
    let Some((reason, entry)) = policy.reason(name) else {
        return false;
    };
    let is_own_host = OWN_HOSTS.contains(&name);
    if is_own_host && via == Via::Dns {
        return false;
    }
    if via == Via::Tls && (is_own_host || reason == Reason::EncryptedDns) {
        let Some(program) = program() else {
            return false;
        };
        // Encrypted DNS of Windows itself: without it no name works.
        let is_windows_dns = reason == Reason::EncryptedDns && program == policy.svchost;
        if policy.own.contains(&program) || is_windows_dns {
            return false;
        }
    }
    seen(name, reason, entry);
    true
}

fn program_of(flow: &FlowTuple) -> Option<String> {
    let flows = crate::speed_snapshot::existing_tcp_flows();
    let (pid, _) = flows.into_iter().find(|(_, other)| other == flow)?;
    match WindowsProcessInspector.probe(pid) {
        ProcessProbe::Alive { exe_path, .. } => Some(exe_path.to_lowercase()),
        _ => None,
    }
}

struct Shared {
    handle: Handle,
    policy: RwLock<Arc<Policy>>,
    seen: Seen,
    inspector: Mutex<Inspector>,
    /// Something waits, or it is over.
    held: Condvar,
    stopping: AtomicBool,
    error: Mutex<Option<String>>,
    /// Since when nothing could be sent, and how often.
    unsent: Mutex<Option<(Instant, u32)>>,
}

impl Shared {
    fn is_stopping(&self) -> bool {
        self.stopping.load(Ordering::Acquire)
    }
    /// From now on Windows sends all traffic past this handle.
    fn release(&self) {
        let inspector = hold(&self.inspector);
        self.stopping.store(true, Ordering::Release);
        drop(inspector);
        self.handle.shutdown();
        self.held.notify_all();
    }
    fn fail(&self, error: String) {
        tracing::warn!(error, "Blocking websites stopped");
        hold(&self.error).get_or_insert(error);
        self.release();
    }
    fn send(&self, bytes: &[u8], address: &Address) {
        let is_sent = self.handle.send(bytes, address).is_ok();
        let mut unsent = hold(&self.unsent);
        if is_sent {
            *unsent = None;
            return;
        }
        // One refused packet is normal, for example of a network that is gone.
        let (since, count) = unsent.get_or_insert((Instant::now(), 0));
        *count += 1;
        let is_broken = *count >= 50 && since.elapsed() > Duration::from_secs(3);
        drop(unsent);
        if is_broken && !self.is_stopping() {
            self.fail("Windows did not accept the packets back.".into());
        }
    }
    fn send_all(&self, packets: &mut Vec<Packet>) {
        for packet in packets.drain(..) {
            self.send(&packet.bytes, &packet.address);
        }
    }
}

/// Releases the traffic however a thread ends.
struct ReleaseOnExit(Arc<Shared>);
impl Drop for ReleaseOnExit {
    fn drop(&mut self) {
        self.0.release();
    }
}

fn receive(shared: &Shared) {
    let mut buffer = vec![0u8; BUFFER];
    let mut address = Address::default();
    let mut out = Vec::new();
    loop {
        let len = match shared.handle.recv(&mut buffer, &mut address) {
            Ok(len) => len,
            Err(error) => {
                if !shared.is_stopping() {
                    shared.fail(format!("The driver stopped: {error}"));
                }
                return;
            }
        };
        let packet = &buffer[..len];
        let mut verdict = Verdict::Pass;
        if !shared.is_stopping() {
            let policy = Arc::clone(&shared.policy.read().unwrap_or_else(|e| e.into_inner()));
            let mut judge = |name: &str, via, flow: &FlowTuple| {
                is_blocked(&policy, name, via, || program_of(flow), &shared.seen)
            };
            let mut inspector = hold(&shared.inspector);
            verdict = inspector.inspect(packet, &address, Instant::now(), &mut judge, &mut out);
            if inspector.deadline().is_some() {
                shared.held.notify_one();
            }
        }
        shared.send_all(&mut out);
        if verdict == Verdict::Pass {
            shared.send(packet, &address);
        }
    }
}

fn send_held(shared: &Shared) {
    let mut out = Vec::new();
    let mut inspector = hold(&shared.inspector);
    loop {
        if shared.is_stopping() {
            inspector.release_all(&mut out);
        } else {
            inspector.expire(Instant::now(), &mut out);
        }
        if !out.is_empty() {
            drop(inspector);
            shared.send_all(&mut out);
            inspector = hold(&shared.inspector);
            continue;
        }
        if shared.is_stopping() {
            return;
        }
        inspector = match inspector.deadline() {
            Some(at) => {
                let wait = at.saturating_duration_since(Instant::now());
                let result = shared.held.wait_timeout(inspector, wait);
                result.unwrap_or_else(|e| e.into_inner()).0
            }
            None => shared.held.wait(inspector).unwrap_or_else(|e| e.into_inner()),
        };
    }
}

pub struct WinDivert {
    shared: Arc<Shared>,
    threads: Vec<JoinHandle<()>>,
}

impl WinDivert {
    pub fn start(policy: Arc<Policy>, seen: Seen) -> Result<Self, String> {
        let directory = default_directory().map_err(|e| e.to_string())?;
        let api = Divert::load(&directory.join("WinDivert.dll")).map_err(|e| e.to_string())?;
        let handle = api.open(FILTER, 0, PRIORITY, 0).map_err(|e| e.to_string())?;
        // Packets, milliseconds and bytes that may wait for the thread below.
        for (param, value) in [(0, 2048), (1, 500), (2, 4 * 1024 * 1024)] {
            let _ = handle.set_param(param, value);
        }
        let shared = Arc::new(Shared {
            handle,
            policy: RwLock::new(policy),
            seen,
            inspector: Mutex::default(),
            held: Condvar::new(),
            stopping: AtomicBool::new(false),
            error: Mutex::new(None),
            unsent: Mutex::new(None),
        });
        let mut engine = Self { shared, threads: Vec::new() };
        for (name, work) in [
            ("nettle-sites-recv", receive as fn(&Shared)),
            ("nettle-sites-held", send_held),
        ] {
            let guard = ReleaseOnExit(Arc::clone(&engine.shared));
            let thread = thread::Builder::new().name(name.into()).spawn(move || work(&guard.0));
            engine.threads.push(thread.map_err(|e| e.to_string())?);
        }
        Ok(engine)
    }
}

impl Engine for WinDivert {
    fn set_policy(&self, policy: Arc<Policy>) {
        *self.shared.policy.write().unwrap_or_else(|e| e.into_inner()) = policy;
    }
    fn failure(&self) -> Option<String> {
        let error = hold(&self.shared.error).clone();
        error.or_else(|| self.shared.is_stopping().then(|| "Blocking websites stopped.".into()))
    }
}

impl Drop for WinDivert {
    fn drop(&mut self) {
        self.shared.release();
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::packets::tests::{address, hello, initial, query, tcp, udp};
    use super::super::tests::policy;
    use super::*;

    #[test]
    fn nettle_and_windows_are_not_locked_out() {
        let policy = policy(&["github.com", "ads.com"], true);
        let count = Arc::new(Mutex::new(0));
        let seen: Seen = {
            let count = Arc::clone(&count);
            Arc::new(move |_: &str, _, _: Option<&str>| *hold(&count) += 1)
        };
        let check = |name, via, program: Option<&str>| {
            is_blocked(&policy, name, via, || program.map(String::from), &seen)
        };
        let browser = Some(r"c:\browser.exe");
        let own = Some(policy.own[0].as_str());
        let svchost = Some(policy.svchost.as_str());
        assert!(!check("github.com", Via::Dns, None));
        assert!(!check("github.com", Via::Tls, own));
        assert!(!check("github.com", Via::Tls, None));
        assert_eq!(*hold(&count), 0);
        assert!(check("github.com", Via::Tls, browser));
        assert!(check("github.com", Via::Quic, None));
        assert!(check("gist.github.com", Via::Dns, None));
        assert!(check("ads.com", Via::Tls, own));
        assert!(check("dns.google", Via::Dns, None));
        assert!(check("dns.google", Via::Tls, browser));
        assert!(!check("dns.google", Via::Tls, svchost));
        assert!(check("ads.com", Via::Tls, svchost));
        assert!(!check("example.com", Via::Tls, browser));
        assert_eq!(*hold(&count), 7);
    }

    /// Loads WinDivert.dll, but not the driver, so it changes nothing. Run it by hand:
    /// `cargo test -p nettle-service the_driver_accepts -- --ignored`
    #[test]
    #[ignore]
    fn the_driver_accepts_the_filter() {
        let path = default_directory().unwrap().join("WinDivert.dll");
        let api = Divert::load(&path.canonicalize().unwrap()).unwrap();
        const ACK: u8 = 16;
        const PSH: u8 = 8;
        for v6 in [false, true] {
            let matches = |packet: Vec<u8>| api.matches(FILTER, &packet, &address(v6)).unwrap();
            assert!(matches(udp(v6, 53, &query("example.com"))));
            assert!(matches(tcp(v6, 53, 1, ACK, &[0, 1])));
            assert!(!matches(tcp(v6, 53, 1, ACK, &[])));
            assert!(!matches(udp(v6, 5353, &query("example.com"))));

            for version in [1, 2] {
                let packet = initial(version);
                assert!(matches(udp(v6, 443, &packet)), "version {version}");
                assert!(!matches(udp(v6, 443, &packet[..1199])));
                assert!(!matches(udp(v6, 444, &packet)));
                // Each byte of the version counts, and the first one of the packet.
                for (at, value) in [(0, 0x40), (0, 0xe0), (1, 7), (2, 7), (3, 7), (4, 7)] {
                    let mut other = packet.clone();
                    other[at] = value;
                    assert!(!matches(udp(v6, 443, &other)), "version {version}, byte {at}");
                }
            }

            let start = hello("example.com", 1700);
            let data = |first: [u8; 2], len: usize| [&first[..], &vec![7; len - 2]].concat();
            for (matched, port, flags, payload) in [
                (true, 443, ACK, start[..1460].to_vec()),
                (true, 443, ACK | PSH, start[1460..].to_vec()),
                (true, 443, ACK, start[..6].to_vec()),
                (false, 443, ACK, start[..5].to_vec()),
                (false, 8443, ACK, start[..1460].to_vec()),
                (false, 443, ACK, vec![]),
                (true, 443, ACK | PSH, data([1, 2], 1399)),
                (true, 443, ACK | PSH, data([0x17, 4], 100)),
                (false, 443, ACK | PSH, data([0x17, 3], 100)),
                (false, 443, ACK | PSH, data([1, 2], 1400)),
                (false, 443, ACK, data([1, 2], 100)),
            ] {
                let len = payload.len();
                assert_eq!(matches(tcp(v6, port, 1, flags, &payload)), matched, "{port} {flags} {len}");
            }
            let mut inbound = address(v6);
            inbound.0[10] &= !2;
            assert!(!api.matches(FILTER, &udp(v6, 53, &query("a.com")), &inbound).unwrap());
        }
    }
}
