// SPDX-License-Identifier: GPL-3.0-or-later
//! Slows all internet traffic of this PC in one direction.
//!
//! One thread takes the packets from the driver as fast as they come. It sends small ones and those
//! within the limit on at once and puts the others in a queue, which a second thread empties at the
//! chosen speed. The queue is bounded in bytes and so in time; a packet that does not fit is lost,
//! which is how TCP learns to slow down.
#![cfg(windows)]

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::divert::{default_directory, Address, Divert, Handle};

/// Below the handles of the limits per app, which have 0: what those send on still comes here, and
/// what this one sends on is seen by neither.
const PRIORITY: i16 = -100;
/// Packets up to this size never wait and are never lost: they keep connections responsive.
const SMALL: usize = 128;
/// Unused time that may be caught up on. Longer than a coarse Windows sleep.
const BURST: Duration = Duration::from_millis(40);
/// How long a packet may wait. TCP needs about one round trip of queue to keep up its speed.
const MAX_WAIT_MS: u64 = 150;
const MIN_QUEUE: u64 = 32 * 1024;
const MAX_QUEUE: u64 = 32 * 1024 * 1024;
const BATCH: usize = 128;
const BUFFER: usize = 512 * 1024;
/// Sending wakes at most this often, for all packets that are due by then.
const TICK: Duration = Duration::from_millis(3);
/// The longest sleep, so that stopping is quick.
const NAP: Duration = Duration::from_millis(20);
const MAX_SKIPPED: usize = 32;

/// `skip` are the interfaces whose traffic is not counted. Everything that is never slowed is left
/// out here, so that it does not leave the kernel. A test of `ip.` or `tcp.` is false for a packet
/// without that header, also with `!=`.
fn filter(outbound: bool, skip: &[u32]) -> String {
    let (direction, side) = if outbound {
        ("outbound", "Dst")
    } else {
        ("inbound", "Src")
    };
    let mut filter = format!(
        "{direction} and !loopback and (\
         (ip.DstAddr < 224.0.0.0 and ip.{side}Addr < 224.0.0.0\
         {}) or ipv6.{side}Addr < fc00:0:0:0:0:0:0:0) and (\
         (!tcp and !udp) or tcp.{side}Port != 53 or (udp.{side}Port != 53\
         {}))",
        [
            ("10.0.0.0", "10.255.255.255"),
            ("169.254.0.0", "169.254.255.255"),
            ("172.16.0.0", "172.31.255.255"),
            ("192.168.0.0", "192.168.255.255")
        ]
        .map(|(from, to)| format!(" and (ip.{side}Addr < {from} or ip.{side}Addr > {to})"))
        .concat(),
        [67, 68, 546, 547]
            .map(|port| format!(" and udp.{side}Port != {port}"))
            .concat(),
    );
    for index in skip.iter().take(MAX_SKIPPED) {
        filter += &format!(" and ifIdx != {index}");
    }
    filter
}

/// The length of the first of the packets that follow each other in `bytes`.
fn packet_len(bytes: &[u8]) -> Option<usize> {
    let field = |at: usize| {
        Some(usize::from(u16::from_be_bytes([
            *bytes.get(at)?,
            *bytes.get(at + 1)?,
        ])))
    };
    let len = match bytes.first()? >> 4 {
        4 => field(2).filter(|len| *len >= 20)?,
        6 => 40 + field(4)?,
        _ => return None,
    };
    (len <= bytes.len()).then_some(len)
}

fn charge(due: &mut Instant, now: Instant, bytes: usize, rate: u64) {
    let base = (*due).max(now.checked_sub(BURST).unwrap_or(now));
    *due = base + Duration::from_nanos((bytes as u64).saturating_mul(1_000_000_000) / rate.max(1));
}

#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    Send,
    Queued,
    Lost,
}

struct Pacer {
    rate: u64,
    /// When the next packet may go: everything sent so far has used up the time until then.
    due: Instant,
    small_due: Instant,
    bytes: VecDeque<u8>,
    packets: VecDeque<(Address, usize)>,
    /// The other thread is sending packets that were in the queue, so later ones must wait.
    sending: bool,
}

impl Pacer {
    fn new(rate: u64, now: Instant) -> Self {
        Self {
            rate,
            due: now,
            small_due: now,
            bytes: VecDeque::new(),
            packets: VecDeque::new(),
            sending: false,
        }
    }

    fn room(&self) -> usize {
        (self.rate / 1000 * MAX_WAIT_MS).clamp(MIN_QUEUE, MAX_QUEUE) as usize
    }

    fn offer(&mut self, now: Instant, packet: &[u8], address: &Address) -> Verdict {
        if packet.len() <= SMALL {
            // Small packets may take at most half of the speed from the others, or a fast download
            // could stop all uploads with its confirmations.
            if self.small_due <= now {
                charge(&mut self.small_due, now, packet.len(), self.rate / 2);
                charge(&mut self.due, now, packet.len(), self.rate);
            }
            return Verdict::Send;
        }
        if self.packets.is_empty() && !self.sending && self.due <= now {
            charge(&mut self.due, now, packet.len(), self.rate);
            return Verdict::Send;
        }
        if !self.packets.is_empty() && self.bytes.len() + packet.len() > self.room() {
            return Verdict::Lost;
        }
        self.bytes.extend(packet);
        self.packets.push_back((*address, packet.len()));
        Verdict::Queued
    }

    /// Moves the packets that are due, or all with `flush`, to the end of `batch`.
    fn take(&mut self, now: Instant, flush: bool, batch: &mut Batch) {
        while let Some((address, len)) = self.packets.front() {
            if !(flush || self.due <= now) || batch.is_full(*len) {
                break;
            }
            let (address, len) = (*address, *len);
            self.packets.pop_front();
            let (first, second) = self.bytes.as_slices();
            let split = len.min(first.len());
            batch.bytes.extend_from_slice(&first[..split]);
            batch.bytes.extend_from_slice(&second[..len - split]);
            batch.addresses.push(address);
            self.bytes.drain(..len);
            charge(&mut self.due, now, len, self.rate);
        }
    }
}

#[derive(Default)]
struct Batch {
    bytes: Vec<u8>,
    addresses: Vec<Address>,
}

impl Batch {
    fn is_full(&self, next: usize) -> bool {
        !self.addresses.is_empty()
            && (self.addresses.len() >= BATCH || self.bytes.len() + next > BUFFER)
    }
    fn push(&mut self, bytes: &[u8], addresses: &[Address]) {
        self.bytes.extend_from_slice(bytes);
        self.addresses.extend_from_slice(addresses);
    }
    fn clear(&mut self) {
        self.bytes.clear();
        self.addresses.clear();
    }
}

struct Shared {
    handle: Handle,
    pacer: Mutex<Pacer>,
    filled: Condvar,
    stopping: AtomicBool,
    error: Mutex<Option<String>>,
}

impl Shared {
    fn pacer(&self) -> MutexGuard<'_, Pacer> {
        self.pacer.lock().unwrap_or_else(|e| e.into_inner())
    }
    fn is_stopping(&self) -> bool {
        self.stopping.load(Ordering::Acquire)
    }
    /// From now on Windows sends all traffic past this handle.
    fn release(&self) {
        let pacer = self.pacer();
        self.stopping.store(true, Ordering::Release);
        drop(pacer);
        self.handle.shutdown();
        self.filled.notify_all();
    }
    fn fail(&self, error: String) {
        tracing::warn!(error, "The speed limit of the computer stopped");
        self.error
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get_or_insert(error);
        self.release();
    }
}

/// Releases the traffic however a thread ends.
struct ReleaseOnExit(Arc<Shared>);
impl Drop for ReleaseOnExit {
    fn drop(&mut self) {
        self.0.release();
    }
}

/// Sends batches, and gives up when nothing can be sent for a while.
#[derive(Default)]
struct Sender {
    failed: Option<(Instant, u32)>,
}

impl Sender {
    fn send(&mut self, shared: &Shared, batch: &Batch) {
        if batch.addresses.is_empty() {
            return;
        }
        if shared
            .handle
            .send_batch(&batch.bytes, &batch.addresses)
            .is_ok()
        {
            self.failed = None;
            return;
        }
        // One refused packet, for example of a network that is gone, must not cost the others.
        let mut rest = &batch.bytes[..];
        let mut sent = false;
        for address in &batch.addresses {
            let Some(len) = packet_len(rest) else { break };
            sent |= shared.handle.send(&rest[..len], address).is_ok();
            rest = &rest[len..];
        }
        if sent {
            self.failed = None;
            return;
        }
        let (since, count) = self.failed.get_or_insert((Instant::now(), 0));
        *count += 1;
        if *count >= 50 && since.elapsed() > Duration::from_secs(3) && !shared.is_stopping() {
            shared.fail("Windows did not accept the packets back.".into());
        }
    }
}

fn receive(shared: &Shared) {
    let mut bytes = vec![0u8; BUFFER];
    let mut addresses = vec![Address::default(); BATCH];
    let mut now_batch = Batch::default();
    let mut sender = Sender::default();
    loop {
        let (len, count) = match shared.handle.recv_batch(&mut bytes, &mut addresses) {
            Ok(received) => received,
            Err(error) => {
                if !shared.is_stopping() {
                    shared.fail(format!("The driver stopped: {error}"));
                }
                return;
            }
        };
        now_batch.clear();
        let mut rest = &bytes[..len];
        let mut queued = false;
        let mut pacer = shared.pacer();
        let now = Instant::now();
        let mut left = &addresses[..count];
        while let Some((address, others)) = left.split_first() {
            let len = match packet_len(rest) {
                Some(len) if !shared.is_stopping() => len,
                // Not understood or not limited any more: send the rest as it came.
                _ => {
                    now_batch.push(rest, left);
                    break;
                }
            };
            let (packet, after) = rest.split_at(len);
            match pacer.offer(now, packet, address) {
                Verdict::Send => now_batch.push(packet, &[*address]),
                Verdict::Queued => queued = true,
                Verdict::Lost => {}
            }
            (rest, left) = (after, others);
        }
        drop(pacer);
        if queued {
            shared.filled.notify_one();
        }
        sender.send(shared, &now_batch);
    }
}

fn send_queued(shared: &Shared) {
    let mut batch = Batch::default();
    let mut sender = Sender::default();
    loop {
        batch.clear();
        let mut pacer = shared.pacer();
        pacer.sending = false;
        while pacer.packets.is_empty() {
            if shared.is_stopping() {
                return;
            }
            pacer = shared.filled.wait(pacer).unwrap_or_else(|e| e.into_inner());
        }
        let now = Instant::now();
        pacer.take(now, shared.is_stopping(), &mut batch);
        pacer.sending = !batch.addresses.is_empty();
        let wait = pacer.due.saturating_duration_since(now);
        drop(pacer);
        if batch.addresses.is_empty() {
            thread::sleep(wait.clamp(TICK, NAP));
        } else {
            sender.send(shared, &batch);
        }
    }
}

/// The running limit of one direction. Dropping it ends the limit and sends what was waiting.
pub struct DirectionLimit {
    shared: Arc<Shared>,
    threads: Vec<JoinHandle<()>>,
}

impl DirectionLimit {
    pub fn start(outbound: bool, skip: &[u32], rate: u64) -> Result<Self, String> {
        let directory = default_directory().map_err(|e| e.to_string())?;
        let api = Divert::load(&directory.join("WinDivert.dll")).map_err(|e| e.to_string())?;
        let handle = api
            .open(&filter(outbound, skip), 0, PRIORITY, 0)
            .map_err(|e| e.to_string())?;
        // Only a short wait for the thread below: about 70 ms of a full gigabit line.
        for (param, value) in [(0, 8192), (1, 500), (2, 8 * 1024 * 1024)] {
            let _ = handle.set_param(param, value);
        }
        let shared = Arc::new(Shared {
            handle,
            pacer: Mutex::new(Pacer::new(rate, Instant::now())),
            filled: Condvar::new(),
            stopping: AtomicBool::new(false),
            error: Mutex::new(None),
        });
        let mut limit = Self {
            shared,
            threads: Vec::new(),
        };
        for (name, work) in [
            ("nettle-computer-recv", receive as fn(&Shared)),
            ("nettle-computer-send", send_queued),
        ] {
            let guard = ReleaseOnExit(Arc::clone(&limit.shared));
            let thread = thread::Builder::new()
                .name(name.into())
                .spawn(move || work(&guard.0));
            limit.threads.push(thread.map_err(|e| e.to_string())?);
        }
        Ok(limit)
    }

    pub fn set_rate(&self, rate: u64) {
        self.shared.pacer().rate = rate;
    }

    /// Why it stopped by itself.
    pub fn failure(&self) -> Option<String> {
        let error = self
            .shared
            .error
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        error.or_else(|| {
            self.shared
                .is_stopping()
                .then(|| "The limiter stopped.".into())
        })
    }
}

impl Drop for DirectionLimit {
    fn drop(&mut self) {
        self.shared.release();
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MB: u64 = 1024 * 1024;

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    #[test]
    fn splits_a_batch_and_stops_at_what_it_does_not_understand() {
        let mut bytes = vec![0x45, 0, 0, 24];
        bytes.resize(24, 0);
        bytes.extend([0x60, 0, 0, 0, 0, 5]);
        bytes.resize(24 + 45, 0);
        assert_eq!(packet_len(&bytes), Some(24));
        assert_eq!(packet_len(&bytes[24..]), Some(45));
        for odd in [
            &bytes[..23],
            &bytes[24..60],
            &[][..],
            &[0x45],
            &[0x45, 0, 0, 0],
            &[0x60, 0, 0, 0, 0],
            &[0xff; 80],
        ] {
            assert_eq!(packet_len(odd), None, "{odd:?}");
        }
    }

    #[test]
    fn small_packets_never_wait_and_cannot_stop_the_others() {
        let start = Instant::now();
        let mut pacer = Pacer::new(64 * 1024, start);
        let address = Address::default();
        let mut sent = 0;
        // Ten times the limit in small packets, and always something big to send.
        for i in 0..10_000u64 {
            let now = start + ms(i);
            for _ in 0..5 {
                assert_eq!(pacer.offer(now, &[0; SMALL], &address), Verdict::Send);
            }
            if pacer.offer(now, &[0; 1000], &address) == Verdict::Send {
                sent += 1000;
            }
            let mut batch = Batch::default();
            pacer.take(now, false, &mut batch);
            sent += batch.bytes.len();
        }
        let expected = 10 * 32 * 1024;
        assert!(
            (expected * 9 / 10..expected * 12 / 10).contains(&sent),
            "{sent}"
        );
    }

    #[test]
    fn order_is_kept_and_a_stop_sends_everything() {
        let start = Instant::now();
        let mut pacer = Pacer::new(64 * 1024, start);
        let mut address = Address::default();
        let mut out = Vec::new();
        for i in 0..20u8 {
            address.0[0] = i;
            if pacer.offer(start, &[i; 1000], &address) == Verdict::Send {
                out.push(i);
            }
        }
        assert!(out.len() < 5);
        let mut batch = Batch::default();
        pacer.take(start, true, &mut batch);
        out.extend(batch.addresses.iter().map(|a| a.0[0]));
        assert_eq!(out, (0..20).collect::<Vec<_>>());
        assert_eq!(batch.bytes.last(), Some(&19));
        assert!(pacer.bytes.is_empty() && pacer.packets.is_empty());
        // A packet that is larger than the queue still gets through.
        pacer.due = start + ms(5);
        assert_eq!(pacer.offer(start, &[0; 60_000], &address), Verdict::Queued);
        assert_eq!(pacer.offer(start, &[0; 1000], &address), Verdict::Lost);
    }

    /// One TCP download through the limit: slow start, then one packet more per round trip, and half
    /// the speed after a loss. Returns the bytes per second of the second half.
    fn tcp_speed(rate: u64, line: u64, round_trip: Duration, sleep: Duration) -> u64 {
        const PACKET: usize = 1448;
        let start = Instant::now();
        let mut pacer = Pacer::new(rate, start);
        let mut on_the_way: VecDeque<(Instant, bool)> = VecDeque::new();
        let (mut window, mut threshold, mut in_flight) = (10.0f64, f64::MAX, 0u64);
        let (mut recover_until, mut next_send, mut delivered) = (start, start, 0u64);
        let step = Duration::from_micros(200);
        let steps = 20_000_000 / 200;
        let mut batch = Batch::default();
        for i in 0..steps {
            let now = start + step * i;
            while on_the_way.front().is_some_and(|(at, _)| *at <= now) {
                let (_, arrived) = on_the_way.pop_front().unwrap();
                in_flight -= 1;
                if arrived {
                    window += if window < threshold {
                        1.0
                    } else {
                        1.0 / window
                    };
                } else if now >= recover_until {
                    window = (window / 2.0).max(2.0);
                    threshold = window;
                    recover_until = now + round_trip;
                }
            }
            next_send = next_send.max(now);
            while in_flight < window as u64 && next_send < now + step {
                next_send += Duration::from_nanos(PACKET as u64 * 1_000_000_000 / line);
                in_flight += 1;
                match pacer.offer(now, &[0; PACKET], &Address::default()) {
                    Verdict::Send => {
                        on_the_way.push_back((now + round_trip, true));
                        delivered += if i > steps / 2 { PACKET as u64 } else { 0 };
                    }
                    Verdict::Queued => {}
                    Verdict::Lost => on_the_way.push_back((now + round_trip, false)),
                }
            }
            // The sending thread sleeps this long, however short the wait should be.
            if i % (sleep.as_micros() / step.as_micros()) as u32 == 0 {
                loop {
                    batch.clear();
                    pacer.take(now, false, &mut batch);
                    if batch.addresses.is_empty() {
                        break;
                    }
                    for _ in &batch.addresses {
                        on_the_way.push_back((now + round_trip, true));
                        delivered += if i > steps / 2 { PACKET as u64 } else { 0 };
                    }
                }
            }
            assert!(pacer.bytes.len() <= pacer.room());
        }
        delivered / 10
    }

    #[test]
    fn tcp_gets_close_to_the_limit_and_not_above() {
        // The last sleep is that of an old or busy Windows.
        for sleep in [ms(3), ms(16)] {
            for (rate, line, round_trip) in [
                (MB, 100 * MB, 20),
                (4 * MB, 100 * MB, 100),
                (50 * MB, 119 * MB, 10),
            ] {
                let speed = tcp_speed(rate, line, ms(round_trip), sleep);
                assert!(
                    speed >= rate * 85 / 100 && speed <= rate * 101 / 100,
                    "{speed} of {rate}, sleep {sleep:?}"
                );
            }
        }
    }

    #[test]
    fn only_internet_traffic_reaches_the_filter() {
        let out = filter(true, &[7, 12]);
        assert!(
            out.starts_with("outbound and !loopback and ((ip.DstAddr < 224.0.0.0 "),
            "{out}"
        );
        assert!(
            out.ends_with(" and ifIdx != 7 and ifIdx != 12") && !out.contains("Src"),
            "{out}"
        );
        let inbound = filter(false, &[]);
        assert!(
            inbound.contains("ip.SrcAddr < 10.0.0.0") && inbound.contains("udp.SrcPort != 53"),
            "{inbound}"
        );
        assert!(filter(true, &[1; 200]).len() < 1500);
    }

    /// Loads WinDivert.dll, but not the driver, so it changes nothing. Run it by hand:
    /// `cargo test -p nettle-service the_driver_accepts -- --ignored`
    #[test]
    #[ignore]
    fn the_driver_accepts_the_filter() {
        let api = Divert::load(
            &default_directory()
                .unwrap()
                .join("WinDivert.dll")
                .canonicalize()
                .unwrap(),
        )
        .unwrap();
        let packet = |version: u8, remote: &str, protocol: u8, port: u16, outbound: bool| {
            let mut p = if version == 4 {
                vec![0u8; 40]
            } else {
                vec![0u8; 60]
            };
            let len = p.len() as u16;
            let (source, target): (std::net::IpAddr, std::net::IpAddr) = if version == 4 {
                (
                    if outbound { "192.168.1.2" } else { remote }
                        .parse()
                        .unwrap(),
                    if outbound { remote } else { "192.168.1.2" }
                        .parse()
                        .unwrap(),
                )
            } else {
                (
                    if outbound { "2001:db8::2" } else { remote }
                        .parse()
                        .unwrap(),
                    if outbound { remote } else { "2001:db8::2" }
                        .parse()
                        .unwrap(),
                )
            };
            let transport = match (source, target) {
                (std::net::IpAddr::V4(s), std::net::IpAddr::V4(t)) => {
                    p[0] = 0x45;
                    p[2..4].copy_from_slice(&len.to_be_bytes());
                    p[8] = 64;
                    p[9] = protocol;
                    p[12..16].copy_from_slice(&s.octets());
                    p[16..20].copy_from_slice(&t.octets());
                    20
                }
                (std::net::IpAddr::V6(s), std::net::IpAddr::V6(t)) => {
                    p[0] = 0x60;
                    p[4..6].copy_from_slice(&(len - 40).to_be_bytes());
                    p[6] = protocol;
                    p[8..24].copy_from_slice(&s.octets());
                    p[24..40].copy_from_slice(&t.octets());
                    40
                }
                _ => unreachable!(),
            };
            let at = transport + if outbound { 2 } else { 0 };
            p[at..at + 2].copy_from_slice(&port.to_be_bytes());
            p[transport + 4..transport + 6].copy_from_slice(&20u16.to_be_bytes());
            p[transport + 12] = 0x50;
            let mut address = Address::default();
            // Outbound and IPv6 are bits of the flags at 10; the interface is at 16.
            address.0[10] = if outbound { 2 } else { 0 } | if version == 6 { 16 } else { 0 };
            address.0[16] = 5;
            (p, address)
        };
        for outbound in [true, false] {
            let open = filter(outbound, &[3]);
            let matches = |filter: &str, version, remote, protocol, port| {
                let (p, address) = packet(version, remote, protocol, port, outbound);
                api.matches(filter, &p, &address).unwrap()
            };
            for (version, remote) in [
                (4, "1.2.3.4"),
                (4, "9.255.255.255"),
                (4, "11.0.0.1"),
                (4, "172.32.0.1"),
                (4, "192.169.0.1"),
                (6, "2606:4700::1"),
            ] {
                assert!(matches(&open, version, remote, 6, 443), "{remote}");
                assert!(matches(&open, version, remote, 17, 443), "{remote}");
                assert!(matches(&open, version, remote, 50, 0), "{remote}");
                assert!(
                    !matches(&open, version, remote, 6, 53)
                        && !matches(&open, version, remote, 17, 53),
                    "{remote}"
                );
                assert!(!matches(&open, version, remote, 17, 547), "{remote}");
                assert!(
                    !matches(&filter(outbound, &[3, 5]), version, remote, 6, 443),
                    "{remote}"
                );
                assert!(
                    !matches(&filter(!outbound, &[]), version, remote, 6, 443),
                    "{remote}"
                );
            }
            for (version, remote) in [
                (4, "10.1.2.3"),
                (4, "172.31.255.255"),
                (4, "192.168.1.1"),
                (4, "169.254.1.1"),
                (4, "224.0.0.251"),
                (4, "255.255.255.255"),
                (6, "fe80::1"),
                (6, "fd00::1"),
                (6, "ff02::fb"),
            ] {
                assert!(!matches(&open, version, remote, 17, 443), "{remote}");
            }
        }
    }
}
