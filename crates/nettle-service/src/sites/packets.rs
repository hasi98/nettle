// SPDX-License-Identifier: GPL-3.0-or-later
//! Finds the name of the website in outbound packets, and makes the answers for blocked ones.
//!
//! Pure logic over bytes. What is not understood passes unchanged. The only packets that wait are
//! the parts of a ClientHello whose name has not arrived yet: `HOLD` at most, and `MAX_HELD` at once.
use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use nettle_sites::{dns, quic, tls, Parse};

use crate::divert::Address;
use crate::speed_primitives::{packet_tuple, FlowTuple};

pub const HOLD: Duration = Duration::from_millis(50);
const MAX_HELD: usize = 64;
const MAX_PIECES: usize = 32;
/// Segments that may be the later part of a ClientHello whose start is still to come. They are sent
/// on at once, and only a copy stays.
const MAX_EARLY: usize = 64;
const EARLY: Duration = Duration::from_secs(1);
const MAX_QUIC: usize = 256;
const QUIC: Duration = Duration::from_secs(5);

const TCP: u8 = 6;
const UDP: u8 = 17;
const SYN: u8 = 2;
const RST: u8 = 4;
const ACK: u8 = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Via {
    Dns,
    Tls,
    Quic,
}

/// Whether to block a name that this connection asks for.
pub type Judge<'a> = dyn FnMut(&str, Via, &FlowTuple) -> bool + 'a;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Send it on as it is.
    Pass,
    /// Do not send it. What is to be sent instead, or later, comes from here.
    Taken,
}

pub struct Packet {
    pub bytes: Vec<u8>,
    pub address: Address,
}

/// Outbound, and not a fragment.
struct View<'a> {
    flow: FlowTuple,
    v6: bool,
    source: &'a [u8],
    target: &'a [u8],
    transport: &'a [u8],
}

impl<'a> View<'a> {
    fn new(packet: &'a [u8]) -> Option<Self> {
        let flow = packet_tuple(packet, true)?;
        let v6 = packet[0] >> 4 == 6;
        let size = |at: usize| usize::from(u16::from_be_bytes([packet[at], packet[at + 1]]));
        let (source, target, start, end) = if v6 {
            (8..24, 24..40, 40, 40 + size(4))
        } else {
            (12..16, 16..20, usize::from(packet[0] & 15) * 4, size(2))
        };
        Some(Self {
            flow,
            v6,
            source: &packet[source],
            target: &packet[target],
            transport: &packet[start..end],
        })
    }

    fn number(&self, at: usize) -> u32 {
        let bytes = self.transport.get(at..at + 4).and_then(|b| b.try_into().ok());
        u32::from_be_bytes(bytes.unwrap_or_default())
    }

    fn payload(&self) -> &'a [u8] {
        let t = self.transport;
        let range = if self.flow.protocol == TCP {
            usize::from(t[12] >> 4) * 4..t.len()
        } else {
            8..usize::from(u16::from_be_bytes([t[4], t[5]]))
        };
        t.get(range).unwrap_or_default()
    }

    /// A packet back to the program, or on to the server. `transport` has no ports and no checksum.
    fn answer(&self, address: &Address, to_program: bool, mut transport: Vec<u8>) -> Packet {
        let mut ports = [&self.transport[..2], &self.transport[2..4]];
        let mut ends = [self.source, self.target];
        if to_program {
            ports.reverse();
            ends.reverse();
        }
        transport[..2].copy_from_slice(ports[0]);
        transport[2..4].copy_from_slice(ports[1]);
        let protocol = self.flow.protocol;
        let len = transport.len() as u16;
        let sum = checksum(&[ends[0], ends[1], &[0, protocol], &len.to_be_bytes(), &transport]);
        let at = if protocol == TCP { 16 } else { 6 };
        // In UDP a zero means that there is none.
        let sum = if protocol == UDP && sum == 0 { u16::MAX } else { sum };
        transport[at..at + 2].copy_from_slice(&sum.to_be_bytes());

        let mut bytes = if self.v6 {
            let mut header = vec![0x60, 0, 0, 0, 0, 0, protocol, 64];
            header[4..6].copy_from_slice(&len.to_be_bytes());
            header
        } else {
            // "Do not fragment", as the number of the packet is 0.
            let mut header = vec![0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, protocol, 0, 0];
            header[2..4].copy_from_slice(&(len + 20).to_be_bytes());
            let sum = checksum(&[&header, ends[0], ends[1]]);
            header[10..].copy_from_slice(&sum.to_be_bytes());
            header
        };
        bytes.extend([ends[0], ends[1], &transport].concat());
        Packet { bytes, address: answer_address(address, to_program) }
    }

    /// A reset. `seq` is what the other side expects next, or it would ignore it.
    fn reset(&self, address: &Address, to_program: bool, seq: u32, ack: u32) -> Packet {
        let mut segment = vec![0; 20];
        segment[4..8].copy_from_slice(&seq.to_be_bytes());
        segment[8..12].copy_from_slice(&ack.to_be_bytes());
        segment[12] = 0x50;
        segment[13] = RST | ACK;
        self.answer(address, to_program, segment)
    }

    /// Ends the connection on both sides. The server has everything before `start`, and the program
    /// has sent everything before `end`.
    fn resets(&self, address: &Address, start: u32, end: u32) -> [Packet; 2] {
        let ack = self.number(8);
        [self.reset(address, true, ack, end), self.reset(address, false, start, ack)]
    }
}

/// The address of WinDivert for a new packet on the same adapter.
fn answer_address(address: &Address, to_program: bool) -> Address {
    const OUTBOUND: u8 = 2;
    const IPV6: u8 = 16;
    /// The checksums of the packet are there and right: IP, TCP and UDP.
    const CHECKSUMS: u8 = 32 | 64 | 128;
    let mut new = *address;
    new.0[10] = address.0[10] & IPV6 | CHECKSUMS | if to_program { 0 } else { OUTBOUND };
    new
}

/// All parts but the last have an even length.
fn checksum(parts: &[&[u8]]) -> u16 {
    let words = parts.iter().flat_map(|p| p.chunks(2));
    let mut sum: u64 = words
        .map(|w| u64::from(u16::from_be_bytes([w[0], w.get(1).copied().unwrap_or(0)])))
        .sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

struct Piece {
    /// In the ClientHello.
    at: usize,
    payload: Vec<u8>,
    /// None if it was sent already.
    packet: Option<Packet>,
}

struct Held {
    start: u32,
    since: Instant,
    /// By position.
    pieces: Vec<Piece>,
}

impl Held {
    fn add(&mut self, piece: Piece) {
        let at = self.pieces.partition_point(|p| p.at <= piece.at);
        self.pieces.insert(at, piece);
    }
    fn is_full(&self) -> bool {
        self.pieces.len() > MAX_PIECES
            || self.pieces.iter().map(|p| p.payload.len()).sum::<usize>() > tls::MAX_HELLO
    }
    fn end(&self) -> usize {
        self.pieces.iter().map(|p| p.at + p.payload.len()).max().unwrap_or(0)
    }
    /// As far as there is no gap.
    fn stream(&self) -> Vec<u8> {
        let mut stream = Vec::new();
        for piece in &self.pieces {
            let Some(known) = stream.len().checked_sub(piece.at) else {
                break;
            };
            stream.extend_from_slice(piece.payload.get(known..).unwrap_or_default());
        }
        stream
    }
    fn release(self, out: &mut Vec<Packet>) {
        out.extend(self.pieces.into_iter().filter_map(|p| p.packet));
    }
}

struct Early {
    flow: FlowTuple,
    seq: u32,
    payload: Vec<u8>,
    seen: Instant,
}

enum Quic {
    Reading(Box<quic::Initials>),
    Allowed,
    Blocked,
}

/// What must be remembered between packets.
#[derive(Default)]
pub struct Inspector {
    held: HashMap<FlowTuple, Held>,
    early: VecDeque<Early>,
    quic: HashMap<FlowTuple, (Instant, Quic)>,
}

impl Inspector {
    /// Looks at one outbound packet. Everything in `out` is to be sent, before the packet itself.
    pub fn inspect(
        &mut self,
        packet: &[u8],
        address: &Address,
        now: Instant,
        judge: &mut Judge,
        out: &mut Vec<Packet>,
    ) -> Verdict {
        let Some(view) = View::new(packet) else {
            return Verdict::Pass;
        };
        match (view.flow.protocol, view.flow.remote_port) {
            (UDP, 53) => dns_udp(&view, address, judge, out),
            (TCP, 53) => dns_tcp(&view, address, judge, out),
            (TCP, 443) => self.hello(&view, packet, address, now, judge, out),
            (UDP, 443) => self.quic(&view, now, judge),
            _ => Verdict::Pass,
        }
    }

    /// When the next held packets must go.
    pub fn deadline(&self) -> Option<Instant> {
        self.held.values().map(|h| h.since + HOLD).min()
    }

    /// Gives back what was held for long enough.
    pub fn expire(&mut self, now: Instant, out: &mut Vec<Packet>) {
        let is_over = |h: &Held| now >= h.since + HOLD;
        let over: Vec<FlowTuple> =
            self.held.iter().filter(|(_, h)| is_over(h)).map(|(flow, _)| *flow).collect();
        for flow in over {
            self.release(&flow, out);
        }
    }

    pub fn release_all(&mut self, out: &mut Vec<Packet>) {
        for (_, held) in self.held.drain() {
            held.release(out);
        }
    }

    fn release(&mut self, flow: &FlowTuple, out: &mut Vec<Packet>) {
        if let Some(held) = self.held.remove(flow) {
            held.release(out);
        }
    }

    fn hello(
        &mut self,
        view: &View,
        packet: &[u8],
        address: &Address,
        now: Instant,
        judge: &mut Judge,
        out: &mut Vec<Packet>,
    ) -> Verdict {
        let payload = view.payload();
        if payload.is_empty() || !is_open(view) {
            return Verdict::Pass;
        }
        let flow = view.flow;
        let seq = view.number(4);
        let piece = |at| Piece {
            at,
            payload: payload.into(),
            packet: Some(Packet { bytes: packet.into(), address: *address }),
        };
        let is_start = payload.len() > 5 && payload[..2] == [22, 3] && payload[5] == 1;
        if is_start {
            // A connection of before with the same ports.
            self.release(&flow, out);
            let mut held = Held { start: seq, since: now, pieces: Vec::new() };
            self.early.retain(|e| {
                let at = e.seq.wrapping_sub(seq) as usize;
                let fits = e.flow == flow && at <= tls::MAX_HELLO && now < e.seen + EARLY;
                if fits {
                    held.add(Piece { at, payload: e.payload.clone(), packet: None });
                }
                !fits
            });
            if held.pieces.is_empty() {
                // Nearly always the whole message is in one packet.
                match tls::parse(payload) {
                    Parse::NeedMore if self.held.len() < MAX_HELD => {}
                    Parse::Done(hello) if is_blocked(&hello, &flow, judge) => {
                        let end = seq.wrapping_add(payload.len() as u32);
                        out.extend(view.resets(address, seq, end));
                        return Verdict::Taken;
                    }
                    _ => return Verdict::Pass,
                }
            }
            held.add(piece(0));
            self.held.insert(flow, held);
        } else {
            let at = self.held.get(&flow).map(|h| seq.wrapping_sub(h.start) as usize);
            match (at, self.held.get_mut(&flow)) {
                (Some(at), Some(held)) if at <= tls::MAX_HELLO => held.add(piece(at)),
                _ => {
                    self.remember(flow, seq, payload, now);
                    return Verdict::Pass;
                }
            }
        }

        let Some(held) = self.held.get(&flow) else {
            return Verdict::Pass;
        };
        match tls::parse(&held.stream()) {
            Parse::NeedMore if !held.is_full() && self.held.len() <= MAX_HELD => {}
            Parse::Done(hello) if is_blocked(&hello, &flow, judge) => {
                let end = held.start.wrapping_add(held.end() as u32);
                out.extend(view.resets(address, held.start, end));
                self.held.remove(&flow);
            }
            _ => self.release(&flow, out),
        }
        Verdict::Taken
    }

    fn remember(&mut self, flow: FlowTuple, seq: u32, payload: &[u8], now: Instant) {
        // Later parts are small, as the filter only takes the last segment.
        if payload.len() > 1500 {
            return;
        }
        while self.early.len() >= MAX_EARLY
            || self.early.front().is_some_and(|e| now >= e.seen + EARLY)
        {
            self.early.pop_front();
        }
        self.early.push_back(Early { flow, seq, payload: payload.into(), seen: now });
    }

    /// The program changes to TCP when nobody answers. While the name is not known the packets pass:
    /// the server cannot finish without the rest.
    fn quic(&mut self, view: &View, now: Instant, judge: &mut Judge) -> Verdict {
        if self.quic.len() >= MAX_QUIC && !self.quic.contains_key(&view.flow) {
            self.quic.retain(|_, (since, _)| now < *since + QUIC);
            if self.quic.len() >= MAX_QUIC {
                let oldest = self.quic.iter().min_by_key(|(_, (since, _))| *since);
                if let Some(flow) = oldest.map(|(flow, _)| *flow) {
                    self.quic.remove(&flow);
                }
            }
        }
        let new = || (now, Quic::Reading(Box::default()));
        let (since, state) = self.quic.entry(view.flow).or_insert_with(new);
        if now >= *since + QUIC {
            (*since, *state) = new();
        }
        if let Quic::Reading(initials) = state {
            match initials.push(view.payload()) {
                Parse::NeedMore => {}
                Parse::Done(hello)
                    if hello.name.as_ref().is_some_and(|n| judge(n, Via::Quic, &view.flow)) =>
                {
                    *state = Quic::Blocked;
                }
                _ => *state = Quic::Allowed,
            }
        }
        if matches!(state, Quic::Blocked) {
            Verdict::Taken
        } else {
            Verdict::Pass
        }
    }
}

/// In the middle of a connection.
fn is_open(view: &View) -> bool {
    view.transport[13] & (SYN | RST | ACK) == ACK
}

fn is_blocked(hello: &tls::Hello, flow: &FlowTuple, judge: &mut Judge) -> bool {
    hello.name.as_ref().is_some_and(|name| judge(name, Via::Tls, flow))
}

fn dns_udp(view: &View, address: &Address, judge: &mut Judge, out: &mut Vec<Packet>) -> Verdict {
    let query = dns::parse_query(view.payload());
    let Some(query) = query.filter(|q| judge(&q.name, Via::Dns, &view.flow)) else {
        return Verdict::Pass;
    };
    let refusal = query.refusal();
    let mut datagram = vec![0; 8];
    datagram[4..6].copy_from_slice(&(refusal.len() as u16 + 8).to_be_bytes());
    datagram.extend(refusal);
    out.push(view.answer(address, true, datagram));
    Verdict::Taken
}

/// DNS over TCP is rare, so a reset is enough.
fn dns_tcp(view: &View, address: &Address, judge: &mut Judge, out: &mut Vec<Packet>) -> Verdict {
    let payload = view.payload();
    if payload.is_empty() || !is_open(view) {
        return Verdict::Pass;
    }
    let mut blocked = false;
    let mut rest = payload;
    while let Parse::Done((query, used)) = dns::parse_tcp(rest) {
        blocked |= judge(&query.name, Via::Dns, &view.flow);
        rest = &rest[used..];
    }
    // Some programs send the length in a segment of its own.
    if rest.len() == payload.len() {
        blocked = dns::parse_query(payload).is_some_and(|q| judge(&q.name, Via::Dns, &view.flow));
    }
    if !blocked {
        return Verdict::Pass;
    }
    let seq = view.number(4);
    out.extend(view.resets(address, seq, seq.wrapping_add(payload.len() as u32)));
    Verdict::Taken
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub fn address(v6: bool) -> Address {
        let mut address = Address::default();
        // Outbound, and the interface.
        address.0[10] = 2 | if v6 { 16 } else { 0 };
        address.0[16] = 5;
        address
    }

    fn ip(v6: bool, protocol: u8, transport: Vec<u8>) -> Vec<u8> {
        let mut p;
        if v6 {
            p = vec![0x60, 0, 0, 0, 0, 0, protocol, 128];
            p[4..6].copy_from_slice(&(transport.len() as u16).to_be_bytes());
            for last in [2, 1] {
                p.extend([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, last]);
            }
        } else {
            p = vec![0x45, 0, 0, 0, 0, 1, 0x40, 0, 128, protocol, 0, 0, 192, 168, 1, 2, 1, 2, 3, 4];
            p[2..4].copy_from_slice(&(transport.len() as u16 + 20).to_be_bytes());
        }
        p.extend(transport);
        p
    }

    pub fn udp(v6: bool, port: u16, payload: &[u8]) -> Vec<u8> {
        let mut t = vec![0xc0, 0];
        t.extend(port.to_be_bytes());
        t.extend((payload.len() as u16 + 8).to_be_bytes());
        t.extend([0, 0]);
        t.extend(payload);
        ip(v6, UDP, t)
    }

    pub fn tcp(v6: bool, port: u16, seq: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
        let mut t = vec![0xc0, 0];
        t.extend(port.to_be_bytes());
        t.extend(seq.to_be_bytes());
        t.extend(7000u32.to_be_bytes());
        t.extend([0x50, flags, 1, 0, 0, 0, 0, 0]);
        t.extend(payload);
        ip(v6, TCP, t)
    }

    pub fn query(name: &str) -> Vec<u8> {
        let mut out = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            out.push(label.len() as u8);
            out.extend(label.as_bytes());
        }
        out.extend([0, 0, 1, 0, 1]);
        out
    }

    /// `filler` bytes stand in front of the name.
    pub fn hello(name: &str, filler: usize) -> Vec<u8> {
        let mut extensions = vec![0, 51];
        extensions.extend((filler as u16).to_be_bytes());
        extensions.resize(4 + filler, 7);
        let len = name.len() as u16;
        extensions.extend([0, 0]);
        extensions.extend((len + 5).to_be_bytes());
        extensions.extend((len + 3).to_be_bytes());
        extensions.push(0);
        extensions.extend(len.to_be_bytes());
        extensions.extend(name.as_bytes());
        let mut body = vec![3, 3];
        body.resize(34, 9);
        body.extend([0, 0, 2, 0x13, 1, 1, 0]);
        body.extend((extensions.len() as u16).to_be_bytes());
        body.extend(extensions);
        let mut record = vec![22, 3, 1];
        record.extend((body.len() as u16 + 4).to_be_bytes());
        record.extend((1 << 24 | body.len() as u32).to_be_bytes());
        record.extend(body);
        record
    }

    /// The Initial packet of the standards, for example.com.
    pub fn initial(version: u8) -> Vec<u8> {
        let text = match version {
            1 => include_str!("../../../nettle-sites/src/quic-v1.hex"),
            _ => include_str!("../../../nettle-sites/src/quic-v2.hex"),
        };
        let digits: Vec<u32> = text.chars().filter_map(|c| c.to_digit(16)).collect();
        digits.chunks(2).map(|c| (c[0] << 4 | c[1]) as u8).collect()
    }

    /// Blocks names with "bad", and example.com.
    struct Pc {
        inspector: Inspector,
        now: Instant,
        judged: Vec<(String, Via)>,
        out: Vec<Packet>,
    }
    impl Pc {
        fn new() -> Self {
            Self {
                inspector: Inspector::default(),
                now: Instant::now(),
                judged: Vec::new(),
                out: Vec::new(),
            }
        }
        fn send(&mut self, packet: &[u8]) -> Verdict {
            self.out.clear();
            let judged = &mut self.judged;
            let mut judge = |name: &str, via, _: &FlowTuple| {
                judged.push((name.into(), via));
                name.contains("bad") || name == "example.com"
            };
            let address = address(packet[0] >> 4 == 6);
            self.inspector.inspect(packet, &address, self.now, &mut judge, &mut self.out)
        }
        fn bytes(&self) -> Vec<Vec<u8>> {
            self.out.iter().map(|p| p.bytes.clone()).collect()
        }
    }

    /// Checks addresses, checksums and direction, and gives ports and the rest of the transport part.
    fn check(packet: &Packet, to_program: bool) -> (u16, u16, Vec<u8>) {
        let bytes = &packet.bytes;
        let v6 = bytes[0] >> 4 == 6;
        let view = View::new(bytes).expect("a whole packet");
        let program: &[u8] = &ip(v6, TCP, vec![])[if v6 { 8..24 } else { 12..16 }];
        let (from, to) = if to_program { (view.target, view.source) } else { (view.source, view.target) };
        assert!(from == program && to != program);
        if !v6 {
            assert_eq!((checksum(&[&bytes[..20]]), usize::from(bytes[3])), (0, bytes.len() & 0xff));
        }
        let t = view.transport;
        let len = (t.len() as u16).to_be_bytes();
        assert_eq!(checksum(&[view.source, view.target, &[0, view.flow.protocol], &len, t]), 0);
        let flags = 32 | 64 | 128 | if v6 { 16 } else { 0 } | if to_program { 0 } else { 2 };
        assert_eq!((packet.address.0[10], packet.address.0[16]), (flags, 5));
        (view.flow.local_port, view.flow.remote_port, t.to_vec())
    }

    fn assert_resets(out: &[Packet], start: u32, end: u32) {
        let [program, server] = out else { panic!("{} packets", out.len()) };
        let numbers = |t: &[u8]| [4, 8].map(|at| u32::from_be_bytes(t[at..at + 4].try_into().unwrap()));
        let (from, to, t) = check(program, true);
        assert_eq!((from == 443 || from == 53, to, t.len(), t[13]), (true, 0xc000, 20, RST | ACK));
        assert_eq!(numbers(&t), [7000, end]);
        let (from, _, t) = check(server, false);
        assert_eq!((from, t[13], numbers(&t)), (0xc000, RST | ACK, [start, 7000]));
    }

    #[test]
    fn dns_questions() {
        for v6 in [false, true] {
            let mut pc = Pc::new();
            assert_eq!(pc.send(&udp(v6, 53, &query("good.com"))), Verdict::Pass);
            assert!(pc.out.is_empty());
            assert_eq!(pc.send(&udp(v6, 53, &query("www.bad.com"))), Verdict::Taken);
            let (from, to, t) = check(&pc.out[0], true);
            assert_eq!((pc.out.len(), from, to), (1, 53, 0xc000));
            let refusal = dns::parse_query(&query("www.bad.com")).unwrap().refusal();
            assert_eq!(t[8..], refusal);
            assert_eq!(usize::from(u16::from_be_bytes([t[4], t[5]])), t.len());

            // Over TCP: in one segment, two questions, and the length in a segment of its own.
            let framed = |name| dns::tcp_frame(&query(name));
            assert_eq!(pc.send(&tcp(v6, 53, 100, ACK, &framed("good.com"))), Verdict::Pass);
            let two = [framed("good.com"), framed("bad.com")].concat();
            assert_eq!(pc.send(&tcp(v6, 53, 100, ACK, &two)), Verdict::Taken);
            assert_resets(&pc.out, 100, 100 + two.len() as u32);
            assert_eq!(pc.send(&tcp(v6, 53, 100, ACK, &two[..2])), Verdict::Pass);
            assert_eq!(pc.send(&tcp(v6, 53, 102, ACK, &query("bad.com"))), Verdict::Taken);
        }
    }

    #[test]
    fn a_hello_in_one_segment() {
        for v6 in [false, true] {
            let mut pc = Pc::new();
            assert_eq!(pc.send(&tcp(v6, 443, 5, ACK, &hello("good.com", 9))), Verdict::Pass);
            let bad = hello("bad.com", 9);
            // The numbers start again at 0 in the middle.
            let seq = u32::MAX - 3;
            assert_eq!(pc.send(&tcp(v6, 443, seq, ACK | 8, &bad)), Verdict::Taken);
            assert_resets(&pc.out, seq, seq.wrapping_add(bad.len() as u32));
            assert!(pc.inspector.held.is_empty() && pc.inspector.deadline().is_none());
        }
    }

    #[test]
    fn a_hello_in_two_segments() {
        for (name, order) in [("good.com", [0, 1]), ("bad.com", [0, 1]), ("good.com", [1, 0]), ("bad.com", [1, 0])] {
            let mut pc = Pc::new();
            let message = hello(name, 1700);
            let start = u32::MAX - 1000;
            let (one, two) = message.split_at(1460);
            let packets = [
                tcp(false, 443, start, ACK, one),
                tcp(false, 443, start.wrapping_add(1460), ACK | 8, two),
            ];
            let first = pc.send(&packets[order[0]]);
            assert!(pc.out.is_empty());
            // A part without its start is sent on at once. The start waits.
            assert_eq!(first, if order[0] == 0 { Verdict::Taken } else { Verdict::Pass });
            assert_eq!(pc.send(&packets[order[1]]), Verdict::Taken);
            if name == "bad.com" {
                assert_resets(&pc.out, start, start.wrapping_add(message.len() as u32));
            } else if order[0] == 0 {
                assert_eq!(pc.bytes(), packets);
            } else {
                assert_eq!(pc.bytes(), packets[..1]);
            }
            assert_eq!(pc.judged, [(name.to_string(), Via::Tls)]);
            assert!(pc.inspector.held.is_empty());
        }
    }

    #[test]
    fn a_hello_waits_only_a_short_time_and_not_for_too_many() {
        let mut pc = Pc::new();
        let message = hello("bad.com", 1700);
        let first = tcp(false, 443, 1, ACK, &message[..1460]);
        assert_eq!(pc.send(&first), Verdict::Taken);
        let mut out = Vec::new();
        pc.inspector.expire(pc.now + HOLD / 2, &mut out);
        assert!(out.is_empty() && pc.inspector.deadline() == Some(pc.now + HOLD));
        pc.inspector.expire(pc.now + HOLD, &mut out);
        assert_eq!(out[0].bytes, first);
        assert!(pc.inspector.deadline().is_none());

        let from = |port: u16| {
            let mut packet = first.clone();
            packet[20..22].copy_from_slice(&port.to_be_bytes());
            packet
        };
        for port in 1..=MAX_HELD as u16 {
            assert_eq!(pc.send(&from(port)), Verdict::Taken);
        }
        assert_eq!(pc.send(&from(1000)), Verdict::Pass);
        let mut out = Vec::new();
        pc.inspector.release_all(&mut out);
        assert_eq!(out.len(), MAX_HELD);

        // More and more without a name.
        let mut pc = Pc::new();
        let mut long = hello("bad.com", 20_000);
        long[3..5].copy_from_slice(&16_000u16.to_be_bytes());
        pc.send(&tcp(false, 443, 0, ACK, &long[..100]));
        let mut kept = 1;
        for i in 1..100 {
            pc.send(&tcp(false, 443, i * 100, ACK, &long[i as usize * 100..][..100]));
            kept += 1;
            if !pc.out.is_empty() {
                break;
            }
        }
        assert_eq!((kept, pc.out.len()), (MAX_PIECES + 1, MAX_PIECES + 1));
        // Later data of any connection is remembered, but not without end.
        for i in 0..1000 {
            assert_eq!(pc.send(&tcp(false, 443, 1 << 20 | i, ACK | 8, &[1; 900])), Verdict::Pass);
        }
        assert_eq!(pc.inspector.early.len(), MAX_EARLY);
    }

    #[test]
    fn quic_of_both_versions() {
        for (version, v6) in [(1, false), (2, false), (1, true)] {
            let mut pc = Pc::new();
            let packet = udp(v6, 443, &initial(version));
            assert_eq!(pc.send(&packet), Verdict::Taken);
            assert_eq!(pc.send(&packet), Verdict::Taken);
            assert!(pc.out.is_empty());
            assert_eq!(pc.judged, [("example.com".into(), Via::Quic)], "decided once");
            pc.now += QUIC;
            pc.send(&packet);
            assert_eq!(pc.judged.len(), 2);

            let mut damaged = initial(version);
            damaged[700] ^= 1;
            assert_eq!(Pc::new().send(&udp(v6, 443, &damaged)), Verdict::Pass);
        }
        let mut pc = Pc::new();
        let mut packet = udp(false, 443, &initial(1));
        for port in 1..1000u16 {
            packet[20..22].copy_from_slice(&port.to_be_bytes());
            pc.send(&packet);
        }
        assert_eq!(pc.inspector.quic.len(), MAX_QUIC);
    }

    #[test]
    fn odd_packets_pass() {
        let mut pc = Pc::new();
        let good = tcp(false, 443, 1, ACK, &hello("bad.com", 9));
        let with = |at: usize, value: u8| {
            let mut packet = good.clone();
            packet[at] = value;
            packet
        };
        // A fragment, another protocol, another port, SYN, RST, no ACK, a header that is too long.
        for packet in [with(6, 0x20), with(9, 50), with(23, 1), with(33, 0x12), with(33, 0x14), with(33, 0), with(32, 0xf0)] {
            let long = packet[32] == 0xf0;
            assert_eq!(pc.send(&packet), Verdict::Pass);
            assert!(pc.out.is_empty() && (long || pc.judged.is_empty()));
        }
        let seeds = [
            good.clone(),
            tcp(true, 53, 1, ACK, &dns::tcp_frame(&query("bad.com"))),
            udp(false, 53, &query("bad.com")),
            udp(true, 443, &initial(2)),
        ];
        // Whatever comes: no panic, and nothing is lost without an answer.
        let mut random = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = |n: usize| {
            random ^= random << 13;
            random ^= random >> 7;
            random ^= random << 17;
            (random >> 16) as usize % n
        };
        for round in 0..40_000 {
            let mut packet = seeds[if round % 20 == 0 { 3 } else { next(3) }].clone();
            for _ in 0..=next(3) {
                let at = next(packet.len());
                match next(3) {
                    0 => packet.truncate(at + 1),
                    1 => packet[at] = next(256) as u8,
                    _ => packet[at] ^= 1 << next(8),
                }
            }
            pc.send(&packet);
            for answer in &pc.out {
                assert!(packet_tuple(&answer.bytes, true).is_some());
            }
        }
    }
}
