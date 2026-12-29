// SPDX-License-Identifier: GPL-3.0-or-later
//! Reads DNS questions and answers those about blocked names.

use crate::domain::parents;
use crate::{Parse, Reader};
use std::fmt::Write;

pub const A: u16 = 1;
pub const AAAA: u16 = 28;
/// The answers can hold a key for ECH, which hides the name from [`crate::tls`].
pub const SVCB: u16 = 64;
pub const HTTPS: u16 = 65;
const OPT: u16 = 41;
const IN: u16 = 1;
/// Seconds. Short, so that allowing a website works soon.
const TTL: u32 = 10;
const NXDOMAIN: u8 = 3;

/// Firefox does not turn on encrypted DNS by itself if this name does not exist.
pub const FIREFOX_CANARY: &str = "use-application-dns.net";

/// Servers for encrypted DNS that browsers know, mostly from Chromium's list. Browsers that switch
/// to them by themselves go back to normal DNS when they are blocked. If the user, or Windows,
/// is set to use one of them only, no name resolves any more.
pub const ENCRYPTED_DNS: &[&str] = &[
    "chrome.cloudflare-dns.com",
    "chromium.dns.nextdns.io",
    "cloudflare-dns.com",
    "dns.adguard-dns.com",
    "dns.google",
    "dns.levonet.sk",
    "dns.nextdns.io",
    "dns.quad9.net",
    "dns10.quad9.net",
    "dns11.quad9.net",
    "doh-01.spectrum.com",
    "doh-02.spectrum.com",
    "doh.cleanbrowsing.org",
    "doh.cox.net",
    "doh.dns.sb",
    "doh.familyshield.opendns.com",
    "doh.opendns.com",
    "doh.quickline.ch",
    "doh.xfinity.com",
    "firefox.dns.nextdns.io",
    "mozilla.cloudflare-dns.com",
    "odvr.nic.cz",
    "protective.joindns4.eu",
    "public.dns.iij.jp",
];

/// `name` in lower case, without a dot at the end.
pub fn is_encrypted_dns(name: &str) -> bool {
    parents(name).any(|name| ENCRYPTED_DNS.contains(&name))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Query {
    pub id: u16,
    /// Lower case, without a dot at the end. Unusual bytes are written as `\ddd`. Empty for the root.
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
    pub edns: bool,
    /// The DO bit of EDNS.
    dnssec: bool,
    flags: [u8; 2],
    question: Vec<u8>,
}

/// One message without the length that TCP puts in front. None for everything that is not a normal
/// query with one question.
pub fn parse_query(message: &[u8]) -> Option<Query> {
    let mut r = Reader(message);
    let id = r.number(2)? as u16;
    let flags: [u8; 2] = r.take(2)?.try_into().ok()?;
    // A query (QR), and the normal kind (opcode).
    if flags[0] & 0xf8 != 0 || r.number(6)? != 0x1_0000_0000 {
        return None;
    }
    let extra = r.number(2)?;
    let start = r.0;
    let mut name = String::new();
    loop {
        let label = match r.number(1)? as usize {
            0 => break,
            len @ 1..=63 => r.take(len)?,
            _ => return None,
        };
        if start.len() - r.0.len() > 254 {
            return None;
        }
        if !name.is_empty() {
            name.push('.');
        }
        for b in label {
            match b {
                b'.' | b'\\' | ..=b' ' | 0x7f.. => write!(name, "\\{b:03}").ok()?,
                _ => name.push(b.to_ascii_lowercase() as char),
            }
        }
    }
    let (qtype, qclass) = (r.number(2)? as u16, r.number(2)? as u16);
    let question = start[..start.len() - r.0.len()].to_vec();
    let opt = find_opt(r, extra);
    let dnssec = opt.is_some_and(|ttl| ttl & 0x8000 != 0);
    Some(Query { id, name, qtype, qclass, edns: opt.is_some(), dnssec, flags, question })
}

/// The TTL field of the OPT record. The other records here are rare, such as signatures.
fn find_opt(mut r: Reader, records: u64) -> Option<u64> {
    for _ in 0..records {
        let start = r.0;
        loop {
            match r.number(1)? as usize {
                0 => break,
                len @ 1..=63 => r.take(len)?,
                0xc0.. => {
                    r.take(1)?;
                    break;
                }
                _ => return None,
            };
        }
        let root = start[0] == 0;
        let kind = r.number(2)? as u16;
        r.take(2)?;
        let ttl = r.number(4)?;
        r.prefixed(2)?;
        if root && kind == OPT {
            return Some(ttl);
        }
    }
    None
}

/// The first message in what a program sent over TCP, and how many bytes it takes up. There can be
/// more after it. `Invalid` also for a complete message that is not a normal query.
pub fn parse_tcp(stream: &[u8]) -> Parse<(Query, usize)> {
    let mut r = Reader(stream);
    let Some(len) = r.number(2) else { return Parse::NeedMore };
    if len < 12 {
        return Parse::Invalid;
    }
    let Some(message) = r.take(len as usize) else { return Parse::NeedMore };
    match parse_query(message) {
        Some(query) => Parse::Done((query, 2 + message.len())),
        None => Parse::Invalid,
    }
}

/// Puts the length for TCP in front of a refusal.
pub fn tcp_frame(message: &[u8]) -> Vec<u8> {
    let len = u16::try_from(message.len()).unwrap_or(u16::MAX);
    [&len.to_be_bytes(), &message[..usize::from(len)]].concat()
}

impl Query {
    /// The answer for a blocked name: `0.0.0.0`, `::`, or that there is no such record. Not more
    /// than 310 bytes.
    pub fn refusal(&self) -> Vec<u8> {
        let canary = self.name == FIREFOX_CANARY;
        let address: &[u8] = match self.qtype {
            _ if canary || self.qclass != IN => &[],
            A => &[0; 4],
            AAAA => &[0; 16],
            _ => &[],
        };
        let mut out = self.id.to_be_bytes().to_vec();
        // An answer that offers recursion, with RD and CD as in the question.
        out.push(0x80 | self.flags[0] & 0x01);
        out.push(0x80 | self.flags[1] & 0x10 | if canary { NXDOMAIN } else { 0 });
        out.extend([0, 1, 0, !address.is_empty() as u8, 0, 0, 0, self.edns as u8]);
        out.extend(&self.question);
        if !address.is_empty() {
            // The name is the one at byte 12.
            out.extend([0xc0, 12]);
            out.extend(self.qtype.to_be_bytes());
            out.extend(IN.to_be_bytes());
            out.extend(TTL.to_be_bytes());
            out.extend((address.len() as u16).to_be_bytes());
            out.extend(address);
        }
        if self.edns {
            out.push(0);
            out.extend(OPT.to_be_bytes());
            out.extend(1232u16.to_be_bytes());
            out.extend([0, 0, (self.dnssec as u8) << 7, 0, 0, 0]);
        }
        out
    }
}
