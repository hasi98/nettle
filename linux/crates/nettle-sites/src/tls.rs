// SPDX-License-Identifier: GPL-3.0-or-later
//! Finds the name of the server in the first message of a TLS connection.

use crate::domain::is_host_name;
use crate::{Parse, Reader};

/// No real first message is larger. A larger one is `Invalid`.
pub const MAX_HELLO: usize = 32 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hello {
    /// Lower case, without a dot at the end. None if the program does not say it.
    pub name: Option<String>,
    /// The message has an ECH extension. Then `name` can be a stand-in, such as
    /// `cloudflare-ech.com`. But Chrome and Firefox always send this extension, with random content
    /// if they do not use ECH, and it looks the same: never block because of it. False can also mean
    /// that the message was cut off before it.
    pub ech: bool,
}

/// `stream`: all bytes that the program has sent on the connection so far. Gives the name as soon as
/// it is there, also if the rest of the message is missing.
pub fn parse(stream: &[u8]) -> Parse<Hello> {
    let mut message = Vec::new();
    let mut r = Reader(stream);
    while !r.0.is_empty() && message.len() < 4 + MAX_HELLO {
        // A record with a part of the handshake, whose version starts with 3.
        if r.0[0] != 22 || r.0.get(1).is_some_and(|b| *b != 3) {
            return Parse::Invalid;
        }
        if r.take(3).is_none() {
            break;
        }
        let Some(len) = r.number(2) else { break };
        if len == 0 || len > 1 << 14 {
            return Parse::Invalid;
        }
        message.extend_from_slice(r.take(len as usize).unwrap_or_else(|| std::mem::take(&mut r.0)));
        // What follows the message belongs to something else.
        if message.get(1..4).is_some_and(|len| message.len() - 4 >= Reader(len).number(3).unwrap_or(0) as usize) {
            break;
        }
    }
    parse_message(&message)
}

/// The message without the records of TLS around it, as QUIC sends it.
pub(crate) fn parse_message(message: &[u8]) -> Parse<Hello> {
    if message.first().is_some_and(|b| *b != 1) {
        return Parse::Invalid;
    }
    let mut r = Reader(message);
    let Some(len) = r.number(4).map(|n| (n & 0xff_ffff) as usize) else { return Parse::NeedMore };
    if len > MAX_HELLO {
        return Parse::Invalid;
    }
    let cut = r.0.len() < len;
    r.0 = &r.0[..len.min(r.0.len())];
    let mut hello = Hello { name: None, ech: false };
    match read(r, len, &mut hello) {
        Some(true) => Parse::Done(hello),
        None if hello.name.is_some() => Parse::Done(hello),
        None if cut => Parse::NeedMore,
        _ => Parse::Invalid,
    }
}

/// Some(true) if the message is complete, Some(false) if it is wrong, None if it ends too early.
/// `len` is the length that it should have.
fn read(mut r: Reader, len: usize, hello: &mut Hello) -> Option<bool> {
    let available = r.0.len();
    // Version and random bytes, session id, cipher suites, compression.
    r.take(34)?;
    r.prefixed(1)?;
    r.prefixed(2)?;
    r.prefixed(1)?;
    if r.0.is_empty() && available == len {
        return Some(true);
    }
    let extensions = r.number(2)? as usize;
    if extensions != len - (available - r.0.len()) {
        return Some(false);
    }
    while !r.0.is_empty() {
        let kind = r.number(2)?;
        let data = r.prefixed(2)?;
        match kind {
            0 if hello.name.is_none() => hello.name = server_name(data),
            0xfe0d => hello.ech = true,
            _ => {}
        }
    }
    (available == len).then_some(true)
}

fn server_name(data: &[u8]) -> Option<String> {
    let mut r = Reader(Reader(data).prefixed(2)?);
    if r.number(1)? != 0 {
        return None;
    }
    let name = r.prefixed(2)?;
    let name = name.strip_suffix(b".").unwrap_or(name);
    is_host_name(name).then(|| String::from_utf8_lossy(name).to_ascii_lowercase())
}
