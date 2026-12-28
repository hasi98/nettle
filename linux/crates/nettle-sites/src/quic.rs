// SPDX-License-Identifier: GPL-3.0-or-later
//! Finds the name of the server in the first packets of a QUIC connection (versions 1 and 2). They
//! are encrypted, but the key follows from the packet itself (RFC 9001 section 5, RFC 9369).

use crate::tls::{self, Hello, MAX_HELLO};
use crate::{Parse, Reader};
use ring::aead::quic::{HeaderProtectionKey, AES_128 as HEADER_AES_128};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_128_GCM, NONCE_LEN};
use ring::hkdf::{KeyType, Prk, Salt, HKDF_SHA256};

const V1: u32 = 1;
const V2: u32 = 0x6b33_43cf;
/// Datagrams and the packets in them. The name is in the first few.
const MAX_PACKETS: u32 = 32;
const TAG: usize = 16;

/// The first packets of one connection.
#[derive(Default)]
pub struct Initials {
    keys: Option<Keys>,
    packets: u32,
    /// The TLS message as far as it has arrived, and which of its bytes have.
    message: Vec<u8>,
    have: Vec<bool>,
}

struct Keys {
    packet: LessSafeKey,
    iv: [u8; NONCE_LEN],
    header: HeaderProtectionKey,
}

/// An Initial packet with its encryption still on.
struct Packet<'a> {
    version: u32,
    id: &'a [u8],
    bytes: &'a [u8],
    /// Where the packet number starts.
    number_at: usize,
}

impl Initials {
    pub fn new() -> Self {
        Self::default()
    }

    /// The next UDP payload that the program sent. After anything but `NeedMore` this is over.
    pub fn push(&mut self, datagram: &[u8]) -> Parse<Hello> {
        self.packets += 1;
        let mut rest = datagram;
        while let Some(packet) = next_packet(&mut rest) {
            let Some(packet) = packet else { continue };
            self.packets += 1;
            if self.packets > MAX_PACKETS {
                return Parse::Invalid;
            }
            // Later packets keep the key of the first one, except after a Retry of the server.
            let plain = self.keys.as_ref().and_then(|keys| keys.open(&packet)).or_else(|| {
                let keys = Keys::new(packet.version, packet.id)?;
                let plain = keys.open(&packet)?;
                self.keys = Some(keys);
                self.message.clear();
                self.have.clear();
                Some(plain)
            });
            let Some(plain) = plain else { continue };
            if self.frames(&plain).is_none() {
                return Parse::Invalid;
            }
        }
        if self.keys.is_none() || self.packets > MAX_PACKETS {
            return Parse::Invalid;
        }
        let ready = self.have.iter().position(|have| !have).unwrap_or(self.have.len());
        tls::parse_message(&self.message[..ready])
    }

    /// Collects the pieces of the TLS message. None if this cannot be an Initial packet.
    fn frames(&mut self, plain: &[u8]) -> Option<()> {
        let mut r = Reader(plain);
        while let Some(kind) = r.number(1) {
            match kind {
                // Padding and ping.
                0 | 1 => {}
                // Acknowledgements.
                2 | 3 => {
                    varint(&mut r)?;
                    varint(&mut r)?;
                    let ranges = varint(&mut r)?;
                    varint(&mut r)?;
                    for _ in 0..ranges {
                        varint(&mut r)?;
                        varint(&mut r)?;
                    }
                    if kind == 3 {
                        for _ in 0..3 {
                            varint(&mut r)?;
                        }
                    }
                }
                6 => {
                    let at = usize::try_from(varint(&mut r)?).ok()?;
                    let len = usize::try_from(varint(&mut r)?).ok()?;
                    let data = r.take(len)?;
                    let end = at.checked_add(len).filter(|end| *end <= MAX_HELLO + 4)?;
                    if self.message.len() < end {
                        self.message.resize(end, 0);
                        self.have.resize(end, false);
                    }
                    self.message[at..end].copy_from_slice(data);
                    self.have[at..end].fill(true);
                }
                _ => return None,
            }
        }
        Some(())
    }
}

/// Takes the next packet off the front of a datagram: None at the end, Some(None) for a packet that
/// is not an Initial one.
fn next_packet<'a>(rest: &mut &'a [u8]) -> Option<Option<Packet<'a>>> {
    let bytes = *rest;
    let mut r = Reader(bytes);
    let first = r.number(1)?;
    let version = r.number(4)? as u32;
    let initial = match version {
        V1 => 0,
        V2 => 1,
        _ => return None,
    };
    let kind = first >> 4 & 3;
    // Not a long header, or a Retry, which has no length and only comes from the server.
    if first & 0x80 == 0 || kind == (initial + 3) % 4 {
        return None;
    }
    let id = r.prefixed(1).filter(|id| id.len() <= 20)?;
    r.prefixed(1)?;
    if kind == initial {
        let token = varint(&mut r)?;
        r.take(usize::try_from(token).ok()?)?;
    }
    let len = usize::try_from(varint(&mut r)?).ok()?;
    let number_at = bytes.len() - r.0.len();
    r.take(len)?;
    *rest = r.0;
    let bytes = &bytes[..number_at + len];
    Some((kind == initial).then_some(Packet { version, id, bytes, number_at }))
}

impl Keys {
    fn new(version: u32, id: &[u8]) -> Option<Self> {
        let (salt, key, iv, header): (_, &[u8], &[u8], &[u8]) = if version == V1 {
            (
                [
                    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
                    0xcc, 0xbb, 0x7f, 0x0a,
                ],
                b"tls13 quic key",
                b"tls13 quic iv",
                b"tls13 quic hp",
            )
        } else {
            (
                [
                    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
                    0xf9, 0xbd, 0x2e, 0xd9,
                ],
                b"tls13 quicv2 key",
                b"tls13 quicv2 iv",
                b"tls13 quicv2 hp",
            )
        };
        let secret: [u8; 32] = expand(&Salt::new(HKDF_SHA256, &salt).extract(id), b"tls13 client in")?;
        let secret = Prk::new_less_safe(HKDF_SHA256, &secret);
        Some(Self {
            packet: LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &expand::<16>(&secret, key)?).ok()?),
            iv: expand(&secret, iv)?,
            header: HeaderProtectionKey::new(&HEADER_AES_128, &expand::<16>(&secret, header)?).ok()?,
        })
    }

    fn nonce(&self, number: u32) -> Nonce {
        let mut nonce = self.iv;
        for (byte, n) in nonce[8..].iter_mut().zip(number.to_be_bytes()) {
            *byte ^= n;
        }
        Nonce::assume_unique_for_key(nonce)
    }

    /// The content of the packet, if this is its key.
    fn open(&self, packet: &Packet) -> Option<Vec<u8>> {
        let at = packet.number_at;
        let sample = packet.bytes.get(at + 4..at + 4 + 16)?;
        let mask = self.header.new_mask(sample).ok()?;
        let first = packet.bytes[0] ^ mask[0] & 0x0f;
        let len = usize::from(first & 3) + 1;
        let (header, body) = packet.bytes.split_at(at + len);
        let mut header = header.to_vec();
        header[0] = first;
        let mut number = 0;
        for (byte, mask) in header[at..].iter_mut().zip(&mask[1..]) {
            *byte ^= mask;
            number = number << 8 | u32::from(*byte);
        }
        let mut body = body.to_vec();
        self.packet.open_in_place(self.nonce(number), Aad::from(header), &mut body).ok()?;
        body.truncate(body.len() - TAG);
        Some(body)
    }
}

struct Length(usize);
impl KeyType for Length {
    fn len(&self) -> usize {
        self.0
    }
}

/// HKDF-Expand-Label of TLS 1.3 with an empty context.
fn expand<const N: usize>(secret: &Prk, label: &[u8]) -> Option<[u8; N]> {
    let mut out = [0; N];
    let info: [&[u8]; 4] = [&(N as u16).to_be_bytes(), &[label.len() as u8], label, &[0]];
    secret.expand(&info, Length(N)).ok()?.fill(&mut out).ok()?;
    Some(out)
}

/// A number whose first two bits say how long it is.
fn varint(r: &mut Reader) -> Option<u64> {
    let len = 1 << (r.0.first()? >> 6);
    Some(r.number(len)? & (u64::MAX >> (66 - 8 * len)))
}

#[cfg(test)]
pub(crate) mod testing {
    use super::*;

    /// An Initial packet of the program with this content, as version 1.
    pub fn seal(id: &[u8], number: u8, plain: &[u8]) -> Vec<u8> {
        let keys = Keys::new(V1, id).unwrap();
        let mut body = plain.to_vec();
        // Header protection needs some bytes to look at.
        body.resize(plain.len().max(4), 0);
        let mut packet = vec![0xc0, 0, 0, 0, 1, id.len() as u8];
        packet.extend(id);
        packet.extend([0, 0]);
        packet.extend((0x4000 | (1 + body.len() + TAG) as u16).to_be_bytes());
        let at = packet.len();
        packet.push(number);
        keys.packet.seal_in_place_append_tag(keys.nonce(number.into()), Aad::from(&packet), &mut body).unwrap();
        packet.extend(body);
        let mask = keys.header.new_mask(&packet[at + 4..at + 20]).unwrap();
        packet[0] ^= mask[0] & 0x0f;
        packet[at] ^= mask[1];
        packet
    }

    pub fn crypto(at: usize, data: &[u8]) -> Vec<u8> {
        let mut frame = vec![6];
        frame.extend((0x4000 | at as u16).to_be_bytes());
        frame.extend((0x4000 | data.len() as u16).to_be_bytes());
        frame.extend(data);
        frame
    }

    /// The content of a packet without its encryption.
    pub fn frames(plain: &[u8]) -> Parse<Hello> {
        let mut initials = Initials::new();
        match initials.frames(plain) {
            Some(()) => tls::parse_message(&initials.message),
            None => Parse::Invalid,
        }
    }
}
