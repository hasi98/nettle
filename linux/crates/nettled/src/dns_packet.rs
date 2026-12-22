// SPDX-License-Identifier: GPL-3.0-or-later

//! Decodes DNS answers copied from the network. The content is untrusted.

use std::net::{Ipv4Addr, Ipv6Addr};

use nettle_core::dns::DnsAnswerEvent;

use crate::device_mdns::read_name;

const MAX_ANSWERS: u16 = 64;

pub fn parse(data: &[u8], now: i64) -> Option<DnsAnswerEvent> {
    let word = |at: usize| Some(u16::from_be_bytes([*data.get(at)?, *data.get(at + 1)?]));
    let (is_response, questions, answers) = (word(2)? & 0x8000 != 0, word(4)?, word(6)?);
    if !is_response || questions != 1 {
        return None;
    }
    let mut at = 12;
    let query_name = read_name(data, &mut at)?;
    at += 4;

    let mut query_results = String::new();
    let mut ttl_secs: Option<i64> = None;
    for _ in 0..answers.min(MAX_ANSWERS) {
        // A long answer can be cut off. Keep what was read before that point.
        let Some(()) = read_name(data, &mut at).map(|_| ()) else { break };
        let Some(header) = data.get(at..at + 10) else { break };
        let kind = u16::from_be_bytes([header[0], header[1]]);
        let ttl = i64::from(u32::from_be_bytes([header[4], header[5], header[6], header[7]]));
        let len = usize::from(u16::from_be_bytes([header[8], header[9]]));
        at += 10;
        let Some(value) = data.get(at..at + len) else { break };
        at += len;
        let ip = match kind {
            1 => <[u8; 4]>::try_from(value).ok().map(|v| Ipv4Addr::from(v).to_string()),
            28 => <[u8; 16]>::try_from(value).ok().map(|v| Ipv6Addr::from(v).to_string()),
            _ => None,
        };
        if let Some(ip) = ip {
            query_results.push_str(&ip);
            query_results.push(';');
            ttl_secs = Some(ttl_secs.map_or(ttl, |t| t.min(ttl)));
        }
    }
    (!query_results.is_empty()).then_some(DnsAnswerEvent {
        pid: 0,
        query_name,
        query_results,
        timestamp: now,
        ttl_secs,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answer() -> Vec<u8> {
        let mut p = vec![0, 1, 0x81, 0x80, 0, 1, 0, 2, 0, 0, 0, 0];
        p.extend(b"\x07example\x03com\x00\x00\x01\x00\x01");
        // CNAME, then an address with a 120 second lifetime. 0xc00c points at the question.
        p.extend([0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 2, 0xc0, 12]);
        p.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 120, 0, 4, 93, 184, 216, 34]);
        p
    }

    #[test]
    fn reads_addresses_and_lifetime() {
        let event = parse(&answer(), 1000).unwrap();
        assert_eq!(event.query_name, "example.com");
        assert_eq!(event.query_results, "93.184.216.34;");
        assert_eq!(event.ttl_secs, Some(120));
    }

    #[test]
    fn ignores_questions_and_survives_any_truncation() {
        let full = answer();
        for len in 0..full.len() {
            assert!(parse(&full[..len], 0).is_none());
        }
        let mut question = full;
        question[2] = 0;
        assert!(parse(&question, 0).is_none());
    }
}
