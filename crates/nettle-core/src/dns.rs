// SPDX-License-Identifier: GPL-3.0-or-later

//! Windows DNS Client ETW parsing and in-memory IP -> domain map.
//!
//! Provider metadata (verified via `wevtutil gp Microsoft-Windows-DNS-Client /ge:true /gm:true`):
//! - Provider Name: `Microsoft-Windows-DNS-Client`
//! - Provider GUID: `{1C95126E-7EEA-49A9-A3FE-A378B03DDB4D}`
//! - Level: `4` (`win:Informational`)
//! - Event ID `3008`:
//!   `DNS query is completed for the name %1, type %2, query options %3 with status %4 Results %5`
//!   TDH properties:
//!   - `QueryName` (UnicodeString): original queried domain name
//!   - `QueryType` (UInt32): DNS record type (1=A, 5=CNAME, 28=AAAA)
//!   - `QueryOptions` (UInt64): `DNS_QUERY_*` flags of the caller
//!   - `QueryStatus` (UInt32): 0 on success
//!   - `QueryResults` (UnicodeString): semicolon-separated answers (IPs and/or `type: 5 <cname>`)
//!
//! Known limitation: applications that implement their own DNS or DNS-over-HTTPS (e.g. browsers
//! with Secure DNS enabled) bypass `dnsapi.dll` and will not emit `Microsoft-Windows-DNS-Client`
//! events; those IPs fall through to the reverse DNS fallback.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

pub const DNS_CLIENT_GUID: &str = "1c95126e-7eea-49a9-a3fe-a378b03ddb4d";
pub const DNS_EVENT_QUERY_COMPLETED: u16 = 3008;

pub const MIN_DNS_TTL_SECS: i64 = 60;
pub const MAX_DNS_TTL_SECS: i64 = 86_400;
/// The event does not say how long the answer is valid, and apps keep an address much longer than that.
pub const DEFAULT_DNS_TTL_SECS: i64 = 3_600;
const MAX_ENTRIES: usize = 16_384;
const MAX_NAMES_PER_ADDRESS: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsAnswerEvent {
    /// Process that asked, or 0 if that is not known (answers read from the DNS cache of Windows).
    pub pid: u32,
    pub query_name: String,
    pub query_results: String,
    pub timestamp: i64,
    pub ttl_secs: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsEntry {
    pub domain: String,
    pub cname_target: Option<String>,
    pub pid: u32,
    pub observed_at: i64,
    pub expires_at: i64,
}

#[derive(Debug, Default)]
pub struct DnsMap {
    /// Names per address: the last one of each process, oldest first.
    entries: HashMap<IpAddr, Vec<DnsEntry>>,
    /// Addresses that got a name since the last `take_new_names`.
    new_names: HashSet<IpAddr>,
}

impl DnsMap {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn record_answer(&mut self, ev: &DnsAnswerEvent) -> Vec<IpAddr> {
        let query_name = ev.query_name.trim().trim_end_matches('.').to_ascii_lowercase();
        if query_name.is_empty() {
            return Vec::new();
        }

        let (ips, cname_target) = parse_query_results(&ev.query_results);
        if ips.is_empty() {
            return Vec::new();
        }

        let ttl = ev
            .ttl_secs
            .unwrap_or(DEFAULT_DNS_TTL_SECS)
            .clamp(MIN_DNS_TTL_SECS, MAX_DNS_TTL_SECS);
        let expires_at = ev.timestamp.saturating_add(ttl);

        for &ip in &ips {
            if !self.entries.contains_key(&ip) {
                self.make_room(ev.timestamp);
            }
            let names = self.entries.entry(ip).or_default();
            // Without a process there is no "last name it asked for", so such names stay side by side.
            names.retain(|e| {
                e.expires_at > ev.timestamp && (e.pid != ev.pid || (ev.pid == 0 && e.domain != query_name))
            });
            // They must not push out the name of a process, and two are enough to know there is a choice.
            if ev.pid == 0 && (names.len() >= 2 || names.iter().any(|e| e.pid != 0)) {
                continue;
            }
            if names.len() >= MAX_NAMES_PER_ADDRESS {
                names.remove(0);
            }
            names.push(DnsEntry {
                domain: query_name.clone(),
                cname_target: cname_target.clone(),
                pid: ev.pid,
                observed_at: ev.timestamp,
                expires_at,
            });
            self.new_names.insert(ip);
        }

        ips
    }

    /// Stays within `MAX_ENTRIES` by dropping the address that was asked for longest ago.
    fn make_room(&mut self, now: i64) {
        if self.entries.len() < MAX_ENTRIES {
            return;
        }
        self.prune_expired(now);
        if self.entries.len() >= MAX_ENTRIES {
            let oldest = self
                .entries
                .iter()
                .min_by_key(|(_, names)| names.last().map(|e| e.observed_at))
                .map(|(ip, _)| *ip);
            if let Some(ip) = oldest {
                self.entries.remove(&ip);
                self.new_names.remove(&ip);
            }
        }
    }

    /// The last name any process asked for. Names without a process count only if there is just
    /// one of them: choosing between several would be a guess.
    pub fn lookup(&self, ip: IpAddr, now: i64) -> Option<&DnsEntry> {
        let names = self.entries.get(&ip.to_canonical())?;
        let mut valid = names.iter().rev().filter(|e| e.expires_at > now);
        if let Some(entry) = valid.clone().find(|e| e.pid != 0) {
            return Some(entry);
        }
        let entry = valid.next()?;
        valid.next().is_none().then_some(entry)
    }

    /// The name this process itself asked for. It stays valid while the process uses the address.
    pub fn lookup_for_process(&mut self, ip: IpAddr, pid: u32, now: i64) -> Option<&DnsEntry> {
        let names = self.entries.get_mut(&ip.to_canonical())?;
        let entry = names
            .iter_mut()
            .find(|e| e.pid == pid && pid != 0 && e.expires_at > now)?;
        entry.expires_at = entry.expires_at.max(now.saturating_add(DEFAULT_DNS_TTL_SECS));
        Some(entry)
    }

    /// Addresses that got a name since the last call, with that name.
    pub fn take_new_names(&mut self, now: i64) -> Vec<(IpAddr, String)> {
        std::mem::take(&mut self.new_names)
            .into_iter()
            .filter_map(|ip| self.lookup(ip, now).map(|e| (ip, e.domain.clone())))
            .collect()
    }

    pub fn prune_expired(&mut self, now: i64) -> usize {
        let before = self.entries.len();
        self.entries.retain(|_, names| {
            names.retain(|e| e.expires_at > now);
            !names.is_empty()
        });
        before - self.entries.len()
    }
}

/// Parses `QueryResults` from Event 3008 (e.g. `"type: 5 edge.cdn.net;::ffff:93.184.216.34;"` or `"93.184.216.34;"`).
pub fn parse_query_results(raw: &str) -> (Vec<IpAddr>, Option<String>) {
    let mut ips = Vec::new();
    let mut cname_target = None;

    for token in raw.split(';') {
        let part = token.trim();
        if part.is_empty() {
            continue;
        }

        if let Some(rest) = part.strip_prefix("type:") {
            let mut fields = rest.split_whitespace();
            let ty = fields.next();
            let val = fields.next();
            if let (Some("5"), Some(target)) = (ty, val) {
                let clean = target.trim_end_matches('.').to_ascii_lowercase();
                if !clean.is_empty() {
                    cname_target = Some(clean);
                }
                continue;
            }
            if let Some(candidate) = val.and_then(parse_ip_token) {
                if !ips.contains(&candidate) {
                    ips.push(candidate);
                }
            }
            continue;
        }

        if let Some(ip) = parse_ip_token(part) {
            if !ips.contains(&ip) {
                ips.push(ip);
            }
        }
    }

    (ips, cname_target)
}

/// Hosts file blocklists send names to `0.0.0.0` or `127.0.0.1`; those are not real answers.
fn parse_ip_token(token: &str) -> Option<IpAddr> {
    let ip = token.trim().parse::<IpAddr>().ok()?.to_canonical();
    (!ip.is_unspecified() && !ip.is_loopback()).then_some(ip)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn ttl_expiry_floor_and_cap() {
        let mut map = DnsMap::new();
        let ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));

        // Floor at 60s even if ttl_secs is 5s.
        map.record_answer(&DnsAnswerEvent {
            pid: 100,
            query_name: "Example.COM.".to_string(),
            query_results: "93.184.216.34;".to_string(),
            timestamp: 1000,
            ttl_secs: Some(5),
        });
        assert_eq!(map.lookup(ip, 1059).unwrap().domain, "example.com");
        assert!(map.lookup(ip, 1060).is_none());

        // Cap at 24h (86400s) even if ttl_secs is larger.
        map.record_answer(&DnsAnswerEvent {
            pid: 100,
            query_name: "long.example.com".to_string(),
            query_results: "93.184.216.34;".to_string(),
            timestamp: 2000,
            ttl_secs: Some(999_999),
        });
        assert_eq!(map.lookup(ip, 2000 + 86_399).unwrap().domain, "long.example.com");
        assert!(map.lookup(ip, 2000 + 86_400).is_none());
    }

    #[test]
    fn handles_cname_chain_and_ipv4_mapped_v6() {
        let mut map = DnsMap::new();
        let ips = map.record_answer(&DnsAnswerEvent {
            pid: 42,
            query_name: "www.example.com".to_string(),
            query_results: "type: 5 cdn.example.net.;::ffff:1.2.3.4;".to_string(),
            timestamp: 5000,
            ttl_secs: None,
        });

        let expected_ip = IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4));
        assert_eq!(ips, vec![expected_ip]);

        let entry = map.lookup(expected_ip, 5100).unwrap();
        assert_eq!(entry.domain, "www.example.com");
        assert_eq!(entry.cname_target.as_deref(), Some("cdn.example.net"));
        assert_eq!(entry.pid, 42);
    }

    fn answer(pid: u32, name: &str, results: &str, timestamp: i64) -> DnsAnswerEvent {
        DnsAnswerEvent {
            pid,
            query_name: name.to_string(),
            query_results: results.to_string(),
            timestamp,
            ttl_secs: None,
        }
    }

    #[test]
    fn each_process_keeps_its_own_name_for_a_shared_address() {
        let mut map = DnsMap::new();
        let ip: IpAddr = "104.16.132.229".parse().unwrap();
        map.record_answer(&answer(10, "first.example.com", "104.16.132.229;", 1000));
        map.record_answer(&answer(20, "second.example.com", "104.16.132.229;", 1005));

        assert_eq!(map.lookup_for_process(ip, 10, 1010).unwrap().domain, "first.example.com");
        assert_eq!(map.lookup_for_process(ip, 20, 1010).unwrap().domain, "second.example.com");
        assert!(map.lookup_for_process(ip, 30, 1010).is_none());
        assert_eq!(map.lookup(ip, 1010).unwrap().domain, "second.example.com");

        // The same process asked for another name: the newest one counts.
        map.record_answer(&answer(10, "third.example.com", "104.16.132.229;", 1020));
        assert_eq!(map.lookup_for_process(ip, 10, 1030).unwrap().domain, "third.example.com");
        assert_eq!(map.lookup(ip, 1030).unwrap().domain, "third.example.com");
    }

    #[test]
    fn name_stays_while_the_process_uses_the_address() {
        let mut map = DnsMap::new();
        let ip: IpAddr = "93.184.216.34".parse().unwrap();
        map.record_answer(&answer(10, "long.example.com", "93.184.216.34;", 0));
        for step in 1..=48 {
            let now = step * DEFAULT_DNS_TTL_SECS / 2;
            assert!(map.lookup_for_process(ip, 10, now).is_some(), "step {step}");
        }
        assert!(map.lookup_for_process(ip, 10, 26 * DEFAULT_DNS_TTL_SECS).is_none());
    }

    #[test]
    fn cached_names_count_only_without_a_choice() {
        let mut map = DnsMap::new();
        let one: IpAddr = "93.184.216.34".parse().unwrap();
        let shared: IpAddr = "104.16.132.229".parse().unwrap();
        for _ in 0..2 {
            map.record_answer(&answer(0, "only.example.com", "93.184.216.34", 1000));
            map.record_answer(&answer(0, "a.example.com", "104.16.132.229", 1000));
            map.record_answer(&answer(0, "b.example.com", "104.16.132.229", 1000));
        }
        assert_eq!(map.lookup(one, 1010).unwrap().domain, "only.example.com");
        assert!(map.lookup(shared, 1010).is_none());
        // Nobody knows which process asked, so it is never the name of one process.
        assert!(map.lookup_for_process(one, 0, 1010).is_none());
        assert!(map.lookup_for_process(one, 10, 1010).is_none());
        assert_eq!(map.take_new_names(1010), [(one, "only.example.com".to_string())]);
        assert!(map.take_new_names(1010).is_empty());

        // A name with a known process wins, also when the cache is read again later.
        map.record_answer(&answer(10, "real.example.com", "104.16.132.229;", 1020));
        map.record_answer(&answer(0, "a.example.com", "104.16.132.229", 1030));
        for i in 0..20 {
            map.record_answer(&answer(0, &format!("c{i}.example.com"), "104.16.132.229", 1035));
        }
        assert_eq!(map.lookup(shared, 1040).unwrap().domain, "real.example.com");
        assert!(map.lookup_for_process(shared, 10, 1040).is_some());
    }

    #[test]
    fn finds_ipv6_and_ipv4_mapped_addresses() {
        let mut map = DnsMap::new();
        let results = "type:  5 edge.example.net;2606:2800:220:1::1;::ffff:1.2.3.4;";
        map.record_answer(&answer(10, "WWW.Example.COM", results, 1000));
        for ip in ["2606:2800:220:1::1", "1.2.3.4", "::ffff:1.2.3.4"] {
            let ip = ip.parse().unwrap();
            assert_eq!(map.lookup(ip, 1010).unwrap().domain, "www.example.com", "{ip}");
            assert!(map.lookup_for_process(ip, 10, 1010).is_some(), "{ip}");
        }
    }

    #[test]
    fn ignores_blocked_names() {
        let mut map = DnsMap::new();
        for results in ["0.0.0.0", "127.0.0.1", "::", "::1", "::ffff:127.0.0.1"] {
            assert!(map.record_answer(&answer(0, "ads.example", results, 1000)).is_empty(), "{results}");
        }
        assert!(map.is_empty());
    }

    #[test]
    fn number_of_addresses_and_names_is_bounded() {
        let mut map = DnsMap::new();
        for i in 0..MAX_ENTRIES as u32 + 20 {
            let ip = IpAddr::V4(Ipv4Addr::from(0x0b00_0000 + i));
            map.record_answer(&answer(1, "many.example", &format!("{ip};"), 1000 + i64::from(i / 100)));
        }
        assert_eq!(map.len(), MAX_ENTRIES);
        // One answer with several addresses does not go over the limit either.
        map.record_answer(&answer(1, "few.example", "1.1.1.1;1.1.1.2;1.1.1.3;", 2000));
        assert_eq!(map.len(), MAX_ENTRIES);

        for pid in 1..100 {
            map.record_answer(&answer(pid, "shared.example", "1.1.1.1;", 2000));
        }
        assert_eq!(map.entries[&"1.1.1.1".parse::<IpAddr>().unwrap()].len(), MAX_NAMES_PER_ADDRESS);
    }
}
