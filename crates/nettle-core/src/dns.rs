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
//!   - `QueryStatus` (UInt32): 0 on success
//!   - `QueryResults` (UnicodeString): semicolon-separated answers (IPs and/or `type: 5 <cname>`)
//!
//! Known limitation: applications that implement their own DNS or DNS-over-HTTPS (e.g. browsers
//! with Secure DNS enabled) bypass `dnsapi.dll` and will not emit `Microsoft-Windows-DNS-Client`
//! events; those IPs fall through to the reverse DNS fallback.

use std::collections::HashMap;
use std::net::IpAddr;

pub const DNS_CLIENT_GUID: &str = "1c95126e-7eea-49a9-a3fe-a378b03ddb4d";
pub const DNS_EVENT_QUERY_COMPLETED: u16 = 3008;

pub const MIN_DNS_TTL_SECS: i64 = 60;
pub const MAX_DNS_TTL_SECS: i64 = 86_400;
pub const DEFAULT_DNS_TTL_SECS: i64 = 300;
const MAX_ENTRIES: usize = 16_384;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsAnswerEvent {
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
    pub all_domains: Vec<String>,
    pub pid: u32,
    pub observed_at: i64,
    pub expires_at: i64,
}

#[derive(Debug, Default)]
pub struct DnsMap {
    entries: HashMap<IpAddr, DnsEntry>,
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

        if self.entries.len() >= MAX_ENTRIES {
            self.prune_expired(ev.timestamp);
            if self.entries.len() >= MAX_ENTRIES {
                // Evict one arbitrary old entry to stay bounded.
                if let Some(oldest_ip) = self
                    .entries
                    .iter()
                    .min_by_key(|(_, e)| e.observed_at)
                    .map(|(ip, _)| *ip)
                {
                    self.entries.remove(&oldest_ip);
                }
            }
        }

        for &ip in &ips {
            let entry = self.entries.entry(ip).or_insert_with(|| DnsEntry {
                domain: query_name.clone(),
                cname_target: cname_target.clone(),
                all_domains: vec![query_name.clone()],
                pid: ev.pid,
                observed_at: ev.timestamp,
                expires_at,
            });

            entry.domain = query_name.clone();
            if cname_target.is_some() {
                entry.cname_target = cname_target.clone();
            }
            if !entry.all_domains.contains(&query_name) {
                if entry.all_domains.len() >= 4 {
                    entry.all_domains.remove(0);
                }
                entry.all_domains.push(query_name.clone());
            }
            entry.pid = ev.pid;
            entry.observed_at = ev.timestamp;
            entry.expires_at = expires_at;
        }

        ips
    }

    pub fn lookup(&mut self, ip: IpAddr, now: i64) -> Option<&DnsEntry> {
        let expired = self.entries.get(&ip).is_some_and(|e| e.expires_at <= now);
        if expired {
            self.entries.remove(&ip);
            return None;
        }
        self.entries.get(&ip)
    }

    pub fn prune_expired(&mut self, now: i64) -> usize {
        let before = self.entries.len();
        self.entries.retain(|_, e| e.expires_at > now);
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

fn parse_ip_token(token: &str) -> Option<IpAddr> {
    let cleaned = token.trim();
    if let Ok(ip) = cleaned.parse::<IpAddr>() {
        return Some(match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
            v4 => v4,
        });
    }
    None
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

    #[test]
    fn same_ip_for_two_domains_keeps_most_recent_and_records_both() {
        let mut map = DnsMap::new();
        let ip = IpAddr::V4(Ipv4Addr::new(104, 16, 132, 229));

        map.record_answer(&DnsAnswerEvent {
            pid: 10,
            query_name: "first.example.com".to_string(),
            query_results: "104.16.132.229;".to_string(),
            timestamp: 1000,
            ttl_secs: None,
        });
        map.record_answer(&DnsAnswerEvent {
            pid: 20,
            query_name: "second.example.com".to_string(),
            query_results: "104.16.132.229;".to_string(),
            timestamp: 1005,
            ttl_secs: None,
        });

        let entry = map.lookup(ip, 1010).unwrap();
        assert_eq!(entry.domain, "second.example.com");
        assert_eq!(entry.pid, 20);
        assert_eq!(
            entry.all_domains,
            vec!["first.example.com".to_string(), "second.example.com".to_string()]
        );
    }
}
