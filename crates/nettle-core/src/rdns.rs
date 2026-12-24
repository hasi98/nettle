// SPDX-License-Identifier: GPL-3.0-or-later

//! Bounded reverse DNS (PTR) worker pool with positive (24h) and negative (1h) TTL cache.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const POSITIVE_RDNS_TTL_SECS: i64 = 86_400; // 24h
pub const NEGATIVE_RDNS_TTL_SECS: i64 = 3_600; // 1h
pub const RDNS_WORKERS: usize = 4;
pub const RDNS_TIMEOUT: Duration = Duration::from_secs(2);
pub const DEFAULT_RDNS_QUEUE_CAP: usize = 512;

pub trait PtrResolver: Send + Sync + 'static {
    fn resolve_ptr(&self, ip: IpAddr) -> Option<String>;
}

#[derive(Debug, Default)]
pub struct SystemPtrResolver;

impl PtrResolver for SystemPtrResolver {
    fn resolve_ptr(&self, ip: IpAddr) -> Option<String> {
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let res = dns_lookup::lookup_addr(&ip).ok();
            let _ = tx.send(res);
        });
        rx.recv_timeout(RDNS_TIMEOUT)
            .ok()
            .flatten()
            .map(|h| h.trim_end_matches('.').to_ascii_lowercase())
            .filter(|h| !h.is_empty() && h != &ip.to_string())
    }
}

pub fn is_non_routable_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_unspecified()
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_multicast()
                || v6.is_unspecified()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RdnsCacheEntry {
    pub hostname: Option<String>,
    pub expires_at: i64,
}

#[derive(Debug, Default)]
struct RdnsState {
    cache: HashMap<IpAddr, RdnsCacheEntry>,
    in_flight: HashSet<IpAddr>,
    queue_depth: usize,
}

pub struct ReverseDnsWorker {
    state: Arc<Mutex<RdnsState>>,
    tx: SyncSender<IpAddr>,
    dropped_lookups: Arc<AtomicUsize>,
}

impl ReverseDnsWorker {
    pub fn new() -> Self {
        Self::with_resolver(Arc::new(SystemPtrResolver), DEFAULT_RDNS_QUEUE_CAP)
    }

    pub fn with_resolver(resolver: Arc<dyn PtrResolver>, queue_cap: usize) -> Self {
        let state = Arc::new(Mutex::new(RdnsState::default()));
        let dropped_lookups = Arc::new(AtomicUsize::new(0));
        let (tx, rx) = mpsc::sync_channel::<IpAddr>(queue_cap.max(1));
        let shared_rx = Arc::new(Mutex::new(rx));

        for idx in 0..RDNS_WORKERS {
            let rx_clone = Arc::clone(&shared_rx);
            let state_clone = Arc::clone(&state);
            let resolver_clone = Arc::clone(&resolver);
            let _ = std::thread::Builder::new()
                .name(format!("nettle-rdns-{idx}"))
                .spawn(move || loop {
                    let ip = {
                        let guard = rx_clone.lock().unwrap();
                        guard.recv()
                    };
                    let Ok(ip) = ip else {
                        break;
                    };

                    {
                        let mut st = state_clone.lock().unwrap();
                        st.queue_depth = st.queue_depth.saturating_sub(1);
                        if !st.in_flight.contains(&ip) {
                            continue; // cancelled while waiting
                        }
                    }

                    let hostname = resolver_clone.resolve_ptr(ip);
                    let now = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map(|d| d.as_secs() as i64)
                        .unwrap_or(0);
                    let ttl = if hostname.is_some() {
                        POSITIVE_RDNS_TTL_SECS
                    } else {
                        NEGATIVE_RDNS_TTL_SECS
                    };

                    let mut st = state_clone.lock().unwrap();
                    st.in_flight.remove(&ip);
                    if st.cache.len() >= 16_384 {
                        st.cache.retain(|_, v| v.expires_at > now);
                    }
                    st.cache.insert(
                        ip,
                        RdnsCacheEntry {
                            hostname,
                            expires_at: now.saturating_add(ttl),
                        },
                    );
                });
        }

        Self {
            state,
            tx,
            dropped_lookups,
        }
    }

    /// Returns cached hostname if valid (`Some(Some(host))` positive, `Some(None)` negative).
    /// Returns `None` if uncached/expired (and callers may enqueue).
    pub fn lookup_cached(&self, ip: IpAddr, now: i64) -> Option<Option<String>> {
        let mut st = self.state.lock().unwrap();
        if let Some(entry) = st.cache.get(&ip) {
            if entry.expires_at > now {
                return Some(entry.hostname.clone());
            }
        }
        st.cache.remove(&ip);
        None
    }

    pub fn enqueue(&self, ip: IpAddr, now: i64) -> bool {
        if is_non_routable_ip(ip) {
            return false;
        }
        let mut st = self.state.lock().unwrap();
        if let Some(entry) = st.cache.get(&ip) {
            if entry.expires_at > now {
                return false;
            }
        }
        if !st.in_flight.insert(ip) {
            return false;
        }
        st.queue_depth += 1;
        drop(st);

        match self.tx.try_send(ip) {
            Ok(()) => true,
            Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => {
                let mut st = self.state.lock().unwrap();
                st.in_flight.remove(&ip);
                st.queue_depth = st.queue_depth.saturating_sub(1);
                self.dropped_lookups.fetch_add(1, Ordering::Relaxed);
                false
            }
        }
    }

    /// Drops lookups that were not sent yet, for when reverse DNS is switched off.
    pub fn cancel_waiting(&self) {
        self.state.lock().unwrap().in_flight.clear();
    }

    pub fn queue_depth(&self) -> usize {
        self.state.lock().unwrap().queue_depth
    }

    pub fn cache_len(&self) -> usize {
        self.state.lock().unwrap().cache.len()
    }

    pub fn dropped_lookups(&self) -> usize {
        self.dropped_lookups.load(Ordering::Relaxed)
    }
}

impl Default for ReverseDnsWorker {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    struct MockPtr {
        delay: Duration,
        results: HashMap<IpAddr, String>,
    }

    impl PtrResolver for MockPtr {
        fn resolve_ptr(&self, ip: IpAddr) -> Option<String> {
            if !self.delay.is_zero() {
                std::thread::sleep(self.delay);
            }
            self.results.get(&ip).cloned()
        }
    }

    #[test]
    fn skips_private_loopback_link_local_and_multicast() {
        assert!(is_non_routable_ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
        assert!(is_non_routable_ip(IpAddr::V4(Ipv4Addr::new(172, 16, 5, 4))));
        assert!(is_non_routable_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10))));
        assert!(is_non_routable_ip(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))));
        assert!(is_non_routable_ip(IpAddr::V4(Ipv4Addr::new(169, 254, 1, 1))));
        assert!(is_non_routable_ip(IpAddr::V4(Ipv4Addr::new(224, 0, 0, 251))));
        assert!(is_non_routable_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert!(!is_non_routable_ip(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))));
    }

    #[test]
    fn caches_positive_24h_and_negative_1h() {
        let pos_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
        let neg_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
        let mut results = HashMap::new();
        results.insert(pos_ip, "example.com".to_string());

        let worker = ReverseDnsWorker::with_resolver(
            Arc::new(MockPtr {
                delay: Duration::ZERO,
                results,
            }),
            16,
        );

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        assert!(worker.enqueue(pos_ip, now));
        assert!(worker.enqueue(neg_ip, now));

        for _ in 0..50 {
            if worker.cache_len() == 2 {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }

        assert_eq!(
            worker.lookup_cached(pos_ip, now + POSITIVE_RDNS_TTL_SECS - 10),
            Some(Some("example.com".to_string()))
        );
        assert_eq!(
            worker.lookup_cached(pos_ip, now + POSITIVE_RDNS_TTL_SECS + 10),
            None
        );

        assert_eq!(
            worker.lookup_cached(neg_ip, now + NEGATIVE_RDNS_TTL_SECS - 10),
            Some(None)
        );
        assert_eq!(
            worker.lookup_cached(neg_ip, now + NEGATIVE_RDNS_TTL_SECS + 10),
            None
        );
    }

    #[test]
    fn queue_full_drops_instead_of_blocking() {
        let worker = ReverseDnsWorker::with_resolver(
            Arc::new(MockPtr {
                delay: Duration::from_millis(200),
                results: HashMap::new(),
            }),
            1,
        );

        let now = 1_796_083_200i64;
        for i in 1u8..=30u8 {
            worker.enqueue(IpAddr::V4(Ipv4Addr::new(93, 184, 216, i)), now);
        }
        assert!(worker.dropped_lookups() > 0);
    }
}
