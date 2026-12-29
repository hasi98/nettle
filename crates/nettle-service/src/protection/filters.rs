// SPDX-License-Identifier: GPL-3.0-or-later
//! What the three features ask of the Windows Filtering Platform, as plain data.
//!
//! Each feature has its own sublayer. In a sublayer the filter with the highest weight that fits
//! decides, so an exception ends the search there. Between sublayers a block always wins, so an
//! exception of one feature never cancels another one, Windows Firewall or another product.
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

/// In the order Windows looks at them. The first one that blocks is the one that is reported, so
/// nobody is asked about a connection that would be blocked anyway.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Feature {
    VpnGuard,
    Countries,
    Ask,
}
pub const FEATURES: [Feature; 3] = [Feature::VpnGuard, Feature::Countries, Feature::Ask];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Layer {
    ConnectV4,
    ConnectV6,
    AcceptV4,
    AcceptV6,
}
const OUT: &[Layer] = &[Layer::ConnectV4, Layer::ConnectV6];
const ALL: &[Layer] = &[
    Layer::ConnectV4,
    Layer::ConnectV6,
    Layer::AcceptV4,
    Layer::AcceptV6,
];

impl Layer {
    fn is_v4(self) -> bool {
        matches!(self, Layer::ConnectV4 | Layer::AcceptV4)
    }
}

/// First and last address of each range, as numbers.
pub type Ranges<T> = Arc<[(T, T)]>;

/// One of the values must fit. A filter needs all its conditions.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Condition {
    Loopback,
    /// Full paths, device paths, or `System`.
    Apps(Vec<String>),
    Protocols(Vec<u8>),
    /// Or the type of an ICMP message.
    LocalPorts(Vec<u16>),
    RemotePorts(Vec<u16>),
    /// The LUID of the adapter that has the local address.
    Interface(u64),
    V4(Ranges<u32>),
    V6(Ranges<u128>),
}

impl Condition {
    /// Windows would take a missing condition as "everything".
    pub fn is_empty(&self) -> bool {
        match self {
            Condition::Loopback | Condition::Interface(_) => false,
            Condition::Apps(v) => v.is_empty(),
            Condition::Protocols(v) => v.is_empty(),
            Condition::LocalPorts(v) | Condition::RemotePorts(v) => v.is_empty(),
            Condition::V4(v) => v.is_empty(),
            Condition::V6(v) => v.is_empty(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Filter {
    pub feature: Feature,
    pub layer: Layer,
    /// 0 to 15.
    pub weight: u8,
    pub block: bool,
    pub conditions: Vec<Condition>,
}

pub const SYSTEM: &str = "System";
const TCP: u8 = 6;
const UDP: u8 = 17;
const ICMPV6: u8 = 58;
const ESP: u8 = 50;
const GRE: u8 = 47;
/// Many conditions in one filter are cheaper than many filters, but one message to Windows must not
/// get too large.
const RANGES_PER_FILTER: usize = 512;

/// The ranges of the chosen countries, cut into the pieces that become filters.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CountryBlocks {
    v4: Vec<Ranges<u32>>,
    v6: Vec<Ranges<u128>>,
}

impl CountryBlocks {
    pub fn new(v4: &[(u32, u32)], v6: &[(u128, u128)]) -> Self {
        Self {
            v4: v4.chunks(RANGES_PER_FILTER).map(Arc::from).collect(),
            v6: v6.chunks(RANGES_PER_FILTER).map(Arc::from).collect(),
        }
    }
    pub fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }
    pub fn has(&self, ip: Ipv4Addr) -> bool {
        let ip = u32::from(ip);
        let piece = self
            .v4
            .partition_point(|r| r.last().is_some_and(|(_, to)| *to < ip));
        self.v4.get(piece).is_some_and(|r| within(r, ip))
    }
    pub fn count(&self) -> usize {
        self.v4.iter().map(|r| r.len()).sum::<usize>()
            + self.v6.iter().map(|r| r.len()).sum::<usize>()
    }
}

struct Set {
    feature: Feature,
    layers: &'static [Layer],
    filters: Vec<Filter>,
}

impl Set {
    /// Starts with what no feature ever blocks: this PC itself, getting an address, finding
    /// neighbours, and Nettle.
    fn new(feature: Feature, layers: &'static [Layer], own: &[String]) -> Self {
        let mut set = Self {
            feature,
            layers,
            filters: Vec::new(),
        };
        set.permit(15, &[Condition::Loopback]);
        for (local, remote) in [(68, 67), (546, 547)] {
            set.permit(
                15,
                &[
                    Condition::Protocols(vec![UDP]),
                    Condition::LocalPorts(vec![local]),
                    Condition::RemotePorts(vec![remote]),
                ],
            );
        }
        // Router and neighbour solicitation and advertisement, and redirect.
        set.permit(
            15,
            &[
                Condition::Protocols(vec![ICMPV6]),
                Condition::LocalPorts((133..=137).collect()),
            ],
        );
        set.permit(14, &[Condition::Apps(own.to_vec())]);
        set
    }

    fn add(&mut self, weight: u8, block: bool, conditions: &[Condition]) {
        if conditions.iter().any(Condition::is_empty) {
            return;
        }
        for &layer in self.layers {
            let fits = conditions.iter().all(|c| match c {
                Condition::V4(_) => layer.is_v4(),
                Condition::V6(_) => !layer.is_v4(),
                _ => true,
            });
            if fits {
                self.filters.push(Filter {
                    feature: self.feature,
                    layer,
                    weight,
                    block,
                    conditions: conditions.to_vec(),
                });
            }
        }
    }
    fn permit(&mut self, weight: u8, conditions: &[Condition]) {
        self.add(weight, false, conditions);
    }

    /// The same networks as `is_local_or_lan_ip`.
    fn permit_local_network(&mut self, weight: u8) {
        let v4 = [
            ([0, 0, 0, 0], [0, 0, 0, 0]),
            ([10, 0, 0, 0], [10, 255, 255, 255]),
            ([127, 0, 0, 0], [127, 255, 255, 255]),
            ([169, 254, 0, 0], [169, 254, 255, 255]),
            ([172, 16, 0, 0], [172, 31, 255, 255]),
            ([192, 168, 0, 0], [192, 168, 255, 255]),
            ([224, 0, 0, 0], [239, 255, 255, 255]),
            ([255, 255, 255, 255], [255, 255, 255, 255]),
        ]
        .map(|(from, to)| (u32::from_be_bytes(from), u32::from_be_bytes(to)));
        // The first 16 bits of the networks: unique local, link-local and multicast.
        let v6 = [(0xfc00, 0xfdff), (0xfe80, 0xfebf), (0xff00, 0xffff)]
            .map(|(from, to): (u128, u128)| (from << 112, to << 112 | u128::MAX >> 16));
        self.permit(weight, &[Condition::V4(Arc::new(v4))]);
        self.permit(
            weight,
            &[Condition::V6([(0, 1)].into_iter().chain(v6).collect())],
        );
    }

    fn permit_dns_servers(&mut self, weight: u8, servers: &[IpAddr], more: &[Condition]) {
        let v4 = servers.iter().filter_map(|ip| match ip {
            IpAddr::V4(ip) => Some((u32::from(*ip), u32::from(*ip))),
            IpAddr::V6(_) => None,
        });
        let v6 = servers.iter().filter_map(|ip| match ip {
            IpAddr::V6(ip) => Some((u128::from(*ip), u128::from(*ip))),
            IpAddr::V4(_) => None,
        });
        for address in [Condition::V4(v4.collect()), Condition::V6(v6.collect())] {
            self.permit(weight, &[&[address], more].concat());
        }
    }
}

const DNS: u16 = 53;
/// DNS over TLS and over HTTPS.
const SECURE_DNS: [u16; 2] = [853, 443];

pub fn countries(
    blocks: &CountryBlocks,
    except: &[String],
    dns_servers: &[IpAddr],
    own: &[String],
) -> Vec<Filter> {
    let mut set = Set::new(Feature::Countries, ALL, own);
    set.permit_local_network(13);
    let ports = [&[DNS], &SECURE_DNS[..]].concat();
    set.permit_dns_servers(13, dns_servers, &[Condition::RemotePorts(ports)]);
    set.permit(13, &[Condition::Apps(except.to_vec())]);
    for ranges in &blocks.v4 {
        set.add(1, true, &[Condition::V4(ranges.clone())]);
    }
    for ranges in &blocks.v6 {
        set.add(1, true, &[Condition::V6(ranges.clone())]);
    }
    set.filters
}

/// `allowed` has the programs with an answer and the parts of the system.
pub fn ask<'a>(allowed: impl IntoIterator<Item = &'a str>, own: &[String]) -> Vec<Filter> {
    let mut set = Set::new(Feature::Ask, OUT, own);
    set.permit_local_network(13);
    // One filter for each, so that an answer changes only the filters of that program.
    for app in allowed {
        set.permit(13, &[Condition::Apps(vec![app.into()])]);
    }
    set.add(0, true, &[]);
    set.filters
}

pub struct Guard<'a> {
    /// The LUID of the adapter of the VPN while it is connected.
    pub adapter: Option<u64>,
    pub programs: &'a [String],
    pub allow_lan: bool,
    pub dns_servers: &'a [IpAddr],
    /// The program of Windows that looks up names and makes its own VPN connections.
    pub svchost: &'a str,
}

pub fn vpn_guard(guard: &Guard, own: &[String]) -> Vec<Filter> {
    let mut set = Set::new(Feature::VpnGuard, ALL, own);
    set.permit(13, &[Condition::Apps(guard.programs.to_vec())]);
    // The VPN of Windows itself has no program of its own: IKEv2, L2TP and PPTP. What it sends here
    // is encrypted or only sets up the connection.
    let windows = Condition::Apps(vec![SYSTEM.into(), guard.svchost.into()]);
    for (protocol, ports) in [
        (UDP, &[500, 4500, 1701][..]),
        (TCP, &[1723]),
        (ESP, &[]),
        (GRE, &[]),
    ] {
        let mut conditions = vec![windows.clone(), Condition::Protocols(vec![protocol])];
        if !ports.is_empty() {
            conditions.push(Condition::RemotePorts(ports.to_vec()));
        }
        set.permit(13, &conditions);
    }
    match guard.adapter {
        Some(luid) => {
            set.permit(12, &[Condition::Interface(luid)]);
            // Also to a router in the local network, which would pass the question on.
            set.add(
                11,
                true,
                &[
                    Condition::Protocols(vec![TCP, UDP]),
                    Condition::RemotePorts(vec![DNS]),
                ],
            );
        }
        None => {
            // The VPN has to find its server.
            let dns = Condition::RemotePorts(vec![DNS]);
            set.permit_dns_servers(12, guard.dns_servers, &[dns]);
            let secure = [
                Condition::RemotePorts(SECURE_DNS.to_vec()),
                Condition::Apps(vec![guard.svchost.into()]),
            ];
            set.permit_dns_servers(12, guard.dns_servers, &secure);
        }
    }
    if guard.allow_lan {
        set.permit_local_network(10);
    }
    set.add(0, true, &[]);
    set.filters
}

#[cfg(test)]
/// What Windows knows about a connection when it asks the filters.
#[derive(Debug, Clone, Copy)]
pub struct Connection<'a> {
    pub layer: Layer,
    pub app: &'a str,
    pub protocol: u8,
    pub local_port: u16,
    pub remote: IpAddr,
    pub remote_port: u16,
    pub interface: u64,
    pub loopback: bool,
}

#[cfg(test)]
fn fits(condition: &Condition, c: &Connection) -> bool {
    match (condition, c.remote) {
        (Condition::Loopback, _) => c.loopback,
        (Condition::Apps(apps), _) => apps.iter().any(|a| a.to_lowercase() == c.app.to_lowercase()),
        (Condition::Protocols(v), _) => v.contains(&c.protocol),
        (Condition::LocalPorts(v), _) => v.contains(&c.local_port),
        (Condition::RemotePorts(v), _) => v.contains(&c.remote_port),
        (Condition::Interface(luid), _) => *luid == c.interface,
        (Condition::V4(ranges), IpAddr::V4(ip)) => within(ranges, u32::from(ip)),
        (Condition::V6(ranges), IpAddr::V6(ip)) => within(ranges, u128::from(ip)),
        _ => false,
    }
}

fn within<T: PartialOrd>(ranges: &[(T, T)], ip: T) -> bool {
    ranges.iter().any(|(from, to)| *from <= ip && ip <= *to)
}

#[cfg(test)]
/// The decision Windows makes with these filters.
pub fn blocks(filters: &[Filter], connection: &Connection) -> bool {
    FEATURES.iter().any(|feature| {
        filters
            .iter()
            .filter(|f| f.feature == *feature && f.layer == connection.layer)
            .filter(|f| f.conditions.iter().all(|c| fits(c, connection)))
            .max_by_key(|f| f.weight)
            .is_some_and(|f| f.block)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use nettle_core::storage::is_local_or_lan_ip;

    const OWN: &str = r"C:\Program Files\Nettle\nettle-service.exe";
    const SVCHOST: &str = r"C:\Windows\System32\svchost.exe";
    const BROWSER: &str = r"C:\Apps\browser.exe";
    const VPN: &str = r"C:\Apps\vpn.exe";
    const LAN: u64 = 1;
    const TUNNEL: u64 = 2;

    fn own() -> Vec<String> {
        vec![OWN.into()]
    }

    fn to(app: &'static str, remote: &str, port: u16) -> Connection<'static> {
        let remote: IpAddr = remote.parse().unwrap();
        Connection {
            layer: if remote.is_ipv4() {
                Layer::ConnectV4
            } else {
                Layer::ConnectV6
            },
            app,
            protocol: TCP,
            local_port: 50_000,
            remote,
            remote_port: port,
            interface: LAN,
            loopback: false,
        }
    }

    fn incoming(c: Connection<'static>) -> Connection<'static> {
        let layer = if c.remote.is_ipv4() {
            Layer::AcceptV4
        } else {
            Layer::AcceptV6
        };
        Connection { layer, ..c }
    }

    fn range(from: &str, to: &str) -> (u32, u32) {
        let ip = |s: &str| u32::from(s.parse::<std::net::Ipv4Addr>().unwrap());
        (ip(from), ip(to))
    }

    /// 203.0.113.0/24 and 2001:db8::/32.
    fn blocked_country(except: &[&str], dns: &[&str]) -> Vec<Filter> {
        let v6 = 0x2001_0db8 << 96;
        let blocks = CountryBlocks::new(
            &[range("203.0.113.0", "203.0.113.255")],
            &[(v6, v6 | u128::MAX >> 32)],
        );
        let except: Vec<String> = except.iter().map(|a| a.to_string()).collect();
        let dns: Vec<IpAddr> = dns.iter().map(|ip| ip.parse().unwrap()).collect();
        countries(&blocks, &except, &dns, &own())
    }

    fn guard(up: bool, allow_lan: bool) -> Vec<Filter> {
        vpn_guard(
            &Guard {
                adapter: up.then_some(TUNNEL),
                programs: &[VPN.into()],
                allow_lan,
                dns_servers: &["192.168.1.1".parse().unwrap(), "9.9.9.9".parse().unwrap()],
                svchost: SVCHOST,
            },
            &own(),
        )
    }

    #[test]
    fn nothing_essential_is_ever_blocked() {
        let strictest = [
            blocked_country(&[], &[]),
            ask([], &own()),
            guard(false, false),
        ]
        .concat();
        assert!(blocks(&strictest, &to(BROWSER, "203.0.113.9", 443)));
        let udp = |c| Connection { protocol: UDP, ..c };
        let essential = [
            Connection { loopback: true, ..to(BROWSER, "127.0.0.1", 80) },
            Connection { loopback: true, ..to(BROWSER, "203.0.113.9", 80) },
            Connection { local_port: 68, ..udp(to(SVCHOST, "203.0.113.1", 67)) },
            Connection { local_port: 546, ..udp(to(SVCHOST, "ff02::1:2", 547)) },
            Connection { protocol: ICMPV6, local_port: 135, ..to(SYSTEM, "2001:db8::1", 0) },
            to(OWN, "203.0.113.9", 443),
            to(r"c:\program files\nettle\NETTLE-SERVICE.exe", "2001:db8::1", 443),
        ];
        for c in essential {
            assert!(!blocks(&strictest, &c), "{c:?}");
            assert!(!blocks(&strictest, &incoming(c)), "{c:?}");
        }
    }

    #[test]
    fn the_local_network_is_the_one_of_the_data_plan() {
        let filters = [
            blocked_country(&[], &[]),
            ask([], &own()),
            guard(true, true),
        ]
        .concat();
        for ip in [
            "0.0.0.0", "0.0.0.1", "10.0.0.0", "10.255.255.255", "11.0.0.0", "126.255.255.255", "127.9.9.9",
            "128.0.0.0", "100.64.0.1", "169.253.255.255", "169.254.0.0", "169.255.0.0", "172.15.255.255",
            "172.16.0.0", "172.31.255.255", "172.32.0.0", "192.167.255.255", "192.168.0.1", "192.169.0.0",
            "223.255.255.255", "224.0.0.1", "239.255.255.255", "240.0.0.1", "255.255.255.254", "255.255.255.255",
            "::", "::1", "::2", "fbff::1", "fc00::", "fdff:ffff::1", "fe00::1", "fe7f::1", "fe80::1", "febf::1",
            "fec0::1", "feff::1", "ff02::1", "ffff::1", "2a00::1",
        ] {
            assert_eq!(!blocks(&filters, &to(BROWSER, ip, 80)), is_local_or_lan_ip(ip), "{ip}");
        }
    }

    #[test]
    fn countries_in_both_directions_with_exceptions() {
        let filters = blocked_country(&[VPN], &["203.0.113.53", "2001:db8::53"]);
        for ip in ["203.0.113.0", "203.0.113.255", "2001:db8:ffff::1"] {
            assert!(blocks(&filters, &to(BROWSER, ip, 443)));
            assert!(blocks(&filters, &incoming(to(BROWSER, ip, 443))));
            assert!(!blocks(&filters, &to(r"c:\apps\VPN.exe", ip, 443)));
            assert!(!blocks(&filters, &incoming(to(VPN, ip, 443))));
        }
        for ip in ["203.0.112.255", "203.0.114.0", "2001:db7::1", "2001:db9::1"] {
            assert!(!blocks(&filters, &to(BROWSER, ip, 443)));
        }
        for ip in ["203.0.113.53", "2001:db8::53"] {
            assert!(!blocks(&filters, &to(SVCHOST, ip, 53)));
            assert!(blocks(&filters, &to(BROWSER, ip, 80)), "only for names");
        }
        // Many ranges stay complete when they are cut.
        let many: Vec<(u32, u32)> = (0..2000).map(|i| (0x0100_0000 + i * 4, 0x0100_0000 + i * 4)).collect();
        let cut = CountryBlocks::new(&many, &[]);
        assert_eq!((cut.count(), cut.v4.len(), cut.v4.iter().flat_map(|r| r.to_vec()).collect::<Vec<_>>()), (2000, 4, many));
        for (i, hit) in [(0, true), (1, false), (511 * 4, true), (512 * 4, true), (512 * 4 - 1, false), (1999 * 4, true), (1999 * 4 + 1, false)] {
            assert_eq!(cut.has((0x0100_0000 + i).into()), hit, "{i}");
        }
        assert!(!cut.has(0.into()) && !CountryBlocks::default().has(0.into()));
    }

    #[test]
    fn a_new_program_waits_and_only_for_outgoing_connections() {
        let filters = ask([SVCHOST, BROWSER], &own());
        assert!(!blocks(&filters, &to(BROWSER, "9.9.9.9", 443)));
        assert!(!blocks(&filters, &to(SVCHOST, "2a00::1", 443)));
        assert!(blocks(&filters, &to(VPN, "9.9.9.9", 443)));
        assert!(blocks(&filters, &to(VPN, "2a00::1", 443)));
        assert!(!blocks(&filters, &to(VPN, "192.168.1.5", 445)));
        assert!(!blocks(&filters, &incoming(to(VPN, "9.9.9.9", 443))));
    }

    #[test]
    fn the_guard_lets_nothing_past_the_vpn() {
        let through = |c| Connection { interface: TUNNEL, ..c };
        for allow_lan in [true, false] {
            for up in [true, false] {
                let filters = guard(up, allow_lan);
                for ip in ["9.9.9.9", "2a00::1"] {
                    assert!(blocks(&filters, &to(BROWSER, ip, 443)));
                    assert!(blocks(&filters, &incoming(to(BROWSER, ip, 443))));
                    assert_eq!(blocks(&filters, &through(to(BROWSER, ip, 443))), !up);
                    assert!(!blocks(&filters, &to(VPN, ip, 443)), "it has to connect");
                }
                assert_eq!(blocks(&filters, &to(BROWSER, "192.168.1.5", 445)), !allow_lan);
                // DNS outside the VPN, also through the router: only while it is down.
                assert_eq!(blocks(&filters, &to(SVCHOST, "9.9.9.9", 53)), up);
                assert_eq!(blocks(&filters, &to(SVCHOST, "192.168.1.1", 53)), up);
                assert_eq!(blocks(&filters, &through(to(SVCHOST, "10.2.0.1", 53))), !up && !allow_lan);
                assert!(blocks(&filters, &to(BROWSER, "8.8.8.8", 53)), "not a DNS server of this PC");
                assert!(blocks(&filters, &to(BROWSER, "9.9.9.9", 853)));
                assert_eq!(blocks(&filters, &to(SVCHOST, "9.9.9.9", 853)), up);
                let ike = Connection { protocol: UDP, ..to(SVCHOST, "203.0.113.1", 4500) };
                assert!(!blocks(&filters, &ike) && blocks(&filters, &Connection { app: BROWSER, ..ike }));
            }
        }
    }

    #[test]
    fn any_block_wins_over_the_exceptions_of_the_others() {
        // The browser has an answer and is excepted from the countries, but not from the guard.
        let all = [blocked_country(&[BROWSER], &[]), ask([BROWSER], &own()), guard(true, true)].concat();
        let to_country = to(BROWSER, "203.0.113.9", 443);
        assert!(blocks(&all, &to_country));
        assert!(!blocks(&all, &Connection { interface: TUNNEL, ..to_country }));
        // The program of the VPN may go around the tunnel, but nobody allowed it and the country is blocked.
        assert!(blocks(&ask([BROWSER], &own()), &to(VPN, "9.9.9.9", 443)));
        assert!(blocks(&all, &to(VPN, "9.9.9.9", 443)));
        assert!(blocks(&[blocked_country(&[], &[]), guard(true, true)].concat(), &to(VPN, "203.0.113.9", 443)));
        // Filters of the same weight never disagree, as Windows would choose one of them.
        for a in &all {
            assert!(a.weight <= 15 && a.conditions.iter().all(|c| !c.is_empty()));
            assert!(all.iter().all(|b| (a.feature, a.weight) != (b.feature, b.weight) || a.block == b.block));
        }
    }
}
