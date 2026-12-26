// SPDX-License-Identifier: GPL-3.0-or-later

//! Only computers on the same network may connect. On Windows a firewall rule sees to that. Here the
//! firewall belongs to the user, so Nettle checks the address itself.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};

const UP: u32 = 0x1;
const GATEWAY: u32 = 0x2;
const REJECT: u32 = 0x200;

/// Wider ones are no local network. A VPN can claim half of the internet this way.
const WIDEST_IPV4: u8 = 8;
const WIDEST_IPV6: u8 = 32;

/// A network that this PC reaches without a router.
#[derive(Debug, PartialEq, Eq)]
struct Network {
    address: IpAddr,
    prefix: u8,
}

impl Network {
    fn has(&self, ip: IpAddr) -> bool {
        match (self.address, ip) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let mask = u32::MAX.checked_shl(32 - u32::from(self.prefix)).unwrap_or(0);
                u32::from(net) & mask == u32::from(ip) & mask
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let mask = u128::MAX.checked_shl(128 - u32::from(self.prefix)).unwrap_or(0);
                u128::from(net) & mask == u128::from(ip) & mask
            }
            _ => false,
        }
    }
}

fn is_direct(flags: &str) -> bool {
    u32::from_str_radix(flags, 16).is_ok_and(|f| f & UP != 0 && f & (GATEWAY | REJECT) == 0)
}

/// `/proc/net/route`: interface, destination, gateway, flags, three counters, mask.
fn ipv4_network(line: &str) -> Option<Network> {
    let parts: Vec<_> = line.split_whitespace().collect();
    // The kernel prints the bytes of the address as one number of this machine.
    let bytes = |at: usize| u32::from_str_radix(parts.get(at)?, 16).ok().map(u32::to_ne_bytes);
    let (address, mask) = (Ipv4Addr::from(bytes(1)?), u32::from_be_bytes(bytes(7)?));
    let prefix = mask.leading_ones() as u8;
    (is_direct(parts[3]) && (WIDEST_IPV4..=32).contains(&prefix)).then_some(Network { address: address.into(), prefix })
}

/// `/proc/net/ipv6_route`: destination, prefix, source, prefix, next hop, three counters, flags, interface.
fn ipv6_network(line: &str) -> Option<Network> {
    let parts: Vec<_> = line.split_whitespace().collect();
    let address = Ipv6Addr::from(u128::from_str_radix(parts.first()?, 16).ok()?);
    let prefix = u8::from_str_radix(parts.get(1)?, 16).ok()?;
    let no_router = parts.get(4)?.bytes().all(|b| b == b'0');
    (no_router && is_direct(parts.get(8)?) && (WIDEST_IPV6..=128).contains(&prefix))
        .then_some(Network { address: address.into(), prefix })
}

/// `own` is the address from which this PC would answer `peer`.
fn share_network(peer: IpAddr, own: IpAddr, networks: &[Network]) -> bool {
    networks.iter().any(|n| n.has(peer) && n.has(own))
}

fn needs_no_router(ip: IpAddr) -> bool {
    ip.is_loopback()
        || match ip {
            IpAddr::V4(ip) => ip.is_link_local(),
            IpAddr::V6(ip) => ip.is_unicast_link_local(),
        }
}

fn own_address(peer: IpAddr) -> Option<IpAddr> {
    let any: IpAddr = if peer.is_ipv4() { Ipv4Addr::UNSPECIFIED.into() } else { Ipv6Addr::UNSPECIFIED.into() };
    let socket = UdpSocket::bind((any, 0)).ok()?;
    // Chooses the route. This sends nothing.
    socket.connect((peer, 9)).ok()?;
    socket.local_addr().ok().map(|a| a.ip())
}

/// Whether another computer is on a network that this one is part of too. In doubt it is not.
pub fn is_local(peer: SocketAddr) -> bool {
    let peer = peer.ip().to_canonical();
    if needs_no_router(peer) {
        return true;
    }
    let Some(own) = own_address(peer) else { return false };
    let read = |path: &str| std::fs::read_to_string(path).unwrap_or_default();
    let networks: Vec<_> = if peer.is_ipv4() {
        read("/proc/net/route").lines().filter_map(ipv4_network).collect()
    } else {
        read("/proc/net/ipv6_route").lines().filter_map(ipv6_network).collect()
    };
    share_network(peer, own, &networks)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROUTES: &str = "\
Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
wlp2s0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0
tun0\t00000000\t00000000\t0001\t0\t0\t50\t00000000\t0\t0\t0
tun0\t00000008\t00000000\t0001\t0\t0\t50\t000000FE\t0\t0\t0
wlp2s0\t0001A8C0\t00000000\t0001\t0\t0\t600\t00FFFFFF\t0\t0\t0
wlp2s0\t0002A8C0\t0101A8C0\t0003\t0\t0\t600\t00FFFFFF\t0\t0\t0
docker0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0
";

    const ROUTES6: &str = "\
20010db8000100020000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000258 00000001 00000000 00000001   wlp2s0
fe800000000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000400 00000001 00000000 00000001   wlp2s0
00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000258 00000001 00000000 00000003   wlp2s0
20010db8000300000000000000000000 30 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000258 00000001 00000000 00000003   wlp2s0
00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 ffffffff 00000001 00000000 00200200       lo
";

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn only_the_own_network_counts() {
        let networks: Vec<_> = ROUTES.lines().filter_map(ipv4_network).collect();
        assert_eq!(networks.len(), 2, "{networks:?}");
        for (peer, own, local) in [
            ("192.168.1.20", "192.168.1.5", true),
            ("172.17.0.2", "172.17.0.1", true),
            ("192.168.2.20", "192.168.1.5", false),
            ("203.0.113.9", "192.168.1.5", false),
            // Through a VPN that takes everything.
            ("203.0.113.9", "10.8.0.2", false),
            ("9.9.9.9", "10.8.0.2", false),
        ] {
            assert_eq!(share_network(ip(peer), ip(own), &networks), local, "{peer}");
        }
    }

    #[test]
    fn only_the_own_ipv6_network_counts() {
        let networks: Vec<_> = ROUTES6.lines().filter_map(ipv6_network).collect();
        assert_eq!(networks.len(), 2, "{networks:?}");
        for (peer, local) in [("2001:db8:1:2::20", true), ("2001:db8:1:3::20", false), ("2001:db8:3::1", false), ("2606:4700::1", false)] {
            assert_eq!(share_network(ip(peer), ip("2001:db8:1:2::5"), &networks), local, "{peer}");
        }
    }

    #[test]
    fn odd_tables_and_addresses() {
        for bad in ["", "a", "a b c d e f g h", "lo 0 0 zz 0 0 0 0", "lo\t0000007F\t0"] {
            assert!(ipv4_network(bad).is_none() && ipv6_network(bad).is_none(), "{bad}");
        }
        assert!(is_local("127.0.0.1:5".parse().unwrap()) && is_local("[::ffff:127.0.0.1]:5".parse().unwrap()));
        assert!(is_local("[fe80::1%3]:5".parse().unwrap()));
        let whole = Network { address: ip("::"), prefix: 0 };
        assert!(whole.has(ip("::1")) && !whole.has(ip("1.2.3.4")));
    }
}
