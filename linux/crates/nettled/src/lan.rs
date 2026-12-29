// SPDX-License-Identifier: GPL-3.0-or-later

//! Finds devices on a directly connected private network.
//!
//! An empty UDP packet to every address makes the kernel ask who has it (ARP). Its neighbour
//! table then says who answered. This needs no raw sockets.

use std::collections::BTreeMap;
use std::ffi::CStr;
use std::fs::read_to_string;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;
use std::time::{Duration, Instant};

use nettle_core::storage::DeviceObservation;

/// `/sys/class/net/X/type` of Ethernet, Wi-Fi, and bridges.
const ETHERNET: &str = "1";
/// The discard port: no program is expected to answer there.
pub(crate) const SCAN_PORT: u16 = 9;
const PACE: Duration = Duration::from_millis(8);
/// The kernel checks an old entry for up to 5 + 3 seconds before it gives up on the device.
const WAIT: Duration = Duration::from_secs(9);
const POLL: Duration = Duration::from_millis(500);

/// One IPv4 address of a network interface.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lan {
    pub interface: String,
    pub address: Ipv4Addr,
    pub prefix: u8,
    /// The router, if the default route uses this interface.
    pub gateway: Option<Ipv4Addr>,
    index: u32,
    metric: u32,
    /// False for bridges, containers, and other software interfaces.
    hardware: bool,
}

impl Lan {
    fn mask(&self) -> u32 {
        u32::MAX.checked_shl(32 - u32::from(self.prefix)).unwrap_or(0)
    }

    pub fn range(&self) -> String {
        format!("{}/{}", Ipv4Addr::from(u32::from(self.address) & self.mask()), self.prefix)
    }

    fn scannable(&self) -> bool {
        (24..=30).contains(&self.prefix)
    }

    /// Every address that another device can have.
    fn targets(&self) -> Vec<Ipv4Addr> {
        if !self.scannable() {
            return Vec::new();
        }
        let first = u32::from(self.address) & self.mask();
        let last = first | !self.mask();
        (first + 1..last).map(Ipv4Addr::from).filter(|ip| *ip != self.address).collect()
    }
}

/// Default routes as interface, router, and metric. The lowest metric is used first.
fn default_routes(text: &str) -> Vec<(&str, Ipv4Addr, u32)> {
    let wanted = u32::from(libc::RTF_UP | libc::RTF_GATEWAY);
    text.lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let hex = |i: usize| fields.get(i).and_then(|v| u32::from_str_radix(v, 16).ok());
            let (destination, gateway, flags, mask) = (hex(1)?, hex(2)?, hex(3)?, hex(7)?);
            let metric = fields.get(6)?.parse().ok()?;
            // The kernel prints addresses as numbers in its own byte order.
            (destination == 0 && mask == 0 && flags & wanted == wanted)
                .then(|| (fields[0], Ipv4Addr::from(gateway.to_ne_bytes()), metric))
        })
        .collect()
}

/// Connected private networks.
pub fn networks() -> Result<Vec<Lan>, String> {
    let text = read_to_string("/proc/net/route").unwrap_or_default();
    let routes = default_routes(&text);
    let mut head = std::ptr::null_mut();
    // SAFETY: `head` receives a list that is released below.
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return Err(format!("Cannot list the network interfaces: {}", io::Error::last_os_error()));
    }
    let mut found = Vec::new();
    let mut next = head;
    // SAFETY: every entry stays valid until freeifaddrs.
    while let Some(entry) = unsafe { next.as_ref() } {
        next = entry.ifa_next;
        // SAFETY: as above.
        found.extend(unsafe { read_interface(entry) }.map(|mut lan| {
            let route = routes
                .iter()
                .filter(|(name, gateway, _)| *name == lan.interface && lan.targets().contains(gateway))
                .min_by_key(|(_, _, metric)| *metric);
            if let Some((_, gateway, metric)) = route {
                (lan.gateway, lan.metric) = (Some(*gateway), *metric);
            }
            lan
        }));
    }
    // SAFETY: `head` came from getifaddrs and no entry is used after this.
    unsafe { libc::freeifaddrs(head) };
    Ok(found)
}

/// All addresses of this computer. Empty if they cannot be read.
pub fn own_addresses() -> Vec<IpAddr> {
    let mut head = std::ptr::null_mut();
    let mut found = Vec::new();
    // SAFETY: `head` receives a list that is released below. Every entry stays valid until then, and
    // the address family says what an address points to.
    unsafe {
        if libc::getifaddrs(&mut head) != 0 {
            return found;
        }
        let mut next = head;
        while let Some(entry) = next.as_ref() {
            next = entry.ifa_next;
            let at = entry.ifa_addr;
            match at.as_ref().map(|address| i32::from(address.sa_family)) {
                Some(libc::AF_INET) => {
                    let address = at.cast::<libc::sockaddr_in>().read_unaligned();
                    found.push(Ipv4Addr::from(address.sin_addr.s_addr.to_ne_bytes()).into());
                }
                Some(libc::AF_INET6) => {
                    let address = at.cast::<libc::sockaddr_in6>().read_unaligned();
                    found.push(Ipv6Addr::from(address.sin6_addr.s6_addr).into());
                }
                _ => {}
            }
        }
        libc::freeifaddrs(head);
    }
    found
}

/// # Safety
/// `entry` must come from getifaddrs.
unsafe fn read_interface(entry: &libc::ifaddrs) -> Option<Lan> {
    let has = |flag: libc::c_int| entry.ifa_flags & flag as u32 != 0;
    if !has(libc::IFF_UP) || !has(libc::IFF_RUNNING) || has(libc::IFF_LOOPBACK) || has(libc::IFF_POINTOPOINT)
    {
        return None;
    }
    let ipv4 = |at: *mut libc::sockaddr| {
        // SAFETY: the kernel's address family says that this is a sockaddr_in.
        unsafe {
            let family = at.as_ref()?.sa_family;
            (i32::from(family) == libc::AF_INET).then(|| {
                let address = at.cast::<libc::sockaddr_in>().read_unaligned();
                Ipv4Addr::from(address.sin_addr.s_addr.to_ne_bytes())
            })
        }
    };
    let address = ipv4(entry.ifa_addr).filter(Ipv4Addr::is_private)?;
    let prefix = u32::from(ipv4(entry.ifa_netmask)?).leading_ones() as u8;
    // SAFETY: the name is a C string.
    let label = unsafe { CStr::from_ptr(entry.ifa_name) }.to_str().ok()?;
    // An extra address can have a label such as `eth0:1`.
    let interface = label.split(':').next()?.to_string();
    let folder = Path::new("/sys/class/net").join(&interface);
    if read_to_string(folder.join("type")).ok()?.trim() != ETHERNET {
        return None;
    }
    Some(Lan {
        index: read_to_string(folder.join("ifindex")).ok()?.trim().parse().ok()?,
        hardware: folder.join("device").exists(),
        interface,
        address,
        prefix,
        gateway: None,
        metric: u32::MAX,
    })
}

/// Picks the interface to scan. Without a name only real network cards count, so that nobody
/// scans a container network by accident.
pub fn choose(networks: &[Lan], name: Option<&str>) -> Result<Lan, String> {
    let named = |l: &&Lan| name.map_or(l.hardware, |n| l.interface == n);
    let best = networks.iter().filter(named).filter(|l| l.scannable()).min_by_key(|l| l.metric);
    if let Some(lan) = best {
        return Ok(lan.clone());
    }
    let problem = match (networks.iter().find(named), name) {
        (Some(l), _) => format!(
            "{} has the range {}. Only ranges from /24 to /30 can be scanned.",
            l.interface,
            l.range()
        ),
        (None, Some(name)) => format!("\"{name}\" is not a connected private network."),
        (None, None) => "No network card is connected to a private network.".to_string(),
    };
    let choices: Vec<String> = networks
        .iter()
        .filter(|l| l.scannable())
        .map(|l| format!("{} ({})", l.interface, l.range()))
        .collect();
    if choices.is_empty() {
        return Err(problem);
    }
    Err(format!("{problem} You can choose: {}.", choices.join(", ")))
}

fn set_option<T: ?Sized>(socket: &impl AsRawFd, option: libc::c_int, value: &T) -> io::Result<()> {
    // SAFETY: `value` outlives the call and its exact size is passed.
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            option,
            std::ptr::from_ref(value).cast(),
            std::mem::size_of_val(value) as libc::socklen_t,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// A socket that can only send through this interface, also when a VPN changes the routes or
/// two interfaces share one range.
fn open_socket(lan: &Lan) -> Result<UdpSocket, String> {
    let open = || {
        let socket = UdpSocket::bind((lan.address, 0))?;
        set_option(&socket, libc::SO_BINDTODEVICE, lan.interface.as_bytes())?;
        socket.set_write_timeout(Some(Duration::from_secs(1)))?;
        // Packets wait here for an ARP answer. The kernel lowers this to what it allows.
        let _ = set_option(&socket, libc::SO_SNDBUF, &(512 * 1024 as libc::c_int));
        Ok(socket)
    };
    open().map_err(|e: io::Error| format!("Cannot use {}: {e}", lan.interface))
}

struct Neighbor {
    index: u32,
    state: u16,
    address: Ipv4Addr,
    mac: String,
}

fn u16_at(data: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_ne_bytes(data.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(data.get(at..at + 4)?.try_into().ok()?))
}

/// Netlink pads every message and attribute to 4 bytes.
fn after(data: &[u8], len: usize) -> &[u8] {
    data.get(len.next_multiple_of(4)..).unwrap_or_default()
}

/// Reads `struct ndmsg` and its attributes. None for entries without a usable address.
fn parse_neighbor(body: &[u8]) -> Option<Neighbor> {
    let (index, state) = (u32_at(body, 4)?, u16_at(body, 8)?);
    let (mut address, mut mac) = (None, None);
    let mut rest = body.get(12..)?;
    while let (Some(len), Some(kind)) = (u16_at(rest, 0), u16_at(rest, 2)) {
        let value = rest.get(4..usize::from(len))?;
        match kind {
            libc::NDA_DST => address = <[u8; 4]>::try_from(value).ok().map(Ipv4Addr::from),
            libc::NDA_LLADDR => mac = <[u8; 6]>::try_from(value).ok(),
            _ => {}
        }
        rest = after(rest, usize::from(len));
    }
    // The lowest bit marks group addresses, which no single device has.
    let mac = mac.filter(|m| m[0] & 1 == 0 && *m != [0; 6])?;
    let mac: Vec<String> = mac.iter().map(|b| format!("{b:02X}")).collect();
    Some(Neighbor { index, state, address: address?, mac: mac.join(":") })
}

/// Reads one answer of the kernel. True when it was the last one.
fn parse_messages(mut data: &[u8], found: &mut Vec<Neighbor>) -> io::Result<bool> {
    const DONE: u16 = libc::NLMSG_DONE as u16;
    const ERROR: u16 = libc::NLMSG_ERROR as u16;
    while let (Some(len), Some(kind)) = (u32_at(data, 0), u16_at(data, 4)) {
        let len = len as usize;
        let body = data.get(16..len).ok_or(io::ErrorKind::InvalidData)?;
        match kind {
            DONE => return Ok(true),
            ERROR => {
                let code = u32_at(body, 0).unwrap_or_default() as i32;
                return Err(io::Error::from_raw_os_error(code.saturating_neg()));
            }
            libc::RTM_NEWNEIGH => found.extend(parse_neighbor(body)),
            _ => {}
        }
        data = after(data, len);
    }
    Ok(false)
}

fn neighbor_request() -> [u8; 28] {
    let mut request = [0; 28];
    request[0..4].copy_from_slice(&28u32.to_ne_bytes());
    request[4..6].copy_from_slice(&libc::RTM_GETNEIGH.to_ne_bytes());
    request[6..8].copy_from_slice(&((libc::NLM_F_REQUEST | libc::NLM_F_DUMP) as u16).to_ne_bytes());
    request[8..12].copy_from_slice(&1u32.to_ne_bytes());
    request[16] = libc::AF_INET as u8;
    request
}

/// The kernel's IPv4 neighbour table.
fn neighbors() -> Result<Vec<Neighbor>, String> {
    let read = || {
        // SAFETY: socket has no preconditions; the result is checked.
        let fd = unsafe {
            libc::socket(libc::AF_NETLINK, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, libc::NETLINK_ROUTE)
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` is new and nothing else owns it.
        let socket = unsafe { OwnedFd::from_raw_fd(fd) };
        // SAFETY: timeval is plain data.
        let mut timeout: libc::timeval = unsafe { std::mem::zeroed() };
        timeout.tv_sec = 2;
        set_option(&socket, libc::SO_RCVTIMEO, &timeout)?;
        let request = neighbor_request();
        // SAFETY: the pointer and length describe `request`.
        if unsafe { libc::send(socket.as_raw_fd(), request.as_ptr().cast(), request.len(), 0) } < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut found = Vec::new();
        let mut buffer = vec![0u8; 64 * 1024];
        loop {
            // SAFETY: the pointer and length describe `buffer`.
            let len = unsafe { libc::recv(socket.as_raw_fd(), buffer.as_mut_ptr().cast(), buffer.len(), 0) };
            if len <= 0 {
                return Err(io::Error::last_os_error());
            }
            if parse_messages(&buffer[..len as usize], &mut found)? {
                return Ok(found);
            }
        }
    };
    read().map_err(|e| format!("Cannot read the neighbour table: {e}"))
}

/// The MAC address of the router, which tells networks with the same range apart.
pub fn router_mac(lan: &Lan) -> Result<Option<String>, String> {
    let Some(gateway) = lan.gateway else { return Ok(None) };
    let socket = open_socket(lan)?;
    let _ = socket.send_to(&[], (gateway, SCAN_PORT));
    let end = Instant::now() + WAIT;
    loop {
        // Some networks set a permanent entry for the router.
        let router = neighbors()?.into_iter().find(|n| {
            n.index == lan.index
                && n.address == gateway
                && n.state & (libc::NUD_REACHABLE | libc::NUD_PERMANENT) != 0
        });
        if router.is_some() || Instant::now() >= end {
            return Ok(router.map(|r| r.mac));
        }
        std::thread::sleep(POLL / 2);
    }
}

/// Devices that answered, and whether every address was asked.
pub fn scan(lan: &Lan, mut progress: impl FnMut(u32)) -> Result<(Vec<DeviceObservation>, bool), String> {
    let targets = lan.targets();
    let socket = open_socket(lan)?;
    let start = Instant::now();
    let expected = PACE * targets.len() as u32 + WAIT;
    let mut report = || progress((start.elapsed().as_millis() * 100 / expected.as_millis()).min(100) as u32);
    let mut failed = None;
    let mut sent = 0;
    for ip in &targets {
        let result = socket.send_to(&[], (*ip, SCAN_PORT)).or_else(|_| {
            std::thread::sleep(PACE * 4);
            socket.send_to(&[], (*ip, SCAN_PORT))
        });
        match result {
            Ok(_) => sent += 1,
            Err(e) => failed = Some(e),
        }
        std::thread::sleep(PACE);
        report();
    }
    if let Some(error) = failed.as_ref().filter(|_| sent == 0) {
        return Err(format!("Cannot send to {}: {error}", lan.interface));
    }
    let end = Instant::now() + WAIT;
    let mut found = BTreeMap::new();
    loop {
        // An old entry of a device that is switched off never becomes reachable again.
        found.extend(
            neighbors()?
                .into_iter()
                .filter(|n| n.index == lan.index && n.state & libc::NUD_REACHABLE != 0)
                .filter(|n| targets.contains(&n.address))
                .map(|n| (n.address, n.mac)),
        );
        report();
        if Instant::now() >= end {
            break;
        }
        std::thread::sleep(POLL);
    }
    let devices = found
        .into_iter()
        .map(|(ip, mac)| DeviceObservation { ip: ip.to_string(), mac: Some(mac), name: None, online: true })
        .collect();
    Ok((devices, failed.is_none()))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn lan(name: &str, address: [u8; 4], prefix: u8, metric: u32, hardware: bool) -> Lan {
        Lan {
            interface: name.into(),
            address: address.into(),
            prefix,
            gateway: None,
            index: 2,
            metric,
            hardware,
        }
    }

    #[test]
    fn asks_only_other_addresses_in_the_range() {
        let targets = lan("eth0", [192, 168, 1, 104], 24, 0, true).targets();
        assert_eq!(targets.len(), 253);
        for ip in [[192, 168, 1, 0], [192, 168, 1, 255], [192, 168, 1, 104]] {
            assert!(!targets.contains(&ip.into()), "{ip:?}");
        }
        let small = lan("eth0", [10, 0, 0, 5], 30, 0, true);
        assert_eq!(small.targets(), [Ipv4Addr::new(10, 0, 0, 6)]);
        assert_eq!(small.range(), "10.0.0.4/30");
        for prefix in [0, 16, 23, 31, 32] {
            assert!(lan("eth0", [10, 0, 0, 5], prefix, 0, true).targets().is_empty());
        }
    }

    #[test]
    fn chooses_real_hardware_unless_told_otherwise() {
        let networks = [
            lan("docker0", [172, 17, 0, 1], 24, u32::MAX, false),
            lan("eth1", [10, 0, 0, 2], 24, u32::MAX, true),
            lan("wlan0", [192, 168, 1, 2], 24, 600, true),
            lan("eth2", [10, 9, 0, 2], 16, 100, true),
        ];
        let name = |wanted| choose(&networks, wanted).map(|l| l.interface);
        assert_eq!(name(None).unwrap(), "wlan0");
        assert_eq!(name(Some("docker0")).unwrap(), "docker0");
        assert!(name(Some("eth2")).unwrap_err().contains("10.9.0.0/16"));
        let error = name(Some("eth9")).unwrap_err();
        assert!(error.contains("eth9") && error.contains("eth1 (10.0.0.0/24)"), "{error}");
        assert!(choose(&networks[..1], None).unwrap_err().contains("docker0"));
        assert!(!choose(&[], None).unwrap_err().contains("choose"));
    }

    #[test]
    fn reads_default_routes() {
        let hex = |ip: [u8; 4]| format!("{:08X}", u32::from_ne_bytes(ip));
        let router = hex([192, 168, 1, 1]);
        let text = format!(
            "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
             eth0\t00000000\t{router}\t0003\t0\t0\t100\t00000000\t0\t0\t0\n\
             eth0\t{}\t00000000\t0001\t0\t0\t100\t{}\t0\t0\t0\n\
             tun0\t00000000\t00000000\t0001\t0\t0\t50\t00000000\t0\t0\t0\nbroken 1\n",
            hex([192, 168, 1, 0]),
            hex([255, 255, 255, 0]),
        );
        assert_eq!(default_routes(&text), [("eth0", Ipv4Addr::new(192, 168, 1, 1), 100)]);
    }

    fn message(kind: u16, body: &[u8]) -> Vec<u8> {
        let mut out = ((16 + body.len()) as u32).to_ne_bytes().to_vec();
        out.extend(kind.to_ne_bytes());
        out.extend([0; 10]);
        out.extend(body);
        out.resize(out.len().next_multiple_of(4), 0);
        out
    }

    fn neighbor(ip: [u8; 4], mac: &[u8]) -> Vec<u8> {
        let mut body = vec![libc::AF_INET as u8, 0, 0, 0];
        body.extend(7u32.to_ne_bytes());
        body.extend(libc::NUD_REACHABLE.to_ne_bytes());
        body.extend([0, 1]);
        for (kind, value) in [(libc::NDA_DST, &ip[..]), (libc::NDA_LLADDR, mac), (99, &[1])] {
            body.extend((4 + value.len() as u16).to_ne_bytes());
            body.extend(kind.to_ne_bytes());
            body.extend(value);
            body.resize(body.len().next_multiple_of(4), 0);
        }
        message(libc::RTM_NEWNEIGH, &body)
    }

    #[test]
    fn reads_the_neighbour_table() {
        let mut data = neighbor([192, 168, 1, 7], &[0x28, 0x6f, 0xb9, 0, 0, 0xab]);
        data.extend(neighbor([192, 168, 1, 8], &[0; 6]));
        data.extend(neighbor([192, 168, 1, 9], &[]));
        let mut found = Vec::new();
        assert!(!parse_messages(&data, &mut found).unwrap());
        assert!(parse_messages(&message(libc::NLMSG_DONE as u16, &[0; 4]), &mut found).unwrap());
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].address, Ipv4Addr::new(192, 168, 1, 7));
        assert_eq!((found[0].index, found[0].state), (7, libc::NUD_REACHABLE));
        assert_eq!(found[0].mac, "28:6F:B9:00:00:AB");
    }

    #[test]
    fn survives_broken_messages() {
        let data = neighbor([192, 168, 1, 7], &[2, 0, 0, 0, 0, 1]);
        for cut in 0..data.len() {
            let _ = parse_messages(&data[..cut], &mut Vec::new());
        }
        for at in 0..data.len() {
            for value in [0, 1, 255] {
                let mut broken = data.clone();
                broken[at] = value;
                let _ = parse_messages(&broken, &mut Vec::new());
            }
        }
        let denied = message(libc::NLMSG_ERROR as u16, &(-1i32).to_ne_bytes());
        let error = parse_messages(&denied, &mut Vec::new()).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(1));
    }
}
