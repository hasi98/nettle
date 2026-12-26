// SPDX-License-Identifier: GPL-3.0-or-later
//! Pure packet decoding and bounded pacing for the optional speed limiter.
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FlowTuple {
    pub protocol: u8,
    pub local: IpAddr,
    pub local_port: u16,
    pub remote: IpAddr,
    pub remote_port: u16,
}

fn normalize(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        _ => ip,
    }
}

/// Decode a NETWORK-layer packet. Unsupported fragments and extension headers
/// are bypassed by the caller, as are malformed packets.
pub fn packet_tuple(packet: &[u8], outbound: bool) -> Option<FlowTuple> {
    let (src, dst, protocol, offset, end) = match packet.first()? >> 4 {
        4 if packet.len() >= 20 => {
            let offset = usize::from(packet[0] & 15) * 4;
            let end = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
            let fragment = u16::from_be_bytes([packet[6], packet[7]]);
            if offset < 20 || end > packet.len() || end < offset || fragment & 0x3fff != 0 {
                return None;
            }
            (
                IpAddr::V4(Ipv4Addr::new(
                    packet[12], packet[13], packet[14], packet[15],
                )),
                IpAddr::V4(Ipv4Addr::new(
                    packet[16], packet[17], packet[18], packet[19],
                )),
                packet[9],
                offset,
                end,
            )
        }
        6 if packet.len() >= 40 => {
            let end = 40 + usize::from(u16::from_be_bytes([packet[4], packet[5]]));
            if end > packet.len() {
                return None;
            }
            let src = Ipv6Addr::from(<[u8; 16]>::try_from(&packet[8..24]).ok()?);
            let dst = Ipv6Addr::from(<[u8; 16]>::try_from(&packet[24..40]).ok()?);
            // Extension headers and jumbograms are deliberately bypassed.
            (IpAddr::V6(src), IpAddr::V6(dst), packet[6], 40, end)
        }
        _ => return None,
    };
    let min_header = match protocol {
        6 => 20,
        17 => 8,
        _ => return None,
    };
    if end < offset + min_header {
        return None;
    }
    if protocol == 6 {
        let header = usize::from(packet[offset + 12] >> 4) * 4;
        if header < 20 || offset + header > end {
            return None;
        }
    } else {
        let length = usize::from(u16::from_be_bytes([packet[offset + 4], packet[offset + 5]]));
        if length < 8 || offset + length > end {
            return None;
        }
    }
    let sport = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
    let dport = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]);
    let (local, local_port, remote, remote_port) = if outbound {
        (src, sport, dst, dport)
    } else {
        (dst, dport, src, sport)
    };
    Some(FlowTuple {
        protocol,
        local: normalize(local),
        local_port,
        remote: normalize(remote),
        remote_port,
    })
}

/// Reserve a shared deadline for one application's one direction. Rejected
/// reservations leave the clock unchanged. Caller serializes access per key.
pub fn reserve(
    due: &mut Instant,
    now: Instant,
    bytes: u64,
    bytes_per_second: u64,
    burst: Duration,
    max_delay: Duration,
) -> Option<Instant> {
    if bytes_per_second == 0 {
        return None;
    }
    let nanos = (u128::from(bytes) * 1_000_000_000).div_ceil(u128::from(bytes_per_second));
    let nanos = u64::try_from(nanos).ok()?;
    let base = (*due).max(now.checked_sub(burst).unwrap_or(now));
    let next = base.checked_add(Duration::from_nanos(nanos))?;
    if next.saturating_duration_since(now) > max_delay {
        return None;
    }
    *due = next;
    Some(next)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn direction_and_protocol_are_part_of_tuple() {
        let mut p = vec![0u8; 40];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&40u16.to_be_bytes());
        p[9] = 6;
        p[12..16].copy_from_slice(&[10, 0, 0, 1]);
        p[16..20].copy_from_slice(&[1, 2, 3, 4]);
        p[20..24].copy_from_slice(&[0x12, 0x34, 1, 0xbb]);
        p[32] = 0x50;
        let a = packet_tuple(&p, true).unwrap();
        let mut reverse = p.clone();
        reverse[12..16].copy_from_slice(&p[16..20]);
        reverse[16..20].copy_from_slice(&p[12..16]);
        reverse[20..24].copy_from_slice(&[1, 0xbb, 0x12, 0x34]);
        assert_eq!(Some(a), packet_tuple(&reverse, false));
        p[6] = 0x20;
        assert!(packet_tuple(&p, true).is_none());
        assert!(packet_tuple(&p[..10], true).is_none());
    }
    #[test]
    fn mapped_v6_and_udp() {
        let mut p = vec![0u8; 48];
        p[0] = 0x60;
        p[4..6].copy_from_slice(&8u16.to_be_bytes());
        p[6] = 17;
        p[18..24].copy_from_slice(&[0xff, 0xff, 10, 0, 0, 1]);
        p[34..40].copy_from_slice(&[0xff, 0xff, 1, 2, 3, 4]);
        p[40..48].copy_from_slice(&[0x12, 0x34, 1, 0xbb, 0, 8, 0, 0]);
        let flow = packet_tuple(&p, true).unwrap();
        assert_eq!(flow.local, "10.0.0.1".parse::<IpAddr>().unwrap());
        assert_eq!(flow.protocol, 17);
        p[6] = 44;
        assert!(packet_tuple(&p, true).is_none());
    }
    #[test]
    fn shared_deadlines_are_bounded_and_rejection_does_not_advance() {
        let now = Instant::now();
        let mut due = now;
        let zero = Duration::ZERO;
        let bound = Duration::from_millis(250);
        assert_eq!(
            reserve(&mut due, now, 100, 1000, zero, bound),
            Some(now + Duration::from_millis(100))
        );
        assert_eq!(
            reserve(&mut due, now, 100, 1000, zero, bound),
            Some(now + Duration::from_millis(200))
        );
        let before = due;
        assert!(reserve(&mut due, now, 100, 1000, zero, bound).is_none());
        assert_eq!(due, before);
        assert!(reserve(&mut due, now, 1, 0, zero, bound).is_none());
    }
}
