// SPDX-License-Identifier: GPL-3.0-or-later
//! Best-effort mDNS reverse lookups, restricted to discovered IPv4 neighbors.
use nettle_core::storage::DeviceObservation;
use std::{
    collections::HashMap,
    net::{Ipv4Addr, UdpSocket},
    os::fd::AsRawFd,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

fn reverse(ip: Ipv4Addr) -> String {
    let [a, b, c, d] = ip.octets();
    format!("{d}.{c}.{b}.{a}.in-addr.arpa")
}
pub(crate) fn read_name(data: &[u8], pos: &mut usize) -> Option<String> {
    let mut p = *pos;
    let mut jumped = false;
    let mut labels = Vec::new();
    for _ in 0..128 {
        let n = *data.get(p)?;
        if n & 0xc0 == 0xc0 {
            let next = ((usize::from(n & 0x3f)) << 8) | usize::from(*data.get(p + 1)?);
            if !jumped {
                *pos = p + 2;
                jumped = true;
            }
            p = next;
        } else {
            if n & 0xc0 != 0 || n > 63 {
                return None;
            }
            p += 1;
            if n == 0 {
                if !jumped {
                    *pos = p;
                }
                let name = labels.join(".");
                return (name.len() <= 253).then_some(name);
            }
            let end = p.checked_add(usize::from(n))?;
            let label = std::str::from_utf8(data.get(p..end)?).ok()?;
            if !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            {
                return None;
            }
            labels.push(label.to_ascii_lowercase());
            p = end;
        }
    }
    None
}
fn answer(data: &[u8], expected: &str) -> Option<String> {
    if data.len() < 12 || data[2] & 0x80 == 0 {
        return None;
    }
    let q = u16::from_be_bytes([data[4], data[5]]) as usize;
    let a = u16::from_be_bytes([data[6], data[7]]) as usize;
    let extra = u16::from_be_bytes([data[10], data[11]]) as usize;
    if q > 32 || a + extra > 64 {
        return None;
    }
    let mut p = 12;
    for _ in 0..q {
        read_name(data, &mut p)?;
        p = p.checked_add(4)?;
        if p > data.len() {
            return None;
        }
    }
    for _ in 0..a + extra {
        let owner = read_name(data, &mut p)?;
        let hdr = data.get(p..p + 10)?;
        let typ = u16::from_be_bytes([hdr[0], hdr[1]]);
        let len = u16::from_be_bytes([hdr[8], hdr[9]]) as usize;
        p += 10;
        let end = p.checked_add(len)?;
        if end > data.len() {
            return None;
        }
        if typ == 12 && owner == expected {
            let mut name_pos = p;
            let name = read_name(data, &mut name_pos)?;
            if name_pos <= end && name.ends_with(".local") {
                return Some(name);
            }
        }
        p = end;
    }
    None
}
pub fn enrich(local: Ipv4Addr, observations: &mut [DeviceObservation], cancel: &AtomicBool) {
    let Ok(sock) = UdpSocket::bind((local, 0)) else {
        return;
    };
    // Select the same adapter for multicast transmission. Fail closed if the kernel rejects it.
    let address = libc::in_addr {
        s_addr: u32::from_ne_bytes(local.octets()),
    };
    // SAFETY: `address` outlives the call and its exact size is passed.
    if unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::IPPROTO_IP,
            libc::IP_MULTICAST_IF,
            std::ptr::from_ref(&address).cast(),
            std::mem::size_of_val(&address) as libc::socklen_t,
        )
    } != 0
    {
        return;
    }
    let _ = sock.set_read_timeout(Some(Duration::from_millis(100)));
    let mut pending = HashMap::new();
    for o in observations
        .iter()
        .filter(|o| o.online && o.mac.is_some())
        .take(32)
    {
        if cancel.load(Ordering::Relaxed) {
            return;
        }
        let Ok(ip) = o.ip.parse::<Ipv4Addr>() else {
            continue;
        };
        if ip == local {
            continue;
        }
        let name = reverse(ip);
        let mut query = vec![0u8; 12];
        query[5] = 1;
        for label in name.split('.') {
            query.push(label.len() as u8);
            query.extend_from_slice(label.as_bytes());
        }
        query.extend_from_slice(&[0, 0, 12, 0x80, 1]);
        if sock
            .send_to(&query, (Ipv4Addr::new(224, 0, 0, 251), 5353))
            .is_ok()
        {
            pending.insert(ip, name);
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let end = Instant::now() + Duration::from_millis(1200);
    let mut buf = [0u8; 1500];
    while Instant::now() < end && !cancel.load(Ordering::Relaxed) && !pending.is_empty() {
        if let Ok((len, source)) = sock.recv_from(&mut buf) {
            let std::net::IpAddr::V4(ip) = source.ip() else {
                continue;
            };
            if source.port() != 5353 {
                continue;
            }
            if let Some(expected) = pending.get(&ip) {
                if let Some(name) = answer(&buf[..len], expected) {
                    for o in observations.iter_mut().filter(|o| o.ip == ip.to_string()) {
                        o.name = Some(name.clone());
                    }
                    pending.remove(&ip);
                }
            }
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_malformed_and_compression_loops() {
        assert!(read_name(&[0xc0, 0], &mut 0).is_none());
        assert!(answer(&[0; 12], "x").is_none());
        assert_eq!(
            reverse(Ipv4Addr::new(192, 168, 1, 2)),
            "2.1.168.192.in-addr.arpa"
        );
    }
}
