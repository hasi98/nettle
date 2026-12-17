// SPDX-License-Identifier: GPL-3.0-or-later
//! Snapshot established TCP ownership. Entries can become stale immediately.
#![cfg(windows)]
use crate::speed_primitives::FlowTuple;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[link(name = "iphlpapi")]
extern "system" {
    fn GetExtendedTcpTable(
        table: *mut std::ffi::c_void,
        size: *mut u32,
        order: i32,
        family: u32,
        class: u32,
        reserved: u32,
    ) -> u32;
}

fn decode_row(row: &[u8], ipv6: bool) -> Option<(u32, FlowTuple)> {
    let word = |offset: usize| -> Option<[u8; 4]> { row.get(offset..offset + 4)?.try_into().ok() };
    let (state, pid, local, lp, remote, rp) = if ipv6 {
        if row.len() < 56 {
            return None;
        }
        let local = Ipv6Addr::from(<[u8; 16]>::try_from(&row[0..16]).ok()?);
        let remote = Ipv6Addr::from(<[u8; 16]>::try_from(&row[24..40]).ok()?);
        (
            u32::from_le_bytes(word(48)?),
            u32::from_le_bytes(word(52)?),
            local
                .to_ipv4_mapped()
                .map(IpAddr::V4)
                .unwrap_or(IpAddr::V6(local)),
            u16::from_be_bytes([row[20], row[21]]),
            remote
                .to_ipv4_mapped()
                .map(IpAddr::V4)
                .unwrap_or(IpAddr::V6(remote)),
            u16::from_be_bytes([row[44], row[45]]),
        )
    } else {
        if row.len() < 24 {
            return None;
        }
        (
            u32::from_le_bytes(word(0)?),
            u32::from_le_bytes(word(20)?),
            IpAddr::V4(Ipv4Addr::from(word(4)?)),
            u16::from_be_bytes([row[8], row[9]]),
            IpAddr::V4(Ipv4Addr::from(word(12)?)),
            u16::from_be_bytes([row[16], row[17]]),
        )
    };
    // MIB_TCP_STATE_ESTAB only. Loopback packet direction is ambiguous.
    if state != 5
        || pid == 0
        || lp == 0
        || rp == 0
        || local.is_loopback()
        || remote.is_loopback()
        || local.is_unspecified()
        || remote.is_unspecified()
        || matches!(local, IpAddr::V6(ip) if ip.is_unicast_link_local())
        || matches!(remote, IpAddr::V6(ip) if ip.is_unicast_link_local())
    {
        return None;
    }
    Some((
        pid,
        FlowTuple {
            protocol: 6,
            local,
            local_port: lp,
            remote,
            remote_port: rp,
        },
    ))
}

fn snapshot_family(ipv6: bool) -> std::io::Result<Vec<(u32, FlowTuple)>> {
    const INSUFFICIENT_BUFFER: u32 = 122;
    const OWNER_PID_ALL: u32 = 5;
    let family = if ipv6 { 23 } else { 2 };
    let mut size = 0u32;
    let rc = unsafe {
        GetExtendedTcpTable(std::ptr::null_mut(), &mut size, 0, family, OWNER_PID_ALL, 0)
    };
    if rc != INSUFFICIENT_BUFFER && rc != 0 {
        return Err(std::io::Error::from_raw_os_error(rc as i32));
    }
    // Word-aligned buffer and bounded retries for a table changing during the call.
    for _ in 0..4 {
        if !(4..=64 * 1024 * 1024).contains(&size) {
            return Err(std::io::Error::other("Invalid TCP table size"));
        }
        let mut words = vec![0u32; (size as usize).div_ceil(4)];
        let rc = unsafe {
            GetExtendedTcpTable(
                words.as_mut_ptr().cast(),
                &mut size,
                0,
                family,
                OWNER_PID_ALL,
                0,
            )
        };
        if rc == INSUFFICIENT_BUFFER {
            continue;
        }
        if rc != 0 {
            return Err(std::io::Error::from_raw_os_error(rc as i32));
        }
        let count = words[0] as usize;
        let stride = if ipv6 { 56 } else { 24 };
        let bytes =
            unsafe { std::slice::from_raw_parts(words.as_ptr().cast::<u8>(), words.len() * 4) };
        if count > (bytes.len() - 4) / stride {
            return Err(std::io::Error::other("Truncated TCP table"));
        }
        return Ok(bytes[4..4 + count * stride]
            .chunks_exact(stride)
            .filter_map(|r| decode_row(r, ipv6))
            .collect());
    }
    Err(std::io::Error::other("TCP table changed repeatedly"))
}

/// Best effort per family. Failed families are logged and left unshaped.
pub fn existing_tcp_flows() -> Vec<(u32, FlowTuple)> {
    [false, true]
        .into_iter()
        .flat_map(|v6| match snapshot_family(v6) {
            Ok(rows) => rows,
            Err(error) => {
                tracing::warn!(%error, ipv6 = v6, "Could not snapshot existing TCP flows");
                Vec::new()
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ipv4_established_owner_and_ports() {
        let mut row = [0u8; 24];
        row[0..4].copy_from_slice(&5u32.to_le_bytes());
        row[4..8].copy_from_slice(&[10, 0, 0, 1]);
        row[8..10].copy_from_slice(&1234u16.to_be_bytes());
        row[12..16].copy_from_slice(&[1, 2, 3, 4]);
        row[16..18].copy_from_slice(&443u16.to_be_bytes());
        row[20..24].copy_from_slice(&123u32.to_le_bytes());
        let (pid, flow) = decode_row(&row, false).unwrap();
        assert_eq!((pid, flow.local_port, flow.remote_port), (123, 1234, 443));
        assert_eq!(flow.local, "10.0.0.1".parse::<IpAddr>().unwrap());
        row[0] = 2;
        assert!(decode_row(&row, false).is_none());
        row[0] = 5;
        row[4] = 127;
        assert!(decode_row(&row, false).is_none());
    }
    #[test]
    fn ipv6_established() {
        let mut row = [0u8; 56];
        row[0..16].copy_from_slice(&"2001:db8::1".parse::<Ipv6Addr>().unwrap().octets());
        row[24..40].copy_from_slice(&"2001:db8::2".parse::<Ipv6Addr>().unwrap().octets());
        row[20..22].copy_from_slice(&1234u16.to_be_bytes());
        row[44..46].copy_from_slice(&443u16.to_be_bytes());
        row[48..52].copy_from_slice(&5u32.to_le_bytes());
        row[52..56].copy_from_slice(&42u32.to_le_bytes());
        let (pid, flow) = decode_row(&row, true).unwrap();
        assert_eq!((pid, flow.local_port, flow.remote_port), (42, 1234, 443));
        assert_eq!(flow.remote, "2001:db8::2".parse::<IpAddr>().unwrap());
    }
}
