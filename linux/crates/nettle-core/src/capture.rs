// SPDX-License-Identifier: GPL-3.0-or-later

//! Network capture types shared by the batcher, storage, and alerts.
//!
//! On Linux these come from `nettled`, where `pid` is an app number rather than a process ID.

use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Direction {
    Download,
    Upload,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Protocol {
    Tcp,
    Udp,
}

impl Protocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Protocol::Tcp => "tcp",
            Protocol::Udp => "udp",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaptureEvent {
    pub pid: u32,
    pub direction: Direction,
    pub bytes: u64,
    pub proto: Protocol,
    pub local_addr: Option<IpAddr>,
    pub local_port: Option<u16>,
    pub remote_addr: Option<IpAddr>,
    pub remote_port: Option<u16>,
    /// UTC unix timestamp in seconds.
    pub timestamp: i64,
}
