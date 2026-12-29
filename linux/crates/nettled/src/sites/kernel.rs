// SPDX-License-Identifier: GPL-3.0-or-later

//! The kernel's side of the DNS forwarder: the maps of bpf/nettled.bpf.c, and questions in the name of
//! a program.

use std::io::{self, ErrorKind};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::time::{Duration, Instant};

use libbpf_rs::{MapCore, MapFlags, MapHandle};

use super::forwarder::{Kernel, Ports};
use crate::enforce::{network_of, APP_LEN, OWNER_LEN};
use crate::shield::mapped;

// All of these are in bpf/nettled.bpf.c.
const DNS_PORT: u16 = 53;
const PORT_IPV6: u32 = 0x10000;
const PORT_TCP: u32 = 0x20000;
const OUTGOING: u32 = 1;
const FORWARDER_LEN: usize = 16;
const LISTENER_LEN: usize = 4;
const CONNECT_TIME: Duration = Duration::from_secs(5);

pub struct SiteMaps {
    pub forwarder: MapHandle,
    pub listeners: MapHandle,
    pub origins: MapHandle,
    pub askers: MapHandle,
    pub owners: MapHandle,
}

/// The key of `origins` and `askers`.
fn port_key(port: u16, is_ipv4: bool, tcp: bool) -> [u8; 4] {
    let kind = if is_ipv4 { 0 } else { PORT_IPV6 } | if tcp { PORT_TCP } else { 0 };
    (kind | u32::from(port)).to_ne_bytes()
}

fn listener(ports: Ports) -> [u8; LISTENER_LEN] {
    let mut raw = [0; LISTENER_LEN];
    raw[..2].copy_from_slice(&ports.udp.to_ne_bytes());
    raw[2..].copy_from_slice(&ports.tcp.to_ne_bytes());
    raw
}

fn forwarder(beat: u64) -> [u8; FORWARDER_LEN] {
    let me = std::process::id();
    let mut raw = [0; FORWARDER_LEN];
    raw[..8].copy_from_slice(&beat.to_ne_bytes());
    raw[8..12].copy_from_slice(&network_of(me).to_ne_bytes());
    raw[12..].copy_from_slice(&me.to_ne_bytes());
    raw
}

/// As `bpf_ktime_get_ns`.
fn nanoseconds() -> u64 {
    let mut time = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: `time` is a valid place for the answer.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut time) };
    time.tv_sec as u64 * 1_000_000_000 + time.tv_nsec as u64
}

fn refused(e: libbpf_rs::Error) -> String {
    format!("The kernel did not accept the change: {e}")
}

fn last_error<T>() -> io::Result<T> {
    Err(io::Error::last_os_error())
}

impl SiteMaps {
    /// What the socket does counts for the program that asked, and the rules for it apply.
    fn name(&self, socket: &impl AsRawFd, asker: SocketAddr, tcp: bool) -> io::Result<()> {
        let key = port_key(asker.port(), asker.is_ipv4(), tcp);
        let found = self.askers.lookup(&key, MapFlags::ANY).ok().flatten();
        let mut owner = found.filter(|o| o.len() == OWNER_LEN).ok_or(ErrorKind::NotFound)?;
        owner[APP_LEN..APP_LEN + 4].copy_from_slice(&OUTGOING.to_ne_bytes());
        self.owners.update(&socket.as_raw_fd().to_ne_bytes(), &owner, MapFlags::ANY).map_err(io::Error::other)
    }
}

impl Kernel for SiteMaps {
    fn add_origin(&self, server: IpAddr, ports: Ports) -> Result<(), String> {
        for (port, tcp) in [(ports.udp, false), (ports.tcp, true)] {
            let key = port_key(port, server.is_ipv4(), tcp);
            self.origins.update(&key, &mapped(server), MapFlags::ANY).map_err(refused)?;
        }
        Ok(())
    }

    fn remove_origin(&self, server: IpAddr, ports: Ports) {
        for (port, tcp) in [(ports.udp, false), (ports.tcp, true)] {
            let _ = self.origins.delete(&port_key(port, server.is_ipv4(), tcp));
        }
    }

    fn lead(&self, server: IpAddr, ports: Option<Ports>) -> Result<(), String> {
        match ports {
            Some(ports) => self.listeners.update(&mapped(server), &listener(ports), MapFlags::ANY),
            None => self.listeners.delete(&mapped(server)),
        }
        .map_err(refused)
    }

    fn beat(&self, alive: bool) -> Result<(), String> {
        let beat = if alive { nanoseconds() } else { 0 };
        self.forwarder.update(&0u32.to_ne_bytes(), &forwarder(beat), MapFlags::ANY).map_err(refused)
    }

    fn udp(&self, server: IpAddr, asker: SocketAddr) -> io::Result<UdpSocket> {
        let any: IpAddr = if server.is_ipv4() { Ipv4Addr::UNSPECIFIED.into() } else { Ipv6Addr::UNSPECIFIED.into() };
        let socket = UdpSocket::bind((any, 0))?;
        self.name(&socket, asker, false)?;
        socket.connect((server, DNS_PORT))?;
        Ok(socket)
    }

    /// `TcpStream::connect` would connect before the socket has its name.
    fn tcp(&self, server: IpAddr, asker: SocketAddr) -> io::Result<TcpStream> {
        let family = if server.is_ipv4() { libc::AF_INET } else { libc::AF_INET6 };
        // SAFETY: a plain system call. The new descriptor belongs to nobody else.
        let socket = unsafe {
            let fd = libc::socket(family, libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK, 0);
            if fd < 0 {
                return last_error();
            }
            OwnedFd::from_raw_fd(fd)
        };
        self.name(&socket, asker, true)?;
        // SAFETY: all-zero addresses are valid, and each call gets the size of the one it uses.
        let result = unsafe {
            match server {
                IpAddr::V4(ip) => {
                    let mut to: libc::sockaddr_in = std::mem::zeroed();
                    to.sin_family = family as libc::sa_family_t;
                    to.sin_port = DNS_PORT.to_be();
                    to.sin_addr.s_addr = u32::from_ne_bytes(ip.octets());
                    let len = size_of_val(&to) as libc::socklen_t;
                    libc::connect(socket.as_raw_fd(), (&raw const to).cast(), len)
                }
                IpAddr::V6(ip) => {
                    let mut to: libc::sockaddr_in6 = std::mem::zeroed();
                    to.sin6_family = family as libc::sa_family_t;
                    to.sin6_port = DNS_PORT.to_be();
                    to.sin6_addr.s6_addr = ip.octets();
                    let len = size_of_val(&to) as libc::socklen_t;
                    libc::connect(socket.as_raw_fd(), (&raw const to).cast(), len)
                }
            }
        };
        let error = io::Error::last_os_error();
        if result != 0 && error.raw_os_error() != Some(libc::EINPROGRESS) {
            return Err(error);
        }
        let stream = TcpStream::from(socket);
        wait_connected(&stream)?;
        stream.set_nonblocking(false)?;
        Ok(stream)
    }
}

fn wait_connected(stream: &TcpStream) -> io::Result<()> {
    let end = Instant::now() + CONNECT_TIME;
    loop {
        let left = end.saturating_duration_since(Instant::now()).as_millis() as i32;
        let mut wait = libc::pollfd { fd: stream.as_raw_fd(), events: libc::POLLOUT, revents: 0 };
        // SAFETY: `wait` is one valid entry.
        match unsafe { libc::poll(&mut wait, 1, left) } {
            0 => return Err(ErrorKind::TimedOut.into()),
            1.. => return stream.take_error()?.map_or(Ok(()), Err),
            _ => {
                let error = io::Error::last_os_error();
                if error.kind() != ErrorKind::Interrupted {
                    return Err(error);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_the_kernel_programs_read_has_their_layout() {
        let source = include_str!("../../bpf/nettled.bpf.c");
        for line in [
            format!("_Static_assert(sizeof(struct forwarder) == {FORWARDER_LEN}, "),
            format!("_Static_assert(sizeof(struct listener) == {LISTENER_LEN}, "),
            "struct forwarder { __u64 beat; __u32 netns, pid; };".into(),
            "struct listener { __u16 udp, tcp; };".into(),
            format!("#define DNS_PORT {DNS_PORT}\n"),
            format!("#define PORT_IPV6 {PORT_IPV6:#x}\n"),
            format!("#define PORT_TCP {PORT_TCP:#x}\n"),
            format!("#define OUTGOING {OUTGOING}\n"),
        ] {
            assert!(source.replace("\r\n", "\n").contains(&line), "{line}");
        }
        assert_eq!(port_key(53, false, true), 0x30035u32.to_ne_bytes());
        assert_eq!(listener(Ports { udp: 1, tcp: 2 }), [1u16.to_ne_bytes(), 2u16.to_ne_bytes()].concat()[..]);
        let raw = forwarder(7);
        assert_eq!((&raw[..8], &raw[12..]), (&7u64.to_ne_bytes()[..], &std::process::id().to_ne_bytes()[..]));
    }
}
