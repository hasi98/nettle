// SPDX-License-Identifier: GPL-3.0-or-later

//! Programs that wait for connections, on this computer and inside its containers.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::MetadataExt;

use nettle_core::ports::lookup_port;
use serde_json::{json, Value};

use crate::capture::exe_of;
use crate::who::{path_of, Who};

// Socket states in /proc/net.
const LISTEN: u8 = 0x0A;
const UNCONNECTED: u8 = 0x07;
/// Processes to remember per socket. The first ones are the best candidates.
const MAX_HOLDERS: usize = 4;

#[derive(Debug, PartialEq)]
struct Socket {
    proto: &'static str,
    address: IpAddr,
    port: u16,
    remote_port: u16,
    state: u8,
    uid: u32,
    inode: u64,
}

/// The kernel prints each 32-bit part of an address as a number in the byte order of the CPU.
fn parse_address(hex: &str) -> Option<IpAddr> {
    let part = |i: usize| Some(u32::from_str_radix(hex.get(i * 8..i * 8 + 8)?, 16).ok()?.to_ne_bytes());
    match hex.len() {
        8 => Some(Ipv4Addr::from(part(0)?).into()),
        32 => {
            let mut bytes = [0u8; 16];
            for (i, chunk) in bytes.chunks_exact_mut(4).enumerate() {
                chunk.copy_from_slice(&part(i)?);
            }
            Some(IpAddr::V6(Ipv6Addr::from(bytes)).to_canonical())
        }
        _ => None,
    }
}

fn parse_line(line: &str, proto: &'static str) -> Option<Socket> {
    // sl local remote state queues timer retransmits uid timeout inode
    let mut fields = line.split_ascii_whitespace().skip(1);
    let (address, port) = fields.next()?.split_once(':')?;
    let (_, remote_port) = fields.next()?.split_once(':')?;
    Some(Socket {
        proto,
        address: parse_address(address)?,
        port: u16::from_str_radix(port, 16).ok()?,
        remote_port: u16::from_str_radix(remote_port, 16).ok()?,
        state: u8::from_str_radix(fields.next()?, 16).ok()?,
        uid: fields.nth(3)?.parse().ok()?,
        inode: fields.nth(1)?.parse().ok()?,
    })
}

/// Adds the waiting sockets in the network namespace of `pid`. False when the table is missing.
fn read_table(pid: u32, table: &str, proto: &'static str, found: &mut Vec<Socket>) -> bool {
    let Ok(file) = File::open(format!("/proc/{pid}/net/{table}")) else {
        return false;
    };
    for line in BufReader::new(file).lines().skip(1).map_while(Result::ok) {
        let Some(socket) = parse_line(&line, proto) else {
            continue;
        };
        if proto == "tcp" {
            // The kernel lists all waiting sockets first. A busy server has many others after them.
            if socket.state != LISTEN {
                break;
            }
        } else if socket.state != UNCONNECTED || socket.remote_port != 0 {
            continue;
        }
        if socket.port != 0 {
            found.push(socket);
        }
    }
    true
}

/// Waiting sockets of every network namespace that has a process.
fn read_sockets(pids: &[u32]) -> Vec<Socket> {
    let mut done = HashSet::new();
    let mut found = Vec::new();
    for pid in pids {
        let Ok(namespace) = std::fs::read_link(format!("/proc/{pid}/ns/net")) else {
            continue;
        };
        // When the process just ended, another one in the same namespace is used.
        if done.contains(&namespace) || !read_table(*pid, "tcp", "tcp", &mut found) {
            continue;
        }
        done.insert(namespace);
        // Missing when IPv6 is turned off.
        read_table(*pid, "tcp6", "tcp", &mut found);
        read_table(*pid, "udp", "udp", &mut found);
        read_table(*pid, "udp6", "udp", &mut found);
    }
    found
}

fn socket_inode(target: &str) -> Option<u64> {
    target.strip_prefix("socket:[")?.strip_suffix(']')?.parse().ok()
}

/// Which processes have each socket open, in the order of `pids`.
fn find_holders(pids: &[u32], sockets: &[Socket]) -> HashMap<u64, Vec<u32>> {
    let mut holders: HashMap<u64, Vec<u32>> = sockets.iter().map(|s| (s.inode, Vec::new())).collect();
    for pid in pids {
        let Ok(files) = std::fs::read_dir(format!("/proc/{pid}/fd")) else {
            continue;
        };
        for file in files.flatten() {
            let Ok(target) = std::fs::read_link(file.path()) else {
                continue;
            };
            let Some(list) = target.to_str().and_then(socket_inode).and_then(|inode| holders.get_mut(&inode)) else {
                continue;
            };
            if list.len() < MAX_HOLDERS && list.last() != Some(pid) {
                list.push(*pid);
            }
        }
    }
    holders
}

#[derive(Debug, Clone)]
struct Program {
    pid: u32,
    app: String,
    exe_path: String,
    user: String,
    service: String,
}

fn program(pid: u32, who: &mut Who) -> Option<Program> {
    let (exe_path, app) = exe_of(pid)?;
    let user = who.user(std::fs::metadata(format!("/proc/{pid}")).ok()?.uid());
    let service = path_of(pid).map_or_else(|| "system".into(), |path| who.service_at(&path));
    Some(Program { pid, app, exe_path, user, service })
}

/// One row for each address, port and program. Several processes of one program often share a port.
fn rows(found: Vec<(Socket, Program)>) -> Vec<Value> {
    let mut merged: BTreeMap<(u16, &'static str, String, String, IpAddr), Program> = BTreeMap::new();
    for (socket, program) in found {
        let key = (socket.port, socket.proto, program.exe_path.clone(), program.service.clone(), socket.address);
        let first = merged.entry(key).or_insert_with(|| program.clone());
        // The lowest number is usually the main process.
        if program.pid < first.pid {
            *first = program;
        }
    }
    let (any4, any6) = (IpAddr::V4(Ipv4Addr::UNSPECIFIED), IpAddr::V6(Ipv6Addr::UNSPECIFIED));
    let other_any = |(port, proto, path, service, address): &(u16, &'static str, String, String, IpAddr)| {
        let other = if *address == any4 { any6 } else { any4 };
        address.is_unspecified() && merged.contains_key(&(*port, *proto, path.clone(), service.clone(), other))
    };
    merged
        .iter()
        .filter_map(|(key, program)| {
            let (port, proto, _, _, address) = key;
            let both = other_any(key);
            if both && *address == any6 {
                return None;
            }
            let reach = if address.is_unspecified() {
                "all"
            } else if address.is_loopback() {
                "local"
            } else {
                "address"
            };
            Some(json!({
                "proto": proto, "address": if both { "*".to_string() } else { address.to_string() },
                "port": port, "reach": reach, "app": program.app, "exe_path": program.exe_path,
                "pid": program.pid, "user": program.user, "service": program.service,
                "service_name": lookup_port(proto, *port).service,
            }))
        })
        .collect()
}

/// The `ports` answer.
pub fn list(who: &mut Who) -> Result<Value, String> {
    let processes = std::fs::read_dir("/proc").map_err(|e| format!("Cannot read /proc: {e}"))?;
    let mut pids: Vec<u32> = processes.flatten().filter_map(|e| e.file_name().to_str()?.parse().ok()).collect();
    // systemd opens ports for services and keeps them open too, so it comes last.
    pids.sort_unstable_by_key(|pid| (*pid == 1, *pid));

    let sockets = read_sockets(&pids);
    let holders = find_holders(&pids, &sockets);
    // Without a process it belongs to the kernel, for example WireGuard, or its process just ended.
    // Only the first kind is still there when looking again.
    let remaining: HashSet<u64> = if holders.values().any(Vec::is_empty) {
        read_sockets(&pids).into_iter().map(|s| s.inode).collect()
    } else {
        HashSet::new()
    };

    let mut programs: HashMap<u32, Option<Program>> = HashMap::new();
    let mut found = Vec::new();
    for socket in sockets {
        let pids = holders.get(&socket.inode).map_or(&[][..], Vec::as_slice);
        let mut best: Option<Program> = None;
        for pid in pids {
            let Some(next) = programs.entry(*pid).or_insert_with(|| program(*pid, who)) else {
                continue;
            };
            // Each user has a systemd of their own that opens ports for services.
            let is_manager = next.app == "systemd";
            if best.is_none() || !is_manager {
                best = Some(next.clone());
            }
            if !is_manager {
                break;
            }
        }
        if pids.is_empty() && remaining.contains(&socket.inode) {
            best = Some(Program {
                pid: 0,
                app: "kernel".into(),
                exe_path: "kernel".into(),
                user: who.user(socket.uid),
                service: "system".into(),
            });
        }
        found.extend(best.map(|program| (socket, program)));
    }
    Ok(json!({ "ports": rows(found) }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(target_endian = "little")]
    fn reads_kernel_tables() {
        let line = "   0: 0100007F:0035 00000000:0000 0A 00000000:00000000 00:00000000 00000000   101        0 23456 1 0 100";
        let expected = Socket {
            proto: "tcp",
            address: IpAddr::V4(Ipv4Addr::LOCALHOST),
            port: 53,
            remote_port: 0,
            state: LISTEN,
            uid: 101,
            inode: 23456,
        };
        assert_eq!(parse_line(line, "tcp"), Some(expected));
        let address = |hex: &str| parse_address(hex).map(|a| a.to_string());
        assert_eq!(address("B80D0120000000000000000001000000").as_deref(), Some("2001:db8::1"));
        assert_eq!(address("0000000000000000FFFF00000100007F").as_deref(), Some("127.0.0.1"));
        for broken in ["", "0100", "xx00007F", "\u{e9}\u{e9}\u{e9}\u{e9}"] {
            assert_eq!(address(broken), None);
        }
        assert_eq!(parse_line("  sl  local_address rem_address   st", "tcp"), None);
        assert_eq!(socket_inode("socket:[42]"), Some(42));
        assert_eq!(socket_inode("pipe:[42]"), None);
    }

    #[test]
    fn joins_rows_of_one_program() {
        let entry = |address: &str, port: u16, path: &str, service: &str, pid: u32| {
            let socket = Socket {
                proto: "tcp",
                address: address.parse().unwrap(),
                port,
                remote_port: 0,
                state: LISTEN,
                uid: 0,
                inode: 1,
            };
            let (app, exe_path) = (path.to_string(), path.to_string());
            (socket, Program { pid, app, exe_path, user: "root".into(), service: service.into() })
        };
        let rows = rows(vec![
            entry("::", 80, "nginx", "nginx.service", 9),
            entry("0.0.0.0", 80, "nginx", "nginx.service", 9),
            entry("0.0.0.0", 80, "nginx", "nginx.service", 8),
            entry("0.0.0.0", 80, "nginx", "container web", 10),
            entry("::", 22, "sshd", "ssh.service", 3),
            entry("127.0.0.1", 22, "sshd", "ssh.service", 3),
            entry("10.0.0.1", 53, "dnsmasq", "dnsmasq.service", 4),
        ]);
        let short: Vec<String> = rows
            .iter()
            .map(|r| format!("{} {} {} {} {}", r["port"], r["address"], r["reach"], r["service"], r["pid"]).replace('"', ""))
            .collect();
        assert_eq!(
            short,
            [
                "22 127.0.0.1 local ssh.service 3",
                "22 :: all ssh.service 3",
                "53 10.0.0.1 address dnsmasq.service 4",
                "80 0.0.0.0 all container web 10",
                "80 * all nginx.service 8",
            ]
        );
    }

    #[test]
    fn finds_the_ports_of_this_test() {
        let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let answer = list(&mut Who::default()).unwrap();
        for (proto, address) in [("tcp", tcp.local_addr().unwrap()), ("udp", udp.local_addr().unwrap())] {
            let rows = answer["ports"].as_array().unwrap();
            let row = rows.iter().find(|r| r["proto"] == proto && r["port"] == address.port()).unwrap();
            assert_eq!((&row["pid"], &row["reach"]), (&json!(std::process::id()), &json!("local")));
        }
    }
}
