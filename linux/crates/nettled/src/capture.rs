// SPDX-License-Identifier: GPL-3.0-or-later

//! Reads per-app traffic and DNS answers from the eBPF programs in `bpf/nettled.bpf.c`.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use libbpf_rs::{Link, MapCore, MapFlags, MapHandle, ObjectBuilder, RingBufferBuilder};
use nettle_core::app_id::{ProcInspector, ProcessInspector, ProcessProbe};
use nettle_core::capture::{CaptureEvent, Direction, Protocol};
use nettle_core::dns::DnsAnswerEvent;

use crate::dns_packet;
use crate::enforce::{key_of, network_of, AppKey, Enforcer, KernelMaps, APP_LEN, OWNER_LEN};
use crate::protection::Refused;
use crate::shield::{Refusal, Shield, ShieldMaps, VPN_GUARD};
use crate::sites::{SiteMaps, Sites};

const PROGRAM: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/nettled.bpf.o"));
const DRAIN_INTERVAL: Duration = Duration::from_secs(1);
/// Kernel programs that Nettle works without, and what is missing then.
const OPTIONAL: [(&str, &str); 2] = [
    ("on_accept", "This kernel cannot tell which program accepts a connection, so services started by systemd sockets are shown as systemd"),
    ("on_mptcp", "This kernel cannot show Multipath TCP connections"),
];

/// These exist twice in nettled.bpf.c, as `on_...` and without the DNS forwarder as `plain_...`.
const WITH_FORWARDER: [&str; 6] = ["connect4", "connect6", "sendmsg4", "sendmsg6", "ingress", "egress"];
/// Only for the DNS forwarder.
const RECEIVING: [&str; 2] = ["on_recvmsg4", "on_recvmsg6"];
const NO_SITES: &str = "This kernel does not let Nettle look at DNS questions, so websites cannot be blocked.";

/// Whether a program is part of this version of the kernel programs. All others always are.
fn is_part(program: &str, sites: bool) -> bool {
    if RECEIVING.contains(&program) {
        return sites;
    }
    match program.split_once('_') {
        Some(("on", hook)) if WITH_FORWARDER.contains(&hook) => sites,
        Some(("plain", _)) => !sites,
        _ => true,
    }
}

pub enum Message {
    /// Traffic during the `seconds` before `now`, sent every second even when empty. `lost` counts
    /// packets that did not fit in the kernel table since the service started.
    Traffic { flows: Vec<Flow>, now: i64, seconds: f64, lost: u64 },
    Dns(DnsAnswerEvent),
    Refused(Refused),
}

/// Traffic of one process with one other computer since the last reading.
#[derive(Debug, Clone)]
pub struct Flow {
    /// Index in `Apps`.
    pub app: u32,
    pub pid: u32,
    pub uid: u32,
    pub cgroup: u64,
    pub address: IpAddr,
    /// The other computer's port, or this computer's when `incoming`.
    pub port: u16,
    pub incoming: bool,
    pub proto: Protocol,
    pub down: u64,
    pub up: u64,
}

impl Flow {
    /// In the form that history and totals are kept in.
    pub fn events(&self, now: i64) -> impl Iterator<Item = CaptureEvent> + '_ {
        [(Direction::Download, self.down), (Direction::Upload, self.up)]
            .into_iter()
            .filter(|(_, bytes)| *bytes > 0)
            .map(move |(direction, bytes)| CaptureEvent {
                pid: self.app,
                direction,
                bytes,
                proto: self.proto,
                local_addr: None,
                local_port: self.incoming.then_some(self.port),
                remote_addr: Some(self.address),
                remote_port: (!self.incoming).then_some(self.port),
                timestamp: now,
            })
    }
}

/// Maps kernel identities to programs. The index doubles as the `pid` in capture events, because
/// a process can exit before its traffic is read.
#[derive(Default)]
struct AppTable {
    ids: HashMap<AppKey, u32>,
    apps: Vec<(String, String)>,
}

impl AppTable {
    fn set(&mut self, key: AppKey, path: String, name: String) {
        let known = self.ids.get(&key).map(|id| &self.apps[*id as usize]);
        if known.is_some_and(|(known_path, _)| *known_path == path) {
            return;
        }
        self.ids.insert(key, self.apps.len() as u32);
        self.apps.push((path, name));
    }

    fn id(&mut self, key: AppKey) -> u32 {
        if let Some(id) = self.ids.get(&key) {
            return *id;
        }
        self.set(key, "unknown:exited".into(), "unknown (exited)".into());
        self.ids[&key]
    }
}

#[derive(Clone, Default)]
pub struct Apps(Arc<Mutex<AppTable>>);

impl Apps {
    /// Path and name.
    pub fn get(&self, id: u32) -> (String, String) {
        let known = self.0.lock().unwrap().apps.get(id as usize).cloned();
        known.unwrap_or_else(|| ("unknown:exited".into(), "unknown (exited)".into()))
    }
}

impl ProcessInspector for Apps {
    fn probe(&self, id: u32) -> ProcessProbe {
        match self.0.lock().unwrap().apps.get(id as usize) {
            Some((path, name)) => ProcessProbe::Alive {
                exe_path: path.clone(),
                name: name.clone(),
                start_time: Some(0),
            },
            None => ProcessProbe::ExitedOrMissing,
        }
    }

    // Entries never change once assigned.
    fn same_process(&self, _id: u32, _created: u64) -> bool {
        true
    }
}

pub(crate) fn exe_of(pid: u32) -> Option<(String, String)> {
    match ProcInspector.probe(pid) {
        ProcessProbe::Alive { exe_path, name, .. } if exe_path.starts_with('/') => Some((exe_path, name)),
        _ => None,
    }
}

fn number(bytes: &[u8]) -> u32 {
    u32::from_ne_bytes(bytes.try_into().expect("four bytes"))
}

/// A program that ended before anybody looked is often an ordinary command.
fn find_command(comm: &str, key: AppKey) -> Option<(String, String)> {
    const FOLDERS: [&str; 4] = ["/usr/bin", "/usr/local/bin", "/usr/sbin", "/usr/local/sbin"];
    if comm.is_empty() || comm.contains('/') {
        return None;
    }
    let path = FOLDERS.iter().map(|folder| Path::new(folder).join(comm)).find(|path| key_of(path) == Some(key))?;
    let path = std::fs::canonicalize(path).ok()?.to_str()?.to_string();
    let name = nettle_core::app_id::app_name(&path);
    Some((path, name))
}

/// A program opened its first socket. Look up its path right away, while it is still running.
fn on_app_event(data: &[u8], apps: &Apps, enforcer: &Enforcer, shield: &Shield, seen: &MapHandle) {
    let (Some(key), Some(pid), Some(comm)) = (data.get(..16), data.get(16..20), data.get(20..36)) else {
        return;
    };
    let key: AppKey = key.try_into().expect("checked length");
    let pid = number(pid);
    let inode = u64::from_ne_bytes(key[..8].try_into().expect("eight bytes"));
    // The process may have exited or started another program in the meantime.
    // Container filesystems report other inode numbers, so an unchanged name is accepted as well.
    let end = comm.iter().position(|b| *b == 0).unwrap_or(comm.len());
    let comm = String::from_utf8_lossy(&comm[..end]).to_string();
    let same_program = std::fs::metadata(format!("/proc/{pid}/exe")).is_ok_and(|m| m.ino() == inode)
        || std::fs::read_to_string(format!("/proc/{pid}/comm")).is_ok_and(|c| c.trim_end() == comm);
    let found = exe_of(pid).filter(|_| same_program).or_else(|| find_command(&comm, key));
    let mut table = apps.0.lock().unwrap();
    match found {
        Some((path, name)) => {
            enforcer.announce(&path, key);
            shield.announce(&path, key);
            table.set(key, path, name);
        }
        None => {
            // A path found during an earlier run is better than none.
            if !table.ids.contains_key(&key) {
                table.set(key, format!("unknown:{comm}"), format!("{comm} (exited)"));
            }
            // Ask to be told again the next time it runs.
            let _ = seen.delete(&key);
        }
    }
}

/// Adds what is known about the program. Nobody has to hear about what the VPN guard stops.
fn on_refusal(refusal: Refusal, apps: &Apps, out: &Sender<Message>) {
    if refusal.why == VPN_GUARD {
        return;
    }
    let table = apps.0.lock().unwrap();
    let Some((path, name)) = table.ids.get(&refusal.app).map(|id| table.apps[*id as usize].clone()) else {
        return;
    };
    let Refusal { address, port, protocol, why, .. } = refusal;
    let _ = out.send(Message::Refused(Refused { path, name, address, port, protocol, why }));
}

/// Runs `getsockopt` for an integer option.
fn socket_option(socket: &OwnedFd, option: i32) -> Option<i32> {
    let (mut value, mut len) = (0i32, size_of::<i32>() as libc::socklen_t);
    // SAFETY: both pointers refer to live variables of the size given in `len`.
    let result = unsafe {
        libc::getsockopt(socket.as_raw_fd(), libc::SOL_SOCKET, option, (&raw mut value).cast(), &mut len)
    };
    (result == 0).then_some(value)
}

/// Local port, or `None` for anything but an IPv4 or IPv6 socket.
fn local_port(socket: &OwnedFd) -> Option<u16> {
    // SAFETY: an all-zero sockaddr_in6 is valid, and `len` is its size. The port is at the same
    // place in IPv4 and IPv6 addresses.
    unsafe {
        let mut address: libc::sockaddr_in6 = std::mem::zeroed();
        let mut len = size_of::<libc::sockaddr_in6>() as libc::socklen_t;
        let result = libc::getsockname(socket.as_raw_fd(), (&raw mut address).cast(), &mut len);
        let internet = matches!(i32::from(address.sin6_family), libc::AF_INET | libc::AF_INET6);
        (result == 0 && internet).then(|| u16::from_be(address.sin6_port))
    }
}

/// The socket talks to one other computer.
fn connected(socket: &OwnedFd) -> bool {
    // SAFETY: as in `local_port`.
    unsafe {
        let mut address: libc::sockaddr_in6 = std::mem::zeroed();
        let mut len = size_of::<libc::sockaddr_in6>() as libc::socklen_t;
        libc::getpeername(socket.as_raw_fd(), (&raw mut address).cast(), &mut len) == 0
    }
}

/// Copies every internet socket of `pid` into this process, skipping ones already in `done`.
fn copy_sockets(pid: u32, done: &mut HashSet<PathBuf>) -> Vec<OwnedFd> {
    let Ok(fds) = std::fs::read_dir(format!("/proc/{pid}/fd")) else {
        return Vec::new();
    };
    let sockets: Vec<i32> = fds
        .flatten()
        .filter(|fd| {
            std::fs::read_link(fd.path())
                .is_ok_and(|target| target.to_string_lossy().starts_with("socket:") && done.insert(target))
        })
        .filter_map(|fd| fd.file_name().to_str()?.parse().ok())
        .collect();
    if sockets.is_empty() {
        return Vec::new();
    }
    let own = |fd: libc::c_long| {
        // SAFETY: the kernel just created this descriptor for us, and nothing else owns it.
        (fd >= 0).then(|| unsafe { OwnedFd::from_raw_fd(fd as i32) })
    };
    // SAFETY: plain system calls with integer arguments.
    let Some(process) = own(unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) }) else {
        return Vec::new();
    };
    sockets
        .into_iter()
        // SAFETY: as above.
        .filter_map(|fd| own(unsafe { libc::syscall(libc::SYS_pidfd_getfd, process.as_raw_fd(), fd, 0) }))
        .filter(|socket| local_port(socket).is_some())
        .collect()
}

/// Tags sockets that were open before Nettle started, so long-lived connections are counted and
/// controlled too.
fn tag_existing_sockets(owners: &MapHandle, apps: &Apps, enforcer: &Enforcer, shield: &Shield) -> usize {
    const OUTGOING: u32 = 1;
    const INCOMING: u32 = 2;
    let mut done = HashSet::new();
    let mut found = Vec::new();
    let Ok(processes) = std::fs::read_dir("/proc") else {
        return 0;
    };
    let mut pids: Vec<u32> = processes.flatten().filter_map(|e| e.file_name().to_str()?.parse().ok()).collect();
    // systemd keeps a copy of the sockets it opened for services. Those belong to the service.
    pids.sort_by_key(|pid| *pid == 1);
    for pid in pids {
        let sockets = copy_sockets(pid, &mut done);
        if sockets.is_empty() {
            continue;
        }
        let (Some((path, name)), Some(key)) = (exe_of(pid), key_of(Path::new(&format!("/proc/{pid}/exe")))) else {
            continue;
        };
        enforcer.announce(&path, key);
        shield.announce(&path, key);
        apps.0.lock().unwrap().set(key, path, name);
        let uid = std::fs::metadata(format!("/proc/{pid}")).map_or(0, |m| m.uid());
        let cgroup = crate::who::cgroup_of(pid).map_or(0, |(id, _)| id);
        let network = network_of(pid);
        found.extend(sockets.into_iter().map(|socket| ((key, uid, cgroup, pid, network), socket)));
    }

    // A connection on a port that something listens on was accepted, not opened.
    let listening = |s: &OwnedFd| socket_option(s, libc::SO_ACCEPTCONN) == Some(1);
    let ports: HashSet<u16> = found.iter().filter(|(_, s)| listening(s)).filter_map(|(_, s)| local_port(s)).collect();
    let mut tagged = 0;
    for ((key, uid, cgroup, pid, network), socket) in &found {
        let tcp = socket_option(socket, libc::SO_TYPE) == Some(libc::SOCK_STREAM);
        let undecided = if tcp { listening(socket) || local_port(socket) == Some(0) } else { !connected(socket) };
        let opened = if undecided {
            // The kernel program works it out.
            0
        } else if !tcp {
            OUTGOING
        } else if local_port(socket).is_some_and(|p| ports.contains(&p)) {
            INCOMING
        } else {
            OUTGOING
        };
        // `struct owner` in bpf/nettled.bpf.c.
        let mut value = [0u8; OWNER_LEN];
        value[..APP_LEN].copy_from_slice(key);
        value[APP_LEN..20].copy_from_slice(&u32::to_ne_bytes(opened));
        value[20..24].copy_from_slice(&uid.to_ne_bytes());
        value[24..32].copy_from_slice(&cgroup.to_ne_bytes());
        value[32..36].copy_from_slice(&pid.to_ne_bytes());
        value[36..].copy_from_slice(&network.to_ne_bytes());
        // Sockets tagged by the kernel since attaching keep their tag.
        let fd = socket.as_raw_fd().to_ne_bytes();
        tagged += usize::from(owners.update(&fd, &value, MapFlags::NO_EXIST).is_ok());
    }
    tagged
}

fn drain(
    flows: &MapHandle,
    apps: &Apps,
    loopback: bool,
    read_events: impl Fn(),
) -> Vec<Flow> {
    let keys: Vec<Vec<u8>> = flows.keys().collect();
    // An app is announced before its first packet, so every app in `keys` is known after this.
    read_events();
    let mut found = Vec::new();
    let mut table = apps.0.lock().unwrap();
    for key in keys {
        let Ok(Some(value)) = flows.lookup_and_delete(&key) else {
            continue;
        };
        let remote: [u8; 16] = key[16..32].try_into().expect("fixed layout");
        let address = if key[35] == 4 {
            IpAddr::V4(Ipv4Addr::new(remote[0], remote[1], remote[2], remote[3]))
        } else {
            IpAddr::V6(Ipv6Addr::from(remote))
        };
        if address.is_loopback() && !loopback {
            continue;
        }
        let (pid, port) = (number(&key[48..52]), u16::from_ne_bytes([key[32], key[33]]));
        // Nettle's own device scan would show up as hundreds of connections.
        if pid == std::process::id() && port == crate::lan::SCAN_PORT && key[34] == 17 {
            continue;
        }
        let id = table.id(key[..APP_LEN].try_into().expect("fixed layout"));
        let long = |raw: &[u8]| u64::from_ne_bytes(raw.try_into().expect("eight bytes"));
        found.push(Flow {
            app: id,
            pid,
            uid: number(&key[36..40]),
            cgroup: long(&key[40..48]),
            address,
            port,
            incoming: number(&key[52..56]) != 0,
            proto: if key[34] == 6 { Protocol::Tcp } else { Protocol::Udp },
            down: long(&value[..8]),
            up: long(&value[8..16]),
        });
    }
    found
}

/// The parts of the service that work with the kernel programs.
pub struct Parts {
    pub apps: Apps,
    pub enforcer: Arc<Enforcer>,
    pub shield: Arc<Shield>,
    pub sites: Arc<Sites>,
}

fn run(
    stop: &AtomicBool,
    Parts { apps, enforcer, shield, sites }: &Parts,
    loopback: bool,
    out: &Sender<Message>,
    ready: &Sender<Result<usize, String>>,
) -> Result<(), String> {
    let text = |what: &'static str| move |e: libbpf_rs::Error| format!("{what}: {e:#}");
    let cgroup = File::open("/sys/fs/cgroup").map_err(|e| format!("Cannot open /sys/fs/cgroup: {e}"))?;
    let load = |skipped: &[usize], with_sites: bool| {
        let mut object = ObjectBuilder::default().open_memory(PROGRAM)?;
        for mut program in object.progs_mut() {
            let part = program.name().to_str().is_some_and(|name| is_part(name, with_sites));
            if !part || skipped.iter().any(|i| program.name() == OPTIONAL[*i].0) {
                program.set_autoload(false);
            }
        }
        object.load()
    };
    // One program that the kernel refuses makes all of them fail, so leave out as few as possible.
    let mut with_sites = true;
    let mut loaded = load(&[], true);
    for (skipped, sites) in [
        (&[1][..], true), (&[0], true), (&[0, 1], true), (&[], false), (&[1], false), (&[0], false), (&[0, 1], false),
    ] {
        let Err(error) = &loaded else { break };
        tracing::debug!(%error, "Trying again with fewer kernel programs");
        (loaded, with_sites) = (load(skipped, sites), sites);
        if loaded.is_ok() {
            for i in skipped {
                tracing::warn!("{}", OPTIONAL[*i].1);
            }
            if !sites {
                tracing::warn!("{NO_SITES}");
            }
        }
    }
    let object = loaded.map_err(text("The kernel rejected Nettle's monitoring program"))?;
    let map = |name: &str| {
        let found = object.maps().find(|m| m.name().to_str() == Some(name));
        MapHandle::try_from(&found.expect("map is defined in nettled.bpf.c"))
            .map_err(text("Cannot open a kernel map"))
    };
    let (flows, lost, owners, seen) = (map("flows")?, map("lost")?, map("owners")?, map("seen")?);
    let (app_events, dns_events, refusal_events) = (map("app_events")?, map("dns_events")?, map("refusals")?);
    let server_events = map("servers")?;
    let refusals: RefCell<Vec<Refusal>> = RefCell::default();

    let mut builder = RingBufferBuilder::new();
    builder
        .add(&app_events, |data: &[u8]| {
            on_app_event(data, apps, enforcer, shield, &seen);
            0
        })
        .map_err(text("Cannot read app events"))?;
    builder
        .add(&dns_events, |data: &[u8]| {
            let len = data.get(..4).map_or(0, number) as usize;
            let answer = data.get(4..4 + len).and_then(|p| dns_packet::parse(p, crate::now_utc_secs()));
            if let Some(answer) = answer {
                let _ = out.send(Message::Dns(answer));
            }
            0
        })
        .map_err(text("Cannot read DNS events"))?;
    builder
        .add(&refusal_events, |data: &[u8]| {
            refusals.borrow_mut().extend(Refusal::read(data));
            0
        })
        .map_err(text("Cannot read what was refused"))?;
    builder
        .add(&server_events, |data: &[u8]| {
            if let Ok(address) = <[u8; 16]>::try_from(data) {
                sites.forwarder.found(Ipv6Addr::from(address).into());
            }
            0
        })
        .map_err(text("Cannot read DNS servers"))?;
    let ring = builder.build().map_err(text("Cannot create the event reader"))?;

    enforcer.connect(KernelMaps { rules: map("rules")?, computer: map("computer")?, tunnels: map("tunnels")? })?;
    shield.connect(ShieldMaps {
        protection: map("protection")?,
        programs: map("programs")?,
        ranges: map("ranges")?,
        addresses: map("addresses")?,
    })?;
    sites.forwarder.connect(if with_sites {
        Ok(Arc::new(SiteMaps {
            forwarder: map("forwarder")?,
            listeners: map("listeners")?,
            origins: map("origins")?,
            askers: map("askers")?,
            owners: map("owners")?,
        }))
    } else {
        Err(NO_SITES.into())
    });
    // The kernel detaches the programs when these close, including after a crash.
    let mut links: Vec<Link> = Vec::new();
    for program in object.progs_mut() {
        if let Some((_, warning)) = OPTIONAL.iter().find(|(name, _)| program.name() == *name) {
            if program.autoload() {
                match program.attach() {
                    Ok(link) => links.push(link),
                    Err(error) => tracing::warn!(%error, "{warning}"),
                }
            }
            continue;
        }
        if !program.name().to_str().is_some_and(|name| is_part(name, with_sites)) {
            continue;
        }
        links.push(program.attach_cgroup(cgroup.as_raw_fd()).map_err(text("Cannot start monitoring"))?);
    }
    let _ = ready.send(Ok(tag_existing_sockets(&owners, apps, enforcer, shield)));

    let mut last = Instant::now();
    loop {
        let stopping = stop.load(Ordering::SeqCst);
        // Wait to just past the full second, so that graphs miss as few seconds as possible.
        let left = DRAIN_INTERVAL.saturating_sub(last.elapsed()) + Duration::from_millis(1);
        // Being interrupted by a signal is not a failure.
        let _ = ring.poll(if stopping { Duration::ZERO } else { left.min(Duration::from_millis(100)) });
        let waiting = refusals.borrow().len();
        if waiting > 0 {
            // A program is announced before anything it does is refused, so all of these are known then.
            let _ = ring.consume();
            let ready: Vec<Refusal> = refusals.borrow_mut().drain(..waiting).collect();
            ready.into_iter().for_each(|refusal| on_refusal(refusal, apps, out));
        }
        shield.follow_vpn();
        if stopping || last.elapsed() >= DRAIN_INTERVAL {
            let seconds = last.elapsed().as_secs_f64();
            last = Instant::now();
            let now = crate::now_utc_secs();
            let read = drain(&flows, apps, loopback, || {
                let _ = ring.consume();
            });
            let lost = lost
                .lookup(&0u32.to_ne_bytes(), MapFlags::ANY)
                .ok()
                .flatten()
                .and_then(|v| Some(u64::from_ne_bytes(v.try_into().ok()?)))
                .unwrap_or(0);
            if out.send(Message::Traffic { flows: read, now, seconds, lost }).is_err() || stopping {
                sites.forwarder.set_policy(None);
                return Ok(());
            }
        }
    }
}

pub struct Capture {
    pub messages: Receiver<Message>,
    pub existing_sockets: usize,
    pub thread: JoinHandle<()>,
}

/// Starts monitoring and returns once the kernel programs are attached.
pub fn start(
    stop: Arc<AtomicBool>,
    parts: Parts,
    loopback: bool,
) -> Result<Capture, String> {
    let (out, messages) = mpsc::channel();
    let (ready, started) = mpsc::channel();
    let thread = std::thread::Builder::new()
        .name("nettle-capture".into())
        .spawn(move || {
            if let Err(error) = run(&stop, &parts, loopback, &out, &ready) {
                let _ = ready.send(Err(error));
            }
        })
        .map_err(|e| e.to_string())?;
    let existing_sockets = started.recv().map_err(|_| "The capture thread stopped".to_string())??;
    Ok(Capture { messages, existing_sockets, thread })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_hook_has_one_program_with_and_one_without_the_forwarder() {
        let source = include_str!("../bpf/nettled.bpf.c");
        let names: Vec<&str> = source
            .lines()
            .filter_map(|line| line.strip_prefix("int ")?.split('(').next())
            .filter(|name| name.starts_with("on_") || name.starts_with("plain_") || *name == "tag_socket")
            .collect();
        for hook in WITH_FORWARDER {
            assert!(names.contains(&&*format!("on_{hook}")) && names.contains(&&*format!("plain_{hook}")), "{hook}");
        }
        assert!(RECEIVING.iter().all(|name| names.contains(name)));
        let part = |sites: bool| names.iter().filter(|name| is_part(name, sites)).count();
        // tag_socket, on_accept and on_mptcp are always there.
        assert_eq!((names.len(), part(true), part(false)), (17, 11, 9));
    }
}
