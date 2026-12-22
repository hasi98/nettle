// SPDX-License-Identifier: GPL-3.0-or-later

//! Reads per-app traffic and DNS answers from the eBPF programs in `bpf/nettled.bpf.c`.

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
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

const PROGRAM: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/nettled.bpf.o"));
const APP_LEN: usize = 16;
const DRAIN_INTERVAL: Duration = Duration::from_secs(1);

pub enum Message {
    /// Traffic during the last `seconds`, sent about every second even when empty. `lost` counts
    /// packets that did not fit in the kernel table since the service started.
    Traffic { events: Vec<CaptureEvent>, seconds: f64, lost: u64 },
    Dns(DnsAnswerEvent),
}

/// Kernel identity of an executable: inode, device, generation.
type AppKey = [u8; APP_LEN];

/// Maps kernel identities to programs. The index doubles as the `pid` in capture events, because
/// a process can exit before its traffic is read.
#[derive(Default)]
struct AppTable {
    ids: HashMap<AppKey, u32>,
    apps: Vec<(String, String)>,
}

impl AppTable {
    fn set(&mut self, key: AppKey, path: String, name: String) {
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

fn exe_of(pid: u32) -> Option<(String, String)> {
    match ProcInspector.probe(pid) {
        ProcessProbe::Alive { exe_path, name, .. } if exe_path.starts_with('/') => Some((exe_path, name)),
        _ => None,
    }
}

fn number(bytes: &[u8]) -> u32 {
    u32::from_ne_bytes(bytes.try_into().expect("four bytes"))
}

/// A program opened its first socket. Look up its path right away, while it is still running.
fn on_app_event(data: &[u8], apps: &Apps, seen: &MapHandle) {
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
    let same_program = Path::new(&format!("/proc/{pid}/exe")).metadata().is_ok_and(|m| m.ino() == inode)
        || std::fs::read_to_string(format!("/proc/{pid}/comm")).is_ok_and(|c| c.trim_end() == comm);
    let found = exe_of(pid).filter(|_| same_program);
    let mut table = apps.0.lock().unwrap();
    match found {
        Some((path, name)) => table.set(key, path, name),
        None => {
            table.set(key, format!("unknown:{comm}"), format!("{comm} (exited)"));
            // Ask to be told again the next time it runs.
            let _ = seen.delete(&key);
        }
    }
}

fn is_internet_socket(socket: &OwnedFd) -> bool {
    let (mut domain, mut len) = (0i32, size_of::<i32>() as libc::socklen_t);
    // SAFETY: both pointers refer to live variables of the size given in `len`.
    let ok = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_DOMAIN,
            (&raw mut domain).cast(),
            &mut len,
        )
    };
    ok == 0 && (domain == libc::AF_INET || domain == libc::AF_INET6)
}

/// Tags sockets that were open before Nettle started, so long-lived connections are counted too.
fn tag_existing_sockets(owners: &MapHandle, apps: &Apps) -> usize {
    let mut done = HashSet::new();
    let mut tagged = 0;
    let Ok(processes) = std::fs::read_dir("/proc") else {
        return 0;
    };
    for pid in processes.flatten().filter_map(|e| e.file_name().to_str()?.parse::<u32>().ok()) {
        let Ok(fds) = std::fs::read_dir(format!("/proc/{pid}/fd")) else {
            continue;
        };
        let sockets: Vec<i32> = fds
            .flatten()
            .filter(|fd| {
                std::fs::read_link(fd.path()).is_ok_and(|target| {
                    target.to_string_lossy().starts_with("socket:") && done.insert(target)
                })
            })
            .filter_map(|fd| fd.file_name().to_str()?.parse().ok())
            .collect();
        if sockets.is_empty() {
            continue;
        }
        let (Some((path, name)), Ok(meta)) =
            (exe_of(pid), Path::new(&format!("/proc/{pid}/exe")).metadata())
        else {
            continue;
        };
        let mut key: AppKey = [0; APP_LEN];
        key[..8].copy_from_slice(&meta.ino().to_ne_bytes());
        let dev = (libc::major(meta.dev()) << 20) | libc::minor(meta.dev());
        key[8..12].copy_from_slice(&dev.to_ne_bytes());
        // The generation stays 0, which only means the program gets a second table entry.
        apps.0.lock().unwrap().set(key, path, name);

        // SAFETY: plain system calls; every returned descriptor is owned and closed by OwnedFd.
        let open = |fd: libc::c_long| {
            (fd >= 0).then(|| unsafe { OwnedFd::from_raw_fd(fd as i32) })
        };
        let Some(process) = open(unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) }) else {
            continue;
        };
        for fd in sockets {
            let copy = unsafe { libc::syscall(libc::SYS_pidfd_getfd, process.as_raw_fd(), fd, 0) };
            if let Some(socket) = open(copy).filter(is_internet_socket) {
                let socket = socket.as_raw_fd().to_ne_bytes();
                // Sockets tagged by the kernel since attaching keep their tag.
                tagged += usize::from(owners.update(&socket, &key, MapFlags::NO_EXIST).is_ok());
            }
        }
    }
    tagged
}

fn drain(
    flows: &MapHandle,
    apps: &Apps,
    loopback: bool,
    now: i64,
    read_events: impl Fn(),
) -> Vec<CaptureEvent> {
    let keys: Vec<Vec<u8>> = flows.keys().collect();
    // An app is announced before its first packet, so every app in `keys` is known after this.
    read_events();
    let mut events = Vec::new();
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
        let id = table.id(key[..APP_LEN].try_into().expect("fixed layout"));
        for (direction, raw) in [(Direction::Download, &value[..8]), (Direction::Upload, &value[8..16])] {
            let bytes = u64::from_ne_bytes(raw.try_into().expect("eight bytes"));
            if bytes > 0 {
                events.push(CaptureEvent {
                    pid: id,
                    direction,
                    bytes,
                    proto: if key[34] == 6 { Protocol::Tcp } else { Protocol::Udp },
                    local_addr: None,
                    local_port: None,
                    remote_addr: Some(address),
                    remote_port: Some(u16::from_ne_bytes([key[32], key[33]])),
                    timestamp: now,
                });
            }
        }
    }
    events
}

fn run(
    stop: &AtomicBool,
    apps: &Apps,
    loopback: bool,
    out: &Sender<Message>,
    ready: &Sender<Result<usize, String>>,
) -> Result<(), String> {
    let text = |what: &'static str| move |e: libbpf_rs::Error| format!("{what}: {e:#}");
    let cgroup = File::open("/sys/fs/cgroup").map_err(|e| format!("Cannot open /sys/fs/cgroup: {e}"))?;
    let mut object = ObjectBuilder::default()
        .open_memory(PROGRAM)
        .and_then(|o| o.load())
        .map_err(text("The kernel rejected Nettle's monitoring program"))?;
    let map = |name: &str| {
        let found = object.maps().find(|m| m.name().to_str() == Some(name));
        MapHandle::try_from(&found.expect("map is defined in nettled.bpf.c"))
            .map_err(text("Cannot open a kernel map"))
    };
    let (flows, lost, owners, seen) = (map("flows")?, map("lost")?, map("owners")?, map("seen")?);
    let (app_events, dns_events) = (map("app_events")?, map("dns_events")?);

    let mut builder = RingBufferBuilder::new();
    builder
        .add(&app_events, |data: &[u8]| {
            on_app_event(data, apps, &seen);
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
    let ring = builder.build().map_err(text("Cannot create the event reader"))?;

    // The kernel detaches the programs when these close, including after a crash.
    let mut links: Vec<Link> = Vec::new();
    for program in object.progs_mut() {
        links.push(program.attach_cgroup(cgroup.as_raw_fd()).map_err(text("Cannot start monitoring"))?);
    }
    let _ = ready.send(Ok(tag_existing_sockets(&owners, apps)));

    let mut last = Instant::now();
    loop {
        let stopping = stop.load(Ordering::SeqCst);
        // Being interrupted by a signal is not a failure.
        let _ = ring.poll(Duration::from_millis(if stopping { 0 } else { 100 }));
        if stopping || last.elapsed() >= DRAIN_INTERVAL {
            let seconds = last.elapsed().as_secs_f64();
            last = Instant::now();
            let events = drain(&flows, apps, loopback, crate::now_utc_secs(), || {
                let _ = ring.consume();
            });
            let lost = lost
                .lookup(&0u32.to_ne_bytes(), MapFlags::ANY)
                .ok()
                .flatten()
                .and_then(|v| Some(u64::from_ne_bytes(v.try_into().ok()?)))
                .unwrap_or(0);
            if out.send(Message::Traffic { events, seconds, lost }).is_err() || stopping {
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
pub fn start(stop: Arc<AtomicBool>, apps: Apps, loopback: bool) -> Result<Capture, String> {
    let (out, messages) = mpsc::channel();
    let (ready, started) = mpsc::channel();
    let thread = std::thread::Builder::new()
        .name("nettle-capture".into())
        .spawn(move || {
            if let Err(error) = run(&stop, &apps, loopback, &out, &ready) {
                let _ = ready.send(Err(error));
            }
        })
        .map_err(|e| e.to_string())?;
    let existing_sockets = started.recv().map_err(|_| "The capture thread stopped".to_string())??;
    Ok(Capture { messages, existing_sockets, thread })
}
