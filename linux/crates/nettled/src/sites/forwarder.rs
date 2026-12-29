// SPDX-License-Identifier: GPL-3.0-or-later

//! Answers questions about blocked names, and passes all others on to the DNS server that they were
//! for. The kernel programs lead the questions here, one pair of ports for each server.
//!
//! The kernel does that only while it hears from `watch` every second. When this hangs, stops or
//! crashes, questions go to the servers directly again.

use std::collections::HashMap;
use std::io::{self, ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::time::{Duration, Instant};

use nettle_sites::{dns, Parse};

use super::{hold, Policy, Seen};

const MAX_SERVERS: usize = 32;
const MAX_QUESTIONS: usize = 200;
const MAX_CONNECTIONS: usize = 100;
/// For one answer, and for a TCP connection that nothing happens on.
const PATIENCE: Duration = Duration::from_secs(5);
const IDLE: Duration = Duration::from_secs(10);
const BEAT: Duration = Duration::from_secs(1);
/// A listener that was silent for longer hangs.
const MAX_SILENCE: Duration = Duration::from_millis(2500);
/// Programs can still have questions on the way to a listener that is not needed any more.
const GRACE: Duration = Duration::from_secs(30);
/// A server that only a program named keeps its place for this long after the last question.
const KEEP_FOUND: Duration = Duration::from_secs(600);
const MAX_MESSAGE: usize = u16::MAX as usize;

/// Where one server's questions arrive on this computer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ports {
    pub udp: u16,
    pub tcp: u16,
}

/// What the forwarder needs from the kernel. `asker` is the program's end of the question.
pub trait Kernel: Send + Sync {
    /// Makes answers from these ports look like answers of the server.
    fn add_origin(&self, server: IpAddr, ports: Ports) -> Result<(), String>;
    fn remove_origin(&self, server: IpAddr, ports: Ports);
    /// Leads questions to the ports, or with `None` to the server again.
    fn lead(&self, server: IpAddr, ports: Option<Ports>) -> Result<(), String>;
    /// Has to be told every second. `false` ends the leading of all questions at once.
    fn beat(&self, alive: bool) -> Result<(), String>;
    /// Connected to the server, and in the name of the asker: what stops that program stops this too.
    fn udp(&self, server: IpAddr, asker: SocketAddr) -> io::Result<UdpSocket>;
    fn tcp(&self, server: IpAddr, asker: SocketAddr) -> io::Result<TcpStream>;
}

struct Shared {
    policy: RwLock<Option<Arc<Policy>>>,
    seen: Seen,
    questions: AtomicUsize,
    connections: AtomicUsize,
    start: Instant,
}

impl Shared {
    fn refuses(&self, name: &str) -> bool {
        let policy = self.policy.read().unwrap_or_else(|e| e.into_inner()).clone();
        let found = policy.as_ref().and_then(|p| p.reason(name));
        if let Some((reason, entry)) = found {
            (self.seen)(name, reason, entry);
        }
        found.is_some()
    }

    fn now(&self) -> u64 {
        self.start.elapsed().as_millis() as u64
    }
}

/// A place among a limited number, until it is dropped.
struct Turn(Arc<Shared>, fn(&Shared) -> &AtomicUsize);

impl Turn {
    fn take(shared: &Arc<Shared>, count: fn(&Shared) -> &AtomicUsize, max: usize) -> Option<Self> {
        let turn = Self(Arc::clone(shared), count);
        (count(shared).fetch_add(1, Ordering::SeqCst) < max).then_some(turn)
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        self.1(&self.0).fetch_sub(1, Ordering::SeqCst);
    }
}

struct Server {
    ports: Ports,
    address: IpAddr,
    stop: Arc<AtomicBool>,
    /// In milliseconds since the start.
    alive: Arc<AtomicU64>,
    used: Arc<AtomicU64>,
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // Wakes the thread that waits for connections.
        let _ = TcpStream::connect_timeout(&(self.address, self.ports.tcp).into(), Duration::from_millis(100));
    }
}

#[derive(Default)]
struct Servers {
    kernel: Option<Arc<dyn Kernel>>,
    /// Why there is no kernel to work with.
    unavailable: Option<String>,
    error: Option<String>,
    open: HashMap<IpAddr, Server>,
    old: Vec<(IpAddr, Server, Instant)>,
    is_leading: bool,
}

pub struct Forwarder {
    shared: Arc<Shared>,
    /// The DNS servers in the settings of the system.
    configured: fn() -> Vec<IpAddr>,
    servers: Mutex<Servers>,
    /// Servers that programs asked without a listener.
    found: Mutex<Vec<IpAddr>>,
    wake: Condvar,
}

/// Whether there can be a listener for it. The interface of a link-local address is not known.
fn is_usable(server: &IpAddr) -> bool {
    match server {
        IpAddr::V4(ip) => !ip.is_unspecified() && !ip.is_multicast() && !ip.is_broadcast(),
        IpAddr::V6(ip) => !ip.is_unspecified() && !ip.is_multicast() && !ip.is_unicast_link_local(),
    }
}

impl Forwarder {
    pub fn new(seen: Seen, configured: fn() -> Vec<IpAddr>) -> Self {
        Self {
            shared: Arc::new(Shared {
                policy: RwLock::new(None),
                seen,
                questions: AtomicUsize::new(0),
                connections: AtomicUsize::new(0),
                start: Instant::now(),
            }),
            configured,
            servers: Mutex::default(),
            found: Mutex::default(),
            wake: Condvar::new(),
        }
    }

    /// Call before the kernel programs start.
    pub fn connect(&self, kernel: Result<Arc<dyn Kernel>, String>) {
        {
            let mut servers = hold(&self.servers);
            match kernel {
                Ok(kernel) => servers.kernel = Some(kernel),
                Err(error) => servers.unavailable = Some(error),
            }
        }
        self.step();
    }

    /// `None` is off, and then nothing passes through here.
    pub fn set_policy(&self, policy: Option<Arc<Policy>>) {
        *self.shared.policy.write().unwrap_or_else(|e| e.into_inner()) = policy;
        self.step();
    }

    /// Why it can never work on this computer.
    pub fn unavailable(&self) -> Option<String> {
        hold(&self.servers).unavailable.clone()
    }

    pub fn error(&self) -> Option<String> {
        hold(&self.servers).error.clone()
    }

    /// A program asked a server that the kernel does not know.
    pub fn found(&self, server: IpAddr) {
        let mut found = hold(&self.found);
        if found.len() < MAX_SERVERS {
            found.push(server.to_canonical());
        }
        drop(found);
        self.wake.notify_all();
    }

    /// Keeps the kernel leading questions here. Runs until `stop`.
    pub fn watch(&self, stop: &AtomicBool) {
        while !stop.load(Ordering::SeqCst) {
            self.step();
            let found = hold(&self.found);
            if found.is_empty() {
                drop(self.wake.wait_timeout(found, BEAT));
            }
        }
    }

    fn step(&self) {
        let found = std::mem::take(&mut *hold(&self.found));
        let mut guard = hold(&self.servers);
        let is_on = self.shared.policy.read().unwrap_or_else(|e| e.into_inner()).is_some();
        let servers = &mut *guard;
        let Some(kernel) = servers.kernel.clone() else {
            servers.error = servers.unavailable.clone().filter(|_| is_on);
            return;
        };
        if !is_on {
            servers.error = None;
            if servers.is_leading {
                match kernel.beat(false) {
                    Ok(()) => servers.is_leading = false,
                    Err(error) => servers.error = Some(error),
                }
            }
        }
        let error = self.open_and_close(servers, &kernel, is_on, found);
        if !is_on {
            return;
        }
        let now = self.shared.now();
        let hangs = |s: &Server| now.saturating_sub(s.alive.load(Ordering::SeqCst)) > MAX_SILENCE.as_millis() as u64;
        let result = if servers.open.values().any(hangs) {
            // No beat, so the kernel stops leading by itself.
            Err("The DNS forwarder does not answer, so nothing is blocked at the moment.".to_string())
        } else {
            kernel.beat(true)
        };
        servers.is_leading |= result.is_ok();
        let error = result.err().or(error.filter(|_| servers.open.is_empty()));
        if let Some(error) = error.as_ref().filter(|e| servers.error.as_ref() != Some(e)) {
            tracing::error!(%error, "Blocking websites does not work");
        }
        servers.error = error;
    }

    /// Returns why a server has no listener.
    fn open_and_close(
        &self,
        servers: &mut Servers,
        kernel: &Arc<dyn Kernel>,
        is_on: bool,
        found: Vec<IpAddr>,
    ) -> Option<String> {
        let now = self.shared.now();
        let configured = if is_on { (self.configured)() } else { Vec::new() };
        let is_configured = |ip: &IpAddr| configured.contains(ip);
        let idle = |s: &Server| now.saturating_sub(s.used.load(Ordering::SeqCst));
        let mut close: Vec<IpAddr> = servers
            .open
            .iter()
            .filter(|(ip, s)| !is_on || !is_configured(ip) && idle(s) > KEEP_FOUND.as_millis() as u64)
            .map(|(ip, _)| *ip)
            .collect();
        let mut wanted: Vec<IpAddr> = Vec::new();
        // The kernel reports a missing server at most once in ten seconds. When blocking
        // resumes, reuse listeners still in their grace period before the first question.
        let mut found = found;
        if is_on && !servers.is_leading {
            for (ip, server, since) in servers.old.iter().rev() {
                if since.elapsed() < GRACE && idle(server) <= KEEP_FOUND.as_millis() as u64 {
                    found.push(*ip);
                }
            }
        }
        for ip in configured.iter().copied().chain(found.into_iter().filter(|_| is_on)) {
            if is_usable(&ip) && !servers.open.contains_key(&ip) && !wanted.contains(&ip) {
                wanted.push(ip);
            }
        }
        // The servers of the system come first, and take the places of those that were idle longest.
        let others = servers.open.iter().filter(|(ip, _)| !is_configured(ip) && !close.contains(ip));
        let mut others: Vec<(u64, IpAddr)> = others.map(|(ip, s)| (idle(s), *ip)).collect();
        others.sort_unstable();
        let mut room = MAX_SERVERS.saturating_sub(servers.open.len() - close.len());
        wanted.retain(|ip| {
            if room > 0 {
                room -= 1;
            } else if let Some((_, other)) = others.pop().filter(|_| is_configured(ip)) {
                close.push(other);
            } else {
                return false;
            }
            true
        });

        let mut problem = None;
        for ip in close {
            // Without a beat the kernel leads nothing anyway, so a failure can wait.
            if let Err(error) = kernel.lead(ip, None) {
                problem = Some(error);
                continue;
            }
            servers.old.extend(servers.open.remove(&ip).map(|server| (ip, server, Instant::now())));
        }
        servers.old.retain(|(ip, server, since)| {
            let keep = since.elapsed() < GRACE;
            if !keep {
                kernel.remove_origin(*ip, server.ports);
            }
            keep
        });
        for ip in wanted {
            if let Some(at) = servers.old.iter().position(|(old, server, _)| {
                *old == ip && now.saturating_sub(server.alive.load(Ordering::SeqCst)) <= MAX_SILENCE.as_millis() as u64
            }) {
                let ports = servers.old[at].1.ports;
                match kernel.lead(ip, Some(ports)) {
                    Ok(()) => _ = servers.open.insert(ip, servers.old.swap_remove(at).1),
                    Err(error) => problem = Some(error),
                }
                continue;
            }
            let opened = self.listen(ip, kernel).map_err(|e| format!("The DNS forwarder cannot start: {e}"));
            let led = opened.and_then(|server| {
                kernel.add_origin(ip, server.ports)?;
                kernel.lead(ip, Some(server.ports)).inspect_err(|_| kernel.remove_origin(ip, server.ports))?;
                Ok(server)
            });
            match led {
                Ok(server) => _ = servers.open.insert(ip, server),
                Err(error) => problem = Some(error),
            }
        }
        problem
    }

    fn listen(&self, server: IpAddr, kernel: &Arc<dyn Kernel>) -> io::Result<Server> {
        // IPv4 on an IPv6 socket can only reach 127.0.0.1, and IPv6 only ::1.
        let address: IpAddr = if server.is_ipv4() { Ipv4Addr::LOCALHOST.into() } else { Ipv6Addr::LOCALHOST.into() };
        let udp = Arc::new(UdpSocket::bind((address, 0))?);
        let tcp = TcpListener::bind((address, 0))?;
        udp.set_read_timeout(Some(BEAT))?;
        let now = self.shared.now();
        let new = Server {
            ports: Ports { udp: udp.local_addr()?.port(), tcp: tcp.local_addr()?.port() },
            address,
            stop: Arc::default(),
            alive: Arc::new(AtomicU64::new(now)),
            used: Arc::new(AtomicU64::new(now)),
        };
        let work = |name: &str| {
            let listener = Listener {
                shared: Arc::clone(&self.shared),
                kernel: Arc::clone(kernel),
                server,
                stop: Arc::clone(&new.stop),
                alive: Arc::clone(&new.alive),
                used: Arc::clone(&new.used),
            };
            (std::thread::Builder::new().name(name.into()), listener)
        };
        let (thread, listener) = work("nettle-dns-udp");
        thread.spawn(move || listener.run_udp(&udp))?;
        let (thread, listener) = work("nettle-dns-tcp");
        thread.spawn(move || listener.run_tcp(&tcp))?;
        Ok(new)
    }
}

struct Listener {
    shared: Arc<Shared>,
    kernel: Arc<dyn Kernel>,
    server: IpAddr,
    stop: Arc<AtomicBool>,
    alive: Arc<AtomicU64>,
    used: Arc<AtomicU64>,
}

impl Listener {
    fn run_udp(&self, socket: &Arc<UdpSocket>) {
        let mut buffer = vec![0; MAX_MESSAGE];
        while !self.stop.load(Ordering::SeqCst) {
            self.alive.store(self.shared.now(), Ordering::SeqCst);
            let (len, asker) = match socket.recv_from(&mut buffer) {
                Ok(received) => received,
                Err(e) if is_pause(&e) => continue,
                // About an earlier answer that a program did not wait for. Do not spin.
                Err(_) => {
                    std::thread::sleep(Duration::from_millis(1));
                    continue;
                }
            };
            self.used.store(self.shared.now(), Ordering::SeqCst);
            let message = &buffer[..len];
            if let Some(query) = dns::parse_query(message).filter(|q| self.shared.refuses(&q.name)) {
                let _ = socket.send_to(&query.refusal(), asker);
                continue;
            }
            // With too many open questions this one is lost, as in a busy network.
            let Some(turn) = Turn::take(&self.shared, |s| &s.questions, MAX_QUESTIONS) else { continue };
            let (message, socket) = (message.to_vec(), Arc::clone(socket));
            let (kernel, server) = (Arc::clone(&self.kernel), self.server);
            let _ = std::thread::Builder::new().name("nettle-dns".into()).spawn(move || {
                let _turn = turn;
                let answer = match ask(&*kernel, server, asker, &message) {
                    Ok(answer) => answer,
                    // The program tries again by itself.
                    Err(e) if is_pause(&e) => return,
                    Err(_) => match failure(&message) {
                        Some(answer) => answer,
                        None => return,
                    },
                };
                let _ = socket.send_to(&answer, asker);
            });
        }
    }

    fn run_tcp(&self, listener: &TcpListener) {
        loop {
            let accepted = listener.accept();
            if self.stop.load(Ordering::SeqCst) {
                return;
            }
            let Ok((client, asker)) = accepted else {
                std::thread::sleep(Duration::from_millis(100));
                continue;
            };
            self.used.store(self.shared.now(), Ordering::SeqCst);
            let Some(turn) = Turn::take(&self.shared, |s| &s.connections, MAX_CONNECTIONS) else { continue };
            let (shared, kernel, server) = (Arc::clone(&self.shared), Arc::clone(&self.kernel), self.server);
            let _ = std::thread::Builder::new().name("nettle-dns".into()).spawn(move || {
                let _turn = turn;
                let _ = serve(&shared, &*kernel, server, client, asker);
            });
        }
    }
}

fn is_pause(e: &io::Error) -> bool {
    matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted)
}

/// The question itself, in a message with exactly one.
fn question(message: &[u8]) -> Option<&[u8]> {
    if message.get(4..6)? != [0, 1] {
        return None;
    }
    let mut end = 12;
    loop {
        match *message.get(end)? {
            0 => break,
            len @ 1..=63 => end += 1 + usize::from(len),
            _ => return None,
        }
    }
    message.get(12..end + 5)
}

/// Whether `answer` is for what was sent. A server can leave the question out of an error.
fn is_answer(sent: &[u8], answer: &[u8]) -> bool {
    if answer.len() < 12 || sent.get(..2) != answer.get(..2) || answer[2] & 0x80 == 0 {
        return false;
    }
    let is_error = answer[3] & 0x0f != 0;
    match (question(sent), question(answer)) {
        (Some(sent), Some(answer)) => sent.eq_ignore_ascii_case(answer),
        (Some(_), None) => is_error && answer[4..6] == [0, 0],
        (None, _) => true,
    }
}

/// Says that the server failed, so that a program can try the next one at once.
fn failure(message: &[u8]) -> Option<Vec<u8>> {
    let question = question(message)?;
    let mut answer = message[..12].to_vec();
    answer[2] = 0x80 | answer[2] & 0x79;
    answer[3] = 0x82;
    answer[6..].fill(0);
    answer.extend(question);
    Some(answer)
}

/// Sends the message with another id from another port, and gives back the answer to it.
fn ask(kernel: &dyn Kernel, server: IpAddr, asker: SocketAddr, message: &[u8]) -> io::Result<Vec<u8>> {
    let socket = kernel.udp(server, asker)?;
    let mut sent = message.to_vec();
    if let Some(id) = sent.get_mut(..2) {
        id.copy_from_slice(&rand::random::<[u8; 2]>());
    }
    socket.send(&sent)?;
    let end = Instant::now() + PATIENCE;
    let mut buffer = vec![0; MAX_MESSAGE];
    loop {
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(ErrorKind::TimedOut.into());
        }
        socket.set_read_timeout(Some(left))?;
        let len = match socket.recv(&mut buffer) {
            Ok(len) => len,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if is_answer(&sent, &buffer[..len]) {
            buffer.truncate(len);
            buffer[..2].copy_from_slice(&message[..2]);
            return Ok(buffer);
        }
    }
}

/// The program's end of a TCP connection. Answers of the server and refusals share it.
struct Client {
    stream: TcpStream,
    /// The start of an answer that is not complete yet.
    held: Vec<u8>,
    /// This is not DNS, so everything passes as it comes.
    raw: bool,
    is_done: bool,
    last: Instant,
}

impl Client {
    /// From the server.
    fn push(&mut self, data: &[u8]) -> io::Result<()> {
        self.held.extend(data);
        self.last = Instant::now();
        let mut end = 0;
        while let Some(len) = self.held.get(end..end + 2) {
            let next = end + 2 + usize::from(u16::from_be_bytes([len[0], len[1]]));
            if next > self.held.len() {
                break;
            }
            end = next;
        }
        if self.raw {
            end = self.held.len();
        }
        self.stream.write_all(&self.held[..end])?;
        self.held.drain(..end);
        Ok(())
    }

    fn refuse(&mut self, answer: &[u8]) -> io::Result<()> {
        self.last = Instant::now();
        self.stream.write_all(&dns::tcp_frame(answer))
    }
}

/// Whether this can be the start of a question over TCP. Something else can use this port too.
fn is_dns(start: &[u8]) -> bool {
    let long_enough = start.get(..2).is_none_or(|len| u16::from_be_bytes([len[0], len[1]]) >= 12);
    long_enough && start.get(4).is_none_or(|flags| flags & 0xf8 == 0) && start.get(6..8).is_none_or(|n| n == [0, 1])
}

/// Answers the questions about blocked names in `waiting`, and returns what the server should get. The
/// rest of a question that is not complete stays.
fn take_questions(
    shared: &Shared,
    client: &Mutex<Client>,
    waiting: &mut Vec<u8>,
    raw: &mut bool,
) -> io::Result<Vec<u8>> {
    let mut pass = Vec::new();
    while !*raw && !waiting.is_empty() {
        if !is_dns(waiting) {
            *raw = true;
            break;
        }
        let len = match dns::parse_tcp(waiting) {
            Parse::NeedMore => break,
            Parse::Done((query, len)) if shared.refuses(&query.name) => {
                hold(client).refuse(&query.refusal())?;
                waiting.drain(..len);
                continue;
            }
            Parse::Done((_, len)) => len,
            // Complete, but not a normal question.
            Parse::Invalid => 2 + usize::from(u16::from_be_bytes([waiting[0], waiting[1]])),
        };
        pass.extend(waiting.drain(..len));
    }
    if *raw {
        pass.append(waiting);
    }
    Ok(pass)
}

/// One connection of a program. Several questions can be on their way at the same time.
fn serve(
    shared: &Shared,
    kernel: &dyn Kernel,
    server: IpAddr,
    mut stream: TcpStream,
    asker: SocketAddr,
) -> io::Result<()> {
    stream.set_read_timeout(Some(IDLE))?;
    stream.set_write_timeout(Some(PATIENCE))?;
    let client = &Mutex::new(Client {
        stream: stream.try_clone()?,
        held: Vec::new(),
        raw: false,
        is_done: false,
        last: Instant::now(),
    });
    std::thread::scope(|scope| {
        let mut upstream: Option<TcpStream> = None;
        let mut relay = || -> io::Result<()> {
            let (mut waiting, mut raw, mut buffer) = (Vec::new(), false, vec![0; 16 * 1024]);
            loop {
                let was_raw = raw;
                let pass = take_questions(shared, client, &mut waiting, &mut raw)?;
                if raw && !was_raw {
                    stream.set_read_timeout(None)?;
                    stream.set_write_timeout(None)?;
                    let mut client = hold(client);
                    client.raw = true;
                    client.push(&[])?;
                }
                if !pass.is_empty() {
                    if upstream.is_none() {
                        let new = kernel.tcp(server, asker)?;
                        new.set_read_timeout(Some(IDLE))?;
                        new.set_write_timeout((!raw).then_some(PATIENCE))?;
                        let answers = new.try_clone()?;
                        scope.spawn(move || pass_answers(answers, client));
                        upstream = Some(new);
                    }
                    upstream.as_mut().map_or(Ok(()), |server| server.write_all(&pass))?;
                }
                loop {
                    match stream.read(&mut buffer) {
                        Ok(0) => return Ok(()),
                        Ok(len) => {
                            waiting.extend(&buffer[..len]);
                            break;
                        }
                        Err(e) if e.kind() == ErrorKind::Interrupted => {}
                        // A long answer can still be on its way.
                        Err(e) if is_pause(&e) && hold(client).last.elapsed() < IDLE => {}
                        Err(e) => return Err(e),
                    }
                }
            }
        };
        let result = relay();
        hold(client).is_done = true;
        if let Some(server) = upstream {
            // After the last question there can still be answers.
            let _ = server.shutdown(if result.is_ok() { Shutdown::Write } else { Shutdown::Both });
        }
        result
    })
}

fn pass_answers(mut server: TcpStream, client: &Mutex<Client>) {
    let mut buffer = vec![0; 16 * 1024];
    loop {
        match server.read(&mut buffer) {
            Ok(0) => break,
            Ok(len) => {
                if hold(client).push(&buffer[..len]).is_err() {
                    break;
                }
            }
            Err(e) if is_pause(&e) && !hold(client).is_done => {}
            Err(_) => break,
        }
    }
    let _ = server.shutdown(Shutdown::Both);
    let _ = hold(client).stream.shutdown(Shutdown::Both);
}

#[cfg(test)]
pub mod tests;
