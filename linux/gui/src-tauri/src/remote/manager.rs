// SPDX-License-Identifier: GPL-3.0-or-later

//! The devices this PC looks at, and their connections.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use serde::Serialize;
use serde_json::Value;
use tokio::sync::watch;
use tokio::task::AbortHandle;
use tokio::time::{sleep, Instant};

use super::answers::Service;
use super::host::Host;
use super::net::{Net, PcLink, PAIR_ALPN, REMOTE_ALPN};
use super::pairing::type_code;
use super::store::{Device, Store};
use super::{
    clean_name, error, host_keys, lock, now, other, random_id, ssh, Code, HostKey, Kind, RemoteDevice, RemoteError, RemoteHello,
    RemoteState, Result, ServerInput,
};

/// Pauses before trying again after a working connection was lost.
const RETRY_AFTER: [u64; 4] = [1, 3, 8, 20];
/// A connection that lasted this long starts the pauses over.
const STABLE: Duration = Duration::from_secs(60);
const HELLO_EVERY: Duration = Duration::from_secs(10);

type Emit = Box<dyn Fn(&str, Value) + Send + Sync>;

pub struct Options {
    /// For tests: only this computer, without discovery.
    pub loopback: bool,
    pub code_time: Duration,
}

impl Default for Options {
    fn default() -> Self {
        Self { loopback: false, code_time: Duration::from_secs(600) }
    }
}

pub struct Remote {
    pub(super) store: Store,
    pub(super) service: Arc<dyn Service>,
    pub(super) options: Options,
    /// What this PC calls itself.
    pub(super) name: String,
    pub(super) net: tokio::sync::Mutex<Option<Net>>,
    pub(super) host: Mutex<Host>,
    /// Held during an attempt of another PC to pair with this one.
    pub(super) pairing: tokio::sync::Mutex<()>,
    known_hosts: PathBuf,
    pub(super) icons: PathBuf,
    sessions: Mutex<HashMap<String, Session>>,
    next_session: AtomicU64,
    /// Changes when a new attempt to pair replaces an older one.
    pair_attempt: watch::Sender<u64>,
    emit: OnceLock<Emit>,
    told_problem: AtomicBool,
}

struct Session {
    number: u64,
    state: RemoteState,
    link: Option<Arc<Link>>,
    task: AbortHandle,
}

enum Link {
    Server(ssh::Session),
    Pc(PcLink),
}

impl Link {
    async fn ask(&self, request: &Value) -> Result<Value> {
        match self {
            Link::Server(s) => s.ask(request).await,
            Link::Pc(p) => p.ask(request).await,
        }
    }

    async fn closed(&self) -> RemoteError {
        match self {
            Link::Server(s) => s.closed().await,
            Link::Pc(p) => p.closed().await,
        }
    }

    /// Ends the connection even while a request still waits for its answer.
    fn close(&self) {
        match self {
            Link::Server(s) => s.close(),
            Link::Pc(p) => p.dialed.close(),
        }
    }
}

impl Remote {
    pub fn new(dir: PathBuf, name: &str, service: Arc<dyn Service>, options: Options) -> Arc<Self> {
        Arc::new(Self {
            store: Store::open(&dir),
            service,
            options,
            name: clean_name(name, "Linux PC"),
            net: Default::default(),
            host: Default::default(),
            pairing: Default::default(),
            known_hosts: dir.join("known_hosts"),
            icons: dir.join("remote-icons"),
            sessions: Default::default(),
            next_session: Default::default(),
            pair_attempt: watch::Sender::new(0),
            emit: OnceLock::new(),
            told_problem: AtomicBool::new(false),
        })
    }

    /// Sends events from now on, and lets paired PCs connect if the user had turned that on.
    pub async fn start(self: &Arc<Self>, emit: Emit) {
        let _ = self.emit.set(emit);
        if self.store.read(|d| d.host_enabled) {
            self.start_hosting().await;
        }
    }

    pub(super) fn emit(&self, event: &str, payload: &impl Serialize) {
        if let (Some(emit), Ok(payload)) = (self.emit.get(), serde_json::to_value(payload)) {
            emit(event, payload);
        }
    }

    fn show(&self, device: &Device) -> RemoteDevice {
        let address = match &device.server {
            Some(s) if !s.user.is_empty() => format!("{}@{}", s.user, s.host),
            Some(s) => s.host.clone(),
            None => device.pc_name.clone(),
        };
        RemoteDevice {
            id: device.id.clone(),
            kind: device.kind,
            name: device.name.clone(),
            address,
            added_at: device.added_at,
            server: device.server.clone(),
            status: lock(&self.sessions).get(&device.id).map_or(RemoteState::Disconnected, |s| s.state.clone()),
        }
    }

    pub fn list(&self) -> Vec<RemoteDevice> {
        let devices = self.store.read(|d| d.devices.clone());
        devices.iter().map(|d| self.show(d)).collect()
    }

    /// The problem with the saved list, the first time someone asks.
    pub fn new_problem(&self) -> Option<String> {
        self.store.problem().filter(|_| !self.told_problem.swap(true, Ordering::Relaxed))
    }

    pub(super) fn device(&self, id: &str) -> Result<Device> {
        self.store.read(|d| d.devices.iter().find(|d| d.id == id).cloned()).ok_or_else(|| other("This device is no longer in the list."))
    }

    fn server(&self, id: &str) -> Result<ServerInput> {
        self.device(id)?.server.ok_or_else(|| other("This device is not a server."))
    }

    pub(super) fn change(&self, id: &str, change: impl FnOnce(&mut Device)) -> Result<RemoteDevice> {
        let device = self.store.update(|d| {
            let device = d.devices.iter_mut().find(|d| d.id == id).ok_or_else(|| other("This device is no longer in the list."))?;
            change(device);
            Ok(device.clone())
        })?;
        Ok(self.show(&device))
    }

    pub fn add_server(&self, input: ServerInput) -> Result<RemoteDevice> {
        let server = ssh::validate(input)?;
        let device = Device {
            id: random_id()?,
            kind: Kind::Server,
            name: server.name.clone(),
            pc_name: String::new(),
            added_at: now(),
            server: Some(server),
            addresses: Vec::new(),
            lock_service: None,
        };
        self.store.update(|d| { d.devices.push(device.clone()); Ok(()) })?;
        Ok(self.show(&device))
    }

    pub fn update_server(self: &Arc<Self>, id: &str, input: ServerInput) -> Result<RemoteDevice> {
        self.server(id)?;
        let server = ssh::validate(input)?;
        self.change(id, |d| {
            d.name = server.name.clone();
            d.server = Some(server);
        })?;
        let is_active = lock(&self.sessions).get(id).is_some_and(|s| matches!(s.state, RemoteState::Connecting | RemoteState::Connected { .. }));
        self.disconnect(id);
        if is_active {
            self.connect(id)?;
        }
        Ok(self.show(&self.device(id)?))
    }

    pub fn rename(&self, id: &str, name: &str) -> Result<RemoteDevice> {
        self.change(id, |d| {
            d.name = clean_name(name, &d.name);
            if let Some(server) = &mut d.server {
                server.name = d.name.clone();
            }
        })
    }

    pub async fn remove(self: &Arc<Self>, id: &str) -> Result<()> {
        let kind = self.device(id)?.kind;
        self.store.update(|d| { d.devices.retain(|d| d.id != id); Ok(()) })?;
        self.disconnect(id);
        self.forget_icons(id);
        if kind == Kind::Pc && !self.store.read(|d| d.devices.iter().any(|d| d.kind == Kind::Pc)) {
            self.close_unused_net(true).await;
        }
        Ok(())
    }

    /// Starts connecting. Progress arrives as events.
    pub fn connect(self: &Arc<Self>, id: &str) -> Result<()> {
        self.device(id)?;
        let mut sessions = lock(&self.sessions);
        if sessions.get(id).is_some_and(|s| matches!(s.state, RemoteState::Connecting | RemoteState::Connected { .. })) {
            return Ok(());
        }
        let number = self.next_session.fetch_add(1, Ordering::Relaxed);
        let task = tokio::spawn(Arc::clone(self).run(id.to_string(), number)).abort_handle();
        sessions.insert(id.into(), Session { number, state: RemoteState::Connecting, link: None, task });
        self.emit_state(id, &RemoteState::Connecting);
        Ok(())
    }

    pub fn disconnect(&self, id: &str) {
        let mut sessions = lock(&self.sessions);
        if let Some(session) = sessions.remove(id) {
            session.task.abort();
            if let Some(link) = session.link {
                link.close();
            }
            self.emit_state(id, &RemoteState::Disconnected);
        }
    }

    /// Lets go of every device and of an unfinished pairing, but keeps this PC reachable for others.
    pub async fn disconnect_all(self: &Arc<Self>) {
        let ids: Vec<_> = lock(&self.sessions).keys().cloned().collect();
        ids.iter().for_each(|id| self.disconnect(id));
        self.pair_attempt.send_modify(|n| *n += 1);
        let is_open = self.net.lock().await.is_some();
        if is_open {
            self.close_unused_net(true).await;
        }
    }

    /// Says goodbye before the app ends, so that the other side does not wait for a timeout.
    pub async fn stop(self: &Arc<Self>) {
        self.disconnect_all().await;
        self.turn_away();
        let net = self.net.lock().await.take();
        if let Some(net) = net {
            net.endpoint.close().await;
        }
    }

    /// Called with the sessions locked, so that events arrive in the order of the changes.
    fn emit_state(&self, id: &str, status: &RemoteState) {
        self.emit("nettle:remote-state", &serde_json::json!({ "id": id, "status": status }));
    }

    /// Ignored if the user has disconnected or started over since session `number` began.
    fn set_state(&self, id: &str, number: u64, state: RemoteState, link: Option<Arc<Link>>) {
        let mut sessions = lock(&self.sessions);
        let Some(session) = sessions.get_mut(id).filter(|s| s.number == number) else { return };
        session.link = link;
        if session.state == state {
            return;
        }
        session.state = state.clone();
        self.emit_state(id, &state);
    }

    async fn run(self: Arc<Self>, id: String, number: u64) {
        let mut tries = 0;
        let mut worked = false;
        loop {
            let started = Instant::now();
            let reason = match self.open(&id).await {
                Ok((link, hello)) => {
                    worked = true;
                    let link = Arc::new(link);
                    self.set_state(&id, number, RemoteState::Connected { hello: hello.clone() }, Some(Arc::clone(&link)));
                    self.stay(&id, number, &link, hello).await
                }
                Err(e) => e,
            };
            if started.elapsed() > STABLE {
                tries = 0;
            }
            // A first attempt that fails is reported at once. So is anything that waiting does not solve.
            let wait = RETRY_AFTER.get(tries).filter(|_| worked && reason.code == Code::Unreachable);
            let Some(wait) = wait else {
                return self.set_state(&id, number, RemoteState::Error { error: reason }, None);
            };
            self.set_state(&id, number, RemoteState::Connecting, None);
            sleep(Duration::from_secs(*wait)).await;
            tries += 1;
        }
    }

    async fn open(self: &Arc<Self>, id: &str) -> Result<(Link, RemoteHello)> {
        let device = self.device(id)?;
        if let Some(server) = &device.server {
            let (session, hello) = ssh::connect(server, &self.known_hosts).await?;
            return Ok((Link::Server(session), hello));
        }
        let dialed = self.dial(id, &device.name, REMOTE_ALPN).await?;
        let link = PcLink::new(dialed, &device.name);
        let hello = link.hello().await?;
        if link.dialed.addresses != device.addresses || hello.name != device.pc_name {
            // Only helps to find the PC next time.
            let _ = self.change(id, |d| {
                d.addresses = link.dialed.addresses.clone();
                d.pc_name = hello.name.clone();
            });
        }
        Ok((Link::Pc(link), hello))
    }

    /// Waits for the end of a connection, and notices when the other user changes what this PC may do.
    async fn stay(&self, id: &str, number: u64, link: &Arc<Link>, mut hello: RemoteHello) -> RemoteError {
        loop {
            tokio::select! {
                reason = link.closed() => return reason,
                () = sleep(HELLO_EVERY) => {}
            }
            let Link::Pc(pc) = &**link else { continue };
            if let Some(new) = pc.hello().await.ok().filter(|new| *new != hello) {
                hello = new;
                self.set_state(id, number, RemoteState::Connected { hello: hello.clone() }, Some(Arc::clone(link)));
            }
        }
    }

    /// A locked PC refuses a change until it is signed.
    pub async fn request(&self, id: &str, request: &Value) -> Result<Value> {
        match self.send(id, request).await {
            Err(e) if e.message == super::lock_messages::LOCKED => self.send_signed(id, |_| Ok(request.clone())).await,
            answer => answer,
        }
    }

    pub(super) async fn send(&self, id: &str, request: &Value) -> Result<Value> {
        let session = lock(&self.sessions).get(id).map(|s| (s.link.clone(), s.state.clone()));
        match session {
            Some((Some(link), _)) => link.ask(request).await,
            Some((None, RemoteState::Error { error })) => Err(error),
            _ => Err(error(Code::Unreachable, "This device is not connected.")),
        }
    }

    pub async fn host_keys(&self, id: &str) -> Result<Vec<HostKey>> {
        host_keys::read(&self.server(id)?, &self.known_hosts).await
    }

    pub async fn trust_host(&self, id: &str, fingerprints: &[String]) -> Result<()> {
        host_keys::trust(&self.server(id)?, &self.known_hosts, fingerprints).await
    }

    /// Pairs with a PC on which a code is shown. Returns once the user of that PC has agreed.
    pub async fn pair(self: &Arc<Self>, endpoint_id: &str, name: &str, code: &str) -> Result<RemoteDevice> {
        let code: String = code.chars().filter(|c| !c.is_whitespace() && *c != '-').collect();
        if code.len() != 8 || !code.bytes().all(|b| b.is_ascii_digit()) {
            return Err(other("Enter the 8 digits that the other PC shows."));
        }
        let name = clean_name(name, "PC");
        // A new attempt ends an older one that still waits.
        self.pair_attempt.send_modify(|n| *n += 1);
        let mut newer = self.pair_attempt.subscribe();
        let exchange = async {
            let dialed = self.dial(endpoint_id, &name, PAIR_ALPN).await?;
            let us = self.open_net().await?.endpoint.id();
            let (pc_name, _access) = type_code(&dialed.conn, us, &self.name, &code).await?;
            Ok((pc_name, dialed.addresses.clone()))
        };
        let (pc_name, addresses) = tokio::select! {
            result = exchange => result?,
            _ = newer.changed() => return Err(other("Pairing was cancelled.")),
        };
        let device = self.store.update(|d| {
            if let Some(known) = d.devices.iter_mut().find(|d| d.id == endpoint_id) {
                known.pc_name = pc_name;
                known.addresses = addresses;
                return Ok(known.clone());
            }
            let device = Device { id: endpoint_id.into(), kind: Kind::Pc, name, pc_name, added_at: now(), server: None, addresses, lock_service: None };
            d.devices.push(device.clone());
            Ok(device)
        })?;
        Ok(self.show(&device))
    }
}
