// SPDX-License-Identifier: GPL-3.0-or-later

//! The network side of PC to PC: one socket, discovery on the local network, and requests to a paired PC.
//! No relay, no port mapping and no lookup service: nothing here talks to computers of iroh's makers.

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::future::BoxFuture;
use futures_util::StreamExt;
use iroh::address_lookup::UserData;
use iroh::endpoint::{presets, BindOpts, Connection, ConnectionError, EndpointClosed, NetReportConfig, PortmapperConfig, QuicTransportConfig, VarInt};
use iroh::{Endpoint, EndpointAddr, EndpointId, RelayMode, SecretKey, TransportAddr};
use iroh_mdns_address_lookup::{DiscoveryEvent, MdnsAddressLookup};
use serde_json::{json, Value};
use tokio::time::{sleep, timeout, Instant};

use super::{clean_name, error, lock, other, read_answer, Code, FoundPc, Kind, Remote, RemoteError, RemoteHello, Result, MAX_REPLY, MAX_REQUEST};

pub const REMOTE_ALPN: &[u8] = b"nettle/remote/1";
pub const PAIR_ALPN: &[u8] = b"nettle/pair/1";
const SERVICE_NAME: &str = "nettle";
/// Discovery needs a moment before the first list is worth showing.
const DISCOVERY_TIME: Duration = Duration::from_secs(3);
const CONNECT_TIME: Duration = Duration::from_secs(12);
const ANSWER_TIME: Duration = Duration::from_secs(15);
const CHECK_EVERY: Duration = Duration::from_secs(30);
const IDLE_TIME: Duration = Duration::from_secs(60);
pub const PARALLEL_REQUESTS: u32 = 4;

/// Why the controlled PC ended a connection.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Close {
    Done = 0,
    NotPaired = 1,
    Off = 2,
    Replaced = 3,
    NoCode = 4,
    Busy = 5,
    WrongCode = 6,
}

pub fn close(conn: &Connection, why: Close) {
    conn.close(VarInt::from_u32(why as u32), b"");
}

pub fn closed_with(reason: &ConnectionError, why: Close) -> bool {
    matches!(reason, ConnectionError::ApplicationClosed(c) if c.error_code == VarInt::from_u32(why as u32))
}

pub type Found = Arc<Mutex<BTreeMap<String, (FoundPc, Vec<SocketAddr>)>>>;

/// The open socket and everything that belongs to it.
pub struct Net {
    pub endpoint: Endpoint,
    /// PCs that currently say that they allow remote control.
    pub found: Found,
    since: Instant,
    /// Whether this PC announces itself. `None` until discovery is set up.
    announced: Option<bool>,
    /// Whether the service has let Nettle through Windows Firewall.
    allowed: bool,
    /// Cloned by every connection that this PC opened, to know when the socket is unused.
    in_use: Arc<()>,
    last_used: Instant,
}

impl Net {
    fn addresses(conn: &Connection) -> Vec<SocketAddr> {
        let paths = conn.paths();
        paths.iter().filter_map(|p| if let TransportAddr::Ip(ip) = p.remote_addr() { Some(*ip) } else { None }).take(8).collect()
    }

    /// Announces this PC, or stops announcing it. The lookup cannot be switched, so it is replaced.
    fn announce(&mut self, name: Option<&str>) {
        if self.announced == Some(name.is_some()) {
            return;
        }
        let Ok(services) = self.endpoint.address_lookup() else { return };
        self.endpoint.set_user_data_for_address_lookup(name.and_then(|n| UserData::try_from(n.to_string()).ok()));
        services.clear();
        lock(&self.found).clear();
        self.since = Instant::now();
        // Without discovery, paired PCs are still found at their last address.
        let Ok(mdns) = MdnsAddressLookup::builder().advertise(name.is_some()).service_name(SERVICE_NAME).build(self.endpoint.id()) else { return };
        self.announced = Some(name.is_some());
        services.add(mdns.clone());
        let found = Arc::clone(&self.found);
        tokio::spawn(async move {
            let mut events = mdns.subscribe().await;
            // The stream ends when the lookup is replaced.
            drop(mdns);
            while let Some(event) = events.next().await {
                match event {
                    DiscoveryEvent::Discovered { endpoint_info, .. } => {
                        let id = endpoint_info.endpoint_id.to_string();
                        let name = clean_name(endpoint_info.user_data().map_or("", |d| d.as_ref()), "Unnamed PC");
                        let addresses = endpoint_info.ip_addrs().copied().collect();
                        let mut found = lock(&found);
                        // Anyone on the network can announce any number of PCs.
                        if found.len() < 200 {
                            found.insert(id.clone(), (FoundPc { endpoint_id: id, name }, addresses));
                        }
                    }
                    DiscoveryEvent::Expired { endpoint_id } => { lock(&found).remove(&endpoint_id.to_string()); }
                    _ => {}
                }
            }
        });
    }
}

pub(super) async fn bind(key: SecretKey, port: u16, loopback: bool) -> Result<Endpoint, String> {
    let transport = QuicTransportConfig::builder()
        .max_concurrent_bidi_streams(PARALLEL_REQUESTS.into())
        .max_concurrent_uni_streams(0u32.into())
        .build();
    let v4 = if loopback { Ipv4Addr::LOCALHOST } else { Ipv4Addr::UNSPECIFIED };
    let mut builder = Endpoint::builder(presets::Minimal)
        .secret_key(key)
        .alpns(vec![REMOTE_ALPN.to_vec(), PAIR_ALPN.to_vec()])
        .relay_mode(RelayMode::Disabled)
        .portmapper_config(PortmapperConfig::Disabled)
        .net_report_config(NetReportConfig::minimal())
        .transport_config(transport)
        .clear_ip_transports()
        .bind_addr(SocketAddrV4::new(v4, port))
        .map_err(|e| e.to_string())?;
    if !loopback {
        let v6 = SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, port, 0, 0);
        builder = builder.bind_addr_with_opts(v6, BindOpts::default().set_is_required(false)).map_err(|e| e.to_string())?;
    }
    builder.bind().await.map_err(|e| e.to_string())
}

/// Outside the range that Windows gives to other programs on request.
fn random_port() -> Option<u16> {
    getrandom::u32().ok().map(|n| 20_000 + (n % 29_000) as u16)
}

impl Remote {
    /// Opens the socket if it is closed, and applies whether this PC can be found and reached.
    pub(super) async fn open_net(self: &Arc<Self>) -> Result<tokio::sync::MappedMutexGuard<'_, Net>> {
        let mut slot = self.net.lock().await;
        if slot.is_none() {
            // Before the socket opens. Otherwise Windows asks the user about the firewall.
            let allowed = self.service.set_remote_access(true).await.is_ok();
            let key = self.store.secret_key()?;
            let port = self.store.read(|d| d.port);
            let wanted = port.or_else(random_port).unwrap_or(0);
            let mut endpoint = bind(key.clone(), wanted, self.options.loopback).await;
            // The last connections can hold a socket that was just closed a little longer.
            for _ in 0..5 {
                if endpoint.is_ok() || port.is_none() {
                    break;
                }
                sleep(Duration::from_millis(100)).await;
                endpoint = bind(key.clone(), wanted, self.options.loopback).await;
            }
            let endpoint = match endpoint {
                Ok(endpoint) => {
                    if port.is_none() && wanted != 0 {
                        self.store.update(|d| { d.port = Some(wanted); Ok(()) })?;
                    }
                    endpoint
                }
                // Another program uses the port.
                Err(_) => bind(key, 0, self.options.loopback).await.map_err(|e| other(format!("Nettle could not open a network port: {e}")))?,
            };
            let net = Net { endpoint: endpoint.clone(), found: Found::default(), since: Instant::now(), announced: None, allowed, in_use: Arc::new(()), last_used: Instant::now() };
            *slot = Some(net);
            tokio::spawn(Arc::clone(self).accept(endpoint.clone()));
            tokio::spawn(Arc::clone(self).watch_net(endpoint.closed()));
        }
        let mut net = tokio::sync::MutexGuard::map(slot, |n| n.as_mut().expect("opened above"));
        net.last_used = Instant::now();
        if !self.options.loopback {
            net.announce(self.is_reachable().then_some(self.name.as_str()));
        }
        Ok(net)
    }

    /// Starts or stops announcing this PC, if the socket is open.
    pub(super) async fn update_net(self: &Arc<Self>) {
        let is_open = self.net.lock().await.is_some();
        if is_open {
            let _ = self.open_net().await;
        }
    }

    /// While the socket is open: follows changes of the network, and closes the socket once nothing needs it.
    /// Holds no `Endpoint`, because the port stays taken as long as one exists.
    fn watch_net(self: Arc<Self>, closed: EndpointClosed) -> BoxFuture<'static, ()> {
        Box::pin(async move {
            let mut closed = std::pin::pin!(closed);
            while timeout(CHECK_EVERY, closed.as_mut()).await.is_err() {
                self.check_network().await;
                self.close_unused_net(false).await;
                // The service may have started after this app.
                if let Some(net) = self.net.lock().await.as_mut().filter(|n| !n.allowed) {
                    net.allowed = self.service.set_remote_access(true).await.is_ok();
                }
            }
        })
    }

    /// Closes the socket and the firewall if neither hosting nor a connection needs them.
    /// `now` skips the pause that lets a search or a reconnect use the same socket again.
    pub(super) async fn close_unused_net(self: &Arc<Self>, now: bool) {
        let mut slot = self.net.lock().await;
        if self.store.read(|d| d.host_enabled) {
            return;
        }
        if let Some(net) = &*slot {
            if Arc::strong_count(&net.in_use) > 1 || !(now || net.last_used.elapsed() > IDLE_TIME) {
                return;
            }
        } else if !now {
            return;
        }
        if let Some(net) = slot.take() {
            net.endpoint.close().await;
        }
        if !self.store.read(|d| d.devices.iter().any(|d| d.kind == Kind::Pc)) {
            let _ = self.service.set_remote_access(false).await;
        }
    }

    /// PCs on this network that allow remote control.
    pub async fn find_pcs(self: &Arc<Self>) -> Result<Vec<FoundPc>> {
        let (found, since) = {
            let net = self.open_net().await?;
            (Arc::clone(&net.found), net.since)
        };
        tokio::time::sleep_until(since + DISCOVERY_TIME).await;
        let mut pcs: Vec<_> = lock(&found).values().map(|(pc, _)| pc.clone()).collect();
        pcs.sort_by_key(|pc| pc.name.to_lowercase());
        Ok(pcs)
    }

    /// Connects to a PC by its id, trying its last known addresses along with discovery.
    pub(super) async fn dial(self: &Arc<Self>, id: &str, name: &str, alpn: &[u8]) -> Result<Dialed> {
        let peer: EndpointId = id.parse().map_err(|_| other("This PC has an unreadable id. Remove it and pair again."))?;
        let (endpoint, in_use, mut addresses) = {
            let net = self.open_net().await?;
            let found = lock(&net.found).get(id).map(|(_, a)| a.clone()).unwrap_or_default();
            (net.endpoint.clone(), Arc::clone(&net.in_use), found)
        };
        self.store.read(|d| d.devices.iter().filter(|d| d.id == id).for_each(|d| addresses.extend(&d.addresses)));
        let target = EndpointAddr::from_parts(peer, addresses.into_iter().map(TransportAddr::Ip));
        let conn = match timeout(CONNECT_TIME, endpoint.connect(target, alpn)).await {
            Ok(Ok(conn)) => conn,
            _ => return Err(error(Code::Unreachable, format!("{name} did not answer. Check that it is on the same network, and that Nettle is open there with remote control turned on. A firewall on that PC can also keep this one out."))),
        };
        Ok(Dialed { addresses: Net::addresses(&conn), conn, _in_use: in_use })
    }
}

/// A connection that this PC opened.
pub struct Dialed {
    pub conn: Connection,
    /// Where the other PC answered.
    pub addresses: Vec<SocketAddr>,
    _in_use: Arc<()>,
}

impl Dialed {
    pub fn close(&self) {
        close(&self.conn, Close::Done);
    }
}

impl Drop for Dialed {
    fn drop(&mut self) {
        self.close();
    }
}

/// A connection to a paired PC.
pub struct PcLink {
    pub dialed: Dialed,
    name: String,
}

impl PcLink {
    pub fn new(dialed: Dialed, name: &str) -> Self {
        Self { dialed, name: name.into() }
    }

    pub async fn hello(&self) -> Result<RemoteHello> {
        let answer = self.ask(&json!({ "cmd": "hello" })).await?;
        RemoteHello::parse(&answer).unwrap_or_else(|| Err(other(format!("{} gave an answer that this app does not understand.", self.name))))
    }

    pub async fn ask(&self, request: &Value) -> Result<Value> {
        let request = request.to_string();
        if request.len() > MAX_REQUEST {
            return Err(other("The request is too long."));
        }
        let exchange = async {
            let (mut tx, mut rx) = self.dialed.conn.open_bi().await.ok()?;
            tx.write_all(request.as_bytes()).await.ok()?;
            tx.finish().ok()?;
            rx.read_to_end(MAX_REPLY).await.ok()
        };
        let reply = timeout(ANSWER_TIME, exchange).await.map_err(|_| other(format!("{} did not answer in time. Try again.", self.name)))?;
        let Some(reply) = reply else {
            // The reason can arrive just after the stream fails.
            let reason = timeout(Duration::from_secs(1), self.dialed.conn.closed()).await;
            return Err(reason.map_or_else(|_| other(format!("The answer of {} was cut off. Try again.", self.name)), |r| self.explain(&r)));
        };
        let mut reply = serde_json::from_slice::<Value>(&reply).unwrap_or_default();
        read_answer(&mut reply).map_err(|text| {
            let code = if text.contains("service is not running") { Code::NotRunning } else { Code::Other };
            error(code, text)
        })
    }

    pub async fn closed(&self) -> RemoteError {
        self.explain(&self.dialed.conn.closed().await)
    }

    fn explain(&self, reason: &ConnectionError) -> RemoteError {
        let name = &self.name;
        if closed_with(reason, Close::NotPaired) {
            error(Code::NotPaired, format!("{name} does not allow this PC any more. Pair the two PCs again."))
        } else if closed_with(reason, Close::Off) {
            other(format!("Remote control was turned off on {name}."))
        } else if closed_with(reason, Close::Replaced) {
            other(format!("Another Nettle window took over the connection to {name}."))
        } else {
            error(Code::Unreachable, format!("The connection to {name} was lost."))
        }
    }
}
