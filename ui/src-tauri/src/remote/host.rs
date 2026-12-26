// SPDX-License-Identifier: GPL-3.0-or-later

//! This PC being seen or controlled by paired PCs. Off until the user turns it on.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use iroh::endpoint::{Connection, Incoming, RecvStream, SendStream};
use iroh::{Endpoint, EndpointId};
use serde_json::{json, Value};
use tokio::sync::{oneshot, OwnedSemaphorePermit, Semaphore};
use tokio::time::{sleep, sleep_until, timeout, Instant};

use super::answers::{after, answer, After, Greeter};
use super::net::{close, Close, PAIR_ALPN, PARALLEL_REQUESTS, REMOTE_ALPN};
use super::pairing::{new_code, Broken, Shown, DECISION_TIME, STEP_TIME};
use super::store::Controller;
use super::{
    lock, now, other, random_id, Access, HostStatus, LockRequest, PairingCode, PairingRequest, Remote, RemoteController, Result, MAX_REPLY, MAX_REQUEST,
};

const MAX_TRIES: u8 = 5;
/// Strangers can start connections too. More than this at once are turned away.
const MAX_HANDSHAKES: usize = 16;
const REQUEST_GAP: Duration = Duration::from_millis(50);
/// How far a controller may run ahead of one request per `REQUEST_GAP`.
const BURST: Duration = Duration::from_secs(1);
const PUBLIC_NETWORK: &str = "Windows treats this network as public, so other PCs cannot connect. If this is your own network, set it to Private in Windows network settings.";

#[derive(Default)]
pub struct Host {
    /// Why the network port could not be opened.
    error: Option<String>,
    public_network: bool,
    code: Option<ShownCode>,
    request: Option<Waiting>,
    /// The paired PC that asked to manage this one, until the user answers.
    lock_request: Option<LockRequest>,
    /// Open connections by endpoint id.
    live: HashMap<String, Connection>,
    limits: HashMap<String, Arc<Limits>>,
}

struct ShownCode {
    code: String,
    expires_at: i64,
    expires: Instant,
    wrong: u8,
}

/// A PC that proved the code and waits for this user.
struct Waiting {
    id: String,
    name: String,
    conn: Connection,
    decision: oneshot::Sender<Access>,
}

struct Limits {
    slots: Arc<Semaphore>,
    next: Mutex<Instant>,
}

impl Default for Limits {
    fn default() -> Self {
        Self { slots: Arc::new(Semaphore::new(PARALLEL_REQUESTS as usize)), next: Mutex::new(Instant::now()) }
    }
}

impl Limits {
    /// Slows a controller down to about 20 requests a second.
    async fn pace(&self) {
        let turn = {
            let mut next = lock(&self.next);
            let turn = (*next).max(Instant::now());
            *next = turn + REQUEST_GAP;
            turn
        };
        if let Some(start) = turn.checked_sub(BURST) {
            sleep_until(start).await;
        }
    }
}

/// Whether Windows Firewall keeps other PCs out here. Its rule for Nettle only covers domain and private networks.
/// An unknown network counts as fine, so that a stopped service does not end remote control.
fn is_public_only(network_types: Option<i64>) -> bool {
    network_types.is_some_and(|types| types & 4 != 0 && types & 3 == 0)
}

impl Remote {
    pub fn host_status(&self) -> HostStatus {
        let host = lock(&self.host);
        let enabled = self.store.read(|d| d.host_enabled);
        let public = (enabled && host.public_network).then(|| PUBLIC_NETWORK.to_string());
        HostStatus {
            enabled,
            name: self.name.clone(),
            error: public.or_else(|| host.error.clone()).or_else(|| self.store.problem()),
            pairing: host.code.as_ref().filter(|c| c.expires > Instant::now()).map(|c| PairingCode { code: c.code.clone(), expires_at: c.expires_at }),
            request: host.request.as_ref().map(|r| PairingRequest { id: r.id.clone(), name: r.name.clone() }),
            lock_request: host.lock_request.clone(),
            controllers: self.store.read(|d| d.controllers.iter().map(|c| RemoteController {
                id: c.id.clone(),
                name: c.name.clone(),
                access: c.access,
                paired_at: c.paired_at,
                last_seen: c.last_seen,
                connected: host.live.contains_key(&c.id),
            }).collect()),
        }
    }

    fn host_changed(&self) -> HostStatus {
        let status = self.host_status();
        self.emit("nettle:remote-host", &status);
        status
    }

    /// Whether other PCs may connect right now.
    pub(super) fn is_reachable(&self) -> bool {
        self.store.read(|d| d.host_enabled) && !lock(&self.host).public_network
    }

    pub async fn host_enable(self: &Arc<Self>, enabled: bool) -> Result<HostStatus> {
        self.store.update(|d| { d.host_enabled = enabled; Ok(()) })?;
        if enabled {
            self.start_hosting().await;
        } else {
            self.turn_away();
            lock(&self.host).error = None;
            // A connection to another PC can keep the socket open.
            self.update_net().await;
            self.close_unused_net(true).await;
        }
        Ok(self.host_changed())
    }

    /// Opens the network for others. A failure is shown in the status.
    pub(super) async fn start_hosting(self: &Arc<Self>) {
        self.check_network().await;
        let error = self.open_net().await.err().map(|e| e.message);
        lock(&self.host).error = error;
        self.host_changed();
    }

    /// Hides this PC on public networks and brings it back on others.
    pub(super) async fn check_network(self: &Arc<Self>) {
        if !self.store.read(|d| d.host_enabled) {
            return;
        }
        let public = is_public_only(self.service.network_types().await);
        if std::mem::replace(&mut lock(&self.host).public_network, public) == public {
            return;
        }
        if public {
            self.turn_away();
        }
        self.update_net().await;
        self.host_changed();
    }

    /// Ends every connection and any pairing.
    pub(super) fn turn_away(&self) {
        let mut host = lock(&self.host);
        host.code = None;
        host.live.drain().for_each(|(_, conn)| close(&conn, Close::Off));
        if let Some(waiting) = host.request.take() {
            close(&waiting.conn, Close::Off);
        }
    }

    pub fn host_start_pairing(&self) -> Result<HostStatus> {
        if !self.store.read(|d| d.host_enabled) {
            return Err(other("Turn on remote control of this PC first."));
        }
        if !self.is_reachable() {
            return Err(other(PUBLIC_NETWORK));
        }
        let code = new_code()?;
        let valid = self.options.code_time;
        let mut host = lock(&self.host);
        host.request = None;
        host.code = Some(ShownCode { code, expires_at: now() + valid.as_secs() as i64, expires: Instant::now() + valid, wrong: 0 });
        drop(host);
        Ok(self.host_changed())
    }

    pub fn host_stop_pairing(&self) -> HostStatus {
        let mut host = lock(&self.host);
        host.code = None;
        host.request = None;
        drop(host);
        self.host_changed()
    }

    /// The user's answer to a PC that typed the right code. `None` refuses.
    pub fn host_answer(&self, request_id: &str, access: Option<Access>) -> Result<HostStatus> {
        let waiting = lock(&self.host).request.take_if(|r| r.id == request_id);
        let Some(waiting) = waiting.filter(|w| w.conn.close_reason().is_none()) else {
            self.host_changed();
            return Err(other("The other PC is not waiting any more. Start again with a new code."));
        };
        if let Some(access) = access {
            let id = waiting.conn.remote_id().to_string();
            let saved = self.store.update(|d| {
                d.controllers.retain(|c| c.id != id);
                d.controllers.push(Controller { id, name: waiting.name, access, paired_at: now(), last_seen: None });
                Ok(())
            });
            if let Err(e) = saved {
                self.host_changed();
                return Err(e);
            }
            let _ = waiting.decision.send(access);
        }
        Ok(self.host_changed())
    }

    fn ask_for_lock(&self, id: &str) {
        let name = self.store.read(|d| d.controllers.iter().find(|c| c.id == id).map(|c| c.name.clone()));
        lock(&self.host).lock_request = name.map(|name| LockRequest { id: id.into(), name });
        self.host_changed();
    }

    /// The PC to lock this one for, if the user agreed to the request that is shown.
    pub fn host_take_lock_request(&self, id: &str) -> Option<LockRequest> {
        let request = lock(&self.host).lock_request.take_if(|r| r.id == id);
        self.host_changed();
        request
    }

    /// Refuses to let go of the managing PC while Nettle is locked. The files of this app belong to the
    /// user, so this only stops the buttons. What must hold is in the service.
    pub async fn host_check_lock(&self, of: Option<&str>) -> Result<()> {
        let Ok(state) = self.service.lock_status().await else { return Ok(()) };
        let is_closed = state["locked"] == true && state["open_until"].is_null();
        if !is_closed || state["owner"].is_null() || of.is_some_and(|id| state["owner"]["id"] != id) {
            return Ok(());
        }
        self.emit("nettle:locked", &"main");
        Err(other(nettle_lock::LOCKED))
    }

    pub fn host_set_access(&self, id: &str, access: Access) -> Result<HostStatus> {
        self.store.update(|d| {
            let controller = d.controllers.iter_mut().find(|c| c.id == id).ok_or_else(|| other("This PC is no longer paired."))?;
            controller.access = access;
            Ok(())
        })?;
        Ok(self.host_changed())
    }

    pub fn host_forget(&self, id: &str) -> Result<HostStatus> {
        self.store.update(|d| { d.controllers.retain(|c| c.id != id); Ok(()) })?;
        let mut host = lock(&self.host);
        host.limits.remove(id);
        host.lock_request.take_if(|r| r.id == id);
        if let Some(conn) = host.live.remove(id) {
            close(&conn, Close::NotPaired);
        }
        drop(host);
        Ok(self.host_changed())
    }

    /// Runs as long as the socket is open. Always takes connections, so that none pile up while hosting is off.
    pub(super) async fn accept(self: Arc<Self>, endpoint: Endpoint) {
        let handshakes = Arc::new(Semaphore::new(MAX_HANDSHAKES));
        while let Some(incoming) = endpoint.accept().await {
            let slot = Arc::clone(&handshakes).try_acquire_owned().ok().filter(|_| self.is_reachable());
            let Some(slot) = slot else {
                incoming.refuse();
                continue;
            };
            tokio::spawn(Arc::clone(&self).greet(incoming, endpoint.id(), slot));
        }
    }

    async fn greet(self: Arc<Self>, incoming: Incoming, us: EndpointId, handshake: OwnedSemaphorePermit) {
        let Ok(Ok(conn)) = timeout(STEP_TIME, incoming).await else { return };
        drop(handshake);
        if !self.is_reachable() {
            return close(&conn, Close::Off);
        }
        match conn.alpn() {
            REMOTE_ALPN => self.serve(conn).await,
            PAIR_ALPN => {
                let Ok(_only_one) = self.pairing.try_lock() else { return close(&conn, Close::Busy) };
                match self.pair_with(&conn, us).await {
                    Ok(()) => { let _ = timeout(STEP_TIME, conn.closed()).await; }
                    Err(why) => close(&conn, why),
                }
            }
            _ => {}
        }
    }

    async fn pair_with(&self, conn: &Connection, us: EndpointId) -> Result<(), Close> {
        let usable = |c: &&mut ShownCode| c.expires > Instant::now();
        let code = lock(&self.host).code.as_mut().filter(usable).map(|c| c.code.clone()).ok_or(Close::NoCode)?;
        let mut exchange = Shown::exchange(conn, us, &code).await.map_err(|Broken| Close::Done)?;
        {
            let mut host = lock(&self.host);
            // The user may have replaced or stopped the code in the meantime.
            let shown = host.code.as_mut().filter(usable).filter(|c| c.code == code).ok_or(Close::NoCode)?;
            let is_right = exchange.is_right();
            shown.wrong += u8::from(!is_right);
            if is_right || shown.wrong >= MAX_TRIES {
                host.code = None;
            }
            drop(host);
            self.host_changed();
            if !is_right {
                return Err(Close::WrongCode);
            }
        }
        let name = exchange.confirm().await.map_err(|Broken| Close::Done)?;

        let id = random_id().map_err(|_| Close::Done)?;
        let (decision, decided) = oneshot::channel();
        {
            let mut host = lock(&self.host);
            // A new code or turning remote control off ends an older attempt.
            let is_off = host.public_network || !self.store.read(|d| d.host_enabled);
            if is_off || host.code.is_some() || conn.close_reason().is_some() {
                return Err(Close::NoCode);
            }
            host.request = Some(Waiting { id: id.clone(), name, conn: conn.clone(), decision });
        }
        self.host_changed();
        let answer = tokio::select! {
            decision = decided => decision.map_err(|_| "The other user did not allow this PC."),
            () = sleep(DECISION_TIME) => Err("Nobody answered on the other PC. Try again."),
            _ = conn.closed() => Err(""),
        };
        if lock(&self.host).request.take_if(|r| r.id == id).is_some() {
            self.host_changed();
        }
        let reply = match answer {
            Ok(access) => json!({ "ok": { "name": self.name, "access": access } }),
            Err(why) => json!({ "error": why }),
        };
        exchange.reply(&reply).await.map_err(|Broken| Close::Done)
    }

    fn access(&self, id: &str) -> Option<Access> {
        self.store.read(|d| d.controllers.iter().find(|c| c.id == id).map(|c| c.access))
    }

    fn mark_seen(&self, id: &str) {
        let _ = self.store.update(|d| {
            d.controllers.iter_mut().filter(|c| c.id == id).for_each(|c| c.last_seen = Some(now()));
            Ok(())
        });
        self.host_changed();
    }

    /// Answers a paired PC until the connection ends.
    async fn serve(self: Arc<Self>, conn: Connection) {
        let id = conn.remote_id().to_string();
        if self.access(&id).is_none() {
            return close(&conn, Close::NotPaired);
        }
        let limits = {
            let mut host = lock(&self.host);
            if let Some(old) = host.live.insert(id.clone(), conn.clone()) {
                close(&old, Close::Replaced);
            }
            Arc::clone(host.limits.entry(id.clone()).or_default())
        };
        // Remote control may have been turned off just before the connection was in the list.
        if !self.is_reachable() {
            self.turn_away();
        }
        self.mark_seen(&id);
        loop {
            limits.pace().await;
            let Ok(slot) = Arc::clone(&limits.slots).acquire_owned().await else { break };
            let Ok((tx, rx)) = conn.accept_bi().await else { break };
            tokio::spawn(Arc::clone(&self).reply(conn.clone(), tx, rx, slot));
        }
        let is_last = {
            let mut host = lock(&self.host);
            let is_last = host.live.get(&id).is_none_or(|c| c.stable_id() == conn.stable_id());
            if is_last {
                host.live.remove(&id);
            }
            is_last
        };
        if is_last {
            self.mark_seen(&id);
        }
    }

    async fn reply(self: Arc<Self>, conn: Connection, mut tx: SendStream, mut rx: RecvStream, _slot: OwnedSemaphorePermit) {
        let answer = match timeout(STEP_TIME, rx.read_to_end(MAX_REQUEST)).await {
            Ok(Ok(request)) => {
                // Looked up for every request, so that a change applies to open connections at once.
                let Some(access) = self.access(&conn.remote_id().to_string()) else { return close(&conn, Close::NotPaired) };
                let us = Greeter { name: &self.name, can_control: access == Access::Control };
                let can_control = us.can_control;
                let answer = answer(&*self.service, &request, us).await;
                match after(&request) {
                    // The Firewall page of this PC may be open. Also after an error: a part may be done.
                    After::Refresh if can_control => self.emit("nettle:firewall-changed", &()),
                    After::AskForLock if answer.is_ok() => self.ask_for_lock(&conn.remote_id().to_string()),
                    _ => {}
                }
                answer
            }
            Ok(Err(_)) => Err("The request is too long.".into()),
            Err(_) => return,
        };
        let text = |answer: Result<Value, String>| match answer {
            Ok(value) => json!({ "ok": value }).to_string(),
            Err(error) => json!({ "error": error }).to_string(),
        };
        let mut reply = text(answer);
        if reply.len() > MAX_REPLY {
            reply = text(Err("The answer is too long. Ask for fewer days or for one app.".into()));
        }
        let send = async {
            tx.write_all(reply.as_bytes()).await.ok()?;
            tx.finish().ok()
        };
        let _ = timeout(STEP_TIME, send).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stays_hidden_only_where_every_network_is_public() {
        for (types, hidden) in [
            (Some(4), true),
            (Some(1), false),
            (Some(2), false),
            (Some(1 | 4), false),
            (Some(2 | 4), false),
            (Some(1 | 2 | 4), false),
            // The service could not be asked, or knows no network.
            (Some(0), false),
            (None, false),
        ] {
            assert_eq!(is_public_only(types), hidden, "{types:?}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn slows_down_after_a_burst() {
        let limits = Limits::default();
        let start = Instant::now();
        for _ in 0..21 { limits.pace().await; }
        assert_eq!(start.elapsed(), Duration::ZERO);
        for _ in 0..40 { limits.pace().await; }
        let took = start.elapsed();
        assert!(took > Duration::from_millis(1900) && took < Duration::from_millis(2100), "{took:?}");
    }
}
