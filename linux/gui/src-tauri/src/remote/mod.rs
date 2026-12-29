// SPDX-License-Identifier: GPL-3.0-or-later

//! Remote: see and control Nettle on Linux servers (over SSH) and on other PCs (over iroh).
//! The same as in the Windows app, so that both understand each other. The messages are described in
//! `Docs/remote-protocol.md` of that version, the types in `gui/src/remoteTypes.ts`.

mod answers;
pub mod commands;
mod firewall;
mod host;
mod host_keys;
mod icon_store;
mod lines;
mod local_net;
mod lock_messages;
mod locking;
mod manager;
mod net;
mod pairing;
mod private;
mod ssh;
mod store;
#[cfg(test)]
mod tests;

pub use answers::LocalService;
pub use icon_store::is_icon;
pub use lock_messages::LOCKED;
pub use locking::passcode_problem;
pub use manager::{Options, Remote};

use std::sync::{Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::Value;

const MAX_REQUEST: usize = 512 * 1024;
const MAX_REPLY: usize = 4 * 1024 * 1024;
const VIEW_ONLY: &str = "This connection is view only.";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Code {
    SshMissing,
    HostKeyUnknown,
    HostKeyChanged,
    AuthFailed,
    Unreachable,
    NotInstalled,
    Outdated,
    NotRunning,
    NoPermission,
    NotPaired,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RemoteError {
    pub code: Code,
    pub message: String,
}

type Result<T, E = RemoteError> = std::result::Result<T, E>;

fn error(code: Code, message: impl Into<String>) -> RemoteError {
    RemoteError { code, message: message.into() }
}

fn other(message: impl Into<String>) -> RemoteError {
    error(Code::Other, message)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Os {
    Linux,
    Windows,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RemoteHello {
    pub version: String,
    pub os: Os,
    pub name: String,
    pub can_control: bool,
}

impl RemoteHello {
    /// `None` if this is not a greeting at all.
    fn parse(greeting: &Value) -> Option<Result<Self>> {
        let protocol = greeting["nettle_bridge"].as_u64()?;
        if protocol != 1 {
            return Some(Err(error(
                Code::Outdated,
                "The other side runs a newer Nettle than this app understands. Update Nettle on this PC.",
            )));
        }
        Some(Ok(Self {
            version: clean_name(greeting["version"].as_str().unwrap_or_default(), "unknown"),
            os: if greeting["os"] == "windows" { Os::Windows } else { Os::Linux },
            name: clean_name(greeting["name"].as_str().unwrap_or_default(), "Unnamed"),
            can_control: greeting["can_control"] == true,
        }))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum RemoteState {
    Disconnected,
    Connecting,
    Connected { hello: RemoteHello },
    Error { error: RemoteError },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Access {
    View,
    Control,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Server,
    Pc,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerInput {
    #[serde(default)]
    pub name: String,
    pub host: String,
    #[serde(default)]
    pub user: String,
    /// Wider than a port, so that a wrong number gets an explanation.
    pub port: Option<i64>,
    pub identity_file: Option<String>,
    pub view_only: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct RemoteDevice {
    pub id: String,
    pub kind: Kind,
    pub name: String,
    pub address: String,
    pub added_at: i64,
    pub server: Option<ServerInput>,
    pub status: RemoteState,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HostKey {
    pub key_type: String,
    pub fingerprint: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FoundPc {
    pub endpoint_id: String,
    pub name: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct RemoteController {
    pub id: String,
    pub name: String,
    pub access: Access,
    pub paired_at: i64,
    pub last_seen: Option<i64>,
    pub connected: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct PairingCode {
    pub code: String,
    pub expires_at: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct PairingRequest {
    pub id: String,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LockRequest {
    /// The endpoint id of the PC that asks.
    pub id: String,
    pub name: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct HostStatus {
    pub enabled: bool,
    pub name: String,
    pub error: Option<String>,
    pub pairing: Option<PairingCode>,
    pub request: Option<PairingRequest>,
    pub lock_request: Option<LockRequest>,
    pub controllers: Vec<RemoteController>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
}

fn random_id() -> Result<String> {
    let mut bytes = [0u8; 8];
    getrandom::fill(&mut bytes).map_err(|e| other(format!("The system gave no random numbers: {e}")))?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

/// Characters that are invisible or that reorder the text around them.
fn is_hidden(c: char) -> bool {
    c.is_control() || matches!(c, '\u{ad}' | '\u{61c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}')
}

/// A name from the user or another computer, safe to show and to store.
fn clean_name(name: &str, fallback: &str) -> String {
    let visible: String = name.chars().map(|c| if c.is_whitespace() { ' ' } else { c }).filter(|c| !is_hidden(*c)).collect();
    let name: String = visible.split_whitespace().collect::<Vec<_>>().join(" ").chars().take(60).collect();
    if name.is_empty() { fallback.to_string() } else { name }
}

/// Text from another computer. Unlike a name it may be long and have several lines.
fn clean_text(text: &str) -> String {
    text.trim().chars().filter(|c| *c == '\n' || !is_hidden(*c)).take(1000).collect()
}

/// The `{"ok": ...}` or `{"error": "..."}` part of an answer.
fn read_answer(message: &mut Value) -> Result<Value, String> {
    if let Some(error) = message["error"].as_str() {
        return Err(clean_text(error));
    }
    message.get_mut("ok").map(Value::take).ok_or_else(|| "The answer could not be read.".to_string())
}
