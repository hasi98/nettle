// SPDX-License-Identifier: GPL-3.0-or-later

//! This PC managing the lock of another one. The app on the other PC only passes the messages on,
//! and it runs as the person whose changes are locked. So its service checks our signature, and we check its key.

use super::lock_messages::{command_message, seal, to_hex, Challenge, MAX_PASSCODE, MIN_PASSCODE};
use serde_json::{json, Value};

use super::{other, Remote, Result};

const STRANGE: &str = "The answer of that PC could not be trusted. Lock it again from here, while you are at that PC.";

impl Remote {
    /// Sends a command that depends on a fresh challenge, signed with the key of this PC.
    pub(super) async fn send_signed(&self, id: &str, command: impl FnOnce(&Challenge) -> Result<Value>) -> Result<Value> {
        let challenge = self.send(id, &json!({ "cmd": "lock_challenge" })).await?;
        let challenge: Challenge = serde_json::from_value(challenge).map_err(|_| other(STRANGE))?;
        challenge.verify().map_err(|_| other(STRANGE))?;
        match self.device(id)?.lock_service {
            Some(known) if known != challenge.service => return Err(other(STRANGE)),
            Some(_) => {}
            // The first contact after the lock was set up.
            None => { self.change(id, |d| d.lock_service = Some(challenge.service.clone()))?; }
        }
        let command = command(&challenge)?.to_string();
        let message = command_message(&challenge.service, &challenge.nonce, &command).map_err(|_| other(STRANGE))?;
        let signature = to_hex(&self.store.secret_key()?.sign(&message).to_bytes());
        self.send(id, &json!({ "cmd": "signed", "command": command, "nonce": challenge.nonce, "signature": signature })).await
    }

    /// The lock of another PC. `mine` tells whether this PC manages it.
    pub async fn lock_status(&self, id: &str) -> Result<Value> {
        let mut lock = self.send(id, &json!({ "cmd": "lock" })).await?;
        let us = self.store.secret_key()?.public().to_string();
        lock["mine"] = (lock["owner"]["id"] == us.as_str()).into();
        Ok(lock)
    }

    /// Asks the user of the other PC to let an administrator lock it for this PC.
    pub async fn lock_request(&self, id: &str) -> Result<()> {
        self.send(id, &json!({ "cmd": "lock_request" })).await?;
        // A new lock comes with a new key.
        self.change(id, |d| d.lock_service = None)?;
        Ok(())
    }

    /// `None` leaves only this PC and administrators.
    pub async fn lock_passcode(&self, id: &str, passcode: Option<&str>) -> Result<()> {
        if let Some(problem) = passcode.and_then(passcode_problem) {
            return Err(other(problem));
        }
        let command = |challenge: &Challenge| {
            let sealed = passcode.map(|p| seal(challenge, p)).transpose().map_err(|_| other(STRANGE))?;
            Ok(json!({ "cmd": "lock_passcode", "sealed": sealed }))
        };
        self.send_signed(id, command).await.map(|_| ())
    }

    pub async fn lock_off(&self, id: &str) -> Result<()> {
        self.send_signed(id, |_| Ok(json!({ "cmd": "lock_off" }))).await?;
        self.change(id, |d| d.lock_service = None)?;
        Ok(())
    }
}

pub fn passcode_problem(passcode: &str) -> Option<String> {
    let length = passcode.chars().count();
    if length < MIN_PASSCODE {
        return Some(format!("The passcode needs at least {MIN_PASSCODE} characters."));
    }
    (length > MAX_PASSCODE).then(|| format!("The passcode can have at most {MAX_PASSCODE} characters."))
}
