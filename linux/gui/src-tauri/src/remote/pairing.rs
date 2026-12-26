// SPDX-License-Identifier: GPL-3.0-or-later

//! Pairing with an 8-digit code. SPAKE2 turns the code and both endpoint ids into a key, so that
//! someone in between can neither test codes offline nor pass the exchange on.
//! Then each side proves that it has the same key, starting with the one that typed the code.

use std::future::Future;
use std::time::Duration;

use hmac::{Hmac, Mac};
use iroh::endpoint::{Connection, RecvStream, SendStream};
use iroh::EndpointId;
use serde_json::{json, Value};
use sha2::Sha256;
use spake2::{Ed25519Group, Identity, Password, Spake2};
use tokio::time::timeout;

use super::net::{closed_with, Close};
use super::{clean_name, clean_text, other, Access, RemoteError, Result};

/// For every step that does not wait for a person.
pub const STEP_TIME: Duration = Duration::from_secs(10);
/// How long the controlled PC waits for its user.
pub const DECISION_TIME: Duration = Duration::from_secs(120);
const MAX_MESSAGE: usize = 4096;
const TYPED: &[u8] = b"nettle/pair/1 typed";
const SHOWED: &[u8] = b"nettle/pair/1 showed";

/// Eight digits, each value equally likely.
pub fn new_code() -> Result<String> {
    loop {
        let n = getrandom::u32().map_err(|e| other(format!("The system gave no random numbers: {e}")))?;
        if n < 4_200_000_000 {
            return Ok(format!("{:08}", n % 100_000_000));
        }
    }
}

fn start(code: &str, showed: EndpointId, typed: EndpointId, is_typed: bool) -> (Spake2<Ed25519Group>, Vec<u8>) {
    let (password, showed, typed) = (Password::new(code), Identity::new(showed.as_bytes()), Identity::new(typed.as_bytes()));
    if is_typed { Spake2::start_b(&password, &showed, &typed) } else { Spake2::start_a(&password, &showed, &typed) }
}

fn proof(key: &[u8], who: &[u8]) -> Hmac<Sha256> {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC takes keys of any length");
    mac.update(who);
    mac
}

/// The end of a failed step: too slow, the wrong size or a lost connection.
#[derive(Debug)]
pub struct Broken;

async fn step<T, E>(work: impl Future<Output = Result<T, E>>) -> Result<T, Broken> {
    timeout(STEP_TIME, work).await.map_err(|_| Broken)?.map_err(|_| Broken)
}

/// The exchange as seen by the PC that shows the code.
pub struct Shown {
    key: Vec<u8>,
    typed_proof: [u8; 32],
    tx: SendStream,
    rx: RecvStream,
}

impl Shown {
    pub async fn exchange(conn: &Connection, us: EndpointId, code: &str) -> Result<Self, Broken> {
        let (mut tx, mut rx) = step(conn.accept_bi()).await?;
        let mut theirs = [0u8; 33];
        step(rx.read_exact(&mut theirs)).await?;
        let (state, ours) = start(code, us, conn.remote_id(), false);
        step(tx.write_all(&ours)).await?;
        let key = state.finish(&theirs).map_err(|_| Broken)?;
        let mut typed_proof = [0u8; 32];
        step(rx.read_exact(&mut typed_proof)).await?;
        Ok(Self { key, typed_proof, tx, rx })
    }

    /// Whether the other side typed the right code. Takes equally long for every wrong proof.
    pub fn is_right(&self) -> bool {
        proof(&self.key, TYPED).verify_slice(&self.typed_proof).is_ok()
    }

    /// Proves the code to the other side, and reads the name of the PC. Only after `is_right`.
    pub async fn confirm(&mut self) -> Result<String, Broken> {
        step(self.tx.write_all(&proof(&self.key, SHOWED).finalize().into_bytes())).await?;
        let message = step(self.rx.read_to_end(MAX_MESSAGE)).await?;
        let message: Value = serde_json::from_slice(&message).map_err(|_| Broken)?;
        Ok(clean_name(message["name"].as_str().unwrap_or_default(), "Unnamed PC"))
    }

    pub async fn reply(&mut self, reply: &Value) -> Result<(), Broken> {
        step(self.tx.write_all(reply.to_string().as_bytes())).await?;
        self.tx.finish().map_err(|_| Broken)
    }
}

/// Runs the exchange on the PC where the code was typed. Returns the name and access that the other user gave.
pub async fn type_code(conn: &Connection, us: EndpointId, our_name: &str, code: &str) -> Result<(String, Access)> {
    let failed = |_: Broken| explain(conn);
    let (mut tx, mut rx) = step(conn.open_bi()).await.map_err(failed)?;
    let (state, ours) = start(code, conn.remote_id(), us, true);
    step(tx.write_all(&ours)).await.map_err(failed)?;
    let mut theirs = [0u8; 33];
    if step(rx.read_exact(&mut theirs)).await.is_err() {
        return Err(closing(conn).await);
    }
    let key = state.finish(&theirs).map_err(|_| other("The other PC sent something unexpected. Try again."))?;
    step(tx.write_all(&proof(&key, TYPED).finalize().into_bytes())).await.map_err(failed)?;
    let mut showed_proof = [0u8; 32];
    if step(rx.read_exact(&mut showed_proof)).await.is_err() {
        return Err(closing(conn).await);
    }
    if proof(&key, SHOWED).verify_slice(&showed_proof).is_err() {
        return Err(other("The other PC could not prove that it showed this code. Someone may be interfering. Try again with a new code."));
    }
    step(tx.write_all(json!({ "name": our_name }).to_string().as_bytes())).await.map_err(failed)?;
    let _ = tx.finish();
    let reply = match timeout(DECISION_TIME + STEP_TIME, rx.read_to_end(MAX_MESSAGE)).await {
        Ok(Ok(reply)) => reply,
        Ok(Err(_)) => return Err(closing(conn).await),
        Err(_) => return Err(other("Nobody answered on the other PC. Try again.")),
    };
    let reply: Value = serde_json::from_slice(&reply).unwrap_or_default();
    if let Some(error) = reply["error"].as_str() {
        return Err(other(clean_text(error)));
    }
    let access = serde_json::from_value(reply["ok"]["access"].clone()).map_err(|_| other("The other PC sent something unexpected. Try again."))?;
    Ok((clean_name(reply["ok"]["name"].as_str().unwrap_or_default(), "Unnamed PC"), access))
}

/// The reason can arrive just after the stream fails.
async fn closing(conn: &Connection) -> RemoteError {
    let _ = timeout(Duration::from_secs(1), conn.closed()).await;
    explain(conn)
}

fn explain(conn: &Connection) -> RemoteError {
    let reason = conn.close_reason();
    let is = |why| reason.as_ref().is_some_and(|r| closed_with(r, why));
    other(if is(Close::WrongCode) {
        "The code is wrong. Compare it with the code on the other PC and try again."
    } else if is(Close::NoCode) {
        "The other PC shows no code that still works. Make a new code there and try again."
    } else if is(Close::Busy) {
        "The other PC is busy pairing with another computer. Try again in a moment."
    } else if is(Close::Off) {
        "Remote control was turned off on the other PC."
    } else {
        "The connection to the other PC was lost. Try again."
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use iroh::SecretKey;

    #[test]
    fn codes_have_eight_digits_and_differ() {
        let codes: std::collections::HashSet<_> = (0..200).map(|_| new_code().unwrap()).collect();
        assert!(codes.len() > 190 && codes.iter().all(|c| c.len() == 8 && c.bytes().all(|b| b.is_ascii_digit())));
    }

    /// The keys that both sides get, given who each side believes to talk to.
    fn keys(codes: [&str; 2], showed: [EndpointId; 2], typed: [EndpointId; 2]) -> [Vec<u8>; 2] {
        let (a, to_b) = start(codes[0], showed[0], typed[0], false);
        let (b, to_a) = start(codes[1], showed[1], typed[1], true);
        [a.finish(&to_a).unwrap(), b.finish(&to_b).unwrap()]
    }

    #[test]
    fn both_sides_agree_only_with_the_same_code_and_ids() {
        let [showed, typed, middle] = [1u8, 2, 3].map(|n| SecretKey::from_bytes(&[n; 32]).public());
        let agree = |[a, b]: [Vec<u8>; 2]| a == b;
        assert!(agree(keys(["12345678"; 2], [showed; 2], [typed; 2])));
        assert!(!agree(keys(["12345678", "12345679"], [showed; 2], [typed; 2])));
        // Someone in between who passes the messages on has another id on each side.
        assert!(!agree(keys(["12345678"; 2], [showed, middle], [middle, typed])));
        // A proof cannot be sent back to its sender.
        let [key, _] = keys(["12345678"; 2], [showed; 2], [typed; 2]);
        assert!(proof(&key, SHOWED).verify_slice(&proof(&key, TYPED).finalize().into_bytes()).is_err());
    }
}
