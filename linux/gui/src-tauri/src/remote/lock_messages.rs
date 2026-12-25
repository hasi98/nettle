// SPDX-License-Identifier: GPL-3.0-or-later

//! What the Nettle service of a locked PC and the PC that manages it must agree on.
//! A copy of `linux/crates/nettle-lock`, which is the same on Windows: every byte must stay the same.
//! This app only manages others and leaves its own lock to the service, so the half of the service is here for the tests.
//!
//! The program that carries the messages runs as the user of the locked PC, so it is not trusted:
//! - The service gives out a [`Challenge`], signed with its own key.
//! - The managing PC signs the command together with that challenge. It works once.
//! - A passcode inside a command is encrypted, so that only the service can read it.

use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305, NONCE_LEN};
pub use ring::agreement::EphemeralPrivateKey;
use ring::agreement::{agree_ephemeral, UnparsedPublicKey, X25519};
use ring::hkdf::{Salt, HKDF_SHA256};
use ring::rand::SystemRandom;
#[cfg(test)]
use ring::rand::SecureRandom;
use ring::signature::{self, ED25519};
#[cfg(test)]
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde::{Deserialize, Serialize};

const CHALLENGE: &[u8] = b"nettle lock challenge 1\0";
const COMMAND: &[u8] = b"nettle lock command 1\0";
const PASSCODE: &[u8] = b"nettle lock passcode 1";

/// Passcodes shorter than this are too easy to guess.
pub const MIN_PASSCODE: usize = 6;
pub const MAX_PASSCODE: usize = 128;

/// What a locked PC answers to a change that did not come from the PC that manages it.
pub const LOCKED: &str = "Nettle is locked on this PC.";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Broken;

type Result<T, E = Broken> = std::result::Result<T, E>;

/// Keys, signatures and random numbers travel as lowercase hex.
pub fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn from_hex<const N: usize>(text: &str) -> Option<[u8; N]> {
    from_hex_any(text)?.try_into().ok()
}

fn from_hex_any(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).ok()).collect()
}

#[cfg(test)]
pub fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0; N];
    SystemRandom::new().fill(&mut bytes).map_err(|_| Broken)?;
    Ok(bytes)
}

/// Something new from the service that a command must be signed with.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Challenge {
    /// Who the service is. Stays the same as long as the lock.
    pub service: String,
    pub nonce: String,
    /// For encrypting a passcode.
    pub key: String,
    pub signature: String,
}

impl Challenge {
    /// `seed` is the secret of the service. The private key belongs to this challenge only.
    #[cfg(test)]
    pub fn new(seed: &[u8; 32]) -> Result<(Self, EphemeralPrivateKey)> {
        let identity = Ed25519KeyPair::from_seed_unchecked(seed).map_err(|_| Broken)?;
        let private = EphemeralPrivateKey::generate(&X25519, &SystemRandom::new()).map_err(|_| Broken)?;
        let key = private.compute_public_key().map_err(|_| Broken)?;
        let nonce = random::<32>()?;
        let signature = identity.sign(&[CHALLENGE, &nonce, key.as_ref()].concat());
        let challenge = Self {
            service: to_hex(identity.public_key().as_ref()),
            nonce: to_hex(&nonce),
            key: to_hex(key.as_ref()),
            signature: to_hex(signature.as_ref()),
        };
        Ok((challenge, private))
    }

    /// Checks that the service `self.service` made this. The caller checks that it is the right one.
    pub fn verify(&self) -> Result<()> {
        let service = from_hex::<32>(&self.service).ok_or(Broken)?;
        let nonce = from_hex::<32>(&self.nonce).ok_or(Broken)?;
        let key = from_hex::<32>(&self.key).ok_or(Broken)?;
        let signature = from_hex::<64>(&self.signature).ok_or(Broken)?;
        signature::UnparsedPublicKey::new(&ED25519, service)
            .verify(&[CHALLENGE, &nonce, &key].concat(), &signature)
            .map_err(|_| Broken)
    }
}

/// The bytes that the managing PC signs.
pub fn command_message(service: &str, nonce: &str, command: &str) -> Result<Vec<u8>> {
    let service = from_hex::<32>(service).ok_or(Broken)?;
    let nonce = from_hex::<32>(nonce).ok_or(Broken)?;
    Ok([COMMAND, &service, &nonce, command.as_bytes()].concat())
}

#[cfg(test)]
pub fn verify_command(owner: &str, service: &str, nonce: &str, command: &str, signature: &str) -> Result<()> {
    let message = command_message(service, nonce, command)?;
    let owner = from_hex::<32>(owner).ok_or(Broken)?;
    let signature = from_hex::<64>(signature).ok_or(Broken)?;
    signature::UnparsedPublicKey::new(&ED25519, owner).verify(&message, &signature).map_err(|_| Broken)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sealed {
    key: String,
    data: String,
}

/// Encrypts a passcode for the service that made `challenge`, which must have been verified.
pub fn seal(challenge: &Challenge, passcode: &str) -> Result<Sealed> {
    let private = EphemeralPrivateKey::generate(&X25519, &SystemRandom::new()).map_err(|_| Broken)?;
    let ours = private.compute_public_key().map_err(|_| Broken)?;
    let theirs = from_hex::<32>(&challenge.key).ok_or(Broken)?;
    let key = shared_key(private, &theirs, &challenge.nonce, ours.as_ref(), &theirs)?;
    let mut data = passcode.as_bytes().to_vec();
    key.seal_in_place_append_tag(only_nonce(), Aad::empty(), &mut data).map_err(|_| Broken)?;
    Ok(Sealed { key: to_hex(ours.as_ref()), data: to_hex(&data) })
}

#[cfg(test)]
pub fn open(private: EphemeralPrivateKey, nonce: &str, sealed: &Sealed) -> Result<String> {
    let ours = private.compute_public_key().map_err(|_| Broken)?;
    let theirs = from_hex::<32>(&sealed.key).ok_or(Broken)?;
    let key = shared_key(private, &theirs, nonce, &theirs, ours.as_ref())?;
    let mut data = from_hex_any(&sealed.data).ok_or(Broken)?;
    let text = key.open_in_place(only_nonce(), Aad::empty(), &mut data).map_err(|_| Broken)?;
    String::from_utf8(text.to_vec()).map_err(|_| Broken)
}

/// Every key encrypts one message, so the nonce never repeats.
fn only_nonce() -> Nonce {
    Nonce::assume_unique_for_key([0; NONCE_LEN])
}

fn shared_key(private: EphemeralPrivateKey, theirs: &[u8], nonce: &str, sender: &[u8], receiver: &[u8]) -> Result<LessSafeKey> {
    let nonce = from_hex::<32>(nonce).ok_or(Broken)?;
    let key = agree_ephemeral(private, &UnparsedPublicKey::new(&X25519, theirs), |shared| {
        let secret = Salt::new(HKDF_SHA256, &nonce).extract(shared);
        let info = [PASSCODE, sender, receiver];
        secret.expand(&info, &CHACHA20_POLY1305).map(UnboundKey::from)
    });
    key.map_err(|_| Broken)?.map(LessSafeKey::new).map_err(|_| Broken)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn owner() -> (Ed25519KeyPair, String) {
        let pair = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
        let id = to_hex(pair.public_key().as_ref());
        (pair, id)
    }

    #[test]
    fn hex_takes_only_the_right_length() {
        assert_eq!(from_hex::<2>("0aff"), Some([10, 255]));
        assert_eq!(to_hex(&[10, 255]), "0aff");
        for bad in ["", "0a", "0aff00", "0af", "+aff", "zzzz", "é0a"] {
            assert_eq!(from_hex::<2>(bad), None, "{bad}");
        }
    }

    #[test]
    fn a_challenge_cannot_be_changed() {
        let (good, _) = Challenge::new(&[1; 32]).unwrap();
        good.verify().unwrap();
        let (other, _) = Challenge::new(&[2; 32]).unwrap();
        assert_ne!(good.service, other.service);
        for bad in [
            Challenge { service: other.service.clone(), ..good.clone() },
            Challenge { nonce: other.nonce.clone(), ..good.clone() },
            Challenge { key: other.key.clone(), ..good.clone() },
            Challenge { signature: other.signature.clone(), ..good.clone() },
        ] {
            assert_eq!(bad.verify(), Err(Broken));
        }
    }

    #[test]
    fn a_signature_fits_one_command_one_challenge_and_one_pc() {
        let (pair, id) = owner();
        let (ch, _) = Challenge::new(&[1; 32]).unwrap();
        let (next, _) = Challenge::new(&[1; 32]).unwrap();
        let (elsewhere, _) = Challenge::new(&[2; 32]).unwrap();
        let signature = to_hex(pair.sign(&command_message(&ch.service, &ch.nonce, "block").unwrap()).as_ref());
        verify_command(&id, &ch.service, &ch.nonce, "block", &signature).unwrap();
        for (owner, service, nonce, command) in [
            (&ch.service, &ch.service, &ch.nonce, "block"),
            (&id, &elsewhere.service, &ch.nonce, "block"),
            (&id, &ch.service, &next.nonce, "block"),
            (&id, &ch.service, &ch.nonce, "unblock"),
        ] {
            assert_eq!(verify_command(owner, service, nonce, command, &signature), Err(Broken));
        }
    }

    #[test]
    fn only_the_service_reads_the_passcode() {
        let (ch, private) = Challenge::new(&[1; 32]).unwrap();
        let sealed = seal(&ch, "grüne Äpfel").unwrap();
        assert!(!sealed.data.contains(&to_hex("grüne".as_bytes())));
        assert_eq!(open(private, &ch.nonce, &sealed).unwrap(), "grüne Äpfel");

        let (ch, private) = Challenge::new(&[1; 32]).unwrap();
        let (_, stranger) = Challenge::new(&[1; 32]).unwrap();
        let sealed = seal(&ch, "123456").unwrap();
        assert_eq!(open(stranger, &ch.nonce, &sealed), Err(Broken));
        let first = if sealed.data.starts_with("00") { "11" } else { "00" };
        let changed = Sealed { data: format!("{first}{}", &sealed.data[2..]), ..sealed };
        assert_eq!(open(private, &ch.nonce, &changed), Err(Broken));
    }
}
