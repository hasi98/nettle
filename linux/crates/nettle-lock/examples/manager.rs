// SPDX-License-Identifier: GPL-3.0-or-later

//! Stands in for the PC that manages a lock, for scripts/e2e-lock.sh. In no package.
//!
//!   manager NUMBER id                              Its public key. Each number is another PC
//!   manager NUMBER sign CHALLENGE COMMAND          The `signed` request for this command
//!   manager NUMBER passcode CHALLENGE PASSCODE     The same, for a new passcode

use nettle_lock::{command_message, seal, to_hex, Challenge};
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::json;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let number: u8 = args.first().and_then(|n| n.parse().ok()).expect("a number from 0 to 255");
    let key = Ed25519KeyPair::from_seed_unchecked(&[number; 32]).expect("a key");
    let challenge = |text: &str| {
        let challenge: Challenge = serde_json::from_str(text).expect("the answer of lock_challenge");
        challenge.verify().expect("a challenge that its service signed");
        challenge
    };
    let signed = |challenge: &Challenge, command: &str| {
        let message = command_message(&challenge.service, &challenge.nonce, command).expect("a message");
        let signature = to_hex(key.sign(&message).as_ref());
        json!({ "cmd": "signed", "command": command, "nonce": challenge.nonce, "signature": signature }).to_string()
    };
    let answer = match args[1..] {
        ["id"] => to_hex(key.public_key().as_ref()),
        ["sign", text, command] => signed(&challenge(text), command),
        ["passcode", text, passcode] => {
            let challenge = challenge(text);
            let sealed = seal(&challenge, passcode).expect("an encrypted passcode");
            signed(&challenge, &json!({ "cmd": "lock_passcode", "sealed": sealed }).to_string())
        }
        _ => panic!("unknown arguments"),
    };
    println!("{answer}");
}
