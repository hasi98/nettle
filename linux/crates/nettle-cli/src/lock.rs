// SPDX-License-Identifier: GPL-3.0-or-later

//! `nettle lock`. The service decides who may do what. This asks for the passcode, and says what to
//! type instead when an administrator is needed.

use nettle_core::accounts::admins_in;
use nettle_lock::{MAX_PASSCODE, MIN_PASSCODE};
use serde_json::Value;

use crate::args::LockChange;
use crate::client::ask;
use crate::text::clean;
use crate::{output, requests, term};

type Answer = Result<(Value, fn(&Value) -> String), String>;

pub fn run(change: Option<LockChange>) -> Answer {
    match change {
        None => Ok((status()?, output::lock)),
        Some(LockChange::On { passcode, grant, owner, owner_name }) => turn_on(passcode, grant, owner.zip(owner_name)),
        Some(LockChange::Off) => {
            let passcode = passcode_for("off")?;
            Ok((ask(&requests::lock_remove(passcode.as_deref()))?, output::lock))
        }
        Some(LockChange::Open) => {
            let passcode = passcode_for("open")?;
            Ok((ask(&requests::lock_open(passcode.as_deref()))?, output::lock))
        }
        Some(LockChange::Close) => Ok((ask(&requests::simple("lock_close"))?, output::lock)),
        Some(LockChange::Passcode { remove }) => {
            let old = passcode_for(if remove { "passcode --remove" } else { "passcode" })?;
            let new = if remove { None } else { Some(new_passcode()?) };
            let answer = ask(&requests::lock_set_passcode(new.as_deref(), old.as_deref()))?;
            Ok((answer, if remove { output::passcode_removed } else { output::passcode_saved }))
        }
        Some(LockChange::Grant) => {
            need_root("grant")?;
            Ok((ask(&requests::simple("lock_grant"))?, output::lock_granted))
        }
    }
}

fn status() -> Result<Value, String> {
    ask(&requests::simple("lock"))
}

fn need_root(change: &str) -> Result<(), String> {
    if term::is_root() { Ok(()) } else { Err(format!("Only an administrator can do this. Run: sudo nettle lock {change}")) }
}

fn turn_on(with_passcode: bool, grant: bool, owner: Option<(String, String)>) -> Answer {
    need_root(if with_passcode { "on --passcode" } else { "on" })?;
    let now = status()?;
    if owner.is_none() && now["locked"] == true && now["error"].is_null() {
        let managed = now["owner"]["name"].as_str().map(|name| format!(", managed by {}", clean(name))).unwrap_or_default();
        return Err(format!(
            "The lock is already on{managed}.\nTo change the passcode: sudo nettle lock passcode\nTo start again: sudo nettle lock off"
        ));
    }
    // Before anything changes, because the person can still give up here.
    let passcode = if with_passcode { Some(new_passcode()?) } else { None };
    let mut answer = ask(&requests::lock_on(owner.as_ref().map(|(id, name)| (id.as_str(), name.as_str())), grant))?;
    if passcode.is_some() {
        answer = ask(&requests::lock_set_passcode(passcode.as_deref(), None))
            .map_err(|e| format!("The lock is on, but its passcode was not saved: {e}\nTry again with: sudo nettle lock passcode"))?;
    }
    if let Some(warning) = output::admins_warning(&admins_in(c"nettle")) {
        eprintln!("nettle: {warning}");
    }
    Ok((answer, output::lock))
}

/// Root needs no passcode.
fn passcode_for(change: &str) -> Result<Option<String>, String> {
    if term::is_root() {
        return Ok(None);
    }
    let now = status()?;
    if now["locked"] != true {
        return Err("The lock is not on.".into());
    }
    if let Some(error) = now["error"].as_str() {
        return Err(clean(error));
    }
    if now["has_passcode"] != true {
        return Err(format!("This lock has no passcode, so it needs an administrator. Run: sudo nettle lock {change}"));
    }
    let prompt = if change == "passcode" { "Old passcode: " } else { "Passcode: " };
    term::read_secret(prompt).map(Some)
}

fn new_passcode() -> Result<String, String> {
    let passcode = term::read_secret(&format!("New passcode, at least {MIN_PASSCODE} characters: "))?;
    let length = passcode.chars().count();
    if !(MIN_PASSCODE..=MAX_PASSCODE).contains(&length) {
        return Err(format!("The passcode needs {MIN_PASSCODE} to {MAX_PASSCODE} characters. Nothing was changed."));
    }
    if term::stdin_is_terminal() && term::read_secret("The same again: ")? != passcode {
        return Err("The two passcodes are not the same. Nothing was changed.".into());
    }
    Ok(passcode)
}
