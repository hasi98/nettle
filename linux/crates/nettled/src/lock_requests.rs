// SPDX-License-Identifier: GPL-3.0-or-later

//! The requests of the lock, who may send them, and the commands of the PC that manages this one.
//!
//! A command is the JSON text of `Docs/remote-protocol.md`. It is signed as text, so the command
//! itself says what is changed.

use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;

use nettle_core::accounts::is_admin_account;
use nettle_core::storage::{local_tz_offset_secs, Database};
use nettle_lock::{from_hex, is_owner_name, Sealed, MAX_NAME};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::api::State;
use crate::lock::{Owner, Signed, OPEN_SECS};
use crate::now_utc_secs;

type Answer = Result<Value, String>;

/// The user at the other end of the socket, as the kernel knows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Asker(Option<u32>);

impl Asker {
    pub fn of(stream: &UnixStream) -> Self {
        let mut peer = libc::ucred { pid: 0, uid: u32::MAX, gid: u32::MAX };
        let expected = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        let mut size = expected;
        // SAFETY: `peer` is as large as `size` says.
        let result = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED, std::ptr::from_mut(&mut peer).cast(), &mut size,
            )
        };
        Self((result == 0 && size == expected).then_some(peer.uid))
    }

    /// Only root. A user that cannot be read is nobody.
    pub fn is_admin(self) -> bool {
        self.0 == Some(0)
    }

    fn need_admin(self, to_do: &str) -> Result<(), String> {
        if self.is_admin() { Ok(()) } else { Err(format!("Only an administrator can {to_do}. Use sudo.")) }
    }

    /// For the change log.
    fn name(self, state: &State) -> String {
        match self.0 {
            Some(0) => "an administrator".into(),
            Some(uid) => state.who.lock().unwrap_or_else(|e| e.into_inner()).user(uid),
            None => "somebody".into(),
        }
    }

    fn how(self) -> &'static str {
        if self.is_admin() { "" } else { " with the passcode" }
    }
}

/// `nettle log` shows it next to the changes of blocks and limits. Never holds a passcode.
fn note(state: &State, action: &str, detail: &str) {
    let db = state.db.lock().unwrap_or_else(|e| e.into_inner());
    if let Err(error) = db.append_fw_log(now_utc_secs(), action, None, detail, "cli") {
        tracing::warn!(%error, detail, "Could not record a change");
    }
}

pub fn status(state: &State, asker: Asker) -> Answer {
    let mut answer = json!(state.lock.status());
    answer["admin_account"] = asker.0.is_some_and(is_admin_account).into();
    Ok(answer)
}

pub fn challenge(state: &State) -> Answer {
    state.lock.challenge().map(|c| json!(c))
}

pub fn turn_on(state: &State, asker: Asker, owner: Option<Owner>, grant: bool) -> Answer {
    asker.need_admin("turn on the lock")?;
    let owner = owner.map(check_owner).transpose()?;
    let managed = owner.as_ref().map(|o| format!(", managed by {}", o.name)).unwrap_or_default();
    state.lock.turn_on(owner, grant)?;
    let granted = if grant { ", who allowed a new passcode" } else { "" };
    note(state, "enable", &format!("Lock turned on by an administrator{granted}{managed}"));
    status(state, asker)
}

fn check_owner(owner: Owner) -> Result<Owner, String> {
    if from_hex::<32>(&owner.id).is_none() {
        return Err("The key of the other PC is not valid.".into());
    }
    if !is_owner_name(&owner.name) {
        return Err(format!("The name of the other PC is not valid. Use at most {MAX_NAME} ordinary characters."));
    }
    Ok(Owner { id: owner.id.to_lowercase(), name: owner.name })
}

pub fn grant(state: &State, asker: Asker) -> Answer {
    asker.need_admin("allow a new passcode")?;
    state.lock.grant()?;
    note(state, "enable", "An administrator allowed a new passcode for the lock");
    status(state, asker)
}

pub fn open(state: &State, asker: Asker, passcode: Option<&str>) -> Answer {
    state.lock.open(asker.is_admin(), passcode)?;
    let (name, how) = (asker.name(state), asker.how());
    note(state, "disable", &format!("Lock opened for {} minutes by {name}{how}", OPEN_SECS / 60));
    status(state, asker)
}

pub fn close(state: &State, asker: Asker) -> Answer {
    if state.lock.close()? {
        note(state, "enable", &format!("Lock closed by {}", asker.name(state)));
    }
    status(state, asker)
}

pub fn remove(state: &State, asker: Asker, passcode: Option<&str>) -> Answer {
    state.lock.remove(asker.is_admin(), passcode)?;
    note(state, "disable", &format!("Lock turned off by {}{}", asker.name(state), asker.how()));
    status(state, asker)
}

pub fn choose_passcode(state: &State, asker: Asker, new: Option<&str>, old: Option<&str>) -> Answer {
    if state.lock.choose_passcode(asker.is_admin(), new, old)? {
        note_passcode(state, new.is_some(), &asker.name(state));
    }
    status(state, asker)
}

fn note_passcode(state: &State, is_set: bool, name: &str) {
    let (action, what) = if is_set { ("create", "set") } else { ("delete", "removed") };
    note(state, action, &format!("Passcode of the lock {what} by {name}"));
}

#[derive(Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
enum Command {
    Block { app: String, directions: Vec<String>, seconds: Option<i64>, #[serde(default)] replace: bool },
    Unblock { app: String },
    Limit { app: String, down: Option<u64>, up: Option<u64>, #[serde(default)] off: bool, #[serde(default)] replace: bool },
    ComputerLimitSet { down: Option<u64>, up: Option<u64> },
    AutoRuleSave { rule: Value },
    AutoRuleDelete { id: i64 },
    Panic,
    /// `null` leaves only the managing PC and administrators.
    LockPasscode { sealed: Option<Sealed> },
    LockOff,
}

fn parse(command: &str) -> Result<Command, String> {
    // Through a `Value`, so that a repeated key means the same thing everywhere.
    serde_json::from_str::<Value>(command)
        .and_then(serde_json::from_value)
        .map_err(|_| "Unknown request. Is Nettle up to date on both PCs?".into())
}

/// The signature is for one program, so a name that could fit another one is not enough.
fn check_app(state: &State, path: &str) -> Result<(), String> {
    let db = Database::open_read_only(&state.db_path).map_err(|e| e.to_string())?;
    let known = db.read_apps_with_today_totals(now_utc_secs(), local_tz_offset_secs()).map_err(|e| e.to_string())?;
    if path.starts_with('/') && known.iter().any(|a| a.exe_path == path) {
        Ok(())
    } else {
        Err(format!("Nettle on that PC does not know the app {path}."))
    }
}

/// Works at any time, whoever passes it on.
pub fn signed(state: &State, command: &str, nonce: &str, signature: &str) -> Answer {
    let signed = state.lock.check_signed(command, nonce, signature)?;
    let owner = signed.owner.clone();
    run(state, parse(command)?, signed, &owner)
}

fn run(state: &State, command: Command, signed: Signed, owner: &str) -> Answer {
    // The change itself has its own line. This one tells where it came from.
    let sent = |action: &str, what: &str| note(state, action, &format!("Sent by {owner}, which manages the lock: {what}"));
    match command {
        Command::Block { app, directions, seconds, replace } => {
            check_app(state, &app)?;
            let directions: Vec<&str> = directions.iter().map(String::as_str).collect();
            let answer = state.rules.block(&app, &directions, seconds, replace)?;
            sent("create", &format!("block {app}"));
            Ok(answer)
        }
        Command::Unblock { app } => {
            check_app(state, &app)?;
            let answer = state.rules.unblock(&app)?;
            sent("delete", &format!("unblock {app}"));
            Ok(answer)
        }
        Command::Limit { app, down, up, off, replace } => {
            check_app(state, &app)?;
            let answer = state.rules.limit(&app, down, up, off, replace)?;
            sent(if off { "delete" } else { "create" }, &format!("speed limit of {app}"));
            Ok(answer)
        }
        Command::ComputerLimitSet { down, up } => {
            let answer = state.rules.set_computer_limit(down, up)?;
            let action = if down.or(up).is_some() { "create" } else { "delete" };
            sent(action, "speed limit of the whole computer");
            Ok(answer)
        }
        Command::AutoRuleSave { rule } => {
            for app in rule["target"]["apps"].as_array().into_iter().flatten().filter_map(Value::as_str) {
                check_app(state, app)?;
            }
            let answer = state.rules.save_automatic_rule(rule)?;
            sent("create", &format!("automatic rule {}", answer["id"]));
            Ok(answer)
        }
        Command::AutoRuleDelete { id } => {
            let answer = state.rules.delete_automatic_rule(id)?;
            sent("delete", &format!("automatic rule {id}"));
            Ok(answer)
        }
        Command::Panic => {
            let answer = state.rules.panic()?;
            sent("panic", "turn off every block, limit and automatic rule");
            Ok(answer)
        }
        Command::LockPasscode { sealed } => {
            state.lock.choose_passcode_signed(signed, sealed.as_ref())?;
            note_passcode(state, sealed.is_some(), owner);
            Ok(json!({}))
        }
        Command::LockOff => {
            state.lock.remove_signed(signed)?;
            note(state, "disable", &format!("Lock turned off by {owner}, which managed it"));
            Ok(json!({}))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_kernel_tells_who_is_asking() {
        let (ours, _theirs) = UnixStream::pair().unwrap();
        // SAFETY: geteuid has no preconditions and cannot fail.
        let me = unsafe { libc::geteuid() };
        assert_eq!(Asker::of(&ours), Asker(Some(me)));
        assert!(Asker(Some(0)).is_admin());
        for other in [Asker(None), Asker(Some(1000)), Asker(Some(u32::MAX))] {
            assert!(!other.is_admin() && other.need_admin("x").is_err());
        }
    }

    #[test]
    fn reads_the_commands_of_both_systems_and_no_others() {
        for good in [
            r#"{"cmd":"block","app":"/usr/bin/curl","directions":["in","out"],"seconds":60}"#,
            r#"{"cmd":"block","app":"/usr/bin/curl","directions":["in"],"seconds":null,"replace":true}"#,
            r#"{"cmd":"unblock","app":"/usr/bin/curl"}"#,
            r#"{"cmd":"limit","app":"/usr/bin/curl","down":65536,"up":null,"off":false}"#,
            r#"{"cmd":"computer_limit_set","down":65536,"up":null}"#,
            r#"{"cmd":"auto_rule_save","rule":{"id":null,"target":{"kind":"computer"}}}"#,
            r#"{"cmd":"auto_rule_delete","id":1}"#,
            r#"{"cmd":"panic"}"#,
            r#"{"cmd":"lock_passcode","sealed":null}"#,
            r#"{"cmd":"lock_passcode","sealed":{"key":"00","data":"00"}}"#,
            r#"{"cmd":"lock_off"}"#,
        ] {
            assert!(parse(good).is_ok(), "{good}");
        }
        for bad in [
            "", "x", r#"{"cmd":"plan_off"}"#, r#"{"cmd":"lock_on","owner":null}"#, r#"{"cmd":"signed"}"#,
            r#"{"cmd":"lock_open","passcode":null}"#, r#"{"cmd":"block","app":"/x"}"#,
            r#"{"cmd":"auto_rules"}"#, r#"{"cmd":"auto_rule_save"}"#,
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
        assert!(matches!(parse(r#"{"cmd":"panic","cmd":"lock_off"}"#), Ok(Command::LockOff)));
    }

    #[test]
    fn an_owner_has_a_key_and_a_plain_name() {
        let owner = |id: &str, name: &str| check_owner(Owner { id: id.into(), name: name.into() });
        assert_eq!(owner(&"AB".repeat(32), "Main PC").unwrap().id, "ab".repeat(32));
        for (id, name) in [("ab", "Main PC"), (&"zz".repeat(32), "Main PC"), (&"ab".repeat(32), "a\nb"), (&"ab".repeat(32), "")] {
            assert!(owner(id, name).is_err(), "{id} {name}");
        }
    }
}
