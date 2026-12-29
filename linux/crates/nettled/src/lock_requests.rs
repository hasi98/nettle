// SPDX-License-Identifier: GPL-3.0-or-later

//! The requests of the lock, who may send them, and the commands of the PC that manages this one.
//!
//! A command is the JSON text of `Docs/remote-protocol.md`. It is signed as text, so the command
//! itself says what is changed.

use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::Path;

use nettle_core::accounts::is_admin_account;
use nettle_core::storage::{local_tz_offset_secs, Database};
use nettle_lock::{from_hex, is_owner_name, Sealed, MAX_NAME};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::api::State;
use crate::lock::{Owner, Signed, OPEN_SECS};
use crate::now_utc_secs;
use crate::rules::Rules;
use crate::sites;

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
    CountriesSet { enabled: bool, codes: Vec<String>, #[serde(default)] except_apps: Vec<String> },
    AskSet { mode: String },
    AskAnswer { path: String, allow: bool, #[serde(rename = "for")] how_long: String },
    AskForget { path: String },
    VpnGuardSet {
        enabled: bool,
        adapter: Option<String>,
        #[serde(default)]
        programs: Vec<String>,
        #[serde(default = "crate::api::yes")]
        allow_lan: bool,
    },
    SitesSet(sites::Settings),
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
fn check_app(db_path: &Path, path: &str) -> Result<(), String> {
    let db = Database::open_read_only(db_path).map_err(|e| e.to_string())?;
    let known = db.read_apps_with_today_totals(now_utc_secs(), local_tz_offset_secs()).map_err(|e| e.to_string())?;
    if path.starts_with('/') && known.iter().any(|a| a.exe_path == path) {
        Ok(())
    } else {
        Err(format!("Nettle on that PC does not know the app {path}."))
    }
}

/// An app that the same rule names already is fine too. Otherwise a rule for a program that is gone
/// could not even be turned off.
fn check_rule_apps(rules: &Rules, db_path: &Path, rule: &Value) -> Result<(), String> {
    let named = rule["id"].as_i64().map(|id| rules.apps_of_rule(id)).unwrap_or_default();
    let apps = rule["target"]["apps"].as_array().into_iter().flatten().filter_map(Value::as_str);
    apps.filter(|app| !named.iter().any(|n| n == app)).try_for_each(|app| check_app(db_path, app))
}

/// Only by the full path.
fn check_asked(state: &State, path: &str) -> Result<(), String> {
    if state.rules.protection.find_asked(path).as_deref() == Some(path) { Ok(()) } else { check_app(&state.db_path, path) }
}

/// Apps that Nettle knows, or that `kept` names.
fn check_apps(db_path: &Path, apps: &[String], kept: &[String]) -> Result<(), String> {
    apps.iter().filter(|app| !kept.contains(app)).try_for_each(|app| check_app(db_path, app))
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
            check_app(&state.db_path, &app)?;
            let directions: Vec<&str> = directions.iter().map(String::as_str).collect();
            let answer = state.rules.block(&app, &directions, seconds, replace)?;
            sent("create", &format!("block {app}"));
            Ok(answer)
        }
        Command::Unblock { app } => {
            check_app(&state.db_path, &app)?;
            let answer = state.rules.unblock(&app)?;
            sent("delete", &format!("unblock {app}"));
            Ok(answer)
        }
        Command::Limit { app, down, up, off, replace } => {
            check_app(&state.db_path, &app)?;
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
            check_rule_apps(&state.rules, &state.db_path, &rule)?;
            let answer = state.rules.save_automatic_rule(rule)?;
            sent("create", &format!("automatic rule {}", answer["id"]));
            Ok(answer)
        }
        Command::AutoRuleDelete { id } => {
            let answer = state.rules.delete_automatic_rule(id)?;
            sent("delete", &format!("automatic rule {id}"));
            Ok(answer)
        }
        Command::CountriesSet { enabled, codes, except_apps } => {
            check_apps(&state.db_path, &except_apps, &state.rules.protection.excepted_apps())?;
            let answer = state.rules.set_countries(enabled, codes, except_apps)?;
            sent(if enabled { "enable" } else { "disable" }, "blocked countries");
            Ok(answer)
        }
        Command::AskSet { mode } => {
            let answer = state.rules.set_ask(&mode)?;
            sent(if mode == "off" { "disable" } else { "enable" }, "asking about new programs");
            Ok(answer)
        }
        Command::AskAnswer { path, allow, how_long } => {
            check_asked(state, &path)?;
            let answer = state.rules.answer_ask(&path, allow, &how_long)?;
            sent(if allow { "disable" } else { "create" }, &format!("answer about {path}"));
            Ok(answer)
        }
        Command::AskForget { path } => {
            check_asked(state, &path)?;
            let answer = state.rules.forget_ask(&path)?;
            sent("delete", &format!("answer about {path}"));
            Ok(answer)
        }
        Command::VpnGuardSet { enabled, adapter, programs, allow_lan } => {
            let mut kept = state.rules.protection.guard_programs();
            if programs.iter().any(|program| !kept.contains(program)) {
                let guard = state.rules.protection.guard();
                let suggested = guard["adapters"].as_array().into_iter().flatten().filter_map(|a| a["program"].as_str());
                kept.extend(suggested.map(String::from));
            }
            check_apps(&state.db_path, &programs, &kept)?;
            let answer = state.rules.set_vpn_guard(enabled, adapter, programs, allow_lan)?;
            sent(if enabled { "enable" } else { "disable" }, "VPN guard");
            Ok(answer)
        }
        Command::SitesSet(settings) => {
            let answer = state.rules.set_sites(settings)?;
            sent(if answer["enabled"] == true { "enable" } else { "disable" }, "blocked websites");
            Ok(answer)
        }
        Command::Panic => {
            let answer = state.rules.panic()?;
            sent("panic", "turn off every block, limit and rule");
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
    use crate::protection::Protection;
    use crate::sites::tests::sites_in;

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
            r#"{"cmd":"countries_set","enabled":true,"codes":["CN"],"except_apps":[]}"#,
            r#"{"cmd":"ask_set","mode":"off"}"#,
            r#"{"cmd":"ask_answer","path":"/usr/bin/curl","allow":false,"for":"restart"}"#,
            r#"{"cmd":"ask_forget","path":"/usr/bin/curl"}"#,
            r#"{"cmd":"vpn_guard_set","enabled":false,"adapter":null,"programs":[],"allow_lan":false}"#,
            r#"{"cmd":"sites_set","enabled":true,"blocked":["youtube.com"],"allowed":[],"lists":["ads"],"block_encrypted_dns":false}"#,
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
            r#"{"cmd":"auto_rules"}"#, r#"{"cmd":"auto_rule_save"}"#, r#"{"cmd":"ask"}"#, r#"{"cmd":"sites"}"#,
            r#"{"cmd":"sites_set","blocked":["youtube.com"]}"#,
            r#"{"cmd":"ask_answer","path":"/usr/bin/curl","allow":true}"#,
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
        assert!(matches!(parse(r#"{"cmd":"panic","cmd":"lock_off"}"#), Ok(Command::LockOff)));
    }

    #[test]
    fn a_rule_for_a_program_that_is_gone_can_still_be_changed() {
        let folder = std::env::temp_dir().join(format!("nettle-signed-rule-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        std::fs::create_dir_all(&folder).unwrap();
        let path = folder.join("nettle.db");
        let mut db = Database::open(&path).unwrap();
        let (gone, other) = ("/opt/nettle-test/gone", "/opt/nettle-test/other");
        db.ensure_app_for_exe(gone, "gone", 1).unwrap();
        let (limits, automatic) = (folder.join("limits.json"), folder.join("auto-rules.json"));
        let protection = Protection::load(&folder, folder.join("geo"), false, Default::default());
        let rules = Rules::load(&path, limits, automatic, Default::default(), Default::default(), protection, sites_in(&folder)).unwrap();
        let rule = |id: Option<i64>, enabled: bool, apps: &[&str]| json!({
            "id": id, "enabled": enabled, "target": { "kind": "apps", "apps": apps },
            "when": { "kind": "schedule", "days": [1], "from": "22:00", "to": "07:00" }, "then": { "kind": "block" },
        });
        let save = |rule: Value| {
            check_rule_apps(&rules, &path, &rule)?;
            rules.save_automatic_rule(rule)
        };
        let id = save(rule(None, true, &[gone])).unwrap()["id"].as_i64();
        db.connection().execute("DELETE FROM apps", []).unwrap();

        let off = save(rule(id, false, &[gone])).unwrap();
        assert_eq!((&off["enabled"], &off["target"]["apps"]), (&json!(false), &json!([gone])));
        // Only for the rule that names it, and for nothing else.
        for (id, apps) in [(None, vec![gone]), (Some(99), vec![gone]), (id, vec![gone, other]), (id, vec!["gone"])] {
            assert!(save(rule(id, true, &apps)).unwrap_err().contains("does not know the app"), "{id:?} {apps:?}");
        }
        assert_eq!(rules.automatic_rules()["rules"][0]["enabled"], false);
        let _ = std::fs::remove_dir_all(&folder);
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
