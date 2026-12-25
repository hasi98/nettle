// SPDX-License-Identifier: GPL-3.0-or-later

//! The lock of this PC, as the window sees it. The service decides; this only asks.

use std::io::ErrorKind;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;

use serde_json::{json, Value};
use tauri::{AppHandle, Emitter, State};

use crate::client::{ask_aside, Failure};
use crate::remote::{passcode_problem, HostStatus, Remote};

/// The package file of polkit names exactly this program.
const NETTLE: &str = "/usr/bin/nettle";
const PKEXEC: &str = "/usr/bin/pkexec";
/// As long as the service accepts.
const MAX_NAME: usize = 40;

/// Runs `nettle lock ...` after the desktop asked for an administrator. `false` if someone said no.
/// The administrator sees `args`, so a passcode must never be in them.
async fn as_admin(args: Vec<String>, by_hand: &str) -> Result<bool, String> {
    if !Path::new(NETTLE).exists() {
        return Err(format!("The lock needs {NETTLE} from the package nettle-monitor. Install that package on this PC."));
    }
    let run = move || {
        // Without its own agent, because that one would ask in the terminal that started this app.
        let mut pkexec = Command::new(PKEXEC);
        pkexec.args(["--disable-internal-agent", NETTLE, "lock"]).args(args);
        // pkexec refuses to work with a shell that is not in /etc/shells. Nothing here needs one.
        pkexec.env_remove("SHELL").stdin(Stdio::null()).output()
    };
    match tauri::async_runtime::spawn_blocking(run).await.map_err(|e| e.to_string())? {
        Ok(done) => outcome(done.status.code(), &String::from_utf8_lossy(&done.stderr), by_hand),
        Err(e) if e.kind() == ErrorKind::NotFound => Err(cannot_ask(by_hand)),
        Err(e) => Err(format!("Could not ask for an administrator: {e}")),
    }
}

fn cannot_ask(by_hand: &str) -> String {
    format!("This desktop cannot ask for an administrator. An administrator can run this in a terminal: {by_hand}")
}

fn outcome(code: Option<i32>, errors: &str, by_hand: &str) -> Result<bool, String> {
    match code {
        Some(0) => Ok(true),
        Some(127) if errors.contains("No authentication agent") => Err(cannot_ask(by_hand)),
        // The question was closed, or the password was wrong.
        Some(126 | 127) => Ok(false),
        _ => {
            let why = errors.lines().rev().map(str::trim).find(|l| !l.is_empty()).unwrap_or("Nettle could not change the lock.");
            let why = why.strip_prefix("nettle: ").unwrap_or(why);
            Err(why.chars().filter(|c| !c.is_control()).take(300).collect())
        }
    }
}

/// A name from another PC, as the service takes it: one line of ordinary characters that is no option.
fn owner_name(name: &str) -> String {
    let invisible = |c| matches!(c, '\u{115f}' | '\u{1160}' | '\u{3164}' | '\u{ffa0}');
    let ordinary = |c: &char| (c.is_alphanumeric() && !invisible(*c)) || " -_.,'()+&#".contains(*c);
    let kept: String = name.chars().map(|c| if c.is_whitespace() { ' ' } else { c }).filter(ordinary).collect();
    let line = kept.split_whitespace().collect::<Vec<_>>().join(" ");
    let short: String = line.trim_start_matches(['-', ' ']).chars().take(MAX_NAME).collect();
    if short.is_empty() { "Another PC".into() } else { short.trim_end().into() }
}

fn quoted(name: &str) -> String {
    format!("'{}'", name.replace('\'', r"'\''"))
}

fn changed(app: &AppHandle) {
    let _ = app.emit("nettle:lock-changed", ());
}

async fn act(app: &AppHandle, request: Value) -> Result<(), String> {
    let result = ask_aside(request).await;
    // Also after a wrong passcode, which can start a waiting time.
    changed(app);
    result.map(|_| ()).map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn lock_status() -> Result<Value, String> {
    match ask_aside(json!({ "cmd": "lock" })).await {
        // An older service knows no lock. That is not worth a message.
        Err(Failure::OtherVersion) => Ok(json!({
            "available": false, "locked": false, "open_until": null, "owner": null, "has_passcode": false, "wait_until": null, "admin_account": false,
        })),
        answer => answer.map_err(|e| e.to_string()),
    }
}

#[tauri::command]
pub async fn lock_open(app: AppHandle, passcode: String) -> Result<(), String> {
    act(&app, json!({ "cmd": "lock_open", "passcode": passcode })).await
}

#[tauri::command]
pub async fn lock_close(app: AppHandle) -> Result<(), String> {
    act(&app, json!({ "cmd": "lock_close" })).await
}

#[tauri::command]
pub async fn lock_remove(app: AppHandle, passcode: String) -> Result<(), String> {
    act(&app, json!({ "cmd": "lock_remove", "passcode": passcode })).await
}

/// Changes the passcode with the old one. `new: null` removes it.
#[tauri::command]
pub async fn lock_set_passcode(app: AppHandle, new: Option<String>, old: String) -> Result<(), String> {
    act(&app, json!({ "cmd": "lock_set_passcode", "new": new, "old": old })).await
}

/// What `nettle lock` has to do, and what an administrator can type instead. Only with a passcode to
/// save may this app choose one without the old one, because others could use that permission too.
fn admin_command(action: &str, with_passcode: bool) -> Option<(&'static [&'static str], &'static str)> {
    Some(match (action, with_passcode) {
        ("on", false) => (&["on"], "sudo nettle lock on"),
        ("on", true) => (&["on", "--grant"], "sudo nettle lock on --passcode"),
        ("passcode", true) => (&["grant"], "sudo nettle lock passcode"),
        ("off", false) => (&["off"], "sudo nettle lock off"),
        ("open", false) => (&["open"], "sudo nettle lock open"),
        _ => return None,
    })
}

/// `action`: on, off, open or passcode. A passcode goes with on and passcode. `false` if someone said no.
#[tauri::command]
pub async fn lock_as_admin(app: AppHandle, action: String, passcode: Option<String>) -> Result<bool, String> {
    let (arguments, by_hand) = admin_command(&action, passcode.is_some()).ok_or("Unknown action.")?;
    if let Some(problem) = passcode.as_deref().and_then(passcode_problem) {
        return Err(problem);
    }
    let agreed = as_admin(arguments.iter().map(|a| a.to_string()).collect(), by_hand).await;
    changed(&app);
    let agreed = agreed?;
    if agreed && passcode.is_some() {
        act(&app, json!({ "cmd": "lock_set_passcode", "new": passcode, "old": null })).await?;
    }
    Ok(agreed)
}

/// The answer to another PC that wants to manage this one.
#[tauri::command]
pub async fn lock_answer(app: AppHandle, remote: State<'_, Arc<Remote>>, id: String, accept: bool) -> Result<HostStatus, String> {
    if accept {
        let request = remote.host_status().lock_request.filter(|r| r.id == id).ok_or("The other PC is not asking any more.")?;
        // An administrator may have typed the command that was shown last time.
        let is_done = ask_aside(json!({ "cmd": "lock" })).await.is_ok_and(|lock| lock["locked"] == true && lock["owner"]["id"] == id);
        if !is_done {
            let name = owner_name(&request.name);
            let by_hand = format!("sudo nettle lock on --owner {id} --owner-name {}", quoted(&name));
            let agreed = as_admin(["on", "--owner", &id, "--owner-name", &name].map(String::from).to_vec(), &by_hand).await;
            changed(&app);
            if !agreed? {
                return Err("Nothing was changed. An administrator has to agree.".into());
            }
        }
    }
    remote.host_take_lock_request(&id);
    Ok(remote.host_status())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tells_a_refusal_from_a_problem() {
        let said = |code, errors| outcome(code, errors, "sudo nettle lock off");
        assert_eq!(said(Some(0), "nettle: only a warning\n"), Ok(true));
        assert_eq!(said(Some(126), ""), Ok(false));
        let wrong = "Error executing command as another user: Not authorized\n\nThis incident has been reported.\n";
        assert_eq!(said(Some(127), wrong), Ok(false));
        let nobody = "Error executing command as another user: No authentication agent found.\n";
        assert!(said(Some(127), nobody).unwrap_err().ends_with(": sudo nettle lock off"));
        assert_eq!(said(Some(1), "Note\nnettle: The lock is not on.\n"), Err("The lock is not on.".into()));
        assert!(said(Some(1), "").is_err() && said(None, "").is_err());
    }

    #[test]
    fn names_of_other_pcs_become_harmless() {
        for (name, clean) in [
            ("DESKTOP-7Q2", "DESKTOP-7Q2"),
            ("Büro PC", "Büro PC"),
            ("  Anna's\n\tPC (2)  ", "Anna's PC (2)"),
            ("--passcode x", "passcode x"),
            (" - -x", "x"),
            ("a\u{202e}b\u{3164}\u{1b}[2J; $(id) \"c\"", "ab2J (id) c"),
            ("🔒", "Another PC"),
            ("", "Another PC"),
        ] {
            assert_eq!(owner_name(name), clean, "{name:?}");
        }
        let long = owner_name(&"abc ".repeat(30));
        assert!(long.chars().count() <= MAX_NAME && !long.ends_with(' '));
        assert_eq!(quoted("Anna's PC"), r"'Anna'\''s PC'");
    }

    #[test]
    fn only_known_actions_reach_the_administrator() {
        assert_eq!(admin_command("passcode", true).unwrap().0, ["grant"]);
        // Without a passcode nobody gets the permission to choose one.
        assert_eq!(admin_command("on", true).unwrap().0, ["on", "--grant"]);
        assert_eq!(admin_command("on", false).unwrap().0, ["on"]);
        for (action, passcode) in [("passcode", false), ("off", true), ("open", true), ("grant", false), ("", false)] {
            assert_eq!(admin_command(action, passcode), None);
        }
    }
}
