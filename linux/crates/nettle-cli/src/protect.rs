// SPDX-License-Identifier: GPL-3.0-or-later

//! `nettle countries`, `nettle ask`, `nettle vpn-guard` and `nettle sites`.

use serde_json::Value;

use crate::args::{AskChange, CountryChange, GuardChange, SiteChange, Switch};
use crate::client;
use crate::requests::{self, simple};
use crate::text::{clean, rows};

type Answer = Result<Value, String>;

/// Somebody who turns this on from far away may not be able to reach the screen of this computer.
fn warn_over_ssh(what: &str) {
    if ["SSH_CONNECTION", "SSH_CLIENT"].iter().any(|name| std::env::var_os(name).is_some()) {
        eprintln!("nettle: You are connected over SSH. That keeps working, but {what} To undo it: nettle panic");
    }
}

fn strings(list: &Value) -> Vec<String> {
    rows(list).iter().filter_map(Value::as_str).map(String::from).collect()
}

pub fn countries(change: Option<CountryChange>) -> Answer {
    let now = client::ask(&simple("countries"))?;
    let Some(change) = change else { return Ok(now) };
    let (enabled, codes, apps) = changed_countries(&now, change)?;
    client::ask(&requests::countries_set(enabled, &codes, &apps))
}

fn changed_countries(now: &Value, change: CountryChange) -> Result<(bool, Vec<String>, Vec<String>), String> {
    let (mut enabled, mut codes, mut apps) = (now["enabled"] == true, strings(&now["codes"]), strings(&now["except_apps"]));
    match change {
        CountryChange::Block { codes: new } => {
            codes.extend(new);
            enabled = true;
        }
        CountryChange::Unblock { codes: old } => {
            if let Some(code) = old.iter().find(|code| !codes.contains(code)) {
                return Err(format!("{code} is not on the list."));
            }
            codes.retain(|code| !old.contains(code));
            enabled &= !codes.is_empty();
        }
        CountryChange::Except { app, remove: false } => apps.push(app),
        CountryChange::Except { app, remove: true } => {
            let fits = |path: &str| path == app || path.rsplit('/').next().is_some_and(|name| name.eq_ignore_ascii_case(&app));
            let before = apps.len();
            apps.retain(|path| !fits(path));
            if apps.len() == before {
                return Err(format!("{} is not an exception.", clean(&app)));
            }
        }
        CountryChange::On => enabled = true,
        CountryChange::Off => enabled = false,
    }
    Ok((enabled, codes, apps))
}

pub fn ask(change: Option<AskChange>) -> Answer {
    client::ask(&match change {
        None => simple("ask"),
        Some(AskChange::On) => {
            warn_over_ssh("a program that is new on this computer cannot use the internet until somebody allows it with nettle ask allow.");
            requests::ask_set(true)
        }
        Some(AskChange::Off) => requests::ask_set(false),
        Some(AskChange::Allow { app, until_restart }) => requests::ask_answer(&app, true, until_restart),
        Some(AskChange::Block { app, until_restart }) => requests::ask_answer(&app, false, until_restart),
        Some(AskChange::Forget { app }) => requests::ask_forget(&app),
    })
}

pub fn vpn_guard(change: Option<GuardChange>) -> Answer {
    let now = client::ask(&simple("vpn_guard"))?;
    let (saved, old) = (now["adapter"].as_str(), strings(&now["programs"]));
    match change {
        None => Ok(now),
        Some(GuardChange::Off) => {
            client::ask(&requests::vpn_guard_set(false, saved, &old, now["allow_lan"] != false))
        }
        Some(GuardChange::On { adapter, programs, no_lan }) => {
            let adapter = adapter.as_deref().or(saved).ok_or(
                "Say which network interface the VPN has, for example --adapter wg0. List them with: nettle vpn-guard",
            )?;
            let found = rows(&now["adapters"]).iter().find(|a| a["name"] == adapter);
            let programs = if !programs.is_empty() {
                programs
            } else if saved == Some(adapter) && !old.is_empty() {
                old
            } else {
                let program = found.and_then(|a| a["program"].as_str());
                if let Some(program) = program {
                    eprintln!("nettle: {} runs {}, so it may use every interface.", clean(program), clean(adapter));
                }
                program.map(String::from).into_iter().collect()
            };
            if found.is_none() {
                eprintln!("nettle: There is no interface {} now. The internet is blocked until there is.", clean(adapter));
            }
            warn_over_ssh("other programs, such as web servers and updates, reach the internet only through the VPN.");
            client::ask(&requests::vpn_guard_set(true, Some(adapter), &programs, !no_lan))
        }
    }
}

pub fn sites(change: Option<SiteChange>) -> Answer {
    let now = client::ask(&simple("sites"))?;
    let Some(change) = change else { return Ok(now) };
    // The service knows how to read what people type or paste.
    let read = |name: &str| {
        client::ask(&requests::sites_check(name)).map(|answer| answer["name"].as_str().unwrap_or(name).to_string())
    };
    client::ask(&changed_sites(&now, change, read)?)
}

fn changed_sites(now: &Value, change: SiteChange, read: impl Fn(&str) -> Result<String, String>) -> Answer {
    let (mut enabled, mut encrypted) = (now["enabled"] == true, now["block_encrypted_dns"] == true);
    let (mut blocked, mut allowed) = (strings(&now["blocked"]), strings(&now["allowed"]));
    let on = rows(&now["lists"]).iter().filter(|list| list["on"] == true);
    let mut lists: Vec<String> = on.filter_map(|list| list["id"].as_str()).map(String::from).collect();
    let names = |names: Vec<String>| names.iter().map(|name| read(name)).collect::<Result<Vec<_>, _>>();
    match change {
        SiteChange::Block { names: new } => {
            let new = names(new)?;
            allowed.retain(|name| !new.contains(name));
            blocked.extend(new);
            enabled = true;
        }
        SiteChange::Allow { names: new } => {
            let new = names(new)?;
            blocked.retain(|name| !new.contains(name));
            allowed.extend(new);
        }
        SiteChange::Remove { names: old } => {
            let old = names(old)?;
            if let Some(name) = old.iter().find(|name| !blocked.contains(name) && !allowed.contains(name)) {
                return Err(format!("{} is not on your lists.", clean(name)));
            }
            blocked.retain(|name| !old.contains(name));
            allowed.retain(|name| !old.contains(name));
        }
        SiteChange::List { switch: Switch::On, id } => {
            lists.push(id);
            enabled = true;
        }
        SiteChange::List { switch: Switch::Off, id } => {
            if !lists.contains(&id) {
                return Err(format!("The block list {} is not on.", clean(&id)));
            }
            lists.retain(|on| *on != id);
        }
        SiteChange::On => enabled = true,
        SiteChange::Off => enabled = false,
        SiteChange::EncryptedDns { switch } => {
            encrypted = switch == Switch::On;
            enabled |= encrypted;
        }
        SiteChange::Check { .. } => {}
    }
    Ok(requests::sites_set(enabled, &blocked, &allowed, &lists, encrypted))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn countries_are_changed_one_by_one() {
        let change = |codes: &[&str], change| {
            let now = json!({ "enabled": true, "codes": codes, "except_apps": ["/usr/bin/curl", "/opt/a"] });
            changed_countries(&now, change)
        };
        let codes = |codes: &[&str]| codes.iter().map(|c| c.to_string()).collect::<Vec<_>>();
        let apps = codes(&["/usr/bin/curl", "/opt/a"]);
        assert_eq!(change(&["CN"], CountryChange::Block { codes: codes(&["RU"]) }), Ok((true, codes(&["CN", "RU"]), apps.clone())));
        assert_eq!(change(&["CN"], CountryChange::Unblock { codes: codes(&["CN"]) }), Ok((false, vec![], apps.clone())));
        assert!(change(&["CN"], CountryChange::Unblock { codes: codes(&["RU"]) }).is_err());
        let except = |app: &str| change(&["CN"], CountryChange::Except { app: app.into(), remove: true });
        assert_eq!(except("Curl").unwrap().2, ["/opt/a"]);
        assert!(except("cur").is_err());
        assert_eq!(change(&["CN"], CountryChange::Off), Ok((false, codes(&["CN"]), apps)));
    }

    #[test]
    fn websites_are_on_one_list_only() {
        let now = json!({
            "enabled": false, "blocked": ["a.com"], "allowed": ["b.com"], "block_encrypted_dns": false,
            "lists": [{ "id": "ads", "on": true }, { "id": "malware", "on": false }],
        });
        let change = |change| {
            let read = |name: &str| if name == "co.uk" { Err("bad".into()) } else { Ok(name.to_lowercase()) };
            changed_sites(&now, change, read).map(|r| json!([r["enabled"], r["blocked"], r["allowed"], r["lists"]]))
        };
        let names = |names: &[&str]| names.iter().map(|n| n.to_string()).collect::<Vec<_>>();
        let block = change(SiteChange::Block { names: names(&["B.com"]) });
        assert_eq!(block, Ok(json!([true, ["a.com", "b.com"], [], ["ads"]])));
        assert_eq!(change(SiteChange::Allow { names: names(&["a.com"]) }), Ok(json!([false, [], ["b.com", "a.com"], ["ads"]])));
        assert_eq!(change(SiteChange::Remove { names: names(&["b.com"]) }), Ok(json!([false, ["a.com"], [], ["ads"]])));
        assert!(change(SiteChange::Remove { names: names(&["c.com"]) }).is_err());
        assert!(change(SiteChange::Block { names: names(&["co.uk"]) }).is_err());
        let list = |switch, id: &str| change(SiteChange::List { switch, id: id.into() });
        assert_eq!(list(Switch::On, "malware"), Ok(json!([true, ["a.com"], ["b.com"], ["ads", "malware"]])));
        assert_eq!(list(Switch::Off, "ads"), Ok(json!([false, ["a.com"], ["b.com"], []])));
        assert!(list(Switch::Off, "malware").is_err());
    }
}
