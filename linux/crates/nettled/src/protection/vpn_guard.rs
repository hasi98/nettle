// SPDX-License-Identifier: GPL-3.0-or-later

//! The VPN guard: its settings, and the network interfaces to choose from.

use std::collections::{HashMap, HashSet};
use std::fs::read_to_string;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use super::check_paths;
use crate::shield::index_if_up;

/// How VPNs name their interfaces. Those without any other sign are found by this.
const VPN_NAMES: [&str; 13] = [
    "wg", "tun", "tap", "ppp", "tailscale", "nordlynx", "nordtun", "proton", "pvpn", "mullvad", "ipsec", "zt", "vpn",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub enabled: bool,
    /// The name. Many VPNs make their interface again each time, with the same name.
    pub adapter: Option<String>,
    pub programs: Vec<String>,
    pub allow_lan: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self { enabled: false, adapter: None, programs: Vec::new(), allow_lan: true }
    }
}

impl Settings {
    pub fn tidy(mut self) -> Self {
        self.adapter = self.adapter.map(|a| a.trim().to_string()).filter(|a| !a.is_empty());
        let mut seen = HashSet::new();
        self.programs.retain(|app| seen.insert(app.clone()));
        self
    }

    pub fn check(&self) -> Result<(), String> {
        match &self.adapter {
            Some(name) if !is_interface(name) => return Err(format!("\"{name}\" is not a network interface.")),
            None if self.enabled => return Err("Choose the network interface of the VPN.".into()),
            _ => {}
        }
        check_paths(&self.programs)
    }
}

/// By the rules of the kernel. The name becomes part of a path.
fn is_interface(name: &str) -> bool {
    let plain = |c: char| c.is_ascii_graphic() && !matches!(c, '/' | ':');
    (1..16).contains(&name.len()) && name.chars().all(plain) && !matches!(name, "lo" | "." | "..")
}

fn is_likely_vpn(name: &str, folder: &Path) -> bool {
    const IFF_TUN: u32 = 1;
    let flags = read_to_string(folder.join("tun_flags")).unwrap_or_default();
    let tunnel = u32::from_str_radix(flags.trim().trim_start_matches("0x"), 16).is_ok_and(|f| f & IFF_TUN != 0);
    let kind = read_to_string(folder.join("uevent")).unwrap_or_default();
    tunnel || kind.lines().any(|l| l == "DEVTYPE=wireguard") || VPN_NAMES.iter().any(|start| name.starts_with(start))
}

/// The program behind each tunnel.
fn tunnel_programs() -> HashMap<String, String> {
    let mut found = HashMap::new();
    let processes = std::fs::read_dir("/proc").into_iter().flatten().flatten();
    for pid in processes.filter_map(|e| e.file_name().to_str()?.parse::<u32>().ok()) {
        let files = std::fs::read_dir(format!("/proc/{pid}/fd")).into_iter().flatten().flatten();
        for file in files.filter(|f| std::fs::read_link(f.path()).is_ok_and(|to| to.ends_with("net/tun"))) {
            let info = format!("/proc/{pid}/fdinfo/{}", file.file_name().to_string_lossy());
            let info = read_to_string(info).unwrap_or_default();
            let name = info.lines().find_map(|line| line.strip_prefix("iff:"));
            if let (Some(name), Some((path, _))) = (name, crate::capture::exe_of(pid)) {
                found.insert(name.trim().to_string(), path);
            }
        }
    }
    found
}

/// Likely VPNs first.
pub fn adapters() -> Vec<Value> {
    let programs = tunnel_programs();
    let mut list = Vec::new();
    for entry in std::fs::read_dir("/sys/class/net").into_iter().flatten().flatten() {
        let Ok(name) = entry.file_name().into_string() else { continue };
        let folder = entry.path();
        // What is part of a bridge has no traffic of its own, for example containers.
        if !is_interface(&name) || !folder.join("ifindex").exists() || folder.join("brport").exists() {
            continue;
        }
        list.push((!is_likely_vpn(&name, &folder), index_if_up(&name) == 0, name));
    }
    list.sort();
    list.into_iter()
        .map(|(other, down, name)| {
            json!({ "id": name, "name": name, "up": !down, "likely_vpn": !other, "program": programs.get(&name) })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_name_of_an_interface_cannot_be_a_path() {
        let settings = |name: &str| {
            Settings { enabled: true, adapter: Some(name.into()), ..Settings::default() }.tidy().check()
        };
        for good in ["wg0", " tun0 ", "tailscale0", "proton-vpn_1", "wg0.5"] {
            assert!(settings(good).is_ok(), "{good}");
        }
        for bad in ["", "lo", "..", "../../x", "a b", "a-name-too-long-", "wg0\n1", "wg:0"] {
            assert!(settings(bad).is_err(), "{bad}");
        }
        assert!(Settings::default().check().is_ok());
    }
}
