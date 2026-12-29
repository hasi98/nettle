// SPDX-License-Identifier: GPL-3.0-or-later
//! VPN guard: which adapter is the VPN, and which programs make it.
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use super::{check_programs, Settings};
use crate::auto_rules::file_name;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NetAdapter {
    pub luid: u64,
    /// Stays the same as long as the adapter exists.
    pub id: String,
    pub name: String,
    pub description: String,
    pub likely_vpn: bool,
    /// Connected, and has an address.
    pub up: bool,
    pub dns: Vec<IpAddr>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct GuardSettings {
    pub enabled: bool,
    pub adapter: Option<String>,
    pub adapter_name: Option<String>,
    pub programs: Vec<String>,
    pub allow_lan: bool,
}

impl Default for GuardSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            adapter: None,
            adapter_name: None,
            programs: Vec::new(),
            allow_lan: true,
        }
    }
}

impl Settings for GuardSettings {
    const FILE: &'static str = "vpn-guard.json";
    const WHAT: &'static str = "the VPN guard";
    fn check(&self) -> Result<(), String> {
        if self.enabled && self.adapter.is_none() {
            return Err("Choose the network adapter of your VPN first.".into());
        }
        check_programs(&self.programs)
    }
    fn is_on(&self) -> bool {
        self.enabled
    }
    fn turn_off(&mut self) {
        self.enabled = false;
    }
}

impl GuardSettings {
    /// Many VPNs make a new adapter with the same name each time they connect.
    pub fn find<'a>(&self, adapters: &'a [NetAdapter]) -> Option<&'a NetAdapter> {
        let is = |a: &str, b: &Option<String>| {
            b.as_ref()
                .is_some_and(|b| !b.is_empty() && a.to_lowercase() == b.to_lowercase())
        };
        adapters
            .iter()
            .filter(|a| is(&a.id, &self.adapter) || is(&a.name, &self.adapter_name))
            .max_by_key(|a| (a.up, is(&a.id, &self.adapter)))
    }

    /// `adapter` is the id or the name of one that is there now, or the one chosen before.
    pub fn choose(
        &mut self,
        adapter: Option<&str>,
        old: &GuardSettings,
        adapters: &[NetAdapter],
    ) -> Result<(), String> {
        let Some(wanted) = adapter.map(str::trim).filter(|a| !a.is_empty()) else {
            return Ok(());
        };
        let is = |a: &str| a.to_lowercase() == wanted.to_lowercase();
        let found = adapters
            .iter()
            .find(|a| is(&a.id))
            .or_else(|| adapters.iter().find(|a| is(&a.name)))
            .map(|a| (Some(a.id.clone()), Some(a.name.clone())));
        let before = [&old.adapter, &old.adapter_name]
            .into_iter()
            .flatten()
            .any(|a| is(a))
            .then(|| (old.adapter.clone(), old.adapter_name.clone()));
        (self.adapter, self.adapter_name) = found.or(before).ok_or(
            "This network adapter is not there now. Connect the VPN once and choose it from the list.",
        )?;
        Ok(())
    }
}

/// A word in the name of the adapter, and the programs that connect the VPN.
const PROGRAMS: [(&str, &[&str]); 10] = [
    ("nordlynx", &["nordvpn-service.exe"]),
    ("nordvpn", &["nordvpn-service.exe"]),
    ("proton", &["protonvpnservice.exe", "protonvpn.wireguardservice.exe"]),
    ("mullvad", &["mullvad-daemon.exe"]),
    ("tailscale", &["tailscaled.exe"]),
    ("zerotier", &["zerotier-one_x64.exe"]),
    ("cloudflare", &["warp-svc.exe"]),
    ("surfshark", &["surfshark.service.exe"]),
    ("wireguard", &["wireguard.exe"]),
    ("tap-windows", &["openvpn.exe"]),
];

/// The program of the VPN, if Nettle has seen it.
pub fn suggest(adapter: &NetAdapter, known: &[(String, String)]) -> Option<String> {
    let text = format!("{} {}", adapter.name, adapter.description).to_lowercase();
    let has_openvpn = text.contains("openvpn").then_some(&["openvpn.exe"][..]);
    PROGRAMS
        .iter()
        .filter(|(word, _)| text.contains(word))
        .map(|(_, exes)| *exes)
        .chain(has_openvpn)
        .flatten()
        .find_map(|exe| {
            let found = known
                .iter()
                .find(|(path, _)| file_name(path).eq_ignore_ascii_case(exe));
            found.map(|(path, _)| path.clone())
        })
}

#[derive(Debug, Serialize)]
pub struct AdapterView {
    pub id: String,
    pub name: String,
    pub up: bool,
    pub likely_vpn: bool,
    pub program: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct GuardStatus {
    #[serde(flatten)]
    pub settings: GuardSettings,
    pub available: bool,
    pub error: Option<String>,
    pub adapter_up: bool,
    pub blocking: bool,
    pub adapters: Vec<AdapterView>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_adapter_is_found_again() {
        let adapter = |id: &str, name: &str, up| NetAdapter {
            id: id.into(),
            name: name.into(),
            up,
            ..Default::default()
        };
        let mut chosen = GuardSettings::default();
        assert!(chosen.find(&[adapter("", "", true)]).is_none());
        let now = [adapter("{1}", "Ethernet", true), adapter("{2}", "wg0", true)];
        chosen.choose(Some("WG0"), &GuardSettings::default(), &now).unwrap();
        assert_eq!(chosen.adapter.as_deref(), Some("{2}"));
        // Made again with another id, while the old one is still there.
        let later = [adapter("{2}", "wg0 old", false), adapter("{3}", "wg0", true), adapter("{1}", "Ethernet", true)];
        assert_eq!(chosen.find(&later).unwrap().id, "{3}");
        assert!(chosen.find(&later[2..]).is_none());
        // Gone now: the one of before can be kept, but not a new one.
        let mut next = GuardSettings::default();
        next.choose(Some("{2}"), &chosen, &[]).unwrap();
        assert_eq!(next.adapter_name.as_deref(), Some("wg0"));
        assert!(next.choose(Some("{9}"), &chosen, &[]).is_err());
    }

    #[test]
    fn suggests_the_program_of_the_vpn() {
        let known = [(r"C:\Program Files\WireGuard\WireGuard.exe".to_string(), "WireGuard".to_string())];
        let mut adapter = NetAdapter { name: "home".into(), description: "WireGuard Tunnel".into(), ..Default::default() };
        assert_eq!(suggest(&adapter, &known).as_ref(), Some(&known[0].0));
        adapter.description = "Realtek".into();
        assert_eq!(suggest(&adapter, &known), None);
    }
}
