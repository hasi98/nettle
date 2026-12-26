// SPDX-License-Identifier: GPL-3.0-or-later

//! Nettle never changes the firewall of this computer. It only says what the user may have to do.

use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Firewall {
    Ufw,
    Firewalld,
}

/// The rules themselves can only be read as root.
fn active() -> Option<Firewall> {
    // One folder for each running service, with cgroups 2 and 1.
    let runs = |dir: &str| Path::new(dir).join("system.slice/firewalld.service").exists();
    if runs("/sys/fs/cgroup") || runs("/sys/fs/cgroup/systemd") {
        return Some(Firewall::Firewalld);
    }
    std::fs::read_to_string("/etc/ufw/ufw.conf").is_ok_and(|text| ufw_is_on(&text)).then_some(Firewall::Ufw)
}

fn ufw_is_on(config: &str) -> bool {
    config.lines().any(|l| l.trim().strip_prefix("ENABLED=").is_some_and(|v| v.trim_matches(['"', '\'']).eq_ignore_ascii_case("yes")))
}

/// How to let other PCs reach the UDP `port`, if a firewall that we know is on.
pub fn advice(port: u16) -> Option<String> {
    active().map(|firewall| text(firewall, port))
}

/// The page offers to copy what follows `in a terminal: `.
fn text(firewall: Firewall, port: u16) -> String {
    let (name, command) = match firewall {
        Firewall::Ufw => ("ufw", format!("sudo ufw allow {port}/udp")),
        Firewall::Firewalld => {
            ("firewalld", format!("sudo firewall-cmd --permanent --add-port={port}/udp --add-service=mdns && sudo firewall-cmd --reload"))
        }
    };
    format!("The firewall of this PC ({name}) is on. If another PC cannot find or reach this one, run in a terminal: {command}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_whether_ufw_is_on() {
        assert!(ufw_is_on("# /etc/ufw/ufw.conf\n\nENABLED=yes\nLOGLEVEL=low\n"));
        assert!(!ufw_is_on("ENABLED=no\n") && !ufw_is_on("#ENABLED=yes\n") && !ufw_is_on(""));
    }

    #[test]
    fn names_the_port() {
        assert!(text(Firewall::Ufw, 23456).ends_with("in a terminal: sudo ufw allow 23456/udp"));
        assert!(text(Firewall::Firewalld, 23456).contains("--add-port=23456/udp"));
    }
}
