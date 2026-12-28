// SPDX-License-Identifier: GPL-3.0-or-later

//! `nettle report`: facts for a bug report. Nothing in it says who or where somebody is.

use serde_json::{json, Value};

use crate::client::Answer;
use crate::text::{clean, date, duration, number, size, text};

/// The name and version of the distribution, from /etc/os-release.
fn distribution(os_release: &str) -> Option<String> {
    let value = |key: &str| {
        let line = os_release.lines().find_map(|l| l.trim().strip_prefix(key)?.strip_prefix('='))?;
        let line = line.trim();
        let plain = line.strip_prefix(['"', '\'']).and_then(|l| l.strip_suffix(['"', '\''])).unwrap_or(line);
        Some(plain.to_string()).filter(|l| !l.is_empty())
    };
    value("PRETTY_NAME").or_else(|| value("NAME"))
}

pub fn collect(status: &Answer) -> Value {
    let read = |path: &str| std::fs::read_to_string(path).ok();
    let os_release = read("/etc/os-release").or_else(|| read("/usr/lib/os-release")).unwrap_or_default();
    let mut report = json!({
        "cli_version": env!("CARGO_PKG_VERSION"),
        "distribution": distribution(&os_release),
        // The same as `uname -r`. The rest of `uname -a` holds the host name.
        "kernel": read("/proc/sys/kernel/osrelease").map(|k| k.trim().to_string()),
        "architecture": std::env::consts::ARCH,
        "service": status.is_ok(),
    });
    match status {
        Ok(status) => {
            // Only what is known to be harmless. A later version may add names to `status`.
            for field in [
                "version", "uptime_secs", "today_bytes_down", "today_bytes_up", "blocked_apps", "limited_apps",
                "uncounted_packets", "unread_alerts", "database_bytes", "geoip_date", "reverse_dns",
                "include_loopback", "geoip_auto_download", "computer_limit_down", "computer_limit_up",
                "active_auto_rules", "blocked_countries", "ask", "waiting_programs", "vpn_guard", "vpn_guard_blocking",
                "sites", "blocked_sites_today",
            ] {
                report[field] = status[field].clone();
            }
            // Only whether it is on: the value is an address.
            report["metrics_over_http"] = (!status["metrics_listen"].is_null()).into();
        }
        Err(error) => report["service_error"] = error.as_str().into(),
    }
    report
}

pub fn show(v: &Value) -> String {
    let mut out = String::from("Nettle report\n\n");
    let mut line = |name: &str, value: String| out.push_str(&format!("{name:<21}{value}\n"));
    let switch = |value: &Value| match value.as_bool() {
        Some(true) => "on".to_string(),
        Some(false) => "off".into(),
        None => "-".into(),
    };
    line("Command", text(&v["cli_version"]));
    if v["service"] == true {
        let up = duration(number(&v["uptime_secs"]) as i64);
        line("Service", format!("{}, running for {up}", text(&v["version"])));
    } else {
        line("Service", format!("no answer. {}", clean(v["service_error"].as_str().unwrap_or_default())));
    }
    line("Distribution", text(&v["distribution"]));
    line("Kernel", text(&v["kernel"]));
    line("Architecture", text(&v["architecture"]));
    if v["service"] != true {
        return out;
    }
    line("Traffic today", format!("down {}, up {}", size(&v["today_bytes_down"]), size(&v["today_bytes_up"])));
    line("Packets not counted", number(&v["uncounted_packets"]).to_string());
    line("Blocked apps", number(&v["blocked_apps"]).to_string());
    line("Limited apps", number(&v["limited_apps"]).to_string());
    let limited = v["computer_limit_down"].is_number() || v["computer_limit_up"].is_number();
    line("Computer limit", switch(&limited.into()));
    line("Active auto rules", number(&v["active_auto_rules"]).to_string());
    line("Blocked countries", number(&v["blocked_countries"]).to_string());
    line("Ask before connect", switch(&v["ask"]));
    line("Waiting programs", number(&v["waiting_programs"]).to_string());
    line("VPN guard", switch(&v["vpn_guard"]) + if v["vpn_guard_blocking"] == true { ", VPN is down" } else { "" });
    line("Website blocking", switch(&v["sites"]));
    line("Unread alerts", number(&v["unread_alerts"]).to_string());
    line("Database", size(&v["database_bytes"]));
    let geoip = if v["geoip_date"].is_number() { date(&v["geoip_date"]) } else { text(&v["geoip_date"]) };
    line("Country data", if geoip == "-" { "none".into() } else { geoip });
    line("Country download", switch(&v["geoip_auto_download"]));
    line("Reverse DNS", switch(&v["reverse_dns"]));
    line("Loopback traffic", switch(&v["include_loopback"]));
    line("Metrics over HTTP", switch(&v["metrics_over_http"]));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_distribution() {
        let ubuntu = "NAME=\"Ubuntu\"\nPRETTY_NAME=\"Ubuntu 22.04.5 LTS\"\nPRETTY_NAME_X=no\n";
        assert_eq!(distribution(ubuntu).as_deref(), Some("Ubuntu 22.04.5 LTS"));
        assert_eq!(distribution("PRETTY_NAME=\nNAME=Alpine").as_deref(), Some("Alpine"));
        assert_eq!((distribution(""), distribution("NAME=\"").as_deref()), (None, Some("\"")));
    }

    #[test]
    fn holds_nothing_private() {
        let status = json!({
            "version": "0.1.0", "uptime_secs": 7300, "metrics_listen": "192.168.7.7:9477", "database_bytes": 1500,
            "reverse_dns": true, "geoip_date": null, "added_later": "secret-app",
        });
        let report = collect(&Ok(status));
        let out = show(&report);
        assert!(!out.contains("192.168") && !report.to_string().contains("192.168"));
        assert!(!report.to_string().contains("secret-app"));
        assert!(out.contains("0.1.0, running for 2 hours") && out.contains("Metrics over HTTP    on"), "{out}");
        assert!(out.contains("Country data         none") && out.contains("Reverse DNS          on"), "{out}");
    }

    #[test]
    fn works_without_the_service() {
        let out = show(&collect(&Err("The Nettle service is not running.".into())));
        assert!(out.contains("no answer. The Nettle service is not running.") && out.contains("Kernel"), "{out}");
    }
}
