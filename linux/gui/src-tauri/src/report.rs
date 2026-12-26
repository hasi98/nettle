// SPDX-License-Identifier: GPL-3.0-or-later

//! The text behind "Copy problem report". People paste it in public, so it holds no app names,
//! paths, addresses, host names or user names.

use serde_json::{json, Value};
use tauri::State;

use crate::client::{ask, Failure};
use crate::settings::{Settings, Stored};

struct System {
    webkit: String,
    distribution: String,
    kernel: String,
    desktop: String,
    session: String,
    appimage: bool,
    tray: bool,
}

/// Short plain words only, so an odd value cannot bring in something private or break the text.
fn word(text: &str) -> String {
    let text: String = text
        .trim()
        .chars()
        .filter(|&c| c.is_ascii_alphanumeric() || " .-_+:()~".contains(c))
        .take(80)
        .collect();
    if text.is_empty() { "unknown".into() } else { text }
}

fn distribution(os_release: &str) -> String {
    let value = |key: &str| {
        os_release.lines().find_map(|l| l.strip_prefix(key)?.strip_prefix('=')).map(|v| v.trim_matches(['"', '\'']))
    };
    word(value("PRETTY_NAME").or_else(|| value("ID")).unwrap_or_default())
}

/// The version only. People who build their own kernel can put any name behind it.
fn kernel(release: &str) -> String {
    word(release.split(['-', '+', '_']).next().unwrap_or_default())
}

fn system() -> System {
    let read = |path: &str| std::fs::read_to_string(path).unwrap_or_default();
    let env = |name: &str| word(&std::env::var(name).unwrap_or_default());
    System {
        webkit: tauri::webview_version().map_or_else(|_| "unknown".into(), |v| word(&v)),
        distribution: distribution(&read("/etc/os-release")),
        kernel: kernel(&read("/proc/sys/kernel/osrelease")),
        desktop: env("XDG_CURRENT_DESKTOP"),
        session: env("XDG_SESSION_TYPE"),
        appimage: std::env::var_os("APPIMAGE").is_some(),
        tray: crate::tray::available(),
    }
}

fn render(system: &System, status: &Result<Value, Failure>, settings: &Stored, autostart: bool) -> String {
    let yes = |value: bool| if value { "yes" } else { "no" };
    let mut lines = vec!["Nettle problem report".to_string()];
    let mut add = |label: &str, value: String| lines.push(format!("{label}: {value}"));
    let package = if system.appimage { "AppImage" } else { "installed" };
    add("App version", format!("{} for Linux, {}, {package}", env!("CARGO_PKG_VERSION"), std::env::consts::ARCH));
    match status {
        Ok(status) => {
            let number = |field: &str| status[field].as_f64().map_or_else(|| "unknown".into(), |n| n.to_string());
            let flag = |field: &str| status[field].as_bool().map_or("unknown", yes).to_string();
            add("Service version", word(status["version"].as_str().unwrap_or_default()));
            add("Service running for (seconds)", number("uptime_secs"));
            add("Uncounted packets", number("uncounted_packets"));
            add("Blocked apps", number("blocked_apps"));
            add("Limited apps", number("limited_apps"));
            add("Unread alerts", number("unread_alerts"));
            add("Database size (bytes)", number("database_bytes"));
            add("Look up host names", flag("reverse_dns"));
            add("Count loopback traffic", flag("include_loopback"));
            add("Download country data", flag("geoip_auto_download"));
            add("Country data", yes(!status["geoip_date"].is_null()).into());
            // Only whether it is on. The value is an address.
            add("Metrics page", yes(!status["metrics_listen"].is_null()).into());
        }
        // The words of the service could hold a name.
        Err(Failure::Refused(_)) => add("Service", "answered with an error".into()),
        Err(failure) => add("Service", failure.to_string()),
    }
    add("Distribution", system.distribution.clone());
    add("Kernel", system.kernel.clone());
    add("Desktop", format!("{}, {}", system.desktop, system.session));
    add("Tray", yes(system.tray).into());
    add("WebKitGTK", system.webkit.clone());
    add("Close to tray", yes(settings.close_to_tray).into());
    add("Notifications", yes(settings.notifications).into());
    add("Start with the desktop", yes(autostart).into());
    lines.join("\n")
}

#[tauri::command(async)]
pub fn problem_report(settings: State<'_, Settings>) -> String {
    render(&system(), &ask(&json!({ "cmd": "status" })), &settings.stored(), settings.autostarts())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> System {
        System {
            webkit: "2.44.0".into(),
            distribution: distribution("NAME=\"Ubuntu\"\nPRETTY_NAME=\"Ubuntu 22.04.5 LTS\"\nID=ubuntu\n"),
            kernel: kernel("6.8.0-45-generic\n"),
            desktop: word("ubuntu:GNOME"),
            session: word("wayland"),
            appimage: false,
            tray: true,
        }
    }

    #[test]
    fn tells_versions_and_counters_but_no_names() {
        let status = json!({
            "version": "0.2.0", "uptime_secs": 60, "uncounted_packets": 12, "reverse_dns": true, "geoip_date": 1,
            "metrics_listen": "192.168.1.5:9100", "busiest_app": "secret-app",
        });
        let text = render(&sample(), &Ok(status), &Stored::default(), false);
        for part in ["Service version: 0.2.0", "Uncounted packets: 12", "Ubuntu 22.04.5 LTS", "Kernel: 6.8.0\n", "ubuntu:GNOME, wayland", "Metrics page: yes", "WebKitGTK: 2.44.0"] {
            assert!(text.contains(part), "{part} is missing in:\n{text}");
        }
        assert!(!text.contains("192.168") && !text.contains("secret"));
        let text = render(&sample(), &Err(Failure::Refused("/home/anna is full".into())), &Stored::default(), false);
        assert!(!text.contains("anna"));
        assert!(render(&sample(), &Err(Failure::NotRunning), &Stored::default(), true).contains("not running"));
    }

    #[test]
    fn odd_system_values() {
        assert_eq!(kernel("6.12.1-annas-laptop"), "6.12.1");
        assert_eq!(distribution("ID=arch"), "arch");
        assert_eq!(distribution(""), "unknown");
        assert_eq!(word("a\nb/c"), "abc");
    }
}
