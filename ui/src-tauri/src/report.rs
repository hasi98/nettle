// SPDX-License-Identifier: GPL-3.0-or-later
//! The text behind "Copy problem report". People paste it in public, so it holds no app names,
//! paths, addresses, host names, device names, user or computer names, or history.

use std::net::Ipv4Addr;

use serde::Serialize;
use tauri::{Manager, State};
use windows::Win32::System::Registry::{RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD, RRF_RT_REG_SZ};
use windows::core::{HSTRING, w};

use crate::service_client::{
    EnrichmentStatus, FirewallStatus, FwRuleRow, NettleClient, ServiceStatus, SpeedLimitsResponse,
};
use crate::settings::{load_settings, UiSettings};

struct Facts {
    app_version: &'static str,
    portable: bool,
    windows: String,
    webview: String,
    service: Result<ServiceStatus, String>,
    firewall: Result<FirewallStatus, String>,
    rules: Result<Vec<FwRuleRow>, String>,
    limits: Result<SpeedLimitsResponse, String>,
    geoip: Result<EnrichmentStatus, String>,
    settings: UiSettings,
    scale: Option<f64>,
    window: String,
    /// Words that must not survive in an error message.
    names: Vec<String>,
}

/// Names, then paths, then anything shaped like an address or a host name.
fn redact(message: &str, names: &[String]) -> String {
    let lines = message.lines().map(|line| {
        let mut chars: Vec<char> = line.chars().collect();
        replace_quoted(&mut chars);
        replace_names(&mut chars, names);
        replace_paths(&mut chars);
        replace_addresses(&chars)
    });
    let text = lines.collect::<Vec<_>>().join(" ");
    text.chars().take(300).collect()
}

fn replace(chars: &mut Vec<char>, from: usize, to: usize, with: &str) -> usize {
    chars.splice(from..to, with.chars());
    from + with.len()
}

fn word_at(chars: &[char], i: usize) -> bool {
    chars.get(i).is_some_and(|c| c.is_alphanumeric())
}

fn replace_quoted(chars: &mut Vec<char>) {
    let mut i = 0;
    while i < chars.len() {
        let close = match chars[i] {
            '"' | '`' => chars[i],
            '“' => '”',
            '‘' => '’',
            // Not the apostrophe in "can't".
            '\'' if i == 0 || !word_at(chars, i - 1) => '\'',
            _ => {
                i += 1;
                continue;
            }
        };
        let end = (i + 1..chars.len())
            .find(|&j| chars[j] == close && (close != '\'' || !word_at(chars, j + 1)))
            .map_or(chars.len(), |j| j + 1);
        i = replace(chars, i, end, "[name]");
    }
}

fn replace_names(chars: &mut Vec<char>, names: &[String]) {
    let lower = |c: char| c.to_lowercase().next().unwrap_or(c);
    let mut names: Vec<Vec<char>> = names.iter().map(|n| n.chars().map(lower).collect()).collect();
    names.retain(|n: &Vec<char>| n.len() >= 2);
    names.sort_by_key(|n| std::cmp::Reverse(n.len()));
    let mut i = 0;
    while i < chars.len() {
        let found = names.iter().find(|name| {
            (i == 0 || !word_at(chars, i - 1))
                && !word_at(chars, i + name.len())
                && chars.get(i..i + name.len()).is_some_and(|part| part.iter().map(|&c| lower(c)).eq(name.iter().copied()))
        });
        match found.map(Vec::len) {
            Some(length) => i = replace(chars, i, i + length, "[name]"),
            None => i += 1,
        }
    }
}

/// The words our own messages put right after a path.
fn ends_a_path(rest: &[char]) -> bool {
    [" (os error ", " not found)"].iter().any(|end| rest.iter().copied().take(end.len()).eq(end.chars()))
}

/// Folder names may hold spaces, so a path runs until a character no path can hold.
fn replace_paths(chars: &mut Vec<char>) {
    let drive = |c: &[char], i: usize| c.get(i).is_some_and(|c| c.is_ascii_alphabetic()) && c.get(i + 1) == Some(&':');
    let mut from = 0;
    while from < chars.len() {
        let start = (from..chars.len()).find_map(|i| {
            let boundary = i == 0 || chars[i - 1].is_whitespace() || "(=[<".contains(chars[i - 1]);
            let windows = drive(chars, i) && matches!(chars.get(i + 2), Some('\\' | '/')) && (i == 0 || !word_at(chars, i - 1));
            let unix = chars[i] == '/' && boundary && word_at(chars, i + 1);
            if windows || unix {
                Some(i)
            } else if chars[i] == '\\' {
                let word = (from..i).rev().find(|&j| chars[j].is_whitespace() || "(=[<".contains(chars[j]));
                Some(word.map_or(from, |j| j + 1))
            } else {
                None
            }
        });
        let Some(start) = start else { return };
        let mut end = start;
        while matches!(chars.get(end), Some('\\' | '?')) {
            end += 1;
        }
        if drive(chars, end) {
            end += 2;
        }
        while end < chars.len() && !":<>|*?\"".contains(chars[end]) && !ends_a_path(&chars[end..]) {
            end += 1;
        }
        from = replace(chars, start, end, "[path]");
    }
}

fn is_address(word: &str) -> bool {
    let chars: Vec<char> = word.chars().collect();
    let dotted_name = chars.windows(3).any(|w| w[1] == '.' && w[0].is_alphanumeric() && w[2].is_alphanumeric())
        && chars.iter().any(|c| c.is_alphabetic());
    let mac = word.split('-').count() == 6 && word.split('-').all(|p| p.len() == 2 && p.chars().all(|c| c.is_ascii_hexdigit()));
    let port = word.rsplit_once(':').is_some_and(|(host, port)| {
        host.chars().any(char::is_alphabetic) && port.len() >= 2 && port.chars().all(|c| c.is_ascii_digit())
    });
    word.contains("://")
        || word.contains('@')
        // IPv6 in any form, with or without a zone or port.
        || word.matches(':').count() >= 2
        || word.split([':', '/', '%', '-']).any(|part| part.parse::<Ipv4Addr>().is_ok())
        || dotted_name
        || mac
        || port
}

fn replace_addresses(chars: &[char]) -> String {
    let separator = |c: char| c.is_whitespace() || "()[]{},;=<>|!\"'".contains(c);
    let text: String = chars.iter().collect();
    text.split_inclusive(separator)
        .map(|piece| {
            let word = piece.trim_end_matches(separator);
            let rest = &piece[word.len()..];
            let mut core = word.trim_end_matches('.');
            if !core.ends_with("::") {
                core = core.trim_end_matches(':');
            }
            if is_address(core) {
                format!("[address]{}{rest}", &word[core.len()..])
            } else {
                piece.to_string()
            }
        })
        .collect()
}

fn date(epoch: Option<u64>) -> String {
    let Some(epoch) = epoch else { return "not installed".into() };
    // Days since 1970 to a calendar date, counting years from March.
    let days = (epoch / 86_400) as i64 + 719_468;
    let era = days / 146_097;
    let doe = days - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year}-{month:02}-{:02}", doy - (153 * mp + 2) / 5 + 1)
}

fn render(facts: &Facts) -> String {
    let mut names = facts.names.clone();
    for rule in facts.rules.iter().flatten() {
        let file = rule.exe_path.rsplit(['\\', '/']).next().unwrap_or_default();
        let stem = file.rsplit_once('.').map_or(file, |(stem, _)| stem);
        names.extend([rule.app_name.clone(), file.to_string(), stem.to_string()]);
    }
    let clean = |message: &str| redact(message, &names);
    let yes = |value: bool| if value { "yes" } else { "no" };
    let on = |value: bool| if value { "on" } else { "off" };
    let mut lines = vec!["Nettle problem report".to_string()];
    let mut add = |label: &str, value: String| lines.push(format!("{label}: {value}"));

    add("App version", facts.app_version.to_string());
    match &facts.service {
        Ok(s) => {
            add("Service version", clean_version(&s.version));
            add("Versions match", yes(s.version == facts.app_version).into());
        }
        Err(_) => add("Service version", "unknown".into()),
    }
    add("Edition", if facts.portable { "portable" } else { "installed" }.into());
    add("Windows", facts.windows.clone());
    add("WebView2", facts.webview.clone());
    match &facts.service {
        Ok(s) => {
            add("Service reachable", "yes".into());
            add("Service uptime", format!("{}h {}m", s.uptime_secs / 3600, s.uptime_secs / 60 % 60));
            add("Capture running", yes(s.capture_running).into());
            add("Lost events", s.dropped_events.to_string());
            add("Database size", format!("{:.1} MB", s.db_size_bytes as f64 / 1_000_000.0));
        }
        Err(e) => add("Service reachable", format!("no ({})", clean(e))),
    }
    match &facts.firewall {
        Ok(f) => {
            add("Firewall profiles", format!(
                "domain {}, private {}, public {} (active profile {})",
                on(f.domain_enabled), on(f.private_enabled), on(f.public_enabled), on(f.active_profile_enabled)
            ));
            add("Firewall readable", yes(f.backend_ok).into());
            add("Group Policy override", yes(f.gp_override).into());
            add("Other firewall products", f.third_party_firewalls.len().to_string());
            add("Drifted rules", f.drift.len().to_string());
            add("Lockdown", on(f.lockdown_active).into());
            if let Some(e) = &f.last_error {
                add("Firewall last error", clean(e));
            }
        }
        Err(e) => add("Firewall status", format!("unavailable ({})", clean(e))),
    }
    match &facts.rules {
        Ok(rules) => add("Firewall rules", format!("{} ({} enabled)", rules.len(), rules.iter().filter(|r| r.enabled).count())),
        Err(e) => add("Firewall rules", format!("unavailable ({})", clean(e))),
    }
    match &facts.limits {
        Ok(l) => {
            add("Speed limits", l.limits.len().to_string());
            add("Speed limiting works", yes(l.available).into());
            add("Speed limiting last error", l.error.as_deref().map_or("none".into(), clean));
        }
        Err(e) => add("Speed limits", format!("unavailable ({})", clean(e))),
    }
    match &facts.geoip {
        Ok(e) => add("GeoIP databases", format!("city {}, ASN {}", date(e.geoip.city_db_date), date(e.geoip.asn_db_date))),
        Err(e) => add("GeoIP databases", format!("unavailable ({})", clean(e))),
    }
    add("Reverse DNS lookups", on(facts.settings.reverse_dns_enabled).into());
    add("GeoIP auto download", on(facts.settings.geoip_auto_download).into());
    add("Update check on startup", on(facts.settings.auto_check_updates).into());
    add("Desktop notifications", on(facts.settings.desktop_notifications_enabled).into());
    add("Display scale", facts.scale.map_or("unknown".into(), |s| format!("{:.0}%", s * 100.0)));
    add("Window size", facts.window.clone());
    lines.join("\n") + "\n"
}

/// The version comes from whatever answers on the service port, so only digits and a short tag pass.
fn clean_version(version: &str) -> String {
    let (number, tag) = version.split_once('-').unwrap_or((version, ""));
    let plain = number.len() <= 20
        && number.chars().all(|c| c.is_ascii_digit() || c == '.')
        && tag.len() <= 10
        && tag.chars().all(|c| c.is_ascii_alphanumeric());
    if plain && number.parse::<Ipv4Addr>().is_err() { version.into() } else { "unreadable".into() }
}

fn registry_text(name: &str) -> String {
    let mut buffer = [0u16; 64];
    let mut size = std::mem::size_of_val(&buffer) as u32;
    let read = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            w!("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion"),
            &HSTRING::from(name),
            RRF_RT_REG_SZ,
            None,
            Some(buffer.as_mut_ptr().cast()),
            Some(&mut size),
        )
    };
    if read.is_err() {
        return String::new();
    }
    String::from_utf16_lossy(&buffer[..(size as usize / 2).saturating_sub(1)])
}

fn windows_version() -> String {
    let build = registry_text("CurrentBuildNumber");
    let (mut revision, mut size) = (0u32, 4u32);
    let _ = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            w!("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion"),
            w!("UBR"),
            RRF_RT_REG_DWORD,
            None,
            Some((&mut revision as *mut u32).cast()),
            Some(&mut size),
        )
    };
    // The registry's product name still says Windows 10 on Windows 11.
    let name = match build.parse::<u32>() {
        _ if registry_text("InstallationType").starts_with("Server") => "Windows Server",
        Ok(n) if n >= 22_000 => "Windows 11",
        _ => "Windows 10",
    };
    format!("{name} {} {}, build {build}.{revision}", registry_text("DisplayVersion"), registry_text("EditionID"))
}

#[derive(Serialize)]
pub struct Report {
    text: String,
    service: bool,
}

#[tauri::command]
pub async fn problem_report(
    window: tauri::WebviewWindow,
    client: State<'_, NettleClient>,
) -> Result<Report, String> {
    let service = client.get_status().await;
    // Without a service every request would only wait and fail the same way.
    let (firewall, rules, limits, geoip, apps) = if service.is_ok() {
        tokio::join!(
            client.get_firewall_status(),
            client.get_firewall_rules(),
            client.get_speed_limits(),
            client.get_enrichment_status(),
            client.get_apps(),
        )
    } else {
        let off = || "service not reachable".to_string();
        (Err(off()), Err(off()), Err(off()), Err(off()), Err(off()))
    };
    let mut names: Vec<String> = ["USERNAME", "COMPUTERNAME", "USERDOMAIN", "USERDNSDOMAIN"]
        .iter()
        .filter_map(|key| std::env::var(key).ok())
        .collect();
    names.extend(apps.into_iter().flatten().map(|app| app.name));

    let main = window.app_handle().get_webview_window("main");
    let scale = main.as_ref().unwrap_or(&window).scale_factor().ok();
    let size = main.and_then(|main| {
        let size = main.inner_size().ok()?.to_logical::<u32>(main.scale_factor().ok()?);
        Some(if main.is_minimized().ok()? {
            "minimised".to_string()
        } else {
            let maximized = if main.is_maximized().ok()? { ", maximised" } else { "" };
            format!("{}x{}{maximized}", size.width, size.height)
        })
    });

    let facts = Facts {
        app_version: env!("CARGO_PKG_VERSION"),
        portable: cfg!(feature = "portable"),
        windows: windows_version(),
        webview: tauri::webview_version().unwrap_or_else(|_| "unknown".into()),
        service,
        firewall,
        rules,
        limits,
        geoip,
        settings: load_settings(),
        scale,
        window: size.unwrap_or_else(|| "main window closed".into()),
        names,
    };
    Ok(Report { text: render(&facts), service: facts.service.is_ok() })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRETS: &[&str] = &[
        "Jane", "Doe", "JANE-LAPTOP", "Secret", "Chat", "secretchat", "Banking", "Projects", "10.1.2.3", "192.168",
        "fe80", "2a00", "1450", "example", "corp", "intranet", "nas", "aa-bb", "aa:bb",
    ];

    const ERRORS: &[&str] = &[
        "Cannot read C:\\Users\\Jane Doe\\AppData\\api-token: permission denied.",
        "open \\\\?\\C:\\Users\\Jane Doe\\My Banking Projects\\x.db failed (os error 5)",
        "share \\\\nas\\Banking Projects is gone",
        "D:/Banking Projects/Secret Chat.exe was not found",
        "relative Projects\\Banking\\x and /home/jane/Banking",
        "Failed to add rule \"Nettle - Secret Chat\" for 'secretchat.exe'",
        "Secret Chat: connect to 10.1.2.3:443 and 192.168.1.1/24 failed",
        "no route to fe80::1%12, [2a00:1450:4001:82a::200e]:443 or 2a00:1450:4001:82a:0:0:0:200e",
        "lookup intranet.corp.example.com. failed; also nas:8080 and jane@example.com",
        "GET http://intranet:47800/v1/status: refused for JANE-LAPTOP\\Jane (aa-bb-cc-dd-ee-ff, aa:bb:cc:dd:ee:ff)",
        "addr=10.1.2.3, ip:192.168.0.9 host=example.org",
    ];

    fn names() -> Vec<String> {
        ["Jane", "Doe", "JANE-LAPTOP", "Secret Chat"].map(String::from).to_vec()
    }

    fn assert_clean(text: &str) {
        let lower = text.to_lowercase();
        for secret in SECRETS {
            // Whole words only: "nas" is inside other words, and so is "doe".
            let secret = secret.to_lowercase();
            let found = lower.match_indices(&secret).any(|(i, _)| {
                let before = lower[..i].chars().next_back();
                let after = lower[i + secret.len()..].chars().next();
                !before.is_some_and(char::is_alphanumeric) && !after.is_some_and(char::is_alphanumeric)
            });
            assert!(!found, "{secret} survived in {text}");
        }
    }

    #[test]
    fn redaction_removes_names_paths_addresses_and_hosts() {
        let rule_names = ["secretchat".to_string()];
        for error in ERRORS {
            assert_clean(&redact(error, &[names(), rule_names.to_vec()].concat()));
        }
    }

    #[test]
    fn redaction_keeps_what_explains_the_problem() {
        let kept = redact("Cannot read C:\\ProgramData\\Nettle\\api-token: permission denied.", &[]);
        assert_eq!(kept, "Cannot read [path]: permission denied.");
        let kept = redact("Could not open C:\\a b\\c (os error 5)", &[]);
        assert_eq!(kept, "Could not open [path] (os error 5)");
        let kept = redact("Service not running (C:\\ProgramData\\Nettle\\api-token not found).", &[]);
        assert_eq!(kept, "Service not running ([path] not found).");
        for plain in ["Service not running", "WinDivert can't start, error 1275 (0x80070005).", "Access is denied: on/off"] {
            assert_eq!(redact(plain, &names()), plain);
        }
    }

    fn facts() -> Facts {
        let error = || ERRORS.join("\n");
        Facts {
            app_version: "1.1.1",
            portable: false,
            windows: "Windows 11 24H2 Professional, build 26100.1".into(),
            webview: "131.0.2903.70".into(),
            service: Ok(ServiceStatus { version: "1.1.0".into(), uptime_secs: 93_784, capture_running: true, dropped_events: 3, db_size_bytes: 48_234_496 }),
            firewall: Ok(FirewallStatus {
                backend_ok: true, active_profile_enabled: true, domain_enabled: true, private_enabled: false, public_enabled: true,
                gp_override: false, third_party_firewalls: vec!["Secret Wall".into()], drift: vec![],
                last_error: Some(error()), lockdown_active: false,
            }),
            rules: Ok(vec![FwRuleRow {
                id: 1, app_id: 1, app_name: "Secret Chat".into(), exe_path: "C:\\Banking\\secretchat.exe".into(), direction: "out".into(),
                action: "block".into(), profiles: 0, created_at: 0, expires_at: None, source: "user".into(), win_rule_name: "x".into(),
                enabled: true, exe_missing: false,
            }]),
            limits: Ok(SpeedLimitsResponse { limits: vec![], available: false, error: Some(error()) }),
            geoip: Err(error()),
            settings: UiSettings::default(),
            scale: Some(1.25),
            window: "980x640".into(),
            names: names(),
        }
    }

    #[test]
    fn the_report_holds_the_facts_and_no_secrets() {
        let text = render(&facts());
        assert_clean(&text);
        for line in [
            "App version: 1.1.1", "Service version: 1.1.0", "Versions match: no", "Edition: installed", "Service uptime: 26h 3m",
            "Lost events: 3", "Database size: 48.2 MB", "Other firewall products: 1", "Firewall rules: 1 (1 enabled)",
            "Display scale: 125%", "Window size: 980x640",
        ] {
            assert!(text.contains(line), "{line} missing from {text}");
        }
    }

    #[test]
    fn the_report_still_works_without_the_service() {
        let off = || Err::<(), _>("Service not running".to_string());
        let mut facts = facts();
        facts.service = off().map(|_| unreachable!());
        facts.firewall = off().map(|_| unreachable!());
        facts.rules = off().map(|_| unreachable!());
        facts.limits = off().map(|_| unreachable!());
        facts.geoip = off().map(|_| unreachable!());
        let text = render(&facts);
        assert!(text.contains("Service reachable: no (Service not running)") && text.contains("App version: 1.1.1"), "{text}");
    }

    #[test]
    fn reads_dates_versions_and_windows() {
        assert_eq!(date(Some(0)), "1970-01-01");
        assert_eq!(date(Some(1_709_164_800)), "2024-02-29");
        assert_eq!(date(None), "not installed");
        assert_eq!(clean_version("1.2.0-beta"), "1.2.0-beta");
        assert_eq!(clean_version("10.0.0.1"), "unreadable");
        assert_eq!(clean_version("C:\\x"), "unreadable");
        assert!(windows_version().contains("build 1") || windows_version().contains("build 2"), "{}", windows_version());
    }
}
