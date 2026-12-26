// SPDX-License-Identifier: GPL-3.0-or-later

//! Desktop notifications, with the `notify-send` program that desktops come with.

use std::io::ErrorKind;
use std::process::{Command, Stdio};

use serde_json::Value;

use crate::text::{clean, clean_lines};

const PROGRAM: &str = "notify-send";

fn failed(error: std::io::Error) -> String {
    if error.kind() == ErrorKind::NotFound {
        "notify-send is missing. Install the package libnotify-bin (Debian, Ubuntu) or libnotify (Fedora, Arch).".into()
    } else {
        format!("Cannot run notify-send: {error}")
    }
}

pub fn check() -> Result<(), String> {
    let mut version = Command::new(PROGRAM);
    version.arg("--version").stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    version.status().map(|_| ()).map_err(failed)
}

/// The text allows markup, and `notify-send` reads backslashes as the start of codes like \n.
fn escape(body: &str) -> String {
    clean_lines(body).replace('\\', "\\\\").replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

fn arguments(alert: &Value) -> Vec<String> {
    let urgency = match alert["severity"].as_str() {
        Some("high") => "critical",
        Some("warning") => "normal",
        _ => "low",
    };
    let field = |name: &str| alert[name].as_str().unwrap_or_default();
    vec![
        "--app-name=Nettle".into(),
        format!("--urgency={urgency}"),
        // What follows is never an option, whatever an app is called.
        "--".into(),
        clean(field("title")),
        escape(field("body")),
    ]
}

pub fn show(alert: &Value) -> Result<(), String> {
    let status = Command::new(PROGRAM).args(arguments(alert)).stdin(Stdio::null()).status().map_err(failed)?;
    if status.success() {
        Ok(())
    } else {
        Err("The desktop did not accept a notification. Is this a graphical session?".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn names_are_text_and_never_options_or_markup() {
        let alert = json!({ "severity": "high", "title": "--help\u{0}", "body": "<b>a & b</b>\nC:\\n\u{1b}" });
        assert_eq!(
            arguments(&alert),
            [
                "--app-name=Nettle",
                "--urgency=critical",
                "--",
                "--help?",
                "&lt;b&gt;a &amp; b&lt;/b&gt;\nC:\\\\n?"
            ]
        );
        assert_eq!(arguments(&json!({ "severity": "info" }))[1], "--urgency=low");
    }
}
