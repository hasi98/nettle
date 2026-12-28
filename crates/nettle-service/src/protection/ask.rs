// SPDX-License-Identifier: GPL-3.0-or-later
//! Ask before connecting: the answers, the questions that wait, and who is never asked about.
use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};

use super::filters::SYSTEM;
use super::pc::windows_dir;
use super::{Saved, Settings};
use crate::auto_rules::is_plain_path;

pub const MAX_WAITING: usize = 100;
/// The clock of a PC is corrected now and then, so the time of the last start is not exact.
const SAME_START: i64 = 60;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    #[default]
    Off,
    Ask,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Duration {
    Always,
    Restart,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Answer {
    pub path: String,
    pub name: String,
    pub allow: bool,
    pub until_restart: bool,
    pub time: i64,
    pub known_before: bool,
    /// When Windows had started, for an answer until the next start.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot: Option<i64>,
    /// Who signed the file, for programs that get a new folder with each update.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AskSettings {
    pub mode: Mode,
    /// By path in lower case.
    pub answers: BTreeMap<String, Answer>,
}

impl Settings for AskSettings {
    const FILE: &'static str = "ask.json";
    const WHAT: &'static str = "ask before connecting";
    fn check(&self) -> Result<(), String> {
        if self
            .answers
            .iter()
            .any(|(key, a)| *key != key_of(&a.path) || !can_be_asked(&a.path))
        {
            return Err("an answer has no valid path".into());
        }
        Ok(())
    }
    fn is_on(&self) -> bool {
        self.mode == Mode::Ask
    }
    fn turn_off(&mut self) {
        self.mode = Mode::Off;
    }
}

impl AskSettings {
    /// The last decision about another version of the same program.
    pub fn of_other_version(&self, key: &str) -> Option<&Answer> {
        let identity = identity_of(key)?;
        self.answers
            .iter()
            .filter(|(other, _)| *other != key && identity_of(other).as_ref() == Some(&identity))
            .map(|(_, a)| a)
            .max_by_key(|a| (a.time, !a.allow))
    }

    pub fn forget_older_starts(&mut self, boot: i64) {
        self.answers.retain(|_, a| {
            !a.until_restart || a.boot.is_some_and(|b| (b - boot).abs() <= SAME_START)
        });
    }

    /// Allows every program that was used before. Earlier answers stay.
    pub fn learn(&mut self, programs: Vec<(String, String)>, now: i64) {
        for (path, name) in programs {
            if !can_be_asked(&path) || is_system_part(&path) {
                continue;
            }
            self.answers.entry(key_of(&path)).or_insert(Answer {
                path,
                name,
                allow: true,
                until_restart: false,
                time: now,
                known_before: true,
                boot: None,
                publisher: None,
            });
        }
    }
}

/// The same for all versions of a program that gets a new folder with each update, like
/// `app-1.0.9\\discord.exe`. None if there is no version in its folder.
pub fn identity_of(key: &str) -> Option<String> {
    let (folder, file) = key.rsplit_once('\\')?;
    let mut identity = String::new();
    let mut rest = folder;
    let mut found = false;
    while let Some(start) = rest.find(|c: char| c.is_ascii_digit()) {
        let (before, number) = rest.split_at(start);
        let end = number
            .find(|c: char| !c.is_ascii_digit() && c != '.')
            .unwrap_or(number.len());
        let (number, after) = number.split_at(end);
        let is_version = number.trim_end_matches('.').contains('.');
        found |= is_version;
        identity += before;
        identity += if is_version { "*" } else { number };
        rest = after;
    }
    found.then(|| format!("{identity}{rest}\\{file}"))
}

pub fn key_of(path: &str) -> String {
    path.to_lowercase()
}

/// Nettle has rows without a path for programs that ended too soon.
pub fn can_be_asked(path: &str) -> bool {
    is_plain_path(path) || path.to_lowercase().starts_with(r"\device\")
}

/// Parts of Windows that need the network, in its folder. Programs that run what others tell them,
/// like PowerShell, cmd, curl, wscript, mshta, rundll32, python and bash, must never be here.
const SYSTEM_PARTS: [&str; 5] = [
    // Looks up names, gets the address of this PC, sets the clock and downloads updates. All
    // services in it have the same name here, so they cannot be told apart.
    r"System32\svchost.exe",
    // Sign-in, and whether certificates are still valid.
    r"System32\lsass.exe",
    // Windows Update.
    r"System32\MoUsoCoreWorker.exe",
    r"UUS\amd64\MoUsoCoreWorker.exe",
    r"UUS\arm64\MoUsoCoreWorker.exe",
];
/// Microsoft Defender gets a new folder with each update. Only Windows can write there.
const DEFENDER_FOLDER: &str = r"C:\ProgramData\Microsoft\Windows Defender\Platform";
const DEFENDER: &str = "MsMpEng.exe";

fn fixed_parts() -> impl Iterator<Item = String> {
    let windows = windows_dir();
    // The kernel: shared folders and drivers. It has no file.
    std::iter::once(SYSTEM.to_string()).chain(
        SYSTEM_PARTS
            .into_iter()
            .map(move |p| windows.join(p).to_string_lossy().into_owned()),
    )
}

pub fn system_parts() -> Vec<String> {
    let defender = std::fs::read_dir(DEFENDER_FOLDER)
        .into_iter()
        .flatten()
        .flatten()
        .map(|folder| folder.path().join(DEFENDER).to_string_lossy().into_owned());
    fixed_parts().chain(defender).collect()
}

pub fn is_system_part(path: &str) -> bool {
    let is = |a: &str, b: &str| a.to_lowercase() == b.to_lowercase();
    let path_of = Path::new(path);
    let in_defender = path_of
        .parent()
        .and_then(Path::parent)
        .is_some_and(|p| is(&p.to_string_lossy(), DEFENDER_FOLDER));
    let name = path_of
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    (in_defender && is(&name, DEFENDER)) || fixed_parts().any(|p| is(&p, path))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Question {
    pub id: u64,
    pub path: String,
    pub name: String,
    pub publisher: Option<String>,
    pub remote_ip: String,
    pub host: Option<String>,
    pub country: Option<String>,
    pub port: u16,
    pub protocol: String,
    pub first: i64,
    pub last: i64,
    pub tries: u64,
}

#[derive(Debug, Serialize)]
pub struct AskStatus {
    pub mode: Mode,
    pub available: bool,
    pub error: Option<String>,
    pub waiting: Vec<Question>,
    pub answers: Vec<Answer>,
}

pub struct Ask {
    pub saved: Saved<AskSettings>,
    pub waiting: Vec<Question>,
    pub next_id: u64,
    /// How Windows calls allowed programs that it blocked although they have a filter, for example
    /// because their drive was not there when the filter was made. By path in lower case.
    pub other_names: BTreeMap<String, String>,
    /// Allowed programs whose publisher is still to be read, by path in lower case.
    pub unread: Vec<String>,
}

impl Ask {
    pub fn find_unread(&mut self) {
        let answers = self.saved.value.answers.iter();
        self.unread = answers
            .filter(|(key, a)| a.allow && a.publisher.is_none() && identity_of(key).is_some())
            .map(|(key, _)| key.clone())
            .collect();
    }

    pub fn is_waiting(&self, key: &str) -> bool {
        self.waiting.iter().any(|q| key_of(&q.path) == key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_of_a_program_are_the_same_program() {
        let same = [
            (r"c:\u\discord\app-1.0.9001\discord.exe", r"c:\u\discord\app-1.0.9002\discord.exe"),
            (r"c:\x\120.0.6099.71\a.exe", r"c:\x\121.0.1.2\a.exe"),
            (r"c:\windowsapps\a.b_1.2.0.0_x64__abc1\b.exe", r"c:\windowsapps\a.b_1.13.0.0_x64__abc1\b.exe"),
        ];
        for (a, b) in same {
            assert!(identity_of(a).is_some() && identity_of(a) == identity_of(b), "{a}");
        }
        assert_ne!(identity_of(r"c:\x\1.0\a.exe"), identity_of(r"c:\x\1.1\b.exe"));
        assert_ne!(identity_of(r"c:\x\1.0\a.exe"), identity_of(r"c:\y\1.0\a.exe"));
        assert_ne!(identity_of(r"c:\x64\1.0\a.exe"), identity_of(r"c:\x86\1.0\a.exe"));
        for none in [r"c:\x\a.exe", r"c:\x\a-1.2.exe", r"c:\office16\a.exe", r"c:\v1.\a.exe", "", "ä"] {
            assert_eq!(identity_of(none), None, "{none}");
        }
    }

    #[test]
    fn only_known_parts_of_windows_are_never_asked_about() {
        let windows = windows_dir();
        let part = |p: &str| windows.join(p).to_string_lossy().into_owned();
        for path in [
            SYSTEM.to_string(),
            part(r"system32\SVCHOST.exe"),
            format!(r"{DEFENDER_FOLDER}\4.18.1-0\MsMpEng.exe"),
        ] {
            assert!(is_system_part(&path), "{path}");
        }
        for path in [
            r"C:\Temp\svchost.exe".to_string(),
            r"C:\Temp\System".into(),
            part("svchost.exe"),
            part(r"System32\curl.exe"),
            part(r"System32\WindowsPowerShell\v1.0\powershell.exe"),
            format!(r"{DEFENDER_FOLDER}\4.18.1-0\MpCmdRun.exe"),
            format!(r"{DEFENDER_FOLDER}\MsMpEng.exe"),
        ] {
            assert!(!is_system_part(&path), "{path}");
        }
    }
}
