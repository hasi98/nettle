// SPDX-License-Identifier: GPL-3.0-or-later

//! Ask before connecting: the answers, the questions that wait, and who is never asked about.

use std::collections::{BTreeMap, HashSet};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

pub const MAX_WAITING: usize = 100;

/// Parts of the system that need the network, where distributions put them. Only a file that belongs
/// to root counts. Programs that run what others tell them, such as shells, curl and python, must
/// never be here.
const SYSTEM_PARTS: [&str; 34] = [
    // Name lookups.
    "/usr/lib/systemd/systemd-resolved",
    "/lib/systemd/systemd-resolved",
    "/usr/sbin/dnsmasq",
    "/usr/bin/dnsmasq",
    // The address of this computer, and whether the network works.
    "/usr/lib/systemd/systemd-networkd",
    "/lib/systemd/systemd-networkd",
    "/usr/sbin/NetworkManager",
    "/usr/bin/NetworkManager",
    "/usr/sbin/dhclient",
    "/sbin/dhclient",
    "/usr/bin/dhclient",
    "/usr/sbin/dhcpcd",
    "/usr/bin/dhcpcd",
    // The clock. Secure connections fail when it is wrong.
    "/usr/lib/systemd/systemd-timesyncd",
    "/lib/systemd/systemd-timesyncd",
    "/usr/sbin/chronyd",
    "/usr/bin/chronyd",
    "/usr/sbin/ntpd",
    "/usr/bin/ntpd",
    // Remote access. These are always free, and are here so that nobody has to wonder.
    "/usr/sbin/sshd",
    "/usr/bin/sshd",
    "/usr/lib/openssh/sshd-session",
    "/usr/libexec/openssh/sshd-session",
    "/usr/lib/ssh/sshd-session",
    // Security updates.
    "/usr/lib/apt/methods/http",
    "/usr/lib/apt/methods/https",
    "/usr/bin/dnf5",
    "/usr/libexec/packagekitd",
    "/usr/lib/packagekitd",
    "/usr/bin/zypper",
    "/usr/bin/pacman",
    "/usr/lib/snapd/snapd",
    "/usr/libexec/snapd/snapd",
    "/usr/bin/rpm-ostree",
];

pub fn system_parts() -> HashSet<String> {
    let owned_by_root = |path: &&str| std::fs::metadata(path).is_ok_and(|m| m.is_file() && m.uid() == 0);
    // The kernel reports programs by their real location.
    let real = |path: &str| Some(std::fs::canonicalize(path).ok()?.to_str()?.to_string());
    SYSTEM_PARTS.into_iter().filter(owned_by_root).filter_map(real).collect()
}

/// Changes with each start of the computer.
pub fn boot_id() -> String {
    std::fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap_or_default().trim().to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Answer {
    pub name: String,
    pub allow: bool,
    pub time: i64,
    #[serde(default)]
    pub known_before: bool,
    /// The start of the computer that the answer is for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub on: bool,
    /// By path.
    pub answers: BTreeMap<String, Answer>,
}

impl Settings {
    pub fn check(&self) -> Result<(), String> {
        match self.answers.keys().find(|path| !path.starts_with('/')) {
            Some(path) => Err(format!("\"{path}\" is not a path")),
            None => Ok(()),
        }
    }

    pub fn forget_older_starts(&mut self, boot: &str) {
        self.answers.retain(|_, answer| answer.boot.as_ref().is_none_or(|b| b == boot && !boot.is_empty()));
    }

    /// Allows programs that were used before. Earlier answers stay.
    pub fn learn(&mut self, programs: impl IntoIterator<Item = (String, String)>, now: i64) {
        // Some rows of the history have no path, because the program ended too soon.
        for (path, name) in programs.into_iter().filter(|(path, _)| path.starts_with('/')) {
            self.answers.entry(path).or_insert(Answer { name, allow: true, time: now, known_before: true, boot: None });
        }
    }

    pub fn allowed(&self) -> impl Iterator<Item = &String> {
        self.answers.iter().filter(|(_, answer)| answer.allow).map(|(path, _)| path)
    }

    /// The newest first.
    pub fn list(&self) -> Vec<Value> {
        let mut list: Vec<_> = self.answers.iter().collect();
        list.sort_by_key(|(_, answer)| (answer.known_before, std::cmp::Reverse(answer.time)));
        list.into_iter()
            .map(|(path, a)| {
                json!({
                    "path": path, "name": a.name, "allow": a.allow, "until_restart": a.boot.is_some(),
                    "time": a.time, "known_before": a.known_before,
                })
            })
            .collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Question {
    pub id: u64,
    pub path: String,
    pub name: String,
    /// Programs on Linux are not signed. Here so that both systems answer alike.
    pub publisher: Option<String>,
    pub remote_ip: String,
    pub host: Option<String>,
    pub country: Option<String>,
    /// `None` for protocols without ports, such as ping.
    pub port: Option<u16>,
    pub protocol: String,
    pub first: i64,
    pub last: i64,
    pub tries: u64,
}

#[derive(Default)]
pub struct Waiting {
    pub list: Vec<Question>,
    last_id: u64,
}

impl Waiting {
    /// One question for each program. It shows the latest try. With too many, the program stays
    /// blocked and gets its question when there is room.
    pub fn add(&mut self, new: Question) -> bool {
        if let Some(known) = self.list.iter_mut().find(|q| q.path == new.path) {
            let host = new.host.or_else(|| known.host.take().filter(|_| known.remote_ip == new.remote_ip));
            *known = Question { id: known.id, first: known.first, tries: known.tries + 1, host, ..new };
            return false;
        }
        if self.list.len() >= MAX_WAITING {
            return false;
        }
        self.last_id += 1;
        self.list.push(Question { id: self.last_id, ..new });
        true
    }
}

/// Finds a path by itself, its name, or its file name. `None` when nothing or more than one fits.
pub fn find<'a>(programs: impl Iterator<Item = (&'a str, &'a str)> + Clone, wanted: &str) -> Option<String> {
    if let Some((path, _)) = programs.clone().find(|(path, _)| *path == wanted) {
        return Some(path.to_string());
    }
    let file_name = |path: &str| Path::new(path).file_name().is_some_and(|n| n.eq_ignore_ascii_case(wanted));
    let mut fitting = programs.filter(|(path, name)| name.eq_ignore_ascii_case(wanted) || file_name(path));
    let (path, _) = fitting.next()?;
    fitting.next().is_none().then(|| path.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    pub fn question(path: &str, now: i64) -> Question {
        Question {
            id: 0, path: path.into(), name: "x".into(), publisher: None, remote_ip: "203.0.113.9".into(), host: None,
            country: None, port: Some(443), protocol: "tcp".into(), first: now, last: now, tries: 1,
        }
    }

    #[test]
    fn a_program_gets_one_question_and_the_list_is_not_endless() {
        let mut waiting = Waiting::default();
        assert!(waiting.add(Question { host: Some("example.com".into()), ..question("/a", 1) }));
        assert!(!waiting.add(question("/a", 5)));
        let a = &waiting.list[0];
        assert_eq!((a.id, a.first, a.last, a.tries, a.host.as_deref()), (1, 1, 5, 2, Some("example.com")));
        (2..=MAX_WAITING).for_each(|i| assert!(waiting.add(question(&format!("/{i}"), 1))));
        assert!(!waiting.add(question("/late", 1)));
        waiting.list.remove(0);
        assert!(waiting.add(question("/late", 1)));
        assert_eq!(waiting.list.last().unwrap().id, 101);
    }

    #[test]
    fn answers_until_a_restart_end_and_older_answers_stay() {
        let mut settings = Settings::default();
        let answer = |allow: bool, boot: Option<&str>| Answer {
            name: "x".into(), allow, time: 1, known_before: false, boot: boot.map(str::to_string),
        };
        for (path, given) in [("/no", answer(false, None)), ("/now", answer(true, Some("a"))), ("/old", answer(true, Some("b")))] {
            settings.answers.insert(path.into(), given);
        }
        settings.forget_older_starts("a");
        settings.learn(["/no", "/new", "unknown:sh"].map(|p| (p.to_string(), "n".to_string())), 9);
        assert_eq!(settings.allowed().collect::<Vec<_>>(), ["/new", "/now"]);
        assert_eq!(settings.answers.len(), 3);
        settings.forget_older_starts("");
        assert_eq!(settings.allowed().collect::<Vec<_>>(), ["/new"]);
        assert!(settings.check().is_ok());
    }

    #[test]
    fn a_name_has_to_fit_one_program() {
        let programs = [("/opt/a/run", "Game"), ("/opt/b/run", "Tool"), ("/usr/bin/curl", "curl")];
        let find = |wanted: &str| find(programs.into_iter(), wanted);
        assert_eq!(find("game").as_deref(), Some("/opt/a/run"));
        assert_eq!(find("/opt/b/run").as_deref(), Some("/opt/b/run"));
        assert_eq!((find("run"), find("cur")), (None, None));
    }

    #[test]
    fn nothing_that_runs_other_programs_is_part_of_the_system() {
        for path in SYSTEM_PARTS {
            let name = path.rsplit('/').next().unwrap();
            let runs_others = ["sh", "bash", "dash", "zsh", "curl", "wget", "python3", "perl", "node", "ssh", "nc", "sudo"];
            assert!(path.starts_with('/') && !runs_others.contains(&name), "{path}");
        }
    }
}
