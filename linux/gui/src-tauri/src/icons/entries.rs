// SPDX-License-Identifier: GPL-3.0-or-later

//! Menu entries (`.desktop` files), and which one belongs to a running program.

use std::collections::HashMap;

/// Many programs run in these. An entry that starts one with a script says nothing about the others.
const RUNNERS: &[&str] = &[
    "python", "perl", "ruby", "java", "node", "bash", "sh", "dash", "zsh", "fish", "gjs", "gjs-console", "electron", "wine", "mono", "php",
    "lua", "pkexec", "sudo", "gapplication", "gtk-launch", "xdg-open", "dbus-launch", "dbus-run-session", "systemctl", "systemd-run",
    "gamemoderun", "nohup", "nice",
];

/// Folders with programs of many packages. Living in one of them means nothing.
const SHARED: &[&str] = &[
    "/", "/bin", "/sbin", "/usr", "/usr/bin", "/usr/sbin", "/usr/games", "/usr/lib", "/usr/lib64", "/usr/lib32", "/usr/libexec", "/usr/share",
    "/usr/local", "/usr/local/bin", "/usr/local/sbin", "/usr/local/games", "/usr/local/lib", "/usr/local/libexec", "/usr/local/share", "/opt",
    "/snap", "/home", "/root", "/tmp", "/var", "/var/lib", "/app", "/nix/store", "/run", "/mnt", "/media", "/srv", "/etc",
];

/// Only root can put a program here, so its file name can be trusted.
const SYSTEM: &[&str] = &["/usr/", "/opt/", "/bin/", "/sbin/", "/lib/"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// The file name without `.desktop`.
    pub id: String,
    /// A path, or a name in the icon themes.
    pub icon: String,
    program: String,
    /// What follows the program, without the places for files such as `%U`.
    args: Vec<String>,
    snap: Option<String>,
    flatpak: Option<String>,
    hidden: bool,
}

/// `None` for anything that is not a program with an icon.
pub fn parse(id: &str, text: &str) -> Option<Entry> {
    let mut lines = text.lines().map(str::trim).skip_while(|l| *l != "[Desktop Entry]").skip(1);
    let mut values = HashMap::new();
    for line in lines.by_ref().take_while(|l| !l.starts_with('[')) {
        if let Some((key, value)) = line.split_once('=').filter(|_| !line.starts_with('#')) {
            values.entry(key.trim_end()).or_insert_with(|| unescape(value.trim_start()));
        }
    }
    let value = |key: &str| values.get(key).map(String::as_str).filter(|v| !v.is_empty());
    if value("Type").is_some_and(|t| t != "Application") || value("Hidden") == Some("true") {
        return None;
    }
    let icon = value("Icon").filter(|i| i.starts_with('/') || !i.contains('/'))?;
    let mut words = split(value("Exec").or_else(|| value("TryExec"))?).into_iter().peekable();
    // `env NAME=value program`
    if words.peek().is_some_and(|w| w == "env" || w == "/usr/bin/env") {
        words.next();
        while words.next_if(|w| w.starts_with('-') || w.contains('=')).is_some() {}
    }
    let program = words.next()?;
    let args: Vec<_> = words.filter(|w| !w.starts_with('%') && !w.starts_with("@@")).collect();
    let snap = value("X-SnapInstanceName").map(String::from).or_else(|| program.strip_prefix("/snap/bin/").map(|p| p.split('.').next().unwrap_or(p).to_string()));
    let flatpak = value("X-Flatpak").map(String::from);
    Some(Entry { id: id.into(), icon: icon.into(), program, args, snap, flatpak, hidden: value("NoDisplay") == Some("true") })
}

/// The escapes that every value of the file can have.
fn unescape(value: &str) -> String {
    let mut text = String::with_capacity(value.len());
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            text.push(c);
            continue;
        }
        match chars.next() {
            Some('s') => text.push(' '),
            Some('n') => text.push('\n'),
            Some('t') => text.push('\t'),
            Some('r') => text.push('\r'),
            Some('\\') | None => text.push('\\'),
            // Not for this layer, for example `\"` that someone wrote too simply.
            Some(other) => text.extend(['\\', other]),
        }
    }
    text
}

/// The words of a command line, with its double quotes.
fn split(command: &str) -> Vec<String> {
    let (mut words, mut word, mut quoted, mut any) = (Vec::new(), String::new(), false, false);
    let mut chars = command.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => (quoted, any) = (!quoted, true),
            '\\' => word.extend(chars.next()),
            c if c.is_whitespace() && !quoted => {
                if any || !word.is_empty() {
                    words.push(std::mem::take(&mut word));
                }
                any = false;
            }
            c => word.push(c),
        }
    }
    if any || !word.is_empty() {
        words.push(word);
    }
    words
}

fn file_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// `python3.12` is `python`, but `node-red` is a program of its own.
fn is_runner(program: &str) -> bool {
    let name = file_name(program);
    RUNNERS.contains(&name) || RUNNERS.contains(&name.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.' || c == '-'))
}

impl Entry {
    fn command_of_flatpak(&self) -> Option<&str> {
        self.args.iter().find_map(|a| a.strip_prefix("--command=")).map(file_name)
    }

    /// The best entry for a program is the plain one: one that is shown and passes no arguments.
    /// Browsers and offices have more, for a site or a kind of document.
    fn rank(&self) -> (bool, usize, usize, &str) {
        (self.hidden, self.args.len(), self.id.len(), &self.id)
    }
}

#[derive(Default)]
pub struct Entries {
    all: Vec<Entry>,
    /// By the real path of the program.
    programs: HashMap<String, usize>,
    /// By the folder of a package, such as `/usr/lib/firefox`.
    folders: HashMap<String, usize>,
    /// By the file name of the program, and by the name of the entry.
    names: HashMap<String, usize>,
    snaps: HashMap<String, Vec<usize>>,
    flatpaks: Vec<usize>,
}

impl Entries {
    /// `resolve` finds the real file of a program.
    pub fn new(mut all: Vec<Entry>, resolve: impl Fn(&str) -> Option<String>) -> Self {
        all.sort_by(|a, b| a.rank().cmp(&b.rank()));
        let mut this = Self::default();
        for (at, entry) in all.iter().enumerate() {
            if let Some(snap) = &entry.snap {
                this.snaps.entry(snap.clone()).or_default().push(at);
                continue;
            }
            if entry.flatpak.is_some() || file_name(&entry.program) == "flatpak" {
                this.flatpaks.push(at);
                continue;
            }
            if is_runner(&entry.program) && !entry.args.is_empty() {
                continue;
            }
            // The first one is the best.
            this.names.entry(file_name(&entry.program).into()).or_insert(at);
            this.names.entry(entry.id.clone()).or_insert(at);
            let Some(file) = resolve(&entry.program) else { continue };
            // A link such as `/etc/alternatives` can lead to a runner too.
            if is_runner(&file) && !entry.args.is_empty() {
                continue;
            }
            if let Some(folder) = package_folder(&file) {
                this.folders.entry(folder.into()).or_insert(at);
            }
            this.programs.entry(file).or_insert(at);
        }
        this.all = all;
        this
    }

    pub fn find(&self, exe: &str) -> Option<&Entry> {
        if !exe.starts_with('/') || exe.split('/').any(|part| part == "..") {
            return None;
        }
        self.place(exe).map(|at| &self.all[at])
    }

    fn place(&self, exe: &str) -> Option<usize> {
        let name = file_name(exe);
        for root in ["/snap/", "/var/lib/snapd/snap/"] {
            if let Some(rest) = exe.strip_prefix(root) {
                return self.in_snap(rest.split('/').next()?, name);
            }
        }
        if exe.starts_with("/app/") || exe.contains("/flatpak/app/") {
            return self.in_flatpak(exe, name);
        }
        if let Some(at) = self.programs.get(exe) {
            return Some(*at);
        }
        if is_runner(exe) {
            return None;
        }
        // The nearest folder first.
        let above = std::iter::successors(exe.rsplit_once('/'), |(folder, _)| folder.rsplit_once('/')).map(|(folder, _)| folder);
        if let Some(at) = above.take_while(|f| !is_shared(f)).find_map(|f| self.folders.get(f)) {
            return Some(*at);
        }
        // Elsewhere anyone could call a program `firefox` to look like it.
        if !SYSTEM.iter().any(|s| exe.starts_with(s)) {
            return None;
        }
        let short = name.strip_suffix(".bin").or_else(|| name.strip_suffix("-bin")).unwrap_or(name);
        let package = package_folder(exe).map(file_name);
        [Some(name), Some(short), package].into_iter().flatten().find_map(|n| self.names.get(n)).copied()
    }

    fn in_snap(&self, snap: &str, name: &str) -> Option<usize> {
        let found = self.snaps.get(snap)?;
        // `/var/lib/snapd/desktop/applications/SNAP_APP.desktop`
        let app = |at: &&usize| self.all[**at].id.split_once('_').map(|(_, app)| app);
        let named = |wanted: &str| found.iter().find(|at| app(at) == Some(wanted));
        named(name).or_else(|| named(snap)).or(found.first()).copied()
    }

    /// Inside its sandbox every Flatpak lives in `/app`. From outside the path has the id of the app.
    fn in_flatpak(&self, exe: &str, name: &str) -> Option<usize> {
        let id = exe.split_once("/flatpak/app/").and_then(|(_, rest)| rest.split('/').next());
        let fits = |entry: &Entry| {
            let own = entry.flatpak.as_deref().unwrap_or(&entry.id);
            match id {
                Some(id) => own == id,
                None => entry.command_of_flatpak() == Some(name) || file_name(&own.replace('.', "/")).eq_ignore_ascii_case(name),
            }
        };
        self.flatpaks.iter().find(|at| fits(&self.all[**at])).copied()
    }
}

fn is_shared(folder: &str) -> bool {
    folder.is_empty()
        || SHARED.contains(&folder)
        // `/usr/lib/x86_64-linux-gnu`, and the home folder of someone with what everyone has in it.
        || folder.strip_prefix("/usr/lib/").is_some_and(|rest| rest.ends_with("-linux-gnu") || rest.ends_with("-linux-gnueabihf"))
        || folder.strip_prefix("/home/").is_some_and(|rest| match rest.split_once('/') {
            None => true,
            Some((_, inner)) => matches!(inner, "bin" | ".local" | ".local/bin" | ".local/share" | ".local/lib" | ".cargo" | ".cargo/bin" | "Downloads" | "Desktop" | "Applications"),
        })
}

/// The folder that holds a program and what belongs to it.
fn package_folder(file: &str) -> Option<&str> {
    let folder = file.rsplit_once('/')?.0;
    let folder = folder.strip_suffix("/bin").filter(|f| !is_shared(f)).unwrap_or(folder);
    (!is_shared(folder)).then_some(folder)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(id: &str, exec: &str) -> Entry {
        parse(id, &format!("[Desktop Entry]\nType=Application\nIcon={id}\nExec={exec}\n")).unwrap()
    }

    #[test]
    fn reads_only_programs_with_an_icon() {
        let text = "# comment\n[Desktop Entry]\nVersion=1.0\nType=Application\nName=Firefox\nName[de]=Feuerfuchs\nIcon = firefox\nExec=env MOZ_X=1 /usr/bin/firefox %u\n\n[Desktop Action new]\nExec=other\nIcon=other\n";
        let found = parse("firefox", text).unwrap();
        assert_eq!((found.icon.as_str(), found.program.as_str(), found.args.len()), ("firefox", "/usr/bin/firefox", 0));
        for bad in [
            "",
            "[Desktop Entry]\nExec=a\n",
            "[Desktop Entry]\nIcon=a\n",
            "[Desktop Entry]\nType=Link\nIcon=a\nExec=a\n",
            "[Desktop Entry]\nHidden=true\nIcon=a\nExec=a\n",
            "[Desktop Entry]\nIcon=../../secret\nExec=a\n",
            "[Other]\nIcon=a\nExec=a\n",
        ] {
            assert_eq!(parse("a", bad), None, "{bad}");
        }
    }

    #[test]
    fn splits_command_lines() {
        for (line, words) in [
            ("a  b\tc", vec!["a", "b", "c"]),
            (r#""/opt/two words/app" --x="1 2""#, vec!["/opt/two words/app", "--x=1 2"]),
            (r#""a\"b" "" c\\d"#, vec!["a\"b", "", "c\\d"]),
            ("\"open", vec!["open"]),
            ("", vec![]),
        ] {
            assert_eq!(split(line), words, "{line}");
        }
        assert_eq!(unescape(r"a\sb\\c\q\"), r"a b\c\q\");
    }

    fn known() -> Entries {
        let hidden = parse("firefox-hidden", "[Desktop Entry]\nIcon=x\nNoDisplay=true\nExec=firefox\n").unwrap();
        let snap = |id: &str, name: &str| parse(id, &format!("[Desktop Entry]\nX-SnapInstanceName={name}\nIcon=/snap/{id}.png\nExec=env X=1 /snap/bin/{name} %U\n")).unwrap();
        let flatpak = |id: &str, command: &str| {
            parse(id, &format!("[Desktop Entry]\nX-Flatpak={id}\nIcon={id}\nExec=/usr/bin/flatpak run --branch=stable --command={command} {id} @@u %U @@\n")).unwrap()
        };
        let all = vec![
            hidden,
            entry("firefox", "firefox %u"),
            entry("google-chrome", "/usr/bin/google-chrome-stable %U"),
            entry("chrome-mail-Default", "/usr/bin/google-chrome-stable --app-id=mail"),
            entry("code", "/usr/share/code/code %F"),
            entry("thunderbird", "thunderbird %u"),
            entry("libreoffice-writer", "libreoffice --writer %U"),
            entry("libreoffice-startcenter", "libreoffice %U"),
            entry("tool", "/usr/bin/python3 /usr/share/tool/main.py"),
            entry("python3.12", "/usr/bin/python3.12"),
            entry("mine", "/home/anna/.local/bin/mine"),
            entry("terminal", "gnome-terminal"),
            snap("spotify_spotify", "spotify"),
            snap("lxd_other", "lxd"),
            snap("lxd_lxd", "lxd"),
            flatpak("org.gimp.GIMP", "gimp-2.10"),
            flatpak("com.discordapp.Discord", "com.discordapp.Discord"),
        ];
        Entries::new(all, |program| {
            Some(match program {
                "firefox" => "/usr/lib/firefox/firefox",
                "/usr/bin/google-chrome-stable" => "/opt/google/chrome/google-chrome",
                // A script in /usr/bin that starts the real one.
                "thunderbird" => "/usr/bin/thunderbird",
                "libreoffice" => "/usr/lib/libreoffice/program/soffice",
                "gnome-terminal" => return None,
                other => other,
            }.into())
        })
    }

    #[test]
    fn finds_the_entry_of_a_running_program() {
        let known = known();
        for (exe, id) in [
            ("/usr/lib/firefox/firefox", "firefox"),
            ("/usr/lib/firefox/crashhelper", "firefox"),
            ("/opt/google/chrome/chrome", "google-chrome"),
            ("/usr/share/code/code", "code"),
            ("/usr/lib/thunderbird/thunderbird-bin", "thunderbird"),
            ("/usr/lib/libreoffice/program/soffice.bin", "libreoffice-startcenter"),
            ("/usr/bin/python3.12", "python3.12"),
            ("/home/anna/.local/bin/mine", "mine"),
            ("/usr/bin/gnome-terminal", "terminal"),
            ("/snap/spotify/80/usr/share/spotify/spotify", "spotify_spotify"),
            ("/var/lib/snapd/snap/lxd/3/bin/lxd", "lxd_lxd"),
            ("/snap/lxd/3/bin/dnsmasq", "lxd_lxd"),
            ("/app/bin/gimp-2.10", "org.gimp.GIMP"),
            ("/app/discord/Discord", "com.discordapp.Discord"),
            ("/var/lib/flatpak/app/org.gimp.GIMP/x86_64/stable/1/files/bin/x", "org.gimp.GIMP"),
        ] {
            assert_eq!(known.find(exe).map(|e| e.id.as_str()), Some(id), "{exe}");
        }
    }

    #[test]
    fn gives_no_program_the_icon_of_another() {
        let known = known();
        for exe in [
            "/tmp/firefox",
            "/home/anna/firefox/firefox",
            "/home/anna/.local/bin/other",
            "/usr/bin/curl",
            "/usr/bin/python3",
            "/usr/bin/bash",
            "/snap/unknown/1/spotify",
            "/app/bin/unknown",
            "/usr/lib/firefox/../../bin/curl",
            "kernel",
            "",
        ] {
            assert_eq!(known.find(exe).map(|e| e.id.as_str()), None, "{exe}");
        }
    }
}
