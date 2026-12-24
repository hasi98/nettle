// SPDX-License-Identifier: GPL-3.0-or-later

//! Settings of this app for this user. The settings of the service are not here.

use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

use serde::{Deserialize, Serialize};
use tauri::State;

const AUTOSTART_FILE: &str = "nettle-monitor-gui.desktop";

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Stored {
    pub close_to_tray: bool,
    pub notifications: bool,
}

impl Default for Stored {
    fn default() -> Self {
        Self { close_to_tray: true, notifications: true }
    }
}

/// What the page sees.
#[derive(Debug, PartialEq, Serialize)]
pub struct DesktopSettings {
    #[serde(flatten)]
    stored: Stored,
    /// Start hidden when the user logs in.
    autostart: bool,
    /// Without a tray, closing the window always quits.
    tray_available: bool,
}

/// Fields that are left out stay as they are.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct Change {
    close_to_tray: Option<bool>,
    notifications: Option<bool>,
    autostart: Option<bool>,
}

pub struct Settings {
    file: PathBuf,
    autostart: PathBuf,
    now: Mutex<Stored>,
}

impl Settings {
    /// `own` is the folder of this app, `config` the config folder of the user.
    pub fn load(own: &Path, config: &Path) -> Self {
        let file = own.join("settings.json");
        let stored = fs::read(&file).ok().and_then(|text| serde_json::from_slice(&text).ok()).unwrap_or_default();
        Self { file, autostart: config.join("autostart").join(AUTOSTART_FILE), now: Mutex::new(stored) }
    }

    fn lock(&self) -> MutexGuard<'_, Stored> {
        self.now.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn stored(&self) -> Stored {
        self.lock().clone()
    }

    pub fn autostarts(&self) -> bool {
        starts_itself(&self.autostart)
    }

    fn view(&self, tray_available: bool) -> DesktopSettings {
        DesktopSettings { stored: self.stored(), autostart: self.autostarts(), tray_available }
    }

    fn change(&self, change: &Change, program: impl FnOnce() -> Result<String, String>) -> Result<(), String> {
        let failed = |e: io::Error| format!("Could not save the settings: {e}");
        let mut now = self.lock();
        let next = Stored {
            close_to_tray: change.close_to_tray.unwrap_or(now.close_to_tray),
            notifications: change.notifications.unwrap_or(now.notifications),
        };
        if next != *now {
            let text = serde_json::to_vec_pretty(&next).map_err(|e| failed(e.into()))?;
            write_whole(&self.file, &text).map_err(failed)?;
            *now = next;
        }
        match change.autostart {
            Some(true) => write_whole(&self.autostart, autostart_entry(&program()?)?.as_bytes()).map_err(failed),
            Some(false) => match fs::remove_file(&self.autostart) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => Err(failed(e)),
                _ => Ok(()),
            },
            None => Ok(()),
        }
    }
}

/// The file is either the old one or the new one, never half of it.
fn write_whole(file: &Path, text: &[u8]) -> io::Result<()> {
    if let Some(folder) = file.parent() {
        fs::create_dir_all(folder)?;
    }
    let mut name = file.file_name().unwrap_or_default().to_os_string();
    name.push(".new");
    let new = file.with_file_name(name);
    let mut out = File::create(&new)?;
    out.write_all(text)?;
    out.sync_all()?;
    drop(out);
    fs::rename(&new, file)
}

/// Desktops switch an entry off with a line in it instead of removing the file.
fn starts_itself(file: &Path) -> bool {
    fs::read_to_string(file).is_ok_and(|text| {
        !text.lines().any(|line| {
            let line = line.replace(' ', "").to_lowercase();
            line == "hidden=true" || line == "x-gnome-autostart-enabled=false"
        })
    })
}

fn autostart_entry(program: &str) -> Result<String, String> {
    if program.chars().any(char::is_control) {
        return Err("Nettle cannot start itself from a folder with this name.".into());
    }
    // Two layers: quoting of the command line, then escapes of the file format.
    let mut quoted = String::new();
    for c in program.chars() {
        if matches!(c, '"' | '`' | '$' | '\\') {
            quoted.push('\\');
        }
        quoted.push(c);
    }
    let quoted = quoted.replace('\\', "\\\\").replace('%', "%%");
    Ok(format!(
        "[Desktop Entry]\nType=Application\nName=Nettle\nComment=Network monitor\nExec=\"{quoted}\" --hidden\n\
         Icon=nettle-gui\nTerminal=false\nX-GNOME-Autostart-enabled=true\n"
    ))
}

fn this_program() -> Result<String, String> {
    let unknown = || "Nettle cannot find its own program file.".to_string();
    // The mounted copy of an AppImage is gone after it quits.
    let path = match std::env::var_os("APPIMAGE").filter(|v| !v.is_empty()) {
        Some(image) => PathBuf::from(image),
        None => std::env::current_exe().map_err(|_| unknown())?,
    };
    let path = path.to_str().ok_or_else(unknown)?;
    // Linux adds this after an update replaced the file.
    Ok(path.strip_suffix(" (deleted)").unwrap_or(path).to_string())
}

#[tauri::command(async)]
pub fn get_desktop_settings(settings: State<'_, Settings>) -> DesktopSettings {
    settings.view(crate::tray::available())
}

#[tauri::command(async)]
pub fn set_desktop_settings(state: State<'_, Settings>, settings: Change) -> Result<DesktopSettings, String> {
    state.change(&settings, this_program)?;
    Ok(state.view(crate::tray::available()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn program() -> Result<String, String> {
        Ok("/usr/bin/nettle-gui".into())
    }

    #[test]
    fn keeps_changes_and_ignores_a_broken_file() {
        let dir = tempfile::tempdir().unwrap();
        let own = dir.path().join("io.github.hasi98.Nettle");
        let settings = Settings::load(&own, dir.path());
        assert_eq!(settings.stored(), Stored::default());
        settings.change(&Change { close_to_tray: Some(false), ..Change::default() }, program).unwrap();
        let expected = Stored { close_to_tray: false, notifications: true };
        assert_eq!(settings.stored(), expected);
        assert_eq!(Settings::load(&own, dir.path()).stored(), expected);
        assert_eq!(fs::read_dir(&own).unwrap().count(), 1);

        // From a newer version, with a field we do not know and one missing.
        fs::write(own.join("settings.json"), r#"{"notifications":false,"later":1}"#).unwrap();
        assert_eq!(Settings::load(&own, dir.path()).stored(), Stored { close_to_tray: true, notifications: false });
        fs::write(own.join("settings.json"), "{\"notif").unwrap();
        assert_eq!(Settings::load(&own, dir.path()).stored(), Stored::default());
    }

    #[test]
    fn a_failed_save_changes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let blocked = dir.path().join("file");
        fs::write(&blocked, "").unwrap();
        let settings = Settings::load(&blocked, dir.path());
        assert!(settings.change(&Change { notifications: Some(false), ..Change::default() }, program).is_err());
        assert!(settings.stored().notifications);
    }

    #[test]
    fn autostart_is_the_file_in_the_config_folder() {
        let dir = tempfile::tempdir().unwrap();
        let settings = Settings::load(dir.path(), dir.path());
        let autostart = |on| settings.change(&Change { autostart: Some(on), ..Change::default() }, program);
        assert!(!settings.view(true).autostart);
        autostart(false).unwrap();
        autostart(true).unwrap();
        assert!(settings.view(true).autostart);
        let file = dir.path().join("autostart/nettle-monitor-gui.desktop");
        let text = fs::read_to_string(&file).unwrap();
        assert!(text.contains("\nExec=\"/usr/bin/nettle-gui\" --hidden\n"));
        fs::write(&file, text.replace("enabled=true", "enabled=false")).unwrap();
        assert!(!settings.view(true).autostart);
        autostart(true).unwrap();
        assert!(settings.view(true).autostart);
        autostart(false).unwrap();
        assert!(!file.exists());
    }

    #[test]
    fn odd_program_paths_cannot_add_commands_or_lines() {
        let exec = |path: &str| autostart_entry(path).map(|t| t.lines().nth(4).unwrap().to_string());
        assert_eq!(exec("/a b/50%/n").unwrap(), r#"Exec="/a b/50%%/n" --hidden"#);
        assert_eq!(exec(r#"/$x"`\n"#).unwrap(), r#"Exec="/\\$x\\"\\`\\\\n" --hidden"#);
        assert!(exec("/a\nExec=evil").is_err());
    }

    #[test]
    fn the_page_sees_one_flat_object() {
        let dir = tempfile::tempdir().unwrap();
        let view = serde_json::to_value(Settings::load(dir.path(), dir.path()).view(false)).unwrap();
        assert_eq!(
            view,
            serde_json::json!({ "close_to_tray": true, "notifications": true, "autostart": false, "tray_available": false })
        );
    }
}
