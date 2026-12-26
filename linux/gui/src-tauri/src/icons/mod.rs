// SPDX-License-Identifier: GPL-3.0-or-later

//! The icons of programs, from the menu entries and icon themes on this computer. Never from the internet.

mod entries;
mod theme;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use base64::prelude::{Engine, BASE64_STANDARD};

use entries::{Entries, Entry};
use theme::Themes;

/// New programs appear at the latest after this time, once someone asks for an icon.
const REFRESH: Duration = Duration::from_secs(15 * 60);
const MAX_PATHS: usize = 500;
const MAX_PATH: usize = 4096;
const MAX_ICON: u64 = 256 * 1024;
const MAX_ENTRY: u64 = 256 * 1024;
const MAX_ENTRIES: usize = 5000;
/// Remembered answers. A picture is usually a few KB.
const MAX_SAVED: usize = 1000;

struct Index {
    entries: Entries,
    themes: Themes,
    saved: HashMap<String, Option<String>>,
    made: Instant,
}

/// Held while the first index is made, so that the first question waits for it.
static INDEX: Mutex<Option<Index>> = Mutex::new(None);
static THEME: Mutex<Option<String>> = Mutex::new(None);
static REFRESHING: AtomicBool = AtomicBool::new(false);

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Looks for all menu entries in the background. `theme` is the icon theme of the desktop.
pub fn start(theme: Option<String>) {
    *lock(&THEME) = theme;
    std::thread::spawn(|| {
        with_index(|_| ());
    });
}

fn with_index<T>(ask: impl FnOnce(&mut Index) -> T) -> T {
    let mut slot = lock(&INDEX);
    let index = slot.get_or_insert_with(Index::make);
    if index.made.elapsed() > REFRESH && !REFRESHING.swap(true, Ordering::Relaxed) {
        std::thread::spawn(|| {
            let new = Index::make();
            *lock(&INDEX) = Some(new);
            REFRESHING.store(false, Ordering::Relaxed);
        });
    }
    ask(index)
}

impl Index {
    fn make() -> Self {
        let folders = data_folders();
        let mut found = Vec::new();
        for folder in &folders {
            read_entries(&folder.join("applications"), "", 0, &mut found);
        }
        let theme = lock(&THEME).clone();
        Self {
            entries: Entries::new(found, resolve),
            themes: Themes::load(theme.as_deref(), &icon_folders(&folders)),
            saved: HashMap::new(),
            made: Instant::now(),
        }
    }

    fn file(&self, exe: &str, png_only: bool) -> Option<PathBuf> {
        let entry = self.entries.find(exe)?;
        if entry.icon.starts_with('/') {
            let file = PathBuf::from(&entry.icon);
            return (!png_only || file.extension().is_some_and(|e| e == "png")).then_some(file);
        }
        self.themes.find(&entry.icon, png_only, Path::is_file)
    }

    fn data_url(&mut self, exe: &str) -> Option<String> {
        if let Some(saved) = self.saved.get(exe) {
            return saved.clone();
        }
        let url = self.file(exe, false).and_then(|file| read_small(&file, MAX_ICON)).and_then(|picture| data_url(&picture));
        if self.saved.len() >= MAX_SAVED {
            self.saved.clear();
        }
        self.saved.insert(exe.into(), url.clone());
        url
    }
}

fn home() -> Option<PathBuf> {
    std::env::var_os("HOME").map(PathBuf::from).filter(|p| p.is_absolute())
}

/// Where menu entries and icons are, the most important first.
fn data_folders() -> Vec<PathBuf> {
    let own = std::env::var_os("XDG_DATA_HOME").map(PathBuf::from).filter(|p| p.is_absolute());
    let own = own.or_else(|| home().map(|h| h.join(".local/share")));
    let mut folders: Vec<PathBuf> = own.iter().cloned().collect();
    folders.extend(own.iter().map(|o| o.join("flatpak/exports/share")));
    if let Some(dirs) = std::env::var_os("XDG_DATA_DIRS") {
        folders.extend(std::env::split_paths(&dirs).filter(|p| p.is_absolute()));
    }
    // Always, because an AppImage or a minimal session can leave them out.
    folders.extend(["/usr/local/share", "/usr/share", "/var/lib/flatpak/exports/share", "/var/lib/snapd/desktop"].map(PathBuf::from));
    let mut seen = std::collections::HashSet::new();
    folders.retain(|f| seen.insert(f.clone()));
    folders
}

fn icon_folders(data: &[PathBuf]) -> Vec<PathBuf> {
    let own = home().map(|h| h.join(".icons"));
    let pixmaps = PathBuf::from("/usr/share/pixmaps");
    own.into_iter().chain(data.iter().map(|d| d.join("icons"))).chain([pixmaps]).collect()
}

/// Reads a whole regular file, or nothing. Other things, such as a pipe, could block.
fn read_small(path: &Path, limit: u64) -> Option<Vec<u8>> {
    let found = std::fs::metadata(path).ok()?;
    if !found.is_file() || found.len() > limit {
        return None;
    }
    let mut content = Vec::new();
    std::io::Read::read_to_end(&mut std::io::Read::take(std::fs::File::open(path).ok()?, limit + 1), &mut content).ok()?;
    (content.len() as u64 <= limit).then_some(content)
}

fn read_entries(folder: &Path, prefix: &str, depth: u8, found: &mut Vec<Entry>) {
    let Ok(files) = std::fs::read_dir(folder) else { return };
    let mut files: Vec<_> = files.flatten().map(|f| f.path()).collect();
    files.sort();
    for file in files {
        let Some(name) = file.file_name().and_then(|n| n.to_str()) else { continue };
        if found.len() >= MAX_ENTRIES {
            return;
        }
        if let Some(id) = name.strip_suffix(".desktop") {
            let text = read_small(&file, MAX_ENTRY).and_then(|t| String::from_utf8(t).ok());
            found.extend(text.and_then(|t| entries::parse(&format!("{prefix}{id}"), &t)));
        } else if depth < 3 && file.is_dir() {
            read_entries(&file, &format!("{prefix}{name}-"), depth + 1, found);
        }
    }
}

/// The real file of a program that is named by its path, or only by its name.
fn resolve(program: &str) -> Option<String> {
    let path = if program.starts_with('/') {
        PathBuf::from(program)
    } else if program.contains('/') {
        return None;
    } else {
        ["/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin", "/usr/local/games", "/usr/games", "/snap/bin"]
            .iter()
            .map(|dir| Path::new(dir).join(program))
            .find(|p| p.is_file())?
    };
    // Every snap starts through the same program, so its link says nothing.
    if path.starts_with("/snap/bin") || path.starts_with("/var/lib/snapd/snap/bin") {
        return None;
    }
    std::fs::canonicalize(path).ok()?.to_str().map(String::from)
}

fn data_url(picture: &[u8]) -> Option<String> {
    let kind = if picture.starts_with(b"\x89PNG\r\n\x1a\n") {
        "png"
    } else if is_svg(picture) {
        "svg+xml"
    } else {
        return None;
    };
    Some(format!("data:image/{kind};base64,{}", BASE64_STANDARD.encode(picture)))
}

fn is_svg(picture: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(picture) else { return false };
    text.trim_start_matches('\u{feff}').trim_start().starts_with('<') && text.contains("<svg")
}

/// A small PNG for another computer, which gets no other kind of picture.
pub fn png(exe: &str) -> Option<Vec<u8>> {
    let file = with_index(|index| index.file(exe, true))?;
    read_small(&file, MAX_ICON).filter(|p| crate::remote::is_icon(p))
}

#[tauri::command]
pub async fn app_icons(paths: Vec<String>) -> Result<HashMap<String, Option<String>>, String> {
    let work = move || {
        let mut paths = paths;
        paths.truncate(MAX_PATHS);
        // Each path takes the lock anew, so that a long list holds up nobody.
        paths.into_iter().map(|path| {
            let url = if path.len() <= MAX_PATH { with_index(|index| index.data_url(&path)) } else { None };
            (path, url)
        }).collect()
    };
    tauri::async_runtime::spawn_blocking(work).await.map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn makes_urls_only_of_pictures() {
        assert_eq!(data_url(b"\x89PNG\r\n\x1a\n").as_deref(), Some("data:image/png;base64,iVBORw0KGgo="));
        assert!(data_url(b"<?xml version=\"1.0\"?>\n<svg xmlns=\"http://www.w3.org/2000/svg\"/>").unwrap().starts_with("data:image/svg+xml;base64,"));
        for bad in [&b""[..], b"GIF89a", b"hello <svg>", b"\xff\xfe<svg", b"<html>"] {
            assert_eq!(data_url(bad), None);
        }
    }

    #[test]
    fn reads_entries_and_their_icons_from_folders() {
        let dir = tempfile::tempdir().unwrap();
        let apps = dir.path().join("applications");
        std::fs::create_dir_all(apps.join("kde")).unwrap();
        std::fs::create_dir_all(dir.path().join("icons/hicolor/64x64/apps")).unwrap();
        let entry = |icon: &str| format!("[Desktop Entry]\nType=Application\nExec=/opt/{icon}/{icon}\nIcon={icon}\n");
        std::fs::write(apps.join("one.desktop"), entry("one")).unwrap();
        std::fs::write(apps.join("kde/two.desktop"), entry("two")).unwrap();
        std::fs::write(apps.join("readme.txt"), entry("three")).unwrap();
        std::fs::write(dir.path().join("icons/hicolor/64x64/apps/two.png"), b"\x89PNG\r\n\x1a\n").unwrap();
        let mut found = Vec::new();
        read_entries(&apps, "", 0, &mut found);
        let ids: Vec<_> = found.iter().map(|e| e.id.as_str()).collect();
        assert_eq!(ids, ["kde-two", "one"]);
        let mut index = Index {
            entries: Entries::new(found, |p| Some(p.into())),
            themes: Themes::load(None, &[dir.path().join("icons")]),
            saved: HashMap::new(),
            made: Instant::now(),
        };
        assert!(index.data_url("/opt/two/two").unwrap().starts_with("data:image/png"));
        assert_eq!(index.data_url("/opt/one/one"), None);
        assert!(index.saved.len() == 2 && index.file("/opt/two/two", true).is_some());
    }

    #[test]
    fn reads_no_large_file_and_no_folder() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("icon.png");
        std::fs::write(&file, [0; 100]).unwrap();
        assert!(read_small(&file, 100).is_some() && read_small(&file, 99).is_none());
        assert!(read_small(dir.path(), 100).is_none() && read_small(&dir.path().join("none"), 100).is_none());
    }
}
