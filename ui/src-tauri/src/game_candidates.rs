// SPDX-License-Identifier: GPL-3.0-or-later
//! Local suggestions only. Never launch anything or walk a game directory tree.
use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::os::windows::fs::MetadataExt;
use std::path::{Component, Path, PathBuf, Prefix};

use windows::Win32::System::Registry::{HKEY_CURRENT_USER, RRF_RT_REG_SZ, RegGetValueW};
use windows::core::w;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetLogicalDrives() -> u32;
    fn GetDriveTypeW(root: *const u16) -> u32;
}

// Explicit targets avoid matching launchers, crash reporters, anti-cheat and update services.
const GAMES: &[(&str, &str)] = &[
    ("Counter-Strike Global Offensive", r"game\bin\win64\cs2.exe"),
    ("dota 2 beta", r"game\bin\win64\dota2.exe"),
    ("Apex Legends", "r5apex.exe"),
    ("Apex Legends", "r5apex_dx12.exe"),
    ("PUBG", r"TslGame\Binaries\Win64\TslGame.exe"),
    ("Tom Clancy's Rainbow Six Siege", "RainbowSix.exe"),
    ("Rust", "RustClient.exe"),
    ("Grand Theft Auto V", "GTA5.exe"),
    ("GTAV", "GTA5.exe"),
    ("Grand Theft Auto V Enhanced", "GTA5_Enhanced.exe"),
    ("GTAVEnhanced", "GTA5_Enhanced.exe"),
    ("rocketleague", r"Binaries\Win64\RocketLeague.exe"),
    (
        "Fortnite",
        r"FortniteGame\Binaries\Win64\FortniteClient-Win64-Shipping.exe",
    ),
    ("Overwatch", r"_retail_\Overwatch.exe"),
    ("Call of Duty HQ", "cod.exe"),
    ("Destiny 2", "destiny2.exe"),
    (
        "Dead by Daylight",
        r"DeadByDaylight\Binaries\Win64\DeadByDaylight-Win64-Shipping.exe",
    ),
    (
        "DeadByDaylight",
        r"DeadByDaylight\Binaries\Win64\DeadByDaylight-Win64-Shipping.exe",
    ),
];
const RIOT: &[(&str, &str)] = &[
    (
        r"VALORANT\live",
        r"ShooterGame\Binaries\Win64\VALORANT-Win64-Shipping.exe",
    ),
    ("League of Legends", r"Game\League of Legends.exe"),
];

fn fixed_drives() -> u32 {
    const DRIVE_FIXED: u32 = 3;
    let mut mask = unsafe { GetLogicalDrives() };
    for n in 0..26 {
        let root = [b'A' as u16 + n, b':' as u16, b'\\' as u16, 0];
        if mask & (1 << n) != 0 && unsafe { GetDriveTypeW(root.as_ptr()) } != DRIVE_FIXED {
            mask &= !(1 << n);
        }
    }
    mask
}

struct Scan {
    drives: u32,
    paths: BTreeMap<String, String>,
}

impl Scan {
    // Check each ancestor before touching the next. Metadata on the leaf alone
    // would follow intermediate junctions, including ones pointing at shares.
    fn local(&self, path: &Path, directory: bool) -> bool {
        let mut parts = path.components();
        let Some(Component::Prefix(prefix)) = parts.next() else {
            return false;
        };
        let Prefix::Disk(letter) = prefix.kind() else {
            return false;
        };
        if parts.next() != Some(Component::RootDir)
            || self.drives & (1 << (letter.to_ascii_uppercase() - b'A')) == 0
        {
            return false;
        }
        let mut cursor = PathBuf::from(format!("{}:\\", letter as char));
        let mut parts = parts.enumerate().peekable();
        while let Some((i, part)) = parts.next() {
            let Component::Normal(name) = part else {
                return false;
            };
            if i >= 32
                || name
                    .to_str()
                    .is_none_or(|s| s.contains(':') || s.ends_with(['.', ' ']))
            {
                return false;
            }
            cursor.push(name);
            let Ok(meta) = fs::symlink_metadata(&cursor) else {
                return false;
            };
            const REPARSE_POINT: u32 = 0x400;
            if meta.file_attributes() & REPARSE_POINT != 0 {
                return false;
            }
            if parts.peek().is_none() {
                return if directory {
                    meta.is_dir()
                } else {
                    meta.is_file()
                };
            }
            if !meta.is_dir() {
                return false;
            }
        }
        false
    }

    fn read(&self, file: &Path) -> Option<String> {
        if !self.local(file, false) {
            return None;
        }
        let mut text = String::new();
        fs::File::open(file)
            .ok()?
            .take(512 * 1024)
            .read_to_string(&mut text)
            .ok()?;
        Some(text)
    }

    fn add(&mut self, path: PathBuf) -> bool {
        if !self.local(&path, false) {
            return false;
        }
        let Some(value) = path.to_str() else {
            return false;
        };
        let value = value.replace('/', "\\");
        self.paths.insert(value.to_lowercase(), value);
        true
    }

    fn library(&mut self, root: &Path) {
        if self.local(root, true) {
            for (dir, exe) in GAMES {
                self.add(root.join(dir).join(exe));
            }
        }
    }

    fn steam(&mut self, root: &Path) {
        self.library(&root.join(r"steamapps\common"));
        if let Some(text) = self.read(&root.join(r"steamapps\libraryfolders.vdf")) {
            for library in steam_libraries(&text) {
                self.library(&library.join(r"steamapps\common"));
            }
        }
    }

    fn riot(&mut self, root: &Path) {
        for (dir, exe) in RIOT {
            self.add(root.join(dir).join(exe));
        }
    }

    fn manifests(&mut self, data: &Path) {
        let json = |p: &str| {
            self.read(&data.join(p))
                .and_then(|text| serde_json::from_str::<serde_json::Value>(&text).ok())
        };
        let epic = json(r"Epic\UnrealEngineLauncher\LauncherInstalled.dat");
        let riot = json(r"Riot Games\RiotClientInstalls.json");
        if let Some(installs) = epic.as_ref().and_then(|v| v["InstallationList"].as_array()) {
            for entry in installs.iter().take(256) {
                let Some(dir) = entry["InstallLocation"].as_str().map(Path::new) else {
                    continue;
                };
                for (name, exe) in GAMES {
                    if dir
                        .file_name()
                        .and_then(|s| s.to_str())
                        .is_some_and(|s| s.eq_ignore_ascii_case(name))
                    {
                        self.add(dir.join(exe));
                    }
                }
            }
        }
        if let Some(installs) = riot
            .as_ref()
            .and_then(|v| v["associated_client"].as_object())
        {
            for location in installs.keys().take(32) {
                let path = Path::new(location);
                for (suffix, exe) in RIOT {
                    if path.ends_with(suffix) {
                        self.add(path.join(exe));
                    }
                }
            }
        }
    }

    fn discord(&mut self, folder: &Path, name: &str) {
        let base = folder.join(name);
        if !self.local(&base, true) {
            return;
        }
        let Ok(entries) = fs::read_dir(base) else {
            return;
        };
        let mut versions: Vec<_> = entries
            .take(64)
            .flatten()
            .filter_map(|entry| {
                let version = discord_version(entry.file_name().to_str()?)?;
                Some((version, entry.path()))
            })
            .collect();
        versions.sort_unstable_by(|a, b| b.cmp(a));
        for (_, dir) in versions {
            if self.add(dir.join(format!("{name}.exe"))) {
                break;
            }
        }
    }
}

fn discord_version(name: &str) -> Option<Vec<u32>> {
    name.strip_prefix("app-")?
        .split('.')
        .map(str::parse)
        .collect::<Result<_, _>>()
        .ok()
}

fn steam_libraries(text: &str) -> impl Iterator<Item = PathBuf> + '_ {
    text.lines()
        .filter_map(|line| {
            let mut fields = line.trim().split('"');
            if !fields.next()?.is_empty()
                || fields.next()? != "path"
                || !fields.next()?.trim().is_empty()
            {
                return None;
            }
            Some(PathBuf::from(fields.next()?.replace("\\\\", "\\")))
        })
        .take(16)
}

fn steam_root() -> Option<PathBuf> {
    let mut data = [0u16; 1024];
    let mut bytes = std::mem::size_of_val(&data) as u32;
    unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            w!("Software\\Valve\\Steam"),
            w!("SteamPath"),
            RRF_RT_REG_SZ,
            None,
            Some(data.as_mut_ptr().cast()),
            Some(&mut bytes),
        )
    }
    .ok()
    .ok()?;
    Some(PathBuf::from(
        String::from_utf16(&data[..(bytes as usize / 2).saturating_sub(1)]).ok()?,
    ))
}

pub fn discover() -> Vec<String> {
    let mut scan = Scan {
        drives: fixed_drives(),
        paths: BTreeMap::new(),
    };
    for n in 0..26 {
        if scan.drives & (1 << n) == 0 {
            continue;
        }
        let root = PathBuf::from(format!("{}:\\", (b'A' + n) as char));
        scan.library(&root.join(r"SteamLibrary\steamapps\common"));
        scan.library(&root.join(r"Steam\steamapps\common"));
        scan.library(&root.join("Epic Games"));
        scan.riot(&root.join("Riot Games"));
    }
    for folder in ["ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"] {
        let Some(root) = std::env::var_os(folder).map(PathBuf::from) else {
            continue;
        };
        scan.steam(&root.join("Steam"));
        scan.library(&root.join("Epic Games"));
        scan.add(root.join(r"Overwatch\_retail_\Overwatch.exe"));
        for path in [
            r"TeamSpeak 3 Client\ts3client_win64.exe",
            r"TeamSpeak 3 Client\ts3client_win32.exe",
            r"TeamSpeak\TeamSpeak.exe",
            r"Programs\TeamSpeak\TeamSpeak.exe",
        ] {
            scan.add(root.join(path));
        }
        if folder == "LOCALAPPDATA" {
            for name in ["Discord", "DiscordPTB", "DiscordCanary"] {
                scan.discord(&root, name)
            }
        }
    }
    if let Some(root) = steam_root() {
        scan.steam(&root)
    }
    if let Some(data) = std::env::var_os("ProgramData") {
        scan.manifests(Path::new(&data))
    }
    scan.paths.into_values().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn steam_only_reads_library_paths() {
        let vdf = r#"
            "path"   "D:\\SteamLibrary"
            "label" "unused"
            "path" "E:/Games"
        "#;
        assert_eq!(
            steam_libraries(vdf).collect::<Vec<_>>(),
            [PathBuf::from(r"D:\SteamLibrary"), PathBuf::from("E:/Games")]
        );
    }

    #[test]
    fn ignores_remote_device_and_relative_paths() {
        let scan = Scan {
            drives: 0,
            paths: BTreeMap::new(),
        };
        for path in [
            r"\\host\share\game.exe",
            r"\\?\C:\game.exe",
            r"game.exe",
            r"C:game.exe",
            r"Z:\mapped\game.exe",
        ] {
            assert!(!scan.local(Path::new(path), false));
        }
    }

    #[test]
    fn manifests_find_custom_installs_without_accepting_launchers() {
        let tmp = tempfile::tempdir().unwrap();
        let mut scan = Scan {
            drives: fixed_drives(),
            paths: BTreeMap::new(),
        };
        let root = tmp.path();
        let save = |path: PathBuf, data: &str| {
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, data).unwrap();
        };
        let riot = root.join(r"custom\VALORANT\live");
        let epic = root.join(r"custom\Fortnite");
        save(
            riot.join(r"ShooterGame\Binaries\Win64\VALORANT-Win64-Shipping.exe"),
            "",
        );
        save(riot.join("VALORANT.exe"), "");
        save(
            epic.join(r"FortniteGame\Binaries\Win64\FortniteClient-Win64-Shipping.exe"),
            "",
        );
        save(epic.join("FortniteLauncher.exe"), "");
        save(
            root.join(r"Riot Games\RiotClientInstalls.json"),
            &serde_json::json!({"associated_client": {(riot.to_str().unwrap()): "client"}})
                .to_string(),
        );
        save(
            root.join(r"Epic\UnrealEngineLauncher\LauncherInstalled.dat"),
            &serde_json::json!({"InstallationList": [{"InstallLocation": epic}]}).to_string(),
        );
        scan.manifests(root);
        assert_eq!(scan.paths.len(), 2);
        assert!(
            scan.paths
                .values()
                .all(|p| p.ends_with("-Win64-Shipping.exe"))
        );
    }

    #[test]
    fn finds_only_game_and_latest_installed_discord() {
        let tmp = tempfile::tempdir().unwrap();
        let mut scan = Scan {
            drives: fixed_drives(),
            paths: BTreeMap::new(),
        };
        let root = tmp.path();
        for name in [
            r"Rust\RustClient.exe",
            r"Rust\Launcher.exe",
            r"Rust\CrashHelper.exe",
            r"Discord\app-1.9\Discord.exe",
            r"Discord\app-1.10\Discord.exe",
            r"Discord\app-1.11\Update.exe",
            r"Discord\app-beta\Discord.exe",
        ] {
            let file = root.join(name);
            fs::create_dir_all(file.parent().unwrap()).unwrap();
            fs::write(file, []).unwrap();
        }
        scan.library(root);
        scan.library(root);
        scan.discord(root, "Discord");
        assert_eq!(scan.paths.len(), 2);
        assert!(
            scan.paths
                .values()
                .any(|p| p.ends_with(r"Rust\RustClient.exe"))
        );
        assert!(
            scan.paths
                .values()
                .any(|p| p.ends_with(r"app-1.10\Discord.exe"))
        );
    }
}
