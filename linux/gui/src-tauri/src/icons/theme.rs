// SPDX-License-Identifier: GPL-3.0-or-later

//! Finds an icon by name in the icon themes, as the freedesktop specification says.

use std::path::{Path, PathBuf};

/// The size we want. The app shows them smaller, and screens can be dense.
const SIZE: u32 = 64;
const MAX_INDEX: u64 = 1024 * 1024;
const MAX_THEMES: usize = 10;

#[derive(Debug, PartialEq, Eq)]
struct Folder {
    path: String,
    /// In pixels.
    size: u32,
    scalable: bool,
}

impl Folder {
    /// Smaller is better. Enlarging looks worse than shrinking.
    fn distance(&self) -> u32 {
        match self.size {
            _ if self.scalable => 1,
            size if size >= SIZE => (size - SIZE) * 2,
            size => (SIZE - size) * 16,
        }
    }
}

struct Theme {
    name: String,
    /// The best one first.
    folders: Vec<Folder>,
}

pub struct Themes {
    themes: Vec<Theme>,
    /// The folders that hold the themes.
    places: Vec<PathBuf>,
}

impl Themes {
    pub fn load(current: Option<&str>, places: &[PathBuf]) -> Self {
        let mut wanted: Vec<String> = current.filter(|n| is_plain(n)).map(String::from).into_iter().collect();
        let mut themes: Vec<Theme> = Vec::new();
        let mut at = 0;
        while at < wanted.len() && themes.len() < MAX_THEMES {
            let name = wanted[at].clone();
            at += 1;
            let index = places.iter().find_map(|p| super::read_small(&p.join(&name).join("index.theme"), MAX_INDEX));
            let (parents, folders) = index.map(|i| parse_index(&String::from_utf8_lossy(&i))).unwrap_or_default();
            for parent in parents {
                if is_plain(&parent) && parent != "hicolor" && !wanted.contains(&parent) {
                    wanted.push(parent);
                }
            }
            themes.push(Theme { name, folders });
        }
        if !wanted.iter().any(|n| n == "hicolor") {
            let index = places.iter().find_map(|p| super::read_small(&p.join("hicolor/index.theme"), MAX_INDEX));
            let mut folders = index.map(|i| parse_index(&String::from_utf8_lossy(&i)).1).unwrap_or_default();
            if folders.is_empty() {
                folders = usual_folders();
            }
            themes.push(Theme { name: "hicolor".into(), folders });
        }
        Self { themes, places: places.to_vec() }
    }

    /// `exists` tells whether a file is there.
    pub fn find(&self, icon: &str, png_only: bool, exists: impl Fn(&Path) -> bool) -> Option<PathBuf> {
        // Some entries name the file.
        let icon = [".png", ".svg", ".xpm"].iter().find_map(|e| icon.strip_suffix(e)).unwrap_or(icon);
        if !is_plain(icon) {
            return None;
        }
        let kinds: &[&str] = if png_only { &["png"] } else { &["png", "svg"] };
        let in_folder = |folder: &Path| kinds.iter().map(|k| folder.join(format!("{icon}.{k}"))).find(|f| exists(f));
        for theme in &self.themes {
            let places: Vec<_> = self.places.iter().map(|p| p.join(&theme.name)).collect();
            let found = theme.folders.iter().find_map(|f| places.iter().find_map(|p| in_folder(&p.join(&f.path))));
            if found.is_some() {
                return found;
            }
        }
        self.places.iter().find_map(|p| in_folder(p))
    }
}

/// Part of a path, so it must stay a single name.
fn is_plain(name: &str) -> bool {
    !name.is_empty() && name.len() < 200 && !name.starts_with('.') && !name.contains(['/', '\\', '\0'])
}

fn usual_folders() -> Vec<Folder> {
    let folder = |size: u32| Folder { path: format!("{size}x{size}/apps"), size, scalable: false };
    let mut folders: Vec<_> = [64, 128, 96, 48, 72, 256, 32, 24, 512, 22, 16].map(folder).into_iter().collect();
    folders.push(Folder { path: "scalable/apps".into(), size: SIZE, scalable: true });
    folders.sort_by_key(Folder::distance);
    folders
}

/// The parents of a theme and its folders.
fn parse_index(text: &str) -> (Vec<String>, Vec<Folder>) {
    let mut parents = Vec::new();
    let mut folders: Vec<(Folder, u32)> = Vec::new();
    let mut in_head = false;
    for line in text.lines().map(str::trim) {
        if let Some(section) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            in_head = section == "Icon Theme";
            if !in_head {
                folders.push((Folder { path: section.into(), size: 0, scalable: false }, 1));
            }
            continue;
        }
        let Some((key, value)) = line.split_once('=').map(|(k, v)| (k.trim(), v.trim())) else { continue };
        if in_head {
            if key == "Inherits" {
                parents = value.split(',').map(|p| p.trim().to_string()).collect();
            }
        } else if let Some((folder, scale)) = folders.last_mut() {
            match key {
                "Size" => folder.size = value.parse().unwrap_or(0),
                "Scale" => *scale = value.parse().unwrap_or(1),
                "Type" => folder.scalable = value.eq_ignore_ascii_case("scalable"),
                _ => {}
            }
        }
    }
    let is_inside = |f: &Folder| !f.path.starts_with('/') && f.path.split('/').all(|part| !part.is_empty() && part != ".." && part != ".");
    let mut folders: Vec<_> = folders
        .into_iter()
        .map(|(f, scale)| Folder { size: f.size.saturating_mul(scale).min(4096), ..f })
        .filter(|f| f.size > 0 && is_inside(f))
        .collect();
    folders.sort_by_key(Folder::distance);
    (parents, folders)
}

#[cfg(test)]
mod tests {
    use super::*;

    const INDEX: &str = "[Icon Theme]\nName=Test\nInherits=Base, hicolor\nDirectories=16x16/apps,48x48/apps,scalable/apps\n\n\
        [16x16/apps]\nSize=16\nType=Fixed\n\n[48x48/apps]\nSize=48\n\n[32x32@2/apps]\nSize=32\nScale=2\n\n[scalable/apps]\nSize=128\nType=Scalable\n\n\
        [256x256/apps]\nSize=256\n\n[../../etc]\nSize=64\n\n[/etc]\nSize=64\n\n[empty]\n";

    #[test]
    fn orders_folders_by_how_well_they_fit() {
        let (parents, folders) = parse_index(INDEX);
        assert_eq!(parents, ["Base", "hicolor"]);
        let paths: Vec<_> = folders.iter().map(|f| f.path.as_str()).collect();
        assert_eq!(paths, ["32x32@2/apps", "scalable/apps", "48x48/apps", "256x256/apps", "16x16/apps"]);
    }

    #[test]
    fn looks_in_the_theme_then_its_parents_then_hicolor() {
        let dir = tempfile::tempdir().unwrap();
        for (theme, index) in [("Test", INDEX), ("Base", "[Icon Theme]\nInherits=Test\n[apps/64]\nSize=64\n")] {
            std::fs::create_dir_all(dir.path().join(theme)).unwrap();
            std::fs::write(dir.path().join(theme).join("index.theme"), index).unwrap();
        }
        let themes = Themes::load(Some("Test"), &[dir.path().into(), "/more".into()]);
        assert_eq!(themes.themes.iter().map(|t| t.name.as_str()).collect::<Vec<_>>(), ["Test", "Base", "hicolor"]);
        let find = |icon: &str, png_only: bool, files: &[PathBuf]| themes.find(icon, png_only, |f| files.iter().any(|x| x == f));
        let base = dir.path().join("Base/apps/64/a.png");
        let small = dir.path().join("Test/16x16/apps/a.png");
        let vector = dir.path().join("Test/scalable/apps/a.svg");
        let plain = PathBuf::from("/more/hicolor/128x128/apps/a.png");
        let loose = PathBuf::from("/more/a.png");
        let all = [loose.clone(), plain.clone(), base.clone(), small.clone(), vector.clone()];
        assert_eq!(find("a", false, &all), Some(vector));
        assert_eq!(find("a.png", true, &all), Some(small));
        assert_eq!(find("a", false, &all[..3]), Some(base));
        assert_eq!(find("a", false, &all[..2]), Some(plain));
        assert_eq!(find("a", false, &all[..1]), Some(loose));
        for bad in ["", "../a", "/more/a", ".."] {
            assert_eq!(find(bad, false, &all), None, "{bad}");
        }
        assert!(Themes::load(Some("../x"), &[]).themes.len() == 1);
    }
}
