// SPDX-License-Identifier: GPL-3.0-or-later
//! The block lists on offer: where they come from, and the copies on disk.
use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use nettle_core::web::{is_public_suffix, Fetched};
use nettle_sites::{BlockList, ListParser};
use serde::{Deserialize, Serialize};

use super::System;
use crate::speed_limits::save_file;

const DAY: i64 = 86_400;
const HOUR: i64 = 3600;
const MAX_BYTES: u64 = 64 << 20;
const MAX_TIME: Duration = Duration::from_secs(600);

pub struct Source {
    pub id: &'static str,
    pub name: &'static str,
    pub author: &'static str,
    /// For people.
    pub url: &'static str,
    pub licence: &'static str,
    pub file: &'static str,
}

const HAGEZI: &str = "https://github.com/hagezi/dns-blocklists";

pub const LISTS: [Source; 4] = [
    Source {
        id: "ads",
        name: "Ads and trackers",
        author: "HaGeZi",
        url: HAGEZI,
        licence: "GPL-3.0",
        file: "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/light-onlydomains.txt",
    },
    Source {
        id: "ads-strict",
        name: "Ads and trackers, strict (may break some pages)",
        author: "HaGeZi",
        url: HAGEZI,
        licence: "GPL-3.0",
        file: "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/pro-onlydomains.txt",
    },
    Source {
        id: "malware",
        name: "Malware and scams",
        author: "HaGeZi",
        url: HAGEZI,
        licence: "GPL-3.0",
        file: "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/tif.medium-onlydomains.txt",
    },
    Source {
        id: "adguard",
        name: "Ads and trackers, by AdGuard",
        author: "AdGuard",
        url: "https://github.com/AdguardTeam/AdGuardSDNSFilter",
        licence: "GPL-3.0",
        file: "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt",
    },
];

/// Stands next to the copy on disk.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Meta {
    etag: Option<String>,
    /// When the server last had this version.
    pub checked: i64,
    domains: usize,
}

/// One list while it is on.
#[derive(Default)]
pub struct Live {
    pub list: Option<Arc<BlockList>>,
    pub meta: Meta,
    pub error: Option<String>,
    /// The copy on disk was looked at.
    pub is_read: bool,
    failures: u32,
    failed_at: i64,
}

impl Live {
    /// Also after the clock was set back.
    pub fn is_due(&self, now: i64) -> bool {
        let (since, wait) = match self.failures {
            0 => (self.meta.checked, DAY),
            n => (self.failed_at, (HOUR << (n - 1).min(5)).min(DAY)),
        };
        !(since..since + wait).contains(&now)
    }
    pub fn fail(&mut self, error: String, now: i64) {
        self.error = Some(error);
        self.failures += 1;
        self.failed_at = now;
    }
    pub fn install(&mut self, list: Option<Arc<BlockList>>, meta: Meta) {
        self.list = list.or(self.list.take());
        self.meta = meta;
        (self.error, self.failures) = (None, 0);
    }
}

fn copy(dir: &Path, source: &Source) -> PathBuf {
    dir.join(format!("{}.txt", source.id))
}

fn save_meta(dir: &Path, source: &Source, meta: &Meta) {
    let result = serde_json::to_vec(meta)
        .map_err(|e| e.to_string())
        .and_then(|data| save_file(&copy(dir, source).with_extension("json"), &data));
    // It only costs a download more after the next start.
    if let Err(error) = result {
        tracing::warn!(list = source.id, error, "Could not save when a block list was updated");
    }
}

/// The last good copy.
pub fn read_copy(dir: &Path, source: &Source, key: [u8; 16]) -> Option<(Arc<BlockList>, Meta)> {
    let path = copy(dir, source);
    let mut file = File::open(&path).ok()?;
    let meta = std::fs::read(path.with_extension("json")).ok();
    let meta: Meta = meta.and_then(|m| serde_json::from_slice(&m).ok()).unwrap_or_default();
    let mut parser = ListParser::new(key, &is_public_suffix);
    let mut buffer = vec![0; 64 * 1024];
    loop {
        match file.read(&mut buffer) {
            Ok(0) => break,
            Ok(n) if parser.feed(&buffer[..n]) => {}
            Ok(_) => return None,
            Err(error) => {
                tracing::warn!(list = source.id, %error, "Could not read the copy of a block list");
                return None;
            }
        }
    }
    let list = parser.finish();
    if list.is_empty() {
        return None;
    }
    // Another number of domains than was saved: the file is not the one with this ETag.
    let meta = if list.len() == meta.domains { meta } else { Meta::default() };
    Some((Arc::new(list), meta))
}

/// A new version of the list, or None with the old one if that is still the newest. Stops with an
/// error soon after `is_wanted` says no.
pub fn update(
    system: &dyn System,
    dir: &Path,
    source: &Source,
    key: [u8; 16],
    old: Option<(&BlockList, &Meta)>,
    is_wanted: &dyn Fn() -> bool,
) -> Result<(Option<Arc<BlockList>>, Meta), String> {
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let path = copy(dir, source);
    let new = path.with_extension("new");
    let mut file = File::create(&new).map_err(|e| e.to_string())?;
    let mut parser = ListParser::new(key, &is_public_suffix);
    let (start, mut bytes) = (Instant::now(), 0);
    let etag = old.and_then(|(_, meta)| meta.etag.as_deref());
    let fetched = system.fetch(source.file, etag, &mut |data| {
        bytes += data.len() as u64;
        if !is_wanted() {
            return Err("it is not needed any more".into());
        }
        if start.elapsed() > MAX_TIME {
            return Err("it took too long".into());
        }
        if bytes > MAX_BYTES || !parser.feed(data) {
            return Err("the list is too large".into());
        }
        file.write_all(data).map_err(|e| e.to_string())
    });
    let finish = || {
        let etag = match fetched? {
            Fetched::NotModified => {
                let old = old.map(|(_, meta)| meta.clone()).unwrap_or_default();
                let meta = Meta { checked: system.now(), ..old };
                save_meta(dir, source, &meta);
                return Ok((None, meta));
            }
            Fetched::Done { etag } => etag,
        };
        let list = parser.finish();
        if list.is_empty() {
            return Err("the server sent no block list".to_string());
        }
        if old.is_some_and(|(old, _)| list.len() < old.len().div_ceil(2)) {
            return Err("the new version has less than half of the domains".into());
        }
        file.sync_all().map_err(|e| e.to_string())?;
        drop(file);
        std::fs::rename(&new, &path).map_err(|e| e.to_string())?;
        let meta = Meta { etag, checked: system.now(), domains: list.len() };
        save_meta(dir, source, &meta);
        Ok((Some(Arc::new(list)), meta))
    };
    let result = finish();
    let _ = std::fs::remove_file(&new);
    result
}
