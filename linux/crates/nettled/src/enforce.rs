// SPDX-License-Identifier: GPL-3.0-or-later

//! Keeps the kernel's `rules` table in step with the blocks and speed limits people set.
//!
//! People set rules on a path, but the kernel knows executables by file identity. One path can
//! have several identities, for example after an update while the old version is still running.

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::{Mutex, MutexGuard};

use libbpf_rs::{MapCore, MapFlags, MapHandle};
use nettle_core::storage::FwRuleRow;

use crate::speed_engine::EngineRule;

pub const APP_LEN: usize = 16;
/// Kernel identity of an executable: inode, device, generation.
pub type AppKey = [u8; APP_LEN];
/// `struct rule` in `bpf/nettled.bpf.c`.
type RawRule = [u8; 24];

/// `_IOR('v', 1, long)`. Not every filesystem supports it.
const FS_IOC_GETVERSION: u64 = 0x8008_7601;

/// Reads the identity the kernel will use for the program at `path`.
pub fn key_of(path: &Path) -> Option<AppKey> {
    let file = File::open(path).ok()?;
    let meta = file.metadata().ok().filter(|m| m.is_file())?;
    let mut generation = 0u64;
    // SAFETY: the kernel writes at most a long into `generation`.
    unsafe { libc::ioctl(file.as_raw_fd(), FS_IOC_GETVERSION as _, &mut generation) };
    let dev = (libc::major(meta.dev()) << 20) | libc::minor(meta.dev());
    let mut key = [0; APP_LEN];
    key[..8].copy_from_slice(&meta.ino().to_ne_bytes());
    key[8..12].copy_from_slice(&dev.to_ne_bytes());
    key[12..].copy_from_slice(&(generation as u32).to_ne_bytes());
    Some(key)
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Rule {
    block_in: bool,
    block_out: bool,
    down: u64,
    up: u64,
    bucket: u32,
}

impl Rule {
    fn raw(self) -> RawRule {
        let mut raw = [0; 24];
        raw[..8].copy_from_slice(&self.down.to_ne_bytes());
        raw[8..16].copy_from_slice(&self.up.to_ne_bytes());
        raw[16..20].copy_from_slice(&self.bucket.to_ne_bytes());
        raw[20..22].copy_from_slice(&u16::from(self.block_in).to_ne_bytes());
        raw[22..].copy_from_slice(&u16::from(self.block_out).to_ne_bytes());
        raw
    }
}

#[derive(Default)]
struct Inner {
    blocks: HashMap<String, (bool, bool)>,
    limits: Vec<EngineRule>,
    /// Identities seen on running programs, by path.
    running: HashMap<String, HashSet<AppKey>>,
    /// Which limit owns which bucket. Never reused while the service runs.
    buckets: HashMap<String, u32>,
    kernel: Option<MapHandle>,
    loaded: HashMap<AppKey, RawRule>,
}

impl Inner {
    fn by_path(&mut self) -> HashMap<String, Rule> {
        let mut rules: HashMap<String, Rule> = HashMap::new();
        for (path, (block_in, block_out)) in &self.blocks {
            rules.insert(path.clone(), Rule { block_in: *block_in, block_out: *block_out, ..Rule::default() });
        }
        for limit in &self.limits {
            let owner = limit.group_id.map_or_else(|| limit.exe_path.clone(), |id| format!("group {id}"));
            let next = self.buckets.len() as u32;
            let bucket = *self.buckets.entry(owner).or_insert(next);
            let rule = rules.entry(limit.exe_path.clone()).or_default();
            rule.down = limit.download_bps.unwrap_or(0);
            rule.up = limit.upload_bps.unwrap_or(0);
            rule.bucket = bucket;
        }
        rules
    }

    fn sync(&mut self) -> Result<(), String> {
        let rules = self.by_path();
        let mut wanted: HashMap<AppKey, RawRule> = HashMap::new();
        for (path, rule) in rules {
            // The file on disk may not have run yet, so its rule is ready before its first packet.
            let keys = self.running.get(&path).into_iter().flatten().copied().chain(key_of(Path::new(&path)));
            wanted.extend(keys.map(|key| (key, rule.raw())));
        }
        let Some(kernel) = &self.kernel else {
            return Ok(());
        };
        for (key, rule) in &wanted {
            if self.loaded.get(key) != Some(rule) {
                kernel
                    .update(key, rule, MapFlags::ANY)
                    .map_err(|e| format!("The kernel did not accept the rule: {e}"))?;
                self.loaded.insert(*key, *rule);
            }
        }
        let old: Vec<AppKey> = self.loaded.keys().filter(|k| !wanted.contains_key(*k)).copied().collect();
        for key in old {
            kernel.delete(&key).map_err(|e| format!("The kernel did not remove the rule: {e}"))?;
            self.loaded.remove(&key);
        }
        Ok(())
    }
}

#[derive(Default)]
pub struct Enforcer(Mutex<Inner>);

impl Enforcer {
    fn inner(&self) -> MutexGuard<'_, Inner> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Loads the current rules. Call before the kernel programs start, so nothing slips through.
    pub fn connect(&self, rules: MapHandle) -> Result<(), String> {
        let mut inner = self.inner();
        inner.kernel = Some(rules);
        inner.loaded.clear();
        inner.sync()
    }

    pub fn is_active(&self) -> bool {
        self.inner().kernel.is_some()
    }

    /// A program at `path` is running with this identity.
    pub fn announce(&self, path: &str, key: AppKey) {
        let mut inner = self.inner();
        let new = inner.running.entry(path.to_string()).or_default().insert(key);
        if new && (inner.blocks.contains_key(path) || inner.limits.iter().any(|l| l.exe_path == path)) {
            if let Err(error) = inner.sync() {
                tracing::error!(%error, path, "Rule is not enforced");
            }
        }
    }

    /// Replaces all blocks with the enabled ones in `rows`. Also notices programs that were
    /// replaced on disk.
    pub fn set_blocks(&self, rows: &[FwRuleRow]) -> Result<(), String> {
        let mut blocks: HashMap<String, (bool, bool)> = HashMap::new();
        for row in rows.iter().filter(|r| r.enabled && r.action == "block") {
            let block = blocks.entry(row.exe_path.clone()).or_default();
            if row.direction == "in" {
                block.0 = true;
            } else {
                block.1 = true;
            }
        }
        let mut inner = self.inner();
        inner.blocks = blocks;
        inner.sync()
    }

    pub fn set_limits(&self, limits: Vec<EngineRule>) -> Result<(), String> {
        let mut inner = self.inner();
        inner.limits = limits;
        inner.sync()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limit(path: &str, group: Option<i64>, down: u64) -> EngineRule {
        EngineRule { exe_path: path.into(), group_id: group, upload_bps: None, download_bps: Some(down) }
    }

    #[test]
    fn blocks_and_limits_on_one_app_combine() {
        let mut inner = Inner::default();
        inner.blocks.insert("/a".into(), (true, false));
        inner.limits = vec![limit("/a", None, 5), limit("/b", None, 6), limit("/c", Some(1), 7), limit("/d", Some(1), 7)];
        let rules = inner.by_path();
        assert!(rules["/a"].block_in && !rules["/a"].block_out && rules["/a"].down == 5);
        assert_ne!(rules["/a"].bucket, rules["/b"].bucket);
        assert_eq!(rules["/c"].bucket, rules["/d"].bucket);
    }

    #[test]
    fn a_replaced_file_gets_a_new_identity() {
        let path = std::env::temp_dir().join(format!("nettle-key-{}", std::process::id()));
        std::fs::write(&path, "1").unwrap();
        let first = File::open(&path).unwrap();
        let key = key_of(&path).unwrap();
        assert_eq!(key_of(&path), Some(key));
        std::fs::remove_file(&path).unwrap();
        // `first` keeps the old inode in use, like a program that is still running.
        std::fs::write(&path, "2").unwrap();
        assert_ne!(key_of(&path), Some(key));
        drop(first);
        std::fs::remove_file(&path).unwrap();
        assert_eq!(key_of(&path), None);
    }
}
