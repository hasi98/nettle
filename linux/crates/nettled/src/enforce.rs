// SPDX-License-Identifier: GPL-3.0-or-later

//! Keeps the kernel's tables in step with the blocks and speed limits people set, and with the
//! automatic rules that are active.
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
use nettle_rules::{effective, Owner, Rate, Source};

use crate::speed_engine::EngineRule;

pub const APP_LEN: usize = 16;
/// Kernel identity of an executable: inode, device, generation.
pub type AppKey = [u8; APP_LEN];
pub const OWNER_LEN: usize = 40;
const RULE_LEN: usize = 32;
const COMPUTER_LEN: usize = 24;
/// `struct rule` in `bpf/nettled.bpf.c`.
type RawRule = [u8; RULE_LEN];

/// These are never slowed by the limit of the whole computer, so that a server stays reachable.
/// systemd is here because connections that it hands to sshd can still count as its own.
const REACHABLE: [&str; 5] = ["sshd", "sshd-session", "sshd-auth", "dropbear", "systemd"];
/// Where they usually are, to be ready before their first packet.
pub const REACHABLE_PATHS: [&str; 9] = [
    "/usr/sbin/sshd",
    "/usr/bin/sshd",
    "/usr/lib/openssh/sshd-session",
    "/usr/lib/openssh/sshd-auth",
    "/usr/libexec/openssh/sshd-session",
    "/usr/libexec/openssh/sshd-auth",
    "/usr/lib/ssh/sshd-session",
    "/usr/sbin/dropbear",
    "/usr/lib/systemd/systemd",
];

/// `_IOR('v', 1, long)`. Not every filesystem supports it.
const FS_IOC_GETVERSION: u64 = 0x8008_7601;

/// Reads the identity the kernel will use for the program at `path`.
pub fn key_of(path: &Path) -> Option<AppKey> {
    let file = File::open(path).ok()?;
    let meta = file.metadata().ok().filter(|m| m.is_file())?;
    let mut generation = 0u64;
    // SAFETY: the kernel writes at most a long into `generation`.
    unsafe { libc::ioctl(file.as_raw_fd(), FS_IOC_GETVERSION as _, &mut generation) };
    // Btrfs gives each subvolume a number of its own there, which the kernel does not know.
    let own_number = libc::major(meta.dev()) == 0;
    let dev = own_number.then(|| filesystem_of(&file)).flatten().unwrap_or(meta.dev());
    let dev = (libc::major(dev) << 20) | libc::minor(dev);
    let mut key = [0; APP_LEN];
    key[..8].copy_from_slice(&meta.ino().to_ne_bytes());
    key[8..12].copy_from_slice(&dev.to_ne_bytes());
    key[12..].copy_from_slice(&(generation as u32).to_ne_bytes());
    Some(key)
}

/// The device number of the whole filesystem that a file is on.
fn filesystem_of(file: &File) -> Option<libc::dev_t> {
    let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", file.as_raw_fd())).ok()?;
    let mount = info.lines().find_map(|line| line.strip_prefix("mnt_id:"))?.trim();
    device_of(&std::fs::read_to_string("/proc/self/mountinfo").ok()?, mount)
}

fn device_of(mounts: &str, mount: &str) -> Option<libc::dev_t> {
    let mut lines = mounts.lines().map(str::split_whitespace);
    let (major, minor) = lines.find_map(|mut line| (line.next()? == mount).then(|| line.nth(1)))??.split_once(':')?;
    Some(libc::makedev(major.parse().ok()?, minor.parse().ok()?))
}

/// Not a program of an ordinary user who gave it such a name.
pub fn keeps_reachable(path: &str) -> bool {
    let path = Path::new(path);
    path.file_name().and_then(|name| name.to_str()).is_some_and(|name| REACHABLE.contains(&name))
        && std::fs::metadata(path).is_ok_and(|m| m.is_file() && m.uid() == 0)
}

/// The number of the network that a process is in, as the kernel program sees it. 0 if unknown.
pub fn network_of(pid: u32) -> u32 {
    std::fs::metadata(format!("/proc/{pid}/ns/net")).map_or(0, |m| m.ino() as u32)
}

/// Interfaces that hand their packets to a VPN program. It sends them on in packets of its own, and
/// those are the ones to count. The kernel's own tunnels, such as WireGuard, are not in here: what
/// they send belongs to no program, so the packets inside are the only ones that Nettle sees.
fn tunnels() -> HashSet<u32> {
    let interfaces = std::fs::read_dir("/sys/class/net").into_iter().flatten().flatten().map(|e| e.path());
    interfaces
        .filter(|path| path.join("tun_flags").exists())
        .filter_map(|path| std::fs::read_to_string(path.join("ifindex")).ok()?.trim().parse().ok())
        .collect()
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Rule {
    block_in: bool,
    block_out: bool,
    exempt: bool,
    down: u64,
    up: u64,
    down_bucket: u32,
    up_bucket: u32,
}

impl Rule {
    fn raw(self) -> RawRule {
        let mut raw = [0; RULE_LEN];
        raw[..8].copy_from_slice(&self.down.to_ne_bytes());
        raw[8..16].copy_from_slice(&self.up.to_ne_bytes());
        raw[16..20].copy_from_slice(&self.down_bucket.to_ne_bytes());
        raw[20..24].copy_from_slice(&self.up_bucket.to_ne_bytes());
        raw[24..27].copy_from_slice(&[self.block_in, self.block_out, self.exempt].map(u8::from));
        raw
    }
}

/// Bytes per second for the whole computer, down and up. `None` is unlimited.
pub type ComputerRates = (Option<u64>, Option<u64>);

fn raw_computer((down, up): ComputerRates) -> [u8; COMPUTER_LEN] {
    let mut raw = [0; COMPUTER_LEN];
    raw[..8].copy_from_slice(&down.unwrap_or(0).to_ne_bytes());
    raw[8..16].copy_from_slice(&up.unwrap_or(0).to_ne_bytes());
    raw[16..20].copy_from_slice(&network_of(std::process::id()).to_ne_bytes());
    raw
}

pub struct KernelMaps {
    pub rules: MapHandle,
    pub computer: MapHandle,
    pub tunnels: MapHandle,
}

#[derive(Default)]
struct Inner {
    blocks: HashMap<String, (bool, bool)>,
    limits: Vec<EngineRule>,
    /// Automatic rules for apps that are active now.
    automatic: Vec<Source>,
    computer: ComputerRates,
    /// Identities seen on running programs, by path.
    running: HashMap<String, HashSet<AppKey>>,
    /// Which limit owns which bucket. Never reused while the service runs.
    buckets: HashMap<Owner, u32>,
    kernel: Option<KernelMaps>,
    loaded: HashMap<AppKey, RawRule>,
    loaded_computer: ComputerRates,
    loaded_tunnels: HashSet<u32>,
}

impl Inner {
    /// The rate and the bucket of the limit that wins.
    fn rate(&mut self, rate: Option<Rate>) -> (u64, u32) {
        let Some(Rate { bps, owner }) = rate else { return (0, 0) };
        let next = self.buckets.len() as u32;
        (bps, *self.buckets.entry(owner).or_insert(next))
    }

    fn by_path(&mut self) -> HashMap<String, Rule> {
        let mut rules: HashMap<String, Rule> = HashMap::new();
        for (path, (block_in, block_out)) in &self.blocks {
            rules.insert(path.clone(), Rule { block_in: *block_in, block_out: *block_out, ..Rule::default() });
        }
        let limits = self.limits.iter().map(|limit| Source {
            owner: Owner::Manual(limit.owner),
            apps: vec![limit.exe_path.clone()],
            block: false,
            down: limit.download_bps,
            up: limit.upload_bps,
        });
        let sources: Vec<Source> = limits.chain(self.automatic.iter().cloned()).collect();
        for (path, wins) in effective(&sources, str::to_string) {
            let ((down, down_bucket), (up, up_bucket)) = (self.rate(wins.down), self.rate(wins.up));
            let rule = rules.entry(path).or_default();
            rule.block_in |= wins.blocked;
            rule.block_out |= wins.blocked;
            *rule = Rule { down, up, down_bucket, up_bucket, ..*rule };
        }
        if self.computer != (None, None) {
            let running = self.running.keys().map(String::as_str);
            for path in running.chain(REACHABLE_PATHS).filter(|path| keeps_reachable(path)) {
                rules.entry(path.to_string()).or_default().exempt = true;
            }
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
        let refused = |e| format!("The kernel did not accept the rule: {e}");
        let kept = |e| format!("The kernel did not remove the rule: {e}");
        for (key, rule) in &wanted {
            if self.loaded.get(key) != Some(rule) {
                kernel.rules.update(key, rule, MapFlags::ANY).map_err(refused)?;
                self.loaded.insert(*key, *rule);
            }
        }
        let old: Vec<AppKey> = self.loaded.keys().filter(|k| !wanted.contains_key(*k)).copied().collect();
        for key in old {
            kernel.rules.delete(&key).map_err(kept)?;
            self.loaded.remove(&key);
        }
        let tunnels = if self.computer == (None, None) { HashSet::new() } else { tunnels() };
        for index in tunnels.symmetric_difference(&self.loaded_tunnels.clone()) {
            let key = index.to_ne_bytes();
            if tunnels.contains(index) {
                kernel.tunnels.update(&key, &[1], MapFlags::ANY).map_err(refused)?;
                self.loaded_tunnels.insert(*index);
            } else {
                kernel.tunnels.delete(&key).map_err(kept)?;
                self.loaded_tunnels.remove(index);
            }
        }
        // Last, so that everything it must not slow is known.
        if self.computer != self.loaded_computer {
            let raw = raw_computer(self.computer);
            kernel.computer.update(&0u32.to_ne_bytes(), &raw, MapFlags::ANY).map_err(refused)?;
            self.loaded_computer = self.computer;
        }
        Ok(())
    }

    fn concerns(&self, path: &str) -> bool {
        self.blocks.contains_key(path)
            || self.limits.iter().any(|l| l.exe_path == path)
            || self.automatic.iter().any(|a| a.apps.iter().any(|app| app == path))
            || (self.computer != (None, None) && keeps_reachable(path))
    }
}

#[derive(Default)]
pub struct Enforcer(Mutex<Inner>);

impl Enforcer {
    fn inner(&self) -> MutexGuard<'_, Inner> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Loads the current rules. Call before the kernel programs start, so nothing slips through.
    pub fn connect(&self, kernel: KernelMaps) -> Result<(), String> {
        let mut inner = self.inner();
        inner.kernel = Some(kernel);
        inner.loaded.clear();
        inner.loaded_tunnels.clear();
        inner.loaded_computer = (None, None);
        inner.sync()
    }

    pub fn is_active(&self) -> bool {
        self.inner().kernel.is_some()
    }

    /// A program at `path` is running with this identity.
    pub fn announce(&self, path: &str, key: AppKey) {
        let mut inner = self.inner();
        let new = inner.running.entry(path.to_string()).or_default().insert(key);
        if new && inner.concerns(path) {
            if let Err(error) = inner.sync() {
                tracing::error!(%error, path, "Rule is not enforced");
            }
        }
    }

    /// Replaces all blocks with the enabled ones in `rows`. Also notices programs that were
    /// replaced on disk, and VPN connections that came or went.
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

    /// Replaces the automatic rules that are active, and the limit of the whole computer.
    pub fn set_automatic(&self, apps: Vec<Source>, computer: ComputerRates) -> Result<(), String> {
        let mut inner = self.inner();
        inner.automatic = apps;
        inner.computer = computer;
        inner.sync()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limit(path: &str, owner: i64, down: u64) -> EngineRule {
        EngineRule { exe_path: path.into(), owner, upload_bps: None, download_bps: Some(down) }
    }

    fn automatic(id: i64, path: &str, block: bool, down: Option<u64>, up: Option<u64>) -> Source {
        Source { owner: Owner::Auto(id), apps: vec![path.into()], block, down, up }
    }

    #[test]
    fn blocks_and_limits_on_one_app_combine() {
        let mut inner = Inner::default();
        inner.blocks.insert("/a".into(), (true, false));
        inner.limits = vec![limit("/a", 1, 5), limit("/b", 2, 6), limit("/c", 3, 7), limit("/d", 3, 7)];
        let rules = inner.by_path();
        assert!(rules["/a"].block_in && !rules["/a"].block_out && rules["/a"].down == 5);
        assert_ne!(rules["/a"].down_bucket, rules["/b"].down_bucket);
        assert_eq!(rules["/c"].down_bucket, rules["/d"].down_bucket);
    }

    #[test]
    fn automatic_rules_are_added_to_the_manual_ones() {
        let mut inner = Inner::default();
        inner.blocks.insert("/a".into(), (true, false));
        inner.limits = vec![limit("/a", 1, 500), limit("/b", 1, 500)];
        let before = inner.by_path();
        inner.automatic = vec![
            automatic(1, "/a", false, Some(400), Some(300)),
            automatic(2, "/b", false, Some(600), None),
            automatic(3, "/c", true, None, None),
        ];
        let rules = inner.by_path();
        let a = rules["/a"];
        assert!(a.block_in && !a.block_out, "a limit does not change the block");
        assert_eq!((a.down, a.up, a.down_bucket), (400, 300, a.up_bucket));
        assert_ne!(a.down_bucket, before["/a"].down_bucket, "the budget of the limit that wins");
        assert_eq!(rules["/b"], before["/b"], "the manual limit is lower");
        assert!(rules["/c"].block_in && rules["/c"].block_out);
        inner.automatic.clear();
        assert_eq!(inner.by_path(), before);
    }

    #[test]
    fn layouts_match_the_kernel_program() {
        let program = include_str!("../bpf/nettled.bpf.c");
        for (name, size) in [("owner", OWNER_LEN), ("rule", RULE_LEN), ("computer", COMPUTER_LEN)] {
            assert!(program.contains(&format!("_Static_assert(sizeof(struct {name}) == {size},")), "{name}");
        }
        let rule = Rule { block_out: true, exempt: true, down: 1, up: 2, down_bucket: 3, up_bucket: 4, ..Rule::default() };
        let raw = rule.raw();
        let number = |at: usize| u32::from_ne_bytes(raw[at..at + 4].try_into().unwrap());
        assert_eq!((raw[..8] == 1u64.to_ne_bytes(), raw[8..16] == 2u64.to_ne_bytes()), (true, true));
        assert_eq!((number(16), number(20), &raw[24..]), (3, 4, &[0, 1, 1, 0, 0, 0, 0, 0][..]));
        assert_eq!(raw_computer((None, Some(7)))[8..16], 7u64.to_ne_bytes());
    }

    #[test]
    fn a_name_alone_does_not_free_a_program_from_the_limit() {
        let path = std::env::temp_dir().join(format!("nettle-{}", std::process::id())).join("sshd");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, "x").unwrap();
        // SAFETY: geteuid has no preconditions and cannot fail.
        let root = unsafe { libc::geteuid() } == 0;
        assert_eq!(keeps_reachable(path.to_str().unwrap()), root);
        assert!(!keeps_reachable("/usr/bin/env") && !keeps_reachable("/nothing/sshd"));
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn finds_the_filesystem_of_a_subvolume() {
        let mounts = "29 1 0:26 /root / rw,relatime shared:1 - btrfs /dev/vda3 rw,subvol=/root\n\
                      40 29 0:26 /home /home rw - btrfs /dev/vda3 rw\n41 29 254:2 / /boot rw - ext4 /dev/vda2 rw\n";
        assert_eq!(device_of(mounts, "40"), Some(libc::makedev(0, 26)));
        assert_eq!(device_of(mounts, "41"), Some(libc::makedev(254, 2)));
        assert_eq!(device_of(mounts, "4"), None);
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
