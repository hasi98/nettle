// SPDX-License-Identifier: GPL-3.0-or-later

//! Per-app firewall rules: safety guards, reconciliation, and panic.
//!
//! The kernel backend (eBPF programs attached to the root cgroup) is not written yet. It will
//! implement [`FirewallBackend`]. Some names (`win_rule_name`, `profiles`) match the shared
//! database schema and are kept so this file stays easy to compare with the Windows copy.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

use crate::app_id::{ProcInspector, ProcessInspector, ProcessProbe};
use crate::storage::{Database, FwRuleRow};

pub const NETTLE_RULE_GROUP: &str = "Nettle";
/// Linux has no firewall profiles. This fills the shared `profiles` column.
pub const ALL_PROFILES: i32 = i32::MAX;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum BlockRefusal {
    ProtectedProcess { reason: String },
    UnknownPath { reason: String },
}

impl BlockRefusal {
    pub fn code(&self) -> &'static str {
        match self {
            Self::ProtectedProcess { .. } => "protected_process",
            Self::UnknownPath { .. } => "unknown_path",
        }
    }

    pub fn message(&self) -> &str {
        match self {
            Self::ProtectedProcess { reason } | Self::UnknownPath { reason } => reason,
        }
    }
}

impl fmt::Display for BlockRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

/// Blocking these could cut off remote access or the network itself.
const PROTECTED_NAMES: &[&str] = &[
    "nettle",
    "nettled",
    "sshd",
    "sshd-session",
    "sshd-auth",
    "dropbear",
    "systemd",
    "systemd-networkd",
    "systemd-resolved",
    "NetworkManager",
    "wpa_supplicant",
    "iwd",
    "dhclient",
    "dhcpcd",
];

/// Single authoritative check for whether an executable path can have rules applied.
///
/// Unlike Windows, only Nettle's own executable is protected, not its directory: on Linux that
/// directory is `/usr/bin`, which holds most other programs too.
pub fn validate_blockable_app(exe_path: &str, own_exe: Option<&Path>) -> Result<(), BlockRefusal> {
    let trimmed = exe_path.trim();
    if trimmed == "kernel" {
        return Err(BlockRefusal::ProtectedProcess {
            reason: "Kernel traffic cannot be blocked.".to_string(),
        });
    }
    let path = Path::new(trimmed);
    if !path.is_absolute() {
        return Err(BlockRefusal::UnknownPath {
            reason: "Cannot create a rule for an app with an unknown executable path.".to_string(),
        });
    }
    let name = path.file_name().and_then(|s| s.to_str()).unwrap_or(trimmed);
    if PROTECTED_NAMES.contains(&name) || own_exe == Some(path) {
        return Err(BlockRefusal::ProtectedProcess {
            reason: format!("{name} is a protected system/Nettle process and cannot be blocked."),
        });
    }
    Ok(())
}

pub fn current_exe_path() -> Option<PathBuf> {
    std::env::current_exe().ok()
}

/// Caps every new rule's lifetime. Set this when testing over SSH.
pub fn testing_rule_ttl_secs() -> Option<i64> {
    std::env::var("NETTLE_RULE_TTL_SECS")
        .ok()
        .and_then(|v| v.trim().parse::<i64>().ok())
        .filter(|&s| s > 0)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FwRuleSpec {
    pub win_rule_name: String,
    pub exe_path: String,
    pub app_name: String,
    pub direction: String,
    pub action: String,
    pub profiles: i32,
    pub enabled: bool,
    pub group: String,
}

impl FwRuleSpec {
    pub fn from_row(row: &FwRuleRow) -> Self {
        Self {
            win_rule_name: row.win_rule_name.clone(),
            exe_path: row.exe_path.clone(),
            app_name: row.app_name.clone(),
            direction: row.direction.clone(),
            action: row.action.clone(),
            profiles: row.profiles,
            enabled: row.enabled,
            group: NETTLE_RULE_GROUP.to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FwRule {
    pub name: String,
    pub app_path: String,
    pub direction: String,
    pub action: String,
    pub enabled: bool,
    pub profiles: i32,
    pub group: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FwStatus {
    /// Whether rules are currently enforced by the kernel.
    pub active: bool,
}

#[derive(Debug, Clone)]
pub struct FwError(pub String);

impl fmt::Display for FwError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for FwError {}

pub trait FirewallBackend: Send + Sync {
    fn apply(&self, rule: &FwRuleSpec) -> Result<(), FwError>;
    fn remove(&self, win_rule_name: &str) -> Result<(), FwError>;
    fn list_nettle_rules(&self) -> Result<Vec<FwRule>, FwError>;
    fn exists(&self, win_rule_name: &str) -> Result<bool, FwError>;
    fn status(&self) -> Result<FwStatus, FwError>;
    fn panic_remove_all(&self) -> Result<usize, FwError>;
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriftRule {
    pub win_rule_name: String,
    pub app_path: String,
    pub direction: String,
    pub action: String,
    pub profiles: i32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ReconcileReport {
    pub recreated: usize,
    pub removed_disabled: usize,
    pub drift: Vec<DriftRule>,
    pub expired: usize,
    pub last_error: Option<String>,
}

pub struct FirewallManager {
    pub backend: Arc<dyn FirewallBackend>,
    pub own_exe: Option<PathBuf>,
    pub last_report: Mutex<ReconcileReport>,
    logged_drift: Mutex<HashSet<String>>,
}

impl FirewallManager {
    pub fn new(backend: Arc<dyn FirewallBackend>, own_exe: Option<PathBuf>) -> Self {
        Self {
            backend,
            own_exe,
            last_report: Mutex::new(ReconcileReport::default()),
            logged_drift: Mutex::new(HashSet::new()),
        }
    }

    pub fn reconcile_and_expire(
        &self,
        db: &mut Database,
        now_utc: i64,
    ) -> ReconcileReport {
        let mut report = ReconcileReport::default();

        // 1. Expire temporary rules first.
        if let Ok(db_rules) = db.read_fw_rules() {
            for rule in db_rules {
                if let Some(exp) = rule.expires_at {
                    if exp <= now_utc {
                        if let Err(err) = self.backend.remove(&rule.win_rule_name) {
                            tracing::error!(error = %err, rule = %rule.win_rule_name, "Failed to remove expired rule");
                            report.last_error = Some(err.0);
                            continue;
                        }
                        if db
                            .delete_fw_rule(rule.id, now_utc, "expire", "service")
                            .is_ok()
                        {
                            report.expired += 1;
                        }
                    }
                }
            }
        }

        // 2. Reconcile DB intent vs active "Nettle" rules.
        let win_rules = match self.backend.list_nettle_rules() {
            Ok(list) => list,
            Err(err) => {
                tracing::error!(error = %err, "Failed to list active rules for reconciliation");
                report.last_error = Some(err.0);
                *self.last_report.lock().unwrap() = report.clone();
                return report;
            }
        };

        let db_rules = match db.read_fw_rules() {
            Ok(list) => list,
            Err(err) => {
                report.last_error = Some(err.to_string());
                *self.last_report.lock().unwrap() = report.clone();
                return report;
            }
        };

        let win_by_name: HashMap<String, FwRule> =
            win_rules.into_iter().map(|r| (r.name.clone(), r)).collect();
        let mut db_names = HashSet::new();

        for rule in &db_rules {
            db_names.insert(rule.win_rule_name.clone());
            let in_win = win_by_name.contains_key(&rule.win_rule_name);
            if rule.enabled && !in_win {
                let spec = FwRuleSpec::from_row(rule);
                match self.backend.apply(&spec) {
                    Ok(()) => {
                        report.recreated += 1;
                        let detail = format!(
                            "{} ({}) recreated missing rule '{}'",
                            rule.app_name, rule.exe_path, rule.win_rule_name
                        );
                        let _ = db.append_fw_log(
                            now_utc,
                            "reconcile",
                            Some(rule.id),
                            &detail,
                            "service",
                        );
                    }
                    Err(err) => {
                        tracing::error!(error = %err, rule = %rule.win_rule_name, "Failed to recreate missing rule");
                        report.last_error = Some(err.0);
                    }
                }
            } else if !rule.enabled && in_win {
                match self.backend.remove(&rule.win_rule_name) {
                    Ok(()) => {
                        report.removed_disabled += 1;
                        let detail = format!(
                            "{} ({}) removed disabled rule '{}' from the kernel",
                            rule.app_name, rule.exe_path, rule.win_rule_name
                        );
                        let _ = db.append_fw_log(
                            now_utc,
                            "reconcile",
                            Some(rule.id),
                            &detail,
                            "service",
                        );
                    }
                    Err(err) => {
                        report.last_error = Some(err.0);
                    }
                }
            }
        }

        for (name, w) in win_by_name {
            if !db_names.contains(&name) {
                if self.logged_drift.lock().unwrap().insert(name.clone()) {
                    let detail = format!(
                        "{} ({}) drift detected: rule '{}' not in DB",
                        Path::new(&w.app_path)
                            .file_name()
                            .and_then(|s| s.to_str())
                            .unwrap_or("unknown"),
                        w.app_path,
                        name
                    );
                    let _ = db.append_fw_log(now_utc, "reconcile", None, &detail, "service");
                }
                report.drift.push(DriftRule {
                    win_rule_name: name,
                    app_path: w.app_path,
                    direction: w.direction,
                    action: w.action,
                    profiles: w.profiles,
                });
            }
        }

        *self.last_report.lock().unwrap() = report.clone();
        report
    }

    pub fn panic_all(&self, db: Option<&mut Database>, now_utc: i64, actor: &str) -> Result<usize, FwError> {
        let removed = self.backend.panic_remove_all()?;
        if let Some(d) = db {
            let _ = d.delete_all_fw_rules_on_panic(now_utc, actor);
        }
        self.last_report.lock().unwrap().drift.clear();
        Ok(removed)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloseConnectionsReport {
    pub matched_pids: usize,
    pub attempted: usize,
    pub closed: usize,
    pub failed: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RelatedAppExe {
    pub app_id: Option<i64>,
    pub name: String,
    pub exe_path: String,
    pub reason: String,
}

/// Directory that belongs to one app only. Shared folders such as `/usr/bin` return `None`, so
/// unrelated programs are never grouped together.
fn app_install_root(exe_path: &str) -> Option<PathBuf> {
    for base in ["/opt", "/snap", "/usr/lib", "/usr/lib64", "/usr/share", "/usr/local/lib"] {
        let Ok(rest) = Path::new(exe_path).strip_prefix(base) else {
            continue;
        };
        let mut parts = rest.components();
        let app = parts.next()?;
        // Require at least one component below the app folder.
        parts.next()?;
        let shared = app.as_os_str().to_string_lossy();
        if shared.ends_with("-linux-gnu") || matches!(&*shared, "systemd" | "bin") {
            return None;
        }
        return Some(Path::new(base).join(app));
    }
    None
}

fn parent_pid(pid: u32) -> Option<u32> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    stat.rsplit_once(')')?.1.split_whitespace().nth(1)?.parse().ok()
}

fn running_processes() -> Vec<(u32, u32, String)> {
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.parse::<u32>().ok())
        .filter_map(|pid| match ProcInspector.probe(pid) {
            ProcessProbe::Alive { exe_path, .. } => Some((pid, parent_pid(pid)?, exe_path)),
            _ => None,
        })
        .collect()
}

/// Discovers helper executables for `exe_path` from running descendants and from known apps that
/// share the same dedicated install folder.
pub fn find_related_exes(
    exe_path: &str,
    known_apps: &[(i64, String, String)],
    own_exe: Option<&Path>,
) -> Vec<RelatedAppExe> {
    let known: HashMap<&str, (i64, &str)> = known_apps
        .iter()
        .map(|(id, name, path)| (path.as_str(), (*id, name.as_str())))
        .collect();
    let mut found: HashMap<String, RelatedAppExe> = HashMap::new();

    let procs = running_processes();
    let mut frontier: HashSet<u32> = procs
        .iter()
        .filter(|(_, _, exe)| exe == exe_path)
        .map(|(pid, _, _)| *pid)
        .collect();
    let mut visited = frontier.clone();
    for _ in 0..4 {
        let mut next = HashSet::new();
        for (pid, ppid, exe) in &procs {
            if !frontier.contains(ppid) || !visited.insert(*pid) {
                continue;
            }
            next.insert(*pid);
            if exe == exe_path || validate_blockable_app(exe, own_exe).is_err() {
                continue;
            }
            let (app_id, name) = match known.get(exe.as_str()) {
                Some((id, name)) => (Some(*id), name.to_string()),
                None => (
                    None,
                    Path::new(exe)
                        .file_name()
                        .map(|n| n.to_string_lossy().to_string())
                        .unwrap_or_else(|| exe.clone()),
                ),
            };
            found.entry(exe.clone()).or_insert(RelatedAppExe {
                app_id,
                name,
                exe_path: exe.clone(),
                reason: "child_process".to_string(),
            });
        }
        if next.is_empty() {
            break;
        }
        frontier = next;
    }

    if let Some(root) = app_install_root(exe_path) {
        for (id, name, path) in known_apps {
            if path != exe_path
                && Path::new(path).starts_with(&root)
                && validate_blockable_app(path, own_exe).is_ok()
            {
                found.entry(path.clone()).or_insert_with(|| RelatedAppExe {
                    app_id: Some(*id),
                    name: name.clone(),
                    exe_path: path.clone(),
                    reason: "same_folder".to_string(),
                });
            }
        }
    }

    let mut out: Vec<RelatedAppExe> = found.into_values().collect();
    out.sort_by_key(|r| (r.reason != "child_process", r.name.to_lowercase()));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::{AppBatchEntry, FlushBatch};

    /// In-memory backend. Test-only, so the service can never silently pretend to enforce rules.
    #[derive(Default)]
    struct FakeFirewallBackend {
        rules: Mutex<HashMap<String, FwRule>>,
    }

    impl FirewallBackend for FakeFirewallBackend {
        fn apply(&self, rule: &FwRuleSpec) -> Result<(), FwError> {
            self.rules.lock().unwrap().insert(
                rule.win_rule_name.clone(),
                FwRule {
                    name: rule.win_rule_name.clone(),
                    app_path: rule.exe_path.clone(),
                    direction: rule.direction.clone(),
                    action: rule.action.clone(),
                    enabled: rule.enabled,
                    profiles: rule.profiles,
                    group: rule.group.clone(),
                },
            );
            Ok(())
        }
        fn remove(&self, name: &str) -> Result<(), FwError> {
            self.rules.lock().unwrap().remove(name);
            Ok(())
        }
        fn list_nettle_rules(&self) -> Result<Vec<FwRule>, FwError> {
            let rules = self.rules.lock().unwrap();
            Ok(rules.values().filter(|r| r.group == NETTLE_RULE_GROUP).cloned().collect())
        }
        fn exists(&self, name: &str) -> Result<bool, FwError> {
            Ok(self.rules.lock().unwrap().contains_key(name))
        }
        fn status(&self) -> Result<FwStatus, FwError> {
            Ok(FwStatus { active: true })
        }
        fn panic_remove_all(&self) -> Result<usize, FwError> {
            let mut rules = self.rules.lock().unwrap();
            let before = rules.len();
            rules.retain(|_, r| r.group != NETTLE_RULE_GROUP);
            Ok(before - rules.len())
        }
    }

    #[test]
    fn protects_remote_access_and_nettle_but_not_its_neighbours() {
        let own = Path::new("/usr/bin/nettled");
        let code = |p: &str| validate_blockable_app(p, Some(own)).err().map(|e| e.code());
        assert_eq!(code("/usr/sbin/sshd"), Some("protected_process"));
        assert_eq!(code("/usr/bin/nettled"), Some("protected_process"));
        assert_eq!(code("kernel"), Some("protected_process"));
        assert_eq!(code("unknown:pid:9"), Some("unknown_path"));
        assert_eq!(code("/usr/bin/curl"), None);
        assert_eq!(code("/usr/lib/firefox/firefox"), None);
    }

    #[test]
    fn related_apps_share_a_dedicated_folder_only() {
        let known = vec![
            (1, "sample".to_string(), "/opt/nettle-sample/sample".to_string()),
            (2, "helper".to_string(), "/opt/nettle-sample/lib/helper".to_string()),
            (3, "other".to_string(), "/opt/nettle-other/other".to_string()),
            (4, "tool".to_string(), "/usr/bin/nettle-test-tool".to_string()),
            (5, "tool2".to_string(), "/usr/bin/nettle-test-tool2".to_string()),
        ];
        let related = find_related_exes("/opt/nettle-sample/sample", &known, None);
        assert_eq!(related.len(), 1);
        assert_eq!(related[0].app_id, Some(2));
        assert!(find_related_exes("/usr/bin/nettle-test-tool", &known, None).is_empty());
    }

    #[test]
    fn engine_create_reconcile_drift_expire_and_panic() {
        let mut db = Database::open_in_memory().unwrap();
        let now = 1_800_000_000i64;
        let mut b = FlushBatch::default();
        b.apps.insert(
            "/usr/bin/curl".to_string(),
            AppBatchEntry {
                name: "curl".to_string(),
                sha256: None,
                first_seen: now,
                last_seen: now,
            },
        );
        db.flush_batch(&b, 500).unwrap();
        let app_id: i64 = db
            .connection()
            .query_row("SELECT id FROM apps WHERE exe_path = '/usr/bin/curl'", [], |r| r.get(0))
            .unwrap();

        let fake = Arc::new(FakeFirewallBackend::default());
        // Add a foreign rule outside "Nettle" group -> must never be touched.
        fake.rules.lock().unwrap().insert(
            "ForeignRule".to_string(),
            FwRule {
                name: "ForeignRule".to_string(),
                app_path: "/opt/other/app".to_string(),
                direction: "out".to_string(),
                action: "block".to_string(),
                enabled: true,
                profiles: ALL_PROFILES,
                group: "OtherGroup".to_string(),
            },
        );

        let mgr = FirewallManager::new(fake.clone(), None);
        let (rule, _) = db
            .upsert_fw_rule(app_id, "out", "block", ALL_PROFILES, now, Some(now + 60), "user", "ui")
            .unwrap();

        // Missing in fake -> reconcile recreates it.
        let rep = mgr.reconcile_and_expire(&mut db, now);
        assert_eq!(rep.recreated, 1);
        assert!(fake.exists(&rule.win_rule_name).unwrap());

        // Add an extra rule inside "Nettle" group not in DB -> reported as drift, NOT deleted.
        fake.rules.lock().unwrap().insert(
            "Nettle: manual drift".to_string(),
            FwRule {
                name: "Nettle: manual drift".to_string(),
                app_path: "/usr/bin/other".to_string(),
                direction: "out".to_string(),
                action: "block".to_string(),
                enabled: true,
                profiles: ALL_PROFILES,
                group: NETTLE_RULE_GROUP.to_string(),
            },
        );
        let rep2 = mgr.reconcile_and_expire(&mut db, now + 10);
        assert_eq!(rep2.drift.len(), 1);
        assert!(fake.exists("Nettle: manual drift").unwrap());

        // Expire past now + 60 -> removed from fake & DB.
        let rep3 = mgr.reconcile_and_expire(&mut db, now + 120);
        assert_eq!(rep3.expired, 1);
        assert!(!fake.exists(&rule.win_rule_name).unwrap());

        // Panic works even with db = None and leaves ForeignRule untouched.
        let removed = mgr.panic_all(None, now + 130, "cli").unwrap();
        assert_eq!(removed, 1); // only "Nettle: manual drift"
        assert!(fake.exists("ForeignRule").unwrap());
    }

}
