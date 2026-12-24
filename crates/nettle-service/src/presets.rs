// SPDX-License-Identifier: GPL-3.0-or-later

//! Firewall presets: ready-made lists of Windows programs, blocked with normal per-app rules.

use std::path::{Path, PathBuf};

use nettle_core::firewall::{
    testing_rule_ttl_secs, validate_blockable_app, FirewallManager, FwRuleSpec,
};
use nettle_core::storage::{Database, FwRuleRow, FW_PRESET_META_PREFIX};
use serde::Serialize;

pub struct Preset {
    pub id: &'static str,
    programs: &'static [&'static str],
}

/// Only programs that LOLBAS (https://lolbas-project.github.io) lists with a download or another
/// network function, checked on 2026-12-24. That leaves out msbuild.exe and cscript.exe.
pub const PRESETS: &[Preset] = &[
    Preset {
        id: "windows-tools",
        programs: &[
            "mshta.exe",
            "regsvr32.exe",
            "certutil.exe",
            "bitsadmin.exe",
            "hh.exe",
            "makecab.exe",
            "expand.exe",
            "extrac32.exe",
        ],
    },
    Preset {
        id: "script-hosts",
        programs: &["wscript.exe"],
    },
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PresetState {
    Off,
    On,
    Partial,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProgramStatus {
    Open,
    /// Blocked by a rule of this preset.
    Blocked,
    /// Blocked by a rule the user made.
    OwnRule,
    /// The user allowed the program, or switched off their own block rule for it.
    Conflict,
}

#[derive(Debug, Serialize)]
pub struct ProgramView {
    pub path: String,
    pub status: ProgramStatus,
}

#[derive(Debug, Serialize)]
pub struct PresetView {
    pub id: &'static str,
    pub state: PresetState,
    pub programs: Vec<ProgramView>,
}

pub fn find(id: &str) -> Option<&'static Preset> {
    PRESETS.iter().find(|p| p.id == id)
}

/// Full paths of the preset's programs that exist on this PC.
pub fn installed_programs(preset: &Preset, install_dir: Option<&Path>) -> Vec<String> {
    let windows = std::env::var_os("SystemRoot").map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from);
    programs_in(preset, &windows, install_dir)
}

fn programs_in(preset: &Preset, windows: &Path, install_dir: Option<&Path>) -> Vec<String> {
    let mut found = Vec::new();
    for name in preset.programs {
        // hh.exe is in the Windows folder itself.
        for folder in ["", "System32", "SysWOW64"] {
            let path = windows.join(folder).join(name);
            let text = path.to_string_lossy().into_owned();
            if path.is_file() && validate_blockable_app(&text, install_dir).is_ok() {
                found.push(text);
            }
        }
    }
    found
}

/// Ids of the rules this preset created, or `None` when it is off. Rule ids are never reused, so
/// an id stops counting as soon as its rule is deleted by hand, expires, or is removed by panic.
fn created_rules(db: &Database, preset: &Preset) -> Result<Option<Vec<i64>>, String> {
    let saved = db.get_meta(&meta_key(preset)).map_err(|e| e.to_string())?;
    Ok(saved.and_then(|v| serde_json::from_str::<Option<Vec<i64>>>(&v).ok()).flatten())
}

fn save_created_rules(db: &Database, preset: &Preset, ids: Option<&[i64]>, now: i64) -> Result<(), String> {
    let value = serde_json::to_string(&ids).map_err(|e| e.to_string())?;
    db.set_meta(&meta_key(preset), &value, now).map_err(|e| e.to_string())
}

fn meta_key(preset: &Preset) -> String {
    format!("{FW_PRESET_META_PREFIX}{}", preset.id)
}

fn program_status(path: &str, rules: &[FwRuleRow], created: &[i64]) -> ProgramStatus {
    let mut status = ProgramStatus::Open;
    for rule in rules {
        if rule.direction != "out" || !rule.exe_path.eq_ignore_ascii_case(path) {
            continue;
        }
        let ours = created.contains(&rule.id);
        match (rule.action.as_str(), rule.enabled) {
            // Windows lets a block rule win over an allow rule.
            ("block", true) if ours => return ProgramStatus::Blocked,
            ("block", true) => return ProgramStatus::OwnRule,
            ("block", false) if !ours => status = ProgramStatus::Conflict,
            ("allow", true) => status = ProgramStatus::Conflict,
            _ => {}
        }
    }
    status
}

pub fn view(db: &Database, preset: &Preset, programs: &[String]) -> Result<PresetView, String> {
    let rules = db.read_fw_rules().map_err(|e| e.to_string())?;
    let created = created_rules(db, preset)?;
    let ids = created.as_deref().unwrap_or_default();
    let programs: Vec<ProgramView> = programs
        .iter()
        .map(|path| ProgramView { path: path.clone(), status: program_status(path, &rules, ids) })
        .collect();
    let all_blocked = !programs.is_empty()
        && programs.iter().all(|p| matches!(p.status, ProgramStatus::Blocked | ProgramStatus::OwnRule));
    let state = if created.is_some() && all_blocked {
        PresetState::On
    } else if rules.iter().any(|r| ids.contains(&r.id)) {
        PresetState::Partial
    } else {
        PresetState::Off
    };
    Ok(PresetView { id: preset.id, state, programs })
}

/// Blocks the programs that are still open and returns their paths. Programs with a rule made by
/// the user are left alone. If one rule fails, everything added by this call is removed again.
pub fn turn_on(
    db: &mut Database,
    fw: &FirewallManager,
    preset: &Preset,
    programs: &[String],
    now: i64,
) -> Result<Vec<String>, String> {
    let rules = db.read_fw_rules().map_err(|e| e.to_string())?;
    let before = created_rules(db, preset)?;
    let mut ids = before.clone().unwrap_or_default();
    ids.retain(|id| rules.iter().any(|r| r.id == *id));

    let mut added: Vec<FwRuleRow> = Vec::new();
    let mut open = programs.to_vec();
    open.retain(|path| program_status(path, &rules, &ids) == ProgramStatus::Open);
    let result = open
        .iter()
        .try_for_each(|path| add_rule(db, fw, preset, path, now, &mut ids, &mut added))
        .and_then(|()| save_created_rules(db, preset, Some(&ids), now));

    if let Err(error) = result {
        for row in &added {
            match remove_rule(db, fw, row, now) {
                Ok(()) => ids.retain(|id| *id != row.id),
                Err(err) => tracing::error!(error = %err, rule = %row.win_rule_name, "Failed to undo a preset rule"),
            }
        }
        let left = (before.is_some() || !ids.is_empty()).then_some(ids.as_slice());
        save_created_rules(db, preset, left, now)?;
        return Err(error);
    }
    Ok(added.into_iter().map(|row| row.exe_path).collect())
}

fn add_rule(
    db: &mut Database,
    fw: &FirewallManager,
    preset: &Preset,
    path: &str,
    now: i64,
    ids: &mut Vec<i64>,
    added: &mut Vec<FwRuleRow>,
) -> Result<(), String> {
    let app = match db.find_app_by_exe_path(path).map_err(|e| e.to_string())? {
        Some(app) => app,
        None => {
            let name = Path::new(path).file_name().map_or(path.into(), |n| n.to_string_lossy());
            db.ensure_app_for_exe(path, &name, now).map_err(|e| e.to_string())?
        }
    };
    let expires_at = testing_rule_ttl_secs().map(|ttl| now + ttl);
    let (row, _) = db
        .upsert_fw_rule(app.id, "out", "block", i32::MAX, now, expires_at, "user", "ui")
        .map_err(|e| e.to_string())?;
    let spec = FwRuleSpec::from_row(&row);
    if !ids.contains(&row.id) {
        ids.push(row.id);
    }
    added.push(row);
    // Saved before Windows is changed, so a crash cannot leave a rule nobody owns.
    save_created_rules(db, preset, Some(ids), now)?;
    fw.backend.apply(&spec).map_err(|e| e.0)
}

/// Removes the rules this preset created, and only those. Returns the paths of their programs.
pub fn turn_off(
    db: &mut Database,
    fw: &FirewallManager,
    preset: &Preset,
    now: i64,
) -> Result<Vec<String>, String> {
    let mut ids = created_rules(db, preset)?.unwrap_or_default();
    let mut rules = db.read_fw_rules().map_err(|e| e.to_string())?;
    rules.retain(|r| ids.contains(&r.id));
    for row in &rules {
        if let Err(error) = remove_rule(db, fw, row, now) {
            save_created_rules(db, preset, Some(&ids), now)?;
            return Err(error);
        }
        ids.retain(|id| *id != row.id);
    }
    save_created_rules(db, preset, None, now)?;
    Ok(rules.into_iter().map(|row| row.exe_path).collect())
}

fn remove_rule(db: &mut Database, fw: &FirewallManager, row: &FwRuleRow, now: i64) -> Result<(), String> {
    fw.backend.remove(&row.win_rule_name).map_err(|e| e.0)?;
    db.delete_fw_rule(row.id, now, "delete", "ui").map_err(|e| e.to_string())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use nettle_core::firewall::{FakeFirewallBackend, FirewallBackend};
    use std::sync::atomic::Ordering;
    use std::sync::Arc;

    const NOW: i64 = 1_800_000_000;
    const A: &str = r"C:\Windows\System32\mshta.exe";
    const B: &str = r"C:\Windows\System32\certutil.exe";
    const C: &str = r"C:\Windows\System32\expand.exe";

    struct Pc {
        db: Database,
        fw: FirewallManager,
        backend: Arc<FakeFirewallBackend>,
        programs: Vec<String>,
    }

    impl Pc {
        fn new() -> Self {
            let backend = Arc::new(FakeFirewallBackend::new_healthy());
            Self {
                db: Database::open_in_memory().unwrap(),
                fw: FirewallManager::new(backend.clone(), None),
                backend,
                programs: [A, B, C].map(String::from).to_vec(),
            }
        }

        fn on(&mut self) -> Result<Vec<String>, String> {
            turn_on(&mut self.db, &self.fw, &PRESETS[0], &self.programs, NOW)
        }

        fn off(&mut self) -> Result<usize, String> {
            turn_off(&mut self.db, &self.fw, &PRESETS[0], NOW).map(|removed| removed.len())
        }

        fn state(&self) -> PresetState {
            self.view().state
        }

        fn view(&self) -> PresetView {
            view(&self.db, &PRESETS[0], &self.programs).unwrap()
        }

        fn status(&self, path: &str) -> ProgramStatus {
            self.view().programs.iter().find(|p| p.path == path).unwrap().status
        }

        /// A rule made by the user on the normal Firewall page.
        fn user_rule(&mut self, path: &str, action: &str) -> FwRuleRow {
            let app = self.db.ensure_app_for_exe(path, "tool", NOW).unwrap();
            let (row, _) =
                self.db.upsert_fw_rule(app.id, "out", action, i32::MAX, NOW, None, "user", "ui").unwrap();
            self.backend.apply(&FwRuleSpec::from_row(&row)).unwrap();
            row
        }

        fn rule_for(&self, path: &str) -> Option<FwRuleRow> {
            self.db.read_fw_rules().unwrap().into_iter().find(|r| r.exe_path.eq_ignore_ascii_case(path))
        }

        fn delete_by_hand(&mut self, path: &str) {
            let row = self.rule_for(path).unwrap();
            self.backend.remove(&row.win_rule_name).unwrap();
            self.db.delete_fw_rule(row.id, NOW, "delete", "ui").unwrap();
        }

        /// Paths blocked or allowed in Windows; checks that Nettle's own list agrees.
        fn windows_rules(&self) -> Vec<(String, String)> {
            let mut windows: Vec<_> = self.backend.list_nettle_rules().unwrap().into_iter()
                .map(|r| (r.app_path, r.action)).collect();
            let mut saved: Vec<_> = self.db.read_fw_rules().unwrap().into_iter()
                .filter(|r| r.enabled).map(|r| (r.exe_path, r.action)).collect();
            windows.sort();
            saved.sort();
            assert_eq!(windows, saved);
            windows
        }
    }

    #[test]
    fn switches_on_and_off() {
        let mut pc = Pc::new();
        assert_eq!(pc.state(), PresetState::Off);
        assert_eq!(pc.on().unwrap(), [A, B, C]);
        assert_eq!(pc.state(), PresetState::On);
        assert_eq!(pc.windows_rules().len(), 3);
        let row = pc.rule_for(A).unwrap();
        assert_eq!((row.direction.as_str(), row.action.as_str(), row.expires_at), ("out", "block", None));

        assert!(pc.on().unwrap().is_empty(), "nothing left to add");
        assert_eq!(pc.off().unwrap(), 3);
        assert_eq!(pc.state(), PresetState::Off);
        assert!(pc.windows_rules().is_empty());
        assert_eq!(pc.off().unwrap(), 0);
    }

    #[test]
    fn rule_made_by_the_user_survives() {
        let mut pc = Pc::new();
        // The capture may have saved the same program with other letter case.
        let own = pc.user_rule(&A.to_uppercase(), "block");
        assert_eq!(pc.state(), PresetState::Off);
        assert_eq!(pc.on().unwrap(), [B, C]);
        assert_eq!((pc.state(), pc.status(A)), (PresetState::On, ProgramStatus::OwnRule));
        assert_eq!(pc.off().unwrap(), 2);
        assert_eq!(pc.state(), PresetState::Off);
        assert_eq!(pc.rule_for(A).unwrap().id, own.id);
        assert_eq!(pc.windows_rules().len(), 1);
    }

    #[test]
    fn temporary_rule_of_the_user_keeps_its_end_time() {
        let mut pc = Pc::new();
        let app = pc.db.ensure_app_for_exe(A, "tool", NOW).unwrap();
        pc.db.upsert_fw_rule(app.id, "out", "block", i32::MAX, NOW, Some(NOW + 60), "alert", "ui").unwrap();
        pc.on().unwrap();
        let row = pc.rule_for(A).unwrap();
        assert_eq!((row.expires_at, row.source.as_str()), (Some(NOW + 60), "alert"));
    }

    #[test]
    fn allow_rule_is_a_conflict_and_stays() {
        let mut pc = Pc::new();
        let allow = pc.user_rule(B, "allow");
        assert_eq!(pc.status(B), ProgramStatus::Conflict);
        assert_eq!(pc.on().unwrap(), [A, C]);
        assert_eq!((pc.state(), pc.status(B)), (PresetState::Partial, ProgramStatus::Conflict));
        let row = pc.rule_for(B).unwrap();
        assert_eq!((row.id, row.action.as_str(), row.enabled), (allow.id, "allow", true));
        pc.off().unwrap();
        assert_eq!(pc.windows_rules(), [(B.to_string(), "allow".to_string())]);
    }

    #[test]
    fn block_rule_the_user_switched_off_is_not_switched_on() {
        let mut pc = Pc::new();
        let own = pc.user_rule(A, "block");
        pc.db.set_fw_rule_enabled(own.id, false, NOW, "ui").unwrap();
        pc.backend.remove(&own.win_rule_name).unwrap();
        assert_eq!(pc.on().unwrap(), [B, C]);
        assert_eq!((pc.state(), pc.status(A)), (PresetState::Partial, ProgramStatus::Conflict));
        pc.off().unwrap();
        assert!(!pc.rule_for(A).unwrap().enabled);
    }

    #[test]
    fn failure_halfway_removes_what_was_added() {
        let mut pc = Pc::new();
        let own = pc.user_rule(A, "block");
        pc.backend.applies_left.store(1, Ordering::SeqCst);
        assert_eq!(pc.on().unwrap_err(), "access denied");
        assert_eq!(pc.state(), PresetState::Off);
        let left = pc.db.read_fw_rules().unwrap();
        assert_eq!(left.iter().map(|r| r.id).collect::<Vec<_>>(), [own.id]);
        assert_eq!(pc.windows_rules().len(), 1);

        pc.backend.applies_left.store(usize::MAX, Ordering::SeqCst);
        pc.on().unwrap();
        assert_eq!(pc.state(), PresetState::On);
    }

    #[test]
    fn failure_while_adding_the_missing_rules_keeps_the_older_ones() {
        let mut pc = Pc::new();
        pc.on().unwrap();
        pc.delete_by_hand(B);
        pc.delete_by_hand(C);
        pc.backend.applies_left.store(1, Ordering::SeqCst);
        pc.on().unwrap_err();
        assert_eq!(pc.state(), PresetState::Partial);
        assert_eq!(pc.windows_rules(), [(A.to_string(), "block".to_string())]);
        assert_eq!(pc.off().unwrap(), 1);
    }

    #[test]
    fn rule_that_cannot_be_undone_still_belongs_to_the_preset() {
        let mut pc = Pc::new();
        pc.backend.applies_left.store(1, Ordering::SeqCst);
        pc.backend.removes_left.store(0, Ordering::SeqCst);
        pc.on().unwrap_err();
        assert_eq!(pc.state(), PresetState::Partial);
        pc.backend.removes_left.store(usize::MAX, Ordering::SeqCst);
        pc.off().unwrap();
        assert!(pc.db.read_fw_rules().unwrap().is_empty());
        assert_eq!(pc.state(), PresetState::Off);
    }

    #[test]
    fn failure_while_switching_off_can_be_repeated() {
        let mut pc = Pc::new();
        pc.on().unwrap();
        pc.backend.removes_left.store(1, Ordering::SeqCst);
        pc.off().unwrap_err();
        assert_eq!(pc.state(), PresetState::Partial);
        assert_eq!(pc.windows_rules().len(), 2);
        pc.backend.removes_left.store(usize::MAX, Ordering::SeqCst);
        assert_eq!(pc.off().unwrap(), 2);
        assert_eq!(pc.state(), PresetState::Off);
    }

    #[test]
    fn rule_deleted_by_hand_can_be_added_again_or_replaced_by_the_user() {
        let mut pc = Pc::new();
        pc.on().unwrap();
        pc.delete_by_hand(B);
        assert_eq!((pc.state(), pc.status(B)), (PresetState::Partial, ProgramStatus::Open));
        assert_eq!(pc.on().unwrap(), [B]);
        assert_eq!(pc.state(), PresetState::On);

        pc.delete_by_hand(B);
        let own = pc.user_rule(B, "block");
        assert_eq!((pc.state(), pc.status(B)), (PresetState::On, ProgramStatus::OwnRule));
        assert_eq!(pc.off().unwrap(), 2);
        assert_eq!(pc.db.read_fw_rules().unwrap()[0].id, own.id);
        assert_eq!(pc.windows_rules().len(), 1);
    }

    #[test]
    fn rule_switched_off_by_hand_makes_the_preset_partial() {
        let mut pc = Pc::new();
        pc.on().unwrap();
        let row = pc.rule_for(C).unwrap();
        pc.db.set_fw_rule_enabled(row.id, false, NOW, "ui").unwrap();
        pc.backend.remove(&row.win_rule_name).unwrap();
        assert_eq!((pc.state(), pc.status(C)), (PresetState::Partial, ProgramStatus::Open));
        assert_eq!(pc.on().unwrap(), [C]);
        assert_eq!(pc.state(), PresetState::On);
        assert_eq!(pc.off().unwrap(), 3);
    }

    #[test]
    fn panic_switches_the_preset_off() {
        let mut pc = Pc::new();
        pc.on().unwrap();
        pc.fw.panic_all(Some(&mut pc.db), NOW, "ui").unwrap();
        assert_eq!(pc.state(), PresetState::Off);
        for path in [A, B, C] {
            pc.user_rule(path, "block");
        }
        assert_eq!(pc.state(), PresetState::Off, "these rules belong to the user");
        assert_eq!(pc.off().unwrap(), 0);
        assert_eq!(pc.windows_rules().len(), 3);
        pc.fw.panic_all(Some(&mut pc.db), NOW, "ui").unwrap();
        assert_eq!(pc.on().unwrap().len(), 3);
        assert_eq!(pc.state(), PresetState::On);
    }

    #[test]
    fn finds_only_programs_that_exist() {
        let windows = std::env::temp_dir().join(format!("nettle_presets_{}", std::process::id()));
        for (folder, name) in [("", "hh.exe"), ("System32", "mshta.exe"), ("SysWOW64", "mshta.exe"), ("System32", "cmd.exe")] {
            std::fs::create_dir_all(windows.join(folder)).unwrap();
            std::fs::write(windows.join(folder).join(name), "").unwrap();
        }
        let expected: Vec<String> = [r"System32\mshta.exe", r"SysWOW64\mshta.exe", "hh.exe"]
            .iter()
            .map(|p| windows.join(p).to_string_lossy().into_owned())
            .collect();
        assert_eq!(programs_in(&PRESETS[0], &windows, None), expected);
        assert!(programs_in(&PRESETS[1], &windows, None).is_empty());
        assert!(programs_in(&PRESETS[0], &windows, Some(&windows)).is_empty(), "protected folder");
        std::fs::remove_dir_all(&windows).unwrap();
    }

    #[test]
    fn every_listed_program_is_blockable_and_in_one_preset_only() {
        let mut seen = std::collections::HashSet::new();
        for name in PRESETS.iter().flat_map(|p| p.programs) {
            assert!(seen.insert(name), "{name} is listed twice");
            assert!(validate_blockable_app(&format!(r"C:\Windows\System32\{name}"), None).is_ok());
            assert!(!name.contains("powershell") && *name != "svchost.exe");
        }
    }
}
