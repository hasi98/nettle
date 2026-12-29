// SPDX-License-Identifier: GPL-3.0-or-later

//! Windows Firewall COM backend (dedicated STA/MTA thread), safety guards, reconciliation, and panic.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread::ThreadId;

use serde::{Deserialize, Serialize};
use windows::core::{BSTR, Interface, PWSTR, VARIANT};
use windows::Win32::Foundation::{
    CloseHandle, ERROR_INSUFFICIENT_BUFFER, NO_ERROR, VARIANT_FALSE, VARIANT_TRUE,
};
use windows::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, SetTcpEntry, MIB_TCPROW_LH, MIB_TCPROW_OWNER_PID,
    MIB_TCPTABLE_OWNER_PID, MIB_TCP_STATE_DELETE_TCB, MIB_TCP_STATE_LISTEN,
    TCP_TABLE_OWNER_PID_ALL,
};
use windows::Win32::NetworkManagement::WindowsFirewall::{
    INetFwPolicy2, INetFwProducts, INetFwRule, INetFwRules, NetFwPolicy2, NetFwProducts, NetFwRule,
    NET_FW_ACTION_ALLOW, NET_FW_ACTION_BLOCK, NET_FW_IP_PROTOCOL_ANY, NET_FW_IP_PROTOCOL_UDP,
    NET_FW_MODIFY_STATE_GP_OVERRIDE, NET_FW_MODIFY_STATE_INBOUND_BLOCKED,
    NET_FW_PROFILE2_ALL, NET_FW_PROFILE2_DOMAIN, NET_FW_PROFILE2_PRIVATE, NET_FW_PROFILE2_PUBLIC,
    NET_FW_RULE_DIR_IN, NET_FW_RULE_DIR_OUT,
};
use windows::Win32::Networking::WinSock::AF_INET;
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED,
};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::Ole::IEnumVARIANT;
use windows::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
};

use crate::storage::{Database, FwRuleRow};

pub const NETTLE_RULE_GROUP: &str = "Nettle";
/// Start of the names of blocks by automatic rules. They are in the group above, so removing all
/// blocks removes them, but `auto_rules.rs` of the service looks after them, not the database.
pub const AUTO_RULE_PREFIX: &str = "Nettle automatic: ";
/// Name and group of the rule that lets paired computers in. It is not part of the group above,
/// so removing all blocks over a remote connection does not cut that connection.
pub const REMOTE_ACCESS_RULE: &str = "Nettle remote control";

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum BlockRefusal {
    ProtectedProcess { reason: String },
    SvchostUnsupported { reason: String },
    UnknownPath { reason: String },
    StoreAppUnsupported { reason: String },
}

impl BlockRefusal {
    pub fn code(&self) -> &'static str {
        match self {
            Self::ProtectedProcess { .. } => "protected_process",
            Self::SvchostUnsupported { .. } => "svchost_unsupported",
            Self::UnknownPath { .. } => "unknown_path",
            Self::StoreAppUnsupported { .. } => "unsupported_uwp",
        }
    }

    pub fn message(&self) -> &str {
        match self {
            Self::ProtectedProcess { reason }
            | Self::SvchostUnsupported { reason }
            | Self::UnknownPath { reason }
            | Self::StoreAppUnsupported { reason } => reason,
        }
    }
}

impl fmt::Display for BlockRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

/// Single authoritative check for whether an executable path can have firewall rules applied.
pub fn validate_blockable_app(exe_path: &str, install_dir: Option<&Path>) -> Result<(), BlockRefusal> {
    let trimmed = exe_path.trim();
    if trimmed.is_empty() || trimmed.starts_with("unknown:") {
        return Err(BlockRefusal::UnknownPath {
            reason: "Cannot create a firewall rule for an app with an unknown executable path."
                .to_string(),
        });
    }

    let lower = trimmed.to_ascii_lowercase();
    if lower.contains("\\windowsapps\\") || lower.contains("/windowsapps/") {
        return Err(BlockRefusal::StoreAppUnsupported {
            reason: "Microsoft Store (UWP) apps are not supported in this layer.".to_string(),
        });
    }

    if let Some(dir) = install_dir {
        let dir_str = dir.to_string_lossy().to_ascii_lowercase();
        let dir_norm = dir_str.trim_end_matches(['\\', '/']);
        if !dir_norm.is_empty() && lower.starts_with(dir_norm) {
            return Err(BlockRefusal::ProtectedProcess {
                reason: "Nettle's own install directory is protected and cannot be blocked."
                    .to_string(),
            });
        }
    }

    let file_name = Path::new(trimmed)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(trimmed)
        .to_ascii_lowercase();

    if file_name == "svchost.exe" {
        return Err(BlockRefusal::SvchostUnsupported {
            reason: "svchost.exe is shared by multiple Windows services; per-service control is a later layer."
                .to_string(),
        });
    }

    const PROTECTED_NAMES: &[&str] = &[
        "nettle-service.exe",
        "nettle-ui.exe",
        "ui.exe",
        "nettle-spike.exe",
        "system",
        "ntoskrnl.exe",
        "lsass.exe",
        "services.exe",
        "wininit.exe",
        "csrss.exe",
        "dnscache",
        "dhcp",
    ];

    if PROTECTED_NAMES.contains(&file_name.as_str()) {
        return Err(BlockRefusal::ProtectedProcess {
            reason: format!("{file_name} is a protected system/Nettle process and cannot be blocked."),
        });
    }

    Ok(())
}

pub fn current_install_dir() -> Option<PathBuf> {
    std::env::current_exe().ok().and_then(|p| p.parent().map(|d| d.to_path_buf()))
}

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
pub struct WinFwRule {
    pub name: String,
    pub app_path: String,
    pub direction: String,
    pub action: String,
    pub enabled: bool,
    pub profiles: i32,
    pub group: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WinFwStatus {
    pub domain_enabled: bool,
    pub private_enabled: bool,
    pub public_enabled: bool,
    pub current_profiles: i32,
    pub gp_override: bool,
    pub inbound_blocked_all: bool,
    pub third_party_firewalls: Vec<String>,
}

impl WinFwStatus {
    pub fn active_profile_enabled(&self) -> bool {
        let mut any_checked = false;
        if (self.current_profiles & NET_FW_PROFILE2_DOMAIN.0) != 0 {
            any_checked = true;
            if !self.domain_enabled {
                return false;
            }
        }
        if (self.current_profiles & NET_FW_PROFILE2_PRIVATE.0) != 0 {
            any_checked = true;
            if !self.private_enabled {
                return false;
            }
        }
        if (self.current_profiles & NET_FW_PROFILE2_PUBLIC.0) != 0 {
            any_checked = true;
            if !self.public_enabled {
                return false;
            }
        }
        if any_checked {
            true
        } else {
            self.domain_enabled || self.private_enabled || self.public_enabled
        }
    }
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
    fn list_nettle_rules(&self) -> Result<Vec<WinFwRule>, FwError>;
    fn exists(&self, win_rule_name: &str) -> Result<bool, FwError>;
    fn status(&self) -> Result<WinFwStatus, FwError>;
    fn panic_remove_all(&self) -> Result<usize, FwError>;
    /// Lets other computers on the local network reach this program. `None` ends that.
    fn set_remote_access(&self, exe_path: Option<&str>) -> Result<(), FwError>;
}

enum ComCmd {
    Apply(FwRuleSpec, mpsc::Sender<Result<(), FwError>>),
    Remove(String, mpsc::Sender<Result<(), FwError>>),
    List(mpsc::Sender<Result<Vec<WinFwRule>, FwError>>),
    Exists(String, mpsc::Sender<Result<bool, FwError>>),
    Status(mpsc::Sender<Result<WinFwStatus, FwError>>),
    Panic(mpsc::Sender<Result<usize, FwError>>),
    RemoteAccess(Option<String>, mpsc::Sender<Result<(), FwError>>),
    GetThreadId(mpsc::Sender<ThreadId>),
}

/// Real Windows Firewall COM backend executing all COM calls on ONE dedicated thread.
pub struct WindowsFirewallBackend {
    tx: mpsc::SyncSender<ComCmd>,
    group: String,
}

impl WindowsFirewallBackend {
    pub fn new() -> Result<Self, FwError> {
        Self::with_group(NETTLE_RULE_GROUP)
    }

    pub fn with_group(group: &str) -> Result<Self, FwError> {
        let (tx, rx) = mpsc::sync_channel::<ComCmd>(64);
        let group_owned = group.to_string();
        let (init_tx, init_rx) = mpsc::channel::<Result<(), FwError>>();

        std::thread::Builder::new()
            .name("nettle-fw-com".to_string())
            .spawn(move || unsafe {
                let hr = CoInitializeEx(None, COINIT_MULTITHREADED);
                if hr.is_err() {
                    let _ = init_tx.send(Err(FwError(format!("CoInitializeEx failed: {hr:?}"))));
                    return;
                }
                let _ = init_tx.send(Ok(()));

                while let Ok(cmd) = rx.recv() {
                    match cmd {
                        ComCmd::Apply(spec, reply) => {
                            let _ = reply.send(com_apply_rule(&spec));
                        }
                        ComCmd::Remove(name, reply) => {
                            let _ = reply.send(com_remove_rule(&name));
                        }
                        ComCmd::List(reply) => {
                            let _ = reply.send(com_list_group_rules(&group_owned));
                        }
                        ComCmd::Exists(name, reply) => {
                            let _ = reply.send(com_rule_exists(&name));
                        }
                        ComCmd::Status(reply) => {
                            let _ = reply.send(com_fw_status());
                        }
                        ComCmd::Panic(reply) => {
                            let _ = reply.send(com_panic_remove_group(&group_owned));
                        }
                        ComCmd::RemoteAccess(exe_path, reply) => {
                            let _ = reply.send(com_set_remote_access(exe_path.as_deref()));
                        }
                        ComCmd::GetThreadId(reply) => {
                            let _ = reply.send(std::thread::current().id());
                        }
                    }
                }

                CoUninitialize();
            })
            .map_err(|e| FwError(format!("Failed to spawn firewall COM thread: {e}")))?;

        init_rx
            .recv()
            .map_err(|e| FwError(format!("COM thread init channel closed: {e}")))??;

        Ok(Self {
            tx,
            group: group.to_string(),
        })
    }

    pub fn com_thread_id(&self) -> Result<ThreadId, FwError> {
        let (rtx, rrx) = mpsc::channel();
        self.tx
            .send(ComCmd::GetThreadId(rtx))
            .map_err(|e| FwError(e.to_string()))?;
        rrx.recv().map_err(|e| FwError(e.to_string()))
    }

    pub fn group(&self) -> &str {
        &self.group
    }
}

impl FirewallBackend for WindowsFirewallBackend {
    fn apply(&self, rule: &FwRuleSpec) -> Result<(), FwError> {
        let (rtx, rrx) = mpsc::channel();
        self.tx
            .send(ComCmd::Apply(rule.clone(), rtx))
            .map_err(|e| FwError(e.to_string()))?;
        rrx.recv().map_err(|e| FwError(e.to_string()))?
    }

    fn remove(&self, win_rule_name: &str) -> Result<(), FwError> {
        let (rtx, rrx) = mpsc::channel();
        self.tx
            .send(ComCmd::Remove(win_rule_name.to_string(), rtx))
            .map_err(|e| FwError(e.to_string()))?;
        rrx.recv().map_err(|e| FwError(e.to_string()))?
    }

    fn list_nettle_rules(&self) -> Result<Vec<WinFwRule>, FwError> {
        let (rtx, rrx) = mpsc::channel();
        self.tx
            .send(ComCmd::List(rtx))
            .map_err(|e| FwError(e.to_string()))?;
        rrx.recv().map_err(|e| FwError(e.to_string()))?
    }

    fn exists(&self, win_rule_name: &str) -> Result<bool, FwError> {
        let (rtx, rrx) = mpsc::channel();
        self.tx
            .send(ComCmd::Exists(win_rule_name.to_string(), rtx))
            .map_err(|e| FwError(e.to_string()))?;
        rrx.recv().map_err(|e| FwError(e.to_string()))?
    }

    fn status(&self) -> Result<WinFwStatus, FwError> {
        let (rtx, rrx) = mpsc::channel();
        self.tx
            .send(ComCmd::Status(rtx))
            .map_err(|e| FwError(e.to_string()))?;
        rrx.recv().map_err(|e| FwError(e.to_string()))?
    }

    fn panic_remove_all(&self) -> Result<usize, FwError> {
        let (rtx, rrx) = mpsc::channel();
        self.tx
            .send(ComCmd::Panic(rtx))
            .map_err(|e| FwError(e.to_string()))?;
        rrx.recv().map_err(|e| FwError(e.to_string()))?
    }

    fn set_remote_access(&self, exe_path: Option<&str>) -> Result<(), FwError> {
        let (rtx, rrx) = mpsc::channel();
        self.tx
            .send(ComCmd::RemoteAccess(exe_path.map(str::to_string), rtx))
            .map_err(|e| FwError(e.to_string()))?;
        rrx.recv().map_err(|e| FwError(e.to_string()))?
    }
}

unsafe fn com_policy2() -> Result<INetFwPolicy2, FwError> {
    CoCreateInstance(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER)
        .map_err(|e| FwError(format!("CoCreateInstance(NetFwPolicy2) failed: {e}")))
}

unsafe fn com_apply_rule(spec: &FwRuleSpec) -> Result<(), FwError> {
    let policy = com_policy2()?;
    let rules: INetFwRules = policy
        .Rules()
        .map_err(|e| FwError(format!("INetFwPolicy2::Rules failed: {e}")))?;

    // Remove existing rule with same unique name if present, then add cleanly.
    let name_bstr = BSTR::from(spec.win_rule_name.as_str());
    if rules.Item(&name_bstr).is_ok() {
        let _ = rules.Remove(&name_bstr);
    }

    let rule: INetFwRule = CoCreateInstance(&NetFwRule, None, CLSCTX_INPROC_SERVER)
        .map_err(|e| FwError(format!("CoCreateInstance(NetFwRule) failed: {e}")))?;

    rule.SetName(&name_bstr)
        .map_err(|e| FwError(format!("SetName failed: {e}")))?;
    rule.SetDescription(&BSTR::from(format!(
        "Nettle firewall rule for {} ({})",
        spec.app_name, spec.exe_path
    )))
    .map_err(|e| FwError(format!("SetDescription failed: {e}")))?;
    rule.SetApplicationName(&BSTR::from(spec.exe_path.as_str()))
        .map_err(|e| FwError(format!("SetApplicationName failed: {e}")))?;
    rule.SetProtocol(NET_FW_IP_PROTOCOL_ANY.0)
        .map_err(|e| FwError(format!("SetProtocol failed: {e}")))?;
    rule.SetDirection(if spec.direction == "in" {
        NET_FW_RULE_DIR_IN
    } else {
        NET_FW_RULE_DIR_OUT
    })
    .map_err(|e| FwError(format!("SetDirection failed: {e}")))?;
    rule.SetAction(if spec.action == "allow" {
        NET_FW_ACTION_ALLOW
    } else {
        NET_FW_ACTION_BLOCK
    })
    .map_err(|e| FwError(format!("SetAction failed: {e}")))?;
    rule.SetGrouping(&BSTR::from(spec.group.as_str()))
        .map_err(|e| FwError(format!("SetGrouping failed: {e}")))?;
    rule.SetProfiles(if spec.profiles == 0 {
        NET_FW_PROFILE2_ALL.0
    } else {
        spec.profiles
    })
    .map_err(|e| FwError(format!("SetProfiles failed: {e}")))?;
    rule.SetEnabled(if spec.enabled {
        VARIANT_TRUE
    } else {
        VARIANT_FALSE
    })
    .map_err(|e| FwError(format!("SetEnabled failed: {e}")))?;

    rules
        .Add(&rule)
        .map_err(|e| FwError(format!("INetFwRules::Add failed: {e}")))?;
    Ok(())
}

unsafe fn com_remove_rule(win_rule_name: &str) -> Result<(), FwError> {
    let policy = com_policy2()?;
    let rules = policy
        .Rules()
        .map_err(|e| FwError(format!("INetFwPolicy2::Rules failed: {e}")))?;
    let name_bstr = BSTR::from(win_rule_name);
    if rules.Item(&name_bstr).is_ok() {
        rules
            .Remove(&name_bstr)
            .map_err(|e| FwError(format!("INetFwRules::Remove failed: {e}")))?;
    }
    Ok(())
}

unsafe fn com_set_remote_access(exe_path: Option<&str>) -> Result<(), FwError> {
    com_remove_rule(REMOTE_ACCESS_RULE)?;
    let Some(exe_path) = exe_path else { return Ok(()) };
    let fail = |e: windows::core::Error| FwError(format!("Windows Firewall refused the remote control rule: {e}"));
    let rule = com_remote_access_rule(exe_path).map_err(fail)?;
    com_policy2()?.Rules().and_then(|rules| rules.Add(&rule)).map_err(fail)
}

/// Not for public networks, where strangers share the subnet.
unsafe fn com_remote_access_rule(exe_path: &str) -> windows::core::Result<INetFwRule> {
    let rule: INetFwRule = CoCreateInstance(&NetFwRule, None, CLSCTX_INPROC_SERVER)?;
    rule.SetName(&BSTR::from(REMOTE_ACCESS_RULE))?;
    rule.SetDescription(&BSTR::from("Lets computers you paired reach Nettle on your own network."))?;
    rule.SetApplicationName(&BSTR::from(exe_path))?;
    rule.SetProtocol(NET_FW_IP_PROTOCOL_UDP.0)?;
    rule.SetRemoteAddresses(&BSTR::from("LocalSubnet"))?;
    rule.SetDirection(NET_FW_RULE_DIR_IN)?;
    rule.SetAction(NET_FW_ACTION_ALLOW)?;
    rule.SetGrouping(&BSTR::from(REMOTE_ACCESS_RULE))?;
    rule.SetProfiles(NET_FW_PROFILE2_DOMAIN.0 | NET_FW_PROFILE2_PRIVATE.0)?;
    rule.SetEnabled(VARIANT_TRUE)?;
    Ok(rule)
}

unsafe fn com_rule_exists(win_rule_name: &str) -> Result<bool, FwError> {
    let policy = com_policy2()?;
    let rules = policy
        .Rules()
        .map_err(|e| FwError(format!("INetFwPolicy2::Rules failed: {e}")))?;
    Ok(rules.Item(&BSTR::from(win_rule_name)).is_ok())
}

unsafe fn com_list_group_rules(group: &str) -> Result<Vec<WinFwRule>, FwError> {
    let policy = com_policy2()?;
    let rules = policy
        .Rules()
        .map_err(|e| FwError(format!("INetFwPolicy2::Rules failed: {e}")))?;
    let enum_unk = rules
        ._NewEnum()
        .map_err(|e| FwError(format!("INetFwRules::_NewEnum failed: {e}")))?;
    let enum_var: IEnumVARIANT = enum_unk
        .cast()
        .map_err(|e| FwError(format!("cast to IEnumVARIANT failed: {e}")))?;

    let mut out = Vec::new();
    let mut batch = [VARIANT::new()];
    loop {
        let mut fetched = 0u32;
        let hr = enum_var.Next(&mut batch, &mut fetched);
        if hr.is_err() || fetched == 0 {
            break;
        }
        let var = &batch[0];
        if let Ok(disp) = windows::Win32::System::Com::IDispatch::try_from(var) {
            if let Ok(rule) = disp.cast::<INetFwRule>() {
                let grp = rule.Grouping().map(|b| b.to_string()).unwrap_or_default();
                if grp == group {
                    let name = rule.Name().map(|b| b.to_string()).unwrap_or_default();
                    let app_path = rule
                        .ApplicationName()
                        .map(|b| b.to_string())
                        .unwrap_or_default();
                    let dir = match rule.Direction() {
                        Ok(d) if d == NET_FW_RULE_DIR_IN => "in".to_string(),
                        _ => "out".to_string(),
                    };
                    let act = match rule.Action() {
                        Ok(a) if a == NET_FW_ACTION_ALLOW => "allow".to_string(),
                        _ => "block".to_string(),
                    };
                    let enabled = rule
                        .Enabled()
                        .map(|v| v == VARIANT_TRUE)
                        .unwrap_or(false);
                    let profiles = rule.Profiles().unwrap_or(NET_FW_PROFILE2_ALL.0);
                    out.push(WinFwRule {
                        name,
                        app_path,
                        direction: dir,
                        action: act,
                        enabled,
                        profiles,
                        group: grp,
                    });
                }
            }
        }
        batch[0] = VARIANT::new();
    }
    Ok(out)
}

unsafe fn com_panic_remove_group(group: &str) -> Result<usize, FwError> {
    let policy = com_policy2()?;
    let rules = policy
        .Rules()
        .map_err(|e| FwError(format!("INetFwPolicy2::Rules failed: {e}")))?;
    let mut removed = 0usize;
    // INetFwRules::Remove(name) removes one matching rule per call; looping ensures duplicates are cleared too.
    loop {
        let current = com_list_group_rules(group)?;
        if current.is_empty() {
            break;
        }
        let mut removed_this_pass = 0usize;
        for r in current {
            if rules.Remove(&BSTR::from(r.name.as_str())).is_ok() {
                removed += 1;
                removed_this_pass += 1;
            }
        }
        if removed_this_pass == 0 {
            break;
        }
    }
    Ok(removed)
}

unsafe fn com_fw_status() -> Result<WinFwStatus, FwError> {
    let policy = com_policy2()?;
    let domain_enabled = policy
        .get_FirewallEnabled(NET_FW_PROFILE2_DOMAIN)
        .map(|v| v == VARIANT_TRUE)
        .unwrap_or(false);
    let private_enabled = policy
        .get_FirewallEnabled(NET_FW_PROFILE2_PRIVATE)
        .map(|v| v == VARIANT_TRUE)
        .unwrap_or(false);
    let public_enabled = policy
        .get_FirewallEnabled(NET_FW_PROFILE2_PUBLIC)
        .map(|v| v == VARIANT_TRUE)
        .unwrap_or(false);
    let current_profiles = policy.CurrentProfileTypes().unwrap_or(0);
    let mod_state = policy.LocalPolicyModifyState().ok();
    let gp_override = mod_state == Some(NET_FW_MODIFY_STATE_GP_OVERRIDE);
    let inbound_blocked_all = mod_state == Some(NET_FW_MODIFY_STATE_INBOUND_BLOCKED);

    let mut third_party_firewalls = Vec::new();
    if let Ok(products) = CoCreateInstance::<_, INetFwProducts>(&NetFwProducts, None, CLSCTX_INPROC_SERVER) {
        let count = products.Count().unwrap_or(0);
        for i in 0..count {
            if let Ok(prod) = products.Item(i) {
                if let Ok(name) = prod.DisplayName() {
                    let s = name.to_string();
                    if !s.is_empty() {
                        third_party_firewalls.push(s);
                    }
                }
            }
        }
    }

    Ok(WinFwStatus {
        domain_enabled,
        private_enabled,
        public_enabled,
        current_profiles,
        gp_override,
        inbound_blocked_all,
        third_party_firewalls,
    })
}

/// In-memory fake backend for unit tests.
#[derive(Default)]
pub struct FakeFirewallBackend {
    /// How many more `apply` and `remove` calls succeed.
    pub applies_left: AtomicUsize,
    pub removes_left: AtomicUsize,
    pub rules: Mutex<HashMap<String, WinFwRule>>,
    pub status_override: Mutex<WinFwStatus>,
    pub fail_next_apply: Mutex<Option<String>>,
}

impl FakeFirewallBackend {
    pub fn new_healthy() -> Self {
        Self {
            applies_left: AtomicUsize::new(usize::MAX),
            removes_left: AtomicUsize::new(usize::MAX),
            rules: Mutex::new(HashMap::new()),
            status_override: Mutex::new(WinFwStatus {
                domain_enabled: true,
                private_enabled: true,
                public_enabled: true,
                current_profiles: NET_FW_PROFILE2_PRIVATE.0,
                gp_override: false,
                inbound_blocked_all: false,
                third_party_firewalls: Vec::new(),
            }),
            fail_next_apply: Mutex::new(None),
        }
    }
}

fn take_one(left: &AtomicUsize) -> Result<(), FwError> {
    left.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
        .map(|_| ())
        .map_err(|_| FwError("access denied".to_string()))
}

impl FirewallBackend for FakeFirewallBackend {
    fn apply(&self, rule: &FwRuleSpec) -> Result<(), FwError> {
        take_one(&self.applies_left)?;
        if let Some(err) = self.fail_next_apply.lock().unwrap().take() {
            return Err(FwError(err));
        }
        self.rules.lock().unwrap().insert(
            rule.win_rule_name.clone(),
            WinFwRule {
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

    fn remove(&self, win_rule_name: &str) -> Result<(), FwError> {
        take_one(&self.removes_left)?;
        self.rules.lock().unwrap().remove(win_rule_name);
        Ok(())
    }

    fn list_nettle_rules(&self) -> Result<Vec<WinFwRule>, FwError> {
        Ok(self
            .rules
            .lock()
            .unwrap()
            .values()
            .filter(|r| r.group == NETTLE_RULE_GROUP)
            .cloned()
            .collect())
    }

    fn exists(&self, win_rule_name: &str) -> Result<bool, FwError> {
        Ok(self.rules.lock().unwrap().contains_key(win_rule_name))
    }

    fn status(&self) -> Result<WinFwStatus, FwError> {
        Ok(self.status_override.lock().unwrap().clone())
    }

    fn panic_remove_all(&self) -> Result<usize, FwError> {
        let mut map = self.rules.lock().unwrap();
        let to_remove: Vec<String> = map
            .iter()
            .filter(|(_, r)| r.group == NETTLE_RULE_GROUP)
            .map(|(k, _)| k.clone())
            .collect();
        let n = to_remove.len();
        for k in to_remove {
            map.remove(&k);
        }
        Ok(n)
    }

    fn set_remote_access(&self, exe_path: Option<&str>) -> Result<(), FwError> {
        self.remove(REMOTE_ACCESS_RULE)?;
        match exe_path {
            None => Ok(()),
            Some(exe_path) => self.apply(&FwRuleSpec {
                win_rule_name: REMOTE_ACCESS_RULE.into(),
                exe_path: exe_path.into(),
                app_name: "Nettle".into(),
                direction: "in".into(),
                action: "allow".into(),
                profiles: NET_FW_PROFILE2_DOMAIN.0 | NET_FW_PROFILE2_PRIVATE.0,
                enabled: true,
                group: REMOTE_ACCESS_RULE.into(),
            }),
        }
    }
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
    pub install_dir: Option<PathBuf>,
    pub last_report: Mutex<ReconcileReport>,
    logged_drift: Mutex<HashSet<String>>,
}

impl FirewallManager {
    pub fn new(backend: Arc<dyn FirewallBackend>, install_dir: Option<PathBuf>) -> Self {
        Self {
            backend,
            install_dir,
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
                            tracing::error!(error = %err, rule = %rule.win_rule_name, "Failed to remove expired Windows rule");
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

        // 2. Reconcile DB intent vs Windows "Nettle" group rules.
        let win_rules = match self.backend.list_nettle_rules() {
            Ok(list) => list,
            Err(err) => {
                tracing::error!(error = %err, "Failed to list Windows Firewall rules for reconciliation");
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

        let win_by_name: HashMap<String, WinFwRule> =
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
                            "{} ({}) recreated missing Windows rule '{}'",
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
                            "{} ({}) removed disabled rule '{}' from Windows Firewall",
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
            if !db_names.contains(&name) && !name.starts_with(AUTO_RULE_PREFIX) {
                if self.logged_drift.lock().unwrap().insert(name.clone()) {
                    let detail = format!(
                        "{} ({}) drift detected: Windows rule '{}' not in DB",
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
        let removed = self.backend.panic_remove_all();
        // What stays in the database is made again, so a failure must be known.
        let forgotten = db.map_or(Ok(0), |d| d.delete_all_fw_rules_on_panic(now_utc, actor));
        let removed = removed?;
        forgotten.map_err(|e| FwError(format!("The rules were removed but not forgotten: {e}")))?;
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

fn normalize_exe_path(path: &str) -> String {
    path.trim().trim_start_matches(r"\\?\").to_ascii_lowercase()
}

fn find_pids_for_exe(exe_path: &str) -> Result<HashSet<u32>, FwError> {
    let target = normalize_exe_path(exe_path);
    if target.is_empty() {
        return Ok(HashSet::new());
    }

    let mut pids = HashSet::new();
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
            .map_err(|e| FwError(format!("CreateToolhelp32Snapshot failed: {e}")))?;

        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };

        if Process32FirstW(snapshot, &mut entry).is_ok() {
            loop {
                let pid = entry.th32ProcessID;
                if pid > 4 {
                    if let Ok(proc_handle) =
                        OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
                    {
                        let mut buf = [0u16; 1024];
                        let mut len = buf.len() as u32;
                        if QueryFullProcessImageNameW(
                            proc_handle,
                            PROCESS_NAME_WIN32,
                            PWSTR(buf.as_mut_ptr()),
                            &mut len,
                        )
                        .is_ok()
                        {
                            let path = String::from_utf16_lossy(&buf[..len as usize]);
                            if normalize_exe_path(&path) == target {
                                pids.insert(pid);
                            }
                        }
                        let _ = CloseHandle(proc_handle);
                    }
                }
                if Process32NextW(snapshot, &mut entry).is_err() {
                    break;
                }
            }
        }

        let _ = CloseHandle(snapshot);
    }

    Ok(pids)
}

/// Closes active IPv4 TCP connections owned by running processes matching `exe_path`
/// via `GetExtendedTcpTable` + `SetTcpEntry(MIB_TCP_STATE_DELETE_TCB)`.
///
/// Note: Windows `SetTcpEntry` only supports IPv4 TCP and requires Administrator / LocalSystem
/// privileges; UDP/QUIC sockets and IPv6 TCP flows are not terminated by this API.
pub fn close_connections_for_exe(exe_path: &str) -> Result<CloseConnectionsReport, FwError> {
    let pids = find_pids_for_exe(exe_path)?;
    if pids.is_empty() {
        return Ok(CloseConnectionsReport::default());
    }

    let report = close_connections_where(|pid, _| pids.contains(&pid))?;
    Ok(CloseConnectionsReport { matched_pids: pids.len(), ..report })
}

/// The same for the connections of all other programs to some addresses.
pub fn close_connections_to(
    is_blocked: impl Fn(Ipv4Addr) -> bool,
    except: &[String],
) -> Result<CloseConnectionsReport, FwError> {
    let mut keep = HashSet::new();
    for path in except {
        keep.extend(find_pids_for_exe(path)?);
    }
    close_connections_where(|pid, remote| is_blocked(remote) && !keep.contains(&pid))
}

fn close_connections_where(
    matches: impl Fn(u32, Ipv4Addr) -> bool,
) -> Result<CloseConnectionsReport, FwError> {
    let mut report = CloseConnectionsReport::default();
    unsafe {
        let mut size: u32 = 0;
        let first_err = GetExtendedTcpTable(
            None,
            &mut size,
            false,
            AF_INET.0 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if first_err != ERROR_INSUFFICIENT_BUFFER.0 && first_err != NO_ERROR.0 {
            return Err(FwError(format!(
                "GetExtendedTcpTable size query failed: win32={first_err}"
            )));
        }
        if size == 0 {
            return Ok(report);
        }

        let mut buf = vec![0u8; size as usize];
        let err = GetExtendedTcpTable(
            Some(buf.as_mut_ptr().cast()),
            &mut size,
            false,
            AF_INET.0 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if err != NO_ERROR.0 {
            return Err(FwError(format!(
                "GetExtendedTcpTable failed: win32={err}"
            )));
        }

        let table = &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
        let rows_ptr = table.table.as_ptr();
        let rows: &[MIB_TCPROW_OWNER_PID] =
            std::slice::from_raw_parts(rows_ptr, table.dwNumEntries as usize);

        for row in rows {
            // The address is in network order.
            if !matches(row.dwOwningPid, Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes())) {
                continue;
            }
            if row.dwState == MIB_TCP_STATE_LISTEN.0 as u32
                || row.dwState == MIB_TCP_STATE_DELETE_TCB.0 as u32
            {
                continue;
            }

            report.attempted += 1;
            let mut tcp_row = MIB_TCPROW_LH::default();
            tcp_row.Anonymous.dwState = MIB_TCP_STATE_DELETE_TCB.0 as u32;
            tcp_row.dwLocalAddr = row.dwLocalAddr;
            tcp_row.dwLocalPort = row.dwLocalPort;
            tcp_row.dwRemoteAddr = row.dwRemoteAddr;
            tcp_row.dwRemotePort = row.dwRemotePort;

            let rc = SetTcpEntry(&tcp_row);
            if rc == NO_ERROR.0 {
                report.closed += 1;
            } else {
                report.failed += 1;
            }
        }
    }

    Ok(report)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RelatedAppExe {
    pub app_id: Option<i64>,
    pub name: String,
    pub exe_path: String,
    pub reason: String,
}

fn app_install_root(exe_path: &str) -> Option<String> {
    let norm = normalize_exe_path(exe_path);
    let path = Path::new(&norm);
    let parent = path.parent()?;
    let parent_str = parent.to_string_lossy().replace('/', "\\");
    let parts: Vec<&str> = parent_str.split('\\').filter(|s| !s.is_empty()).collect();
    if parts.len() < 2 {
        return None;
    }

    // Never group unrelated apps inside shared system/user drop folders.
    let last = *parts.last()?;
    if matches!(
        last,
        "windows"
            | "system32"
            | "syswow64"
            | "program files"
            | "program files (x86)"
            | "programdata"
            | "downloads"
            | "desktop"
            | "documents"
            | "temp"
            | "tmp"
            | "local"
            | "roaming"
            | "programs"
    ) {
        return None;
    }

    // For standard install roots (e.g. C:\Program Files (x86)\Steam\bin\...\x.exe),
    // return the top-level app directory (`c:\program files (x86)\steam`).
    let root_len = if parts.len() >= 3 && matches!(parts[1], "program files" | "program files (x86)")
    {
        3
    } else if parts.len() >= 6
        && parts[1] == "users"
        && parts[3] == "appdata"
        && parts[4] == "local"
        && parts[5] == "programs"
        && parts.len() >= 7
    {
        7
    } else if parts.len() >= 5
        && parts[1] == "users"
        && parts[3] == "appdata"
        && matches!(parts[4], "local" | "roaming")
    {
        6
    } else {
        parts.len()
    };

    Some(parts[..root_len.min(parts.len())].join("\\"))
}

/// Discovers related helper/child executables for `exe_path` using:
/// 1. Live descendant processes via ToolHelp (`th32ParentProcessID`), and
/// 2. Known apps in `known_apps` sharing the same dedicated app install folder.
pub fn find_related_exes(
    exe_path: &str,
    known_apps: &[(i64, String, String)],
    install_dir: Option<&Path>,
) -> Vec<RelatedAppExe> {
    let target_norm = normalize_exe_path(exe_path);
    if target_norm.is_empty() {
        return Vec::new();
    }

    let mut known_by_norm: HashMap<String, (i64, String, String)> = HashMap::new();
    for (id, name, path) in known_apps {
        known_by_norm.insert(normalize_exe_path(path), (*id, name.clone(), path.clone()));
    }

    let mut found: HashMap<String, RelatedAppExe> = HashMap::new();

    // 1. Live child / descendant processes
    unsafe {
        if let Ok(snapshot) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) {
            let mut procs: Vec<(u32, u32, Option<String>)> = Vec::new();
            let mut entry = PROCESSENTRY32W {
                dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
                ..Default::default()
            };
            if Process32FirstW(snapshot, &mut entry).is_ok() {
                loop {
                    let pid = entry.th32ProcessID;
                    let ppid = entry.th32ParentProcessID;
                    let mut p_exe = None;
                    if pid > 4 {
                        if let Ok(h) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) {
                            let mut buf = [0u16; 1024];
                            let mut len = buf.len() as u32;
                            if QueryFullProcessImageNameW(
                                h,
                                PROCESS_NAME_WIN32,
                                PWSTR(buf.as_mut_ptr()),
                                &mut len,
                            )
                            .is_ok()
                            {
                                p_exe = Some(String::from_utf16_lossy(&buf[..len as usize]));
                            }
                            let _ = CloseHandle(h);
                        }
                    }
                    procs.push((pid, ppid, p_exe));
                    if Process32NextW(snapshot, &mut entry).is_err() {
                        break;
                    }
                }
            }
            let _ = CloseHandle(snapshot);

            let mut frontier: HashSet<u32> = procs
                .iter()
                .filter_map(|(pid, _, p)| {
                    p.as_ref()
                        .filter(|s| normalize_exe_path(s) == target_norm)
                        .map(|_| *pid)
                })
                .collect();
            let mut visited_pids = frontier.clone();

            for _ in 0..4 {
                let mut next = HashSet::new();
                for (pid, ppid, p_exe) in &procs {
                    if frontier.contains(ppid) && visited_pids.insert(*pid) {
                        next.insert(*pid);
                        if let Some(raw_exe) = p_exe {
                            let norm = normalize_exe_path(raw_exe);
                            if norm != target_norm
                                && validate_blockable_app(raw_exe, install_dir).is_ok()
                            {
                                let (app_id, name, canon_path) =
                                    if let Some((id, kname, kpath)) = known_by_norm.get(&norm) {
                                        (Some(*id), kname.clone(), kpath.clone())
                                    } else {
                                        let fname = Path::new(raw_exe)
                                            .file_name()
                                            .map(|n| n.to_string_lossy().to_string())
                                            .unwrap_or_else(|| raw_exe.clone());
                                        (None, fname, raw_exe.clone())
                                    };
                                found.entry(norm).or_insert(RelatedAppExe {
                                    app_id,
                                    name,
                                    exe_path: canon_path,
                                    reason: "child_process".to_string(),
                                });
                            }
                        }
                    }
                }
                if next.is_empty() {
                    break;
                }
                frontier = next;
            }
        }
    }

    // 2. Known apps sharing the same dedicated install directory (e.g. Steam\bin\...\steamwebhelper.exe)
    if let Some(root) = app_install_root(exe_path) {
        let prefix = format!("{root}\\");
        for (norm, (id, name, path)) in &known_by_norm {
            if norm == &target_norm {
                continue;
            }
            if norm.starts_with(&prefix) && validate_blockable_app(path, install_dir).is_ok() {
                found.entry(norm.clone()).or_insert_with(|| RelatedAppExe {
                    app_id: Some(*id),
                    name: name.clone(),
                    exe_path: path.clone(),
                    reason: "same_folder".to_string(),
                });
            }
        }
    }

    let mut out: Vec<RelatedAppExe> = found.into_values().collect();
    out.sort_by(|a, b| {
        let rank = |r: &str| if r == "child_process" { 0 } else { 1 };
        rank(&a.reason)
            .cmp(&rank(&b.reason))
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::{AppBatchEntry, FlushBatch};

    #[test]
    fn protected_processes_and_unsupported_types_are_refused() {
        let install_dir = Path::new(r"C:\Program Files\Nettle");

        assert_eq!(
            validate_blockable_app(r"C:\Program Files\Nettle\nettle-service.exe", Some(install_dir))
                .unwrap_err()
                .code(),
            "protected_process"
        );
        assert_eq!(
            validate_blockable_app(r"C:\Program Files\Nettle\helper.exe", Some(install_dir))
                .unwrap_err()
                .code(),
            "protected_process"
        );
        assert_eq!(
            validate_blockable_app(r"C:\Windows\System32\svchost.exe", Some(install_dir))
                .unwrap_err()
                .code(),
            "svchost_unsupported"
        );
        assert_eq!(
            validate_blockable_app("System", Some(install_dir))
                .unwrap_err()
                .code(),
            "protected_process"
        );
        assert_eq!(
            validate_blockable_app(r"C:\Windows\System32\lsass.exe", Some(install_dir))
                .unwrap_err()
                .code(),
            "protected_process"
        );
        assert_eq!(
            validate_blockable_app("unknown:pid-999", Some(install_dir))
                .unwrap_err()
                .code(),
            "unknown_path"
        );
        assert_eq!(
            validate_blockable_app(
                r"C:\Program Files\WindowsApps\Microsoft.Foo_1.0\foo.exe",
                Some(install_dir)
            )
            .unwrap_err()
            .code(),
            "unsupported_uwp"
        );
        assert!(
            validate_blockable_app(r"C:\Program Files\Mozilla Firefox\firefox.exe", Some(install_dir))
                .is_ok()
        );
    }

    #[test]
    fn engine_create_reconcile_drift_expire_and_panic() {
        let mut db = Database::open_in_memory().unwrap();
        let now = 1_800_000_000i64;
        let mut b = FlushBatch::default();
        b.apps.insert(
            r"C:\Tools\curl.exe".to_string(),
            AppBatchEntry {
                name: "curl.exe".to_string(),
                sha256: None,
                first_seen: now,
                last_seen: now,
            },
        );
        db.flush_batch(&b, 500).unwrap();
        let app_id: i64 = db
            .connection()
            .query_row("SELECT id FROM apps WHERE exe_path = 'C:\\Tools\\curl.exe'", [], |r| r.get(0))
            .unwrap();

        let fake = Arc::new(FakeFirewallBackend::new_healthy());
        // Add a foreign rule outside "Nettle" group -> must never be touched.
        fake.rules.lock().unwrap().insert(
            "ForeignRule".to_string(),
            WinFwRule {
                name: "ForeignRule".to_string(),
                app_path: r"C:\Other\app.exe".to_string(),
                direction: "out".to_string(),
                action: "block".to_string(),
                enabled: true,
                profiles: NET_FW_PROFILE2_ALL.0,
                group: "OtherGroup".to_string(),
            },
        );

        let mgr = FirewallManager::new(fake.clone(), None);
        let (rule, _) = db
            .upsert_fw_rule(app_id, "out", "block", NET_FW_PROFILE2_ALL.0, now, Some(now + 60), "user", "ui")
            .unwrap();

        // Missing in fake -> reconcile recreates it.
        let rep = mgr.reconcile_and_expire(&mut db, now);
        assert_eq!(rep.recreated, 1);
        assert!(fake.exists(&rule.win_rule_name).unwrap());

        // Add an extra rule inside "Nettle" group not in DB -> reported as drift, NOT deleted.
        // A block of an automatic rule is neither.
        fake.rules.lock().unwrap().insert(
            format!("{AUTO_RULE_PREFIX}game.exe out"),
            WinFwRule {
                name: format!("{AUTO_RULE_PREFIX}game.exe out"),
                app_path: r"C:\Games\game.exe".to_string(),
                direction: "out".to_string(),
                action: "block".to_string(),
                enabled: true,
                profiles: NET_FW_PROFILE2_ALL.0,
                group: NETTLE_RULE_GROUP.to_string(),
            },
        );
        fake.rules.lock().unwrap().insert(
            "Nettle: manual drift".to_string(),
            WinFwRule {
                name: "Nettle: manual drift".to_string(),
                app_path: r"C:\Tools\other.exe".to_string(),
                direction: "out".to_string(),
                action: "block".to_string(),
                enabled: true,
                profiles: NET_FW_PROFILE2_ALL.0,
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
        assert_eq!(removed, 2); // "Nettle: manual drift" and the automatic block
        assert!(fake.exists("ForeignRule").unwrap());
    }

    #[test]
    fn windows_com_backend_runs_all_calls_on_single_dedicated_thread() {
        let backend = WindowsFirewallBackend::with_group("NettleTest").unwrap();
        let tid1 = backend.com_thread_id().unwrap();
        let tid2 = std::thread::spawn(move || {
            let tid_from_other = backend.com_thread_id().unwrap();
            let _ = backend.status();
            tid_from_other
        })
        .join()
        .unwrap();
        assert_eq!(tid1, tid2);
        assert_ne!(tid1, std::thread::current().id());
    }

    /// Builds the rule without adding it, so the firewall of this computer is not changed.
    #[test]
    fn remote_control_is_only_opened_for_one_program_on_trusted_local_networks() {
        std::thread::spawn(|| unsafe {
            CoInitializeEx(None, COINIT_MULTITHREADED).ok().unwrap();
            let rule = com_remote_access_rule(r"C:\Program Files\Nettle\Nettle.exe").unwrap();
            assert_eq!(rule.ApplicationName().unwrap(), r"C:\Program Files\Nettle\Nettle.exe");
            assert_eq!(rule.Protocol().unwrap(), 17);
            assert_eq!(rule.RemoteAddresses().unwrap(), "LocalSubnet");
            assert_eq!(rule.Direction().unwrap(), NET_FW_RULE_DIR_IN);
            assert_eq!(rule.Profiles().unwrap() & NET_FW_PROFILE2_PUBLIC.0, 0);
            assert_ne!(rule.Grouping().unwrap(), NETTLE_RULE_GROUP);
        })
        .join()
        .unwrap();
    }

    #[test]
    #[ignore = "Requires Administrator privileges and modifies real Windows Firewall"]
    fn real_windows_firewall_integration_create_and_remove() {
        let backend = WindowsFirewallBackend::with_group("NettleTest").unwrap();
        let spec = FwRuleSpec {
            win_rule_name: "Nettle: IntegrationTest out block #999999".to_string(),
            exe_path: r"C:\Windows\notepad.exe".to_string(),
            app_name: "notepad.exe".to_string(),
            direction: "out".to_string(),
            action: "block".to_string(),
            profiles: NET_FW_PROFILE2_ALL.0,
            enabled: true,
            group: "NettleTest".to_string(),
        };
        backend.apply(&spec).unwrap();
        assert!(backend.exists(&spec.win_rule_name).unwrap());
        backend.remove(&spec.win_rule_name).unwrap();
        assert!(!backend.exists(&spec.win_rule_name).unwrap());
    }

    #[test]
    fn close_connections_for_exe_finds_and_attempts_live_tcp_connection() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || listener.accept().unwrap());

        let client = std::net::TcpStream::connect(addr).unwrap();
        let (_accepted, _) = server.join().unwrap();

        let exe = std::env::current_exe().unwrap();
        let report = close_connections_for_exe(&exe.to_string_lossy()).unwrap();

        assert!(report.matched_pids >= 1);
        assert!(report.attempted >= 2);
        // SetTcpEntry requires Administrator/LocalSystem: when elevated, connections close;
        // when non-elevated, attempts are counted in `failed` without panicking.
        assert_eq!(report.closed + report.failed, report.attempted);
        drop(client);
    }

    #[test]
    fn find_related_exes_matches_same_app_folder_and_skips_shared_dirs() {
        let known = vec![
            (
                1,
                "SampleApp".to_string(),
                r"C:\Program Files (x86)\NettleSampleApp\sample.exe".to_string(),
            ),
            (
                2,
                "SampleApp WebHelper".to_string(),
                r"C:\Program Files (x86)\NettleSampleApp\bin\cef\cef.win7x64\helper.exe".to_string(),
            ),
            (
                3,
                "Google Chrome".to_string(),
                r"C:\Program Files\Google\Chrome\Application\chrome.exe".to_string(),
            ),
            (
                4,
                "Random Tool".to_string(),
                r"C:\Users\admin\Downloads\tool.exe".to_string(),
            ),
            (
                5,
                "Other Download".to_string(),
                r"C:\Users\admin\Downloads\other.exe".to_string(),
            ),
        ];

        let related_sample =
            find_related_exes(r"C:\Program Files (x86)\NettleSampleApp\sample.exe", &known, None);
        assert_eq!(related_sample.len(), 1);
        assert_eq!(related_sample[0].app_id, Some(2));
        assert_eq!(related_sample[0].reason, "same_folder");

        // Shared Downloads folder must never group unrelated tools together.
        let related_dl =
            find_related_exes(r"C:\Users\admin\Downloads\tool.exe", &known, None);
        assert!(related_dl.is_empty());
    }
}
