// SPDX-License-Identifier: GPL-3.0-or-later

//! Read-only check of the Windows Firewall settings against the public DISA STIG "Microsoft
//! Windows Defender Firewall with Advanced Security", Version 2 Release 2.
//!
//! Which stored value Windows uses, and its defaults: [MS-FASP] 2.2.38 and 2.2.43, [MS-GPFAS] 2.2.3.

use serde::Serialize;

const POLICY: &str = r"SOFTWARE\Policies\Microsoft\WindowsFirewall";
const LOCAL: &str = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy";
/// Policy key of old Windows versions. It counts for private and public networks when neither has its own key.
const OLD_POLICY_FOLDER: &str = "StandardProfile";

const NOT_IN_DOMAIN: &str = "This PC has not joined a company domain.";
const SET_BY_POLICY: &str =
    "Group Policy sets this. It can only be changed there, a command on this PC has no effect.";

pub trait FirewallSettings {
    /// A DWORD below HKEY_LOCAL_MACHINE, `None` if it is not there.
    fn dword(&self, key: &str, name: &str) -> Result<Option<u32>, String>;
    fn has_key(&self, key: &str) -> Result<bool, String>;
    /// `None` if Windows does not tell.
    fn domain_joined(&self) -> Option<bool>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Pass,
    Fail,
    NotApplicable,
    /// A person has to check this.
    Manual,
    Unknown,
}

#[derive(Debug, Serialize)]
pub struct Fix {
    pub command: String,
    pub effect: &'static str,
}

#[derive(Debug, Serialize)]
pub struct PolicyItem {
    pub id: &'static str,
    pub profile: &'static str,
    pub title: &'static str,
    pub status: Status,
    pub current: Option<String>,
    pub expected: &'static str,
    pub note: Option<String>,
    pub fix: Option<Fix>,
}

#[derive(Debug, Serialize)]
pub struct PolicyCheck {
    pub standard: &'static str,
    pub items: Vec<PolicyItem>,
}

struct Profile {
    name: &'static str,
    /// Name in PowerShell.
    command_name: &'static str,
    policy: &'static str,
    local: &'static str,
}

const PROFILES: [Profile; 3] = [
    Profile { name: "domain", command_name: "Domain", policy: "DomainProfile", local: "DomainProfile" },
    Profile { name: "private", command_name: "Private", policy: "PrivateProfile", local: "StandardProfile" },
    Profile { name: "public", command_name: "Public", policy: "PublicProfile", local: "PublicProfile" },
];

struct Setting {
    /// For the domain, private and public profile.
    ids: [&'static str; 3],
    title: &'static str,
    value: &'static str,
    logging: bool,
    default: u32,
    pass: fn(u32) -> bool,
    show: fn(u32) -> String,
    expected: &'static str,
    argument: &'static str,
    effect: &'static str,
}

const SETTINGS: [Setting; 6] = [
    Setting {
        ids: ["WNFWA-000001", "WNFWA-000002", "WNFWA-000003"],
        title: "Windows Firewall is on",
        value: "EnableFirewall",
        logging: false,
        default: 1,
        pass: |v| v == 1,
        show: on_off,
        expected: "On",
        argument: "-Enabled True",
        effect: "Switches Windows Firewall on for this network type.",
    },
    Setting {
        ids: ["WNFWA-000004", "WNFWA-000012", "WNFWA-000020"],
        title: "Incoming connections are blocked unless a rule allows them",
        value: "DefaultInboundAction",
        logging: false,
        default: 1,
        pass: |v| v == 1,
        show: action,
        expected: "Block",
        argument: "-DefaultInboundAction Block",
        effect: "Blocks incoming connections that no rule allows. Programs that other computers connect to need an allow rule.",
    },
    Setting {
        ids: ["WNFWA-000005", "WNFWA-000013", "WNFWA-000021"],
        title: "Outgoing connections are allowed unless a rule blocks them",
        value: "DefaultOutboundAction",
        logging: false,
        default: 0,
        pass: |v| v == 0,
        show: action,
        expected: "Allow",
        argument: "-DefaultOutboundAction Allow",
        effect: "Allows outgoing connections that no rule blocks. Do not run it if you block all outgoing connections on purpose.",
    },
    Setting {
        ids: ["WNFWA-000009", "WNFWA-000017", "WNFWA-000027"],
        title: "The firewall log can grow to at least 16,384 KB",
        value: "LogFileSize",
        logging: true,
        default: 4096,
        pass: |v| v >= 16_384,
        show: kilobytes,
        expected: "16,384 KB or more",
        argument: "-LogMaxSizeKilobytes 16384",
        effect: "Lets the firewall log file use up to 16 MB of disk space, so it goes back further.",
    },
    Setting {
        ids: ["WNFWA-000010", "WNFWA-000018", "WNFWA-000028"],
        title: "Blocked connections are written to the firewall log",
        value: "LogDroppedPackets",
        logging: true,
        default: 0,
        pass: |v| v == 1,
        show: on_off,
        expected: "On",
        argument: "-LogBlocked True",
        effect: "Writes every blocked connection to the firewall log file on this PC.",
    },
    Setting {
        ids: ["WNFWA-000011", "WNFWA-000019", "WNFWA-000029"],
        title: "Allowed connections are written to the firewall log",
        value: "LogSuccessfulConnections",
        logging: true,
        default: 0,
        pass: |v| v == 1,
        show: on_off,
        expected: "On",
        argument: "-LogAllowed True",
        effect: "Writes every allowed connection to the firewall log file. That file then shows which addresses this PC connects to.",
    },
];

fn on_off(value: u32) -> String {
    match value {
        0 => "Off".into(),
        1 => "On".into(),
        other => other.to_string(),
    }
}

fn action(value: u32) -> String {
    match value {
        0 => "Allow".into(),
        1 => "Block".into(),
        other => other.to_string(),
    }
}

fn kilobytes(value: u32) -> String {
    let digits = value.to_string();
    let mut text = String::new();
    for (i, digit) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            text.push(',');
        }
        text.push(digit);
    }
    text + " KB"
}

impl Setting {
    /// Windows logs when either Group Policy or this PC switches logging on.
    fn any_on(&self) -> bool {
        self.logging && self.value != "LogFileSize"
    }
}

struct Effective {
    value: u32,
    text: String,
    /// A change on this PC has no effect because Group Policy wins.
    fixed_by_policy: bool,
}

/// The value Windows uses, or the reason why it is not known.
fn effective(pc: &dyn FirewallSettings, profile: &Profile, setting: &Setting) -> Result<Effective, String> {
    let sub = if setting.logging { r"\Logging" } else { "" };
    let read = |folder: String| {
        pc.dword(&format!("{folder}{sub}"), setting.value)
            .map_err(|e| format!("Nettle could not read this setting: {e}"))
    };

    let folder = policy_folder(pc, profile)?;
    // The old key has no default actions; Windows ignores them there.
    let policy = if folder == OLD_POLICY_FOLDER && setting.value.starts_with("Default") {
        None
    } else {
        read(format!(r"{POLICY}\{folder}"))?
    };
    let local = read(format!(r"{LOCAL}\{}", profile.local))?;

    let (value, stored) = match (policy, local) {
        (Some(0), Some(value)) if setting.any_on() => (value, true),
        (Some(value), _) | (None, Some(value)) => (value, true),
        (None, None) => (setting.default, false),
    };

    // Microsoft does not document how device management values are merged, so do not guess.
    for folder in [profile.local, profile.policy] {
        let managed = read(format!(r"{LOCAL}\Mdm\{folder}"))?;
        if managed.is_some_and(|m| m != value) && !(setting.any_on() && value == 1) {
            return Err("A device management tool such as Intune also sets this. Nettle cannot tell which value Windows uses.".into());
        }
    }

    let text = match (stored, setting.value) {
        (true, _) => (setting.show)(value),
        // Microsoft's own pages disagree on this one: 1,024 KB or 4,096 KB.
        (false, "LogFileSize") => "At most 4,096 KB (Windows default)".into(),
        (false, _) => format!("{} (Windows default)", (setting.show)(value)),
    };
    Ok(Effective { value, text, fixed_by_policy: policy.is_some() && !setting.any_on() })
}

fn policy_folder(pc: &dyn FirewallSettings, profile: &Profile) -> Result<&'static str, String> {
    let has = |folder: &str| {
        pc.has_key(&format!(r"{POLICY}\{folder}"))
            .map_err(|e| format!("Nettle could not read Group Policy: {e}"))
    };
    let old = profile.name != "domain" && !has("PrivateProfile")? && !has("PublicProfile")?;
    Ok(if old { OLD_POLICY_FOLDER } else { profile.policy })
}

fn fix(profile: &Profile, setting: &Setting) -> Option<Fix> {
    Some(Fix {
        command: format!("Set-NetFirewallProfile -Profile {} {}", profile.command_name, setting.argument),
        effect: setting.effect,
    })
}

fn check_setting(pc: &dyn FirewallSettings, index: usize, setting: &Setting, in_domain: bool) -> PolicyItem {
    let profile = &PROFILES[index];
    let mut item = PolicyItem {
        id: setting.ids[index],
        profile: profile.name,
        title: setting.title,
        status: Status::Unknown,
        current: None,
        expected: setting.expected,
        note: None,
        fix: None,
    };
    match effective(pc, profile, setting) {
        Err(reason) => item.note = Some(reason),
        Ok(found) => {
            item.current = Some(found.text);
            // The STIG counts every setting of a network type as failed while its firewall is off.
            let firewall = &SETTINGS[0];
            let off = effective(pc, profile, firewall).ok().filter(|f| !(firewall.pass)(f.value));
            if !(setting.pass)(found.value) {
                item.status = Status::Fail;
                if found.fixed_by_policy {
                    item.note = Some(SET_BY_POLICY.into());
                } else {
                    item.fix = fix(profile, setting);
                }
            } else if let Some(off) = off {
                item.status = Status::Fail;
                item.note = Some("Windows Firewall is off for this network type, so this setting does nothing.".into());
                item.fix = if off.fixed_by_policy { None } else { fix(profile, firewall) };
            } else {
                item.status = Status::Pass;
            }
        }
    }
    if profile.name == "domain" && !in_domain {
        item.status = Status::NotApplicable;
        item.note = Some(NOT_IN_DOMAIN.into());
        item.fix = None;
    }
    item
}

/// The two settings about rules made on this PC. Windows reads them only from Group Policy.
fn check_merge(pc: &dyn FirewallSettings, in_domain: bool) -> [PolicyItem; 2] {
    [
        (
            "WNFWA-000024",
            "Firewall rules made on this PC are ignored",
            "AllowLocalPolicyMerge",
            "Set-NetFirewallProfile -Profile Public -PolicyStore localhost -AllowLocalFirewallRules False",
            "Windows then ignores all firewall rules made on this PC while it is on a public network. That includes every block made in Nettle.",
        ),
        (
            "WNFWA-000025",
            "Connection security rules made on this PC are ignored",
            "AllowLocalIPsecPolicyMerge",
            "Set-NetFirewallProfile -Profile Public -PolicyStore localhost -AllowLocalIPsecRules False",
            "Windows then ignores connection security (IPsec) rules made on this PC while it is on a public network.",
        ),
    ]
    .map(|(id, title, value, command, effect)| {
        let mut item = PolicyItem {
            id,
            profile: "public",
            title,
            status: Status::Unknown,
            current: None,
            expected: "Ignored",
            note: None,
            fix: None,
        };
        match pc.dword(&format!(r"{POLICY}\PublicProfile"), value) {
            Err(reason) => item.note = Some(format!("Nettle could not read Group Policy: {reason}")),
            Ok(Some(0)) => {
                item.status = Status::Pass;
                item.current = Some("Ignored".into());
            }
            Ok(stored) => {
                item.status = Status::Fail;
                item.current = Some(if stored.is_some() { "Used" } else { "Used (Windows default)" }.into());
                match stored {
                    Some(_) => item.note = Some(SET_BY_POLICY.into()),
                    None => item.fix = Some(Fix { command: command.into(), effect }),
                }
            }
        }
        if !in_domain {
            item.status = Status::NotApplicable;
            item.note = Some(format!("{NOT_IN_DOMAIN} This only makes sense when Group Policy brings the rules."));
            item.fix = None;
        }
        item
    })
}

pub fn check(pc: &dyn FirewallSettings) -> PolicyCheck {
    // If Windows does not tell, check everything instead of hiding items.
    let in_domain = pc.domain_joined() != Some(false);
    let mut items: Vec<PolicyItem> = (0..PROFILES.len())
        .flat_map(|index| SETTINGS.iter().map(move |setting| (index, setting)))
        .map(|(index, setting)| check_setting(pc, index, setting, in_domain))
        .collect();
    items.extend(check_merge(pc, in_domain));
    items.push(PolicyItem {
        id: "WNFWA-000100",
        profile: "domain",
        title: "Incoming exceptions on domain workstations are only for approved remote management computers",
        status: Status::Manual,
        current: None,
        expected: "Only approved computers",
        note: Some(if in_domain {
            "Nettle cannot know which computers are approved. Look at the inbound rules in \"Windows Defender Firewall with Advanced Security\". Servers can skip this.".into()
        } else {
            format!("{NOT_IN_DOMAIN} You can skip this.")
        }),
        fix: None,
    });
    PolicyCheck {
        standard: "Microsoft Windows Defender Firewall with Advanced Security STIG, Version 2 Release 2",
        items,
    }
}

/// The settings of this PC. Only ever read.
pub struct ThisPc;

impl FirewallSettings for ThisPc {
    fn dword(&self, key: &str, name: &str) -> Result<Option<u32>, String> {
        use windows::core::HSTRING;
        use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, ERROR_SUCCESS};
        use windows::Win32::System::Registry::{RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD};

        let mut value = 0u32;
        let mut size = std::mem::size_of::<u32>() as u32;
        // SAFETY: both pointers are valid for the call and `size` is the size of `value`.
        let result = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                &HSTRING::from(key),
                &HSTRING::from(name),
                RRF_RT_REG_DWORD,
                None,
                Some((&mut value as *mut u32).cast()),
                Some(&mut size),
            )
        };
        match result {
            ERROR_SUCCESS => Ok(Some(value)),
            ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => Ok(None),
            error => Err(error.to_hresult().message()),
        }
    }

    fn has_key(&self, key: &str) -> Result<bool, String> {
        use windows::core::HSTRING;
        use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, ERROR_SUCCESS};
        use windows::Win32::System::Registry::{RegCloseKey, RegOpenKeyExW, HKEY, HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE};

        let mut handle = HKEY::default();
        // SAFETY: `handle` is valid for the call and is closed only if it was opened.
        let result = unsafe {
            RegOpenKeyExW(HKEY_LOCAL_MACHINE, &HSTRING::from(key), 0, KEY_QUERY_VALUE, &mut handle)
        };
        match result {
            ERROR_SUCCESS => {
                let _ = unsafe { RegCloseKey(handle) };
                Ok(true)
            }
            ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => Ok(false),
            error => Err(error.to_hresult().message()),
        }
    }

    fn domain_joined(&self) -> Option<bool> {
        use windows::core::{PCWSTR, PWSTR};
        use windows::Win32::NetworkManagement::NetManagement::{
            NetApiBufferFree, NetGetJoinInformation, NetSetupDomainName, NetSetupUnknownStatus,
        };

        let mut name = PWSTR::null();
        let mut status = NetSetupUnknownStatus;
        // SAFETY: both pointers are valid for the call; Windows allocates `name` and it is freed below.
        let result = unsafe { NetGetJoinInformation(PCWSTR::null(), &mut name, &mut status) };
        if !name.is_null() {
            let _ = unsafe { NetApiBufferFree(Some(name.0.cast())) };
        }
        (result == 0 && status != NetSetupUnknownStatus).then_some(status == NetSetupDomainName)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[derive(Default)]
    struct FakePc {
        values: HashMap<String, u32>,
        unreadable: Option<&'static str>,
        in_domain: Option<bool>,
    }

    impl FakePc {
        fn new(in_domain: bool) -> Self {
            Self { in_domain: Some(in_domain), ..Self::default() }
        }

        fn set(mut self, store: &str, path: &str, value: u32) -> Self {
            self.values.insert(format!(r"{store}\{path}"), value);
            self
        }

        /// A new Windows installation, as on Windows 10 22H2.
        fn fresh(in_domain: bool) -> Self {
            let mut pc = Self::new(in_domain);
            for folder in ["DomainProfile", "StandardProfile", "PublicProfile"] {
                for (name, value) in [
                    ("EnableFirewall", 1),
                    ("DefaultInboundAction", 1),
                    ("DefaultOutboundAction", 0),
                    (r"Logging\LogFileSize", 4096),
                    (r"Logging\LogDroppedPackets", 0),
                    (r"Logging\LogSuccessfulConnections", 0),
                ] {
                    pc = pc.set(LOCAL, &format!(r"{folder}\{name}"), value);
                }
            }
            pc
        }
    }

    impl FirewallSettings for FakePc {
        fn dword(&self, key: &str, name: &str) -> Result<Option<u32>, String> {
            if self.unreadable == Some(name) {
                return Err("Access is denied.".into());
            }
            Ok(self.values.get(&format!(r"{key}\{name}")).copied())
        }
        fn has_key(&self, key: &str) -> Result<bool, String> {
            Ok(self.values.keys().any(|k| k.starts_with(&format!(r"{key}\"))))
        }
        fn domain_joined(&self) -> Option<bool> {
            self.in_domain
        }
    }

    fn item<'a>(check: &'a PolicyCheck, id: &str) -> &'a PolicyItem {
        check.items.iter().find(|i| i.id.ends_with(id)).unwrap()
    }

    fn found(check: &PolicyCheck, id: &str) -> (Status, String) {
        let item = item(check, id);
        (item.status, item.current.clone().unwrap_or_default())
    }

    fn count(check: &PolicyCheck, status: Status) -> usize {
        check.items.iter().filter(|i| i.status == status).count()
    }

    #[test]
    fn lists_every_item_of_the_stig_once() {
        let check = check(&FakePc::fresh(true));
        let mut ids: Vec<u32> = check.items.iter().map(|i| i.id["WNFWA-".len()..].parse().unwrap()).collect();
        ids.sort();
        assert_eq!(ids, [1, 2, 3, 4, 5, 9, 10, 11, 12, 13, 17, 18, 19, 20, 21, 24, 25, 27, 28, 29, 100]);
    }

    #[test]
    fn new_windows_installation_at_home() {
        let check = check(&FakePc::fresh(false));
        assert_eq!((count(&check, Status::Pass), count(&check, Status::Fail)), (6, 6));
        assert_eq!((count(&check, Status::NotApplicable), count(&check, Status::Manual)), (8, 1));
        assert_eq!(found(&check, "000003"), (Status::Pass, "On".into()));
        assert_eq!(found(&check, "000012"), (Status::Pass, "Block".into()));
        assert_eq!(found(&check, "000021"), (Status::Pass, "Allow".into()));
        assert_eq!(found(&check, "000017"), (Status::Fail, "4,096 KB".into()));
        assert_eq!(found(&check, "000028"), (Status::Fail, "Off".into()));
        assert_eq!(found(&check, "000001"), (Status::NotApplicable, "On".into()));
        assert_eq!(found(&check, "000024").0, Status::NotApplicable);
        assert!(check.items.iter().all(|i| i.fix.is_some() == (i.status == Status::Fail)));
        assert!(check.items.iter().all(|i| i.status == Status::Pass || i.status == Status::Fail || i.note.is_some()));
        assert_eq!(
            item(&check, "000017").fix.as_ref().unwrap().command,
            "Set-NetFirewallProfile -Profile Private -LogMaxSizeKilobytes 16384"
        );
    }

    #[test]
    fn missing_values_show_the_windows_default() {
        let check = check(&FakePc::new(true));
        assert_eq!(found(&check, "000002"), (Status::Pass, "On (Windows default)".into()));
        assert_eq!(found(&check, "000004"), (Status::Pass, "Block (Windows default)".into()));
        assert_eq!(found(&check, "000005"), (Status::Pass, "Allow (Windows default)".into()));
        assert_eq!(found(&check, "000009"), (Status::Fail, "At most 4,096 KB (Windows default)".into()));
        assert_eq!(found(&check, "000010"), (Status::Fail, "Off (Windows default)".into()));
        assert_eq!(found(&check, "000024"), (Status::Fail, "Used (Windows default)".into()));
        assert!(item(&check, "000024").fix.as_ref().unwrap().effect.contains("Nettle"));
        assert_eq!(item(&check, "000100").status, Status::Manual);
    }

    #[test]
    fn group_policy_wins_over_this_pc() {
        let pc = FakePc::fresh(true)
            .set(POLICY, r"PrivateProfile\EnableFirewall", 0)
            .set(POLICY, r"PublicProfile\Logging\LogFileSize", 16_384)
            .set(POLICY, r"PublicProfile\AllowLocalPolicyMerge", 0)
            .set(POLICY, r"PublicProfile\AllowLocalIPsecPolicyMerge", 1)
            .set(LOCAL, r"PublicProfile\AllowLocalIPsecPolicyMerge", 0);
        let check = check(&pc);
        let off = item(&check, "000002");
        assert_eq!((off.status, off.current.as_deref()), (Status::Fail, Some("Off")));
        assert!(off.fix.is_none() && off.note.as_deref() == Some(SET_BY_POLICY));
        assert_eq!(found(&check, "000027"), (Status::Pass, "16,384 KB".into()));
        assert_eq!(found(&check, "000024"), (Status::Pass, "Ignored".into()));
        // This one is never read from the PC itself.
        assert_eq!(found(&check, "000025"), (Status::Fail, "Used".into()));
        assert!(item(&check, "000025").fix.is_none());
    }

    #[test]
    fn logging_is_on_when_either_place_switches_it_on() {
        let pc = FakePc::fresh(true)
            .set(POLICY, r"PublicProfile\Logging\LogDroppedPackets", 0)
            .set(LOCAL, r"PublicProfile\Logging\LogDroppedPackets", 1)
            .set(POLICY, r"PublicProfile\Logging\LogSuccessfulConnections", 1)
            .set(POLICY, r"DomainProfile\Logging\LogDroppedPackets", 0);
        let check = check(&pc);
        assert_eq!(found(&check, "000028"), (Status::Pass, "On".into()));
        assert_eq!(found(&check, "000029"), (Status::Pass, "On".into()));
        // Here a change on this PC does help.
        assert!(item(&check, "000010").fix.is_some());
    }

    #[test]
    fn old_policy_key_counts_only_without_the_newer_ones() {
        let old = FakePc::fresh(false)
            .set(POLICY, r"StandardProfile\EnableFirewall", 0)
            .set(POLICY, r"StandardProfile\DefaultOutboundAction", 1);
        let result = check(&old);
        assert_eq!(found(&result, "000002"), (Status::Fail, "Off".into()));
        assert_eq!(found(&result, "000003"), (Status::Fail, "Off".into()));
        assert_eq!(found(&result, "000021").1, "Allow");

        let result = check(&old.set(POLICY, r"PublicProfile\EnableFirewall", 1));
        assert_eq!(found(&result, "000002"), (Status::Pass, "On".into()));
        assert_eq!(found(&result, "000003"), (Status::Pass, "On".into()));
    }

    #[test]
    fn switched_off_firewall_fails_all_its_settings() {
        let check = check(&FakePc::fresh(false).set(LOCAL, r"PublicProfile\EnableFirewall", 0));
        for id in ["000003", "000020", "000021", "000027", "000028", "000029"] {
            assert_eq!(item(&check, id).status, Status::Fail, "{id}");
        }
        let inbound = item(&check, "000020");
        assert_eq!(inbound.current.as_deref(), Some("Block"));
        assert_eq!(inbound.fix.as_ref().unwrap().command, "Set-NetFirewallProfile -Profile Public -Enabled True");
        assert_eq!(item(&check, "000012").status, Status::Pass);
    }

    #[test]
    fn unreadable_or_unclear_values_are_never_a_pass() {
        let mut pc = FakePc::fresh(false);
        pc.unreadable = Some("EnableFirewall");
        let result = check(&pc);
        assert_eq!(found(&result, "000002"), (Status::Unknown, String::new()));
        assert!(item(&result, "000002").note.as_ref().unwrap().contains("Access is denied."));

        let result = check(&FakePc::fresh(false).set(LOCAL, r"PublicProfile\DefaultInboundAction", 7));
        assert_eq!(found(&result, "000020"), (Status::Fail, "7".into()));

        let managed = FakePc::fresh(false)
            .set(LOCAL, r"Mdm\PublicProfile\EnableFirewall", 0)
            .set(LOCAL, r"Mdm\PublicProfile\DefaultInboundAction", 1);
        let result = check(&managed);
        assert_eq!(item(&result, "000003").status, Status::Unknown);
        assert_eq!(item(&result, "000020").status, Status::Pass);
    }

    #[test]
    fn unknown_domain_state_hides_nothing() {
        let mut pc = FakePc::fresh(false);
        pc.in_domain = None;
        assert_eq!(count(&check(&pc), Status::NotApplicable), 0);
    }

    #[test]
    fn sizes_are_easy_to_read() {
        assert_eq!([0, 999, 4_096, 32_767, 1_048_576].map(kilobytes), ["0 KB", "999 KB", "4,096 KB", "32,767 KB", "1,048,576 KB"]);
    }

    /// Read-only, but slow and only useful by hand: `cargo test -p nettle-service -- --ignored powershell --nocapture`.
    #[test]
    #[ignore = "compares this PC's settings with PowerShell"]
    fn matches_powershell_on_this_pc() {
        let script = "Get-NetFirewallProfile -PolicyStore ActiveStore | ForEach-Object { \
            '{0}|{1}|{2}|{3}|{4}|{5}|{6}' -f $_.Name, $_.Enabled, $_.DefaultInboundAction, \
            $_.DefaultOutboundAction, $_.LogMaxSizeKilobytes, $_.LogBlocked, $_.LogAllowed }";
        let output = std::process::Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", script])
            .output()
            .unwrap();
        let expected = String::from_utf8_lossy(&output.stdout).trim().replace("\r\n", "\n");
        let actual: Vec<String> = PROFILES
            .iter()
            .map(|profile| {
                let v = SETTINGS.map(|s| effective(&ThisPc, profile, &s).unwrap().value);
                let flag = |v: u32| if v == 1 { "True" } else { "False" };
                format!(
                    "{}|{}|{}|{}|{}|{}|{}",
                    profile.command_name, flag(v[0]), action(v[1]), action(v[2]), v[3], flag(v[4]), flag(v[5])
                )
            })
            .collect();
        println!("PowerShell:\n{expected}\nNettle:\n{}", actual.join("\n"));
        for item in check(&ThisPc).items {
            println!("{} {:<8} {:?}: {:?}", item.id, item.profile, item.status, item.current);
        }
        assert_eq!(actual.join("\n"), expected);
    }
}
