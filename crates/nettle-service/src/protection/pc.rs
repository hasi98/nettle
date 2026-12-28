// SPDX-License-Identifier: GPL-3.0-or-later
//! What the three features ask Windows, apart from the filters.
use std::ffi::c_void;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::ptr::null_mut;
use std::sync::mpsc::SyncSender;
use std::sync::{Arc, Mutex};

use nettle_core::app_id::file_description;
use nettle_core::batcher::EventBatcher;
use nettle_core::dns::DnsMap;
use nettle_core::firewall::current_install_dir;
use nettle_core::geoip::{country_ranges, CountryRanges, GeoIpReader};
use nettle_core::storage::Database;
use windows::core::{HSTRING, PCWSTR, PWSTR};
use windows::Win32::Foundation::{LocalFree, GENERIC_ALL, GENERIC_WRITE, HANDLE, HLOCAL, HWND, PSID};
use windows::Win32::NetworkManagement::IpHelper::GET_ADAPTERS_ADDRESSES_FLAGS;
use windows::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, SOCKADDR_IN, SOCKADDR_IN6, SOCKET_ADDRESS,
};
use windows::Win32::Security::Authorization::{
    ConvertSidToStringSidW, GetNamedSecurityInfoW, SE_FILE_OBJECT,
};
use windows::Win32::Security::Cryptography::{CertGetNameStringW, CERT_NAME_SIMPLE_DISPLAY_TYPE};
use windows::Win32::Security::WinTrust::*;
use windows::Win32::Security::{
    GetAce, ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, DACL_SECURITY_INFORMATION, INHERIT_ONLY_ACE,
    OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
};
use windows::Win32::Storage::FileSystem::{
    QueryDosDeviceW, DELETE, FILE_DELETE_CHILD, FILE_WRITE_DATA, WRITE_DAC, WRITE_OWNER,
};
use windows::Win32::System::SystemInformation::GetTickCount64;

use super::filters::{CountryBlocks, SYSTEM};
use super::vpn_guard::NetAdapter;
use super::{hold, wfp, Engine, Message, Pc};
use crate::computer_limit::{each_adapter, is_connected, is_vpn};
use crate::runner::now_utc_secs;

pub struct ThisPc {
    pub geo_dir: PathBuf,
    pub geoip: Arc<Mutex<GeoIpReader>>,
    pub dns_map: Arc<Mutex<DnsMap>>,
    pub db: Mutex<Database>,
    pub batcher: Arc<Mutex<EventBatcher>>,
}

impl Pc for ThisPc {
    fn open(&self, sender: SyncSender<Message>) -> Result<Box<dyn Engine>, String> {
        wfp::Wfp::open(sender).map(|e| Box::new(e) as Box<dyn Engine>)
    }

    fn adapters(&self) -> Option<Vec<NetAdapter>> {
        each_adapter(GET_ADAPTERS_ADDRESSES_FLAGS(0), |a| {
            // SAFETY: texts of Windows that end with a zero, or null, and a list that ends with null.
            let (id, name, description, dns) = unsafe {
                let mut dns = Vec::new();
                let mut next = a.FirstDnsServerAddress.cast_const();
                while let Some(server) = next.as_ref() {
                    next = server.Next;
                    dns.extend(address(&server.Address));
                }
                let id = if a.AdapterName.is_null() {
                    String::new()
                } else {
                    a.AdapterName.to_string().unwrap_or_default()
                };
                let text = |t: windows::core::PWSTR| {
                    if t.is_null() {
                        String::new()
                    } else {
                        t.to_string().unwrap_or_default()
                    }
                };
                (id, text(a.FriendlyName), text(a.Description), dns)
            };
            Some(NetAdapter {
                id,
                likely_vpn: is_vpn(a.IfType, &description.to_lowercase()),
                name,
                description,
                // SAFETY: a union of a number and its parts.
                luid: unsafe { a.Luid.Value },
                up: is_connected(a),
                dns,
            })
        })
    }

    fn country_date(&self) -> Option<i64> {
        hold(&self.geoip).status().city_db_date.map(|d| d as i64)
    }

    fn country_ranges(&self, codes: &[String]) -> Result<CountryRanges, String> {
        country_ranges(&self.geo_dir, codes)
    }

    fn country(&self, ip: IpAddr) -> Option<String> {
        hold(&self.geoip).lookup(ip).country_code
    }

    fn host(&self, ip: IpAddr) -> Option<String> {
        hold(&self.dns_map)
            .lookup(ip, now_utc_secs())
            .map(|e| e.domain.clone())
    }

    fn known_programs(&self) -> Result<Vec<(String, String)>, String> {
        // First what waits to be saved, or something could be saved in between and be missed.
        let mut apps = hold(&self.batcher).pending_apps();
        let saved = hold(&self.db)
            .read_all_app_infos()
            .map_err(|e| format!("The programs seen before could not be read: {e}"))?;
        apps.extend(saved.into_iter().map(|a| (a.exe_path, a.name)));
        Ok(apps)
    }

    fn own_programs(&self) -> Vec<String> {
        let mut own: Vec<PathBuf> = std::env::current_exe().into_iter().collect();
        if let Some(dir) = current_install_dir() {
            own.extend(
                ["nettle.exe", "nettle-ui.exe", "ui.exe", "nettle-service.exe"]
                    .map(|name| dir.join(name)),
            );
        }
        let mut own: Vec<String> = own
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect();
        own.dedup();
        own
    }

    fn normal_path(&self, app: &str) -> String {
        if app.eq_ignore_ascii_case(SYSTEM) {
            return SYSTEM.into();
        }
        let path = normal_path(app, &drives());
        // With the capital letters of the file system, as everywhere else in Nettle.
        if path.as_bytes().get(1) == Some(&b':') {
            if let Ok(real) = std::fs::canonicalize(&path) {
                let real = real.to_string_lossy();
                let real = real.strip_prefix(r"\\?\").unwrap_or(&real);
                if real.to_lowercase() == path.to_lowercase() {
                    return real.into();
                }
            }
        }
        path
    }

    fn describe(&self, path: &str) -> (Option<String>, Option<String>) {
        (file_description(path), publisher(path))
    }

    fn exists(&self, path: &str) -> bool {
        Path::new(path).exists()
    }

    fn is_protected(&self, path: &str) -> bool {
        path.as_bytes().get(1) == Some(&b':')
            && Path::new(path)
                .ancestors()
                .all(|part| only_administrators_change(part).unwrap_or(false))
    }

    fn boot_time(&self) -> i64 {
        // SAFETY: takes nothing and cannot fail.
        now_utc_secs() - (unsafe { GetTickCount64() } / 1000) as i64
    }

    fn close_connections_to(&self, blocks: &CountryBlocks, except: &[String]) {
        let result = nettle_core::firewall::close_connections_to(|ip| blocks.has(ip), except);
        if let Err(error) = result {
            tracing::warn!(%error, "Open connections to blocked countries were not closed");
        }
    }

    fn close_connections_of(&self, path: &str) {
        crate::api::close_connections_on_block(path);
    }
}

/// # Safety
/// The address must be as Windows gives it.
unsafe fn address(address: &SOCKET_ADDRESS) -> Option<IpAddr> {
    let size = address.iSockaddrLength as usize;
    // SAFETY: the family says which structure it is, and the size that all of it is there.
    unsafe {
        let family = address.lpSockaddr.as_ref()?.sa_family;
        if family == AF_INET && size >= size_of::<SOCKADDR_IN>() {
            let v4 = &*address.lpSockaddr.cast::<SOCKADDR_IN>();
            Some(IpAddr::from(v4.sin_addr.S_un.S_addr.to_ne_bytes()))
        } else if family == AF_INET6 && size >= size_of::<SOCKADDR_IN6>() {
            let v6 = &*address.lpSockaddr.cast::<SOCKADDR_IN6>();
            Some(IpAddr::from(v6.sin6_addr.u.Byte))
        } else {
            None
        }
    }
}

/// `C:` is `\Device\HarddiskVolume3`, for example. Made-up drives of `subst` are left out.
fn device_of(drive: char) -> Option<String> {
    let mut buffer = [0u16; 512];
    // SAFETY: the name ends with a zero, and Windows gets the size of the buffer.
    let size = unsafe {
        QueryDosDeviceW(
            &HSTRING::from(format!("{drive}:")),
            Some(buffer.as_mut_slice()),
        )
    };
    let text = buffer.get(..size as usize)?.split(|c| *c == 0).next()?;
    let device = String::from_utf16_lossy(text);
    device
        .to_lowercase()
        .starts_with(r"\device\")
        .then_some(device)
}

fn drives() -> Vec<(char, String)> {
    ('A'..='Z')
        .filter_map(|drive| Some((drive, device_of(drive)?)))
        .collect()
}

const NETWORK: &str = r"\device\mup\";

/// The path a user knows. A path on no drive stays as it is.
fn normal_path(app: &str, drives: &[(char, String)]) -> String {
    let lower = app.to_lowercase();
    if lower.starts_with(NETWORK) {
        if let Some(rest) = app.get(NETWORK.len()..) {
            return format!(r"\\{rest}");
        }
    }
    drives
        .iter()
        .find_map(|(drive, device)| {
            let rest = lower.strip_prefix(&device.to_lowercase())?;
            rest.starts_with('\\').then(|| format!("{drive}:{rest}"))
        })
        .unwrap_or_else(|| app.into())
}

pub fn device_path(path: &str) -> Option<String> {
    if let Some(rest) = path.strip_prefix(r"\\") {
        return Some(format!("{NETWORK}{rest}"));
    }
    let mut start = path.chars();
    let (drive, colon) = (start.next()?, start.next()?);
    let rest = start.as_str();
    if !drive.is_ascii_alphabetic() || colon != ':' || !rest.starts_with('\\') {
        return None;
    }
    Some(format!("{}{rest}", device_of(drive)?))
}

/// Windows, administrators, and the installer of Windows.
const TRUSTED: [&str; 3] = [
    "S-1-5-18",
    "S-1-5-32-544",
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
];
/// To write or add files, to delete, or to get the right to do so. Adding folders is not in it: at
/// the top of the drive everybody may, and such a folder belongs to whoever made it.
const CHANGES: u32 = FILE_WRITE_DATA.0
    | FILE_DELETE_CHILD.0
    | DELETE.0
    | WRITE_DAC.0
    | WRITE_OWNER.0
    | GENERIC_WRITE.0
    | GENERIC_ALL.0;

/// Whether nobody else owns this file or folder or may change it. None if Windows does not tell.
fn only_administrators_change(path: &Path) -> Option<bool> {
    // The kinds of entries that allow something and have the account in the same place.
    const ALLOW: u8 = 0;
    const ALLOW_CALLBACK: u8 = 9;
    const DENY: [u8; 4] = [1, 6, 10, 12];
    let (mut owner, mut list) = (PSID::default(), null_mut::<ACL>());
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    // SAFETY: the name ends with a zero. The results point into the descriptor, which is freed at
    // the end and not used after that. Each entry of the list starts with its kind, and the two kinds
    // that are read further have the rights and the account after it.
    unsafe {
        GetNamedSecurityInfoW(
            &HSTRING::from(path),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            Some(&mut owner),
            None,
            Some(&mut list),
            None,
            &mut descriptor,
        )
        .ok()
        .ok()?;
        let check = || {
            // Without a list everybody may do everything.
            let list = list.as_ref()?;
            if !is_trusted(owner)? {
                return Some(false);
            }
            for i in 0..u32::from(list.AceCount) {
                let mut entry = null_mut();
                GetAce(list, i, &mut entry).ok()?;
                let header = &*entry.cast::<ACE_HEADER>();
                if u32::from(header.AceFlags) & INHERIT_ONLY_ACE.0 != 0
                    || DENY.contains(&header.AceType)
                {
                    continue;
                }
                if !matches!(header.AceType, ALLOW | ALLOW_CALLBACK) {
                    return Some(false);
                }
                let entry = &*entry.cast::<ACCESS_ALLOWED_ACE>();
                let account = PSID((&raw const entry.SidStart).cast_mut().cast());
                if entry.Mask & CHANGES != 0 && !is_trusted(account)? {
                    return Some(false);
                }
            }
            Some(true)
        };
        let result = check();
        let _ = LocalFree(HLOCAL(descriptor.0));
        result
    }
}

/// # Safety
/// The pointer must be to an account of a descriptor that is not freed yet.
unsafe fn is_trusted(account: PSID) -> Option<bool> {
    let mut text = PWSTR::null();
    // SAFETY: Windows allocates the text, which is copied and then freed.
    unsafe {
        ConvertSidToStringSidW(account, &mut text).ok()?;
        let sid = text.to_string();
        let _ = LocalFree(HLOCAL(text.0.cast()));
        Some(TRUSTED.contains(&sid.ok()?.as_str()))
    }
}

/// Who signed the program, if Windows trusts the signature. Files of Windows itself are signed in
/// another way, so they have none here. Nothing is looked up on the internet.
fn publisher(path: &str) -> Option<String> {
    let path = HSTRING::from(path);
    let mut file = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: PCWSTR(path.as_ptr()),
        ..Default::default()
    };
    let mut data = WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 { pFile: &mut file },
        dwStateAction: WTD_STATEACTION_VERIFY,
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL,
        ..Default::default()
    };
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    // SAFETY: the structures say their size and outlive both calls. The pointers of the certificate
    // are valid until the state is closed, and the name is copied before that.
    unsafe {
        let mut verify = |data: &mut WINTRUST_DATA| {
            WinVerifyTrust(
                HWND::default(),
                &mut action,
                (data as *mut WINTRUST_DATA).cast::<c_void>(),
            )
        };
        let trusted = verify(&mut data) == 0;
        let name = trusted.then(|| signer(data.hWVTStateData)).flatten();
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        verify(&mut data);
        name
    }
}

/// # Safety
/// The state must be of a check that worked and is not closed yet.
unsafe fn signer(state: HANDLE) -> Option<String> {
    // SAFETY: each step gives null or a pointer that is valid as long as the state.
    unsafe {
        let provider = WTHelperProvDataFromStateData(state);
        if provider.is_null() {
            return None;
        }
        let signer = WTHelperGetProvSignerFromChain(provider, 0, false, 0);
        if signer.is_null() {
            return None;
        }
        let certificate = WTHelperGetProvCertFromChain(signer, 0).as_ref()?.pCert;
        if certificate.is_null() {
            return None;
        }
        let mut name = [0u16; 256];
        let size = CertGetNameStringW(
            certificate,
            CERT_NAME_SIMPLE_DISPLAY_TYPE,
            0,
            None,
            Some(name.as_mut_slice()),
        );
        // The size includes the zero at the end.
        let name = String::from_utf16_lossy(name.get(..(size as usize).checked_sub(1)?)?);
        (!name.is_empty()).then_some(name)
    }
}

/// The folder where Windows is.
pub fn windows_dir() -> PathBuf {
    std::env::var_os("SystemRoot").map_or_else(|| Path::new(r"C:\Windows").into(), PathBuf::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_paths_become_normal_paths() {
        let drives = [
            ('C', r"\Device\HarddiskVolume3".to_string()),
            ('D', r"\Device\HarddiskVolume31".to_string()),
        ];
        for (app, path) in [
            (r"\device\harddiskvolume3\a\b.exe", r"C:\a\b.exe"),
            (r"\device\harddiskvolume31\b.exe", r"D:\b.exe"),
            (r"\device\harddiskvolume4\b.exe", r"\device\harddiskvolume4\b.exe"),
            (r"\device\mup\server\share\b.exe", r"\\server\share\b.exe"),
            ("", ""),
        ] {
            assert_eq!(normal_path(app, &drives), path);
        }
        // There and back on this PC, with what Windows says about its drives.
        let exe = std::env::current_exe().unwrap().to_string_lossy().into_owned();
        let device = device_path(&exe).unwrap();
        assert!(device.to_lowercase().starts_with(r"\device\"), "{device}");
        assert_eq!(normal_path(&device, &super::drives()).to_lowercase(), exe.to_lowercase());
        assert_eq!(device_path(r"\\server\share\a.exe").unwrap(), r"\device\mup\server\share\a.exe");
        for bad in ["", "a", "C:", "C:a.exe", "unknown:pid:1", "ä:\\x"] {
            assert_eq!(device_path(bad), None, "{bad}");
        }
    }

    #[test]
    fn only_folders_of_windows_and_administrators_are_protected() {
        let protected = |path: &Path| path.ancestors().all(|p| only_administrators_change(p) == Some(true));
        assert!(protected(&windows_dir().join(r"System32\svchost.exe")));
        let file = std::env::temp_dir().join(format!("nettle-protected-{}.exe", std::process::id()));
        std::fs::write(&file, "").unwrap();
        assert!(!protected(&file));
        std::fs::remove_file(&file).unwrap();
        assert_eq!(only_administrators_change(&file), None);
    }

    #[test]
    fn a_program_without_a_signature_has_no_publisher() {
        assert_eq!(publisher(&std::env::current_exe().unwrap().to_string_lossy()), None);
        assert_eq!(publisher(r"C:\missing\nothing.exe"), None);
    }
}
